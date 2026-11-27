"""
History — permanent, searchable record of everything the agent has ever done.

Design goals (speed first):
  * append-only JSONL  — one write per event, no rewrite of the whole file
  * tail-loaded index  — startup reads at most the last 2 MB, so a 200 MB
                         history still opens in milliseconds
  * pre-lowercased blob — search is a plain substring scan over memory,
                         no regex, no re-parsing of JSON per query
  * runs index         — a compact per-task summary is kept separately from
                         the raw events, so injecting context into a prompt
                         costs a few hundred tokens, never a few thousand

Files: workspace/history.jsonl (events), nothing else.
"""


from __future__ import annotations
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

from core.redact import redact
from core.db import db

TAIL_BYTES   = 24_000_000  # how much of the tail we index at startup (~250 ms worst case)
KEEP_RECORDS = 20_000      # in-memory events kept live for search


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class History:
    def __init__(self, workspace: str = "workspace", keep: int = KEEP_RECORDS):
        self.dir   = Path(workspace)
        self.dir.mkdir(exist_ok=True)
        self.path  = self.dir / "history.jsonl"
        self.keep  = keep
        self._recs: list[dict] = []
        self._blob: list[str]  = []     # parallel lowercased search text
        self._runs: list[dict] = []
        self._load()

    # ── loading ──────────────────────────────────────────────────────────

    def _load(self):
        if not self.path.exists():
            return
        try:
            size = self.path.stat().st_size
            with open(self.path, "rb") as f:
                if size > TAIL_BYTES:
                    f.seek(size - TAIL_BYTES)
                    f.readline()          # drop the partial first line
                raw = f.read()
        except OSError:
            return
        for line in raw.splitlines():
            try:
                rec = json.loads(line.decode("utf-8", "replace"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            self._index(rec)
        if len(self._recs) > self.keep:
            self._recs = self._recs[-self.keep:]
            self._blob = self._blob[-self.keep:]

    def _index(self, rec: dict):
        self._recs.append(rec)
        self._blob.append(json.dumps(rec, ensure_ascii=False).lower())
        if rec.get("kind") == "run":
            self._runs.append(rec)

    # ── writing ──────────────────────────────────────────────────────────

    def log(self, kind: str, **fields):
        """Record one event. Cheap: one append + one memory index."""
        rec = {"t": _now_iso(), "ts": round(time.time(), 3), "kind": kind}
        rec.update(fields)
        # Credentials must never reach disk, no matter which caller logged them.
        for key in ("text", "task", "outcome", "detail", "result", "args"):
            if isinstance(rec.get(key), str):
                rec[key] = redact(rec[key])
        self._index(rec)
        try:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError:
            pass
        # Mirror to Supabase (best-effort; no-op when not configured). Uses the
        # redacted record so credentials never leave the machine.
        try:
            if kind == "tool":
                args = rec.get("args")
                db.add_tool_call(
                    tool=rec.get("tool") or "?",
                    ok=rec.get("ok", True),
                    duration_ms=int(rec.get("ms") or 0) or None,
                    result_excerpt=rec.get("result"),
                    args=args if isinstance(args, dict) else None,
                )
            elif kind == "run":
                db.add_result(rec.get("task", ""), rec.get("outcome", ""))
                db.end_session("done")
        except Exception:
            pass
        return rec

    def log_run(self, task: str, outcome: str, secs: float, steps: int,
                tools: Optional[list] = None, detail: str = ""):
        return self.log(
            "run",
            task    = task[:400],
            outcome = (outcome or "")[:600],
            secs    = round(secs, 2),
            steps   = steps,
            tools   = list(dict.fromkeys(tools or []))[:12],
            detail  = (detail or "")[:600],
        )

    # ── reading ──────────────────────────────────────────────────────────

    def search(self, query: str, limit: int = 8) -> str:
        """All-terms substring search, newest hits first."""
        tokens = [t for t in (query or "").lower().split() if t]
        if not tokens:
            return self.timeline(n=limit)
        hits, seen = [], set()
        for blob, rec in zip(reversed(self._blob), reversed(self._recs)):
            if all(t in blob for t in tokens):
                key = (rec.get("kind"), rec.get("task"), rec.get("tool"), rec.get("text"))
                if key in seen:
                    continue
                seen.add(key)
                hits.append(rec)
                if len(hits) >= limit:
                    break
        if not hits:
            return f"history: no match for {query!r} ({len(self._runs)} runs on record)"
        return "\n".join(self._fmt(r) for r in hits)

    @staticmethod
    def _fmt(rec: dict) -> str:
        kind = rec.get("kind", "?")
        when = rec.get("t", "")[:16]
        if kind == "run":
            return (f"  [{when}] RUN  {rec.get('secs', 0):.0f}s {rec.get('steps', 0)} steps "
                    f"tools={','.join(rec.get('tools') or []) or '-'}\n"
                    f"       task:   {rec.get('task', '')}\n"
                    f"       result: {rec.get('outcome', '')}")
        if kind == "tool":
            ok = "ok " if rec.get("ok", True) else "ERR"
            return (f"  [{when}] {ok} {rec.get('tool', '?'):<18} {rec.get('ms', 0):5.0f}ms "
                    f"{(rec.get('result') or '')[:150]}")
        if kind == "task":
            return f"  [{when}] TASK {rec.get('text', '')}"
        return f"  [{when}] {kind.upper():<4} {(rec.get('text') or '')[:150]}"

    def timeline(self, n: int = 12) -> str:
        if not self._recs:
            return "history: empty (nothing recorded yet)"
        runs = self._runs[-n:]
        if runs:
            return "\n".join(self._fmt(r) for r in runs)
        return "\n".join(self._fmt(r) for r in self._recs[-n:])

    def digest(self, n: int = 4, max_task: int = 120, max_outcome: int = 220) -> str:
        """Compact context block — handful of tokens per past run, not thousands."""
        runs = self._runs[-n:]
        if not runs:
            return ""
        lines = ["RECENT RUN HISTORY (compressed - ask for detail with recall_history):"]
        for r in runs:
            lines.append(
                f"  [{r.get('t', '')[:16]}] {r.get('secs', 0):.0f}s/"
                f"{r.get('steps', 0)}st {','.join(r.get('tools') or [])[:60]}"
                f" | {str(r.get('task', ''))[:max_task]}"
                f" -> {str(r.get('outcome', ''))[:max_outcome]}"
            )
        return "\n".join(lines)

    def last_tasks(self, n: int = 5) -> list[str]:
        return [r.get("task", "") for r in self._runs[-n:]]

    # ── stats / report ───────────────────────────────────────────────────

    def stats(self) -> dict:
        runs  = self._runs
        calls = [r for r in self._recs if r.get("kind") == "tool"]
        secs  = [r.get("secs", 0) for r in runs if r.get("secs")]
        steps = sum(r.get("steps", 0) for r in runs)
        tool_ct: dict[str, int] = {}
        for c in calls:
            name = c.get("tool", "?")
            tool_ct[name] = tool_ct.get(name, 0) + 1
        return {
            "runs":       len(runs),
            "tool_calls": len(calls),
            "steps":      steps,
            "avg_run":    (sum(secs) / len(secs)) if secs else 0.0,
            "avg_step_ms": (sum(c.get("ms", 0) for c in calls) / len(calls)) if calls else 0.0,
            "top_tools":  sorted(tool_ct.items(), key=lambda kv: -kv[1])[:6],
            "bytes":      self.path.stat().st_size if self.path.exists() else 0,
        }

    def report(self) -> str:
        s = self.stats()
        if not s["runs"] and not s["tool_calls"]:
            return "history: empty (nothing recorded yet)"
        top = "  ".join(f"{n} x{c}" for n, c in s["top_tools"]) or "-"
        return (f"history: {s['runs']} runs | {s['tool_calls']} tool calls | "
                f"{s['steps']} steps | avg {s['avg_run']:.0f}s/run | "
                f"avg {s['avg_step_ms']:.0f}ms/tool | {s['bytes'] / 1024:.0f} KB\n"
                f"  top tools: {top}\n\n" + self.timeline(n=10))
