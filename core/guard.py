"""
LoopGuard — the guardrail layer that stops an agent from looping forever.

The rule this enforces, in one place so every worker shares it:

  * an action signature (tool + normalized args) may only be tried a small
    number of times across a run, and never more than a couple of times in a row;
  * a run that produces N dead results (empty / error / "nothing changed") in a
    row must change tactic or stop — retrying a dead action is not progress;
  * a run has a hard step budget and an optional wall-clock deadline.

It is dependency-free and serialisable, so a worker can checkpoint its ledger to
disk and resume after a crash without re-trying what already failed.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Optional


# A result that taught the agent nothing, whatever tool produced it.
_EMPTY_RESULT = re.compile(
    r"^(?:\(no output\)|no output|none|none\.|\[\]|\{\}|clicked|clicked\.|"
    r"ok|okay|done|success|success\.|no results?|0 results?|not found|"
    r"nothing changed.*|error: selector not found.*|error: element .*not found.*)$",
    re.I,
)

# Markers that prove the world moved, even if the text is short.
_PROGRESS = re.compile(
    r"PAGE CHANGED|ACCEPTED|CORRECT|REACHED THE END|Filled |Saved |Written |"
    r"downloaded|saved to|created|installed|compiled|rejected|"
    r"\bHTTP\b.*\b[1-5]\d\d\b",
    re.I,
)


def is_dead_result(result: str) -> bool:
    """A result that carries no information and should never be retried as-is."""
    t = (result or "").strip()
    if not t:
        return True
    low = t.lower()
    if low.startswith("error:") or low.startswith("blocked"):
        return True
    if len(t) < 200 and _EMPTY_RESULT.match(t):
        return True
    return False


def _signature(tool: str, args: dict) -> str:
    try:
        body = json.dumps(args or {}, sort_keys=True, ensure_ascii=False, default=str)
    except Exception:
        body = str(args)
    raw = f"{tool}|{body[:400]}"
    return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()


class LoopGuard:
    """Shared repetition / stagnation / budget controller."""

    def __init__(
        self,
        max_consecutive: int = 2,     # identical action allowed this many times in a row
        max_total: int = 3,           # identical action allowed this many times per run
        stall_limit: int = 4,         # dead results in a row before a hard stop
        step_budget: int = 40,
        deadline: Optional[float] = None,   # time.monotonic() value
    ):
        self.max_consecutive = max(1, int(max_consecutive))
        self.max_total       = max(1, int(max_total))
        self.stall_limit     = max(2, int(stall_limit))
        self.step_budget     = max(1, int(step_budget))
        self.deadline        = deadline

        self.steps        = 0
        self.counts: dict[str, int] = {}
        self.last_sig     = ""
        self.streak       = 0
        self.stall        = 0
        self.ledger: list[dict] = []     # recent (tool, ok, note) for the prompt
        self.stopped      = False
        self.stop_reason  = ""

    # ── budget ───────────────────────────────────────────────────────────

    def tick(self) -> Optional[str]:
        """Call once per step. Returns a stop reason when the budget is gone."""
        self.steps += 1
        if self.steps > self.step_budget:
            return self._stop(f"step budget ({self.step_budget}) exhausted")
        if self.deadline and time.monotonic() > self.deadline:
            return self._stop("time budget exhausted")
        return None

    def _stop(self, reason: str) -> str:
        self.stopped = True
        self.stop_reason = reason
        return reason

    # ── before a tool call ───────────────────────────────────────────────

    def check(self, tool: str, args: dict) -> Optional[str]:
        """Return a message to feed back INSTEAD of running the action, or None.

        A blocked action is never executed, so a model cannot re-decide its way
        into the same wall.
        """
        sig = _signature(tool, args)
        if sig == self.last_sig:
            self.streak += 1
        else:
            self.last_sig, self.streak = sig, 1

        total = self.counts.get(sig, 0)

        if self.streak > self.max_consecutive:
            return (
                f"LOOP BLOCKED: `{tool}` with these exact arguments already ran "
                f"{self.streak - 1}x in a row and taught you nothing new, so it was "
                "NOT run again. Change tactic now: different arguments, a narrower "
                "scope, a different tool, or move on and report the blocker. Reply "
                "with one JSON action object."
            )
        if total >= self.max_total:
            return (
                f"REPEAT BLOCKED: `{tool}` with these arguments has already been tried "
                f"{total}x this run. Repeating it cannot change the outcome. Do something "
                "different — a new tool, new inputs, or the next item. One JSON object."
            )
        self.counts[sig] = total + 1
        return None

    # ── after a tool call ────────────────────────────────────────────────

    def observe(self, tool: str, args: dict, result: str) -> tuple[Optional[str], bool]:
        """Record the result. Returns (nudge_or_None, hard_stop_bool)."""
        text = str(result or "")
        dead = is_dead_result(text)

        if dead:
            self.stall += 1
        else:
            if _PROGRESS.search(text) or len(text.strip()) >= 200:
                # real content / proven movement resets the streak too
                self.streak = 0
                self.last_sig = ""
            self.stall = 0

        first = next((ln for ln in text.strip().splitlines() if ln.strip()), "")[:120]
        self.ledger.append({
            "tool": tool,
            "ok": not dead,
            "note": first,
        })
        if len(self.ledger) > 40:
            self.ledger = self.ledger[-40:]

        if self.stall >= self.stall_limit:
            return (self._stop(
                f"{self.stall} dead results in a row — stopping instead of looping"
            ), True)

        if self.stall == self.stall_limit - 1:
            return (
                "STOP AND CHANGE TACTIC: the last few results carried no information "
                "(empty, error, or a no-op). Do not repeat the same family of calls. "
                "Re-read the target ONCE, then take a genuinely different action (new "
                "tool, different field/selector, narrower query), or record the blocker "
                "and move to the next item. One JSON object.",
                False,
            )
        return (None, False)

    def note_blocked(self) -> bool:
        """A blocked (refused-to-run) action is still no progress.

        Returns True when enough blocked actions in a row have accumulated that
        the run should stop rather than drain the step budget re-deciding.
        """
        self.stall += 1
        self.ledger.append({"tool": "(blocked)", "ok": False,
                            "note": "repeat blocked — no progress"})
        if len(self.ledger) > 40:
            self.ledger = self.ledger[-40:]
        if self.stall >= self.stall_limit:
            self._stop(f"{self.stall} blocked/dead actions in a row — stopping")
            return True
        return False

    # ── prompt helpers / persistence ─────────────────────────────────────

    def progress(self) -> str:
        left = max(0, self.step_budget - self.steps)
        return f"[step {self.steps}/{self.step_budget} · {left} left]"

    def recent_attempts(self, n: int = 8) -> str:
        rows = self.ledger[-n:]
        if not rows:
            return ""
        lines = ["Recent attempts (do NOT repeat a failed one as-is):"]
        for r in rows:
            mark = "ok " if r.get("ok") else "BAD"
            lines.append(f"  {mark} {r.get('tool')}: {r.get('note', '')}")
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "steps": self.steps,
            "counts": self.counts,
            "streak": self.streak,
            "last_sig": self.last_sig,
            "stall": self.stall,
            "ledger": self.ledger[-20:],
            "stopped": self.stopped,
            "stop_reason": self.stop_reason,
        }

    def load_dict(self, data: dict) -> None:
        if not isinstance(data, dict):
            return
        self.steps        = int(data.get("steps", self.steps) or 0)
        self.counts       = dict(data.get("counts") or {})
        self.streak       = int(data.get("streak", 0) or 0)
        self.last_sig     = str(data.get("last_sig", "") or "")
        self.stall        = int(data.get("stall", 0) or 0)
        self.ledger       = list(data.get("ledger") or [])[-40:]
        self.stopped      = bool(data.get("stopped", False))
        self.stop_reason  = str(data.get("stop_reason", "") or "")
