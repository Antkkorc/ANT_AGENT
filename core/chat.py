"""
Chat sessions — every conversation is kept on disk until you delete it.

Storage: workspace/chats.jsonl, one JSON object per message line:
    {"s": "<session id>", "role": "user|assistant", "text": "...", "ts": 1.7e9}
The first line of a session also carries {"title": "..."}.

Design: append-only writes (fast, crash-safe), grouped into sessions on load.
Resuming a chat replays its last turns into the model's message list, so the
agent continues where you left off instead of starting cold.
"""


from __future__ import annotations
import json
import time
import uuid
from pathlib import Path
from typing import Optional

from core.db import db

MAX_CHARS = 9000     # how much old transcript a resumed chat replays
MAX_MSGS  = 16


class ChatStore:
    def __init__(self, workspace: str = "workspace"):
        self.dir  = Path(workspace)
        self.dir.mkdir(exist_ok=True)
        self.path = self.dir / "chats.jsonl"
        self.sessions: dict[str, dict] = {}
        self._load()

    # ── loading ──────────────────────────────────────────────────────────
    def _load(self):
        if not self.path.exists():
            return
        try:
            raw = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        for line in raw.splitlines()[-40000:]:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            sid = rec.get("s")
            if not sid:
                continue
            ses = self.sessions.setdefault(
                sid, {"id": sid, "title": rec.get("title") or "chat",
                      "ts": rec.get("ts", 0.0), "msgs": []}
            )
            if rec.get("title"):
                ses["title"] = rec["title"]
            if rec.get("role"):
                if rec.get("role") == "user" and not ses["msgs"]:
                    ses["title"] = (rec.get("text") or "").strip().split("\n")[0][:60] or ses["title"]
                ses["msgs"].append({"role": rec["role"],
                                    "text": rec.get("text", ""),
                                    "ts":   rec.get("ts", 0.0)})
                ses["ts"] = rec.get("ts", ses["ts"])

    # ── writing ──────────────────────────────────────────────────────────
    def start(self, title: str = "new chat") -> str:
        sid = uuid.uuid4().hex[:12]
        self.sessions[sid] = {"id": sid, "title": (title or "new chat")[:70],
                              "ts": time.time(), "msgs": []}
        self._write({"s": sid, "title": self.sessions[sid]["title"],
                     "ts": round(time.time(), 3)})
        db.start_session(sid, title=self.sessions[sid]["title"])
        return sid

    def append(self, sid: str, role: str, text: str):
        if not sid:
            return
        ses = self.sessions.setdefault(sid, {"id": sid, "title": "chat",
                                             "ts": time.time(), "msgs": []})
        ts = round(time.time(), 3)
        ses["msgs"].append({"role": role, "text": text or "", "ts": ts})
        ses["ts"] = ts
        self._write({"s": sid, "role": role, "text": (text or "")[:8000], "ts": ts})
        db.add_message(sid, role, text)

    def _write(self, rec: dict):
        try:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError:
            pass

    # ── reading ──────────────────────────────────────────────────────────
    def list(self, limit: int = 8) -> list[dict]:
        """Most recent chats first: [{id, title, turns, ts}]."""
        out = []
        for s in self.sessions.values():
            if not s["msgs"]:
                continue
            out.append({"id": s["id"], "title": s["title"],
                        "turns": len(s["msgs"]), "ts": s["ts"]})
        out.sort(key=lambda s: s["ts"], reverse=True)
        return out[:limit]

    def history_messages(self, sid: str,
                         max_chars: int = MAX_CHARS,
                         max_msgs: int = MAX_MSGS) -> list[dict]:
        """Old turns, oldest-dropped, as OpenAI-style messages."""
        ses = self.sessions.get(sid)
        if not ses:
            return []
        msgs, used = [], 0
        for m in reversed(ses["msgs"][-max_msgs:]):
            text = m["text"]
            if used + len(text) > max_chars:
                text = text[: max(0, max_chars - used)]
            if not text:
                break
            msgs.append({"role": "assistant" if m["role"] == "assistant" else "user",
                         "content": text})
            used += len(text)
        msgs.reverse()
        return msgs

    def recap(self, sid: str, n: int = 3) -> str:
        ses = self.sessions.get(sid) or {"msgs": [], "title": ""}
        lines = [f"resumed chat: {ses.get('title', '')} ({len(ses['msgs'])} messages)"]
        for m in ses["msgs"][-n:]:
            who = "you" if m["role"] == "user" else "agent"
            flat = " ".join((m["text"] or "").split())
            lines.append(f"  {who}: {flat[:160]}")
        return "\n".join(lines)

    def delete(self, sid: str) -> str:
        title = (self.sessions.get(sid) or {}).get("title", sid)
        self.sessions.pop(sid, None)
        try:
            keep = []
            if self.path.exists():
                for line in self.path.read_text(encoding="utf-8", errors="replace").splitlines():
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if rec.get("s") != sid:
                        keep.append(json.dumps(rec, ensure_ascii=False))
            self.path.write_text("\n".join(keep) + ("\n" if keep else ""), encoding="utf-8")
        except OSError:
            pass
        return f"deleted chat: {title}"

    def get(self, index: int) -> Optional[dict]:
        chats = self.list(limit=50)
        return chats[index] if 0 <= index < len(chats) else None
