"""
Supabase persistence sink for 1st.ANT.

Design:
  * Optional. Enabled only when SUPABASE_URL and SUPABASE_SERVICE_KEY are set
    (env or config). When absent every call is a no-op, so the agent, skills,
    browser and tools keep working with the local JSON/JSONL files as before.
  * Non-blocking. Each write is pushed onto a queue drained by one daemon
    thread; the agent loop never waits on the network and a Supabase outage
    can never stall or crash a run.
  * Dependency-free. Talks to Supabase's REST (PostgREST) endpoint with the
    stdlib (urllib), so requirements.txt does not change.
  * Secret-safe. The key is read from the environment and never logged or
    written to disk by this module.

Enable (server-side only, never ship the service key to a browser):
    SUPABASE_URL=https://<ref>.supabase.co
    SUPABASE_SERVICE_KEY=<service_role key>
"""

from __future__ import annotations

import json
import os
import queue
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Optional

_TABLES = {
    "ant_sessions", "ant_messages", "ant_tool_calls", "ant_findings",
    "ant_notes", "ant_results", "ant_usage", "ant_skills",
}


class _SupabaseSink:
    def __init__(self, cfg: Optional[dict] = None):
        cfg = cfg or {}
        self.url = str(cfg.get("supabase_url") or os.environ.get("SUPABASE_URL") or "").rstrip("/")
        # Accept either the bare project URL or one that wrongly includes the
        # REST suffix (e.g. .../rest/v1) — normalize to the base URL.
        if self.url.endswith("/rest/v1"):
            self.url = self.url[: -len("/rest/v1")]
        self.key = str(
            cfg.get("supabase_service_key")
            or os.environ.get("SUPABASE_SERVICE_KEY")
            or os.environ.get("SUPABASE_SERVICE_ROLE_KEY")
            or ""
        )
        self.enabled = bool(self.url and self.key)
        self.current_sid: Optional[str] = None
        self._q: "queue.Queue[tuple[str, dict, Optional[str]]]" = queue.Queue()
        self._worker: Optional[threading.Thread] = None
        self._warned = False
        if self.enabled:
            self._worker = threading.Thread(target=self._drain, name="supabase-sink", daemon=True)
            self._worker.start()

    # ── low level ────────────────────────────────────────────────────────
    def _post(self, table: str, row: dict, on_conflict: Optional[str] = None) -> None:
        if table not in _TABLES:
            return
        headers = {
            "apikey": self.key,
            "Authorization": f"Bearer {self.key}",
            "Content-Type": "application/json",
            "Prefer": "return=minimal",
        }
        if on_conflict:
            headers["Prefer"] = "resolution=merge-duplicates,return=minimal"
            url = f"{self.url}/rest/v1/{table}?on_conflict={on_conflict}"
        else:
            url = f"{self.url}/rest/v1/{table}"
        data = json.dumps(row).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10):
                pass
        except Exception as e:  # never surface DB errors into the agent run
            if not self._warned:
                self._warned = True
                print(f"[supabase] write to {table} failed (further errors suppressed): {e}")

    def _drain(self) -> None:
        while True:
            table, row, on_conflict = self._q.get()
            try:
                self._post(table, row, on_conflict)
            except Exception:
                pass
            finally:
                self._q.task_done()

    def _enqueue(self, table: str, row: dict, on_conflict: Optional[str] = None) -> None:
        if not self.enabled:
            return
        row = {k: v for k, v in row.items() if v is not None}
        try:
            self._q.put_nowait((table, row, on_conflict))
        except Exception:
            pass

    @property
    def sid(self) -> Optional[str]:
        return self.current_sid

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait up to timeout for queued writes; return False if still pending."""
        if not self.enabled:
            return True
        deadline = time.monotonic() + max(0.0, timeout)
        with self._q.all_tasks_done:
            while self._q.unfinished_tasks:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._q.all_tasks_done.wait(remaining)
        return True

    # ── public API (all best-effort) ─────────────────────────────────────
    def start_session(self, sid: str, title: str = "", mode: str = "",
                      backend: str = "", model: str = "", goal: str = "") -> None:
        if not sid:
            return
        self.current_sid = sid
        self._enqueue("ant_sessions", {
            "id": sid, "title": title, "mode": mode,
            "backend": backend, "model": model, "goal": goal, "status": "running",
        }, on_conflict="id")

    def end_session(self, status: str = "done") -> None:
        # PostgREST can't UPDATE via POST; use the RPC-free PATCH path.
        if not self.enabled or not self.current_sid:
            return
        sid = self.current_sid
        self._enqueue_update("ant_sessions", sid, {"status": status})

    def _enqueue_update(self, table: str, sid: str, patch: dict) -> None:
        def _do():
            headers = {
                "apikey": self.key,
                "Authorization": f"Bearer {self.key}",
                "Content-Type": "application/json",
                "Prefer": "return=minimal",
            }
            url = f"{self.url}/rest/v1/{table}?id=eq.{sid}"
            data = json.dumps(patch).encode("utf-8")
            req = urllib.request.Request(url, data=data, headers=headers, method="PATCH")
            try:
                with urllib.request.urlopen(req, timeout=10):
                    pass
            except Exception:
                pass
        if self.enabled:
            threading.Thread(target=_do, daemon=True).start()

    def add_message(self, sid: Optional[str], role: str, text: str,
                    tool_name: Optional[str] = None) -> None:
        self._enqueue("ant_messages", {
            "session_id": sid, "role": role, "content": (text or "")[:16000],
            "tool_name": tool_name,
        })

    def add_tool_call(self, tool: str, ok: Optional[bool], duration_ms: Optional[int],
                      result_excerpt: Optional[str], args: Optional[dict] = None,
                      sid: Optional[str] = None) -> None:
        self._enqueue("ant_tool_calls", {
            "session_id": sid or self.current_sid, "tool": tool, "ok": ok,
            "duration_ms": duration_ms,
            "result_excerpt": (result_excerpt or "")[:2000] if result_excerpt else None,
            "args": args or {},
        })

    def add_finding(self, key: str, value: str, sid: Optional[str] = None) -> None:
        self._enqueue("ant_findings", {
            "session_id": sid or self.current_sid, "key": key, "value": value,
        }, on_conflict="session_id,key")

    def add_note(self, text: str, sid: Optional[str] = None) -> None:
        self._enqueue("ant_notes", {"session_id": sid or self.current_sid, "text": text})

    def add_result(self, task: str, summary: str, sid: Optional[str] = None) -> None:
        self._enqueue("ant_results", {
            "session_id": sid or self.current_sid, "task": task, "summary": summary,
        })

    def add_usage(self, backend: str, model: str, tokens_in: int, tokens_out: int,
                  sid: Optional[str] = None) -> None:
        self._enqueue("ant_usage", {
            "session_id": sid or self.current_sid, "backend": backend, "model": model,
            "tokens_in": int(tokens_in or 0), "tokens_out": int(tokens_out or 0),
        })

    def add_skill(self, skill: str, sid: Optional[str] = None) -> None:
        self._enqueue("ant_skills", {"session_id": sid or self.current_sid, "skill": skill})


# Module-level singleton — import as: from core.db import db
db = _SupabaseSink()
