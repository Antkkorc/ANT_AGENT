"""
Memory — persists findings, notes, results across steps and sessions.
Stored as JSON in workspace/memory.json
"""


from __future__ import annotations
import json
from pathlib import Path
from datetime import datetime
from typing import Optional

from core.db import db


class Memory:
    def __init__(self, workspace: str = "workspace"):
        self.workspace = Path(workspace)
        self.workspace.mkdir(exist_ok=True)
        self.path  = self.workspace / "memory.json"
        self._data: dict = self._load()

    def _load(self) -> dict:
        if self.path.exists():
            try:
                with open(self.path) as f:
                    return json.load(f)
            except Exception:
                pass
        return {"notes": [], "results": [], "findings": {}}

    def _save(self):
        with open(self.path, "w") as f:
            json.dump(self._data, f, indent=2)

    def note(self, text: str):
        self._data["notes"].append({"time": datetime.now().isoformat(), "text": text})
        self._save()
        db.add_note(text)

    def set_finding(self, key: str, value: str):
        self._data["findings"][key] = value
        self._save()
        db.add_finding(key, value)

    def get_finding(self, key: str) -> Optional[str]:
        return self._data["findings"].get(key)

    def save_result(self, task: str, summary: str):
        self._data["results"].append({
            "time":    datetime.now().isoformat(),
            "task":    task,
            "summary": summary,
        })
        self._save()
        db.add_result(task, summary)

    def get_context(self) -> str:
        parts = []
        if self._data["findings"]:
            parts.append("Findings:")
            for k, v in self._data["findings"].items():
                parts.append(f"  {k}: {v}")
        if self._data["results"]:
            parts.append("Previous tasks (most recent last):")
            for r in self._data["results"][-3:]:
                parts.append(f"  [{r['time'][:16]}] task: {r['task'][:200]}")
                parts.append(f"     result: {r['summary'][:300]}")
        if self._data["notes"]:
            recent = self._data["notes"][-5:]
            parts.append("Recent notes:")
            for n in recent:
                parts.append(f"  [{n['time'][:16]}] {n['text']}")
        return "\n".join(parts)

    def clear(self):
        self._data = {"notes": [], "results": [], "findings": {}}
        self._save()

    def dump(self) -> str:
        return json.dumps(self._data, indent=2)
