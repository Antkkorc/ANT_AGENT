"""
File tool — read, write, append, list files in workspace.
"""


from __future__ import annotations
import os
from pathlib import Path


class FileTool:
    def __init__(self, workspace: str = "workspace"):
        self.workspace = Path(workspace).resolve()
        self.workspace.mkdir(exist_ok=True)

    def _resolve(self, path: str) -> Path:
        p = Path(path)
        # Models often prefix paths with the workspace folder name ("workspace/x")
        # because shell runs there; accept both forms.
        parts = p.parts
        if parts and parts[0].lower() == self.workspace.name.lower():
            p = Path(*parts[1:]) if len(parts) > 1 else Path(".")
        # Absolute paths must stay inside the workspace
        if p.is_absolute():
            # Rebase absolute paths to workspace root
            p = self.workspace / p.name
        resolved = (self.workspace / p).resolve()
        # Enforce workspace confinement: the resolved path must be under workspace
        try:
            resolved.relative_to(self.workspace.resolve())
        except ValueError:
            # Path escapes workspace — rebase to workspace root
            resolved = self.workspace / resolved.name
        return resolved

    def write(self, path: str, content: str) -> str:
        p = self._resolve(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return f"Written {len(content)} chars to {p}"

    def read(self, path: str, max_chars: int = 20000) -> str:
        p = self._resolve(path)
        if not p.exists():
            return f"File not found: {p}"
        try:
            content = p.read_text(encoding="utf-8", errors="replace")
            if len(content) > max_chars:
                return content[:max_chars] + f"\n... [truncated, total {len(content)} chars]"
            return content
        except Exception as e:
            return f"Error reading {p}: {e}"

    def append(self, path: str, content: str) -> str:
        p = self._resolve(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8") as f:
            f.write(content + "\n")
        return f"Appended to {p}"

    def edit(self, path: str, old: str, new: str, count: int = 1) -> str:
        """Replace exact text in a file — the safe way to fix code."""
        p = self._resolve(path)
        if not p.exists():
            return f"File not found: {p}"
        if not old:
            return "ERROR: 'old' must be the exact text to replace."
        try:
            text = p.read_text(encoding="utf-8")
        except Exception as e:
            return f"Error reading {p}: {e}"
        hits = text.count(old)
        if hits == 0:
            return (f"ERROR: old text not found in {p}. Read the file first and copy the "
                    f"exact block, including indentation.")
        n = max(1, min(int(count or 1), hits))
        text = text.replace(old, new, n)
        p.write_text(text, encoding="utf-8")
        return f"Replaced {n} occurrence(s) in {p} ({hits} matched)."

    def list_dir(self, path: str = ".") -> str:
        p = self._resolve(path)
        if not p.exists():
            return f"Path not found: {p}"
        if p.is_file():
            return f"{p} ({p.stat().st_size} bytes)"
        entries = []
        try:
            for item in sorted(p.iterdir()):
                size = item.stat().st_size if item.is_file() else "<dir>"
                entries.append(f"{'[D]' if item.is_dir() else '[F]'} {item.name} ({size})")
            return "\n".join(entries) if entries else "(empty)"
        except PermissionError:
            return f"Permission denied: {p}"
