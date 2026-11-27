"""
Skills library — ARTEX-style progressive disclosure, without Docker.

A skill is a folder with a SKILL.md (frontmatter + instructions) and optional
reference files or ready-to-copy scripts:

  skills/mql5-expert/SKILL.md
  skills/mql5-expert/reference.md
  skills/mql5-expert/scripts/grid_trend_ea.mq5

The agent lists skills first, then loads the one that matches the job, exactly
like reading a runbook instead of guessing an API. Workspace skills in
`<workspace>/skills` override built-in ones with the same name.
"""

from __future__ import annotations
import re
from pathlib import Path

from core.db import db

MAX_SKILL_CHARS = 16000
MAX_FILE_CHARS = 26000
_TEXT_EXT = {".md", ".txt", ".py", ".ps1", ".sh", ".js", ".mq5", ".mqh",
             ".pine", ".json", ".yaml", ".yml", ".toml", ".ini", ".bat", ".cmd"}


def _frontmatter(text: str) -> tuple[dict, str]:
    meta: dict[str, str] = {}
    if not text.startswith("---"):
        return meta, text
    end = text.find("\n---", 3)
    if end == -1:
        return meta, text
    for line in text[3:end].splitlines():
        if ":" in line:
            key, val = line.split(":", 1)
            meta[key.strip().lower()] = val.strip()
    return meta, text[end + 4:].lstrip()


class Skills:
    def __init__(self, workspace: str = "workspace", roots: list | None = None):
        project = Path(__file__).resolve().parents[1] / "skills"
        ws = Path(workspace) / "skills"
        self.roots = [Path(r) for r in (roots or [])] + [ws, project]
        self._index: dict[str, Path] = {}
        self._scan()

    # ── discovery ────────────────────────────────────────────────────────

    def _scan(self) -> None:
        self._index = {}
        # later roots win (workspace overrides built-in)
        for root in reversed(self.roots):
            if not root.is_dir():
                continue
            for skill_md in sorted(root.glob("*/SKILL.md")):
                self._index[skill_md.parent.name.lower()] = skill_md.parent

    def _lookup(self, name: str) -> Path | None:
        key = re.sub(r"[^\w\- .]", "", (name or "").strip()).lower().replace(" ", "-")
        if key in self._index:
            return self._index[key]
        for k, v in self._index.items():
            if key and (key in k or k in key):
                return v
        return None

    def _files(self, folder: Path) -> list[str]:
        out = []
        for p in sorted(folder.rglob("*")):
            if p.is_file() and p.name != "SKILL.md":
                out.append(str(p.relative_to(folder)).replace("\\", "/"))
        return out

    # ── agent-facing tools ───────────────────────────────────────────────

    def list_skills(self) -> str:
        if not self._index:
            return ("No skills installed. Create skills/<name>/SKILL.md in the project "
                    "or workspace/skills/<name>/SKILL.md.")
        lines = ["SKILLS — load one with use_skill(name) BEFORE writing platform-specific code:"]
        for key in sorted(self._index):
            folder = self._index[key]
            meta, _ = _frontmatter((folder / "SKILL.md").read_text(encoding="utf-8", errors="replace"))
            desc = meta.get("description") or meta.get("when") or "(no description)"
            files = self._files(folder)
            extra = f" · files: {', '.join(files)}" if files else ""
            lines.append(f"  {folder.name:<16} {desc}{extra}")
        lines.append("Example: use_skill(name=\"mql5-expert\") then read the bundled template.")
        return "\n".join(lines)

    def use_skill(self, name: str, file: str = "") -> str:
        folder = self._lookup(name)
        if folder is None:
            available = ", ".join(sorted(p.name for p in self._index.values())) or "(none)"
            return f"ERROR: skill '{name}' not found. Available: {available}"
        skill_md = folder / "SKILL.md"
        db.add_skill(folder.name)
        if file:
            target = (folder / file).resolve()
            try:
                target.relative_to(folder.resolve())
            except ValueError:
                return f"ERROR: '{file}' is outside skill '{folder.name}'."
            if not target.exists():
                files = self._files(folder)
                return (f"ERROR: '{file}' not found in skill '{folder.name}'. "
                        f"Files: {', '.join(files) or '(none)'}")
            if target.suffix.lower() not in _TEXT_EXT:
                return f"{target} is not a text file ({target.stat().st_size} bytes)."
            body = target.read_text(encoding="utf-8", errors="replace")
            if len(body) > MAX_FILE_CHARS:
                body = body[:MAX_FILE_CHARS] + f"\n... [truncated, {len(body)} chars total]"
            return f"SKILL {folder.name} / {file}\n\n{body}"
        body = skill_md.read_text(encoding="utf-8", errors="replace")
        if len(body) > MAX_SKILL_CHARS:
            body = body[:MAX_SKILL_CHARS] + "\n... [truncated — load a bundled file for details]"
        files = self._files(folder)
        tail = (f"\n\nBUNDLED FILES (use_skill(name=\"{folder.name}\", file=\"...\")):\n  "
                + "\n  ".join(files)) if files else ""
        return body + tail
