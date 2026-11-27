"""
Workspace vault — one predictable place for everything the agent downloads,
writes, extracts or loots, plus a manifest so it can find any of it later.

Layout (created on first use):
  workspace/downloads/    files downloaded from the web or attachments
  workspace/challenges/   one folder per CTF/HTB item
  workspace/loot/         flags, hashes, credentials, captures
  workspace/scripts/      agent-written exploit/helper scripts
  workspace/notes/        page dumps and notes
  workspace/screenshots/  screenshots
  workspace/reports/      scan and pentest reports
  workspace/logs/         raw tool output

manifest.jsonl gets one JSON line per stored file: time, path, size, sha256,
kind, source URL and free-form metadata.
"""

from __future__ import annotations
import hashlib
import json
import re
import time
from pathlib import Path


DIRS = {
    "downloads":   "downloaded files and attachments",
    "challenges":  "one folder per challenge/machine",
    "loot":        "flags, hashes, captures, credentials",
    "scripts":     "written scripts and exploits",
    "notes":       "page dumps and notes",
    "screenshots": "screenshots",
    "reports":     "scan/pentest reports",
    "logs":        "raw tool output",
}

_ILLEGAL = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_ARCHIVE = (".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar")
_IMAGE   = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp")
_CAPTURE = (".pcap", ".pcapng", ".cap", ".dump", ".evtx", ".mem")
_SCRIPT  = (".py", ".sh", ".ps1", ".js", ".rb", ".pl")


class Workspace:
    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        for name in DIRS:
            (self.root / name).mkdir(exist_ok=True)
        self.manifest = self.root / "manifest.jsonl"

    # ── naming ───────────────────────────────────────────────────────────

    @staticmethod
    def safe(name: str) -> str:
        name = _ILLEGAL.sub("_", str(name or "").strip()).strip(". ")
        name = re.sub(r"\s+", " ", name)
        return (name[:120] or "file")

    def dir(self, name: str = "downloads", sub: str = "") -> Path:
        base = self.root / (name if name in DIRS else "downloads")
        if sub:
            base = base / self.safe(sub)
        base.mkdir(parents=True, exist_ok=True)
        return base

    def next_path(self, folder: str = "downloads", filename: str = "file.bin",
                  sub: str = "") -> Path:
        d = self.dir(folder, sub)
        p = d / self.safe(filename)
        stem, suffix = p.stem, p.suffix
        i = 1
        while p.exists():
            p = d / f"{stem}-{i}{suffix}"
            i += 1
        return p

    def challenge_dir(self, name: str) -> Path:
        slug = self.safe(name or "item")
        return self.dir("challenges", slug)

    # ── storing ──────────────────────────────────────────────────────────

    def save_bytes(self, data: bytes, filename: str, folder: str = "downloads",
                   sub: str = "", kind: str = "", url: str = "", meta: dict | None = None) -> Path:
        p = self.next_path(folder, filename, sub)
        p.write_bytes(data)
        self.record(p, kind=kind or folder, url=url, meta=meta)
        return p

    def save_text(self, text: str, filename: str, folder: str = "notes",
                  kind: str = "", meta: dict | None = None) -> Path:
        p = self.next_path(folder, filename)
        p.write_text(text, encoding="utf-8", errors="replace")
        self.record(p, kind=kind or folder, meta=meta)
        return p

    def record(self, path: str | Path, kind: str = "", url: str = "",
               meta: dict | None = None) -> dict:
        p = Path(path)
        size, digest = 0, ""
        try:
            size = p.stat().st_size
            if 0 < size <= 64 * 1024 * 1024:
                h = hashlib.sha256()
                with open(p, "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        h.update(chunk)
                digest = h.hexdigest()
        except Exception:
            pass
        row = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "rel": self._rel(p), "path": str(p), "size": size,
            "sha256": digest, "kind": kind or "", "url": url or "",
            "meta": meta or {},
        }
        try:
            with open(self.manifest, "a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
        except Exception:
            pass
        return row

    def _rel(self, p: Path) -> str:
        try:
            return str(p.resolve().relative_to(self.root.resolve())).replace("\\", "/")
        except Exception:
            return str(p)

    # ── asking ───────────────────────────────────────────────────────────

    def latest(self, n: int = 10) -> list[dict]:
        rows: list[dict] = []
        try:
            with open(self.manifest, encoding="utf-8") as f:
                lines = f.readlines()[-max(1, n * 3):]
            for line in lines:
                try:
                    rows.append(json.loads(line))
                except Exception:
                    continue
        except FileNotFoundError:
            pass
        if not rows:                       # manifest empty — fall back to disk
            for d in DIRS:
                for p in (self.root / d).rglob("*"):
                    if p.is_file():
                        st = p.stat()
                        rows.append({"path": str(p), "rel": self._rel(p),
                                     "size": st.st_size,
                                     "ts": time.strftime("%Y-%m-%dT%H:%M:%S",
                                                         time.localtime(st.st_mtime)),
                                     "kind": d})
        rows.sort(key=lambda r: r.get("ts", ""), reverse=True)
        return rows[:max(1, n)]

    def find(self, query: str, n: int = 20) -> list[dict]:
        q = (query or "").strip().lower()
        rows = []
        for d in DIRS:
            for p in (self.root / d).rglob("*"):
                if not p.is_file():
                    continue
                if q and q not in p.name.lower() and q not in str(p.parent).lower():
                    continue
                try:
                    st = p.stat()
                except OSError:
                    continue
                rows.append({"rel": self._rel(p), "path": str(p), "size": st.st_size,
                             "ts": time.strftime("%Y-%m-%dT%H:%M:%S",
                                                 time.localtime(st.st_mtime)),
                             "kind": d})
        rows.sort(key=lambda r: r["ts"], reverse=True)
        return rows[:max(1, n)]

    def summary(self) -> str:
        lines = [f"WORKSPACE VAULT — {self.root}"]
        total_files = total_bytes = 0
        for name, desc in DIRS.items():
            d = self.root / name
            files = [p for p in d.rglob("*") if p.is_file()] if d.exists() else []
            size = sum(p.stat().st_size for p in files)
            total_files += len(files)
            total_bytes += size
            lines.append(f"  {name:<12} {len(files):>4} files  {_human(size):>9}   {desc}")
        lines.append(f"  {'TOTAL':<12} {total_files:>4} files  {_human(total_bytes):>9}")
        recent = self.latest(6)
        if recent:
            lines.append("LATEST:")
            for r in recent:
                lines.append(f"  {r.get('ts','')}  {_human(r.get('size', 0)):>8}  {r.get('rel', r.get('path'))}")
        return "\n".join(lines)

    def organize(self) -> str:
        """File loose items sitting in the workspace root into vault folders."""
        moved = []
        for p in sorted(self.root.iterdir()):
            if not p.is_file():
                continue
            low = p.name.lower()
            if low in ("manifest.jsonl",) or low.endswith((".jsonl", ".json")):
                continue
            target = ""
            if low.endswith(_ARCHIVE):
                target = "downloads"
            elif low.endswith(_IMAGE):
                target = "screenshots"
            elif low.endswith(_CAPTURE):
                target = "loot"
            elif low.endswith(_SCRIPT):
                target = "scripts"
            elif low.endswith((".md", ".report")):
                target = "reports"
            elif low.endswith(".txt"):
                target = "notes"
            if not target:
                continue
            dest = self.next_path(target, p.name)
            try:
                p.replace(dest)
                self.record(dest, kind=target, meta={"moved_from": p.name})
                moved.append(f"  {p.name} -> {self._rel(dest)}")
            except Exception as e:
                moved.append(f"  {p.name}: NOT moved ({e})")
        head = f"ORGANIZED {len(moved)} item(s)" if moved else "Nothing loose to organize."
        return head + ("\n" + "\n".join(moved) if moved else "") + "\n\n" + self.summary()

    # ── agent-facing tool ────────────────────────────────────────────────

    def file_manager(self, action: str = "summary", query: str = "", n: int = 10) -> str:
        action = (action or "summary").strip().lower()
        try:
            n = max(1, min(int(n or 10), 100))
        except (TypeError, ValueError):
            n = 10
        if action in ("summary", "info", "status"):
            return self.summary()
        if action in ("latest", "recent"):
            rows = self.latest(n)
            if not rows:
                return "The vault is empty — nothing has been downloaded or saved yet."
            return "LATEST FILES:\n" + "\n".join(
                f"  {r.get('ts','')}  {_human(r.get('size', 0)):>8}  {r.get('rel', r.get('path'))}"
                for r in rows)
        if action in ("find", "search", "locate"):
            if not query:
                return "Usage: file_manager(action='find', query='zip')"
            rows = self.find(query, n)
            if not rows:
                return f"No vault file matched '{query}'."
            return f"FILES MATCHING '{query}':\n" + "\n".join(
                f"  {_human(r['size']):>8}  {r['rel']}" for r in rows)
        if action in ("organize", "tidy"):
            return self.organize()
        return ("Unknown action. Use: summary | latest | find (query) | organize.")


def _human(size: int) -> str:
    size = float(size or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f}{unit}" if unit == "B" else f"{size:.1f}{unit}"
        size /= 1024
    return f"{size:.1f}GB"
