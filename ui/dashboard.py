"""
Subagent board — a live, in-place table of the parallel CTF agents.

Looks like a "Subagents" panel: one row per challenge, a spinner for the
worker that is actually running, a solved counter and the flag column.

    ╭─ Subagents · Running 3 · 00:42 ────────────────────────────────╮
    │  #   task                          progress      solved   flag │
    │  1   Solve NahamCon ROSy Outlook   ⠹ 4 steps     —        —    │
    │  2   Solve NahamCon Lottery        ○ queued      —        —    │
    │  3   Solve NahamCon PyEscape       ✓ 9 steps     1        flag…│
    ╰────────────────────────────────────────────────────────────────╯

Only used when stdout is a real terminal; piped runs keep plain log lines.
"""


from __future__ import annotations
import shutil
import sys
import threading
import time

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


RST = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"


def _c(n: int) -> str:
    return f"\033[38;5;{n}m"


CY, MAG, OK, WARN, ERR, GREY, WHITE = _c(45), _c(171), _c(84), _c(220), _c(203), _c(245), _c(252)


def _clip(text: str, width: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= width else text[: width - 1] + "…"


class SubagentBoard:
    SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, challenges: list[dict], title: str = "Solve challenge set"):
        self.title   = title
        self.tasks   = [
            {
                "name":    ch.get("name") or str(ch.get("id", "?")),
                "state":   "queued",      # queued | working | solved | failed
                "note":    "",
                "steps":   0,
                "flag":    "",
                "started": None,
                "end":     None,
            }
            for ch in challenges
        ]
        self.started = time.monotonic()
        self._frame  = 0
        self._lines  = 0
        self._lock   = threading.Lock()
        self.enabled = self.supported()
        self.width   = max(64, min(104, shutil.get_terminal_size((100, 30)).columns))

    @staticmethod
    def supported() -> bool:
        try:
            return sys.stdout.isatty()
        except Exception:
            return False

    # ── updates ────────────────────────────────────────────────────────
    def begin(self, idx: int):
        if 0 <= idx < len(self.tasks):
            t = self.tasks[idx]
            t["state"]   = "working"
            t["started"] = time.monotonic()
            t["note"]    = "starting"
        self.render()

    def note(self, idx: int, text: str):
        if 0 <= idx < len(self.tasks):
            t = self.tasks[idx]
            if t["state"] == "queued":
                t["state"]   = "working"
                t["started"] = time.monotonic()
            t["note"] = _clip(text, 34)
            # count agent steps, ignoring noisy log prefixes
            if text.startswith("step"):
                t["steps"] += 1

    def finish(self, idx: int, flag: str = "", error: str = ""):
        if 0 <= idx < len(self.tasks):
            t = self.tasks[idx]
            t["end"]   = time.monotonic()
            t["flag"]  = flag or ""
            t["state"] = "solved" if flag else ("failed" if error else "failed")
            if error:
                t["note"] = _clip(error, 34)
        self.render()

    # ── drawing ────────────────────────────────────────────────────────
    def _elapsed(self) -> str:
        total = int(time.monotonic() - self.started)
        return f"{total // 60:02d}:{total % 60:02d}"

    def _status(self, t: dict) -> str:
        if t["state"] == "queued":
            return f"{GREY}○ queued{RST}"
        if t["state"] == "working":
            frame = self.SPIN[self._frame % len(self.SPIN)]
            label = f"{t['steps']} steps" if t["steps"] else (t["note"] or "working")
            return f"{CY}{frame} {_clip(label, 14)}{RST}"
        if t["state"] == "solved":
            return f"{OK}✓ solved{RST}"
        return f"{ERR}✗ failed{RST}"

    def _lines_for_table(self) -> list[str]:
        solved  = sum(1 for t in self.tasks if t["state"] == "solved")
        working = sum(1 for t in self.tasks if t["state"] == "working")
        running = f"Running {working}" if working else "Idle"
        head    = (f"  {MAG}╭─ {WHITE}{BOLD}{self.title}{RST}{MAG} · {CY}{running}{RST}"
                   f"{MAG} · {GREY}{self._elapsed()}{RST}{MAG} ")
        dash    = max(10, self.width - 18 - len(self.title) - len(running))
        lines   = [head + "─" * dash + f"╮{RST}"]
        lines.append(f"  {MAG}│{RST} {GREY}{'#':>2}  {'task':<30}  {'progress':<16}  "
                     f"{'solved':<6}  flag{RST}")
        for i, t in enumerate(self.tasks, 1):
            name = _clip(t["name"], 30)
            if t["state"] == "working":
                frame    = self.SPIN[self._frame % len(self.SPIN)]
                label    = f"{t['steps']} steps" if t["steps"] else (t["note"] or "working")
                colour, status = CY, f"{frame} {_clip(label, 14)}"
            elif t["state"] == "solved":
                colour, status = OK, "✓ solved"
            elif t["state"] == "failed":
                colour, status = ERR, "✗ failed"
            else:
                colour, status = GREY, "○ queued"
            solved_colour = OK if t["state"] == "solved" else GREY
            solved_cell   = "1" if t["state"] == "solved" else "—"
            flag_cell     = _clip(t["flag"], 26) if t["flag"] else "—"
            lines.append(
                f"  {MAG}│{RST} {GREY}{i:>2}{RST}  {WHITE}{name:<30}{RST}  "
                f"{colour}{status:<16}{RST}  {solved_colour}{solved_cell:<6}{RST}  "
                f"{OK if t['flag'] else GREY}{flag_cell}{RST}"
            )
        flag_count = sum(1 for t in self.tasks if t["flag"])
        summary = (f"Solved {solved}/{len(self.tasks)}" +
                   (f" · {flag_count} flag(s) captured" if flag_count else "") +
                   (f" · {len(self.tasks) - solved} remaining" if solved < len(self.tasks) else ""))
        lines.append(f"  {MAG}╰─{RST} {GREY}{summary}{RST}")
        return lines

    def render(self):
        if not self.enabled:
            return
        with self._lock:
            lines = self._lines_for_table()
            buf = ""
            if self._lines:
                buf += f"\033[{self._lines}F\033[J"
            buf += "\n".join(lines) + "\n"
            sys.stdout.write(buf)
            sys.stdout.flush()
            self._lines = len(lines)

    def tick(self):
        self._frame += 1
        self.render()

    def stop(self):
        """Leave the final table on screen."""
        self.render()
        self._lines = 0
