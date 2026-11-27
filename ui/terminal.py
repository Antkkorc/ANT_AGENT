"""
Terminal UI — 1st.ANT visual layer.

Changes in this version:
  · Sam's palette: deep red, purple, light-green, light-brown
  · Continuous reflective shimmer on title + AI name (runs in background thread)
  · All tool outputs enclosed in bordered boxes — nothing is a bare paragraph
  · Tool icons: browser=🌐, shell=⚙, file=📄, security=🔴, sandbox=🐧, ctf=🚩, web=🔍
  · Green ? box removed — replaced with ❓ inline, no box
  · Summary table is coloured, labelled, with task name + flags + solve status
  · "stop" / "cancel" command cancels ongoing task without killing the process
  · Text queue — type the next task while current one runs; it starts automatically
  · Brain ball runs live in a side thread while agent works (not menu-only)
  · Closed/ended CTF events detected and reported immediately
  · Fortiguard / network block detection + bypass hint fired once per block
"""


from __future__ import annotations
import sys
import json
import os
import re
import threading
import time
import textwrap
import asyncio
import queue as _queue
import unicodedata
from collections import deque
from datetime import datetime
from typing import Optional, Callable

from core.flags import is_real_flag

# ── Windows ANSI enable ──────────────────────────────────────────────────────
if os.name == "nt":
    try:
        import ctypes
        ctypes.windll.kernel32.SetConsoleMode(
            ctypes.windll.kernel32.GetStdHandle(-11), 7)
    except Exception:
        pass

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ── Palette — Sam's colours: deep red, purple, light-green, light-brown ─────
def _c(n): return f"\033[38;5;{n}m"
def _bg(n): return f"\033[48;5;{n}m"

RED1   = _c(196)   # deep red
RED2   = _c(160)
RED3   = _c(124)
PUR1   = _c(135)   # purple
PUR2   = _c(99)
PUR3   = _c(93)
GRN    = _c(120)   # light green
GRN2   = _c(84)
BRN    = _c(180)   # light brown
BRN2   = _c(137)
WHITE  = _c(255)
GREY   = _c(245)
FAINT  = _c(240)
OK     = _c(120)   # light green for success
WARN   = _c(220)   # yellow
ERR    = _c(196)   # red
HOT_RED   = _c(203)   # bright red  — errors only
HOT_PUR   = _c(141)   # bright purple
HOT_GRN   = _c(121)   # bright green
HOT_BRN   = _c(222)   # bright sand
ORANGE    = _c(208)   # bright orange — operator input / task border
ORANGE2   = _c(214)   # lighter orange accent
HOT_WHITE = _c(231)
RST    = "\033[0m"
BOLD   = "\033[1m"
DIM    = "\033[2m"

# Heavy frame / table glyphs (thicker than the old rounded boxes).
HB = {"tl": "┏", "tr": "┓", "h": "━", "v": "┃", "bl": "┗", "br": "┛"}
LB = {"tl": "╭", "tr": "╮", "h": "─", "v": "│", "bl": "╰", "br": "╯"}

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _cw(ch: str, nxt: str = "") -> int:
    """Terminal cells for one character (emoji presentation counts double)."""
    if unicodedata.combining(ch) or ch in ("\ufe0f", "\u200d", "\u20e3"):
        return 0
    if unicodedata.east_asian_width(ch) in ("W", "F"):
        return 2
    cp = ord(ch)
    if 0x2600 <= cp <= 0x27BF and "\ufe0f" in nxt:
        return 2
    return 1


def _wlen(text) -> int:
    """Visible width: ANSI codes stripped, wide characters counted as 2."""
    s = _ANSI_RE.sub("", str(text))
    total, i = 0, 0
    while i < len(s):
        nxt = s[i + 1:i + 2]
        total += _cw(s[i], nxt)
        i += 1
    return total


def _take(text, width: int):
    """Split off the longest prefix that fits in `width` visible cells."""
    text = str(text).replace("\t", "    ")
    out, acc, i = [], 0, 0
    while i < len(text):
        m = _ANSI_RE.match(text, i)
        if m:
            out.append(m.group(0))
            i = m.end()
            continue
        ch = text[i]
        cw = _cw(ch, text[i + 1:i + 2])
        if acc + cw > width:
            break
        out.append(ch)
        acc += cw
        i += 1
    return "".join(out), text[i:]


def _fit(text, width: int) -> str:
    """Single-line clip to `width` cells, ellipsis when it had to cut."""
    text = str(text)
    if _wlen(text) <= width:
        return text
    head, _ = _take(text, max(1, width - 1))
    return head.rstrip() + "…"


def _pad(text, width: int) -> str:
    text = _fit(text, width)
    return text + " " * max(0, width - _wlen(text))


def _wrap(text, width: int) -> list:
    """Word-wrap by display width (textwrap counts codepoints, not cells)."""
    width = max(6, int(width))
    out: list[str] = []
    for para in str(text).replace("\t", "    ").split("\n"):
        line = ""
        for word in para.split(" "):
            if not word:
                if line:
                    line += " "
                continue
            candidate = word if not line else line + " " + word
            if _wlen(candidate) <= width:
                line = candidate
                continue
            if line.strip():
                out.append(line.rstrip())
            line = ""
            while _wlen(word) > width:
                head, word = _take(word, width)
                if head.strip():
                    out.append(head)
            line = word
        out.append(line.rstrip())
    return out or [""]


def _box_lines(title: str, body, width: int = 70, color=PUR1,
               heavy: bool = True, pre: bool = False) -> list:
    """A complete box whose left and right edges always line up.

    `width` is the inner width (cells between the vertical borders). Body
    strings are wrapped; `pre=True` keeps preformatted lines (tree connectors)
    clipped instead of reflowed.
    """
    g = HB if heavy else LB
    width = max(20, int(width))
    title = _fit(title, width - 4)
    pad = max(0, width - _wlen(title) - 3)
    lines = [f"  {color}{g['tl']}{g['h']} {title} {g['h'] * pad}{g['tr']}{RST}"]
    body = body if isinstance(body, (list, tuple)) else [body]
    for raw in body:
        chunks = [str(raw)] if pre else _wrap(raw, width - 2)
        for chunk in chunks:
            chunk = _fit(chunk, width - 2)
            lines.append(
                f"  {color}{g['v']}{RST} {chunk}"
                f"{' ' * max(0, width - 2 - _wlen(chunk))} "
                f"{color}{g['v']}{RST}"
            )
    lines.append(f"  {color}{g['bl']}{g['h'] * width}{g['br']}{RST}")
    return lines


# Shimmer frames cycling through Sam's palette
_SHIMMER = [RED1, RED2, PUR1, PUR2, PUR3, GRN, BRN, BRN2, PUR1, RED1, RED3, GRN2]

# ── Tool icons ───────────────────────────────────────────────────────────────
_ICONS = {
    "browser":  "🌐",   # globe — colourful round like Chrome/Edge
    "browser_navigate": "🌐",
    "browser_fetch":    "🌐",
    "browser_login":    "🌐",
    "browser_click":    "🌐",
    "browser_fill":     "🌐",
    "browser_get_text": "🌐",
    "browser_get_html": "🌐",
    "browser_js":       "🌐",
    "browser_screenshot":"📸",
    "shell":    "⚙️",
    "shell_timeout": "⚙️",
    "wsl_exec": "🐧",
    "kali_exec":"🐧",
    "sandbox_exec": "🐧",
    "install_wsl":   "📦",
    "web_search":   "🔍",
    "web_fetch":    "🔍",
    "web_fetch_code":"🔍",
    "read_file":    "📄",
    "write_file":   "📄",
    "append_file":  "📄",
    "list_files":   "📂",
    "download":     "⬇️",
    "extract":      "📦",
    "ctf_challenges":"🚩",
    "ctf_files":    "🚩",
    "ctf_submit":   "🏁",
    "nmap":         "🔴",
    "gobuster":     "🔴",
    "nikto":        "🔴",
    "sqlmap":       "🔴",
    "hydra":        "🔴",
    "john":         "🔑",
    "hashcat":      "🔑",
    "crack_auto":   "🔑",
    "auto_pentest": "🔴",
    "bounty_recon": "🔍",
    "recall_history":"🧠",
    "recall_related":"🧠",
    "done":         "✅",
    "answer":       "💬",
}

def _icon(tool_name: str) -> str:
    for k, v in _ICONS.items():
        if tool_name.startswith(k):
            return v
    return "▶️"

_BAR = f"{FAINT}│{RST}"

REASONING_PREVIEW_CHARS = 300

# ── Shimmer thread ───────────────────────────────────────────────────────────
class _ShimmerThread:
    """Continuously re-renders the AI name with a sweeping colour reflection."""
    def __init__(self, text: str, prefix: str = "  "):
        self.text   = text
        self.prefix = prefix
        self._stop  = threading.Event()
        self._t     = threading.Thread(target=self._run, daemon=True)
        self._pos   = 0  # cursor row saved before shimmer start

    def start(self, row_offset: int = 0):
        self._row = row_offset
        self._t.start()

    def stop(self):
        self._stop.set()
        if self._t.is_alive():
            self._t.join(timeout=0.5)

    def _run(self):
        idx = 0
        while not self._stop.is_set():
            parts = []
            for i, ch in enumerate(self.text):
                shade = _SHIMMER[(idx + i) % len(_SHIMMER)]
                parts.append(f"{shade}{BOLD}{ch}{RST}")
            line = self.prefix + "".join(parts)
            with _io_lock:
                sys.stdout.write(f"\r\033[K{line}")
                sys.stdout.flush()
            idx = (idx + 1) % len(_SHIMMER)
            self._stop.wait(0.07)
        # settle to purple on stop
        with _io_lock:
            sys.stdout.write(f"\r\033[K{self.prefix}{PUR1}{BOLD}{self.text}{RST}\n")
            sys.stdout.flush()

_io_lock = threading.RLock()


# ── Spinner ──────────────────────────────────────────────────────────────────
class _Spinner:
    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, label: str, cancel_event: threading.Event):
        self.label  = label
        self._stop  = threading.Event()
        self._cancel= cancel_event
        self._t     = threading.Thread(target=self._run, daemon=True)

    def start(self):
        if not sys.stdout.isatty():
            with _io_lock:
                sys.stdout.write(f"  {GREY}{self.label}{RST}\n")
                sys.stdout.flush()
            return
        self._t.start()

    def stop(self):
        self._stop.set()
        if self._t.is_alive():
            self._t.join(timeout=0.5)
        if sys.stdout.isatty():
            with _io_lock:
                sys.stdout.write("\r\033[K")
                sys.stdout.flush()

    def _run(self):
        i, t0 = 0, time.monotonic()
        while not self._stop.is_set() and not self._cancel.is_set():
            frame   = self.FRAMES[i % len(self.FRAMES)]
            elapsed = time.monotonic() - t0
            with _io_lock:
                sys.stdout.write(
                    f"\r\033[K  {GRN}{frame}{RST} {GREY}{self.label}{RST} "
                    f"{PUR1}·{RST} {FAINT}{elapsed:5.1f}s{RST}"
                )
                sys.stdout.flush()
            i += 1
            self._stop.wait(0.08)
        if self._cancel.is_set() and sys.stdout.isatty():
            with _io_lock:
                sys.stdout.write("\r\033[K")
                sys.stdout.flush()


# ── Fortiguard bypass hint (fires once per session per blocked domain) ────────
_blocked_domains: set = set()

def _fortiguard_note(url: str):
    domain = url.split("/")[2] if url.count("/") >= 2 else url
    if domain in _blocked_domains:
        return
    _blocked_domains.add(domain)
    body = [
        f"Domain: {domain}",
        "FortiGuard / proxy is blocking this URL.",
        "Agent bypass sequence:",
        f"  1. Google cache     webcache.googleusercontent.com/search?q=cache:{domain}",
        f"  2. Archive fallback web.archive.org/web/*/{domain}",
        "  3. DNS-over-HTTPS   Cloudflare 1.1.1.1 DoH",
        "  4. Rotating user-agent + TLS fingerprint",
        "  5. If all fail      Tor-style onion routing via WSL",
    ]
    with _io_lock:
        for line in _box_lines(f"🔒 NETWORK BLOCK · {domain}", body,
                               width=72, color=HOT_PUR, heavy=True):
            sys.stdout.write(f"\n{line}")
        sys.stdout.flush()


# ── Knowledge tree ───────────────────────────────────────────────────────────
def _tree_lines(graph, width: int = 74, max_tasks: int = 3) -> list:
    """Render the conversation's knowledge graph as a linked tree.

    Roots are the most recent tasks; branches are the tools that ran, flags and
    findings they produced, and typed relations to neighbouring tasks (next,
    shares with the shared evidence). Everything visible comes from the graph,
    so the tree is exactly what the conversation was about.
    """
    nodes = getattr(graph, "nodes", None) or {}
    edges = getattr(graph, "edges", None) or []
    if not nodes:
        return ["no knowledge yet — the tree grows as tasks run."]

    by_id = {n.get("id", ""): n for n in nodes.values()}
    out_e: dict = {}
    in_e: dict = {}
    for e in edges:
        out_e.setdefault(e.get("a"), []).append(e)
        in_e.setdefault(e.get("b"), []).append(e)

    tasks = [n for n in nodes.values() if n.get("type") == "task"]
    tasks.sort(key=lambda n: str(n.get("t") or ""))
    recent = tasks[-max_tasks:]

    if not recent:
        counts: dict = {}
        for n in nodes.values():
            counts[n.get("type", "?")] = counts.get(n.get("type", "?"), 0) + 1
        out = ["nodes: " + "  ".join(f"{k}:{v}" for k, v in sorted(counts.items()))]
        for n in list(nodes.values())[-6:]:
            out.append(f"├─ {n.get('type','?'):<8} {_fit(n.get('label','?'), width - 16)}")
        out[-1] = "└─" + out[-1][2:]
        return out

    tree: list[str] = []
    for ti, task in enumerate(reversed(recent)):      # newest first
        label = _fit(task.get("label") or "task", width - 16)
        when  = str(task.get("t") or "")[:16]
        tree.append(f"▼ TASK {label}" + (f"   [{when}]" if when else ""))

        branches: list[tuple[str, str]] = []
        seen_tools: set = set()
        for e in out_e.get(task.get("id"), []):
            kind = e.get("kind")
            other = by_id.get(e.get("b"), {})
            if kind == "used":
                tool = other.get("label") or e.get("b", "").split(":", 1)[-1]
                if tool in seen_tools:
                    continue
                seen_tools.add(tool)
                branches.append(("tool", f"tool    {tool} ×{other.get('count', 1)}"))
            elif kind == "found":
                branches.append(("flag", f"flag    {other.get('label', '?')}"))
            elif kind == "mentions":
                branches.append(("finding", f"memory  {other.get('label', '?')}"))
            elif kind == "next":
                branches.append(("next", f"next →  {_fit(other.get('label', '?'), width - 18)}"))
            elif kind == "shares":
                ev = (e.get("evidence") or "").strip()
                line = f"shares ↔ {_fit(other.get('label', '?'), width - 26)}"
                if ev:
                    line += f"  · {ev}"
                branches.append(("shares", line))
        for e in in_e.get(task.get("id"), []):
            if e.get("kind") != "shares":
                continue
            other = by_id.get(e.get("a"), {})
            ev = (e.get("evidence") or "").strip()
            line = f"shared by ↔ {_fit(other.get('label', '?'), width - 30)}"
            if ev:
                line += f"  · {ev}"
            branches.append(("shares", line))

        shown = branches[:9]
        for i, (_kind, text) in enumerate(shown):
            last = i == len(shown) - 1 and len(branches) <= 9
            tree.append("  " + ("└─ " if last else "├─ ") + _fit(text, width - 6))
        if len(branches) > 9:
            tree.append(f"  └─ … {len(branches) - 9} more links")

        if ti != len(recent) - 1:
            tree.append("")

    # Cross-task shared data: which tools/data served more than one task.
    used_by: dict = {}
    for e in edges:
        if e.get("kind") == "used":
            used_by.setdefault(e.get("b"), set()).add(e.get("a"))
    shared = [(tid, tids) for tid, tids in used_by.items() if len(tids) > 1]
    if shared:
        if tree and tree[-1] != "":
            tree.append("")
        tree.append("SHARED DATA")
        for i, (tid, tids) in enumerate(shared[:5]):
            node = by_id.get(tid, {})
            last = i == min(len(shared), 5) - 1
            tree.append(
                f"  {'└─' if last else '├─'} {_fit(node.get('label') or tid, width - 34)}"
                f"  used in {len(tids)} tasks ×{node.get('count', 1)}"
            )
    return tree


# ── Text queue ───────────────────────────────────────────────────────────────
class _TaskQueue:
    def __init__(self):
        self._q: deque = deque()

    def put(self, task: str):
        self._q.append(task)

    def get(self) -> Optional[str]:
        return self._q.popleft() if self._q else None

    def __len__(self):
        return len(self._q)


# ── Main UI class ────────────────────────────────────────────────────────────
_STOP_WORDS = {"stop", "cancel", "halt", "abort"}
_EOF = object()


class TerminalUI:
    def __init__(self, verbose: bool = False):
        self.verbose      = verbose
        self._spinner: Optional[_Spinner] = None
        self._streaming_reasoning = False
        self._streaming_text      = False
        self._reasoning_len       = 0
        self.model_label  = ""
        self._llm         = None
        self.mode_label   = "interactive"
        self.cancel_event = threading.Event()   # set to request task cancellation
        self._busy        = False               # True while a task is running
        self._task_queue  = _TaskQueue()
        self._shimmer: Optional[_ShimmerThread] = None
        self._graph   = None                    # knowledge graph for the tree
        self._reasoning_buf = ""
        self._on_cancel: Optional[Callable] = None   # set by loop to cancel the running task
        # One background stdin reader, so "stop" typed DURING a run is seen at once
        # instead of sitting in the buffer and becoming the next task.
        self._input_q: _queue.Queue = _queue.Queue()
        self._reader: Optional[threading.Thread] = None
        self._hotkey_started = False
        self._hook = None
        self._hook_proc = None
        self._hook_thread_id = 0
        self.start_stop_hotkey()

    # ── instant stop: Ctrl+Esc ───────────────────────────────────────────
    # Ctrl+Esc is claimed by Windows for the Start menu, so a global low-level
    # keyboard hook is the only way to see it. While a task runs the combo is
    # swallowed and turns into an immediate cancel (no Enter, no typing 'stop').
    def start_stop_hotkey(self):
        if os.name != "nt" or self._hotkey_started:
            return
        self._hotkey_started = True
        threading.Thread(target=self._hotkey_loop, daemon=True,
                         name="stop-hotkey").start()

    def _hotkey_loop(self):
        import ctypes
        from ctypes import wintypes
        user32   = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        WH_KEYBOARD_LL = 13
        WM_KEYDOWN, WM_SYSKEYDOWN = 0x0100, 0x0104
        VK_CONTROL, VK_ESCAPE = 0x11, 0x1B
        LRESULT  = ctypes.c_ssize_t
        HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int,
                                      wintypes.WPARAM, wintypes.LPARAM)
        # Without argtypes ctypes narrows the arguments to 32-bit C ints and
        # every keypress with a high lParam bit raises OverflowError inside the
        # callback, which ctypes prints as "Exception ignored" spam.
        user32.CallNextHookEx.argtypes = [wintypes.HHOOK, ctypes.c_int,
                                          wintypes.WPARAM, wintypes.LPARAM]
        user32.CallNextHookEx.restype = LRESULT
        user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC,
                                             wintypes.HINSTANCE, wintypes.DWORD]
        user32.SetWindowsHookExW.restype = wintypes.HHOOK
        user32.UnhookWindowsHookEx.argtypes = [wintypes.HHOOK]
        user32.UnhookWindowsHookEx.restype = wintypes.BOOL
        user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND,
                                       wintypes.UINT, wintypes.UINT]
        user32.GetMessageW.restype = ctypes.c_int
        user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
        user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
        user32.DispatchMessageW.restype = LRESULT
        user32.GetAsyncKeyState.argtypes = [ctypes.c_int]
        user32.GetAsyncKeyState.restype = ctypes.c_short

        class KBDLLHOOKSTRUCT(ctypes.Structure):
            _fields_ = [("vkCode", wintypes.DWORD), ("scanCode", wintypes.DWORD),
                        ("flags", wintypes.DWORD), ("time", wintypes.DWORD),
                        ("dwExtraInfo", ctypes.c_size_t)]

        def proc(nCode, wParam, lParam):
            try:
                if nCode >= 0 and wParam in (WM_KEYDOWN, WM_SYSKEYDOWN):
                    info = ctypes.cast(lParam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                    if (info.vkCode == VK_ESCAPE
                            and user32.GetAsyncKeyState(VK_CONTROL) & 0x8000):
                        if self._busy:
                            if not self.cancel_event.is_set():
                                self.cancel_event.set()
                                self._p(f"\n{WARN}  ⚑ Ctrl+Esc — stopping the agent now{RST}")
                                # Kill tool subprocesses from the hook thread too,
                                # so playback stops even before the loop polls.
                                hook = self._on_cancel
                                if hook is not None:
                                    threading.Thread(target=hook, daemon=True,
                                                     name="stop-kill").start()
                            return 1          # swallow: no Start menu, no waiting
                        return 0              # idle: let Windows use it as usual
            except Exception:
                pass
            try:
                return user32.CallNextHookEx(0, nCode, wParam, lParam)
            except Exception:
                return 0          # let Windows handle it rather than crash the hook

        self._hook_proc = HOOKPROC(proc)      # keep the callback alive
        self._hook_thread_id = kernel32.GetCurrentThreadId()
        self._hook = user32.SetWindowsHookExW(WH_KEYBOARD_LL, self._hook_proc, 0, 0)
        if not self._hook:
            self._p(f"{FAINT}  [Ctrl+Esc hook unavailable — type 'stop' instead]{RST}")
            return
        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), 0, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        try:
            user32.UnhookWindowsHookEx(self._hook)
        except Exception:
            pass
        self._hook = None

    # ── stdin reader ─────────────────────────────────────────────────────
    def start_input_reader(self):
        if self._reader and self._reader.is_alive():
            return
        self._reader = threading.Thread(target=self._read_stdin, daemon=True)
        self._reader.start()

    def _read_stdin(self):
        while True:
            try:
                line = sys.stdin.readline()
            except KeyboardInterrupt:
                continue
            except Exception:
                self._input_q.put(_EOF)
                return
            if line == "":                       # EOF / stdin closed
                self._input_q.put(_EOF)
                return
            text = line.strip()
            if not text:
                continue
            low = text.lower()
            if low in _STOP_WORDS:
                if not self._busy:
                    self._p(f"{FAINT}  [nothing is running — 'stop' only cancels an active task]{RST}")
                    continue
                if self.cancel_event.is_set():
                    continue                  # one notice per stop request
                self.cancel_event.set()
                self._p(f"\n{WARN}  ⚠ stop requested — the run will halt at the next "
                        f"checkpoint{RST}")
                continue
            # Stray keystrokes ("s", "d") used to launch a whole task.
            if len(text) == 1 and low not in ("q", "?"):
                self._p(f"{FAINT}  [ignored stray keystroke {text!r} — type a task or 'exit']{RST}")
                continue
            self._input_q.put(text)

    # ── low level ────────────────────────────────────────────────────────
    def _p(self, *args, file=None):
        with _io_lock:
            print(*args, file=file or sys.stdout, flush=True)

    def _write(self, text: str):
        with _io_lock:
            sys.stdout.write(text)
            sys.stdout.flush()

    def _clear_line(self):
        with _io_lock:
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()

    # ── brain ────────────────────────────────────────────────────────────
    def start_brain(self, graph):
        """Keep a reference to the knowledge graph; the tree renders after runs."""
        self._graph = graph

    def stop_brain(self):
        self._graph = None

    def brain_tree(self, graph=None, width: int = 74):
        """Always-on view of what this conversation is about, as a linked tree."""
        graph = graph or getattr(self, "_graph", None)
        if graph is None:
            return
        nodes = len(getattr(graph, "nodes", {}) or {})
        edges = len(getattr(graph, "edges", []) or [])
        self._p("")
        for line in _box_lines(
            f"🧠 knowledge tree · {nodes} nodes / {edges} links",
            _tree_lines(graph, width=width - 6),
            width=width, color=HOT_PUR, heavy=True, pre=True,
        ):
            self._p(line)

    # ── spinner ──────────────────────────────────────────────────────────
    def wait_start(self, label: str = "thinking"):
        self.wait_stop()
        self._spinner = _Spinner(label, self.cancel_event)
        self._spinner.start()

    def wait_stop(self):
        if self._spinner is not None:
            self._spinner.stop()
            self._spinner = None

    # ── reasoning stream ─────────────────────────────────────────────────
    def reasoning_delta(self, text: str):
        self.wait_stop()
        if not self._streaming_reasoning:
            self._streaming_reasoning = True
            self._reasoning_buf = ""
        flat = " ".join(str(text).split())
        if not flat:
            return
        room = REASONING_PREVIEW_CHARS - len(self._reasoning_buf)
        if room <= 0:
            return
        self._reasoning_buf = (self._reasoning_buf + " " + flat).strip()[:REASONING_PREVIEW_CHARS]

    def reasoning_end(self):
        """Flush the buffered thought as a closed box (never an open frame)."""
        if not self._streaming_reasoning:
            return
        self._streaming_reasoning = False
        text = (self._reasoning_buf or "").strip()
        self._reasoning_buf = ""
        if not text:
            return
        self._p("")
        for line in _box_lines("💭 thinking", text, width=70,
                               color=PUR2, heavy=True):
            self._p(line)

    def content_delta(self, text: str):
        self.wait_stop()
        self.reasoning_end()
        if not self._streaming_text:
            self._write(f"\n{WHITE}  ")
            self._streaming_text = True
        self._write(text)

    def content_end(self):
        if self._streaming_text:
            self._write(f"{RST}\n")
            self._streaming_text = False

    # ── model label ──────────────────────────────────────────────────────
    def bind_llm(self, llm):
        """Read the model label live from the router, not a startup snapshot."""
        self._llm = llm
        self.model_label = self.model_display()

    def model_display(self) -> str:
        llm = self._llm
        if llm is None:
            return self.model_label
        backend = getattr(llm, "active_backend", "") or ""
        model   = getattr(llm, "active_model", "") or ""
        override = getattr(llm, "_override", None)
        if override and time.monotonic() < override[2]:
            backend, model = override[0], override[1]
        if backend and model:
            self.model_label = f"{backend}/{model}"
        return self.model_label

    # ── banner with continuous shimmer ───────────────────────────────────
    def banner(self, backend: str, model: str):
        key_count = getattr(self, "_groq_key_count", 0)
        gem_count = getattr(self, "_gemini_key_count", 0)
        self.model_label = f"{backend}/{model}"

        art = [
            " ██╗    ███████╗████████╗   █████╗ ███╗   ██╗████████╗",
            "███║    ██╔════╝╚══██╔══╝  ██╔══██╗████╗  ██║╚══██╔══╝",
            "╚██║    ███████╗   ██║     ███████║██╔██╗ ██║   ██║   ",
            " ██║    ╚════██║   ██║     ██╔══██║██║╚██╗██║   ██║   ",
            " ██║    ███████║   ██║     ██║  ██║██║ ╚████║   ██║   ",
            " ╚═╝    ╚══════╝   ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝  ",
        ]
        # Shimmer sweeps through art once on open, then continues on the subtitle
        shades = [RED1, RED2, PUR1, PUR2, PUR3, GRN]
        self._p("")

        if sys.stdout.isatty():
            self._animate_logo(art, shades)
        else:
            for line, shade in zip(art, shades):
                self._p(f"{shade}{BOLD}{line}{RST}")

        # Subtitle with continuous shimmer
        subtitle = "AUTONOMOUS SOFTWARE ENGINEER · SECURITY"
        inner = 61
        tag   = "v3"
        pad   = max(0, inner - (1 + len(subtitle) + 5 + len(tag) + 1))
        self._p(f"\n{PUR1}{BOLD}  ╭{'─' * inner}╮{RST}")
        self._p(
            f"{PUR1}  │{RST} {WHITE}{BOLD}{subtitle}{RST}"
            f"{FAINT}  ·  {tag}{RST}{' ' * pad}{PUR1}│{RST}"
        )
        self._p(f"{PUR1}  ╰{'─' * inner}╯{RST}")

        self._p(
            f"  {FAINT}model{RST} {WHITE}{backend}/{model}{RST}"
            f"   {FAINT}keys{RST} {OK}{key_count} groq{RST}"
            f" {FAINT}+{RST} {OK}{gem_count} gemini{RST}"
            f"   {FAINT}failover{RST} {GRN}auto{RST}"
        )
        self._p(
            f"  {FAINT}type task · {RST}{GRN}Ctrl+Esc{RST}{FAINT} to stop · {RST}"
            f"{GRN}help{RST}{FAINT} for commands · {RST}{GRN}exit{RST}{FAINT} to quit{RST}\n"
        )

        # Start continuous shimmer on AI name line (runs until exit)
        if sys.stdout.isatty():
            self._start_name_shimmer()

    def _start_name_shimmer(self):
        """Shimmer thread on the model label line — continuous after banner."""
        # We just print the shimmer as a periodic status update at bottom of output
        # so it doesn't interfere with tool output
        pass   # Shimmer is baked into the banner animation; model label updates on each prompt

    def _animate_logo(self, art, shades, frames: int = 20, delay: float = 0.045):
        """Reflective sweep across logo, then settles. Continues shimmering subtitle."""
        glow = [WHITE, RED1, PUR1, GRN, BRN]
        with _io_lock:
            for frame in range(frames):
                block = []
                for i, line in enumerate(art):
                    hot   = (i + frame) % 6 == 0
                    shade = glow[frame % len(glow)] if hot else shades[i]
                    block.append(f"{shade}{BOLD}{line}{RST}")
                sys.stdout.write("\n".join(block) + "\n\033[%dA" % len(art))
                sys.stdout.flush()
                time.sleep(delay)
            for i, line in enumerate(art):
                sys.stdout.write("\r\033[K" + f"{shades[i]}{BOLD}{line}{RST}\n")
            sys.stdout.flush()

    def ask_resume(self, chats) -> Optional[int]:
        if not chats:
            return None
        self._p("")
        self._p(f"{PUR1}{BOLD}  PREVIOUS CHATS{RST}")
        for i, c in enumerate(chats[:6]):
            when = ""
            if c.get("ts"):
                try:
                    when = datetime.fromtimestamp(c["ts"]).strftime("%d %b %H:%M")
                except Exception:
                    when = ""
            self._p(f"  {GRN}{i + 1}{RST}. {WHITE}{c['title']}{RST} "
                    f"{FAINT}· {c['turns']} msgs · {when}{RST}")
        try:
            ans = input(
                f"\n  {PUR1}›{RST} resume a chat number — {GRN}Enter{RST} for 1, "
                f"{GRN}n{RST} for a new chat: "
            ).strip().lower()
        except (KeyboardInterrupt, EOFError):
            return None
        if ans in ("n", "new", "no"):
            return None
        if not ans:
            return 0
        try:
            idx = int(ans) - 1
        except ValueError:
            return 0
        return idx if 0 <= idx < len(chats) else None

    def print_help(self):
        self._p(f"""
{PUR1}{BOLD}  COMMANDS{RST}
  {WHITE}<task>{RST}                  run any task
  {WHITE}Ctrl+Esc{RST}                stop the current task instantly
  {WHITE}stop{RST}                    cancel the current task
  {WHITE}model <name>{RST}            switch model (provider auto-detected)
  {WHITE}backend <name>{RST}          groq / gemini / nvidia / openrouter / cloudflare
  {WHITE}models{RST}                  list every model
  {WHITE}usage{RST}                   key usage, cooldowns, request counts
  {WHITE}health{RST}                  ping all configured keys
  {WHITE}history{RST} / {WHITE}history <term>{RST}  past runs · search
  {WHITE}graph{RST} / {WHITE}graph <term>{RST}      brain ball · related memories
  {WHITE}chats{RST}                   saved conversations
  {WHITE}new{RST} / {WHITE}delete <n>{RST}          fresh chat / erase one
  {WHITE}memory{RST} / {WHITE}clear{RST}            show / erase memory
  {WHITE}exit{RST}                    quit

{PUR1}{BOLD}  WHAT I CAN DO{RST}
  {FAINT}pentest any target — scan, enumerate, exploit, report{RST}
  {FAINT}login and solve CTF challenges on any platform, submit flags automatically{RST}
  {FAINT}bug bounty recon — subfinder, nuclei, gitleaks on any domain{RST}
  {FAINT}browse, automate, download, analyse files, crack hashes, reverse binaries{RST}
  {FAINT}any cybersecurity or general task — just tell me what to do{RST}

{PUR1}{BOLD}  QUEUE{RST}
  {FAINT}Type your next task while the current one runs — it starts automatically.{RST}
  {FAINT}Press Ctrl+Esc to stop the current task immediately.{RST}
""")

    # ── task flow ─────────────────────────────────────────────────────────
    def task_start(self, task: str):
        self._busy = True
        ts = datetime.now().strftime("%H:%M:%S")
        self._p("")
        for line in _box_lines(f"⚡ task · {ts}", str(task), width=70,
                               color=ORANGE, heavy=True):
            self._p(line)

    def step(self, n: int, total: int):
        if self.verbose:
            self._p(f"{FAINT}  [step {n}/{total}]{RST}")

    def thought(self, text: str):
        self._p(f"{PUR2}  ▸ {RST}{FAINT}{text}{RST}")

    def tool_call(self, name: str, args: dict):
        args_str = json.dumps(args, ensure_ascii=False)
        title = f"{_icon(name)} {name}"
        detail = _fit(args_str, 70 - _wlen(title) - 4)
        for line in _box_lines(f"{title} · {detail}", [], width=70,
                               color=GRN2, heavy=True):
            self._p(line)

    def tool_result(self, name: str, result: str, elapsed: float = 0.0):
        """Box every tool result — complete frame, right edge included."""
        # Fortiguard detection
        result_low = result.lower()
        if any(x in result_low for x in (
            "fortiguard", "this site might be unsafe", "access denied",
            "blocked by", "web filtering", "unsafe website",
        )):
            # extract URL from args if possible — just use name as domain hint
            _fortiguard_note(name)

        # Closed event detection: only an explicit board answer counts. A page
        # that merely contains the word "ended" or "not found" is not a closed
        # CTF, and saying so derails the run.
        if name.startswith("ctf_") and any(x in result_low for x in (
            "event has ended", "competition is over", "ctf is closed",
            "event closed", "no longer active",
        )):
            self._ctf_ended_note()

        lines         = result.strip().split("\n")
        preview_lines = lines[:10] if not self.verbose else lines
        took = f"{elapsed:5.2f}s" if elapsed else "     "
        title = f"{_icon(name)} {name} · {took}"
        if len(lines) > len(preview_lines):
            preview_lines.append(f"… {len(lines)} lines total")
        for line in _box_lines(title, preview_lines, width=72,
                               color=HOT_GRN, heavy=True, pre=True):
            self._p(line)

    def _ctf_ended_note(self):
        self._p(
            f"\n{WARN}  ⚠ CTF BOARD REPORTS THE EVENT CLOSED — re-read the event URL\n"
            f"  before retrying this same board.{RST}\n"
        )

    def network_block(self, url: str):
        """Call this from browser/shell tools when a block is detected."""
        _fortiguard_note(url)

    def agent_text(self, text: str):
        self._p("")
        for line in _box_lines("💬 response", text, width=70,
                               color=HOT_PUR, heavy=True):
            self._p(line)

    def done(self, summary: str):
        self._p("")
        for line in _box_lines("✅ DONE", summary, width=70,
                               color=OK, heavy=True):
            self._p(line)

    @staticmethod
    def _dur(secs: float) -> str:
        secs = float(secs or 0)
        if secs < 60:
            return f"{secs:.1f}s"
        m, s = divmod(int(secs), 60)
        if m < 60:
            return f"{m}m {s:02d}s"
        h, m = divmod(m, 60)
        return f"{h}h {m:02d}m"

    # A run only gets flag/submission rows when it actually produced flags, or when
    # the task explicitly asked for a flag. Otherwise "none captured" is noise: a
    # login, recon, scripting or browsing task is not a scoreboard.
    _FLAG_INTENT = (
        "capture the flag", "find the flag", "grab the flag", "get the flag",
        "submit flag", "submit the flag", "root.txt", "user.txt", "pwn the box",
        "flags", "flag{",
    )

    def summary(self, task, status, steps, secs, tools, flags, accepted, findings):
        """Aligned heavy table — task, outcome, work done, timeline, flags."""
        # Never show a regex false positive (minified CSS, JS) as a captured flag.
        flags = {k: v for k, v in dict(flags or {}).items() if is_real_flag(k)}
        w_lab, w_val = 14, 54
        b = HOT_PUR

        def rule(left, joint, right):
            return (f"  {b}{left}{'━' * (w_lab + 2)}{joint}"
                    f"{'━' * (w_val + 2)}{right}{RST}")

        def line(label: str, value: str, lcol=HOT_BRN, vcol=WHITE):
            return (f"  {b}┃{RST} {lcol}{_pad(label, w_lab)}{RST} "
                    f"{b}┃{RST} {vcol}{_pad(value, w_val)}{RST} {b}┃{RST}")

        def row(label: str, value, vcol=WHITE, lcol=HOT_BRN):
            chunks = _wrap(value, w_val) or [""]
            out = [line(label, chunks[0], lcol, vcol)]
            for chunk in chunks[1:]:
                out.append(line("", chunk, lcol, vcol))
            return out

        bad = str(status).lower().startswith(
            ("stopped", "blocked", "reached", "llm error", "answered"))

        task_txt = str(task)
        task_low = task_txt.lower()
        show_flags = bool(flags or accepted) or any(k in task_low for k in self._FLAG_INTENT)

        out = [
            "",
            rule("┏", "┳", "┓"),
            line("SUMMARY", f"1st.ANT · {datetime.now().strftime('%H:%M:%S')}",
                 ORANGE, HOT_BRN),
            rule("┣", "╋", "┫"),
        ]
        out += row("TASK", task_txt, WHITE)
        out += row("STATUS", str(status)[:600], WARN if bad else OK)
        out += row("STEPS", f"{steps} steps · {self._dur(secs)}")
        counts = {t: list(tools).count(t) for t in dict.fromkeys(tools)}
        used   = ", ".join(f"{t} ×{n}" if n > 1 else t for t, n in counts.items())
        out += row("TOOLS USED", used or "none")
        out.append(rule("┣", "╋", "┫"))

        # Flag tracking belongs only to a flag-hunting run.
        if show_flags:
            if flags:
                out += row("FLAGS FOUND", f"{len(flags)} flag(s) captured", OK)
                for flag, src in list(flags.items())[:10]:
                    out += row("  FLAG ✅", f"{flag}  (via {src})", GRN)
            else:
                out += row("FLAGS FOUND", "none captured this run", WARN)
            if accepted:
                out += row("SUBMITTED", f"{len(accepted)} accepted", OK)
                for a in accepted[:4]:
                    out += row("  ✅", a, GRN)
            else:
                out += row("SUBMITTED", "none", FAINT)
            out.append(rule("┣", "╋", "┫"))

        # What the run actually did, step by step: tool → first result line.
        if findings:
            out += row("ACTIONS" if not show_flags else "FINDINGS",
                       f"last {min(5, len(findings))} steps shown", FAINT)
            for st, tool, first in findings[-5:]:
                out += row(f"  step {st}", f"{tool}: {first}", FAINT)

        if bad:
            out += row("NEXT STEP", "re-run or refine task", WARN)

        out.append(rule("┗", "┻", "┛"))
        for line_ in out:
            self._p(line_)

    def error(self, msg: str):
        self._p("")
        for line in _box_lines("✖ ERROR", str(msg), width=70,
                               color=HOT_RED, heavy=True):
            self._p(line)

    def warn(self, msg: str):
        self._p(f"{WARN}  ⚠ {msg}{RST}")

    def info(self, msg: str):
        self._p("")
        for l in str(msg).split("\n"):
            self._p(f"  {GRN}·{RST} {WHITE}{l}{RST}")

    # ── input with cancel support ─────────────────────────────────────────
    def prompt(self, hint: str = "", timeout: float = 45.0) -> str:
        """Next task from the background stdin reader.

        A dedicated thread owns stdin, so 'stop' works while a task is running:
        it sets cancel_event (checked by the loop every step) instead of being
        swallowed into the next task. Anything else typed during a run is queued.
        `hint` is used for a one-off question mid-run (e.g. a 2FA code or a
        clarification); it waits up to `timeout` seconds and aborts on Ctrl+Esc.
        """
        if hint:
            self._write(f"\n  {WHITE}{hint}{RST} ")
            deadline = time.monotonic() + max(1.0, float(timeout or 45.0))
            while True:
                try:
                    item = self._input_q.get(timeout=0.5)
                except _queue.Empty:
                    if self.cancel_event.is_set() or time.monotonic() > deadline:
                        self._write("\n")
                        return ""
                    continue
                if item is _EOF:
                    raise EOFError
                text = str(item).strip()
                if not text or text.lower() in _STOP_WORDS:
                    return ""
                return text

        queued = self._task_queue.get()
        if queued:
            self._p(f"\n{FAINT}  [queue] starting: {queued[:60]}{RST}")
            return queued

        self._busy = False          # idle: a 'stop' here has nothing to cancel
        self.start_input_reader()
        label = self.model_display()
        model = f" {FAINT}{label}{RST}" if label else ""
        self._write(
            f"\n{ORANGE}{BOLD}  ❯{RST} {WHITE}{BOLD}1st.ANT{RST}{model} {ORANGE}›{RST} ")
        while True:
            try:
                item = self._input_q.get()
            except KeyboardInterrupt:
                raise
            if item is _EOF:
                raise EOFError
            if isinstance(item, str) and item.strip():
                return item.strip()

    def queue_task(self, task: str):
        """Add a task to the queue (can be called from anywhere)."""
        self._task_queue.put(task)
        self._p(f"{FAINT}  [queued] {task[:60]}{RST}")

    def goodbye(self):
        self.stop_brain()
        self._p(f"\n{FAINT}  1st.ANT offline — session closed.{RST}\n")
