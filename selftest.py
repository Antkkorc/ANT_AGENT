#!/usr/bin/env python3
"""
Offline selftest — no network, no LLM, no browser.

Run:  python selftest.py

Verifies the guardrails and the small pure helpers that the loop depends on:
  * LoopGuard blocks consecutive repeats and lifetime repeats
  * LoopGuard detects stagnation and hard-stops instead of looping
  * the guard ledger checkpoints and resumes
  * core/flags rejects CSS/JS junk and placeholders, accepts real flags
  * the CTF parser / verdict / strict flag extractor behave
  * tool arg aliasing + coercion still work
"""

import sys
import time

FAILS = []


def check(name, cond, detail=""):
    if cond:
        print(f"  PASS  {name}")
    else:
        print(f"  FAIL  {name}  {detail}")
        FAILS.append(name)


def main():
    print("1) core.guard — dead-result detection")
    from core.guard import is_dead_result, LoopGuard
    for dead in ("", "   ", "ERROR: boom", "BLOCKED — out of scope", "ok",
                 "NOTHING CHANGED — the page is the same", "not found"):
        check(f"dead {dead!r}", is_dead_result(dead))
    for live in ("PAGE CHANGED\n" + "x" * 50, "flag{abc_123_def}", "HTTP 200 OK"):
        check(f"live {live[:12]!r}", not is_dead_result(live))

    print("2) core.guard — consecutive repeat block")
    g = LoopGuard(max_consecutive=2, max_total=10, step_budget=50)
    args = {"url": "http://t/"}
    r1 = g.check("browser_navigate", args)     # 1st: ok
    r2 = g.check("browser_navigate", args)     # 2nd: ok
    r3 = g.check("browser_navigate", args)     # 3rd: blocked
    check("1st allowed", r1 is None)
    check("2nd allowed", r2 is None)
    check("3rd blocked", r3 is not None and "LOOP BLOCKED" in r3, str(r3))

    print("3) core.guard — lifetime repeat block (not consecutive)")
    g = LoopGuard(max_consecutive=5, max_total=2, step_budget=50)
    a = g.check("shell", {"cmd": "nmap x"})
    g.check("shell", {"cmd": "other"})         # different action resets streak
    b = g.check("shell", {"cmd": "nmap x"})    # 2nd total: ok
    c = g.check("shell", {"cmd": "other2"})
    d = g.check("shell", {"cmd": "nmap x"})    # 3rd total: blocked
    check("first ok", a is None)
    check("second ok", b is None)
    check("third blocked", d is not None and "REPEAT BLOCKED" in d, str(d))

    print("4) core.guard — stagnation nudge then hard stop")
    g = LoopGuard(stall_limit=3, step_budget=50)
    nudge, stop = g.observe("browser_click", {"selector": "@1"}, "clicked")
    check("stall1 no stop", not stop)
    nudge, stop = g.observe("browser_click", {"selector": "@2"}, "clicked")
    check("stall2 nudge", nudge is not None and "CHANGE TACTIC" in nudge)
    nudge, stop = g.observe("browser_click", {"selector": "@3"}, "ERROR: nope")
    check("stall3 hard stop", stop and g.stopped)

    print("5) core.guard — checkpoint roundtrip")
    g = LoopGuard(max_consecutive=2, max_total=3, step_budget=10)
    g.tick(); g.check("t", {"a": 1}); g.observe("t", {"a": 1}, "some real output " + "y"*50)
    snap = g.to_dict()
    g2 = LoopGuard(step_budget=10)
    g2.load_dict(snap)
    check("steps restored", g2.steps == 1, str(g2.steps))
    check("counts restored", g2.counts == g.counts)
    check("ledger restored", len(g2.ledger) == len(g.ledger))

    print("6) core.flags — junk rejected, real accepted")
    from core.flags import extract_flags, is_real_flag
    css = '.fa-flag:before{content:"\\f024"};--fa:"x"'
    check("css junk rejected", extract_flags(css) == [])
    check("placeholder rejected", not is_real_flag("flag{placeholder}"))
    check("HTB flag accepted", is_real_flag("HTB{th1s_1s_r34l}"))
    check("extract one", extract_flags("value HTB{r34l_flag_99} end") == ["HTB{r34l_flag_99}"])

    print("7) core.ctf_agent — parse / verdict / strict extract")
    from core.ctf_agent import CTFAgent
    A = CTFAgent.__new__(CTFAgent)     # no tools/browser needed for pure helpers
    p1 = A._parse('{"thought":"x","tool":"shell","args":{"cmd":"id"}}')
    check("plain json parse", isinstance(p1, dict) and p1.get("tool") == "shell")
    p2 = A._parse('```json\n{"tool":"done","args":{"summary":"y"}}\n```')
    check("fenced json parse", isinstance(p2, dict) and p2.get("tool") == "done")
    check("verdict rejected", A._verdict("Wrong Flag!") == "rejected")
    check("verdict accepted", A._verdict('{"owned": true}') == "accepted")
    check("flag rejected (css)", A._extract_flag('.x{content:"\\f024"}') is None)
    check("flag accepted", A._extract_flag("boom flag{r34l_thing_1} boom") == "flag{r34l_thing_1}")

    print("8) tools.registry — alias + arg coercion")
    from tools.registry import prepare_args, TOOL_ALIASES
    check("browser_type alias", TOOL_ALIASES.get("browser_type") == "browser_fill")

    def demo(path: str, count: int = 0):
        return path, count
    prepared, note = prepare_args(demo, "read_file", {"file": "a.txt", "junk": 1})
    check("alias file->path", prepared.get("path") == "a.txt", str(prepared))
    check("unknown dropped", "junk" not in prepared)

    print("9) scope — CTF detection + instance memory")
    from core import scope
    from tools.registry import _HOSTPORT
    check("looks_like_ctf htb", scope.looks_like_ctf("log into hack the box"))
    ok_no, _ = scope.check("154.57.164.82", "log into hack the box")
    check("public instance blocked by default", not ok_no)
    ok_yes, _ = scope.check("154.57.164.82", "log into hack the box", ["154.57.164.82"])
    check("instance allowed once remembered", ok_yes)
    m = _HOSTPORT.search("Instance IP 154.57.164.82:37763 ready")
    check("host:port extracted", bool(m) and m.group(1) == "154.57.164.82",
          str(m.group(0) if m else None))

    print("10) shell — hang guard (sudo / install / daemon)")
    import tempfile
    from tools.shell import ShellTool
    sh = ShellTool(workspace=tempfile.mkdtemp())
    safe, block = sh._guard("sudo apt-get update && sudo apt-get install -y openvpn")
    check("apt install refused", "REFUSED" in block and "install_wsl" in block, block[:60])
    safe, block = sh._guard("openvpn --config /tmp/x.ovpn")
    check("openvpn daemon refused", "REFUSED" in block, block[:60])
    safe, block = sh._guard("ping 10.0.0.1")
    check("unbounded ping refused", "REFUSED" in block, block[:60])
    safe, block = sh._guard("ping -c 4 10.0.0.1")
    check("counted ping allowed", block == "", block[:60])
    safe, block = sh._guard("sudo ls /root")
    check("sudo forced -n", block == "" and safe.startswith("sudo -n"), safe)
    from tools.shell import guard_command
    psafe, _ = guard_command("pip3 install skyfield")
    check("pip rewritten to user-local", "python3 -m pip install --user" in psafe, psafe)
    # The exposed wsl_exec is SandboxTool's, not ShellTool's — it must be guarded too.
    from tools.sandbox import SandboxTool
    sb = SandboxTool(workspace=tempfile.mkdtemp(), wsl_enabled=True)
    sref = sb.wsl_exec("sudo apt-get update && sudo apt-get install -y python3", timeout=3)
    check("sandbox wsl_exec refuses apt", "REFUSED" in sref, sref[:60])

    print("11) browser — SPA loader detection")
    from tools.browser import _LOADER_RE
    check("loader 'Initializing...'", bool(_LOADER_RE.match("Initializing...")))
    check("loader 'Loading…'", bool(_LOADER_RE.match("Loading…")))
    check("real content not loader", not _LOADER_RE.match("Cap Machine · Easy · Linux"))

    print("12) browser — settle methods run (regression: self._LOADER_RE)")
    import asyncio, tempfile
    from tools.browser import BrowserTool

    class _FakePage:
        def __init__(self, texts):
            self.texts, self.i, self.url = list(texts), 0, "https://app.hackthebox.com/home"
        async def inner_text(self, sel):
            t = self.texts[min(self.i, len(self.texts) - 1)]
            self.i += 1
            return t

    bt = BrowserTool(workspace=tempfile.mkdtemp(), headless=True)

    async def _smoke():
        bt._page = _FakePage(["Initializing...", "z" * 200, "z" * 200, "z" * 200])
        ok1 = await bt._wait_for_content()
        bt._page = _FakePage(["Loading...", "y" * 150, "y" * 150])
        await bt._maybe_settle()
        # Wait must bail once the page is stable, not block for the full timeout.
        async def _digest(limit=0):
            return "[digest]"
        bt.page_digest = _digest
        bt._page = _FakePage(["1stAnt  Lvl 37  Machines  Challenges"])
        t0 = time.time()
        out = await bt._wait_for_text("Dashboard", 180)
        waited = time.time() - t0
        return ok1, out, waited

    try:
        settled, wout, waited = asyncio.run(_smoke())
        check("_wait_for_content resolves loader", settled is True)
        check("_maybe_settle runs (no AttributeError)", True)
        check("wait_for_text bails when stable", waited < 6, f"{waited:.1f}s")
        check("wait_for_text reports NOT FOUND", "NOT FOUND" in wout.splitlines()[0])
    except AttributeError as e:
        check("_maybe_settle runs (no AttributeError)", False, str(e))

    print("13) system prompt — formats without KeyError")
    from core.loop import SYSTEM_PROMPT
    try:
        rendered = SYSTEM_PROMPT.format(tool_list="TOOLS_HERE")
        check("SYSTEM_PROMPT.format ok", "TOOLS_HERE" in rendered)
    except Exception as e:
        check("SYSTEM_PROMPT.format ok", False, f"{type(e).__name__}: {e}")

    print("14) redaction — session prose stays, tokens masked")
    from core.redact import redact
    prose = redact("You are already signed in (SESSION: LOGGED IN) - continue")
    check("SESSION: LOGGED IN not redacted", "LOGGED IN" in prose, prose)
    token = redact("session=eyJhbGciOiJIUzI1NiJ9.abcdefghijklmnop0123456789")
    check("long session token redacted", "<redacted>" in token and "eyJ" not in token, token)

    print("15) tools.hermes — bridge wiring")
    from tools.hermes import HermesTool, find_hermes
    ht = HermesTool(workspace=tempfile.mkdtemp())
    check("empty prompt rejected", "ERROR" in ht.ask(""))
    st = ht.status()
    check("status reports install state",
          st.startswith("Hermes installed") or "NOT INSTALLED" in st, st[:80])
    if find_hermes():
        check("launcher found", True)
    else:
        check("missing launcher is a clear error, not a crash", "NOT INSTALLED" in st)

    print()
    if FAILS:
        print(f"FAILED {len(FAILS)}: {FAILS}")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
