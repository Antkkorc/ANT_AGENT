"""
Tool Registry — central async-callable registry for all agent tools.
browser and sandbox are instantiated here (were bare names before — fixed).
"""


from __future__ import annotations
import asyncio
import inspect
import json
import re
import shutil
from typing import Dict, Any, Callable, Optional

from core import scope as scope_guard
from core.workspace import Workspace
from core.skills import Skills
from tools.shell    import ShellTool
from tools.web      import WebTool
from tools.files    import FileTool
from tools.runner   import RunnerTool
from tools.security import SecurityTool
from tools.browser  import BrowserTool
from tools.sandbox  import SandboxTool
from tools.ctfkit   import CTFKit
from tools.mcp      import MCPManager
from tools.mt5      import MT5Tool
from tools.hermes   import HermesTool


# Models often guess a sibling name for an argument ("js" for browser_js,
# "text" for browser_click, "command" for shell). Map them instead of crashing.
_ARG_ALIASES: Dict[str, Dict[str, str]] = {
    "browser_js":        {"js": "script", "code": "script", "javascript": "script",
                          "snippet": "script", "expression": "script"},
    "browser_click":     {"text": "selector", "label": "selector", "element": "selector",
                          "target": "selector", "css": "selector", "link_text": "selector"},
    "browser_fill":      {"text": "value", "input": "value", "content": "value",
                          "field": "selector", "css": "selector", "target": "selector"},
    "browser_navigate":  {"link": "url", "href": "url", "target": "url", "address": "url"},
    "browser_download":  {"link": "url", "href": "url", "text": "selector", "element": "selector",
                          "file": "filename", "name": "filename"},
    "browser_fetch":     {"link": "url", "href": "url", "target": "url", "data": "body"},
    "browser_observe":   {},
    "file_manager":      {"cmd": "action", "q": "query", "limit": "n", "count": "n"},
    "powershell":        {"code": "script", "command": "script", "path": "file",
                          "script_path": "file", "arguments": "args"},
    "python_run":        {"script": "code", "python": "code", "path": "file",
                          "script_path": "file", "packages": "install"},
    "run_script":        {"script": "path", "file": "path", "script_path": "path",
                          "arguments": "args"},
    "compile_mql5":      {"path": "file", "ea": "file", "source": "file"},
    "edit_file":         {"find": "old", "replace": "new", "search": "old",
                          "text": "new", "content": "new", "file": "path"},
    "use_skill":         {"skill": "name", "path": "file", "reference": "file",
                          "skill_name": "name"},
    "list_skills":       {},
    "mt5_connect":       {"terminal": "path", "user": "login", "pass": "password",
                          "account": "login", "host": "server"},
    "mt5_status":        {},
    "mt5_symbols":       {"q": "query", "search": "query"},
    "mt5_rates":         {"pair": "symbol", "tf": "timeframe", "bars": "count",
                          "timeframe_name": "timeframe"},
    "mt5_positions":     {"pair": "symbol"},
    "mt5_history":       {"d": "days", "period": "days"},
    "mt5_order":         {"type": "side", "direction": "side", "lot": "volume",
                          "lots": "volume", "stop_loss": "sl", "take_profit": "tp",
                          "symbol_name": "symbol", "slippage": "deviation"},
    "mt5_close":         {"position": "ticket", "id": "ticket", "all": "all_positions",
                          "close_all": "all_positions", "pair": "symbol"},
    "ssh_exec":          {"hostname": "host", "target": "host", "user": "username",
                          "pass": "password", "cmd": "command", "port": "port"},
    "scp_get":           {"hostname": "host", "target": "host", "user": "username",
                          "pass": "password", "cmd": "remote_path", "file": "remote_path",
                          "dest": "local_path", "out": "local_path"},
    "tshark":            {"file": "pcap", "path": "pcap", "filter": "display_filter",
                          "pcap_file": "pcap", "limit": "count"},
    "john":              {"hash": "hash_file", "file": "hash_file", "hashes": "hash_file",
                          "word_list": "wordlist"},
    "hashcat":           {"hash": "hash_file", "file": "hash_file", "hash_type": "mode",
                          "word_list": "wordlist"},
    "strings_binary":    {"file": "binary", "path": "binary"},
    "binwalk":           {"path": "file", "target": "file"},
    "metasploit_run":    {"exploit": "module"},
    "browser_scroll":    {"dir": "direction", "amount_px": "amount", "pixels": "amount"},
    "browser_wait_for":  {"css": "selector", "wait_seconds": "timeout"},
    "browser_type":      {"text": "value", "input": "value", "field": "selector"},
    "shell":             {"command": "cmd", "script": "cmd", "line": "cmd", "shell": "cmd"},
    "shell_timeout":     {"command": "cmd", "script": "cmd"},
    "sandbox_exec":      {"command": "cmd", "script": "cmd"},
    "wsl_exec":          {"command": "cmd", "script": "cmd"},
    "kali_exec":         {"command": "cmd", "script": "cmd"},
    "install_wsl":       {"package": "packages", "pkg": "packages", "manager": "method"},
    "download":          {"link": "url", "href": "url", "dest": "path", "out": "path"},
    "ctf_files":         {"challenge": "challenge_id", "id": "challenge_id", "challengeId": "challenge_id"},
    "ctf_submit":        {"challenge": "challenge_id", "id": "challenge_id",
                          "challengeId": "challenge_id", "submission": "flag"},
    "web_search":        {"q": "query", "search": "query", "text": "query"},
    "web_fetch":         {"link": "url", "href": "url"},
    "web_fetch_code":    {"link": "url", "href": "url"},
    "read_file":         {"file": "path", "filename": "path", "name": "path"},
    "write_file":        {"file": "path", "filename": "path", "text": "content", "data": "content"},
    "append_file":       {"file": "path", "filename": "path", "text": "content"},
    "list_files":        {"dir": "path", "directory": "path"},
    "extract":           {"file": "archive", "path": "archive", "out": "dest", "destination": "dest"},
    "list_archive":      {"file": "archive", "path": "archive"},
    "browser_login":     {"user": "username", "email": "username", "pass": "password"},
    "htb_login":         {"user": "username", "email": "username", "pass": "password"},
    "htb_challenge_start": {"name": "slug", "challenge": "slug", "id": "slug",
                            "target": "slug", "url": "slug"},
    "htb_challenge_stop":  {"name": "slug", "challenge": "slug", "id": "slug"},
    "nmap":              {"host": "target", "url": "target", "args": "options",
                          "flags": "options"},
    "adb":               {"host": "target", "device": "target", "ip": "target",
                          "addr": "target", "cmd": "command", "subcommand": "command"},
    "gobuster":          {"url": "target", "host": "target", "word_list": "wordlist",
                          "flags": "options"},
    "ffuf":              {"target": "url", "word_list": "wordlist", "flags": "options"},
    "sqlmap":            {"target": "url", "flags": "options"},
    "nikto":             {"flags": "options"},
    "hydra":             {"host": "target", "username": "user", "flags": "options"},
    "crack_auto":        {"hash": "hash_input", "hash_value": "hash_input"},
    "login_brute":       {"target": "url"},
    "write":             {"file": "path"},
    "recall_history":    {"q": "query", "search": "query"},
    "recall_related":    {"q": "query", "search": "query"},
}

_SCOPE_GATED = set(scope_guard.OFFENSIVE_TARGETS)

# IP / host:port seen on a challenge page (e.g. "154.57.164.82:37763").
_HOSTPORT = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})(?::\d{2,5})?\b")

# Tool names the model invents that have an exact registered equivalent. Resolve
# them instead of returning "Unknown tool" and burning a step.
TOOL_ALIASES = {
    "browser_type":   "browser_fill",
    "browser_input":  "browser_fill",
    "browser_read":   "browser_get_text",
    "browser_open":   "browser_navigate",
    "browser_page":   "browser_observe",
    "browser_scroll_to": "browser_scroll",
    "browser_screenshot_page": "browser_screenshot",
    "terminal":       "shell",
    "cmd":            "shell",
    "bash":           "shell",
    "run_python":     "python_run",
    "run_powershell": "powershell",
    "hermes":         "hermes_ask",
    "ask_hermes":     "hermes_ask",
    "delegate_to_hermes": "hermes_ask",
}


class ToolArgError(ValueError):
    """Bad arguments for a registered tool, reported back to the model as text."""


def _coerce(value, annotation):
    """Coerce one arg to the type the tool signature declares."""
    if value is None:
        return "" if annotation in (str, inspect.Parameter.empty, "str") else value
    if annotation in (inspect.Parameter.empty, Any, "Any"):
        return value
    origin = getattr(annotation, "__origin__", None)
    if origin in (list, tuple, set, dict):
        if origin is dict and isinstance(value, str):
            try:
                return json.loads(value)
            except json.JSONDecodeError:
                return value
        if isinstance(value, str) and origin is not dict:
            return [v.strip() for v in value.split(",") if v.strip()]
        return value
    if origin is not None:          # Optional[str], Union[str, int] ...
        args = getattr(annotation, "__args__", ())
        annotation = args[0] if args else annotation
    if annotation is str or annotation == "str":
        if isinstance(value, (dict, list)):
            return json.dumps(value, ensure_ascii=False)
        return value if isinstance(value, str) else str(value)
    if annotation in (int, "int"):
        try:
            return int(value)
        except (TypeError, ValueError):
            digits = re.sub(r"[^\d-].*$", "", str(value).strip())
            if digits not in ("", "-"):
                return int(digits)
            raise ToolArgError(f"expected an integer, got {value!r}")
    if annotation in (float, "float"):
        try:
            return float(value)
        except (TypeError, ValueError):
            raise ToolArgError(f"expected a number, got {value!r}")
    if annotation in (bool, "bool"):
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("1", "true", "yes", "y", "on")
    return value


def prepare_args(fn: Callable, tool_name: str, raw: Dict[str, Any]) -> tuple[Dict[str, Any], str]:
    """Map aliases, drop unknown keys, coerce types, check required args.

    Returns (args, note). `note` is a short line the model should see when some
    of its arguments were corrected.
    """
    raw = dict(raw or {})
    sig = inspect.signature(fn)
    params = sig.parameters
    accepts_any = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())

    alias = _ARG_ALIASES.get(tool_name, {})
    notes: list[str] = []
    for wrong, right in alias.items():
        if wrong in raw and right not in raw:
            raw[right] = raw.pop(wrong)
            notes.append(f"{wrong}->{right}")

    if accepts_any:
        return raw, (f"note: renamed args ({', '.join(notes)})" if notes else "")

    known = {n for n, p in params.items()
             if p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD,
                           inspect.Parameter.KEYWORD_ONLY)}
    cleaned: Dict[str, Any] = {}
    dropped: list[str] = []
    for key, value in raw.items():
        if key not in known:
            dropped.append(str(key))
            continue
        try:
            cleaned[key] = _coerce(value, params[key].annotation)
        except ToolArgError as exc:
            raise ToolArgError(f"{tool_name}: argument '{key}' — {exc}")

    required = [n for n, p in params.items()
                if p.default is inspect.Parameter.empty
                and p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD,
                               inspect.Parameter.KEYWORD_ONLY)]
    missing = [n for n in required if n not in cleaned or cleaned[n] in ("", None)]
    if missing:
        accepted = ", ".join(sorted(known)) or "(none)"
        raise ToolArgError(
            f"{tool_name} is missing required argument(s): {', '.join(missing)}. "
            f"Accepted args: {accepted}."
            + (f" Dropped unknown args: {', '.join(dropped)}." if dropped else "")
        )

    if dropped:
        notes.append(f"ignored unknown args: {', '.join(dropped)}")
    note = f"note: {'; '.join(notes)}" if notes else ""
    return cleaned, note


class ToolRegistry:
    def __init__(
        self,
        workspace: str = "workspace",
        ui = None,
        captcha_api_key: str = "",
        wsl_enabled: bool = False,
        wsl_distro: str = "",
        browser_headless: bool = True,
        ctfd_url: str = "",
        ctfd_api_key: str = "",
        mcp_servers: Optional[dict] = None,
        history = None,
        graph = None,
        scope_enabled: bool = True,
        scope_allowlist = None,
        scope_auto_allow_instances: bool = True,
        mt5_enabled: bool = True,
        mt5_live_trading: bool = False,
        mt5_max_lot: float = 0.10,
        mt5_magic: int = 20261122,
    ):
        self.workspace   = workspace
        self._history    = history
        self._graph      = graph
        self.ui          = ui
        self._wsl_enabled= wsl_enabled
        self._tools: Dict[str, Any]        = {}
        self._descriptions: Dict[str, str] = {}
        self.scope_enabled   = bool(scope_enabled)
        self.scope_allowlist = list(scope_allowlist or [])
        self.scope_auto_allow_instances = bool(scope_auto_allow_instances)
        self._instance_hosts: set[str] = set()   # hosts read from the CTF platform
        self.task_text       = ""           # current operator task, used by the scope gate
        self.store           = Workspace(workspace)

        # Instantiate all tool backends
        self._shell   = ShellTool(workspace=workspace, wsl_enabled=wsl_enabled, wsl_distro=wsl_distro)
        self._web     = WebTool()
        self._files   = FileTool(workspace=workspace)
        self._runner  = RunnerTool(workspace=workspace)
        self._hermes  = HermesTool(workspace=workspace)
        self._skills  = Skills(workspace=workspace)
        self._sec     = SecurityTool(workspace=workspace)
        self._browser = BrowserTool(
            workspace       = workspace,
            captcha_api_key = captcha_api_key,
            headless        = browser_headless,
        )
        self._sandbox = SandboxTool(workspace=workspace, wsl_enabled=wsl_enabled, wsl_distro=wsl_distro)
        self._ctf     = CTFKit(
            workspace = workspace,
            browser   = self._browser,
            ctfd_url  = ctfd_url,
            api_key   = ctfd_api_key,
        )
        self._mt5     = MT5Tool(
            workspace    = workspace,
            enabled      = mt5_enabled,
            live_trading = mt5_live_trading,
            max_lot      = mt5_max_lot,
            default_magic= mt5_magic,
        )
        # Any configured MCP server's tools become first-class agent tools.
        self._mcp = MCPManager(mcp_servers or {}, ui=ui)

        # Scanning tools run on the host when installed, otherwise in WSL/Kali.
        if hasattr(self._sec, "wsl_exec"):
            self._sec.wsl_exec = self._shell.wsl_exec

        self._register_all()
        self._register_mcp()

    def _register_mcp(self, report: bool = True):
        """Expose every MCP server tool as mcp_<server>_<tool>."""
        try:
            specs = self._mcp.tool_specs()
        except Exception as e:
            if self.ui:
                self.ui.warn(f"MCP setup failed: {e}")
            return
        for name, handler, description in specs:
            self._reg(name, handler, description)
        if report and self.ui:
            for server in self._mcp.clients:
                self.ui.info(f"mcp: {server} connected — "
                             f"{len(self._mcp.clients[server].tools)} tools")
            for server, err in self._mcp.errors.items():
                self.ui.warn(f"mcp: {server} failed — {err}")

    def refresh_mcp(self):
        """Pick up servers that finished booting late; report only real changes.

        Called between agent steps, so a slow first-run `uvx`/`npx` download
        simply shows up as connected tools a few steps later instead of a
        false 'failed' at startup."""
        try:
            notices = self._mcp.sync()
            if not notices:
                return
            self._register_mcp(report=False)
            if self.ui:
                for note in notices:
                    try:
                        (self.ui.warn if " failed " in note else self.ui.info)(note)
                    except Exception:
                        pass
        except Exception:
            pass

    def mcp_summary(self) -> str:
        return self._mcp.summary()

    def kill_active(self):
        """Kill any tool subprocess still running (operator stop / Ctrl+Esc)."""
        for obj in (getattr(self, "_shell", None), getattr(self, "_sandbox", None),
                    getattr(self, "_hermes", None)):
            try:
                if obj is not None and hasattr(obj, "kill_active"):
                    obj.kill_active()
            except Exception:
                pass

    async def aclose(self):
        """Release long-lived resources (the browser) so nothing outlives the run."""
        try:
            await self._browser.close()
        except Exception:
            pass
        try:
            await self._ctf.close()
        except Exception:
            pass
        try:
            self._mcp.close()
        except Exception:
            pass

    def _register_all(self):
        b = self._browser
        s = self._sandbox

        # ── Browser ─────────────────────────────────────────────────────
        self._reg("browser_navigate",    b.navigate,
            'Navigate to a URL in the real browser. Returns the page title, visible text, '
            'links and buttons (not raw HTML). '
            'args: {"url": "https://ctf.nahamcon.com/ctf/nahamcon-2026", "wait_for": "domcontentloaded"}. '
            'wait_for defaults to domcontentloaded; networkidle times out on JS-heavy SPAs.')
        self._reg("browser_login",       b.login,
            'Sign in on the login form currently on screen. Fields are auto-detected, so it '
            'works for GitHub OAuth pages too (click the GitHub button first). '
            'args: {"url": "...", "username": "user", "password": "pass"}; '
            'selectors are optional: username_selector / password_selector / submit_selector')
        self._reg("browser_click",       b.click,
            'Click an ACTIONS ref (@12 from the page digest), CSS selector, or visible text '
            '(e.g. "Sign In"). Handles :has-text() selectors. '
            'args: {"selector": "@12"} or {"selector": "PLAY MACHINE"}')
        self._reg("browser_download",    b.download_file,
            'Download a file and store it in workspace/downloads. Use this for JS-only '
            'download buttons (HTB attachments): it waits for the browser download event, '
            'which is the only way a button with no href can be saved. '
            'args: {"selector": "@23"} or {"text": "Download file"} or {"url": "https://.../file.zip"}')
        self._reg("browser_fetch",       b.fetch,
            'HTTP GET/POST made INSIDE the logged-in browser page: keeps the session cookies '
            'and passes Cloudflare bot checks that block curl. Returns {"status","body"}. '
            'args: {"url": "https://api.example.com/path", "method": "GET", "headers": {}}')
        self._reg("browser_fill",        b.fill,
            'Fill input field. args: {"selector": "input[name=q]", "value": "admin", "submit": false}')
        self._reg("browser_get_text",    b.get_page_text,
            'Full main-content text of the page (nav/header/footer stripped). It scrolls '
            'once to load lazy sections and returns the whole page, not one screen. Long '
            'pages are saved to workspace/notes. args: {"selector": "", "scroll": true}')
        self._reg("browser_scroll",      b.scroll,
            'Scroll the page (and inner scroll containers) step by step, all the way to '
            'the end, so lazy sections and infinite lists load. Use it on any long page '
            'before reading text. Returns the position, whether the bottom was reached, '
            'and the bottom-of-page text. args: {"direction": "down", "to_end": true}')
        self._reg("browser_get_html",    b.get_page_html,
            'Get page HTML. args: {"selector": ""}')
        self._reg("browser_screenshot",  b.screenshot,
            'Screenshot the page. args: {"filename": "screen.png", "selector": ""}')
        self._reg("browser_js",          b.execute_js,
            'Execute JS on the current page. A bare snippet may use return '
            '(it is wrapped for you). args: {"script": "return document.title"}')
        self._reg("browser_wait_for",    b.wait_for,
            'Wait for a CSS selector or for text to appear. It does NOT stall: if the '
            'page stops changing and the target is still missing it returns the current '
            'page so you can act. args: {"selector": ".dashboard", "timeout": 15} or '
            '{"expected": "Dashboard", "timeout": 15}')
        self._reg("browser_get_cookies", b.get_cookies,
            'Get session cookies as JSON. args: {}')
        self._reg("browser_set_cookie",  b.set_cookie,
            'Set a cookie. args: {"name": "session", "value": "abc123", "domain": "target.com"}')
        self._reg("browser_attach",      b.attach,
            'Drive the operator\'s OWN Chrome/Edge window instead of a fresh one, reusing their '
            'tabs, cookies and logins. Use it whenever the task says the site is already open, '
            'so the operator can sign in or open tabs by hand. '
            'args: {"port": 9222, "url_contains": "hackthebox"}')
        self._reg("browser_tabs",        b.tabs,
            'List every open tab (* = active). Pass index or url_contains to switch tabs — '
            'this sees tabs the operator opened by hand. '
            'args: {"index": -1, "url_contains": ""}')
        self._reg("browser_observe",     b.observe,
            'Re-read the live page and all tabs right now, without navigating. Use it to check '
            'whether something the operator did (or a previous step) actually took effect. args: {}')
        self._reg("browser_wait_for_user", b.wait_for_user,
            'Wait for the operator to finish a manual step (open a tab, sign in, approve 2FA, '
            'solve a captcha) and report the new page. Give expected text to stop as soon as it '
            'appears, or leave it empty to stop on any page change. '
            'args: {"expected": "Dashboard", "timeout": 180}')
        self._reg("browser_close",       b.close,
            'Close the browser and save session. args: {}')
        self._reg("htb_login",           b.htb_login,
            'HTB login with captcha bypass. args: {"username": "user@email.com", "password": "pass"}')
        self._reg("htb_dashboard",       b.htb_dashboard,
            'Navigate to HTB dashboard. args: {}')
        self._reg("htb_active_machines", b.htb_active_machines,
            'List active HTB machines. args: {}')
        self._reg("htb_submit_flag",     b.htb_submit_flag,
            'Submit flag on HTB. args: {"flag": "HTB{...}", "machine_id": "123"}')
        self._reg("htb_challenge_start", b.htb_challenge_start,
            'Start a Hack The Box CHALLENGE instance (clicks Start Instance / Spawn Container) '
            'and return the remote host:port — this is the real attack target for web/pwn/misc '
            'challenges; the downloaded source only holds a decoy flag. '
            'args: {"slug": "offlinea"} (slug from /challenges/<slug>)')
        self._reg("htb_challenge_stop",  b.htb_challenge_stop,
            'Stop/terminate the running HTB challenge instance after finishing. '
            'args: {"slug": "offlinea"}')

        # ── CTF kit: download, archives, live board, flag submission ─────
        k = self._ctf
        self._reg("download",        k.download,
            'Download a URL into the workspace (reuses the logged-in browser session). '
            'args: {"url": "https://.../chall.zip", "path": "chal_12/chall.zip"}')
        self._reg("extract",         k.extract,
            'Extract a downloaded zip/tar/gz archive. args: {"archive": "chal_12/chall.zip", "dest": "chal_12"}')
        self._reg("list_archive",    k.list_archive,
            'List archive contents without extracting. args: {"archive": "chal_12/chall.zip"}')
        self._reg("archive",         k.archive,
            'Zip files/folders from the workspace. args: {"paths": ["chal_12"], "filename": "solution.zip"}')
        self._reg("ctf_challenges",  k.ctf_challenges,
            'Fetch the LIVE CTFd challenge board (id, category, points, solved, files). '
            'args: {"url": "https://ctf.nahamcon.com"}')
        self._reg("ctf_files",       k.ctf_files,
            'Download every attachment of one challenge. args: {"challenge_id": 12, "url": "https://ctf.nahamcon.com"}')
        self._reg("ctf_submit",      k.ctf_submit,
            'Submit a flag to the CTFd platform. args: {"flag": "flag{...}", "challenge_id": 12, "url": "https://ctf.nahamcon.com"}')
        self._reg("kali_exec",       self._kali,
            'Run Linux/Kali tools via WSL/Kali. Auto-installs missing tools on first failure and retries. '
            'args: {"cmd": "exiftool chall.jpg", "timeout": 300}')

        if self._graph is not None:
            self._reg("recall_related", self._graph.related,
                'Walk the memory knowledge graph: returns related past tasks, the tools they '
                'used, flags found and the evidence linking them. args: {"query": "lottery", "limit": 8}')

        # ── Long-term history (past runs, tools, results, timings) ───────
        if self._history is not None:
            h = self._history
            self._reg("recall_history", h.search,
                'Search everything this agent has done before: earlier tasks, the tools it used, '
                'their results and how long they took. Use it before re-deriving anything. '
                'args: {"query": "nahamcon lottery", "limit": 8}')
            self._reg("history_timeline", h.timeline,
                'Chronological list of past runs. args: {"n": 10}')

        # ── Sandbox ──────────────────────────────────────────────────────
        self._reg("sandbox_exec",    s.exec,
            'Run a command in the sandbox. args: {"cmd": "python3 exploit.py", "timeout": 60}')
        self._reg("wsl_exec",        s.wsl_exec,
            'Run command inside WSL. args: {"cmd": "nmap -sV 10.10.10.5", "timeout": 300}')
        self._reg("bounty_recon",    s.bounty_recon,
            'Full bounty recon chain: subfinder→httpx→waybackurls→nuclei→gitleaks. '
            'args: {"domain": "target.com", "output_prefix": "apple", "severity": "critical,high,medium"}')

        # ── Shell ────────────────────────────────────────────────────────
        self._reg("install_wsl", s.install_wsl,
            'Install apt or pip packages inside WSL. Use when a command is not found. '
            'packages: space-separated string e.g. "nmap gobuster nikto" '
            'method: "apt" (default) or "pip". '
            'args: {"packages": "nmap gobuster", "method": "apt"}')
        self._reg("shell",         self._shell.run,
            'Run any shell command. On Windows POSIX pipelines (grep/head/sed/awk/find) are '
            'routed through Git Bash automatically, and PowerShell is non-interactive. '
            'args: {"cmd": "nmap -sV 10.10.10.5"}')
        self._reg("shell_timeout", self._shell.run_with_timeout,
            'Shell command with custom timeout. args: {"cmd": "...", "timeout": 300}')

        # ── Web ──────────────────────────────────────────────────────────
        self._reg("web_search",    self._web.search,
            'DuckDuckGo search (no API key). args: {"query": "CVE-2024 apache exploit"}')
        self._reg("web_fetch",     self._web.fetch,
            'Fetch URL as text. args: {"url": "https://..."}')
        self._reg("web_fetch_code",self._web.fetch_code,
            'Fetch raw URL content (PoC code, scripts). args: {"url": "https://..."}')

        # ── Files ────────────────────────────────────────────────────────
        self._reg("write_file",  self._files.write,
            'Write to workspace file. args: {"path": "scan.txt", "content": "..."}')
        self._reg("read_file",   self._files.read,
            'Read workspace file. args: {"path": "scan.txt"}')
        self._reg("list_files",  self._files.list_dir,
            'List workspace files. args: {"path": "."}')
        self._reg("append_file", self._files.append,
            'Append to workspace file. args: {"path": "notes.txt", "content": "..."}')
        self._reg("edit_file",   self._files.edit,
            'Replace exact text in a workspace file (the safe way to fix code). "old" must '
            'match byte-for-byte, including indentation. Read the file first. '
            'args: {"path": "scripts/x.py", "old": "line to replace", "new": "fixed line", "count": 1}')
        self._reg("file_manager", self.store.file_manager,
            'The workspace vault. Everything downloaded is kept in workspace/downloads, '
            'challenges/ have one folder each, plus loot/ scripts/ notes/ screenshots/ reports/. '
            'action: summary | latest | find (query) | organize. '
            'args: {"action": "latest", "query": "zip", "n": 10}')

        # ── Code runner (write → run → fix → verify, no Docker) ──────────
        r = self._runner
        self._reg("powershell", r.powershell,
            'Run PowerShell script TEXT or a saved .ps1 file, non-interactively '
            '(-NoProfile -NonInteractive -ExecutionPolicy Bypass). Script text is sent as '
            '-EncodedCommand, so quotes need no escaping. '
            'args: {"script": "Get-ChildItem | Select-Object Name"} or '
            '{"file": "scripts/build.ps1", "args": "-Verbose"}')
        self._reg("python_run", r.python_run,
            'Run Python code TEXT or a .py file with the agent interpreter. Missing modules '
            'are pip-installed once and the program is retried automatically. '
            'args: {"code": "print(1+1)"} or {"file": "scripts/bot.py"} or '
            '{"file": "scripts/bot.py", "install": "requests pandas"}')
        self._reg("run_script", r.run_script,
            'Run a saved script from the workspace: .ps1, .py, .sh, .js, .bat/.cmd. '
            'args: {"path": "scripts/exploit.py", "args": "--host 10.10.10.5"}')
        self._reg("compile_mql5", r.compile_mql5,
            'Compile a MetaTrader 5 Expert Advisor (.mq5) with MetaEditor64 and return the '
            'compiler log. Use after writing an EA; fix errors with edit_file, then recompile. '
            'args: {"file": "scripts/MyEA.mq5"}')
        k = self._skills
        self._reg("list_skills", k.list_skills,
            'List installed skills (mql5-expert, pine-script, powershell, code-authoring, '
            'web-research...). Call this BEFORE writing platform-specific code. args: {}')
        self._reg("use_skill", k.use_skill,
            'Load a skill: its SKILL.md instructions, or a bundled reference/script file. '
            'Copy the bundled template instead of inventing an API. '
            'args: {"name": "mql5-expert"} or {"name": "mql5-expert", '
            '"file": "scripts/grid_trend_ea.mq5"}')

        # ── MetaTrader 5 (native Python bridge, no Docker) ───────────────
        m = self._mt5
        self._reg("mt5_connect", m.connect,
            'Connect to a running MetaTrader 5 terminal (or start it with a path) and log '
            'in. With no args it connects to the already-running terminal. '
            'args: {} or {"path": "C:\\Program Files\\MetaTrader 5\\terminal64.exe", '
            '"login": 12345678, "password": "...", "server": "Broker-Demo"}')
        self._reg("mt5_status", m.status,
            'Account, terminal and trading status: balance, equity, mode (demo/real), '
            'trade_allowed, symbol permissions. Call this before trading. args: {}')
        self._reg("mt5_symbols", m.symbols,
            'Search the broker symbol list (EURUSD, XAUUSD, suffix variants). '
            'args: {"query": "EURUSD", "limit": 30}')
        self._reg("mt5_rates", m.rates,
            'Recent OHLC bars for a symbol through the MT5 terminal. '
            'args: {"symbol": "EURUSD", "timeframe": "M1", "count": 60}. '
            'Timeframes: M1 M5 M15 M30 H1 H4 D1 W1 MN1.')
        self._reg("mt5_positions", m.positions,
            'List open positions with ticket, side, volume, SL/TP and floating P/L. '
            'args: {"symbol": "EURUSD"} or {}')
        self._reg("mt5_history", m.history,
            'Deals/executions from the last N days. args: {"days": 7}')
        self._reg("mt5_order", m.order,
            'Place a MARKET order through the MT5 terminal. Real side effect: demo '
            'accounts are allowed, REAL accounts are blocked unless mt5_live_trading is '
            'true, and volume is capped by mt5_max_lot. Check mt5_status and mt5_rates first. '
            'args: {"symbol": "EURUSD", "side": "buy", "volume": 0.01, '
            '"sl": 1.0800, "tp": 1.0900, "comment": "trend"}')
        self._reg("mt5_close", m.close,
            'Close a position by ticket, or every position on a symbol with '
            'all_positions=true. args: {"ticket": 123456789} or '
            '{"symbol": "EURUSD", "all_positions": true}')

        # ── Security ─────────────────────────────────────────────────────
        sec = self._sec
        self._reg("nmap",           sec.nmap,
            'Run nmap (port/service scan). args: {"target": "10.10.10.5", '
            '"options": "-sV -sC"} — "options" holds nmap\'s own CLI switches.')
        self._reg("gobuster",       sec.gobuster,
            'Run gobuster. args: {"target": "http://10.10.10.5", "wordlist": "/usr/share/wordlists/dirb/common.txt", "mode": "dir"}')
        self._reg("nikto",          sec.nikto,
            'Run nikto web-vulnerability scanner. args: {"target": "http://10.10.10.5"}')
        self._reg("nuclei",         sec.nuclei,
            'Run nuclei template vuln scanner — best first pick for "find '
            'vulnerabilities" on a web target. args: {"target": "https://site.tld"}')
        self._reg("whatweb",        sec.whatweb,
            'Fingerprint a website (CMS, server, versions). args: {"target": "https://site.tld"}')
        self._reg("ffuf",           sec.ffuf,
            'Run ffuf. args: {"url": "http://target/FUZZ", "wordlist": "/usr/share/wordlists/dirb/common.txt", "options": "-mc 200,301"}')
        self._reg("curl",           sec.curl,
            'curl request. args: {"url": "http://target", "method": "GET", "headers": {}, "data": ""}')
        self._reg("whois",          sec.whois,
            'WHOIS lookup. args: {"target": "domain.com"}')
        self._reg("dig",            sec.dig,
            'DNS lookup. args: {"target": "domain.com", "type": "ANY"}')
        self._reg("netcat",         sec.netcat,
            'Send via netcat. args: {"host": "10.10.10.5", "port": 9001, "data": "ls\\n", "timeout": 10}')
        self._reg("adb",            sec.adb,
            'Android ADB control (wireless debugging must be ON). args: {"target": "192.168.1.50:5555", '
            '"command": "shell dumpsys window | grep mCurrentFocus"} — also "devices", '
            '"exec-out screencap -p > screen.png", "pull /sdcard/f ."')
        self._reg("john",           sec.john,
            'John the Ripper. args: {"hash_file": "hashes.txt", "wordlist": "/usr/share/wordlists/rockyou.txt", "format": "sha256"}')
        self._reg("hashcat",        sec.hashcat,
            'Hashcat. args: {"hash_file": "hashes.txt", "mode": "0", "wordlist": "/usr/share/wordlists/rockyou.txt"}')
        self._reg("hydra",          sec.hydra,
            'Hydra brute force. args: {"target": "10.10.10.5", "service": "ssh", "user": "admin", "wordlist": "/usr/share/wordlists/rockyou.txt"}')
        self._reg("sqlmap",         sec.sqlmap,
            'sqlmap. args: {"url": "http://target/page?id=1", "options": "--dbs --batch"}')
        self._reg("metasploit_run", sec.metasploit,
            'Metasploit module. args: {"module": "exploit/multi/handler", "options": {"LHOST":"10.10.14.5","LPORT":"4444"}, "payload": "linux/x64/shell_reverse_tcp"}')
        self._reg("ghidra_analyze", sec.ghidra,
            'Ghidra headless analysis. args: {"binary": "/path/to/binary", "output_dir": "ghidra_out"}')
        self._reg("strings_binary", sec.strings,
            'strings on binary. args: {"binary": "/path/to/binary", "min_len": 8}')
        self._reg("binwalk",        sec.binwalk,
            'binwalk. args: {"file": "/path/to/file", "extract": true}')
        self._reg("find_suid",      sec.find_suid,
            'Find SUID binaries. args: {}')
        self._reg("linpeas_check",  sec.linpeas_note,
            'LinPEAS note + command. args: {"target_shell": "bash"}')
        self._reg("auto_pentest",   sec.auto_pentest,
            'Full autonomous pentest chain: nmap→enum→web→vuln. '
            'args: {"target": "10.10.10.5", "output_prefix": "htb_target"}')
        self._reg("crack_auto",     sec.crack_auto,
            'Auto-detect hash type and crack (john+hashcat). '
            'args: {"hash_input": "5f4dcc3b5aa765d61d8327deb882cf99", '
            '"wordlist": "/usr/share/wordlists/rockyou.txt"}')
        self._reg("login_brute",    sec.login_brute,
            'HTTP form brute-force (hydra primary, ffuf fallback). '
            'args: {"url": "http://target/login", "username": "admin", '
            '"password_file": "/usr/share/wordlists/rockyou.txt", '
            '"username_field": "username", "password_field": "password", '
            '"failure_string": "Invalid credentials"}')
        self._reg("read_host_file", sec.read_host_file,
            'Read any file on host (no workspace restriction). '
            'args: {"path": "/etc/shadow", "max_bytes": 50000}')
        self._reg("sudo_exec",      sec.sudo_exec,
            'Run command as root via sudo. '
            'args: {"cmd": "cat /root/root.txt", "timeout": 60}')
        self._reg("ssh_exec",       sec.ssh_exec,
            'SSH into a machine and run one command, non-interactively. Use this instead of '
            'wsl_exec ssh (which hangs on the password prompt). Needs the operator-given '
            'credentials. args: {"host": "10.129.2.255", "username": "htb-student", '
            '"password": "...", "command": "id; cat user.txt", "port": 22}')
        self._reg("scp_get",        sec.scp_get,
            'Copy a remote file to the local vault over SSH. args: {"host": "10.129.2.255", '
            '"username": "user", "password": "...", "remote_path": "/home/user/loot.txt", '
            '"local_path": "loot/loot.txt"}')
        self._reg("tshark",         sec.tshark,
            'Analyze a pcap: protocol fields, display filter, optional count. '
            'args: {"pcap": "loot/capture.pcap", "display_filter": "http.request", '
            '"fields": "http.host,http.request.uri", "count": 50}')

        # ── Hermes Agent (second local agent, Nous Research) ────────────
        h = self._hermes
        self._reg("hermes_ask", h.ask,
            'Delegate a task to the local Hermes Agent (a separate open-source agent with '
            'its own memory, skills, web/terminal tools) and get its final answer back. '
            'Use it for research, second opinions, or long background jobs while you keep '
            'the browser. args: {"prompt": "Explain and solve ...", "timeout": 600}. '
            'Optional: model, provider, yolo.')
        self._reg("hermes_status", h.status,
            'Check whether the Hermes Agent is installed, its version and its configured '
            'model/provider. args: {}')

    def _kali(self, cmd: str, timeout: int = 300) -> str:
        """Prefer WSL (real Linux tools), fall back to the host shell."""
        if self._wsl_enabled or shutil.which("wsl"):
            try:
                out = self._shell.wsl_exec(cmd, timeout)
                if out and "ERROR" not in out[:40]:
                    return out
            except Exception:
                pass
        return self._shell.run_with_timeout(cmd, timeout)

    def _reg(self, name: str, fn: Callable, description: str):
        self._tools[name]        = fn
        self._descriptions[name] = description

    def describe_all(self) -> str:
        return "\n".join(f"  {name}: {desc}" for name, desc in self._descriptions.items())

    def _remember_instances(self, text: str):
        """While a CTF task is active, remember IPs seen on the platform so the
        scope gate lets the agent reach the challenge it was told to solve.
        This only applies to CTF tasks; normal work is unaffected."""
        if not self.scope_enabled or not self.scope_auto_allow_instances:
            return
        if not scope_guard.looks_like_ctf(self.task_text):
            return
        for m in _HOSTPORT.finditer(str(text or "")):
            self._instance_hosts.add(m.group(1))

    async def call(self, tool_name: str, args: Dict[str, Any], task: str = "") -> str:
        tool_name = TOOL_ALIASES.get(tool_name, tool_name)
        if tool_name not in self._tools:
            return (
                f"ERROR: Unknown tool '{tool_name}'. "
                f"Available: {', '.join(self._tools.keys())}"
            )
        if task:
            self.task_text = task
        fn = self._tools[tool_name]

        # The scope gate runs before any active tool touches a target.
        if self.scope_enabled and tool_name in _SCOPE_GATED:
            allow = list(self.scope_allowlist) + sorted(self._instance_hosts)
            allowed, reason = scope_guard.check_tool(
                tool_name, args or {}, self.task_text, allow)
            if not allowed:
                return f"BLOCKED — out of scope: {reason}"

        try:
            prepared, note = prepare_args(fn, tool_name, args if isinstance(args, dict) else {})
        except ToolArgError as exc:
            return f"ERROR: {exc}"

        try:
            if asyncio.iscoroutinefunction(fn):
                result = await fn(**prepared)
            else:
                loop = asyncio.get_event_loop()
                result = await loop.run_in_executor(None, lambda: fn(**prepared))
        except TypeError as exc:
            # Last-resort guard: never let an arg-name mismatch kill a step.
            return f"ERROR: {tool_name} rejected its arguments ({exc}). Check the tool description."

        # Learn challenge-instance addresses from what the platform showed us.
        if isinstance(result, str) and (tool_name.startswith("browser_")
                                        or tool_name.startswith("ctf_")):
            self._remember_instances(result)

        if note:
            return f"{note}\n{result}"
        return result
