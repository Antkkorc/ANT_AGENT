"""
Shell tool — executes system commands; returns stdout+stderr.
WSL support: wsl_exec() routes to the Windows Subsystem for Linux distro
configured in config (empty string = default distro).
Runs in workspace directory by default.

Windows note: `shell` runs through cmd.exe, which has no grep/head/sed/awk and
where PowerShell's `curl` is an alias for Invoke-WebRequest (it can stop and
ask for parameters forever). Commands that use POSIX tools are therefore routed
through Git Bash when it is installed, stdin is always closed, and a timeout
kills the whole process tree instead of leaving orphans holding the pipes.
"""


from __future__ import annotations
import subprocess
import asyncio
import base64
import os
import re
import shlex
import shutil
import threading
from pathlib import Path

DEFAULT_TIMEOUT = 120  # seconds

# Commands that only exist in a POSIX shell (git bash on Windows).
# These are allowed through base64 encoding when running under cmd.exe.
_POSIX_TOOLS = re.compile(
    r"(?<![\w.\-/])(grep|egrep|fgrep|zgrep|head|tail|sed|awk|gawk|cut|tr|sort|uniq|"
    r"wc|cat|ls|find|xargs|tee|basename|dirname|chmod|chown|touch|mktemp|which|"
    r"sha256sum|sha1sum|md5sum|strings|xxd|base64|unzip|zip|nc|ncat|python3|bash)(?![\w.\-])"
)

# Dangerous commands that are NOT allowed through shell=True on Windows
_DANGEROUS_COMMANDS = re.compile(
    r"(?i)(rm -rf /|dd if=|mkfs|fdisk|parted|format)"
)

# Safe command prefixes that don't need base64 encoding
_SAFE_PREFIXES = ("echo", "type", "ver", "set", "path", "dir", "cls")

# ── hang guards ─────────────────────────────────────────────────────────────
# These three patterns catch the exact ways a command stalls forever with
# stdin closed: a sudo password prompt, an apt/debconf prompt, or a foreground
# daemon (openvpn, tail -f, watch, ping with no count, `nc -l`, `ssh -N`).
# Each wasted a full timeout (an 800s+ stall was observed) before this guard.
_SUDO = re.compile(r"(?i)(?<![\w-])sudo(?!\s+-n\b)")
_SYS_INSTALL = re.compile(
    r"(?i)(?<![\w-])(apt-get|apt|dpkg|yum|dnf|apk|pacman|zypper)\b")
_DAEMON = re.compile(
    r"(?i)(?:^|[;&|]\s*|\bthen\s+)(?:openvpn|tail\s+-f|watch\b|top\b|htop\b|"
    r"ssh\s+-N\b|nc\s+-l|ncat\s+-l|socat\b.*\bLISTEN\b|ping\b(?!.*\s-c\b))")


def guard_command(cmd: str) -> tuple[str, str]:
    """Return (safe_cmd, block_message). A non-empty block_message means the
    command must NOT run — it would hang (foreground daemon) or is a raw package
    install better served by the `install_wsl` tool. Otherwise sudo is forced
    non-interactive so a password prompt fails fast instead of stalling.

    Shared by ShellTool AND SandboxTool so every entry point that can run a
    shell command enforces the same hang protection."""
    c = cmd or ""
    if _DAEMON.search(c):
        return c, (
            "REFUSED: this launches a foreground process that runs forever and "
            "would hang until the timeout. Do NOT run it here.\n"
            "• HTB VPN: don't start openvpn from the agent — use the machine page's "
            "Pwnbox / 'Play Machine' (already on the target network), or if a client "
            "already exists, background it: `nohup <cmd> >/tmp/svc.log 2>&1 &` then "
            "read /tmp/svc.log.\n"
            "• Same for tail -f / watch / top / ping (use `ping -c 4`) / `nc -l`.")
    if _SYS_INSTALL.search(c) and re.search(r"(?i)\b(install|upgrade|-\S*S|full-upgrade)\b", c):
        return c, (
            "REFUSED: don't run apt/dpkg installs through shell/wsl_exec — with a "
            "password-protected sudo it blocks on the password prompt (an 800s+ stall), "
            "and without sudo it fails on the apt lock.\n"
            "Free, no-sudo paths to try instead:\n"
            "• Python package: `python3 -m ensurepip --user` then `python3 -m "
            "pip install --user <pkg>` (installs into ~/.local, no root needed).\n"
            "• Or use the standard library only and write a .py file, then `python3 "
            "file.py`.\n"
            "• Kali tool (nmap, etc.): call the `install_wsl` tool — it runs "
            "non-interactively and tells you if sudo needs a password.\n"
            "• Last resort: ask the operator to run `wsl -u root apt-get install -y "
            "<pkg>` once.")
    if re.search(r"(?i)(?<![\w-])pip3?\s+install\b", c) and "sudo -n" not in c:
        # pip installs into system site-packages can also block on permission
        # prompts; steer to the user-local form that never needs root.
        c = re.sub(r"(?i)(?<![\w-])pip3?\s+install\b",
                   "python3 -m pip install --user --break-system-packages", c, count=1)
        return c, ""
    if _SUDO.search(c):
        # Never let sudo ask for a password with stdin closed: -n fails fast.
        c = _SUDO.sub("sudo -n", c, count=1)
    return c, ""


def _find_bash() -> str:
    """First git-bash / bash on this machine, or '' when there is none."""
    for cand in (
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\sh.exe",
    ):
        if os.path.isfile(cand):
            return cand
    found = shutil.which("bash")
    if found and "System32" not in found:
        return found
    return ""

class ShellTool:
    def __init__(self, workspace: str = "workspace", wsl_enabled: bool = False, wsl_distro: str = ""):
        self.workspace   = Path(workspace).resolve()
        self.workspace.mkdir(exist_ok=True)
        self.wsl_enabled = wsl_enabled
        self.wsl_distro  = wsl_distro  # empty = default WSL distro
        # Native Linux (Docker, bare Linux): there is no host WSL — this
        # interpreter *is* the Linux environment, so wsl_exec runs locally.
        self.native      = os.name != "nt"
        self.bash        = _find_bash() if os.name == "nt" else shutil.which("bash") or ""
        # Live child processes, so an operator stop can kill them immediately
        # instead of waiting out the tool timeout.
        self._active: set = set()
        self._active_lock = threading.Lock()

    # ── command preparation ──────────────────────────────────────────────

    def _guard(self, cmd: str) -> tuple[str, str]:
        """Delegate to the module-level guard_command (shared with SandboxTool)."""
        return guard_command(cmd)

    def _prepare(self, cmd: str) -> str:
        """Return the command line actually handed to the OS shell."""
        if os.name != "nt":
            return cmd
        low = cmd.strip().lower()
        # PowerShell: never let it prompt, and bypass the curl → Invoke-WebRequest alias
        if "powershell" in low or low.startswith("pwsh"):
            if "-noninteractive" not in low:
                cmd = re.sub(r"(?i)\bpowershell(\.exe)?\b", r"powershell -NoProfile -NonInteractive", cmd, count=1)
            cmd = re.sub(r"(?i)(?<![\w.\-/])curl(\.exe)?\s", "curl.exe ", cmd)
            return cmd
        # Dangerous commands: block them entirely on Windows
        if _DANGEROUS_COMMANDS.search(cmd):
            return f"ERROR: Dangerous command detected and blocked"
        # POSIX pipelines/tools: cmd.exe would answer "'grep' is not recognized"
        if self.bash and _POSIX_TOOLS.search(cmd) and not low.startswith(("wsl", "powershell", "pwsh")):
            # cmd.exe mangles nested single/double quotes, so send the command
            # base64-encoded and let bash decode + run it verbatim.
            encoded = base64.b64encode(cmd.encode("utf-8")).decode("ascii")
            return f'"{self.bash}" -lc "echo {encoded} | base64 -d | bash"'
        # For safe commands without POSIX tools, just return as-is
        if low.startswith(_SAFE_PREFIXES):
            return cmd
        # Unknown command — default to base64 encoding for safety
        encoded = base64.b64encode(cmd.encode("utf-8")).decode("ascii")
        return f'"{self.bash}" -lc "echo {encoded} | base64 -d | bash"'
        return cmd

    @staticmethod
    def _kill_tree(proc) -> None:
        try:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True, stdin=subprocess.DEVNULL, timeout=15,
                )
            else:
                proc.kill()
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def _run_raw(self, cmd: str, timeout: int, cwd: str = None) -> str:
        work_dir = cwd or str(self.workspace)
        safe, block = self._guard(cmd)
        if block:
            return block
        prepared = self._prepare(safe)
        kwargs = dict(
            shell=True,
            stdin=subprocess.DEVNULL,       # nothing can stop and wait for input
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=work_dir,
            env={**os.environ, "TERM": "dumb", "PAGER": "cat", "GIT_PAGER": "cat",
                 "PYTHONIOENCODING": "utf-8"},
        )
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        try:
            proc = subprocess.Popen(prepared, **kwargs)
        except Exception as e:
            return f"ERROR running command: {e}"
        # Drain stdout/stderr on helper threads and wait on the process itself.
        # communicate() cannot be interrupted reliably on Windows: if a grandchild
        # survives taskkill and keeps a pipe open it blocks until the tool timeout,
        # which is exactly what made an operator stop look frozen.
        out_buf: list[str] = []
        err_buf: list[str] = []

        def _drain(stream, buf):
            try:
                while True:
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    buf.append(chunk)
            except Exception:
                pass

        readers = [
            threading.Thread(target=_drain, args=(proc.stdout, out_buf), daemon=True),
            threading.Thread(target=_drain, args=(proc.stderr, err_buf), daemon=True),
        ]
        for th in readers:
            th.start()
        with self._active_lock:
            self._active.add(proc)
        timed_out = False
        try:
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                self._kill_tree(proc)
        finally:
            with self._active_lock:
                self._active.discard(proc)
        for th in readers:
            th.join(1.0)
        out = "".join(out_buf).strip()
        err = "".join(err_buf).strip()
        if timed_out:
            note = f"ERROR: Command timed out after {timeout}s (process tree killed)."
            if out:
                note += f"\n[partial output]\n{out[:2000]}"
            note += ("\nIf this is a long job, run it with output redirected to a log "
                     "and poll the log; if it was waiting on input, give it a timeout.")
            return note
        combined = out
        if err:
            combined += ("\n" if combined else "") + f"[stderr]\n{err}"
        if proc.returncode != 0:
            combined += f"\n[exit code: {proc.returncode}]"
        return combined or "(no output)"

    def run(self, cmd: str, timeout: int = DEFAULT_TIMEOUT, cwd: str = None) -> str:
        return self._run_raw(cmd, int(timeout or DEFAULT_TIMEOUT), cwd)

    def run_with_timeout(self, cmd: str, timeout: int = 300, cwd: str = None) -> str:
        return self._run_raw(cmd, int(timeout), cwd)

    def wsl_exec(self, cmd: str, timeout: int = 300) -> str:
        """
        Execute a command inside WSL.
        Requires WSL installed on the Windows host.
        wsl_distro: specific distro name e.g. "Ubuntu-22.04" or "" for default.

        In a Linux container there is no host WSL; the container is already the
        Linux/Kali environment, so the command runs locally instead.
        """
        if self.native:
            return self._run_raw(cmd, int(timeout))
        if not self.wsl_enabled:
            return "ERROR: WSL not enabled in config (set wsl_enabled: true)"
        safe, block = self._guard(cmd)
        if block:
            return block
        distro_flag = f"-d {self.wsl_distro}" if self.wsl_distro else ""
        # cmd.exe mangles nested quotes, so pass the command base64-encoded.
        # bash -c (not -lc): the login profile stalls on the systemd user
        # session in this Kali distro and added ~150s before any output.
        encoded = base64.b64encode(safe.encode("utf-8")).decode("ascii")
        wsl_cmd = f'wsl {distro_flag} -- bash -c "echo {encoded} | base64 -d | bash"'
        return self._run_raw(wsl_cmd, int(timeout))

    def kill_active(self):
        """Kill every command this tool currently has running (operator stop)."""
        with self._active_lock:
            procs = list(self._active)
        for proc in procs:
            self._kill_tree(proc)

    async def run_async(self, cmd: str, timeout: int = DEFAULT_TIMEOUT, cwd: str = None) -> str:
        work_dir = cwd or str(self.workspace)
        safe, block = self._guard(cmd)
        if block:
            return block
        try:
            proc = await asyncio.create_subprocess_shell(
                self._prepare(safe),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=work_dir,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            out = stdout.decode(errors="replace").strip()
            err = stderr.decode(errors="replace").strip()
            combined = out
            if err:
                combined += f"\n[stderr]\n{err}"
            return combined or "(no output)"
        except asyncio.TimeoutError:
            proc.kill()
            return f"ERROR: Timed out after {timeout}s"
        except Exception as e:
            return f"ERROR: {e}"
