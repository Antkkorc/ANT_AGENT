"""
Sandbox tool — isolated command execution + WSL routing + bounty recon chain.

wsl_exec(): routes commands through WSL/Kali. Auto-installs missing apt/pip
            packages on first failure and retries — no more dead-ends.
exec():     runs commands in the workspace (host shell).
install_wsl(): explicit package installer — accepts list OR space-separated string.
bounty_recon(): subfinder → httpx → waybackurls → nuclei → gitleaks chain.
"""


from __future__ import annotations
import base64
import os
import re
import subprocess
import shlex
import shutil
from pathlib import Path
from typing import Union, List

from tools.shell import guard_command

# ── auto-install maps ────────────────────────────────────────────────────────
_APT = {
    "nmap": "nmap", "gobuster": "gobuster", "nikto": "nikto",
    "hydra": "hydra", "john": "john", "hashcat": "hashcat",
    "ffuf": "ffuf", "sqlmap": "sqlmap", "curl": "curl",
    "nc": "netcat-traditional", "netcat": "netcat-traditional",
    "binwalk": "binwalk", "strings": "binutils", "exiftool": "libimage-exiftool-perl",
    "file": "file", "xxd": "xxd", "foremost": "foremost",
    "steghide": "steghide", "wget": "wget", "git": "git",
    "unzip": "unzip", "python3": "python3", "pip3": "python3-pip",
    "subfinder": "subfinder", "httpx": "httpx-toolkit",
    "nuclei": "nuclei", "gitleaks": "gitleaks",
    "tshark": "tshark", "wireshark": "wireshark", "tcpdump": "tcpdump",
    "gdb": "gdb", "ltrace": "ltrace", "strace": "strace",
    "pwndbg": "gdb", "radare2": "radare2", "objdump": "binutils",
    "readelf": "binutils", "hexdump": "bsdmainutils",
    "openssl": "openssl", "gpg": "gnupg", "7z": "p7zip-full",
    "zip": "zip", "tar": "tar", "jq": "jq",
    "pwntools": "python3-pwntools",
    "sshpass": "sshpass", "ssh": "openssh-client", "scp": "openssh-client",
    "medusa": "medusa", "socat": "socat", "ncat": "nmap", "masscan": "masscan",
    "msfconsole": "metasploit-framework", "msfvenom": "metasploit-framework",
    "ettercap": "ettercap-text-only", "bettercap": "bettercap",
    "responder": "responder", "aircrack-ng": "aircrack-ng",
    "airodump-ng": "aircrack-ng", "aireplay-ng": "aircrack-ng",
    "impacket": "python3-impacket", "impacket-secretsdump": "impacket-scripts",
    "smbclient": "smbclient", "smbmap": "smbmap", "enum4linux": "enum4linux",
    "crackmapexec": "crackmapexec", "nxc": "netexec",
    "searchsploit": "exploitdb", "feroxbuster": "feroxbuster", "dirb": "dirb",
    "wfuzz": "wfuzz", "commix": "commix", "whatweb": "whatweb",
    "wpscan": "wpscan", "hashid": "hashid", "zsteg": "zsteg",
    "pngcheck": "pngcheck", "volatility3": "volatility3",
    "sleuthkit": "sleuthkit", "fls": "sleuthkit", "icat": "sleuthkit",
    "seclists": "seclists", "dnsutils": "dnsutils",
}

_PIP = {
    "browser_cookie3": "browser_cookie3",
    "requests": "requests",
    "pwntools": "pwntools",
    "pwn": "pwntools",
    "pycryptodome": "pycryptodome",
    "Crypto": "pycryptodome",
    "gmpy2": "gmpy2",
    "z3": "z3-solver",
    "sympy": "sympy",
    "scapy": "scapy",
    "impacket": "impacket",
    "paramiko": "paramiko",
    "capstone": "capstone",
    "keystone": "keystone-engine",
    "unicorn": "unicorn",
    "angr": "angr",
    "numpy": "numpy",
    "PIL": "Pillow",
    "cv2": "opencv-python",
}


class SandboxTool:
    def __init__(
        self,
        workspace: str = "workspace",
        wsl_enabled: bool = False,
        wsl_distro: str = "",
    ):
        self.workspace   = Path(workspace).resolve()
        self.workspace.mkdir(exist_ok=True)
        self.wsl_enabled = wsl_enabled
        self.wsl_distro  = wsl_distro
        # Native Linux (Docker, bare Linux): no host WSL exists — this process
        # already runs inside the Linux/Kali environment, so "wsl" commands run
        # locally. Keeps every tool/auto-install path working unchanged.
        self.native      = os.name != "nt"
        self._installed: set = set()
        self._wsl_ok: object = None      # cached: None = not probed yet
        self._wsl_error      = ""

    # ── raw runner ───────────────────────────────────────────────────────

    def _run(self, cmd: str, timeout: int, cwd: str = None) -> str:
        try:
            result = subprocess.run(
                cmd, shell=True, capture_output=True, text=True,
                timeout=timeout,
                stdin=subprocess.DEVNULL,   # never block waiting for user input
                cwd=cwd or str(self.workspace),
                env={**os.environ, "TERM": "dumb", "DEBIAN_FRONTEND": "noninteractive",
                     "PAGER": "cat", "GIT_PAGER": "cat"},
            )
            out = result.stdout.strip()
            err = result.stderr.strip()
            combined = out
            if err:
                combined += ("\n" if combined else "") + f"[stderr]\n{err}"
            if result.returncode not in (0, 1):
                combined += f"\n[exit {result.returncode}]"
            return combined or "(no output)"
        except subprocess.TimeoutExpired:
            return f"ERROR: timed out after {timeout}s"
        except Exception as e:
            return f"ERROR: {e}"

    def exec(self, cmd: str, timeout: int = 120) -> str:
        """Run cmd in workspace sandbox (host shell)."""
        safe, block = guard_command(cmd)
        if block:
            return block
        return self._run(safe, timeout)

    # ── WSL helpers ──────────────────────────────────────────────────────

    def _wsl_prefix(self) -> str:
        d = f"-d {self.wsl_distro}" if self.wsl_distro else ""
        return f"wsl {d} --"

    def _wsl_run(self, cmd: str, timeout: int) -> str:
        # In a Linux container there is no wsl.exe — run the command directly.
        if self.native:
            return self._run(cmd, timeout, cwd=None)
        # cmd.exe mangles nested quotes in `bash -c '<cmd>'`; send it base64 so
        # bash receives the exact command (pipes, quotes, redirections included).
        # No -l: a login shell sources the distro profile, which on Kali waits
        # on the systemd user session and cost ~150s before the first byte of
        # output on every call.
        encoded = base64.b64encode(cmd.encode("utf-8")).decode("ascii")
        wsl_cmd = f'{self._wsl_prefix()} bash -c "echo {encoded} | base64 -d | bash"'
        return self._run(wsl_cmd, timeout, cwd=None)

    def _wsl_works(self) -> bool:
        """Probe WSL once. A broken/absent distro used to make wsl_exec return
        Windows cmd's 'not recognized' output as if it came from Kali."""
        if self._wsl_ok is not None:
            return bool(self._wsl_ok)
        if self.native:
            self._wsl_ok = True
            return True
        try:
            probe = subprocess.run(
                f'{self._wsl_prefix()} bash -c "echo __WSL_OK__"',
                shell=True, capture_output=True, text=True, timeout=45,
                stdin=subprocess.DEVNULL,
            )
            self._wsl_ok = "__WSL_OK__" in (probe.stdout or "")
            if not self._wsl_ok:
                self._wsl_error = ((probe.stdout or "") + (probe.stderr or "")).strip()[:400]
        except Exception as e:
            self._wsl_ok = False
            self._wsl_error = str(e)
        return bool(self._wsl_ok)

    @staticmethod
    def _clean_pkgs(pkg_str: str) -> str:
        return " ".join(re.sub(r"[^A-Za-z0-9_.:+-]+", " ", pkg_str or "").split())

    def _apt_install(self, packages: str) -> str:
        """Non-interactive apt install.

        `sudo` without -n used to block forever on a password prompt (an 837s
        stall in practice), so this never waits: root runs directly, NOPASSWD
        sudo runs, anything else returns a clear instruction."""
        pkgs = self._clean_pkgs(packages)
        if not pkgs:
            return "ERROR: no valid package names"
        cmd = (
            'if [ "$(id -u)" = 0 ]; then '
            'apt-get update -qq && apt-get install -y --no-install-recommends '
            f'{pkgs} -qq; '
            'elif sudo -n true 2>/dev/null; then '
            'sudo apt-get update -qq && sudo apt-get install -y --no-install-recommends '
            f'{pkgs} -qq; '
            "else echo '__NEED_SUDO__'; fi 2>&1 | tail -8"
        )
        out = self._wsl_run(cmd, timeout=240)
        if "__NEED_SUDO__" in out:
            return ("ERROR: no passwordless sudo in WSL, so nothing was installed.\n"
                    f"Run this once in a terminal:  wsl -u root apt-get install -y {pkgs}\n"
                    "or add NOPASSWD to /etc/sudoers.d/agent, then retry.")
        return out

    def _pip_install(self, packages: str) -> str:
        pkgs = self._clean_pkgs(packages)
        if not pkgs:
            return "ERROR: no valid package names"
        cmd = (f"python3 -m pip install --quiet --no-input --break-system-packages "
               f"{pkgs} 2>&1 | tail -5")
        return self._wsl_run(cmd, timeout=180)

    def _detect_missing(self, error_text: str):
        apt_to, pip_to = [], []
        low = error_text.lower()
        for m in re.finditer(r"no module named ['\"]?([a-zA-Z0-9_]+)['\"]?", low):
            mod = m.group(1)
            if mod in _PIP and mod not in self._installed:
                pip_to.append(_PIP[mod]); self._installed.add(mod)
        for m in re.finditer(r"(?:command not found|not found)[:\s]+([a-zA-Z0-9_\-]+)", low):
            tool = m.group(1)
            if tool in _APT and tool not in self._installed:
                apt_to.append(_APT[tool]); self._installed.add(tool)
        # bash/sh style: "bash: line 1: nmap: command not found" / "sh: 1: nmap: not found"
        for m in re.finditer(r"(?:^|[\s:])([a-zA-Z0-9_\-]+): (?:command )?not found", low):
            tool = m.group(1)
            if tool in _APT and tool not in self._installed:
                apt_to.append(_APT[tool]); self._installed.add(tool)
        for m in re.finditer(r"/usr/bin/env:?\s+['\"']?([a-zA-Z0-9_\-]+)['\"']?", low):
            tool = m.group(1)
            if tool in _APT and tool not in self._installed:
                apt_to.append(_APT[tool]); self._installed.add(tool)
        return list(set(apt_to)), list(set(pip_to))

    # ── public exec ──────────────────────────────────────────────────────

    def wsl_exec(self, cmd: str, timeout: int = 300) -> str:
        """
        Route command through WSL/Kali Linux.
        Auto-installs missing apt/pip packages and retries once.
        """
        # Block hang-prone commands (raw apt/pip installs, foreground daemons)
        # before ANY WSL work. This is the tool the agent actually calls, so the
        # guard must live here — not only on ShellTool.wsl_exec.
        safe, block = guard_command(cmd)
        if block:
            return block

        if not self.wsl_enabled and not self.native:
            # Try anyway — wsl.exe might be available even if not configured
            if shutil.which("wsl"):
                self.wsl_enabled = True
            else:
                return ("ERROR: WSL not available — nothing was run. Install it with "
                        "`wsl --install -d kali-linux`, or use shell / sandbox_exec instead.")

        if not self._wsl_works():
            extra = f" ({self._wsl_error})" if self._wsl_error else ""
            return ("ERROR: WSL is installed but no working Linux distro answered"
                    + extra + ". Nothing was run. Use `shell` (Git Bash is used for POSIX "
                    "commands) or write a .py file and run it with `python`, instead of retrying WSL.")

        result = self._wsl_run(safe, timeout)

        # Auto-fix missing tools
        if any(x in result for x in ("not found", "No module", "command not found",
                                       "not recognized", "ModuleNotFoundError")):
            apt_pkgs, pip_pkgs = self._detect_missing(result)
            did_install = False
            if apt_pkgs:
                pkg_str = " ".join(apt_pkgs)
                print(f"[sandbox] auto-installing apt: {pkg_str}")
                self._apt_install(pkg_str)
                did_install = True
            if pip_pkgs:
                pkg_str = " ".join(pip_pkgs)
                print(f"[sandbox] auto-installing pip: {pkg_str}")
                self._pip_install(pkg_str)
                did_install = True
            if did_install:
                result = self._wsl_run(cmd, timeout)
        low = result.lower()
        if "__need_sudo__" in low or "a password is required" in low or "not in the sudoers" in low:
            result += ("\n[hint] Installing needs root and sudo is password-protected, so the "
                       "command could not be installed. Run once by hand:  wsl -u root apt-get "
                       "install -y <package>   (or configure NOPASSWD sudo), then retry.")
        return result

    def kali_exec(self, cmd: str, timeout: int = 300) -> str:
        """Alias for wsl_exec."""
        return self.wsl_exec(cmd, timeout)

    def install_wsl(self, packages: Union[str, List[str]], method: str = "apt") -> str:
        """
        Install packages inside WSL.
        packages: space-separated string OR a list of package names.
        method:   'apt' (default) or 'pip'.
        """
        if not self.wsl_enabled and not shutil.which("wsl") and not self.native:
            return "ERROR: WSL not available"
        if isinstance(packages, list):
            pkg_str = " ".join(packages)
        else:
            pkg_str = str(packages).strip()
        if not pkg_str:
            return "ERROR: no packages specified"
        if method == "pip":
            return self._pip_install(pkg_str)
        return self._apt_install(pkg_str)

    # ── bounty recon chain ───────────────────────────────────────────────

    def bounty_recon(
        self,
        domain: str,
        output_prefix: str = "bounty",
        severity: str = "critical,high,medium",
    ) -> str:
        ws         = str(self.workspace)
        subs_raw   = f"{ws}/{output_prefix}_subs_raw.txt"
        subs_live  = f"{ws}/{output_prefix}_subs_live.txt"
        urls_raw   = f"{ws}/{output_prefix}_urls_raw.txt"
        urls_dedup = f"{ws}/{output_prefix}_urls_dedup.txt"
        nuclei_out = f"{ws}/{output_prefix}_nuclei.txt"
        secrets_out= f"{ws}/{output_prefix}_secrets.json"
        report     = f"{ws}/{output_prefix}_report.md"
        stages     = []

        def p(path: str) -> str:
            """Windows path → /mnt/c/... when the chain runs inside WSL."""
            if not self.wsl_enabled:
                return path
            m = re.match(r"^([A-Za-z]):[\\/](.*)$", str(path))
            if m:
                return f"/mnt/{m.group(1).lower()}/" + m.group(2).replace("\\", "/")
            return str(path)

        def stage(label: str, cmd: str, timeout: int = 300) -> str:
            runner = self.wsl_exec if self.wsl_enabled else self.exec
            result = runner(cmd, timeout=timeout)
            stages.append(f"\n## {label}\n```\n{result[:2000]}\n```")
            return result

        stage("subfinder subdomain enum",
              f"subfinder -d {domain} -silent -o '{p(subs_raw)}' 2>&1; wc -l '{p(subs_raw)}'", 120)
        stage("httpx live probe",
              f"httpx -l '{p(subs_raw)}' -silent -o '{p(subs_live)}' 2>&1; wc -l '{p(subs_live)}'", 180)
        stage("waybackurls + gau",
              f"cat '{p(subs_live)}' | waybackurls > '{p(urls_raw)}' 2>/dev/null; "
              f"cat '{p(subs_live)}' | gau --threads 5 >> '{p(urls_raw)}' 2>/dev/null; wc -l '{p(urls_raw)}'", 300)
        stage("uro deduplicate",
              f"uro -i '{p(urls_raw)}' -o '{p(urls_dedup)}' 2>&1; wc -l '{p(urls_dedup)}'", 60)
        stage("nuclei vuln scan",
              f"nuclei -l '{p(subs_live)}' -severity {severity} -silent -o '{p(nuclei_out)}' 2>&1 | tail -20", 600)
        org = domain.split(".")[0]
        stage("gitleaks public repo scan",
              f"gitleaks detect --source=https://github.com/{org} "
              f"--report-path='{p(secrets_out)}' --report-format=json 2>&1 | tail -10", 120)

        nuclei_findings = self.exec(f"cat '{nuclei_out}' 2>/dev/null | head -50", timeout=10)
        secret_findings = self.exec(f"cat '{secrets_out}' 2>/dev/null | head -20", timeout=10)
        full_report = (
            f"# Recon Report — {domain}\n"
            f"{''.join(stages)}\n\n"
            f"## Nuclei Findings\n```\n{nuclei_findings}\n```\n\n"
            f"## Secret Findings\n```\n{secret_findings}\n```\n"
        )
        try:
            Path(report).write_text(full_report, encoding="utf-8")
        except Exception:
            pass
        return full_report
