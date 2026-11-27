"""
Authorization scope for active tooling.

The agent runs dedicated scanners and brute-forcers (nmap, ffuf, hydra, sqlmap,
metasploit, ...). Those may only point at:

  * loopback / RFC1918 / link-local addresses and *.local / *.lab / *.htb hosts
  * a CTF event domain when the task is a CTF task (nahamcon.com and friends)
  * hosts the operator explicitly names in the task they typed
  * hosts listed in config["scope_allowlist"]

A public third-party host that matches none of those is refused. A stray
keystroke, or a scope document the agent wrote itself, is not authorization:
the operator has to name the target or allow it in config.
"""

from __future__ import annotations
import ipaddress
import re
from typing import Iterable
from urllib.parse import urlparse

_LAB_SUFFIXES = (
    ".local", ".localhost", ".lab", ".labs", ".htb", ".test", ".invalid",
    ".example", ".internal", ".lan",
)

# Competition hosts: only usable when the task itself is a CTF task.
_CTF_EVENT_DOMAINS = (
    "nahamcon.com", "grandtheftai.io",
)

_CTF_TASK = re.compile(
    r"(?i)\b(ctf|challenge|chall\b|flag\{?|capture the flag|scoreboard|"
    r"nahamcon|picoctf|tryhackme|hack\s*the\s*box|hackthebox)\b")


def _host_of(target: str) -> str:
    """Best-effort host extraction from a URL, host:port, CIDR, IP or domain."""
    raw = str(target or "").strip()
    if not raw:
        return ""
    raw = raw.split()[0].strip("'\"")
    if "://" in raw:
        try:
            host = urlparse(raw).hostname or ""
        except Exception:
            host = ""
    else:
        host = raw.split("/")[0]
        host = re.sub(r":\d+$", "", host)
    return host.strip("[] ").lower()


def _is_private(host: str) -> bool:
    if host in ("localhost", "127.0.0.1", "::1") or host.endswith(_LAB_SUFFIXES):
        return True
    try:
        if "/" in host:
            net = ipaddress.ip_network(host, strict=False)
            return (net.is_private or net.is_loopback or net.is_link_local
                    or net.is_reserved)
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False


def _is_ctf_event(host: str, task_text: str) -> bool:
    if not _CTF_TASK.search(task_text or ""):
        return False
    return any(host == d or host.endswith("." + d) for d in _CTF_EVENT_DOMAINS)


def _named_in(text: str, host: str, target: str) -> bool:
    """True when the operator's own task text mentions this host or URL."""
    low = (text or "").lower()
    if not low or not host:
        return False
    if host in low:
        return True
    if target and str(target).lower() in low:
        return True
    parts = host.split(".")
    for i in range(1, len(parts) - 1):
        parent = ".".join(parts[i:])
        if len(parent) >= 4 and re.search(
                r"(?<![a-z0-9.-])" + re.escape(parent) + r"(?![a-z0-9.-])", low):
            return True
    return False


def _allowlisted(host: str, allowlist: Iterable[str]) -> bool:
    for entry in allowlist or []:
        e = str(entry or "").strip().lower()
        if not e:
            continue
        if e.startswith("*."):
            e = e[1:]
        if host == e.lstrip(".") or host.endswith("." + e.lstrip(".")):
            return True
    return False


def looks_like_ctf(text: str) -> bool:
    """True when the operator's task is clearly a CTF / challenge task."""
    return bool(_CTF_TASK.search(text or ""))


def check(target: str, task_text: str = "", allowlist: Iterable[str] = ()) -> tuple[bool, str]:
    """Return (allowed, reason). Only denies obvious third-party public hosts."""
    host = _host_of(target)
    if not host:
        return True, ""          # nothing to authorize (native/global flags)
    if _is_private(host):
        return True, "lab/private address"
    if _named_in(task_text, host, target):
        return True, "named by the operator in this task"
    if _allowlisted(host, allowlist):
        return True, "listed in config scope_allowlist"
    if _is_ctf_event(host, task_text):
        return True, "CTF event host"
    return False, (
        f"{host} is a public third-party host and this task never named it. "
        "Scanning or brute-forcing infrastructure the operator did not ask for is out "
        "of scope. If the target is authorized, name it in the task (e.g. "
        f"\"scan {host}\") or add it to config.json \"scope_allowlist\"."
    )


def check_tool(tool: str, args: dict, task_text: str, allowlist: Iterable[str] = ()) -> tuple[bool, str]:
    """Scope check for any registered offensive tool."""
    specs = OFFENSIVE_TARGETS.get(tool)
    if not specs or not isinstance(args, dict):
        return True, ""

    targets: list[str] = []
    for key, kind in specs:
        value = args.get(key)
        if value is None:
            continue
        if kind == "options":
            if isinstance(value, dict):
                for opt_key in ("RHOSTS", "RHOST", "TARGET", "TARGETURI", "URL"):
                    if value.get(opt_key):
                        targets.append(str(value[opt_key]))
            continue
        targets.append(str(value))

    for target in targets:
        for part in re.split(r"[,\s]+", target):
            if not part:
                continue
            ok, reason = check(part, task_text, allowlist)
            if not ok:
                return False, reason
    return True, ""


OFFENSIVE_TARGETS = {
    "nmap":           [("target", "host")],
    "auto_pentest":   [("target", "host")],
    "gobuster":       [("target", "url")],
    "nikto":          [("target", "url")],
    "ffuf":           [("url", "url")],
    "sqlmap":         [("url", "url")],
    "hydra":          [("target", "host")],
    "metasploit_run": [("options", "options")],
    "bounty_recon":   [("domain", "host")],
    "login_brute":    [("url", "url")],
    "netcat":         [("host", "host")],
    "ssh_exec":       [("host", "host")],
    "scp_get":        [("host", "host")],
}
