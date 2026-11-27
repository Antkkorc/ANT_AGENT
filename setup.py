#!/usr/bin/env python3
"""
1st.ANT setup — installs everything the agent needs on a fresh PC.

Default run is fully non-interactive:
    python setup.py

It installs requirements.txt, the Playwright Chromium browser, enables WSL in
the config when a distro exists, and reports missing security tools.

API keys are NEVER typed into this console by default. Provide them via
config/config.json, a .env file, or environment variables:
    GROQ_API_KEY=...        (or GROQ_API_KEYS=key1,key2)

Optional:  python setup.py --interactive   (prompts for Groq keys, old behaviour)
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT         = Path(__file__).resolve().parent
CONFIG_PATH  = ROOT / "config" / "config.json"
REQUIREMENTS = ROOT / "requirements.txt"

try:  # legacy Windows consoles are cp1252 and choke on ✓ / — characters
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

REQUIRED_PYTHON = (3, 10)

# import name -> pip name (used to verify each requirement after install)
IMPORT_NAMES = {
    "aiohttp":            "aiohttp",
    "python-dotenv":      "dotenv",
    "playwright":         "playwright",
    "SpeechRecognition":  "speech_recognition",
    "pydub":              "pydub",
}

OPTIONAL_TOOLS = [
    ("nmap",       "apt install nmap (in your WSL Kali)"),
    ("gobuster",   "apt install gobuster (in your WSL Kali)"),
    ("nikto",      "apt install nikto (in your WSL Kali)"),
    ("john",       "apt install john (in your WSL Kali)"),
    ("hashcat",    "apt install hashcat (in your WSL Kali)"),
    ("hydra",      "apt install hydra (in your WSL Kali)"),
    ("sqlmap",     "apt install sqlmap (in your WSL Kali)"),
    ("msfconsole", "apt install metasploit-framework (in your WSL Kali)"),
    ("ffuf",       "apt install ffuf (in your WSL Kali)"),
    ("binwalk",    "apt install binwalk (in your WSL Kali)"),
    ("adb",        "apt install adb (in your WSL Kali)"),
    ("strings",    "apt install binutils (in your WSL Kali)"),
    ("dig",        "apt install dnsutils (in your WSL Kali)"),
    ("whois",      "apt install whois (in your WSL Kali)"),
    ("curl",       "apt install curl (in your WSL Kali)"),
    ("nc",         "apt install netcat-traditional (in your WSL Kali)"),
    ("subfinder",  "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    ("httpx",      "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    ("nuclei",     "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    ("waybackurls","go install github.com/tomnomnom/waybackurls@latest"),
    ("gau",        "go install github.com/lc/gau/v2/cmd/gau@latest"),
    ("gitleaks",   "go install github.com/zricethezav/gitleaks/v8@latest"),
]


def colored(text, code):
    return f"\033[{code}m{text}\033[0m"

def ok(msg):   print(colored(f"  ✓ {msg}", "92"))
def warn(msg): print(colored(f"  ! {msg}", "93"))
def err(msg):  print(colored(f"  ✗ {msg}", "91"))
def info(msg): print(colored(f"  > {msg}", "96"))


def pip(*args, timeout=900):
    return subprocess.run([sys.executable, "-m", "pip", *args],
                          capture_output=True, text=True, timeout=timeout)


def check_python():
    print("\n[1] Python version")
    v = sys.version_info[:2]
    if v >= REQUIRED_PYTHON:
        ok(f"Python {v[0]}.{v[1]}")
        return True
    err(f"Python {v[0]}.{v[1]} found — need {REQUIRED_PYTHON[0]}.{REQUIRED_PYTHON[1]}+")
    return False


def read_requirements():
    if not REQUIREMENTS.exists():
        return []
    out = []
    for line in REQUIREMENTS.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def module_ok(pip_name: str) -> bool:
    mod = IMPORT_NAMES.get(pip_name, pip_name.replace("-", "_"))
    import warnings
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            __import__(mod)
        return True
    except Exception:
        return False


def install_packages():
    print("\n[2] Python dependencies (requirements.txt)")
    reqs = read_requirements()
    if not reqs:
        warn("requirements.txt missing or empty")
        return
    missing = [r for r in reqs if not module_ok(r.split(">=")[0].split("==")[0].split("[")[0])]
    if not missing:
        for r in reqs:
            ok(r)
        return
    info(f"installing: {', '.join(missing)}")
    r = pip("install", "-r", str(REQUIREMENTS), "-q")
    if r.returncode == 0:
        for req in reqs:
            (ok if module_ok(req.split(">=")[0].split("==")[0].split("[")[0]) else warn)(req)
        return
    # One broken pin must not stop the rest — install individually.
    warn("combined install failed — retrying package by package")
    for req in missing:
        name = req.split(">=")[0].split("==")[0].split("[")[0]
        r = pip("install", req, "-q")
        if r.returncode == 0 and module_ok(name):
            ok(f"{name} installed")
        else:
            err(f"{name} failed: {(r.stderr or r.stdout or '').strip().splitlines()[-1:]}")


def install_chromium():
    print("\n[3] Playwright Chromium (browser automation)")
    try:
        import playwright  # noqa: F401
    except ImportError:
        err("playwright package missing — browser tools will not work")
        print("  Fix: pip install playwright")
        return
    info("ensuring Chromium is installed (first run downloads ~150 MB)")
    r = subprocess.run([sys.executable, "-m", "playwright", "install", "chromium"],
                       capture_output=True, text=True, timeout=1200)
    if r.returncode == 0:
        ok("Chromium ready")
    else:
        err("Chromium install failed")
        tail = (r.stderr or r.stdout or "").strip().splitlines()[-6:]
        for line in tail:
            print(f"    {line}")


def configure_groq(interactive: bool):
    print("\n[4] API keys")
    cfg = {}
    if CONFIG_PATH.exists():
        try:
            cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except Exception:
            warn(f"{CONFIG_PATH} is not valid JSON — leaving it untouched")
            return
    have_cfg = len(cfg.get("groq_keys") or [])
    have_env = bool(os.environ.get("GROQ_API_KEY") or os.environ.get("GROQ_API_KEYS"))
    have_dotenv = (ROOT / ".env").exists()
    if have_cfg:
        ok(f"{have_cfg} Groq key(s) in config/config.json")
    if have_env:
        ok("Groq key(s) found in environment (GROQ_API_KEY / GROQ_API_KEYS)")
    if have_dotenv:
        ok(".env file found")
    if have_cfg or have_env or have_dotenv:
        if not interactive:
            return
        if input("  Add/change keys? [y/N] ").strip().lower() != "y":
            return
    if not interactive:
        warn("No Groq keys configured yet — add config/config.json \"groq_keys\", "
             "a .env with GROQ_API_KEY=..., or set GROQ_API_KEY. "
             "Re-run with --interactive to type them here.")
        return

    print(colored("  Get free keys at: https://console.groq.com/keys", "93"))
    print("  Enter keys one per line, blank to finish.")
    new_keys = []
    while True:
        k = input(f"  Groq key #{len(new_keys)+1} (blank to skip): ").strip()
        if not k:
            break
        new_keys.append(k)
    if new_keys:
        cfg.setdefault("groq_keys", [])
        for k in new_keys:
            if k not in cfg["groq_keys"]:
                cfg["groq_keys"].append(k)
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        CONFIG_PATH.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        ok(f"Total keys in config: {len(cfg['groq_keys'])}")


def _decode_win(data: bytes) -> str:
    """wsl.exe prints UTF-16LE through pipes; forwarded Linux output is UTF-8."""
    if not data:
        return ""
    if b"\x00" in data:
        return data.decode("utf-16-le", errors="replace")
    return data.decode("utf-8", errors="replace")


def load_config() -> dict:
    if not CONFIG_PATH.exists():
        return {}
    try:
        return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        warn(f"{CONFIG_PATH} is not valid JSON — leaving it untouched")
        return {}


def check_wsl():
    print("\n[5] WSL (Windows Subsystem for Linux)")
    if sys.platform != "win32":
        ok("Not Windows — WSL check skipped")
        return
    if not shutil.which("wsl"):
        warn("WSL not found — install from Microsoft Store or run: wsl --install")
        return
    r = subprocess.run(["wsl", "--list", "--quiet"], capture_output=True, timeout=60)
    distros = [l.strip() for l in _decode_win(r.stdout or b"").splitlines() if l.strip()] if r.returncode == 0 else []
    if not distros:
        warn("WSL installed but no distros — run: wsl --install -d kali-linux")
        return
    ok(f"WSL available — distros: {', '.join(distros)}")
    cfg = load_config()
    if not cfg:
        return
    if cfg.get("wsl_enabled"):
        ok(f"WSL already enabled (distro: {cfg.get('wsl_distro') or 'default'})")
        return
    cfg["wsl_enabled"] = True
    if not cfg.get("wsl_distro"):
        kali = [d for d in distros if "kali" in d.lower()]
        cfg["wsl_distro"] = kali[0] if kali else ""
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    ok(f"WSL enabled in config (distro: {cfg.get('wsl_distro') or 'default'})")


def _wsl_tools_present(distro: str) -> set:
    names = [t for t, _ in OPTIONAL_TOOLS]
    cmds = "; ".join(f"command -v {t} >/dev/null 2>&1 && echo YES:{t}" for t in names)
    argv = ["wsl"] + (["-d", distro] if distro else []) + ["-u", "root", "--", "bash", "-c", cmds]
    try:
        r = subprocess.run(argv, capture_output=True, timeout=120)
    except Exception:
        return set()
    text = _decode_win(r.stdout or b"")
    return {ln.split(":", 1)[1].strip() for ln in text.splitlines() if ln.startswith("YES:")}


def check_security_tools():
    print("\n[6] Security tools")
    cfg = load_config()
    wsl_ready = (sys.platform == "win32" and shutil.which("wsl")
                 and cfg.get("wsl_enabled"))
    wsl_set = _wsl_tools_present(cfg.get("wsl_distro") or "") if wsl_ready else set()
    distro = cfg.get("wsl_distro") or "WSL"
    missing = []
    for tool, hint in OPTIONAL_TOOLS:
        if shutil.which(tool):
            ok(f"{tool} (Windows)")
        elif tool in wsl_set:
            ok(f"{tool} ({distro})")
        else:
            missing.append((tool, hint))
    if missing:
        warn(f"{len(missing)} tools not found on this PC or in {distro}")
        for tool, hint in missing:
            print(colored(f"    {tool}:", "93") + f" {hint}")


def check_ffmpeg():
    print("\n[7] ffmpeg (audio captcha transcription)")
    if shutil.which("ffmpeg"):
        ok("ffmpeg")
    else:
        warn("ffmpeg not found — audio-captcha transcription needs it (everything else works)")
        print("    Windows: winget install Gyan.FFmpeg    Linux: apt install ffmpeg")


def check_ghidra():
    print("\n[8] Ghidra (optional RE tool)")
    ghidra_home = os.environ.get("GHIDRA_HOME", "")
    if ghidra_home and Path(ghidra_home).exists():
        ok(f"GHIDRA_HOME={ghidra_home}")
    else:
        warn("GHIDRA_HOME not set (only needed for decompiling binaries)")
        print("  Download: https://github.com/NationalSecurityAgency/ghidra/releases")


def create_dirs():
    for d in ["workspace", "config", "logs"]:
        (ROOT / d).mkdir(exist_ok=True)
    for f in ["tools/__init__.py", "core/__init__.py", "ui/__init__.py"]:
        p = ROOT / f
        p.parent.mkdir(exist_ok=True)
        if not p.exists():
            p.write_text("")


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--interactive", action="store_true",
                    help="prompt for Groq API keys (default: keys come from config/.env/env)")
    args = ap.parse_args()

    print(colored("\n=== 1st.ANT Setup ===", "96"))
    create_dirs()
    if not check_python():
        sys.exit(1)
    install_packages()
    install_chromium()
    configure_groq(args.interactive)
    check_wsl()
    check_security_tools()
    check_ffmpeg()
    check_ghidra()

    print(colored("\n=== Setup complete ===", "92"))
    print(colored("\nRun 1st.ANT:", "96"))
    print("  python agent.py                        # interactive mode")
    print("  python agent.py -t 'scan 10.10.10.5'   # single task")
    print("  python agent.py --health               # environment health check")
    print()


if __name__ == "__main__":
    main()
