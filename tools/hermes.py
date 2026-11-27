"""
Hermes Agent bridge — hand a job to the local Hermes Agent (Nous Research).

Hermes is a separate open-source agent installed under %LOCALAPPDATA%\\hermes
with its launcher on PATH. `hermes -z "<prompt>"` is its scripted one-shot:
one prompt in, the final answer on stdout, no banner or spinner. 1st.ANT uses
it as a second brain / teammate — useful for long research or skill-building
runs while 1st.ANT keeps the browser and the challenge context.
"""

from __future__ import annotations
import os
import re
import shutil
import subprocess
from pathlib import Path

from core.redact import redact

MAX_OUTPUT = 12000
DEFAULT_TIMEOUT = 900
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _hermes_home() -> Path:
    env = os.environ.get("HERMES_HOME", "").strip()
    if env:
        return Path(env)
    return Path(os.environ.get("LOCALAPPDATA", "")) / "hermes"


def find_hermes() -> str:
    """Locate the hermes launcher: env override, PATH, then install layout."""
    env = os.environ.get("HERMES_BIN", "").strip()
    if env and Path(env).exists():
        return env
    for name in ("hermes.exe", "hermes.cmd", "hermes.bat", "hermes"):
        found = shutil.which(name)
        if found:
            return found
    home = _hermes_home()
    for c in (home / "bin" / "hermes.exe",
              home / "bin" / "hermes.cmd",
              home / "hermes-agent" / ".venv" / "Scripts" / "hermes.exe",
              home / "hermes-agent" / ".venv" / "Scripts" / "hermes.cmd",
              home / ".venv" / "Scripts" / "hermes.exe"):
        if c.exists():
            return str(c)
    return ""


def _clean(text: str) -> str:
    text = _ANSI.sub("", text or "")
    lines = [ln for ln in text.splitlines()
             if not ln.strip().startswith(("VERBOSE:", "WARNING: You are using pip"))]
    text = "\n".join(lines).strip()
    text = redact(text)
    if len(text) > MAX_OUTPUT:
        text = f"... [output truncated to last {MAX_OUTPUT} chars]\n" + text[-MAX_OUTPUT:]
    return text


class HermesTool:
    def __init__(self, workspace: str = "workspace", default_timeout: int = DEFAULT_TIMEOUT):
        self.workspace = Path(workspace)
        self.workspace.mkdir(exist_ok=True)
        self.default_timeout = default_timeout
        self._proc = None

    def _kill_tree(self, proc) -> None:
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                               capture_output=True, stdin=subprocess.DEVNULL, timeout=15)
            else:
                proc.kill()
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def kill_active(self) -> None:
        proc = self._proc
        if proc is not None and proc.poll() is None:
            self._kill_tree(proc)

    def _exec(self, argv: list[str], timeout: int) -> str:
        exe = argv[0]
        if exe.lower().endswith((".cmd", ".bat")):
            argv = ["cmd.exe", "/d", "/c", *argv]
        env = {**os.environ, "NO_COLOR": "1", "TERM": "dumb",
               "PAGER": "cat", "PYTHONIOENCODING": "utf-8"}
        try:
            proc = subprocess.Popen(
                argv, cwd=str(self.workspace), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                encoding="utf-8", errors="replace", env=env,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
            )
        except FileNotFoundError:
            return f"ERROR: hermes launcher not runnable: {exe}"
        except Exception as e:
            return f"ERROR starting hermes: {e}"
        self._proc = proc
        try:
            out, err = proc.communicate(timeout=max(30, int(timeout or self.default_timeout)))
        except subprocess.TimeoutExpired:
            self._kill_tree(proc)
            try:
                out, err = proc.communicate(timeout=10)
            except Exception:
                out, err = "", ""
            partial = _clean((out or "") + "\n" + (err or ""))
            return (f"ERROR: Hermes timed out after {timeout}s (process tree killed)."
                    + (f"\n[partial]\n{partial[:2000]}" if partial else ""))
        finally:
            self._proc = None
        body = _clean(out or "")
        tail = _clean(err or "")
        if proc.returncode != 0:
            note = f"[hermes exit code: {proc.returncode}]"
            if proc.returncode == 2:
                note += " (turn failed or stopped partway)"
            elif proc.returncode == 1:
                note += " (completed with no text)"
            elif proc.returncode == 130:
                note += " (interrupted)"
            body = (body + "\n" if body else "") + note
        if tail:
            body = (body + "\n" if body else "") + f"[stderr]\n{tail}"
        return body or "(Hermes returned no text)"

    def status(self) -> str:
        """Report whether Hermes is installed, its version and default model."""
        exe = find_hermes()
        if not exe:
            return ("HERMES NOT INSTALLED — no `hermes` launcher found. "
                    "Install: powershell -c \"iex (irm https://hermes-agent.nousresearch.com/install.ps1)\"")
        version = self._exec([exe, "--version"], 90).splitlines()
        v = version[0] if version else "(version unknown)"
        cfg = _hermes_home() / "config.yaml"
        model = provider = base = ""
        if cfg.exists():
            in_model = False
            for ln in cfg.read_text(encoding="utf-8", errors="replace").splitlines():
                if re.match(r"^model:\s*$", ln):
                    in_model = True
                    continue
                if in_model:
                    if ln and not ln.startswith((" ", "\t")):
                        break
                    m = re.match(r"^\s+(default|model|provider|base_url):\s*\"?([^\"#]+)\"?", ln)
                    if m:
                        if m.group(1) in ("default", "model") and not model:
                            model = m.group(2).strip()
                        elif m.group(1) == "provider":
                            provider = m.group(2).strip()
                        elif m.group(1) == "base_url":
                            base = m.group(2).strip()
        bits = [f"launcher: {exe}", v.strip()]
        if model:
            bits.append(f"model: {model}")
        if provider:
            bits.append(f"provider: {provider}")
        if base:
            bits.append(f"base_url: {base}")
        return "Hermes installed — " + " | ".join(bits)

    def ask(self, prompt: str = "", model: str = "", provider: str = "",
            timeout: int = 0, yolo: bool = False) -> str:
        """Run one Hermes turn and return its final answer text."""
        exe = find_hermes()
        if not exe:
            return ("ERROR: Hermes is not installed (no `hermes` launcher). "
                    "Use powershell to run the official installer first.")
        if not (prompt or "").strip():
            return 'ERROR: give prompt="the task or question for Hermes".'
        argv = [exe, "-z", prompt]
        if model.strip():
            argv += ["-m", model.strip()]
        if provider.strip():
            argv += ["--provider", provider.strip()]
        if yolo:
            argv += ["--yolo"]
        return self._exec(argv, timeout or self.default_timeout)
