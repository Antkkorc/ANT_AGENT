"""
Code runner — first-class PowerShell, Python and saved-script execution.

The agent writes code with write_file/edit_file, then runs it here and fixes what
the interpreter/compiler reports. No Docker, no WSL required:

  powershell   PowerShell -NoProfile -NonInteractive -ExecutionPolicy Bypass,
               script passed as -EncodedCommand (no quoting bugs) or a .ps1 file
  python_run   code string or .py file, retries once after installing a missing
               module with pip
  run_script   dispatch by extension: .ps1 .py .sh .js .bat .cmd
  compile_mql5 MetaEditor64 CLI compile for MetaTrader 5 Expert Advisors,
               returns the compiler log
"""

from __future__ import annotations
import base64
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEFAULT_TIMEOUT = 120
MAX_OUTPUT = 14000
_MODULE_RE = re.compile(r"ModuleNotFoundError: No module named '([A-Za-z0-9_.]+)'")
_PKG_OK = re.compile(r"^[A-Za-z0-9_.\-]+$")
_NOISE_PREFIX = ("#< CLIXML", "<Objs", "<?xml")


def _clean_noise(text: str) -> str:
    """Drop PowerShell CLIXML progress records and first-run banner lines."""
    keep = []
    for line in (text or "").splitlines():
        s = line.strip()
        if line.startswith(_NOISE_PREFIX):
            continue
        if "Preparing modules for first use" in line:
            continue
        if s.startswith("Copyright (C) Microsoft Corporation"):
            continue
        if re.match(r"^Windows PowerShell \d", s):
            continue
        keep.append(line)
    return "\n".join(keep).strip()


def _find_pwsh() -> str:
    for name in ("pwsh.exe", "pwsh", "powershell.exe", "powershell"):
        found = shutil.which(name)
        if found:
            return found
    return ""


class RunnerTool:
    def __init__(self, workspace: str = "workspace"):
        # Absolute: the tools run with cwd=<workspace>, so a relative script
        # path would be re-rooted under it (workspace/workspace/scripts/...).
        self.workspace = Path(workspace).resolve()
        self.workspace.mkdir(exist_ok=True)
        self.scripts = self.workspace / "scripts"
        self.scripts.mkdir(exist_ok=True)
        self.pwsh = _find_pwsh()

    # ── paths ────────────────────────────────────────────────────────────

    def _resolve(self, path: str, must_exist_script: bool = False) -> Path:
        """Resolve to an absolute path inside the workspace.

        Absolute paths already inside the workspace are kept as-is (important
        for -File, which cannot take a workspace-relative path when cwd is the
        workspace); anything outside is rebased to its basename.
        """
        ws = self.workspace.resolve()
        p = Path(path)
        if p.is_absolute():
            r = p.resolve()
            try:
                r.relative_to(ws)
            except ValueError:
                r = (self.workspace / p.name).resolve()
        else:
            r = (self.workspace / p).resolve()
            try:
                r.relative_to(ws)
            except ValueError:
                r = (self.workspace / r.name).resolve()
        if must_exist_script and not r.exists():
            alt = (self.scripts / Path(path).name).resolve()
            if alt.exists():
                return alt
        return r

    # ── process plumbing ─────────────────────────────────────────────────

    @staticmethod
    def _kill_tree(proc) -> None:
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

    def _exec(self, argv: list[str], timeout: int, cwd: str = "") -> str:
        env = {**os.environ, "PYTHONIOENCODING": "utf-8", "TERM": "dumb",
               "NO_COLOR": "1", "PAGER": "cat"}
        try:
            proc = subprocess.Popen(
                argv, cwd=cwd or str(self.workspace), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                encoding="utf-8", errors="replace", env=env,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
            )
        except FileNotFoundError:
            return f"ERROR: executable not found: {argv[0]}"
        except Exception as e:
            return f"ERROR starting {argv[0]}: {e}"
        try:
            out, err = proc.communicate(timeout=max(5, int(timeout or DEFAULT_TIMEOUT)))
        except subprocess.TimeoutExpired:
            self._kill_tree(proc)
            try:
                out, err = proc.communicate(timeout=10)
            except Exception:
                out, err = "", ""
            note = f"ERROR: timed out after {timeout}s (process tree killed)."
            partial = ((out or "") + (err or "")).strip()
            return note + (f"\n[partial output]\n{partial[:2000]}" if partial else "")
        combined = _clean_noise(out or "")
        err = _clean_noise(err or "")
        if err:
            combined += ("\n" if combined else "") + f"[stderr]\n{err}"
        if proc.returncode != 0:
            combined += f"\n[exit code: {proc.returncode}]"
        combined = combined or "(no output)"
        if len(combined) > MAX_OUTPUT:
            tail = combined[-MAX_OUTPUT:]
            combined = f"... [output truncated to last {MAX_OUTPUT} chars]\n{tail}"
        return combined

    # ── PowerShell ───────────────────────────────────────────────────────

    def powershell(self, script: str = "", file: str = "", args: str = "",
                   timeout: int = DEFAULT_TIMEOUT) -> str:
        """Run PowerShell script text or a .ps1 file, non-interactively."""
        if not self.pwsh:
            return ("ERROR: PowerShell was not found on this machine. "
                    "Use python_run or shell instead.")
        argv = [self.pwsh, "-NoProfile", "-NonInteractive",
                "-ExecutionPolicy", "Bypass", "-OutputFormat", "Text"]
        if file:
            p = self._resolve(file, must_exist_script=True)
            if not p.exists():
                return f"ERROR: script not found: {file} (looked in workspace and workspace/scripts)"
            argv += ["-File", str(p)]
            if args.strip():
                argv += shlex.split(args, posix=False)
            return self._exec(argv, timeout)
        if not (script or "").strip():
            return "ERROR: give script=\"...\" or file=\"scripts/name.ps1\"."
        enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        argv += ["-EncodedCommand", enc]
        return self._exec(argv, timeout)

    # ── Python ───────────────────────────────────────────────────────────

    def python_run(self, code: str = "", file: str = "", install: str = "",
                   timeout: int = DEFAULT_TIMEOUT, _retried: bool = False) -> str:
        """Run Python code text or a .py file. Missing modules are pip-installed once."""
        temp = None
        if file:
            p = self._resolve(file, must_exist_script=True)
            if not p.exists():
                return f"ERROR: python file not found: {file}"
        elif (code or "").strip():
            temp = self.scripts / f"_run_{int(time.time() * 1000)}.py"
            temp.write_text(code, encoding="utf-8")
            p = temp
        else:
            return 'ERROR: give code="print(1)" or file="scripts/name.py".'

        if install.strip():
            note = self._pip_install(install)
        else:
            note = ""
        try:
            out = self._exec([sys.executable, "-u", str(p)], timeout)
        finally:
            if temp is not None:
                try:
                    temp.unlink()
                except Exception:
                    pass
        if not _retried and "ModuleNotFoundError" in out:
            m = _MODULE_RE.search(out)
            if m:
                pkg = m.group(1).split(".")[0]
                note += ("\n" if note else "") + self._pip_install(pkg)
                if file:
                    out = self._exec([sys.executable, "-u", str(p)], timeout)
                else:
                    retry = self.scripts / f"_run_{int(time.time() * 1000)}_r.py"
                    retry.write_text(code, encoding="utf-8")
                    try:
                        out = self._exec([sys.executable, "-u", str(retry)], timeout)
                    finally:
                        try:
                            retry.unlink()
                        except Exception:
                            pass
        return (note + "\n" if note else "") + out

    def _pip_install(self, packages: str) -> str:
        pkgs = [p for p in re.split(r"[\s,]+", packages.strip()) if p]
        pkgs = [p for p in pkgs if _PKG_OK.match(p)]
        if not pkgs:
            return "ERROR: no valid package name to install."
        out = self._exec([sys.executable, "-m", "pip", "install", "--quiet", *pkgs], 240)
        return f"[pip] installed {', '.join(pkgs)}" if "ERROR" not in out[:20] else out

    # ── Any saved script ─────────────────────────────────────────────────

    def run_script(self, path: str, args: str = "", timeout: int = DEFAULT_TIMEOUT) -> str:
        """Run a saved .ps1/.py/.sh/.js/.bat script from the workspace."""
        p = self._resolve(path, must_exist_script=True)
        if p.is_dir():
            return f"ERROR: {p} is a directory, not a script."
        ext = p.suffix.lower()
        extra = shlex.split(args, posix=False) if args.strip() else []
        if ext == ".ps1":
            return self.powershell(file=str(p), args=args, timeout=timeout)
        if ext == ".py":
            return self._exec([sys.executable, "-u", str(p), *extra], timeout)
        if ext == ".sh":
            bash = shutil.which("bash")
            if not bash:
                return "ERROR: bash not found — install Git for Windows or use PowerShell."
            return self._exec([bash, str(p), *extra], timeout)
        if ext in (".js", ".mjs", ".cjs"):
            node = shutil.which("node")
            if not node:
                return "ERROR: node not found on PATH."
            return self._exec([node, str(p), *extra], timeout)
        if ext in (".bat", ".cmd"):
            return self._exec(["cmd.exe", "/c", str(p), *extra], timeout)
        return (f"ERROR: don't know how to run '{ext}'. Supported: "
                ".ps1 .py .sh .js .bat/.cmd — or use python_run/powershell.")

    # ── MQL5 (MetaTrader 5) ──────────────────────────────────────────────

    @staticmethod
    def _find_metaeditor() -> str:
        found = shutil.which("metaeditor64.exe") or shutil.which("metaeditor.exe")
        if found:
            return found
        roots = [r"C:\Program Files", r"C:\Program Files (x86)"]
        for root in roots:
            base = Path(root)
            if not base.is_dir():
                continue
            for pattern in ("*/metaeditor64.exe", "*/*/metaeditor64.exe"):
                hits = sorted(base.glob(pattern))
                if hits:
                    return str(hits[0])
        return ""

    @staticmethod
    def _mql_include_dir() -> str:
        appdata = os.environ.get("APPDATA", "")
        if not appdata:
            return ""
        hits = sorted((Path(appdata) / "MetaQuotes" / "Terminal").glob("*/MQL5"))
        return str(hits[0]) if hits else ""

    def compile_mql5(self, file: str, timeout: int = 180) -> str:
        """Compile an .mq5 Expert Advisor with MetaEditor64 and return the log."""
        p = self._resolve(file, must_exist_script=True)
        if not p.exists():
            return f"ERROR: MQL5 file not found: {file}"
        compiler = self._find_metaeditor()
        if not compiler:
            return ("ERROR: metaeditor64.exe not found. MT5 is not installed here — "
                    "the .mq5 file is saved, but it cannot be compiled on this machine.")
        ex5 = p.with_suffix(".ex5")
        before = ex5.stat().st_mtime if ex5.exists() else 0.0
        # MetaEditor forwards /compile to an already-open IDE and exits before
        # the compile finishes, so the log must be polled. A temp path avoids
        # OneDrive locks on the workspace folder.
        log = Path(tempfile.gettempdir()) / f"mt5_{p.stem}_{os.getpid()}_{int(time.time())}.log"
        if log.exists():
            try:
                log.unlink()
            except Exception:
                pass
        argv = [compiler, f"/compile:{p}", f"/log:{log}"]
        inc = self._mql_include_dir()
        if inc:
            argv.append(f"/inc:{inc}")
        out = self._exec(argv, timeout)
        text = ""
        deadline = time.time() + min(90, max(15, int(timeout or 60)))
        while time.time() < deadline:
            if log.exists():
                try:
                    text = log.read_text(encoding="utf-16", errors="replace")
                except Exception:
                    text = log.read_text(encoding="utf-8", errors="replace")
                if "Result:" in text:
                    break
            if ex5.exists() and ex5.stat().st_mtime > before:
                time.sleep(0.4)
                if log.exists():
                    try:
                        text = log.read_text(encoding="utf-16", errors="replace")
                    except Exception:
                        pass
                break
            time.sleep(0.25)
        try:
            log.unlink()
        except Exception:
            pass
        body = text.strip()
        m = re.search(r"Result:\s*(\d+)\s+errors?,\s*(\d+)\s+warnings?", body)
        errors = int(m.group(1)) if m else None
        built = ex5.exists() and (ex5.stat().st_mtime > before or before == 0.0)
        if errors == 0 or (errors is None and built):
            size = ex5.stat().st_size if ex5.exists() else 0
            head = f"COMPILE OK: {p.name} -> {ex5}" + (f" ({size} bytes)" if size else "")
            return head + (f"\n{body}" if body else "")
        detail = body or _clean_noise(out)
        if errors is None and not built and not detail:
            return (f"COMPILE UNKNOWN: {p} — MetaEditor produced no log and no .ex5. "
                    "Open MetaTrader 5 and compile once manually, then retry.")
        return f"COMPILE FAILED: {p}\n{detail[:6000]}"
