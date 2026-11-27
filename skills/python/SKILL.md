---
name: python
description: Build and verify Python programs, scripts, APIs and data tools with the agent's own interpreter — stdlib first, run it, fix the first error.
when: Python, .py, script, automation, API client, data processing, CLI, bot
---

# Python with 1st.ANT

## Run it
- Inline: `python_run({"code": "print(sum(range(10)))"})`
- File: `python_run({"file": "scripts/tool.py"})`
- Saved file: `run_script({"path": "scripts/tool.py", "args": "--input data.csv"})`

`python_run` uses the agent's interpreter (`sys.executable`) and pip-installs a
missing module once, then retries. Do not build a venv unless the task asks.

## File shape that is easy to verify
```python
from __future__ import annotations
import argparse, json, sys
from pathlib import Path

def run(input_path: str) -> dict:
    data = json.loads(Path(input_path).read_text(encoding="utf-8"))
    return {"count": len(data), "keys": sorted(data[0]) if data else []}

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    args = ap.parse_args()
    print(json.dumps(run(args.input), indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
```
A `main() -> int` + argparse gives the agent a fast, non-interactive way to test.

## Stdlib first
- Files: `pathlib.Path`, `json`, `csv`, `sqlite3`, `zipfile`, `tarfile`
- Web: `urllib.request` for simple GET/POST; `requests`/`httpx` only when needed
- CLI: `argparse`, `sys.exit(code)`
- Dates: `datetime`, `zoneinfo`
- Retries: `time.sleep` with a cap; never infinite loops
- Concurrency: `asyncio` + `aiohttp` for many HTTP calls, `concurrent.futures` for CPU/IO

## Testing without a framework
```python
def _selftest():
    assert run("sample.json")["count"] == 3, "sample.json changed?"
    print("selftest OK")
if __name__ == "__main__":
    if "--selftest" in sys.argv:
        _selftest()
    else:
        sys.exit(main())
```
For a real test suite use `pytest` (pip-install if missing) and run
`python_run({"file": "scripts/test_x.py"})` or `run_script`.

## Errors the agent must read first
| error | usual cause |
|---|---|
| `IndentationError` / `TabError` | mixed tabs and spaces — rewrite the block with 4 spaces |
| `ModuleNotFoundError` | `python_run` auto-installs once; otherwise pass `install` |
| `TypeError: ... NoneType ...` | a function returned None; check the branch |
| `KeyError` | key name typo or missing default; use `.get` |
| `UnicodeDecodeError` | open with `encoding="utf-8", errors="replace"` |
| `PermissionError` | file open in another program, or path is a directory |
| `FileNotFoundError` | relative path is from the workspace root, not the script dir |
| `SyntaxError` with a line | copy the exact line into `edit_file` and fix it |

## Rules
- Print or return a concrete result so the run output proves it worked.
- No interactive `input()` in generated code — take flags or env vars.
- Never hard-code secrets; read env vars.
- Keep each file under ~200 lines; split modules when it grows.
- Close sockets/files (`with ...`) and set timeouts on network calls.
