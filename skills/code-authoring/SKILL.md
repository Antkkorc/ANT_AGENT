---
name: code-authoring
description: Write, run, debug and verify real code (any language) without Docker — the workflow that prevents "can't write code" failures.
when: any task that asks for a program, script, bot, EA, strategy, tool, or automation
---

# Code authoring workflow

A code task is not finished when text appears in the chat. It is finished when
the file exists in `workspace/scripts/`, it runs or compiles, and the result was
observed in a tool output.

## 1. Load the right skill first
If the language or platform has a skill (`mql5-expert`, `pine-script`,
`powershell`, ...), call `use_skill` and read its SKILL.md plus any bundled
template before writing a line. Guessing an API is the main cause of broken code.

## 2. Write the file, never dump it in chat
- `write_file({"path": "scripts/name.ext", "content": "..."})`
- Keep each reply under ~120 lines of code. For a longer file:
  1. `write_file` with the first block (header, inputs, includes)
  2. `append_file` with the next block
  3. repeat until complete
  This avoids one giant reply timing out and losing the whole step.

## 3. Run / compile it
| language | tool |
|---|---|
| Python | `python_run({"file": "scripts/x.py"})` |
| PowerShell | `powershell({"file": "scripts/x.ps1"})` or `run_script` |
| any saved script | `run_script({"path": "scripts/x.py", "args": "--flag"})` |
| MQL5 EA | `compile_mql5({"file": "scripts/x.mq5"})` |
| MT5 data/trading | `mt5_status` → `mt5_rates` → `mt5_order` / `mt5_close` |
| other / CLI | `shell` or `wsl_exec` |

## 4. Read the actual error
The tool output contains the traceback / compiler log. Take the FIRST error with
a file and line number, not the last one.

## 5. Fix with edit_file, not a rewrite
```
edit_file({"path": "scripts/x.py", "old": "<exact old block>", "new": "<fixed block>"})
```
`old` must match the file byte-for-byte (copy it from `read_file`). If it is not
found, re-read the file — do not guess. Rewrite only when the design is wrong.

## 6. Verify the outcome
- Python: run again, print a sample result, assert the expected values.
- PowerShell: run again and show the printed objects.
- MQL5/Pine: a clean compile is the minimum; state that it needs a strategy
  tester run for performance proof.
- Iterate at most 5 times. If the same error repeats, re-read the docs/skill and
  change the approach instead of patching the same line.

## 7. Report
Summary = file path + what it does + how it was verified (command and result).
Never claim "it works" without the run output that shows it.

## Language-specific notes
- Python: prefer stdlib; only pip-install when the import error says so
  (`python_run` retries once automatically after `pip install`).
- Windows: `python` may be a Microsoft Store stub — use `python_run`, which
  runs the same interpreter as the agent (`sys.executable`).
- Long-running programs (servers, watchers): add a `--once`/`--selftest` path so
  verification is fast and does not hang the task.
- Never run destructive commands (`rm -rf`, disk formatting) from generated code.
