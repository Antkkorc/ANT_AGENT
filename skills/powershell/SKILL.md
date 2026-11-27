---
name: powershell
description: Run and write Windows PowerShell safely and non-interactively — quoting, JSON, processes, web, files.
when: Windows automation, system administration, parsing output, running .ps1 files
---

# PowerShell on Windows

Use the `powershell` tool (or `run_script` on a `.ps1`). It already runs
`-NoProfile -NonInteractive -ExecutionPolicy Bypass`, so profile scripts cannot
print banners and execution policy cannot block the script. Script text is sent
as `-EncodedCommand`, so quotes and `$` need no escaping between the agent and
PowerShell — write normal PowerShell.

## Rules that prevent hangs
- Never call `Read-Host`, `Pause`, `-Confirm`, or `Get-Credential`.
- `curl` is an alias for `Invoke-WebRequest` in Windows PowerShell. Use
  `curl.exe` explicitly in a string script, or better `Invoke-RestMethod`.
- Any command that can prompt gets `-ErrorAction Stop` and an explicit timeout.
- Prefer `pwsh` (PowerShell 7) when installed; otherwise Windows PowerShell 5.1.
  The tool picks it for you.

## Files and text
```powershell
Get-Content -Raw -LiteralPath 'workspace\notes\a.txt'
Set-Content -LiteralPath 'workspace\scripts\out.txt' -Value $text -Encoding utf8
Get-ChildItem -Recurse -File | Sort-Object Length -Descending | Select-Object -First 20
Select-String -Path '*.log' -Pattern 'ERROR' -Context 1,2
```

## JSON
```powershell
$data = Get-Content -Raw -LiteralPath 'in.json' | ConvertFrom-Json
$data.items | Where-Object { $_.status -eq 'open' } | ConvertTo-Json -Depth 5
Invoke-RestMethod -Uri 'https://api.example.com/x' -Method Get | ConvertTo-Json -Depth 6
```

## Processes
```powershell
Start-Process -FilePath 'python' -ArgumentList 'scripts\bot.py' -NoNewWindow -PassThru
Get-Process | Where-Object { $_.ProcessName -like '*mt5*' } | Select-Object Id, ProcessName
Stop-Process -Id 1234 -Force
```
Do not start background processes without a plan to stop them; the agent's
`powershell` call waits for the script to exit.

## Error handling
```powershell
$ErrorActionPreference = 'Stop'
try { ... } catch { Write-Output "FAILED: $($_.Exception.Message)"; exit 1 }
```
Exit codes are surfaced by the runner (`[exit code: N]`), so a failing script is
visible to the agent.

## Windows paths
- The working directory is the agent workspace. Relative paths work.
- Quote paths with spaces: `-LiteralPath 'C:\Program Files\...'`.
- In a double-quoted string, `$` is interpolation; use single quotes for literals.

## MT5 / MetaEditor
The compiler is `metaeditor64.exe`. The dedicated tool is `compile_mql5`; it
finds the install and returns the log. Do not use `Start-Process` on the
terminal for compiling.
