#!/usr/bin/env python3
"""
1st.ANT — Autonomous Software Engineering & Security Agent
Builds, runs and verifies real code (Python, PowerShell, MQL5, Pine, web) and
does security work. Backends: Groq (key rotation), Gemini, NVIDIA, OpenRouter,
Cloudflare and local Ollama with automatic failover.
"""

import os
import sys
import json
import asyncio
import argparse
from pathlib import Path

from core.llm        import LLMRouter, FREE_PROVIDERS
from core.planner    import Planner
from core.memory     import Memory
from core.loop       import AgentLoop
from core.intent     import classify as classify_intent
from core.monitor   import BehaviorMonitor
from core.db        import db
from ui.terminal     import TerminalUI
from tools.registry  import ToolRegistry


def _warm_wsl(cfg: dict):
    """Boot WSL in the background at startup.

    A stopped distro costs 20-30s on its first command (systemd boot), which
    used to land on the agent's first nmap/nuclei call. The keepalive process
    also stops WSL idling out between steps. setsid is required: plain
    `nohup ... &` is reaped when wsl.exe exits, so the distro shut down
    between agent steps.
    """
    if os.name != "nt" or not cfg.get("wsl_enabled"):
        return
    import subprocess
    import threading

    distro = cfg.get("wsl_distro") or ""
    argv = ["wsl"] + (["-d", distro] if distro else []) + [
        "--", "bash", "-c",
        'pgrep -a -x sleep | grep -q "28800$" || '
        'setsid -f sleep 28800 < /dev/null > /dev/null 2>&1; echo WARM']

    def go():
        try:
            subprocess.run(argv, capture_output=True, stdin=subprocess.DEVNULL,
                           timeout=180)
        except Exception:
            pass

    threading.Thread(target=go, daemon=True, name="wsl-warm").start()


def load_config(path: str = "config/config.json") -> dict:
    cfg_path = Path(path)
    if not cfg_path.exists():
        print(f"[!] Config not found at {path}. Run: python setup.py")
        sys.exit(1)
    with open(cfg_path) as f:
        return json.load(f)


async def run_ctf(args, cfg: dict, llm, ws: Path, ui):
    """Run many CTF challenges at once — one agent (and one Groq key) per task."""
    from core.orchestrator import CTFOrchestrator

    challenges = None
    if args.challenges:
        raw = json.loads(Path(args.challenges).read_text(encoding="utf-8"))
        challenges = raw.get("challenges", raw) if isinstance(raw, dict) else raw
    elif args.task:
        challenges = [{
            "id":          "cli-1",
            "name":        args.task[:60],
            "description": args.task,
            "category":    "misc",
            "platform":    args.platform,
            "url":         "",
            "files":       [],
        }]

    workers = args.workers or int(cfg.get("ctf_workers") or 0) or max(1, len(llm._groq_keys))
    if getattr(llm, "active_backend", "") == "ollama":
        # One local model on CPU: extra workers only queue on the same weights.
        workers = min(workers, max(1, int(cfg.get("ollama_max_parallel", 2) or 2)))
    orch = CTFOrchestrator(
        llm         = llm,
        cfg         = cfg,
        workspace   = str(ws),
        platform    = args.platform,
        max_workers = workers,
    )
    ui.info(f"CTF mode — platform={args.platform} workers={workers} "
            f"challenges={len(challenges) if challenges else 'scraping'}")
    await orch.run(
        challenges = challenges,
        scrape     = args.scrape or challenges is None,
        ctfd_url   = cfg.get("ctfd_url", ""),
    )


async def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(description="1st.ANT — Autonomous Software Engineering & Security Agent")
    parser.add_argument("--task",      "-t", type=str, help="Task to run non-interactively")
    parser.add_argument("--config",    "-c", type=str, default="config/config.json")
    backends = ["groq", "gemini", "openrouter", "cloudflare", "anthropic", "openai", "ollama"]
    backends += [p for p in FREE_PROVIDERS if p not in backends]
    parser.add_argument("--backend",   "-b", choices=backends + ["auto"], default="auto")
    parser.add_argument("--model",     "-m", type=str, help="Override model name")
    parser.add_argument("--workspace", "-w", type=str, default="workspace")
    parser.add_argument("--verbose",   "-v", action="store_true")
    parser.add_argument("--ctf",       action="store_true", help="Run CTF orchestrator mode")
    parser.add_argument("--workers",   type=int, default=0, help="Parallel CTF agents (default: one per Groq key)")
    parser.add_argument("--challenges", type=str, help="JSON file with CTF challenges to run in parallel")
    parser.add_argument("--platform",  type=str, default="htb", help="htb | ctfd | nahamcon | picoctf | other")
    parser.add_argument("--scrape",    action="store_true", help="Scrape challenges from the platform")
    parser.add_argument("--health",    action="store_true", help="Ping every configured API key and exit")
    parser.add_argument("--wsl-status", action="store_true", help="Report WSL connectivity status")
    args = parser.parse_args()

    cfg = load_config(args.config)
    if args.backend != "auto":
        cfg["backend"] = args.backend
    if args.model:
        cfg["model"] = args.model

    ws = Path(args.workspace)
    ws.mkdir(exist_ok=True)

    ui      = TerminalUI(verbose=args.verbose)
    memory  = Memory(workspace=str(ws))
    llm     = LLMRouter(cfg)
    # Let the router report on screen and (optionally) ask before switching provider.
    llm.ui         = ui
    llm.ask_switch = bool(cfg.get("ask_before_switch", False)) and not args.task and not args.ctf
    if args.model and args.backend == "auto":
        # -m alone: pick the provider that serves that model name
        llm.set_model_auto(args.model)
    planner = Planner(llm=llm, memory=memory)
    loop    = AgentLoop(llm=llm, planner=planner, memory=memory, ui=ui, workspace=str(ws), cfg=cfg)
    # ToolRegistry must see the config, otherwise browser_headless, wsl_enabled,
    # MCP servers, scope and MT5 settings are silently replaced by defaults.
    loop.tools = ToolRegistry(
        workspace                 = str(ws),
        ui                        = ui,
        captcha_api_key           = cfg.get("captcha_api_key", ""),
        wsl_enabled               = bool(cfg.get("wsl_enabled", False)),
        wsl_distro                = cfg.get("wsl_distro", ""),
        browser_headless          = bool(cfg.get("browser_headless", True)),
        ctfd_url                  = cfg.get("ctfd_url", ""),
        ctfd_api_key              = cfg.get("ctfd_api_key", ""),
        mcp_servers               = cfg.get("mcp_servers") or {},
        history                   = loop.history,
        graph                     = loop.graph,
        scope_enabled             = bool(cfg.get("scope_enabled", True)),
        scope_allowlist           = cfg.get("scope_allowlist") or [],
        scope_auto_allow_instances= bool(cfg.get("scope_auto_allow_instances", True)),
        mt5_enabled               = bool(cfg.get("mt5_enabled", True)),
        mt5_live_trading          = bool(cfg.get("mt5_live_trading", False)),
        mt5_max_lot               = float(cfg.get("mt5_max_lot", 0.10) or 0.10),
        mt5_magic                 = int(cfg.get("mt5_magic", 20261122) or 20261122),
    )
    _warm_wsl(cfg)
    monitor = BehaviorMonitor(workspace=str(ws))
    loop.monitor = monitor
    ui._groq_key_count   = len(llm.pools["groq"].keys)
    ui._gemini_key_count = len(llm.pools["gemini"].keys)

    try:
        await llm.init()
        ui.banner(llm.active_backend, llm.active_model)

        if args.health:
            ui.info(await llm.health_check())
            ui.info(llm.usage_report())
        elif args.wsl_status:
            from tools.shell import ShellTool
            shell = ShellTool(workspace=str(ws), wsl_enabled=cfg.get("wsl_enabled", False), wsl_distro=cfg.get("wsl_distro", ""))
            status = shell._wsl_works() if hasattr(shell, "_wsl_works") else "unknown"
            # Use the WSL report from monitor instead
            if hasattr(loop, "monitor") and loop.monitor:
                # Report WSL usage stats from the last run
                wsl_stats = loop.monitor.wsl_usage
                ui.info(f"WSL usage from last run:")
                ui.info(f"  wsl_exec calls: {wsl_stats['calls']}")
                ui.info(f"  wsl_exec failures: {wsl_stats['failures']}")
            else:
                # Direct WSL check
                import subprocess
                try:
                    result = subprocess.run(["wsl", "--list", "--quiet"], capture_output=True, text=True)
                    distros = [d.strip() for d in result.stdout.strip().split("\n") if d.strip()]
                    kali = any("kali" in d.lower() for d in distros)
                    ui.info(f"WSL status:")
                    ui.info(f"  WSL available: True")
                    ui.info(f"  Installed distros: {len(distros)}")
                    ui.info(f"  Kali distro: {kali}")
                    ui.info(f"  wsl_enabled in config: {cfg.get('wsl_enabled', False)}")
                except Exception as e:
                    ui.info(f"WSL status: error - {e}")
        elif args.ctf:
            await run_ctf(args, cfg, llm, ws, ui)
        elif args.task:
            intent = classify_intent(args.task)
            if intent.kind in ("greeting", "chat", "question"):
                await loop.talk(args.task, intent)
            else:
                await loop.run(args.task)
        else:
            await loop.interactive()

    except Exception as exc:
        ui.error(str(exc))
        return 1
    finally:
        # close the browser so Chromium can't outlive the run
        try:
            await loop.tools.aclose()
        except Exception:
            pass
        await llm.close()
        try:
            await asyncio.to_thread(db.flush)
        except Exception:
            pass

    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
