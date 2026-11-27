"""Behavior monitor for 1st.ANT — tracks tool usage, reasoning, and WSL status.

Adds observability so the operator can see:
- Which tools were used and when
- The LLM's reasoning/thought for each step
- WSL execution stats and failures
- Focus guard interventions
- Model switches and health
"""

from __future__ import annotations
import json
import time
import os
from pathlib import Path
from datetime import datetime

from core.redact import redact


def _scrub(value):
    """Strip credentials from anything about to hit the JSONL log."""
    if isinstance(value, dict):
        return {k: ("<redacted>" if str(k).lower() in (
            "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
            "authorization", "cookie", "session", "sessionid") else _scrub(v))
            for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    if isinstance(value, str):
        return redact(value)
    return value


class BehaviorMonitor:
    """Tracks agent behavior for post-run analysis and debugging."""

    def __init__(self, workspace: str = "workspace"):
        self.workspace = Path(workspace)
        self.workspace.mkdir(exist_ok=True)
        self.log_file = self.workspace / "behavior_log.jsonl"
        self.log = []

        # Stats
        self.tools_used: dict[str, int] = {}
        self.tool_timings: dict[str, list[float]] = {}
        self.model_usage: dict[str, int] = {}
        self.wsl_usage: dict[str, int] = {"calls": 0, "failures": 0}
        self.focus_guard_interventions: int = 0
        self.loop_detections: int = 0
        self.model_switches: int = 0
        self.refusals: int = 0
        self.parse_misses: int = 0
        self.total_steps = 0
        self.start_time: float | None = None
        self.end_time: float | None = None

    # ── entry/exit ──────────────────────────────────────────────────────

    def start_run(self, task: str) -> None:
        self.log_start = datetime.now().isoformat()
        self.total_steps = 0
        self.tools_used = {}
        self.tool_timings = {}
        self.model_usage = {}
        self.focus_guard_interventions = 0
        self.loop_detections = 0
        self.model_switches = 0
        self.refusals = 0
        self.parse_misses = 0
        self.wsl_usage = {"calls": 0, "failures": 0}
        self.start_time = time.monotonic()
        self.log = []

        # Write header entry
        self._write({
            "type": "run_start",
            "task": task,
            "timestamp": self.log_start,
        })

    def end_run(self, outcome: str) -> None:
        self.end_time = time.monotonic()
        self._write({
            "type": "run_end",
            "outcome": outcome,
            "duration_s": round(self.end_time - self.start_time, 2) if self.start_time else 0,
            "total_steps": self.total_steps,
        })
        self._flush()

    def step_start(self, step: int, max_steps: int, tool: str | None = None) -> None:
        self.total_steps = step
        self._write({
            "type": "step_start",
            "step": step,
            "max_steps": max_steps,
            "tool": tool,
            "timestamp": datetime.now().isoformat(),
        })

    def step_result(
        self,
        tool: str,
        args: dict,
        result: str,
        thought: str | None = None,
        wsl_used: bool = False,
        guard_intervention: bool = False,
        model: str | None = None,
    ) -> None:
        """Record a tool call result with full context."""
        self.tools_used[tool] = self.tools_used.get(tool, 0) + 1

        # Time tracking
        if tool not in self.tool_timings:
            self.tool_timings[tool] = []
        # We'll track timing externally; just record here

        # Model usage
        if model:
            self.model_usage[model] = self.model_usage.get(model, 0) + 1

        # WSL usage
        if wsl_used:
            self.wsl_usage["calls"] += 1

        # Focus guard
        if guard_intervention:
            self.focus_guard_interventions += 1

        self._write(
            {
                "type": "step_result",
                "step": self.total_steps,
                "tool": tool,
                "args": json.dumps(args, sort_keys=True)[:500] if args else "",
                "result_summary": str(result)[:300] if result else "",
                "thought": thought or "",
                "wsl_used": wsl_used,
                "guard_intervention": guard_intervention,
                "model": model or "",
                "timestamp": datetime.now().isoformat(),
            }
        )

        # Append to in-memory list for JSONL
        self.log.append(
            {
                "type": "step_result",
                "step": self.total_steps,
                "tool": tool,
                "args": args,
                "result": str(result)[:500],
                "thought": thought or "",
                "wsl_used": wsl_used,
                "guard_intervention": guard_intervention,
                "model": model or "",
                "timestamp": datetime.now().isoformat(),
            }
        )

    def record_loop_detection(self, tool: str, count: int) -> None:
        self.loop_detections += 1
        self._write(
            {
                "type": "loop_detection",
                "tool": tool,
                "repeat_count": count,
                "timestamp": datetime.now().isoformat(),
            }
        )

    def record_focus_guard(self, message: str) -> None:
        self.focus_guard_interventions += 1
        self._write(
            {
                "type": "focus_guard",
                "message": message,
                "timestamp": datetime.now().isoformat(),
            }
        )

    def record_model_switch(self, from_backend: str, from_model: str, to_backend: str, to_model: str) -> None:
        self.model_switches += 1
        self._write(
            {
                "type": "model_switch",
                "from": f"{from_backend}/{from_model}",
                "to": f"{to_backend}/{to_model}",
                "timestamp": datetime.now().isoformat(),
            }
        )

    def record_refusal(self, model: str, reason: str | None = None) -> None:
        self.refusals += 1
        self._write(
            {
                "type": "refusal",
                "model": model,
                "reason": reason or "",
                "timestamp": datetime.now().isoformat(),
            }
        )

    def record_parse_miss(self, raw_response: str) -> None:
        self.parse_misses += 1
        self._write(
            {
                "type": "parse_miss",
                "raw": raw_response[:300] if raw_response else "",
                "timestamp": datetime.now().isoformat(),
            }
        )

    # ── WSL diagnostics ────────────────────────────────────────────────

    def report_wsl_status(self, wsl_enabled: bool, wsl_distro: str | None = None) -> dict:
        """Check WSL availability and return a status report."""
        result: dict = {
            "wsl_enabled_in_config": wsl_enabled,
            "wsl_distro": wsl_distro or "",
            "wsl_available": False,
            "kali_available": False,
            "wsl_cmd_works": False,
            "notes": [],
        }

        # Check if wsl command exists
        wsl_found = os.system("wsl --list --quiet >nul 2>&1")
        result["wsl_available"] = wsl_found == 0

        if result["wsl_available"]:
            # List distros
            list_result = os.popen("wsl --list --quiet").read().strip()
            distros = [d.strip() for d in list_result.split("\n") if d.strip()]
            result["installed_distros"] = distros

            # Check for Kali specifically
            result["kali_available"] = any("kali" in d.lower() for d in distros)

            # Test a simple command
            test_cmd = 'wsl -e echo "test" 2>&1'
            test_result = os.popen(test_cmd).read().strip()
            result["wsl_cmd_works"] = "test" in test_result.lower() or "WSL" in test_result

            if result["kali_available"]:
                result["notes"].append("Kali Linux distro is available")
            else:
                result["notes"].append("No Kali distro — default WSL distro will be used")

            if result["wsl_cmd_works"]:
                result["notes"].append("WSL command execution works")
            else:
                result["notes"].append("WSL command execution has issues")

        if not wsl_enabled:
            result["notes"].append("WSL disabled in config — set wsl_enabled: true to enable")
        if not wsl_distro:
            result["notes"].append("No WSL distro specified — using default distro")

        return result

    # ── summary ────────────────────────────────────────────────────────

    def generate_summary(self) -> str:
        """Generate a human-readable behavior summary."""
        lines = [
            "=" * 60,
            "1st.ANT BEHAVIOR MONITOR SUMMARY",
            "=" * 60,
            f"Task: {getattr(self, '_last_task', 'unknown')}",
            f"Duration: {self._duration_str()}",
            f"Total steps: {self.total_steps}",
            "",
            "TOOL USAGE:",
        ]

        for tool, count in sorted(self.tools_used.items(), key=lambda x: -x[1]):
            timing = self.tool_timings.get(tool, [])
            avg_time = sum(timing) / len(timing) if timing else 0
            lines.append(f"  {tool:30s} {count:3d} calls  avg {avg_time:.1f}s")

        lines += [
            "",
            "MODEL USAGE:",
        ]
        for model, count in sorted(self.model_usage.items(), key=lambda x: -x[1]):
            lines.append(f"  {model:30s} {count:3d} calls")

        lines += [
            "",
            "WSL USAGE:",
            f"  wsl_exec calls: {self.wsl_usage['calls']}",
            f"  wsl_exec failures: {self.wsl_usage['failures']}",
            "",
            "INTERVENTIONS:",
            f"  Focus guard interventions: {self.focus_guard_interventions}",
            f"  Loop detections: {self.loop_detections}",
            f"  Model switches: {self.model_switches}",
            f"  Refusals: {self.refusals}",
            f"  Parse misses: {self.parse_misses}",
            "",
            "DURATION:",
            f"  {self._duration_str()}",
            "=" * 60,
        ]

        return "\n".join(lines)

    def _duration_str(self) -> str:
        if self.start_time and self.end_time:
            return f"{self.end_time - self.start_time:.1f}s"
        return "N/A"

    # ── internal ────────────────────────────────────────────────────────

    def _write(self, entry: dict) -> None:
        """Write a single entry to the log file (secrets scrubbed first)."""
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(_scrub(entry)) + "\n")

    def _flush(self) -> None:
        """Ensure all logs are flushed to disk."""
        pass  # already written per-entry

    def save_last_task(self, task: str) -> None:
        """Remember the last task for the summary."""
        self._last_task = task