"""
Planner — decomposes complex tasks into subtasks,
tracks completion, feeds context to the loop.
"""


from __future__ import annotations
import re
from typing import List, Optional
from core.llm import LLMRouter
from core.memory import Memory


PLAN_SYSTEM = """You write a short numbered checklist for an autonomous engineer and
security agent.
Rules:
- 3 to 6 steps, one line each, imperative, concrete.
- No preamble, no closing remarks, no explanation. Numbered lines only.
- The first step must be a real tool action (read, list, open, run), never "understand".
- Coding tasks: write the file, run or compile it, read the first error, fix, verify.
- Security tasks: recon, analyze, act, prove the result.
Examples:
Coding:
1. Read the task and pick the files to create under scripts/
2. Write the first file with write_file
3. Run it with python_run and read the first error
4. Fix the error with edit_file and run again
5. Verify the output and report the file path
Security:
1. List the targets/challenges and pick the first one
2. Open it and read the description
3. Run the matching tool against the target
4. Submit the flag and move to the next one
"""

_MAX_STEPS = 8


def _trivial(task: str) -> bool:
    t = (task or "").strip().lower()
    return len(t) <= 2 or t in {
        "hi", "hey", "yo", "hello", "sup", "test", "ok", "okay", "k",
        "thanks", "thx", "ty", "yes", "no", "yeah", "nah", "cool", "nice",
        "lol", "hmm",
    }


class Planner:
    def __init__(self, llm: LLMRouter, memory: Memory):
        self.llm    = llm
        self.memory = memory

    async def decompose(self, task: str, allow_switch: bool = False) -> List[str]:
        """Break a task into steps. Returns list of step strings.

        The planner runs in the background of a real task, so by default it stays
        on the configured provider (allow_switch=False): a planning call must
        never change which model the agent itself is using. Greetings and stray
        keystrokes skip the LLM entirely."""
        if _trivial(task):
            return []
        try:
            budget = float(self.llm.cfg.get("planner_timeout_seconds", 90) or 90)
        except (TypeError, ValueError):
            budget = 90.0
        response = await self.llm.chat(
            [{"role": "user", "content": f"Task: {task}"}],
            system=PLAN_SYSTEM,
            temperature=0.1,
            allow_switch=allow_switch,
            timeout=budget,
        )
        steps: List[str] = []
        for line in (response or "").strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            if not (line[0].isdigit() or line.startswith(("-", "*", "•"))):
                # tolerate a prose intro before the list
                if steps:
                    break
                continue
            clean = re.sub(r"^[\d\.\)\-\*•\s]+", "", line).strip()
            if len(clean) < 4:
                continue
            steps.append(clean[:160])
            if len(steps) >= _MAX_STEPS:
                break
        return steps

    async def suggest_next(
        self, task: str, completed: List[str], findings: str
    ) -> Optional[str]:
        """Given what's done and findings, suggest the next action."""
        if _trivial(task):
            return None
        prompt = (
            f"Task: {task}\n\nCompleted steps:\n"
            + "\n".join(f"- {s}" for s in completed)
            + f"\n\nCurrent findings:\n{findings}"
            + "\n\nWhat is the single most important next step? Output one sentence only."
        )
        response = await self.llm.chat(
            [{"role": "user", "content": prompt}],
            temperature=0.2,
            allow_switch=False,
            timeout=30,
        )
        return response.strip()
