"""
CTF Orchestrator — runs N CTFAgent workers concurrently.
Feed it a list of challenges; it distributes them, collects flags,
submits them, and prints a live scoreboard.
"""


from __future__ import annotations
import asyncio
import json
import time
import aiohttp
from pathlib import Path
from typing import Optional
from datetime import datetime

from core.llm       import LLMRouter
from core.ctf_agent import CTFAgent
from tools.browser  import BrowserTool


class CTFOrchestrator:
    def __init__(
        self,
        llm: LLMRouter,
        cfg: dict,
        workspace: str,
        platform: str    = "htb",
        max_workers: int = 5,
    ):
        self.llm         = llm
        self.cfg         = cfg
        self.workspace   = Path(workspace)
        self.workspace.mkdir(exist_ok=True)
        self.platform    = platform
        self.max_workers = max_workers
        self.browser     = BrowserTool(
            workspace       = str(self.workspace),
            captcha_api_key = cfg.get("captcha_api_key", ""),
            headless        = cfg.get("browser_headless", True),
        )
        self.results: list[dict]  = []
        self.scoreboard_file = self.workspace / "ctf_scoreboard.json"
        self.board = None          # live subagent panel (TTY only)

    # ── submit adapters ──────────────────────────────────────────────────

    async def _submit_htb(self, challenge_id: str, flag: str) -> str:
        result = await self.browser.htb_submit_flag(flag, challenge_id)
        return result

    async def _submit_ctfd(self, challenge_id: str, flag: str) -> str:
        base    = self.cfg.get("ctfd_url", "").rstrip("/")
        if not base:
            return f"no ctfd_url in config — flag: {flag}"
        api_key = self.cfg.get("ctfd_api_key", "")
        if api_key:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    f"{base}/api/v1/challenges/attempt",
                    json={"challenge_id": int(challenge_id), "submission": flag},
                    headers={"Authorization": f"Token {api_key}", "Content-Type": "application/json"},
                ) as resp:
                    data = await resp.json()
                    return json.dumps(data)
        else:
            return await self.browser.navigate(f"{base}/challenges#{challenge_id}")

    async def _get_submit_fn(self):
        if self.platform == "htb":
            return self._submit_htb
        elif self.platform in ("ctfd", "nahamcon", "picoctf"):
            return self._submit_ctfd
        else:
            async def _log_only(cid, flag):
                print(f"[orchestrator] FLAG for {cid}: {flag} — no submit adapter for {self.platform}")
                return "logged"
            return _log_only

    # ── scoreboard ───────────────────────────────────────────────────────

    def _print_scoreboard(self):
        self.scoreboard_file.write_text(json.dumps(self.results, indent=2), encoding="utf-8")
        print("\n" + "═" * 60)
        print(f"  1st.ANT SCOREBOARD — {datetime.now().strftime('%H:%M:%S')}")
        print("═" * 60)
        solved   = [r for r in self.results if r.get("flag")]
        unsolved = [r for r in self.results if not r.get("flag")]
        for r in solved:
            ch    = r["challenge"]
            steps = r.get("steps", "?")
            print(f"  ✓  {ch['name']:<30} {r['flag'][:40]}  ({steps} steps)")
        for r in unsolved:
            print(f"  ✗  {r['challenge']['name']:<30} unsolved")
        print(f"\n  Solved: {len(solved)}/{len(self.results)}")
        print("═" * 60 + "\n")

    # ── worker pool ──────────────────────────────────────────────────────

    async def _worker(self, worker_id: int, queue: asyncio.Queue, submit_fn):
        agent = CTFAgent(
            llm       = self.llm,
            workspace = str(self.workspace),
            cfg       = self.cfg,
            worker_id = worker_id,
        )
        while True:
            try:
                idx, challenge = queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            if self.board:
                self.board.begin(idx)
                agent.on_step = lambda msg, i=idx: self.board.note(i, msg)
            try:
                result = await agent.solve(challenge, submit_fn=submit_fn)
            except Exception as exc:
                # One agent failing must not stop the other parallel agents.
                result = {
                    "challenge": challenge,
                    "flag":      None,
                    "steps":     0,
                    "error":     f"{type(exc).__name__}: {exc}",
                }
                print(f"[orchestrator] worker {worker_id} failed on "
                      f"{challenge.get('name', challenge.get('id'))}: {exc}")
            finally:
                queue.task_done()
            self.results.append(result)
            if self.board:
                self.board.finish(
                    idx,
                    flag=result.get("flag") or "",
                    error=result.get("error", ""),
                )
            else:
                self._print_scoreboard()

    # ── scrapers ─────────────────────────────────────────────────────────

    async def scrape_htb_challenges(self) -> list[dict]:
        import os
        api_key = self.cfg.get("htb_api_key") or os.environ.get("HTB_API_KEY", "")
        if not api_key:
            print("[orchestrator] no htb_api_key — scraping via browser")
            page = await self.browser.navigate(
                "https://app.hackthebox.com/challenges",
            )
            print(page[:1000])
            return []

        challenges = []
        async with aiohttp.ClientSession() as session:
            async with session.get(
                "https://www.hackthebox.com/api/v4/challenges",
                headers={"Authorization": f"Bearer {api_key}"},
            ) as resp:
                data = await resp.json()
                for ch in data.get("challenges", []):
                    challenges.append({
                        "id":          str(ch.get("id", "")),
                        "name":        ch.get("name", ""),
                        "description": ch.get("description", ""),
                        "category":    ch.get("category_name", "misc").lower(),
                        "platform":    "htb",
                        "url":         ch.get("download", ""),
                        "files":       [ch["download"]] if ch.get("download") else [],
                        "points":      ch.get("points", 0),
                    })
        challenges.sort(key=lambda x: x.get("points", 0), reverse=True)
        return challenges

    async def scrape_ctfd_challenges(self, base_url: str) -> list[dict]:
        api_key = self.cfg.get("ctfd_api_key", "")
        headers = {}
        if api_key:
            headers["Authorization"] = f"Token {api_key}"

        challenges = []
        async with aiohttp.ClientSession() as session:
            async with session.get(
                f"{base_url.rstrip('/')}/api/v1/challenges",
                headers=headers,
            ) as resp:
                data = await resp.json()
                for ch in data.get("data", []):
                    cid = str(ch.get("id", ""))
                    async with session.get(
                        f"{base_url.rstrip('/')}/api/v1/challenges/{cid}",
                        headers=headers,
                    ) as detail_resp:
                        detail  = await detail_resp.json()
                        ch_data = detail.get("data", ch)

                    files = []
                    for f in ch_data.get("files", []):
                        files.append(f"{base_url.rstrip('/')}{f}" if f.startswith("/") else f)

                    challenges.append({
                        "id":          cid,
                        "name":        ch_data.get("name", ""),
                        "description": ch_data.get("description", ""),
                        "category":    ch_data.get("category", "misc").lower(),
                        "platform":    "ctfd",
                        "url":         ch_data.get("connection_info", ""),
                        "files":       files,
                        "points":      ch_data.get("value", 0),
                    })

        challenges.sort(key=lambda x: x.get("points", 0), reverse=True)
        return challenges

    # ── main entry ───────────────────────────────────────────────────────

    async def run(
        self,
        challenges: list[dict] = None,
        scrape: bool = False,
        ctfd_url: str = "",
    ):
        start = time.time()

        if scrape or not challenges:
            if self.platform == "htb":
                challenges = await self.scrape_htb_challenges()
            elif ctfd_url or self.cfg.get("ctfd_url"):
                url        = ctfd_url or self.cfg["ctfd_url"]
                challenges = await self.scrape_ctfd_challenges(url)

        if not challenges:
            print("[orchestrator] no challenges — pass a list or set scrape=True with API key")
            return

        print(f"\n[orchestrator] {len(challenges)} challenges — {self.max_workers} workers — go\n")

        submit_fn = await self._get_submit_fn()
        queue     = asyncio.Queue()
        for idx, ch in enumerate(challenges):
            await queue.put((idx, ch))

        # Live subagents panel (only when attached to a real terminal).
        from ui.dashboard import SubagentBoard
        if SubagentBoard.supported():
            self.board = SubagentBoard(challenges)
            self.board.render()

        ticker = None
        if self.board:
            async def _tick():
                while True:
                    await asyncio.sleep(0.2)
                    self.board.tick()
            ticker = asyncio.create_task(_tick())

        n_workers = min(self.max_workers, len(challenges))
        workers   = [
            asyncio.create_task(self._worker(i, queue, submit_fn))
            for i in range(n_workers)
        ]
        try:
            await asyncio.gather(*workers)
        finally:
            if ticker:
                ticker.cancel()
                try:
                    await ticker
                except (asyncio.CancelledError, Exception):
                    pass
            if self.board:
                self.board.stop()

        elapsed = time.time() - start
        try:
            await self.browser.close()
        except Exception:
            pass

        print(f"\n[orchestrator] done in {elapsed:.1f}s")
        usage = self.llm.key_usage()
        if usage:
            print("[orchestrator] keys used: "
                  + ", ".join(f"{name}×{calls}" for name, calls in usage))
        self._print_scoreboard()
