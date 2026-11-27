"""
CTF kit — the practical side of a competition:

  download            fetch a file (uses the logged-in browser cookies)
  extract             unzip / untar / gunzip into the workspace
  archive             zip files back up
  list_archive        inspect an archive without unpacking
  ctf_challenges      live CTFd challenge board (name, id, points, files)
  ctf_files           download every attachment of one challenge
  ctf_submit          submit a flag to CTFd and report accepted/incorrect

Works with any CTFd-based platform (NahamCon, picoCTF-style, most HTB CTFs);
falls back to the configured api key when the browser has no session.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import re
import os
import shutil
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse, unquote, quote

import aiohttp

from core.workspace import Workspace


UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")


class CTFKit:
    def __init__(
        self,
        workspace: str = "workspace",
        browser=None,
        ctfd_url: str = "",
        api_key: str = "",
    ):
        self.workspace = Path(workspace).resolve()
        self.workspace.mkdir(exist_ok=True)
        self.browser   = browser
        self.ctfd_url  = (ctfd_url or "").rstrip("/")
        self.api_key   = api_key or ""
        self._session: Optional[aiohttp.ClientSession] = None
        self.store     = Workspace(self.workspace)

    # ── plumbing ────────────────────────────────────────────────────────
    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                headers={"User-Agent": UA},
                cookie_jar=aiohttp.DummyCookieJar(),   # cookies are passed per-request
            )
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    def _tl(self, path: str) -> Path:
        """Resolve a path, keeping relative paths inside the workspace."""
        p = Path(path)
        parts = p.parts
        if parts and parts[0].lower() == self.workspace.name.lower():
            p = Path(*parts[1:]) if len(parts) > 1 else Path(".")
        return p if p.is_absolute() else (self.workspace / p)

    async def _cookies(self, url: str) -> Dict[str, str]:
        """Reuse the browser session so authenticated CTFd downloads work."""
        if self.browser is None:
            return {}
        try:
            await self.browser._ensure_browser()
            ctx = getattr(self.browser, "_context", None)
            if ctx is None:
                return {}
            raw = await ctx.cookies([f"{urlparse(url).scheme}://{urlparse(url).netloc}"])
            return {c["name"]: c["value"] for c in raw}
        except Exception:
            return {}

    def _auth_headers(self, url: str, cookies: Optional[Dict[str, str]]) -> Dict[str, str]:
        headers = {"User-Agent": UA}
        if cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        if self.api_key and url.startswith(self.ctfd_url or "\0"):
            headers["Authorization"] = f"Token {self.api_key}"
        return headers

    def _base(self, url: str = "") -> str:
        base = (url or self.ctfd_url or "").rstrip("/")
        if base.endswith("/challenges"):
            base = base[: -len("/challenges")]
        return base

    # ── files ───────────────────────────────────────────────────────────
    async def _browser_download(self, url: str, dest: Path) -> Optional[str]:
        """Fetch a file through the browser's own HTTP client.

        Challenge attachments sit behind the site's Cloudflare clearance and
        session; aiohttp with copied cookies gets 401. The browser context's
        request carries both and returns the raw bytes."""
        if self.browser is None:
            return None
        try:
            await self.browser._ensure_browser()
            ctx = getattr(self.browser, "_context", None)
            if ctx is None:
                return None
            resp = await ctx.request.get(url, timeout=60000, fail_on_status_code=False)
            if resp.status != 200:
                return f"ERROR: HTTP {resp.status} downloading {url} (browser)"
            data = await resp.body()
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            self.store.record(dest, kind="download", url=url)
            kind = "archive" if zipfile.is_zipfile(dest) or tarfile.is_tarfile(dest) else "file"
            return f"Saved {len(data)} bytes -> {dest}\nDetected: {kind}\nUse extract with path '{dest}'"
        except Exception as e:
            return f"ERROR (browser) downloading {url}: {e}"

    async def _scrape_file_links(self) -> List[str]:
        """Attachment URLs visible on the page the browser currently shows."""
        if self.browser is None:
            return []
        try:
            await self.browser._ensure_browser()
            raw = await self.browser._page.evaluate(
                """() => {
                    const out = new Set();
                    const push = (u) => {
                        if (!u) return;
                        try { out.add(new URL(u, location.href).href); } catch (e) {}
                    };
                    for (const a of document.querySelectorAll('a[href]')) push(a.href);
                    for (const el of document.querySelectorAll('[data-url],[data-href]')) {
                        push(el.getAttribute('data-url')); push(el.getAttribute('data-href'));
                    }
                    return [...out];
                }"""
            )
        except Exception:
            return []
        keep = ("/files/", "/file/", "/attachment", "/download", "/static/",
                ".zip", ".tar", ".gz", ".7z", ".pdf", ".txt", ".png", ".jpg", ".py")
        return [u for u in (raw or [])
                if isinstance(u, str) and any(k in u.lower() for k in keep)][:20]

    async def download(self, url: str, path: str = "", filename: str = "") -> str:
        """Download a URL into the vault (workspace/downloads by default),
        reusing browser cookies."""
        if not url:
            return "ERROR: url is required"
        dest_name = filename or unquote(os.path.basename(urlparse(url).path)) or "download.bin"
        dest = self._tl(path) if path else self.store.next_path("downloads", dest_name)
        if dest.is_dir():
            dest = dest / dest_name
        dest.parent.mkdir(parents=True, exist_ok=True)

        cookies = await self._cookies(url)
        session = await self._get_session()
        try:
            async with session.get(
                url,
                headers=self._auth_headers(url, cookies),
                timeout=aiohttp.ClientTimeout(total=180),
                allow_redirects=True,
            ) as r:
                if r.status != 200:
                    # 401/403 here is the normal Cloudflare+session case: retry in-browser.
                    via_browser = await self._browser_download(url, dest)
                    if via_browser and not str(via_browser).startswith("ERROR"):
                        return via_browser
                    return via_browser or f"ERROR: HTTP {r.status} downloading {url}"
                cd = r.headers.get("content-disposition", "")
                if "filename=" in cd and not path and not filename:
                    hinted = cd.split("filename=")[-1].strip('"; ')
                    if hinted:
                        dest = self.workspace / os.path.basename(hinted)
                written = 0
                with open(dest, "wb") as f:
                    async for chunk in r.content.iter_chunked(65536):
                        f.write(chunk)
                        written += len(chunk)
        except Exception as e:
            via_browser = await self._browser_download(url, dest)
            if via_browser and not str(via_browser).startswith("ERROR"):
                return via_browser
            return f"ERROR downloading {url}: {e}"
        kind = "archive" if zipfile.is_zipfile(dest) or tarfile.is_tarfile(dest) else "file"
        # An HTML page saved with a .bin name means the URL was a page, not a file.
        if kind == "file" and dest.suffix.lower() not in (".html", ".htm"):
            try:
                head = dest.read_bytes()[:400].lstrip().lower()
                if head.startswith(b"<!doctype html") or head.startswith(b"<html"):
                    dest.unlink(missing_ok=True)
                    return (f"ERROR: {url} returned an HTML page, not a file — that link "
                            "is a challenge page, not an attachment. Open the challenge in "
                            "the browser and read it for its download control.")
            except Exception:
                pass
        self.store.record(dest, kind="download", url=url)
        return f"Saved {written} bytes -> {dest}\nDetected: {kind}\nUse extract with path '{dest}'"

    async def extract(self, archive: str, dest: str = "") -> str:
        """Extract zip / tar.{gz,bz2,xz} / gz archives safely."""
        src = self._tl(archive)
        if not src.exists():
            return f"ERROR: {src} not found"
        out = self._tl(dest) if dest else src.parent / (src.stem or "extracted")
        out.mkdir(parents=True, exist_ok=True)
        names: List[str] = []
        try:
            if zipfile.is_zipfile(src):
                with zipfile.ZipFile(src) as z:
                    for info in z.infolist():
                        target = (out / info.filename).resolve()
                        if not str(target).startswith(str(out.resolve())):
                            continue  # zip-slip guard
                        z.extract(info, out)
                        names.append(info.filename)
            elif tarfile.is_tarfile(src):
                with tarfile.open(src) as t:
                    for member in t.getmembers():
                        target = (out / member.name).resolve()
                        if not str(target).startswith(str(out.resolve())):
                            continue
                        t.extract(member, out)
                        names.append(member.name)
            elif src.suffix.lower() == ".gz":
                target = out / src.stem
                with gzip.open(src, "rb") as fin, open(target, "wb") as fout:
                    shutil.copyfileobj(fin, fout)
                names.append(target.name)
            else:
                return (f"ERROR: unrecognised archive {src.name}. "
                        f"Try shell: 7z x '{src}' -o'{out}'  or  unzip '{src}' -d '{out}'")
        except Exception as e:
            return f"ERROR extracting {src}: {e}"
        listing = "\n".join(f"  {n}" for n in names[:40])
        more = f"\n  … {len(names) - 40} more" if len(names) > 40 else ""
        return f"Extracted {len(names)} entries to {out}\n{listing}{more}"

    async def list_archive(self, archive: str) -> str:
        """List archive contents without extracting."""
        src = self._tl(archive)
        if not src.exists():
            return f"ERROR: {src} not found"
        rows: List[str] = []
        try:
            if zipfile.is_zipfile(src):
                with zipfile.ZipFile(src) as z:
                    for i in z.infolist():
                        rows.append(f"  {i.file_size:>10}  {i.filename}")
            elif tarfile.is_tarfile(src):
                with tarfile.open(src) as t:
                    for m in t.getmembers():
                        rows.append(f"  {m.size:>10}  {m.name}")
            else:
                return f"ERROR: {src.name} is not a zip/tar archive"
        except Exception as e:
            return f"ERROR reading {src}: {e}"
        return f"{src} — {len(rows)} entries\n" + "\n".join(rows[:80])

    async def archive(self, paths: Any, filename: str = "bundle.zip") -> str:
        """Zip one or more files/directories from the workspace."""
        if isinstance(paths, str):
            paths = [paths]
        dest = self._tl(filename)
        dest.parent.mkdir(parents=True, exist_ok=True)
        count = 0
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
            for raw in paths:
                p = self._tl(raw)
                if p.is_dir():
                    for f in p.rglob("*"):
                        if f.is_file():
                            z.write(f, f.relative_to(p.parent))
                            count += 1
                elif p.is_file():
                    z.write(p, p.name)
                    count += 1
                else:
                    return f"ERROR: {p} not found"
        return f"Created {dest} ({count} files, {dest.stat().st_size} bytes)"

    # ── HackingHub platforms (NahamCon 2026, app.hackinghub.io) ─────────
    HH_API = "https://api.hackinghub.io"

    async def _hh(self, url: str, headers: dict = None, method: str = "GET", body: str = None):
        """HTTP through the signed-in browser: keeps cookies AND the site's
        Cloudflare bot clearance (plain curl gets error 1010 here). -> (status, obj)"""
        if self.browser is None or not hasattr(self.browser, "fetch"):
            return 0, "ERROR: this platform requires the real browser; none is available"
        raw = await self.browser.fetch(url, method=method, headers=headers or {}, body=body)
        try:
            env = json.loads(raw)
        except Exception:
            return 0, f"ERROR: non-JSON browser reply: {str(raw)[:200]}"
        status = int(env.get("status") or 0)
        text   = env.get("body") or ""
        try:
            return status, json.loads(text)
        except Exception:
            return status, text

    async def _hh_init(self, base: str):
        """Resolve platform_id + event slug for whatever HackingHub CTF this is."""
        p      = urlparse(base)
        origin = f"{p.scheme}://{p.netloc}"
        # The API is cross-origin with CORS bound to the CTF site: sit on that origin first.
        try:
            await self.browser._ensure_browser()
            current = getattr(self.browser._page, "url", "") or ""
            if not current.startswith(origin):
                await self.browser.navigate(origin + "/", wait_for="domcontentloaded")
        except Exception:
            pass
        status, plat = await self._hh(f"{self.HH_API}/platform?origin={origin}")
        if status != 200 or not isinstance(plat, dict):
            raise RuntimeError(f"platform lookup failed (HTTP {status}): {str(plat)[:160]}")
        pid = plat.get("platform_id", "")
        ev  = ((plat.get("settings") or {}).get("event_url") or "").rstrip("/")
        parts = [x for x in p.path.split("/") if x]
        slug = ev.split("/")[-1] if ev else (parts[-1] if "ctf" in parts else "")
        return origin, pid, slug, plat

    @staticmethod
    def _parse_cards(text: str) -> list:
        """Pull challenge cards out of a rendered SPA board.

        HackingHub renders each hub as: category / name / "N out of M flags" /
        "X / Y pts earned" (plus [COMPLETED] when finished)."""
        lines = [l.strip() for l in (text or "").split("\n")]
        cards, seen = [], set()
        for i, line in enumerate(lines):
            m = re.match(r"^(\d+)\s+out of\s+(\d+)\s+flag", line, re.I)
            if not m or i < 1:
                continue
            name = lines[i - 1]
            cat  = lines[i - 2] if i >= 2 else ""
            if not name or len(name) > 80 or name in seen:
                continue
            seen.add(name)
            done = (m.group(1) == m.group(2)) or "COMPLETED" in line.upper()
            cards.append({"name": name, "category": cat,
                          "solved": done,
                          "flags": f"{m.group(1)}/{m.group(2)}"})
        return cards

    async def _scrape_board(self, event_url: str) -> str:
        """Read the board the browser is actually rendering (works when the JSON
        API wants a token the page holds in memory)."""
        if self.browser is None:
            return ""
        await self.browser.navigate(event_url, wait_for="networkidle")
        await asyncio.sleep(1.5)   # let the SPA finish painting the cards
        text = await self.browser.get_page_text()
        cards = self._parse_cards(text)
        if not cards:
            return ""
        solved = sum(1 for c in cards if c["solved"])
        state = {"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "url": event_url,
                 "platform": "hackinghub-dom", "challenges": cards}
        (self.workspace / "ctf_state.json").write_text(
            json.dumps(state, indent=2), encoding="utf-8")
        rows = [f"{'[x]' if c['solved'] else '[ ]'} {c['category']:<10} {c['flags']:>5} flags  {c['name']}"
                for c in cards]
        return (f"CTF board {event_url} - {len(cards)} challenges "
                f"({solved} solved, {len(cards) - solved} open) - read from the page, "
                f"saved to ctf_state.json\n" + "\n".join(rows))

    @staticmethod
    def _rows(obj) -> list:
        """Find the challenge list inside an unknown JSON shape."""
        best: list = []
        def walk(node):
            nonlocal best
            if isinstance(node, list):
                dicts = [x for x in node if isinstance(x, dict)]
                if dicts and any("name" in x or "title" in x for x in dicts) and len(dicts) > len(best):
                    best = dicts
                for x in node:
                    walk(x)
            elif isinstance(node, dict):
                for v in node.values():
                    walk(v)
        walk(obj)
        return best

    @staticmethod
    def _solved(row: dict) -> bool:
        for k in ("solved", "solved_by_me", "completed", "is_solved", "done"):
            if row.get(k) is True:
                return True
        return str(row.get("status", "")).lower() in ("solved", "correct", "completed", "done")

    def _fmt_rows(self, base: str, rows: list, extra: str = "") -> str:
        lines, solved = [], 0
        for r in rows:
            cid   = r.get("id") or r.get("content_id") or r.get("slug") or "?"
            name  = r.get("name") or r.get("title") or "?"
            cat   = str(r.get("category") or r.get("type") or "")
            pts   = r.get("points") or r.get("value") or 0
            files = r.get("files") or r.get("downloads") or r.get("attachments") or []
            ok    = self._solved(r)
            solved += 1 if ok else 0
            lines.append(
                f"{'[x]' if ok else '[ ]'} [{cid}] {cat:<14} {pts:>4}pts  {name}"
                + (f"  ({len(files)} file(s))" if files else "")
            )
        return (f"CTF board {base} - {len(rows)} challenges "
                f"({solved} solved, {len(rows) - solved} open){extra}\n" + "\n".join(lines))

    # ── CTFd platform ───────────────────────────────────────────────────
    async def _get_json(self, url: str, base: str) -> Dict[str, Any]:
        cookies = await self._cookies(base)
        session = await self._get_session()
        async with session.get(
            url, headers=self._auth_headers(base, cookies),
            timeout=aiohttp.ClientTimeout(total=45),
        ) as r:
            txt = await r.text()
        if r.status != 200:
            raise RuntimeError(f"HTTP {r.status} from {url}: {txt[:200]}")
        return json.loads(txt)

    async def ctf_challenges(self, url: str = "") -> str:
        """Fetch the LIVE challenge board - CTFd JSON API, else HackingHub."""
        base = self._base(url)
        if not base:
            return ('ERROR: no CTF url. Pass {"url": "https://ctf.nahamcon.com/ctf/nahamcon-2026"}')

        # 1) CTFd-style JSON API
        try:
            data = await self._get_json(f"{base}/api/v1/challenges", base)
            rows = (data or {}).get("data") or []
            if rows:
                state = {"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "url": base,
                         "platform": "ctfd", "challenges": rows}
                (self.workspace / "ctf_state.json").write_text(
                    json.dumps(state, indent=2), encoding="utf-8")
                return self._fmt_rows(base, rows, " - saved to ctf_state.json")
        except Exception:
            pass   # not CTFd (or not signed in) - try the SPA platform below

        # 2) HackingHub platforms (NahamCon 2026 and friends)
        try:
            origin, pid, slug, _plat = await self._hh_init(base)
        except Exception as e:
            return (f"ERROR reading challenge board: {e}\n"
                    "Open the site in the browser, sign in, then retry.")
        if not slug:
            return f"ERROR: could not find the CTF event slug on {base}."
        event_url = f"{origin}/ctf/{slug}"
        hdr = {"X-Platform-Id": pid, "Origin": origin}
        status, contents = await self._hh(f"{self.HH_API}/ctf/{slug}/contents2", hdr)
        if status == 401:
            # The page itself renders the board with the session it holds.
            try:
                scraped = await self._scrape_board(event_url)
            except Exception:
                scraped = ""
            if scraped:
                return scraped
            return ("NOT SIGNED IN (HTTP 401) - the board is behind the login. Do this now, in order:\n"
                    f"1. browser_navigate {{\"url\": \"{event_url}\"}}\n"
                    "2. browser_click {\"selector\": \"Sign In\"} then click the GitHub button\n"
                    "3. browser_login on the GitHub form (username + password), let the operator approve 2FA\n"
                    "4. call ctf_challenges again - it reuses the signed-in browser session")
        if status != 200:
            return f"ERROR reading challenge board (HTTP {status}): {str(contents)[:300]}"
        rows = self._rows(contents)
        if not rows:
            return f"Board returned no challenges: {str(contents)[:400]}"
        state = {"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "url": base,
                 "platform": "hackinghub", "slug": slug, "challenges": rows}
        (self.workspace / "ctf_state.json").write_text(
            json.dumps(state, indent=2), encoding="utf-8")
        return self._fmt_rows(base, rows, " - saved to ctf_state.json")

    async def _files_from_open_page(self, challenge_id: str = "", name: str = "") -> str:
        """Fallback for HTTP 401 / API rows without files: take the attachment
        links off the challenge page the browser already has open and download
        them through the browser session."""
        links = await self._scrape_file_links()
        if not links:
            return ("ERROR: no attachment links found on the open page. Sign in through "
                    "the browser (GitHub button) AND open the challenge itself, then retry.")
        out = self.store.challenge_dir(f"chal_{challenge_id or 'files'}")
        out.mkdir(parents=True, exist_ok=True)
        results: List[str] = []
        for link in links:
            fname = unquote(os.path.basename(urlparse(link).path)) or "file.bin"
            results.append(await self.download(link, path=str(out / fname)))
        return (f"Challenge {challenge_id or ''} '{name or ''}' files -> {out} "
                f"(taken from the open page)\n" + "\n".join(results))

    async def ctf_files(self, challenge_id: str = "", url: str = "", dest: str = "") -> str:
        """Download every attachment belonging to one challenge.
        challenge_id may be an int id or a platform UUID/slug — kept as text."""
        base = self._base(url)
        target, files = None, []

        try:
            data = await self._get_json(f"{base}/api/v1/challenges", base)
            target = next((c for c in (data.get("data") or [])
                           if str(c.get("id")) == str(challenge_id)), None)
            if target:
                files = target.get("files") or []
        except Exception:
            target = None

        if target is None:
            try:
                origin, pid, slug, _plat = await self._hh_init(base)
                base = origin
                status, contents = await self._hh(
                    f"{self.HH_API}/ctf/{slug}/contents2",
                    {"X-Platform-Id": pid, "Origin": origin})
                if status == 401:
                    return await self._files_from_open_page(challenge_id)
                rows = self._rows(contents)
                target = next((c for c in rows
                               if str(c.get("id") or c.get("content_id")) == str(challenge_id)), None)
                if target is None:
                    return f"ERROR: challenge id {challenge_id} not in the board"
                files = (target.get("files") or target.get("downloads")
                         or target.get("attachments") or [])
            except Exception as e:
                return f"ERROR: {e}"

        name_of = (target or {}).get("name") or (target or {}).get("title")
        if not files:
            # The API often omits attachment URLs; the open challenge page still
            # lists them, and those links work with the browser's session.
            scraped = await self._files_from_open_page(challenge_id, name_of)
            if "ERROR" not in scraped[:40]:
                return scraped
            return (f"Challenge {challenge_id} '{name_of}' has no attachment files in the API "
                    "and none were visible on the page.\n"
                    "If the challenge page shows a download control, open the challenge in "
                    "the browser (browser_click its card), then call ctf_files again.")
        out = self._tl(dest) if dest else self.store.challenge_dir(f"chal_{challenge_id}")
        out.mkdir(parents=True, exist_ok=True)
        results = []
        for f in files:
            if isinstance(f, dict):
                link = (f.get("url") or f.get("link") or f.get("download_url")
                        or f.get("path") or "")
                name = (f.get("name") or f.get("filename")
                        or os.path.basename(urlparse(str(link)).path) or "file.bin")
            else:
                link = str(f)
                name = os.path.basename(urlparse(link).path) or "file.bin"
            if not link:
                continue
            if not str(link).startswith("http"):
                link = f"{base}/{str(link).lstrip('/')}"
            results.append(await self.download(link, path=str(out / name)))
        return (f"Challenge {challenge_id} '{name_of}' files -> {out}\n"
                + "\n".join(results))

    async def _submit_ctfd(self, flag: str, challenge_id, url: str = "") -> str:
        """Submit a flag to a CTFd instance (CSRF nonce + session cookies)."""
        base = self._base(url)
        if not base:
            return "ERROR: no CTF url configured"
        if not flag or not str(flag).strip():
            return "ERROR: empty flag"
        cookies = await self._cookies(base)
        session = await self._get_session()
        nonce = ""
        try:
            csrf = await self._get_json(f"{base}/api/v1/csrf", base)
            nonce = (csrf.get("data") or {}).get("nonce", "")
        except Exception:
            nonce = cookies.get("csrf_token", "")
        headers = self._auth_headers(base, cookies)
        headers.update({"Content-Type": "application/json", "Accept": "application/json"})
        if nonce:
            headers["CSRF-Token"] = nonce
        payload = {"challenge_id": int(challenge_id), "submission": str(flag).strip()}
        try:
            async with session.post(
                f"{base}/api/v1/challenges/attempt",
                json=payload, headers=headers,
                timeout=aiohttp.ClientTimeout(total=45),
            ) as r:
                body = await r.text()
        except Exception as e:
            return f"ERROR submitting flag: {e}"
        try:
            data = json.loads(body)
        except Exception:
            return f"HTTP {r.status}: {body[:300]}"
        d = data.get("data") or {}
        status = d.get("status", "")
        msg = d.get("message", "")
        if status == "correct":
            return f"FLAG ACCEPTED for challenge {challenge_id} - {flag}"
        if status in ("already_solved", "already solved"):
            return f"Already solved: challenge {challenge_id}"
        if status == "incorrect":
            return f"FLAG REJECTED for challenge {challenge_id} - {flag} (wrong)"
        return f"Submission result: {status or 'unknown'} {msg} :: {body[:300]}"

    async def ctf_submit(self, flag: str = "", challenge_id="", url: str = "") -> str:
        """Submit a flag to whichever platform this CTF runs on (CTFd or HackingHub)."""
        base = self._base(url)
        if not base:
            return "ERROR: no CTF url configured"
        flag = str(flag or "").strip()
        if not flag:
            return "ERROR: empty flag"

        # 1) CTFd
        try:
            out = await self._submit_ctfd(flag, challenge_id or 0, url)
        except Exception:
            out = "HTTP 0: not ctfd"
        # A real CTFd answer never starts with "HTTP "; anything else is another platform.
        if not out.startswith("HTTP "):
            return out

        # 2) HackingHub - the event scores a guess at /ctf/{slug}/points?hash=FLAG
        try:
            origin, pid, slug, _plat = await self._hh_init(base)
        except Exception as e:
            return f"ERROR submitting flag: CTFd said '{out[:120]}', HackingHub lookup failed: {e}"
        if not slug:
            return f"ERROR submitting flag: no event slug on {base}"
        hdr = {"X-Platform-Id": pid, "Origin": origin}
        status, res = await self._hh(
            f"{self.HH_API}/ctf/{slug}/points?hash={quote(flag)}", hdr)
        if status == 401:
            return "NOT SIGNED IN (HTTP 401) - sign in through the browser, then submit again."
        text = res if isinstance(res, str) else json.dumps(res)
        low  = text.lower()
        if any(w in low for w in ("correct", "accepted", "already", "solved", "success", "points")):
            return f"FLAG ACCEPTED - {flag}\nserver: {text[:300]}"
        if any(w in low for w in ("incorrect", "wrong", "invalid", "not correct")):
            return f"FLAG REJECTED - {flag}\nserver: {text[:300]}"
        return (f"Submission returned HTTP {status}, not a clear verdict: {text[:300]}\n"
                "If this is not an accept/reject, submit it on the challenge page in the "
                "browser (open the challenge, paste the flag, press submit) and report what "
                "the page says.")
