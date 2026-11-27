"""
Web tool — search (DuckDuckGo, no API key) + URL fetch.
"""


from __future__ import annotations
import asyncio
import aiohttp
import re
import json
from urllib.parse import quote_plus, urlparse, unquote, parse_qs
from typing import Optional


HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}
MAX_CONTENT = 12000

# Blocked URL schemes and private IPs
_BLOCKED_SCHEMES = ("file", "ftp", "gopher", "about", "data")
_PRIVATE_NET = re.compile(
    r"(127\.|10\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[0-1]\.|192\.168\.)"
)

class WebTool:
    def __init__(self):
        self._session: Optional[aiohttp.ClientSession] = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(headers=HEADERS)
        return self._session

    async def search(self, query: str, num_results: int = 8) -> str:
        """DuckDuckGo HTML scrape with Bing fallback — no API key required.

        DuckDuckGo answers 202 (bot challenge) intermittently; a 202 used to be
        reported to the agent as a dead end. Try the POST form, then Bing.
        """
        session = await self._get_session()
        errors = []
        q = quote_plus(query)
        for label, method, url in (
            ("ddg-html", "GET",  f"https://html.duckduckgo.com/html/?q={q}"),
            ("ddg-post", "POST", "https://html.duckduckgo.com/html/"),
            ("bing",     "GET",  f"https://www.bing.com/search?q={q}&count={num_results}"),
        ):
            try:
                timeout = aiohttp.ClientTimeout(total=20)
                if method == "POST":
                    ctx = session.post(url, data={"q": query}, timeout=timeout)
                else:
                    ctx = session.get(url, timeout=timeout)
                async with ctx as r:
                    if r.status != 200:
                        errors.append(f"{label}: HTTP {r.status}")
                        continue
                    html = await r.text()
            except Exception as e:
                errors.append(f"{label}: {e}")
                continue
            parsed = (self._parse_bing(html, num_results) if label == "bing"
                      else self._parse_ddg(html, num_results))
            if parsed != "No results found.":
                return parsed
            errors.append(f"{label}: empty")
        return "Search failed: " + "; ".join(errors)

    def _parse_bing(self, html: str, limit: int) -> str:
        results = []
        blocks = re.findall(r'<li class="b_algo".*?</li>', html, re.DOTALL)
        for block in blocks[:limit]:
            link_m = re.search(r'<h2[^>]*>\s*<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>',
                               block, re.DOTALL)
            if not link_m:
                continue
            url   = link_m.group(1)
            title = re.sub(r"<[^>]+>", "", link_m.group(2)).strip()
            snip_m = re.search(r'<p[^>]*>(.*?)</p>', block, re.DOTALL)
            snippet = re.sub(r"<[^>]+>", "", snip_m.group(1)).strip() if snip_m else ""
            if title and url.startswith("http"):
                results.append(f"[{len(results)+1}] {title}\n    URL: {url}\n    {snippet}")
        return "\n\n".join(results) if results else "No results found."

    def _parse_ddg(self, html: str, limit: int) -> str:
        results = []
        blocks  = re.findall(r'<div class="result[^"]*".*?</div>\s*</div>', html, re.DOTALL)
        for block in blocks[:limit]:
            title_m = re.search(r'<a[^>]*class="result__a"[^>]*>(.*?)</a>', block, re.DOTALL)
            title   = re.sub(r"<[^>]+>", "", title_m.group(1)).strip() if title_m else "No title"
            url_m   = re.search(r'href="([^"]+)"', block)
            url     = url_m.group(1) if url_m else ""
            if "uddg=" in url:
                qs  = parse_qs(urlparse(url).query)
                url = unquote(qs.get("uddg", [""])[0])
            snip_m  = re.search(r'<a[^>]*class="result__snippet"[^>]*>(.*?)</a>', block, re.DOTALL)
            snippet = re.sub(r"<[^>]+>", "", snip_m.group(1)).strip() if snip_m else ""
            if title and url:
                results.append(f"[{len(results)+1}] {title}\n    URL: {url}\n    {snippet}")
        if not results:
            links = re.findall(r'<h2[^>]*>.*?<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>', html, re.DOTALL)
            for url, title in links[:limit]:
                t = re.sub(r"<[^>]+>", "", title).strip()
                if t:
                    results.append(f"[{len(results)+1}] {t}\n    URL: {url}")
        return "\n\n".join(results) if results else "No results found."

    async def _validate_url(self, url: str) -> str:
        """Validate URL and block restricted schemes/private IPs."""
        parsed = urlparse(url)
        # Block restricted schemes
        if parsed.scheme.lower() in _BLOCKED_SCHEMES:
            return f"ERROR: URL scheme '{parsed.scheme}' is blocked for security"
        # Block private IP addresses
        hostname = parsed.hostname
        if hostname and _PRIVATE_NET.search(hostname):
            return f"ERROR: Connection to private IP {hostname} is blocked"
        # Block localhost
        if hostname and hostname.lower() in ("localhost", "127.0.0.1", "::1"):
            return f"ERROR: Connection to localhost is blocked"
        return ""

    async def fetch(self, url: str, max_chars: int = MAX_CONTENT) -> str:
        err = await self._validate_url(url)
        if err:
            return err
        session = await self._get_session()
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=30), allow_redirects=True) as r:
                if r.status != 200:
                    return f"Fetch failed: HTTP {r.status} for {url}"
                ct = r.headers.get("content-type", "")
                if "html" in ct:
                    html = await r.text(errors="replace")
                    return self._html_to_text(html)[:max_chars]
                elif "json" in ct:
                    data = await r.json()
                    return json.dumps(data, indent=2)[:max_chars]
                else:
                    return (await r.text(errors="replace"))[:max_chars]
        except Exception as e:
            return f"Error fetching {url}: {e}"

    async def fetch_code(self, url: str) -> str:
        session = await self._get_session()
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=30)) as r:
                if r.status != 200:
                    return f"HTTP {r.status}"
                return await r.text(errors="replace")
        except Exception as e:
            return f"Error: {e}"

    def _html_to_text(self, html: str) -> str:
        html = re.sub(r"<script[^>]*>.*?</script>", " ", html, flags=re.DOTALL | re.IGNORECASE)
        html = re.sub(r"<style[^>]*>.*?</style>",   " ", html, flags=re.DOTALL | re.IGNORECASE)
        html = re.sub(r"<!--.*?-->", " ", html, flags=re.DOTALL)
        html = re.sub(r"<(br|p|div|h[1-6]|li|tr|td|th)[^>]*>", "\n", html, flags=re.IGNORECASE)
        html = re.sub(r"</(p|div|h[1-6]|ul|ol|table|tr)[^>]*>", "\n", html, flags=re.IGNORECASE)
        html = re.sub(r"<[^>]+>", "", html)
        for entity, char in [("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"),
                               ("&quot;", '"'), ("&#39;", "'"), ("&nbsp;", " ")]:
            html = html.replace(entity, char)
        lines = [l.strip() for l in html.split("\n") if l.strip()]
        return "\n".join(lines)
