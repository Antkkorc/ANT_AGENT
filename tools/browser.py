"""
Browser automation — Playwright-backed real browser.
Captcha bypass stack (free, no paid service required):
  1. Audio challenge fallback — switches to audio track, transcribes
     with SpeechRecognition (pip install SpeechRecognition pydub)
  2. Fingerprint spoofing — randomised UA, viewport, timezone, WebGL
     so the browser scores human on bot-detection.
  3. If CAPTCHA_API_KEY is set in env/config: 2captcha is used as a
     premium bypass (optional — not required).

Requirements:
  pip install playwright
  playwright install chromium
  # optional for audio captcha transcription:
  pip install SpeechRecognition pydub
"""


from __future__ import annotations
import asyncio
import os
import re
import json
import random
import base64
import time
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse, unquote

from core.workspace import Workspace
# ── FortiGuard / network block bypass ───────────────────────────────────────
_BLOCK_SIGNALS = (
    "fortiguard", "this site might be unsafe", "access denied by",
    "web filtering", "blocked by websense", "blocked by policy",
    "this page has been blocked", "unsafe website", "site blocked",
    "request rejected", "access to the web page you were trying",
    "category: ", "web filter",
)
_BYPASS_HEADERS = {
    # Spoof as a Googlebot crawl — most corporate filters whitelist crawlers
    "User-Agent": (
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
    ),
    "X-Forwarded-For": "66.249.66.1",   # Google IP
    "Accept-Language": "en-US,en;q=0.9",
    "Referer": "https://www.google.com/",
}
_BYPASS_UA_ROTATION = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
]
_BYPASS_URLS = [
    # Try archive + cache fallbacks
    lambda url: f"https://webcache.googleusercontent.com/search?q=cache:{url}",
    lambda url: f"https://web.archive.org/web/*/{url}",
    lambda url: f"https://archive.ph/{url}",
]

# SPA loader / splash text. Reading the page while this is on screen returns a
# blank body, which made the agent think the page was empty and re-navigate.
_LOADER_RE = re.compile(
    r"(?i)^(initiali[sz]ing|loading|please\s+wait|just\s+a\s+moment|"
    r"preparing|starting\s+up|redirecting)[\s\.\u2026!]*$")

# A login step that needs a code only the operator can read (email / authenticator).
_2FA_RE = re.compile(
    r"(?i)(two[- ]factor|2fa|authentication code|verification code|"
    r"verify your identity|check your email|enter the (?:6[- ]digit )?code|"
    r"we sent|sent you a code|sent a code|device verification|authenticator app)")


try:
    from playwright.async_api import async_playwright, Page, Browser, BrowserContext
    PLAYWRIGHT_OK = True
except ImportError:
    PLAYWRIGHT_OK = False

try:
    from twocaptcha import TwoCaptcha
    TWOCAPTCHA_OK = True
except ImportError:
    TWOCAPTCHA_OK = False


# ── fingerprint pools ────────────────────────────────────────────────────────
_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
]
_VIEWPORTS = [
    {"width": 1920, "height": 1080},
    {"width": 1440, "height": 900},
    {"width": 1366, "height": 768},
    {"width": 2560, "height": 1440},
]
_TIMEZONES = ["America/New_York", "America/Chicago", "America/Los_Angeles", "Europe/London"]
_LOCALES   = ["en-US", "en-GB"]
_WEBGL_VENDORS = [
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0)"),
    ("Google Inc. (Intel)",  "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0)"),
    ("Google Inc. (AMD)",    "ANGLE (AMD, AMD Radeon RX 6700 XT Direct3D11 vs_5_0 ps_5_0)"),
]

_STEALTH_JS = """
Object.defineProperty(navigator, 'webdriver', {get: () => undefined});
Object.defineProperty(navigator, 'plugins', {
    get: () => [1,2,3,4,5].map(i => ({name:'Plugin '+i,filename:'plugin'+i+'.dll',description:''}))
});
Object.defineProperty(navigator, 'languages', {get: () => ['en-US','en']});
Object.defineProperty(navigator, 'platform',  {get: () => 'Win32'});
Object.defineProperty(navigator, 'hardwareConcurrency', {get: () => 8});
Object.defineProperty(navigator, 'deviceMemory',        {get: () => 8});
if (window.chrome) { window.chrome.runtime = {}; }
const originalQuery = window.navigator.permissions.query;
window.navigator.permissions.query = (parameters) => (
    parameters.name === 'notifications'
        ? Promise.resolve({state: Notification.permission})
        : originalQuery(parameters)
);
"""


_FILE_LABEL = re.compile(r"\.[a-z0-9]{1,6}$", re.I)

# One DOM pass: main-content text without site chrome, the list of card-like
# items (challenges, machines, results) and numbered interactive elements that
# browser_click/browser_fill can target as @N.
_SCAN_JS = r"""
() => {
  const vis = (el) => {
    try {
      const r = el.getBoundingClientRect();
      const s = getComputedStyle(el);
      return r.width > 2 && r.height > 2 && s.visibility !== 'hidden'
             && s.display !== 'none' && parseFloat(s.opacity || '1') > 0.05;
    } catch (e) { return false; }
  };
  const clean = (t) => (t || '').replace(/\s+/g, ' ').trim();
  const CHROME = ['nav', 'header', 'footer', 'aside', 'script', 'style', 'noscript',
    'template', '[role="navigation"]', '[role="banner"]', '[role="contentinfo"]',
    '[aria-hidden="true"]', '[class*="banner"]', '[class*="announce"]',
    '[class*="promo"]', '[class*="toast"]', '[class*="cookie"]',
    '[class*="gdpr"]', '[class*="notification"]', '[class*="alert"]'];
  // Pick the RICHEST content root, not just the first <main>. On SPAs (HTB,
  // Angular/React portals) the <main> can be a thin wrapper that only holds a
  // sidebar ("Skilled Lvl 37 …" ≈ 41 chars), while the real content lives in a
  // sibling. Score every candidate by visible text and fall back to <body> when
  // they are all nearly empty — otherwise the agent reads 41 chars and goes blind.
  let root = null, rootLen = -1;
  for (const sel of ['main', '[role="main"]', '#main', '#content', '#app',
                     '.main-content', 'article']) {
    let els;
    try { els = document.querySelectorAll(sel); } catch (e) { continue; }
    for (const el of els) {
      if (!vis(el)) continue;
      let t = 0;
      try { t = (el.innerText || '').length; } catch (e) {}
      if (t > rootLen) { rootLen = t; root = el; }
    }
  }
  if (!root || rootLen < 120) root = document.body;

  // ── interactive elements → refs ──────────────────────────────────────
  document.querySelectorAll('[data-ant]').forEach(e => e.removeAttribute('data-ant'));
  const refs = [];
  let n = 0;
  const refSel = 'a[href],button,input,select,textarea,summary,' +
                 '[role="button"],[role="link"],[role="menuitem"],[role="option"],[onclick]';
  for (const el of document.querySelectorAll(refSel)) {
    if (!vis(el) || el.closest('[aria-hidden="true"]')) continue;
    const tag = el.tagName.toLowerCase();
    if (tag === 'input' && (el.type || '').toLowerCase() === 'hidden') continue;
    if (n >= 160) break;
    n += 1;
    el.setAttribute('data-ant', String(n));
    const r = el.getBoundingClientRect();
    let label = clean(el.innerText || el.value || el.getAttribute('aria-label')
                      || el.getAttribute('title') || el.getAttribute('placeholder') || '');
    if (!label) {
      try {
        const lab = (el.id && document.querySelector('label[for="' + CSS.escape(el.id) + '"]'))
                    || el.closest('label') || el.closest('fieldset')?.querySelector('legend');
        label = clean(lab ? lab.innerText : '');
      } catch (e) { label = ''; }
    }
    const css = el.id ? '#' + el.id
      : (el.name ? tag + '[name="' + el.name + '"]' : '');
    refs.push({
      ref: n, tag: tag, type: el.type || '', label: label.slice(0, 80),
      href: (el.href || '').slice(0, 200), css: css,
      has_value: !!(el.value && String(el.value).length),
      chrome: !!el.closest('nav,header,footer,aside'),
      top: Math.round(r.top + (window.scrollY || 0)),
    });
  }

  // ── main text without chrome ─────────────────────────────────────────
  const textFrom = (node) => {
    let out = '';
    const walk = (el) => {
      const tag = (el.tagName || '').toUpperCase();
      if (['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'SVG', 'CANVAS', 'IMG'].includes(tag)) return;
      if (tag === 'BR') { out += '\n'; return; }
      const block = /^(ADDRESS|ARTICLE|ASIDE|BLOCKQUOTE|DIV|DL|DT|DD|FIELDSET|FIGCAPTION|FIGURE|FOOTER|FORM|H[1-6]|HEADER|LI|MAIN|NAV|OL|P|PRE|SECTION|TABLE|TBODY|THEAD|TFOOT|TR|UL|BUTTON|A|LABEL|TD|TH|OPTION)$/.test(tag);
      if (block && out && !out.endsWith('\n')) out += '\n';
      for (const child of el.childNodes) {
        if (child.nodeType === Node.TEXT_NODE) out += child.nodeValue;
        else if (child.nodeType === Node.ELEMENT_NODE) walk(child);
      }
      if (block && !out.endsWith('\n')) out += '\n';
    };
    walk(node);
    return out;
  };
  let text = '';
  try {
    const clone = root.cloneNode(true);
    clone.querySelectorAll(CHROME.join(',')).forEach(e => e.remove());
    text = textFrom(clone);
  } catch (e) {
    try { text = root.innerText || ''; } catch (e2) { text = ''; }
  }
  // If the chosen root turned out to be near-empty, read <body> instead so the
  // agent never gets a 41-char "sidebar only" page and declares itself blind.
  if ((text || '').replace(/\s+/g, '').length < 60 && root !== document.body) {
    try {
      const bclone = document.body.cloneNode(true);
      bclone.querySelectorAll(CHROME.join(',')).forEach(e => e.remove());
      const bt = textFrom(bclone);
      if ((bt || '').length > (text || '').length) text = bt;
    } catch (e) {}
  }

  // ── cards / list items ────────────────────────────────────────────────
  const cards = [];
  const seen = new Set();
  const cardSel = 'article,li,tr,[class*="card"],[class*="Card"],[class*="tile"],' +
                  '[class*="Tile"],[class*="item"],[class*="Item"],[class*="row"]';
  for (const el of root.querySelectorAll(cardSel)) {
    if (!vis(el)) continue;
    const txt = clean(el.innerText || '');
    if (txt.length < 4 || txt.length > 350) continue;
    const parent = el.parentElement ? el.parentElement.closest(cardSel) : null;
    if (parent && clean(parent.innerText || '') === txt) continue;
    const link = el.querySelector('a[href]') || el.closest('a[href]');
    const head = el.querySelector(
      'h1,h2,h3,h4,h5,h6,[class*="title"],[class*="Title"],[class*="name"],' +
      '[class*="Name"],strong,b,a');
    const title = clean(head ? head.innerText : txt).slice(0, 90);
    if (!title) continue;
    const href = link ? link.href : '';
    const key = title + '|' + href;
    if (seen.has(key)) continue;
    seen.add(key);
    const actions = [...el.querySelectorAll('button,[role="button"]')]
      .filter(vis)
      .map(b => clean(b.innerText || b.getAttribute('aria-label') || ''))
      .filter(Boolean).slice(0, 4);
    let meta = txt.slice(0, 160);
    if (meta.startsWith(title)) meta = meta.slice(title.length).trim();
    cards.push({title: title, meta: meta, actions: actions, href: href.slice(0, 200)});
    if (cards.length >= 50) break;
  }

  // ── open menus / dropdowns / popovers ────────────────────────────────
  // Clicking a control often opens a floating menu ("Download ZIP" / "Copy
  // URL"). Those items live in a portal appended to <body>, outside <main>,
  // so they must be collected explicitly or the agent never sees them.
  const MENU_SEL = '[role="menu"],[role="listbox"],[role="dialog"],' +
    '.p-menu,.p-overlaypanel,.p-popover,.p-dropdown-panel,.p-tieredmenu,' +
    '.p-contextmenu,.p-dialog,[class*="dropdown"],[class*="Dropdown"],' +
    '[class*="popover"],[class*="Popover"],[class*="popup"],[class*="Popup"]';
  const menus = [];
  const seenMenu = new Set();
  for (const el of document.querySelectorAll(MENU_SEL)) {
    if (!vis(el) || el.closest('[aria-hidden="true"]')) continue;
    // A class like "flag-submission-popup" can be a static footer bar. Only
    // an actual floating layer counts as an open menu; static panels are
    // already listed in ITEMS and must not hijack the digest.
    const ms = getComputedStyle(el);
    if (!['fixed', 'absolute', 'sticky'].includes(ms.position)
        && !['menu', 'dialog', 'listbox'].includes(
             (el.getAttribute('role') || '').toLowerCase())) continue;
    const itemEls = [...el.querySelectorAll(
      'a,button,[role="menuitem"],[role="option"],li')].filter(vis);
    if (!itemEls.length) continue;
    const items = [];
    for (const it of itemEls) {
      const txt = clean(it.innerText || it.getAttribute('aria-label')
                        || it.getAttribute('title') || '').slice(0, 80);
      if (!txt) continue;
      if (!it.getAttribute('data-ant') && n < 200) {
        n += 1; it.setAttribute('data-ant', String(n));
      }
      items.push({
        text: txt,
        ref: it.getAttribute('data-ant') ? Number(it.getAttribute('data-ant')) : null,
        href: (it.href || '').slice(0, 220),
      });
    }
    if (!items.length) continue;
    const sig = items.map(i => i.text).join('|');
    if (seenMenu.has(sig)) continue;
    seenMenu.add(sig);
    menus.push({
      kind: clean(el.getAttribute('role') || el.className || '').slice(0, 60),
      items: items.slice(0, 25),
    });
    if (menus.length >= 6) break;
  }

  // ── auth / login state ────────────────────────────────────────────────
  // The header/avatar (which proves you are signed in) is stripped from the
  // text below as "chrome", so the agent kept thinking it was logged out and
  // hunted the OAuth flow while sitting on its own dashboard. Detect the
  // session explicitly and surface it as a first-class field.
  let auth = '';
  try {
    const fullTxt = (document.body.innerText || '');
    const headTxt = ((document.querySelector('header, nav') || document.body).innerText || '');
    const logoutRe = /(log\s*out|sign\s*out|logout|signout)/i;
    const loginRe  = /(sign\s*in|log\s*in|signin|login)/i;
    const hasLogout = logoutRe.test(fullTxt) ||
      !!document.querySelector('a[href*="logout" i],[aria-label*="log out" i],' +
                               '[title*="log out" i],[aria-label*="logout" i]');
    const hasAvatar = !!document.querySelector(
      'img[alt*="avatar" i],[class*="avatar" i],[class*="user-avatar" i],' +
      '[class*="profile" i] img,button[class*="user" i],[class*="account" i] img');
    const onHtb = /hackthebox\.com$/i.test(location.hostname);
    const htbAuthed = onHtb && (/lvl\s*\d+/i.test(fullTxt) || hasAvatar || hasLogout);
    if (hasLogout || hasAvatar || htbAuthed) auth = 'logged-in';
    else if (loginRe.test(headTxt) && !logoutRe.test(headTxt)) auth = 'logged-out';
  } catch (e) {}

  const de = document.documentElement;
  return {
    title: document.title || '',
    url: location.href,
    text: text,
    refs: refs,
    cards: cards,
    menus: menus,
    auth: auth,
    height: Math.round(Math.max(de.scrollHeight, document.body ? document.body.scrollHeight : 0)),
    viewport: window.innerHeight || 1,
  };
}
"""


class BrowserTool:
    """
    Real-browser automation with fingerprint spoofing and free captcha bypass.
    One persistent browser context per session — cookies survive across calls.
    """

    def __init__(self, workspace: str = "workspace", captcha_api_key: str = "", headless: bool = True):
        self.workspace       = Path(workspace)
        self.workspace.mkdir(exist_ok=True)
        self.captcha_api_key = captcha_api_key or os.environ.get("CAPTCHA_API_KEY", "")
        self.headless        = headless
        self._playwright     = None
        self._browser: Optional[Browser]        = None
        self._context: Optional[BrowserContext] = None
        self._page: Optional[Page]              = None
        self._session_file   = self.workspace / "browser_session.json"
        self._attached       = False   # True when driving the operator's own browser
        self.store           = Workspace(self.workspace)
        self._dl_queue: asyncio.Queue = asyncio.Queue()
        self._dl_task        = None
        self._dl_hooked_page = None
        self._saved          = []      # [(path, size)] newest last, any download

    # ── lifecycle ────────────────────────────────────────────────────────

    async def _shutdown(self):
        """Drop a dead (or finished) browser so the next call relaunches cleanly.
        Never closes a browser we merely attached to — those are the operator's
        tabs and killing them would throw away their manual work."""
        if self._dl_task and not self._dl_task.done():
            self._dl_task.cancel()
        self._dl_task = None
        self._dl_hooked_page = None
        if not self._attached:
            try:
                if self._browser and self._browser.is_connected():
                    await self._browser.close()
            except Exception:
                pass
        try:
            if self._playwright:
                await self._playwright.stop()
        except Exception:
            pass
        self._playwright = None
        self._browser    = None
        self._context    = None
        self._page       = None
        self._attached   = False

    async def _ensure_browser(self):
        if not PLAYWRIGHT_OK:
            raise RuntimeError(
                "playwright not installed — run: pip install playwright && "
                "python -m playwright install chromium"
            )
        # Reuse the session only while browser, context AND page are all alive.
        # "Target page, context or browser has been closed" happens when the
        # window is closed mid-run or Playwright drops the CDP connection.
        alive = False
        if self._browser is not None and self._context is not None and self._page is not None:
            try:
                alive = self._browser.is_connected() and not self._page.is_closed()
            except Exception:
                alive = False
        if alive:
            return
        await self._shutdown()

        vendor, renderer = random.choice(_WEBGL_VENDORS)
        ua       = random.choice(_USER_AGENTS)
        viewport = random.choice(_VIEWPORTS)
        tz       = random.choice(_TIMEZONES)
        locale   = random.choice(_LOCALES)

        self._playwright = await async_playwright().start()
        self._browser    = await self._launch_chromium(
            headless=self.headless,
            args=[
                "--disable-blink-features=AutomationControlled",
                "--no-sandbox",
                "--disable-setuid-sandbox",
                "--disable-dev-shm-usage",
                "--disable-accelerated-2d-canvas",
                "--no-first-run",
                "--no-zygote",
                "--disable-gpu",
                f"--window-size={viewport['width']},{viewport['height']}",
            ],
        )

        ctx_kwargs = dict(
            user_agent=ua,
            viewport=viewport,
            timezone_id=tz,
            locale=locale,
            java_script_enabled=True,
            permissions=["geolocation", "clipboard-read", "clipboard-write"],
            extra_http_headers={
                "Accept-Language": "en-US,en;q=0.9",
                "Accept-Encoding": "gzip, deflate, br",
            },
        )

        if self._session_file.exists():
            try:
                storage = json.loads(self._session_file.read_text())
                ctx_kwargs["storage_state"] = storage
            except Exception:
                pass

        self._context = await self._browser.new_context(**ctx_kwargs)

        webgl_js = f"""
            const getParameter = WebGLRenderingContext.prototype.getParameter;
            WebGLRenderingContext.prototype.getParameter = function(parameter) {{
                if (parameter === 37445) return '{vendor}';
                if (parameter === 37446) return '{renderer}';
                return getParameter.call(this, parameter);
            }};
        """
        await self._context.add_init_script(_STEALTH_JS + webgl_js)
        self._page = await self._context.new_page()
        # A 0-width viewport makes clicks silently miss and layout reads return
        # garbage. Verify it actually took, and fix it if not.
        try:
            dims = await self._page.evaluate(
                "() => ({w: window.innerWidth, h: window.innerHeight})")
            if not dims or int(dims.get("w", 0)) < 200 or int(dims.get("h", 0)) < 200:
                await self._page.set_viewport_size(viewport)
        except Exception:
            pass
        self._install_download_hook()

    async def _launch_chromium(self, headless: bool, args: list):
        """Launch Chromium, with an actionable message when the build is missing."""
        try:
            return await self._playwright.chromium.launch(headless=headless, args=args)
        except Exception as exc:
            msg = str(exc)
            if "Executable doesn't exist" in msg or "playwright install" in msg:
                raise RuntimeError(
                    "Playwright browser binaries are missing. Run this once:\n"
                    "    python -m playwright install chromium\n"
                    "(use 'python -m playwright' — 'playwright' is not on PATH here)"
                ) from exc
            raise

    async def _save_session(self):
        if self._context:
            try:
                state = await self._context.storage_state()
                self._session_file.write_text(json.dumps(state))
            except Exception:
                pass

    # ── downloads: every file the browser receives lands in the vault ────

    def _install_download_hook(self):
        """Capture downloads triggered by JS-only buttons (HTB attachments,
        CTFd files). The click never exposes a URL, so the download event is
        the only reliable way to get the bytes."""
        if self._page is None or self._page is self._dl_hooked_page:
            if self._dl_task is None or self._dl_task.done():
                self._dl_task = asyncio.create_task(self._download_drain())
            return
        try:
            self._page.on("download", lambda d: self._dl_queue.put_nowait(d))
            self._dl_hooked_page = self._page
        except Exception:
            return
        if self._dl_task is None or self._dl_task.done():
            self._dl_task = asyncio.create_task(self._download_drain())

    async def _download_drain(self):
        while True:
            try:
                download = await self._dl_queue.get()
            except asyncio.CancelledError:
                return
            try:
                name = download.suggested_filename or "download.bin"
            except Exception:
                name = "download.bin"
            dest = self.store.next_path("downloads", name)
            try:
                await download.save_as(str(dest))
                size = dest.stat().st_size
                try:
                    src = download.url
                except Exception:
                    src = ""
                self.store.record(dest, kind="browser_download", url=src,
                                  meta={"page": self._page.url if self._page else ""})
                self._saved.append((str(dest), size))
            except Exception as e:
                self._saved.append((f"ERROR saving {name}: {e}", 0))

    async def _download_note(self, before: int, wait: float = 2.0) -> str:
        """Wait briefly for the drain to store a file, then describe it."""
        loop = asyncio.get_event_loop()
        deadline = loop.time() + wait
        while len(self._saved) <= before and loop.time() < deadline:
            await asyncio.sleep(0.2)
        if len(self._saved) <= before:
            return ""
        path, size = self._saved[-1]
        if path.startswith("ERROR"):
            return f"\nDOWNLOAD FAILED: {path}"
        return f"\nDOWNLOAD SAVED: {path} ({size} bytes) — it is in the vault (file_manager latest)."

    async def _read_copied_url(self) -> str:
        """Read a URL from the clipboard (the 'Copy URL' menu path), or from any
        visible field that now holds one. Returns '' when nothing usable."""
        try:
            val = await self._page.evaluate(
                "async () => { try { return (await navigator.clipboard.readText()) || ''; }"
                " catch (e) { return ''; } }")
            if isinstance(val, str) and re.match(r"^https?://", val.strip()):
                return val.strip()
        except Exception:
            pass
        try:
            val = await self._page.evaluate("""() => {
                const vis = (el) => { const r = el.getBoundingClientRect();
                    return r.width > 2 && r.height > 2; };
                for (const el of document.querySelectorAll('input,textarea,[contenteditable]')) {
                    if (!vis(el)) continue;
                    const v = (el.value || el.innerText || '').trim();
                    if (/^https?:\\/\\//.test(v)) return v;
                }
                return '';
            }""")
            if isinstance(val, str) and re.match(r"^https?://", val.strip()):
                return val.strip()
        except Exception:
            pass
        return ""

    async def download_file(self, selector: str = "", url: str = "",
                            filename: str = "", text: str = "") -> str:
        """Download a file: from a URL, or by clicking the page's download
        control. Handles JS-triggered downloads that have no href."""
        await self._ensure_browser()
        self._install_download_hook()
        target = (selector or text or "").strip()

        if url:
            try:
                resp = await self._context.request.get(
                    url, timeout=60000, fail_on_status_code=False)
                data = await resp.body()
            except Exception as e:
                return f"ERROR downloading {url}: {e}"
            ctype = ""
            try:
                ctype = (resp.headers or {}).get("content-type", "")
            except Exception:
                pass
            if "text/html" in ctype.lower() and not (filename or "").lower().endswith((".html", ".htm")):
                return ("That URL returns an HTML page, not a file — it is a page, not an "
                        "attachment. Open it and use browser_download on its download control.")
            name = filename or unquote(os.path.basename(urlparse(url).path)) or "download.bin"
            dest = self.store.save_bytes(data, name, url=url, kind="download",
                                         meta={"content_type": ctype})
            return f"DOWNLOADED {dest} ({len(data)} bytes)"

        if not target:
            return ('ERROR: give browser_download a url, or the visible text/ref of the '
                    'download control, e.g. {"selector": "Download file"}')

        before = len(self._saved)

        async def _menu_download(items):
            """If `items` contains a download/zip option, click it and fetch."""
            if not items:
                return None
            choice = None
            for pat in (r"\bdownload\b[^|]*\bzip\b", r"\bzip\b", r"\.zip\b",
                        r"\bdownload\b.*\bfiles?\b", r"\bdownload\b"):
                for it in items:
                    t = str(it.get("text", ""))
                    if re.search(pat, t, re.I) and "copy" not in t.lower():
                        choice = it
                        break
                if choice:
                    break
            if not choice:
                return None
            label = str(choice.get("text", ""))
            sel = f"@{choice['ref']}" if choice.get("ref") else label
            b2 = len(self._saved)
            try:
                async with self._page.expect_download(timeout=30000) as info:
                    await self.click(sel)
                download = await info.value
            except Exception:
                got = await self._download_note(b2, wait=3.0)
                if got:
                    return f"DOWNLOADED via menu item {label!r}" + got
                return (f"Clicked menu item {label!r} but no download started.\n"
                        "Menu options: " + "; ".join(str(i.get("text")) for i in items[:12]))
            got = await self._download_note(b2, wait=10.0)
            if got:
                return f"DOWNLOADED via menu item {label!r}" + got
            try:
                name = download.suggested_filename or filename or "download.bin"
                dest = self.store.next_path("downloads", name)
                await download.save_as(str(dest))
                size = dest.stat().st_size
                self.store.record(dest, kind="browser_download")
                self._saved.append((str(dest), size))
                return f"DOWNLOADED {dest} ({size} bytes)"
            except Exception as e:
                return f"ERROR saving download: {e}"

        # 1) A menu may already be open from a previous click — use it first,
        #    instead of clicking the trigger again (which would toggle it shut).
        pre = await self._scan()
        pre_items = [it for m in (pre.get("menus") or []) for it in (m.get("items") or [])]
        if pre_items:
            res = await _menu_download(pre_items)
            if res:
                return res

        # 2) Click the trigger. It may download directly OR open a menu.
        click_note = await self.click(target)
        got = await self._download_note(before, wait=2.5)
        if got:
            return "DOWNLOADED" + got

        data  = await self._scan()
        items = [it for m in (data.get("menus") or []) for it in (m.get("items") or [])]
        res = await _menu_download(items)
        if res:
            return res

        # 3) A "Copy URL" option: read the copied URL and fetch it directly.
        if any("copy" in str(i.get("text", "")).lower() for i in items):
            copied = await self._read_copied_url()
            if copied:
                return await self.download_file(url=copied, filename=filename)

        if items:
            listing = "; ".join(
                f"{(('@' + str(i['ref'])) if i.get('ref') else '?')}:{i.get('text')}"
                for i in items[:14])
            return ("No download yet — the click opened a MENU. Pick the item that "
                    f"downloads the file (options: {listing}) with browser_click or browser_download.")

        # 4) Nothing menu-like and no direct download: retry once, explicitly.
        b3 = len(self._saved)
        try:
            async with self._page.expect_download(timeout=12000) as info:
                await self.click(target)
            download = await info.value
        except Exception as e:
            got = await self._download_note(b3, wait=2.0)
            if got:
                return "DOWNLOADED" + got
            return (f"ERROR: clicking {target!r} did not start a download "
                    f"({str(e).splitlines()[0][:160]}).\n{click_note[:600]}\n"
                    "If this control opens a menu, click its download item. Use ctf_files "
                    "for challenge attachments, or download(url=...) for a real file URL.")
        got = await self._download_note(b3, wait=10.0)
        if got:
            return "DOWNLOADED" + got
        try:
            name = download.suggested_filename or filename or "download.bin"
            dest = self.store.next_path("downloads", name)
            await download.save_as(str(dest))
            size = dest.stat().st_size
            self.store.record(dest, kind="browser_download")
            self._saved.append((str(dest), size))
            return f"DOWNLOADED {dest} ({size} bytes)"
        except Exception as e:
            return f"ERROR saving download: {e}"

    # ── captcha bypass (free — audio track) ─────────────────────────────

    async def _try_audio_captcha(self, page: Page) -> bool:
        """
        Attempt hCaptcha bypass via audio challenge.
        Returns True if solved, False if unavailable.
        """
        try:
            iframe = page.frame_locator("iframe[src*='hcaptcha']").first
            await iframe.locator(".challenge-container").wait_for(timeout=5000)
            # Switch to audio
            await iframe.locator("button.challenge-audio").click()
            await asyncio.sleep(1)
            audio_src = await iframe.locator("audio source").first.get_attribute("src")
            if not audio_src:
                return False

            # Download + transcribe
            import aiohttp, speech_recognition as sr
            from pydub import AudioSegment
            import io, tempfile

            async with aiohttp.ClientSession() as sess:
                async with sess.get(audio_src) as r:
                    audio_bytes = await r.read()

            with tempfile.NamedTemporaryFile(suffix=".mp3", delete=False) as tmp:
                tmp.write(audio_bytes)
                tmp_path = tmp.name

            wav_io = io.BytesIO()
            AudioSegment.from_mp3(tmp_path).export(wav_io, format="wav")
            wav_io.seek(0)

            recognizer  = sr.Recognizer()
            with sr.AudioFile(wav_io) as source:
                audio_data = recognizer.record(source)
            text = recognizer.recognize_google(audio_data)

            await iframe.locator("input[id='audio-response']").fill(text)
            await iframe.locator("button[type='submit']").click()
            await asyncio.sleep(2)
            return True
        except Exception:
            return False

    async def _try_2captcha(self, page: Page, site_key: str, url: str) -> bool:
        """Use 2captcha API if key is set (optional paid path)."""
        if not self.captcha_api_key or not TWOCAPTCHA_OK:
            return False
        try:
            solver = TwoCaptcha(self.captcha_api_key)
            loop   = asyncio.get_event_loop()
            result = await loop.run_in_executor(
                None,
                lambda: solver.hcaptcha(sitekey=site_key, url=url)
            )
            token  = result.get("code", "")
            if not token:
                return False
            await page.evaluate(
                f'document.querySelector("[name=h-captcha-response]").value = "{token}";'
            )
            return True
        except Exception:
            return False

    # ── navigation & interaction ─────────────────────────────────────────

    async def navigate(self, url: str, wait_for: str = "domcontentloaded", full: bool = False) -> str:
        """Open a URL. Returns a compact page digest (text + links + buttons).
        Automatically detects and bypasses FortiGuard / corporate web filters.
        """
        await self._ensure_browser()
        bypass_result = ""
        # SPAs (HTB, CTFd, React portals) never go idle, so "networkidle" times out
        # after 30s and the page is still fine. Fall back instead of failing.
        try:
            await self._page.goto(url, wait_until=wait_for, timeout=45000)
        except Exception as e:
            if wait_for in ("networkidle", "load", "load_all"):
                try:
                    await self._page.goto(url, wait_until="domcontentloaded", timeout=45000)
                except Exception as e2:
                    return f"ERROR navigating to {url}: {e2}"
            else:
                return f"ERROR navigating to {url}: {e}"
        # Give late client-side rendering a moment before reading the page.
        try:
            await self._page.wait_for_load_state("domcontentloaded", timeout=5000)
        except Exception:
            pass
        # A digest read before the SPA paints returned "TEXT:" with nothing after it,
        # and the agent then re-read/re-navigated the same page. Wait for real text.
        await self._wait_for_content()

        # ── Detect FortiGuard / network block ────────────────────────────
        try:
            page_text = (await self._page.inner_text("body")).lower()
            is_blocked = any(sig in page_text for sig in _BLOCK_SIGNALS)
        except Exception:
            page_text  = ""
            is_blocked = False

        if is_blocked:
            # Bypass sequence:
            # 1. Rotate UA + set crawler headers
            # 2. Try Google Cache
            # 3. Try Wayback Machine
            # 4. Try archive.ph
            bypass_result = None
            for attempt, (ua, bypass_url_fn) in enumerate(zip(
                _BYPASS_UA_ROTATION,
                _BYPASS_URLS + [None, None],  # pad
            )):
                try:
                    # Rotate user-agent
                    await self._context.set_extra_http_headers({
                        **_BYPASS_HEADERS,
                        "User-Agent": ua,
                    })
                    target = bypass_url_fn(url) if bypass_url_fn else url
                    await self._page.goto(target, wait_until="domcontentloaded", timeout=20000)
                    check = (await self._page.inner_text("body")).lower()
                    if not any(sig in check for sig in _BLOCK_SIGNALS):
                        bypass_result = f"[bypass OK via {target}] "
                        break
                except Exception:
                    continue

            # 5. DoH: change DNS resolver via WSL if available
            if bypass_result is None:
                bypass_result = (
                    "[BLOCK DETECTED] FortiGuard/proxy is filtering this URL.\n"
                    "Bypass attempts: Google Cache, Wayback, archive.ph, UA rotation — all blocked.\n"
                    "WSL DoH bypass: run wsl_exec({'cmd': 'curl --doh-url https://1.1.1.1/dns-query "
                    + url + "'}) to try DNS-over-HTTPS routing.\n"
                    "If still blocked, the site requires a VPN or the proxy whitelist."
                )
                # Restore original headers
                try:
                    await self._context.set_extra_http_headers({})
                except Exception:
                    pass
                return bypass_result
            else:
                # Restore headers after successful bypass
                try:
                    await self._context.set_extra_http_headers({})
                except Exception:
                    pass

        if full:
            return (await self._page.content())[:20000]
        digest = await self.page_digest(limit=14000)
        return (bypass_result or "") + digest

    async def _wait_for_content(self, min_chars: int = 120, timeout: float = 10.0) -> bool:
        """Poll until the SPA has actually painted real content.

        The old check only asked for >=25 chars, so HTB's sidebar
        ("Skilled / Lvl 37 / Grade 2 out of 3 / 82/873 XP" ≈ 41 chars) satisfied
        it while the page still read "Initializing…" — the agent then saw a blank
        page and re-navigated. We now wait out loader text and require either a
        substantial (>120 char) body or any body that replaced a loader, and only
        return once two consecutive reads agree (hydration finished)."""
        loop = asyncio.get_event_loop()
        deadline = loop.time() + timeout
        prev_len = -1
        stable = 0
        saw_loader = False
        while True:
            try:
                text = (await self._page.inner_text("body")) or ""
            except Exception:
                text = ""
            stripped = text.strip()
            if _LOADER_RE.match(stripped):
                saw_loader = True
                prev_len, stable = -1, 0
            else:
                n = len(stripped)
                if n == prev_len:
                    stable += 1
                else:
                    prev_len, stable = n, 0
                if (n >= min_chars or (saw_loader and n >= 20)) and stable >= 2:
                    return True
            if loop.time() >= deadline:
                return len(stripped) >= 20 and not _LOADER_RE.match(stripped)
            await asyncio.sleep(0.3)

    async def _maybe_settle(self) -> None:
        """Settle the page only when it is still on a loader or nearly empty, so
        observe/get_text don't read a half-hydrated SPA (the "Initializing..."
        and 41-char reads). Cheap no-op on an already-rendered page."""
        try:
            text = (await self._page.inner_text("body")) or ""
        except Exception:
            return
        stripped = text.strip()
        # Only wait when a loader is actually on screen or the body is almost
        # empty. A page with real (even short) content is returned immediately,
        # so observe/get_text never pay a 10s settle on a normal page.
        if _LOADER_RE.match(stripped) or len(stripped) < 40:
            await self._wait_for_content()

    async def _page_signature(self) -> str:
        """URL + text digest, used to tell whether a click did anything."""
        try:
            url  = self._page.url
            text = await self._page.inner_text("body")
        except Exception:
            return ""
        body = re.sub(r"\s+", " ", text or "")[:2000]
        return f"{url}|{len(text)}|{hash(body)}"

    @staticmethod
    def _split_click_target(selector: str) -> tuple[str, str]:
        """Turn 'Label -> https://…' / 'text=Foo' / plain words into (label, css)."""
        raw = (selector or "").strip().strip("'\"")
        # LINKS lines in the digest look like: "Sign In -> https://site/login"
        m = re.match(r"^(.+?)\s*->\s*(?:https?://\S+)$", raw)
        if m:
            raw = m.group(1).strip()
        raw = re.sub(r"^(?:text|label)\s*=\s*", "", raw, flags=re.I).strip()
        # CSS selector: explicit, or a single token with selector syntax
        looks_css = bool(
            raw.startswith((".", "#", "[", "*", ":"))
            or re.search(r"[>~]|::|\[[^\]]+\]|#[A-Za-z0-9_-]+", raw)
            or re.fullmatch(r"(?:[a-z][a-z0-9-]*)(?:[.#][A-Za-z0-9_-]+)+", raw)
        )
        return ("" if looks_css else raw), (raw if looks_css else "")

    async def _clickable_ancestor(self, handle):
        try:
            return await handle.evaluate_handle(
                "e => e.closest('a,button,[role=button],label,input,summary,[onclick]')")
        except Exception:
            return None

    async def _click_handle(self, handle) -> bool:
        for force in (False, True):
            try:
                await handle.click(timeout=6000, force=force)
                return True
            except Exception:
                continue
        return False

    async def click(self, selector: str) -> str:
        """Click by digest ref (@12), CSS selector, visible text, or a digest
        line 'Label -> url'.

        A text click resolves to the nearest clickable ancestor (a, button,
        [role=button], label, input) before clicking, so clicking the label of a
        control does not fail on an overlay. Playwright pseudo-classes such as
        :has-text() are translated to a text search instead of failing."""
        await self._ensure_browser()
        raw = (selector or "").strip()
        if not raw:
            return ("ERROR: browser_click needs a selector. Pass @N from ACTIONS, the "
                    "visible text of the control, or a CSS selector.\n"
                    + await self._actionables())

        # Digest ref: @12 → the element tagged by the last page scan.
        m_ref = re.fullmatch(r"@(\d+)", raw)
        if m_ref:
            label, css = "", f'[data-ant="{m_ref.group(1)}"]'
        else:
            # Translate Playwright-only text pseudos into plain text.
            m_txt = re.search(r""":(?:has-text|contains)\(\s*(['"])(.+?)\1\s*\)""", raw)
            if m_txt:
                label = m_txt.group(2)
                css = raw[:m_txt.start()].strip()
                if css and not re.fullmatch(r"[a-z][a-z0-9-]*", css, re.I):
                    css = ""
            else:
                label, css = self._split_click_target(raw)
        before = await self._page_signature()
        dl_before = len(self._saved)
        errors: list[str] = []
        clicked = False

        if css:
            try:
                await self._page.click(css, timeout=8000)
                clicked = True
            except Exception as e:
                errors.append(str(e).split("\n")[0][:160])
                label = label or raw
                # An open menu/overlay intercepts pointer events. Try a forced
                # click first (works for menu items), then close overlays.
                if re.fullmatch(r'\[data-ant="\d+"\]', css):
                    try:
                        await self._page.click(css, timeout=3000, force=True)
                        clicked = True
                    except Exception:
                        try:
                            await self._page.keyboard.press("Escape")
                            await asyncio.sleep(0.3)
                            await self._page.click(css, timeout=4000)
                            clicked = True
                        except Exception as e2:
                            errors.append(str(e2).split("\n")[0][:160])
                            # recover the element's own text so a text click can retry
                            try:
                                label = await self._page.eval_on_selector(
                                    css, "e => (e.innerText || e.getAttribute('aria-label') || '').trim()")
                            except Exception:
                                pass

        if not clicked and label:
            for exact in (True, False):
                try:
                    loc = self._page.get_by_text(label, exact=exact).first
                    if await loc.count() == 0:
                        continue
                    handle = await loc.element_handle()
                    if handle is None:
                        continue
                    target = await self._clickable_ancestor(handle) or handle
                    if await self._click_handle(target):
                        clicked = True
                        break
                except Exception as e:
                    errors.append(str(e).split("\n")[0][:160])

        # Last resort: role-based lookup (buttons whose label is in aria-label).
        if not clicked and label:
            for role in ("button", "link"):
                try:
                    loc = self._page.get_by_role(role, name=label)
                    if await loc.count() and await self._click_handle(await loc.first.element_handle()):
                        clicked = True
                        break
                except Exception:
                    continue

        if not clicked:
            focus_note = await self._focus_near_label(label or raw)
            extra = await self._actionables()
            err = errors[0] if errors else "no element matched"
            if _FILE_LABEL.search(label or raw):
                focus_note = (f"{label or raw!r} is a file name, not a control. Do not click it — "
                              "use browser_download with the download button's text/ref, "
                              "or ctf_files for challenge attachments.")
            return (f"ERROR clicking {raw!r}: {err}\n{focus_note}\n{extra}")

        await asyncio.sleep(0.8)
        await self._wait_for_content(timeout=2.5)
        after = await self._page_signature()
        verdict = ("PAGE CHANGED" if after != before else
                   "NOTHING CHANGED — the page is the same after the click. Read the page "
                   "text: it usually states why (wrong password, validation error, disabled "
                   "control). Do not click it again.")
        dl_note = await self._download_note(dl_before)
        return (f"Clicked: {raw} ({verdict}){dl_note}\n"
                + await self.page_digest(limit=12000))

    async def _focus_near_label(self, label: str) -> str:
        """A label div is not a control; focus its input so browser_fill can work.
        Never focus a random input just because a file name or paragraph matches."""
        if not label:
            return ""
        if _FILE_LABEL.search(label):
            return (f"{label!r} looks like a file name, not a field. Use browser_download "
                    "on the download control, or ctf_files for attachments.")
        try:
            found = await self._page.evaluate(
                """(label) => {
                    const vis = (e) => e && e.offsetParent !== null;
                    const el = [...document.querySelectorAll('label,legend,span,div,td,p,strong')]
                        .find(e => vis(e) && (e.innerText || '').trim() === label);
                    if (!el) return null;
                    let field = null;
                    if (el.tagName === 'LABEL') {
                        field = el.control
                            || (el.htmlFor ? document.getElementById(el.htmlFor) : null);
                    }
                    if (!field && el.parentElement) {
                        const row = el.parentElement;
                        field = row.querySelector(
                            'input:not([type=hidden]),textarea,select');
                    }
                    if (!field || !vis(field)) return null;
                    const tag = field.tagName.toLowerCase();
                    if (tag !== 'textarea' && !/^(text|email|password|search|url|tel|number)$/.test(field.type || '')) {
                        return null;
                    }
                    field.focus();
                    const css = field.id ? '#' + field.id
                        : (field.name ? tag + '[name="' + field.name + '"]' : '');
                    return {kind: field.type || tag, css: css};
                }""", label)
        except Exception:
            return ""
        if not found:
            return ""
        css = f" (css {found['css']})" if found.get("css") else ""
        return (f"That text labels a <{found.get('kind')}> field{css} and it is focused now — "
                "use browser_fill with that field's ref (@N from ACTIONS) or CSS to type into it.")

    async def fill(self, selector: str, value: str, submit: bool = False) -> str:
        """Fill a field with real keystrokes.

        JS value assignment (field.value = ...) is ignored by React/Angular/Google
        forms and produced a bogus 'Wrong password'. This focuses the field and
        types into it, then reads the value back to prove it stuck."""
        await self._ensure_browser()
        sel = (selector or "").strip()
        value = "" if value is None else str(value)
        if not sel:
            return "ERROR: browser_fill needs a selector (e.g. input[type=password] or @14)."
        m_ref = re.fullmatch(r"@(\d+)", sel)
        if m_ref:
            candidates = [f'[data-ant="{m_ref.group(1)}"]']
        else:
            candidates = [sel]
            low = sel.lower()
            if any(w in low for w in ("pass", "pwd")):
                candidates += ["input[type=password]", "input[name=password]",
                               "input[autocomplete=current-password]"]
            elif any(w in low for w in ("email", "user", "login", "identifier")):
                candidates += ["input[type=email]", "input[name=email]", "input[name=username]",
                               "input[autocomplete=username]", "input[type=text]"]
        candidates = list(dict.fromkeys(candidates))

        last_err = ""
        for cand in candidates:
            try:
                loc = self._page.locator(cand).first
                await loc.wait_for(state="visible", timeout=4000)
            except Exception as e:
                last_err = str(e).split("\n")[0][:160]
                continue
            try:
                try:
                    await loc.click(timeout=3000)
                except Exception:
                    await loc.click(timeout=2000, force=True)
                try:
                    await loc.fill("")
                    await loc.press_sequentially(value, delay=12)
                except Exception:
                    await loc.fill(value, timeout=6000)
                actual = ""
                try:
                    actual = await loc.input_value()
                except Exception:
                    pass
                if submit:
                    await loc.press("Enter")
                    await asyncio.sleep(0.6)
                ok_note = "" if (not actual or actual == value) else (
                    f" [warning: field holds {len(actual)} chars, expected {len(value)}]")
                return f"Filled {cand} ({len(value)} chars){ok_note}"
            except Exception as e:
                last_err = str(e).split("\n")[0][:160]
                continue
        return (f"ERROR filling {sel}: {last_err or 'no input matched'}\n"
                "The input may be inside an iframe or behind a loading overlay. "
                "Wait a moment, re-read the page, and use the exact CSS selector it shows.\n"
                + await self._actionables())

    @staticmethod
    def _tidy_text(text: str, limit: int = 0) -> tuple[str, int]:
        """Collapse whitespace, drop repeated chrome lines, keep order."""
        lines: list[str] = []
        counts: dict[str, int] = {}
        for raw in (text or "").splitlines():
            line = re.sub(r"[ \t]+", " ", raw).strip()
            if not line:
                if lines and lines[-1] != "":
                    lines.append("")
                continue
            if line in ("Skip to main content", "Skip navigation"):
                continue
            counts[line] = counts.get(line, 0) + 1
            lines.append(line)
        out = []
        for line in lines:
            if line and len(line) <= 46 and counts.get(line, 0) >= 3:
                continue          # nav items repeated around the page
            out.append(line)
        text = "\n".join(out).strip()
        text = re.sub(r"\n{3,}", "\n\n", text)
        total = len(text)
        if limit and total > limit:
            text = text[:limit].rstrip() + (
                f"\n... [TEXT CUT at {limit} of {total} chars — call browser_get_text "
                "for the full text; it is also saved to workspace/notes]")
        return text, total

    async def _scan(self) -> dict:
        await self._ensure_browser()
        try:
            data = await self._page.evaluate(_SCAN_JS)
        except Exception as e:
            return {"error": str(e)}
        if not isinstance(data, dict):
            data = {}
        data.setdefault("title", "")
        data.setdefault("url", self._page.url)
        data.setdefault("text", "")
        data.setdefault("refs", [])
        data.setdefault("cards", [])
        data.setdefault("menus", [])
        data.setdefault("auth", "")
        return data

    async def page_digest(self, limit: int = 12000) -> str:
        """One-pass page read: main text (no site chrome), the item cards
        (challenges, machines, results), and numbered actions (@N). The model
        is meant to decide from this single snapshot instead of re-reading."""
        await self._ensure_browser()
        await self._maybe_settle()
        data = await self._scan()
        if data.get("error"):
            return f"ERROR reading page: {data['error']}"
        try:
            title = data.get("title") or await self._page.title()
        except Exception:
            title = data.get("title") or ""
        url = data.get("url") or self._page.url
        text, total_chars = self._tidy_text(data.get("text", ""), limit)
        try:
            text.encode("cp1252")
        except UnicodeEncodeError:
            text = text.encode("cp1252", "replace").decode("cp1252")

        out = [f"PAGE: {title}", f"URL: {url}"]

        # Session state goes first: the header that proves you are signed in is
        # outside <main>, so without this the agent re-runs the login flow while
        # already authenticated (the dashboard loop).
        auth = data.get("auth") or ""
        if auth == "logged-in":
            out.append("\n>> SESSION: LOGGED IN (account/avatar or Logout control is "
                       "present). You are authenticated — do NOT try to log in again; "
                       "continue the task.")
        elif auth == "logged-out":
            out.append("\n>> SESSION: LOGGED OUT (a Sign in / Log in control is visible). "
                       "Authenticate once, then continue.")

        # An open menu is the single most missed thing after a click. Show it
        # FIRST, before anything can be truncated, and name the exact ref.
        menus = data.get("menus") or []
        if menus:
            out.append("\n>> MENU IS OPEN — a dropdown/popup appeared. Pick one of "
                       "these; do NOT click the trigger again:")
            for m in menus:
                for it in (m.get("items") or []):
                    ref = f"@{it['ref']}" if it.get("ref") else "   "
                    line = f"   {ref:<5} {it.get('text', '')!r}"
                    if it.get("href"):
                        line += f"  -> {it['href']}"
                    out.append(line)

        cards = data.get("cards") or []
        if cards:
            out.append(f"\nITEMS ({len(cards)}) — these are the things on this page. "
                       "Pick one HERE; do not re-read the page to find them:")
            for i, c in enumerate(cards, 1):
                t = str(c.get("title", "")).strip().replace("\n", " ")[:90]
                meta = str(c.get("meta", "")).strip().replace("\n", " ")[:120]
                acts = " · ".join(a for a in (c.get("actions") or []) if a)[:60]
                line = f"  {i:>2}. {t}"
                if meta:
                    line += f"  ({meta})"
                if acts:
                    line += f"  [actions: {acts}]"
                if c.get("href"):
                    line += f"  -> {c['href']}"
                out.append(line)

        refs = [r for r in (data.get("refs") or []) if not r.get("chrome")]
        if refs:
            out.append('\nACTIONS — click or fill by ref: browser_click {"selector": "@12"} '
                       "(refs are valid for this page state; browser_observe refreshes them):")
            for r in refs[:140]:
                tag = str(r.get("tag", ""))
                label = str(r.get("label", "")).replace("\n", " ")[:60]
                line = f"  @{r.get('ref'):<3} {tag}"
                if r.get("type"):
                    line += f"[{r['type']}]"
                if r.get("has_value"):
                    line += " (has value)"
                if label:
                    line += f"  {label!r}"
                if r.get("css"):
                    line += f"  css={r['css']}"
                if tag == "a" and r.get("href"):
                    line += f"  -> {str(r['href'])[:140]}"
                out.append(line)

        out.append("\nMAIN TEXT:\n" + (text or "(no text)"))
        h, v = int(data.get("height") or 0), int(data.get("viewport") or 1)
        if h > v * 1.3:
            out.append(f"\nPAGE HEIGHT: {h}px vs viewport {v}px. The text above is already "
                       "the whole rendered page; scroll only if a list looks short "
                       "(lazy loading), then read again.")
        if self._saved:
            path, size = self._saved[-1]
            out.append(f"\nLAST DOWNLOAD: {path} ({size} bytes)")
        return "\n".join(out)

    _SCROLL_JS = """async ({direction, amount, to_end}) => {
        const sleep = (ms) => new Promise(r => setTimeout(r, ms));
        const root = document.scrollingElement || document.documentElement;
        const height = () => Math.max(
            root.scrollHeight,
            document.body ? document.body.scrollHeight : 0
        );
        const targets = () => {
            const list = [root];
            for (const el of document.querySelectorAll('div, main, section, article, ul, ol')) {
                const s = getComputedStyle(el);
                if ((s.overflowY === 'auto' || s.overflowY === 'scroll')
                    && el.scrollHeight > el.clientHeight + 80
                    && el.clientHeight > 120) list.push(el);
            }
            return list;
        };
        const dir  = direction === 'up' ? -1 : 1;
        const step = Math.max(300, Math.round(window.innerHeight * 0.85));
        if (to_end && direction !== 'up') {
            // Walk down in viewport-sized steps so lazy loaders and infinite
            // lists actually render; stop when the height has been stable twice.
            let last = -1, stable = 0, loops = 0;
            while (loops < 40) {
                loops++;
                let moved = false;
                for (const t of targets()) {
                    const before = t.scrollTop;
                    t.scrollTop = Math.min(t.scrollHeight, t.scrollTop + step);
                    if (t.scrollTop !== before) moved = true;
                }
                await sleep(200);
                const h = height();
                if (h === last && !moved) stable++; else stable = 0;
                last = h;
                if (stable >= 2) break;
            }
        } else {
            for (const t of targets()) {
                if (to_end) t.scrollTop = direction === 'up' ? 0 : t.scrollHeight;
                else t.scrollTop += Math.abs(amount || step) * dir;
            }
            await sleep(350);
        }
        const h = height();
        const y = (window.scrollY || root.scrollTop || 0);
        return JSON.stringify({
            scrollY: Math.round(y),
            scrollHeight: Math.round(h),
            viewport: window.innerHeight,
            atBottom: y + window.innerHeight >= h - 4,
        });
    }"""

    async def scroll(self, direction: str = "down", amount: int = 0,
                     to_end: bool = True) -> str:
        """Scroll the page (and its inner scroll containers) all the way to the
        end, in viewport-sized steps so lazy content loads. Returns the position,
        whether the bottom was reached, and the text at the bottom of the page."""
        await self._ensure_browser()
        direction = str(direction or "down").lower()
        try:
            raw = await self._page.evaluate(
                self._SCROLL_JS,
                {"direction": direction, "amount": int(amount or 0),
                 "to_end": bool(to_end)},
            )
            data = json.loads(raw) if isinstance(raw, str) else (raw or {})
        except Exception as e:
            return f"ERROR scrolling: {e}"
        try:
            text = await self._page.inner_text("body")
        except Exception:
            text = ""
        try:
            text = text.encode("cp1252", "replace").decode("cp1252")
        except Exception:
            pass
        tail = text[-1500:].strip()
        y = data.get("scrollY", 0)
        h = data.get("scrollHeight", 0)
        v = data.get("viewport", 1) or 1
        at_bottom = bool(data.get("atBottom"))
        if h <= v * 1.15:
            verdict = (f"THE PAGE DOES NOT SCROLL ({h}px tall vs {v}px viewport). "
                       "All the content is already on screen — do not call browser_scroll again. "
                       "Read the page text / act on it instead.")
        elif at_bottom:
            verdict = "REACHED THE END OF THE PAGE — do not scroll again; read the text or act."
        else:
            verdict = "more page remains — call browser_scroll again"
        return (f"SCROLLED {direction}: {verdict}\n"
                f"POSITION: y={y} / {h}px (viewport {v}px)\n"
                f"PAGE TEXT: {len(text)} chars\n"
                f"--- BOTTOM OF PAGE ---\n{tail}")

    async def get_page_text(self, selector: str = "", scroll: bool = True,
                            limit: int = 0) -> str:
        """Main-content text of the page (no nav/header/footer chrome). With
        scroll=True it first walks the page to load lazy sections. Long pages are
        saved whole to workspace/notes and the text is returned up to `limit`."""
        await self._ensure_browser()
        if selector:
            try:
                el = await self._page.query_selector(selector)
                return await el.inner_text() if el else f"Selector not found: {selector}"
            except Exception as e:
                return f"ERROR getting text: {e}"
        if scroll:
            try:
                await self.scroll(to_end=True)
            except Exception:
                pass
        await self._maybe_settle()
        data = await self._scan()
        if data.get("error"):
            return f"ERROR reading page: {data['error']}"
        full, total = self._tidy_text(data.get("text", ""), 0)
        try:
            full.encode("cp1252")
        except UnicodeEncodeError:
            full = full.encode("cp1252", "replace").decode("cp1252")
        cap = int(limit) if limit and int(limit) > 0 else 24000
        items = len(data.get("cards") or [])
        tail = (f"\n\n[PAGE: {data.get('title','')} · {total} chars"
                + (f" · {items} items — browser_observe shows them with refs" if items else "")
                + "]")
        if total > cap:
            p = self.store.save_text(full, f"page_{int(asyncio.get_event_loop().time())}.txt",
                                     folder="notes", kind="page_dump")
            return (full[:cap].rstrip()
                    + f"\n... [cut at {cap} of {total} chars; the whole text is saved at {p}]"
                    + tail)
        return full + tail

    async def get_page_html(self, selector: str = "") -> str:
        await self._ensure_browser()
        try:
            if selector:
                el = await self._page.query_selector(selector)
                return await el.inner_html() if el else f"Selector not found: {selector}"
            html = await self._page.content()
            if len(html) > 12000:
                return (html[:12000] +
                        f"\n… [TRUNCATED: page is {len(html)} chars of HTML. Do not dump the "
                        "whole page again — call browser_get_html with a selector, or "
                        "browser_get_text for the readable content.]")
            return html
        except Exception as e:
            return f"ERROR getting HTML: {e}"

    async def screenshot(self, filename: str = "screenshot.png", selector: str = "") -> str:
        await self._ensure_browser()
        path = self.store.next_path("screenshots", filename or "screenshot.png")
        try:
            if selector:
                el = await self._page.query_selector(selector)
                if el:
                    await el.screenshot(path=str(path))
                else:
                    return f"Selector not found: {selector}"
            else:
                await self._page.screenshot(path=str(path), full_page=True)
            self.store.record(path, kind="screenshot")
            return f"Screenshot saved: {path}"
        except Exception as e:
            return f"ERROR taking screenshot: {e}"

    async def execute_js(self, script: str = "", js: str = "") -> str:
        """Run JS on the page. Accepts a bare snippet with `return`, or an
        expression / arrow function. Empty call returns usage instead of crashing."""
        script = (script or js or "").strip()
        if not script:
            return ('ERROR: browser_js needs a script. Example: '
                    '{"script": "return document.title"} or '
                    '{"script": "document.querySelector(\'h1\').innerText"}')
        await self._ensure_browser()
        warn = ""
        if re.search(r"\.value\s*=", script):
            warn = ("WARNING: assigning .value does not update React/Angular state — "
                    "the form will submit the old value. Use browser_fill instead.\n")
        body = None
        try:
            result = await self._page.evaluate(script)
        except Exception as first:
            if "Illegal return statement" in str(first) or "SyntaxError" in str(first):
                try:
                    result = await self._page.evaluate(f"async () => {{ {script} }}")
                except Exception as e:
                    return f"ERROR executing JS: {e}"
            else:
                return f"ERROR executing JS: {first}"
        try:
            body = json.dumps(result) if not isinstance(result, str) else result
        except Exception:
            body = str(result)
        body = body[:6000] if body else "(no value returned)"
        return warn + body

    async def fetch(self, url: str, method: str = "GET", headers: dict = None,
                    body: str = None) -> str:
        """HTTP call made from inside the page: keeps the site's cookies and its
        Cloudflare bot clearance. Returns JSON {"status": int, "body": str}."""
        await self._ensure_browser()
        js = """async ({url, method, headers, body}) => {
            const opt = {method, credentials: 'include',
                         headers: Object.assign({'Accept': 'application/json'}, headers || {})};
            if (body !== null && body !== undefined) opt.body = body;
            try {
                const r = await fetch(url, opt);
                const t = await r.text();
                return JSON.stringify({status: r.status, body: t});
            } catch (e) {
                return JSON.stringify({status: 0, body: String(e)});
            }
        }"""
        try:
            raw = await self._page.evaluate(js, {"url": url, "method": method,
                                                 "headers": headers or {}, "body": body})
        except Exception as e:
            raw = json.dumps({"status": 0, "body": f"browser fetch failed: {e}"})
        try:
            data = json.loads(raw)
        except Exception:
            return raw
        if data.get("status"):
            return raw
        # A page-level fetch to another origin is blocked by CORS (status 0).
        # The browser's own HTTP client is not CORS-limited and still sends the
        # session cookies for that origin.
        try:
            resp = await self._context.request.fetch(
                url, method=method, headers=headers or {}, data=body,
                timeout=45000, fail_on_status_code=False,
            )
            return json.dumps({"status": resp.status,
                               "body": (await resp.text())[:200000]})
        except Exception as e:
            return json.dumps({"status": 0,
                               "body": f"{data.get('body')}; browser request fallback failed: {e}"})

    async def _actionables(self) -> str:
        """What the operator could click — used when a selector doesn't exist."""
        try:
            data = await self._page.evaluate(
                "() => ({buttons: [...document.querySelectorAll('button, [role=button], a')]"
                ".filter(e => e.offsetParent).map(e => (e.innerText || '').trim().slice(0, 32))"
                ".filter(Boolean), inputs: [...document.querySelectorAll('input')]"
                ".filter(e => e.offsetParent).map(e => e.type + ':' + (e.name || e.id || e.placeholder || '?'))})"
            )
        except Exception:
            return ""
        btns = " | ".join(dict.fromkeys(data.get("buttons") or []))[:260]
        ins  = " | ".join(dict.fromkeys(data.get("inputs") or []))[:200]
        return (f"Clickable: {btns}\nVisible inputs: {ins}\n"
                f"Use browser_observe to get @N refs, then browser_click "
                f"{{\"selector\": \"@N\"}}.")

    async def wait_for(self, selector: str = "", timeout: int = 15, expected: str = "") -> str:
        """Wait for a CSS selector OR for some text to appear. Never stalls: if the
        page stops changing and the target is still missing it returns the current
        page immediately (the old version could burn the whole budget on a guess)."""
        await self._ensure_browser()
        try:
            timeout = max(1, min(int(timeout or 15), 60))
        except Exception:
            timeout = 15
        if expected or not selector:
            return await self._wait_for_text(expected, timeout)
        try:
            await self._page.wait_for_selector(selector, timeout=timeout * 1000)
            return f"Element appeared: {selector}"
        except Exception as e:
            return (f"Timeout waiting for selector {selector!r} after {timeout}s "
                    f"({str(e).splitlines()[0][:120]}). Current page:\n"
                    + await self.page_digest(limit=6000))

    async def _wait_for_text(self, expected: str, timeout: int) -> str:
        """Poll for text, but stop the moment the page is stable without it."""
        loop = asyncio.get_event_loop()
        deadline = loop.time() + timeout
        base_sig = None
        stable = 0
        while True:
            try:
                text = (await self._page.inner_text("body")) or ""
            except Exception:
                text = ""
            if expected and expected.lower() in text.lower():
                return (f"DETECTED {expected!r} on the page.\n"
                        + await self.page_digest(limit=6000))
            # Coarse signature (first 600 chars) so a ticking clock at the bottom
            # doesn't look like "still changing" forever.
            sig = f"{len(text)}|{hash(text[:600])}"
            if sig == base_sig:
                stable += 1
            else:
                base_sig, stable = sig, 0
            if stable >= 3:
                who = f"{expected!r} never appeared" if expected else "nothing changed"
                return (f"NOT FOUND: {who} and the page is stable. Do NOT wait again — "
                        "read the current state below and act on it.\n"
                        + await self.page_digest(limit=6000))
            if loop.time() >= deadline:
                return (f"NOT FOUND after {timeout}s: {expected!r}. Current page:\n"
                        + await self.page_digest(limit=6000))
            await asyncio.sleep(0.4)

    async def get_cookies(self) -> str:
        await self._ensure_browser()
        try:
            cookies = await self._context.cookies()
            return json.dumps(cookies, indent=2)
        except Exception as e:
            return f"ERROR getting cookies: {e}"

    async def set_cookie(self, name: str, value: str, domain: str = "") -> str:
        await self._ensure_browser()
        try:
            cookie: dict = {"name": name, "value": value}
            if domain:
                cookie["domain"] = domain
            await self._context.add_cookies([cookie])
            return f"Cookie set: {name}"
        except Exception as e:
            return f"ERROR setting cookie: {e}"

    _USER_FIELDS = (
        "input[name=login]", "input[name=username]", "input[name=email]",
        "input[type=email]", "input[autocomplete=username]",
        "input[name=user]", "input[type=text]",
    )
    _PASS_FIELDS = ("input[type=password]", "input[name=password]")

    async def _first(self, selectors, timeout: int = 2500):
        for sel in selectors:
            try:
                el = await self._page.query_selector(sel)
                if el and await el.is_visible():
                    return sel
            except Exception:
                continue
        return ""

    async def login(
        self,
        url: str = "",
        username: str = "",
        password: str = "",
        username_selector: str = "",
        password_selector: str = "",
        submit_selector: str   = "",
    ) -> str:
        """Sign in on whatever login form is on screen (works for GitHub OAuth too).
        Auto-detects the fields, so a wrong/absent selector can never hang for 30s."""
        await self._ensure_browser()
        if url:
            try:
                await self._page.goto(url, wait_until="domcontentloaded", timeout=45000)
            except Exception as e:
                return f"ERROR opening {url}: {e}"
            await asyncio.sleep(0.8)
        if not username or not password:
            return "ERROR: username and password are required."

        user_sel = ""
        if username_selector:
            try:
                if await self._page.query_selector(username_selector):
                    user_sel = username_selector
            except Exception:
                pass
        user_sel = user_sel or await self._first(self._USER_FIELDS)
        pass_sel = ""
        if password_selector:
            try:
                if await self._page.query_selector(password_selector):
                    pass_sel = password_selector
            except Exception:
                pass
        pass_sel = pass_sel or await self._first(self._PASS_FIELDS)

        if not user_sel or not pass_sel:
            return ("NO LOGIN FORM ON THIS PAGE — nothing was filled.\n"
                    "This is usually an OAuth page: click the provider first "
                    "(e.g. browser_click {'selector': 'GitHub'}) and call "
                    "browser_login again on the provider's own form.\n"
                    + await self._actionables())

        try:
            await self._page.fill(user_sel, username, timeout=8000)
            await self._page.fill(pass_sel, password, timeout=8000)
            await self._try_audio_captcha(self._page)
            if submit_selector:
                await self._page.click(submit_selector, timeout=8000)
            else:
                await self._page.press(pass_sel, "Enter")
            await asyncio.sleep(3)
            try:
                body = await self._page.inner_text("body")
            except Exception:
                body = ""
            if _2FA_RE.search(body or ""):
                return ("2FA REQUIRED \u2014 the site is asking for a verification code.\n"
                        "If the page offers 'Send code to email' / 'Email me a code' / "
                        "'Use a different method', click that option first (preferred over "
                        "an authenticator app). Then call the ask tool to get the code from "
                        "the operator, fill it with browser_fill and submit. Do NOT invent "
                        "a code.\n" + await self.page_digest(limit=1400))
            await self._save_session()
        except Exception as e:
            return f"ERROR logging in: {e}\n" + await self._actionables()
        finally:
            await self._save_session()
        return "SIGNED IN (fields: %s / %s)\n" % (user_sel, pass_sel) + await self.page_digest(limit=900)

    # ── HTB-specific helpers ─────────────────────────────────────────────

    async def htb_login(self, username: str, password: str) -> str:
        # app.hackthebox.com/login 404s (the real form lives on account.*), and
        # it 404s for signed-in sessions too — check the session before filling.
        await self.navigate("https://app.hackthebox.com/home")
        try:
            data = await self._scan()
            signed_in = (data.get("auth") or "") == "logged-in"
        except Exception:
            signed_in = False
        if signed_in:
            return ("ALREADY SIGNED IN to Hack The Box — credentials not needed, "
                    "do not run the login flow again.\n" + await self.page_digest(limit=900))
        return await self.login(
            url               = "https://account.hackthebox.com/login",
            username          = username,
            password          = password,
            username_selector = "input[name=email], input[type=email]",
            password_selector = "input[type=password]",
            submit_selector   = "button[type=submit]",
        )

    async def htb_dashboard(self) -> str:
        return await self.navigate("https://app.hackthebox.com/dashboard")

    async def htb_active_machines(self) -> str:
        content = await self.navigate("https://app.hackthebox.com/machines/list/active")
        return content[:5000]

    async def htb_submit_flag(self, flag: str, machine_id: str = "") -> str:
        await self._ensure_browser()
        try:
            await self._page.goto("https://app.hackthebox.com/machines", timeout=20000)
            if machine_id:
                await self._page.click(f"[data-id='{machine_id}']", timeout=5000)
                await asyncio.sleep(1)
            await self._page.fill("input[placeholder*='flag' i], input[placeholder*='Flag' i]", flag)
            await self._page.keyboard.press("Enter")
            await asyncio.sleep(2)
            return await self._page.inner_text("body")
        except Exception as e:
            return f"ERROR submitting flag: {e}"

    _HTB_INSTANCE_RE = re.compile(
        r"\b((?:\d{1,3}\.){3}\d{1,3}:\d{2,5}|[a-z0-9][a-z0-9.-]*\.hackthebox\.(?:com|eu):\d{2,5})\b",
        re.I,
    )

    async def htb_challenge_start(self, slug: str = "", timeout: int = 120) -> str:
        """Open an HTB challenge page, click Start Instance (or Spawn Container),
        and return the remote host:port to attack.

        HTB web/misc challenges run server-side; the downloaded source only
        contains a decoy flag (`HTB{fake_flag_for_testing}`), so the working
        target is always the instance, never a local build."""
        await self._ensure_browser()
        raw = (slug or "").strip()
        m = re.search(r"/challenges/([^/?#]+)", raw)
        if m:
            raw = m.group(1)
        raw = raw.strip("/")
        if not raw:
            return ('ERROR: give the challenge slug from the URL, e.g. '
                    '{"slug": "offlinea"} for app.hackthebox.com/challenges/offlinea')
        digest = await self.navigate(f"https://app.hackthebox.com/challenges/{raw}")
        if digest.startswith("ERROR"):
            return digest
        body = ""
        try:
            body = await self._page.inner_text("body")
        except Exception:
            pass
        if re.search(r"\b404\b|not found", body[:300], re.I):
            return (f"ERROR: challenge '{raw}' page not found. Check the slug.\n" + digest)

        running = self._HTB_INSTANCE_RE.search(body)
        if running and re.search(r"\b(running|instance|expires|stop instance)\b", body, re.I):
            return (f"CHALLENGE INSTANCE IS ALREADY RUNNING: {running.group(1)}\n"
                    "Use this host:port as the attack target. The challenge files are for "
                    "analysis only — their flag.txt is a decoy, the real flag comes from "
                    "the running instance.\n" + digest)

        labels = ["Start Instance", "Spawn Container", "Deploy Challenge",
                  "Start Challenge", "Launch Instance"]
        clicked = ""
        for label in labels:
            loc = self._page.locator(f"button:has-text('{label}'), a:has-text('{label}')")
            try:
                if not await loc.count():
                    continue
                await loc.first.click(timeout=6000)
                clicked = label
                break
            except Exception:
                continue
        if not clicked:
            return ("ERROR: no Start Instance / Spawn Container button on this page. "
                    "It may be a retired challenge or this is not a challenge page.\n" + digest)

        deadline = time.monotonic() + max(20, int(timeout or 120))
        last = ""
        while time.monotonic() < deadline:
            await asyncio.sleep(3)
            try:
                body = await self._page.inner_text("body")
            except Exception:
                body = last
            last = body or last
            found = self._HTB_INSTANCE_RE.search(body or "")
            if found:
                return (f"CHALLENGE INSTANCE STARTED via '{clicked}': {found.group(1)}\n"
                        "THIS is the target — scan/attack this host:port. Do NOT build the "
                        "downloaded source locally and do NOT trust a flag inside it "
                        "(flag.txt in challenge files is a decoy).\n"
                        + await self.page_digest(limit=1500))
        return (f"ERROR: clicked '{clicked}' but no host:port appeared within "
                f"{timeout}s. The instance may still be booting — call "
                f"htb_challenge_start again to read the page.\n" + await self.page_digest(limit=1500))

    async def htb_challenge_stop(self, slug: str = "") -> str:
        """Stop/terminate the running HTB challenge instance (cleanup)."""
        await self._ensure_browser()
        raw = (slug or "").strip()
        m = re.search(r"/challenges/([^/?#]+)", raw)
        if m:
            raw = m.group(1)
        raw = raw.strip("/")
        if not raw:
            return 'ERROR: give the challenge slug, e.g. {"slug": "offlinea"}'
        digest = await self.navigate(f"https://app.hackthebox.com/challenges/{raw}")
        if digest.startswith("ERROR"):
            return digest
        for label in ["Stop Instance", "Terminate Instance", "Stop Container",
                      "Stop challenge", "Terminate"]:
            loc = self._page.locator(f"button:has-text('{label}'), a:has-text('{label}')")
            try:
                if not await loc.count():
                    continue
                await loc.first.click(timeout=6000)
                await asyncio.sleep(2)
                return f"STOPPED the challenge instance (clicked '{label}').\n" + \
                       await self.page_digest(limit=800)
            except Exception:
                continue
        return "No Stop/Terminate control found (instance may already be stopped).\n" + digest

    # ── operator help: attach, tabs, observe, wait ────────────────────────

    async def attach(self, port: int = 9222, url_contains: str = "") -> str:
        """Attach to the Chrome/Edge window the operator already has open and use
        its real tabs — same cookies, same logins, same manual help. The browser
        must have been started with --remote-debugging-port=<port>."""
        if not PLAYWRIGHT_OK:
            return "ERROR: playwright not installed (pip install playwright)"
        if not self._attached:
            await self._shutdown()
        try:
            if self._playwright is None:
                self._playwright = await async_playwright().start()
        except Exception as e:
            return f"ERROR starting playwright: {e}"
        endpoint = f"http://127.0.0.1:{int(port)}"
        try:
            browser = await self._playwright.chromium.connect_over_cdp(endpoint)
        except Exception as e:
            return (
                f"ERROR could not attach to a browser at {endpoint}: {e}\n"
                "Start the operator's browser with remote debugging first, e.g.:\n"
                '  chrome.exe --remote-debugging-port=9222\n'
                '  msedge.exe --remote-debugging-port=9222\n'
                "(close it fully first — the flag is ignored on an already-running browser).\n"
                "Without attach, the agent uses its own Playwright window, which the\n"
                "operator can still use by hand: browser_headless is false."
            )
        contexts = [c for c in (browser.contexts or [])]
        context  = contexts[0] if contexts else await browser.new_context()
        pages    = [p for p in context.pages if not p.is_closed()]
        page     = None
        if url_contains:
            needle = url_contains.lower()
            page = next((p for p in pages if needle in (p.url or "").lower()), None)
        if page is None:
            page = pages[-1] if pages else await context.new_page()
        self._browser, self._context, self._page = browser, context, page
        self._attached = True
        self._install_download_hook()
        return (f"ATTACHED to the operator's browser at {endpoint}\n"
                + await self.tabs() + "\n\n" + await self.page_digest(limit=12000))

    async def tabs(self, index: int = -1, url_contains: str = "") -> str:
        """List every open tab; pass index or url_contains to switch to one.
        Reads tabs the operator opened by hand, so nothing is invisible."""
        await self._ensure_browser()
        try:
            pages = [p for p in self._context.pages if not p.is_closed()]
        except Exception as e:
            return f"ERROR listing tabs: {e}"
        try:
            idx = int(index)
        except Exception:
            idx = -1
        if idx >= 0:
            if idx < len(pages):
                self._page = pages[idx]
                try:
                    await self._page.bring_to_front()
                except Exception:
                    pass
            else:
                return f"ERROR: tab {idx} does not exist ({len(pages)} tabs open)\n" + await self.tabs()
        elif url_contains:
            needle = str(url_contains).lower()
            match = next((p for p in pages if needle in (p.url or "").lower()), None)
            if match is None:
                return f"ERROR: no tab matching '{url_contains}' ({len(pages)} tabs open)\n" + await self.tabs()
            self._page = match
        rows = []
        for i, p in enumerate(pages):
            try:
                title = (await p.title())[:70]
            except Exception:
                title = ""
            mark = "*" if p is self._page else " "
            rows.append(f" {mark}[{i}] {title} — {p.url}")
        return "OPEN TABS (* = active):\n" + ("\n".join(rows) if rows else " (none)")

    async def observe(self) -> str:
        """Re-read the live page (and every tab) right now — use it after the
        operator says they did something, or before deciding a step failed."""
        await self._ensure_browser()
        self._install_download_hook()
        return await self.tabs() + "\n\n" + await self.page_digest(limit=14000)

    async def _signature(self) -> str:
        try:
            text = await self._page.inner_text("body")
        except Exception:
            text = ""
        return f"{self._page.url}|{len(text)}|{hash(text[:4000])}"

    async def wait_for_user(self, expected: str = "", timeout: int = 120) -> str:
        """Wait while the operator helps by hand — opening a tab, signing in,
        approving 2FA, solving a captcha — then report the new page state.
        With `expected`, finishes as soon as that text appears on the page.
        With no `expected`, finishes as soon as the page changes at all."""
        await self._ensure_browser()
        try:
            timeout = max(1, min(int(timeout or 120), 45))
        except Exception:
            timeout = 45
        try:
            base = await self._signature()
        except Exception:
            base = ""
        loop    = asyncio.get_event_loop()
        deadline = loop.time() + timeout
        verdict  = ""
        sig       = ""
        stable    = 0
        while True:
            try:
                text = await self._page.inner_text("body")
            except Exception as e:
                if "closed" in str(e).lower():
                    # operator closed/opened tabs — re-attach to whatever is live
                    self._page = None
                    await self._ensure_browser()
                    continue
                text = ""
            if expected and expected.lower() in (text or "").lower():
                verdict = f"DETECTED '{expected}' on the page — the operator's step is done."
                break
            if not expected:
                try:
                    changed = await self._signature() != base
                except Exception:
                    changed = False
                if changed:
                    verdict = "PAGE CHANGED — the operator did something; this is the new state."
                    break
            else:
                # Nobody is coming to type '{expected}'. If the page has stopped
                # changing it will never appear — stop waiting and show the state.
                cur = f"{len(text or '')}|{hash((text or '')[:600])}"
                if cur == sig:
                    stable += 1
                else:
                    sig, stable = cur, 0
                if stable >= 3:
                    verdict = (f"STOPPED: '{expected}' never appeared and the page is "
                               "stable. Do NOT wait again — read the state below and act.")
                    break
            if loop.time() >= deadline:
                verdict = (f"NO CHANGE after {timeout}s — the expected state did not appear. "
                           "Read the page below; use browser_observe or act directly.")
                break
            await asyncio.sleep(1.0)
        return verdict + "\n" + await self.tabs() + "\n\n" + await self.page_digest(limit=8000)

    async def close(self) -> str:
        await self._save_session()
        if self._attached:
            await self._shutdown()
            return "Detached from the operator's browser (their tabs and session stay open)."
        await self._shutdown()
        return "Browser closed."
