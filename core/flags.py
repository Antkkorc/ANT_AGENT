"""
Flag detection — one place decides what is a real flag.

The old pattern matched anything shaped like `xxx{...}`, including minified CSS
on ordinary websites. Font Awesome, for example, ships rules such as

    .fa-flag:before{content:"\f024"}   /* plus --fa: custom properties */

which the regex happily reported as `flag{--fa:"\f024";--fa--fa:"\f024\f024"}`.
That is how a normal browsing run ended up claiming six captured flags and the
operator was told something that was not true.

Rules here:
  * strip <style>/<script> blocks before scanning (CSS/JS is not page content);
  * reject content that can only be CSS/JS syntax (backslashes, semicolons,
    quotes, --fa, url(), var(), ...);
  * reject placeholders;
  * keep the real formats: flag{}, HTB{}, picoCTF{}, CTF{}, NahamCon{}, N0PS{}.
"""

from __future__ import annotations
import re

# A real flag, found in tool output.
FLAG_RE = re.compile(
    r"(?:flag|picoCTF|HTB|N0PS|NahamCon|CTF)\{[^}\s]{2,120}\}", re.I)

# Inline CSS/JS is not page content and produces the worst false positives.
_STYLE_BLOCK = re.compile(r"<(?:style|script)\b[^>]*>.*?</(?:style|script)>",
                          re.I | re.S)

# Characters/snippets that only appear in CSS or JS, never in a real flag.
_JUNK = re.compile(
    r"[\\;<>\"'`]|--fa|url\(|var\(|@font|font-family|fontawesome|"
    r"content:|display:|position:|rgba?\(|#[0-9a-f]{3,8}\b",
    re.I,
)

# Placeholder patterns that look like flags but are NOT real flags.
FLAG_PLACEHOLDERS = re.compile(
    r"(?:flag|HTB|CTF)\{(?:"
    r"s0me_t3xt|some_text|example|placeholder|flag_here|insert_flag|"
    r"your_flag|the_flag|a_flag|flag_value|xxx|yyy|zzz|"
    r"[a-z_]{1,8}\d?[a-z_]{1,8}"
    r")\}",
    re.I,
)


def is_real_flag(flag: str) -> bool:
    """True only for a flag that a human could actually submit."""
    flag = (flag or "").strip()
    m = re.match(r"^[A-Za-z0-9_]{1,20}\{(.+)\}$", flag, re.S)
    if not m:
        return False
    content = m.group(1).strip()
    if not 4 <= len(content) <= 100:
        return False
    if FLAG_PLACEHOLDERS.match(flag):
        return False
    if _JUNK.search(content) or _JUNK.search(flag[:flag.index("{")]):
        return False
    if not re.search(r"[A-Za-z0-9]", content):
        return False
    # All-lowercase words with underscores and nothing else = template text.
    if re.fullmatch(r"[a-z_]+", content) and len(content) < 20:
        return False
    return True


def extract_flags(text: str) -> list[str]:
    """Every real flag in `text`, in order, without duplicates."""
    if not text:
        return []
    clean = _STYLE_BLOCK.sub(" ", str(text))
    out: list[str] = []
    for found in FLAG_RE.findall(clean):
        if is_real_flag(found) and found not in out:
            out.append(found)
    return out
