"""
Secret redaction.

Operators paste passwords and tokens into the prompt. Those values must not be
written to history.jsonl, behavior_log.jsonl or printed in tool-call lines, so
every persistence/echo path runs text through redact() first.
"""

from __future__ import annotations
import json
import re
from typing import Any, Dict

REDACTED = "<redacted>"

_SECRET_KEY = re.compile(
    r"(?i)(pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|"
    r"authorization|cookie|set-cookie|session(?:id)?|otp|2fa|pin|"
    r"private[_-]?key|client[_-]?secret|bearer)"
)

_PATTERNS = [
    # Authorization headers first (otherwise key=value eats only "Bearer")
    (re.compile(r"(?i)(authoriz\w*\s*[:=]\s*)(?:bearer\s+)?\S+"), r"\1<redacted>"),
    # personal email addresses
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "<email>"),
    # password="x" / pass: "x" / token=x (quoted or bare)
    (re.compile(
        r"""(?ix)
        \b(pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|authorization|
           cookie|otp|pin|client[_-]?secret)
        \s*[:=]\s*
        ("[^"\n]*"|'[^'\n]*'|[^\s,;}\n]+)
        """), r"\1=<redacted>"),
    # Session values are long tokens; "SESSION: LOGGED IN" is prose, not a secret.
    (re.compile(r"(?i)\b(session(?:id)?)\s*[:=]\s*[\"']?([A-Za-z0-9._\-]{16,})[\"']?"),
     r"\1=<redacted>"),
    # prose / CLI: pass "hunter2", -p 'hunter2', password hunter2
    (re.compile(r"""(?ix)\b(pass(?:word)?|pwd)\s+(?:"[^"\n]*"|'[^'\n]*'|[^\s,;}\n]{3,})"""),
     r"\1 <redacted>"),
    (re.compile(r"""(?ix)((?:^|\s)(?:-p|--password|-pass)\s+)(?:"[^"\n]*"|'[^'\n]*'|[^\s,;}\n]+)"""),
     r"\1<redacted>"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{12,}"), r"\1<redacted>"),
    # well-known token shapes
    (re.compile(r"\bgsk_[A-Za-z0-9]{8,}\b"), REDACTED),
    (re.compile(r"\bnvapi-[A-Za-z0-9_\-]{8,}\b"), REDACTED),
    (re.compile(r"\bAQ\.[A-Za-z0-9_\-]{12,}\b"), REDACTED),
    (re.compile(r"\bcfut_[A-Za-z0-9]{8,}\b"), REDACTED),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{16,}\b"), REDACTED),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), REDACTED),
    # URL userinfo: scheme://user:pass@host
    (re.compile(r"(\w+://)[^/\s:@]+:[^/\s@]+@"), r"\1<redacted>@"),
]


def redact(value: Any) -> str:
    """Return text with credentials removed. Never raises."""
    text = value if isinstance(value, str) else str(value)
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


def _is_secret_key(key: str) -> bool:
    return bool(_SECRET_KEY.search(str(key or "")))


def redact_args(args: Any) -> Any:
    """Redact nested arg dicts by key name (password/token/... -> <redacted>)."""
    if isinstance(args, dict):
        out: Dict[str, Any] = {}
        for k, v in args.items():
            out[k] = REDACTED if _is_secret_key(k) else redact_args(v)
        return out
    if isinstance(args, list):
        return [redact_args(v) for v in args]
    if isinstance(args, str):
        return redact(args)
    return args


def redact_args_json(args: Any) -> str:
    """Compact JSON of args with secrets masked, safe to log or print."""
    try:
        return json.dumps(redact_args(args or {}), ensure_ascii=False, default=str)
    except Exception:
        return redact(args)
