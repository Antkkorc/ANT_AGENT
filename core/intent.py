"""
Intent router — decide what the operator actually typed before the agent acts.

Kinds:
  greeting     "hi", "good morning"                 → greet back, no tools
  chat         small talk, identity, thanks, bye    → conversational reply
  question     "what is X?", "why did that fail?"   → answer (may use one tool)
  task         imperative work or a URL/CTF mention → full agent loop
  continuation "continue", "next", "keep going"     → full agent loop
  command      stop/exit/help handled by the UI     → no model call

The rules are deliberately local and instant; an LLM call just to decide whether
"hi" is a greeting was the reason a hello produced a cybersecurity bio instead
of a hello back.
"""

from __future__ import annotations
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Intent:
    kind: str          # greeting | chat | question | task | continuation | command
    reason: str = ""
    allow_tools: bool = False

    @property
    def conversational(self) -> bool:
        return self.kind in ("greeting", "chat", "question")


_GREETING = re.compile(
    r"^(hi|hey|hello|yo|sup|hiya|heya|howdy|hola|greetings|morning|evening|"
    r"good\s+(morning|afternoon|evening|day)|what'?s\s+up|whats\s+up)"
    r"(\s+(there|bot|agent|friend|ant|1st\.?ant))?[\s!.,?]*$", re.I)

_CHAT = re.compile(
    r"^(thanks|thank\s+you|thx|ty|cheers|nice|great|awesome|perfect|well\s+done|"
    r"good\s+job|good\s+bot|you\s+rock|love\s+it|lol|haha|ok(ay)?|cool|"
    r"bye|goodbye|good\s+night|see\s+you|cya|"
    r"who\s+are\s+you|what\s+are\s+you|what\s+can\s+you\s+do|what\s+do\s+you\s+do|"
    r"how\s+are\s+you|how\s+r\s+u|are\s+you\s+there|you\s+there|are\s+you\s+ok)\b",
    re.I)

_CONTINUE = re.compile(
    r"^(continue|keep\s+going|go\s+on|carry\s+on|resume|next|next\s+one|do\s+it|"
    r"go\s+ahead|proceed|finish\s+it|again)\b", re.I)

_COMMAND = re.compile(
    r"^(stop|cancel|halt|abort|exit|quit|q|clear|graph|history|memory|chats|new|"
    r"resume|help|usage|health|models|model\s+.+|backend(\s+.+)?|mcp|delete\s+.+)$", re.I)

_QUESTION_START = re.compile(
    r"^(what|why|how|when|where|who|which|whose|can|could|would|should|do|does|did|"
    r"is|are|was|were|will|shall|have|has|had)\b", re.I)

_TASK_HINTS = re.compile(
    r"(?i)\b(scan|recon|nmap|gobuster|ffuf|nikto|sqlmap|hydra|exploit|pwn|hack|"
    r"pentest|brute[- ]?force|crack|reverse[- ]?engineer|decompile|"
    r"analy[sz]e|inspect|audit|harden|"
    r"solve|challenge|ctf|flag\{|machine|sherlock|box|lab|target|"
    r"download|upload|extract|decode|encode|decrypt|encrypt|enumerate|fuzz|"
    r"browse|navigate|open\s+the|log\s*in|login|sign\s+in|"
    r"install|set\s*up|setup|configure|deploy|build|create|write|make|generate|"
    r"run|execute|test|check|fix|update|review|refactor|debug|"
    r"search|find|look\s+up|research|gather|collect|organi[sz]e|automate|script|"
    r"connect|ssh|scp|ftp|curl|wget|send|post|monitor|capture|sniff|"
    r"read|summarize|translate|convert|clean|sort|merge|compare|"
    r"do\s+the|work\s+on|take\s+care\s+of|handle|setup|monitor|"
    r"code|program|app|application|website|frontend|backend|function|class|module|"
    r"api|python|javascript|typescript|html|css|sql|react|node|algorithm|"
    r"bot|game|compile|unit\s*test|selftest)\b")

_CTF_HINTS = re.compile(
    r"(?i)\b(ctf|capture\s+the\s+flag|challenge|scoreboard|flag|"
    r"hack\s*the\s*box|htb|nahamcon|picoctf|tryhackme|hackinghub)\b")

_URL = re.compile(r"https?://\S+|www\.\S+|\b[\w-]+\.(com|net|org|io|dev|app|htb|local)\b", re.I)
_FILENAME = re.compile(r"\.(zip|tar|gz|tgz|7z|rar|pdf|png|jpe?g|pcap|txt|py|sh|exe|bin|json)$", re.I)
_FLAG_ASK = re.compile(
    r"(?i)\b(what(?:'s| is|s) (?:the|my) flag|what(?:'s| is|s) flag\b|"
    r"(?:find|get|grab|fetch|read|submit|capture) (?:the|a|my|this) flag)\b")

_IMPERATIVE = re.compile(
    r"(?i)\b(please|can\s+you|could\s+you|would\s+you|will\s+you|"
    r"i\s+want\s+you\s+to|i\s+need\s+you\s+to|go\s+(?:and|ahead)|"
    r"for\s+me|now|right\s+now|asap)\b")


def classify(text: str) -> Intent:
    raw = (text or "").strip()
    low = raw.lower()
    if not raw:
        return Intent("chat", "empty input")

    if _COMMAND.match(low) or low.split()[0] in (
            "stop", "exit", "quit", "clear", "history", "memory", "chats"):
        return Intent("command", "operator command")
    if _CONTINUE.match(low) and len(low.split()) <= 4:
        return Intent("continuation", "continuation cue", allow_tools=True)
    if _GREETING.match(low):
        return Intent("greeting", "greeting")
    if _CHAT.match(low) and len(low.split()) <= 8:
        return Intent("chat", "small talk")

    has_url    = bool(_URL.search(raw))
    has_task   = bool(_TASK_HINTS.search(raw))
    has_ctf    = bool(_CTF_HINTS.search(raw))
    is_question = low.endswith("?") or bool(_QUESTION_START.match(low))
    filename   = bool(_FILENAME.search(raw))

    # Imperative work always wins over the "?" at the end ("can you scan 10.0.0.5?").
    if has_ctf or has_url or has_task:
        # asking for the actual flag is retrieval work, not an explanation
        if has_ctf and _FLAG_ASK.search(raw) and "format" not in low:
            return Intent("task", "asking for the flag itself", allow_tools=True)
        # "how does nmap work?" is a question, not a request to run nmap
        if is_question and not _IMPERATIVE.search(raw):
            # "what's the flag for X?" wants the result fetched, not an explanation
            if has_ctf and re.search(
                    r"\b(find|get|grab|fetch|solve|submit|capture|check|try)\b", low):
                return Intent("task", "question asking for a result", allow_tools=True)
            return Intent("question", "explanatory question", allow_tools=True)
        return Intent("task", "task verb / target present", allow_tools=True)
    if is_question:
        return Intent("question", "question form", allow_tools=True)
    if filename:
        return Intent("task", "file name present", allow_tools=True)
    if len(low.split()) <= 3:
        return Intent("chat", "short conversational input")
    return Intent("task", "default to work", allow_tools=True)


def is_task(text: str) -> bool:
    return classify(text).kind in ("task", "continuation")
