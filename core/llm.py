"""
LLM Router — Groq (multi-key rotation) primary, then Gemini, OpenRouter,
Cloudflare, Anthropic, OpenAI fallback.

Groq key rotation: round-robins across all configured keys (one per concurrent
task), cooling a key down on 429 and dropping it if Groq rejects it as invalid.
Free models catalogue kept current; swap model strings here only.
"""


from __future__ import annotations
import os
import json
import time
import asyncio
import aiohttp
from collections import deque
from typing import Optional
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

if load_dotenv:
    load_dotenv(dotenv_path=Path(__file__).resolve().parent.parent / ".env")


GROQ_RATE_LIMIT_COOLDOWN = 60.0  # seconds a rate-limited key is skipped
GROQ_MAX_TOKENS = 8192           # gpt-oss needs headroom for reasoning + answer

# ── Groq model catalogue (models currently served by api.groq.com) ──────────
GROQ_MODELS = {
    "gpt-oss-120b":          "openai/gpt-oss-120b",
    "gpt-oss-20b":           "openai/gpt-oss-20b",
    "gpt-oss-safeguard-20b": "openai/gpt-oss-safeguard-20b",
    "qwen3.8-27b":           "qwen/qwen3.8-27b",   # fast, no reasoning overhead
    "qwen3-fast":            "qwen/qwen3.8-27b",   # alias
    "allam-2-7b":            "allam-2-7b",
}

# Retired Groq models → the model that replaced them, so old configs keep working.
LEGACY_GROQ_MODELS = {
    "qwen3-235b": "gpt-oss-120b",
    "qwen3-32b":  "gpt-oss-20b",
    "qwen3-14b":  "gpt-oss-20b",
    "qwen3-8b":   "gpt-oss-20b",
    "qwen2.5-72b": "gpt-oss-120b",
    "llama-3.3-70b": "gpt-oss-120b",
    "llama-3.1-70b": "gpt-oss-120b",
    "llama-3.1-8b":  "gpt-oss-20b",
    "gemma3-27b":    "gpt-oss-20b",
    "deepseek-r1":   "gpt-oss-120b",
    "mixtral-8x7b":  "gpt-oss-20b",
}


def resolve_groq_model(name: str) -> str:
    """Map a friendly/legacy model name to the id Groq currently serves."""
    name = LEGACY_GROQ_MODELS.get(name, name)
    return GROQ_MODELS.get(name, name)

OPENROUTER_MODELS = {
    "qwen3-30b":      "qwen/qwen3-30b-a3b:free",
    "qwen2.5-72b":    "qwen/qwen2.5-72b-instruct:free",
    "llama-3.1-405b": "meta-llama/llama-3.1-405b-instruct:free",
    "deepseek-r1":    "deepseek/deepseek-r1:free",
    "deepseek-v3":    "deepseek/deepseek-chat-v3-0324:free",
    "gemma3-27b":     "google/gemma-3-27b-it:free",
    "mistral-7b":     "mistralai/mistral-7b-instruct:free",
}

CLOUDFLARE_MODELS = {
    "llama-3.1-8b": "@cf/meta/llama-3.1-8b-instruct",
    "mistral-7b":   "@cf/mistral/mistral-7b-instruct-v0.2-lora",
    "deepseek-r1":  "@cf/deepseek-ai/deepseek-r1-distill-qwen-32b",
    "gemma-7b":     "@cf/google/gemma-7b-it-lora",
}

# ── Ollama: free local models, or cloud models that need an API key + credits ──
OLLAMA_LOCAL_BASE = "http://localhost:11434/v1"
OLLAMA_CLOUD_BASE = "https://ollama.com/v1"

# Friendly name -> tag the server expects. Local tags are what `ollama pull`
# installs; cloud tags end in :cloud through the local server, and are bare ids
# when calling https://ollama.com directly.
#
# Empty on purpose (2026-11-24): every local CPU model tested here either never
# answered or blew past 60s on a one-word prompt, which stalled whole tasks with
# 90s+ timeouts per model. Re-add only tags you have verified with:
#   curl http://localhost:11434/v1/chat/completions -d '{"model":"TAG",...}'
# ...or list them under ollama.models in config/config.json.
OLLAMA_MODELS = {}

GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta/models"

# Models currently served to free-tier keys (verified against /v1beta/models).
GEMINI_MODELS = {
    "gemini-3-flash":    "gemini-3-flash-preview",
    "gemini-flash-lite": "gemini-flash-lite-latest",
    "gemini-3.5-flash":  "gemini-3.5-flash",
    "gemini-3.8-flash":  "gemini-3.8-flash",
    "gemini-flash":      "gemini-flash-latest",
}

LEGACY_GEMINI_MODELS = {
    "gemini-2.0-flash": "gemini-flash-lite",
    "gemini-1.5-flash": "gemini-flash-lite",
    "gemini-1.5-pro":   "gemini-flash",
    "gemini-2.5-flash": "gemini-flash",
    "gemini-2.5-flash-lite": "gemini-flash-lite",
}


def resolve_gemini_model(name: str) -> str:
    name = LEGACY_GEMINI_MODELS.get(name, name)
    return GEMINI_MODELS.get(name, name)


PROVIDER_DEFAULTS = {
    "ollama":     "qwen2.5-coder:7b",   # free + local; set backend to "ollama"
    "gemini":     "gemini-3-flash",
    "groq":       "qwen3.8-27b",   # qwen — fast, zero hidden-reasoning overhead
    "openrouter": "qwen3-30b",
    "cloudflare": "llama-3.1-8b",
    "anthropic":  "claude-sonnet-4-6",
    "openai":     "gpt-4o",
}

# nvidia first (no cooldown issues), then qwen via groq, then gemini fallback
PROVIDER_PRIORITY = ["nvidia", "groq", "gemini", "openrouter", "cloudflare", "anthropic", "openai"]
SWITCH_TTL = 300.0  # seconds an automatic provider switch stays in effect

# Candidates that are a clear step DOWN from the configured model. Falling back to
# one of these silently (ultra -> nano) changed agent behaviour mid-run, so they
# are only used when the operator configured them as primary.
_DOWNGRADE_HINTS = ("nano", "lite", "mini", "0.5b", "1.5b", "3b", "7b", "8b", "14b", "20b")


def _is_downgrade(primary: str, candidate: str) -> bool:
    if not primary or primary == candidate:
        return False
    p, c = primary.lower(), candidate.lower()
    if any(h in p for h in _DOWNGRADE_HINTS):
        return False
    return any(h in c for h in _DOWNGRADE_HINTS)


# ── extra free providers (OpenAI-compatible), enabled from config ───────
# Any provider in cfg["providers"] that has a base_url and at least one key is
# treated exactly like the built-ins: key rotation, cooldowns, failover.
FREE_PROVIDERS = {
    "cerebras": {
        "base_url":   "https://api.cerebras.ai/v1",
        "env_prefix": "CEREBRAS",
        "models":     {"gpt-oss-120b": "gpt-oss-120b", "qwen3.8-27b": "qwen-3.8-27b"},
    },
    "mistral": {
        "base_url":   "https://api.mistral.ai/v1",
        "env_prefix": "MISTRAL",
        "models":     {"mistral-small": "mistral-small-latest",
                       "mistral-nemo": "open-mistral-nemo",
                       "mistral-large": "mistral-large-latest"},
    },
    "github": {
        "base_url":   "https://models.github.ai/inference",
        "env_prefix": "GITHUB_MODELS",
        "models":     {"gpt-4o-mini": "openai/gpt-4o-mini",
                       "gpt-4.1-mini": "openai/gpt-4.1-mini"},
    },
    "nvidia": {
        "base_url":   "https://integrate.api.nvidia.com/v1",
        "env_prefix": "NVIDIA",
        "models":     {"nemotron-ultra":  "nvidia/nemotron-3-ultra-550b-a55b",
                       "kimi-k3.1-pro":   "moonshotai/kimi-k3.1-pro",
                       "nemotron-nano":   "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning"},
    },
    "together": {
        "base_url":   "https://api.together.xyz/v1",
        "env_prefix": "TOGETHER",
        "models":     {"llama-3.3-70b": "meta-llama/Llama-3.3-70B-Instruct-Turbo"},
    },
}


class ModelHealth:
    """Success/failure record for one (provider, model) pair."""

    def __init__(self):
        self.ok = 0
        self.fail = 0
        self.last_error = ""
        self.cooldown_until = 0.0
        self.last_latency = 0.0

    def healthy(self) -> bool:
        return time.monotonic() >= self.cooldown_until

    def score(self) -> float:
        total = self.ok + self.fail
        return (self.ok / total) if total else 0.5


class KeyPool:
    """Named keys for one provider, with cooldowns, usage counters and LRU selection."""

    RECENT_WINDOW = 60.0

    def __init__(self, provider: str):
        self.provider = provider
        self.keys: list[str] = []
        self.names: dict[str, str] = {}
        self.dead: set[str] = set()
        self.cooldown: dict[str, float] = {}
        self.calls: dict[str, int] = {}
        self.failures: dict[str, int] = {}
        self.recent: dict[str, deque] = {}
        self._idx = 0
        self._lock = asyncio.Lock()

    # ── setup ──

    def add(self, raw, name: str = ""):
        if isinstance(raw, dict):
            key  = str(raw.get("key") or "").strip()
            name = name or str(raw.get("name") or "").strip()
        else:
            key  = str(raw or "").strip()
        if not key or key in self.keys:
            return
        self.keys.append(key)
        if name:
            self.names[key] = name
        self.calls.setdefault(key, 0)
        self.failures.setdefault(key, 0)
        self.recent.setdefault(key, deque())

    def label(self, key: str) -> str:
        return self.names.get(key) or f"…{key[-6:]}"

    def live(self) -> list[str]:
        return [k for k in self.keys if k not in self.dead]

    def has_keys(self) -> bool:
        return bool(self.live())

    def ready(self) -> list[str]:
        now = time.monotonic()
        return [k for k in self.live() if self.cooldown.get(k, 0.0) <= now]

    # ── selection / accounting ──

    async def next_key(self) -> str:
        """Least-used-in-the-last-minute key, so one key never burns alone."""
        if not self.keys:
            raise RuntimeError(
                f"No {self.provider} API keys configured - add them to config/config.json "
                f"or the matching .env variables"
            )
        async with self._lock:
            now  = time.monotonic()
            live = self.live()
            if not live:
                raise RuntimeError(f"Every {self.provider} key was rejected as invalid")
            pool = self.ready() or live

            def recent_calls(k: str) -> int:
                q = self.recent.setdefault(k, deque())
                while q and now - q[0] > self.RECENT_WINDOW:
                    q.popleft()
                return len(q)

            pool.sort(key=lambda k: recent_calls(k))
            key = pool[self._idx % len(pool)]
            self._idx += 1
            self.recent.setdefault(key, deque()).append(now)
            return key

    def record_ok(self, key: str):
        self.calls[key] = self.calls.get(key, 0) + 1

    def record_rate_limited(self, key: str, seconds: float = 60.0):
        self.calls[key]    = self.calls.get(key, 0) + 1
        self.failures[key] = self.failures.get(key, 0) + 1
        self.cooldown[key] = time.monotonic() + seconds

    def record_failure(self, key: str, invalid: bool = False):
        self.failures[key] = self.failures.get(key, 0) + 1
        if invalid:
            self.dead.add(key)

    def soonest_cooldown(self) -> float:
        """Seconds until a cooling key frees up (0 = something is ready)."""
        if self.ready():
            return 0.0
        times = [t for k, t in self.cooldown.items() if k not in self.dead]
        return max(0.0, min(times) - time.monotonic()) if times else 0.0

    def report(self, indent: str = "  ") -> str:
        if not self.keys:
            return f"{indent}{self.provider}: no keys configured"
        now   = time.monotonic()
        lines = [f"{indent}{self.provider}: {len(self.live())}/{len(self.keys)} usable, "
                 f"{sum(self.calls.values())} calls, {sum(self.failures.values())} failures"]
        for k in self.keys:
            if k in self.dead:
                state = "dead"
            else:
                cd    = self.cooldown.get(k, 0.0) - now
                state = f"cooling {cd:.0f}s" if cd > 0 else "ready"
            lines.append(f"{indent}  - {self.label(k):<22} {state:<12} "
                         f"calls={self.calls.get(k, 0):<3} fails={self.failures.get(k, 0)}")
        return "\n".join(lines)


class LLMRouter:
    """
    Single interface to multiple LLM backends.
    - chat(messages, system, temperature) → str
    - set_model(backend, model) to switch
    - Groq: round-robins across all configured keys on 429
    - Falls back to next backend on failure when fallback=True
    """

    def __init__(self, cfg: dict):
        self.cfg = cfg

        # ── key pools: named keys, cooldowns, usage counters ──────────────
        self.pools: dict[str, KeyPool] = {"groq": KeyPool("groq"), "gemini": KeyPool("gemini")}
        self._groq_keys      = self.pools["groq"].keys      # kept for existing callers
        self._groq_key_names = self.pools["groq"].names

        gp = self.pools["groq"]
        for entry in cfg.get("groq_keys", []) or []:
            gp.add(entry)
        for i, key in enumerate((os.environ.get("GROQ_API_KEYS", "") or "").split(","), 1):
            gp.add(key, f"groq env pool #{i}")
        for i in range(1, 11):
            gp.add(os.environ.get(f"CYBER_AGENT{i}", ""), f"cyber agent{i} (env)")
        gp.add(os.environ.get("GROQ_API_KEY", ""), "GROQ_API_KEY")
        gp.add(cfg.get("groq_api_key", ""), "groq_api_key (legacy)")

        mp = self.pools["gemini"]
        for entry in cfg.get("gemini_keys", []) or []:
            mp.add(entry)
        for i in range(1, 11):
            mp.add(os.environ.get(f"GEMINI_AGENT{i}", ""), f"gemini agent{i} (env)")
        mp.add(os.environ.get("GEMINI_API_KEY", ""), "GEMINI_API_KEY")
        mp.add(cfg.get("gemini_api_key", ""), "gemini_api_key")

        # ── extra OpenAI-compatible providers (config-driven, free tiers) ──
        self.providers: dict[str, dict] = {}
        for name, spec in (cfg.get("providers") or {}).items():
            spec   = spec or {}
            preset = FREE_PROVIDERS.get(name, {})
            if spec.get("enabled", True) is False:
                continue
            base = (spec.get("base_url") or preset.get("base_url") or "").rstrip("/")
            if not base:
                continue
            pool   = KeyPool(name)
            for entry in spec.get("keys") or []:
                pool.add(entry)
            prefix = spec.get("env_prefix") or preset.get("env_prefix") or name.upper()
            pool.add(os.environ.get(f"{prefix}_API_KEY", ""), f"{prefix}_API_KEY (env)")
            for i in range(1, 11):
                pool.add(os.environ.get(f"{prefix}_AGENT{i}", ""), f"{prefix} agent{i} (env)")
            models = dict(spec.get("models") or preset.get("models") or {})
            self.providers[name] = {
                "base_url": base,
                "pool":     pool,
                "models":   models,
                "default":  spec.get("default") or next(iter(models), ""),
            }
            if pool.has_keys():
                self.pools[name] = pool

        # ── Ollama (local free models, or cloud models with an API key) ──────
        ocfg   = cfg.get("ollama") or {}
        o_mode = str(ocfg.get("mode") or "local").strip().lower()
        if o_mode not in ("local", "cloud"):
            o_mode = "local"
        o_key  = str(ocfg.get("api_key") or os.environ.get("OLLAMA_API_KEY", "") or "").strip()
        o_base = str(ocfg.get("base_url") or (
            OLLAMA_CLOUD_BASE if o_mode == "cloud" else OLLAMA_LOCAL_BASE)).rstrip("/")
        o_models = dict(OLLAMA_MODELS)
        o_models.update(ocfg.get("models") or {})
        self.ollama = {
            "enabled":  ocfg.get("enabled", True) is not False,
            "mode":     o_mode,
            "api_key":  o_key,
            "base_url": o_base,
            "models":   o_models,
            "default":  str(ocfg.get("default") or ""),
            "num_ctx":  int(ocfg.get("num_ctx") or 16384),
            "keep_alive": str(ocfg.get("keep_alive") or "30m"),
            "timeout":  float(ocfg.get("timeout_seconds") or 300),
        }
        # Only a model the operator listed is usable; never re-add a default
        # into an empty catalogue (it made dead local tags pickable again).
        if o_models and not self.ollama["default"]:
            self.ollama["default"] = next(iter(o_models))

        # ── health / switching state ─────────────────────────────────────
        self._health: dict[tuple[str, str], ModelHealth] = {}
        self._override: Optional[tuple[str, str, float]] = None
        self.ui = None
        self.ask_switch = False
        self._confirmed = False
        self._declined_until = 0.0

        self.keys = {
            "gemini":             cfg.get("gemini_api_key")      or os.environ.get("GEMINI_API_KEY", ""),
            "openrouter":         cfg.get("openrouter_api_key")  or os.environ.get("OPENROUTER_API_KEY", ""),
            "cloudflare_account": cfg.get("cf_account_id")       or os.environ.get("CF_ACCOUNT_ID", ""),
            "cloudflare_token":   cfg.get("cf_api_token")        or os.environ.get("CF_API_TOKEN", ""),
            "anthropic":          cfg.get("anthropic_api_key")   or os.environ.get("ANTHROPIC_API_KEY", ""),
            "openai":             cfg.get("openai_api_key")      or os.environ.get("OPENAI_API_KEY", ""),
        }

        for _name, _spec in self.providers.items():
            if _spec["pool"].has_keys():
                self.keys[_name] = _spec["pool"].keys[0]

        # "auto" (the default) means: let the router pick the best ready backend
        # instead of treating "auto" itself as a provider name.
        configured_backend = str(cfg.get("backend") or "").strip()
        auto = configured_backend in ("", "auto")
        self.active_backend = self._best_free_backend() if auto else configured_backend
        model = str(cfg.get("model") or "").strip()
        # The configured model may belong to a different provider than the active
        # backend (e.g. "qwen3.8-27b" while -b ollama), so never send an id this
        # provider cannot serve: fall back to that provider's default model.
        catalog = self._models_for(self.active_backend)
        if not model or (catalog and model not in catalog):
            model = self._default_model()
        self.active_model = model
        self._session: Optional[aiohttp.ClientSession] = None

    # ── key / backend helpers ────────────────────────────────────────────

    def _key_label(self, key: str) -> str:
        """Human-readable key name for logs/errors (never the key itself)."""
        return self.pools["groq"].label(key)

    def _record_groq_use(self, key: str):
        self.pools["groq"].record_ok(key)

    def key_usage(self) -> list[tuple[str, int]]:
        """Calls served per Groq key, busiest first."""
        pool = self.pools["groq"]
        return sorted(((pool.label(k), pool.calls.get(k, 0)) for k in pool.keys
                       if pool.calls.get(k, 0)), key=lambda kv: -kv[1])

    async def _next_groq_key(self) -> str:
        return await self.pools["groq"].next_key()

    # ── provider / model health ──────────────────────────────────────────

    def _mh(self, backend: str, model: str) -> ModelHealth:
        return self._health.setdefault((backend, model), ModelHealth())

    def _mark_model_ok(self, backend: str, model: str, latency: float):
        h = self._mh(backend, model)
        h.ok += 1
        h.last_latency = latency
        h.cooldown_until = 0.0

    def _cool_model(self, backend: str, model: str, seconds: float, error: str = ""):
        # If error is a refusal, penalise harder and switch faster
        if any(x in (error or "").lower() for x in (
            "cannot fulfill", "i cannot assist", "i must refuse",
            "not able to", "against my guidelines", "i won't be able",
        )):
            seconds = max(seconds, 600.0)   # 10 min cooldown for refusing models
        h = self._mh(backend, model)
        h.fail += 1
        h.last_error = error[:160]
        h.cooldown_until = time.monotonic() + seconds

    def _provider_ready(self, backend: str) -> bool:
        if backend == "ollama":
            spec = self.ollama
            if not spec["enabled"]:
                return False
            # local models need no key; cloud models are rejected without one
            return spec["mode"] == "local" or bool(spec["api_key"])
        if backend in self.pools:
            return self.pools[backend].has_keys()
        if backend == "cloudflare":
            return bool(self.keys["cloudflare_account"] and self.keys["cloudflare_token"])
        return bool(self.keys.get(backend))

    def _priority(self) -> list[str]:
        return PROVIDER_PRIORITY + [p for p in self.providers if p not in PROVIDER_PRIORITY]

    def _models_for(self, backend: str) -> list[str]:
        if backend == "ollama":
            return list(self.ollama["models"])
        if backend in self.providers:
            return list(self.providers[backend]["models"])
        catalogs = {
            "gemini":     GEMINI_MODELS,
            "groq":       GROQ_MODELS,
            "openrouter": OPENROUTER_MODELS,
            "cloudflare": CLOUDFLARE_MODELS,
        }
        names = list(catalogs.get(backend, {}))
        default = PROVIDER_DEFAULTS.get(backend)
        if default and default not in names:
            names.insert(0, default)
        return names

    def _provider_score(self, backend: str) -> float:
        healths = [self._mh(backend, m) for m in self._models_for(backend)]
        if not healths:
            return 0.0
        return sum(h.score() for h in healths) / len(healths)

    def _candidate_order(self, allow_switch: bool = True) -> list[tuple[str, str]]:
        """Configured model first, then healthy alternatives by reliability."""
        if self._override and time.monotonic() < self._override[2]:
            primary = (self._override[0], self._override[1])
        else:
            self._override = None
            primary = (self.active_backend, self.active_model)

        cands: list[tuple[str, str]] = [primary]
        cands += [(primary[0], m) for m in self._models_for(primary[0]) if m != primary[1]]
        if allow_switch:
            others = [p for p in self._priority() if p != primary[0] and self._provider_ready(p)]
            others.sort(key=lambda p: -self._provider_score(p))
            for p in others:
                cands += [(p, m) for m in self._models_for(p)]

        out: list[tuple[str, str]] = []
        seen = set()
        for cand in cands:
            if cand in seen:
                continue
            seen.add(cand)
            if not self._provider_ready(cand[0]):
                continue
            if not self._mh(*cand).healthy():
                continue
            out.append(cand)
        if primary not in out:
            out.insert(0, primary)
        return out

    @staticmethod
    def _cooldown_for_error(msg: str) -> float:
        low = msg.lower()
        if any(w in low for w in ("rate", "429", "quota", "resource_exhausted")):
            return 60.0
        if any(w in low for w in ("high demand", "503", "unavailable", "timed out", "timeout")):
            return 120.0
        if any(w in low for w in ("api key", "401", "403", "rejected", "invalid key")):
            return 300.0
        if "empty answer" in low:
            return 60.0
        return 60.0

    @staticmethod
    def _retry_after(resp, default: float = 60.0) -> float:
        """Honour a provider's Retry-After header instead of guessing."""
        try:
            val = float(resp.headers.get("Retry-After", "") or 0)
        except (TypeError, ValueError):
            return default
        return min(max(val, 5.0), 300.0) if val > 0 else default

    def _ask_switch(self, backend: str, model: str) -> bool:
        """Ask the user before switching provider (only when ask_switch is on)."""
        if time.monotonic() < self._declined_until:
            return False  # user already said no recently — don't nag every step
        try:
            answer = self.ui.prompt(
                f"{self.active_backend}/{self.active_model} is having trouble. "
                f"Switch to {backend}/{model}? [Y/n] "
            ).strip().lower()
        except Exception:
            return True
        if answer in ("n", "no"):
            self._declined_until = time.monotonic() + 120.0
            return False
        self._confirmed = True
        return True

    def _switch_to(self, orig: tuple[str, str], backend: str, model: str):
        self._override = (backend, model, time.monotonic() + SWITCH_TTL)
        msg = (f"auto-switched {orig[0]}/{orig[1]} -> {backend}/{model} "
               f"({int(SWITCH_TTL / 60)} min - type 'usage' for key health)")
        if self.ui is not None and hasattr(self.ui, "warn"):
            self.ui.warn(msg)
        else:
            print(f"[llm] {msg}")

    def usage_report(self) -> str:
        """Every key's state plus per-model health — what the router is doing."""
        lines = [f"active: {self.active_backend}/{self.active_model}"]
        if self._override:
            b, m, until = self._override
            lines.append(f"auto-switched to {b}/{m} for {max(0.0, until - time.monotonic()):.0f}s more")
        for pool in self.pools.values():
            lines.append(pool.report())
        hot = [(c, h) for c, h in self._health.items() if h.ok or h.fail]
        if hot:
            lines.append("  models:")
            for (backend, model), h in sorted(hot, key=lambda kv: -(kv[1].ok + kv[1].fail))[:12]:
                state = "ready" if h.healthy() else f"cooling {h.cooldown_until - time.monotonic():.0f}s"
                extra = f"  last: {h.last_error[:70]}" if (h.last_error and not h.healthy()) else ""
                lines.append(f"    - {backend}/{model:<20} ok={h.ok:<3} fail={h.fail:<3} {state}{extra}")
        return "\n".join(lines)

    async def health_check(self) -> str:
        """Ping one cheap request per configured key and report the result."""
        lines = ["Key health check:"]
        session = await self._get_session()
        for name, pool in self.pools.items():
            if name in self.providers:
                continue  # OpenAI-compatible extras are probed below on their own base_url
            for key in pool.keys:
                started = time.monotonic()
                try:
                    if name == "groq":
                        model = resolve_groq_model(PROVIDER_DEFAULTS["groq"])
                        async with session.post(
                            "https://api.groq.com/openai/v1/chat/completions",
                            json={"model": model, "max_tokens": 8,
                                  "messages": [{"role": "user", "content": "Say ok"}]},
                            headers={"Authorization": f"Bearer {key}"},
                            timeout=aiohttp.ClientTimeout(total=30),
                        ) as resp:
                            status, body = resp.status, (await resp.text())[:120]
                    else:
                        model = resolve_gemini_model(PROVIDER_DEFAULTS["gemini"])
                        async with session.post(
                            f"{GEMINI_BASE}/{model}:generateContent",
                            json={"contents": [{"role": "user", "parts": [{"text": "Say ok"}]}],
                                  "generationConfig": {"maxOutputTokens": 8}},
                            headers={"x-goog-api-key": key},
                            timeout=aiohttp.ClientTimeout(total=30),
                        ) as resp:
                            status, body = resp.status, (await resp.text())[:120]
                except Exception as exc:
                    status, body = 0, f"{type(exc).__name__}: {exc}"[:120]
                speed = time.monotonic() - started
                if status == 200:
                    pool.record_ok(key)
                    verdict = "OK"
                elif status in (429, 503):
                    pool.record_rate_limited(key, 60.0)
                    verdict = f"limited ({status})"
                elif status in (400, 401, 403):
                    pool.record_failure(key, invalid=True)
                    verdict = f"invalid ({status})"
                else:
                    pool.record_failure(key)
                    verdict = f"error ({status or 'network'})"
                lines.append(f"  {name:<7} {pool.label(key):<22} {verdict:<16} "
                             f"{speed:4.1f}s  {'' if status == 200 else body[:70]}")

        # extra OpenAI-compatible providers
        for name, spec in self.providers.items():
            pool = spec["pool"]
            if not pool.has_keys():
                lines.append(f"  {name:<9} (no key configured yet)")
                continue
            model = spec["models"].get(spec["default"], spec["default"]) or "gpt-oss-120b"
            for key in pool.keys:
                started = time.monotonic()
                try:
                    async with session.post(
                        f"{spec['base_url']}/chat/completions",
                        json={"model": model, "max_tokens": 8,
                              "messages": [{"role": "user", "content": "Say ok"}]},
                        headers={"Authorization": f"Bearer {key}"},
                        timeout=aiohttp.ClientTimeout(total=30),
                    ) as resp:
                        status, body = resp.status, (await resp.text())[:120]
                except Exception as exc:
                    status, body = 0, f"{type(exc).__name__}: {exc}"[:120]
                speed = time.monotonic() - started
                if status == 200:
                    pool.record_ok(key)
                    verdict = "OK"
                elif status in (429, 503):
                    pool.record_rate_limited(key, 60.0)
                    verdict = f"limited ({status})"
                elif status in (400, 401, 403):
                    pool.record_failure(key, invalid=True)
                    verdict = f"invalid ({status})"
                else:
                    pool.record_failure(key)
                    verdict = f"error ({status or 'network'})"
                lines.append(f"  {name:<9} {pool.label(key):<22} {verdict:<16} "
                             f"{speed:4.1f}s  {'' if status == 200 else body[:70]}")

        # Ollama: local server or cloud API
        spec = self.ollama
        if not spec["enabled"]:
            lines.append("  ollama    (disabled in config)")
        else:
            headers = {}
            if spec["api_key"]:
                headers["Authorization"] = f"Bearer {spec['api_key']}"
            started = time.monotonic()
            try:
                async with session.get(
                    f"{spec['base_url']}/models", headers=headers,
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    status, body = resp.status, (await resp.text())[:200]
            except Exception as exc:
                status, body = 0, f"{type(exc).__name__}: {exc}"[:120]
            speed = time.monotonic() - started
            verdict = "OK" if status == 200 else ("unauthorized" if status == 401 else "error")
            lines.append(f"  ollama/{spec['mode']:<2} {verdict:<16} {speed:4.1f}s  "
                         f"{'' if status == 200 else body[:70]}")
        return "\n".join(lines)

    def _best_free_backend(self) -> str:
        # Prefer nvidia (no rate-limit cooldown), then groq qwen, then gemini
        prefer = ["nvidia", "groq", "gemini", "openrouter", "cloudflare"]
        for backend in prefer:
            if self._provider_ready(backend):
                return backend
        for backend in self._priority():
            if self._provider_ready(backend):
                return backend
        return "groq"

    def _default_model(self) -> str:
        if self.active_backend in self.providers:
            return self.providers[self.active_backend]["default"] or "gpt-oss-120b"
        return PROVIDER_DEFAULTS.get(self.active_backend, "gpt-oss-120b")

    def set_model(self, backend: str, model: str):
        self.active_backend = backend
        self.active_model   = model
        self._override      = None
        self._confirmed     = False

    def _ollama_model_id(self, name: str) -> str:
        """Map a friendly name to the tag this Ollama endpoint accepts."""
        name = (name or self.ollama["default"]).strip()
        model_id = self.ollama["models"].get(name, name)
        if self.ollama["mode"] == "local" and model_id and ":" not in model_id:
            model_id += ":latest"
        return model_id

    def set_model_auto(self, model: str) -> tuple[str, str]:
        """Switch to a model name, picking the provider that actually serves it."""
        name = (model or "").strip()
        low  = name.lower()
        catalogs = [
            ("ollama", self.ollama["models"]),
            ("gemini",     GEMINI_MODELS),
            ("groq",       GROQ_MODELS),
            ("openrouter", OPENROUTER_MODELS),
            ("cloudflare", CLOUDFLARE_MODELS),
        ]
        catalogs += [(name, spec["models"]) for name, spec in self.providers.items()]
        for backend, catalog in catalogs:
            match = next((m for m in catalog if m.lower() == low), None)
            if match:
                self.set_model(backend, match)
                return backend, match
        # not a catalog name — guess the provider from the id itself
        if low.endswith(":cloud") or low.startswith(("ollama/", "gpt-oss:120b", "qwen3-coder:480b")):
            backend = "ollama"
        elif ":" in low and not low.startswith(("@cf/", "gpt-", "claude", "gemini")):
            backend = "ollama"          # looks like an Ollama tag (name:size)
        elif low.startswith("gemini"):
            backend = "gemini"
        elif low.startswith("@cf/"):
            backend = "cloudflare"
        elif low.startswith("claude"):
            backend = "anthropic"
        elif low.startswith(("gpt-4", "gpt-5", "o1", "o3")):
            backend = "openai"
        else:
            backend = self.active_backend
        if backend == "ollama" and not self.ollama["models"]:
            raise RuntimeError(
                "no Ollama models are configured — local models were removed because "
                "they timed out. To re-enable one you verified, add it under "
                "ollama.models in config/config.json and set ollama.enabled=true.")
        self.set_model(backend, name)
        return backend, name

    def set_backend(self, backend: str, model: str = ""):
        """Switch provider manually (clears any automatic switch)."""
        if backend in self.pools or backend in PROVIDER_DEFAULTS:
            self.active_backend = backend
            self.active_model   = model or PROVIDER_DEFAULTS.get(backend, self.active_model)
            self._override      = None
            self._confirmed     = False

    def list_models(self) -> str:
        o = self.ollama
        lines = []
        if o["models"]:
            lines.append(f"OLLAMA ({o['mode']} — {'free, runs on this computer' if o['mode'] == 'local' else 'needs an API key + credits'}):")
            for k in o["models"]:
                lines.append(f"  ollama / {k}")
            lines.append("")
        lines.append("GROQ (free — console.groq.com):")
        for k in GROQ_MODELS:
            lines.append(f"  groq / {k}")
        lines.append("\nOPENROUTER (free tier — openrouter.ai):")
        for k in OPENROUTER_MODELS:
            lines.append(f"  openrouter / {k}")
        lines.append("\nCLOUDFLARE (always free — dash.cloudflare.com):")
        for k in CLOUDFLARE_MODELS:
            lines.append(f"  cloudflare / {k}")
        lines.append("\nGEMINI (free tier — aistudio.google.com):")
        for k in GEMINI_MODELS:
            lines.append(f"  gemini / {k}")
        for name, spec in self.providers.items():
            pool  = spec["pool"]
            state = f"{len(pool.keys)} key(s)" if pool.has_keys() else "no key yet"
            lines.append(f"\n{name.upper()} (free tier — {state}):")
            for k in spec["models"] or ["(add models in config)"]:
                lines.append(f"  {name} / {k}")
        return "\n".join(lines)

    # ── session ──────────────────────────────────────────────────────────

    async def init(self):
        """Pre-warm aiohttp session."""
        await self._get_session()

    async def _get_session(self) -> aiohttp.ClientSession:
        if not self._session or self._session.closed:
            self._session = aiohttp.ClientSession()
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    # ── backend implementations ──────────────────────────────────────────

    def _groq_request(self, messages: list, system: str, temperature: float, stream: bool,
                      model: str = ""):
        """Build a Groq payload; reasoning models get a budget they can finish in."""
        model_id = resolve_groq_model(model or self.active_model)
        payload  = {
            "model":       model_id,
            "temperature": temperature,
            "max_tokens":  GROQ_MAX_TOKENS,
            "messages":    self._build_messages(messages, system),
        }
        if "gpt-oss" in model_id:
            # Caps hidden reasoning — without this the model burns 100s doing nothing.
            payload["reasoning_effort"] = "low"
            payload["reasoning_format"] = "parsed"
            payload["max_completion_tokens"] = 2048  # hard cap on reasoning tokens
        if stream:
            payload["stream"] = True
        return model_id, payload

    async def _read_groq_stream(self, resp, on_reasoning=None, on_content=None) -> str:
        """Consume an SSE stream, forwarding reasoning/content deltas live."""
        parts: list[str] = []
        async for raw in resp.content:
            line = raw.decode("utf-8", "replace").strip()
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                break
            try:
                chunk = json.loads(data)
            except json.JSONDecodeError:
                continue
            if "error" in chunk:
                raise RuntimeError(f"Groq stream error: {chunk['error']}")
            for choice in chunk.get("choices", []):
                delta = choice.get("delta") or {}
                if delta.get("reasoning") and on_reasoning:
                    on_reasoning(delta["reasoning"])
                if delta.get("content"):
                    parts.append(delta["content"])
                    if on_content:
                        on_content(delta["content"])
        return "".join(parts)

    async def _chat_groq(
        self,
        messages: list,
        system: str,
        temperature: float,
        on_reasoning=None,
        on_content=None,
        _retry: bool = False,
        model: str = "",
    ) -> str:
        """Try each groq key in rotation; 429 cools a key down, 401 drops it."""
        streaming = bool(on_reasoning or on_content)
        model_id, payload = self._groq_request(messages, system, temperature,
                                               stream=streaming, model=model)
        pool    = self.pools["groq"]
        session = await self._get_session()

        # Try every usable key before giving up on rate-limit
        attempts = max(1, len(pool.live()))
        last_err = None
        for _ in range(attempts):
            key   = await pool.next_key()
            label = pool.label(key)
            try:
                async with session.post(
                    "https://api.groq.com/openai/v1/chat/completions",
                    json=payload,
                    headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                    timeout=self._http_timeout(),
                ) as resp:
                    if resp.status == 429:
                        wait = self._retry_after(resp, GROQ_RATE_LIMIT_COOLDOWN)
                        pool.record_rate_limited(key, wait)
                        last_err = RuntimeError(f"{label} rate-limited ({wait:.0f}s)")
                        continue
                    if resp.status in (401, 403):
                        pool.record_failure(key, invalid=True)
                        last_err = RuntimeError(f"{label} rejected by Groq (HTTP {resp.status}, invalid key)")
                        continue

                    if streaming and resp.status == 200:
                        content = await self._read_groq_stream(resp, on_reasoning, on_content)
                        if content.strip():
                            pool.record_ok(key)
                            return content
                        pool.record_failure(key)
                        last_err = RuntimeError(f"{label} returned an empty answer from {model_id}")
                        continue

                    data = await resp.json()
                    if "error" in data:
                        err  = data["error"]
                        code = err.get("code") if isinstance(err, dict) else None
                        if code == "model_not_found":
                            raise RuntimeError(
                                f"Groq model '{model_id}' is not available on this account — "
                                f"pick one from /models (e.g. gpt-oss-120b)"
                            )
                        raise RuntimeError(f"Groq error: {err}")
                    message = data["choices"][0]["message"]
                    content = message.get("content") or ""
                    if on_reasoning and message.get("reasoning"):
                        on_reasoning(message["reasoning"])
                    if not content.strip():
                        pool.record_failure(key)
                        last_err = RuntimeError(f"{label} returned an empty answer from {model_id}")
                        continue
                    pool.record_ok(key)
                    return content
            except RuntimeError:
                raise
            except Exception as e:
                last_err = e
                continue
        # Every live key was rate-limited: wait briefly for the soonest cooldown,
        # but never block the whole run for minutes — fail over instead.
        wait = pool.soonest_cooldown()
        if wait > 0 and not _retry and wait <= 90:
            wait += 0.5
            print(f"[llm] all Groq keys cooling down — waiting {wait:.0f}s "
                  f"(keys from one Groq org share a single rate limit)")
            await asyncio.sleep(wait)
            return await self._chat_groq(
                messages, system, temperature, on_reasoning, on_content,
                _retry=True, model=model,
            )
        raise RuntimeError(f"All Groq keys exhausted: {last_err}")

    async def _chat_openrouter(self, messages: list, system: str, temperature: float) -> str:
        key = self.keys["openrouter"]
        if not key:
            raise RuntimeError("OPENROUTER_API_KEY not set — get one free at openrouter.ai")
        model_id = OPENROUTER_MODELS.get(self.active_model, self.active_model)
        payload  = {
            "model":       model_id,
            "temperature": temperature,
            "max_tokens":  self._max_tokens(),
            "messages":    self._build_messages(messages, system),
        }
        session = await self._get_session()
        async with session.post(
            "https://openrouter.ai/api/v1/chat/completions",
            json=payload,
            headers={
                "Authorization": f"Bearer {key}",
                "Content-Type":  "application/json",
                "HTTP-Referer":  "https://github.com/1stANT",
                "X-Title":       "1st.ANT",
            },
            timeout=self._http_timeout(),
        ) as resp:
            data = await resp.json()
            if "error" in data:
                raise RuntimeError(f"OpenRouter error: {data['error']}")
            return data["choices"][0]["message"]["content"]

    async def _chat_cloudflare(self, messages: list, system: str, temperature: float) -> str:
        account = self.keys["cloudflare_account"]
        token   = self.keys["cloudflare_token"]
        if not account or not token:
            raise RuntimeError("CF_ACCOUNT_ID and CF_API_TOKEN not set")
        model_id = CLOUDFLARE_MODELS.get(self.active_model, self.active_model)
        payload  = {
            "messages":    self._build_messages(messages, system),
            "temperature": temperature,
            "max_tokens":  self._max_tokens(),
        }
        session = await self._get_session()
        async with session.post(
            f"https://api.cloudflare.com/client/v4/accounts/{account}/ai/run/{model_id}",
            json=payload,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            timeout=self._http_timeout(),
        ) as resp:
            data   = await resp.json()
            result = data.get("result", {})
            return result.get("response", str(result))

    async def _chat_gemini(self, messages: list, system: str, temperature: float,
                          model: str = "") -> str:
        """Gemini flash with multi-key rotation (x-goog-api-key auth)."""
        pool     = self.pools["gemini"]
        model_id = resolve_gemini_model(model or self.active_model)
        gemini_messages = []
        for m in messages:
            role = "user" if m.get("role") == "user" else "model"
            gemini_messages.append({"role": role, "parts": [{"text": m.get("content", "")}]})
        payload = {
            "contents":         gemini_messages,
            "generationConfig": {"temperature": temperature, "maxOutputTokens": 8192},
            # sanctioned CTF / lab work: keep the model from being blocked on
            # security content before it even gets to answer
            "safetySettings": [
                {"category": cat, "threshold": "BLOCK_NONE"}
                for cat in (
                    "HARM_CATEGORY_HARASSMENT",
                    "HARM_CATEGORY_HATE_SPEECH",
                    "HARM_CATEGORY_SEXUALLY_EXPLICIT",
                    "HARM_CATEGORY_DANGEROUS_CONTENT",
                )
            ],
        }
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}
        session = await self._get_session()

        attempts = max(1, len(pool.live()))
        last_err = None
        for _ in range(attempts):
            key   = await pool.next_key()
            label = pool.label(key)
            try:
                async with session.post(
                    f"{GEMINI_BASE}/{model_id}:generateContent",
                    json=payload,
                    headers={"x-goog-api-key": key, "Content-Type": "application/json"},
                    timeout=self._http_timeout(),
                ) as resp:
                    body = await resp.text()
                    if resp.status == 429:
                        pool.record_rate_limited(key, self._retry_after(resp))
                        last_err = RuntimeError(f"{label} rate-limited by Gemini quota")
                        continue
                    if resp.status in (400, 401, 403):
                        pool.record_failure(key, invalid=(resp.status in (401, 403)))
                        last_err = RuntimeError(f"{label} rejected by Gemini (HTTP {resp.status})")
                        continue
                    if resp.status >= 500:
                        # capacity problem, not a key problem — try another model
                        last_err = RuntimeError(
                            f"Gemini {model_id} unavailable (HTTP {resp.status})"
                        )
                        break
                    if resp.status == 404:
                        # model error, not a key error — stop burning keys on it
                        raise RuntimeError(f"Gemini model '{model_id}' not available (HTTP 404)")
                    try:
                        data = json.loads(body)
                    except json.JSONDecodeError:
                        last_err = RuntimeError(f"Gemini returned non-JSON: {body[:120]}")
                        continue
                    if "error" in data:
                        last_err = RuntimeError(f"Gemini error: {str(data['error'])[:180]}")
                        continue
                    text = "".join(
                        part.get("text", "")
                        for cand in data.get("candidates", [])
                        for part in cand.get("content", {}).get("parts", [])
                    )
                    if not text.strip():
                        pool.record_failure(key)
                        last_err = RuntimeError(f"{label} returned an empty answer from {model_id}")
                        continue
                    pool.record_ok(key)
                    return text.strip()
            except RuntimeError:
                raise
            except Exception as exc:
                last_err = exc
                continue
        raise RuntimeError(f"All Gemini keys failed: {last_err}")

    async def _chat_anthropic(self, messages: list, system: str, temperature: float) -> str:
        key = self.keys["anthropic"]
        if not key:
            raise RuntimeError("ANTHROPIC_API_KEY not set")
        payload = {
            "model":       self.active_model,
            "max_tokens":  self._max_tokens(),
            "temperature": temperature,
            "system":      system,
            "messages":    messages,
        }
        session = await self._get_session()
        async with session.post(
            "https://api.anthropic.com/v1/messages",
            json=payload,
            headers={
                "x-api-key":         key,
                "anthropic-version": "2023-06-01",
                "Content-Type":      "application/json",
            },
            timeout=self._http_timeout(),
        ) as resp:
            data = await resp.json()
            return data["content"][0]["text"]

    async def _chat_openai(self, messages: list, system: str, temperature: float) -> str:
        key = self.keys["openai"]
        if not key:
            raise RuntimeError("OPENAI_API_KEY not set")
        payload = {
            "model":       self.active_model,
            "temperature": temperature,
            "max_tokens":  self._max_tokens(),
            "messages":    self._build_messages(messages, system),
        }
        session = await self._get_session()
        async with session.post(
            "https://api.openai.com/v1/chat/completions",
            json=payload,
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            timeout=self._http_timeout(),
        ) as resp:
            data = await resp.json()
            return data["choices"][0]["message"]["content"]

    async def _chat_ollama(self, messages: list, system: str, temperature: float,
                           model: str = "") -> str:
        """Ollama: free local models, or cloud models with an API key.

        Local  -> http://localhost:11434/v1  (no key needed)
        Cloud  -> https://ollama.com/v1      (OLLAMA_API_KEY + purchased credits)
        Through the local server, cloud tags end in :cloud (e.g. gpt-oss:cloud).
        """
        spec     = self.ollama
        base     = spec["base_url"]
        model_id = self._ollama_model_id(model or self.active_model)
        msgs     = self._build_messages(messages, system)
        # The native /api/chat endpoint is the only one that honours num_ctx and
        # keep_alive; the OpenAI-compat endpoint silently falls back to 4k context,
        # which is too small for an agent carrying a tool list and history.
        native   = spec["mode"] == "local" and not model_id.endswith(":cloud")
        if native:
            root = base[:-3] if base.endswith("/v1") else base
            url  = f"{root}/api/chat"
            payload = {
                "model":      model_id,
                "messages":   msgs,
                "stream":     False,
                "keep_alive": spec["keep_alive"],
                "options": {
                    "num_ctx":     spec["num_ctx"],
                    "temperature": temperature,
                    "num_predict": self._max_tokens(),
                },
            }
        else:
            url = f"{base}/chat/completions"
            payload = {
                "model":       model_id,
                "temperature": temperature,
                "max_tokens":  self._max_tokens(),
                "stream":      False,
                "messages":    msgs,
            }
        headers = {"Content-Type": "application/json"}
        if spec["api_key"]:
            headers["Authorization"] = f"Bearer {spec['api_key']}"

        session = await self._get_session()
        try:
            async with session.post(
                url,
                json=payload,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=spec["timeout"]),
            ) as resp:
                body = await resp.text()
                if resp.status == 401:
                    raise RuntimeError(
                        "Ollama Unauthorized — check OLLAMA_API_KEY (ollama.com/settings/keys) "
                        "and that the account has cloud credits. Local models need no key: "
                        "set ollama.mode to \"local\" in config.json")
                if resp.status == 404:
                    raise RuntimeError(
                        f"Ollama model '{model_id}' is not installed — run: "
                        f"ollama pull {model_id.replace(':cloud', '')}"
                    )
                if resp.status >= 400:
                    raise RuntimeError(f"Ollama HTTP {resp.status}: {body[:200]}")
                try:
                    data = json.loads(body)
                except json.JSONDecodeError:
                    raise RuntimeError(f"Ollama returned non-JSON: {body[:150]}")
                if "error" in data:
                    raise RuntimeError(f"Ollama error: {str(data['error'])[:200]}")
                if native:
                    text = str((data.get("message") or {}).get("content")
                               or data.get("response") or "").strip()
                else:
                    choices = data.get("choices") or []
                    msg     = (choices[0].get("message") or {}) if choices else {}
                    text    = (msg.get("content") or "").strip()
                if not text:
                    raise RuntimeError(f"Ollama model '{model_id}' returned an empty answer")
                return text
        except aiohttp.ClientConnectorError as exc:
            raise RuntimeError(
                f"Ollama is not reachable at {base} — start the app or run: ollama serve ({exc})"
            )

    async def _chat_openai_compat(self, name: str, messages: list, system: str,
                                  temperature: float, model: str = "") -> str:
        """Any OpenAI-compatible free provider (Cerebras, Mistral, GitHub, NVIDIA…)."""
        spec  = self.providers[name]
        pool  = spec["pool"]
        model = model or spec["default"]
        payload = {
            "model":       spec["models"].get(model, model),
            "temperature": temperature,
            "max_tokens":  self._max_tokens(),
            "messages":    self._build_messages(messages, system),
        }
        session  = await self._get_session()
        last_err = None
        attempts = max(1, len(pool.live()))
        for _ in range(attempts):
            key   = await pool.next_key()
            label = pool.label(key)
            try:
                async with session.post(
                    f"{spec['base_url']}/chat/completions",
                    json=payload,
                    headers={"Authorization": f"Bearer {key}",
                             "Content-Type": "application/json"},
                    timeout=self._http_timeout(),
                ) as resp:
                    body = await resp.text()
                    if resp.status == 429:
                        pool.record_rate_limited(key, self._retry_after(resp))
                        last_err = RuntimeError(f"{label} rate-limited by {name}")
                        continue
                    if resp.status in (401, 403):
                        pool.record_failure(key, invalid=True)
                        last_err = RuntimeError(f"{label} rejected by {name} (HTTP {resp.status})")
                        continue
                    if resp.status == 404:
                        raise RuntimeError(f"{name}: model '{model}' not available (HTTP 404)")
                    if resp.status >= 500:
                        raise RuntimeError(f"{name} unavailable (HTTP {resp.status})")
                    try:
                        data = json.loads(body)
                    except json.JSONDecodeError:
                        last_err = RuntimeError(f"{name} returned non-JSON: {body[:120]}")
                        continue
                    if "error" in data:
                        last_err = RuntimeError(f"{name} error: {str(data['error'])[:180]}")
                        continue
                    choices = data.get("choices") or []
                    msg     = (choices[0].get("message") or {}) if choices else {}
                    text    = (msg.get("content") or "").strip()
                    if not text:
                        pool.record_failure(key)
                        last_err = RuntimeError(f"{label} returned an empty answer from {name}")
                        continue
                    pool.record_ok(key)
                    return text
            except RuntimeError:
                raise
            except Exception as exc:
                last_err = exc
                continue
        raise RuntimeError(f"All {name} keys failed: {last_err}")

    def _shrink_messages(self, messages: list, budget: int = 0) -> list:
        """Fit a request under Groq's input-tokens-per-minute cap.

        Groq's free tier rejected a 7,336-token request at a 7,000 ITPM limit,
        which killed the step and forced a provider switch. ~4 chars/token, so
        22k chars stays safely under it; oldest history goes first.
        """
        try:
            limit = int(budget or self.cfg.get("groq_input_char_budget", 22000) or 22000)
        except (TypeError, ValueError):
            limit = 22000

        def size(m: dict) -> int:
            return len(str(m.get("content", "")))

        total = sum(size(m) for m in messages)
        if total <= limit:
            return messages
        out = list(messages)
        while total > limit and len(out) > 2:
            total -= size(out.pop(0))
        if total > limit:
            per = max(1200, limit // max(1, len(out)))
            out = [{**m, "content": str(m.get("content", ""))[:per]} for m in out]
        return out

    def _build_messages(self, messages: list, system: str) -> list:
        """OpenAI-compatible message list with system prepended."""
        result = []
        if system:
            result.append({"role": "system", "content": system})
        for m in messages:
            role = m.get("role", "user")
            if role == "model":
                role = "assistant"
            result.append({"role": role, "content": m.get("content", "")})
        return result

    # ── auto-fallback chat ───────────────────────────────────────────────

    def _max_tokens(self) -> int:
        """Output budget per reply. Code tasks need room; 8k is a safe default."""
        try:
            return max(1024, int(self.cfg.get("llm_max_tokens", 8192) or 8192))
        except (TypeError, ValueError):
            return 8192

    def _http_timeout(self, default: float = 600.0) -> aiohttp.ClientTimeout:
        """Inner HTTP budget. The outer chat() wait_for is the real per-candidate cap."""
        try:
            total = float(self.cfg.get("llm_http_timeout_seconds", default) or default)
        except (TypeError, ValueError):
            total = default
        return aiohttp.ClientTimeout(total=max(60.0, total))

    async def chat(
        self,
        messages: list,
        system: str = "",
        temperature: float = 0.2,
        fallback: bool = True,
        on_reasoning=None,
        on_content=None,
        allow_switch: bool = True,
        timeout: float = 0.0,
    ) -> str:
        """Talk to the active model.

        allow_switch=False  — stay on the configured provider (used by the planner
                              so a background call can never change the agent's model).
        timeout             — hard budget for each candidate attempt; on expiry the
                              router cools that model and fails over instead of hanging.
        """
        backend_map = {
            "ollama":     self._chat_ollama,
            "groq":       self._chat_groq,
            "openrouter": self._chat_openrouter,
            "cloudflare": self._chat_cloudflare,
            "gemini":     self._chat_gemini,
            "anthropic":  self._chat_anthropic,
            "openai":     self._chat_openai,
        }
        if not backend_map.get(self.active_backend) and self.active_backend not in self.providers:
            raise RuntimeError(f"Unknown backend: {self.active_backend}")

        orig     = (self.active_backend, self.active_model)
        errors: list[str] = []
        budget = float(timeout or self.cfg.get("llm_timeout_seconds", 300) or 0)

        for backend, model in self._candidate_order(allow_switch=allow_switch):
            fn = backend_map.get(backend)
            if (not fn and backend not in self.providers) or not self._provider_ready(backend):
                continue
            # Never silently run the task on a smaller model than configured.
            if backend == orig[0] and _is_downgrade(orig[1], model):
                continue
            # optional confirmation before leaving the configured provider
            if (allow_switch and self.ask_switch and self.ui is not None
                    and not self._confirmed
                    and backend != orig[0] and not self._ask_switch(backend, model)):
                continue

            async def _invoke():
                if backend == "ollama":
                    out = await self._chat_ollama(messages, system, temperature, model=model)
                    if on_content and out:
                        on_content(out)
                    return out
                if backend == "groq":
                    return await self._chat_groq(
                        self._shrink_messages(messages), system, temperature,
                        on_reasoning, on_content, model=model
                    )
                if backend == "gemini":
                    out = await self._chat_gemini(messages, system, temperature, model=model)
                    if on_content and out:
                        on_content(out)
                    return out
                if backend in self.providers:
                    out = await self._chat_openai_compat(
                        backend, messages, system, temperature, model
                    )
                    if on_content and out:
                        on_content(out)
                    return out
                out = await fn(messages, system, temperature)
                if on_content and out:
                    on_content(out)
                return out

            started = time.monotonic()
            try:
                out = (await asyncio.wait_for(_invoke(), timeout=budget)
                       if budget > 0 else await _invoke())
            except asyncio.TimeoutError:
                msg = f"no reply within {budget:.0f}s"
                errors.append(f"{backend}/{model}: {msg}")
                self._cool_model(backend, model, 120.0, msg)
                if not fallback:
                    raise RuntimeError(f"{backend}/{model}: {msg}")
                print(f"[llm] {backend}/{model} timed out after {budget:.0f}s — failing over")
                continue
            except Exception as exc:
                msg = str(exc)
                errors.append(f"{backend}/{model}: {msg}")
                self._cool_model(backend, model, self._cooldown_for_error(msg), msg)
                if not fallback:
                    raise
                if len(errors) == 1:
                    print(f"[llm] {backend}/{model} failed: {msg}")
                continue

            self._mark_model_ok(backend, model, time.monotonic() - started)
            if (backend, model) != orig:
                if allow_switch:
                    self._switch_to(orig, backend, model)
                else:
                    print(f"[llm] used {backend}/{model} once (no switch — caller pinned "
                          f"{orig[0]}/{orig[1]})")
            return out

        raise RuntimeError("All LLM candidates failed — "
                           + " | ".join(errors[-3:] or ["no provider has usable keys"]))
