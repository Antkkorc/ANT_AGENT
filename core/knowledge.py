"""
Knowledge graph — the agent's memory as connected nodes, not a flat log.

Nodes:   task · tool · finding · flag
Edges:   task -used-> tool        (evidence: that run)
         task -next-> task        (chronological)
         task -shares-> task      (>=2 shared keywords)
         task -flag-> flag        (a real flag was found)

Why a graph: it makes *retrieval* sharper (ask about "lottery" and it returns the
tools and neighbouring challenges that were actually involved), and it gives the
agent evidence with a timestamp and a task name instead of a bare grep hit.
It is NOT a faster way to load memory — the JSONL tail index already does that in
milliseconds. The graph trades a few extra ms of build time for better answers.
"""


from __future__ import annotations
import json
import re
import time
from pathlib import Path
from typing import Optional

from core.flags import FLAG_RE, extract_flags

STOP = {
    "the", "and", "for", "with", "that", "this", "from", "then", "than", "into",
    "use", "using", "run", "runs", "done", "task", "solve", "solving", "please",
    "your", "you", "can", "will", "should", "have", "has", "was", "were", "are",
    "its", "it's", "all", "any", "one", "two", "three", "four", "out", "get",
    "cmd", "echo", "shell", "find", "need", "make", "now", "next", "step",
}



def _tokens(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9][a-z0-9._-]{3,}", (text or "").lower())
    return {w for w in words if w not in STOP}


class KnowledgeGraph:
    def __init__(self, workspace: str = "workspace"):
        self.dir   = Path(workspace)
        self.dir.mkdir(exist_ok=True)
        self.path  = self.dir / "graph.json"
        self.nodes: dict[str, dict] = {}
        self.edges: list[dict] = []
        self.built_at = 0.0
        self._adj: dict[str, list] = {}

    # ── construction ─────────────────────────────────────────────────────

    def build(self, history, memory=None) -> "KnowledgeGraph":
        """Rebuild from the history log (cheap: one pass over `run` records)."""
        self.nodes, self.edges = {}, []
        runs = [r for r in history._recs if r.get("kind") == "run"]

        prev: Optional[str] = None
        for i, run in enumerate(runs):
            task   = (run.get("task") or "").strip()
            if not task:
                continue
            tid    = f"task:{i}:{abs(hash(task)) % 100000}"
            nid    = self._node(tid, "task", task[:70], t=run.get("t", ""),
                                outcome=(run.get("outcome") or "")[:300],
                                secs=run.get("secs", 0), steps=run.get("steps", 0),
                                tokens=sorted(_tokens(task + " " + (run.get("outcome") or ""))))
            for tool in (run.get("tools") or []):
                self._node(f"tool:{tool}", "tool", tool, count=1)
                self._edge(nid, f"tool:{tool}", "used", evidence=run.get("t", ""))
            if prev:
                self._edge(prev, nid, "next")
            prev = nid
            for flag in extract_flags(run.get("outcome") or ""):
                fid = f"flag:{flag}"
                self._node(fid, "flag", flag, t=run.get("t", ""))
                self._edge(nid, fid, "found")

        # keyword relations between tasks
        # comparisons are O(n^2): only the recent window matters for relatedness
        tasks = [n for n in self.nodes.values() if n["type"] == "task"][-250:]
        for i, a in enumerate(tasks):
            ta = set(a.get("tokens") or [])
            if not ta:
                continue
            for b in tasks[i + 1:]:
                shared = ta & set(b.get("tokens") or [])
                if len(shared) >= 2:
                    self._edge(a["id"], b["id"], "shares", evidence=", ".join(sorted(shared)[:4]))

        if memory is not None:
            for key, val in (memory._data.get("findings") or {}).items():
                fid = f"finding:{key}"
                self._node(fid, "finding", f"{key} = {str(val)[:60]}", t="")
                for t in tasks[-3:]:
                    if set(_tokens(key)) & set(t.get("tokens") or []):
                        self._edge(t["id"], fid, "mentions")

        self._reindex()
        self.built_at = time.time()
        self._save()
        return self

    def _node(self, nid: str, ntype: str, label: str, **extra) -> str:
        node = self.nodes.get(nid)
        if node:
            node["count"] = node.get("count", 1) + 1
            return nid
        node = {"id": nid, "type": ntype, "label": label, "count": 1}
        node.update(extra)
        self.nodes[nid] = node
        return nid

    def _edge(self, a: str, b: str, kind: str, evidence: str = ""):
        if a == b or len(self.edges) > 4000:
            return
        self.edges.append({"a": a, "b": b, "kind": kind, "evidence": evidence[:120]})

    def _reindex(self):
        self._adj = {}
        for e in self.edges:
            self._adj.setdefault(e["a"], []).append((e["b"], e["kind"]))
            self._adj.setdefault(e["b"], []).append((e["a"], e["kind"]))

    # ── persistence ──────────────────────────────────────────────────────

    def _save(self):
        try:
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump({"built_at": self.built_at,
                           "nodes": list(self.nodes.values()),
                           "edges": self.edges}, f, ensure_ascii=False)
        except OSError:
            pass

    def load(self) -> bool:
        if not self.path.exists():
            return False
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return False
        self.nodes  = {n["id"]: n for n in data.get("nodes", [])}
        self.edges  = data.get("edges", [])
        self.built_at = data.get("built_at", 0.0)
        self._reindex()
        return bool(self.nodes)

    def ensure(self, history, memory=None, max_age: float = 60.0) -> "KnowledgeGraph":
        """Load the cached graph when fresh, rebuild otherwise."""
        if self.load() and time.time() - self.built_at < max_age:
            return self
        return self.build(history, memory)

    # ── queries ──────────────────────────────────────────────────────────

    def related(self, query: str, limit: int = 8) -> str:
        """Nodes matching a query, with their neighbours and the evidence."""
        toks = _tokens(query) or {query.lower().strip()}
        scored = []
        for n in self.nodes.values():
            hay = (n.get("label", "") + " " + n.get("outcome", "") + " " +
                   " ".join(n.get("tokens") or [])).lower()
            hits = sum(1 for t in toks if t and t in hay)
            if hits:
                scored.append((hits + min(n.get("count", 1), 5) * 0.1, n))
        if not scored:
            return f"graph: nothing connected to {query!r} ({len(self.nodes)} nodes)"
        scored.sort(key=lambda kv: -kv[0])
        out = [f"graph: {len(self.nodes)} nodes / {len(self.edges)} edges - matches for {query!r}:"]
        for _, n in scored[:limit]:
            when = f" [{n['t'][:16]}]" if n.get("t") else ""
            out.append(f"  ({n['type']}) {n['label'][:80]}{when}")
            if n.get("outcome"):
                out.append(f"      -> {n['outcome'][:160]}")
            for (other, kind) in (self._adj.get(n["id"]) or [])[:4]:
                o = self.nodes.get(other)
                if o:
                    out.append(f"      -{kind}-> ({o['type']}) {o['label'][:60]}")
        return "\n".join(out)

    def stats(self) -> dict:
        by_type: dict[str, int] = {}
        for n in self.nodes.values():
            by_type[n["type"]] = by_type.get(n["type"], 0) + 1
        by_kind: dict[str, int] = {}
        for e in self.edges:
            by_kind[e["kind"]] = by_kind.get(e["kind"], 0) + 1
        return {"nodes": len(self.nodes), "edges": len(self.edges),
                "types": by_type, "kinds": by_kind}

    def summary(self) -> str:
        s = self.stats()
        types = "  ".join(f"{k}:{v}" for k, v in sorted(s["types"].items())) or "-"
        kinds = "  ".join(f"{k}:{v}" for k, v in sorted(s["kinds"].items())) or "-"
        return (f"memory graph: {s['nodes']} nodes | {s['edges']} edges\n"
                f"  types: {types}\n  relations: {kinds}")
