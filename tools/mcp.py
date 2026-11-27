"""
MCP client — plug any Model Context Protocol server into 1st.ANT as native tools.

MCP is an open protocol (JSON-RPC 2.0); this client uses only the standard
library, so it costs nothing and needs no extra packages.

config/config.json:

  "mcp_servers": {
    "fetch":  {"command": "uvx", "args": ["mcp-server-fetch"]},
    "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
               "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}"}},
    "remote": {"url": "https://example.com/mcp",
               "headers": {"Authorization": "Bearer ${MCP_TOKEN}"}}
  }

Every advertised tool is registered as  mcp_<server>_<tool>  and shows up in the
agent's tool list with the server's own description.
"""

from __future__ import annotations

import json
import os
import queue
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

PROTOCOL_VERSION = "2025-06-18"
MAX_OUTPUT = 8000


class MCPError(Exception):
    pass


def _expand(value: Any) -> Any:
    """Expand ${ENV_VAR} inside config strings."""
    if isinstance(value, str):
        return re.sub(r"\$\{([^}]+)\}", lambda m: os.environ.get(m.group(1), ""), value)
    if isinstance(value, list):
        return [_expand(v) for v in value]
    if isinstance(value, dict):
        return {k: _expand(v) for k, v in value.items()}
    return value


def _safe(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]", "_", str(name))


# ── transports ──────────────────────────────────────────────────────────
class _Stdio:
    """Newline-delimited JSON-RPC over the server's stdin/stdout."""

    def __init__(self, command: str, args: List[str], env: Optional[dict], cwd: Optional[str]):
        resolved = shutil.which(command) or command
        argv = [resolved, *[str(a) for a in args]]
        if os.name == "nt" and resolved.lower().endswith((".cmd", ".bat", ".ps1")):
            argv = ["cmd", "/c", *argv]
        full_env = {**os.environ, **{k: str(v) for k, v in (env or {}).items()}}
        # Some launchers put bracketed IPv6 ("[::1]") into NO_PROXY; httpx —
        # used by several MCP servers — cannot parse that and then fails every
        # request. Hand the child the plain form ("::1").
        for k in ("NO_PROXY", "no_proxy"):
            v = full_env.get(k)
            if v:
                full_env[k] = ",".join(p.strip().strip("[]")
                                       for p in str(v).split(",") if p.strip())
        try:
            self.proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                cwd=cwd, env=full_env, text=True, encoding="utf-8", errors="replace", bufsize=1,
            )
        except FileNotFoundError:
            raise MCPError(f"command not found: {command}")
        self._q: "queue.Queue" = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        try:
            for line in self.proc.stdout:
                line = line.strip()
                if line:
                    self._q.put(line)
        except Exception:
            pass
        finally:
            self._q.put(None)

    def send(self, payload: dict):
        if self.proc.poll() is not None:
            raise MCPError("server process exited")
        try:
            self.proc.stdin.write(json.dumps(payload) + "\n")
            self.proc.stdin.flush()
        except Exception as e:
            raise MCPError(f"write failed: {e}")

    def read(self, deadline: float) -> dict:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise MCPError("timeout waiting for server")
        try:
            item = self._q.get(timeout=remaining)
        except queue.Empty:
            raise MCPError("timeout waiting for server")
        if item is None:
            raise MCPError("server closed the connection")
        try:
            return json.loads(item)
        except json.JSONDecodeError:
            return {}          # log noise on stdout — ignore

    def close(self):
        try:
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass


class _Http:
    """Streamable-HTTP MCP endpoint (POST JSON, JSON or SSE reply)."""

    def __init__(self, url: str, headers: Optional[dict], timeout: int):
        self.url     = url
        self.headers = {"Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                        **(headers or {})}
        self.timeout = timeout
        self.session_id: Optional[str] = None
        self._inbox: List[dict] = []

    def send(self, payload: dict):
        headers = dict(self.headers)
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        req = urllib.request.Request(
            self.url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    self.session_id = sid
                body = resp.read().decode("utf-8", "replace")
                ctype = resp.headers.get("Content-Type", "")
        except urllib.error.HTTPError as e:
            raise MCPError(f"HTTP {e.code}: {e.read()[:300]!r}")
        except Exception as e:
            raise MCPError(f"request failed: {e}")
        messages = self._parse_sse(body) if "text/event-stream" in ctype else []
        if not messages and body.strip():
            try:
                messages = [json.loads(body)]
            except json.JSONDecodeError:
                raise MCPError(f"bad JSON reply: {body[:200]!r}")
        self._inbox.extend(m for m in messages if isinstance(m, dict))

    @staticmethod
    def _parse_sse(body: str) -> List[dict]:
        out, chunk = [], []
        for line in body.splitlines():
            if line.startswith("data:"):
                chunk.append(line[5:].strip())
            elif not line.strip() and chunk:
                try:
                    out.append(json.loads("\n".join(chunk)))
                except json.JSONDecodeError:
                    pass
                chunk = []
        if chunk:
            try:
                out.append(json.loads("\n".join(chunk)))
            except json.JSONDecodeError:
                pass
        return out

    def read(self, deadline: float) -> dict:
        if self._inbox:
            return self._inbox.pop(0)
        raise MCPError("timeout waiting for server")

    def close(self):
        pass


# ── server ──────────────────────────────────────────────────────────────
class MCPServer:
    def __init__(self, name: str, spec: dict, timeout: int = 60):
        self.name    = name
        self.spec    = _expand(spec or {})
        self.timeout = timeout
        self.tools: List[dict] = []
        self.info: Dict[str, Any] = {}
        self._id     = 0
        self._transport: Any = None

    # json-rpc -----------------------------------------------------------
    def _request(self, method: str, params: Optional[dict] = None) -> dict:
        self._id += 1
        mid = self._id
        payload: Dict[str, Any] = {"jsonrpc": "2.0", "id": mid, "method": method}
        if params is not None:
            payload["params"] = params
        self._transport.send(payload)
        deadline = time.monotonic() + self.timeout
        while True:
            msg = self._transport.read(deadline)
            if not isinstance(msg, dict) or msg.get("id") != mid:
                continue                      # notifications / unrelated replies
            if "error" in msg:
                err = msg["error"]
                raise MCPError(f"{method}: {err.get('message', err)}")
            return msg.get("result") or {}

    def _notify(self, method: str, params: Optional[dict] = None):
        payload: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._transport.send(payload)

    # lifecycle ----------------------------------------------------------
    def start(self):
        spec = self.spec
        if spec.get("url"):
            self._transport = _Http(str(spec["url"]), spec.get("headers"), self.timeout)
        elif spec.get("command"):
            self._transport = _Stdio(
                str(spec["command"]), list(spec.get("args") or []),
                spec.get("env"), spec.get("cwd"),
            )
        else:
            raise MCPError("config needs either 'command' or 'url'")

        result = self._request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities":    {"tools": {}},
            "clientInfo":      {"name": "1st.ANT", "version": "2.0"},
        })
        self.info = result.get("serverInfo") or {}
        try:
            self._notify("notifications/initialized")
        except MCPError:
            pass
        self.tools = self._list_tools()
        return self

    def _list_tools(self) -> List[dict]:
        tools: List[dict] = []
        cursor = None
        for _ in range(20):
            result = self._request("tools/list", {"cursor": cursor} if cursor else {})
            tools.extend(result.get("tools") or [])
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return tools

    def call(self, tool: str, args: Optional[dict]) -> str:
        result = self._request("tools/call", {"name": tool, "arguments": args or {}})
        is_error = bool(result.get("isError"))
        parts: List[str] = []
        for item in result.get("content") or []:
            kind = item.get("type")
            if kind == "text":
                parts.append(item.get("text", ""))
            elif kind == "image":
                parts.append(f"[image {item.get('mimeType', '?')}, "
                             f"{len(item.get('data', ''))} b64 chars]")
            elif kind == "resource":
                res = item.get("resource") or {}
                parts.append(res.get("text") or f"[resource {res.get('uri', '')}]")
            else:
                parts.append(json.dumps(item)[:400])
        text = "\n".join(p for p in parts if p).strip() or "(no content returned)"
        if len(text) > MAX_OUTPUT:
            text = text[:MAX_OUTPUT] + f"\n… [truncated, {len(text)} chars]"
        return f"ERROR from MCP tool: {text}" if is_error else text

    def close(self):
        try:
            if self._transport:
                self._transport.close()
        except Exception:
            pass


# ── manager ─────────────────────────────────────────────────────────────
class MCPManager:
    """Starts every enabled server once and exposes its tools to the registry."""

    def __init__(self, servers: Optional[dict] = None, ui=None, timeout: int = 60,
                 start_timeout: float = 20.0):
        self.servers = servers or {}
        self.ui      = ui
        self.timeout = timeout
        # Servers boot concurrently; one slow `uvx`/`npx` fetch must not keep
        # the whole UI dark for minutes before the banner appears.
        self.start_timeout = start_timeout
        self.clients: Dict[str, MCPServer] = {}
        self.errors:  Dict[str, str]       = {}
        # name -> (client, thread, started_at) while a boot is still running.
        self.pending: Dict[str, Tuple[MCPServer, threading.Thread, float]] = {}
        # Set by the registry: called (from the boot thread) as soon as a
        # late server is ready, so its tools register mid-session.
        self.on_ready = None
        self._lock = threading.RLock()
        self._connect()
        # Everything already visible at boot was reported by the caller;
        # sync() only speaks about changes that happen afterwards.
        self._seen_ok:  set = set(self.clients)
        self._seen_err: set = set(self.errors)

    def _connect(self):
        pending = []
        for name, spec in self.servers.items():
            spec = spec or {}
            if spec.get("enabled", True) is False:
                continue
            client = MCPServer(name, spec, timeout=self.timeout)
            thread = threading.Thread(target=self._start_one, args=(name, client),
                                      daemon=True, name=f"mcp-start-{name}")
            thread.start()
            pending.append((name, client, thread))
        if pending and self.ui is not None and hasattr(self.ui, "info"):
            try:
                names = ", ".join(n for n, _, _ in pending)
                self.ui.info(f"starting MCP servers: {names}")
            except Exception:
                pass
        deadline = time.monotonic() + self.start_timeout
        for name, client, thread in pending:
            thread.join(max(0.0, deadline - time.monotonic()))
            if thread.is_alive():
                # Still booting (uvx/npx cold download). Never kill it and
                # never call it failed — its tools attach the moment it is up.
                with self._lock:
                    self.pending[name] = (client, thread, time.monotonic())
                if self.ui is not None and hasattr(self.ui, "info"):
                    try:
                        self.ui.info(f"mcp: {name} still starting — its tools attach when ready")
                    except Exception:
                        pass

    def _start_one(self, name: str, client: MCPServer):
        try:
            client.start()
        except Exception as e:
            client.close()
            with self._lock:
                self.errors[name] = str(e)
                self.pending.pop(name, None)
            return
        with self._lock:
            self.clients[name] = client
            self.pending.pop(name, None)
            self.errors.pop(name, None)
        cb = self.on_ready
        if cb is not None:
            try:
                cb(name, client)
            except Exception:
                pass

    def sync(self) -> List[str]:
        """Promote servers that finished booting late; report real changes once.

        Called between agent steps. A server is only ever called failed when
        its start() actually raised — a slow first-run download simply stays
        pending until it connects."""
        notices: List[str] = []
        with self._lock:
            for name in list(self.pending):
                _client, thread, _started = self.pending[name]
                if not thread.is_alive():
                    # _start_one records the outcome and pops pending itself;
                    # this only clears a leftover.
                    self.pending.pop(name, None)
            for name in self.clients:
                if name not in self._seen_ok:
                    self._seen_ok.add(name)
                    self._seen_err.discard(name)
                    notices.append(f"mcp: {name} connected — "
                                   f"{len(self.clients[name].tools)} tools")
            for name, err in self.errors.items():
                if name not in self._seen_err:
                    self._seen_err.add(name)
                    notices.append(f"mcp: {name} failed — {err}")
        return notices

    def pending_names(self) -> List[str]:
        with self._lock:
            return list(self.pending)

    def tool_specs(self) -> List[Tuple[str, Callable, str]]:
        specs = []
        with self._lock:
            clients = list(self.clients.items())
        for name, client in clients:
            for tool in client.tools:
                tool_name = tool.get("name", "")
                if not tool_name:
                    continue
                full = f"mcp_{_safe(name)}_{_safe(tool_name)}"
                desc = tool.get("description") or f"MCP tool {tool_name} from '{name}'"
                schema = tool.get("inputSchema") or {}
                props  = list((schema.get("properties") or {}).keys())
                if props:
                    desc += f" (args: {', '.join(props[:12])})"
                desc += f" [MCP:{name}]"
                specs.append((full, self._make_handler(client, tool_name), desc))
        return specs

    @staticmethod
    def _make_handler(client: MCPServer, tool: str) -> Callable:
        def handler(**kwargs) -> str:
            try:
                return client.call(tool, kwargs)
            except Exception as e:
                return f"ERROR calling MCP tool {client.name}/{tool}: {e}"
        return handler

    def summary(self) -> str:
        self.sync()
        if not self.servers:
            return ("No MCP servers configured. Add them to config/config.json under "
                    "\"mcp_servers\", e.g. {\"fetch\": {\"command\": \"uvx\", "
                    "\"args\": [\"mcp-server-fetch\"]}}")
        lines = []
        with self._lock:
            clients = list(self.clients.items())
            errors  = list(self.errors.items())
            pending = self.pending_names()
        for name, client in clients:
            version = client.info.get("version", "")
            title   = client.info.get("name", name)
            lines.append(f"{name} — {title} {version} — {len(client.tools)} tools")
            for tool in client.tools:
                lines.append(f"    mcp_{_safe(name)}_{_safe(tool.get('name',''))}"
                             f"  {(tool.get('description') or '')[:90]}")
        for name in pending:
            lines.append(f"{name} — still starting (its tools attach when ready)")
        for name, err in errors:
            lines.append(f"{name} — FAILED: {err}")
        return "\n".join(lines) if lines else "No MCP servers connected."

    def close(self):
        with self._lock:
            clients = list(self.clients.values())
            clients += [c for c, _t, _s in self.pending.values() if c not in clients]
            self.clients.clear()
            self.pending.clear()
        for client in clients:
            client.close()
