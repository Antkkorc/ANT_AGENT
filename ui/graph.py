"""
Memory ball — the knowledge graph as a rotating, wobbly 3D sphere in the terminal.

Every node sits on the surface of a growing sphere; every relation is drawn as a
string between nodes. The sphere radius scales with how much the agent remembers,
so the ball visibly grows as history accumulates.

No dependencies: ANSI colours + a tiny perspective projection.
"""


from __future__ import annotations
import asyncio
import math
import sys
from typing import Optional

RST  = "\033[0m"
DIM  = "\033[2m"
BOLD = "\033[1m"
COLORS = {
    "task":    "\033[36m",   # cyan
    "tool":    "\033[35m",   # magenta
    "flag":    "\033[32m",   # green
    "finding": "\033[33m",   # yellow
}
EDGE_COLOR = "\033[90m"
GLOW       = "\033[97m"


class MemoryBall:
    def __init__(self, graph, width: int = 76, height: int = 21):
        self.graph  = graph
        self.w      = max(40, width)
        self.h      = max(11, height)
        self.nodes  = list(graph.nodes.values())
        self._layout()
        # keep the graph readable: fewer strings than a hairball
        self._edges = [(e["a"], e["b"], e["kind"]) for e in graph.edges[: max(60, len(self.nodes) * 3)]]

    # ── geometry ─────────────────────────────────────────────────────────

    def _layout(self):
        """Deterministic fibonacci sphere + a little jitter so it looks organic."""
        self.pos: dict[str, tuple[float, float, float]] = {}
        n = max(1, len(self.nodes))
        golden = math.pi * (3 - math.sqrt(5))
        for i, node in enumerate(self.nodes):
            y = 1 - (i / max(1, n - 1)) * 2 if n > 1 else 0.0
            r = math.sqrt(max(0.0, 1 - y * y))
            theta = golden * i
            # jitter keyed on the node id -> stable between frames, wobbly overall
            j = (abs(hash(node["id"])) % 1000) / 1000.0
            wob = 0.92 + 0.16 * j
            self.pos[node["id"]] = (math.cos(theta) * r * wob,
                                    y * wob,
                                    math.sin(theta) * r * wob)

    def _radius(self) -> float:
        """Radius that fits the canvas, scaled by how much is remembered.

        The y extent is the binding constraint (perspective shrinks x by ~0.6),
        so we size from the row count and let x spread ~2x wider — that is what
        makes the sphere look round, because terminal cells are ~2:1.
        """
        growth = 0.62 + 0.38 * min(1.0, len(self.nodes) / 160.0)
        # projected extents are 0.71R vertically and 1.42R horizontally
        max_by_rows = ((self.h - 1) * 0.48) / 0.71
        max_by_cols = ((self.w - 1) * 0.48) / 1.42
        return min(max_by_rows, max_by_cols) * growth

    @staticmethod
    def _rot(p, ay, ax):
        x, y, z = p
        ca, sa = math.cos(ay), math.sin(ay)
        x, z = x * ca - z * sa, x * sa + z * ca
        cb, sb = math.cos(ax), math.sin(ax)
        y, z = y * cb - z * sb, y * sb + z * cb
        return x, y, z

    def _frame_cells(self, t: float):
        cols, rows = self.w, self.h
        canvas  = [[" "] * cols for _ in range(rows)]
        color   = [[""] * cols for _ in range(rows)]
        depth   = [[-9.0] * cols for _ in range(rows)]
        cx, cy  = cols / 2.0, (rows - 1) / 2.0
        R       = self._radius() * (1.0 + 0.02 * math.sin(t * 2.7))
        ay      = t * 0.55
        ax      = 0.42 + 0.18 * math.sin(t * 1.7)          # wobble

        def project(p):
            x, y, z = self._rot(p, ay, ax)
            persp = 1.0 / (2.4 - z * 0.75)
            return cx + x * R * persp * 1.9, cy + y * R * persp * 0.95, z

        pts = {nid: project(p) for nid, p in self.pos.items()}

        # strings first (dim), so nodes sit on top
        for a, b, _kind in self._edges:
            if a not in pts or b not in pts:
                continue
            x0, y0, z0 = pts[a]
            x1, y1, z1 = pts[b]
            steps = int(max(abs(x1 - x0), abs(y1 - y0)) * 1.4) + 1
            for s in range(steps + 1):
                f  = s / steps
                x  = int(round(x0 + (x1 - x0) * f))
                y  = int(round(y0 + (y1 - y0) * f))
                zz = z0 + (z1 - z0) * f
                if 0 <= x < cols and 0 <= y < rows and zz > depth[y][x]:
                    depth[y][x] = zz
                    canvas[y][x] = "."
                    color[y][x]  = EDGE_COLOR

        # nodes, far to near
        for node in sorted(self.nodes, key=lambda n: pts[n["id"]][2]):
            x, y, z = pts[node["id"]]
            xi, yi = int(round(x)), int(round(y))
            if not (0 <= xi < cols and 0 <= yi < rows):
                continue
            ch = "*" if node.get("count", 1) >= 3 else "o"
            canvas[yi][xi], color[yi][xi] = ch, COLORS.get(node["type"], GLOW)

        lines = []
        for r in range(rows):
            buf, cur = [], None
            for c in range(cols):
                col = color[r][c]
                if col != cur:
                    buf.append(col or RST)
                    cur = col
                buf.append(canvas[r][c])
            buf.append(RST)
            lines.append("".join(buf))
        return lines

    def frame(self, t: float) -> str:
        s = self.graph.stats()
        head = (f"{BOLD}MEMORY BALL{RST}  {DIM}{s['nodes']} nodes | {s['edges']} edges"
                f" | radius grows with memory{RST}")
        legend = (f"{COLORS['task']}o task{RST}  {COLORS['tool']}o tool{RST}  "
                  f"{COLORS['flag']}o flag{RST}  {COLORS['finding']}o finding{RST}  "
                  f"{EDGE_COLOR}. relation{RST}")
        body = "\n".join(self._frame_cells(t))
        return f"{head}\n{body}\n  {legend}"

    # ── output ───────────────────────────────────────────────────────────

    def static(self) -> str:
        return self.frame(1.1)

    async def animate(self, frames: int = 18, delay: float = 0.09,
                      out=None) -> None:
        """Spin the ball. Falls back to one static frame when not a real terminal."""
        out = out or sys.stdout
        if not (hasattr(out, "isatty") and out.isatty()):
            out.write(self.static() + "\n")
            out.flush()
            return
        height = self.h + 2
        try:
            for i in range(frames):
                t = i * (math.pi * 2 / frames)
                block = self.frame(t)
                out.write(("\033[%dA" % height if i else "") + block + "\n")
                out.flush()
                await asyncio.sleep(delay)
        except (KeyboardInterrupt, asyncio.CancelledError):
            pass
        finally:
            out.write(RST)
            out.flush()
