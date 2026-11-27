"""
MetaTrader 5 bridge — connect, inspect and trade through the MetaTrader5
Python package on Windows (no Docker, no WSL).

The package talks to a running MT5 terminal (or starts it with a path). Every
call is synchronous; the registry runs it in a thread.

Safety rails:
  mt5_enabled         master switch
  mt5_live_trading    allow orders on a REAL account (demo/contest always allowed)
  mt5_max_lot         hard cap on order volume
"""

from __future__ import annotations
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone

TIMEFRAMES = {
    "M1": "TIMEFRAME_M1", "M2": "TIMEFRAME_M2", "M3": "TIMEFRAME_M3",
    "M4": "TIMEFRAME_M4", "M5": "TIMEFRAME_M5", "M6": "TIMEFRAME_M6",
    "M10": "TIMEFRAME_M10", "M12": "TIMEFRAME_M12", "M15": "TIMEFRAME_M15",
    "M20": "TIMEFRAME_M20", "M30": "TIMEFRAME_M30",
    "H1": "TIMEFRAME_H1", "H2": "TIMEFRAME_H2", "H3": "TIMEFRAME_H3",
    "H4": "TIMEFRAME_H4", "H6": "TIMEFRAME_H6", "H8": "TIMEFRAME_H8",
    "H12": "TIMEFRAME_H12", "D1": "TIMEFRAME_D1", "W1": "TIMEFRAME_W1",
    "MN1": "TIMEFRAME_MN1",
}


class MT5Tool:
    def __init__(self, workspace: str = "workspace", enabled: bool = True,
                 live_trading: bool = False, max_lot: float = 0.10,
                 default_magic: int = 20261122, auto_install: bool = True):
        self.workspace = workspace
        # MetaTrader5 is a Windows-only package; on Linux (Docker) the tool stays
        # registered but disabled so calls fail fast instead of trying to pip-install.
        self.enabled = bool(enabled) and os.name == "nt"
        self.live_trading = bool(live_trading)
        self.max_lot = float(max_lot or 0.10)
        self.default_magic = int(default_magic or 20261122)
        self.auto_install = bool(auto_install)
        self._mt5 = None

    # ── import / install ─────────────────────────────────────────────────

    def _api(self):
        if self._mt5 is not None:
            return self._mt5
        try:
            import MetaTrader5 as mt5
            self._mt5 = mt5
            return mt5
        except ImportError:
            if not self.auto_install:
                raise RuntimeError(
                    "MetaTrader5 package is not installed — run: pip install MetaTrader5")
            out = subprocess.run(
                [sys.executable, "-m", "pip", "install", "--quiet", "MetaTrader5"],
                capture_output=True, text=True, timeout=240,
            )
            if out.returncode != 0:
                raise RuntimeError(
                    "could not install MetaTrader5: "
                    + (out.stderr or out.stdout or "pip failed")[-400:])
            import MetaTrader5 as mt5
            self._mt5 = mt5
            return mt5

    def _guard(self) -> str:
        if not self.enabled:
            return "ERROR: MT5 is disabled in config (mt5_enabled=false)."
        return ""

    @staticmethod
    def _last_error(mt5) -> str:
        try:
            return str(mt5.last_error())
        except Exception:
            return "(no last_error)"

    # ── connection ───────────────────────────────────────────────────────

    def connect(self, path: str = "", login: int = 0, password: str = "",
                server: str = "", timeout: int = 60000) -> str:
        blocked = self._guard()
        if blocked:
            return blocked
        try:
            mt5 = self._api()
        except Exception as e:
            return f"ERROR: {e}"
        kwargs = {"timeout": int(timeout)}
        if path:
            kwargs["path"] = path
        if login:
            kwargs["login"] = int(login)
            kwargs["password"] = password
            if server:
                kwargs["server"] = server
        if not mt5.initialize(**kwargs):
            return ("ERROR: mt5.initialize failed — is the terminal running and logged in? "
                    f"last_error={self._last_error(mt5)}")
        info = mt5.account_info()
        if info is None:
            return "Connected, but account_info() is empty (terminal may still be loading)."
        return (f"CONNECTED: account {info.login} on {info.server} · "
                f"{info.name} · balance {info.balance:.2f} {info.currency} · "
                f"mode={'REAL' if info.trade_mode == 2 else 'DEMO/CONTEST'}")

    def status(self) -> str:
        blocked = self._guard()
        if blocked:
            return blocked
        try:
            mt5 = self._api()
        except Exception as e:
            return f"ERROR: {e}"
        if not mt5.initialize():
            return ("MT5 not connected. Start MetaTrader 5, log in, then call "
                    f"mt5_connect. last_error={self._last_error(mt5)}")
        ai = mt5.account_info()
        ti = mt5.terminal_info()
        if ai is None:
            return "MT5 initialized but account_info() is empty."
        mode = {0: "DEMO", 1: "CONTEST", 2: "REAL"}.get(ai.trade_mode, str(ai.trade_mode))
        lines = [
            f"account {ai.login} · {ai.name} · {ai.server} · {mode}",
            f"balance {ai.balance:.2f} equity {ai.equity:.2f} margin {ai.margin:.2f} "
            f"free {ai.margin_free:.2f} {ai.currency} · leverage 1:{ai.leverage}",
        ]
        if ti is not None:
            lines.append(f"terminal {ti.name} build {ti.build} · path {ti.path}")
            lines.append(f"connected={ti.connected} trade_allowed={ti.trade_allowed} "
                         f"dlls_allowed={ti.dlls_allowed}")
        lines.append(f"live orders allowed by config: {self.live_trading} · "
                     f"max lot {self.max_lot}")
        return "\n".join(lines)

    # ── market data ──────────────────────────────────────────────────────

    def symbols(self, query: str = "", limit: int = 30) -> str:
        blocked = self._guard()
        if blocked:
            return blocked
        mt5 = self._api()
        if not mt5.initialize():
            return f"ERROR: not connected — {self._last_error(mt5)}"
        syms = mt5.symbols_get() or []
        q = (query or "").upper()
        names = [s.name for s in syms if not q or q in s.name.upper()]
        names.sort()
        return (f"{len(names)} symbol(s) matching '{query}':\n"
                + "\n".join(names[:max(1, min(int(limit or 30), 200))]))

    def rates(self, symbol: str, timeframe: str = "M1", count: int = 60) -> str:
        blocked = self._guard()
        if blocked:
            return blocked
        mt5 = self._api()
        if not mt5.initialize():
            return f"ERROR: not connected — {self._last_error(mt5)}"
        tf_name = TIMEFRAMES.get((timeframe or "M1").upper())
        if not tf_name:
            return f"ERROR: unknown timeframe '{timeframe}'. Use {', '.join(TIMEFRAMES)}."
        count = max(1, min(int(count or 60), 500))
        if not mt5.symbol_select(symbol, True):
            return f"ERROR: symbol '{symbol}' not found/visible. Use mt5_symbols to search."
        arr = mt5.copy_rates_from_pos(symbol, getattr(mt5, tf_name), 0, count)
        if arr is None or len(arr) == 0:
            return f"ERROR: no rates for {symbol} {timeframe} — {self._last_error(mt5)}"
        rows = []
        for r in arr:
            rows.append({
                "time": datetime.fromtimestamp(int(r["time"]), tz=timezone.utc)
                        .strftime("%Y-%m-%d %H:%M:%S"),
                "open": float(r["open"]), "high": float(r["high"]),
                "low": float(r["low"]), "close": float(r["close"]),
                "tick_volume": int(r["tick_volume"]), "spread": int(r["spread"]),
            })
        first, last = rows[0], rows[-1]
        text = json.dumps(rows, indent=1)
        head = (f"{symbol} {timeframe.upper()} · {len(rows)} bars · "
                f"{first['time']} → {last['time']} · last close {last['close']}")
        if len(text) > 12000:
            text = json.dumps(rows[-80:], indent=1)
            head += " · showing last 80 bars"
        return head + "\n" + text

    # ── positions / history ──────────────────────────────────────────────

    def positions(self, symbol: str = "") -> str:
        blocked = self._guard()
        if blocked:
            return blocked
        mt5 = self._api()
        if not mt5.initialize():
            return f"ERROR: not connected — {self._last_error(mt5)}"
        pos = mt5.positions_get(symbol=symbol) if symbol else mt5.positions_get()
        if not pos:
            return "No open positions" + (f" on {symbol}." if symbol else ".")
        lines = []
        for p in pos:
            lines.append(
                f"#{p.ticket} {p.symbol} {'BUY' if p.type == 0 else 'SELL'} "
                f"{p.volume} @ {p.price_open} · now {p.price_current} · "
                f"SL {p.sl} TP {p.tp} · profit {p.profit:.2f} · magic {p.magic}")
        total = sum(p.profit for p in pos)
        return f"{len(pos)} position(s) · floating P/L {total:.2f}\n" + "\n".join(lines)

    def history(self, days: int = 7) -> str:
        blocked = self._guard()
        if blocked:
            return blocked
        mt5 = self._api()
        if not mt5.initialize():
            return f"ERROR: not connected — {self._last_error(mt5)}"
        days = max(1, min(int(days or 7), 365))
        to = datetime.now()
        frm = to - timedelta(days=days)
        deals = mt5.history_deals_get(frm, to) or []
        if not deals:
            return f"No deals in the last {days} day(s)."
        lines = []
        for d in deals[-100:]:
            when = datetime.fromtimestamp(int(d.time), tz=timezone.utc) \
                .strftime("%Y-%m-%d %H:%M:%S")
            lines.append(
                f"{when} #{d.ticket} {d.symbol} type={d.type} vol={d.volume} "
                f"price={d.price} profit={d.profit:.2f} comment={d.comment}")
        return f"{len(deals)} deal(s) in the last {days} day(s):\n" + "\n".join(lines)

    # ── trading ──────────────────────────────────────────────────────────

    def _real_block(self, mt5) -> str:
        ai = mt5.account_info()
        if ai is not None and getattr(ai, "trade_mode", None) == 2 and not self.live_trading:
            return ("BLOCKED: this is a REAL account and mt5_live_trading is false. "
                    "Use a demo account, or set mt5_live_trading=true in config.json "
                    "if the operator explicitly wants live orders.")
        return ""

    @staticmethod
    def _filling(mt5, symbol_info):
        fm = getattr(symbol_info, "filling_mode", 0)
        if fm & 1:
            return mt5.ORDER_FILLING_FOK
        if fm & 2:
            return mt5.ORDER_FILLING_IOC
        return mt5.ORDER_FILLING_RETURN

    def order(self, symbol: str, side: str, volume: float = 0.0,
              sl: float = 0.0, tp: float = 0.0, magic: int = 0,
              comment: str = "1st.ANT", deviation: int = 20) -> str:
        blocked = self._guard()
        if blocked:
            return blocked
        mt5 = self._api()
        if not mt5.initialize():
            return f"ERROR: not connected — {self._last_error(mt5)}"
        blocked = self._real_block(mt5)
        if blocked:
            return blocked
        side_l = (side or "").strip().lower()
        if side_l not in ("buy", "sell"):
            return "ERROR: side must be 'buy' or 'sell'."
        vol = float(volume or 0.0)
        if vol <= 0.0:
            return "ERROR: volume must be > 0."
        if vol > self.max_lot + 1e-9:
            return (f"ERROR: volume {vol} exceeds the configured cap "
                    f"mt5_max_lot={self.max_lot}.")
        if not mt5.symbol_select(symbol, True):
            return f"ERROR: symbol '{symbol}' not found/visible."
        si = mt5.symbol_info(symbol)
        tick = mt5.symbol_info_tick(symbol)
        if si is None or tick is None:
            return f"ERROR: no market data for {symbol} — {self._last_error(mt5)}"
        price = tick.ask if side_l == "buy" else tick.bid
        digits = int(si.digits)
        req = {
            "action": mt5.TRADE_ACTION_DEAL,
            "symbol": symbol,
            "volume": vol,
            "type": mt5.ORDER_TYPE_BUY if side_l == "buy" else mt5.ORDER_TYPE_SELL,
            "price": float(price),
            "deviation": int(deviation),
            "magic": int(magic or self.default_magic),
            "comment": (comment or "1st.ANT")[:31],
            "type_time": mt5.ORDER_TIME_GTC,
            "type_filling": self._filling(mt5, si),
        }
        if sl:
            req["sl"] = round(float(sl), digits)
        if tp:
            req["tp"] = round(float(tp), digits)
        res = mt5.order_send(req)
        if res is None:
            return f"ERROR: order_send returned None — {self._last_error(mt5)}"
        if res.retcode != mt5.TRADE_RETCODE_DONE:
            return (f"ORDER REJECTED retcode={res.retcode} comment={res.comment} "
                    f"request={json.dumps(req, default=str)}")
        return (f"ORDER OK #{res.order} {side_l.upper()} {vol} {symbol} @ {res.price} "
                f"deal={res.deal} sl={sl or 0} tp={tp or 0}")

    def close(self, ticket: int = 0, symbol: str = "", all_positions: bool = False) -> str:
        blocked = self._guard()
        if blocked:
            return blocked
        mt5 = self._api()
        if not mt5.initialize():
            return f"ERROR: not connected — {self._last_error(mt5)}"
        blocked = self._real_block(mt5)
        if blocked:
            return blocked
        targets = []
        if ticket:
            targets = list(mt5.positions_get(ticket=int(ticket)) or [])
        elif symbol:
            targets = list(mt5.positions_get(symbol=symbol) or [])
            if targets and not all_positions:
                return (f"{len(targets)} position(s) open on {symbol}. Pass "
                        f"all_positions=true to close them all, or close by ticket.")
        else:
            return "ERROR: give ticket=<id>, or symbol= plus all_positions=true."
        if not targets:
            return "No matching open positions."
        out = []
        for p in targets:
            tick = mt5.symbol_info_tick(p.symbol)
            si = mt5.symbol_info(p.symbol)
            if tick is None or si is None:
                out.append(f"#{p.ticket}: no market data, skipped")
                continue
            closing_buy = (p.type == 0)   # closing a buy = sell
            req = {
                "action": mt5.TRADE_ACTION_DEAL,
                "symbol": p.symbol,
                "volume": p.volume,
                "type": mt5.ORDER_TYPE_SELL if closing_buy else mt5.ORDER_TYPE_BUY,
                "position": p.ticket,
                "price": float(tick.bid if closing_buy else tick.ask),
                "deviation": 20,
                "magic": int(p.magic or self.default_magic),
                "comment": "1st.ANT close",
                "type_time": mt5.ORDER_TIME_GTC,
                "type_filling": self._filling(mt5, si),
            }
            res = mt5.order_send(req)
            if res is None:
                out.append(f"#{p.ticket}: order_send None — {self._last_error(mt5)}")
            elif res.retcode != mt5.TRADE_RETCODE_DONE:
                out.append(f"#{p.ticket}: rejected {res.retcode} {res.comment}")
            else:
                out.append(f"#{p.ticket}: closed {p.volume} {p.symbol} @ {res.price}")
        return "\n".join(out)
