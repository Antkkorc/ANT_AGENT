---
name: mql5-expert
description: Build, compile and explain MQL5 Expert Advisors for MetaTrader 5 — trend-following grids, trailing stops, CTrade, risk controls, backtesting.
when: MT5, MetaTrader, Expert Advisor, EA, .mq5, algo trading, grid bot, trailing stop
---

# MQL5 Expert Advisor development

## What an EA is
A `.mq5` source file compiled by MetaEditor64 into an `.ex5` that MT5 attaches
to one chart. It receives `OnInit`, `OnTick`, `OnDeinit` and trades through the
`CTrade` class (`#include <Trade\Trade.mqh>`). It runs only while the terminal
is open and the EA button is green.

## Non-negotiable structure
```
#property copyright / version
#include <Trade\Trade.mqh>
CTrade trade;

input group "Risk"      // lots, max levels, spread cap, magic
input group "Trend"     // structure bars, ATR period, slope threshold
input group "Grid"      // grid spacing, basket TP
input group "Trailing"  // activation, lock, distance, step

int OnInit()      // create indicator handles, set magic/deviation, validate inputs
void OnTick()     // manage open trades EVERY tick; open new trades on new bars only
void OnDeinit()   // IndicatorRelease handles
```

## Rules that keep it correct
- New-bar check: `datetime bt = iTime(_Symbol, PERIOD_M1, 0); if(bt == g_lastBar) return;`
  Manage trailing before that check so open trades are protected every tick.
- Filter every position by `_Symbol` and `InpMagic`. Never touch another EA's trades.
- Normalize every SL/TP with `SYMBOL_TRADE_TICK_SIZE`, and keep at least
  `SYMBOL_TRADE_STOPS_LEVEL` points away from the current price or the broker
  rejects the modify (`Invalid stops`).
- Check `SYMBOL_SPREAD` before entries. Trailing should still run on wide spread.
- `CTrade` returns bool; on false print `trade.ResultRetcode()` and
  `trade.ResultRetcodeDescription()` — silent failures are the usual bug.
- No martingale unless explicitly requested. Fixed lot + level cap is the default.
- Do not use `Sleep()` in `OnTick`; it blocks the terminal.
- Every order needs a magic number and a comment so the journal is readable.

## Trend detection without MACD/RSI
The user's constraint: no oscillator strategies. Use price structure + a
normalized regression slope:
1. Split the last N M1 bars into thirds.
2. Uptrend: recent high > previous high AND recent low > previous low.
3. Confirm with the least-squares slope of closes, in ATR units per bar:
   trade only when `|slope| >= InpSlopeMinATR * ATR`.
4. Downside mirror. Anything else = no trade.
This is trend-following by market structure, not by an oscillator.

## Grid logic that survives
- First entry only in the direction of the trend (`trend > 0` buys only).
- Adds only while the trend is still valid, spaced by `InpGridStepATR * ATR`
  against the worst entry, capped by `InpMaxGridLevels`.
- Basket take profit in ATR (average entry vs current price), or close the
  basket if the trend flips.
- Grids multiply exposure: state the worst case in the summary and keep lots small.

## Trailing stop
- Per-position, not per-basket: each ticket owns its SL.
- Activate when `profitPrice >= InpTrailStartATR * ATR`; then
  `SL = max(entry + lock, bid - dist)` for buys (mirror for sells).
- Modify only when the new SL improves by `max(InpTrailStepATR*ATR, stopLevel)`
  to avoid a modify request every tick.

## Compile and install
1. `compile_mql5({"file": "scripts/YourEA.mq5"})` — the tool finds
   `metaeditor64.exe`, passes `/compile`, reads the UTF-16 log and returns it.
2. Zero errors is the bar. Warnings about unused inputs are acceptable; fix the rest.
3. To run: copy the `.ex5` (or the `.mq5`) into
   `<terminal data>\MQL5\Experts\`, refresh Navigator, attach to an M1 chart,
   enable Algo Trading. Strategy Tester: Ctrl+R, "Every tick based on real ticks",
   at least 3 months, then forward-test on demo before live.

## Trading through the running terminal
For live/demo order management the agent can also use the native Python bridge:
- `mt5_connect` → `mt5_status` (account, demo/real, trade_allowed)
- `mt5_symbols` → `mt5_rates` (real broker symbol names and bars)
- `mt5_positions`, `mt5_history`
- `mt5_order` (market order with SL/TP), `mt5_close` (by ticket or symbol)

Safety defaults: real accounts are blocked unless `mt5_live_trading` is true in
config, and volume is capped by `mt5_max_lot`. Check status and rates before any
order; never fire an order just because the code compiled.

## Honesty about results
A clean compile proves syntax, not profit. A grid EA can show a beautiful
backtest and blow up in a trend reversal. Say exactly what was verified
(compile log / tester period) and what was not.

Bundled template: `scripts/grid_trend_ea.mq5`. Copy it, then adapt inputs —
do not rewrite the order/trailing plumbing from memory.
