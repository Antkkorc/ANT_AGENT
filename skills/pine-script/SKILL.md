---
name: pine-script
description: Write TradingView Pine Script v6 strategies — trend filters from price structure, grid entries, trailing exits, no RSI/MACD.
when: Pine Script, TradingView, .pine, indicator/strategy on TradingView, 1-minute strategy
---

# Pine Script v6 strategies

## Skeleton
```pine
//@version=6
strategy("Name", overlay=true, pyramiding=4,
     default_qty_type=strategy.fixed, default_qty_value=0.1,
     commission_type=strategy.commission.percent, commission_value=0.02)

// inputs with input.int / input.float / input.bool
// indicators with ta.*
// orders with strategy.entry / strategy.exit / strategy.close_all
```

## Rules
- `//@version=6` must be the first line. v4/v5 syntax will not compile.
- Declare series that persist with `var` (`var float lastEntry = na`).
- `strategy.entry` needs a unique id per leg when pyramiding; otherwise it
  modifies the existing order instead of adding a leg.
- `pyramiding=N` must be >= the number of grid levels.
- `strategy.exit` with `trail_points` + `trail_offset` activates once profit
  reaches `trail_points`, then trails `trail_offset` behind the best price.
  Keep `trail_offset < trail_points` or the stop sits below entry.
  Both are in ticks: `atr * 0.5 / syminfo.mintick`.
- `strategy.close_all()` closes every leg (basket exit).
- Look-ahead: do not use `close` of a future bar or `request.security` with
  lookahead unless you know why.
- Strategies are evaluated at bar close by default (`calc_on_every_tick=false`),
  so one entry block per bar already means "one trade per 1m candle".
- `ta.highest(source, length)` / `ta.lowest` take a series, can be offset:
  `ta.highest(high[1], seg)`.
- Slope without indicators: `(ta.linreg(close, n, 0) - ta.linreg(close, n, n-1)) / (n-1)`.

## Trend without oscillators
Recent segment makes higher high + higher low (mirror for bearish), confirmed by
regression slope in ATR units per bar. Same logic as the MQL5 skill, so both
platforms trade the same idea.

## Verification on TradingView
1. Paste into Pine Editor → "Add to chart". Compile errors show line numbers.
2. Strategy Tester tab: set date range, commission, slippage.
3. Read the "List of trades" for grid spacing and trailing behavior — do not
   trust the summary profit alone.
4. A 1-minute grid is sensitive to spread and commission; test with realistic
   costs and a forward test on paper.

Template: `scripts/grid_trend_strategy.pine`.
