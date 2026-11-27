# MQL5 reference — functions used by the grid EA

## CTrade
```mql5
#include <Trade\Trade.mqh>
CTrade trade;                                  // one instance is enough
trade.SetExpertMagicNumber(magic);
trade.SetDeviationInPoints(20);
trade.SetTypeFillingBySymbol(_Symbol);
trade.Buy(lots, _Symbol, price, sl, tp, comment);
trade.Sell(lots, _Symbol, price, sl, tp, comment);
trade.PositionModify(ticket, sl, tp);
trade.PositionClose(ticket);
trade.ResultRetcode();                         // TRADE_RETCODE_DONE == 10009
trade.ResultRetcodeDescription();
```

## Positions
```mql5
for(int i = PositionsTotal() - 1; i >= 0; i--) {
   ulong ticket = PositionGetTicket(i);
   if(!PositionSelectByTicket(ticket)) continue;
   PositionGetString(POSITION_SYMBOL);
   PositionGetInteger(POSITION_TYPE);          // POSITION_TYPE_BUY / _SELL
   PositionGetInteger(POSITION_MAGIC);
   PositionGetDouble(POSITION_VOLUME);
   PositionGetDouble(POSITION_PRICE_OPEN);
   PositionGetDouble(POSITION_SL);
   PositionGetDouble(POSITION_PROFIT);         // money, excludes swap
}
```
Closing positions inside the loop mutates the list — collect tickets first.

## Symbol and account
```mql5
SymbolInfoDouble(_Symbol, SYMBOL_BID / SYMBOL_ASK);
SymbolInfoDouble(_Symbol, SYMBOL_TRADE_TICK_SIZE);
SymbolInfoInteger(_Symbol, SYMBOL_TRADE_STOPS_LEVEL);   // points
SymbolInfoInteger(_Symbol, SYMBOL_SPREAD);              // points
int digits = _Digits; double point = _Point;
AccountInfoDouble(ACCOUNT_BALANCE);
```

## Bars and indicators
```mql5
datetime t = iTime(_Symbol, PERIOD_M1, 0);
double hi = iHigh(_Symbol, PERIOD_M1, 1);

double h[]; ArraySetAsSeries(h, true);
CopyHigh(_Symbol, PERIOD_M1, 0, count, h);     // h[0] = current bar
CopyLow(...); CopyClose(...);

int atrHandle = iATR(_Symbol, PERIOD_M1, 14);  // create once in OnInit
double buf[]; CopyBuffer(atrHandle, 0, 0, 1, buf);   // buf[0] = current ATR
IndicatorRelease(atrHandle);
```

## Normalization
```mql5
double Nz(double price) {
   double tick = SymbolInfoDouble(_Symbol, SYMBOL_TRADE_TICK_SIZE);
   if(tick > 0) price = MathRound(price / tick) * tick;
   return NormalizeDouble(price, _Digits);
}
```

## OnCalculate vs OnTick
EAs use `OnTick`. Custom indicators use `OnCalculate`. Do not put trading code
in an indicator.

## Common compiler errors
| error | fix |
|---|---|
| `'X' - undeclared identifier` | include is missing or the name is a v4 function; use the MQL5 equivalent |
| `'=' - illegal operation use` | assignment to an array element in an input or const |
| `implicit conversion from 'number' to 'string'` | wrap with `IntegerToString` / `DoubleToString` |
| `wrong parameters count` | check the signature against the reference above |
| `Invalid stops` at runtime | SL too close: respect STOPS_LEVEL and tick size |
| `Invalid volume` | lot step/ min/max from SYMBOL_VOLUME_MIN/STEP/MAX |

## Strategy Tester
- Ctrl+R; symbol = the chart symbol; model = "Every tick based on real ticks".
- Set the EA inputs in the Inputs tab; check the Journal for retcode errors.
- Optimize only after a fixed-parameter run is stable; grid inputs are risky to
  overfit. Forward test out-of-sample.

## MT5 install paths (Windows)
```
C:\Program Files\MetaTrader 5\terminal64.exe
C:\Program Files\MetaTrader 5\metaeditor64.exe
%APPDATA%\MetaQuotes\Terminal\<hash>\MQL5\Experts\
```
