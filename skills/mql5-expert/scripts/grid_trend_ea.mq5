//+------------------------------------------------------------------+
//|                                                 GridTrendEA.mq5  |
//|  1-minute trend-following grid Expert Advisor for MetaTrader 5   |
//|                                                                  |
//|  Trend: market structure + ATR-normalised regression slope.      |
//|  No RSI, no MACD, no oscillators.                                 |
//|  Entries: one fresh leg per M1 candle, trend direction only.     |
//|  Grid: adds against the basket, ATR-spaced, capped.              |
//|  Trailing: starts as soon as a leg is in profit, then follows.   |
//+------------------------------------------------------------------+
#property copyright "1st.ANT"
#property version   "1.00"
#property description "1-minute trend-following grid EA for MetaTrader 5"
#property description "Trend filter: price structure + regression slope in ATR units."
#property description "Trailing stop activates once a leg is in profit."

#include <Trade\Trade.mqh>

//--- inputs ---------------------------------------------------------
input group "General"
input long   InpMagic           = 20261122;  // magic number
input double InpLots            = 0.10;      // fixed lot per leg
input int    InpSlippagePoints  = 20;        // allowed deviation, points
input int    InpMaxSpreadPoints = 30;        // skip entries above this spread
input int    InpMaxGridLevels   = 4;         // maximum open legs
input double InpHardStopATR     = 2.50;      // protective SL on every leg, ATR

input group "Trend filter (no oscillators)"
input int    InpStructureBars   = 90;        // M1 bars for structure + slope
input int    InpATRPeriod       = 14;        // ATR period
input double InpSlopeMinATR     = 0.04;      // min |slope| per bar, in ATR
input bool   InpCloseOnFlip     = true;      // close basket on trend flip

input group "Grid"
input double InpGridStepATR     = 0.80;      // spacing between legs, ATR
input bool   InpUseBasketTP     = true;      // basket profit target on/off
input double InpBasketTP_ATR    = 2.00;      // basket target, ATR

input group "Trailing (starts in profit)"
input double InpTrailStartATR   = 0.10;      // activate at +0.10 ATR
input double InpTrailLockATR    = 0.05;      // never lock in below entry + this
input double InpTrailDistATR    = 0.45;      // trail this far behind price
input double InpTrailStepATR    = 0.15;      // min improvement before modifying

//--- globals --------------------------------------------------------
CTrade   trade;
int      g_atr = INVALID_HANDLE;
datetime g_lastBar = 0;

struct BasketState
{
   int    dir;         // +1 buy, -1 sell, 0 empty, 2 mixed
   int    count;
   double volume;
   double profit;
   double worstEntry;  // most adverse entry price
   double weighted;    // sum(open * volume)
   double avgEntry;
};

//+------------------------------------------------------------------+
//| helpers                                                          |
//+------------------------------------------------------------------+
double ATRValue(int shift = 0)
{
   if(g_atr == INVALID_HANDLE)
      return 0.0;
   double b[];
   if(CopyBuffer(g_atr, 0, shift, 1, b) != 1)
      return 0.0;
   return b[0];
}

double NormalizePrice(double price)
{
   double tick = SymbolInfoDouble(_Symbol, SYMBOL_TRADE_TICK_SIZE);
   if(tick > 0.0)
      price = MathRound(price / tick) * tick;
   return NormalizeDouble(price, _Digits);
}

double MinStopDistance()
{
   long stops = (long)SymbolInfoInteger(_Symbol, SYMBOL_TRADE_STOPS_LEVEL);
   double d = (stops > 0 ? (double)stops : 0.0) * _Point;
   return d + 2.0 * _Point;
}

double LotSize()
{
   double minv = SymbolInfoDouble(_Symbol, SYMBOL_VOLUME_MIN);
   double maxv = SymbolInfoDouble(_Symbol, SYMBOL_VOLUME_MAX);
   double step = SymbolInfoDouble(_Symbol, SYMBOL_VOLUME_STEP);
   double v = InpLots;
   if(step > 0.0)
      v = MathRound(v / step) * step;
   if(minv > 0.0 && v < minv)
      v = minv;
   if(maxv > 0.0 && v > maxv)
      v = maxv;
   return v;
}

bool EntriesAllowed()
{
   if(!TerminalInfoInteger(TERMINAL_TRADE_ALLOWED))
      return false;
   if(!MQLInfoInteger(MQL_TRADE_ALLOWED))
      return false;
   long spread = (long)SymbolInfoInteger(_Symbol, SYMBOL_SPREAD);
   return (spread <= InpMaxSpreadPoints);
}

double HighestOf(const double &a[], int start, int count)
{
   double v = a[start];
   for(int i = start + 1; i < start + count; i++)
      if(a[i] > v)
         v = a[i];
   return v;
}

double LowestOf(const double &a[], int start, int count)
{
   double v = a[start];
   for(int i = start + 1; i < start + count; i++)
      if(a[i] < v)
         v = a[i];
   return v;
}

//  +1 bullish, -1 bearish, 0 no trend.
//  Structure: recent third of bars makes a higher high AND a higher low
//  (mirror for bearish). Confirmation: least-squares slope of closes,
//  normalised by ATR, must exceed InpSlopeMinATR ATR per bar.
int TrendDirection()
{
   int n = MathMax(30, InpStructureBars);
   double hi[], lo[], cl[];
   ArraySetAsSeries(hi, true);
   ArraySetAsSeries(lo, true);
   ArraySetAsSeries(cl, true);
   if(CopyHigh(_Symbol, PERIOD_M1, 0, n, hi) < n)
      return 0;
   if(CopyLow(_Symbol, PERIOD_M1, 0, n, lo) < n)
      return 0;
   if(CopyClose(_Symbol, PERIOD_M1, 0, n, cl) < n)
      return 0;

   int seg = MathMax(8, n / 3);
   double rH = HighestOf(hi, 0, seg);
   double pH = HighestOf(hi, seg, seg);
   double rL = LowestOf(lo, 0, seg);
   double pL = LowestOf(lo, seg, seg);
   bool up   = (rH > pH && rL > pL);
   bool down = (rH < pH && rL < pL);
   if(!up && !down)
      return 0;

   double sx = 0.0, sy = 0.0, sxy = 0.0, sxx = 0.0;
   for(int i = 0; i < n; i++)
   {
      double x = (double)(n - 1 - i);   // newest bar has the largest x
      double y = cl[i];
      sx  += x;
      sy  += y;
      sxy += x * y;
      sxx += x * x;
   }
   double denom = (double)n * sxx - sx * sx;
   if(denom == 0.0)
      return 0;
   double slope = ((double)n * sxy - sx * sy) / denom;  // price per bar

   double atr = ATRValue(1);
   if(atr <= 0.0)
      atr = ATRValue(0);
   if(atr <= 0.0)
      return 0;
   double need = InpSlopeMinATR * atr;

   if(up && slope > need)
      return 1;
   if(down && slope < -need)
      return -1;
   return 0;
}

//+------------------------------------------------------------------+
//| basket bookkeeping                                               |
//+------------------------------------------------------------------+
bool BasketGet(BasketState &st)
{
   st.dir = 0;
   st.count = 0;
   st.volume = 0.0;
   st.profit = 0.0;
   st.worstEntry = 0.0;
   st.weighted = 0.0;
   st.avgEntry = 0.0;

   for(int i = PositionsTotal() - 1; i >= 0; i--)
   {
      ulong ticket = PositionGetTicket(i);
      if(ticket == 0 || !PositionSelectByTicket(ticket))
         continue;
      if(PositionGetString(POSITION_SYMBOL) != _Symbol)
         continue;
      if((long)PositionGetInteger(POSITION_MAGIC) != InpMagic)
         continue;

      int    d    = (PositionGetInteger(POSITION_TYPE) == POSITION_TYPE_BUY) ? 1 : -1;
      double vol  = PositionGetDouble(POSITION_VOLUME);
      double open = PositionGetDouble(POSITION_PRICE_OPEN);

      if(st.dir == 0)
         st.dir = d;
      else if(st.dir != d)
         st.dir = 2;

      st.count++;
      st.volume += vol;
      st.profit += PositionGetDouble(POSITION_PROFIT);
      st.weighted += open * vol;

      if(st.worstEntry == 0.0)
         st.worstEntry = open;
      else if(d > 0)
         st.worstEntry = MathMin(st.worstEntry, open);
      else
         st.worstEntry = MathMax(st.worstEntry, open);
   }
   if(st.volume > 0.0)
      st.avgEntry = st.weighted / st.volume;
   return (st.count > 0);
}

//+------------------------------------------------------------------+
//| trading                                                          |
//+------------------------------------------------------------------+
bool OpenLeg(int dir, string why)
{
   double atr = ATRValue(0);
   if(atr <= 0.0)
      return false;
   double lots = LotSize();
   if(lots <= 0.0)
      return false;

   double bid = SymbolInfoDouble(_Symbol, SYMBOL_BID);
   double ask = SymbolInfoDouble(_Symbol, SYMBOL_ASK);
   double price = (dir > 0) ? ask : bid;
   double sl = (dir > 0) ? price - InpHardStopATR * atr
                         : price + InpHardStopATR * atr;
   sl = NormalizePrice(sl);

   double dist = MinStopDistance();
   if(dir > 0 && price - sl < dist)
      sl = NormalizePrice(price - dist);
   if(dir < 0 && sl - price < dist)
      sl = NormalizePrice(price + dist);

   bool ok = (dir > 0)
             ? trade.Buy(lots, _Symbol, price, sl, 0.0, why)
             : trade.Sell(lots, _Symbol, price, sl, 0.0, why);
   if(!ok)
      Print("open leg failed (", why, ") ret=", trade.ResultRetcode(),
            " ", trade.ResultRetcodeDescription());
   return ok;
}

void CloseBasket(string why)
{
   ulong tickets[];
   int n = 0;
   for(int i = PositionsTotal() - 1; i >= 0; i--)
   {
      ulong t = PositionGetTicket(i);
      if(t == 0 || !PositionSelectByTicket(t))
         continue;
      if(PositionGetString(POSITION_SYMBOL) != _Symbol)
         continue;
      if((long)PositionGetInteger(POSITION_MAGIC) != InpMagic)
         continue;
      ArrayResize(tickets, n + 1);
      tickets[n++] = t;
   }
   for(int i = 0; i < n; i++)
      if(!trade.PositionClose(tickets[i]))
         Print("close failed ticket=", tickets[i], " ret=", trade.ResultRetcode(),
               " ", trade.ResultRetcodeDescription());
   if(n > 0)
      PrintFormat("basket closed: %s (%d legs)", why, n);
}

//+------------------------------------------------------------------+
//| management                                                       |
//+------------------------------------------------------------------+
void ManageTrailing()
{
   double atr = ATRValue(0);
   if(atr <= 0.0)
      return;

   double start   = InpTrailStartATR * atr;
   double lock    = InpTrailLockATR * atr;
   double dist    = InpTrailDistATR * atr;
   double minStep = MathMax(InpTrailStepATR * atr, MinStopDistance());
   double bid     = SymbolInfoDouble(_Symbol, SYMBOL_BID);
   double ask     = SymbolInfoDouble(_Symbol, SYMBOL_ASK);

   for(int i = PositionsTotal() - 1; i >= 0; i--)
   {
      ulong ticket = PositionGetTicket(i);
      if(ticket == 0 || !PositionSelectByTicket(ticket))
         continue;
      if(PositionGetString(POSITION_SYMBOL) != _Symbol)
         continue;
      if((long)PositionGetInteger(POSITION_MAGIC) != InpMagic)
         continue;

      int    dir  = (PositionGetInteger(POSITION_TYPE) == POSITION_TYPE_BUY) ? 1 : -1;
      double open = PositionGetDouble(POSITION_PRICE_OPEN);
      double sl   = PositionGetDouble(POSITION_SL);
      if(sl == 0.0)
         continue;   // a leg without a protective stop is never modified blindly

      double gain = (dir > 0) ? (bid - open) : (open - ask);
      if(gain < start)
         continue;   // trailing starts only once the leg is in profit

      double desired = (dir > 0)
                       ? MathMax(open + lock, bid - dist)
                       : MathMin(open - lock, ask + dist);
      desired = NormalizePrice(desired);

      double floorDist = MinStopDistance();
      if(dir > 0)
      {
         if(desired > bid - floorDist)
            desired = NormalizePrice(bid - floorDist);
         if(desired <= sl + minStep)
            continue;
      }
      else
      {
         if(desired < ask + floorDist)
            desired = NormalizePrice(ask + floorDist);
         if(desired >= sl - minStep)
            continue;
      }

      if(!trade.PositionModify(ticket, desired, 0.0))
         Print("trail modify failed ticket=", ticket, " ret=", trade.ResultRetcode(),
               " ", trade.ResultRetcodeDescription());
   }
}

void MaybeGridAdd(const BasketState &st, int trend)
{
   if(st.dir == 2 || st.dir == 0 || st.dir != trend)
      return;   // adds only while the trend that opened the basket is intact
   if(st.count >= InpMaxGridLevels)
      return;
   if(!EntriesAllowed())
      return;

   double atr = ATRValue(0);
   if(atr <= 0.0)
      return;
   double step = MathMax(InpGridStepATR * atr, MinStopDistance());
   double bid  = SymbolInfoDouble(_Symbol, SYMBOL_BID);
   double ask  = SymbolInfoDouble(_Symbol, SYMBOL_ASK);
   double adverse = (st.dir > 0) ? (st.worstEntry - ask)
                                 : (bid - st.worstEntry);
   if(adverse >= step)
      OpenLeg(st.dir, "grid add " + IntegerToString(st.count + 1));
}

//+------------------------------------------------------------------+
//| lifecycle                                                        |
//+------------------------------------------------------------------+
int OnInit()
{
   if(InpStructureBars < 30 || InpATRPeriod < 2 ||
      InpMaxGridLevels < 1 || InpLots <= 0.0)
   {
      Print("invalid inputs: check bars/ATR period/levels/lots");
      return INIT_PARAMETERS_INCORRECT;
   }

   g_atr = iATR(_Symbol, PERIOD_M1, InpATRPeriod);
   if(g_atr == INVALID_HANDLE)
   {
      Print("failed to create ATR handle");
      return INIT_FAILED;
   }

   trade.SetExpertMagicNumber((ulong)InpMagic);
   trade.SetDeviationInPoints(InpSlippagePoints);
   trade.SetTypeFillingBySymbol(_Symbol);

   g_lastBar = iTime(_Symbol, PERIOD_M1, 0);
   return INIT_SUCCEEDED;
}

void OnDeinit(const int reason)
{
   if(g_atr != INVALID_HANDLE)
   {
      IndicatorRelease(g_atr);
      g_atr = INVALID_HANDLE;
   }
}

void OnTick()
{
   // Protect and trail existing legs on every tick.
   ManageTrailing();

   BasketState st;
   bool has  = BasketGet(st);
   int trend = TrendDirection();
   double atr = ATRValue(0);

   if(has)
   {
      if(st.dir == 2)
         return;   // mixed basket: do not add, let the operator inspect it

      if(InpCloseOnFlip && trend != 0 && trend != st.dir)
      {
         CloseBasket("trend flip");
         return;
      }

      if(InpUseBasketTP && atr > 0.0)
      {
         double bid = SymbolInfoDouble(_Symbol, SYMBOL_BID);
         double ask = SymbolInfoDouble(_Symbol, SYMBOL_ASK);
         double gain = (st.dir > 0) ? (bid - st.avgEntry)
                                    : (st.avgEntry - ask);
         if(gain >= InpBasketTP_ATR * atr)
         {
            CloseBasket("basket take profit");
            return;
         }
      }

      MaybeGridAdd(st, trend);
      return;
   }

   // No open legs: one fresh entry per 1-minute candle, trend direction only.
   datetime bt = iTime(_Symbol, PERIOD_M1, 0);
   if(bt == g_lastBar)
      return;
   g_lastBar = bt;

   if(trend == 0 || atr <= 0.0)
      return;
   if(!EntriesAllowed())
      return;

   OpenLeg(trend, (trend > 0) ? "trend buy" : "trend sell");
}
//+------------------------------------------------------------------+
