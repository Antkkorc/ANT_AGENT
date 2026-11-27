---
name: web-research
description: Find real, current technical facts on the web — API references, platform rules, strategy mechanics — and turn them into code, not a reading list.
when: the task says research, "find out how", "latest", docs, changelog, broker/platform rules
---

# Web research that ends in an answer

## Loop
1. `web_search({"query": "..."})` — 2 to 4 focused queries, not 10 broad ones.
2. Pick 1-2 primary sources: official docs, vendor reference, the actual repo.
3. `web_fetch` the page; for code samples use `web_fetch_code` so formatting survives.
4. Extract concrete facts: function names/signatures, limits, defaults, version.
5. Save the distilled notes with `write_file` to `workspace/notes/<topic>.md`
   including the URLs. Do not paste whole pages into the summary.
6. Use the facts in the code. Cite the URL next to the claim in the notes.

## Query patterns
- Official API: `site:docs.<vendor>.com <function> <version>`
- Error text: quote the exact error in the query.
- Platform rules: `<broker/platform> minimum stop distance points`
- Strategy research: `trend following market structure ATR trailing stop paper`
  Prefer mechanics and measured evidence over blog hype.

## Trust rules
- Docs > GitHub source > Stack Overflow > blog. A blog claiming a better
  strategy is not evidence; the strategy tester is.
- Check the date/version. A 2019 answer may use an API that no longer exists.
- If two sources disagree, open the primary one and quote it.
- Never invent a URL, a flag or a function signature. If the fetch fails, say so
  and use a known-good source or the bundled skill reference.

## Trading-specific research (avoid indicator myths)
- Broker mechanics matter more than indicators: spread, commission, swap,
  stop level, freeze level, tick size, session hours.
- Trend can be defined from price structure (higher highs/lows), Donchian
  channels, or regression slope. Those are testable; oscillator crossovers are
  lagging a fixed formula.
- A backtest with unrealistic spread/commission is fiction. Always state the
  cost model used.

## Output
Notes in `workspace/notes/`, code in `workspace/scripts/`, and a summary that
states what was verified, with links.
