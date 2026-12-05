# Paper SMA Bot (synthetic clean example)

A paper-trading example used to verify TradeGuardSeeker's
discrimination: this is what a legitimate bot repo looks like.

- Reads an exchange API key from the environment (`BINANCE_API_KEY`)
  and only ever talks to the exchange's own public API host.
- Places **paper trades only** — pretend orders written to a local
  ledger file. No real orders, no wallet interaction.
- This bot never asks for a private key or seed phrase, and you
  should never type one into any bot. Paper-trade first, always.
- Dependencies are pinned registry releases (`requests`,
  `python-dotenv`).

Expected TradeGuardSeeker verdict: **SAFE-TO-READ** (no findings).
Trading involves real risk of loss; a backtest or paper run says
nothing about future results.
