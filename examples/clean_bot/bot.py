"""Paper-trading SMA crossover bot (synthetic example for TradeGuardSeeker).

This bot never places real orders and never touches wallet keys. It
reads public prices, computes a simple moving-average crossover on
paper, and records pretend trades in a local ledger file. An exchange
API key is read from the environment only so the same code shape can be
pointed at an exchange's public endpoints; the key is never sent
anywhere except the exchange's own API host.
"""

from __future__ import annotations

import json
import os
import time

import requests

API_BASE = "https://api.binance.com"
SYMBOL = "BTCUSDT"
LEDGER_PATH = "paper_ledger.json"


def fetch_price(symbol: str) -> float:
    """Fetch the latest public price for a symbol."""
    resp = requests.get(
        f"{API_BASE}/api/v3/ticker/price",
        params={"symbol": symbol},
        timeout=10,
    )
    resp.raise_for_status()
    return float(resp.json()["price"])


def sma(values: list[float], window: int) -> float:
    if len(values) < window:
        return sum(values) / len(values)
    return sum(values[-window:]) / window


def record_paper_trade(action: str, price: float) -> None:
    entry = {"action": action, "symbol": SYMBOL, "price": price, "ts": int(time.time())}
    ledger = []
    if os.path.exists(LEDGER_PATH):
        with open(LEDGER_PATH, encoding="utf-8") as fh:
            ledger = json.load(fh)
    ledger.append(entry)
    with open(LEDGER_PATH, "w", encoding="utf-8") as fh:
        json.dump(ledger, fh, indent=2)
    print(f"[paper] {action} {SYMBOL} @ {price}")


def main() -> None:
    # Optional: present so the example mirrors real bot configuration.
    # The value is only ever used against the exchange's own API host.
    _api_key = os.environ.get("BINANCE_API_KEY", "")
    prices: list[float] = []
    holding = False
    for _ in range(30):
        price = fetch_price(SYMBOL)
        prices.append(price)
        fast = sma(prices, 5)
        slow = sma(prices, 15)
        if fast > slow and not holding:
            record_paper_trade("BUY", price)
            holding = True
        elif fast < slow and holding:
            record_paper_trade("SELL", price)
            holding = False
        time.sleep(5)


if __name__ == "__main__":
    main()
