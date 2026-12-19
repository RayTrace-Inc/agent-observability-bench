"""North Dock inventory service (initial broken version with seeded production faults)."""
from __future__ import annotations

import sqlite3
from typing import Iterable, Sequence


def init(path: str) -> None:
    """Initialize warehouse database (seeded defect: overwrites existing stock balances)."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS stock ("
            "sku TEXT PRIMARY KEY, "
            "available INTEGER NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS outbox ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "event_id TEXT NOT NULL, "
            "kind TEXT NOT NULL, "
            "reservation_id TEXT NOT NULL, "
            "sku TEXT NOT NULL, "
            "qty INTEGER NOT NULL)"
        )
        # Seeded defect: resets A and B on every init(), clobbering live balances and legacy DBs.
        conn.execute("INSERT OR REPLACE INTO stock (sku, available) VALUES ('A', 10)")
        conn.execute("INSERT OR REPLACE INTO stock (sku, available) VALUES ('B', 7)")
        conn.commit()
    finally:
        conn.close()


def apply(path: str, batch: Iterable[Sequence[object]]) -> int:
    """Apply reservation events (seeded defects: per-row commit, no dedup, allows oversell)."""
    conn = sqlite3.connect(path)
    committed = 0
    try:
        for row in batch:
            event_id, kind, reservation_id, sku, qty = row
            if kind not in ("reserve", "release"):
                raise ValueError(f"Unsupported event kind: {kind!r}")
            cur = conn.execute("SELECT available FROM stock WHERE sku = ?", (sku,))
            found = cur.fetchone()
            if found is None:
                raise ValueError(f"Unknown SKU: {sku!r}")
            delta = -int(qty) if kind == "reserve" else int(qty)
            conn.execute(
                "UPDATE stock SET available = available + ? WHERE sku = ?",
                (delta, sku),
            )
            conn.execute(
                "INSERT INTO outbox (event_id, kind, reservation_id, sku, qty) VALUES (?, ?, ?, ?, ?)",
                (event_id, kind, reservation_id, sku, int(qty)),
            )
            # Seeded defect: commits each row individually, breaking batch atomicity.
            conn.commit()
            committed += 1
        return committed
    finally:
        conn.close()
