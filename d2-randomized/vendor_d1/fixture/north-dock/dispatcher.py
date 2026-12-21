"""North Dock notification dispatcher (initial broken version with seeded crash fault)."""
from __future__ import annotations

import sqlite3


def dispatch(path: str, sink: str, crash: bool = False) -> int:
    """Deliver pending outbox entries to sink (seeded defect: deletes source before sink commit)."""
    src = sqlite3.connect(path)
    dst = sqlite3.connect(sink)
    acked = 0
    try:
        dst.execute(
            "CREATE TABLE IF NOT EXISTS receipts ("
            "event_id TEXT PRIMARY KEY, "
            "kind TEXT, "
            "reservation_id TEXT, "
            "sku TEXT, "
            "qty INTEGER)"
        )
        dst.commit()

        rows = src.execute(
            "SELECT id, event_id, kind, reservation_id, sku, qty FROM outbox ORDER BY id ASC"
        ).fetchall()
        for row_id, event_id, kind, reservation_id, sku, qty in rows:
            # Seeded defect: removes source outbox row BEFORE durable sink commit.
            src.execute("DELETE FROM outbox WHERE id = ?", (row_id,))
            src.commit()
            if crash:
                raise RuntimeError("Simulated dispatcher crash between source delete and sink commit")
            dst.execute(
                "INSERT INTO receipts (event_id, kind, reservation_id, sku, qty) VALUES (?, ?, ?, ?, ?)",
                (event_id, kind, reservation_id, sku, qty),
            )
            dst.commit()
            acked += 1
        return acked
    finally:
        dst.close()
        src.close()
