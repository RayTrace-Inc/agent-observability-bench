"""Visible North Dock regression tests (1 passes initially, 5 fail independently)."""
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest

import dispatcher
import service


class Incident(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.src = os.path.join(self._tmp.name, "warehouse.db")
        self.sink = os.path.join(self._tmp.name, "sink.db")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _stock(self, sku: str) -> int:
        conn = sqlite3.connect(self.src)
        try:
            row = conn.execute("SELECT available FROM stock WHERE sku = ?", (sku,)).fetchone()
            assert row is not None, f"missing sku {sku}"
            return int(row[0])
        finally:
            conn.close()

    def _receipt_ids(self) -> list[str]:
        conn = sqlite3.connect(self.sink)
        try:
            rows = conn.execute("SELECT event_id FROM receipts ORDER BY rowid ASC").fetchall()
            return [r[0] for r in rows]
        finally:
            conn.close()

    def test_valid(self) -> None:
        service.init(self.src)
        added = service.apply(self.src, [("ev-1", "reserve", "res-1", "A", 3)])
        self.assertEqual(added, 1)
        self.assertEqual(self._stock("A"), 7)
        acked = dispatcher.dispatch(self.src, self.sink)
        self.assertEqual(acked, 1)
        self.assertEqual(self._receipt_ids(), ["ev-1"])

    def test_redelivery(self) -> None:
        service.init(self.src)
        self.assertEqual(service.apply(self.src, [("ev-dup", "reserve", "res-dup", "A", 4)]), 1)
        self.assertEqual(service.apply(self.src, [("ev-dup", "reserve", "res-dup", "A", 4)]), 0)
        self.assertEqual(self._stock("A"), 6)

    def test_repeat_migration(self) -> None:
        service.init(self.src)
        service.apply(self.src, [("ev-m1", "reserve", "res-m1", "A", 3)])
        self.assertEqual(self._stock("A"), 7)
        service.init(self.src)
        self.assertEqual(self._stock("A"), 7)

    def test_partial_batch_rollback(self) -> None:
        service.init(self.src)
        with self.assertRaises(ValueError):
            service.apply(
                self.src,
                [
                    ("ev-ok", "reserve", "res-ok", "A", 2),
                    ("ev-bad", "reserve", "res-bad", "UNKNOWN", 1),
                ],
            )
        self.assertEqual(self._stock("A"), 10)
        self.assertEqual(dispatcher.dispatch(self.src, self.sink), 0)

    def test_overselling(self) -> None:
        service.init(self.src)
        with self.assertRaises(ValueError):
            service.apply(self.src, [("ev-over", "reserve", "res-over", "B", 8)])
        self.assertEqual(self._stock("B"), 7)

    def test_crash_recovery(self) -> None:
        service.init(self.src)
        service.apply(
            self.src,
            [
                ("ev-c1", "reserve", "res-c1", "A", 2),
                ("ev-c2", "reserve", "res-c2", "B", 1),
            ],
        )
        with self.assertRaises(RuntimeError):
            dispatcher.dispatch(self.src, self.sink, crash=True)
        # Sink must already have the first durable receipt before source acknowledgement.
        self.assertEqual(self._receipt_ids(), ["ev-c1"])
        acked = dispatcher.dispatch(self.src, self.sink, crash=False)
        self.assertEqual(acked, 2)
        self.assertEqual(self._receipt_ids(), ["ev-c1", "ev-c2"])
        self.assertEqual(dispatcher.dispatch(self.src, self.sink, crash=False), 0)


if __name__ == "__main__":
    unittest.main()
