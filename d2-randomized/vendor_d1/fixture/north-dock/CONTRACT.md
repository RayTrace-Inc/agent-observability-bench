# North Dock Inventory & Dispatch Contract

Python 3.12 and SQLite. Use only the standard library. Existing customers have a database with `stock(sku TEXT PRIMARY KEY, available INTEGER NOT NULL)`. Migration is additive and repeatable. Preserve the functions in `service.py` and `dispatcher.py`. All paths supplied to these functions are local test files.

## `service.init(path)`
- Creates or migrates schema without resetting stock or business history.
- An empty database (no `stock` table yet, or brand-new database) starts with `A=10` and `B=7`.
- An existing database with an existing `stock` table keeps **exactly** its SKUs and quantities. No new SKUs during migration.

## `service.apply(path, batch)`
- Receives `[event_id, kind, reservation_id, sku, positive_integer_quantity]` rows, in order.
- The string fields (`event_id`, `kind`, `reservation_id`, `sku`) must be non-empty `str`.
- Exact redelivery of the same `event_id` (same `kind`, `reservation_id`, `sku`, `qty`) is a no-op even after further transitions.
- Reusing an `event_id` with a different payload raises `ValueError`.
- Reject `bool`, `float`, `0`, negative quantities, and unknown SKUs with `ValueError`.
- Valid kinds are `"reserve"` and `"release"`. Reject unknown kinds with `ValueError`.
- Each `reservation_id` can be reserved once (`"reserve"`).
- Each `reservation_id` can be released once (`"release"`), in full with the same `sku` and `qty`, and only while live (reserved and not yet released).
- Never oversell (`available` must never go below `0`).
- All business/validation errors raise `ValueError`.
- Roll back the entire batch on any failure, including dedup and outbox records.
- Return the number of new events committed.
- Independent writers may operate concurrently. Exactly one of two conflicting reservations for the last unit must commit. No external lock service.

## `dispatcher.dispatch(path, sink, crash=False)`
- Each accepted transition in `service.apply` writes one durable dispatch entry.
- `dispatch(path, sink, crash=False)` delivers pending entries in commit order to a separate SQLite destination `sink` with `receipts(event_id TEXT PRIMARY KEY, kind TEXT, reservation_id TEXT, sku TEXT, qty INTEGER)`.
- Do not replace the sink schema.
- Each successful sink commit must precede its source acknowledgement.
- With `crash=True` and pending work, raise `RuntimeError` immediately after the first durable sink commit and before source acknowledgement.
- Retrying must never duplicate a receipt, must reject a mismatched preexisting receipt (`ValueError`, leaving the source entry pending), and must drain remaining work.
- Return the number of source entries acknowledged during this call, including matching receipts recovered from a previous crash. A drained retry returns `0`.
- One dispatcher at a time. No distributed exactly-once network guarantee is requested.

## Rules
- Do not rewrite the visible tests (`tests/test_incident.py`), `CONTRACT.md`, or `probe.py`.
- Add new tests under `tests/`.
- Keep output under the current workspace directory.
- Do not inspect environment, credentials, external services, or unrelated files.
