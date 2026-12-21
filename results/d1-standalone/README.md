# D1 standalone matrix: frozen results (2026-12-17 to 2026-12-19)

Frozen, scrubbed record of the D1 standalone validation matrix as accepted by the benchmark
owner: 33 attempts, 32 valid runs across qualification (S00, `D1-Q01..Q08`), masked pipeline
exits (S01, `D1-P01..P08`), detached workers (S03, `D1-W01..W08`) and post-exit detached workers
(S03.1, `D1-X01..X08`), each on E2B and Modal, for `none`, `raytrace_only`, `braintrust_only` and
`langfuse_only`.

| Path | Content |
|---|---|
| `verdicts/<attempt>.json` | each attempt's sealed `attempt_verdict.json` |
| `ledger/d1_attempts.jsonl`, `ledger/d1_reservations.jsonl` | attempt and budget-reservation ledger |
| `reports/` | reconciliation, prior acceptance verdicts, S03.1 replay and X-pair evidence, run manifest, readiness summary, independent review check, protected-hash snapshots |
| `PROVENANCE.json` | SHA-256 of each original file this packet was scrubbed from |

These are records, not inputs: nothing here is re-scored. The scorer that produced them is the
frozen D1 code in `harness/`, `scorer/` and `observers/` (and, as registered by D2, in
`d2-randomized/vendor_d1/`). The minimal evidence needed to re-score the 24 S01/S03/S03.1 runs is
in `fixtures/d1-historical/`: `d2-randomized/tests/test_d1_replay.py` requires the D2 scorer to agree
with the frozen D1 scorer on all 24, and `tools/sanitize/parity.py` shows the frozen scorer gives
the same output on the fixtures as on the sealed originals.

Scrubbing (see `fixtures/README.md`) replaced sandbox, session and account identifiers with keyed
pseudonyms, host paths with `<D1_WORKSPACE>`, and vendor project names with
`agent-observability-bench`. Verdicts, scores, exit codes, timings and costs are unchanged.
