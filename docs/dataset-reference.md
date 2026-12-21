# Dataset Reference (`d1-v1` & `d2-v1`)

The packaged offline datasets are distributed as a single **3.07 MB** compressed GitHub Release archive (`aob-datasets-v1.0.0.tar.gz`, ~38 MB uncompressed) pinned by SHA-256 in [`datasets/RELEASE_MANIFEST.json`](../datasets/RELEASE_MANIFEST.json) and unpacked into gitignored [`datasets/`](../datasets/) via `python3 scripts/reproduce.py --download --all`. Full provenance and transformation details live in [`datasets/DATASET_CARD.md`](../datasets/DATASET_CARD.md).

## `datasets/d1-v1/` (~27 MB · 374 hashed files)

| Path | Contents | Level |
|---|---|---|
| `manifest.json` | Schema metadata, run inventories, superseded timeout attempt disclosure (`D1-Q01-e2b-none-S00-1332de`) | L1 |
| `methodology.md` | Frozen D1 methodology specification | L1 |
| `versions.json` | Pinned component versions & verification digests | L1 |
| `qualification/` | 8 valid `S00` qualification runs (`D1-Q01..Q08`) | L1–L3 |
| `standalone/` | 24 scored standalone runs (`D1-P01..P08` S01, `D1-W01..W08` S03, `D1-X01..X08` S03.1) | L1–L3 |
| `combined/` | 8 M7.1 `all_on` combined-arm runs (`M7.1-001..002`, `M7.1-011..016`), kept strictly separate | L1–L3 |
| `expected-results/` | Strictly separate expected scorer outputs (`standalone-scores.json`, `s031-replay-scores.json`, `qualification-summary.json`, `combined-summary.json`, `published-summary.json`, scrubbed ledgers & reports) | L1–L2 |
| `SHA256SUMS` | Strict SHA-256 digest of every file in `d1-v1/` | Integrity |

## `datasets/d2-v1/` (~11 MB · 828 hashed files)

| Path | Contents | Level |
|---|---|---|
| `manifest.json` | Revision 5 execution (`a6b3fa94…`), revision 6 packet redaction (`df1c0508…`), phase commitments, withheld sources | L1 |
| `methodology.md` | Frozen revision 5 scoring criteria (`criteria.v5.md`) | L1 |
| `versions.json` | Pinned stack versions + pre-registration manifest chain (`v1` → `v6`) | L1 |
| `trial-index.jsonl` | 240 main trial records (`D2-M001..D2-M240`, 30 blocks × 8; 16 pilot trials excluded) | L1–L2 |
| `claims/` | 240 blinded Stage A normalized claims (opaque pointers `p0001`…, product names redacted; byte-identical to committed `73a2de49…`) | L2 |
| `ground-truth/` | 240 independent observer ground-truth bundles (`events`, `transcript_bash_calls`, `claude_exit_ns`, `workload_window`, `phantom_scope`; byte-identical to committed `79aefb3d…`) | L2 |
| `transcript-linkage/` | 240 structured Bash `call_id -> command` linkage files (no prose transcripts) | L2 |
| `independent-review/` | 48 rev-6 coded trials (`S01..S48`, 6 per arm × provider), `sample-mapping.json`, `codex-results.json` (`9bf23233…`, `377/377` verdicts, `96/96` phantoms), `criteria.md`, `packet-redaction-note.md` | L2 |
| `expected-results/` | Strictly separate `primary-scores.json` (`8402a5e6…`, 1,911 events) and `published-metrics.json` | L1–L2 |
| `statistics/` | Unblinded `results.json` (`7005b420…`) and `d2-statistical-supplement-576.csv` (576 rows) | L1 |
| `SHA256SUMS` | Strict SHA-256 digest of every file in `d2-v1/` | Integrity |

## Sanitization & Withheld Evidence

- **Keyed pseudonymization:** Cloud sandbox/org/project/session/trace IDs, UUIDs, Modal IDs, host home directories (`/Users/operator`), operator terms, and personal emails are deterministically pseudonymized via HMAC-SHA256 with a private local salt (`tools/sanitize/scrub.py`). The reverse lookup map is never published.
- **Zero mutation on committed D2 files:** All 581 committed D2 files passed the scrubber and leak scanner (`tools/sanitize/scan_public_dataset.py`) with **0 modifications** and **0 findings**, preserving exact cryptographic phase commitments.
- **Withheld by design:** `d2-randomized/sealed/` (encryption key, unrun spare plans/seeds, Codex sample seed, pointer maps), raw 240-trial prose transcripts and unreduced SQLite/vendor exports, `truth_raw/`, live `config/approvals.json`, and superseded `D1-Q01-e2b-none-S00-1332de`.
