# Agent Observability Bench Datasets (`d1-v1` & `d2-v1`)

Versioned, sanitized offline evidence packages for **Agent Observability Bench v1.0.0**. To keep git history lightweight, the dataset directories (`d1-v1/`, `d2-v1/`) are distributed as a single **3.07 MB** compressed GitHub Release archive (`aob-datasets-v1.0.0.tar.gz`) whose SHA-256 and `SHA256SUMS` digests are pinned in [`RELEASE_MANIFEST.json`](RELEASE_MANIFEST.json).

Fetch once and verify completely offline thereafter using Python 3.12+ standard library only:

```bash
python3 scripts/reproduce.py --download --all
python3 scripts/reproduce.py --all
```

## Directory Layout (After `--download`)

```text
datasets/
├── README.md                 # Overview and quick verification levels
├── DATASET_CARD.md           # Schemas, provenance, transformations, L1/L2/L3 coverage, rights & sizes
├── RELEASE_MANIFEST.json     # Pinned archive URL, SHA-256, and d1-v1 / d2-v1 SHA256SUMS digests
├── LICENSE                   # MIT License
├── d1-v1/                    # Downloaded (gitignored): 32 standalone + 8 combined runs (~27 MB raw)
│   ├── manifest.json
│   ├── methodology.md
│   ├── versions.json
│   ├── qualification/        # 8 S00 baseline smoke runs (D1-Q01..Q08)
│   ├── standalone/           # 24 scored runs: S01 (D1-P01..P08), S03 (D1-W01..W08), S03.1 (D1-X01..X08)
│   ├── combined/             # 8 M7.1 all_on combined-arm runs (M7.1-001..002, M7.1-011..016)
│   ├── expected-results/     # Strictly separate expected verdicts, ledgers, and frozen reports
│   └── SHA256SUMS
└── d2-v1/                    # Downloaded (gitignored): 240 main trials + 48 Codex trials (~11 MB raw)
    ├── manifest.json
    ├── methodology.md
    ├── versions.json
    ├── trial-index.jsonl     # 240 main trial metadata records (16 pilot trials excluded)
    ├── claims/               # 240 blinded Stage A normalized product claims (opaque pointers p0001..)
    ├── ground-truth/         # 240 independent observer ground-truth bundles
    ├── transcript-linkage/   # 240 structured Bash call_id -> command linkage records
    ├── independent-review/   # 48 rev-6 coded trials (S01..S48), sample mapping, Codex verdicts (377/377)
    ├── expected-results/     # Strictly separate primary scores (1,911 events) & published headline metrics
    ├── statistics/           # Full unblinded results.json & 576-row statistical supplement CSV
    └── SHA256SUMS
```

## Verification Levels Supported

| Level | Description | `d1-v1` | `d2-v1` |
|---|---|---|---|
| **L1** | Recalculate aggregate metrics from recorded verdicts | Complete (`40/40` runs) | Complete (`240/240` trials, `1,911` events, `576`-row supplement) |
| **L2** | Re-score normalized product claims against independent ground truth | Complete (`24/24` scored standalone + `8/8` `S03→S03.1` replay) | Complete (`240/240` main trials + `48/48` Codex coded trials) |
| **L3** | Re-extract claims from reduced & sanitized vendor/SQLite exports | Complete (`40/40` runs) | Selective (6 worked cases planned in Gate B; full raw 240-trial DBs/transcripts withheld) |

See [DATASET_CARD.md](DATASET_CARD.md) for exact schemas, provenance, transformation rules, withheld sources, and redistribution terms.
