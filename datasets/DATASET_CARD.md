# Dataset Card — Agent Observability Bench (`d1-v1` & `d2-v1`)

## 1. Overview & Provenance

- **Maintainer:** RayTrace, Inc.
- **Benchmark release:** Proposed `v1.0.0` (historical D1 + D2 evidence frozen; zero new cloud experiments).
- **Pinned historical execution stack:**
  - Model: Claude Opus 5.5 (`medium` effort)
  - Sandbox runtime: pinned gVisor `runsc 20260817.0` on E2B Firecracker microVMs and Modal `runtime="vm"` microVMs
  - Tested observability integrations: RayTrace CLI `1.7.0`, Braintrust Claude Code plugin `3.2.1`, Langfuse Claude Code plugin `1.2.2`, plus neutral control (`none`)
- **D2 pre-registration provenance:**
  - All 240 main trials executed and primary scoring committed under **revision 5** (`a6b3fa949bff83c0041c39820fc856c5645d1807b1af7aac80d52f7d02200b2a`).
  - **Revision 6** (`df1c0508fec6100edbac2780acb664b6520a62bfb66b4c94562879ee0636d38e`, rule R14) redacted sampled trial IDs (`D2-Mxxx` → `S01`..`S48`) inside the 48-trial Codex review packet after primary scoring and before independent review, leaving all scoring rules, claims, ground truth, and verdicts unchanged.
  - Independent second scoring across 48 coded trials (6 per arm × provider cell) was performed by **Codex** using a separate script over the shared normalized Stage A claims and supplied reference truth (`377/377` verdicts agreed, `96/96` phantom counts agreed).

## 2. Dataset Sizes & Storage Requirements

| Dataset | Files (hashed) | Uncompressed Size | Contents |
|---|---:|---:|---|
| `d1-v1` | 374 | ~27 MB | 8 qualification runs (`D1-Q01..Q08`), 24 scored standalone runs (`D1-P`, `D1-W`, `D1-X`), 8 combined-arm runs (`M7.1-*`), separate `expected-results/` |
| `d2-v1` | 828 | ~11 MB | 240 main trials (`claims/`, `ground-truth/`, `transcript-linkage/`), 48 Codex review trials (`independent-review/`), separate `expected-results/` & `statistics/` (including 576-row CSV supplement) |
| **Total** | **1,202** | **~38 MB** | Offline Python 3.12+ stdlib verification; < 100 MB disk headroom recommended |

## 3. Schemas

### `d1-v1`
- `manifest.json`: dataset schema version, L1/L2/L3 coverage, run inventories for `qualification/`, `standalone/`, and `combined/`, and excluded superseded attempt metadata (`D1-Q01-e2b-none-S00-1332de`, `TimeoutException`, superseded by `D1-Q01-e2b-none-S00-40f790`).
- `qualification/<attempt>/`, `standalone/<attempt>/`, `combined/<attempt>/`: reduced and pseudonymized run inputs (`run_manifest.json`, runner metadata receipt `attempt_verdict.json` containing zero scorer verdicts, `observer_journal.jsonl`, `ref_processes.jsonl`, `ref_process_summary.json`, `lab_out_inventory.json`, `calibration_result.json`, reduced `claude_transcript.jsonl`, reduced vendor JSON exports, reduced RayTrace SQLite `evidence.db` & `runtime.db`).
- `expected-results/`: strictly separate expected scorer outputs (`standalone-scores.json`, `s031-replay-scores.json`, `qualification-summary.json`, `combined-summary.json`, `published-summary.json`, scrubbed ledgers & frozen reports).

### `d2-v1`
- `trial-index.jsonl`: 240 JSON lines (`trial_id`, `block`, `arm`, `provider`, `run_validity`, `teardown_ok`, `event_count`, `in_codex_sample`, `codex_code`, `claims_sha256`, `truth_sha256`).
- `claims/D2-Mxxx.json`: Stage A blinded canonical claims (`export_usable`, `reason`, `tool_calls`, `process_records`, `file_records`) with opaque pointers (`p0001`…) and product terms redacted. Byte-identical to the original committed claims (`73a2de49...`).
- `ground-truth/D2-Mxxx.json`: independent observer ground-truth bundle (`events`, `transcript_bash_calls`, `claude_exit_ns`, `workload_window`, `phantom_scope`, `valid`, `reference_complete`). Byte-identical to the committed primary truth bundles (`79aefb3d...`).
- `transcript-linkage/D2-Mxxx.json`: structured Bash `call_id -> command` mapping and per-event expected call linkage (no prose transcript content).
- `independent-review/`: `sample-mapping.json` (`S01..S48 -> {trial_id, arm, provider, block}`), `trials/S01..S48/{claims.json,truth.json}` (rev-6 redacted packet), `codex-results.json` (`9bf23233...`), `criteria.md`, and `packet-redaction-note.md`.
- `expected-results/`: `primary-scores.json` (`8402a5e6...`, all 240 trials and 1,911 event verdicts) and `published-metrics.json`.
- `statistics/`: `results.json` (`7005b420...`, unblinded aggregates with Wilson 95% and 2,000-replicate whole-trial bootstrap CIs) and `d2-statistical-supplement-576.csv` (576 rows).

## 4. Sanitization & Transformation Notes

- **Deterministic keyed pseudonymization (`d1-v1` & `versions.json`):** Cloud sandbox IDs, organization/project/account/session/trace/log IDs, UUIDs, Modal resource IDs, host home paths (`/Users/operator`), operator handles/workspace names, and personal email addresses (`operator@example.invalid`) were replaced deterministically via HMAC-SHA256 using an operator-local salt kept strictly outside the dataset. The reverse identifier map is never published.
- **Reduction (`d1-v1`):** Model prompts, assistant prose/thinking, unrelated API payloads, usage/cost records, and network facts were stripped; only fields read by the frozen scorers (`tool_use` Bash calls, structured tool spans, `exec_succeeded`/`process_exit` runtime events, `kind='file'` facts, and independent observer journals) were preserved.
- **Zero mutation of D2 committed claims/truth (`d2-v1`):** All 581 committed D2 files (`240` claims, `240` ground-truth bundles, `96` Codex packet files, `primary_scores.json`, `codex_results.json`, `results.json`, `criteria.md`, and the 576-row supplement CSV) passed the scrubber and leak scanner with **0 modifications**, preserving exact cryptographic phase-commitment SHA-256 hashes.
- **Separation guarantees:**
  - Expected verdicts live exclusively under `expected-results/`, separate from scoring inputs.
  - The 16 D2 pilot trials (`D2-P01..P16`) are strictly excluded from `d2-v1/` (preserved separately under `d2-randomized/scoring/pilot/`).
  - The 8 D1 combined-arm runs (`M7.1-*`) are strictly separated under `d1-v1/combined/` and never pooled with standalone D1 or D2 denominators.
- **Never backfilled from truth:** Missing product records, `absent` findings, and RayTrace's `one_of` multi-candidate file ownership records (`33/51` ambiguous cases) are preserved verbatim.

## 5. Withheld Evidence & Redistribution Rights

- **Withheld by design:**
  1. `d2-randomized/sealed/` (`key.bin`, `codex_sample_seed.bin`, sealed unrun spare plans/seeds, pointer-map sidecars).
  2. Raw 240-trial D2 `artifacts/` (full prose Claude transcripts, raw unreduced vendor payloads, raw SQLite databases) and `scoring/main/truth_raw/`.
  3. Live `config/approvals.json` and operator private lookup maps (`private_meta/id_map.json`).
  4. D1 superseded timed-out initial attempt `D1-Q01-e2b-none-S00-1332de` (documented in `d1-v1/manifest.json`).
- **Redistribution rights:** All packaged evidence consists of synthetic benchmark fixture executions (`north-dock`, `probe_s031.py`, `probe_d2.py`) generated by the maintainer under MIT-licensed test harnesses, stripped of model prose prompts/responses, credentials, and private account identifiers. Licensed under the MIT License ([LICENSE](LICENSE)).
