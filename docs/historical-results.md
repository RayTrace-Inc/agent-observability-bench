# Historical Results (`D2` & `D1`)

All historical verdicts, pre-registration criteria, and denominators are **frozen**. D1 standalone (`32` runs), D1 combined-arm (`8` runs), D2 pilot (`16` trials), and D2 main (`240` trials) are never pooled.

## D2 Main Experiment (`240` Randomized Trials · `1,911` Events)

Executed under pre-registration revision 5 (`a6b3fa94…`), audited by Codex over 48 rev-6 coded trials (`df1c0508…`, `377/377` verdicts agreed, `96/96` phantom counts agreed). Reproducible offline via `python3 scripts/reproduce.py --d2`.

| Standalone arm | P1 · Failure detection | P2 · False positives | P3 · After Claude exited | Healthy visibility | File operations observed | Single file owner confirmed |
|---|---:|---:|---:|---:|---:|---:|
| **RayTrace `1.7.0`** | **73/73** | **0/354** | **18/18** | **165/165** | **51/51** | **18/51** |
| **Braintrust `3.2.1`** | 0/60 | 0/367 | 0/18 | 0/176 | 0/49 | 0/49 |
| **Langfuse `1.2.2`** | 0/75 | 0/350 | 0/20 | 0/167 | 0/57 | 0/57 |
| **Control (`none`)** | 0/74 | 0/351 | 0/12 | 0/161 | 0/50 | 0/50 |

### RayTrace File Ownership Breakdown (`51` Mutations)

| Operation | Observed (`existence` + `operation`) | Single owner (`confirmed_single_owner`) | Ambiguous (`one_of`) |
|---|---:|---:|---:|
| Create | 11/11 | 11/11 | 0 |
| Rename | 5/5 | 3/5 | 2 |
| Modify | 11/11 | 4/11 | 7 |
| Delete | 13/13 | 0/13 | 13 |
| Transient | 11/11 | 0/11 | 11 |

For full provider (`E2B` vs. `Modal`) and family (`F1`–`F4`) breakdowns, see [results.md](results.md) and `datasets/d2-v1/statistics/d2-statistical-supplement-576.csv`.

## D1 Controlled Baseline (`40` Runs, Separate Denominators)

Reproducible offline via `python3 scripts/reproduce.py --d1`.

- **Standalone qualification (`8/8` valid):** `D1-Q01..Q08` (`S00` smoke across all 4 arms × 2 providers; initial `D1-Q01` timeout `1332de` superseded by valid retry `40f790`).
- **Standalone scored replay (`24/24` valid; `100%` agreement between frozen D1 scorer and D2 historical replay):**
  - `S01` Masked pipeline (`D1-P01..P08`): RayTrace `2/2`, Braintrust `0/2`, Langfuse `0/2` (`none` `2/2` neutral baseline).
  - `S03` Detached worker (`D1-W01..W08`): RayTrace `2/2`, Braintrust `0/2`, Langfuse `0/2` (`none` `2/2` neutral baseline; all 8 also replayed through `S03.1` gate).
  - `S03.1` Post-Claude-exit worker (`D1-X01..X08`): RayTrace `2/2`, Braintrust `0/2`, Langfuse `0/2` (`none` `2/2` neutral baseline).
- **Combined-arm M7.1 runs (`8/8` eligible & integrity-verified, kept strictly separate):** `M7.1-001..002` (`S00`), `M7.1-011..012` (`S01`), `M7.1-013..014` (`S03`), `M7.1-015..016` (`S10`) running `mode: all_on`.
