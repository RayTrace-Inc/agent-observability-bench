# Limitations, Scope & Transparency Disclosures

This benchmark is maintained by **RayTrace, Inc.** The disclosures below document every known limitation, open product gap, and methodological caveat.

## 1. Where RayTrace Falls Short (File Ownership Gap)

In the 240-trial D2 run, RayTrace observed **51/51** file mutations (`95%` Wilson CI `93.0%–100.0%`) but confirmed a unique owning process on only **18/51** (`35.3%`, CI `23.6%–49.0%`). The remaining **33/51** records listed multiple candidate PIDs (`certainty: "one_of"`):

- **Deletes (`0/13` single owner)** and **transient create+delete files (`0/11` single owner)** account for **24 of the 33 ambiguous cases**.
- **Modifies (`4/11`)** and **renames (`3/5`)** account for the other 9; **creates (`11/11`)** were all uniquely owned.
- Stage B strictly refuses to promote `one_of` records using ground truth (enforced by automated negative test `test_05_ambiguous_one_of_promoted_to_single_owner_fails_rc4`).

## 2. Fair Scope to Braintrust & Langfuse

- Only each vendor’s shipped Claude Code plugin was tested (`Braintrust 3.2.1`, `Langfuse 1.2.2`) alongside `RayTrace 1.7.0` under Claude Opus 5.5 (`medium`).
- Both plugins worked as designed for tool-level tracing: Braintrust exported **656 spans** and Langfuse exported **594 observations**, each capturing **240/240** Bash tool calls.
- This benchmark does **not** evaluate custom OpenTelemetry/eBPF instrumentation, LLM prompt management, evaluation suites, dataset curation, or hosted analytics capabilities of either platform.

## 3. Interpreting Zero False Positives (`P2`)

- **Silence earns zero on P2:** The no-telemetry control arm (`none`) also scored `0/351` false positives because it emitted no claims. P2 must always be read alongside P1/P3 sensitivity and phantom claim counts.

## 4. Infrastructure Trade-Off

- RayTrace requires a gVisor-backed sandbox (`runsc 20260817.0` via local Lima, RayTrace Cloud, E2B Firecracker, or Modal `runtime="vm"`). Braintrust and Langfuse install as lightweight plugins without sandbox runtime requirements.

## 5. Independent Second Scoring (Codex) & Revision 6 Packet Redaction

- Independent second scoring of 48 coded trials (6 per arm × provider cell) was performed by **Codex** using a separate script over the **shared normalized Stage A claims and supplied reference truth** under the frozen criteria (`377/377` verdicts agreed, `96/96` phantom counts agreed). Agreement verifies Stage B adjudication consistency on shared normalized evidence; product names were hidden, though record richness could suggest identity.
- All 240 main trials ran and primary scoring committed under pre-registration **revision 5** (`a6b3fa94…`). After primary scoring and before Codex received the review packet, **revision 6** (`df1c0508…`, rule R14) redacted sampled `D2-Mxxx` trial IDs to `S01..S48` inside the review packet while keeping all scoring definitions, claims, ground truth, and verdicts unchanged.

## 6. Statistical & Generalization Limits

- D1 used fixed scenarios; D2 randomized parameters inside four predefined workload families (`F1`–`F4`). Other failure modes, models, sandbox runtimes, and newer vendor plugin releases remain untested in `v1.0.0`.
- Zero observed misses in finite trials does not prove a `0%` true miss rate (see [statistical-methodology.md](statistical-methodology.md)).

## 7. Withheld Material

- `d2-randomized/sealed/` (encryption keys, unrun spare plans/seeds, pointer-map sidecars), full raw 240-trial prose Claude transcripts and unreduced SQLite/vendor exports, `truth_raw/`, and live `config/approvals.json` are withheld by design. All 240 main trials have full L2 offline reproducibility (`datasets/d2-v1/`), and all 40 D1 runs + 6 worked D2 cases have L3 sanitized export excerpts.
