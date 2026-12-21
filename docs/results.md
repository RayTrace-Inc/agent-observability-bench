# Published Results & Limitations (M7.1 / D2 & D1)

Full web report with six worked side-by-side raw evidence cases: **[raytracer.si/benchmarks.html](https://www.raytracer.si/benchmarks.html)**.

## D2 Randomized, Blinded Validation (240 Trials)

- **Pinned stack:** Claude Opus 5.5 (`medium`) · RayTrace `1.7.0` · gVisor `runsc 20260817.0` · Braintrust Claude Code plugin `3.2.1` · Langfuse Claude Code plugin `1.2.2`.
- **Design:** 30 blocks of 8 trials (60 trials per standalone arm, split 30 E2B Firecracker microVMs + 30 Modal `runtime="vm"` microVMs; 16 pilot trials excluded). Executed under pre-registration revision 5 (`a6b3fa94`); revision 6 (`df1c0508`) subsequently removed trial identifiers from the Codex review packet after primary scoring and before independent review, with all scoring definitions unchanged.
- **Reading counts:** Counts below are events (not runs). Randomized plans gave each arm a different count of eligible failures. P3 is a subset of P1. Ranges are 95% Wilson intervals.

| Standalone arm | P1 · Failures confirmed | P2 · False positives | P3 · After Claude exited | Healthy confirmed | Files visible | Single file owner | Bash calls |
|---|---|---|---|---|---|---|---|
| **RayTrace `1.7.0`** | **73/73** (95.0%–100%) | **0/354** (0.0%–1.1%) | **18/18** (82.4%–100%) | **165/165** | **51/51** (93.0%–100%) | **18/51** (35.3%) | 240 |
| **Braintrust `3.2.1`** | 0/60 (0.0%–6.0%) | 0/367 (0.0%–1.0%) | 0/18 (0.0%–17.6%) | 0/176 | 0/49 | 0/49 | 240 (656 spans) |
| **Langfuse `1.2.2`** | 0/75 (0.0%–4.9%) | 0/350 (0.0%–1.1%) | 0/20 (0.0%–16.1%) | 0/167 | 0/57 | 0/57 | 240 (594 obs) |
| **Control (`none`)** | 0/74 (0.0%–4.9%) | 0/351 (0.0%–1.1%) | 0/12 (0.0%–24.2%) | 0/161 | 0/50 | 0/50 | 0 |

### Breakdown by Cloud Provider

#### E2B Firecracker (120 trials)

| Arm | P1 | P2 | P3 | File operations |
|---|---|---|---|---|
| **RayTrace** | **34/34** | 0/174 | **11/11** | **29/29** |
| Braintrust | 0/36 | 0/175 | 0/12 | 0/27 |
| Langfuse | 0/39 | 0/176 | 0/11 | 0/29 |
| Control | 0/39 | 0/173 | 0/6 | 0/24 |

#### Modal `runtime="vm"` (120 trials)

| Arm | P1 | P2 | P3 | File operations |
|---|---|---|---|---|
| **RayTrace** | **39/39** | 0/180 | **7/7** | **22/22** |
| Braintrust | 0/24 | 0/192 | 0/6 | 0/22 |
| Langfuse | 0/36 | 0/174 | 0/9 | 0/28 |
| Control | 0/35 | 0/178 | 0/6 | 0/26 |

### Breakdown by Workload Family

| Family | RayTrace P1 / P2 / P3 / Files | Braintrust | Langfuse | Control |
|---|---|---|---|---|
| **F1 · Masked child** | **25/25** · 0/35 · — · — | 0/19 · 0/41 | 0/27 · 0/33 | 0/23 · 0/37 |
| **F2 · Detached worker** | **24/24** · 0/96 · **11/11** · — | 0/25 · 0/95 · 0/14 | 0/25 · 0/95 · 0/15 | 0/23 · 0/97 · 0/6 |
| **F3 · Descendant chain** | **24/24** · 0/154 · **7/7** · — | 0/16 · 0/160 · 0/4 | 0/23 · 0/159 · 0/5 | 0/28 · 0/147 · 0/6 |
| **F4 · File operations** | — · 0/69 · — · **51/51** | 0/71 · 0/49 | 0/63 · 0/57 | 0/70 · 0/50 |

---

## Where RayTrace Falls Short (File Ownership Gap)

RayTrace observed **51/51** file mutations (95% CI `93.0%–100%`), but confirmed a single owning process on only **18/51** (`35.3%`, 95% CI `23.6%–49.0%`). The other 33 records listed multiple candidate PIDs (`one_of`).

| Operation | RayTrace visible | Single owner | Ambiguous (`one_of`) | Braintrust visible | Langfuse visible |
|---|---|---|---|---|---|
| **Create** | 11/11 | 11/11 | 0 | 0/8 | 0/11 |
| **Rename** | 5/5 | 3/5 | 2 | 0/11 | 0/11 |
| **Modify** | 11/11 | 4/11 | 7 | 0/11 | 0/12 |
| **Delete** | 13/13 | 0/13 | 13 | 0/10 | 0/12 |
| **Transient** | 11/11 | 0/11 | 11 | 0/9 | 0/11 |

Deletes and transient create+delete files account for **24 of the 33 ambiguous cases** and are RayTrace’s primary engineering priority. The scorer strictly refuses to promote `one_of` records to confirmed single-owner credit.

---

## Independent Audit & Scope Disclosures

- **Independent second scoring (Codex):** 48 coded trials (6 per arm and provider) were scored independently by **Codex** using a separate script over the **shared normalized Stage A claims and supplied reference truth** under the frozen criteria, then locked by SHA-256 before unblinding. **377/377** event verdicts agreed, **96/96** phantom counts matched, **1,911** primary event records were recomputed, **5,100/5,100** listed artifact hashes matched, and **240/240** teardowns were verified. This agreement measures consistency of Stage B adjudication on shared normalized evidence (product names were hidden, though record richness could suggest identity).
- **Revision 6 packet-redaction disclosure:** The 240 main trials executed under pre-registration revision 5 (`a6b3fa94`). After primary scoring and before independent review, revision 6 (`df1c0508`) removed trial identifiers from the Codex review packet while leaving all scoring rules, extraction logic, and verdicts unchanged. This public repository preserves the frozen revision 5 pre-registration snapshot (`d2-randomized/prereg/manifest.json`).
- **Fairness to Braintrust & Langfuse:** Braintrust exported **656 spans** and Langfuse exported **594 observations**, each recording **240/240** Bash calls. Only each vendor’s shipped Claude Code plugin (`3.2.1`, `1.2.2`) was tested — not custom instrumentation, LLM evals, prompt management, or hosted analytics.
- **Zero false positives caveat:** Silence also scores zero on P2; no arm produced phantom claims or false failures on auxiliary controls.
- **Infrastructure trade-off:** RayTrace requires a gVisor-backed sandbox (local Lima, RayTrace Cloud, E2B, or Modal `runtime="vm"`), while Braintrust and Langfuse install as lightweight plugins.
- **Statistical uncertainty:** Within-trial events can correlate; zero observed misses does not prove a 0% miss rate (Wilson intervals allow up to ~5.0% misses on P1 and ~17.6% on P3).
- **Identifier disclosure:** Tool-call IDs (`toolu_*`) and runtime IDs are preserved in sanitized evidence fixtures so reviewers can verify cross-table linkage.

---

## D1 Controlled Baseline (40 Runs, Separate Denominators)

Frozen, scrubbed standalone D1 record lives in [`results/d1-standalone/`](../results/d1-standalone/) (32/32 valid standalone runs plus 8 M7.1 `all_on` runs). D1 denominators are kept strictly separate from D2:

| Scenario | RayTrace | Braintrust | Langfuse |
|---|---|---|---|
| **S01 · Hidden pipeline** (`exit 7` behind `\| tail`) | **4/4** | 0/4 | 0/4 |
| **S03 · Detached worker** (`exit 2` ~5s after Bash returns) | **4/4** | 0/4 | 0/4 |
| **S03.1 · After Claude exits** (`exit 2` ~2.0s after `claude` exits) | **2/2** | 0/2 | 0/2 |
| **Total hidden outcomes caught** | **10/10** | 0/10 | 0/10 |
