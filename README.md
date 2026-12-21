<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/raytrace-dark.svg">
    <img src="docs/assets/raytrace-light.svg" alt="RayTrace" width="260">
  </picture>
</p>

<h1 align="center">Agent Observability Bench</h1>

<p align="center">
  <strong>Open, vendor-neutral benchmarks for coding-agent runtime observability and execution evidence.</strong>
</p>

<p align="center">
  <a href="https://github.com/RayTrace-Inc/agent-observability-bench/actions/workflows/reproduce-d2.yml"><img src="https://github.com/RayTrace-Inc/agent-observability-bench/actions/workflows/reproduce-d2.yml/badge.svg" alt="Reproduce D2"></a>
  <a href="https://github.com/RayTrace-Inc/agent-observability-bench/actions/workflows/local-0vm.yml"><img src="https://github.com/RayTrace-Inc/agent-observability-bench/actions/workflows/local-0vm.yml/badge.svg" alt="Local 0-VM Suite"></a>
  <a href="https://github.com/RayTrace-Inc/agent-observability-bench/actions/workflows/public-evidence-audit.yml"><img src="https://github.com/RayTrace-Inc/agent-observability-bench/actions/workflows/public-evidence-audit.yml/badge.svg" alt="Public Evidence Audit"></a>
</p>

<p align="center">
  <a href="https://www.raytracer.si/benchmarks.html">Web Report</a> ·
  <a href="docs/reproducibility.md">Reproduce Offline</a> ·
  <a href="docs/historical-results.md">D2 Results (240 Trials)</a> ·
  <a href="docs/evidence-examples.md">6 Worked Cases</a> ·
  <a href="docs/running-your-tool.md">Test Your Tool</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

Most LLM observability benchmarks test prompt logging or latency. **Agent Observability Bench** tests whether an observability tool captures what a coding agent’s commands **actually did inside the sandbox**:

- **Masked pipeline failures** — a subprocess exits non-zero behind `| tail` or `|| true` while the shell returns `0`.
- **Detached & post-exit workers** — background jobs that outlive the tool call—or outlive Claude itself—and fail seconds later.
- **Filesystem mutations & ownership** — file creates, edits, renames, deletes, and transient files, scored separately for operation visibility and single-process ownership.

## Verify Offline in Under a Minute (`v1.0.0`)

Re-score every published D1 (`40` runs) and D2 (`240` main trials, `1,911` events, `48` Codex review trials, `576`-row statistical supplement) verdict locally using **Python 3.12+ standard library only**—zero cloud accounts, Claude subscriptions, or vendor credentials required.

The sanitized dataset archive (`aob-datasets-v1.0.0.tar.gz`, **3.07 MB** compressed) is hosted as a GitHub Release asset and cryptographically pinned in [`datasets/RELEASE_MANIFEST.json`](datasets/RELEASE_MANIFEST.json) so this code repository stays lightweight:

```bash
git clone https://github.com/RayTrace-Inc/agent-observability-bench.git
cd agent-observability-bench
python3 scripts/reproduce.py --download --all   # fetch once (3.07 MB), verify SHA-256, run offline
python3 scripts/reproduce.py --all              # 100% offline thereafter (zero network)
```

Expected output on a clean run (~25–30 seconds):

```text
Agent Observability Bench v1.0.0
Dataset integrity                         PASS
Scoring methodology integrity             PASS
D1 standalone runs                       32/32
D1 historical scored replay              24/24
D1 combined-arm runs                       8/8
D2 main trials                         240/240
D2 event verdicts                    1911/1911
Independent review agreement           377/377
Phantom count agreement                  96/96
576-row statistical supplement         576/576
Published metrics                        MATCH
Unexpected discrepancies                     0
REPRODUCTION_SUCCESS
```

You can also inspect individual trials, arms, metrics, or export HTML/JSON/CSV reports (`--d1`, `--d2`, `--trial D2-M026`, `--product raytrace`, `--metric failure-detection`, `--verify-integrity`, `--format html|json|csv`), or run the full 0-VM unit/regression suite (`bash scripts/run_local_ci.sh`, ending with `ALL_LOCAL_CI_CHECKS_PASSED`). See **[docs/reproducibility.md](docs/reproducibility.md)**.

## D2 Headline Results (240 Randomized Trials)

Maintained by **RayTrace, Inc.** Each standalone arm ran **60 times** (30 E2B Firecracker microVMs, 30 Modal `runtime="vm"` microVMs) under Claude Opus 5.5 (`medium`), pinned gVisor `runsc 20260817.0`, and pre-registration revision 5 (`a6b3fa94`). Independent second scoring of 48 coded trials was performed by **Codex** using a separate script over the shared normalized Stage A claims and supplied reference truth after revision 6 (`df1c0508`) redacted trial identifiers from the review packet with scoring rules unchanged (**377/377** blinded verdicts agreed; **96/96** phantom counts agreed; **5,100/5,100** artifact SHA-256 hashes matched).

| Standalone arm | P1 · Failures confirmed | P2 · False positives | P3 · After Claude exited | Healthy visible | Files visible | Single file owner | Bash calls |
|---|---|---|---|---|---|---|---|
| **RayTrace `1.7.0`** | **73/73** (95.0%–100%) | **0/354** (0.0%–1.1%) | **18/18** (82.4%–100%) | **165/165** | **51/51** | **18/51** (35.3%) | 240 |
| **Braintrust `3.2.1`** | 0/60 (0.0%–6.0%) | 0/367 (0.0%–1.0%) | 0/18 (0.0%–17.6%) | 0/176 | 0/49 | 0/49 | 240 (656 spans) |
| **Langfuse `1.2.2`** | 0/75 (0.0%–4.9%) | 0/350 (0.0%–1.1%) | 0/20 (0.0%–16.1%) | 0/167 | 0/57 | 0/57 | 240 (594 obs) |
| **Control (`none`)** | 0/74 (0.0%–4.9%) | 0/351 (0.0%–1.1%) | 0/12 (0.0%–24.2%) | 0/161 | 0/50 | 0/50 | 0 |

> **Open gap disclosed upfront:** RayTrace observed **51/51** file mutations but confirmed a unique owning process on only **18/51** (`35.3%`). Deletes (`0/13`) and transient files (`0/11`) account for 24 of the 33 ambiguous (`one_of`) cases. Full breakdown, fair scope caveats, and limitations in **[docs/limitations.md](docs/limitations.md)** and **[docs/historical-results.md](docs/historical-results.md)**.

## Verification Levels & Dataset Coverage

| Level | What you can verify offline | Coverage in `v1.0.0` |
|---|---|---|
| **L1** | Recalculate aggregates, Wilson 95% intervals, and 2,000-replicate bootstrap CIs from verdicts | `40/40` D1 runs · `240/240` D2 main trials (`1,911` events, `576`-row supplement) |
| **L2** | Re-score normalized Stage A product claims against independent ground truth | `24/24` D1 scored replay (`+ 8/8` `S03→S03.1`) · `240/240` D2 main trials · `48/48` Codex coded trials |
| **L3** | Inspect & re-extract from reduced, sanitized vendor/SQLite exports | `40/40` D1 runs · `6/6` worked D2 evidence cases (`examples/evidence/01..06/`) |

**Withheld by design:** `d2-randomized/sealed/` (encryption keys, unrun spare plans/seeds, pointer-map sidecars), raw 240-trial prose Claude transcripts and unreduced SQLite/vendor exports, `truth_raw/`, and live `config/approvals.json`. The `16` D2 pilot trials stay strictly separate in `d2-randomized/scoring/pilot/`. See **[datasets/DATASET_CARD.md](datasets/DATASET_CARD.md)**.

## Documentation

| Guide | What’s inside |
|---|---|
| **[Reproducibility Guide](docs/reproducibility.md)** | Offline CLI options, strict 5-step execution order, exit codes `0–5`, L1/L2/L3 tiers, and local gVisor / cloud prerequisites. |
| **[Dataset Reference](docs/dataset-reference.md)** & **[Dataset Card](datasets/DATASET_CARD.md)** | `d1-v1` (~27 MB) & `d2-v1` (~11 MB) layouts, schemas, sanitization rules, SHA256SUMS, and withheld evidence. |
| **[Historical Results](docs/historical-results.md)** & **[D2 Results](docs/results.md)** | Complete D2 (240 trials) and D1 (32 standalone + 8 combined) breakdowns by provider, family, and file operation. |
| **[Scoring Explained](docs/scoring-explained.md)** | Stage A canonical schema, blinding, Stage B process identity & transcript linkage, 3D file scoring, and `one_of` rules. |
| **[Six Worked Examples](docs/evidence-examples.md)** | Standalone offline walkthroughs for Cases 01–06 under [`examples/evidence/`](examples/evidence/). |
| **[Statistical Methodology](docs/statistical-methodology.md)** | P1/P2/P3 definitions, Wilson 95%, 2,000-replicate whole-trial bootstrap, and the 576-row supplement. |
| **[Limitations & Disclosures](docs/limitations.md)** | RayTrace's `18/51` file-ownership gap, plugin-scope fairness, silence caveat, Codex shared-evidence scope, and rev 6 packet redaction. |
| **[Run on Another Tool](docs/running-your-tool.md)** & **[Reference Adapter](examples/reference_adapter/)** | Plugging in any observability tool (`NORMALIZERS` + `SUPPLEMENTS`), canonical JSON schema, and 0-VM symmetry tests. |
| **[Release Policy & Vendor Challenges](docs/release-policy.md)** | Frozen historical policy, `v1.0.0` release verification, and how vendors can challenge results or submit corrections. |
| **[Scenarios & Fairness](docs/scenarios-and-fairness.md)** · **[CI Checks](docs/ci.md)** · **[Contributing](CONTRIBUTING.md)** | Scenario tracks, observer architecture, 169-test CI suite, and pull request checklist. |

## License

MIT — see [LICENSE](LICENSE). Maintained by [RayTrace, Inc.](https://www.raytracer.si/)
