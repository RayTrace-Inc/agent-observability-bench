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
  <a href="https://www.raytracer.si/benchmarks.html">Web Report</a> ·
  <a href="docs/results.md">D2 Results (240 Trials)</a> ·
  <a href="docs/scenarios-and-fairness.md">Scenarios &amp; Fairness</a> ·
  <a href="docs/running-your-tool.md">Test Your Tool</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

Most LLM observability benchmarks test prompt logging or latency. **Agent Observability Bench** tests whether an observability tool captures what a coding agent’s commands **actually did inside the sandbox**:

- **Masked pipeline failures** — a subprocess exits non-zero behind `| tail` or `|| true` while the shell returns `0`.
- **Detached & post-exit workers** — background jobs that outlive the tool call—or outlive Claude itself—and fail seconds later.
- **Filesystem mutations & ownership** — file creates, edits, renames, deletes, and transient files, scored separately for operation visibility and single-process ownership.

## D2 Headline Results (240 Randomized Trials)

Each standalone arm ran **60 times** (30 E2B Firecracker microVMs, 30 Modal `runtime="vm"` microVMs) under Claude Opus 5.5 (`medium`) and pinned gVisor `runsc 20260817.0`. Independently audited before unblinding (**377/377** blinded verdicts agreed across 48 coded trials; **5,100/5,100** artifact SHA-256 hashes matched).

| Standalone arm | P1 · Failures confirmed | P2 · False positives | P3 · After Claude exited | Files visible | Single file owner | Bash calls |
|---|---|---|---|---|---|---|
| **RayTrace `1.7.0`** | **73/73** (95.0%–100%) | **0/354** (0.0%–1.1%) | **18/18** (82.4%–100%) | **51/51** | **18/51** (35.3%) | 240 |
| **Braintrust `3.2.1`** | 0/60 (0.0%–6.0%) | 0/367 (0.0%–1.0%) | 0/18 (0.0%–17.6%) | 0/49 | 0/49 | 240 (656 spans) |
| **Langfuse `1.2.2`** | 0/75 (0.0%–4.9%) | 0/350 (0.0%–1.1%) | 0/20 (0.0%–16.1%) | 0/57 | 0/57 | 240 (594 obs) |
| **Control (`none`)** | 0/74 (0.0%–4.9%) | 0/351 (0.0%–1.1%) | 0/12 (0.0%–24.2%) | 0/50 | 0/50 | 0 |

> **Open gap disclosed upfront:** RayTrace saw **51/51** file mutations but confirmed a unique owning process on only **18/51** (`35.3%`). Deletes (`0/13`) and transient files (`0/11`) account for 24 of the 33 ambiguous (`one_of`) cases. Full breakdown & fair scope caveats in **[docs/results.md](docs/results.md)**.

## Quickstart (Local 0-VM Verification)

Requires Python 3.12+ (standard library only; zero network calls, VMs, or credentials):

```bash
git clone https://github.com/RayTrace-Inc/agent-observability-bench
cd agent-observability-bench
bash scripts/run_local_ci.sh
```

This runs the independent gVisor SecCheck decoder self-test, D1 (`46` tests), D2 (`102` tests), registration integrity verification, fail-closed gate checks (`rc=2`), dry-run matrix mapping, and the exclusion audit.

## Documentation

| Guide | What’s inside |
|---|---|
| **[D2 Results & Limitations](docs/results.md)** | Full 240-trial scoreboard, E2B vs. Modal splits, F1–F4 family splits, RayTrace’s file-ownership gap, independent audit, and scope caveats. |
| **[Scenarios, Fairness & Layout](docs/scenarios-and-fairness.md)** | Scenario tracks (`S00`, `S01`, `S03`, `S03.1`, `D2`, planned `v0.2+`), independent observer design, canonical adjudication, and directory layout. |
| **[Run on Another Tool](docs/running-your-tool.md)** | Step-by-step D1 & D2 guide to plugging in any observability tool, canonical claims JSON schema, blinding, symmetry tests, and gated cloud trials. |
| **[D1 Methodology](docs/methodology/d1-standalone.md)** & **[D2 Methodology](docs/methodology/d2-randomized.md)** | Formal experiment design, pre-registration rules, and statistical methods. |
| **[D2 Pre-Registration & Fixtures](d2-randomized/README.md)** | Revision 5 manifest, pilot outputs, local Lima gVisor E2E test, and withheld sealed material. |
| **[CI & Audit Checks](docs/ci.md)** & **[Contributing](CONTRIBUTING.md)** | Vendor fairness policy, exclusion audit rules, and pull request checklist. |

## License

MIT — see [LICENSE](LICENSE). Maintained by [RayTrace, Inc.](https://www.raytracer.si/)
