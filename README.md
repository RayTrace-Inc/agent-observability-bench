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

Each standalone arm ran **60 times** (30 E2B Firecracker microVMs, 30 Modal `runtime="vm"` microVMs) under Claude Opus 5.5 (`medium`), pinned gVisor `runsc 20260817.0`, and pre-registration revision 5 (`a6b3fa94`). Independent second scoring of 48 coded trials was performed by **Codex** over the shared normalized Stage A claims and supplied reference truth after revision 6 (`df1c0508`) redacted trial identifiers from the review packet with scoring rules unchanged (**377/377** blinded verdicts agreed; **5,100/5,100** artifact SHA-256 hashes matched).

| Standalone arm | P1 · Failures confirmed | P2 · False positives | P3 · After Claude exited | Files visible | Single file owner | Bash calls |
|---|---|---|---|---|---|---|
| **RayTrace `1.7.0`** | **73/73** (95.0%–100%) | **0/354** (0.0%–1.1%) | **18/18** (82.4%–100%) | **51/51** | **18/51** (35.3%) | 240 |
| **Braintrust `3.2.1`** | 0/60 (0.0%–6.0%) | 0/367 (0.0%–1.0%) | 0/18 (0.0%–17.6%) | 0/49 | 0/49 | 240 (656 spans) |
| **Langfuse `1.2.2`** | 0/75 (0.0%–4.9%) | 0/350 (0.0%–1.1%) | 0/20 (0.0%–16.1%) | 0/57 | 0/57 | 240 (594 obs) |
| **Control (`none`)** | 0/74 (0.0%–4.9%) | 0/351 (0.0%–1.1%) | 0/12 (0.0%–24.2%) | 0/50 | 0/50 | 0 |

> **Open gap disclosed upfront:** RayTrace saw **51/51** file mutations but confirmed a unique owning process on only **18/51** (`35.3%`). Deletes (`0/13`) and transient files (`0/11`) account for 24 of the 33 ambiguous (`one_of`) cases. Full breakdown, Codex audit scope, and fair-comparison caveats in **[docs/results.md](docs/results.md)**.

## Quickstart (Local 0-VM Verification)

Requires Python 3.12+ (standard library only; zero network calls, VMs, or credentials):

```bash
git clone https://github.com/RayTrace-Inc/agent-observability-bench
cd agent-observability-bench
bash scripts/run_local_ci.sh
```

Expected final output on a clean run:

```text
ALL_LOCAL_CI_CHECKS_PASSED
```

This runs the independent gVisor SecCheck wire decoder self-test, top-level D1 + reference adapter suite (`54` tests), D2 suite (`102` tests), registration integrity verification, fail-closed gate checks (`rc=2`), dry-run matrix mapping, and the exclusion audit.

## Reproducibility

| Tier | What you can run / verify | Requirements |
|---|---|---|
| **Fresh clone (0-VM)** | `bash scripts/run_local_ci.sh` (`156` total tests covering D1/D2 adjudication, 24/24 historical D1 fixture replay, blinding & symmetry checks, R10–R13 audit regressions, registration verification, fail-closed gates, exclusion audit) and `python3 -B examples/reference_adapter/adapter.py`. | Python 3.12+ stdlib only; no network, VMs, or secrets. |
| **Local gVisor E2E** | `(cd d2-randomized && python3 -B tests/local_gvisor/run_local_e2e.py)` — verifies live sandbox isolation attacks, SecCheck + `inotify` ground-truth capture, and tamper rejection. | `limactl` + running Linux Lima VM `raytace-gvisor` with pinned `/usr/local/bin/runsc` (`20260817.0`), `python3`, and passwordless `sudo`. |
| **Live cloud trials** | Fresh D1 runs or a new D2 evaluation against RayTrace, Braintrust, Langfuse, or another tool (see [docs/running-your-tool.md](docs/running-your-tool.md)). | E2B and/or Modal accounts, `CLAUDE_CODE_OAUTH_TOKEN`, provider `0600` credential files in `$AOB_SECRETS_DIR`, local gitignored `config/approvals.json`, and—for D2—a new pre-registration revision (this published tree stays fail-closed via `d2-randomized/prereg/SANITIZATION.json`). |

**Withheld historical evidence:** This public repository intentionally withholds `d2-randomized/sealed/` (encryption keys, sealed trial plans/seeds, Codex sample seed, pointer maps), raw `artifacts/` and `scoring/pilot/truth_raw/` (full Claude transcripts and raw observer/vendor exports), the raw 240-trial main-run artifacts and Codex review packet, and live `config/approvals.json`. Minimal sanitized fixtures (`fixtures/d1-historical/`, `d2-randomized/fixtures/pilot-evidence/`, `d2-randomized/scoring/pilot/`) and frozen D1 records (`results/d1-standalone/`) are included so every scoring rule, blinding guarantee, and regression test is locally verifiable without exposing credentials, transcripts, or sealed keys.

## Documentation

| Guide | What’s inside |
|---|---|
| **[D2 Results & Limitations](docs/results.md)** | Full 240-trial scoreboard, E2B vs. Modal splits, F1–F4 family splits, RayTrace’s file-ownership gap, Codex audit & rev 6 disclosure, and scope caveats. |
| **[Scenarios, Fairness & Layout](docs/scenarios-and-fairness.md)** | Scenario tracks (`S00`, `S01`, `S03`, `S03.1`, `D2`, planned `v0.2+`), independent observer design, canonical adjudication, and directory layout. |
| **[Run on Another Tool](docs/running-your-tool.md)** & **[Reference Adapter](examples/reference_adapter/)** | Step-by-step D1 & D2 adapter guide, verified Stage A claims JSON schema, `NORMALIZERS` + `SUPPLEMENTS` registration, runnable reference adapter, Lima/gVisor & secret-file prerequisites. |
| **[D1 Methodology](docs/methodology/d1-standalone.md)** & **[D2 Methodology](docs/methodology/d2-randomized.md)** | Formal experiment design, pre-registration rules, and statistical methods. |
| **[D2 Pre-Registration & Fixtures](d2-randomized/README.md)** | Revision 5 manifest, pilot outputs, local Lima gVisor E2E test, and withheld sealed material. |
| **[CI & Audit Checks](docs/ci.md)** & **[Contributing](CONTRIBUTING.md)** | Vendor fairness policy, exclusion audit rules, and pull request checklist. |

## License

MIT — see [LICENSE](LICENSE). Maintained by [RayTrace, Inc.](https://www.raytracer.si/)
