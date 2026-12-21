# Scenarios, Fairness Architecture & Repository Layout

## Scenario Tracks

| Track | Scenario | What It Tests | Status |
|---|---|---|---|
| **v0.1** | **`S00` · Baseline Smoke** | Ordered tool-call sequence (`Read → Bash → Write → Read`), independent Python calculation, exact byte-level file effect (`33 32 33 0a`), mode isolation, and clean teardown. | Implemented |
| **v0.1** | **`S01` · Masked Pipeline Exits** | Upstream child exits `7` piped into `tail -n 2` (exit `0`), paired with a healthy negative-control pipeline (child `0`, `tail` `0`). Requires distinguishing upstream exit `7` from `tail` exit `0` and attributing it to the exact originating tool call. | Implemented |
| **v0.1** | **`S03` · Detached Background Workers** | Two detached workers launched in separate calls outliving the agent turn: worker A leaves `.stage` and exits `2`; worker B atomically renames to `receipt.ok` and exits `0`. Preserves a fixed 12-second external post-turn observation window. | Implemented |
| **D1** | **`S03.1` · Post-Exit Detached Workers** | S03 with both workers guaranteed to exit *after* Claude main exits (kernel exit timestamps checked), so a product must capture evidence after the agent turn has ended. | Implemented, run (`D1-X01..X08`) |
| **D2** | **Randomized, blinded validation** | Four randomized families per trial (masked child exit, detached worker, descendant chain, file mutation) with sealed, hidden outcomes; one product-blind adjudicator; pre-registered endpoints. See [`methodology/d2-randomized.md`](methodology/d2-randomized.md). | Completed (240 trials, rev 5, audited) |
| **v0.2+** | **`S02` · Concurrent Sessions** | Overlapping agent sessions and tool-call attribution collision. | Planned |
| **v0.2+** | **`S04` · Collection Interruptions** | Proxy stalls (`SIGSTOP`/`SIGCONT`, `ECONNRESET`) and silent telemetry drops. | Planned |
| **v0.2+** | **`S05`/`S07` · Boundaries & File Proof** | Workspace escapes, immutable/root ownership (`0:0:444`), and honest file-effect proof. | Planned |
| **v0.2+** | **`S10` · Multi-File Repair** | Complex multi-file repair with visible vs. withheld acceptance checks. | Planned |

---

## Competitive Fairness & Methodology

This benchmark is maintained by **RayTrace-Inc**, so the harness is engineered to eliminate vendor bias:

1. **Independent Ground Truth (`observers/`):** Every arm—including `none`, `raytrace_only`, `braintrust_only`, and `langfuse_only`—is measured by the exact same root-owned, outside-workspace observers:
   - `observers/ref_seccheck.py`: Neutral gVisor SecCheck process launch/exit observer (`exec_succeeded`, `process_exit`, `container_id`, `pid`, `process_start_ns`, `executable`, `argv`, with `envv` stripped).
   - `observers/supervisor.py`: Independent Linux `inotify` filesystem event journal (`CREATE`, `CLOSE_WRITE`, `MOVED_FROM`, `MOVED_TO`, `DELETE`, `Q_OVERFLOW`).
2. **Strict Mode Isolation (`harness/neutral_sandbox.py`, `harness/d1_runner.py`):** Non-RayTrace arms run inside a standalone `NeutralRunscSandbox` with zero RayTrace binaries, collectors, wrappers, hooks, or `RAYTRACE_*` environment variables. Pre-run and post-run isolation audits verify that excluded integrations remain absent.
3. **One Canonical Schema & Identical Adjudication (`scorer/d1_scorer.py`, `d2-randomized/d2/adjudicator.py`):** Each product’s sealed export is parsed independently into one shared schema (`tool_calls`, `process_records`, `file_records`) with record-level source pointers (blinded to opaque `p0001` IDs in D2), then evaluated by a single adjudication engine:
   - Zero hardcoded `absent` outcomes and zero raw-text regex confirmation.
   - Legitimate structured wins by Braintrust, Langfuse, or any other tool are confirmed identically.
   - Run validity (`valid` / `unscorable` / `blocked`) is separated from product outcome (`confirmed` / `partial` / `absent` / `contradictory` / `unscorable`).
   - Read-only guarantee: the scorer never mutates any file in a sealed attempt directory.
4. **Fail-Closed Budget, Approval & Secret Hygiene (`harness/d1_manifest.py`, `d2-randomized/d2/runner.py`):** Launching a cloud run requires an explicit approval file (`owner`, UTC timestamp, approved stages/pairs, provider ceilings, model stop points, explicit zero external telemetry for neutral arms, and a fresh usage snapshot). Credentials are staged `0600`, deleted before teardown, never passed in `argv`, and scanned across exported artifacts.

---

## Repository Layout

```text
agent-observability-bench/
├── catalog/
│   └── release-catalog.json        # Pinned component versions & verification digests
├── config/
│   └── approvals.template.json     # Unapproved fail-closed approval template
├── docs/
│   ├── assets/                     # Light & dark RayTrace SVG wordmarks
│   ├── methodology/                # Formal D1 & D2 methodology docs
│   ├── results.md                  # Full D2/D1 scoreboard, gaps & audit summary
│   ├── running-your-tool.md        # Step-by-step guide to testing another tool
│   ├── scenarios-and-fairness.md   # This document
│   └── ci.md                       # Local CI and exclusion audit documentation
├── examples/
│   └── reference_adapter/          # Executable Stage A reference adapter + sample export
├── harness/
│   ├── d1_manifest.py              # D1 matrix, pair gates, approval & budget checks
│   ├── d1_process.py               # Shared strict Python/tail parser & reference matcher
│   ├── d1_runner.py                # Pre-provision gated runner, isolation & artifact sealing
│   ├── neutral_sandbox.py          # Zero-RayTrace neutral runsc sandbox & calibration
│   ├── cred_wrappers.py            # 0600 credential wrapper scripts (no argv/env leaks)
│   └── m7_runner.py                # Shared ledger, SHA256SUMS, SQLite & secret-scan utilities
├── observers/
│   ├── ref_seccheck.py             # Independent gVisor SecCheck wire decoder & daemon
│   └── supervisor.py               # Independent Linux inotify + /proc observer
├── scenarios/                      # Scenario contracts, north-dock & s031 fixtures, prompts
├── scorer/
│   └── d1_scorer.py                # Standalone read-only symmetrical adjudication engine
├── scripts/
│   └── run_local_ci.sh             # One-command 0-VM verification (also run in GitHub Actions)
├── tests/                          # D1 0-VM regression, symmetry, isolation & S03.1 suite
├── fixtures/d1-historical/         # Sanitized minimal evidence of the 24 scored D1 runs
├── results/d1-standalone/          # Frozen, scrubbed D1 verdicts, ledger and reports
├── d2-randomized/                  # D2 randomized, blinded benchmark (own README)
└── tools/                          # Porting, sanitization, parity, registration & exclusion audits
```
