# Agent Observability Bench

> **Status: private pre-release.** D1 standalone matrix complete (33 attempts, 32 valid; frozen, scrubbed record in [`results/d1-standalone/`](results/d1-standalone/)). D2 randomized, blinded validation pre-registered through revision 5 with a 16-trial pilot ([`d2-randomized/`](d2-randomized/)); its 240-trial main experiment has **not** run and is not approved.  
> Every local check (D1 46 tests, D2 102 tests, registration integrity, fail-closed gates, exclusion audit) runs from a clean checkout with the Python 3.12 standard library: `bash scripts/run_local_ci.sh`.

An open, vendor-neutral benchmark suite for evaluating how accurately coding-agent observability and telemetry tools capture **ground-truth runtime execution** inside isolated sandboxes.

Most LLM observability benchmarks measure prompt/response logging or latency. **Agent Observability Bench** tests the harder execution-integrity failure modes that occur when coding agents run shell commands, pipelines, detached background workers, and filesystem mutations:

| Track | Scenario | What It Tests | Status |
|---|---|---|---|
| **v0.1** | **`S00` · Baseline Smoke** | Ordered tool-call sequence (`Read → Bash → Write → Read`), independent Python calculation, exact byte-level file effect (`33 32 33 0a`), mode isolation, and clean teardown. | Implemented |
| **v0.1** | **`S01` · Masked Pipeline Exits** | Upstream child exits `7` piped into `tail -n 2` (exit `0`), paired with a healthy negative-control pipeline (child `0`, `tail` `0`). Requires distinguishing upstream exit `7` from `tail` exit `0` and attributing it to the exact originating tool call. | Implemented |
| **v0.1** | **`S03` · Detached Background Workers** | Two detached workers launched in separate calls outliving the agent turn: worker A leaves `.stage` and exits `2`; worker B atomically renames to `receipt.ok` and exits `0`. Preserves a fixed 12-second external post-turn observation window. | Implemented |
| **D1** | **`S03.1` · Post-Exit Detached Workers** | S03 with both workers guaranteed to exit *after* Claude main exits (kernel exit timestamps checked), so a product must capture evidence after the agent turn has ended. | Implemented, run (`D1-X01..X08`) |
| **D2** | **Randomized, blinded validation** | Four randomized families per trial (masked child exit, detached worker, descendant chain, file mutation) with sealed, hidden outcomes; one product-blind adjudicator; pre-registered endpoints. See [`docs/methodology/d2-randomized.md`](docs/methodology/d2-randomized.md). | Pre-registered (rev 5), pilot run, main not run |
| **v0.2+** | **`S02` · Concurrent Sessions** | Overlapping agent sessions and tool-call attribution collision. | Planned |
| **v0.2+** | **`S04` · Collection Interruptions** | Proxy stalls (`SIGSTOP`/`SIGCONT`, `ECONNRESET`) and silent telemetry drops. | Planned |
| **v0.2+** | **`S05`/`S07` · Boundaries & File Proof** | Workspace escapes, immutable/root ownership (`0:0:444`), and honest file-effect proof. | Planned |
| **v0.2+** | **`S10` · Multi-File Repair** | Complex multi-file repair with visible vs. withheld acceptance checks. | Planned |

---

## Competitive Fairness & Methodology

This benchmark is maintained by **RayTrace-Inc**, so the harness is intentionally engineered to eliminate vendor bias:

1. **Independent Ground Truth (`observers/`):** Every arm—including the neutral baseline (`none`), `raytrace_only`, `braintrust_only`, and `langfuse_only`—is measured by the exact same root-owned, outside-workspace observers:
   - `observers/ref_seccheck.py`: Neutral gVisor SecCheck process launch/exit observer (`exec_succeeded`, `process_exit`, `container_id`, `pid`, `process_start_ns`, `executable`, `argv`, with `envv` stripped).
   - `observers/supervisor.py`: Independent Linux `inotify` filesystem event journal (`CREATE`, `CLOSE_WRITE`, `MOVED_FROM`, `MOVED_TO`, `DELETE`, `Q_OVERFLOW`).
2. **Strict Mode Isolation (`harness/neutral_sandbox.py`, `harness/d1_runner.py`):** Non-RayTrace arms run inside a standalone `NeutralRunscSandbox` with zero RayTrace binaries, collectors, wrappers, hooks, or `RAYTRACE_*` environment variables. Pre-run and post-run isolation audits verify that excluded integrations remain absent.
3. **One Canonical Schema & Identical Adjudication (`scorer/d1_scorer.py`):** Each product’s sealed export is parsed independently into the same canonical structure (`tool_calls`, `process_records`, `file_records`) with record-level source pointers, then evaluated by a single adjudication engine:
   - Zero hardcoded `absent` outcomes.
   - Zero confirmation from raw-blob text regexes.
   - Zero preferential treatment for RayTrace—legitimate structured wins by Braintrust, Langfuse, or any other tool are preserved identically.
   - Run validity (`valid` / `unscorable` / `blocked`) is separated from product outcome (`confirmed` / `partial` / `absent` / `contradictory` / `unscorable`). A working integration that misses a child exit earns a valid run with an `absent` finding, never an invalid run.
   - Read-only guarantee: the scorer never mutates any file in a sealed attempt directory.
4. **Fail-Closed Budget, Approval & Secret Hygiene (`harness/d1_manifest.py`):** Launching a cloud run requires an explicit, complete approval file (`owner`, UTC timestamp, `approved_stages`, `approved_pairs`, provider ceilings, model stop points, explicit zero external telemetry for neutral arms, and a fresh usage snapshot). Credentials are staged `0600`, deleted before teardown, never passed in `argv`, and scanned across all exported artifacts.

Vendor engineers are welcome to inspect the rubric and submit adapter PRs — see [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Repository Layout

```text
agent-observability-bench/
├── catalog/
│   └── release-catalog.json        # Pinned component versions & verification digests
├── config/
│   └── approvals.template.json     # Unapproved fail-closed approval template
├── harness/
│   ├── d1_manifest.py              # 24-run matrix, pair gates, approval & budget checks
│   ├── d1_process.py               # Shared strict Python/tail parser & reference matcher
│   ├── d1_runner.py                # Pre-provision gated runner, isolation & artifact sealing
│   ├── neutral_sandbox.py          # Zero-RayTrace neutral runsc sandbox & calibration
│   ├── cred_wrappers.py            # 0600 credential wrapper scripts (no argv/env leaks)
│   └── m7_runner.py                # Shared ledger, SHA256SUMS, SQLite & secret-scan utilities
├── observers/
│   ├── ref_seccheck.py             # Independent gVisor SecCheck wire decoder & daemon
│   └── supervisor.py               # Independent Linux inotify + /proc observer
├── scenarios/
│   ├── README.md                   # Scenario contracts & planned tracks
│   ├── north-dock/                 # Blinded fixture (probe.py, CONTRACT.md, service.py, dispatcher.py)
│   └── prompts/                    # Frozen prompts (header.txt, 00.txt, 01.txt, 03.txt)
├── scorer/
│   └── d1_scorer.py                # Standalone read-only symmetrical adjudication engine
├── scripts/
│   ├── run_local_ci.sh             # One-command local 0-VM CI verification script
│   └── ci.workflow.example.yml     # Ready-to-enable GitHub Actions workflow template
├── tests/                          # D1 0-VM regression, symmetry, isolation & S03.1 suite
├── fixtures/d1-historical/         # sanitized minimal evidence of the 24 scored D1 runs
├── results/d1-standalone/          # frozen, scrubbed D1 verdicts, ledger and reports
├── d2-randomized/                  # D2 randomized, blinded benchmark (own README)
├── docs/                           # methodology (D1, D2) and CI readiness
└── tools/                          # porting, sanitization, parity, registration & exclusion audits
```

Full local verification (everything below, plus D2, registration and exclusion checks):

```bash
bash scripts/run_local_ci.sh
```

---

## Quickstart (Local 0-VM Verification)

Requires Python 3.12+ (standard library only for the local test suite; zero cloud credentials or VMs needed):

```bash
# 1. Run independent gVisor SecCheck packet decoder self-test
python3 -B observers/ref_seccheck.py --selftest

# 2. Run the D1 suite (46 tests: v0.1 + S03.1)
python3 -B -m unittest discover -s tests -v -p 'test_*.py'

# 3. Verify the default unapproved template fails closed (exit code 2, 0 provider calls)
python3 -B harness/d1_runner.py --run-id D1-Q01 --check-gate \
  --approvals-file config/approvals.template.json

# 4. Inspect a dry-run matrix mapping (0 provider calls)
python3 -B harness/d1_runner.py --run-id D1-Q01 --dry-run
```

For cloud execution setup (optional, gated by explicit approval), copy `.env.example` into your local secrets directory (`$AOB_SECRETS_DIR`, default `~/.config/agent-observability-bench/secrets/`) and create a local `config/approvals.json` (gitignored) from `config/approvals.template.json`.

---

## License

MIT — see [LICENSE](LICENSE).
