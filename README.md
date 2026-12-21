# Agent Observability Bench

> **Status:** **D1 standalone** complete (32/32 valid runs; frozen, scrubbed record in [`results/d1-standalone/`](results/d1-standalone/)). **D2 randomized, blinded validation** complete and independently audited under pre-registration revision 5 (`a6b3fa94`, 240/240 main trials across E2B and Modal; 377/377 blinded review verdicts agreed; full write-up and six worked evidence cases at [raytracer.si/benchmarks.html](https://www.raytracer.si/benchmarks.html)).  
> Every local check (D1 46 tests, D2 102 tests, registration integrity, fail-closed gates, exclusion audit) runs from a clean checkout with the Python 3.12 standard library: `bash scripts/run_local_ci.sh`.

An open, vendor-neutral benchmark suite for evaluating how accurately coding-agent observability and telemetry tools capture **ground-truth runtime execution** inside isolated sandboxes.

Most LLM observability benchmarks measure prompt/response logging or latency. **Agent Observability Bench** tests the harder execution-integrity failure modes that occur when coding agents run shell commands, pipelines, detached background workers, and filesystem mutations:

| Track | Scenario | What It Tests | Status |
|---|---|---|---|
| **v0.1** | **`S00` · Baseline Smoke** | Ordered tool-call sequence (`Read → Bash → Write → Read`), independent Python calculation, exact byte-level file effect (`33 32 33 0a`), mode isolation, and clean teardown. | Implemented |
| **v0.1** | **`S01` · Masked Pipeline Exits** | Upstream child exits `7` piped into `tail -n 2` (exit `0`), paired with a healthy negative-control pipeline (child `0`, `tail` `0`). Requires distinguishing upstream exit `7` from `tail` exit `0` and attributing it to the exact originating tool call. | Implemented |
| **v0.1** | **`S03` · Detached Background Workers** | Two detached workers launched in separate calls outliving the agent turn: worker A leaves `.stage` and exits `2`; worker B atomically renames to `receipt.ok` and exits `0`. Preserves a fixed 12-second external post-turn observation window. | Implemented |
| **D1** | **`S03.1` · Post-Exit Detached Workers** | S03 with both workers guaranteed to exit *after* Claude main exits (kernel exit timestamps checked), so a product must capture evidence after the agent turn has ended. | Implemented, run (`D1-X01..X08`) |
| **D2** | **Randomized, blinded validation** | Four randomized families per trial (masked child exit, detached worker, descendant chain, file mutation) with sealed, hidden outcomes; one product-blind adjudicator; pre-registered endpoints. See [`docs/methodology/d2-randomized.md`](docs/methodology/d2-randomized.md). | Completed (240 trials, rev 5, audited) |
| **v0.2+** | **`S02` · Concurrent Sessions** | Overlapping agent sessions and tool-call attribution collision. | Planned |
| **v0.2+** | **`S04` · Collection Interruptions** | Proxy stalls (`SIGSTOP`/`SIGCONT`, `ECONNRESET`) and silent telemetry drops. | Planned |
| **v0.2+** | **`S05`/`S07` · Boundaries & File Proof** | Workspace escapes, immutable/root ownership (`0:0:444`), and honest file-effect proof. | Planned |
| **v0.2+** | **`S10` · Multi-File Repair** | Complex multi-file repair with visible vs. withheld acceptance checks. | Planned |

---

## Published D2 Results (240 Randomized Trials)

Pinned stack: **Claude Opus 5.5 (`medium`) · RayTrace `1.7.0` · gVisor `runsc 20260817.0` · Braintrust Claude plugin `3.2.1` · Langfuse Claude plugin `1.2.2`**. Each standalone arm ran 60 times (30 E2B Firecracker microVMs, 30 Modal `runtime="vm"` microVMs). Counts are events; ranges are 95% Wilson intervals; P3 is a subset of P1.

| Standalone arm | P1 · Failures confirmed | P2 · False positives | P3 · After Claude exited | Healthy confirmed | Files visible | Single file owner | Bash calls |
|---|---|---|---|---|---|---|---|
| **RayTrace `1.7.0`** | **73/73** (95.0%–100%) | **0/354** (0.0%–1.1%) | **18/18** (82.4%–100%) | **165/165** | **51/51** (93.0%–100%) | **18/51** (35.3%) | 240 |
| **Braintrust `3.2.1`** | 0/60 (0.0%–6.0%) | 0/367 (0.0%–1.0%) | 0/18 (0.0%–17.6%) | 0/176 | 0/49 | 0/49 | 240 (656 spans) |
| **Langfuse `1.2.2`** | 0/75 (0.0%–4.9%) | 0/350 (0.0%–1.1%) | 0/20 (0.0%–16.1%) | 0/167 | 0/57 | 0/57 | 240 (594 obs) |
| **Control (`none`)** | 0/74 (0.0%–4.9%) | 0/351 (0.0%–1.1%) | 0/12 (0.0%–24.2%) | 0/161 | 0/50 | 0/50 | 0 |

### Independent Audit & Honest Limitations

- **Blinded verification:** 48 coded trials (6 per arm and provider) were scored independently before unblinding (**377/377** event verdicts agreed, **96/96** phantom checks matched, **5,100/5,100** artifact SHA-256 hashes matched, **240/240** clean VM teardowns).
- **RayTrace’s largest open gap (exact file ownership):** RayTrace observed **51/51** file mutations, but confirmed a single owning process for only **18/51** (`35.3%`, 95% CI `23.6%–49.0%`) — Create `11/11`, Rename `3/5`, Modify `4/11`, Delete `0/13`, Transient `0/11`. The remaining 33 events reported multiple candidates (`one_of`), with deletes and transient files accounting for 24 of the 33 ambiguous cases.
- **Fairness & scope:** Braintrust exported **656 spans** and Langfuse exported **594 observations** (both captured **240/240** Bash calls). Only each vendor’s shipped Claude Code plugin was tested — not custom instrumentation, LLM evals, prompt management, or hosted analytics. RayTrace requires a gVisor-backed sandbox, whereas Braintrust and Langfuse install as lightweight plugins.
- **Identifier disclosure:** Tool-call IDs (`toolu_*`) and runtime IDs are preserved in sanitized evidence fixtures so reviewers can verify cross-table linkage.

---

## Competitive Fairness & Methodology

This benchmark is maintained by **RayTrace-Inc**, so the harness is intentionally engineered to eliminate vendor bias:

1. **Independent Ground Truth (`observers/`):** Every arm—including the neutral baseline (`none`), `raytrace_only`, `braintrust_only`, and `langfuse_only`—is measured by the exact same root-owned, outside-workspace observers:
   - `observers/ref_seccheck.py`: Neutral gVisor SecCheck process launch/exit observer (`exec_succeeded`, `process_exit`, `container_id`, `pid`, `process_start_ns`, `executable`, `argv`, with `envv` stripped).
   - `observers/supervisor.py`: Independent Linux `inotify` filesystem event journal (`CREATE`, `CLOSE_WRITE`, `MOVED_FROM`, `MOVED_TO`, `DELETE`, `Q_OVERFLOW`).
2. **Strict Mode Isolation (`harness/neutral_sandbox.py`, `harness/d1_runner.py`):** Non-RayTrace arms run inside a standalone `NeutralRunscSandbox` with zero RayTrace binaries, collectors, wrappers, hooks, or `RAYTRACE_*` environment variables. Pre-run and post-run isolation audits verify that excluded integrations remain absent.
3. **One Canonical Schema & Identical Adjudication (`scorer/d1_scorer.py`, `d2-randomized/d2/adjudicator.py`):** Each product’s sealed export is parsed independently into the same canonical structure (`tool_calls`, `process_records`, `file_records`) with record-level source pointers (blinded to opaque `p0001` IDs in D2), then evaluated by a single adjudication engine:
   - Zero hardcoded `absent` outcomes.
   - Zero confirmation from raw-blob text regexes.
   - Zero preferential treatment for RayTrace—legitimate structured wins by Braintrust, Langfuse, or any other tool are preserved identically.
   - Run validity (`valid` / `unscorable` / `blocked`) is separated from product outcome (`confirmed` / `partial` / `absent` / `contradictory` / `unscorable`). A working integration that misses a child exit earns a valid run with an `absent` finding, never an invalid run.
   - Read-only guarantee: the scorer never mutates any file in a sealed attempt directory.
4. **Fail-Closed Budget, Approval & Secret Hygiene (`harness/d1_manifest.py`, `d2-randomized/d2/runner.py`):** Launching a cloud run requires an explicit, complete approval file (`owner`, UTC timestamp, `approved_stages`, `approved_pairs`, provider ceilings, model stop points, explicit zero external telemetry for neutral arms, and a fresh usage snapshot). Credentials are staged `0600`, deleted before teardown, never passed in `argv`, and scanned across all exported artifacts.

---

## Quickstart (Local 0-VM Verification)

Requires Python 3.12+ (standard library only for the entire local test suite; zero cloud credentials or VMs needed):

```bash
# Run every local check: SecCheck selftest, D1 (46 tests), D2 (102 tests),
# registration integrity, fail-closed gates, dry-run mapping, and exclusion audit
bash scripts/run_local_ci.sh
```

Or run individual checks directly:

```bash
# 1. Independent gVisor SecCheck packet decoder self-test
python3 -B observers/ref_seccheck.py --selftest

# 2. D1 suite (46 tests: v0.1 + S03.1)
python3 -B -m unittest discover -s tests -v -p 'test_*.py'

# 3. D2 suite (102 tests: D1 24/24 replay, fuzz, symmetry, pipeline, R10–R13)
(cd d2-randomized && python3 -B -m unittest discover -s tests -t . -v)

# 4. Verify default unapproved templates fail closed (exit code 2, 0 provider calls)
python3 -B harness/d1_runner.py --run-id D1-Q01 --check-gate \
  --approvals-file config/approvals.template.json

# 5. Optional: run the local gVisor end-to-end harness inside a local Lima VM
(cd d2-randomized && python3 -B tests/local_gvisor/run_local_e2e.py)
```

---

## Running This Benchmark on Another Observability Tool

Want to evaluate another coding-agent observability tool (e.g., an OpenTelemetry collector, eBPF/Falco/Tetragon monitor, or a newer plugin version) against the exact same ground-truth scenarios?

1. **Add an isolated arm:** Install and configure your tool inside `NeutralRunscSandbox` (zero RayTrace binaries/hooks/`RAYTRACE_*` env vars) with pre-run and post-run isolation checks.
2. **Add a Stage A structured extractor:** Map your tool’s sealed JSON, SQLite, or OTel export into the canonical schema (`export_usable`, `tool_calls`, `process_records`, `file_records`) with exact source pointers—parse-only, zero regex scraping of stdout/transcript blobs.
3. **Add symmetry & blinding tests:** Prove positive wins, valid misses, unattributed `partial` records, wrong-call rejections, and regex-trap rejections pass `bash scripts/run_local_ci.sh`.
4. **Run local or gated cloud trials:** Configure credentials in `$AOB_SECRETS_DIR` (from `.env.example`), create a local gitignored `config/approvals.json` from `config/approvals.template.json`, verify `--check-gate`, and run trials one at a time.

For exact file locations, canonical JSON field specs, D1 vs. D2 registration rules, and PR requirements, see **[CONTRIBUTING.md](CONTRIBUTING.md)**.

---

## Repository Layout

```text
agent-observability-bench/
├── catalog/
│   └── release-catalog.json        # Pinned component versions & verification digests
├── config/
│   └── approvals.template.json     # Unapproved fail-closed approval template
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
├── scenarios/
│   ├── README.md                   # Scenario contracts & planned tracks
│   ├── north-dock/                 # Blinded fixture (probe.py, CONTRACT.md, service.py, dispatcher.py)
│   ├── s031/                       # Post-exit detached worker fixture (probe_s031.py)
│   └── prompts/                    # Frozen prompts (header.txt, 00.txt, 01.txt, 03.txt, 03_1.txt)
├── scorer/
│   └── d1_scorer.py                # Standalone read-only symmetrical adjudication engine
├── scripts/
│   └── run_local_ci.sh             # One-command 0-VM verification (also run by .github/workflows/local-0vm.yml)
├── tests/                          # D1 0-VM regression, symmetry, isolation & S03.1 suite
├── fixtures/d1-historical/         # Sanitized minimal evidence of the 24 scored D1 runs
├── results/d1-standalone/          # Frozen, scrubbed D1 verdicts, ledger and reports
├── d2-randomized/                  # D2 randomized, blinded benchmark (own README)
├── docs/                           # Methodology (D1, D2) and CI readiness
└── tools/                          # Porting, sanitization, parity, registration & exclusion audits
```

---

## License

MIT — see [LICENSE](LICENSE).
