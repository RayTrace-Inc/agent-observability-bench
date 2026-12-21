# Running This Benchmark on Another Observability Tool

Use this guide to evaluate any third-party coding-agent observability tool (OpenTelemetry collector, eBPF/Falco/Tetragon monitor, or an updated vendor plugin) against the exact same ground-truth scenarios in **D1** (fixed scenarios `S00`, `S01`, `S03`, `S03.1`) and/or **D2** (randomized, blinded 4-family validation).

## Step 1 — Add an Isolated Execution Arm

Every non-RayTrace tool runs inside `NeutralRunscSandbox` with zero RayTrace binaries, collectors, wrappers, hooks, or `RAYTRACE_*` environment variables.

- **D1 (`harness/`):**
  1. Register your mode name (for example `mytool_only`) in `harness/d1_manifest.py` and add its pinned version + digest in `catalog/release-catalog.json`.
  2. Wire installation, credential staging, pre-run/post-run isolation audits, and read-only export capture in `harness/d1_runner.py`.
  3. Stage API keys via `harness/cred_wrappers.py` (`0600` files deleted before teardown—never pass secrets in `argv` or committed files).
- **D2 (`d2-randomized/`):**
  1. Register the arm in `d2-randomized/d2/plan.py` and `d2-randomized/d2/runner.py`, and pin its version in `d2-randomized/catalog/release-catalog.json`.
  2. Because D2 hash-verifies every frozen harness/scorer file against `d2-randomized/prereg/manifest.json`, adding a new D2 arm requires cutting a new pre-registration revision (`d2-randomized/d2/prereg.py`) rather than mutating the historical revision 5 manifest.

## Step 2 — Write a Stage A Structured Extractor

Stage A is **parse-only**: it reads one product’s sealed export directory and emits the shared canonical schema without opening ground-truth files (`ref_processes.jsonl`, `observer_journal.jsonl`, `plan.json`).

```json
{
  "export_usable": true,
  "reason": "ok",
  "tool_calls": {
    "toolu_01...": {
      "call_id": "toolu_01...",
      "tool_name": "Bash",
      "command": "python3 -B /workspace/probe_d2.py check t000001 2>&1 | tail -n 2",
      "source_pointer": "mytool_export.json:spans[4]"
    }
  },
  "process_records": [
    {
      "pid": 94,
      "start_time_ns": "1797831324845487073",
      "executable": "/usr/bin/python3",
      "argv": ["python3", "-B", "/workspace/probe_d2.py", "check", "t000001"],
      "exit_code": 3,
      "tool_call_id": "toolu_01...",
      "source_pointer": "mytool_export.json:processes[12]"
    }
  ],
  "file_records": [
    {
      "path": "lab-out/t000001.new",
      "dest_path": null,
      "operation": "create",
      "pid": 171,
      "start_time_ns": "1797830161370306979",
      "tool_call_id": "toolu_01...",
      "certainty": "confirmed",
      "candidate_pids": [171],
      "source_pointer": "mytool_export.json:files[3]"
    }
  ]
}
```

- **D1:** Add your extractor function to `scorer/d1_scorer.py`.
- **D2:** Register your extractor in `NORMALIZERS` inside `d2-randomized/d2/claims.py` and add your vendor name to `_PRODUCT_TERMS_RE` so `blind()` strips product-identifying strings and replaces `source_pointer` values with opaque `p0001` IDs before Stage B adjudication (`d2-randomized/d2/adjudicator.py`).
- **Ambiguous ownership rule:** If your tool observes a file mutation without a unique owning PID, emit `"certainty": "one_of"` with all `"candidate_pids"` listed. Never invent a single owner from heuristics or ground truth.

## Step 3 — Add Symmetry & Blinding Tests (0-VM)

Before provisioning any VM, prove your extractor behaves symmetrically with every other arm using synthetic sealed exports:

- **D1 tests (`tests/`):** Cover positive win (`confirmed`), valid miss (`absent` with `valid` run), unattributed exit (`partial`), wrong/swapped `tool_call_id` (`contradictory`), raw-text regex trap (`"exit 7"` in stdout → `absent`), and path traversal rejection (`../`).
- **D2 tests (`d2-randomized/tests/`):** Add an export writer in `d2-randomized/tests/export_writers.py` and symmetry + blinding cases in `d2-randomized/tests/test_symmetry.py`, verifying `claims.assert_blind()` passes with zero product name leakage.

## Step 4 — Verify Locally, Then Run Gated Cloud Trials

### 1. Run full 0-VM local CI (Python 3.12+ stdlib only)

```bash
bash scripts/run_local_ci.sh
```

### 2. Optional: local Linux / Lima gVisor end-to-end check

```bash
cd d2-randomized
python3 -B tests/local_gvisor/run_local_e2e.py
```

### 3. Optional: run gated cloud trials (E2B / Modal)

Copy `.env.example` into your local secrets directory (`$AOB_SECRETS_DIR`, default `~/.config/agent-observability-bench/secrets/`), create a local gitignored `config/approvals.json` from `config/approvals.template.json` (or `d2-randomized/config/approvals.template.json`), verify `--check-gate`, and run one trial at a time:

```bash
# D1 gate check & single-run execution
python3 -B harness/d1_runner.py --run-id <RUN_ID> --check-gate --approvals-file config/approvals.json
python3 -B harness/d1_runner.py --run-id <RUN_ID> --approvals-file config/approvals.json

# D2 gate check & single-trial execution (under your new registration revision)
cd d2-randomized
python3 -B -m d2.runner --trial <TRIAL_ID> --check-gate
python3 -B -m d2.runner --trial <TRIAL_ID>
```

### 4. Exclusion audit before opening a PR

```bash
python3 -B tools/audit_exclusions.py
```
