# Running This Benchmark on Another Observability Tool

Use this guide to evaluate any third-party coding-agent observability tool (OpenTelemetry collector, eBPF/Falco/Tetragon monitor, or an updated vendor plugin) against the exact same ground-truth scenarios in **D1** (fixed scenarios `S00`, `S01`, `S03`, `S03.1`) and/or **D2** (randomized, blinded 4-family validation).

> **Executable reference included:** Start with [`examples/reference_adapter/`](../examples/reference_adapter/) (`adapter.py`, `sample_export.json`) and [`tests/test_reference_adapter.py`](../tests/test_reference_adapter.py) to see a complete working Stage A adapter validated end-to-end against D2 blinding (`d2.claims`) and Stage B adjudication (`d2.adjudicator`).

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

Stage A is **parse-only**: it reads one product’s sealed export directory and emits the canonical claims schema consumed by `d2.claims.reconcile_process_identity()`, `d2.claims.blind()`, and `d2.adjudicator.adjudicate()`, without ever opening ground-truth files (`ref_processes.jsonl`, `observer_journal.jsonl`, `plan.json`).

### Canonical D2 Stage A Claims Schema (Pre-Blinding)

```json
{
  "export_usable": true,
  "reason": "ok",
  "tool_calls": {
    "toolu_01RefF1Check": {
      "call_id": "toolu_01RefF1Check",
      "tool_name": "Bash",
      "command": "python3 -B /workspace/probe_d2.py check tA00001 || true",
      "error": null,
      "pointer": "sample_export.json#spans[0]:id=sp_01"
    }
  },
  "process_records": [
    {
      "executable": "/usr/bin/python3",
      "argv": ["python3", "-B", "/workspace/probe_d2.py", "check", "tA00001"],
      "pid": 101,
      "process_start_ns": 1797831324845487073,
      "exit_code": 7,
      "attributed_call_id": "toolu_01RefF1Check",
      "attributed_call_command": "python3 -B /workspace/probe_d2.py check tA00001 || true",
      "observed_ns": 1797831324945487073,
      "identity_from_record": [],
      "pointer": "sample_export.json#processes[0]:id=pr_01"
    }
  ],
  "file_records": [
    {
      "path": "/workspace/lab-out/tC00003.new",
      "dest_path": null,
      "source_path": null,
      "effect": "created",
      "operation": "openat",
      "watcher_events": ["create", "close_write"],
      "pid": 104,
      "process_start_ns": 1797831327845487073,
      "certainty": "confirmed",
      "candidate_pids": [104],
      "sha256": "abababababababababababababababababababababababababababababababab",
      "attributed_call_id": "toolu_01RefF4Create",
      "first_ns": 1797831327885487073,
      "last_ns": 1797831327905487073,
      "pointer": "sample_export.json#files[0]:id=fi_01"
    }
  ]
}
```

Key schema details enforced by `d2-randomized/d2/claims.py` and `d2-randomized/d2/adjudicator.py`:

- **Pointers (`pointer`):** Every tool call, process record, and file record carries a `pointer` string (never `source_pointer`). `d2.claims.blind()` replaces every `pointer` with an opaque ID (`p0001`, `p0002`, …) and writes the real pointers to a sealed sidecar.
- **Process identity (`pid`, `process_start_ns`):** Integer PID and nanosecond start timestamp (`int | null`). `d2.claims.reconcile_process_identity()` merges records sharing the exact `(pid, process_start_ns)` pair only when every record in that lifetime agrees.
- **Process attribution (`attributed_call_id`, `attributed_call_command`):** Must link to a real Bash `call_id` present in the sealed Claude transcript. Unknown or swapped IDs are scored `contradictory`.
- **File operations (`effect`, `operation`, `watcher_events`, `dest_path`, `source_path`):** `effect` holds the canonical state verb (`"created"`, `"written"`, `"modified"`, `"renamed"`, `"deleted"`, `"removed"`), `operation` holds the syscall name (`"openat"`, `"write"`, `"rename"`, `"unlink"`, etc.), and `watcher_events` lists optional filesystem watcher events (`"create"`, `"close_write"`, `"modify"`, `"delete"`). Renames use `source_path` / `dest_path`.
- **Ambiguous ownership rule (`certainty`, `candidate_pids`):** Emit `"certainty": "confirmed"` only when your tool identifies a unique owning process; if multiple candidate PIDs exist, emit `"certainty": "one_of"` with all `"candidate_pids"` listed (otherwise `"unattributed"`). Stage B strictly refuses to promote `one_of` to `confirmed_single_owner`.
- **Revision 4 supplement fields (`observed_ns`, `identity_from_record`, `dest_path`, `source_path`, `first_ns`, `last_ns`):** Populated before blinding via `SUPPLEMENTS`.

### Registering in Both `NORMALIZERS` and `SUPPLEMENTS`

- **D1 (`scorer/d1_scorer.py`):** Add your extractor function and wire it for your mode.
- **D2 (`d2-randomized/d2/claims.py`):** `claims.normalize(art_dir, arm, revision=4)` executes **both** registries in order—`raw = NORMALIZERS[arm](art_dir)` followed by `SUPPLEMENTS[arm](art_dir, raw)` (for `revision >= 4` when `export_usable` is `True`), then `reconcile_process_identity(raw)` and `blind(raw)`. Omitting your arm from `SUPPLEMENTS` raises `KeyError`.

```python
# d2-randomized/d2/claims.py
NORMALIZERS["mytool_only"] = extract_mytool_export

# Register a supplement hook that populates Revision 4 fields from the native export
# (using _supplement_process / _supplement_file), or a no-op lambda if your normalizer
# already emits dest_path, source_path, first_ns, last_ns, observed_ns, and
# identity_from_record directly:
SUPPLEMENTS["mytool_only"] = supplement_mytool_export
```

Also add your product/vendor name to `_PRODUCT_TERMS_RE` in `d2-randomized/d2/claims.py` so `blind()` redacts any product-identifying strings and `assert_blind()` verifies zero leakage before Stage B adjudication.

## Step 3 — Run the Reference Adapter & Add Symmetry Tests (0-VM)

Run the included reference adapter and its 8 regression tests directly from the **repository root** (Python 3.12+ stdlib only):

```bash
# Score examples/reference_adapter/sample_export.json through real D2 blinding + adjudication
python3 -B examples/reference_adapter/adapter.py

# Run the reference adapter regression suite (correct attribution, ambiguous one_of,
# missing evidence + raw-text regex trap, swapped/unknown call ID, PID reuse, wrong exit code)
python3 -B -m unittest -v tests/test_reference_adapter.py
```

When adding a real tool integration, add symmetric tests before provisioning any VM:

- **D1 / adapter tests (`tests/`):** Cover correct attribution (`confirmed`), valid miss (`absent` with `valid` run), ambiguous file ownership (`ambiguous_candidate`), raw-text regex trap (`"exit 7"` in stdout → `absent`), swapped/unknown `tool_call_id` (`contradictory`), PID reuse start-time mismatch (`contradictory`), wrong exit code (`contradictory`), and path traversal rejection (`../`).
- **D2 tests (`d2-randomized/tests/`):** Add an export writer in `d2-randomized/tests/export_writers.py` and symmetry + blinding cases in `d2-randomized/tests/test_symmetry.py`, verifying `claims.assert_blind()` passes with zero product name leakage.

## Step 4 — Verify Locally, Then Run Gated Cloud Trials

All commands below assume your working directory is the **repository root** (`agent-observability-bench/`). Subshells `(cd d2-randomized && ...)` are used where D2 expects its own directory.

### 1. Run full 0-VM local CI (Python 3.12+ stdlib only)

```bash
bash scripts/run_local_ci.sh
```

A clean run ends with:

```text
ALL_LOCAL_CI_CHECKS_PASSED
```

### 2. Optional: local Linux / Lima gVisor end-to-end check

**Prerequisites (controller host + Lima VM):**

- `limactl` installed on the host.
- A running Linux Lima VM named **`raytace-gvisor`** (`VM = "raytace-gvisor"` in `d2-randomized/tests/local_gvisor/run_local_e2e.py`).
- Pinned gVisor binary installed at `/usr/local/bin/runsc` (`runsc 20260817.0`).
- `python3` and passwordless `sudo` inside the VM (the script runs `limactl shell raytace-gvisor -- sudo python3 ...`).

Run from the repository root:

```bash
(cd d2-randomized && python3 -B tests/local_gvisor/run_local_e2e.py)
```

### 3. Optional: run gated cloud trials (E2B / Modal)

**Credential files (`$AOB_SECRETS_DIR`, default `~/.config/agent-observability-bench/secrets`):**

Create the secrets directory with `chmod 700` and populate only the `chmod 600` provider/vendor files needed for your run (see [`.env.example`](../.env.example); never commit populated files):

| File (`0600`) | Required variables | Notes |
|---|---|---|
| `claude.env` | `CLAUDE_CODE_OAUTH_TOKEN=...` | Required for live Claude Code runs (`ANTHROPIC_API_KEY` fallback is prohibited). |
| `e2b.env` | `E2B_API_KEY=...` | Required for E2B Firecracker microVM runs. |
| `modal.env` | `MODAL_TOKEN_ID=...`, `MODAL_TOKEN_SECRET=...` | Required for Modal `runtime="vm"` microVM runs; also set `AOB_MODAL_APP` in your environment. |
| `braintrust.env` | `BRAINTRUST_API_KEY=...` | Required only for `braintrust_only` runs. |
| `langfuse.env` | `LANGFUSE_PUBLIC_KEY=...`, `LANGFUSE_SECRET_KEY=...`, `LANGFUSE_HOST=...` | Required only for `langfuse_only` runs. |

Create a local gitignored `config/approvals.json` from `config/approvals.template.json` (or `d2-randomized/config/approvals.json` from `d2-randomized/config/approvals.template.json`), verify `--check-gate`, and run one trial at a time from the repository root:

```bash
# D1 gate check & single-run execution
python3 -B harness/d1_runner.py --run-id <RUN_ID> --check-gate --approvals-file config/approvals.json
python3 -B harness/d1_runner.py --run-id <RUN_ID> --approvals-file config/approvals.json

# D2 gate check & single-trial execution (requires a new pre-registration revision in d2-randomized/)
(cd d2-randomized && python3 -B -m d2.runner --trial <TRIAL_ID> --check-gate)
(cd d2-randomized && python3 -B -m d2.runner --trial <TRIAL_ID>)
```

### 4. Exclusion audit before opening a PR

Run from the repository root:

```bash
python3 -B tools/audit_exclusions.py
```
