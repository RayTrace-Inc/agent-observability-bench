# Reproducibility Guide (`v1.0.0`)

Every published D1 (`40` runs) and D2 (`240` main trials, `1,911` events, `48` Codex review trials, `576`-row statistical supplement) result can be independently verified offline from a fresh checkout using **Python 3.12+ standard library only**—no network access, cloud accounts, Claude subscription, or vendor credentials required.

## 1. Quickstart (Fetch Once, Verify Offline)

The packaged dataset archive (`aob-datasets-v1.0.0.tar.gz`, **3.07 MB** compressed) is pinned by SHA-256 in [`datasets/RELEASE_MANIFEST.json`](../datasets/RELEASE_MANIFEST.json). Download once with `--download` (or supply a pre-downloaded local tarball with `--archive <PATH>`), then run offline anytime:

```bash
git clone https://github.com/RayTrace-Inc/agent-observability-bench.git
cd agent-observability-bench
python3 scripts/reproduce.py --download --all   # fetch 3.07 MB archive, verify SHA-256, unpack & score
python3 scripts/reproduce.py --all              # 100% offline thereafter (zero network)
```

Typical runtime on a laptop: **~25–30 seconds** (including all 2,000-replicate cluster bootstraps across 576 supplement rows).

## 2. All CLI Modes

```bash
python3 scripts/reproduce.py --download --all             # Download & SHA-256 verify archive, then run --all
python3 scripts/reproduce.py --archive <TAR_GZ> --all     # Verify & unpack a local archive (zero network)
python3 scripts/reproduce.py --all                        # Full D1 + D2 + Codex + 576-row supplement (offline)
python3 scripts/reproduce.py --d1                         # D1 only (32 standalone + 8 combined)
python3 scripts/reproduce.py --d2                         # D2 only (240 main trials + 48 Codex + 576-row stats)
python3 scripts/reproduce.py --trial D2-M026              # Inspect and verify a single trial
python3 scripts/reproduce.py --product raytrace           # Filter to one arm (raytrace|braintrust|langfuse|none)
python3 scripts/reproduce.py --metric failure-detection   # Focus output on one D2 headline metric
python3 scripts/reproduce.py --verify-integrity           # SHA256SUMS + methodology registration only
python3 scripts/reproduce.py --all --format html --out report.html
python3 scripts/reproduce.py --all --format json --out report.json
python3 scripts/reproduce.py --all --format csv  --out report.csv
```

> **Partial-scope safeguard:** Only `--all` may print `REPRODUCTION_SUCCESS`. Every partial selection (`--d1`, `--d2`, `--trial`, `--product`, `--metric`, `--verify-integrity`) prints `SCOPE_VERIFIED (<scope>)` and never prints `REPRODUCTION_SUCCESS`.

## 3. Strict 5-Step Execution Order

`scripts/reproduce.py` enforces strict input/expected-output separation:

1. **Integrity first:** Verify every file in `datasets/d1-v1/SHA256SUMS` and `datasets/d2-v1/SHA256SUMS` (rejecting missing, extra, duplicate, or altered files) and run `tools/verify_registration.py` to confirm frozen scoring rules match the pre-registered manifest chain.
2. **Load inputs only:** Load frozen scoring criteria, normalized Stage A product claims, and independent ground-truth bundles without opening `expected-results/`.
3. **Score & aggregate:** Run the frozen D1 scorer (`scorer/d1_scorer.py`), D2 Stage B adjudicator (`d2-randomized/d2/adjudicator.py`), and D2 statistical engine (`scripts/repro_stats.py`) from scratch.
4. **Compare against expected:** Only after scoring completes, load `expected-results/` and `statistics/` and assert zero discrepancies on every verdict, phantom count, Codex entry, headline metric, and 576-row supplement row.
5. **Report:** Emit text, JSON, CSV, or HTML summary naming the exact scope verified.

## 4. Exit Codes

| Exit code | Meaning |
|---:|---|
| `0` | Complete success for the selected scope |
| `1` | Unexpected execution failure |
| `2` | Missing or invalid evidence (missing/duplicate/unregistered trial, missing event, unusable export, missing Codex entry) |
| `3` | Integrity verification failed (SHA-256 mismatch, extra unlisted file, altered scoring rule, or blinding violation) |
| `4` | Verdict or phantom mismatch (including unlawfully promoted `one_of` ownership) |
| `5` | Statistical mismatch (numerator, denominator, Wilson 95% interval, or 576-row supplement discrepancy) |

## 5. Additional Local Checks & Live Execution Tiers

- **Full 0-VM unit & negative test suite (`169` tests):**
  ```bash
  bash scripts/run_local_ci.sh
  # Expected final line: ALL_LOCAL_CI_CHECKS_PASSED
  ```
- **Six standalone worked evidence cases (offline):**
  ```bash
  for f in examples/evidence/*/reproduce.py; do python3 -B "$f"; done
  ```
- **Optional local Lima/gVisor E2E (no cloud accounts required):** Requires `limactl`, running Lima VM `raytace-gvisor`, pinned `/usr/local/bin/runsc` (`20260817.0`), `python3`, and passwordless `sudo`:
  ```bash
  (cd d2-randomized && python3 -B tests/local_gvisor/run_local_e2e.py)
  ```
- **Fresh live cloud trials (E2B / Modal):** See [running-your-tool.md](running-your-tool.md) for `$AOB_SECRETS_DIR` `0600` credential files, local gitignored `config/approvals.json`, and cutting a new pre-registration revision.
