# Release Policy & Challenging Results

## 1. Frozen Historical Evidence Policy

- Historical experiment datasets (`d1-v1`, `d2-v1`), pre-registration criteria (`prereg/criteria*.md`), manifest chains (`v1` → `v6`), and historical verdicts are **immutable** once published under a tagged release (`v1.0.0`).
- New benchmark phases (such as `D3`), new scenarios (`v0.2+`), updated product versions, or newly added third-party tools must be packaged under a **new pre-registration revision and versioned dataset directory**—never by mutating historical `d1-v1` or `d2-v1` verdicts.

## 2. Release Verification Requirements

Before tagging any release:
1. `bash scripts/run_local_ci.sh` passes with `ALL_LOCAL_CI_CHECKS_PASSED` (all existing and new regression/negative tests passing).
2. `python3 scripts/reproduce.py --all` passes offline with `REPRODUCTION_SUCCESS` and `0` discrepancies across D1 (`40` runs), D2 (`240` main trials, `1,911` events), Codex (`48` trials, `377` verdicts, `96` phantoms), and the `576`-row statistical supplement.
3. All 6 worked evidence examples (`examples/evidence/01..06/reproduce.py`) pass offline.
4. `tools/audit_exclusions.py` and `tools/sanitize/scan_public_dataset.py` return **0 findings** across all repository files, packaged datasets, and worked examples.
5. An independent clean-workspace audit verifies offline reproduction from release-candidate artifacts alone.

## 3. How Vendors & Researchers Can Challenge Results or Submit Corrections

We explicitly welcome challenges, bug reports, parser improvements, and updated vendor integrations:

1. **Disputing a historical verdict or calculation:**
   - Run `python3 scripts/reproduce.py --trial <TRIAL_ID> --format json` (or inspect `datasets/d2-v1/` and `examples/evidence/`).
   - Open a GitHub Issue on `RayTrace-Inc/agent-observability-bench` citing the exact `trial_id`, `event_id`, file path, and expected vs. observed behavior.
   - Confirmed scoring or reporting defects are documented transparently in a public erratum and fixed in the next pre-registration revision without silently rewriting historical records.
2. **Updating a vendor plugin or submitting a new tool adapter:**
   - Follow [running-your-tool.md](running-your-tool.md) and the executable [reference adapter](../examples/reference_adapter/) (`NORMALIZERS` + `SUPPLEMENTS` + blinding + 0-VM symmetry tests).
   - Open a PR demonstrating symmetric confirmation, missing-evidence handling, and negative-control rejection under `bash scripts/run_local_ci.sh`.
   - New vendor versions or custom instrumentation arms are evaluated under a new pre-registered run with pinned versions so historical baselines stay comparable.
