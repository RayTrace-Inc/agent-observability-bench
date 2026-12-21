# CI readiness

Every check that does not need a cloud provider runs from a clean checkout with the Python 3.12
standard library, no network, no credentials and no state outside the repository.

```bash
bash scripts/run_local_ci.sh          # PYTHON=... to choose the interpreter
```

| Step | What it proves | Time |
|---|---|---|
| SecCheck decoder selftest | the independent gVisor observer decodes exits and strips environments | <1 s |
| D1, reference adapter & core reproducibility suite (60 tests) | v0.1 readiness, repairs, M7 eligibility, S03.1 (incl. replay of the 8 historical S03 runs), 8 reference adapter tests, and 6 always-on R7 core/example/scanner tests (+ 10 full-dataset tampering & determinism tests run in `reproduce-d2.yml` after `--download`) | ~10 s |
| D2 suite (102 tests) | D1 24/24 historical replay, Stage A/B differential fuzz against the frozen D1 scorer, cross-format symmetry, pipeline commitments, pilot and audit regressions (R5–R13) | ~40 s |
| Registration integrity | 61 frozen files against manifest revision 5, manifest chain v1→v5, ledger, vendored D1 hashes, sanitization record | <1 s |
| Fail-closed gates | D1-Q01, D1-X01 and D2-M001 refuse to launch (exit 2) with the unapproved template / published tree | ~1 s |
| Dry-run mapping | matrix mapping without provider calls | <1 s |
| Exclusion audit | no sealed or raw material, credential shapes, home directories or personal e-mail in any tracked file | ~2 s |

`.github/workflows/` runs six automated workflows with read-only permissions and zero secrets:

- `local-0vm.yml`: runs `bash scripts/run_local_ci.sh` (`169` tests + registration + fail-closed gates + exclusion audit).
- `reproduce-d1.yml`: runs `python3 -B scripts/reproduce.py --d1`.
- `reproduce-d2.yml`: runs `python3 -B scripts/reproduce.py --d2` plus all 6 worked examples (`examples/evidence/*/reproduce.py`).
- `dataset-integrity.yml`: runs `python3 -B scripts/reproduce.py --verify-integrity`.
- `public-evidence-audit.yml`: runs `tools/audit_exclusions.py` and `tools/sanitize/scan_public_dataset.py` on `datasets/` and `examples/evidence/`.
- `release-verification.yml`: full end-to-end verification on version tags (`v*`) generating JSON/CSV/HTML reproduction artifacts.

## Operator-only checks (not in CI)

These need material that must never be in the repository:

```bash
# private names, logins, project and workspace names; literal credential values
python3 -B tools/audit_exclusions.py --private-terms --secret-values "$AOB_SECRETS_DIR"
# fixtures score exactly like the sealed originals
python3 -B tools/sanitize/parity.py --code-root d2-randomized --d1-work <D1 workspace> --d2-work <D2 workspace>
# the D1 harness is the layout port of the D1 workspace (both directions)
python3 -B tools/port/check_d1_port.py --d1-work <D1 workspace> [--reverse-s031 --base <rev>]
```

The private terms file and the sanitization salt live under
`~/.config/agent-observability-bench/` (mode 0600) and are never committed.

## Not covered by CI

* Cloud trials (E2B, Modal): gated by approvals, budget and the D2 registration; never in CI.
* `d2-randomized/tests/local_gvisor/`: needs a local Lima VM with the pinned `runsc`.
* `d2-randomized/d2/reanalysis.py` and pipeline scoring of new trials: need the operator's sealed
  material (`sealed/`), which is withheld by design.

## Known CI caveats

* The D2 suite takes ~40 s, dominated by the differential fuzz and pipeline integration tests.
* Inside the repository, D2's own `prereg.verify()` reports the six sanitized registered files
  as changed (by design, see `d2-randomized/README.md`); CI uses `tools/verify_registration.py`.
