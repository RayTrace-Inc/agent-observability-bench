#!/usr/bin/env bash
# Local 0-VM verification: no network, no credentials, no provider calls. Python 3.12 stdlib only.
set -euo pipefail

cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"

echo "=== 1. Observer SecCheck wire decoder selftest ==="
"$PY" -B observers/ref_seccheck.py --selftest

echo "=== 2. D1 suite (v0.1 + S03.1; S03 replay on sanitized fixtures) ==="
"$PY" -B -m unittest discover -s tests -p 'test_*.py'

echo "=== 3. D2 suite (D1 24/24 replay, fuzz, symmetry, pipeline, audit regressions) ==="
(cd d2-randomized && "$PY" -B -m unittest discover -s tests -t . -p 'test_*.py')

echo "=== 4. D2 registration integrity (manifest chain, ledger, sanitization record) ==="
"$PY" -B tools/verify_registration.py > /dev/null
echo "registration verified"

echo "=== 5. Default unapproved gates fail closed (rc=2, 0 provider calls) ==="
for run in D1-Q01 D1-X01; do
  rc=0
  "$PY" -B harness/d1_runner.py --run-id "$run" --check-gate \
    --approvals-file config/approvals.template.json > /dev/null || rc=$?
  test "$rc" -eq 2
done
rc=0
(cd d2-randomized && "$PY" -B -m d2.runner --trial D2-M001 --check-gate > /dev/null) || rc=$?
test "$rc" -eq 2
echo "D1 and D2 gates exited rc=2 (fail-closed verified)"

echo "=== 6. Dry-run matrix mapping (0 provider calls) ==="
"$PY" -B harness/d1_runner.py --run-id D1-Q01 --dry-run > /dev/null
"$PY" -B harness/d1_runner.py --run-id D1-X01 --dry-run > /dev/null
echo "dry-run mapping verified"

echo "=== 7. Exclusion audit (credentials, personal data, sealed and raw material) ==="
# Operators also run it with --private-terms --secret-values "$AOB_SECRETS_DIR" locally (docs/ci.md).
"$PY" -B tools/audit_exclusions.py > /dev/null
echo "exclusion audit clean"
echo "ALL_LOCAL_CI_CHECKS_PASSED"
