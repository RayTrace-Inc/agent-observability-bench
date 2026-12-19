#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

echo "=== 1. Observer SecCheck Wire Decoder Selftest ==="
python3 -B observers/ref_seccheck.py --selftest

echo "=== 2. Full 0-VM Regression & Symmetry Suite ==="
python3 -B -m unittest discover -s tests -v -p 'test_*.py'

echo "=== 3. Default Unapproved Gate Fails Closed (rc=2) ==="
rc=0
python3 -B harness/d1_runner.py --run-id D1-Q01 --check-gate \
  --approvals-file config/approvals.template.json > /tmp/aob-blocked.json || rc=$?
test "$rc" -eq 2
echo "Default gate exited rc=2 (fail-closed verified)."

echo "=== 4. Dry-Run Matrix Mapping (0 Provider Calls) ==="
python3 -B harness/d1_runner.py --run-id D1-Q01 --dry-run >/dev/null
echo "Dry-run mapping verified."

echo "=== 5. Hygiene Check (Zero Personal Paths or Real Secrets) ==="
! grep -rnE "piyush|Piyush_workspace|Downloads/(claude|e2b|modal|braintrust|langfuse)\.env|raytrace-m71-d1-work|sk-ant-(api|oat)[0-9]{2}-|sk-lf-[0-9a-f]{8}-[0-9a-f]{4}-|gh[po]_[A-Za-z0-9]{20,}|e2b_[A-Za-z0-9]{20,}" \
  catalog/ config/ harness/ observers/ scenarios/ scorer/ tests/ README.md CONTRIBUTING.md
echo "ALL_LOCAL_CI_CHECKS_PASSED"
