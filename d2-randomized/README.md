# D2: randomized, blinded validation

D1 (32/32 valid runs, `results/d1-standalone/`) established that the harness measures what it
claims on fixed scenarios. D2 measures reliability: detection rates, false positives and false
negatives under randomized, hidden outcomes, scored by one adjudicator that cannot tell the
products apart. The methodology is in `../docs/methodology/d2-randomized.md`; the frozen scoring
rules are `prereg/criteria.md`.

**Status:** pre-registration revision 5 (manifest `a6b3fa94…`). The 16-trial pilot ran and is
scored under revision 2 (`scoring/pilot/`); revisions 3–5 repair measurement defects found by
the pilot, an independent audit and the review of revision 4 (R7–R13, `prereg/REVISION-3.md` to
`prereg/REVISION-5.md`), with read-only counterfactuals in `reports/rev4-pilot-reanalysis/` and
`reports/rev5-pilot-reanalysis/`. The **240-trial main experiment completed and passed independent blinded review**: execution ran
under revision 5 (`a6b3fa94`), after which **revision 6 (`df1c0508`)** removed trial identifiers
from the Codex review packet between primary scoring and independent review while leaving all
scoring definitions unchanged. **Codex** independently scored 48 coded trials (6 per arm and
provider) using a separate script against the shared normalized Stage A claims and supplied
reference truth (377/377 event verdicts agreed, 96/96 phantom counts matched, 5,100/5,100 artifact
hashes verified, 240/240 clean teardowns; summary in `../README.md`, audit disclosures in
`../docs/results.md`, and full web report at [raytracer.si/benchmarks.html](https://www.raytracer.si/benchmarks.html)).
This published tree preserves the frozen revision 5 pre-registration, pilot fixtures, and 102-test
local CI suite while withholding raw transcripts and sealed keys (see below).

## Layout

| Path | What |
|---|---|
| `d2/plan.py` | seeded plan generator, prompt, randomized block schedule |
| `d2/prereg.py` | freeze code and criteria, seal plans, commitments, spares |
| `d2/runner.py` | gated cloud runner (one trial per call) |
| `d2/truth.py` | ground truth from the independent observers, validity checks |
| `d2/claims.py` | Stage A: per-product parsing (frozen D1 extractors), revision 4 supplements, blinding |
| `d2/adjudicator.py` | Stage B: the single product-agnostic adjudicator |
| `d2/metrics.py` | P1/P2/P3 and secondary endpoints, Wilson intervals, trial-cluster bootstrap |
| `d2/seal.py` | encryption, commitments, phase order |
| `d2/pipeline.py` | claims → truth → primary → Codex packet → Codex commit → report |
| `d2/reanalysis.py` | read-only counterfactual pilot reanalysis (needs the sealed pilot, see below) |
| `fixture/d2/` | in-sandbox helper (no outcomes) and root plan server |
| `vendor_d1/` | frozen copies of the D1 controller, observer and fixtures, as registered |
| `prereg/` | criteria and manifests of every revision, schedule, commitments, revision notes, `SANITIZATION.json` |
| `ledger/` | append-only registration, phase-commitment, seal, attempt, reservation and usage ledgers |
| `scoring/pilot/` | committed pilot outputs: blinded claims, truth bundles, primary scores, results |
| `reports/` | local gVisor end-to-end evidence (revisions 2 and 3), pilot reanalyses |
| `fixtures/pilot-evidence/` | sanitized RayTrace exports of D2-P01, D2-P08, D2-P10 for the audit tests (R10–R13) |
| `tests/` | replay, differential fuzz, symmetry, components, pipeline integration, audit regressions |
| `tests/local_gvisor/` | end-to-end harness under the pinned runsc in a local Lima VM |

## Commands

Python 3.12, standard library only for every local test (see `../README.md`). Commands below run
from the **repository root** using subshells where `d2-randomized/` is the required working
directory:

```bash
(cd d2-randomized && python3 -B -m unittest discover -s tests -t . -v)  # 102 tests, no network, no credentials
python3 -B tools/verify_registration.py                                 # registration integrity of this tree
# Optional local gVisor E2E (requires limactl, running Lima VM `raytace-gvisor`,
# pinned `/usr/local/bin/runsc` 20260817.0, python3, and passwordless sudo):
(cd d2-randomized && python3 -B tests/local_gvisor/run_local_e2e.py)
```

`test_d1_replay.py` re-scores the 24 historical D1 runs from `../fixtures/d1-historical`
(override with `D1_ARTIFACTS=<sealed artifacts>`).

## What is not in this tree, and why

| Withheld | Why | Consequence |
|---|---|---|
| `sealed/` | encryption key, sealed plans and seeds of every unrun trial, Codex sample seed, pointer maps | the main experiment stays blinded; `pipeline` scoring steps and `reanalysis.py` need the operator's sealed material |
| `artifacts/`, `scoring/pilot/truth_raw/` | raw exports, Claude transcripts, reference-observer evidence | replaced for tests by the minimal sanitized fixtures above |
| `config/approvals.json` | the operator's live approvals | `config/approvals.template.json` documents the fields |

A few registered files were published with operator-specific paths, account names or fixture
locations replaced. Each is listed with its registered and published SHA-256 in
`prereg/SANITIZATION.json`; none changes a scoring rule. Because their bytes differ, D2's own
`prereg.verify()` reports them as changed inside this repository and the run gate stays closed:
**nothing can be launched from this tree** without a new registration revision.
`tools/verify_registration.py` verifies the published tree against the registration through that
record. The registered originals remain in the operator's private D2 workspace, which is the
audit reference.

Nothing runs in the cloud until `config/approvals.json` has `pilot_approved: true`; the main
240 trials additionally need `main_approved: true`, set only after independent review.
