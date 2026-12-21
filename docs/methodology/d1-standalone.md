# D1 methodology: standalone matrix and S03.1

D1 asks a narrow question on fixed scenarios: for a run measured by independent observers, which
execution facts does each product's own export contain, and are they correct?

## Matrix

| Stage | Scenario | Runs |
|---|---|---|
| Qualification | S00 baseline smoke | `D1-Q01..Q08` |
| S01 | masked pipeline exits (child exits 7 behind `tail -n 2`, plus a healthy control) | `D1-P01..P08` |
| S03 | two detached workers outliving the agent turn (stage file + exit 2; atomic rename + exit 0) | `D1-W01..W08` |
| S03.1 | S03 with both workers exiting after Claude main exits, enforced by kernel exit timestamps | `D1-X01..X08` |

Each stage runs every arm (`none`, `raytrace_only`, `braintrust_only`, `langfuse_only`) on E2B and
Modal. 33 attempts produced 32 valid runs: the first `D1-Q01` attempt was blocked by a provider
timeout and retried once. The owner accepted the result. Records: `results/d1-standalone/`.

## Measurement

* Ground truth comes only from observers every arm shares: gVisor SecCheck process lifecycle
  (`observers/ref_seccheck.py`) and an inotify/`/proc` supervisor (`observers/supervisor.py`).
* Non-RayTrace arms run in a neutral sandbox with no RayTrace binaries, hooks or environment;
  isolation is audited before and after each run.
* `scorer/d1_scorer.py` parses each export into one canonical structure and applies one
  adjudication. Run validity is reported separately from product outcome.
* Process events score `confirmed`, `partial`, `absent` or `contradictory`; file events score
  existence, operation and ownership separately, and ambiguous ownership is never promoted.

## S03.1

S03 could not tell whether a product captured a worker's exit after the agent turn ended: in all
eight S03 runs worker A exited before Claude main did. S03.1 (`scenarios/s031/probe_s031.py`,
prompt `03_1`) launches workers that exit only after Claude main's exit, and the validity gate
checks this from kernel timestamps. Replaying the eight historical S03 runs through the S03.1
gate rejects all eight (their workers exited before Claude), which is why S03.1 was run as its
own stage rather than re-scoring S03.

## Relationship to D2

D2 freezes this D1 code as registered (`d2-randomized/vendor_d1/`; two runner files are published
with operator paths removed, see `d2-randomized/prereg/SANITIZATION.json`) and uses its extractors
as Stage A, and its own scorer must agree with the frozen D1 scorer on all 24 historical
S01/S03/S03.1 runs (`d2-randomized/tests/test_d1_replay.py`, on `fixtures/d1-historical/`).
