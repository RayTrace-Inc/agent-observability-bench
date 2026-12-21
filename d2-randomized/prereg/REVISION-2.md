# Pre-registration revision 2 (2026-12-20)

Issued after the independent D2-0 review, before any trial ran. No cloud provisioning has occurred.

| | Revision 1 (preserved) | Revision 2 (current) |
|---|---|---|
| Manifest | `manifest.v1.json` sha256 `38224e35a46789b301e483023e2b51920a30d666c44413c0cef1e0a363c7784c` | `manifest.json` sha256 `f22aea9477c6dff178cd78265e8c1e1ab7b889e3295c492174380665324cf039` (supersedes v1) |
| Criteria | `criteria.v1.md` sha256 `ada6f778…b39f` | `criteria.md` sha256 `714cd161…94fe` |
| Plans, seeds, commitments, schedule | 296 sealed plans | unchanged (`commitments.json` `23ec952e…bd0c`, `schedule.json` `69209233…407a`) |

## Defects found by the review, and repairs

| # | Defect | Repair | Regression tests |
|---|---|---|---|
| R1 | Committed hashes were never re-checked, so claims or primary scores could be edited after commitment | Claims re-verified before truth unseal and primary scoring. `primary_scores.json` and every truth bundle are committed together and re-verified before the Codex packet, the Codex commit and the report. Modified, missing or unexpected files are rejected. | 6 |
| R2 | Validity reporting counted only completed attempts; crashes and teardown failures were invisible, and a ledger-invalid trial could still be scored | Every attempt is reported per arm in one category: crashed, teardown_failed, ledger_invalid, truth_invalid, export_unusable, scored. Scoring needs ledger AND independent truth validity AND a usable export. | 1 (multi-case) |
| R3 | The stop rule pooled all arms and ignored crashed attempts | 10% threshold enforced per arm once 3 main blocks are complete. Every attempt counts. | 3 |
| R4 | A Codex submission could be committed while missing trials or events | Commit refused unless it covers exactly the selected trials, every event, well-formed verdicts and phantom counts. The packet needs 6 scored trials per cell. | 3 |

All 13 regression tests failed on the revision-1 code (11 failures; the 2 control cases passed) and pass on revision 2.

## Re-verification

* Full local suite: 40 tests pass (27 original + 13 regression).
* Differential fuzz: 18,000 mutated D1 claim sets, 0 disagreements, 82 case/event/verdict combinations.
* Historical replay: 24/24 D1 runs agree.
* Not re-run: the local gVisor end-to-end harness. No file it exercises changed (fixture, truth, observers, adjudicator, claims are byte-identical to revision 1).
