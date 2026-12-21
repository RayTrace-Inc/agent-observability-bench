# Pre-registration revision 3 (2026-12-20)

Issued after the 16-trial D2-1 pilot and before any main trial. `main_approved` is false. The
pilot ran entirely under revision 2 and stays scored under revision 2; it is not part of the main
analysis.

| | Revision 2 (preserved) | Revision 3 (current) |
|---|---|---|
| Manifest | `manifest.v2.json` sha256 `f22aea9477c6dff178cd78265e8c1e1ab7b889e3295c492174380665324cf039` | `manifest.json` sha256 `e7d42991cf806f9660b17344be13622c49a25f3bb364daf5eabf32ec33420776` (supersedes v2; 54 files) |
| Criteria | `criteria.v2.md` sha256 `714cd161…94fe` | `criteria.md` sha256 `651b780a…8f3b` |
| Revision 1 | `manifest.v1.json` `38224e35…784c`, `criteria.v1.md` `ada6f778…b39f` | still preserved and hashed |
| Plans, seeds, commitments, schedule | 296 sealed plans | unchanged; 16 pilot seeds used once each |

## Repairs requested by the pilot-approval review

| # | Defect | Repair | Regression tests |
|---|---|---|---|
| R5 | Codex phantom counts were only checked for presence; `-1` was accepted and committed | Each count must be a nonnegative integer; negatives, fractions, strings, booleans, null and containers are rejected | 2 (14 bad values) |
| R6 | Codex validation read the event list from the packet's own copy of `truth.json`; an edited copy could hide an event | Every packet file (claims, truth, criteria, README) is checked against its original committed source before the Codex commit and again before the report; edited, missing or extra files are rejected; events come from the committed truth | 6 |

All 8 tests failed or errored on revision 2 except the 2 controls.

## Defects found in the pilot (all product-agnostic)

| # | Pilot evidence | Repair | Regression tests |
|---|---|---|---|
| R7 | All 4 RayTrace-arm claims files named the product: shell-wrapper argv `eval 'export RAYTRACE_CALL_ID=…'` and the product's own hook process path `/opt/raytace-claude/hook.mjs` | Embedded `export NAME=VALUE` lines stripped and the three product names redacted to `[product]` in every free-text claims field, for every arm; claims that still name a product are refused | 4 |
| R8 | D2-P10 and D2-P14 marked invalid (`command_run_count:…:repeated`) though Claude ran each command once: Claude Code `api-request-blob` records replay earlier tool calls | Only `assistant` (or untyped) records count, once per tool-use id | 3 |
| R9 | D2-P13 (`modify`) invalid: the observer never saw the in-place append. Local probe under the pinned runsc, same flags: 20/20 `IN_MODIFY`, 0/20 `IN_CLOSE_WRITE` within 5 s | Observer also watches `IN_MODIFY`; truth accepts `MODIFY` or `CLOSE_WRITE` as modify evidence | 3 |

8 of the 10 pilot-finding tests failed on revision 2 (the rest are controls).

## Re-analysis of the pilot with revision 3 code (read-only, nothing re-committed)

* All 16 exports re-blind with no product name.
* All 101 scored event verdicts and all phantom counts are identical to the committed revision 2 primary scores.
* Truth: D2-P10 and D2-P14 become valid; D2-P13 stays invalid (its journal has no `MODIFY`, because the revision 2 observer did not watch it). Truth events of every other valid trial are unchanged.

Record: `reports/rev3-pilot-reanalysis.txt`.

## Re-verification

* Full local suite: 58 tests pass (40 from revision 2 + 8 R5/R6 + 10 pilot findings).
* Differential fuzz: 324,000 mutated D1 claim sets (18,000 per run x 18 product runs), 0 disagreements, 93 case/event/verdict combinations.
* Historical replay: 24/24 D1 runs agree.
* Local gVisor end-to-end, re-run because the observer changed: 9/9 pass (8 trials plus the tamper run, which is correctly invalid). The `modify` trial now records `MODIFY` then `CLOSE_WRITE`. Record: `reports/local-gvisor-e2e-rev3/`.
* `prereg.verify()` is `(True, [])`; the main gate is blocked only by `main_not_approved`.

## Not changed, for the reviewer to decide

* The no-op false positive in D2-P08: RayTrace recorded the pre-staged file's upload (before Claude started) as `created`, and the pre-registered rule scores a mutation claim on an unchanged path as contradictory. Revision 3 keeps that rule.
* The root plan server's file activity appears in RayTrace's process tracing (no plan contents). Revision 3 does not filter it.
