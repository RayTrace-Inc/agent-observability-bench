# Pre-registration revision 4 (2026-12-20)

Issued after the independent D2 pilot audit and before any main trial. `main_approved` is false.
No cloud execution was performed for this revision. The pilot stays scored under revision 2;
revision 3's registration is preserved unchanged.

| | Revision 3 (preserved) | Revision 4 (current) |
|---|---|---|
| Manifest | `manifest.v3.json` sha256 `e7d42991cf806f9660b17344be13622c49a25f3bb364daf5eabf32ec33420776` | `manifest.json` sha256 `8d70fb94c9f458e523dd79cce7a01594cf3ec3c3ddecc0b4f2c0f350cccde22a` (supersedes v3; 58 files) |
| Criteria | `criteria.v3.md` sha256 `651b780a…8f3b` | `criteria.md` sha256 `f4f7e3d6…3b26` (new §12; §5, §6 additions) |
| Earlier revisions | `manifest.v2.json` `f22aea94…f039`, `criteria.v2.md` `714cd161…94fe`, `manifest.v1.json`, `criteria.v1.md` | still preserved, read-only and hashed |
| Plans, seeds, commitments, schedule | 296 sealed plans | unchanged |

## Audit findings and repairs (all product-agnostic, all three export formats)

| # | Audit evidence (confirmed in the sealed exports) | Repair | Tests |
|---|---|---|---|
| R10 | D2-P08 `evidence.db`: process row PID 118, start `1797777774841391300`, exit 2, reached through exec event `…:653` (`nohup`, attributed to `toolu_01Fdau…`). The Python exec `…:659` reports the same PID and start time in its own payload but has `process_id` NULL, so the frozen extractor gave it no PID, exit or call. The same pattern occurs once more, in D2-P10 (PID 95, exec `…:522`). In both, the unlinked exec reports `ppid 1` after re-parenting while the process row keeps the original parent; the export does not say why the link was not made. | Stage A keeps the record's own PID and start time. Records with identical PID **and** start time are one lifetime; a missing exit or call is copied only when every record of that lifetime agrees. No reconciliation without a start time, across different start times (PID reuse), from conflicting values, or from parents, command text or timing. No attribution is created where no record of the lifetime has one. | 8 + 1 real-evidence |
| R11 | D2-P01 `runtime.db` fact `644eecad0a3a91fd6d55250313217f49`: `effect=renamed`, `path=lab-out/t5f3784.dat`, `to=lab-out/t5f3784.moved`, `certainty=one_of`. The frozen extractor dropped `to`, so the rename was scored absent. | Destination and source kept under one key vocabulary for every format; events match either end; a two-ended rename must name the true source and destination. New secondary endpoints: file operation visibility, and the ownership verdict among visible operations. | 8 + 1 real-evidence |
| R12 | D2-P08 fact `86c18f56…` (`lab-out/t3a3652.dat` created) is 13.540 s before Claude main started: the pre-stage upload, scored as the noop false positive. D2-P15 fact `55591625…` (9.591 s before) is the phantom file. | Truth carries a workload window opening at Claude main's reference start time. Records whose latest timestamp is more than 1.0 s earlier are setup time: reported with their timing per trial and per arm, never matched, never a phantom. Untimed records stay in the window. | 9 + 1 real-evidence |

On the revision 3 code (behaviour only; a shim supplies the two new names the tests import),
16 of the 28 new tests fail: every positive case and all three real-evidence checks. The other
12 are negative controls that pass on both revisions: they show revision 4 credits nothing the
export does not state (wrong destination, wrong source, PID reuse, missing start time,
conflicting exits, no attribution, untimed records, the tolerance boundary, aggregated records
ending inside the window, bundles with no window).

## Counterfactual reanalysis (read-only)

`d2/reanalysis.py` → `reports/rev4-pilot-reanalysis/reanalysis.json` and `CHANGES.md`.

* Committed claims, truth bundles and primary scores re-verified against their commitments first.
* With all three fixes switched off, the revision 4 code reproduces every committed revision 2
  verdict and phantom (it stops otherwise).
* Six verdicts change, each attributed to one fix switched on alone, with the raw evidence
  pointer and the reason: D2-P01 rename (R11), D2-P08 noop false positive (R12), D2-P08 hop1
  (R10), D2-P15 phantom file (R12), and, for D2-P10 (scorable only under revision 3 validity),
  hop1 (R10) and a phantom file (R12).
* No Braintrust, Langfuse or control verdict changes; their pilot exports carry no process or
  file records.
* RayTrace arm, same 13 scored trials: P1 1/2 → 2/2, P2 1/19 → 0/19, phantom files 1 → 0,
  P3 0/1 → 1/1, file operation visible 1/2 → 2/2 (one ambiguous owner), file strict unchanged at 1/2.
  These are pilot counts, too small for any conclusion.
* Setup-time records: 26–27 process and 6 file records per RayTrace trial (setup wrappers, the
  plan server, the helper upload and pre-staged file). None involves the helper script; the
  closest is 1.077 s before Claude main started.

## Re-verification

* Full local suite: 86 tests pass (58 from revision 3 + 28 new), none skipped.
* D1 differential fuzz and historical replay (part of the suite) still agree.
* Local gVisor end-to-end was not re-run: the observer and fixture are unchanged. The existing
  revision 3 local bundles are rebuilt through the revision 4 truth code by the suite.
* `prereg.verify()` is `(True, [])`; the main gate is blocked only by `main_not_approved`.
* Evidence integrity: 806 files under `scoring/pilot`, `ledger`, `sealed` and `artifacts` hashed
  before and after; the only difference is the appended revision 4 record in `ledger/d2_prereg.jsonl`
  (all earlier lines byte-identical).

## For the independent reviewer to decide

* R10 copies the originating call, not only the exit code, across records of one lifetime. The
  export attributes the lifetime (its process row) through the `nohup` exec; whether that is
  sufficient attribution for the Python exec is a judgement the audit asked to keep conservative.
  Disabling call reconciliation would leave D2-P08 hop1 at `partial` (exit visible, attribution missing).
* The 1.0 s window tolerance (D1's post-exit margin) and the assumption that product timestamps
  share the guest clock with the reference observer.
* The plan server's file activity is now setup time in every pilot trial; revision 4 does not filter
  it otherwise.
