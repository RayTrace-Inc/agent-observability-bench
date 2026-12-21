# Pre-registration revision 5 (2026-12-20)

Issued after the independent review of revision 4 and before any main trial. `main_approved` is
false. No cloud execution was performed for this revision. The pilot stays scored under revision 2;
revisions 1–4 are preserved unchanged.

| | Revision 4 (preserved) | Revision 5 (current) |
|---|---|---|
| Manifest | `manifest.v4.json` sha256 `8d70fb94c9f458e523dd79cce7a01594cf3ec3c3ddecc0b4f2c0f350cccde22a` | `manifest.json` sha256 `a6b3fa949bff83c0041c39820fc856c5645d1807b1af7aac80d52f7d02200b2a` (supersedes v4; 61 files) |
| Criteria | `criteria.v4.md` sha256 `f4f7e3d6…3b26` | `criteria.md` sha256 `796da87c…d1e9` (new §13; §5 sentence; §12 records the reviewer decisions) |
| Earlier revisions | `manifest.v3.json` `e7d42991…`, `criteria.v3.md` `651b780a…`, v2, v1 | still preserved, read-only and hashed |
| Plans, seeds, commitments, schedule | 296 sealed plans | unchanged |

## Review decisions on revision 4 (recorded in criteria §12)

1. R10 reconciles records with identical PID and start time, subject to the existing conflict rejection.
2. The 1.0 s observation tolerance and the documented clock assumption stand.
3. Plan-server activity is reported as setup time, with no product-specific filtering.

## R13: consolidated transient records

| | |
|---|---|
| Evidence (confirmed in the sealed export) | D2-P10 `runtime.db` fact `d55fcff27fe17afc6a2919396e4a5962`: `lab-out/t90b1b2.tmp`, `effect=created_and_deleted`, syscall `unlink`, watcher `attrib, close_write, create, delete, modify`, certainty `one_of`, candidates PIDs 169 (`python3.11`) and 51 (`claude`), no content hash ("what it held was never seen"). |
| Cause | The transient scorer took write evidence only from records with no delete signal (`_is_create_write and not _is_delete`). A single record reporting both halves could only ever establish the delete half. |
| Rule | A matching record establishes both halves only with its own explicit signal for each. Write: create/write syscall, `create`/`close_write`/`modify` watcher, `created`/`written`/`modified` effect. Delete: unlink-type syscall, `delete` watcher, `deleted`/`removed` effect. Each half is scored on the record with the other half's signals removed (nothing added). Ownership exactly as stated; no content inferred; a combined label alone is never sufficient; dedicated single-half records are preferred; other operations' signals are kept and still contradict. |
| Where | `d2/adjudicator.py` (`transient_side_evidence`, `is_consolidated_transient`, `transient_side_view`, transient branch of `_score_file_event`). Enabled by the transient event's rubric (`consolidated_transient`, set in `d2/truth.py`), so `adjudicate(claims, truth_bundle)` keeps its registered signature and bundles built before revision 5 score exactly as before. |
| D2-P10 result | write half `absent` → `confirmed / confirmed / ambiguous_candidate` (signals `watcher:close_write, watcher:create, watcher:modify`); delete half unchanged at `confirmed / confirmed / ambiguous_candidate` (signals `operation:unlink, watcher:delete`). |

## Tests

`tests/test_audit_r13.py`: 16 tests. Each synthetic case is written in all three export formats
(SQLite fact, span metadata, observation metadata) and must score identically in each; one test
reads the real D2-P10 fact. The shared test writers gained optional watcher events (existing tests
unaffected).

* Positive: consolidated record gives both halves (ambiguous); single-owner record gives both
  halves single-owner; each half cites only its own signals; mirror case (write syscall, delete
  watcher); operation visible while ownership stays ambiguous (not strict); a dedicated write record
  is preferred for its half.
* Negative: delete-only record gives no write; write-only record gives no delete; the
  `created_and_deleted` label alone gives nothing; candidates excluding the worker stay
  `contradictory` on both halves; another path is not credited; a `moved_to` signal is not
  laundered; non-transient events are unchanged; non-transient rubrics never carry the rule; the
  rule switched off reproduces revision 4.

On the revision 4 adjudicator and truth code (a shim supplies only the two new function names),
8 of the 16 fail: the five positive cases that need the rule, the real-evidence check, and two
guards that inspect the write half revision 4 never produced. The other 8 pass on both.

Full suite: 102 tests pass, none skipped, including the registered interface guards (adjudicator
signature `(claims, truth_bundle)`; no product names in Stage B).

## Counterfactual reanalysis (read-only)

`d2/reanalysis.py` → `reports/rev5-pilot-reanalysis/` (`reanalysis.json`, `CHANGES.md`).
`reports/rev4-pilot-reanalysis/` is kept as issued.

* Committed claims, truth and primary scores re-verified against their commitments first.
* All fixes off (R10–R13) reproduces every committed revision 2 verdict and phantom.
* Seven changes: the six of revision 4, unchanged in verdict, fix and evidence, plus D2-P10
  `t90b1b2:file` transient write `absent` → `confirmed / confirmed / ambiguous_candidate` (R13).
* D2-P10 is scorable only under revision 3 validity, so the 13-trial comparison is unchanged.
  With D2-P10 and D2-P14 included, RayTrace file operation visibility goes from 2/3 to 3/3 and
  strict file detection stays 1/3 (ownership ambiguous). No primary endpoint changes for any arm;
  Braintrust, Langfuse and control summaries are identical to revision 4.

## Integrity

* 824 files under `scoring/pilot`, `ledger`, `sealed`, `artifacts`, `reports/rev4-pilot-reanalysis`
  and `prereg` hashed before and after the reanalysis: identical.
* Issuing the revision added `manifest.v4.json`, `criteria.v4.md` (both read-only) and appended one
  ledger record; the four earlier ledger lines are byte-identical.
* `prereg.verify()` is `(True, [])`. Gate for `D2-M001`: blocked only by `main_not_approved`.
