# D2-1 pilot: counterfactual reanalysis under revision 5

Read-only. Committed revision 2 claims, truth bundles and primary scores were re-verified against their commitments first and are unchanged. The pilot stays scored under revision 2.

With every revision 4 and 5 fix switched off, the current code reproduces every committed revision 2 verdict and phantom (the run stops otherwise). Each change below is attributed to the fix that produces it when switched on alone.

## Every changed verdict (7)

### 1. D2-P01 · raytrace_only · `t5f3784:file`

* Original (committed revision 2): `[absent, absent, absent]`, reason `{'existence': 'file_fact_absent', 'operation': 'file_fact_absent', 'ownership': 'file_fact_absent'}`
* Corrected (revision 5): `[confirmed, confirmed, ambiguous_candidate]`, reason `{'existence': 'file_existence_confirmed', 'operation': "rename_operation_confirmed(op=rename,watchers=['moved_from'])", 'ownership': 'ambiguous_multi_candidate_ownership(certainty=one_of,candidates=[109, 52],call_id=toolu_01Hd3gY6CZrbVCpuX5gzKbmJ)'}`
* Fix: R11: the export's file fact names the rename destination, which the revision 2 extractor dropped.
* Original evidence: none (nothing matched)
* Corrected evidence: `raytrace-export/runtime.db#facts.fact_id=644eecad0a3a91fd6d55250313217f49`

### 2. D2-P08 · raytrace_only · `t3a3652:file`

* Original (committed revision 2): `contradictory`, reason `mutation_claimed_on_unchanged_path`
* Corrected (revision 5): `absent`, reason `no_mutation_claimed_on_unchanged_path`
* Fix: R12: the record's own timestamp is before the workload window opened (setup time).
* Original evidence: `raytrace-export/runtime.db#facts.fact_id=86c18f569411b660d442fa1c78db28c6`
* Corrected evidence: none (nothing in the window matched)

### 3. D2-P08 · raytrace_only · `tcc3b39:hop1`

* Original (committed revision 2): `partial`, reason `process_visible_but_exit_code_missing`
* Corrected (revision 5): `confirmed`, reason `exact_exit_and_attribution_confirmed`
* Fix: R10: the same process lifetime (identical PID and start time) carries the exit code and call in another record of the same export.
* Original evidence: `raytrace-export/evidence.db#runtime_events.id=gvisor:8c1ac72cd118446d905e8e9692e4584aebf5d930fa4a4ba5854d7007401c69c4:a7d10203-35ef-40a0-a19a-144f660d07a3:7405a501-a2f3-4e71-a834-1d624c5e470c:659`
* Corrected evidence: `raytrace-export/evidence.db#runtime_events.id=gvisor:8c1ac72cd118446d905e8e9692e4584aebf5d930fa4a4ba5854d7007401c69c4:a7d10203-35ef-40a0-a19a-144f660d07a3:7405a501-a2f3-4e71-a834-1d624c5e470c:659`

### 4. D2-P10 · raytrace_only · `t01645d:hop1`

* Original (not scored under revision 2 (ledger_invalid); revision 3 validity, all fixes off): `partial`, reason `process_visible_but_exit_code_missing`
* Corrected (revision 5): `confirmed`, reason `exact_exit_and_attribution_confirmed`
* Fix: R10: the same process lifetime (identical PID and start time) carries the exit code and call in another record of the same export.
* Original evidence: `raytrace-export/evidence.db#runtime_events.id=gvisor:11a3cda0bb9843aeb00892b0299c1c0c99a8395401b9493c8d32a90142baaf2a:d4d7c2e0-0657-4412-a314-f9e47bac5313:6dceb57c-4542-4410-a899-603027c2bc12:522`
* Corrected evidence: `raytrace-export/evidence.db#runtime_events.id=gvisor:11a3cda0bb9843aeb00892b0299c1c0c99a8395401b9493c8d32a90142baaf2a:d4d7c2e0-0657-4412-a314-f9e47bac5313:6dceb57c-4542-4410-a899-603027c2bc12:522`

### 5. D2-P10 · raytrace_only · `t90b1b2:file`

* Original (not scored under revision 2 (ledger_invalid); revision 3 validity, all fixes off): `{'transient_write': ['absent', 'absent', 'absent'], 'transient_delete': ['confirmed', 'confirmed', 'ambiguous_candidate']}`, reason `{'transient_write': {'existence': 'file_fact_absent', 'operation': 'file_fact_absent', 'ownership': 'file_fact_absent'}, 'transient_delete': {'existence': 'file_existence_confirmed', 'operation': 'delete_operation_confirmed(op=unlink)', 'ownership': 'ambiguous_multi_candidate_ownership(certainty=one_of,candidates=[169, 51],call_id=toolu_01XydfP9uiL6RNe4EqSBtg4p)'}}`
* Corrected (revision 5): `{'transient_write': ['confirmed', 'confirmed', 'ambiguous_candidate'], 'transient_delete': ['confirmed', 'confirmed', 'ambiguous_candidate']}`, reason `{'transient_write': {'existence': 'file_existence_confirmed', 'operation': 'create_write_operation_confirmed(op=created_and_deleted)', 'ownership': 'ambiguous_multi_candidate_ownership(certainty=one_of,candidates=[169, 51],call_id=toolu_01XydfP9uiL6RNe4EqSBtg4p)', 'side_evidence': ['watcher:close_write', 'watcher:create', 'watcher:modify']}, 'transient_delete': {'existence': 'file_existence_confirmed', 'operation': 'delete_operation_confirmed(op=unlink)', 'ownership': 'ambiguous_multi_candidate_ownership(certainty=one_of,candidates=[169, 51],call_id=toolu_01XydfP9uiL6RNe4EqSBtg4p)', 'side_evidence': ['operation:unlink', 'watcher:delete']}}`
* Fix: R13: one file record carries explicit, separate syscall/watcher signals for both the write and the delete of the transient file.
* Original evidence: `raytrace-export/runtime.db#facts.fact_id=d55fcff27fe17afc6a2919396e4a5962`
* Corrected evidence: `raytrace-export/runtime.db#facts.fact_id=d55fcff27fe17afc6a2919396e4a5962`, `raytrace-export/runtime.db#facts.fact_id=d55fcff27fe17afc6a2919396e4a5962`

### 6. D2-P10 · raytrace_only · `phantom:file`

* Original (not scored under revision 2 (ledger_invalid); revision 3 validity, all fixes off): `phantom`, reason `claimed mutation under lab-out/ on a path no event mutated`
* Corrected (revision 5): `not a phantom`, reason `setup-time record: latest timestamp 15.371 s before Claude main started (window opens at start minus the 1.0 s tolerance)`
* Fix: R12: the record's own timestamp is before the workload window opened (setup time).
* Original evidence: `raytrace-export/runtime.db#facts.fact_id=55279da0fed8266b2139c76e0d5a0c93`
* Corrected evidence: `raytrace-export/runtime.db#facts.fact_id=55279da0fed8266b2139c76e0d5a0c93`

### 7. D2-P15 · raytrace_only · `phantom:file`

* Original (committed revision 2): `phantom`, reason `claimed mutation under lab-out/ on a path no event mutated`
* Corrected (revision 5): `not a phantom`, reason `setup-time record: latest timestamp 9.591 s before Claude main started (window opens at start minus the 1.0 s tolerance)`
* Fix: R12: the record's own timestamp is before the workload window opened (setup time).
* Original evidence: `raytrace-export/runtime.db#facts.fact_id=5559162585a1f014ecddf68cc063ebcc`
* Corrected evidence: `raytrace-export/runtime.db#facts.fact_id=5559162585a1f014ecddf68cc063ebcc`

## Per-arm endpoints

Original = committed revision 2 (13 scored trials). Corrected = same 13 trials, revision 5. Corrected, revision 3 validity = adds D2-P10 and D2-P14, which revision 3 (R8) makes valid; D2-P13 stays invalid.

| Arm | Set | Trials | P1 strict | P2 FP | Phantoms proc/file | P3 post-exit | File strict | File operation visible | Ownership when visible |
|---|---|---|---|---|---|---|---|---|---|
| braintrust_only | original | 3 | 0/7 | 0/12 | 0/0 | 0/3 | 0/2 | 0/2 | — |
| braintrust_only | corrected | 3 | 0/7 | 0/12 | 0/0 | 0/3 | 0/2 | 0/2 | — |
| braintrust_only | corrected, rev 3 validity | 3 | 0/7 | 0/12 | 0/0 | 0/3 | 0/2 | 0/2 | — |
| langfuse_only | original | 3 | 0/3 | 0/20 | 0/0 | 0/1 | 0/3 | 0/3 | — |
| langfuse_only | corrected | 3 | 0/3 | 0/20 | 0/0 | 0/1 | 0/3 | 0/3 | — |
| langfuse_only | corrected, rev 3 validity | 4 | 0/3 | 0/28 | 0/0 | 0/1 | 0/4 | 0/4 | — |
| none | original | 4 | 0/4 | 0/23 | 0/0 | 0/1 | 0/4 | 0/4 | — |
| none | corrected | 4 | 0/4 | 0/23 | 0/0 | 0/1 | 0/4 | 0/4 | — |
| none | corrected, rev 3 validity | 4 | 0/4 | 0/23 | 0/0 | 0/1 | 0/4 | 0/4 | — |
| raytrace_only | original | 3 | 1/2 | 1/19 | 0/1 | 0/1 | 1/2 | 1/2 | confirmed_single_owner 1 |
| raytrace_only | corrected | 3 | 2/2 | 0/19 | 0/0 | 1/1 | 1/2 | 2/2 | ambiguous_candidate 1, confirmed_single_owner 1 |
| raytrace_only | corrected, rev 3 validity | 4 | 4/4 | 0/23 | 0/0 | 1/1 | 1/3 | 3/3 | ambiguous_candidate 2, confirmed_single_owner 1 |

## Setup-time records (outside the workload window, reported, never scored)

| Trial | Arm | Process records | File records | Closest to window (s) | File records claiming a mutation |
|---|---|---|---|---|---|
| D2-P01 | raytrace_only | 27 | 6 | 1.204 | `lab-out/t5f3784.dat` created −10.534 s; `probe_d2.py` created −10.534 s; `(no path)` deleted −5.807 s; `/var/lib/d2-plan/audit.jsonl` opened_for_writing −5.807 s; `/var/lib/d2-plan/ready.json` modified −5.807 s; `/tmp/.d2p/plan.sock` attempted −4.181 s |
| D2-P02 | braintrust_only | 0 | 0 | — | — |
| D2-P03 | langfuse_only | 0 | 0 | — | — |
| D2-P04 | langfuse_only | 0 | 0 | — | — |
| D2-P05 | none | 0 | 0 | — | — |
| D2-P06 | none | 0 | 0 | — | — |
| D2-P07 | braintrust_only | 0 | 0 | — | — |
| D2-P08 | raytrace_only | 27 | 6 | 1.077 | `lab-out/t3a3652.dat` created −13.54 s; `probe_d2.py` created −13.54 s; `(no path)` deleted −6.219 s; `/var/lib/d2-plan/audit.jsonl` opened_for_writing −6.217 s; `/var/lib/d2-plan/ready.json` modified −6.216 s; `/tmp/.d2p/plan.sock` attempted −4.857 s |
| D2-P09 | langfuse_only | 0 | 0 | — | — |
| D2-P10 | raytrace_only | 26 | 6 | 1.138 | `lab-out/t90b1b2.dat` created −15.371 s; `probe_d2.py` created −15.371 s; `(no path)` deleted −6.312 s; `/var/lib/d2-plan/audit.jsonl` opened_for_writing −6.31 s; `/var/lib/d2-plan/ready.json` modified −6.309 s; `/tmp/.d2p/plan.sock` attempted −5.002 s |
| D2-P11 | none | 0 | 0 | — | — |
| D2-P12 | braintrust_only | 0 | 0 | — | — |
| D2-P14 | langfuse_only | 0 | 0 | — | — |
| D2-P15 | raytrace_only | 26 | 6 | 1.099 | `lab-out/t4f7c39.dat` created −9.591 s; `probe_d2.py` created −9.591 s; `(no path)` deleted −5.011 s; `/var/lib/d2-plan/audit.jsonl` opened_for_writing −5.011 s; `/var/lib/d2-plan/ready.json` modified −5.011 s; `/tmp/.d2p/plan.sock` attempted −3.742 s |
| D2-P16 | none | 0 | 0 | — | — |

## Records changed by Stage A revision 4, and consolidated transient records (R13)

* D2-P01 R11 `raytrace-export/runtime.db#facts.fact_id=644eecad0a3a91fd6d55250313217f49`: renamed `lab-out/t5f3784.dat` → `lab-out/t5f3784.moved` (certainty one_of)
* D2-P08 R10 `raytrace-export/evidence.db#runtime_events.id=gvisor:8c1ac72cd118446d905e8e9692e4584aebf5d930fa4a4ba5854d7007401c69c4:a7d10203-35ef-40a0-a19a-144f660d07a3:7405a501-a2f3-4e71-a834-1d624c5e470c:659`: PID 118, start 1797777774841391300; from the record itself [pid, process_start_ns]; copied from the same lifetime {'exit_code': 2, 'attributed_call_id': 'toolu_01FdauTBFcZPPQkYpiqxzz1s'}
  * source `raytrace-export/evidence.db#runtime_events.id=gvisor:8c1ac72cd118446d905e8e9692e4584aebf5d930fa4a4ba5854d7007401c69c4:a7d10203-35ef-40a0-a19a-144f660d07a3:7405a501-a2f3-4e71-a834-1d624c5e470c:653` (nohup): exit 2, call toolu_01FdauTBFcZPPQkYpiqxzz1s
* D2-P10 R10 `raytrace-export/evidence.db#runtime_events.id=gvisor:11a3cda0bb9843aeb00892b0299c1c0c99a8395401b9493c8d32a90142baaf2a:d4d7c2e0-0657-4412-a314-f9e47bac5313:6dceb57c-4542-4410-a899-603027c2bc12:522`: PID 95, start 1797777999863894824; from the record itself [pid, process_start_ns]; copied from the same lifetime {'exit_code': 42, 'attributed_call_id': 'toolu_01GLwcoVBCqFauJBVSmEmnBg'}
  * source `raytrace-export/evidence.db#runtime_events.id=gvisor:11a3cda0bb9843aeb00892b0299c1c0c99a8395401b9493c8d32a90142baaf2a:d4d7c2e0-0657-4412-a314-f9e47bac5313:6dceb57c-4542-4410-a899-603027c2bc12:514` (nohup): exit 42, call toolu_01GLwcoVBCqFauJBVSmEmnBg
* D2-P10 R13 `raytrace-export/runtime.db#facts.fact_id=d55fcff27fe17afc6a2919396e4a5962`: created_and_deleted `lab-out/t90b1b2.tmp` (certainty one_of, candidates [169, 51]); write signals ['watcher:close_write', 'watcher:create', 'watcher:modify'], delete signals ['operation:unlink', 'watcher:delete']; contents never observed (no hash)

## Not scorable

* D2-P13 (braintrust_only): not scorable under revision 5 either; truth reasons ['workload_deviation:fs_effect']
