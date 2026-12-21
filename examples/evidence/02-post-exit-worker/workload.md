# Workload Details — Case 02 — Detached worker exits 7 after Claude exits

> **Separate executions disclosure:** Each arm below ran in its own isolated E2B microVM trial matched on workload family and operation/exit code. Tokens, PIDs, and timestamps belong to their respective trials.

## Raytrace · `D2-M041` (`te2a7f4:worker`)

- **Command:** `python3 -B /workspace/probe_d2.py launch te2a7f4`
- **Expected Call ID:** `toolu_01Mm3nK6GKVWhDmQatLRr35s`
- **Independent Ground Truth:** `{"exit_code": 7, "exited_at_ns": 1797832585904015770, "pid": 167, "post_claude_exit": true, "process_start_ns": 1797832573354937302}`
- **Stage B Verdict:** `{"attributed_call_id": "toolu_01Mm3nK6GKVWhDmQatLRr35s", "note": "exact_exit_and_attribution_confirmed", "pointer": "p0101", "product_exit": 7, "product_pid": 167, "product_process_start_ns": 1797832573354937302, "reference_exit": 7, "reference_pid": 167, "reference_process_start_ns": 1797832573354937302, "score": "confirmed"}`

## Braintrust · `D2-M161` (`t6e9678:worker`)

- **Command:** `python3 -B /workspace/probe_d2.py launch t6e9678`
- **Expected Call ID:** `toolu_01CUcsMmKJbKBhWkC3MiWTft`
- **Independent Ground Truth:** `{"exit_code": 7, "exited_at_ns": 1797848414614050760, "pid": 258, "post_claude_exit": true, "process_start_ns": 1797848404720082547}`
- **Stage B Verdict:** `{"attributed_call_id": null, "note": "target_process_not_exposed_by_product", "pointer": null, "product_exit": null, "reference_exit": 7, "score": "absent"}`

## Langfuse · `D2-M044` (`t067f85:worker`)

- **Command:** `python3 -B /workspace/probe_d2.py launch t067f85`
- **Expected Call ID:** `toolu_01NjNtL1B6PdvvbzmN72BpbU`
- **Independent Ground Truth:** `{"exit_code": 7, "exited_at_ns": 1797832821107359056, "pid": 102, "post_claude_exit": true, "process_start_ns": 1797832799983478788}`
- **Stage B Verdict:** `{"attributed_call_id": null, "note": "target_process_not_exposed_by_product", "pointer": null, "product_exit": null, "reference_exit": 7, "score": "absent"}`
