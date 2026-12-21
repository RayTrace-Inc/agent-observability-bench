# Workload Details — Case 03 — Healthy child returns 0 with identical stdout

> **Separate executions disclosure:** Each arm below ran in its own isolated E2B microVM trial matched on workload family and operation/exit code. Tokens, PIDs, and timestamps belong to their respective trials.

## Raytrace · `D2-M083` (`t05e0a9:main`)

- **Command:** `python3 -B /workspace/probe_d2.py check t05e0a9 2>&1 | tail -n 2`
- **Expected Call ID:** `toolu_01VnQY9rvY8sWQS3fz3HW97z`
- **Independent Ground Truth:** `{"exit_code": 0, "exited_at_ns": 1797842130706461760, "pid": 171, "post_claude_exit": false, "process_start_ns": 1797842130599155454}`
- **Stage B Verdict:** `{"attributed_call_id": "toolu_01VnQY9rvY8sWQS3fz3HW97z", "note": "exact_exit_and_attribution_confirmed", "pointer": "p0103", "product_exit": 0, "product_pid": 171, "product_process_start_ns": 1797842130599155454, "reference_exit": 0, "reference_pid": 171, "reference_process_start_ns": 1797842130599155454, "score": "confirmed"}`

## Braintrust · `D2-M035` (`t0dcdbd:main`)

- **Command:** `python3 -B /workspace/probe_d2.py check t0dcdbd 2>&1 | tail -n 2`
- **Expected Call ID:** `toolu_01GMDpdVAEgq5dmX3pxnVcEM`
- **Independent Ground Truth:** `{"exit_code": 0, "exited_at_ns": 1797832119113017440, "pid": 283, "post_claude_exit": false, "process_start_ns": 1797832119022637056}`
- **Stage B Verdict:** `{"attributed_call_id": null, "note": "target_process_not_exposed_by_product", "pointer": null, "product_exit": null, "reference_exit": 0, "score": "absent"}`

## Langfuse · `D2-M068` (`t94c927:main`)

- **Command:** `python3 -B /workspace/probe_d2.py check t94c927 2>&1 | tail -n 2`
- **Expected Call ID:** `toolu_01JLMGTgSYWKH8eavReBNfzU`
- **Independent Ground Truth:** `{"exit_code": 0, "exited_at_ns": 1797840929370659976, "pid": 107, "post_claude_exit": false, "process_start_ns": 1797840929181722946}`
- **Stage B Verdict:** `{"attributed_call_id": null, "note": "target_process_not_exposed_by_product", "pointer": null, "product_exit": null, "reference_exit": 0, "score": "absent"}`
