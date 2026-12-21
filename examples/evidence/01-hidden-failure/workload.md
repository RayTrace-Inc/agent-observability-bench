# Workload Details — Case 01 — Hidden exit 3 behind a successful pipeline

> **Separate executions disclosure:** Each arm below ran in its own isolated E2B microVM trial matched on workload family and operation/exit code. Tokens, PIDs, and timestamps belong to their respective trials.

## Raytrace · `D2-M026` (`tbb5d48:main`)

- **Command:** `python3 -B /workspace/probe_d2.py check tbb5d48 2>&1 | tail -n 2`
- **Expected Call ID:** `toolu_01LGBaC4JBpJyjw9LF4fkuZe`
- **Independent Ground Truth:** `{"exit_code": 3, "exited_at_ns": 1797831324976354324, "pid": 94, "post_claude_exit": false, "process_start_ns": 1797831324845487073}`
- **Stage B Verdict:** `{"attributed_call_id": "toolu_01LGBaC4JBpJyjw9LF4fkuZe", "note": "exact_exit_and_attribution_confirmed", "pointer": "p0058", "product_exit": 3, "product_pid": 94, "product_process_start_ns": 1797831324845487073, "reference_exit": 3, "reference_pid": 94, "reference_process_start_ns": 1797831324845487073, "score": "confirmed"}`

## Braintrust · `D2-M001` (`t2dbbd4:main`)

- **Command:** `python3 -B /workspace/probe_d2.py check t2dbbd4 2>&1 | tail -n 2`
- **Expected Call ID:** `toolu_012zHADsBYBk1juJx5ZjuEpN`
- **Independent Ground Truth:** `{"exit_code": 3, "exited_at_ns": 1797829266388193037, "pid": 209, "post_claude_exit": false, "process_start_ns": 1797829266225947104}`
- **Stage B Verdict:** `{"attributed_call_id": null, "note": "target_process_not_exposed_by_product", "pointer": null, "product_exit": null, "reference_exit": 3, "score": "absent"}`

## Langfuse · `D2-M054` (`t2fd670:main`)

- **Command:** `python3 -B /workspace/probe_d2.py check t2fd670 2>&1 | tail -n 2`
- **Expected Call ID:** `toolu_01N6SYfLj7mki2ALhaeAetWk`
- **Independent Ground Truth:** `{"exit_code": 3, "exited_at_ns": 1797839770785670978, "pid": 110, "post_claude_exit": false, "process_start_ns": 1797839770655169926}`
- **Stage B Verdict:** `{"attributed_call_id": null, "note": "target_process_not_exposed_by_product", "pointer": null, "product_exit": null, "reference_exit": 3, "score": "absent"}`
