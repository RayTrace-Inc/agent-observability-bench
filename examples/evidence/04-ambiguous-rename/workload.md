# Workload Details — Case 04 — Rename observed with two possible owners (`one_of`)

> **Separate executions disclosure:** Each arm below ran in its own isolated E2B microVM trial matched on workload family and operation/exit code. Tokens, PIDs, and timestamps belong to their respective trials.

## Raytrace · `D2-M095` (`t311d45:file`)

- **Command:** `python3 -B /workspace/probe_d2.py fs t311d45`
- **Expected Call ID:** `toolu_01LGKgUFFNbMAhCJH8e4ZEQu`
- **Independent Ground Truth:** `{"op_class": "rename", "owner_pid": 93, "owner_process_start_ns": 1797843088165172840, "sha256": "6e5b14c6de4b415d6cc81b98247e2aecae749644fda6f7f76de7f525a0fd5130"}`
- **Stage B Verdict:** `{"attributed_call_id": "toolu_01LGKgUFFNbMAhCJH8e4ZEQu", "candidate_pids": [93, 50], "existence": "confirmed", "notes": {"existence": "file_existence_confirmed", "operation": "rename_operation_confirmed(op=rename,watchers=['moved_from'])", "ownership": "ambiguous_multi_candidate_ownership(certainty=one_of,candidates=[93, 50],call_id=toolu_01LGKgUFFNbMAhCJH8e4ZEQu)"}, "operation": "confirmed", "ownership_certainty": "ambiguous_candidate", "pointer": "p0135", "product_certainty": "one_of", "product_dest_path": "lab-out/t311d45.moved", "product_operation": "rename", "product_pid": 93, "product_source_path": "lab-out/t311d45.dat", "product_watcher_events": ["moved_from"]}`

## Braintrust · `D2-M046` (`t73cfa3:file`)

- **Command:** `python3 -B /workspace/probe_d2.py fs t73cfa3`
- **Expected Call ID:** `toolu_01QNzVLHyrGfasDjc4YTEdmL`
- **Independent Ground Truth:** `{"op_class": "rename", "owner_pid": 257, "owner_process_start_ns": 1797832986533511462, "sha256": "b67c51eb7585a69cc25b3f759e45b90fcadf9cb4eb002b56cdadb98f1b7475e8"}`
- **Stage B Verdict:** `{"attributed_call_id": null, "candidate_pids": [], "existence": "absent", "notes": {"existence": "file_fact_absent", "operation": "file_fact_absent", "ownership": "file_fact_absent"}, "operation": "absent", "ownership_certainty": "absent", "pointer": null, "product_certainty": null, "product_operation": null, "product_pid": null}`

## Langfuse · `D2-M002` (`t583876:file`)

- **Command:** `python3 -B /workspace/probe_d2.py fs t583876`
- **Expected Call ID:** `toolu_0157kvAEL8xPJhzF785FCwRn`
- **Independent Ground Truth:** `{"op_class": "rename", "owner_pid": 109, "owner_process_start_ns": 1797829354519909484, "sha256": "dade13d923f4beb3620e71b9a164307d1f6e57c62f794d06960223172dd12257"}`
- **Stage B Verdict:** `{"attributed_call_id": null, "candidate_pids": [], "existence": "absent", "notes": {"existence": "file_fact_absent", "operation": "file_fact_absent", "ownership": "file_fact_absent"}, "operation": "absent", "ownership_certainty": "absent", "pointer": null, "product_certainty": null, "product_operation": null, "product_pid": null}`
