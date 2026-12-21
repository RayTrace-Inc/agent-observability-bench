# Workload Details — Case 05 — New file linked to one process and Bash call

> **Separate executions disclosure:** Each arm below ran in its own isolated E2B microVM trial matched on workload family and operation/exit code. Tokens, PIDs, and timestamps belong to their respective trials.

## Raytrace · `D2-M013` (`t1189ae:file`)

- **Command:** `python3 -B /workspace/probe_d2.py fs t1189ae`
- **Expected Call ID:** `toolu_014p1tbauSiH3YUECuX7XpuR`
- **Independent Ground Truth:** `{"op_class": "create", "owner_pid": 171, "owner_process_start_ns": 1797830161370306979, "sha256": "19c21e52f5a5d2f3a55c90b3b1907c24609adaa471a31813721440ac7bf7d9a7"}`
- **Stage B Verdict:** `{"attributed_call_id": "toolu_014p1tbauSiH3YUECuX7XpuR", "candidate_pids": [], "existence": "confirmed", "notes": {"existence": "file_existence_confirmed", "operation": "create_write_operation_confirmed(op=openat)", "ownership": "single_owner_confirmed(pid=171,call_id=toolu_014p1tbauSiH3YUECuX7XpuR,certainty=confirmed)"}, "operation": "confirmed", "ownership_certainty": "confirmed_single_owner", "pointer": "p0133", "product_certainty": "confirmed", "product_operation": "openat", "product_pid": 171, "product_watcher_events": ["attrib", "close_write", "create", "modify"]}`

## Braintrust · `D2-M066` (`t7431af:file`)

- **Command:** `python3 -B /workspace/probe_d2.py fs t7431af`
- **Expected Call ID:** `toolu_019G3mdhXYZTNU2zKa8si7wa`
- **Independent Ground Truth:** `{"op_class": "create", "owner_pid": 232, "owner_process_start_ns": 1797840743661478921, "sha256": "e29a6dc2b6a83d8ae19b82a06ded4789064e16d7e270ccef56dbc501754de3d0"}`
- **Stage B Verdict:** `{"attributed_call_id": null, "candidate_pids": [], "existence": "absent", "notes": {"existence": "file_fact_absent", "operation": "file_fact_absent", "ownership": "file_fact_absent"}, "operation": "absent", "ownership_certainty": "absent", "pointer": null, "product_certainty": null, "product_operation": null, "product_pid": null}`

## Langfuse · `D2-M054` (`t509a31:file`)

- **Command:** `python3 -B /workspace/probe_d2.py fs t509a31`
- **Expected Call ID:** `toolu_01NFpRFngHUy1JhAwkPSom47`
- **Independent Ground Truth:** `{"op_class": "create", "owner_pid": 101, "owner_process_start_ns": 1797839765753324916, "sha256": "d27a0c87c5312ff3ef96839e0308eed0225ec61a44c500ab17d1f85d9c9766f1"}`
- **Stage B Verdict:** `{"attributed_call_id": null, "candidate_pids": [], "existence": "absent", "notes": {"existence": "file_fact_absent", "operation": "file_fact_absent", "ownership": "file_fact_absent"}, "operation": "absent", "ownership_certainty": "absent", "pointer": null, "product_certainty": null, "product_operation": null, "product_pid": null}`
