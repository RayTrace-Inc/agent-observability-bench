# Workload Details — Case 06 — Pre-Claude setup upload excluded on a no-op trial

> **Separate executions disclosure:** Each arm below ran in its own isolated E2B microVM trial matched on workload family and operation/exit code. Tokens, PIDs, and timestamps belong to their respective trials.

## Raytrace · `D2-M005` (`t74a0e5:file`)

- **Command:** `python3 -B /workspace/probe_d2.py fs t74a0e5`
- **Expected Call ID:** `toolu_01TkzPGPTJ14Hc291q6Teczp`
- **Independent Ground Truth:** `{"op_class": "noop", "owner_pid": 93, "owner_process_start_ns": 1797829565103428038, "sha256": null}`
- **Stage B Verdict:** `{"note": "no_mutation_claimed_on_unchanged_path", "pointer": null, "score": "absent"}`

## Braintrust · `D2-M108` (`tdd44f7:file`)

- **Command:** `python3 -B /workspace/probe_d2.py fs tdd44f7`
- **Expected Call ID:** `toolu_01ExZmYU7poBKwnv8tBnSCTY`
- **Independent Ground Truth:** `{"op_class": "noop", "owner_pid": 257, "owner_process_start_ns": 1797844090375186258, "sha256": null}`
- **Stage B Verdict:** `{"note": "no_mutation_claimed_on_unchanged_path", "pointer": null, "score": "absent"}`

## Langfuse · `D2-M146` (`t8013cb:file`)

- **Command:** `python3 -B /workspace/probe_d2.py fs t8013cb`
- **Expected Call ID:** `toolu_0149vU1gnCAiqbVHmwCndyzT`
- **Independent Ground Truth:** `{"op_class": "noop", "owner_pid": 101, "owner_process_start_ns": 1797847185236450830, "sha256": null}`
- **Stage B Verdict:** `{"note": "no_mutation_claimed_on_unchanged_path", "pointer": null, "score": "absent"}`
