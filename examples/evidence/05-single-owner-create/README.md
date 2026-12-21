# Case 05 — New file linked to one process and Bash call

**Metric illustrated:** Single file owner confirmed (RayTrace 18/51 · Braintrust 0/49 · Langfuse 0/57)

The helper creates a new `lab-out/<token>.new` file and prints a generic completion line.

> **Separate executions note:** RayTrace, Braintrust, and Langfuse ran in separate matched E2B microVM trials (never simultaneously in one sandbox). Compare each arm against its own trial's independent ground truth.

## Trial Comparison

| Arm | Trial | Focal Event | Verdict |
|---|---|---|---|
| **Raytrace** | `D2-M013` | `t1189ae:file` | `existence=confirmed, op=confirmed, owner=confirmed_single_owner` |
| **Braintrust** | `D2-M066` | `t7431af:file` | `existence=absent, op=absent, owner=absent` |
| **Langfuse** | `D2-M054` | `t509a31:file` | `existence=absent, op=absent, owner=absent` |

## Why the Verdicts Differ

In `D2-M013`, RayTrace recorded the file create with `certainty: confirmed`, unique owning PID 171, matching `process_start_ns`, matching SHA-256 content digest, and transcript-linked Bash call (`confirmed`, `confirmed`, `confirmed_single_owner`). Braintrust (`D2-M066`) and Langfuse (`D2-M054`) captured only `fs <token>: done` with no file mutation records (`absent`).

## Reproduce Offline

Run from the repository root (Python 3.12+ stdlib only, zero network or credentials):

```bash
python3 -B examples/evidence/05-single-owner-create/reproduce.py
```

Inspect `workload.md`, `<arm>/export_excerpt.json` (sanitized L3 excerpt), `<arm>/claims.json` (Stage A blinded claims), `ground-truth/<arm>_truth.json`, and `expected-verdicts.json`.
