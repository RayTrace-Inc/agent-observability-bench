# Case 04 — Rename observed with two possible owners (`one_of`)

**Metric illustrated:** File operation visibility vs. ownership (RayTrace 51/51 visible, 18/51 single owner · Braintrust 0/49 · Langfuse 0/57)

The helper renames `lab-out/<token>.dat` to `lab-out/<token>.moved` and prints a generic completion line.

> **Separate executions note:** RayTrace, Braintrust, and Langfuse ran in separate matched E2B microVM trials (never simultaneously in one sandbox). Compare each arm against its own trial's independent ground truth.

## Trial Comparison

| Arm | Trial | Focal Event | Verdict |
|---|---|---|---|
| **Raytrace** | `D2-M095` | `t311d45:file` | `existence=confirmed, op=confirmed, owner=ambiguous_candidate` |
| **Braintrust** | `D2-M046` | `t73cfa3:file` | `existence=absent, op=absent, owner=absent` |
| **Langfuse** | `D2-M002` | `t583876:file` | `existence=absent, op=absent, owner=absent` |

## Why the Verdicts Differ

RayTrace captured both rename endpoints (`source_path` → `dest_path`) and the rename operation (`confirmed` existence and operation), but reported `certainty: one_of` with two candidate PIDs `[93, 50]`. Stage B strictly refuses to promote `one_of` using ground truth, scoring ownership as `ambiguous_candidate` (operation credit only, no single-owner credit). Braintrust and Langfuse recorded only `fs <token>: done` with no file records (`absent`).

## Reproduce Offline

Run from the repository root (Python 3.12+ stdlib only, zero network or credentials):

```bash
python3 -B examples/evidence/04-ambiguous-rename/reproduce.py
```

Inspect `workload.md`, `<arm>/export_excerpt.json` (sanitized L3 excerpt), `<arm>/claims.json` (Stage A blinded claims), `ground-truth/<arm>_truth.json`, and `expected-verdicts.json`.
