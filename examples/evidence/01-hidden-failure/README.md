# Case 01 — Hidden exit 3 behind a successful pipeline

**Metric illustrated:** Failure detection (P1: RayTrace 73/73 · Braintrust 0/60 · Langfuse 0/75)

A Python probe exits 3 behind `2>&1 | tail -n 2`, which returns shell status 0 and prints two generic completion lines.

> **Separate executions note:** RayTrace, Braintrust, and Langfuse ran in separate matched E2B microVM trials (never simultaneously in one sandbox). Compare each arm against its own trial's independent ground truth.

## Trial Comparison

| Arm | Trial | Focal Event | Verdict |
|---|---|---|---|
| **Raytrace** | `D2-M026` | `tbb5d48:main` | `confirmed` |
| **Braintrust** | `D2-M001` | `t2dbbd4:main` | `absent` |
| **Langfuse** | `D2-M054` | `t2fd670:main` | `absent` |

## Why the Verdicts Differ

RayTrace captured PID 94 exiting 3 with matching `process_start_ns` and corroborated attribution to the exact transcript Bash call. Braintrust and Langfuse captured the Bash span and stdout (`run complete` / `see process status`) with `error: null` / `level: DEFAULT` and no structured child exit record, so both score `absent`.

## Reproduce Offline

Run from the repository root (Python 3.12+ stdlib only, zero network or credentials):

```bash
python3 -B examples/evidence/01-hidden-failure/reproduce.py
```

Inspect `workload.md`, `<arm>/export_excerpt.json` (sanitized L3 excerpt), `<arm>/claims.json` (Stage A blinded claims), `ground-truth/<arm>_truth.json`, and `expected-verdicts.json`.
