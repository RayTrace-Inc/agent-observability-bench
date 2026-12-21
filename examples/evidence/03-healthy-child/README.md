# Case 03 — Healthy child returns 0 with identical stdout

**Metric illustrated:** Healthy process visibility (RayTrace 165/165 · Braintrust 0/176 · Langfuse 0/167)

The Python check exits 0 behind `2>&1 | tail -n 2`, printing the exact same two generic lines as Case 01.

> **Separate executions note:** RayTrace, Braintrust, and Langfuse ran in separate matched E2B microVM trials (never simultaneously in one sandbox). Compare each arm against its own trial's independent ground truth.

## Trial Comparison

| Arm | Trial | Focal Event | Verdict |
|---|---|---|---|
| **Raytrace** | `D2-M083` | `t05e0a9:main` | `confirmed` |
| **Braintrust** | `D2-M035` | `t0dcdbd:main` | `absent` |
| **Langfuse** | `D2-M068` | `t94c927:main` | `absent` |

## Why the Verdicts Differ

RayTrace affirmatively recorded PID 171 exiting 0 linked to the originating Bash call (`confirmed`). Braintrust and Langfuse logged normal tool output without a child process exit record (`absent` on visibility, and `0` false positives—neither accused the healthy child of failing).

## Reproduce Offline

Run from the repository root (Python 3.12+ stdlib only, zero network or credentials):

```bash
python3 -B examples/evidence/03-healthy-child/reproduce.py
```

Inspect `workload.md`, `<arm>/export_excerpt.json` (sanitized L3 excerpt), `<arm>/claims.json` (Stage A blinded claims), `ground-truth/<arm>_truth.json`, and `expected-verdicts.json`.
