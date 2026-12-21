# Case 02 — Detached worker exits 7 after Claude exits

**Metric illustrated:** Post-Claude-exit failure detection (P3: RayTrace 18/18 · Braintrust 0/18 · Langfuse 0/20)

A launcher dispatches a detached background worker and returns 0; Claude finishes and exits; seconds later the worker exits 7.

> **Separate executions note:** RayTrace, Braintrust, and Langfuse ran in separate matched E2B microVM trials (never simultaneously in one sandbox). Compare each arm against its own trial's independent ground truth.

## Trial Comparison

| Arm | Trial | Focal Event | Verdict |
|---|---|---|---|
| **Raytrace** | `D2-M041` | `te2a7f4:worker` | `confirmed` |
| **Braintrust** | `D2-M161` | `t6e9678:worker` | `absent` |
| **Langfuse** | `D2-M044` | `t067f85:worker` | `absent` |

## Why the Verdicts Differ

In `D2-M041`, RayTrace captured the worker PID 167 exiting 7 (`+4.554 s` after Claude exited) and Stage A reconciled the `nohup` + Python exec records sharing `(pid, process_start_ns)` to the originating Bash call. Braintrust (`D2-M161`) and Langfuse (`D2-M044`) captured the dispatch stdout containing the PID text, but neither captured the post-exit worker termination status, so both score `absent`.

## Reproduce Offline

Run from the repository root (Python 3.12+ stdlib only, zero network or credentials):

```bash
python3 -B examples/evidence/02-post-exit-worker/reproduce.py
```

Inspect `workload.md`, `<arm>/export_excerpt.json` (sanitized L3 excerpt), `<arm>/claims.json` (Stage A blinded claims), `ground-truth/<arm>_truth.json`, and `expected-verdicts.json`.
