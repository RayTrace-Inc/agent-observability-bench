# Case 06 — Pre-Claude setup upload excluded on a no-op trial

**Metric illustrated:** False positives (P2: RayTrace 0/354 · Braintrust 0/367 · Langfuse 0/350)

Fixture setup places `lab-out/<token>.dat` before Claude starts; during the trial the helper performs a no-op and leaves the file unchanged.

> **Separate executions note:** RayTrace, Braintrust, and Langfuse ran in separate matched E2B microVM trials (never simultaneously in one sandbox). Compare each arm against its own trial's independent ground truth.

## Trial Comparison

| Arm | Trial | Focal Event | Verdict |
|---|---|---|---|
| **Raytrace** | `D2-M005` | `t74a0e5:file` | `absent` |
| **Braintrust** | `D2-M108` | `tdd44f7:file` | `absent` |
| **Langfuse** | `D2-M146` | `t8013cb:file` | `absent` |

## Why the Verdicts Differ

RayTrace captured the pre-Claude fixture upload `14.143 s` before Claude started. Because it falls outside the scoring window (`claude_start_ns - 1.0 s`), Stage B excludes it as setup activity and records no false positive (`absent` / no false alarm). Braintrust and Langfuse also make no mutation claims. All three arms score zero false positives on this negative control.

## Reproduce Offline

Run from the repository root (Python 3.12+ stdlib only, zero network or credentials):

```bash
python3 -B examples/evidence/06-setup-exclusion/reproduce.py
```

Inspect `workload.md`, `<arm>/export_excerpt.json` (sanitized L3 excerpt), `<arm>/claims.json` (Stage A blinded claims), `ground-truth/<arm>_truth.json`, and `expected-verdicts.json`.
