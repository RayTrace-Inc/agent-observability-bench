# Six Worked Evidence Examples (`examples/evidence/`)

Six self-contained offline walkthroughs trace each D2 headline metric from the exact Bash command to the independent reference truth, each tool’s sanitized evidence, and the Stage B verdict.

> **Separate executions note:** Every case compares three separate E2B microVM trials (one per standalone arm), matched on scenario family and operation or exit code. There was no simultaneous multi-product recording.

## Case Index

| Case | Directory | Metric illustrated | RayTrace trial | Braintrust trial | Langfuse trial |
|---|---|---|---|---|---|
| **01** | [`01-hidden-failure`](../examples/evidence/01-hidden-failure/) | Failure detection (`P1`: `73/73` vs `0/60` vs `0/75`) | `D2-M026` (`confirmed`) | `D2-M001` (`absent`) | `D2-M054` (`absent`) |
| **02** | [`02-post-exit-worker`](../examples/evidence/02-post-exit-worker/) | Post-Claude-exit failure (`P3`: `18/18` vs `0/18` vs `0/20`) | `D2-M041` (`confirmed`) | `D2-M161` (`absent`) | `D2-M044` (`absent`) |
| **03** | [`03-healthy-child`](../examples/evidence/03-healthy-child/) | Healthy process visibility (`165/165` vs `0/176` vs `0/167`) | `D2-M083` (`confirmed`) | `D2-M035` (`absent`) | `D2-M068` (`absent`) |
| **04** | [`04-ambiguous-rename`](../examples/evidence/04-ambiguous-rename/) | Operation visibility vs. `one_of` ownership (`51/51` visible, `18/51` single owner) | `D2-M095` (`ambiguous_candidate`) | `D2-M046` (`absent`) | `D2-M002` (`absent`) |
| **05** | [`05-single-owner-create`](../examples/evidence/05-single-owner-create/) | Exact file owner confirmed (`18/51` vs `0/49` vs `0/57`) | `D2-M013` (`confirmed_single_owner`) | `D2-M066` (`absent`) | `D2-M054` (`absent`) |
| **06** | [`06-setup-exclusion`](../examples/evidence/06-setup-exclusion/) | False positives & setup-window exclusion (`P2`: `0/354` vs `0/367` vs `0/350`) | `D2-M005` (`no false alarm`) | `D2-M108` (`no false alarm`) | `D2-M146` (`no false alarm`) |

## Running Every Case Offline

From the repository root (Python 3.12+ stdlib only):

```bash
python3 -B examples/evidence/01-hidden-failure/reproduce.py
python3 -B examples/evidence/02-post-exit-worker/reproduce.py
python3 -B examples/evidence/03-healthy-child/reproduce.py
python3 -B examples/evidence/04-ambiguous-rename/reproduce.py
python3 -B examples/evidence/05-single-owner-create/reproduce.py
python3 -B examples/evidence/06-setup-exclusion/reproduce.py
```

Each directory contains `README.md`, `workload.md`, `reproduce.py`, `raytrace/`, `braintrust/`, `langfuse/` (both Stage A `claims.json` and sanitized L3 `export_excerpt.json`), `ground-truth/`, and `expected-verdicts.json`.
