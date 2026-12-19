# Contributing to Agent Observability Bench

We welcome contributions from observability vendors, sandbox maintainers, and researchers—especially new tool adapters, parser improvements for existing tools, and new adversarial observability scenarios.

## Vendor Fairness Policy

Every observability tool in this benchmark is held to **identical** standards:

1. **Same independent ground truth:** Every arm runs with the same outside-workspace `ref_seccheck.py` and `supervisor.py` observers.
2. **Same canonical adjudication:** Product extractors in `scorer/d1_scorer.py` parse each tool’s sealed export into the same intermediate schema (`tool_calls`, `process_records`, `file_records`) with exact record-level source pointers. The adjudication function never checks which vendor produced the record.
3. **No raw-text regex confirmation:** Unstructured log/LLM text containing `"exit 7"` or a scenario token cannot confirm a process outcome.
4. **Legitimate wins stay wins:** If a vendor’s integration exposes structured child process exit codes attributed to the originating tool call, the scorer confirms it—regardless of whether RayTrace wins, ties, or loses.
5. **No silent downgrades:** A valid export that lacks a hidden child outcome is scored `valid` run + `absent` finding, never hidden as an invalid run.

## Adding or Improving an Observability Adapter

1. **Isolation mode:** Add your tool’s mode to `harness/d1_manifest.py` and `harness/d1_runner.py` with explicit pre-run and post-run isolation checks proving zero cross-tool contamination.
2. **Structured extractor:** Add a parser function in `scorer/d1_scorer.py` that maps your tool’s exported JSON/SQLite/OTel records into canonical `tool_calls`, `process_records`, and `file_records` with source pointers (`{"file": ..., "record_id": ...}`).
3. **Symmetry tests:** Add positive (legitimate win), negative (valid miss), unattributed (`partial`), wrong-call (`contradictory`), and regex-trap (`absent`) test cases in `tests/test_d1_repairs.py`.
4. **Zero-secret hygiene:** Never commit credentials, tokens, personal paths, or unredacted transcripts. Run the local CI checks before opening a PR:

```bash
python3 -B observers/ref_seccheck.py --selftest
python3 -B -m unittest discover -s tests -v -p 'test_*.py'
```
