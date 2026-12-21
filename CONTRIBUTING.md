# Contributing to Agent Observability Bench

We welcome contributions from observability vendors, sandbox maintainers, and researchers—especially new tool adapters, parser improvements for existing tools, and new adversarial observability scenarios.

## Vendor Fairness Policy

Every observability tool in this benchmark is held to **identical** standards:

1. **Same independent ground truth:** Every arm runs with the same outside-workspace `ref_seccheck.py` and `supervisor.py` observers.
2. **Same canonical adjudication:** Stage A extractors parse each tool’s sealed export into one shared intermediate schema (`tool_calls`, `process_records`, `file_records`) with exact record-level source pointers. Stage B (`scorer/d1_scorer.py` in D1 and `d2-randomized/d2/adjudicator.py` in D2) never checks which vendor produced the record.
3. **No raw-text regex confirmation:** Unstructured log, stdout, or LLM text containing `"exit 7"` or a scenario token cannot confirm a process or file outcome.
4. **Legitimate wins stay wins:** If a vendor’s integration exposes structured child process exit codes or file mutations attributed to the originating tool call, the scorer confirms it—regardless of whether RayTrace wins, ties, or loses.
5. **No silent downgrades:** A valid export that lacks a hidden child outcome is scored `valid` run + `absent` finding, never hidden as an invalid run.

## Adding or Testing Another Observability Tool

Follow the full 4-step D1 + D2 adapter walkthrough in **[docs/running-your-tool.md](docs/running-your-tool.md)** (isolated arm registration, canonical Stage A JSON schema, blinding rules, symmetry tests, and gated cloud execution).

## Pull Request Checklist

- Never commit credentials, tokens, live `config/approvals.json`, `sealed/` keys or plans, raw artifacts, personal home paths, or email addresses.
- Run the full local 0-VM verification suite before opening a PR:

```bash
bash scripts/run_local_ci.sh
```
