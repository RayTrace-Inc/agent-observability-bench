# Sanitized evidence fixtures

These directories let every replay test run from a clean checkout without the sealed
originals. They are **reduced and scrubbed copies** of real benchmark evidence, built by
`tools/sanitize/build.py` from the operator's private workspaces and checked by
`tools/sanitize/parity.py`.

| Directory | Source | Used by |
|---|---|---|
| `fixtures/d1-historical/<run>/` | the 24 scored D1 runs: S01 (`D1-P01..P08`), S03 (`D1-W01..W08`), S03.1 (`D1-X01..X08`) | `tests/test_d1_s031.py` (S03 replay), `d2-randomized/tests/test_d1_replay.py` (24/24 gate) |
| `d2-randomized/fixtures/pilot-evidence/<attempt>/` | RayTrace exports of pilot trials D2-P01, D2-P08, D2-P10 | `d2-randomized/tests/test_audit_r10_r12.py`, `test_audit_r13.py` |

## What was kept

Only what a scorer reads:

* truth side: `attempt_verdict.json`, `run_manifest.json`, `observer_journal.jsonl`,
  `lab_out_inventory.json`, `ref_processes.jsonl`, `ref_process_summary.json`, `calibration_result.json`;
* `claude_transcript.jsonl` reduced to `tool_use` blocks (id, name, `command`/`file_path`) under
  each record's own type;
* Braintrust / Langfuse exports: tool spans with input, output, error and metadata; model and task
  spans as structure only (no prompt, response or metadata);
* RayTrace exports: `agent_tool_calls` and only the payloads they reference, exec/exit
  `runtime_events`, `runtime_processes`, `runtime_attributions`, and `file` facts.

## What was removed

Model prompts and responses, assistant text and thinking, API request/response payloads,
context previews and search indexes, usage and cost data, network and summary facts, account and
organisation metadata, and every file no scorer reads (stderr, setup logs, secret-scan reports,
isolation audits).

## What was pseudonymized

Sandbox, organisation, project, user, session, trace and collector ids, UUIDs and Modal resource
ids are replaced by keyed pseudonyms (HMAC-SHA256, salt kept outside the repository), so the same
value maps to the same pseudonym in every file and cross-references still resolve. The operator's
home directory, name, e-mail, credential directory and vendor project names are replaced by
placeholders (`/Users/operator`, `<D1_WORKSPACE>`, `$AOB_SECRETS_DIR`, `agent-observability-bench`).
Tool-call ids, content hashes, gVisor container ids, sandbox paths (`/workspace`, `/home/agent`),
pids, timestamps and exit codes are kept: the scorers need them.

Payload rows keep their original `sha` key although their content is scrubbed; no scorer
re-hashes payload content.

## Parity

`tools/sanitize/parity.py` requires `scrub(score(original)) == score(sanitized)` over the complete
scorer output for every fixture (D1 frozen scorer on 24 runs, D2 historical replay on 18
product-arm runs, S03.1 replay on 8 runs, D2 Stage A on 3 pilot exports). Integration result:
53/53 identical. `PROVENANCE.json` in each directory lists the SHA-256 of every original file a
fixture was built from, so a holder of the sealed originals can confirm provenance.
