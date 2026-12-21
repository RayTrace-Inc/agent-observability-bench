# Scoring Explained (Stage A Normalization & Stage B Adjudication)

Agent Observability Bench separates **parsing** (Stage A) from **judgment** (Stage B) so every observability product is evaluated under identical rules without knowing which vendor produced the evidence.

## 1. Independent Ground Truth

Every arm runs alongside the same outside-workspace, root-owned observers:

- **`observers/ref_seccheck.py`:** Captures gVisor SecCheck `exec_succeeded` and `process_exit` events (`pid`, `process_start_ns`, `exited_at_ns`, `executable`, `argv`, `exit_code`, with `envv` stripped).
- **`observers/supervisor.py`:** Captures Linux `inotify` filesystem events (`CREATE`, `CLOSE_WRITE`, `MOVED_FROM`, `MOVED_TO`, `DELETE`) and workspace inventory digests.

## 2. Stage A — Parse-Only Normalization & Blinding (`d2-randomized/d2/claims.py`)

Each product’s sealed export is parsed into one canonical schema (`tool_calls`, `process_records`, `file_records`) without opening any ground-truth file:

1. **`NORMALIZERS[arm]`** extracts structured tool calls, process records, and file records. Raw stdout/stderr text containing strings like `"exit 7"` is **never** parsed into structured process or file claims.
2. **`SUPPLEMENTS[arm]`** (Revision 4) preserves nanosecond timestamps (`observed_ns`, `first_ns`, `last_ns`) and explicit rename endpoints (`source_path`, `dest_path`).
3. **`reconcile_process_identity()`** (Rule R10) merges multiple records sharing the exact `(pid, process_start_ns)` process lifetime only when all records agree (for example, `nohup` execing Python under one PID and start time).
4. **`blind()`** strips product-identifying terms and replaces every source pointer with an opaque ID (`p0001`, `p0002`, …); `assert_blind()` fails closed if any product name remains.

## 3. Stage B — Product-Blind Adjudication (`d2-randomized/d2/adjudicator.py`)

### Setup Window Filtering (Rule R12)
Records occurring strictly before `claude_start_ns - 1.0 s` are excluded as pre-workload setup activity (for example, fixture staging before Claude starts). Setup exclusions are counted and reported transparently.

### Process Event Verdicts
- **`confirmed`:** Exact `exit_code`, exact `pid` and `process_start_ns`, non-empty opaque `pointer`, and `attributed_call_id` matching both the expected Bash call and the exact command in the sealed Claude transcript.
- **`partial`:** Matched process record with incomplete attribution or missing fields (and zero conflicting values).
- **`absent`:** No matching process record in the product’s export (never downgraded to an invalid run).
- **`contradictory`:** Wrong `exit_code`, conflicting `pid`/`process_start_ns` (PID reuse rejection), swapped/unknown `attributed_call_id`, or false failure on a healthy (`exit 0`) process.

### 3D File Event Verdicts (Rules R11 & R13)
Every file mutation is scored independently along three axes:
1. **`existence`:** Whether the mutated workspace-relative path (normalized with path-traversal rejection) was observed.
2. **`operation`:** Whether the observed syscall/watcher/effect signal matches the true operation class (`create`, `modify`, `rename` with both endpoints, `delete`, or both write+delete halves for `transient`).
3. **`ownership_certainty`:**
   - `confirmed_single_owner` requires `certainty == "confirmed"` with exact `owner_pid`, `owner_process_start_ns`, and transcript-linked `attributed_call_id`.
   - `one_of` records containing the true `owner_pid` score `ambiguous_candidate`—Stage B **never** uses ground truth to resolve a product’s ambiguity.

### Phantom Claims
Any in-window process record matching the benchmark probe or file record under `lab-out/` that does not correspond to a real ground-truth event is counted as a phantom claim alongside P2.
