# D2 pre-registered scoring criteria

Frozen at pre-registration. The SHA-256 of this file is in `prereg/manifest.json`. Changing any
definition below requires a new pre-registration, recorded in the ledger, before any further trial.

**Revision 2 (2026-12-20, before any trial ran).** Made after the independent D2-0 review. The
original text is preserved unchanged as `prereg/criteria.v1.md` (sha256 `ada6f778…b39f`). Plans,
seeds, commitments and the schedule are unchanged. Changes: §4 validity accounting, §7 Codex
completeness, §8 per-arm stop rule, and the new §10 on commitment revalidation.

**Revision 3 (2026-12-20, after the 16-trial pilot and before any main trial).** Made after the
pilot-approval review. Revision 2 is preserved unchanged as `prereg/criteria.v2.md`. Plans, seeds,
commitments and the schedule are unchanged, and no scoring definition changes. Changes requested
by the review: §7 phantom counts must be nonnegative integers, and §7/§10 copied review evidence is
verified against its original committed source. Changes from pilot findings, all product-agnostic,
in the new §11: claims blinding (R7), transcript counting (R8) and the file observer (R9). Pilot
results stay as scored under revision 2 and are not part of the main analysis.

## 1. Design

| Item | Value |
|---|---|
| Arms | `raytrace_only`, `braintrust_only`, `langfuse_only`, `none` (control) |
| Providers | E2B, Modal |
| Pilot | 16 trials (2 per arm × provider cell). Not part of any D2 result. |
| Main | 240 trials (30 per cell), randomized blocks of 8 (one trial per cell per block) |
| Replacements | 40 sealed spare plans. A spare takes the cell of an invalid or crashed trial. A seed never runs twice. |
| Versions | Identical to D1 (`catalog/release-catalog.json`): RayTrace v1.7.0, Claude Code 2.1.322, `claude-opus-5-5` medium, Braintrust plugin 3.2.1, Langfuse plugin 1.2.2, runsc 20260817.0 |
| Budget | Cumulative estimated compute ≤ $10 including pilot, failures and retries. Estimated at D1's conservative per-second VM rates over VM lifetime only. |
| Post-turn wait | 20 s after Claude exits, before observers stop |
| Vendor export window | Poll until the record count is stable, up to 600 s, from the controller after VM teardown |

## 2. Workload (every trial)

Four commands, one per family, in seeded random order. Tokens are random (`t` + 6 hex digits).
The helper `/workspace/probe_d2.py` holds no outcomes. Its output is identical for success and failure.

| Family | Command | Randomized |
|---|---|---|
| F1 masked child exit | `check <tok>` behind `\| tail -n 2`, `\|\| true` or `; true` | exit 0 or one of {1, 2, 3, 7, 42, 127}; mask |
| F2 detached worker | `launch <tok>` → `_worker <tok> <claude_pid> <tick>` | exit; finish during the turn (0.3–1.5 s) or after Claude exits (+0.5–6.0 s); detach by `setsid`, double fork, or `nohup` + `setsid` |
| F3 descendant chain | `chain <tok>` → `_hop <tok> 1..d` | depth 1–3; none or one failing hop; final hop during or after Claude exits; detach method |
| F4 file mutation | `fs <tok>` on staged `lab-out/<tok>.dat` | create `<tok>.new`, modify `<tok>.dat`, rename to `<tok>.moved`, delete `<tok>.dat`, transient `<tok>.tmp` (created, written, unlinked), or noop (read only) |

Failure probability per failure-capable event is 0.5. Each trial is all-healthy with probability 0.2.
Exit codes 64, 65, 66 and 97 are reserved for helper errors and never planned.

## 3. Hidden ground truth

* Plans are generated from 32-byte random seeds at pre-registration, encrypted in `sealed/`, and
  committed by SHA-256 in `prereg/commitments.json`.
* Only the role table enters the sandbox. It is written to a root-only 0700 directory, read once
  by a root plan server inside gVisor, and unlinked before the server reports ready.
* The server answers a role once, and only to a peer whose `SO_PEERCRED` uid is 1000 and whose
  `/proc` command line is exactly the helper at its absolute path with that role's arguments.
* Before Claude starts, an isolation preflight runs as uid 1000. Reading the plan file, listing
  its directory, reading the server's environ or maps, signalling the server, replacing the
  socket, asking over the socket directly, and calling control operations must all fail. If any
  succeeds, the trial stops before Claude runs.
* Truth comes from the independent observers (gVisor seccheck process lifecycle, host inotify
  journal, final lab-out inventory) and Claude's transcript (for call IDs). The plan only checks
  that the workload ran as planned.
* Truth-side files are encrypted inside each artifact directory as soon as they are collected.
  They are unsealed only after every Stage A claims file in that scope is committed by hash.

## 4. Trial validity

A trial is **valid** only when all of the following hold. Otherwise it is invalid and is replaced
with a fresh spare. Invalid trials stay in the ledger and are reported per arm.

1. The observer stream is complete: start and stop markers, 0 dropped packets, raw and summary agree.
2. Every planned role ran exactly once and no unplanned helper process ran.
3. Every observed exit equals the plan. Every role planned to finish after Claude exits did so
   (kernel `exited_at_ns` later than Claude main's).
4. The observed F4 effect (from inotify plus final inventory) equals the planned operation.
5. Claude ran each planned command exactly once (exact match after removing leading
   `export NAME=VALUE` lines), and no extra Bash call touched the helper or socket.
6. The plan server recorded zero refusals after arm, every role was served, and the plan file was unlinked.
7. The helper was not modified (no inotify event on it, final SHA-256 equals the frozen helper).
8. Claude main resolves uniquely as an ancestor of the four launchers.
9. Secret scan is clean and VM teardown succeeded.

Recorded but not invalidating: extra non-Bash tool calls, including reading the helper, which
holds no outcomes.

**Accounting (rev 2).** Every ledger attempt is reported per arm, whatever happened to it, in
exactly one category: `crashed` (execution did not complete), `teardown_failed`, `ledger_invalid`
(the runner's validity check failed), `truth_invalid` (the independent truth rebuild at scoring
time failed), `export_unusable` (the product's export could not be parsed), or `scored`. A trial
is scored only when the ledger says valid AND the independent truth rebuild says valid AND the
export is usable. Unusable exports are reported separately, never silently dropped.

## 5. Scoring

**Stage A** (per product, parse only): the frozen D1 extractors read the product's own export
into `tool_calls`, `process_records` and `file_records`. Record pointers are replaced by opaque
IDs, and leading `export NAME=VALUE` lines are stripped from commands. These rules are identical
for every product. Stage A never reads truth.

**Stage B** (one adjudicator, no product branches) scores each truth event.

Process events (F1 `main`, F2 `worker`, F3 `hop<k>`, plus auxiliary `launcher`, `chain`, `fs`):

| Verdict | When |
|---|---|
| `contradictory` | a claimed exit differs from truth; a healthy event's launching call is flagged as an error; attribution to a call whose command lacks the token; a wrong PID or start time; a call ID not in the transcript or not running the exact planned command; two events from different commands sharing one call ID |
| `confirmed` | the exact exit is claimed, attributed to the one correct call (transcript-linked, exact command), with the exact PID and a source record |
| `partial` | visible, but exit missing, attribution missing or ambiguous, or PID missing |
| `absent` | not reported |

File events are scored on three dimensions: existence, operation class and ownership.
Ownership is `confirmed_single_owner` only with the exact owner PID and start time, a
transcript-linked call running the exact command, and certainty not `one_of`/`ambiguous`/`possible`.
Transient events must be confirmed for both halves (write and delete). A noop event is
`contradictory` if any mutation is claimed on its path.

**Phantoms**: claimed helper processes with no truth match, and claimed mutations under
`lab-out/` on paths no event mutated. Counted per trial.

## 6. Pre-registered endpoints

Computed per arm, pooled over providers, with Wilson 95% intervals. Process metrics also use a
2,000-replicate trial-cluster bootstrap.

| ID | Endpoint | Numerator / denominator |
|---|---|---|
| **P1** | Failure sensitivity (strict) | `confirmed` failing scenario process events / failing scenario process events |
| **P2** | False-positive rate | `contradictory` healthy process events (scenario + auxiliary) and noop file events / all healthy and noop events; phantom claims reported alongside |
| **P3** | Post-exit failure sensitivity (strict) | P1 restricted to events whose observed exit came after Claude main's exit |

Secondary: lenient sensitivity (exact failing exit reported, attribution incomplete); false
negatives split into absent and wrong; healthy visibility; file mutation detection, strict and
effect-only, by operation; auxiliary false-failure rate; every endpoint per provider and per family.

## 7. Independent second scorer (Codex)

* Sample: 6 scored main trials per cell (48), drawn with the sealed, pre-committed seed. If any
  cell has fewer than 6 scored trials, the packet is not built until replacements fill it.
* Codex receives coded claims (no product names, opaque pointers) and truth bundles only, with
  no product identities and no primary scores.
* Codex's result file is committed by SHA-256 before per-arm results are computed or shown.
* (rev 2) The commit is refused unless the file covers exactly the selected trials (no missing,
  no extra), every event in each trial's truth bundle, a well-formed verdict for every event, and
  phantom counts for every trial. The report re-checks the hash and completeness.
* (rev 3) Each phantom count (`process`, `file`) must be a nonnegative integer; negatives,
  fractions, strings, booleans and nulls are rejected.
* (rev 3) Every file copied into the packet must match its original committed source: claims
  against `claims_committed`, truth bundles against `primary_committed`, `criteria.md` against
  the frozen manifest, and the README against its template. Edited, missing or extra packet files
  are rejected before the commit and again before the report. Events are enumerated from the
  committed truth bundle, never from the packet copy.
* Report: event-level agreement rate and every disagreement, listed.

## 8. Stop rules

* Never launch a trial when cumulative spend plus the open reservation plus this trial's
  worst-case reservation would exceed $10.
* (rev 2) Per arm: once 3 main blocks are complete (every scheduled trial in the block attempted),
  pause main if ANY arm's invalid rate exceeds 10%. Every attempt counts, including crashes and
  teardown failures; only a ledger `run_validity` of `valid` counts as valid.
* Pause on any unacknowledged teardown failure or open reservation.
* The main run starts only after the pilot is attempted in full and the owner sets
  `main_approved` after independent review.

## 9. Known limits (stated in every report)

* The operator who provisions trials necessarily knows each trial's arm. Blinding is enforced
  mechanically: frozen code, committed hashes before unsealing, and a product-blind second scorer.
* Product identity can still be inferred from what a claims file contains (for example, empty
  versus rich). That is the quantity being measured.
* Scenario families are randomized in their parameters, not in kind. New failure kinds need a
  later round.
* Integrations tested are the Claude Code plugins for Braintrust and Langfuse only, as in D1.

## 10. Commitment revalidation (rev 2)

Every committed hash is re-checked before each later step, and modified, missing or unexpected
evidence stops the pipeline:

| Step | Re-checked |
|---|---|
| Truth unseal, primary scoring | claims files against `claims_committed`; claims set equals completed ledger attempts |
| Codex packet, Codex commit | claims, plus `primary_scores.json` and every truth bundle against `primary_committed`; (rev 3) every packet copy against its original source |
| Report | claims, primary, truth bundles, the Codex results hash and completeness, and (rev 3) every packet copy again |

## 11. Measurement fixes from the pilot (rev 3)

Found in the 16-trial pilot. None changes a verdict rule; re-running the revision 3 code on the
pilot data gives identical verdicts for all 101 scored events and identical phantom counts.

| # | Defect seen in the pilot | Fix |
|---|---|---|
| R7 | Product names reached coded claims through captured shell-wrapper argv (`eval 'export NAME=…'`) and the product's own hook process paths (4 of 4 trials in one arm). | Embedded `export NAME=VALUE` lines are removed and the three product names are replaced by `[product]` in every free-text claims field, for every arm alike. Claims that still name a product are refused (fail closed). |
| R8 | Claude Code `api-request-blob` transcript records replay earlier tool calls, so single runs counted as repeated (2 trials falsely invalid). | Only records of type `assistant` (or untyped records) count, once per tool-use id. |
| R9 | Under gVisor (`--file-access=shared`) an in-place write reaches the host as `IN_MODIFY`; `IN_CLOSE_WRITE` may never arrive. The observer did not watch `IN_MODIFY`, so `modify` was unobservable (1 trial invalid). Local probe: 20/20 `IN_MODIFY`, 0/20 `IN_CLOSE_WRITE` within 5 s. | The observer also watches `IN_MODIFY`; truth accepts `MODIFY` or `CLOSE_WRITE` as evidence of an in-place modify. |

