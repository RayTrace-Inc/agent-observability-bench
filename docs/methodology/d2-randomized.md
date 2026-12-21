# D2 methodology: randomized, blinded validation

This page explains how D2 works and why. The normative text is the frozen
`d2-randomized/prereg/criteria.md`; where the two differ, the criteria win.

## Question

D1 showed, on fixed scenarios, which execution facts each product's own export contains. D2 asks
how reliably: detection rates, false positives and false negatives when outcomes are randomized
and hidden from everyone who could influence the result, and when every product is scored by the
same code that cannot tell them apart.

## Design

| | |
|---|---|
| Arms | `raytrace_only`, `braintrust_only`, `langfuse_only`, `none` (control) |
| Providers | E2B and Modal microVMs, gVisor (`runsc` 20260817.0) |
| Agent | Claude Code with the versions pinned in `catalog/release-catalog.json` (identical to D1) |
| Pilot | 16 trials (2 per arm × provider cell). Never part of a D2 result. |
| Main | 240 trials (30 per cell) in randomized blocks of 8, one trial per cell per block |
| Replacements | 40 sealed spares; a spare takes the cell of an invalid or crashed trial; no seed runs twice |
| Budget | ≤ $10 cumulative estimated compute, including the pilot, failures and retries |

Each trial runs four commands, one per family, in a seeded order: a masked child exit (F1), a
detached worker that may outlive Claude (F2), a descendant chain with an optional failing hop
(F3), and a file mutation (F4: create, modify, rename, delete, transient or noop). Exit codes,
timings, detach methods and file operations are drawn from a 32-byte seed per trial. The helper
script inside the sandbox holds no outcomes; it learns its role once from a root-only plan server
that answers only the exact planned command line.

## Blinding

* Plans are generated at pre-registration, encrypted, and committed by hash
  (`prereg/commitments.json`). The schedule (`prereg/schedule.json`) is public; outcomes are not.
* Truth comes from independent observers (gVisor seccheck process lifecycle, host inotify
  journal, final inventory) and Claude's transcript, never from the products.
* Truth-side files are encrypted as soon as they are collected and unsealed only after every
  Stage A claims file in scope is committed by hash (`ledger/d2_phases.jsonl`).
* Stage A parses each product's own export with the frozen D1 extractors, replaces record
  pointers with opaque ids and removes product names from free text (R7). Stage B is one
  adjudicator with no product branches; tests enforce that it names no product and that the
  same facts in any export format get the same verdict.
* An independent second scorer (Codex) scores a sealed random sample of 48 main trials from coded
  claims and truth only, and its result is committed before per-arm results are computed.

## Validity and scoring

A trial is scored only when the runner's ledger says valid, the independent truth rebuild says
valid, and the product's export is usable; every attempt is reported per arm in exactly one
category (R2). Process events are `confirmed` only with the exact exit, the one correct
transcript-linked call and the exact process identity; file events are scored on existence,
operation and ownership separately. Pre-registered primary endpoints: P1 failure sensitivity
(strict), P2 false-positive rate (with phantom claims alongside), P3 post-exit failure
sensitivity, each per arm with Wilson intervals and a trial-cluster bootstrap.

## Pre-registration and its revisions

Every change to code, criteria or tests that could affect a result requires a new revision:
the prior manifest is preserved byte for byte, the new manifest records what it supersedes, and
the revision is appended to `ledger/d2_prereg.jsonl`. Plans, seeds, commitments and the schedule
have never changed.

| Rev | Trigger | Repairs |
|---|---|---|
| 1 | D2-0 build | initial registration |
| 2 | independent D2-0 review | R1 re-check every commitment before each later step; R2 per-arm accounting of every attempt and double validity; R3 per-arm stop rule; R4 Codex completeness |
| 3 | 16-trial pilot and its review | R5 phantom counts must be nonnegative integers; R6 packet copies checked against committed sources; R7 product names removed from claims; R8 replayed transcript records not counted; R9 observer watches `IN_MODIFY` |
| 4 | independent pilot audit | R10 process-lifetime reconciliation (identical PID and start time only); R11 rename source and destination kept, operation visibility scored apart from ownership; R12 common workload observation window, setup-time records reported separately |
| 5 | independent review of revision 4 | R13 a single file record may establish both halves of a transient event only with its own explicit signal for each half; ownership and unseen contents never inferred |

The pilot stays scored under revision 2. Each later revision re-ran the pilot read-only: with
the new fixes switched off the code reproduces every committed verdict, and every changed verdict
is listed with its raw evidence pointer and reason (`reports/rev3-pilot-reanalysis.txt`,
`reports/rev4-pilot-reanalysis/`, `reports/rev5-pilot-reanalysis/`).

## What the pilot shows, and what it does not

The pilot exists to find measurement defects before the main experiment. The pilot and the
reviews of it led to repairs R5–R13. Its per-arm counts are far too small for any conclusion and
are not a D2 result.

## Reproducing

Everything except cloud execution runs locally with the standard library: the full test suite
(102 tests at revision 5), the 24-run D1 replay gate on sanitized fixtures, differential fuzzing of
Stage A/B against the frozen D1 scorer, symmetry tests across the three export formats, and an
optional local gVisor end-to-end run. See `d2-randomized/README.md`.
