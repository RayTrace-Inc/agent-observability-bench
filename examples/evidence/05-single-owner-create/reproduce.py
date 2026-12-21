#!/usr/bin/env python3
"""Offline standalone verification script for 05-single-owner-create.

Re-scores the sanitized RayTrace, Braintrust, and Langfuse claims against each trial's
independent ground truth using the frozen Stage B adjudicator and verifies exact match
with expected-verdicts.json. Note: the three arms are drawn from separate matched E2B
executions (never simultaneous multi-product runs).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

CASE_DIR = Path(__file__).resolve().parent
REPO_ROOT = CASE_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "d2-randomized"))

from d2 import adjudicator, claims  # noqa: E402


def main() -> int:
    expected = json.loads((CASE_DIR / "expected-verdicts.json").read_text(encoding="utf-8"))
    summary = {"case": expected["case"], "arms": {}}
    for arm in ("raytrace", "braintrust", "langfuse"):
        c = json.loads((CASE_DIR / arm / "claims.json").read_text(encoding="utf-8"))
        t = json.loads((CASE_DIR / "ground-truth" / f"{arm}_truth.json").read_text(encoding="utf-8"))
        claims.assert_blind(c)
        scored = adjudicator.adjudicate(c, t)
        eid = expected["arms"][arm]["event_id"]
        got_event = scored["events"][eid]
        exp_event = expected["arms"][arm]["verdict"]
        if got_event != exp_event:
            raise SystemExit(f"MISMATCH on {arm} {eid}:\n  got={got_event}\n  exp={exp_event}")
        if scored["phantoms"]["process"] or scored["phantoms"]["file"]:
            raise SystemExit(f"UNEXPECTED PHANTOM on {arm}: {scored['phantoms']}")
        summary["arms"][arm] = {
            "trial_id": expected["arms"][arm]["trial_id"],
            "event_id": eid,
            "verdict": got_event,
            "match": True,
        }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
