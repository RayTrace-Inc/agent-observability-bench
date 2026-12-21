"""Gate: D2 Stage A + Stage B must reproduce every historical D1 verdict (24/24)."""
from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "vendor_d1" / "controller"))

import d1_scorer  # noqa: E402
from d2 import adjudicator, claims, truth_d1  # noqa: E402

D1_ARTIFACTS = Path(os.environ.get("D1_ARTIFACTS", str(ROOT.parent / "fixtures" / "d1-historical")))
RUN_PREFIXES = ("D1-P", "D1-W", "D1-X")


def _event_signature(ev: dict) -> object:
    if "score" in ev:
        return ev["score"]
    return {k: ev.get(k) for k in ("existence", "operation", "ownership_certainty")}


def replay_one(art_dir: Path) -> dict:
    base = d1_scorer.score_attempt(art_dir)
    verdict = json.loads((art_dir / "attempt_verdict.json").read_text())
    arm = verdict["mode"]
    if arm == "none":
        return {"run": verdict["run_id"], "agree": base["product_score"] == "not_scored_neutral_baseline",
                "d1": base["product_score"], "d2": "not_scored_neutral_baseline", "diffs": []}
    c, _ptrs = claims.normalize(art_dir, arm)
    t = truth_d1.d1_truth_bundle(art_dir)
    d2 = adjudicator.adjudicate(c, t)
    diffs = []
    for key in ("product_score", "process_score", "file_summary_score"):
        if key in base or key in d2:
            if base.get(key) != d2.get(key):
                diffs.append((key, base.get(key), d2.get(key)))
    for eid, bev in (base.get("events") or {}).items():
        dev = d2["events"].get(eid)
        if dev is None:
            diffs.append((eid, _event_signature(bev), None))
        elif _event_signature(bev) != _event_signature(dev):
            diffs.append((eid, _event_signature(bev), _event_signature(dev)))
    extra = set(d2["events"]) - set(base.get("events") or {})
    for eid in extra:
        diffs.append((eid, None, _event_signature(d2["events"][eid])))
    return {"run": verdict["run_id"], "agree": not diffs, "d1": base.get("product_score"),
            "d2": d2.get("product_score"), "diffs": diffs}


def all_runs() -> list[Path]:
    runs = sorted(p for p in D1_ARTIFACTS.iterdir() if p.is_dir() and p.name.startswith(RUN_PREFIXES))
    return runs


class TestD1Replay(unittest.TestCase):
    def test_24_of_24(self):
        runs = all_runs()
        self.assertEqual(len(runs), 24, f"expected 24 D1 P/W/X runs, found {len(runs)}")
        results = [replay_one(r) for r in runs]
        bad = [r for r in results if not r["agree"]]
        for r in results:
            print(f"{r['run']}: D1={r['d1']} D2={r['d2']} {'AGREE' if r['agree'] else 'DIFF ' + str(r['diffs'])}")
        self.assertEqual(bad, [], f"{len(bad)} runs disagree")


if __name__ == "__main__":
    unittest.main()
