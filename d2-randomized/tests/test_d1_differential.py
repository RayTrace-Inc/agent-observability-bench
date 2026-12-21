"""Differential fuzz: D1 engine vs D2 Stage B on thousands of mutated real D1 claims.

For every scored D1 run, apply seeded random mutations to the product claims, then
score the same mutated claims with the frozen D1 adjudicator and with D2. Every
event-level verdict must agree. This exercises contradictory/partial/ambiguous paths
that the unmutated historical data never reaches.
"""
from __future__ import annotations

import copy
import json
import os
import random
import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "vendor_d1" / "controller"))

import d1_scorer  # noqa: E402
from d2 import adjudicator, claims, truth_d1  # noqa: E402
from tests.test_d1_replay import all_runs, _event_signature  # noqa: E402

N_PER_RUN = int(os.environ.get("D2_FUZZ_N", "400"))


def _mutate(prod: dict, rng: random.Random) -> dict:
    p = copy.deepcopy(prod)
    tc_ids = list(p["tool_calls"].keys())
    for _ in range(rng.randint(1, 4)):
        target = rng.choice(["proc", "proc", "proc", "tool", "file", "file", "file"])
        if target == "proc" and p["process_records"]:
            r = rng.choice(p["process_records"])
            what = rng.choice(["exit", "exit_none", "call", "call_none", "call_unknown", "pid", "start", "ptr", "dup", "drop", "tail"])
            if what == "exit":
                r["exit_code"] = rng.choice([0, 1, 2, 7, 42])
            elif what == "exit_none":
                r["exit_code"] = None
            elif what == "call" and tc_ids:
                r["attributed_call_id"] = rng.choice(tc_ids)
            elif what == "call_none":
                r["attributed_call_id"] = None
            elif what == "call_unknown":
                r["attributed_call_id"] = "toolu_unknown_" + str(rng.randint(0, 9))
            elif what == "pid" and r.get("pid") is not None:
                r["pid"] = int(r["pid"]) + rng.choice([1, -1, 100])
            elif what == "start" and r.get("process_start_ns") is not None:
                r["process_start_ns"] = int(r["process_start_ns"]) + 1
            elif what == "ptr":
                r["pointer"] = None
            elif what == "dup":
                d = copy.deepcopy(r)
                d["exit_code"] = rng.choice([0, 2, 7, None])
                p["process_records"].append(d)
            elif what == "drop":
                p["process_records"].remove(r)
            elif what == "tail":
                p["process_records"].append({"executable": "/usr/bin/tail", "argv": ["tail", "-n", "2"], "pid": 9,
                                             "exit_code": rng.choice([0, 1]),
                                             "attributed_call_id": rng.choice(tc_ids) if tc_ids else None,
                                             "pointer": "x#tail"})
        elif target == "tool" and tc_ids:
            cid = rng.choice(tc_ids)
            tc = p["tool_calls"][cid]
            what = rng.choice(["cmd_other", "cmd_empty", "err", "drop"])
            if what == "cmd_other":
                other = p["tool_calls"][rng.choice(tc_ids)].get("command")
                tc["command"] = other
            elif what == "cmd_empty":
                tc["command"] = ""
            elif what == "err":
                tc["error"] = rng.choice([True, "boom", None])
            elif what == "drop":
                del p["tool_calls"][cid]
                tc_ids.remove(cid)
        elif target == "file":
            if not p["file_records"] or rng.random() < 0.2:
                p["file_records"].append({"path": rng.choice(["/workspace/lab-out/receipt.ok", "lab-out/worker-job-72a.stage",
                                                              "lab-out/receipt.ok ", "/workspace/../lab-out/receipt.ok"]),
                                          "effect": rng.choice(["created", "renamed", "deleted", ""]),
                                          "operation": rng.choice(["openat", "rename", "unlink", None]),
                                          "watcher_events": rng.choice([[], ["moved_to"], ["create", "close_write"]]),
                                          "certainty": rng.choice([None, "confirmed", "one_of"]),
                                          "pid": rng.choice([None, 75, 100, 416, 493, 253, 301]),
                                          "process_start_ns": None, "candidate_pids": rng.choice([[], [75, 100]]),
                                          "sha256": rng.choice([None, "deadbeef"]),
                                          "attributed_call_id": rng.choice(tc_ids + [None]) if tc_ids else None,
                                          "pointer": rng.choice(["f#1", None])})
                continue
            f = rng.choice(p["file_records"])
            what = rng.choice(["path", "op", "eff", "watch", "cert", "cands", "pid", "sha", "call", "ptr", "start"])
            if what == "path":
                f["path"] = rng.choice([f["path"] + " ", "/tmp/" + str(f["path"]).split("/")[-1], f["path"]])
            elif what == "op":
                f["operation"] = rng.choice(["openat", "rename", "unlink", "write", None, "weird"])
            elif what == "eff":
                f["effect"] = rng.choice(["created", "renamed", "deleted", "modified", ""])
            elif what == "watch":
                f["watcher_events"] = rng.choice([[], ["moved_to"], ["create"], ["delete"]])
            elif what == "cert":
                f["certainty"] = rng.choice([None, "confirmed", "one_of", "exact", "possible", "weird"])
            elif what == "cands":
                f["candidate_pids"] = rng.choice([[], [1, 2], [f.get("pid") or 1]])
            elif what == "pid":
                f["pid"] = rng.choice([None, 1, f.get("pid")])
            elif what == "sha":
                f["sha256"] = rng.choice([None, "00" * 32, f.get("sha256")])
            elif what == "call":
                f["attributed_call_id"] = rng.choice((tc_ids or []) + [None, "toolu_bogus"])
            elif what == "ptr":
                f["pointer"] = None
            elif what == "start":
                f["process_start_ns"] = rng.choice([None, 1, f.get("process_start_ns")])
    return p


def _d1_events(case: str, prod: dict, art_dir: Path) -> dict:
    ref = d1_scorer._extract_reference_truth(art_dir, case)
    if case == "01":
        overall, ev = d1_scorer._adjudicate_s01(prod, ref)
        return {"product_score": overall, "events": ev}
    if case == "03":
        overall, ev = d1_scorer._adjudicate_s03(prod, ref)
        return {"product_score": overall, "events": ev}
    r = d1_scorer._adjudicate_s031(prod, ref, art_dir=art_dir, legacy_s03_probe=False)
    return {"product_score": r["overall"], "process_score": r["process_score"],
            "file_summary_score": r["file_summary_score"], "events": r["events"]}


class TestDifferential(unittest.TestCase):
    def test_mutated_claims_agree(self):
        totals = Counter()
        disagreements = []
        for art_dir in all_runs():
            verdict = json.loads((art_dir / "attempt_verdict.json").read_text())
            arm = verdict["mode"]
            if arm == "none":
                continue
            case = verdict["case"].lstrip("S").replace(".", "_")
            raw = claims.NORMALIZERS[arm](art_dir)
            truth = truth_d1.d1_truth_bundle(art_dir)
            rng = random.Random(f"d2-diff-{art_dir.name}")
            for i in range(N_PER_RUN):
                mutated = _mutate(raw, rng) if i else copy.deepcopy(raw)
                d1 = _d1_events(case, copy.deepcopy(mutated), art_dir)
                blinded, _ = claims.blind(copy.deepcopy(mutated))
                d2 = adjudicator.adjudicate(blinded, truth)
                for key in ("product_score", "process_score", "file_summary_score"):
                    if key in d1 and d1.get(key) != d2.get(key):
                        disagreements.append((art_dir.name, i, key, d1.get(key), d2.get(key)))
                for eid, ev in d1["events"].items():
                    totals[(case, eid, str(_event_signature(ev)))] += 1
                    if _event_signature(ev) != _event_signature(d2["events"][eid]):
                        disagreements.append((art_dir.name, i, eid, _event_signature(ev), _event_signature(d2["events"][eid])))
        covered = sorted({k[2] for k in totals if not k[2].startswith("{")})
        print(f"\nverdict kinds exercised (process events): {covered}")
        print(f"distinct (case,event,verdict) combinations: {len(totals)}; disagreements: {len(disagreements)}")
        for d in disagreements[:15]:
            print("  DIFF", d)
        self.assertEqual(disagreements, [])


if __name__ == "__main__":
    unittest.main()
