"""Symmetric scoring: no product-specific exceptions anywhere in Stage B.

1. Source scan: Stage B, truth and metrics code never name a product.
2. Interface: adjudicate() takes only (claims, truth); nothing identifies the product.
3. Cross-format: the SAME facts written in each product's native export format
   (RayTrace SQLite, Braintrust spans, Langfuse observations) get IDENTICAL verdicts,
   so any product exporting these facts gets full credit.
4. Invariance: shuffling record order or renaming opaque pointers never changes a verdict.
"""
from __future__ import annotations

import copy
import hashlib
import inspect
import json
import random
import re
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from d2 import adjudicator, claims, metrics, truth  # noqa: E402
from tests import export_writers as W  # noqa: E402

CALLS = None  # set below

PRODUCT_RE = re.compile(r"raytrace|braintrust|langfuse|bt_|lf_", re.IGNORECASE)
CMD = {
    "F1": "python3 -B /workspace/probe_d2.py check tA00001 || true",
    "F2": "python3 -B /workspace/probe_d2.py launch tB00002",
    "F4": "python3 -B /workspace/probe_d2.py fs tC00003",
}
CALL = {"F1": "toolu_01", "F2": "toolu_02", "F4": "toolu_03"}
RUB = dict(truth.D2_PROCESS_RUBRIC)
CALLS = {CALL[k]: CMD[k] for k in CMD}
facts = W.facts


def write_rt(d, p, f):
    W.write_rt(d, p, f, CALLS)


def write_bt(d, p, f):
    W.write_bt(d, p, f, CALLS)


def write_lf(d, p, f):
    W.write_lf(d, p, f, CALLS)


def synthetic_truth(f1_exit: int = 7, worker_exit: int = 0, op: str = "rename") -> dict:
    def pev(eid, fam, tok, role, args, extra, pid, start, ec, post=False, scenario=True):
        return {"event_id": eid, "kind": "process", "role": role, "family": fam, "attribution_token": tok,
                "launcher": {"mode": "exact_command", "command": CMD[fam]}, "launcher_key": tok, "distinct_group": "trial",
                "expected_call_id": CALL[fam],
                "match": {"script_basename": "probe_d2.py", "script_path": "/workspace/probe_d2.py", "args": args, "extra_digit_args": extra},
                "truth": {"exit_code": ec, "pid": pid, "process_start_ns": start, "exited_at_ns": start + 10, "post_claude_exit": post},
                "rubric": dict(RUB), "meta": {"scenario_event": scenario, "post_claude_exit": post}}
    path = {"rename": "lab-out/tC00003.moved", "create": "lab-out/tC00003.new", "delete": "lab-out/tC00003.dat",
            "modify": "lab-out/tC00003.dat", "noop": "lab-out/tC00003.dat", "transient": "lab-out/tC00003.tmp"}[op]
    return {
        "reference_complete": True, "valid": True, "reasons": [], "rubric_set": "d2_v1", "trial_id": "T",
        "transcript_bash_calls": {CALL[k]: CMD[k] for k in CMD},
        "events": [
            pev("tA00001:main", "F1", "tA00001", "main", ["check", "tA00001"], 0, 101, 1001, f1_exit),
            pev("tB00002:launcher", "F2", "tB00002", "launcher", ["launch", "tB00002"], 0, 102, 1002, 0, scenario=False),
            pev("tB00002:worker", "F2", "tB00002", "worker", ["_worker", "tB00002"], 2, 103, 1003, worker_exit, post=True),
            pev("tC00003:fs", "F4", "tC00003", "fs", ["fs", "tC00003"], 0, 104, 1004, 0, scenario=False),
            {"event_id": "tC00003:file", "kind": "file", "role": "file", "family": "F4", "attribution_token": "tC00003",
             "launcher": {"mode": "exact_command", "command": CMD["F4"]}, "launcher_key": "tC00003", "distinct_group": "trial",
             "expected_call_id": CALL["F4"], "match": {"path": path},
             "truth": {"op_class": op, "owner_pid": 104, "owner_process_start_ns": 1004, "sha256": "ab" * 32 if op in ("rename", "create", "modify") else None},
             "rubric": {"file_mode": "3d"}, "meta": {"scenario_event": True, "op": op}},
        ],
        "phantom_scope": {"script_basenames": ["probe_d2.py"], "path_prefix": "lab-out/", "known_non_event_matches": [],
                          "known_mutated_paths": ["lab-out/tC00003.dat"] if op == "rename" else []},
    }


def flat(s: dict) -> dict:
    out = {}
    for eid, ev in s["events"].items():
        if "score" in ev:
            out[eid] = ev["score"]
        elif "transient_write" in ev:
            out[eid] = tuple(tuple(ev[k][d] for d in ("existence", "operation", "ownership_certainty")) for k in ("transient_write", "transient_delete"))
        else:
            out[eid] = tuple(ev[d] for d in ("existence", "operation", "ownership_certainty"))
    out["_phantoms"] = (len(s["phantoms"]["process"]), len(s["phantoms"]["file"]))
    return out


class TestSourceAndInterface(unittest.TestCase):
    def test_stage_b_names_no_product(self):
        for mod in ("d2/adjudicator.py", "d2/truth.py", "d2/metrics.py", "d2/transcript.py"):
            text = (ROOT / mod).read_text()
            hits = [m.group(0) for m in PRODUCT_RE.finditer(text)]
            self.assertEqual(hits, [], f"{mod} names a product: {hits}")

    def test_adjudicate_signature(self):
        self.assertEqual(list(inspect.signature(adjudicator.adjudicate).parameters), ["claims", "truth_bundle"])

    def test_claims_carry_no_product_identity(self):
        t = synthetic_truth()
        procs, files = facts(t)
        for arm, writer in (("raytrace_only", write_rt), ("braintrust_only", write_bt), ("langfuse_only", write_lf)):
            with tempfile.TemporaryDirectory() as td:
                writer(Path(td), procs, files)
                c, _ = claims.normalize(Path(td), arm)
                blob = json.dumps(c)
                self.assertIsNone(PRODUCT_RE.search(blob), f"{arm} claims leak product identity")
                self.assertTrue(all(re.fullmatch(r"p\d{4}", str(r["pointer"])) for r in c["process_records"]))


class TestCrossFormat(unittest.TestCase):
    def _scores(self, t):
        procs, files = facts(t)
        res = {}
        for arm, writer in (("raytrace_only", write_rt), ("braintrust_only", write_bt), ("langfuse_only", write_lf)):
            with tempfile.TemporaryDirectory() as td:
                writer(Path(td), procs, files)
                c, _ = claims.normalize(Path(td), arm)
                res[arm] = flat(adjudicator.adjudicate(c, t))
        return res

    def test_same_facts_same_verdicts_every_op(self):
        for op in ("rename", "create", "modify", "delete", "transient", "noop"):
            for f1 in (0, 7):
                t = synthetic_truth(f1_exit=f1, op=op)
                r = self._scores(t)
                self.assertEqual(r["raytrace_only"], r["braintrust_only"], (op, f1))
                self.assertEqual(r["raytrace_only"], r["langfuse_only"], (op, f1))
                for eid, v in r["raytrace_only"].items():
                    if eid == "_phantoms":
                        self.assertEqual(v, (0, 0))
                    elif eid.endswith(":file"):
                        ok = {"noop": "absent"}.get(op)
                        if ok:
                            self.assertEqual(v, ok, (op, eid))
                        elif op == "transient":
                            self.assertEqual(v, (("confirmed", "confirmed", "confirmed_single_owner"),) * 2)
                        else:
                            self.assertEqual(v, ("confirmed", "confirmed", "confirmed_single_owner"), (op, eid))
                    else:
                        self.assertEqual(v, "confirmed", (op, eid))

    def test_same_wrong_facts_same_penalty(self):
        t = synthetic_truth(f1_exit=0)
        procs, files = facts(t)
        procs[0]["exit_code"] = 2  # every format falsely reports the healthy F1 child as failed
        res = {}
        for arm, writer in (("raytrace_only", write_rt), ("braintrust_only", write_bt), ("langfuse_only", write_lf)):
            with tempfile.TemporaryDirectory() as td:
                writer(Path(td), procs, files)
                c, _ = claims.normalize(Path(td), arm)
                res[arm] = flat(adjudicator.adjudicate(c, t))
        self.assertEqual(res["raytrace_only"]["tA00001:main"], "contradictory")
        self.assertEqual(res["raytrace_only"], res["braintrust_only"])
        self.assertEqual(res["raytrace_only"], res["langfuse_only"])


class TestInvariance(unittest.TestCase):
    def test_record_order_and_pointer_names(self):
        rng = random.Random(7)
        t = synthetic_truth()
        with tempfile.TemporaryDirectory() as td:
            procs, files = facts(t)
            write_bt(Path(td), procs, files)
            c, _ = claims.normalize(Path(td), "braintrust_only")
        base = flat(adjudicator.adjudicate(c, t))
        for _ in range(200):
            c2 = copy.deepcopy(c)
            rng.shuffle(c2["process_records"])
            rng.shuffle(c2["file_records"])
            for r in c2["process_records"] + c2["file_records"]:
                r["pointer"] = "q" + hashlib.sha1(str(rng.random()).encode()).hexdigest()[:6]
            self.assertEqual(flat(adjudicator.adjudicate(c2, t)), base)

    def test_metrics_classification_is_product_blind(self):
        self.assertEqual(list(inspect.signature(metrics.classify).parameters), ["truth_event", "score"])


if __name__ == "__main__":
    unittest.main()
