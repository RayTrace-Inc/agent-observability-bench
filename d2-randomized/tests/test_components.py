"""Plan generator, sealing/phase order, metrics, and runner launch gates."""
from __future__ import annotations

import json
import os
import random
import re
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from d2 import metrics, plan as planmod, seal  # noqa: E402


class TestPlan(unittest.TestCase):
    def test_deterministic_per_seed_and_distinct_across_seeds(self):
        s = bytes(range(32))
        self.assertEqual(planmod.generate_plan("X", s), planmod.generate_plan("X", s))
        self.assertNotEqual(planmod.commitment(planmod.generate_plan("X", s)),
                            planmod.commitment(planmod.generate_plan("X", bytes(range(1, 33)))))

    def test_distribution_over_10k_plans(self):
        rng = random.Random(1)
        c = Counter()
        n = 10000
        for i in range(n):
            p = planmod.generate_plan(f"X{i}", bytes(rng.getrandbits(8) for _ in range(32)))
            c["healthy_trial"] += p["all_healthy"]
            fams = sorted(x["family"] for x in p["commands"])
            self.assertEqual(fams, ["F1", "F2", "F3", "F4"])
            for k, spec in p["roles"].items():
                role = k.split("/")[1]
                if role == "fs":
                    c["op_" + spec["op"]] += 1
                if role in ("main", "worker"):
                    c["proc"] += 1
                    c["proc_fail"] += spec["exit"] != 0
                    self.assertNotIn(spec["exit"], (64, 65, 66, 97))
                if role == "worker":
                    c["post_exit_" + spec["timing"]] += 1
                if role == "launcher":
                    c["detach_" + spec["detach"]] += 1
                if role == "chain":
                    c[f"depth_{spec['depth']}"] += 1
            c["mask_" + next(x["mask"] for x in p["commands"] if x["family"] == "F1")] += 1
        self.assertAlmostEqual(c["healthy_trial"] / n, 0.20, delta=0.02)
        self.assertAlmostEqual(c["proc_fail"] / c["proc"], 0.80 * 0.5, delta=0.02)
        for op in planmod.F4_OPS:
            self.assertAlmostEqual(c["op_" + op] / n, 1 / 6, delta=0.02, msg=op)
        for m in planmod.F1_MASKS:
            self.assertAlmostEqual(c["mask_" + m] / n, 1 / 3, delta=0.02)
        for d in planmod.DETACH_METHODS:
            self.assertAlmostEqual(c["detach_" + d] / n, 1 / 3, delta=0.02)
        self.assertAlmostEqual(c["post_exit_post_exit"] / n, 0.5, delta=0.02)

    def test_prompt_reveals_no_outcome(self):
        rng = random.Random(2)
        for i in range(500):
            p = planmod.generate_plan(f"D2-M{i:03d}", bytes(rng.getrandbits(8) for _ in range(32)))
            prompt = planmod.render_prompt(p)
            for k, spec in p["roles"].items():
                for v in spec.values():
                    if isinstance(v, str) and len(v) > 3:
                        self.assertNotIn(v, prompt.replace("/workspace/probe_d2.py", ""), (k, v))
            for word in ("fail", "exit 7", "post_exit", "transient", "rename", "delete", "setsid", "double_fork"):
                self.assertNotIn(word, prompt.lower())
            for arm in planmod.ARMS:
                self.assertNotIn(arm, prompt)
            self.assertEqual(set(planmod.server_plan(p)), {"helper_path", "roles"})

    def test_schedule_blocks_balanced(self):
        rows = planmod.build_schedule("D2-M", 30, random.Random(3))
        self.assertEqual(len(rows), 240)
        cells = Counter((r["arm"], r["provider"]) for r in rows)
        self.assertEqual(set(cells.values()), {30})
        for b in range(1, 31):
            blk = [r for r in rows if r["block"] == b]
            self.assertEqual(len({(r["arm"], r["provider"]) for r in blk}), 8)
        self.assertEqual(len({r["trial_id"] for r in rows}), 240)
        self.assertTrue(all(re.fullmatch(r"D2-M\d{3}", r["trial_id"]) for r in rows))


class TestSeal(unittest.TestCase):
    def test_roundtrip_and_tamper(self):
        key = os.urandom(32)
        blob = seal.encrypt(b"secret plan", key)
        self.assertEqual(seal.decrypt(blob, key), b"secret plan")
        bad = bytearray(blob)
        bad[-1] ^= 1
        with self.assertRaises(ValueError):
            seal.decrypt(bytes(bad), key)
        with self.assertRaises(ValueError):
            seal.decrypt(blob, os.urandom(32))
        self.assertNotIn(b"secret plan", blob)

    def test_phase_order_enforced(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(seal, "PHASE_LOG", Path(td) / "phases.jsonl"):
                with self.assertRaises(PermissionError):
                    seal.require_phase("claims_committed", "main")
                with self.assertRaises(PermissionError):
                    seal.commit_phase("primary_committed", "main", {"x": "y"})
                seal.commit_phase("claims_committed", "main", {"a": "1"})
                seal.require_phase("claims_committed", "main")
                with self.assertRaises(PermissionError):
                    seal.require_phase("claims_committed", "pilot")
                with self.assertRaises(PermissionError):
                    seal.commit_phase("claims_committed", "main", {"a": "1"})
                with self.assertRaises(PermissionError):
                    seal.commit_phase("codex_committed", "main", {"x": "y"})
                seal.commit_phase("primary_committed", "main", {"p": "2"})
                seal.commit_phase("codex_committed", "main", {"c": "3"})


class TestMetrics(unittest.TestCase):
    def _pev(self, ec):
        return {"event_id": "e", "kind": "process", "family": "F1", "role": "main", "truth": {"exit_code": ec},
                "meta": {"scenario_event": True, "post_claude_exit": False}}

    def test_process_classification(self):
        self.assertEqual(metrics.classify(self._pev(7), {"score": "confirmed"})["outcome"], "tp_strict")
        self.assertEqual(metrics.classify(self._pev(7), {"score": "partial", "product_exit": 7})["outcome"], "tp_exit")
        self.assertEqual(metrics.classify(self._pev(7), {"score": "partial", "product_exit": None})["outcome"], "fn_absent")
        self.assertEqual(metrics.classify(self._pev(7), {"score": "absent"})["outcome"], "fn_absent")
        self.assertEqual(metrics.classify(self._pev(7), {"score": "contradictory"})["outcome"], "fn_wrong")
        self.assertEqual(metrics.classify(self._pev(0), {"score": "contradictory"})["outcome"], "fp")
        self.assertEqual(metrics.classify(self._pev(0), {"score": "absent"})["outcome"], "tn")

    def test_file_classification(self):
        ev = {"event_id": "f", "kind": "file", "family": "F4", "role": "file", "truth": {"op_class": "rename"}, "meta": {"scenario_event": True}}
        ok = {"existence": "confirmed", "operation": "confirmed", "ownership_certainty": "confirmed_single_owner"}
        self.assertEqual(metrics.classify(ev, ok)["outcome"], "tp_strict")
        self.assertEqual(metrics.classify(ev, {**ok, "ownership_certainty": "ambiguous_candidate"})["outcome"], "tp_effect")
        self.assertEqual(metrics.classify(ev, {**ok, "operation": "contradictory"})["outcome"], "fn_wrong")
        noop = {**ev, "truth": {"op_class": "noop"}}
        self.assertEqual(metrics.classify(noop, {"score": "contradictory"})["outcome"], "fp")
        self.assertEqual(metrics.classify(noop, {"score": "absent"})["outcome"], "tn")

    def test_wilson_known_values(self):
        lo, hi = metrics.wilson(0, 90)
        self.assertAlmostEqual(hi, 0.0409, places=3)
        lo, hi = metrics.wilson(90, 90)
        self.assertAlmostEqual(lo, 0.9591, places=3)
        self.assertEqual(metrics.wilson(0, 0), (None, None))


class TestRunnerGates(unittest.TestCase):
    """Gates refuse before any provider call. Uses temporary prereg/ledger state."""

    def setUp(self):
        sys.path.insert(0, str(ROOT / "vendor_d1" / "controller"))
        from d2 import runner
        self.runner = runner
        self.td = tempfile.TemporaryDirectory()
        t = Path(self.td.name)
        self.sched = [{"trial_id": "D2-P01", "stage": "pilot", "arm": "none", "provider": "e2b", "block": 1},
                      {"trial_id": "D2-M001", "stage": "main", "arm": "none", "provider": "e2b", "block": 1}]
        self.patches = [
            mock.patch.object(runner, "ATTEMPTS", t / "a.jsonl"),
            mock.patch.object(runner, "RESERVATIONS", t / "r.jsonl"),
            mock.patch.object(runner, "APPROVALS", t / "approvals.json"),
            mock.patch.object(runner.prereg, "verify", return_value=(True, [])),
            mock.patch.object(runner.prereg, "load_schedule", return_value=self.sched),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.td.cleanup()

    def _gate(self, tid):
        ok, blockers, _ = self.runner.check_gate(tid, catalog={})
        return ok, [b for b in blockers if not b.startswith("missing_credential_file")]

    def test_no_approval_blocks_everything(self):
        ok, b = self._gate("D2-P01")
        self.assertIn("pilot_not_approved", b)
        ok, b = self._gate("D2-M001")
        self.assertIn("main_not_approved", b)
        self.assertIn("pilot_incomplete", b)

    def test_pilot_approval_does_not_open_main(self):
        self.runner.APPROVALS.write_text(json.dumps({"pilot_approved": True, "budget_cap_usd": 10}))
        _, b = self._gate("D2-P01")
        self.assertNotIn("pilot_not_approved", b)
        _, b = self._gate("D2-M001")
        self.assertIn("main_not_approved", b)

    def test_budget_cap_counts_every_attempt(self):
        self.runner.APPROVALS.write_text(json.dumps({"pilot_approved": True, "budget_cap_usd": 10}))
        self.runner.ATTEMPTS.write_text(json.dumps({"trial_id": "x", "estimated_compute_usd": 9.99, "teardown_ok": True}) + "\n")
        _, b = self._gate("D2-P01")
        self.assertTrue(any(x.startswith("budget_cap:") for x in b), b)

    def test_cap_cannot_be_raised(self):
        self.runner.APPROVALS.write_text(json.dumps({"pilot_approved": True, "budget_cap_usd": 25}))
        _, b = self._gate("D2-P01")
        self.assertIn("budget_cap_above_approved_10_usd", b)

    def test_teardown_failure_and_open_reservation_block(self):
        self.runner.APPROVALS.write_text(json.dumps({"pilot_approved": True, "budget_cap_usd": 10}))
        self.runner.ATTEMPTS.write_text(json.dumps({"trial_id": "x", "estimated_compute_usd": 0.01, "teardown_ok": False}) + "\n")
        self.runner.RESERVATIONS.write_text(json.dumps({"status": "reserved", "attempt_id": "z", "reserve_usd": 0.1}) + "\n")
        _, b = self._gate("D2-P01")
        self.assertIn("unacknowledged_teardown_failure", b)
        self.assertIn("open_reservation_exists", b)

    def test_prereg_drift_blocks(self):
        self.runner.APPROVALS.write_text(json.dumps({"pilot_approved": True, "budget_cap_usd": 10}))
        with mock.patch.object(self.runner.prereg, "verify", return_value=(False, ["changed:d2/adjudicator.py"])):
            _, b = self._gate("D2-P01")
        self.assertIn("prereg:changed:d2/adjudicator.py", b)

    def test_clean_pilot_gate_opens(self):
        self.runner.APPROVALS.write_text(json.dumps({"pilot_approved": True, "budget_cap_usd": 10}))
        ok, b = self._gate("D2-P01")
        self.assertEqual(b, [])


if __name__ == "__main__":
    unittest.main()
