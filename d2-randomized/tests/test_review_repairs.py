"""Regression tests for the independent D2-0 review (2026-12-20).

R1 commitment integrity: committed claims / primary / truth hashes are re-checked before every
   later step; modified, missing or unexpected evidence is rejected.
R2 validity accounting: every attempt counts (crashes, teardown failures); a trial is scored only
   if the ledger AND independent truth both say valid; unusable exports are reported separately.
R3 per-arm stop rule: >10% invalid in ANY arm after 3 completed blocks blocks launch; crashed and
   failed attempts count.
R4 Codex completeness: the submission must cover every selected trial and every event with a
   well-formed verdict before it can be committed (and so before unblinding).
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "vendor_d1" / "controller"))

from d2 import pipeline  # noqa: E402
from tests import pipeline_env as E  # noqa: E402

skip = unittest.skipUnless(E.AVAILABLE, "run tests/local_gvisor/run_local_e2e.py first")


@skip
class R1CommitmentIntegrity(unittest.TestCase):
    def test_modified_claims_rejected_before_truth(self):
        with E.env("pilot") as t:
            pipeline.step_claims("pilot")
            f = t / "scoring" / "pilot" / "claims" / "D2-L01.json"
            f.write_text(f.read_text().replace('"exit_code": 0', '"exit_code": 3', 1) + " ")
            with self.assertRaisesRegex(ValueError, "claims.*(modified|mismatch)"):
                pipeline.step_truth("pilot")

    def test_missing_claims_rejected(self):
        with E.env("pilot") as t:
            pipeline.step_claims("pilot")
            (t / "scoring" / "pilot" / "claims" / "D2-L02.json").unlink()
            with self.assertRaisesRegex(ValueError, "missing"):
                pipeline.step_truth("pilot")

    def test_unexpected_claims_rejected(self):
        with E.env("pilot") as t:
            pipeline.step_claims("pilot")
            (t / "scoring" / "pilot" / "claims" / "D2-X99.json").write_text("{}")
            with self.assertRaisesRegex(ValueError, "unexpected"):
                pipeline.step_truth("pilot")

    def test_claims_modified_after_truth_rejected_before_primary(self):
        with E.env("pilot") as t:
            pipeline.step_claims("pilot")
            pipeline.step_truth("pilot")
            f = t / "scoring" / "pilot" / "claims" / "D2-L05.json"
            f.write_text(f.read_text() + "\n")
            with self.assertRaises(ValueError):
                pipeline.step_primary("pilot")

    def test_modified_primary_rejected_before_codex_and_report(self):
        with E.env("main") as t:
            pipeline.step_claims("main")
            pipeline.step_truth("main")
            pipeline.step_primary("main")
            p = t / "scoring" / "main" / "primary_scores.json"
            original = p.read_text()
            p.write_text(original.replace('"contradictory"', '"confirmed"').replace('"absent"', '"confirmed"'))
            with self.assertRaisesRegex(ValueError, "primary"):
                pipeline.step_codex_packet()
            p.write_text(original)
            pipeline.step_codex_packet()
            pk = t / "reports" / "codex-packet-main"
            (pk / "codex_results.json").write_text(json.dumps(E.codex_from_primary(t)))
            pipeline.step_codex_commit(pk / "codex_results.json")
            p.write_text(original + " ")
            with self.assertRaisesRegex(ValueError, "primary"):
                pipeline.step_report("main")

    def test_modified_truth_bundle_rejected_before_report(self):
        with E.env("pilot") as t:
            pipeline.step_claims("pilot")
            pipeline.step_truth("pilot")
            pipeline.step_primary("pilot")
            tb = t / "scoring" / "pilot" / "truth" / "D2-L03.json"
            tb.write_text(tb.read_text() + " ")
            with self.assertRaisesRegex(ValueError, "truth"):
                pipeline.step_report("pilot")


@skip
class R2ValidityAccounting(unittest.TestCase):
    def test_every_attempt_counted_and_double_validity_required(self):
        crashed = {"trial_id": "D2-C01", "stage": "pilot", "arm": "raytrace_only", "block": 1,
                   "execution_status": "error:RuntimeError", "run_validity": "invalid", "teardown_ok": True, "artifact_dir": "/nonexistent"}
        ov = {
            "D2-L05": {"teardown_ok": False, "run_validity": "invalid"},        # raytrace arm: teardown failure, truth fine
            "D2-L02": {"run_validity": "invalid"},                              # braintrust arm: ledger says invalid
        }
        with E.env("pilot", ledger_overrides=ov, broken_export={"D2-L03"}, extra_rows=[crashed]) as t:
            for s in ("claims", "truth", "primary", "report"):
                getattr(pipeline, f"step_{s}")("pilot")
            res = json.loads((t / "scoring" / "pilot" / "results.json").read_text())
            v = res["validity"]
            self.assertEqual(v["raytrace_only"]["attempted"], 3)        # L01, L05, crashed C01
            self.assertEqual(v["raytrace_only"]["crashed"], 1)
            self.assertEqual(v["raytrace_only"]["teardown_failed"], 1)
            self.assertEqual(v["raytrace_only"]["scored"], 1)           # only L01
            self.assertEqual(v["braintrust_only"]["ledger_invalid"], 1)
            self.assertEqual(v["braintrust_only"]["scored"], 1)         # L02 excluded
            self.assertEqual(v["langfuse_only"]["export_unusable"], 1)  # L03 corrupt export
            self.assertEqual(v["langfuse_only"]["scored"], 1)
            self.assertEqual(res["arms"]["raytrace_only"]["trials"], 1)
            self.assertEqual(res["arms"]["braintrust_only"]["trials"], 1)
            self.assertEqual(res["arms"]["langfuse_only"]["trials"], 1)


class R3PerArmStopRule(unittest.TestCase):
    def setUp(self):
        from d2 import runner
        self.runner = runner
        self.td = tempfile.TemporaryDirectory()
        t = Path(self.td.name)
        cells = [(a, p) for a in ("raytrace_only", "braintrust_only", "langfuse_only", "none") for p in ("e2b", "modal")]
        self.sched = [{"trial_id": f"D2-P{i:02d}", "stage": "pilot", "arm": "none", "provider": "e2b", "block": 1} for i in (1, 2)]
        n = 0
        for b in range(1, 5):
            for a, p in cells:
                n += 1
                self.sched.append({"trial_id": f"D2-M{n:03d}", "stage": "main", "arm": a, "provider": p, "block": b})
        self.patches = [
            mock.patch.object(runner, "ATTEMPTS", t / "a.jsonl"), mock.patch.object(runner, "RESERVATIONS", t / "r.jsonl"),
            mock.patch.object(runner, "APPROVALS", t / "ap.json"),
            mock.patch.object(runner.prereg, "verify", return_value=(True, [])),
            mock.patch.object(runner.prereg, "load_schedule", return_value=self.sched),
        ]
        for p in self.patches:
            p.start()
        runner.APPROVALS.write_text(json.dumps({"pilot_approved": True, "main_approved": True, "budget_cap_usd": 10}))

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.td.cleanup()

    def _write(self, bad: dict[str, str]):
        rows = [{"trial_id": r["trial_id"], "stage": "pilot", "arm": "none", "execution_status": "completed",
                 "run_validity": "valid", "teardown_ok": True, "estimated_compute_usd": 0.01} for r in self.sched[:2]]
        for r in self.sched[2:26]:  # blocks 1-3 complete
            status = bad.get(r["trial_id"])
            rows.append({"trial_id": r["trial_id"], "stage": "main", "block": r["block"], "arm": r["arm"],
                         "execution_status": "error:RuntimeError" if status == "crash" else "completed",
                         "run_validity": "valid" if status is None else "invalid",
                         "teardown_ok": True, "teardown_acknowledged": True, "estimated_compute_usd": 0.01})
        self.runner.ATTEMPTS.write_text("".join(json.dumps(r) + "\n" for r in rows))

    def _blockers(self):
        _ok, b, _ = self.runner.check_gate("D2-M025", catalog={})
        return [x for x in b if not x.startswith("missing_credential_file")]

    def test_one_crash_in_one_arm_blocks(self):
        # raytrace_only: 1 crash in 6 attempts (16.7%); overall only 1/24 (4.2%), which the old rule allowed
        rt = [r["trial_id"] for r in self.sched[2:26] if r["arm"] == "raytrace_only"]
        self._write({rt[0]: "crash"})
        self.assertTrue(any(x.startswith("stop_rule_invalid_rate:raytrace_only") for x in self._blockers()), self._blockers())

    def test_clean_arms_pass(self):
        self._write({})
        self.assertFalse(any(x.startswith("stop_rule") for x in self._blockers()))

    def test_not_enforced_before_three_complete_blocks(self):
        rt = [r["trial_id"] for r in self.sched[2:26] if r["arm"] == "raytrace_only"]
        self._write({rt[0]: "crash"})
        rows = [json.loads(l) for l in self.runner.ATTEMPTS.read_text().splitlines()]
        rows = [r for r in rows if not (r["stage"] == "main" and r["block"] == 3 and r["arm"] == "none")]
        self.runner.ATTEMPTS.write_text("".join(json.dumps(r) + "\n" for r in rows))
        self.assertFalse(any(x.startswith("stop_rule") for x in self._blockers()))


@skip
class R4CodexCompleteness(unittest.TestCase):
    def _ready(self, t):
        for s in ("claims", "truth", "primary"):
            getattr(pipeline, f"step_{s}")("main")
        pipeline.step_codex_packet()
        return t / "reports" / "codex-packet-main"

    def test_missing_trial_rejected(self):
        with E.env("main") as t:
            pk = self._ready(t)
            res = E.codex_from_primary(t)
            res.pop(sorted(res)[0])
            (pk / "codex_results.json").write_text(json.dumps(res))
            with self.assertRaisesRegex(ValueError, "missing trial"):
                pipeline.step_codex_commit(pk / "codex_results.json")
            with self.assertRaises(PermissionError):
                pipeline.step_report("main")

    def test_missing_event_or_bad_verdict_rejected(self):
        with E.env("main") as t:
            pk = self._ready(t)
            res = E.codex_from_primary(t)
            code = sorted(res)[0]
            res[code]["events"].pop(sorted(res[code]["events"])[0])
            (pk / "codex_results.json").write_text(json.dumps(res))
            with self.assertRaisesRegex(ValueError, "missing event"):
                pipeline.step_codex_commit(pk / "codex_results.json")
            res = E.codex_from_primary(t)
            res[code]["events"][sorted(res[code]["events"])[0]] = "probably fine"
            (pk / "codex_results.json").write_text(json.dumps(res))
            with self.assertRaisesRegex(ValueError, "malformed verdict"):
                pipeline.step_codex_commit(pk / "codex_results.json")

    def test_unexpected_trial_rejected_and_complete_accepted(self):
        with E.env("main") as t:
            pk = self._ready(t)
            res = E.codex_from_primary(t)
            res["S99"] = res[sorted(res)[0]]
            (pk / "codex_results.json").write_text(json.dumps(res))
            with self.assertRaisesRegex(ValueError, "unexpected trial"):
                pipeline.step_codex_commit(pk / "codex_results.json")
            (pk / "codex_results.json").write_text(json.dumps(E.codex_from_primary(t)))
            pipeline.step_codex_commit(pk / "codex_results.json")
            pipeline.step_report("main")


if __name__ == "__main__":
    unittest.main()
