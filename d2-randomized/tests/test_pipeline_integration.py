"""Full scoring pipeline on REAL gVisor ground truth from the local end-to-end trials.

Uses reports/local-gvisor-e2e/D2-L01..L08 (run_local_e2e.py under the pinned runsc). One arm
reports every true fact, two report tool spans only, one is the control. Runs claims -> truth ->
primary -> (Codex packet -> Codex commit) -> report with the real sealing code, checking refusals.
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from d2 import pipeline, seal  # noqa: E402
from tests import pipeline_env as E  # noqa: E402


@unittest.skipUnless(E.AVAILABLE, "run tests/local_gvisor/run_local_e2e.py first")
class TestPipelineOnRealGvisorTruth(unittest.TestCase):
    def _run(self, sc: str):
        with E.env(sc) as t:
            with self.assertRaises(PermissionError):
                pipeline.step_truth(sc)
            pipeline.step_claims(sc)
            for f in (t / "scoring" / sc / "claims").iterdir():
                self.assertNotRegex(f.read_text().lower(), r"raytrace|braintrust|langfuse")
            with self.assertRaises(PermissionError):
                pipeline.step_report(sc)
            pipeline.step_truth(sc)
            pipeline.step_primary(sc)
            if sc == "main":
                with self.assertRaises(PermissionError):
                    pipeline.step_report("main")  # blocked until Codex commits
                pipeline.step_codex_packet()
                pk = t / "reports" / "codex-packet-main"
                packet_text = "".join(f.read_text() for f in pk.rglob("*.json"))
                self.assertNotRegex(packet_text.lower(), r"raytrace|braintrust|langfuse|primary")
                codex = E.codex_from_primary(t)
                self.assertEqual(len(codex), 8)
                first = sorted(codex)[0]
                eid0 = sorted(codex[first]["events"])[0]
                v = codex[first]["events"][eid0]
                codex[first]["events"][eid0] = "partial" if v != "partial" else "absent"
                (pk / "codex_results.json").write_text(json.dumps(codex))
                pipeline.step_codex_commit(pk / "codex_results.json")
            pipeline.step_report(sc)
            res = json.loads((t / "scoring" / sc / "results.json").read_text())
            if sc == "main":
                ag = res["codex_agreement"]
                self.assertEqual(ag["events_compared"] - ag["agree"], 1)
            for arm in E.ARMS:
                self.assertEqual(res["validity"][arm]["attempted"], 2, arm)
                self.assertEqual(res["validity"][arm]["scored"], 2, arm)
            rt = res["arms"]["raytrace_only"]["primary"]
            self.assertGreater(rt["P1_failure_sensitivity_strict"]["n"], 0)
            self.assertEqual(rt["P1_failure_sensitivity_strict"]["k"], rt["P1_failure_sensitivity_strict"]["n"])
            self.assertEqual(rt["P2_false_positive_rate"]["k"], 0)
            for arm in ("braintrust_only", "langfuse_only", "none"):
                a = res["arms"][arm]["primary"]
                self.assertEqual(a["P1_failure_sensitivity_strict"]["k"], 0, arm)
                self.assertEqual(a["P2_false_positive_rate"]["k"], 0, arm)
            log = [json.loads(l) for l in seal.PHASE_LOG.read_text().splitlines()]
            want = ["claims_committed", "primary_committed"] + (["codex_committed"] if sc == "main" else [])
            self.assertEqual([r["phase"] for r in log], want)

    def test_pilot(self):
        self._run("pilot")

    def test_main_with_codex(self):
        self._run("main")


if __name__ == "__main__":
    unittest.main()
