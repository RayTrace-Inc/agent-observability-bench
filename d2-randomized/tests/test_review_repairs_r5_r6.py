"""Regression tests for the D2-1 pilot approval review (2026-12-20), before main-run authorization.

R5 phantom counts: the independent scorer's phantom counts must be nonnegative integers
   (no negatives, floats, strings, booleans or nulls).
R6 copied review evidence: every file copied into the Codex packet (claims, truth, criteria) must
   match its original committed source; the event list Codex is checked against comes from the
   committed truth, never from the copy. Edited, missing or extra packet files are rejected.
"""
from __future__ import annotations

import json
import shutil
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "vendor_d1" / "controller"))

from d2 import pipeline  # noqa: E402
from tests import pipeline_env as E  # noqa: E402

skip = unittest.skipUnless(E.AVAILABLE, "run tests/local_gvisor/run_local_e2e.py first")


def _ready(t: Path) -> Path:
    for s in ("claims", "truth", "primary"):
        getattr(pipeline, f"step_{s}")("main")
    pipeline.step_codex_packet()
    return t / "reports" / "codex-packet-main"


def _submit(pk: Path, res: dict) -> Path:
    f = pk / "codex_results.json"
    f.write_text(json.dumps(res))
    return f


@skip
class R5PhantomCounts(unittest.TestCase):
    def test_non_integer_or_negative_phantoms_rejected(self):
        with E.env("main") as t:
            pk = _ready(t)
            code = sorted(E.codex_from_primary(t))[0]
            for bad in (-1, 1.5, "0", True, None, [], {}):
                for field in ("process", "file"):
                    res = E.codex_from_primary(t)
                    res[code]["phantoms"][field] = bad
                    with self.subTest(field=field, value=bad):
                        with self.assertRaisesRegex(ValueError, "phantom"):
                            pipeline.step_codex_commit(_submit(pk, res))
            with self.assertRaises(PermissionError):
                pipeline.step_report("main")

    def test_valid_counts_accepted(self):
        with E.env("main") as t:
            pk = _ready(t)
            res = E.codex_from_primary(t)
            code = sorted(res)[0]
            res[code]["phantoms"] = {"process": 0, "file": 7}
            pipeline.step_codex_commit(_submit(pk, res))


@skip
class R6CopiedEvidence(unittest.TestCase):
    def test_edited_packet_truth_cannot_hide_an_event(self):
        # Drop an event from the packet copy AND from the submission: before the fix the
        # submission validated against the edited copy and was accepted as complete.
        with E.env("main") as t:
            pk = _ready(t)
            res = E.codex_from_primary(t)
            code = sorted(res)[0]
            tf = pk / "trials" / code / "truth.json"
            tb = json.loads(tf.read_text())
            dropped = tb["events"].pop(0)["event_id"]
            tf.write_text(json.dumps(tb))
            res[code]["events"].pop(dropped)
            with self.assertRaisesRegex(ValueError, "packet evidence"):
                pipeline.step_codex_commit(_submit(pk, res))

    def test_edited_packet_claims_rejected(self):
        with E.env("main") as t:
            pk = _ready(t)
            code = sorted(E.codex_from_primary(t))[0]
            cf = pk / "trials" / code / "claims.json"
            cf.write_text(cf.read_text() + " ")
            with self.assertRaisesRegex(ValueError, "packet evidence"):
                pipeline.step_codex_commit(_submit(pk, E.codex_from_primary(t)))

    def test_edited_packet_criteria_rejected(self):
        with E.env("main") as t:
            pk = _ready(t)
            (pk / "criteria.md").write_text("relaxed criteria")
            with self.assertRaisesRegex(ValueError, "packet evidence"):
                pipeline.step_codex_commit(_submit(pk, E.codex_from_primary(t)))

    def test_missing_or_extra_packet_files_rejected(self):
        with E.env("main") as t:
            pk = _ready(t)
            codes = sorted(E.codex_from_primary(t))
            (pk / "trials" / codes[0] / "claims.json").unlink()
            with self.assertRaisesRegex(ValueError, "packet evidence"):
                pipeline.step_codex_commit(_submit(pk, E.codex_from_primary(t)))
        with E.env("main") as t:
            pk = _ready(t)
            codes = sorted(E.codex_from_primary(t))
            shutil.copytree(pk / "trials" / codes[0], pk / "trials" / "S99")
            with self.assertRaisesRegex(ValueError, "packet evidence"):
                pipeline.step_codex_commit(_submit(pk, E.codex_from_primary(t)))

    def test_packet_edit_after_commit_blocks_report(self):
        with E.env("main") as t:
            pk = _ready(t)
            pipeline.step_codex_commit(_submit(pk, E.codex_from_primary(t)))
            code = sorted(E.codex_from_primary(t))[0]
            tf = pk / "trials" / code / "truth.json"
            tf.write_text(tf.read_text() + "\n")
            with self.assertRaisesRegex(ValueError, "packet evidence"):
                pipeline.step_report("main")

    def test_untouched_packet_accepted_end_to_end(self):
        with E.env("main") as t:
            pk = _ready(t)
            pipeline.step_codex_commit(_submit(pk, E.codex_from_primary(t)))
            pipeline.step_report("main")
            res = json.loads((t / "scoring" / "main" / "results.json").read_text())
            self.assertEqual(res["codex_agreement"]["events_compared"], res["codex_agreement"]["agree"])


if __name__ == "__main__":
    unittest.main()
