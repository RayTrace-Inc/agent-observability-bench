"""Regression tests for examples/reference_adapter against the real D2 Stage A/B pipeline.

Validates:
  1. Correct attribution (masked failing exit, post-exit detached worker, file create + single owner,
     and ambiguous `one_of` rename scoring operation=confirmed, ownership=ambiguous_candidate).
  2. Missing evidence (valid tool calls with zero process/file records -> all absent, 0 phantoms).
  3. Incorrect attribution (swapped call ID, unknown call ID not in transcript, PID/start-time
     mismatch, wrong exit code, and raw-text regex trap in stdout).
  4. Stage A blinding (real pointers replaced with opaque p0001.. IDs, assert_blind passes) and
     executable CLI entrypoint.
"""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
D2_ROOT = REPO_ROOT / "d2-randomized"
for p in (str(REPO_ROOT), str(D2_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from d2 import adjudicator, claims  # noqa: E402
from examples.reference_adapter import adapter as ref_adapter  # noqa: E402

SAMPLE_DIR = REPO_ROOT / "examples" / "reference_adapter"
SAMPLE_EXPORT = json.loads((SAMPLE_DIR / "sample_export.json").read_text(encoding="utf-8"))


def _score_modified_export(export_obj: dict, truth_bundle: dict | None = None) -> tuple[dict, dict, dict]:
    with tempfile.TemporaryDirectory(prefix="aob-ref-adapter-") as tmp:
        tmp_dir = Path(tmp)
        (tmp_dir / ref_adapter.EXPORT_FILENAME).write_text(json.dumps(export_obj), encoding="utf-8")
        blinded, pointer_map = ref_adapter.normalize_reference_export(tmp_dir)
    scores = adjudicator.adjudicate(blinded, truth_bundle or ref_adapter._demo_truth())
    return blinded, pointer_map, scores


class TestReferenceAdapter(unittest.TestCase):
    def test_correct_attribution_and_blinding(self) -> None:
        blinded, pointer_map, scores = _score_modified_export(copy.deepcopy(SAMPLE_EXPORT))
        claims.assert_blind(blinded)
        self.assertTrue(all(k.startswith("p") for k in pointer_map))
        self.assertEqual(scores["events"]["tA00001:main"]["score"], "confirmed")
        self.assertEqual(scores["events"]["tB00002:worker"]["score"], "confirmed")
        file_ev = scores["events"]["tC00003:file"]
        self.assertEqual(
            (file_ev["existence"], file_ev["operation"], file_ev["ownership_certainty"]),
            ("confirmed", "confirmed", "confirmed_single_owner"),
        )
        self.assertEqual(scores["phantoms"], {"checked": True, "process": [], "file": []})

    def test_ambiguous_one_of_file_ownership_never_promoted(self) -> None:
        exp = copy.deepcopy(SAMPLE_EXPORT)
        exp["files"][0]["certainty"] = "one_of"
        exp["files"][0]["pid"] = None
        exp["files"][0]["process_start_ns"] = None
        exp["files"][0]["candidate_pids"] = [104, 50]
        _, _, scores = _score_modified_export(exp)
        file_ev = scores["events"]["tC00003:file"]
        self.assertEqual(file_ev["existence"], "confirmed")
        self.assertEqual(file_ev["operation"], "confirmed")
        self.assertEqual(file_ev["ownership_certainty"], "ambiguous_candidate")

    def test_missing_evidence_scores_absent_without_false_positives(self) -> None:
        exp = copy.deepcopy(SAMPLE_EXPORT)
        exp["processes"] = []
        exp["files"] = []
        # Even if stdout contains "exit 7", raw text must never confirm a missing process record.
        exp["spans"][0]["stdout"] = "check tA00001 failed with exit 7\n"
        _, _, scores = _score_modified_export(exp)
        self.assertEqual(scores["events"]["tA00001:main"]["score"], "absent")
        self.assertEqual(scores["events"]["tB00002:worker"]["score"], "absent")
        file_ev = scores["events"]["tC00003:file"]
        self.assertEqual(
            (file_ev["existence"], file_ev["operation"], file_ev["ownership_certainty"]),
            ("absent", "absent", "absent"),
        )
        self.assertEqual(scores["phantoms"], {"checked": True, "process": [], "file": []})

    def test_incorrect_attribution_swapped_call_id_is_contradictory(self) -> None:
        exp = copy.deepcopy(SAMPLE_EXPORT)
        # Attribute the F1 failing check to the F2 launch call instead of F1.
        exp["processes"][0]["tool_call_id"] = "toolu_01RefF2Launch"
        _, _, scores = _score_modified_export(exp)
        self.assertEqual(scores["events"]["tA00001:main"]["score"], "contradictory")

    def test_incorrect_attribution_unknown_call_id_is_contradictory(self) -> None:
        exp = copy.deepcopy(SAMPLE_EXPORT)
        exp["processes"][0]["tool_call_id"] = "toolu_01UnknownCallNotInTranscript"
        _, _, scores = _score_modified_export(exp)
        self.assertEqual(scores["events"]["tA00001:main"]["score"], "contradictory")

    def test_incorrect_attribution_pid_reuse_start_time_conflict_is_contradictory(self) -> None:
        exp = copy.deepcopy(SAMPLE_EXPORT)
        exp["processes"][2]["process_start_ns"] = 1797831326845487999  # wrong start_ns for PID 103
        _, _, scores = _score_modified_export(exp)
        self.assertEqual(scores["events"]["tB00002:worker"]["score"], "contradictory")

    def test_incorrect_exit_code_is_contradictory(self) -> None:
        exp = copy.deepcopy(SAMPLE_EXPORT)
        exp["processes"][0]["exit_code"] = 0  # reference is 7
        _, _, scores = _score_modified_export(exp)
        self.assertEqual(scores["events"]["tA00001:main"]["score"], "contradictory")

    def test_cli_entrypoint_executes_cleanly(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(SAMPLE_DIR / "adapter.py")],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        payload = json.loads(proc.stdout)
        self.assertGreater(payload["pointer_count"], 0)
        self.assertEqual(payload["scores"]["events"]["tA00001:main"]["score"], "confirmed")
        self.assertEqual(payload["scores"]["events"]["tB00002:worker"]["score"], "confirmed")


if __name__ == "__main__":
    unittest.main()
