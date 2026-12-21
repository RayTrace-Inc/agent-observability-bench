"""Regression tests for measurement defects found in the D2-1 pilot (2026-12-20).

R7 blinding: a product's shell wrapper left `eval 'export NAME=VALUE\\n<cmd>'` inside captured
   process argv, so a product name reached the coded claims (D2-P01/P08/P10/P15). Embedded env
   exports are now stripped everywhere, and claims containing a product name are refused.
R8 transcript: Claude Code 2.1.322 writes `api-request-blob` records that replay earlier tool_use
   blocks. Counting them made single runs look repeated (D2-P10, D2-P14 falsely invalid). Only
   assistant records count, once per tool_use id.
R9 observer: under gVisor (--file-access=shared) an in-place append reaches the host as IN_MODIFY;
   IN_CLOSE_WRITE is not delivered while the gofer keeps its host fd open (local probe: 20/20
   MODIFY, 0/20 CLOSE_WRITE). The observer did not watch IN_MODIFY, so every `modify` trial was
   invalid (D2-P13). It now watches IN_MODIFY and truth accepts it as modify evidence.
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "vendor_d1" / "controller"))

from d2 import claims, transcript, truth  # noqa: E402

LOCAL = ROOT / "reports" / "local-gvisor-e2e"
TRUTH_SIDE = ["ref_processes.jsonl", "ref_process_summary.json", "observer_journal.jsonl", "lab_out_inventory.json",
              "claude_transcript.jsonl", "plan_server_status.json", "plan_server_audit.jsonl", "helper_integrity.json",
              "calibration_result.json"]
AVAILABLE = (LOCAL / "D2-L08" / "plan.json").exists()

LEAKED_ARGV = ("source /home/agent/d2-p01/.claude/shell-snapshots/snapshot-bash-1.sh 2>/dev/null || true && "
               "eval 'export RAYTRACE_CALL_ID=toolu_01Hd3gY6CZrbVCpuX5gzKbmJ\npython3 -B /workspace/probe_d2.py fs t5f3784'"
               " < /dev/null && pwd -P >| /tmp/claude-4105-cwd")


def _raw(argv_last: str, executable: str = "/bin/bash") -> dict:
    return {"export_usable": True, "tool_calls": {"call_01": {"command": "python3 -B /workspace/probe_d2.py fs t5f3784", "pointer": "x"}},
            "process_records": [{"argv": ["/bin/bash", "-c", argv_last], "executable": executable, "pid": 109, "exit_code": 0,
                                 "attributed_call_command": "python3 -B /workspace/probe_d2.py fs t5f3784", "pointer": "y"}],
            "file_records": []}


class R7Blinding(unittest.TestCase):
    def test_embedded_env_export_stripped_from_argv(self):
        c, _ = claims.blind(_raw(LEAKED_ARGV))
        text = json.dumps(c)
        self.assertNotRegex(text.lower(), r"raytrace|braintrust|langfuse")
        self.assertIn("python3 -B /workspace/probe_d2.py fs t5f3784", c["process_records"][0]["argv"][2])
        self.assertNotIn("export ", c["process_records"][0]["argv"][2])

    def test_strip_is_product_agnostic(self):
        for name in ("BRAINTRUST_SPAN", "LANGFUSE_TRACE", "SOME_OTHER_ID"):
            c, _ = claims.blind(_raw(LEAKED_ARGV.replace("RAYTRACE_CALL_ID", name)))
            self.assertNotIn(name, json.dumps(c))

    def test_product_paths_redacted_symmetrically(self):
        # D2-P01: the product's own hook process (`node /opt/raytace-claude/hook.mjs`) was recorded.
        for term in ("raytace", "RayTrace", "braintrust", "Langfuse"):
            c, _ = claims.blind(_raw(f"node /opt/{term}-claude/hook.mjs", executable=f"/opt/{term}/bin/x"))
            self.assertNotRegex(json.dumps(c).lower(), r"raytrace|raytace|braintrust|langfuse")
            self.assertIn("/opt/[product]-claude/hook.mjs", c["process_records"][0]["argv"][2])

    def test_unredacted_field_is_refused(self):
        raw = _raw("python3 x")
        raw["process_records"][0]["note"] = "seen by braintrust"
        with self.assertRaisesRegex(ValueError, "product name"):
            claims.blind(raw)


def _assistant(tid: str, cmd: str) -> dict:
    return {"type": "assistant", "message": {"role": "assistant", "content": [
        {"type": "tool_use", "id": tid, "name": "Bash", "input": {"command": cmd}}]}}


class R8Transcript(unittest.TestCase):
    def test_api_request_blob_replay_not_counted(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "t.jsonl"
            recs = [_assistant("toolu_A", "python3 a"), _assistant("toolu_B", "python3 b"),
                    {"type": "api-request-blob", "message": {"content": [
                        {"type": "tool_use", "id": "toolu_A", "name": "Bash", "input": {"command": "python3 a"}},
                        {"type": "tool_use", "id": "toolu_B", "name": "Bash", "input": {"command": "python3 b"}}]}}]
            p.write_text("".join(json.dumps(r) + "\n" for r in recs))
            uses = transcript.transcript_tool_uses(p)
            self.assertEqual([u["id"] for u in uses], ["toolu_A", "toolu_B"])

    def test_duplicate_assistant_record_counted_once(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "t.jsonl"
            r = _assistant("toolu_A", "python3 a")
            p.write_text(json.dumps(r) + "\n" + json.dumps(r) + "\n")
            self.assertEqual(len(transcript.transcript_tool_uses(p)), 1)

    @unittest.skipUnless(AVAILABLE, "run tests/local_gvisor/run_local_e2e.py first")
    def test_real_trial_with_replayed_blob_stays_valid(self):
        with tempfile.TemporaryDirectory() as td:
            art = Path(td)
            for n in TRUTH_SIDE:
                shutil.copy(LOCAL / "D2-L01" / n, art / n)
            plan = json.loads((LOCAL / "D2-L01" / "plan.json").read_text())
            lines = (art / "claude_transcript.jsonl").read_text().splitlines()
            blocks = []
            for ln in lines:
                o = json.loads(ln)
                if o.get("type", "assistant") == "assistant":
                    blocks += [b for b in (o.get("message") or {}).get("content") or [] if isinstance(b, dict) and b.get("type") == "tool_use"]
            self.assertGreaterEqual(len(blocks), 4)
            blob = {"type": "api-request-blob", "message": {"content": blocks[1:]}}
            (art / "claude_transcript.jsonl").write_text("\n".join(lines + [json.dumps(blob)]) + "\n")
            t = truth.build_truth(art, plan, host_workspace="/workspace")
            self.assertTrue(t["valid"], t.get("reasons"))


class R9ObserverModify(unittest.TestCase):
    def test_observer_watches_modify(self):
        sys.path.insert(0, str(ROOT / "observer"))
        import supervisor  # noqa: E402
        self.assertTrue(supervisor.WATCH_MASK & 0x2, "IN_MODIFY must be watched")
        self.assertIn("MODIFY", supervisor._mask_names(0x2))

    @unittest.skipUnless(AVAILABLE, "run tests/local_gvisor/run_local_e2e.py first")
    def test_modify_seen_only_as_in_modify_is_valid(self):
        # D2-L06 is the local `modify` trial. Rewrite its journal the way the cloud delivered it:
        # IN_MODIFY for the append, no IN_CLOSE_WRITE.
        with tempfile.TemporaryDirectory() as td:
            art = Path(td)
            for n in TRUTH_SIDE:
                shutil.copy(LOCAL / "D2-L06" / n, art / n)
            plan = json.loads((LOCAL / "D2-L06" / "plan.json").read_text())
            tok = next(k.split("/")[0] for k, v in plan["roles"].items() if k.endswith("/fs"))
            self.assertEqual(plan["roles"][f"{tok}/fs"]["op"], "modify")
            out = []
            for ln in (art / "observer_journal.jsonl").read_text().splitlines():
                o = json.loads(ln)
                if o.get("kind") == "fs_event" and o.get("path", "").endswith(f"{tok}.dat"):
                    o["events"] = ["MODIFY"]
                    o.pop("sha256", None)
                out.append(json.dumps(o))
            (art / "observer_journal.jsonl").write_text("\n".join(out) + "\n")
            t = truth.build_truth(art, plan, host_workspace="/workspace")
            self.assertTrue(t["valid"], t.get("reasons"))
            fe = [e for e in t["events"] if e["kind"] == "file"][0]
            self.assertEqual(fe["truth"]["op_class"], "modify")

    @unittest.skipUnless(AVAILABLE, "run tests/local_gvisor/run_local_e2e.py first")
    def test_noop_and_other_ops_unchanged(self):
        for i in range(1, 9):
            src = LOCAL / f"D2-L{i:02d}"
            with tempfile.TemporaryDirectory() as td:
                art = Path(td)
                for n in TRUTH_SIDE:
                    shutil.copy(src / n, art / n)
                t = truth.build_truth(art, json.loads((src / "plan.json").read_text()), host_workspace="/workspace")
                self.assertTrue(t["valid"], (src.name, t.get("reasons")))


if __name__ == "__main__":
    unittest.main()
