"""Isolated scoring environment built on the real local gVisor trials (test helper)."""
from __future__ import annotations

import contextlib
import hashlib
import json
import secrets
import shutil
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "vendor_d1" / "controller"))

from d2 import pipeline, plan as planmod, prereg, seal, truth  # noqa: E402
from tests import export_writers as W  # noqa: E402

LOCAL = ROOT / "reports" / "local-gvisor-e2e"
TRUTH_SIDE = ["ref_processes.jsonl", "ref_process_summary.json", "observer_journal.jsonl", "lab_out_inventory.json",
              "claude_transcript.jsonl", "plan_server_status.json", "plan_server_audit.jsonl", "helper_integrity.json",
              "calibration_result.json"]
ARMS = ["raytrace_only", "braintrust_only", "langfuse_only", "none"]
AVAILABLE = (LOCAL / "D2-L08" / "plan.json").exists()


@contextlib.contextmanager
def env(stage: str, *, ledger_overrides: dict | None = None, broken_export: set | None = None, extra_rows: list | None = None):
    """Yield temp root with 8 sealed real-gVisor trials (2 per arm) ready for the pipeline.

    ledger_overrides: trial_id -> fields merged into its ledger row (e.g. teardown_ok False).
    broken_export: trial_ids whose product export is written corrupt (unusable).
    extra_rows: additional ledger rows (e.g. crashed attempts with no artifacts).
    """
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        sealed, ledger = t / "sealed", t / "ledger"
        patches = [
            mock.patch.object(seal, "SEALED", sealed), mock.patch.object(seal, "KEY_PATH", sealed / "key.bin"),
            mock.patch.object(seal, "LEDGER", ledger), mock.patch.object(seal, "PHASE_LOG", ledger / "phases.jsonl"),
            mock.patch.object(seal, "SEAL_LOG", ledger / "seal.jsonl"),
            mock.patch.object(prereg, "PLANS", sealed / "plans"), mock.patch.object(prereg, "COMMITMENTS", t / "commitments.json"),
            mock.patch.object(prereg, "SCHEDULE", t / "schedule.json"), mock.patch.object(prereg, "REPLACEMENTS", t / "repl.json"),
            mock.patch.object(prereg, "CODEX_SEED", sealed / "codex.bin"), mock.patch.object(prereg, "CODEX_SAMPLE_PER_CELL", 2),
            mock.patch.object(prereg, "MANIFEST", t / "prereg" / "manifest.json"),
            mock.patch.object(pipeline, "SCORING", t / "scoring"), mock.patch.object(pipeline, "ATTEMPTS", ledger / "attempts.jsonl"),
            mock.patch.object(pipeline, "ROOT", t),
        ]
        for p in patches:
            p.start()
        try:
            seal.init_key()
            (sealed / "plans").mkdir()
            ledger.mkdir()
            (t / "prereg").mkdir()
            (t / "prereg" / "criteria.md").write_text("criteria")
            (t / "prereg" / "manifest.json").write_text(json.dumps({"files": {
                "prereg/criteria.md": hashlib.sha256(b"criteria").hexdigest()}}))
            commitments, schedule = {}, []
            ov = ledger_overrides or {}
            for i in range(1, 9):
                src = LOCAL / f"D2-L{i:02d}"
                p = json.loads((src / "plan.json").read_text())
                tid, arm = p["trial_id"], ARMS[(i - 1) % 4]
                commitments[tid] = planmod.commitment(p)
                (sealed / "plans" / f"{tid}.bin").write_bytes(seal.encrypt(planmod.plan_bytes(p)))
                schedule.append({"trial_id": tid, "stage": stage, "arm": arm, "provider": "e2b" if i % 2 else "modal", "block": 1})
                art = t / "artifacts" / tid
                art.mkdir(parents=True)
                for n in TRUTH_SIDE:
                    shutil.copy(src / n, art / n)
                tb = truth.build_truth(art, p, host_workspace="/workspace")
                procs, files = W.facts(tb)
                calls = tb["transcript_bash_calls"]
                if tid in (broken_export or set()):
                    (art / ("braintrust_export.json" if arm == "braintrust_only" else "langfuse_export.json")).write_text("{not json")
                    (art / "raytrace-export").mkdir(exist_ok=True)
                elif arm == "raytrace_only":
                    W.write_rt(art, procs, files, calls)
                elif arm == "braintrust_only":
                    W.write_bt(art, [], [], calls)
                elif arm == "langfuse_only":
                    W.write_lf(art, [], [], calls)
                seal.seal_files(art, TRUTH_SIDE)
                row = {"trial_id": tid, "stage": stage, "arm": arm, "block": 1, "execution_status": "completed",
                       "run_validity": "valid", "teardown_ok": True, "artifact_dir": str(art), **ov.get(tid, {})}
                with (ledger / "attempts.jsonl").open("a") as fh:
                    fh.write(json.dumps(row) + "\n")
            for r in extra_rows or []:
                with (ledger / "attempts.jsonl").open("a") as fh:
                    fh.write(json.dumps(r) + "\n")
                schedule.append({"trial_id": r["trial_id"], "stage": stage, "arm": r["arm"], "provider": r.get("provider", "e2b"), "block": 1})
            cs = secrets.token_bytes(32)
            prereg.CODEX_SEED.write_bytes(seal.encrypt(cs))
            commitments["_codex_sample_seed"] = hashlib.sha256(cs).hexdigest()
            prereg.COMMITMENTS.write_text(json.dumps(commitments))
            prereg.SCHEDULE.write_text(json.dumps(schedule))
            yield t
        finally:
            for p in patches:
                p.stop()


def codex_from_primary(t: Path) -> dict:
    key = json.loads(seal.decrypt((seal.SEALED / "codex_sample_key.bin").read_bytes()))
    primary = json.loads((t / "scoring" / "main" / "primary_scores.json").read_text())
    out = {}
    for code, tid in key.items():
        s = primary[tid]
        out[code] = {"events": {eid: pipeline._verdict(ev) for eid, ev in s["events"].items()},
                     "phantoms": {"process": len((s.get("phantoms") or {}).get("process") or []),
                                  "file": len((s.get("phantoms") or {}).get("file") or [])}}
    return out
