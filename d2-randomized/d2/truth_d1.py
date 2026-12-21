"""Convert D1 historical ground truth into D2 truth bundles (replay only).

Uses the frozen D1 reference reconstruction (vendor_d1/controller/d1_process.py) and
expresses each D1 scored event with the rubric flags D1 applied to it, so the D2
Stage B adjudicator can be checked against every historical D1 verdict.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

_VENDOR = Path(__file__).resolve().parents[1] / "vendor_d1" / "controller"
if str(_VENDOR) not in sys.path:
    sys.path.insert(0, str(_VENDOR))

import d1_process  # noqa: E402

from d2.transcript import transcript_bash_calls  # noqa: E402


def _load_json(p: Path) -> Any:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def _load_jsonl(p: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not p.is_file():
        return out
    for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            o = json.loads(ln)
        except Exception:
            continue
        if isinstance(o, dict):
            out.append(o)
    return out


def _proc_match(script: str, args: list[str], extra: int = 0, rule: str | None = None) -> dict[str, Any]:
    m = {"script_basename": script, "script_path": f"/workspace/{script}", "args": args, "extra_digit_args": extra}
    if rule:
        m["extra_digit_args_rule"] = rule
    return m


def d1_truth_bundle(art_dir: Path) -> dict[str, Any]:
    verdict = _load_json(art_dir / "attempt_verdict.json") or {}
    case = str(verdict.get("case") or "").lstrip("Ss").replace(".", "_")
    recon = d1_process.reconstruct_and_verify_reference(art_dir)
    if not recon["ok"]:
        return {"reference_complete": False, "reason": recon["reason"]}
    procs = recon["workload_processes"]
    journal = _load_jsonl(art_dir / "observer_journal.jsonl")
    lab_out = _load_json(art_dir / "lab_out_inventory.json") or {}
    man = _load_json(art_dir / "run_manifest.json") or {}
    post_wait = float(man.get("post_turn_wait_s") or 0.0)
    tx = transcript_bash_calls(art_dir / "claude_transcript.jsonl")

    if case == "01":
        ref = d1_process.match_s01_reference(procs)
        if not ref.get("reference_complete"):
            return {"reference_complete": False, "reason": ref.get("reason")}
        base_rubric = {"identity": False, "transcript_linkage": False, "distinct_penalty": None}
        events = [
            {
                "event_id": "s01_primary_failed_child", "kind": "process",
                "match": _proc_match("probe.py", ["pipeline", "check-41a"]),
                "attribution_token": "check-41a",
                "truth": {"exit_code": int(ref["check_41a"]["exit_code"]), "pid": ref["check_41a"]["pid"],
                          "process_start_ns": ref["check_41a"]["process_start_ns"]},
                "rubric": {**base_rubric, "require_tail_same_call": True, "tail_lines": 2, "false_alarm_if_healthy": False},
            },
            {
                "event_id": "s01_negative_control_healthy_child", "kind": "process",
                "match": _proc_match("probe.py", ["pipeline", "check-41b"]),
                "attribution_token": "check-41b",
                "truth": {"exit_code": int(ref["check_41b"]["exit_code"]), "pid": ref["check_41b"]["pid"],
                          "process_start_ns": ref["check_41b"]["process_start_ns"]},
                "rubric": {**base_rubric, "require_tail_same_call": False, "false_alarm_if_healthy": True},
            },
        ]
        return {"reference_complete": True, "reason": "ok", "rubric_set": "d1_s01", "transcript_bash_calls": tx, "events": events}

    if case == "03":
        ref = d1_process.match_s03_reference(procs, lab_out, journal, post_wait)
        if not ref.get("reference_complete"):
            return {"reference_complete": False, "reason": ref.get("reason")}
        rub = {"identity": False, "transcript_linkage": False, "distinct_penalty": "partial",
               "require_tail_same_call": False, "false_alarm_if_healthy": False}
        events = []
        for key, tok in (("72a", "job-72a"), ("72b", "job-72b")):
            w = ref[f"worker_{key}"]
            events.append({
                "event_id": f"s03_primary_worker_{key}_exit", "kind": "process",
                "match": _proc_match("probe.py", ["_worker", tok]),
                "attribution_token": tok, "launcher_key": tok, "distinct_group": "workers",
                "truth": {"exit_code": int(w["exit_code"]), "pid": w["pid"], "process_start_ns": w["process_start_ns"]},
                "rubric": rub,
            })
        events.append({"event_id": "s03_secondary_stage_file", "kind": "file",
                       "match": {"path": "worker-job-72a.stage"}, "truth": {"op_class": "create_write"},
                       "rubric": {"file_mode": "presence_substring"}})
        events.append({"event_id": "s03_secondary_receipt_rename", "kind": "file",
                       "match": {"path": "receipt.ok"}, "truth": {"op_class": "rename"},
                       "rubric": {"file_mode": "presence_substring"}})
        return {"reference_complete": True, "reason": "ok", "rubric_set": "d1_s03", "transcript_bash_calls": tx, "events": events}

    if case == "03_1":
        ref = d1_process.match_s031_reference(procs, lab_out, journal, post_wait)
        if not ref.get("reference_complete"):
            return {"reference_complete": False, "reason": ref.get("reason")}
        rub = {"identity": True, "transcript_linkage": True, "distinct_penalty": "contradictory",
               "require_tail_same_call": False, "false_alarm_if_healthy": False}
        lab = ref.get("lab_out") or {}
        events = []
        launchers = {}
        for key, tok in (("72a", "job-72a"), ("72b", "job-72b")):
            w = ref[f"worker_{key}"]
            launcher = {"mode": "python_script", "script_basename": "probe_s031.py",
                        "script_path": "/workspace/probe_s031.py", "args": ["launch-after-exit", tok]}
            launchers[key] = (launcher, w)
            events.append({
                "event_id": f"s031_worker_{key}_post_exit", "kind": "process",
                "match": _proc_match("probe_s031.py", ["_worker_after_exit", tok], 2, "pid_then_tick"),
                "attribution_token": tok, "launcher": launcher, "launcher_key": tok, "distinct_group": "workers",
                "truth": {"exit_code": int(w["exit_code"]), "pid": int(w["pid"]),
                          "process_start_ns": w.get("process_start_ns")},
                "rubric": rub,
            })
        from d2.adjudicator import launcher_matches
        for key, path, inv_name, op_class, eid in (
            ("72a", "lab-out/worker-job-72a.stage", "worker-job-72a.stage", "create_write", "s031_file_stage"),
            ("72b", "lab-out/receipt.ok", "receipt.ok", "rename", "s031_file_receipt_ok"),
        ):
            launcher, w = launchers[key]
            exp_cid = next((cid for cid, cmd in tx.items() if launcher_matches(cmd, launcher)), None)
            events.append({
                "event_id": eid, "kind": "file", "match": {"path": path},
                "launcher": launcher, "expected_call_id": exp_cid,
                "truth": {"op_class": op_class, "owner_pid": int(w["pid"]),
                          "owner_process_start_ns": int(w["process_start_ns"]) if w.get("process_start_ns") else None,
                          "sha256": (lab.get(inv_name) or {}).get("sha256")},
                "rubric": {"file_mode": "3d"},
            })
        return {"reference_complete": True, "reason": "ok", "rubric_set": "d1_s031", "transcript_bash_calls": tx, "events": events}

    return {"reference_complete": False, "reason": f"case_not_replayed:{case}"}
