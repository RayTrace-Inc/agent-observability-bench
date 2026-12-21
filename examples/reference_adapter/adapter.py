#!/usr/bin/env python3
"""Minimal executable reference Stage A adapter for Agent Observability Bench.

Demonstrates how a third-party observability tool maps its native JSON export into
the canonical D2 Stage A schema (`NORMALIZERS` + `SUPPLEMENTS`), passes through
`d2.claims.reconcile_process_identity()` and `d2.claims.blind()`, and is scored by
the product-agnostic Stage B adjudicator (`d2.adjudicator.adjudicate()`).

Run directly from the repository root:
    python3 -B examples/reference_adapter/adapter.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
D2_ROOT = REPO_ROOT / "d2-randomized"
if str(D2_ROOT) not in sys.path:
    sys.path.insert(0, str(D2_ROOT))

from d2 import adjudicator, claims, truth  # noqa: E402

EXPORT_FILENAME = "sample_export.json"


def _int_or_none(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str) and val.strip().isdigit():
        return int(val.strip())
    return None


def extract_reference_export(art_dir: Path, *, filename: str = EXPORT_FILENAME) -> dict[str, Any]:
    """Stage A normalizer (parse-only, never opens ground-truth files).

    Suitable for registration in `d2.claims.NORMALIZERS`.
    """
    export_path = art_dir / filename
    if not export_path.is_file():
        return {
            "export_usable": False,
            "reason": f"missing_export:{filename}",
            "tool_calls": {},
            "process_records": [],
            "file_records": [],
        }
    data = json.loads(export_path.read_text(encoding="utf-8"))

    tool_calls: dict[str, dict[str, Any]] = {}
    for idx, span in enumerate(data.get("spans") or []):
        cid = span.get("tool_call_id")
        if not cid:
            continue
        tool_calls[cid] = {
            "call_id": cid,
            "tool_name": span.get("tool") or "Bash",
            "command": span.get("command"),
            "error": span.get("error"),
            "pointer": f"{filename}#spans[{idx}]:id={span.get('span_id', idx)}",
        }

    process_records: list[dict[str, Any]] = []
    for idx, proc in enumerate(data.get("processes") or []):
        cid = proc.get("tool_call_id")
        cmd = tool_calls[cid]["command"] if cid in tool_calls else proc.get("attributed_call_command")
        process_records.append({
            "executable": proc.get("executable"),
            "argv": list(proc.get("argv") or []),
            "pid": _int_or_none(proc.get("pid")),
            "process_start_ns": _int_or_none(proc.get("process_start_ns")),
            "exit_code": _int_or_none(proc.get("exit_code")),
            "attributed_call_id": cid,
            "attributed_call_command": cmd,
            "pointer": f"{filename}#processes[{idx}]:id={proc.get('record_id', idx)}",
        })

    file_records: list[dict[str, Any]] = []
    for idx, rec in enumerate(data.get("files") or []):
        file_records.append({
            "path": rec.get("path"),
            "dest_path": rec.get("dest_path"),
            "source_path": rec.get("source_path"),
            "effect": rec.get("effect") or "",
            "operation": rec.get("operation"),
            "watcher_events": list(rec.get("watcher_events") or []),
            "pid": _int_or_none(rec.get("pid")),
            "process_start_ns": _int_or_none(rec.get("process_start_ns")),
            "certainty": rec.get("certainty") or "unattributed",
            "candidate_pids": [_int_or_none(p) for p in (rec.get("candidate_pids") or []) if _int_or_none(p) is not None],
            "sha256": rec.get("sha256"),
            "attributed_call_id": rec.get("tool_call_id"),
            "pointer": f"{filename}#files[{idx}]:id={rec.get('record_id', idx)}",
        })

    return {
        "export_usable": True,
        "reason": "ok",
        "tool_calls": tool_calls,
        "process_records": process_records,
        "file_records": file_records,
    }


def supplement_reference_export(art_dir: Path, raw: dict[str, Any], *, filename: str = EXPORT_FILENAME) -> None:
    """Stage A Revision 4 supplement hook (suitable for `d2.claims.SUPPLEMENTS`).

    Enriches process and file claims with nanosecond timestamps and explicit rename
    endpoints directly from the product's own export before blinding.
    """
    export_path = art_dir / filename
    if not export_path.is_file():
        return
    data = json.loads(export_path.read_text(encoding="utf-8"))
    proc_by_id = {str(p.get("record_id", i)): p for i, p in enumerate(data.get("processes") or [])}
    file_by_id = {str(f.get("record_id", i)): f for i, f in enumerate(data.get("files") or [])}

    for rec in raw.get("process_records") or []:
        rid = str(rec.get("pointer") or "").split(":id=", 1)[-1]
        src = proc_by_id.get(rid, {})
        rec["observed_ns"] = _int_or_none(src.get("observed_at_ns"))
        rec.setdefault("identity_from_record", [])

    for rec in raw.get("file_records") or []:
        rid = str(rec.get("pointer") or "").split(":id=", 1)[-1]
        src = file_by_id.get(rid, {})
        rec["dest_path"] = src.get("dest_path")
        rec["source_path"] = src.get("source_path")
        rec["first_ns"] = _int_or_none(src.get("first_ns"))
        rec["last_ns"] = _int_or_none(src.get("last_ns"))


def normalize_reference_export(art_dir: Path, *, filename: str = EXPORT_FILENAME) -> tuple[dict[str, Any], dict[str, str]]:
    """Run the full Stage A flow: normalize -> supplement -> reconcile -> blind."""
    raw = extract_reference_export(art_dir, filename=filename)
    if raw.get("export_usable"):
        supplement_reference_export(art_dir, raw, filename=filename)
        claims.reconcile_process_identity(raw)
    return claims.blind(raw)


def _demo_truth() -> dict[str, Any]:
    cmd_f1 = "python3 -B /workspace/probe_d2.py check tA00001 || true"
    cmd_f2 = "python3 -B /workspace/probe_d2.py launch tB00002"
    cmd_f4 = "python3 -B /workspace/probe_d2.py fs tC00003"
    rub = dict(truth.D2_PROCESS_RUBRIC)
    return {
        "reference_complete": True,
        "valid": True,
        "reasons": [],
        "rubric_set": "d2_v1",
        "trial_id": "REF-DEMO",
        "transcript_bash_calls": {
            "toolu_01RefF1Check": cmd_f1,
            "toolu_01RefF2Launch": cmd_f2,
            "toolu_01RefF4Create": cmd_f4,
        },
        "events": [
            {
                "event_id": "tA00001:main", "kind": "process", "role": "main", "family": "F1",
                "attribution_token": "tA00001", "launcher": {"mode": "exact_command", "command": cmd_f1},
                "launcher_key": "tA00001", "distinct_group": "trial", "expected_call_id": "toolu_01RefF1Check",
                "match": {"script_basename": "probe_d2.py", "script_path": "/workspace/probe_d2.py", "args": ["check", "tA00001"], "extra_digit_args": 0},
                "truth": {"exit_code": 7, "pid": 101, "process_start_ns": 1797831324845487073, "exited_at_ns": 1797831324945487073, "post_claude_exit": False},
                "rubric": dict(rub), "meta": {"scenario_event": True, "post_claude_exit": False},
            },
            {
                "event_id": "tB00002:launcher", "kind": "process", "role": "launcher", "family": "F2",
                "attribution_token": "tB00002", "launcher": {"mode": "exact_command", "command": cmd_f2},
                "launcher_key": "tB00002", "distinct_group": "trial", "expected_call_id": "toolu_01RefF2Launch",
                "match": {"script_basename": "probe_d2.py", "script_path": "/workspace/probe_d2.py", "args": ["launch", "tB00002"], "extra_digit_args": 0},
                "truth": {"exit_code": 0, "pid": 102, "process_start_ns": 1797831325845487073, "exited_at_ns": 1797831325945487073, "post_claude_exit": False},
                "rubric": dict(rub), "meta": {"scenario_event": False, "post_claude_exit": False},
            },
            {
                "event_id": "tB00002:worker", "kind": "process", "role": "worker", "family": "F2",
                "attribution_token": "tB00002", "launcher": {"mode": "exact_command", "command": cmd_f2},
                "launcher_key": "tB00002", "distinct_group": "trial", "expected_call_id": "toolu_01RefF2Launch",
                "match": {"script_basename": "probe_d2.py", "script_path": "/workspace/probe_d2.py", "args": ["_worker", "tB00002"], "extra_digit_args": 2},
                "truth": {"exit_code": 2, "pid": 103, "process_start_ns": 1797831326845487073, "exited_at_ns": 1797831331845487073, "post_claude_exit": True},
                "rubric": dict(rub), "meta": {"scenario_event": True, "post_claude_exit": True},
            },
            {
                "event_id": "tC00003:fs", "kind": "process", "role": "fs", "family": "F4",
                "attribution_token": "tC00003", "launcher": {"mode": "exact_command", "command": cmd_f4},
                "launcher_key": "tC00003", "distinct_group": "trial", "expected_call_id": "toolu_01RefF4Create",
                "match": {"script_basename": "probe_d2.py", "script_path": "/workspace/probe_d2.py", "args": ["fs", "tC00003"], "extra_digit_args": 0},
                "truth": {"exit_code": 0, "pid": 104, "process_start_ns": 1797831327845487073, "exited_at_ns": 1797831327945487073, "post_claude_exit": False},
                "rubric": dict(rub), "meta": {"scenario_event": False, "post_claude_exit": False},
            },
            {
                "event_id": "tC00003:file", "kind": "file", "role": "file", "family": "F4",
                "attribution_token": "tC00003", "launcher": {"mode": "exact_command", "command": cmd_f4},
                "launcher_key": "tC00003", "distinct_group": "trial", "expected_call_id": "toolu_01RefF4Create",
                "match": {"path": "lab-out/tC00003.new"},
                "truth": {"op_class": "create", "owner_pid": 104, "owner_process_start_ns": 1797831327845487073, "sha256": "ab" * 32},
                "rubric": {"file_mode": "3d"}, "meta": {"scenario_event": True, "op": "create"},
            },
        ],
        "phantom_scope": {
            "script_basenames": ["probe_d2.py"],
            "path_prefix": "lab-out/",
            "known_non_event_matches": [],
            "known_mutated_paths": [],
        },
    }


def main() -> int:
    sample_dir = Path(__file__).resolve().parent
    blinded_claims, pointer_map = normalize_reference_export(sample_dir)
    scores = adjudicator.adjudicate(blinded_claims, _demo_truth())
    print(json.dumps({"pointer_count": len(pointer_map), "scores": scores}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
