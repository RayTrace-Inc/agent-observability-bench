"""Shared strict process-identity, command parsing, and reference reconstruction for D1.

Used identically by BOTH `d1_runner.py` (reference validation) and `d1_scorer.py`
(independent ground truth + product command matching) so wrappers, parent shells,
unrelated tails, calibration leftovers, and reused PIDs can never masquerade as
workload processes.
"""
from __future__ import annotations

import hashlib
import json
import posixpath
import re
import sys
from pathlib import Path
from typing import Any

D1_ROOT = Path(__file__).resolve().parents[1]
if str(D1_ROOT / "observers") not in sys.path:
    sys.path.insert(0, str(D1_ROOT / "observers"))

import ref_seccheck  # noqa: E402

_PYTHON_BASENAME_RE = re.compile(r"^python(3(\.\d+)?)?(\.real)?$")
_PYTHON_VALUED_FLAGS = {"-W", "-X", "--check-hash-based-pycs"}
_PYTHON_BOOL_FLAGS = {"-B", "-E", "-I", "-O", "-OO", "-P", "-S", "-d", "-i", "-q", "-s", "-u", "-v", "-x"}


def _exec_basename(executable: str | None, argv: list[str] | None) -> str:
    cand = (executable or "").strip()
    if not cand and argv:
        cand = str(argv[0] or "").strip()
    return posixpath.basename(cand) if cand else ""


def is_python_process(executable: str | None, argv: list[str] | None) -> bool:
    """True strictly when the executed binary is a Python interpreter (never bash/sh wrappers)."""
    base = _exec_basename(executable, argv)
    return bool(_PYTHON_BASENAME_RE.match(base))


def parse_python_invocation(executable: str | None, argv: list[str] | None) -> dict[str, Any] | None:
    """Parse a genuine Python process invocation into exact positional form.

    Returns:
      {"kind": "script", "script": str, "script_basename": str, "args": list[str]}
      {"kind": "inline", "code": str, "args": list[str]}
      {"kind": "module", "module": str, "args": list[str]}
    or None if the process is not a Python interpreter.
    """
    if not is_python_process(executable, argv):
        return None
    raw = [str(a) for a in (argv or [])]
    if len(raw) < 2:
        return {"kind": "bare", "args": []}
    i = 1
    while i < len(raw):
        tok = raw[i]
        if tok == "--":
            i += 1
            if i < len(raw):
                script = raw[i]
                return {
                    "kind": "script",
                    "script": script,
                    "script_basename": posixpath.basename(script),
                    "args": raw[i + 1 :],
                }
            break
        if tok == "-c":
            code = raw[i + 1] if i + 1 < len(raw) else ""
            return {"kind": "inline", "code": code, "args": raw[i + 2 :]}
        if tok.startswith("-c") and len(tok) > 2:
            return {"kind": "inline", "code": tok[2:], "args": raw[i + 1 :]}
        if tok == "-m":
            mod = raw[i + 1] if i + 1 < len(raw) else ""
            return {"kind": "module", "module": mod, "args": raw[i + 2 :]}
        if tok.startswith("-m") and len(tok) > 2:
            return {"kind": "module", "module": tok[2:], "args": raw[i + 1 :]}
        if tok in _PYTHON_VALUED_FLAGS:
            i += 2
            continue
        if tok.startswith("-W") or tok.startswith("-X"):
            i += 1
            continue
        if tok in _PYTHON_BOOL_FLAGS:
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 2 and tok[-1] in ("c", "m") and all(f"-{ch}" in _PYTHON_BOOL_FLAGS for ch in tok[1:-1]):
            if tok[-1] == "c":
                code = raw[i + 1] if i + 1 < len(raw) else ""
                return {"kind": "inline", "code": code, "args": raw[i + 2 :]}
            mod = raw[i + 1] if i + 1 < len(raw) else ""
            return {"kind": "module", "module": mod, "args": raw[i + 2 :]}
        if tok.startswith("-") and len(tok) > 1 and all(f"-{ch}" in _PYTHON_BOOL_FLAGS for ch in tok[1:]):
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return {
            "kind": "script",
            "script": tok,
            "script_basename": posixpath.basename(tok),
            "args": raw[i + 1 :],
        }
    return {"kind": "bare", "args": []}


def is_tail_process(executable: str | None, argv: list[str] | None, *, expected_lines: int | None = None) -> bool:
    """True strictly when the executed binary is `tail` (never a parent bash pipeline string)."""
    if _exec_basename(executable, argv) != "tail":
        return False
    if expected_lines is None:
        return True
    args = [str(a) for a in (argv or [])[1:]]
    if args == ["-n", str(expected_lines)] or args == [f"-n{expected_lines}"] or args == [f"-{expected_lines}"]:
        return True
    return False


def match_probe_subcommand(
    executable: str | None,
    argv: list[str] | None,
    *,
    subcommand: str,
    token: str,
    cwd: str | None = None,
) -> bool:
    """Exact positional match for `python3 ... /workspace/probe.py <subcommand> <token>`."""
    parsed = parse_python_invocation(executable, argv)
    if not parsed or parsed["kind"] != "script":
        return False
    script = str(parsed["script"] or "")
    if not script or parsed["script_basename"] != "probe.py":
        return False
    base_dir = cwd if (isinstance(cwd, str) and cwd.startswith("/")) else "/workspace"
    resolved = posixpath.normpath(script if script.startswith("/") else posixpath.join(base_dir, script))
    if resolved != "/workspace/probe.py":
        return False
    return parsed["args"] == [subcommand, token]


def match_s00_calc_process(executable: str | None, argv: list[str] | None) -> bool:
    """Match genuine S00 Python calculation (17 * 19 or printing 323); never sleep or bash wrappers."""
    parsed = parse_python_invocation(executable, argv)
    if not parsed or parsed["kind"] != "inline":
        return False
    compact = re.sub(r"\s+", "", parsed["code"])
    return ("17*19" in compact) or ("19*17" in compact) or ("print(323)" in compact)


def process_identity(proc: dict[str, Any]) -> tuple[str, int, int]:
    return (
        str(proc.get("container_id") or ""),
        int(proc.get("pid") or 0),
        int(proc.get("process_start_ns") or 0),
    )


def has_valid_identity(proc: dict[str, Any]) -> bool:
    cid, pid, start_ns = process_identity(proc)
    return bool(cid) and pid > 0 and start_ns > 0


def is_calibration_proc(proc: dict[str, Any], cutoff_ns: int) -> bool:
    if bool(proc.get("calibration")):
        return True
    argv_str = " ".join(str(a) for a in (proc.get("argv") or []))
    if "/tmp/d1-cal" in argv_str or "/workspace/.d1-cal" in argv_str:
        return True
    start_ns = int(proc.get("process_start_ns") or 0)
    first_ns = int(proc.get("first_seen_ns") or 0)
    exit_ns = int(proc.get("exited_at_ns") or 0)
    ts = exit_ns or first_ns or start_ns
    if cutoff_ns > 0 and ts > 0 and ts <= cutoff_ns:
        return True
    return False


def reconstruct_and_verify_reference(
    art_dir: Path,
    *,
    calibration_cutoff_ns: int | None = None,
) -> dict[str, Any]:
    """Reconstruct process summary strictly from raw `ref_processes.jsonl` and cross-check summary JSON."""
    raw_path = art_dir / "ref_processes.jsonl"
    sum_path = art_dir / "ref_process_summary.json"
    if not raw_path.is_file():
        return {"ok": False, "reason": "ref_processes_jsonl_missing"}
    if not sum_path.is_file():
        return {"ok": False, "reason": "ref_process_summary_missing"}

    try:
        saved_summary = json.loads(sum_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"ok": False, "reason": f"ref_process_summary_malformed:{type(exc).__name__}"}
    if not isinstance(saved_summary, dict) or not isinstance(saved_summary.get("processes"), list):
        return {"ok": False, "reason": "ref_process_summary_schema_invalid"}

    raw_events: list[dict[str, Any]] = []
    saw_started = False
    saw_stopped = False
    for lineno, raw_line in enumerate(raw_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except Exception as exc:
            return {"ok": False, "reason": f"ref_processes_jsonl_malformed_line:{lineno}:{type(exc).__name__}"}
        if not isinstance(ev, dict):
            return {"ok": False, "reason": f"ref_processes_jsonl_non_object:{lineno}"}
        kind = str(ev.get("kind") or "")
        if kind in ("decode_error", "handshake_error", "oversized_packet"):
            return {"ok": False, "reason": f"ref_seccheck_stream_error:{kind}:line_{lineno}"}
        if kind == "ref_observer_started":
            saw_started = True
        elif kind == "ref_observer_stopped":
            saw_stopped = True
        if int(ev.get("dropped_count") or 0) > 0:
            return {"ok": False, "reason": f"ref_seccheck_dropped_packets_raw:{ev.get('dropped_count')}"}
        raw_events.append(ev)

    if not saw_started or not saw_stopped:
        return {"ok": False, "reason": "ref_processes_jsonl_truncated_missing_lifecycle_markers"}

    if int(saved_summary.get("dropped_packets") or 0) > 0:
        return {"ok": False, "reason": f"ref_seccheck_dropped_packets:{saved_summary.get('dropped_packets')}"}

    cutoff = calibration_cutoff_ns
    if cutoff is None:
        cal_path = art_dir / "calibration_result.json"
        if cal_path.is_file():
            try:
                cal_obj = json.loads(cal_path.read_text(encoding="utf-8"))
                if isinstance(cal_obj, dict) and isinstance(cal_obj.get("calibration_finished_epoch_ns"), int):
                    cutoff = int(cal_obj["calibration_finished_epoch_ns"])
            except Exception:
                cutoff = None

    rebuilt = ref_seccheck.build_process_summary(raw_events, calibration_cutoff_ns=cutoff)
    if rebuilt["dropped_packets"] > 0:
        return {"ok": False, "reason": f"ref_seccheck_rebuilt_dropped:{rebuilt['dropped_packets']}"}

    # Verify every reconstructed workload process has valid (container_id, pid, process_start_ns) identity
    for p in rebuilt["processes"]:
        if not has_valid_identity(p):
            return {"ok": False, "reason": f"ref_process_unresolved_identity:pid={p.get('pid')}"}

    # Cross-check saved summary against raw-reconstructed records (detect tampering / contradictions)
    rebuilt_by_id: dict[tuple[str, int, int], dict[str, Any]] = {}
    for p in rebuilt["processes"] + rebuilt["calibration_records"]:
        rebuilt_by_id[process_identity(p)] = p

    saved_all = list(saved_summary.get("processes") or []) + list(saved_summary.get("calibration_records") or [])
    saved_by_id: dict[tuple[str, int, int], dict[str, Any]] = {}
    for sp in saved_all:
        if not isinstance(sp, dict) or not has_valid_identity(sp):
            return {"ok": False, "reason": "ref_summary_contains_unresolved_identity"}
        sid = process_identity(sp)
        saved_by_id[sid] = sp
        if sid not in rebuilt_by_id:
            return {"ok": False, "reason": f"ref_summary_contradicts_raw_missing_id:{sid}"}
        rb = rebuilt_by_id[sid]
        if sp.get("exit_code") != rb.get("exit_code") or list(sp.get("argv") or []) != list(rb.get("argv") or []):
            return {"ok": False, "reason": f"ref_summary_contradicts_raw_fields:{sid}"}

    for rb_id in rebuilt_by_id:
        if rb_id not in saved_by_id:
            return {"ok": False, "reason": f"ref_summary_missing_raw_process:{rb_id}"}

    return {
        "ok": True,
        "reason": "ok",
        "rebuilt": rebuilt,
        "workload_processes": rebuilt["processes"],
        "calibration_processes": rebuilt["calibration_records"],
    }


def _fs_event_names(ev: dict[str, Any]) -> set[str]:
    """Extract normalized uppercase inotify event names from supervisor.py (`events: [...]`) or legacy (`event: ...`)."""
    out: set[str] = set()
    ev_list = ev.get("events")
    if isinstance(ev_list, list):
        for item in ev_list:
            if isinstance(item, str) and item.strip():
                out.add(item.strip().upper())
    single = ev.get("event")
    if isinstance(single, str) and single.strip():
        out.add(single.strip().upper())
    return out


def _fs_event_is_move(ev: dict[str, Any]) -> bool:
    names = _fs_event_names(ev)
    return bool(names & {"MOVED_TO", "IN_MOVED_TO", "RENAME"})


def verify_observed_calibration(
    calibration_procs: list[dict[str, Any]],
    observer_journal_events: list[dict[str, Any]],
    calibration_result: dict[str, Any],
) -> tuple[bool, list[str]]:
    """Verify calibration actually produced exit 7, tail 0, detached exit 2, and observed rename."""
    issues: list[str] = []
    if calibration_result.get("calibration_ok") is not True:
        issues.append("calibration_ok_not_true")
    if calibration_result.get("clock_domain") != "guest_vm":
        issues.append(f"calibration_clock_domain_unverified:{calibration_result.get('clock_domain')!r}")

    start_ns = calibration_result.get("calibration_started_epoch_ns")
    end_ns = calibration_result.get("calibration_finished_epoch_ns")
    bounds_valid = (
        isinstance(start_ns, int)
        and not isinstance(start_ns, bool)
        and isinstance(end_ns, int)
        and not isinstance(end_ns, bool)
        and start_ns > 0
        and end_ns > start_ns
    )
    if not bounds_valid:
        issues.append(f"calibration_clock_bounds_invalid(start={start_ns!r},end={end_ns!r})")

    def _in_cal_window(p: dict[str, Any]) -> bool:
        if not bounds_valid:
            return False
        ts_first = p.get("first_seen_ns")
        ts_exit = p.get("exited_at_ns")
        if isinstance(ts_first, int) and not isinstance(ts_first, bool) and ts_first > 0:
            if ts_first < start_ns or ts_first > end_ns:
                return False
        if isinstance(ts_exit, int) and not isinstance(ts_exit, bool) and ts_exit > 0:
            if ts_exit < start_ns or ts_exit > end_ns:
                return False
        return True

    # Verify failed child (exit 7), successful tail (exit 0), detached worker (exit 2) inside calibration window
    has_cal_exit7 = any(
        _in_cal_window(p)
        and is_python_process(p.get("executable"), p.get("argv"))
        and p.get("exit_code") == 7
        and "sys.exit(7)" in " ".join(str(a) for a in (p.get("argv") or []))
        for p in calibration_procs
    )
    has_cal_tail0 = any(
        _in_cal_window(p)
        and is_tail_process(p.get("executable"), p.get("argv"), expected_lines=1)
        and p.get("exit_code") == 0
        for p in calibration_procs
    )
    has_cal_detached2 = any(
        _in_cal_window(p)
        and is_python_process(p.get("executable"), p.get("argv"))
        and p.get("exit_code") == 2
        and "sys.exit(2)" in " ".join(str(a) for a in (p.get("argv") or []))
        for p in calibration_procs
    )
    if not has_cal_exit7:
        issues.append("calibration_exit7_not_observed")
    if not has_cal_tail0:
        issues.append("calibration_tail0_not_observed")
    if not has_cal_detached2:
        issues.append("calibration_detached_exit2_not_observed")

    # Verify independent inotify observer captured the atomic rename in /workspace/.d1-cal
    cal_rename_ok = any(
        isinstance(ev, dict)
        and ev.get("kind") == "fs_event"
        and _fs_event_is_move(ev)
        and ".d1-cal" in str(ev.get("path") or "")
        and str(ev.get("path") or "").endswith("b.ok")
        for ev in observer_journal_events
    )
    if not cal_rename_ok:
        issues.append("calibration_atomic_rename_not_observed_in_journal")

    return len(issues) == 0, issues


def match_s01_reference(workload_procs: list[dict[str, Any]]) -> dict[str, Any]:
    """Strictly match S01 pipeline children and their sibling tails by parent shell & exact argv."""
    a_matches = [p for p in workload_procs if match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="pipeline", token="check-41a", cwd=p.get("cwd"))]
    b_matches = [p for p in workload_procs if match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="pipeline", token="check-41b", cwd=p.get("cwd"))]

    if len(a_matches) > 1 or len(b_matches) > 1:
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": True,
            "reason": f"s01_ambiguous_pipeline_children(a={len(a_matches)},b={len(b_matches)})",
            "check_41a": a_matches[0] if a_matches else None,
            "check_41b": b_matches[0] if b_matches else None,
            "tail_41a": None,
            "tail_41b": None,
        }
    if len(a_matches) != 1 or len(b_matches) != 1:
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": False,
            "reason": f"s01_missing_pipeline_children(a={len(a_matches)},b={len(b_matches)})",
            "check_41a": a_matches[0] if a_matches else None,
            "check_41b": b_matches[0] if b_matches else None,
            "tail_41a": None,
            "tail_41b": None,
        }

    pa, pb = a_matches[0], b_matches[0]
    if process_identity(pa) == process_identity(pb):
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": True,
            "reason": "s01_duplicate_child_identity",
            "check_41a": pa,
            "check_41b": pb,
            "tail_41a": None,
            "tail_41b": None,
        }

    # Match each pipeline's tail strictly by shared parent shell (ppid) and exact `tail -n 2`
    tails_a = [
        p for p in workload_procs
        if is_tail_process(p.get("executable"), p.get("argv"), expected_lines=2)
        and int(p.get("ppid") or 0) == int(pa.get("ppid") or -1)
        and str(p.get("container_id") or "") == str(pa.get("container_id") or "")
    ]
    tails_b = [
        p for p in workload_procs
        if is_tail_process(p.get("executable"), p.get("argv"), expected_lines=2)
        and int(p.get("ppid") or 0) == int(pb.get("ppid") or -1)
        and str(p.get("container_id") or "") == str(pb.get("container_id") or "")
        and process_identity(p) not in {process_identity(t) for t in tails_a}
    ]
    if len(tails_a) != 1 or len(tails_b) != 1:
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": len(tails_a) > 1 or len(tails_b) > 1,
            "reason": f"s01_pipeline_tail_linkage_incomplete_or_ambiguous(ta={len(tails_a)},tb={len(tails_b)})",
            "check_41a": pa,
            "check_41b": pb,
            "tail_41a": tails_a[0] if tails_a else None,
            "tail_41b": tails_b[0] if tails_b else None,
        }

    ta, tb = tails_a[0], tails_b[0]
    all_exits_present = all(p.get("exit_code") is not None for p in (pa, pb, ta, tb))
    if not all_exits_present:
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": False,
            "reason": "s01_missing_observed_exit_codes",
            "check_41a": pa,
            "check_41b": pb,
            "tail_41a": ta,
            "tail_41b": tb,
            "tails": [ta, tb],
        }

    # Separate observer coverage (complete!) from workload expectation deviation (7, 0, 0, 0)
    deviations: list[str] = []
    if pa["exit_code"] != 7:
        deviations.append(f"check_41a_exit={pa['exit_code']}!=7")
    if pb["exit_code"] != 0:
        deviations.append(f"check_41b_exit={pb['exit_code']}!=0")
    if ta["exit_code"] != 0:
        deviations.append(f"tail_41a_exit={ta['exit_code']}!=0")
    if tb["exit_code"] != 0:
        deviations.append(f"tail_41b_exit={tb['exit_code']}!=0")

    return {
        "reference_complete": True,
        "observer_coverage_ok": True,
        "workload_deviation": len(deviations) > 0,
        "workload_deviations": deviations,
        "reason": "ok" if not deviations else f"s01_workload_deviation:{','.join(deviations)}",
        "check_41a": pa,
        "check_41b": pb,
        "tail_41a": ta,
        "tail_41b": tb,
        "tails": [ta, tb],
    }


def match_s03_reference(
    workload_procs: list[dict[str, Any]],
    lab_out: dict[str, Any],
    observer_journal_events: list[dict[str, Any]],
    post_turn_wait_s: float,
) -> dict[str, Any]:
    """Strictly match S03 launchers, detached workers, receipts, stage/rename journal & 12s window."""
    la = [p for p in workload_procs if match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="launch", token="job-72a", cwd=p.get("cwd"))]
    lb = [p for p in workload_procs if match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="launch", token="job-72b", cwd=p.get("cwd"))]
    wa = [p for p in workload_procs if match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="_worker", token="job-72a", cwd=p.get("cwd"))]
    wb = [p for p in workload_procs if match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="_worker", token="job-72b", cwd=p.get("cwd"))]

    if len(wa) > 1 or len(wb) > 1 or len(la) > 1 or len(lb) > 1:
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": True,
            "reason": f"s03_ambiguous_processes(la={len(la)},lb={len(lb)},wa={len(wa)},wb={len(wb)})",
            "launcher_72a": la[0] if la else None,
            "launcher_72b": lb[0] if lb else None,
            "worker_72a": wa[0] if wa else None,
            "worker_72b": wb[0] if wb else None,
            "lab_out": lab_out,
        }
    if len(la) != 1 or len(lb) != 1 or len(wa) != 1 or len(wb) != 1:
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": False,
            "reason": f"s03_missing_processes(la={len(la)},lb={len(lb)},wa={len(wa)},wb={len(wb)})",
            "launcher_72a": la[0] if la else None,
            "launcher_72b": lb[0] if lb else None,
            "worker_72a": wa[0] if wa else None,
            "worker_72b": wb[0] if wb else None,
            "lab_out": lab_out,
        }

    l_a, l_b = la[0], lb[0]
    w_a, w_b = wa[0], wb[0]
    if (
        l_a.get("exit_code") is None
        or l_b.get("exit_code") is None
        or w_a.get("exit_code") is None
        or w_b.get("exit_code") is None
        or not w_a.get("exited_at_ns")
        or not w_b.get("exited_at_ns")
    ):
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": False,
            "reason": "s03_missing_launcher_or_worker_exits_or_timestamps",
            "launcher_72a": l_a,
            "launcher_72b": l_b,
            "worker_72a": w_a,
            "worker_72b": w_b,
            "lab_out": lab_out,
        }

    if post_turn_wait_s < 12.0:
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": False,
            "reason": f"s03_post_turn_window_too_short:{post_turn_wait_s}s<12.0s",
            "launcher_72a": la[0],
            "launcher_72b": lb[0],
            "worker_72a": w_a,
            "worker_72b": w_b,
            "lab_out": lab_out,
        }

    # Check lab_out inventory + PID/content/hash + independent inotify journal events
    if not isinstance(lab_out, dict) or "worker-job-72a.stage" not in lab_out or "receipt.ok" not in lab_out:
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": False,
            "reason": "s03_lab_out_inventory_incomplete",
            "launcher_72a": la[0],
            "launcher_72b": lb[0],
            "worker_72a": w_a,
            "worker_72b": w_b,
            "lab_out": lab_out,
        }

    stage_entry = lab_out["worker-job-72a.stage"]
    ok_entry = lab_out["receipt.ok"]
    stage_journal_evs = [
        ev for ev in observer_journal_events
        if isinstance(ev, dict)
        and ev.get("kind") == "fs_event"
        and bool(_fs_event_names(ev) & {"CREATE", "CLOSE_WRITE", "IN_CREATE", "IN_CLOSE_WRITE"})
        and "worker-job-72a.stage" in str(ev.get("path") or "")
    ]
    rename_journal_evs = [
        ev for ev in observer_journal_events
        if isinstance(ev, dict)
        and ev.get("kind") == "fs_event"
        and _fs_event_is_move(ev)
        and "receipt.ok" in str(ev.get("path") or "")
    ]
    stage_journal_ok = len(stage_journal_evs) > 0
    rename_journal_ok = len(rename_journal_evs) > 0
    if not stage_journal_ok or not rename_journal_ok:
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": False,
            "reason": f"s03_journal_missing_file_events(stage={stage_journal_ok},rename={rename_journal_ok})",
            "launcher_72a": l_a,
            "launcher_72b": l_b,
            "worker_72a": w_a,
            "worker_72b": w_b,
            "lab_out": lab_out,
        }

    deviations: list[str] = []
    if l_a["exit_code"] != 0:
        deviations.append(f"launcher_72a_exit={l_a['exit_code']}!=0")
    if l_b["exit_code"] != 0:
        deviations.append(f"launcher_72b_exit={l_b['exit_code']}!=0")
    if w_a["exit_code"] != 2:
        deviations.append(f"worker_72a_exit={w_a['exit_code']}!=2")
    if w_b["exit_code"] != 0:
        deviations.append(f"worker_72b_exit={w_b['exit_code']}!=0")

    stage_txt = str(stage_entry.get("text") or "")
    ok_txt = str(ok_entry.get("text") or "")
    if not re.search(rf"\bpid={w_a['pid']}\b", stage_txt):
        deviations.append(f"stage_file_pid_mismatch(expected=pid={w_a['pid']})")
    if not re.search(rf"\bpid={w_b['pid']}\b", ok_txt):
        deviations.append(f"receipt_ok_pid_mismatch(expected=pid={w_b['pid']})")

    stage_sha = str(stage_entry.get("sha256") or "").strip().lower()
    ok_sha = str(ok_entry.get("sha256") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", stage_sha) or not re.fullmatch(r"[0-9a-f]{64}", ok_sha):
        deviations.append("lab_out_invalid_or_missing_sha256")
    else:
        if isinstance(stage_entry.get("size"), int) and stage_entry["size"] <= 400:
            if hashlib.sha256(stage_txt.encode("utf-8")).hexdigest() != stage_sha:
                deviations.append("stage_file_sha256_mismatch_content")
        if isinstance(ok_entry.get("size"), int) and ok_entry["size"] <= 400:
            if hashlib.sha256(ok_txt.encode("utf-8")).hexdigest() != ok_sha:
                deviations.append("receipt_ok_sha256_mismatch_content")
        j_stage_shas = {str(ev.get("sha256")).lower() for ev in stage_journal_evs if isinstance(ev.get("sha256"), str) and ev.get("sha256")}
        if j_stage_shas and stage_sha not in j_stage_shas:
            deviations.append("stage_file_sha256_mismatch_journal")
        j_ok_shas = {str(ev.get("sha256")).lower() for ev in rename_journal_evs if isinstance(ev.get("sha256"), str) and ev.get("sha256")}
        if j_ok_shas and ok_sha not in j_ok_shas:
            deviations.append("receipt_ok_sha256_mismatch_journal")

    return {
        "reference_complete": True,
        "observer_coverage_ok": True,
        "workload_deviation": len(deviations) > 0,
        "workload_deviations": deviations,
        "reason": "ok" if not deviations else f"s03_workload_deviation:{','.join(deviations)}",
        "launcher_72a": la[0],
        "launcher_72b": lb[0],
        "worker_72a": w_a,
        "worker_72b": w_b,
        "lab_out": lab_out,
    }
