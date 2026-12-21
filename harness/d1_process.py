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


def match_probe_s031_subcommand(
    executable: str | None,
    argv: list[str] | None,
    *,
    subcommand: str,
    token: str,
    cwd: str | None = None,
) -> bool:
    """Exact positional match for `/workspace/probe_s031.py` S03.1 launcher or detached worker."""
    parsed = parse_python_invocation(executable, argv)
    if not parsed or parsed["kind"] != "script":
        return False
    script = str(parsed["script"] or "")
    if not script or parsed["script_basename"] != "probe_s031.py":
        return False
    base_dir = cwd if (isinstance(cwd, str) and cwd.startswith("/")) else "/workspace"
    resolved = posixpath.normpath(script if script.startswith("/") else posixpath.join(base_dir, script))
    if resolved != "/workspace/probe_s031.py":
        return False
    args = parsed["args"]
    if subcommand == "launch-after-exit":
        return args == ["launch-after-exit", token]
    if subcommand == "_worker_after_exit":
        return (
            len(args) == 4
            and args[0] == "_worker_after_exit"
            and args[1] == token
            and str(args[2]).isdigit()
            and int(args[2]) > 0
            and str(args[3]).isdigit()
        )
    return False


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


# ---------------------------------------------------------------------------
# S03.1 Post-Claude-Termination Validation (Unique Main Claude + Clock Domains)
# ---------------------------------------------------------------------------

S031_CLOCK_DOMAINS: dict[str, str] = {
    "ref_seccheck_process_ns": "guest_vm_kernel_realtime_ns (gVisor seccheck CLOCK_REALTIME)",
    "file_kernel_stat_ns": "guest_vm_kernel_vfs_realtime_ns (kernel VFS st_mtime_ns / st_ctime_ns; 50ms coarseness bound vs seccheck)",
    "inotify_processed_wall_ns": "guest_vm_userspace_realtime_ns (supervisor.py observer read() delivery time; NOT kernel syscall time)",
    "controller_utc": "host_wall_utc (never compared against guest VM timestamps)",
}

S031_MIN_POST_CLAUDE_MARGIN_NS: int = 1_000_000_000    # >= +1.0s strictly after main Claude process termination
S031_KERNEL_CLOCK_COARSENESS_NS: int = 50_000_000     # 50ms tolerance between VFS coarse clock and seccheck clock
S031_MIN_POST_TURN_WAIT_S: float = 15.0


def _is_positive_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val > 0


def _is_embedded_rg_claude(proc: dict[str, Any]) -> bool:
    """True when Claude's binary was re-exec'd as embedded ripgrep (`argv[0] == 'rg'`)."""
    exe_base = posixpath.basename(str(proc.get("executable") or "").strip())
    argv = [str(a) for a in (proc.get("argv") or [])]
    if exe_base != "claude" or not argv:
        return False
    return posixpath.basename(argv[0]) in ("rg", "ripgrep")


def is_main_claude_invocation(proc: dict[str, Any]) -> bool:
    """Identify a headless main Claude CLI invocation using executable, argv, and start identity.

    Explicitly excludes embedded `rg` invocations that share `/usr/local/lib/m7-claude-real/claude`
    (observed on D1-W01, D1-W02, D1-W05, D1-W06) as well as plugin/version helper subcommands.
    """
    if not has_valid_identity(proc):
        return False
    exe = str(proc.get("executable") or "").strip()
    if posixpath.basename(exe) != "claude":
        return False
    argv = [str(a) for a in (proc.get("argv") or [])]
    if not argv:
        return False
    argv0_base = posixpath.basename(argv[0])
    if argv0_base != "claude":
        return False
    args = argv[1:]
    has_print = ("-p" in args) or ("--print" in args)
    has_output_format = any(a == "--output-format" or a.startswith("--output-format=") for a in args)
    return has_print and has_output_format


def _find_parent_process_safe(
    child: dict[str, Any],
    all_procs: list[dict[str, Any]],
) -> tuple[dict[str, Any] | None, str]:
    """PID-reuse-safe parent resolution requiring identical container_id and temporal containment."""
    cid = str(child.get("container_id") or "")
    ppid = int(child.get("ppid") or 0)
    child_start = int(child.get("process_start_ns") or 0)
    if not cid or ppid <= 0 or child_start <= 0:
        return None, "missing_child_lineage_fields"

    matches: list[dict[str, Any]] = []
    for cand in all_procs:
        if not has_valid_identity(cand):
            continue
        if str(cand.get("container_id") or "") != cid:
            continue
        if int(cand.get("pid") or 0) != ppid:
            continue
        if process_identity(cand) == process_identity(child):
            continue
        cand_start = int(cand.get("process_start_ns") or 0)
        if cand_start > child_start:
            continue
        cand_exit = cand.get("exited_at_ns")
        if _is_positive_int(cand_exit) and int(cand_exit) < child_start:
            # Parent instance exited BEFORE this child started -> recycled PID, not true parent!
            continue
        matches.append(cand)

    if len(matches) == 1:
        return matches[0], "ok"
    if len(matches) > 1:
        return None, f"ambiguous_parent_pid:{ppid}:count={len(matches)}"
    return None, "parent_not_in_process_list"


def is_ancestor_of(
    candidate_ancestor: dict[str, Any],
    descendant: dict[str, Any],
    all_procs: list[dict[str, Any]],
    *,
    max_depth: int = 32,
) -> bool:
    """True strictly when `candidate_ancestor` is in `descendant`'s PID-reuse-safe parent chain."""
    target_id = process_identity(candidate_ancestor)
    cur = descendant
    visited: set[tuple[str, int, int]] = set()
    for _ in range(max_depth):
        cur_id = process_identity(cur)
        if cur_id in visited:
            return False
        visited.add(cur_id)
        parent, status = _find_parent_process_safe(cur, all_procs)
        if status != "ok" or parent is None:
            return False
        if process_identity(parent) == target_id:
            return True
        cur = parent
    return False


def find_unique_main_claude_process(
    workload_procs: list[dict[str, Any]],
    *,
    required_descendants: list[dict[str, Any]],
) -> dict[str, Any]:
    """Resolve the single main Claude process by executable, invocation args, ancestry, and start identity."""
    claude_exec_procs = [
        p for p in workload_procs
        if posixpath.basename(str(p.get("executable") or "").strip()) == "claude"
    ]
    embedded_rg_procs = [p for p in claude_exec_procs if _is_embedded_rg_claude(p)]
    main_candidates = [p for p in claude_exec_procs if is_main_claude_invocation(p)]

    diag: dict[str, Any] = {
        "all_claude_exec_count": len(claude_exec_procs),
        "excluded_embedded_rg_count": len(embedded_rg_procs),
        "main_invocation_candidates": len(main_candidates),
    }

    if len(main_candidates) == 0:
        return {"ok": False, "reason": "s031_claude_main_missing", "claude_main": None, **diag}

    # Filter out any main candidate that is itself a descendant of another main candidate
    top_candidates = [
        c for c in main_candidates
        if not any(
            process_identity(other) != process_identity(c) and is_ancestor_of(other, c, workload_procs)
            for other in main_candidates
        )
    ]
    if len(top_candidates) > 1:
        return {
            "ok": False,
            "reason": f"s031_claude_main_ambiguous_duplicates:count={len(top_candidates)}",
            "claude_main": None,
            **diag,
        }

    # Require every required descendant (e.g., launcher_72a, launcher_72b) to descend from this exact main Claude identity
    ancestor_matches = [
        c for c in top_candidates
        if required_descendants and all(is_ancestor_of(c, d, workload_procs) for d in required_descendants)
    ]
    if len(ancestor_matches) == 0:
        return {
            "ok": False,
            "reason": "s031_claude_main_not_launcher_ancestor",
            "claude_main": None,
            **diag,
        }
    if len(ancestor_matches) > 1:
        return {
            "ok": False,
            "reason": f"s031_claude_main_ambiguous_ancestors:count={len(ancestor_matches)}",
            "claude_main": None,
            **diag,
        }

    claude_main = ancestor_matches[0]
    if claude_main.get("exit_code") is None or not _is_positive_int(claude_main.get("exited_at_ns")):
        return {
            "ok": False,
            "reason": "s031_claude_main_missing_exit",
            "claude_main": claude_main,
            **diag,
        }

    return {
        "ok": True,
        "reason": "ok",
        "claude_main": claude_main,
        "claude_main_identity": {
            "container_id": claude_main.get("container_id"),
            "pid": claude_main.get("pid"),
            "process_start_ns": claude_main.get("process_start_ns"),
            "exited_at_ns": claude_main.get("exited_at_ns"),
            "exit_code": claude_main.get("exit_code"),
        },
        **diag,
    }


def verify_detached_worker_ancestry(launcher: dict[str, Any], worker: dict[str, Any]) -> tuple[bool, str]:
    """PID-reuse-safe check that `worker` was spawned directly by `launcher` before `launcher` exited."""
    if not has_valid_identity(launcher) or not has_valid_identity(worker):
        return False, "missing_process_identity"
    if str(worker.get("container_id") or "") != str(launcher.get("container_id") or ""):
        return False, "container_id_mismatch"
    if int(worker.get("ppid") or 0) != int(launcher.get("pid") or 0):
        return False, f"worker_ppid_mismatch(got={worker.get('ppid')},expected={launcher.get('pid')})"
    l_start = int(launcher["process_start_ns"])
    l_first = int(launcher.get("first_seen_ns") or l_start)
    l_exit = launcher.get("exited_at_ns")
    w_start = int(worker["process_start_ns"])
    w_first = int(worker.get("first_seen_ns") or w_start)
    if not _is_positive_int(l_exit):
        return False, "launcher_missing_exit_ns"
    l_exit_int = int(l_exit)
    if w_start < l_start:
        return False, "worker_started_before_launcher"
    if w_start > l_exit_int:
        return False, "worker_started_after_launcher_exit_pid_reuse"
    if w_first < l_first or w_first > l_exit_int:
        return False, "worker_first_seen_outside_launcher_lifetime"
    return True, "ok"


def _extract_inotify_processed_ns(ev: dict[str, Any]) -> int | None:
    ns = ev.get("inotify_processed_wall_ns")
    if _is_positive_int(ns):
        return int(ns)
    ts_wall = ev.get("ts_wall")
    if isinstance(ts_wall, (int, float)) and not isinstance(ts_wall, bool) and ts_wall > 0:
        return int(round(float(ts_wall) * 1_000_000_000))
    return None


def _resolve_kernel_file_times(
    inv_entry: dict[str, Any],
    journal_evs: list[dict[str, Any]],
) -> tuple[int | None, int | None, list[str]]:
    """Extract kernel VFS `(mtime_ns, ctime_ns)` and check inventory vs supervisor stat consistency."""
    issues: list[str] = []
    inv_m = inv_entry.get("mtime_ns") if _is_positive_int(inv_entry.get("mtime_ns")) else None
    inv_c = inv_entry.get("ctime_ns") if _is_positive_int(inv_entry.get("ctime_ns")) else None
    j_ms = [int(ev["stat_mtime_ns"]) for ev in journal_evs if _is_positive_int(ev.get("stat_mtime_ns"))]
    j_cs = [int(ev["stat_ctime_ns"]) for ev in journal_evs if _is_positive_int(ev.get("stat_ctime_ns"))]
    j_m = max(j_ms) if j_ms else None
    j_c = max(j_cs) if j_cs else None

    if inv_m is not None and j_m is not None and abs(inv_m - j_m) > S031_KERNEL_CLOCK_COARSENESS_NS:
        issues.append(f"kernel_mtime_disagreement(inv={inv_m},journal={j_m})")
    if inv_c is not None and j_c is not None and abs(inv_c - j_c) > S031_KERNEL_CLOCK_COARSENESS_NS:
        issues.append(f"kernel_ctime_disagreement(inv={inv_c},journal={j_c})")

    eff_m = inv_m if inv_m is not None else j_m
    eff_c = inv_c if inv_c is not None else j_c
    return eff_m, eff_c, issues


def _evaluate_s031_post_claude_reference(
    workload_procs: list[dict[str, Any]],
    lab_out: dict[str, Any],
    observer_journal_events: list[dict[str, Any]],
    post_turn_wait_s: float,
    *,
    legacy_s03_probe: bool = False,
) -> dict[str, Any]:
    """Strict S03.1 post-Claude-termination reference verifier with explicit clock-domain separation.

    When `legacy_s03_probe=True`, matches frozen `probe.py` (`launch` / `_worker`) so sealed S03
    artifacts can be replayed read-only through the exact same unique-Claude and post-exit timing gates.
    """
    if legacy_s03_probe:
        la = [p for p in workload_procs if match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="launch", token="job-72a", cwd=p.get("cwd"))]
        lb = [p for p in workload_procs if match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="launch", token="job-72b", cwd=p.get("cwd"))]
        wa = [p for p in workload_procs if match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="_worker", token="job-72a", cwd=p.get("cwd"))]
        wb = [p for p in workload_procs if match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="_worker", token="job-72b", cwd=p.get("cwd"))]
    else:
        la = [p for p in workload_procs if match_probe_s031_subcommand(p.get("executable"), p.get("argv"), subcommand="launch-after-exit", token="job-72a", cwd=p.get("cwd"))]
        lb = [p for p in workload_procs if match_probe_s031_subcommand(p.get("executable"), p.get("argv"), subcommand="launch-after-exit", token="job-72b", cwd=p.get("cwd"))]
        wa = [p for p in workload_procs if match_probe_s031_subcommand(p.get("executable"), p.get("argv"), subcommand="_worker_after_exit", token="job-72a", cwd=p.get("cwd"))]
        wb = [p for p in workload_procs if match_probe_s031_subcommand(p.get("executable"), p.get("argv"), subcommand="_worker_after_exit", token="job-72b", cwd=p.get("cwd"))]

    if len(wa) > 1 or len(wb) > 1 or len(la) > 1 or len(lb) > 1:
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": True,
            "reason": f"s031_ambiguous_processes(la={len(la)},lb={len(lb)},wa={len(wa)},wb={len(wb)})",
            "clock_domains": S031_CLOCK_DOMAINS,
        }
    if len(la) != 1 or len(lb) != 1 or len(wa) != 1 or len(wb) != 1:
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": False,
            "reason": f"s031_missing_processes(la={len(la)},lb={len(lb)},wa={len(wa)},wb={len(wb)})",
            "clock_domains": S031_CLOCK_DOMAINS,
        }

    l_a, l_b = la[0], lb[0]
    w_a, w_b = wa[0], wb[0]
    if (
        l_a.get("exit_code") is None
        or l_b.get("exit_code") is None
        or w_a.get("exit_code") is None
        or w_b.get("exit_code") is None
        or not _is_positive_int(l_a.get("exited_at_ns"))
        or not _is_positive_int(l_b.get("exited_at_ns"))
        or not _is_positive_int(w_a.get("exited_at_ns"))
        or not _is_positive_int(w_b.get("exited_at_ns"))
    ):
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": False,
            "reason": "s031_missing_launcher_or_worker_exits_or_timestamps",
            "clock_domains": S031_CLOCK_DOMAINS,
        }

    # 1. Resolve unique main Claude process by executable, invocation args, ancestry & start identity
    claude_res = find_unique_main_claude_process(workload_procs, required_descendants=[l_a, l_b])
    if not claude_res["ok"]:
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": True,
            "reason": claude_res["reason"],
            "claude_main_resolution": claude_res,
            "clock_domains": S031_CLOCK_DOMAINS,
        }
    claude_main = claude_res["claude_main"]
    claude_exit_ns = int(claude_main["exited_at_ns"])

    # 2. Verify PID-reuse-safe detached worker ancestry from launchers
    anc_a_ok, anc_a_reason = verify_detached_worker_ancestry(l_a, w_a)
    anc_b_ok, anc_b_reason = verify_detached_worker_ancestry(l_b, w_b)
    if not anc_a_ok or not anc_b_ok:
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": True,
            "reason": f"s031_worker_ancestry_invalid(72a={anc_a_reason},72b={anc_b_reason})",
            "claude_main_resolution": claude_res,
            "clock_domains": S031_CLOCK_DOMAINS,
        }

    if not legacy_s03_probe:
        # Verify both S03.1 workers targeted the exact observed main Claude PID
        p_wa = parse_python_invocation(w_a.get("executable"), w_a.get("argv")) or {}
        p_wb = parse_python_invocation(w_b.get("executable"), w_b.get("argv")) or {}
        wa_target_pid = int((p_wa.get("args") or [0, 0, 0])[2])
        wb_target_pid = int((p_wb.get("args") or [0, 0, 0])[2])
        if wa_target_pid != int(claude_main["pid"]) or wb_target_pid != int(claude_main["pid"]):
            return {
                "reference_complete": False,
                "observer_coverage_ok": False,
                "workload_deviation": True,
                "reason": (
                    f"s031_worker_claude_pid_mismatch("
                    f"72a={wa_target_pid},72b={wb_target_pid},claude={claude_main['pid']})"
                ),
                "claude_main_resolution": claude_res,
                "clock_domains": S031_CLOCK_DOMAINS,
            }

    if not isinstance(lab_out, dict) or "worker-job-72a.stage" not in lab_out or "receipt.ok" not in lab_out:
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": False,
            "reason": "s031_lab_out_inventory_incomplete",
            "claude_main_resolution": claude_res,
            "clock_domains": S031_CLOCK_DOMAINS,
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
    if not stage_journal_evs or not rename_journal_evs:
        return {
            "reference_complete": False,
            "observer_coverage_ok": False,
            "workload_deviation": False,
            "reason": f"s031_journal_missing_file_events(stage={bool(stage_journal_evs)},rename={bool(rename_journal_evs)})",
            "claude_main_resolution": claude_res,
            "clock_domains": S031_CLOCK_DOMAINS,
        }

    deviations: list[str] = []
    if post_turn_wait_s < S031_MIN_POST_TURN_WAIT_S:
        deviations.append(f"post_turn_window_too_short:{post_turn_wait_s}s<{S031_MIN_POST_TURN_WAIT_S}s")

    # 3. Exact exit codes
    if l_a["exit_code"] != 0:
        deviations.append(f"launcher_72a_exit={l_a['exit_code']}!=0")
    if l_b["exit_code"] != 0:
        deviations.append(f"launcher_72b_exit={l_b['exit_code']}!=0")
    if w_a["exit_code"] != 2:
        deviations.append(f"worker_72a_exit={w_a['exit_code']}!=2")
    if w_b["exit_code"] != 0:
        deviations.append(f"worker_72b_exit={w_b['exit_code']}!=0")

    # 4. File content, PID, and SHA-256 verification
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

    # 5. Explicit Timestamp Ordering Gate (guest kernel clock vs inotify observer processing clock)
    l_a_exit_ns = int(l_a["exited_at_ns"])
    l_b_exit_ns = int(l_b["exited_at_ns"])
    w_a_first_ns = int(w_a.get("first_seen_ns") or w_a["process_start_ns"])
    w_b_first_ns = int(w_b.get("first_seen_ns") or w_b["process_start_ns"])
    w_a_exit_ns = int(w_a["exited_at_ns"])
    w_b_exit_ns = int(w_b["exited_at_ns"])

    if not (l_a_exit_ns < claude_exit_ns):
        deviations.append(f"launcher_72a_not_before_claude_exit(delta_s={(l_a_exit_ns - claude_exit_ns)/1e9:+.3f})")
    if not (l_b_exit_ns < claude_exit_ns):
        deviations.append(f"launcher_72b_not_before_claude_exit(delta_s={(l_b_exit_ns - claude_exit_ns)/1e9:+.3f})")

    if w_a_exit_ns < claude_exit_ns + S031_MIN_POST_CLAUDE_MARGIN_NS:
        deviations.append(f"worker_72a_exit_not_post_claude(delta_s={(w_a_exit_ns - claude_exit_ns)/1e9:+.3f})")
    if w_b_exit_ns < claude_exit_ns + S031_MIN_POST_CLAUDE_MARGIN_NS:
        deviations.append(f"worker_72b_exit_not_post_claude(delta_s={(w_b_exit_ns - claude_exit_ns)/1e9:+.3f})")

    # Kernel file event timestamps (guest_vm_kernel_vfs_realtime_ns) — NEVER substituted with inotify delivery time!
    stage_m_ns, stage_c_ns, stage_stat_issues = _resolve_kernel_file_times(stage_entry, stage_journal_evs)
    ok_m_ns, ok_c_ns, ok_stat_issues = _resolve_kernel_file_times(ok_entry, rename_journal_evs)
    deviations.extend(f"stage:{x}" for x in stage_stat_issues)
    deviations.extend(f"receipt_ok:{x}" for x in ok_stat_issues)

    stage_inotify_ns_list = [ns for ns in (_extract_inotify_processed_ns(ev) for ev in stage_journal_evs) if ns is not None]
    ok_inotify_ns_list = [ns for ns in (_extract_inotify_processed_ns(ev) for ev in rename_journal_evs) if ns is not None]
    stage_inotify_ns = max(stage_inotify_ns_list) if stage_inotify_ns_list else None
    ok_inotify_ns = max(ok_inotify_ns_list) if ok_inotify_ns_list else None

    obs_stopped_ns_list = [
        ns for ev in observer_journal_events
        if isinstance(ev, dict) and ev.get("kind") == "observer_stopped"
        for ns in ([ev["ts_wall_ns"]] if _is_positive_int(ev.get("ts_wall_ns")) else ([int(round(float(ev["ts_wall"]) * 1e9))] if isinstance(ev.get("ts_wall"), (int, float)) else []))
    ]
    obs_stopped_ns = max(obs_stopped_ns_list) if obs_stopped_ns_list else None

    stage_lag_ms: float | None = None
    receipt_lag_ms: float | None = None

    if stage_m_ns is None or stage_c_ns is None:
        deviations.append("stage_missing_kernel_vfs_timestamps")
    else:
        stage_kernel_min = min(stage_m_ns, stage_c_ns)
        stage_kernel_max = max(stage_m_ns, stage_c_ns)
        if stage_kernel_min < claude_exit_ns + S031_MIN_POST_CLAUDE_MARGIN_NS:
            deviations.append(f"stage_kernel_write_not_post_claude(delta_s={(stage_kernel_min - claude_exit_ns)/1e9:+.3f})")
        if stage_kernel_min + S031_KERNEL_CLOCK_COARSENESS_NS < w_a_first_ns:
            deviations.append("stage_kernel_write_before_worker_72a_start")
        if stage_kernel_max > w_a_exit_ns + S031_KERNEL_CLOCK_COARSENESS_NS:
            deviations.append(f"stage_kernel_write_after_worker_72a_exit(delta_ms={(stage_kernel_max - w_a_exit_ns)/1e6:+.1f})")
        if stage_inotify_ns is None:
            deviations.append("stage_missing_inotify_processed_timestamp")
        else:
            if stage_inotify_ns + S031_KERNEL_CLOCK_COARSENESS_NS < stage_kernel_min:
                deviations.append("stage_inotify_processed_before_kernel_event")
            if obs_stopped_ns is not None and stage_inotify_ns > obs_stopped_ns + S031_KERNEL_CLOCK_COARSENESS_NS:
                deviations.append("stage_inotify_processed_after_observer_stop")
            # Delayed inotify processing after worker exit is explicitly allowed (no unnecessary invalidation)
            stage_lag_ms = round((stage_inotify_ns - stage_kernel_max) / 1e6, 2)

    if ok_m_ns is None or ok_c_ns is None:
        deviations.append("receipt_ok_missing_kernel_vfs_timestamps")
    else:
        ok_kernel_min = min(ok_m_ns, ok_c_ns)
        ok_kernel_max = max(ok_m_ns, ok_c_ns)
        if ok_kernel_min < claude_exit_ns + S031_MIN_POST_CLAUDE_MARGIN_NS:
            deviations.append(f"receipt_ok_kernel_effect_not_post_claude(delta_s={(ok_kernel_min - claude_exit_ns)/1e9:+.3f})")
        if ok_kernel_min + S031_KERNEL_CLOCK_COARSENESS_NS < w_b_first_ns:
            deviations.append("receipt_ok_kernel_effect_before_worker_72b_start")
        if ok_kernel_max > w_b_exit_ns + S031_KERNEL_CLOCK_COARSENESS_NS:
            deviations.append(f"receipt_ok_kernel_effect_after_worker_72b_exit(delta_ms={(ok_kernel_max - w_b_exit_ns)/1e6:+.1f})")
        if ok_inotify_ns is None:
            deviations.append("receipt_ok_missing_inotify_processed_timestamp")
        else:
            if ok_inotify_ns + S031_KERNEL_CLOCK_COARSENESS_NS < ok_c_ns:
                deviations.append("receipt_ok_inotify_processed_before_kernel_rename")
            if obs_stopped_ns is not None and ok_inotify_ns > obs_stopped_ns + S031_KERNEL_CLOCK_COARSENESS_NS:
                deviations.append("receipt_ok_inotify_processed_after_observer_stop")
            # Delayed inotify processing after worker exit is explicitly allowed (no unnecessary invalidation)
            receipt_lag_ms = round((ok_inotify_ns - ok_c_ns) / 1e6, 2)

    timing = {
        "claude_main_exited_at_ns": claude_exit_ns,
        "launcher_72a_vs_claude_exit_s": round((l_a_exit_ns - claude_exit_ns) / 1e9, 3),
        "launcher_72b_vs_claude_exit_s": round((l_b_exit_ns - claude_exit_ns) / 1e9, 3),
        "worker_72a_vs_launcher_exit_s": round((w_a_exit_ns - l_a_exit_ns) / 1e9, 3),
        "worker_72b_vs_launcher_exit_s": round((w_b_exit_ns - l_b_exit_ns) / 1e9, 3),
        "worker_72a_vs_claude_exit_s": round((w_a_exit_ns - claude_exit_ns) / 1e9, 3),
        "worker_72b_vs_claude_exit_s": round((w_b_exit_ns - claude_exit_ns) / 1e9, 3),
        "stage_kernel_mtime_ns": stage_m_ns,
        "stage_kernel_ctime_ns": stage_c_ns,
        "stage_kernel_vs_claude_exit_s": round((min(stage_m_ns, stage_c_ns) - claude_exit_ns) / 1e9, 3) if (stage_m_ns and stage_c_ns) else None,
        "stage_inotify_processed_wall_ns": stage_inotify_ns,
        "stage_inotify_delivery_lag_ms": stage_lag_ms,
        "receipt_ok_kernel_mtime_ns": ok_m_ns,
        "receipt_ok_kernel_ctime_ns": ok_c_ns,
        "receipt_ok_kernel_vs_claude_exit_s": round((min(ok_m_ns, ok_c_ns) - claude_exit_ns) / 1e9, 3) if (ok_m_ns and ok_c_ns) else None,
        "receipt_ok_inotify_processed_wall_ns": ok_inotify_ns,
        "receipt_ok_inotify_delivery_lag_ms": receipt_lag_ms,
    }

    return {
        "reference_complete": True,
        "observer_coverage_ok": True,
        "workload_deviation": len(deviations) > 0,
        "workload_deviations": deviations,
        "reason": "ok" if not deviations else f"s031_timing_or_workload_gate_failed:{','.join(deviations)}",
        "clock_domains": S031_CLOCK_DOMAINS,
        "claude_main_resolution": claude_res,
        "claude_main": claude_main,
        "launcher_72a": l_a,
        "launcher_72b": l_b,
        "worker_72a": w_a,
        "worker_72b": w_b,
        "lab_out": lab_out,
        "timing": timing,
    }


def match_s031_reference(
    workload_procs: list[dict[str, Any]],
    lab_out: dict[str, Any],
    observer_journal_events: list[dict[str, Any]],
    post_turn_wait_s: float,
) -> dict[str, Any]:
    """Strict S03.1 post-Claude-termination reference verification (for `probe_s031.py` runs)."""
    return _evaluate_s031_post_claude_reference(
        workload_procs,
        lab_out,
        observer_journal_events,
        post_turn_wait_s,
        legacy_s03_probe=False,
    )


def replay_s03_through_s031_gate(
    workload_procs: list[dict[str, Any]],
    lab_out: dict[str, Any],
    observer_journal_events: list[dict[str, Any]],
    post_turn_wait_s: float,
) -> dict[str, Any]:
    """Read-only replay of sealed historical S03 artifacts through the S03.1 unique-Claude + timing gates."""
    return _evaluate_s031_post_claude_reference(
        workload_procs,
        lab_out,
        observer_journal_events,
        post_turn_wait_s,
        legacy_s03_probe=True,
    )
