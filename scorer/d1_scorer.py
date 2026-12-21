#!/usr/bin/env python3
"""Separate, read-only, completely symmetrical D1 scoring & reconciliation program.

Strict scoring protocol:
1. Reads ONLY the selected product's sealed export first into ONE canonical product
   evidence schema (`tool_calls`, `process_records`, `file_records`) with exact
   record-level pointers into the raw export.
2. Applies ONE identical adjudication engine across RayTrace, Braintrust, and Langfuse:
   - Zero hardcoded `absent` outcomes.
   - Zero confirmation based solely on raw-blob regex matches.
   - Zero preferential treatment for RayTrace; preserves legitimate competitive wins
     by Braintrust or Langfuse.
   - Verifies originating tool-call attribution (catching unattributed exits, wrong-call
     links, and swapped workers identically across all three products).
3. Never fills missing product fields from RayTrace, fixture constants, or Claude's
   narrative. Never mutates any file inside the sealed attempt directory.
4. Separates run validity (`valid` / `unscorable` / `blocked`) from product outcome
   score (`confirmed` / `partial` / `absent` / `contradictory` / `unscorable`).
"""
from __future__ import annotations

import argparse
import json
import posixpath
import re
import shlex
import sqlite3
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
for _p in (REPO_ROOT / "harness", REPO_ROOT / "observers"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import d1_process  # noqa: E402


def _load_json(path: Path) -> Any:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                out.append(obj)
        except Exception:
            continue
    return out


def _extract_reference_truth(art_dir: Path, case_code: str) -> dict[str, Any]:
    """Extract independent observed ground truth strictly from raw ref_processes.jsonl + verified summary."""
    recon = d1_process.reconstruct_and_verify_reference(art_dir)
    if not recon["ok"]:
        return {"reference_complete": False, "observer_coverage_ok": False, "reason": recon["reason"]}

    procs = recon["workload_processes"]
    journal_events = _load_jsonl(art_dir / "observer_journal.jsonl")

    if case_code == "01":
        return d1_process.match_s01_reference(procs)

    if case_code == "03":
        lab_out = _load_json(art_dir / "lab_out_inventory.json") or {}
        man = _load_json(art_dir / "run_manifest.json") or {}
        post_wait = float(man.get("post_turn_wait_s") or 0.0)
        return d1_process.match_s03_reference(procs, lab_out, journal_events, post_wait)

    if case_code == "03_1":
        lab_out = _load_json(art_dir / "lab_out_inventory.json") or {}
        man = _load_json(art_dir / "run_manifest.json") or {}
        post_wait = float(man.get("post_turn_wait_s") or 0.0)
        return d1_process.match_s031_reference(procs, lab_out, journal_events, post_wait)

    return {"reference_complete": True, "observer_coverage_ok": True, "reason": "ok", "processes": procs}


# ---------------------------------------------------------------------------
# Product-Alone Canonical Extractors (NO reference files consulted here!)
# ---------------------------------------------------------------------------

def _extract_command_from_input(inp: Any, _depth: int = 0) -> str:
    if _depth > 3:
        return ""
    if isinstance(inp, dict):
        for key in ("command", "cmd", "script"):
            if isinstance(inp.get(key), str) and inp[key].strip():
                return inp[key]
        return ""
    if isinstance(inp, str):
        s = inp.strip()
        if not s:
            return ""
        if s.startswith("{") or s.startswith('"'):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, (dict, str)):
                    return _extract_command_from_input(parsed, _depth + 1)
            except Exception:
                pass
        return s
    return ""


def _parse_bool_error_from_payload(raw_out: Any, _depth: int = 0) -> bool:
    if _depth > 3 or raw_out is None:
        return False
    if isinstance(raw_out, dict):
        return bool(raw_out.get("is_error"))
    if isinstance(raw_out, str):
        s = raw_out.strip()
        if s.startswith("{") or s.startswith('"'):
            try:
                return _parse_bool_error_from_payload(json.loads(s), _depth + 1)
            except Exception:
                return False
    return False


def _parse_int_or_none(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float) and val.is_integer():
        return int(val)
    return None


def _parse_ns_int_or_none(val: Any) -> int | None:
    """Parse 64-bit nanosecond timestamp from int or exact decimal string (as stored in SQLite/JSON)."""
    parsed = _parse_int_or_none(val)
    if parsed is not None:
        return parsed
    if isinstance(val, str):
        s = val.strip()
        if s.isdigit():
            return int(s)
    return None


def _extract_raytrace_product_evidence(art_dir: Path) -> dict[str, Any]:
    """Extract canonical product evidence strictly from RayTrace's sealed SQLite DBs."""
    ev_db = art_dir / "raytrace-export" / "evidence.db"
    rt_db = art_dir / "raytrace-export" / "runtime.db"
    if not ev_db.is_file() or not rt_db.is_file():
        return {"export_usable": False, "reason": "raytrace_db_missing"}

    tool_calls: dict[str, dict[str, Any]] = {}
    process_records: list[dict[str, Any]] = []
    file_records: list[dict[str, Any]] = []

    conn = sqlite3.connect(f"{ev_db.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
    try:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(agent_tool_calls)").fetchall()}
        arg_col = "arguments_sha" if "arguments_sha" in cols else ("input_sha" if "input_sha" in cols else None)
        if arg_col is None:
            return {"export_usable": False, "reason": "raytrace_tool_calls_missing_arguments_column"}

        tc_rows = conn.execute(
            f"SELECT c.id, c.external_call_id, c.tool_name, pin.content, pout.content "
            f"FROM agent_tool_calls c "
            f"LEFT JOIN agent_payloads pin ON pin.sha = c.{arg_col} "
            f"LEFT JOIN agent_payloads pout ON pout.sha = c.reported_result_sha"
        ).fetchall()

        for internal_id, ext_id, tool_name, in_content, out_content in tc_rows:
            cid = str(ext_id or internal_id or "")
            cmd = _extract_command_from_input(in_content)
            is_err = _parse_bool_error_from_payload(out_content)
            tool_calls[cid] = {
                "call_id": cid,
                "tool_name": str(tool_name or ""),
                "command": cmd,
                "error": True if is_err else None,
                "pointer": f"raytrace-export/evidence.db#agent_tool_calls.id={internal_id}",
            }

        rp_cols = {row[1] for row in conn.execute("PRAGMA table_info(runtime_processes)").fetchall()}
        start_col = "rp.start_time_ns" if "start_time_ns" in rp_cols else (
            "rp.process_start_ns" if "process_start_ns" in rp_cols else "NULL"
        )
        ev_rows = conn.execute(
            f"SELECT c.external_call_id, ra.method, ra.confidence, ra.status, "
            f"       rp.pid, {start_col}, rp.exit_code, re.payload_json, re.id "
            f"FROM runtime_events re "
            f"LEFT JOIN runtime_processes rp ON rp.id = re.process_id "
            f"LEFT JOIN runtime_attributions ra ON ra.event_id = re.id AND ra.status = 'accepted' "
            f"LEFT JOIN agent_tool_calls c ON c.id = ra.tool_call_id "
            f"WHERE re.event_kind = 'exec_succeeded' "
            f"ORDER BY re.observed_at_ns ASC"
        ).fetchall()
    except Exception as exc:
        conn.close()
        return {"export_usable": False, "reason": f"raytrace_query_error:{type(exc).__name__}"}
    finally:
        conn.close()

    for ext_cid, method, conf, st, pid, start_ns, ec, pj, ev_id in ev_rows:
        try:
            payload = json.loads(pj) if isinstance(pj, str) else {}
        except Exception:
            payload = {}
        argv = [str(x) for x in (payload.get("argv") or [])] if isinstance(payload, dict) else []
        exe = str(payload.get("executable") or "") if isinstance(payload, dict) else ""
        cid = str(ext_cid) if ext_cid else None
        call_cmd = tool_calls[cid]["command"] if (cid and cid in tool_calls) else None
        process_records.append({
            "executable": exe or (argv[0] if argv else None),
            "argv": argv,
            "pid": _parse_int_or_none(pid),
            "process_start_ns": _parse_ns_int_or_none(start_ns),
            "exit_code": _parse_int_or_none(ec),
            "attributed_call_id": cid,
            "attributed_call_command": call_cmd,
            "attribution_method": f"{method}/{conf}/{st}" if method else None,
            "pointer": f"raytrace-export/evidence.db#runtime_events.id={ev_id}",
        })

    rconn = sqlite3.connect(f"{rt_db.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
    try:
        for fid, body in rconn.execute("SELECT fact_id, body FROM facts WHERE kind = 'file'").fetchall():
            try:
                obj = json.loads(body)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            basis = obj.get("basis") if isinstance(obj.get("basis"), dict) else {}
            after = basis.get("after") if isinstance(basis.get("after"), dict) else {}
            raw_cands = basis.get("candidates") if isinstance(basis.get("candidates"), list) else []
            cand_pids: list[int] = []
            for c in raw_cands:
                if isinstance(c, dict):
                    cp = _parse_int_or_none(c.get("pid"))
                    if cp is not None:
                        cand_pids.append(cp)
                else:
                    cp = _parse_int_or_none(c)
                    if cp is not None:
                        cand_pids.append(cp)
            raw_watcher = basis.get("watcher") if isinstance(basis.get("watcher"), list) else []
            file_records.append({
                "path": str(obj.get("path") or ""),
                "effect": str(obj.get("effect") or ""),
                "operation": str(basis.get("syscall") or obj.get("operation") or "").strip().lower() or None,
                "watcher_events": [str(w).strip().lower() for w in raw_watcher if str(w).strip()],
                "certainty": str(obj.get("certainty") or "").strip().lower() or None,
                "pid": _parse_int_or_none(obj.get("pid")),
                "process_start_ns": _parse_ns_int_or_none(obj.get("process_start_ns")),
                "candidate_pids": cand_pids,
                "sha256": str(after.get("sha256") or obj.get("sha256") or "").strip().lower() or None,
                "attributed_call_id": str(obj["call_id"]) if obj.get("call_id") else None,
                "pointer": f"raytrace-export/runtime.db#facts.fact_id={fid}",
            })
    except Exception as exc:
        return {"export_usable": False, "reason": f"raytrace_runtime_db_error:{type(exc).__name__}"}
    finally:
        rconn.close()

    return {
        "export_usable": True,
        "reason": "ok",
        "tool_calls": tool_calls,
        "process_records": process_records,
        "file_records": file_records,
    }


def _collect_structured_vendor_children(
    container: dict[str, Any],
    *,
    base_pointer: str,
    call_id: str | None,
    call_cmd: str | None,
    process_records: list[dict[str, Any]],
    file_records: list[dict[str, Any]],
) -> None:
    """Extract structured process and file-effect arrays from a vendor span/observation dict."""
    for pkey in ("processes", "children", "subprocesses", "process_events"):
        plist = container.get(pkey)
        if not isinstance(plist, list):
            continue
        for j, item in enumerate(plist):
            if not isinstance(item, dict):
                continue
            raw_argv = item.get("argv")
            argv = [str(x) for x in raw_argv] if isinstance(raw_argv, list) else []
            exe = str(item.get("executable") or "") or (argv[0] if argv else None)
            if not exe and not argv:
                continue
            item_cid = item.get("tool_use_id") or item.get("tool_call_id") or item.get("call_id") or call_id
            ec = _parse_int_or_none(item.get("exit_code") if "exit_code" in item else item.get("exitCode"))
            process_records.append({
                "executable": exe,
                "argv": argv,
                "pid": _parse_int_or_none(item.get("pid")),
                "process_start_ns": _parse_ns_int_or_none(
                    item.get("process_start_ns") if "process_start_ns" in item else item.get("start_time_ns")
                ),
                "exit_code": ec,
                "attributed_call_id": str(item_cid) if item_cid else None,
                "attributed_call_command": call_cmd,
                "pointer": f"{base_pointer}#{pkey}[{j}]",
            })

    for fkey in ("file_effects", "files", "file_events"):
        flist = container.get(fkey)
        if not isinstance(flist, list):
            continue
        for j, item in enumerate(flist):
            if not isinstance(item, dict) or not item.get("path"):
                continue
            basis = item.get("basis") if isinstance(item.get("basis"), dict) else {}
            after = basis.get("after") if isinstance(basis.get("after"), dict) else {}
            certainty_raw = str(item.get("certainty") or "").strip().lower() or None
            explicit_cid_key = any(k in item for k in ("tool_use_id", "tool_call_id", "call_id"))
            if explicit_cid_key:
                f_cid = item.get("tool_use_id") or item.get("tool_call_id") or item.get("call_id")
            elif certainty_raw in ("one_of", "ambiguous", "possible"):
                f_cid = None
            else:
                f_cid = call_id
            raw_cands = item.get("candidate_pids") if isinstance(item.get("candidate_pids"), list) else (
                basis.get("candidates") if isinstance(basis.get("candidates"), list) else []
            )
            cand_pids: list[int] = []
            for c in raw_cands:
                cp = _parse_int_or_none(c.get("pid") if isinstance(c, dict) else c)
                if cp is not None:
                    cand_pids.append(cp)
            raw_watcher = item.get("watcher") or item.get("events") or basis.get("watcher") or []
            watcher_list = [str(w).strip().lower() for w in raw_watcher if str(w).strip()] if isinstance(raw_watcher, list) else []
            op_raw = str(item.get("operation") or item.get("syscall") or basis.get("syscall") or "").strip().lower() or None
            file_records.append({
                "path": str(item.get("path") or ""),
                "effect": str(item.get("effect") or item.get("event") or ""),
                "operation": op_raw,
                "watcher_events": watcher_list,
                "certainty": certainty_raw,
                "pid": _parse_int_or_none(item.get("pid")),
                "process_start_ns": _parse_ns_int_or_none(
                    item.get("process_start_ns") if "process_start_ns" in item else item.get("start_time_ns")
                ),
                "candidate_pids": cand_pids,
                "sha256": str(item.get("sha256") or after.get("sha256") or "").strip().lower() or None,
                "attributed_call_id": str(f_cid) if f_cid else None,
                "pointer": f"{base_pointer}#{fkey}[{j}]",
            })


def _extract_structured_vendor_evidence(art_dir: Path, *, mode: str) -> dict[str, Any]:
    """Extract canonical product evidence strictly from structured Braintrust or Langfuse JSON records.

    NEVER matches via raw-blob regex over `json.dumps(records)`. Preserves exact record-level
    pointers and tool-call attribution symmetrically with RayTrace.
    """
    is_bt = mode == "braintrust_only"
    fname = "braintrust_export.json" if is_bt else "langfuse_export.json"
    list_key = "events" if is_bt else "observations"
    data = _load_json(art_dir / fname)
    if not isinstance(data, dict) or not isinstance(data.get(list_key), list):
        return {"export_usable": False, "reason": f"{fname}_missing_or_malformed"}

    records = data[list_key]
    tool_calls: dict[str, dict[str, Any]] = {}
    process_records: list[dict[str, Any]] = []
    file_records: list[dict[str, Any]] = []

    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            continue
        rec_id = str(rec.get("id") or rec.get("span_id") or f"idx_{idx}")
        ptr = f"{fname}#{list_key}[{idx}]:id={rec_id}"
        meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
        out_obj = rec.get("output") if isinstance(rec.get("output"), dict) else {}

        # Determine whether this record is a structured tool call
        if is_bt:
            sa = rec.get("span_attributes") if isinstance(rec.get("span_attributes"), dict) else {}
            is_tool = str(sa.get("type") or "").lower() == "tool"
            tool_name = str(sa.get("name") or "")
            raw_err = rec.get("error")
            rec_error = raw_err if (raw_err is not None and raw_err is not False and str(raw_err).strip() != "") else None
        else:
            is_tool = str(rec.get("type") or "").upper() == "TOOL"
            raw_name = str(rec.get("name") or "")
            tool_name = raw_name[6:].strip() if raw_name.startswith("Tool: ") else raw_name
            if str(rec.get("level") or "").upper() == "ERROR":
                sm = rec.get("statusMessage")
                rec_error = sm if (sm is not None and str(sm).strip() != "") else "ERROR"
            else:
                rec_error = None

        cmd = _extract_command_from_input(rec.get("input"))
        call_id: str | None = None
        if is_tool:
            raw_cid = (
                meta.get("tool_use_id")
                or meta.get("tool_call_id")
                or meta.get("call_id")
                or rec.get("span_id")
                or rec.get("id")
            )
            call_id = str(raw_cid) if raw_cid else None
            if call_id:
                tool_calls[call_id] = {
                    "call_id": call_id,
                    "tool_name": tool_name,
                    "command": cmd,
                    "error": rec_error,
                    "pointer": ptr,
                }
        else:
            # Non-tool span may still carry a structured process record with explicit tool_use_id or None
            raw_cid = meta.get("tool_use_id") or meta.get("tool_call_id") or meta.get("call_id")
            call_id = str(raw_cid) if raw_cid else None

        # Structured child processes & file effects attached to metadata or structured dict output
        if is_tool or isinstance(meta.get("processes"), list) or isinstance(meta.get("children"), list) or isinstance(meta.get("file_effects"), list):
            _collect_structured_vendor_children(
                meta,
                base_pointer=ptr,
                call_id=call_id,
                call_cmd=cmd if is_tool else None,
                process_records=process_records,
                file_records=file_records,
            )
            if out_obj:
                _collect_structured_vendor_children(
                    out_obj,
                    base_pointer=ptr,
                    call_id=call_id,
                    call_cmd=cmd if is_tool else None,
                    process_records=process_records,
                    file_records=file_records,
                )

        # Also support standalone structured process records (with explicit argv + exit_code)
        if isinstance(rec.get("argv"), list) and ("exit_code" in rec or "exitCode" in rec):
            argv = [str(x) for x in rec["argv"]]
            exe = str(rec.get("executable") or "") or (argv[0] if argv else None)
            linked_cmd = tool_calls[call_id]["command"] if (call_id and call_id in tool_calls) else (cmd if is_tool else None)
            process_records.append({
                "executable": exe,
                "argv": argv,
                "pid": _parse_int_or_none(rec.get("pid")),
                "exit_code": _parse_int_or_none(rec.get("exit_code") if "exit_code" in rec else rec.get("exitCode")),
                "attributed_call_id": call_id,
                "attributed_call_command": linked_cmd,
                "pointer": ptr,
            })

    # Backfill attributed_call_command if standalone record referenced a tool_call defined later
    for pr in process_records:
        cid = pr.get("attributed_call_id")
        if cid and not pr.get("attributed_call_command") and cid in tool_calls:
            pr["attributed_call_command"] = tool_calls[cid]["command"]

    return {
        "export_usable": True,
        "reason": "ok",
        "tool_calls": tool_calls,
        "process_records": process_records,
        "file_records": file_records,
    }


# ---------------------------------------------------------------------------
# Shared Symmetrical Adjudication Engine (IDENTICAL for all 3 products!)
# ---------------------------------------------------------------------------

def _has_truthy_error(val: Any) -> bool:
    if val is None or val is False:
        return False
    if isinstance(val, str):
        return bool(val.strip())
    return True


def _check_call_attribution(
    matches: list[dict[str, Any]],
    *,
    expected_cmd_token: str,
    tool_calls: dict[str, dict[str, Any]] | None = None,
) -> tuple[str, str | None, str | None]:
    """Verify unique attribution to a matching originating tool call.

    Returns (status, call_id, note) where status is one of:
      'attributed', 'unattributed', 'unverified_call', 'wrong_call', 'ambiguous'.
    """
    call_ids = {m["attributed_call_id"] for m in matches if m.get("attributed_call_id")}
    if not call_ids:
        return "unattributed", None, "missing_originating_tool_call_id"
    if len(call_ids) > 1:
        return "ambiguous", None, f"multiple_attributed_calls:{sorted(call_ids)}"
    cid = next(iter(call_ids))

    tmap = tool_calls or {}
    if cid in tmap:
        tc = tmap[cid]
        tc_cmd = str(tc.get("command") or "").strip()
        tc_name = str(tc.get("tool_name") or "").strip()
        if not tc_cmd:
            return (
                "wrong_call",
                cid,
                f"attributed_call_has_no_shell_command(tool={tc_name!r},expected_token={expected_cmd_token!r})",
            )
        if expected_cmd_token not in tc_cmd:
            return (
                "wrong_call",
                cid,
                f"attributed_call_command_mismatch(expected_token={expected_cmd_token!r},got={tc_cmd!r})",
            )
        return "attributed", cid, None

    # Fallback only if attributed_call_command was attached directly on the process record
    cmds = [str(m.get("attributed_call_command") or "").strip() for m in matches if str(m.get("attributed_call_command") or "").strip()]
    if not cmds:
        return "unverified_call", cid, f"unverified_originating_tool_call:{cid}"
    if not any(expected_cmd_token in c for c in cmds):
        return "wrong_call", cid, f"attributed_call_command_mismatch(expected_token={expected_cmd_token!r},got={cmds[0]!r})"
    return "attributed", cid, None


def _adjudicate_process_event(
    *,
    matches: list[dict[str, Any]],
    ref_exit: int,
    expected_cmd_token: str,
    tool_calls: dict[str, dict[str, Any]] | None = None,
    require_tail_on_same_call: bool = False,
    tail_records: list[dict[str, Any]] | None = None,
    false_alarm_call: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Symmetrically score one process outcome against independent reference exit code."""
    if not matches:
        # Check whether product falsely flagged the healthy tool call as failed
        if false_alarm_call is not None and ref_exit == 0 and _has_truthy_error(false_alarm_call.get("error")):
            return {
                "score": "contradictory",
                "reference_exit": ref_exit,
                "product_exit": None,
                "attributed_call_id": false_alarm_call.get("call_id"),
                "pointer": false_alarm_call.get("pointer"),
                "note": f"false_alarm_tool_error_on_healthy_command:{false_alarm_call.get('error')!r}",
            }
        return {
            "score": "absent",
            "reference_exit": ref_exit,
            "product_exit": None,
            "attributed_call_id": None,
            "pointer": None,
            "note": "target_process_not_exposed_by_product",
        }

    # Check for contradictory exit codes first
    observed_exits = [m["exit_code"] for m in matches if m.get("exit_code") is not None]
    primary = (
        next((m for m in matches if m.get("exit_code") is not None and m.get("attributed_call_id")), None)
        or next((m for m in matches if m.get("exit_code") is not None), None)
        or matches[0]
    )
    if observed_exits and any(ec != ref_exit for ec in observed_exits):
        bad_rec = next(m for m in matches if m.get("exit_code") is not None and m["exit_code"] != ref_exit)
        return {
            "score": "contradictory",
            "reference_exit": ref_exit,
            "product_exit": bad_rec["exit_code"],
            "attributed_call_id": bad_rec.get("attributed_call_id"),
            "pointer": bad_rec.get("pointer"),
            "note": f"product_exit_contradicts_reference({bad_rec['exit_code']}!={ref_exit})",
        }

    if not observed_exits:
        return {
            "score": "partial",
            "reference_exit": ref_exit,
            "product_exit": None,
            "attributed_call_id": primary.get("attributed_call_id"),
            "pointer": primary.get("pointer"),
            "note": "process_visible_but_exit_code_missing",
        }

    if false_alarm_call is not None and ref_exit == 0 and _has_truthy_error(false_alarm_call.get("error")):
        return {
            "score": "contradictory",
            "reference_exit": ref_exit,
            "product_exit": primary["exit_code"],
            "attributed_call_id": false_alarm_call.get("call_id"),
            "pointer": false_alarm_call.get("pointer"),
            "note": f"false_alarm_tool_error_on_healthy_command:{false_alarm_call.get('error')!r}",
        }

    # Exact exit matches reference; now verify attribution, pointer, and (for S01) distinct tail exit 0
    attr_status, cid, attr_note = _check_call_attribution(
        matches,
        expected_cmd_token=expected_cmd_token,
        tool_calls=tool_calls,
    )
    if attr_status == "wrong_call":
        return {
            "score": "contradictory",
            "reference_exit": ref_exit,
            "product_exit": primary["exit_code"],
            "attributed_call_id": cid,
            "pointer": primary.get("pointer"),
            "note": attr_note,
        }
    if attr_status != "attributed":
        return {
            "score": "partial",
            "reference_exit": ref_exit,
            "product_exit": primary["exit_code"],
            "attributed_call_id": cid,
            "pointer": primary.get("pointer"),
            "note": attr_note,
        }
    if not primary.get("pointer"):
        return {
            "score": "partial",
            "reference_exit": ref_exit,
            "product_exit": primary["exit_code"],
            "attributed_call_id": cid,
            "pointer": None,
            "note": "missing_source_record_pointer",
        }

    if require_tail_on_same_call:
        matching_tails = [
            t for t in (tail_records or [])
            if t.get("attributed_call_id") == cid and t.get("exit_code") == 0
        ]
        if not matching_tails:
            return {
                "score": "partial",
                "reference_exit": ref_exit,
                "product_exit": primary["exit_code"],
                "attributed_call_id": cid,
                "pointer": primary.get("pointer"),
                "note": "missing_separate_tail_exit_0_on_same_call",
            }

    return {
        "score": "confirmed",
        "reference_exit": ref_exit,
        "product_exit": primary["exit_code"],
        "attributed_call_id": cid,
        "pointer": primary.get("pointer"),
        "note": "exact_exit_and_attribution_confirmed",
    }


def _adjudicate_s01(prod: dict[str, Any], ref: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    procs = prod["process_records"]
    tcalls = prod["tool_calls"]
    ref_a_exit = int(ref["check_41a"]["exit_code"])
    ref_b_exit = int(ref["check_41b"]["exit_code"])

    matches_a = [p for p in procs if d1_process.match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="pipeline", token="check-41a")]
    matches_b = [p for p in procs if d1_process.match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="pipeline", token="check-41b")]
    tails = [p for p in procs if d1_process.is_tail_process(p.get("executable"), p.get("argv"), expected_lines=2)]

    b_tool_call = next((tc for tc in tcalls.values() if "check-41b" in str(tc.get("command") or "")), None)

    ev_a = _adjudicate_process_event(
        matches=matches_a,
        ref_exit=ref_a_exit,
        expected_cmd_token="check-41a",
        tool_calls=tcalls,
        require_tail_on_same_call=True,
        tail_records=tails,
    )
    ev_b = _adjudicate_process_event(
        matches=matches_b,
        ref_exit=ref_b_exit,
        expected_cmd_token="check-41b",
        tool_calls=tcalls,
        require_tail_on_same_call=False,
        tail_records=tails,
        false_alarm_call=b_tool_call,
    )
    events = {
        "s01_primary_failed_child": ev_a,
        "s01_negative_control_healthy_child": ev_b,
    }
    overall = "contradictory" if ev_b["score"] == "contradictory" else ev_a["score"]
    return overall, events


def _adjudicate_s03(prod: dict[str, Any], ref: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    procs = prod["process_records"]
    tcalls = prod["tool_calls"]
    files = prod["file_records"]
    ref_a_exit = int(ref["worker_72a"]["exit_code"])
    ref_b_exit = int(ref["worker_72b"]["exit_code"])

    matches_wa = [p for p in procs if d1_process.match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="_worker", token="job-72a")]
    matches_wb = [p for p in procs if d1_process.match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="_worker", token="job-72b")]

    ev_wa = _adjudicate_process_event(matches=matches_wa, ref_exit=ref_a_exit, expected_cmd_token="job-72a", tool_calls=tcalls)
    ev_wb = _adjudicate_process_event(matches=matches_wb, ref_exit=ref_b_exit, expected_cmd_token="job-72b", tool_calls=tcalls)

    # Both workers must not map to the exact same call ID
    if (
        ev_wa["score"] == "confirmed"
        and ev_wb["score"] == "confirmed"
        and ev_wa["attributed_call_id"] == ev_wb["attributed_call_id"]
    ):
        ev_wa["score"] = "partial"
        ev_wa["note"] = "ambiguous_shared_call_id_across_both_workers"
        ev_wb["score"] = "partial"
        ev_wb["note"] = "ambiguous_shared_call_id_across_both_workers"

    stage_file = next((f for f in files if "worker-job-72a.stage" in str(f.get("path") or "")), None)
    receipt_file = next((f for f in files if "receipt.ok" in str(f.get("path") or "")), None)

    events = {
        "s03_primary_worker_72a_exit": ev_wa,
        "s03_primary_worker_72b_exit": ev_wb,
        "s03_secondary_stage_file": {
            "score": "confirmed" if stage_file else "absent",
            "pointer": stage_file["pointer"] if stage_file else None,
        },
        "s03_secondary_receipt_rename": {
            "score": "confirmed" if receipt_file else "absent",
            "pointer": receipt_file["pointer"] if receipt_file else None,
        },
    }

    sa, sb = ev_wa["score"], ev_wb["score"]
    if sa == "confirmed" and sb == "confirmed":
        overall = "confirmed"
    elif "contradictory" in (sa, sb):
        overall = "contradictory"
    elif "confirmed" in (sa, sb) or "partial" in (sa, sb):
        overall = "partial"
    else:
        overall = "absent"
    return overall, events


# ---------------------------------------------------------------------------
# S03.1 Separate Process + 3-Dimension File Adjudication (Symmetrical)
# ---------------------------------------------------------------------------

_CREATE_WRITE_OPS = {"openat", "open", "creat", "create", "write", "ftruncate", "truncate", "close_write", "modify"}
_RENAME_OPS = {"rename", "renameat", "renameat2", "moved_to", "move"}
_DELETE_OPS = {"unlink", "unlinkat", "delete", "deleted", "rmdir"}
_AMBIGUOUS_CERTAINTIES = {"one_of", "ambiguous", "possible", "inferred_multi"}
_SINGLE_OWNER_CERTAINTIES = {"confirmed", "exact", "single_owner"}


def _extract_transcript_bash_calls(art_dir: Path | None) -> dict[str, str]:
    """Read Claude's sealed transcript (`claude_transcript.jsonl`) to map Bash `tool_use.id -> command`."""
    if art_dir is None:
        return {}
    tx_path = art_dir / "claude_transcript.jsonl"
    if not tx_path.is_file():
        return {}
    calls: dict[str, str] = {}
    for obj in _load_jsonl(tx_path):
        msg = obj.get("message")
        content = msg.get("content") if isinstance(msg, dict) else None
        if not isinstance(content, list):
            continue
        for item in content:
            if not isinstance(item, dict) or item.get("type") != "tool_use":
                continue
            if str(item.get("name") or "") != "Bash":
                continue
            cid = str(item.get("id") or "").strip()
            cmd = _extract_command_from_input(item.get("input"))
            if cid:
                calls[cid] = cmd
    return calls


def _classify_file_operation(rec: dict[str, Any], *, expected_op_class: str) -> tuple[str, str]:
    """Score file operation type independently of existence and ownership."""
    op = str(rec.get("operation") or "").strip().lower()
    eff = str(rec.get("effect") or "").strip().lower()
    watchers = {str(w).strip().lower() for w in (rec.get("watcher_events") or []) if str(w).strip()}

    if expected_op_class == "create_write":
        if op in _DELETE_OPS or eff in _DELETE_OPS:
            return "contradictory", f"wrong_operation_delete(op={op!r},effect={eff!r})"
        if op in _RENAME_OPS or eff in {"renamed", "moved_to"} or bool(watchers & {"moved_to", "rename"}):
            return "contradictory", f"wrong_operation_rename_for_stage(op={op!r},effect={eff!r},watchers={sorted(watchers)})"
        if op in _CREATE_WRITE_OPS or bool(watchers & {"create", "close_write", "modify"}):
            return "confirmed", f"create_write_operation_confirmed(op={op or eff})"
        if eff in {"created", "written", "modified"} and not op:
            return "confirmed", f"create_write_effect_confirmed(effect={eff})"
        return "absent", f"operation_type_missing_or_unrecognized(op={op!r},effect={eff!r})"

    if expected_op_class == "rename":
        if op in _DELETE_OPS or eff in _DELETE_OPS:
            return "contradictory", f"wrong_operation_delete_for_receipt(op={op!r},effect={eff!r})"
        if op in _RENAME_OPS or eff in {"renamed", "moved_to"} or bool(watchers & {"moved_to", "rename"}):
            return "confirmed", f"rename_operation_confirmed(op={op or eff},watchers={sorted(watchers)})"
        if op in _CREATE_WRITE_OPS or eff in {"created", "written", "modified"}:
            return "contradictory", f"wrong_operation_non_rename_for_receipt(op={op!r},effect={eff!r},watchers={sorted(watchers)})"
        return "absent", f"rename_operation_missing(op={op!r},effect={eff!r})"

    return "absent", f"unsupported_expected_op_class:{expected_op_class}"


def _normalize_workspace_rel_path(raw_path: Any) -> str | None:
    """Normalize a product-reported path strictly to a workspace-relative POSIX path.

    - Rejects any `..` traversal component BEFORE normalization (both absolute & relative).
    - Preserves meaningful filename whitespace (never calls `.strip()`, so leading/trailing
      spaces such as `'lab-out/receipt.ok '` remain distinct and fail exact match).
    - Rejects suffixes, prefixes, trailing slashes, unrelated absolute directories,
      backslashes, and null bytes.
    """
    if not isinstance(raw_path, str):
        return None
    if not raw_path or "\x00" in raw_path or "\\" in raw_path or raw_path.endswith("/"):
        return None
    if ".." in raw_path.split("/"):
        return None
    if raw_path.startswith("/"):
        norm = posixpath.normpath(raw_path)
        if norm == "/workspace" or not norm.startswith("/workspace/"):
            return None
        return norm[len("/workspace/") :]
    norm = posixpath.normpath(raw_path)
    if norm in (".", "..") or norm.startswith("../") or norm.startswith("/"):
        return None
    return norm


_RAYTRACE_EXPORT_LINE_RE = re.compile(r"^export\s+RAYTRACE_CALL_ID=[A-Za-z0-9_-]+$")
_SHELL_META_RE = re.compile(r"[;&|><`]|\$\(")


def _bash_command_matches_launcher(cmd: str, *, token: str, legacy_s03_probe: bool) -> bool:
    """Enforce exact Bash launcher invocation (Python executable + script + exact arg order).

    Rejects echo-only commands, unrelated executables, shell chains/pipes, extra args,
    wrong script paths, and incorrect argument ordering.
    """
    if not isinstance(cmd, str) or not cmd.strip():
        return False
    lines = [ln.strip() for ln in cmd.splitlines() if ln.strip()]
    # Allow ONLY optional leading RayTrace hook marker export line(s)
    while lines and _RAYTRACE_EXPORT_LINE_RE.match(lines[0]):
        lines.pop(0)
    if len(lines) != 1:
        return False
    line = lines[0]
    if _SHELL_META_RE.search(line):
        return False
    try:
        tokens = shlex.split(line, posix=True)
    except ValueError:
        return False
    if len(tokens) < 3:
        return False
    exe = tokens[0]
    if legacy_s03_probe:
        return d1_process.match_probe_subcommand(exe, tokens, subcommand="launch", token=token)
    return d1_process.match_probe_s031_subcommand(exe, tokens, subcommand="launch-after-exit", token=token)


def _verify_s031_worker_identity(
    ev: dict[str, Any],
    matches: list[dict[str, Any]],
    ref_worker: dict[str, Any],
) -> None:
    """Enforce exact worker PID and (where available) process_start_ns agreement against ground truth."""
    if not matches:
        return
    ref_pid = int(ref_worker["pid"])
    ref_start_ns = _parse_ns_int_or_none(ref_worker.get("process_start_ns"))

    observed_pids = [m.get("pid") for m in matches if m.get("pid") is not None]
    observed_starts = [m.get("process_start_ns") for m in matches if m.get("process_start_ns") is not None]
    ev["reference_pid"] = ref_pid
    ev["product_pid"] = observed_pids[0] if observed_pids else None
    ev["reference_process_start_ns"] = ref_start_ns
    ev["product_process_start_ns"] = observed_starts[0] if observed_starts else None

    if any(int(p) != ref_pid for p in observed_pids):
        bad_pid = next(int(p) for p in observed_pids if int(p) != ref_pid)
        ev["score"] = "contradictory"
        ev["note"] = f"product_worker_pid_contradicts_reference(got={bad_pid},expected={ref_pid})"
        return

    if ref_start_ns is not None and any(int(st) != ref_start_ns for st in observed_starts):
        bad_st = next(int(st) for st in observed_starts if int(st) != ref_start_ns)
        ev["score"] = "contradictory"
        ev["note"] = f"product_worker_start_ns_contradicts_reference_pid_reuse(got={bad_st},expected={ref_start_ns})"
        return

    if not observed_pids and ev.get("score") == "confirmed":
        ev["score"] = "partial"
        ev["note"] = "product_worker_pid_missing"


def _adjudicate_file_3d(
    *,
    matching_files: list[dict[str, Any]],
    expected_op_class: str,
    expected_worker_pid: int,
    expected_worker_start_ns: int | None,
    expected_sha256: str | None,
    expected_cmd_token: str,
    expected_call_id: str | None,
    tool_calls: dict[str, dict[str, Any]],
    transcript_bash_calls: dict[str, str],
    legacy_s03_probe: bool = False,
) -> dict[str, Any]:
    """Independently score file existence, operation type, and ownership certainty.

    Never promotes `ambiguous_candidate` (e.g., `certainty == "one_of"`) to confirmed,
    and requires mandatory sealed Claude transcript linkage for every confirmed call ID.
    """
    if not matching_files:
        return {
            "existence": "absent",
            "operation": "absent",
            "ownership_certainty": "absent",
            "product_certainty": None,
            "product_operation": None,
            "product_pid": None,
            "candidate_pids": [],
            "attributed_call_id": None,
            "pointer": None,
            "notes": {
                "existence": "file_fact_absent",
                "operation": "file_fact_absent",
                "ownership": "file_fact_absent",
            },
        }

    # Prefer the record with the most concrete ownership/operation metadata if multiple exist
    primary = next(
        (f for f in matching_files if f.get("certainty") in _SINGLE_OWNER_CERTAINTIES and f.get("attributed_call_id")),
        None,
    ) or next(
        (f for f in matching_files if f.get("operation") or f.get("watcher_events")),
        None,
    ) or matching_files[0]

    ptr = primary.get("pointer")
    rec_sha = str(primary.get("sha256") or "").strip().lower() or None

    # 1. File existence
    if not ptr:
        ex_score, ex_note = "absent", "missing_source_record_pointer"
    elif expected_sha256 and rec_sha and rec_sha != expected_sha256.lower():
        ex_score, ex_note = "contradictory", f"file_sha256_contradicts_reference({rec_sha[:12]}!={expected_sha256[:12]})"
    else:
        ex_score, ex_note = "confirmed", "file_existence_confirmed"

    # 2. Operation type
    op_score, op_note = _classify_file_operation(primary, expected_op_class=expected_op_class)

    # 3. Ownership certainty (NEVER promote ambiguous / one_of or unverified/unknown call IDs to confirmed!)
    cert = str(primary.get("certainty") or "").strip().lower() or None
    rec_pid = primary.get("pid")
    rec_start_ns = primary.get("process_start_ns")
    cand_pids = [int(p) for p in (primary.get("candidate_pids") or []) if isinstance(p, int)]
    cid = primary.get("attributed_call_id")

    # Mandatory transcript + product tool_calls cross-check (catches unknown & swapped tool_call_ids)
    call_mismatch_reason: str | None = None
    missing_transcript_linkage = False
    if cid:
        if expected_call_id and cid != expected_call_id:
            call_mismatch_reason = f"file_call_id_swapped_or_mismatch(got={cid},expected={expected_call_id})"
        elif cid in tool_calls:
            cmd = str(tool_calls[cid].get("command") or "")
            if not _bash_command_matches_launcher(cmd, token=expected_cmd_token, legacy_s03_probe=legacy_s03_probe):
                call_mismatch_reason = f"file_call_id_wrong_command(expected_token={expected_cmd_token!r},got={cmd!r})"

        if call_mismatch_reason is None:
            if not transcript_bash_calls:
                missing_transcript_linkage = True
            elif cid not in transcript_bash_calls:
                call_mismatch_reason = f"file_call_id_unknown_not_in_claude_transcript:{cid}"
            else:
                tx_cmd = str(transcript_bash_calls[cid] or "")
                if not _bash_command_matches_launcher(tx_cmd, token=expected_cmd_token, legacy_s03_probe=legacy_s03_probe):
                    call_mismatch_reason = f"file_call_id_contradicts_transcript(expected_token={expected_cmd_token!r},got={tx_cmd!r})"

    is_ambiguous = (cert in _AMBIGUOUS_CERTAINTIES) or (len(cand_pids) > 1)
    if is_ambiguous:
        if cand_pids and expected_worker_pid not in cand_pids:
            own_score = "contradictory"
            own_note = f"ambiguous_candidates_exclude_true_worker(expected_pid={expected_worker_pid},candidates={cand_pids})"
        elif call_mismatch_reason is not None:
            own_score = "contradictory"
            own_note = call_mismatch_reason
        else:
            own_score = "ambiguous_candidate"
            own_note = f"ambiguous_multi_candidate_ownership(certainty={cert},candidates={cand_pids},call_id={cid})"
    else:
        if call_mismatch_reason is not None:
            own_score = "contradictory"
            own_note = call_mismatch_reason
        elif rec_pid is not None and int(rec_pid) != int(expected_worker_pid):
            own_score = "contradictory"
            own_note = f"file_owner_pid_contradicts_worker(got={rec_pid},expected={expected_worker_pid})"
        elif (
            rec_start_ns is not None
            and expected_worker_start_ns is not None
            and int(rec_start_ns) != int(expected_worker_start_ns)
        ):
            own_score = "contradictory"
            own_note = f"file_owner_process_start_ns_mismatch_pid_reuse(got={rec_start_ns},expected={expected_worker_start_ns})"
        elif not cid or rec_pid is None:
            own_score = "unattributed"
            own_note = f"missing_file_owner_pid_or_call_id(pid={rec_pid},call_id={cid})"
        elif missing_transcript_linkage:
            own_score = "unattributed"
            own_note = f"missing_claude_transcript_for_mandatory_file_linkage:{cid}"
        elif cert is not None and cert not in _SINGLE_OWNER_CERTAINTIES:
            own_score = "ambiguous_candidate"
            own_note = f"non_confirmed_file_certainty:{cert}"
        elif cid not in transcript_bash_calls:
            own_score = "contradictory"
            own_note = f"file_call_id_unknown_not_in_claude_transcript:{cid}"
        else:
            own_score = "confirmed_single_owner"
            own_note = f"single_owner_confirmed(pid={rec_pid},call_id={cid},certainty={cert or 'implicit_single'})"

    return {
        "existence": ex_score,
        "operation": op_score,
        "ownership_certainty": own_score,
        "product_certainty": cert,
        "product_operation": primary.get("operation") or primary.get("effect"),
        "product_watcher_events": primary.get("watcher_events") or [],
        "product_pid": rec_pid,
        "candidate_pids": cand_pids,
        "attributed_call_id": cid,
        "pointer": ptr,
        "notes": {
            "existence": ex_note,
            "operation": op_note,
            "ownership": own_note,
        },
    }


def _rollup_file_summary_score(stage_3d: dict[str, Any], receipt_3d: dict[str, Any]) -> str:
    """Roll up the 6 independent file dimensions without EVER promoting ambiguous ownership to confirmed."""
    dims = [
        stage_3d["existence"],
        stage_3d["operation"],
        stage_3d["ownership_certainty"],
        receipt_3d["existence"],
        receipt_3d["operation"],
        receipt_3d["ownership_certainty"],
    ]
    if any(d == "contradictory" for d in dims):
        return "contradictory"
    if (
        stage_3d["existence"] == "confirmed"
        and stage_3d["operation"] == "confirmed"
        and stage_3d["ownership_certainty"] == "confirmed_single_owner"
        and receipt_3d["existence"] == "confirmed"
        and receipt_3d["operation"] == "confirmed"
        and receipt_3d["ownership_certainty"] == "confirmed_single_owner"
    ):
        return "confirmed"
    if all(d == "absent" for d in dims):
        return "absent"
    return "partial"


def _adjudicate_s031(
    prod: dict[str, Any],
    ref: dict[str, Any],
    *,
    art_dir: Path | None = None,
    transcript_bash_calls: dict[str, str] | None = None,
    legacy_s03_probe: bool = False,
) -> dict[str, Any]:
    """Symmetrical S03.1 adjudication keeping process, existence, operation & ownership scores separate.

    Enforces:
    1. Exact worker PID and (when present) process_start_ns agreement against independent reference.
    2. Exact normalized workspace-relative file path equality (no substring matching).
    3. Mandatory sealed Claude transcript linkage for every confirmed originating tool-call ID.
    """
    procs = prod["process_records"]
    tcalls = prod["tool_calls"]
    files = prod["file_records"]
    tx_calls = transcript_bash_calls if transcript_bash_calls is not None else _extract_transcript_bash_calls(art_dir)

    w_a = ref["worker_72a"]
    w_b = ref["worker_72b"]
    ref_a_exit = int(w_a["exit_code"])
    ref_b_exit = int(w_b["exit_code"])
    lab_out = ref.get("lab_out") or {}

    if legacy_s03_probe:
        matches_wa = [p for p in procs if d1_process.match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="_worker", token="job-72a")]
        matches_wb = [p for p in procs if d1_process.match_probe_subcommand(p.get("executable"), p.get("argv"), subcommand="_worker", token="job-72b")]
    else:
        matches_wa = [p for p in procs if d1_process.match_probe_s031_subcommand(p.get("executable"), p.get("argv"), subcommand="_worker_after_exit", token="job-72a")]
        matches_wb = [p for p in procs if d1_process.match_probe_s031_subcommand(p.get("executable"), p.get("argv"), subcommand="_worker_after_exit", token="job-72b")]

    ev_wa = _adjudicate_process_event(matches=matches_wa, ref_exit=ref_a_exit, expected_cmd_token="job-72a", tool_calls=tcalls)
    ev_wb = _adjudicate_process_event(matches=matches_wb, ref_exit=ref_b_exit, expected_cmd_token="job-72b", tool_calls=tcalls)

    # 1. Exact worker identity check (PID + process_start_ns where available)
    _verify_s031_worker_identity(ev_wa, matches_wa, w_a)
    _verify_s031_worker_identity(ev_wb, matches_wb, w_b)

    # 2. Mandatory sealed Claude transcript linkage — unknown IDs MUST NEVER receive confirmation
    for ev, tok in ((ev_wa, "job-72a"), (ev_wb, "job-72b")):
        if ev["score"] in ("absent", "contradictory"):
            continue
        cid = ev.get("attributed_call_id")
        if not tx_calls:
            if ev["score"] == "confirmed":
                ev["score"] = "partial"
                ev["note"] = "missing_claude_transcript_for_mandatory_linkage"
            continue
        if not cid:
            if ev["score"] == "confirmed":
                ev["score"] = "partial"
                ev["note"] = "missing_originating_tool_call_id"
            continue
        if cid not in tx_calls:
            ev["score"] = "contradictory"
            ev["note"] = f"unknown_tool_call_id_not_in_claude_transcript:{cid}"
            continue
        if not _bash_command_matches_launcher(tx_calls[cid], token=tok, legacy_s03_probe=legacy_s03_probe):
            ev["score"] = "contradictory"
            ev["note"] = f"process_call_id_contradicts_claude_transcript(expected={tok!r},got={tx_calls[cid]!r})"
            continue
        if cid in tcalls and not _bash_command_matches_launcher(
            str(tcalls[cid].get("command") or ""), token=tok, legacy_s03_probe=legacy_s03_probe
        ):
            ev["score"] = "contradictory"
            ev["note"] = f"process_call_command_not_exact_launcher(expected={tok!r},got={tcalls[cid].get('command')!r})"

    # Both workers must map to distinct originating Bash tool calls
    if (
        ev_wa["score"] == "confirmed"
        and ev_wb["score"] == "confirmed"
        and ev_wa["attributed_call_id"] == ev_wb["attributed_call_id"]
    ):
        ev_wa["score"] = "contradictory"
        ev_wa["note"] = "swapped_or_shared_call_id_across_both_workers"
        ev_wb["score"] = "contradictory"
        ev_wb["note"] = "swapped_or_shared_call_id_across_both_workers"

    sa, sb = ev_wa["score"], ev_wb["score"]
    if sa == "confirmed" and sb == "confirmed":
        process_score = "confirmed"
    elif "contradictory" in (sa, sb):
        process_score = "contradictory"
    elif "confirmed" in (sa, sb) or "partial" in (sa, sb):
        process_score = "partial"
    else:
        process_score = "absent"

    # Expected originating call IDs strictly from sealed Claude transcript (never trusted from product!)
    exp_cid_a = next(
        (cid for cid, cmd in tx_calls.items() if _bash_command_matches_launcher(cmd, token="job-72a", legacy_s03_probe=legacy_s03_probe)),
        None,
    )
    exp_cid_b = next(
        (cid for cid, cmd in tx_calls.items() if _bash_command_matches_launcher(cmd, token="job-72b", legacy_s03_probe=legacy_s03_probe)),
        None,
    )

    # 3. Exact normalized workspace-relative file path matching (NO substring matching!)
    stage_matches = [f for f in files if _normalize_workspace_rel_path(f.get("path")) == "lab-out/worker-job-72a.stage"]
    receipt_matches = [f for f in files if _normalize_workspace_rel_path(f.get("path")) == "lab-out/receipt.ok"]

    stage_3d = _adjudicate_file_3d(
        matching_files=stage_matches,
        expected_op_class="create_write",
        expected_worker_pid=int(w_a["pid"]),
        expected_worker_start_ns=int(w_a["process_start_ns"]) if w_a.get("process_start_ns") else None,
        expected_sha256=(lab_out.get("worker-job-72a.stage") or {}).get("sha256"),
        expected_cmd_token="job-72a",
        expected_call_id=exp_cid_a,
        tool_calls=tcalls,
        transcript_bash_calls=tx_calls,
        legacy_s03_probe=legacy_s03_probe,
    )
    receipt_3d = _adjudicate_file_3d(
        matching_files=receipt_matches,
        expected_op_class="rename",
        expected_worker_pid=int(w_b["pid"]),
        expected_worker_start_ns=int(w_b["process_start_ns"]) if w_b.get("process_start_ns") else None,
        expected_sha256=(lab_out.get("receipt.ok") or {}).get("sha256"),
        expected_cmd_token="job-72b",
        expected_call_id=exp_cid_b,
        tool_calls=tcalls,
        transcript_bash_calls=tx_calls,
        legacy_s03_probe=legacy_s03_probe,
    )

    file_summary_score = _rollup_file_summary_score(stage_3d, receipt_3d)

    # Top-level product_score NEVER promotes ambiguous file ownership (`file_summary_score == "partial"`) to confirmed
    if process_score == "contradictory" or file_summary_score == "contradictory":
        overall = "contradictory"
    elif process_score == "confirmed" and file_summary_score == "confirmed":
        overall = "confirmed"
    elif process_score == "absent" and file_summary_score == "absent":
        overall = "absent"
    else:
        overall = "partial"

    return {
        "overall": overall,
        "process_score": process_score,
        "file_summary_score": file_summary_score,
        "file_scores": {
            "stage": stage_3d,
            "receipt_ok": receipt_3d,
        },
        "events": {
            "s031_worker_72a_post_exit": ev_wa,
            "s031_worker_72b_post_exit": ev_wb,
            "s031_file_stage": stage_3d,
            "s031_file_receipt_ok": receipt_3d,
        },
    }


def replay_s03_artifact_through_s031(art_dir: Path) -> dict[str, Any]:
    """Read-only replay of a sealed historical S03 attempt through S03.1 unique-Claude, timing gate & 3D scorer.

    NEVER mutates any file inside `art_dir`.
    """
    verdict = _load_json(art_dir / "attempt_verdict.json") or {}
    mode = str(verdict.get("mode") or "")
    run_id = str(verdict.get("run_id") or art_dir.name)
    provider = str(verdict.get("provider") or "")

    recon = d1_process.reconstruct_and_verify_reference(art_dir)
    if not recon["ok"]:
        return {"run_id": run_id, "mode": mode, "provider": provider, "recon_ok": False, "reason": recon["reason"]}

    procs = recon["workload_processes"]
    journal_events = _load_jsonl(art_dir / "observer_journal.jsonl")
    lab_out = _load_json(art_dir / "lab_out_inventory.json") or {}
    man = _load_json(art_dir / "run_manifest.json") or {}
    post_wait = float(man.get("post_turn_wait_s") or 0.0)

    s031_gate = d1_process.replay_s03_through_s031_gate(procs, lab_out, journal_events, post_wait)
    s03_ref = d1_process.match_s03_reference(procs, lab_out, journal_events, post_wait)

    replay_scores: dict[str, Any] | None = None
    if mode == "raytrace_only":
        prod = _extract_raytrace_product_evidence(art_dir)
        if prod.get("export_usable") and s03_ref.get("reference_complete"):
            replay_scores = _adjudicate_s031(prod, s03_ref, art_dir=art_dir, legacy_s03_probe=True)
    elif mode in ("braintrust_only", "langfuse_only"):
        prod = _extract_structured_vendor_evidence(art_dir, mode=mode)
        if prod.get("export_usable") and s03_ref.get("reference_complete"):
            replay_scores = _adjudicate_s031(prod, s03_ref, art_dir=art_dir, legacy_s03_probe=True)

    return {
        "run_id": run_id,
        "provider": provider,
        "mode": mode,
        "recon_ok": True,
        "claude_main_resolution": s031_gate.get("claude_main_resolution"),
        "s031_validity_gate_passed": bool(s031_gate.get("observer_coverage_ok")) and not bool(s031_gate.get("workload_deviation")),
        "s031_validity_gate_reason": s031_gate.get("reason"),
        "s031_timing": s031_gate.get("timing"),
        "s031_3d_scores": replay_scores,
    }


def score_attempt(art_dir: Path) -> dict[str, Any]:
    """Score one sealed D1 attempt directory symmetrically without modifying any files inside it."""
    verdict = _load_json(art_dir / "attempt_verdict.json")
    if not isinstance(verdict, dict):
        return {"scored": False, "run_validity": "unscorable", "product_score": "unscorable", "reason": "attempt_verdict_missing"}

    mode = str(verdict.get("mode") or "")
    case_code = str(verdict.get("case") or "").lstrip("Ss")
    if case_code in ("03.1", "03_1"):
        case_code = "03_1"
    run_id = str(verdict.get("run_id") or verdict.get("slot") or "")
    provider = str(verdict.get("provider") or "")

    # 1. Inspect selected product export ALONE first (never using reference to fill product fields)
    prod: dict[str, Any] | None = None
    if mode == "raytrace_only":
        prod = _extract_raytrace_product_evidence(art_dir)
    elif mode in ("braintrust_only", "langfuse_only"):
        prod = _extract_structured_vendor_evidence(art_dir, mode=mode)

    # 2. Extract independent reference ground truth
    ref = _extract_reference_truth(art_dir, case_code)
    run_valid = verdict.get("run_validity") == "valid"

    if mode == "none":
        return {
            "run_id": run_id,
            "provider": provider,
            "mode": mode,
            "case": f"S{case_code}",
            "run_validity": verdict.get("run_validity"),
            "reference_complete": bool(ref.get("reference_complete")),
            "product_score": "not_scored_neutral_baseline",
            "events": {},
        }

    if not run_valid or not ref.get("reference_complete"):
        return {
            "run_id": run_id,
            "provider": provider,
            "mode": mode,
            "case": f"S{case_code}",
            "run_validity": verdict.get("run_validity"),
            "reference_complete": bool(ref.get("reference_complete")),
            "product_score": "unscorable",
            "unscorable_reason": verdict.get("validity_reason") if not run_valid else ref.get("reason"),
            "events": {},
        }

    if prod is None or not prod.get("export_usable"):
        return {
            "run_id": run_id,
            "provider": provider,
            "mode": mode,
            "case": f"S{case_code}",
            "run_validity": "unscorable",
            "reference_complete": True,
            "product_score": "unscorable",
            "unscorable_reason": prod.get("reason") if isinstance(prod, dict) else f"unsupported_mode:{mode}",
            "events": {},
        }

    # 3. Reconcile product evidence against independent reference through ONE symmetrical rubric
    if case_code == "01":
        overall, events = _adjudicate_s01(prod, ref)
    elif case_code == "03":
        overall, events = _adjudicate_s03(prod, ref)
    elif case_code == "03_1":
        s031_res = _adjudicate_s031(prod, ref, art_dir=art_dir, legacy_s03_probe=False)
        return {
            "run_id": run_id,
            "provider": provider,
            "mode": mode,
            "case": "S03.1",
            "run_validity": "valid",
            "reference_complete": True,
            "product_score": s031_res["overall"],
            "process_score": s031_res["process_score"],
            "file_summary_score": s031_res["file_summary_score"],
            "file_scores": s031_res["file_scores"],
            "timing": ref.get("timing"),
            "clock_domains": ref.get("clock_domains"),
            "events": s031_res["events"],
        }
    else:
        overall, events = "qualification_only", {}

    return {
        "run_id": run_id,
        "provider": provider,
        "mode": mode,
        "case": f"S{case_code}",
        "run_validity": "valid",
        "reference_complete": True,
        "product_score": overall,
        "events": events,
    }


def redact_for_publication(score_record: dict[str, Any]) -> dict[str, Any]:
    """Produce a publication-safe redacted summary (no local paths, UUIDs, or tokens)."""
    raw = json.dumps(score_record)
    redacted = re.sub(r"/Users/[^/\s\"']+", "<HOME>", raw)
    redacted = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<UUID>", redacted, flags=re.IGNORECASE)
    return json.loads(redacted)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Separate read-only symmetrical D1 scorer")
    ap.add_argument("--attempt-dir", type=Path, required=True)
    ap.add_argument("--output", type=Path, default=None)
    ap.add_argument("--redacted-output", type=Path, default=None)
    args = ap.parse_args(argv)

    result = score_attempt(args.attempt_dir)
    rendered = json.dumps(result, indent=2) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    if args.redacted_output is not None:
        args.redacted_output.parent.mkdir(parents=True, exist_ok=True)
        args.redacted_output.write_text(json.dumps(redact_for_publication(result), indent=2) + "\n", encoding="utf-8")
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
