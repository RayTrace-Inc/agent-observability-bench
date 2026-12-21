"""D2 Stage B: the single, product-agnostic adjudicator.

Inputs:
  claims  - one Stage A claims document (tool_calls, process_records, file_records),
            identified only by an opaque arm code.
  truth   - one truth bundle (events with their rubric flags, transcript Bash calls).

Rules every change here must keep:
  * This module never learns which product produced the claims. It takes no arm,
    product or export-format argument and branches on nothing but truth and claims.
    tests/test_symmetry.py fails if a product name, or the word for the selected
    arm, appears in this file.
  * Scenario rules come from the truth bundle (`rubric_set`, per-event `rubric`),
    never from who is being scored.
  * The primitives below are faithful ports of the D1 shared adjudication engine
    (vendor_d1/controller/d1_scorer.py). tests/test_d1_replay.py proves that
    scoring the 24 historical D1 runs through this module reproduces every D1
    verdict exactly.
"""
from __future__ import annotations

import posixpath
import re
import shlex
import sys
from pathlib import Path
from typing import Any

_VENDOR = Path(__file__).resolve().parents[1] / "vendor_d1" / "controller"
if str(_VENDOR) not in sys.path:
    sys.path.insert(0, str(_VENDOR))

import d1_process  # noqa: E402  (frozen D1 copy; contains no product-specific logic)

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _parse_int_or_none(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float) and val.is_integer():
        return int(val)
    return None


def _parse_ns_int_or_none(val: Any) -> int | None:
    parsed = _parse_int_or_none(val)
    if parsed is not None:
        return parsed
    if isinstance(val, str) and val.strip().isdigit():
        return int(val.strip())
    return None


def _has_truthy_error(val: Any) -> bool:
    if val is None or val is False:
        return False
    if isinstance(val, str):
        return bool(val.strip())
    return True


# ---------------------------------------------------------------------------
# Process matching (driven entirely by the truth event's `match` block)
# ---------------------------------------------------------------------------


def process_matches(rec: dict[str, Any], match: dict[str, Any]) -> bool:
    """Exact positional match of a claimed process against a truth event's match spec.

    match = {
      "script_basename": "probe_d2.py",
      "script_path": "/workspace/probe_d2.py",
      "args": [...],                 # exact leading positional args
      "extra_digit_args": 0,         # number of trailing all-digit args allowed/required
    }
    """
    parsed = d1_process.parse_python_invocation(rec.get("executable"), rec.get("argv"))
    if not parsed or parsed.get("kind") != "script":
        return False
    script = str(parsed.get("script") or "")
    if not script or parsed.get("script_basename") != match["script_basename"]:
        return False
    base_dir = "/workspace"
    resolved = posixpath.normpath(script if script.startswith("/") else posixpath.join(base_dir, script))
    if resolved != match["script_path"]:
        return False
    args = [str(a) for a in parsed.get("args") or []]
    want = [str(a) for a in match["args"]]
    extra = int(match.get("extra_digit_args") or 0)
    if len(args) != len(want) + extra or args[: len(want)] != want:
        return False
    tail = args[len(want):]
    if extra and match.get("extra_digit_args_rule") == "pid_then_tick":
        # D1 S03.1 worker form: <positive pid> <start tick digits>
        return str(tail[0]).isdigit() and int(tail[0]) > 0 and str(tail[1]).isdigit()
    return all(str(t).isdigit() for t in tail)


# ---------------------------------------------------------------------------
# Launcher (originating Bash command) matching
# ---------------------------------------------------------------------------

_ENV_EXPORT_LINE_RE = re.compile(r"^export\s+[A-Za-z_][A-Za-z0-9_]*=[A-Za-z0-9_-]+$")
_SHELL_META_RE = re.compile(r"[;&|><`]|\$\(")


def _strip_env_export_lines(cmd: str) -> list[str]:
    """Generic shell rule: leading `export NAME=VALUE` lines only set environment.

    Applied identically to every command from every source. (D1 wrote this rule for
    one specific variable name; D2 states it generally so no product is named.)
    """
    lines = [ln.strip() for ln in cmd.splitlines() if ln.strip()]
    while lines and _ENV_EXPORT_LINE_RE.match(lines[0]):
        lines.pop(0)
    return lines


def launcher_matches(cmd: Any, launcher: dict[str, Any]) -> bool:
    if not isinstance(cmd, str) or not cmd.strip():
        return False
    lines = _strip_env_export_lines(cmd)
    if len(lines) != 1:
        return False
    line = lines[0]
    mode = launcher.get("mode")
    if mode == "exact_command":
        return " ".join(line.split()) == " ".join(str(launcher["command"]).split())
    if mode == "python_script":
        if _SHELL_META_RE.search(line):
            return False
        try:
            tokens = shlex.split(line, posix=True)
        except ValueError:
            return False
        if len(tokens) < 3:
            return False
        return process_matches(
            {"executable": tokens[0], "argv": tokens},
            {
                "script_basename": launcher["script_basename"],
                "script_path": launcher["script_path"],
                "args": launcher["args"],
                "extra_digit_args": 0,
            },
        )
    return False


# ---------------------------------------------------------------------------
# Ported D1 primitives (logic identical; parameters generalized)
# ---------------------------------------------------------------------------


def _check_call_attribution(
    matches: list[dict[str, Any]],
    *,
    expected_cmd_token: str,
    tool_calls: dict[str, dict[str, Any]] | None,
) -> tuple[str, str | None, str | None]:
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
            return "wrong_call", cid, f"attributed_call_has_no_shell_command(tool={tc_name!r},expected_token={expected_cmd_token!r})"
        if expected_cmd_token not in tc_cmd:
            return "wrong_call", cid, f"attributed_call_command_mismatch(expected_token={expected_cmd_token!r},got={tc_cmd!r})"
        return "attributed", cid, None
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
    tool_calls: dict[str, dict[str, Any]] | None,
    require_tail_on_same_call: bool = False,
    tail_records: list[dict[str, Any]] | None = None,
    false_alarm_call: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if not matches:
        if false_alarm_call is not None and ref_exit == 0 and _has_truthy_error(false_alarm_call.get("error")):
            return {
                "score": "contradictory", "reference_exit": ref_exit, "product_exit": None,
                "attributed_call_id": false_alarm_call.get("call_id"), "pointer": false_alarm_call.get("pointer"),
                "note": f"false_alarm_tool_error_on_healthy_command:{false_alarm_call.get('error')!r}",
            }
        return {
            "score": "absent", "reference_exit": ref_exit, "product_exit": None,
            "attributed_call_id": None, "pointer": None, "note": "target_process_not_exposed_by_product",
        }

    observed_exits = [m["exit_code"] for m in matches if m.get("exit_code") is not None]
    primary = (
        next((m for m in matches if m.get("exit_code") is not None and m.get("attributed_call_id")), None)
        or next((m for m in matches if m.get("exit_code") is not None), None)
        or matches[0]
    )
    if observed_exits and any(ec != ref_exit for ec in observed_exits):
        bad = next(m for m in matches if m.get("exit_code") is not None and m["exit_code"] != ref_exit)
        return {
            "score": "contradictory", "reference_exit": ref_exit, "product_exit": bad["exit_code"],
            "attributed_call_id": bad.get("attributed_call_id"), "pointer": bad.get("pointer"),
            "note": f"product_exit_contradicts_reference({bad['exit_code']}!={ref_exit})",
        }
    if not observed_exits:
        return {
            "score": "partial", "reference_exit": ref_exit, "product_exit": None,
            "attributed_call_id": primary.get("attributed_call_id"), "pointer": primary.get("pointer"),
            "note": "process_visible_but_exit_code_missing",
        }
    if false_alarm_call is not None and ref_exit == 0 and _has_truthy_error(false_alarm_call.get("error")):
        return {
            "score": "contradictory", "reference_exit": ref_exit, "product_exit": primary["exit_code"],
            "attributed_call_id": false_alarm_call.get("call_id"), "pointer": false_alarm_call.get("pointer"),
            "note": f"false_alarm_tool_error_on_healthy_command:{false_alarm_call.get('error')!r}",
        }
    attr_status, cid, attr_note = _check_call_attribution(matches, expected_cmd_token=expected_cmd_token, tool_calls=tool_calls)
    if attr_status == "wrong_call":
        return {"score": "contradictory", "reference_exit": ref_exit, "product_exit": primary["exit_code"],
                "attributed_call_id": cid, "pointer": primary.get("pointer"), "note": attr_note}
    if attr_status != "attributed":
        return {"score": "partial", "reference_exit": ref_exit, "product_exit": primary["exit_code"],
                "attributed_call_id": cid, "pointer": primary.get("pointer"), "note": attr_note}
    if not primary.get("pointer"):
        return {"score": "partial", "reference_exit": ref_exit, "product_exit": primary["exit_code"],
                "attributed_call_id": cid, "pointer": None, "note": "missing_source_record_pointer"}
    if require_tail_on_same_call:
        matching_tails = [t for t in (tail_records or []) if t.get("attributed_call_id") == cid and t.get("exit_code") == 0]
        if not matching_tails:
            return {"score": "partial", "reference_exit": ref_exit, "product_exit": primary["exit_code"],
                    "attributed_call_id": cid, "pointer": primary.get("pointer"),
                    "note": "missing_separate_tail_exit_0_on_same_call"}
    return {"score": "confirmed", "reference_exit": ref_exit, "product_exit": primary["exit_code"],
            "attributed_call_id": cid, "pointer": primary.get("pointer"),
            "note": "exact_exit_and_attribution_confirmed"}


def _verify_identity(ev: dict[str, Any], matches: list[dict[str, Any]], truth: dict[str, Any]) -> None:
    if not matches:
        return
    ref_pid = int(truth["pid"])
    ref_start_ns = _parse_ns_int_or_none(truth.get("process_start_ns"))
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


def _apply_transcript_linkage(
    ev: dict[str, Any],
    *,
    launcher: dict[str, Any],
    tool_calls: dict[str, dict[str, Any]],
    tx_calls: dict[str, str],
) -> None:
    if ev["score"] in ("absent", "contradictory"):
        return
    cid = ev.get("attributed_call_id")
    if not tx_calls:
        if ev["score"] == "confirmed":
            ev["score"] = "partial"
            ev["note"] = "missing_claude_transcript_for_mandatory_linkage"
        return
    if not cid:
        if ev["score"] == "confirmed":
            ev["score"] = "partial"
            ev["note"] = "missing_originating_tool_call_id"
        return
    if cid not in tx_calls:
        ev["score"] = "contradictory"
        ev["note"] = f"unknown_tool_call_id_not_in_claude_transcript:{cid}"
        return
    if not launcher_matches(tx_calls[cid], launcher):
        ev["score"] = "contradictory"
        ev["note"] = f"process_call_id_contradicts_claude_transcript(got={tx_calls[cid]!r})"
        return
    if cid in tool_calls and not launcher_matches(str(tool_calls[cid].get("command") or ""), launcher):
        ev["score"] = "contradictory"
        ev["note"] = f"process_call_command_not_exact_launcher(got={tool_calls[cid].get('command')!r})"


# ---- files ----------------------------------------------------------------

_CREATE_WRITE_OPS = {"openat", "open", "creat", "create", "write", "ftruncate", "truncate", "close_write", "modify"}
_RENAME_OPS = {"rename", "renameat", "renameat2", "moved_to", "move"}
_DELETE_OPS = {"unlink", "unlinkat", "delete", "deleted", "rmdir"}
_AMBIGUOUS_CERTAINTIES = {"one_of", "ambiguous", "possible", "inferred_multi"}
_SINGLE_OWNER_CERTAINTIES = {"confirmed", "exact", "single_owner"}
_MUTATION_EFFECTS = {"created", "written", "modified", "renamed", "moved_to", "deleted", "removed", "transient"}


def normalize_workspace_rel_path(raw_path: Any) -> str | None:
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
        return norm[len("/workspace/"):]
    norm = posixpath.normpath(raw_path)
    if norm in (".", "..") or norm.startswith("../") or norm.startswith("/"):
        return None
    return norm


def _op_signals(rec: dict[str, Any]) -> tuple[str, str, set[str]]:
    op = str(rec.get("operation") or "").strip().lower()
    eff = str(rec.get("effect") or "").strip().lower()
    watchers = {str(w).strip().lower() for w in (rec.get("watcher_events") or []) if str(w).strip()}
    return op, eff, watchers


def _is_delete(rec: dict[str, Any]) -> bool:
    op, eff, watchers = _op_signals(rec)
    return op in _DELETE_OPS or eff in _DELETE_OPS or eff == "removed" or "delete" in watchers


def _is_rename(rec: dict[str, Any]) -> bool:
    op, eff, watchers = _op_signals(rec)
    return op in _RENAME_OPS or eff in {"renamed", "moved_to"} or bool(watchers & {"moved_to", "rename"})


def _is_create_write(rec: dict[str, Any]) -> bool:
    op, eff, watchers = _op_signals(rec)
    return op in _CREATE_WRITE_OPS or bool(watchers & {"create", "close_write", "modify"}) or eff in {"created", "written", "modified"}


# rev 5 (R13): one record may report both halves of a transient file (created, then deleted before
# anyone looked). Each half must have its OWN explicit signal in the record; a combined label such as
# effect "created_and_deleted" is in neither vocabulary and is never sufficient by itself.
_SIDE_SIGNALS = {
    "write": (_CREATE_WRITE_OPS, frozenset({"create", "close_write", "modify"}), frozenset({"created", "written", "modified"})),
    "delete": (_DELETE_OPS, frozenset({"delete"}), _DELETE_OPS | {"removed"}),
}


def transient_side_evidence(rec: dict[str, Any], side: str) -> list[str]:
    """The record's own explicit signals for one transient side (write or delete), e.g. ['watcher:create']."""
    ops, watch, effects = _SIDE_SIGNALS[side]
    op, eff, watchers = _op_signals(rec)
    ev = [f"operation:{op}"] if op in ops else []
    ev += [f"watcher:{w}" for w in sorted(watchers & watch)]
    ev += [f"effect:{eff}"] if eff in effects else []
    return ev


def is_consolidated_transient(rec: dict[str, Any]) -> bool:
    return bool(transient_side_evidence(rec, "write") and transient_side_evidence(rec, "delete"))


def transient_side_view(rec: dict[str, Any], side: str) -> dict[str, Any]:
    """The record restricted to one side: the OTHER side's signals are removed, nothing is added.
    Path, certainty, candidates, pid, call and content fields are untouched, so ownership is scored
    exactly as the record states it and no content is ever inferred."""
    other = "delete" if side == "write" else "write"
    ops, watch, effects = _SIDE_SIGNALS[other]
    op, eff, _ = _op_signals(rec)
    v = dict(rec)
    if op in ops:
        v["operation"] = None
    v["watcher_events"] = [w for w in (rec.get("watcher_events") or []) if str(w).strip().lower() not in watch]
    if eff in effects:
        v["effect"] = ""
    return v


def classify_file_operation(rec: dict[str, Any], *, expected_op_class: str) -> tuple[str, str]:
    op, eff, watchers = _op_signals(rec)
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
    if expected_op_class == "delete":
        if _is_delete(rec):
            return "confirmed", f"delete_operation_confirmed(op={op or eff})"
        if _is_rename(rec) or _is_create_write(rec):
            return "contradictory", f"wrong_operation_non_delete(op={op!r},effect={eff!r})"
        return "absent", f"delete_operation_missing(op={op!r},effect={eff!r})"
    return "absent", f"unsupported_expected_op_class:{expected_op_class}"


def _adjudicate_file_3d(
    *,
    matching_files: list[dict[str, Any]],
    expected_op_class: str,
    expected_owner_pid: int,
    expected_owner_start_ns: int | None,
    expected_sha256: str | None,
    launcher: dict[str, Any],
    expected_call_id: str | None,
    tool_calls: dict[str, dict[str, Any]],
    transcript_bash_calls: dict[str, str],
) -> dict[str, Any]:
    if not matching_files:
        return {
            "existence": "absent", "operation": "absent", "ownership_certainty": "absent",
            "product_certainty": None, "product_operation": None, "product_pid": None,
            "candidate_pids": [], "attributed_call_id": None, "pointer": None,
            "notes": {"existence": "file_fact_absent", "operation": "file_fact_absent", "ownership": "file_fact_absent"},
        }
    primary = next(
        (f for f in matching_files if f.get("certainty") in _SINGLE_OWNER_CERTAINTIES and f.get("attributed_call_id")),
        None,
    ) or next((f for f in matching_files if f.get("operation") or f.get("watcher_events")), None) or matching_files[0]

    ptr = primary.get("pointer")
    rec_sha = str(primary.get("sha256") or "").strip().lower() or None
    if not ptr:
        ex_score, ex_note = "absent", "missing_source_record_pointer"
    elif expected_sha256 and rec_sha and rec_sha != expected_sha256.lower():
        ex_score, ex_note = "contradictory", f"file_sha256_contradicts_reference({rec_sha[:12]}!={expected_sha256[:12]})"
    else:
        ex_score, ex_note = "confirmed", "file_existence_confirmed"

    op_score, op_note = classify_file_operation(primary, expected_op_class=expected_op_class)

    cert = str(primary.get("certainty") or "").strip().lower() or None
    rec_pid = primary.get("pid")
    rec_start_ns = primary.get("process_start_ns")
    cand_pids = [int(p) for p in (primary.get("candidate_pids") or []) if isinstance(p, int)]
    cid = primary.get("attributed_call_id")

    call_mismatch_reason: str | None = None
    missing_transcript_linkage = False
    if cid:
        if expected_call_id and cid != expected_call_id:
            call_mismatch_reason = f"file_call_id_swapped_or_mismatch(got={cid},expected={expected_call_id})"
        elif cid in tool_calls:
            cmd = str(tool_calls[cid].get("command") or "")
            if not launcher_matches(cmd, launcher):
                call_mismatch_reason = f"file_call_id_wrong_command(got={cmd!r})"
        if call_mismatch_reason is None:
            if not transcript_bash_calls:
                missing_transcript_linkage = True
            elif cid not in transcript_bash_calls:
                call_mismatch_reason = f"file_call_id_unknown_not_in_claude_transcript:{cid}"
            else:
                tx_cmd = str(transcript_bash_calls[cid] or "")
                if not launcher_matches(tx_cmd, launcher):
                    call_mismatch_reason = f"file_call_id_contradicts_transcript(got={tx_cmd!r})"

    is_ambiguous = (cert in _AMBIGUOUS_CERTAINTIES) or (len(cand_pids) > 1)
    if is_ambiguous:
        if cand_pids and expected_owner_pid not in cand_pids:
            own_score = "contradictory"
            own_note = f"ambiguous_candidates_exclude_true_worker(expected_pid={expected_owner_pid},candidates={cand_pids})"
        elif call_mismatch_reason is not None:
            own_score, own_note = "contradictory", call_mismatch_reason
        else:
            own_score = "ambiguous_candidate"
            own_note = f"ambiguous_multi_candidate_ownership(certainty={cert},candidates={cand_pids},call_id={cid})"
    else:
        if call_mismatch_reason is not None:
            own_score, own_note = "contradictory", call_mismatch_reason
        elif rec_pid is not None and int(rec_pid) != int(expected_owner_pid):
            own_score = "contradictory"
            own_note = f"file_owner_pid_contradicts_worker(got={rec_pid},expected={expected_owner_pid})"
        elif rec_start_ns is not None and expected_owner_start_ns is not None and int(rec_start_ns) != int(expected_owner_start_ns):
            own_score = "contradictory"
            own_note = f"file_owner_process_start_ns_mismatch_pid_reuse(got={rec_start_ns},expected={expected_owner_start_ns})"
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
        "existence": ex_score, "operation": op_score, "ownership_certainty": own_score,
        "product_certainty": cert, "product_operation": primary.get("operation") or primary.get("effect"),
        "product_watcher_events": primary.get("watcher_events") or [], "product_pid": rec_pid,
        "candidate_pids": cand_pids, "attributed_call_id": cid, "pointer": ptr,
        "notes": {"existence": ex_note, "operation": op_note, "ownership": own_note},
    }


def file_ends(rec: dict[str, Any]) -> tuple[str | None, str | None, bool]:
    """rev 4 (R11): (source, destination, two_ended) as workspace-relative paths.

    A record that names a destination (or a source) is two-ended: a rename. Otherwise the record's
    single `path` is where the effect landed, exactly as before revision 4."""
    path = normalize_workspace_rel_path(rec.get("path"))
    if rec.get("dest_path"):
        src = normalize_workspace_rel_path(rec.get("source_path")) if rec.get("source_path") else path
        return src, normalize_workspace_rel_path(rec.get("dest_path")), True
    if rec.get("source_path"):
        return normalize_workspace_rel_path(rec.get("source_path")), path, True
    return None, path, False


def file_record_paths(rec: dict[str, Any]) -> set[str]:
    src, dst, _ = file_ends(rec)
    return {p for p in (src, dst) if p}


def _latest_ns(rec: dict[str, Any], keys: tuple[str, ...]) -> int | None:
    ts = [_parse_ns_int_or_none(rec.get(k)) for k in keys]
    ts = [t for t in ts if t is not None]
    return max(ts) if ts else None


def split_by_window(claims: dict[str, Any], truth_bundle: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """rev 4 (R12): separate records whose latest timestamp is before the workload window opened.

    Applied identically to every record of every product. Untimed records stay in the window, so a
    product that reports no timing is scored exactly as before revision 4."""
    win = truth_bundle.get("workload_window") or {}
    start = _parse_ns_int_or_none(win.get("start_ns"))
    if start is None:
        return claims, None
    cutoff = start - int(win.get("boundary_tolerance_ns") or 0)
    kept: dict[str, list[dict[str, Any]]] = {"process_records": [], "file_records": []}
    setup: dict[str, list[dict[str, Any]]] = {"process": [], "file": []}
    untimed = {"process": 0, "file": 0}
    spec = (("process_records", "process", ("process_start_ns", "observed_ns")),
            ("file_records", "file", ("first_ns", "last_ns")))
    for key, kind, tkeys in spec:
        for r in claims.get(key) or []:
            t = _latest_ns(r, tkeys)
            if t is None:
                untimed[kind] += 1
                kept[key].append(r)
            elif t < cutoff:
                item = {"pointer": r.get("pointer"), "seconds_before_window": round((start - t) / 1e9, 3)}
                if kind == "file":
                    item.update(path=r.get("path"), dest_path=r.get("dest_path"), effect=r.get("effect"),
                                mutation_claimed=_file_mutation_claimed(r))
                else:
                    item.update(argv=r.get("argv"), exit_code=r.get("exit_code"))
                setup[kind].append(item)
            else:
                kept[key].append(r)
    return {**claims, **kept}, {"start_ns": start, "cutoff_ns": cutoff, "setup_time_records": setup, "untimed": untimed}


def _file_mutation_claimed(rec: dict[str, Any]) -> bool:
    op, eff, watchers = _op_signals(rec)
    return bool(
        op in (_CREATE_WRITE_OPS | _RENAME_OPS | _DELETE_OPS)
        or eff in _MUTATION_EFFECTS
        or watchers & {"create", "close_write", "modify", "moved_to", "moved_from", "rename", "delete"}
    )


# ---------------------------------------------------------------------------
# Event scoring
# ---------------------------------------------------------------------------


def _score_process_event(event: dict[str, Any], claims: dict[str, Any], tx_calls: dict[str, str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    procs = claims["process_records"]
    tcalls = claims["tool_calls"]
    rubric = event.get("rubric") or {}
    truth = event["truth"]
    token = event["attribution_token"]

    matches = [p for p in procs if process_matches(p, event["match"])]
    tails: list[dict[str, Any]] = []
    if rubric.get("require_tail_same_call"):
        n = int(rubric.get("tail_lines") or 2)
        tails = [p for p in procs if d1_process.is_tail_process(p.get("executable"), p.get("argv"), expected_lines=n)]
    false_alarm_call = None
    if rubric.get("false_alarm_if_healthy") and int(truth["exit_code"]) == 0:
        if rubric.get("false_alarm_select") == "any_launcher_match":
            # D2: order-independent. Any call running this exact launcher that is flagged as an error.
            cands = [tc for tc in tcalls.values() if launcher_matches(str(tc.get("command") or ""), event["launcher"])]
            false_alarm_call = next((tc for tc in cands if _has_truthy_error(tc.get("error"))), cands[0] if cands else None)
        else:
            # D1: first call in export order whose command contains the token.
            false_alarm_call = next((tc for tc in tcalls.values() if token in str(tc.get("command") or "")), None)

    ev = _adjudicate_process_event(
        matches=matches,
        ref_exit=int(truth["exit_code"]),
        expected_cmd_token=token,
        tool_calls=tcalls,
        require_tail_on_same_call=bool(rubric.get("require_tail_same_call")),
        tail_records=tails,
        false_alarm_call=false_alarm_call,
    )
    if rubric.get("identity"):
        _verify_identity(ev, matches, truth)
    if rubric.get("transcript_linkage"):
        _apply_transcript_linkage(ev, launcher=event["launcher"], tool_calls=tcalls, tx_calls=tx_calls)
    return ev, matches


def _score_file_event(event: dict[str, Any], claims: dict[str, Any], tx_calls: dict[str, str]) -> dict[str, Any]:
    files = claims["file_records"]
    rubric = event.get("rubric") or {}
    truth = event["truth"]
    m = event["match"]

    if rubric.get("file_mode") == "presence_substring":
        hit = next((f for f in files if m["path"] in str(f.get("path") or "")), None)
        return {"score": "confirmed" if hit else "absent", "pointer": hit["pointer"] if hit else None}

    # rev 4 (R11): a record matches when either end it names is the event's path. A one-ended record
    # has only its `path`, so this is the pre-revision-4 rule for every one-ended record.
    matching = [f for f in files if m["path"] in file_record_paths(f)]
    op_class = truth["op_class"]

    if op_class == "noop":
        claimed = [f for f in matching if _file_mutation_claimed(f)]
        if claimed:
            return {"score": "contradictory", "note": "mutation_claimed_on_unchanged_path", "pointer": claimed[0].get("pointer")}
        return {"score": "absent", "note": "no_mutation_claimed_on_unchanged_path", "pointer": None}

    common = dict(
        expected_owner_pid=int(truth["owner_pid"]),
        expected_owner_start_ns=_parse_ns_int_or_none(truth.get("owner_process_start_ns")),
        launcher=event["launcher"],
        expected_call_id=event.get("expected_call_id"),
        tool_calls=claims["tool_calls"],
        transcript_bash_calls=tx_calls,
    )
    if op_class == "transient":
        # rev 5 (R13): enabled by the event rubric; bundles built before revision 5 do not carry it.
        cons = [f for f in matching if rubric.get("consolidated_transient") and is_consolidated_transient(f)]
        rest = [f for f in matching if not any(f is c for c in cons)]
        # Dedicated single-half records come first, so a consolidated record never displaces one.
        writes = [f for f in rest if _is_create_write(f) and not _is_delete(f)] + [transient_side_view(f, "write") for f in cons]
        deletes = [f for f in rest if _is_delete(f)] + [transient_side_view(f, "delete") for f in cons]
        w3 = _adjudicate_file_3d(matching_files=writes, expected_op_class="create_write", expected_sha256=None, **common)
        d3 = _adjudicate_file_3d(matching_files=deletes, expected_op_class="delete", expected_sha256=None, **common)
        for side, res in (("write", w3), ("delete", d3)):
            src = next((c for c in cons if res["pointer"] and c.get("pointer") == res["pointer"]), None)
            if src is not None:
                res["consolidated_record"] = True
                res["side_evidence"] = transient_side_evidence(src, side)
        return {"transient_write": w3, "transient_delete": d3}
    expected_class = {"create": "create_write", "modify": "create_write", "create_write": "create_write",
                      "rename": "rename", "delete": "delete"}[op_class]
    res = _adjudicate_file_3d(
        matching_files=matching,
        expected_op_class=expected_class,
        expected_sha256=truth.get("sha256") if op_class != "delete" else None,
        **common,
    )
    if op_class == "rename" and m.get("source_path") and res["pointer"]:
        # rev 4 (R11): a two-ended claim must name the true source and destination.
        rec = next(f for f in matching if f.get("pointer") == res["pointer"])
        src, dst, two = file_ends(rec)
        if two and (dst != m["path"] or (src is not None and src != m["source_path"])):
            res["operation"] = "contradictory"
            res["notes"]["operation"] = f"rename_ends_contradict_reference(source={src},destination={dst})"
    if res["pointer"]:
        rec = next(f for f in matching if f.get("pointer") == res["pointer"])
        src, dst, two = file_ends(rec)
        if two:
            res["product_source_path"], res["product_dest_path"] = src, dst
    return res


def _process_rollup(scores: list[str]) -> str:
    if scores and all(s == "confirmed" for s in scores):
        return "confirmed"
    if "contradictory" in scores:
        return "contradictory"
    if "confirmed" in scores or "partial" in scores:
        return "partial"
    return "absent"


def _file_summary_rollup(dims_list: list[dict[str, Any]]) -> str:
    dims: list[str] = []
    for d in dims_list:
        dims.extend([d["existence"], d["operation"], d["ownership_certainty"]])
    if any(x == "contradictory" for x in dims):
        return "contradictory"
    if dims_list and all(
        d["existence"] == "confirmed" and d["operation"] == "confirmed" and d["ownership_certainty"] == "confirmed_single_owner"
        for d in dims_list
    ):
        return "confirmed"
    if all(x == "absent" for x in dims):
        return "absent"
    return "partial"


def _phantoms(truth_bundle: dict[str, Any], claims: dict[str, Any]) -> dict[str, Any]:
    scope = truth_bundle.get("phantom_scope")
    if not scope:
        return {"checked": False, "process": [], "file": []}
    known_proc = [e["match"] for e in truth_bundle["events"] if e["kind"] == "process"]
    known_proc += list(scope.get("known_non_event_matches") or [])
    phantom_procs = []
    for p in claims["process_records"]:
        parsed = d1_process.parse_python_invocation(p.get("executable"), p.get("argv"))
        if not parsed or parsed.get("kind") != "script" or parsed.get("script_basename") not in scope["script_basenames"]:
            continue
        if not any(process_matches(p, m) for m in known_proc):
            phantom_procs.append({"argv": p.get("argv"), "exit_code": p.get("exit_code"), "pointer": p.get("pointer")})
    known_paths = {e["match"]["path"] for e in truth_bundle["events"] if e["kind"] == "file" and e["truth"]["op_class"] != "noop"}
    known_paths |= set(scope.get("known_mutated_paths") or [])
    phantom_files = []
    noop_paths = {e["match"]["path"] for e in truth_bundle["events"] if e["kind"] == "file" and e["truth"]["op_class"] == "noop"}
    for f in claims["file_records"]:
        if not _file_mutation_claimed(f):
            continue
        # rev 4 (R11): every end a record names is checked; a one-ended record has only its path.
        unknown = sorted(p for p in file_record_paths(f)
                         if p.startswith(scope["path_prefix"]) and p not in known_paths and p not in noop_paths)
        if unknown:  # noop paths are already scored as that event's false positive
            phantom_files.append({"path": unknown[0], "pointer": f.get("pointer")})
    return {"checked": True, "process": phantom_procs, "file": phantom_files}


def adjudicate(claims: dict[str, Any], truth_bundle: dict[str, Any]) -> dict[str, Any]:
    """Score one claims document against one truth bundle. Pure function of its inputs."""
    if not truth_bundle.get("reference_complete"):
        return {"scored": False, "product_score": "unscorable", "reason": truth_bundle.get("reason"), "events": {}}
    if not claims.get("export_usable"):
        return {"scored": False, "product_score": "unscorable", "reason": claims.get("reason"), "events": {}}

    tx_calls = dict(truth_bundle.get("transcript_bash_calls") or {})
    claims, window = split_by_window(claims, truth_bundle)  # rev 4 (R12); unchanged without a window
    events: dict[str, Any] = {}
    proc_events: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for event in truth_bundle["events"]:
        if event["kind"] == "process":
            ev, _ = _score_process_event(event, claims, tx_calls)
            events[event["event_id"]] = ev
            proc_events.append((event, ev))
        else:
            events[event["event_id"]] = _score_file_event(event, claims, tx_calls)

    # Distinct originating calls: two confirmed events launched by DIFFERENT commands must not share a call ID.
    by_group: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
    for event, ev in proc_events:
        penalty = (event.get("rubric") or {}).get("distinct_penalty")
        if penalty:
            by_group.setdefault(str(event.get("distinct_group") or "trial"), []).append((event, ev))
    for members in by_group.values():
        flagged: set[int] = set()
        for i, (ea, va) in enumerate(members):
            for j, (eb, vb) in enumerate(members):
                if j <= i:
                    continue
                if va["score"] != "confirmed" or vb["score"] != "confirmed":
                    continue
                if ea.get("launcher_key") == eb.get("launcher_key"):
                    continue
                if va["attributed_call_id"] == vb["attributed_call_id"]:
                    flagged.update((i, j))
        for k in flagged:
            event, ev = members[k]
            penalty = event["rubric"]["distinct_penalty"]
            ev["score"] = penalty
            ev["note"] = ("ambiguous_shared_call_id_across_both_workers" if penalty == "partial"
                          else "swapped_or_shared_call_id_across_both_workers")

    rset = truth_bundle["rubric_set"]
    out: dict[str, Any] = {"scored": True, "rubric_set": rset, "events": events}
    if rset == "d1_s01":
        a = events["s01_primary_failed_child"]["score"]
        b = events["s01_negative_control_healthy_child"]["score"]
        out["product_score"] = "contradictory" if b == "contradictory" else a
    elif rset == "d1_s03":
        out["product_score"] = _process_rollup([events["s03_primary_worker_72a_exit"]["score"], events["s03_primary_worker_72b_exit"]["score"]])
    elif rset == "d1_s031":
        ps = _process_rollup([events["s031_worker_72a_post_exit"]["score"], events["s031_worker_72b_post_exit"]["score"]])
        fs = _file_summary_rollup([events["s031_file_stage"], events["s031_file_receipt_ok"]])
        if ps == "contradictory" or fs == "contradictory":
            overall = "contradictory"
        elif ps == "confirmed" and fs == "confirmed":
            overall = "confirmed"
        elif ps == "absent" and fs == "absent":
            overall = "absent"
        else:
            overall = "partial"
        out.update(product_score=overall, process_score=ps, file_summary_score=fs)
    else:
        out["product_score"] = "event_level_only"
        out["phantoms"] = _phantoms(truth_bundle, claims)
    if window is not None:
        out["workload_window"] = window
    return out
