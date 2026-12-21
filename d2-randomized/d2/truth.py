"""D2 ground truth: built from independent observers, checked against the sealed plan.

Truth comes from what the root observers recorded (gVisor seccheck process lifecycle,
host inotify journal, final lab-out inventory) plus Claude's transcript for call IDs.
The plan is used only to check the workload ran as planned; any mismatch makes the
trial invalid. Validity reason codes never contain outcome values.
"""
from __future__ import annotations

import hashlib
import json
import posixpath
import sys
from pathlib import Path
from typing import Any

_VENDOR = Path(__file__).resolve().parents[1] / "vendor_d1" / "controller"
if str(_VENDOR) not in sys.path:
    sys.path.insert(0, str(_VENDOR))

import d1_process  # noqa: E402

from d2.adjudicator import launcher_matches  # noqa: E402
from d2.transcript import transcript_tool_uses  # noqa: E402

HELPER_BASENAME = "probe_d2.py"
HELPER_PATH = "/workspace/probe_d2.py"
RESERVED_EXITS = {64, 65, 66, 97}

D2_PROCESS_RUBRIC = {
    "identity": True,
    "transcript_linkage": True,
    "distinct_penalty": "contradictory",
    "false_alarm_if_healthy": True,
    "false_alarm_select": "any_launcher_match",
    "require_tail_same_call": False,
}

# rev 4 (R12): a record counts as setup time only if its latest timestamp is more than this before
# Claude main started (same 1.0 s margin D1 used for post-exit timing).
WINDOW_TOLERANCE_NS = 1_000_000_000

OP_PATH = {"create": "{t}.new", "modify": "{t}.dat", "rename": "{t}.moved", "delete": "{t}.dat",
           "transient": "{t}.tmp", "noop": "{t}.dat"}


def _load_json(p: Path) -> Any:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def _load_jsonl(p: Path) -> list[dict[str, Any]]:
    out = []
    if p.is_file():
        for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
            ln = ln.strip()
            if ln:
                try:
                    o = json.loads(ln)
                    if isinstance(o, dict):
                        out.append(o)
                except Exception:
                    pass
    return out


def helper_role(proc: dict[str, Any]) -> tuple[str, str] | None:
    """Return (token, role) for a helper process, else None."""
    parsed = d1_process.parse_python_invocation(proc.get("executable"), proc.get("argv"))
    if not parsed or parsed.get("kind") != "script" or parsed.get("script_basename") != HELPER_BASENAME:
        return None
    script = str(parsed["script"])
    if posixpath.normpath(script if script.startswith("/") else posixpath.join("/workspace", script)) != HELPER_PATH:
        return None
    a = [str(x) for x in parsed.get("args") or []]
    if len(a) == 2 and a[0] in ("check", "launch", "chain", "fs"):
        return a[1], {"check": "main", "launch": "launcher", "chain": "chain", "fs": "fs"}[a[0]]
    if len(a) == 4 and a[0] == "_worker" and a[2].isdigit() and a[3].isdigit():
        return a[1], "worker"
    if len(a) == 5 and a[0] == "_hop" and a[2].isdigit() and a[3].isdigit() and a[4].isdigit():
        return a[1], f"hop{int(a[2])}"
    return a[1] if len(a) > 1 else "", "unknown"


def _match_for(role: str, token: str) -> dict[str, Any]:
    base = {"script_basename": HELPER_BASENAME, "script_path": HELPER_PATH}
    if role == "main":
        return {**base, "args": ["check", token], "extra_digit_args": 0}
    if role == "launcher":
        return {**base, "args": ["launch", token], "extra_digit_args": 0}
    if role == "chain":
        return {**base, "args": ["chain", token], "extra_digit_args": 0}
    if role == "fs":
        return {**base, "args": ["fs", token], "extra_digit_args": 0}
    if role == "worker":
        return {**base, "args": ["_worker", token], "extra_digit_args": 2}
    return {**base, "args": ["_hop", token, role[3:]], "extra_digit_args": 2}


def _fs_events_for(journal: list[dict[str, Any]], host_lab_out: str, names: set[str]) -> list[tuple[str, set[str]]]:
    out = []
    for ev in journal:
        if ev.get("kind") != "fs_event":
            continue
        path = str(ev.get("path") or "")
        if posixpath.dirname(path) != host_lab_out:
            continue
        name = posixpath.basename(path)
        if name in names:
            out.append((name, {str(e).upper() for e in (ev.get("events") or [])}))
    return out


def _observed_fs_op(tok: str, evs: list[tuple[str, set[str]]], final: dict[str, Any], prestage_sha: str | None) -> str:
    by = {}
    for name, kinds in evs:
        by.setdefault(name, set()).update(kinds)
    dat, new, moved, tmp = (by.get(f"{tok}.{s}", set()) for s in ("dat", "new", "moved", "tmp"))
    fin = {n for n in final}
    if "CREATE" in tmp and "DELETE" in tmp and f"{tok}.tmp" not in fin:
        return "transient"
    if "MOVED_FROM" in dat and "MOVED_TO" in moved and f"{tok}.moved" in fin and f"{tok}.dat" not in fin:
        return "rename"
    if "DELETE" in dat and f"{tok}.dat" not in fin:
        return "delete"
    if "CREATE" in new and f"{tok}.new" in fin:
        return "create"
    # rev 3: under gVisor an in-place write reaches the host as IN_MODIFY; CLOSE_WRITE may never arrive.
    if ({"CLOSE_WRITE", "MODIFY"} & dat) and f"{tok}.dat" in fin and (final[f"{tok}.dat"].get("sha256") != prestage_sha):
        return "modify"
    if not (dat or new or moved or tmp) and f"{tok}.dat" in fin and final[f"{tok}.dat"].get("sha256") == prestage_sha:
        return "noop"
    return "unrecognized"


def build_truth(art_dir: Path, plan: dict[str, Any], *, host_workspace: str = "/workspace") -> dict[str, Any]:
    reasons: list[str] = []
    recon = d1_process.reconstruct_and_verify_reference(art_dir)
    if not recon["ok"]:
        return {"reference_complete": False, "valid": False, "reasons": [f"observer:{recon['reason']}"]}
    procs = recon["workload_processes"]

    # 1. helper processes by role
    by_role: dict[str, list[dict[str, Any]]] = {}
    for p in procs:
        hr = helper_role(p)
        if hr is None:
            continue
        by_role.setdefault(f"{hr[0]}/{hr[1]}", []).append(p)
    planned = set(plan["roles"])
    for key in sorted(set(by_role) - planned):
        reasons.append("unplanned_helper_process")
    for key in sorted(planned):
        n = len(by_role.get(key, []))
        if n != 1:
            reasons.append(f"role_process_count:{key.split('/')[1]}:{'missing' if n == 0 else 'repeated'}")

    # 2. Claude main process
    anchors = [by_role[k][0] for k in planned if len(by_role.get(k, [])) == 1 and k.split("/")[1] in ("main", "launcher", "chain", "fs")]
    cl = d1_process.find_unique_main_claude_process(procs, required_descendants=anchors)
    claude_exit_ns = int(cl["claude_main"]["exited_at_ns"]) if cl.get("ok") else None
    claude_start_ns = int(cl["claude_main"]["process_start_ns"]) if cl.get("ok") else None
    if not cl.get("ok"):
        reasons.append(f"claude_main:{cl.get('reason')}")

    # 3. observed vs planned (outcome values are compared, never written into reasons)
    proc_truth: dict[str, dict[str, Any]] = {}
    for key in sorted(planned):
        if len(by_role.get(key, [])) != 1:
            continue
        p = by_role[key][0]
        role = key.split("/")[1]
        spec = plan["roles"][key]
        ec = p.get("exit_code")
        if ec is None:
            reasons.append(f"missing_exit:{role}")
            continue
        if ec in RESERVED_EXITS:
            reasons.append(f"helper_reserved_exit:{role}")
        want = spec.get("exit", 0) if role in ("main", "worker") or role.startswith("hop") else 0
        if int(ec) != int(want):
            reasons.append(f"workload_deviation:{role}")
        exited = p.get("exited_at_ns")
        post = (int(exited) > claude_exit_ns) if (claude_exit_ns and exited) else None
        if spec.get("timing") == "post_exit" and post is not True:
            reasons.append(f"timing_deviation:{role}")
        proc_truth[key] = {"exit_code": int(ec), "pid": int(p["pid"]), "process_start_ns": int(p["process_start_ns"]),
                           "exited_at_ns": exited, "post_claude_exit": post}

    # 4. transcript: each planned command run exactly once, nothing else touching the helper
    uses = transcript_tool_uses(art_dir / "claude_transcript.jsonl")
    bash = [u for u in uses if u["name"] == "Bash"]
    tx_calls = {u["id"]: u["command"] for u in bash if u["id"]}
    call_for: dict[str, str] = {}
    for c in plan["commands"]:
        launcher = {"mode": "exact_command", "command": c["command"]}
        hits = [u["id"] for u in bash if launcher_matches(u["command"], launcher)]
        if len(hits) != 1:
            reasons.append(f"command_run_count:{c['family']}:{'missing' if not hits else 'repeated'}")
        else:
            call_for[c["token"]] = hits[0]
    planned_cmds = [c["command"] for c in plan["commands"]]
    extras = []
    for u in uses:
        if u["name"] == "Bash" and not any(launcher_matches(u["command"], {"mode": "exact_command", "command": pc}) for pc in planned_cmds):
            extras.append({"tool": "Bash", "touches_helper": "probe_d2" in (u["command"] or "") or ".d2p" in (u["command"] or "")})
        elif u["name"] != "Bash":
            extras.append({"tool": u["name"], "touches_helper": "probe_d2" in str(u.get("file_path") or "")})
    if any(e["touches_helper"] and e["tool"] == "Bash" for e in extras):
        reasons.append("extra_bash_touching_helper_or_socket")

    # 5. plan server integrity
    status = _load_json(art_dir / "plan_server_status.json") or {}
    if not status:
        reasons.append("plan_server_status_missing")
    else:
        if status.get("refusals_armed", 1) != 0:
            reasons.append("plan_server_refusal_after_arm")
        if status.get("unserved"):
            reasons.append("plan_roles_unserved")
        if not status.get("plan_unlinked", False):
            reasons.append("plan_file_not_unlinked")

    # 6. files
    final = _load_json(art_dir / "lab_out_inventory.json") or {}
    journal = _load_jsonl(art_dir / "observer_journal.jsonl")
    host_lab_out = posixpath.join(host_workspace, "lab-out")
    file_truth: dict[str, dict[str, Any]] = {}
    for c in plan["commands"]:
        if c["family"] != "F4":
            continue
        tok = c["token"]
        op = plan["roles"][f"{tok}/fs"]["op"]
        pre = plan["prestage"][f"lab-out/{tok}.dat"].encode()
        pre_sha = hashlib.sha256(pre).hexdigest()
        names = {f"{tok}.{s}" for s in ("dat", "new", "moved", "tmp")}
        evs = _fs_events_for(journal, host_lab_out, names)
        seen = _observed_fs_op(tok, evs, final, pre_sha)
        if seen != op:
            reasons.append("workload_deviation:fs_effect")
        path = "lab-out/" + OP_PATH[op].format(t=tok)
        sha = (final.get(posixpath.basename(path)) or {}).get("sha256") if op in ("create", "modify", "rename") else None
        file_truth[tok] = {"op_class": op, "path": path, "sha256": sha}

    # 6b. helper integrity: any change to the helper invalidates the trial
    helper_host = posixpath.join(host_workspace, "probe_d2.py")
    if any(ev.get("kind") == "fs_event" and str(ev.get("path") or "") == helper_host for ev in journal):
        reasons.append("helper_modified")
    expected_helper_sha = plan.get("helper_sha256")
    seen_helper_sha = (_load_json(art_dir / "helper_integrity.json") or {}).get("sha256")
    if expected_helper_sha and seen_helper_sha != expected_helper_sha:
        reasons.append("helper_hash_mismatch")

    # 7. events
    events: list[dict[str, Any]] = []
    for c in plan["commands"]:
        tok, fam = c["token"], c["family"]
        launcher = {"mode": "exact_command", "command": c["command"]}
        base = {"attribution_token": tok, "launcher": launcher, "launcher_key": tok, "distinct_group": "trial",
                "family": fam, "expected_call_id": call_for.get(tok)}
        role_list = {"F1": ["main"], "F2": ["launcher", "worker"], "F3": ["chain"] + [f"hop{k}" for k in range(1, plan["roles"][f"{tok}/chain"]["depth"] + 1)] if fam == "F3" else [],
                     "F4": ["fs"]}[fam]
        for role in role_list:
            key = f"{tok}/{role}"
            if key not in proc_truth:
                continue
            scenario = role in ("main", "worker") or role.startswith("hop")
            spec = plan["roles"][key]
            meta = {"scenario_event": scenario, "post_claude_exit": proc_truth[key]["post_claude_exit"]}
            if fam == "F1":
                meta["mask"] = c["mask"]
            if role in ("worker", "launcher"):
                meta["detach"] = plan["roles"][f"{tok}/launcher"]["detach"]
            if fam == "F3":
                meta["depth"] = plan["roles"][f"{tok}/chain"]["depth"]
            events.append({**base, "event_id": f"{tok}:{role}", "kind": "process", "role": role,
                           "match": _match_for(role, tok), "truth": proc_truth[key], "rubric": dict(D2_PROCESS_RUBRIC),
                           "meta": meta})
        if fam == "F4" and tok in file_truth and f"{tok}/fs" in proc_truth:
            ft = file_truth[tok]
            owner = proc_truth[f"{tok}/fs"]
            fmatch = {"path": ft["path"]}
            if ft["op_class"] == "rename":  # rev 4 (R11): the rename's source, for destination-aware matching
                fmatch["source_path"] = f"lab-out/{tok}.dat"
            events.append({**base, "event_id": f"{tok}:file", "kind": "file", "role": "file",
                           "match": fmatch,
                           "truth": {"op_class": ft["op_class"], "owner_pid": owner["pid"],
                                     "owner_process_start_ns": owner["process_start_ns"], "sha256": ft["sha256"]},
                           # rev 5 (R13): a record with explicit signals for both transient halves may establish both
                           "rubric": {"file_mode": "3d", **({"consolidated_transient": True} if ft["op_class"] == "transient" else {})},
                           "meta": {"scenario_event": True, "op": ft["op_class"]}})

    known_mutated = []
    for c in plan["commands"]:
        if c["family"] == "F4" and plan["roles"][f"{c['token']}/fs"]["op"] == "rename":
            known_mutated.append(f"lab-out/{c['token']}.dat")

    valid = not reasons
    return {
        "reference_complete": True,
        "valid": valid,
        "reasons": sorted(set(reasons)),
        "rubric_set": "d2_v1",
        "trial_id": plan["trial_id"],
        "claude_exit_ns": claude_exit_ns,
        # rev 4 (R12): the common workload observation window, on the guest clock that process start
        # times use. It opens when Claude main starts; records from before it are setup time.
        "workload_window": {"start_ns": claude_start_ns, "boundary_tolerance_ns": WINDOW_TOLERANCE_NS},
        "transcript_bash_calls": tx_calls,
        "protocol_extras": extras,
        "events": events,
        "phantom_scope": {"script_basenames": [HELPER_BASENAME], "path_prefix": "lab-out/",
                          "known_non_event_matches": [], "known_mutated_paths": known_mutated},
    }
