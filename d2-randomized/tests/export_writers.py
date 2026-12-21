"""Write the same neutral facts into each product's native export format (test helper)."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path


def facts(t: dict) -> tuple[list[dict], list[dict]]:
    """The neutral facts a perfect product would report for truth `t`."""
    procs, files = [], []
    for ev in t["events"]:
        if ev["kind"] == "process":
            m = ev["match"]
            argv = ["python3", "-B", "/workspace/probe_d2.py", *m["args"], *(["11", "22"] if m["extra_digit_args"] else [])]
            procs.append({"argv": argv, "exit_code": ev["truth"]["exit_code"], "pid": ev["truth"]["pid"],
                          "start": ev["truth"]["process_start_ns"], "call": ev["expected_call_id"]})
        elif ev["truth"]["op_class"] != "noop":
            tt = ev["truth"]
            op = tt["op_class"]
            effs = [("created", "openat"), ("deleted", "unlink")] if op == "transient" else [
                {"create": ("created", "openat"), "modify": ("modified", "write"), "rename": ("renamed", "rename"), "delete": ("deleted", "unlink")}[op]]
            for eff, sysc in effs:
                files.append({"path": "/workspace/" + ev["match"]["path"], "effect": eff, "syscall": sysc, "pid": tt["owner_pid"],
                              "start": tt["owner_process_start_ns"], "sha": tt["sha256"], "call": ev["expected_call_id"]})
    return procs, files


def write_rt(d: Path, procs, files, calls: dict):
    ex = d / "raytrace-export"
    ex.mkdir()
    db = sqlite3.connect(ex / "evidence.db")
    db.executescript("""
      CREATE TABLE agent_tool_calls(id INTEGER PRIMARY KEY, external_call_id TEXT, tool_name TEXT, arguments_sha TEXT, reported_result_sha TEXT);
      CREATE TABLE agent_payloads(sha TEXT PRIMARY KEY, content TEXT);
      CREATE TABLE runtime_processes(id INTEGER PRIMARY KEY, pid INTEGER, start_time_ns TEXT, exit_code INTEGER);
      CREATE TABLE runtime_events(id INTEGER PRIMARY KEY, event_kind TEXT, payload_json TEXT, process_id INTEGER, observed_at_ns INTEGER);
      CREATE TABLE runtime_attributions(event_id INTEGER, tool_call_id INTEGER, method TEXT, confidence TEXT, status TEXT);""")
    ids = {}
    for i, (cid, cmd) in enumerate(sorted(calls.items()), start=1):
        a, r = f"a{i}", f"r{i}"
        db.execute("INSERT INTO agent_payloads VALUES(?,?)", (a, json.dumps({"command": cmd})))
        db.execute("INSERT INTO agent_payloads VALUES(?,?)", (r, json.dumps({"is_error": False})))
        db.execute("INSERT INTO agent_tool_calls VALUES(?,?,?,?,?)", (i, cid, "Bash", a, r))
        ids[cid] = i
    for j, p in enumerate(procs, start=1):
        db.execute("INSERT INTO runtime_processes VALUES(?,?,?,?)", (j, p["pid"], str(p["start"]), p["exit_code"]))
        db.execute("INSERT INTO runtime_events VALUES(?,?,?,?,?)", (j, "exec_succeeded", json.dumps({"argv": p["argv"], "executable": "/usr/bin/python3"}), j, j))
        db.execute("INSERT INTO runtime_attributions VALUES(?,?,?,?,?)", (j, ids[p["call"]], "inherited", "corroborated", "accepted"))
    db.commit()
    db.close()
    rdb = sqlite3.connect(ex / "runtime.db")
    rdb.execute("CREATE TABLE facts(fact_id INTEGER PRIMARY KEY, kind TEXT, body TEXT)")
    for k, f in enumerate(files, start=1):
        body = {"path": f["path"], "effect": f["effect"], "certainty": "confirmed", "pid": f["pid"], "process_start_ns": f["start"],
                "call_id": f["call"], "basis": {"syscall": f["syscall"], "after": {"sha256": f["sha"]} if f["sha"] else {}, "candidates": [], "watcher": []}}
        rdb.execute("INSERT INTO facts VALUES(?,?,?)", (k, "file", json.dumps(body)))
    rdb.commit()
    rdb.close()


def _vendor_children(cid, procs, files):
    pr = [{"argv": p["argv"], "exit_code": p["exit_code"], "pid": p["pid"], "process_start_ns": p["start"], "tool_use_id": cid}
          for p in procs if p["call"] == cid]
    fe = [{"path": f["path"], "effect": f["effect"], "operation": f["syscall"], "certainty": "confirmed", "pid": f["pid"],
           "process_start_ns": f["start"], "sha256": f["sha"], "tool_use_id": cid} for f in files if f["call"] == cid]
    return pr, fe


def write_bt(d: Path, procs, files, calls: dict):
    evs = []
    for cid, cmd in sorted(calls.items()):
        pr, fe = _vendor_children(cid, procs, files)
        evs.append({"id": f"span-{cid}", "span_id": f"span-{cid}", "span_attributes": {"type": "tool", "name": "Bash"},
                    "metadata": {"tool_use_id": cid, "processes": pr, "file_effects": fe}, "input": {"command": cmd}, "error": None})
    (d / "braintrust_export.json").write_text(json.dumps({"events": evs}))


def write_lf(d: Path, procs, files, calls: dict):
    obs = []
    for cid, cmd in sorted(calls.items()):
        pr, fe = _vendor_children(cid, procs, files)
        obs.append({"id": f"obs-{cid}", "type": "TOOL", "name": "Tool: Bash", "level": "DEFAULT",
                    "metadata": {"tool_use_id": cid, "processes": pr, "file_effects": fe}, "input": {"command": cmd}})
    (d / "langfuse_export.json").write_text(json.dumps({"observations": obs}))


