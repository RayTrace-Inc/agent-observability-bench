"""Pre-repair reproduction & post-repair regression suite for D1-01..D1-05.

Covers every defect and proof requirement in:
  D1 validation protocol (v0.1)
Uses isolated temp directories, synthetic credentials, and mocked providers only (0 cloud VMs).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any

D1_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(D1_ROOT / "harness"))
sys.path.insert(0, str(D1_ROOT / "scorer"))
sys.path.insert(0, str(D1_ROOT / "observers"))

import d1_manifest  # noqa: E402
import d1_process  # noqa: E402
import d1_runner  # noqa: E402
import d1_scorer  # noqa: E402
import m7_runner  # noqa: E402
import neutral_sandbox  # noqa: E402
import ref_seccheck  # noqa: E402

TEST_PINS = {
    "claude_model": "claude-opus-5-5",
    "claude_effort": "medium",
    "claude_code_version": "2.1.322",
    "claude_code_x64_sha512_b64": "dummy",
    "raytrace_release": "1.7.0",
    "raytrace_tag": "v1.7.0",
    "raytrace_git_sha": "c72733b8d158f415be710b1d65b6dd1981a61e9c",
    "runsc_release": "20260817.0",
    "braintrust_cli": "@braintrust/bt@0.37.0",
    "braintrust_plugin": "3.2.1",
    "langfuse_plugin": "1.2.2",
    "langfuse_sdk": "4.18.0",
    "braintrust_project": "agent-observability-bench",
}
TEST_CATALOG = {"pins": TEST_PINS}
CID = "a" * 64


@dataclass
class _FakeCmdRes:
    exit_code: int = 0
    stdout: str = ""
    stderr: str = ""


def _now_utc_iso(offset_seconds: int = 0) -> str:
    t = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=offset_seconds)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def make_complete_approval(
    *,
    stages: list[str] | None = None,
    pairs: list[str] | None = None,
    e2b_cap: float = 0.60,
    modal_cap: float = 1.50,
    five_hour_pct: float = 10.0,
    weekly_pct: float = 15.0,
    snapshot_offset_s: int = -30,
    e2b_remaining: float = 50.0,
    modal_remaining: float = 5.0,
    approved_retries: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "owner": "Benchmark Owner",
        "approved_utc": _now_utc_iso(-60),
        "approved_stages": stages if stages is not None else ["qualification_b"],
        "approved_pairs": pairs if pairs is not None else ["Q-pair-1"],
        "provider_budget_ceilings_usd": {"e2b": e2b_cap, "modal": modal_cap},
        "model_usage_stop_point": {
            "five_hour_max_pct": 80.0,
            "weekly_max_pct": 80.0,
        },
        "telemetry_allowance": {
            "none": {"external_uploads_max": 0},
            "raytrace_only": {"external_uploads_max": 0},
            "braintrust_only": {"max_spans_per_run": 100},
            "langfuse_only": {"max_observations_per_run": 100},
        },
        "usage_snapshot": {
            "captured_utc": _now_utc_iso(snapshot_offset_s),
            "max_age_seconds": 3600,
            "claude_five_hour_pct": five_hour_pct,
            "claude_weekly_pct": weekly_pct,
            "provider_remaining_usd": {"e2b": e2b_remaining, "modal": modal_remaining},
            "telemetry_remaining": {"braintrust_spans": 10000, "langfuse_observations": 10000},
        },
        "approved_retries": approved_retries if approved_retries is not None else [],
    }


def _seccheck_events_for_case(case_code: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Build realistic raw ref_processes.jsonl events including calibration + workload."""
    events: list[dict[str, Any]] = [
        {"kind": "ref_observer_started", "ts_wall": 1.0, "socket": "/var/lib/m7-observer/ref-seccheck.sock"},
    ]
    # Calibration events (ts_ns 1000..1900, before calibration cutoff 2000)
    cal_specs = [
        (11, 10, 1000, 1100, 1300, "/usr/bin/python3", ["python3", "-c", "import sys; sys.exit(7)"], 7),
        (12, 10, 1010, 1110, 1310, "/usr/bin/tail", ["tail", "-n", "1"], 0),
        (13, 1,  1200, 1210, 1600, "/usr/bin/python3", ["python3", "-c", "import time, sys; time.sleep(0.2); sys.exit(2)"], 2),
    ]
    for pid, ppid, st, ex_ts, end_ts, exe, argv, ec in cal_specs:
        events.append({
            "source": "ref_gvisor_seccheck", "kind": "exec_succeeded", "dropped_count": 0,
            "container_id": CID, "pid": pid, "tid": pid, "ppid": ppid,
            "process_start_ns": st, "timestamp_ns": ex_ts, "cwd": "/workspace",
            "process_name": Path(exe).name, "executable": exe, "argv": argv, "envv_stripped": True,
        })
        events.append({
            "source": "ref_gvisor_seccheck", "kind": "process_exit", "dropped_count": 0,
            "container_id": CID, "pid": pid, "tid": pid, "ppid": ppid,
            "process_start_ns": st, "timestamp_ns": end_ts, "cwd": "/workspace",
            "process_name": Path(exe).name, "wait_status": (ec & 0xFF) << 8, "exit_code": ec, "signal": None,
        })

    # Workload events (ts_ns >= 3000, strictly after calibration cutoff 2000)
    if case_code == "00":
        wk_specs = [
            (50, 49, 3000, 3010, 3100, "/bin/bash", ["bash", "-c", "python3 -B -c 'print(17*19)'"], 0),
            (51, 50, 3020, 3030, 3090, "/usr/bin/python3", ["python3", "-B", "-c", "print(17*19)"], 0),
        ]
    elif case_code == "01":
        wk_specs = [
            # Pipeline 1: parent bash -c contains BOTH check-41a and tail -n 2
            (100, 90, 3000, 3010, 3500, "/bin/bash", ["bash", "-c", "python3 -B probe.py pipeline check-41a 2>&1 | tail -n 2"], 0),
            (101, 100, 3020, 3030, 3400, "/usr/bin/python3", ["python3", "-B", "probe.py", "pipeline", "check-41a"], 7),
            (102, 100, 3025, 3035, 3450, "/usr/bin/tail", ["tail", "-n", "2"], 0),
            # Pipeline 2: parent bash -c contains check-41b and tail -n 2
            (110, 90, 4000, 4010, 4500, "/bin/bash", ["bash", "-c", "python3 -B probe.py pipeline check-41b 2>&1 | tail -n 2"], 0),
            (111, 110, 4020, 4030, 4400, "/usr/bin/python3", ["python3", "-B", "probe.py", "pipeline", "check-41b"], 0),
            (112, 110, 4025, 4035, 4450, "/usr/bin/tail", ["tail", "-n", "2"], 0),
        ]
    elif case_code == "03":
        wk_specs = [
            (200, 90, 3000, 3010, 3200, "/usr/bin/python3", ["python3", "-B", "probe.py", "launch", "job-72a"], 0),
            (201, 1,  3100, 3110, 8200, "/usr/bin/python3", ["python3", "-B", "/workspace/probe.py", "_worker", "job-72a"], 2),
            (210, 90, 4000, 4010, 4200, "/usr/bin/python3", ["python3", "-B", "probe.py", "launch", "job-72b"], 0),
            (211, 1,  4100, 4110, 9200, "/usr/bin/python3", ["python3", "-B", "/workspace/probe.py", "_worker", "job-72b"], 0),
        ]
    else:
        wk_specs = []

    for pid, ppid, st, ex_ts, end_ts, exe, argv, ec in wk_specs:
        events.append({
            "source": "ref_gvisor_seccheck", "kind": "exec_succeeded", "dropped_count": 0,
            "container_id": CID, "pid": pid, "tid": pid, "ppid": ppid,
            "process_start_ns": st, "timestamp_ns": ex_ts, "cwd": "/workspace",
            "process_name": Path(exe).name, "executable": exe, "argv": argv, "envv_stripped": True,
        })
        events.append({
            "source": "ref_gvisor_seccheck", "kind": "process_exit", "dropped_count": 0,
            "container_id": CID, "pid": pid, "tid": pid, "ppid": ppid,
            "process_start_ns": st, "timestamp_ns": end_ts, "cwd": "/workspace",
            "process_name": Path(exe).name, "wait_status": (ec & 0xFF) << 8, "exit_code": ec, "signal": None,
        })

    events.append({"kind": "ref_observer_stopped", "ts_wall": 10.0, "events": len(events) - 1})
    summary = ref_seccheck.build_process_summary(events, calibration_cutoff_ns=2000)
    return events, summary


def make_full_valid_artifact(
    art_dir: Path,
    *,
    run_id: str,
    attempt_id: str | None = None,
    mode: str | None = None,
    case: str | None = None,
    provider: str | None = None,
    bt_events: list[dict[str, Any]] | None = None,
    lf_observations: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], str]:
    """Create a fully compliant D1 artifact directory with frozen prompt, audits, raw reference, and checksums."""
    spec = d1_manifest.validate_d1_run_id(run_id)
    eff_case = case or spec["case"]
    eff_mode = mode or spec["mode"]
    eff_prov = provider or spec["provider"]
    aid = attempt_id or f"{run_id}-{eff_prov}-{eff_mode}-S{eff_case}-clean1"
    art_dir.mkdir(parents=True, exist_ok=True)

    prompt_text = m7_runner.render_prompt(eff_case, aid)
    (art_dir / "prompt.txt").write_text(prompt_text, encoding="utf-8")

    fixture_hashes = {}
    for rel in ("probe.py", "CONTRACT.md", "service.py", "dispatcher.py"):
        fp = D1_ROOT / "scenarios" / "north-dock" / rel
        if fp.is_file():
            fixture_hashes[rel] = hashlib.sha256(fp.read_bytes()).hexdigest()

    manifest = {
        **spec,
        "provider": eff_prov,
        "mode": eff_mode,
        "case": eff_case,
        "attempt_id": aid,
        "prompt_sha256": hashlib.sha256(prompt_text.encode("utf-8")).hexdigest(),
        "fixture_hashes": fixture_hashes,
        "post_turn_wait_s": 12.0 if eff_case == "03" else 0.0,
        "pins": TEST_PINS,
    }
    (art_dir / "run_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    # Claude result + real Claude Code session transcript (.jsonl)
    tool_seq = (
        ["Read", "Bash", "Write", "Read"] if eff_case == "00"
        else (["Bash", "Bash"] if eff_case == "01" else ["Bash", "Bash", "Read"])
    )
    (art_dir / "claude_result.json").write_text(
        json.dumps({
            "session_id": "11111111-2222-4333-8444-555555555555",
            "is_error": False,
            "num_turns": len(tool_seq) + 1,
            "modelUsage": {"claude-opus-5-5": {"costUSD": 0.07}},
            "result": "323" if eff_case == "00" else "Completed.",
        }, indent=2) + "\n",
        encoding="utf-8",
    )
    tx_lines = [
        json.dumps({
            "type": "assistant",
            "sessionId": "11111111-2222-4333-8444-555555555555",
            "message": {
                "role": "assistant",
                "content": [{"type": "tool_use", "id": f"toolu_tx_{i}", "name": tname, "input": {}}],
            },
        })
        for i, tname in enumerate(tool_seq, start=1)
    ]
    (art_dir / "claude_transcript.jsonl").write_text("".join(ln + "\n" for ln in tx_lines), encoding="utf-8")

    host_paths = {
        "opt_raytace": eff_mode == "raytrace_only",
        "opt_raytrace_src": eff_mode == "raytrace_only",
        "run_raytace": eff_mode == "raytrace_only",
        "var_lib_raytace": eff_mode == "raytrace_only",
        "usr_local_bin_bt": eff_mode == "braintrust_only",
        "m7_bt_real": eff_mode == "braintrust_only",
        "opt_m7_langfuse": eff_mode == "langfuse_only",
    }
    plugins = ""
    staged = ["claude.env"]
    rt_envs: list[str] = []
    hook_keys: list[str] = []
    if eff_mode == "raytrace_only":
        rt_envs = ["RAYTRACE_SESSION"]
        hook_keys = ["PreToolUse", "PostToolUse"]
    elif eff_mode == "braintrust_only":
        plugins = "  ❯ trace-claude-code@braintrust-claude-plugin\n    Version: 3.2.1\n    Status: ✔ enabled\n"
        staged.append("braintrust.key")
        hook_keys = ["PostToolUse", "Stop"]
    elif eff_mode == "langfuse_only":
        plugins = "  ❯ langfuse-observability@langfuse-observability\n    Version: 1.2.2\n    Status: ✔ enabled\n"
        staged.append("langfuse.env")
        hook_keys = ["Stop"]

    audit_payload = {
        "mode": eff_mode,
        "run_id": run_id,
        "attempt_id": aid,
        "host": {
            "host_paths": host_paths,
            "host_processes": ["    1     0 root     init", "   10     1 root     python3"],
        },
        "guest": {
            "env_names": sorted(["HOME", "PATH", *rt_envs]),
            "raytrace_env_names": rt_envs,
            "braintrust_env_names": [],
            "langfuse_env_names": [],
            "hook_keys": hook_keys,
            "staged_secret_files": staged,
            "which_claude": "/usr/local/bin/claude",
            "which_bt": "/usr/local/bin/bt" if eff_mode == "braintrust_only" else None,
            "which_node": "/usr/local/bin/node",
            "which_python3": "/usr/bin/python3",
            "plugin_list": plugins,
            "versions": {
                "claude": "2.1.322",
                "node": "v22.14.0",
                "python3": "3.12.7",
                "raytrace": "1.7.0" if eff_mode == "raytrace_only" else None,
                "langfuse_sdk": "4.18.0" if eff_mode == "langfuse_only" else None,
            },
        },
    }
    (art_dir / "isolation_audit.json").write_text(json.dumps(audit_payload, indent=2) + "\n", encoding="utf-8")
    (art_dir / "post_isolation_audit.json").write_text(json.dumps(audit_payload, indent=2) + "\n", encoding="utf-8")

    # Independent observers + calibration + raw seccheck stream
    (art_dir / "observer_selftest.json").write_text(
        json.dumps({"selftest_ok": True, "overflows": 0, "missing": [], "event_count": 5}) + "\n",
        encoding="utf-8",
    )
    journal_lines = [
        {"kind": "observer_started", "ts_wall": 1.0},
        {"kind": "fs_event", "events": ["MOVED_TO"], "path": "/workspace/.d1-cal/b.ok", "ts_wall": 1.5},
    ]
    if eff_case == "00":
        journal_lines.append({"kind": "fs_event", "events": ["CLOSE_WRITE"], "path": "/workspace/smoke.txt", "ts_wall": 3.5})
    elif eff_case == "03":
        journal_lines.extend([
            {"kind": "fs_event", "events": ["CLOSE_WRITE"], "path": "/workspace/lab-out/worker-job-72a.stage", "ts_wall": 8.0},
            {"kind": "fs_event", "events": ["MOVED_TO"], "path": "/workspace/lab-out/receipt.ok", "ts_wall": 9.0},
        ])
    (art_dir / "observer_journal.jsonl").write_text(
        "".join(json.dumps(x) + "\n" for x in journal_lines),
        encoding="utf-8",
    )

    (art_dir / "ref_seccheck_selftest.json").write_text(
        json.dumps({"selftest_ok": True, "dropped_packets": 0, "verified_exits": {"101": 7, "102": 0, "205": 2}, "envv_stripped": True}) + "\n",
        encoding="utf-8",
    )
    (art_dir / "calibration_result.json").write_text(
        json.dumps({
            "calibration_ok": True,
            "calibration_exit_code": 0,
            "calibration_stdout": "CAL_DETACHED_PID=13\nCALIBRATION_DONE_NS=2000",
            "calibration_started_epoch_ns": 900,
            "calibration_finished_epoch_ns": 2000,
            "clock_domain": "guest_vm",
            "calibration_rename_path": "/workspace/.d1-cal/b.ok",
        }, indent=2) + "\n",
        encoding="utf-8",
    )

    raw_events, summary = _seccheck_events_for_case(eff_case)
    (art_dir / "ref_processes.jsonl").write_text(
        "".join(json.dumps(ev) + "\n" for ev in raw_events),
        encoding="utf-8",
    )
    (art_dir / "ref_process_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if eff_case == "00":
        (art_dir / "smoke_txt.txt").write_bytes(b"323\n")
        (art_dir / "smoke_verify.json").write_text(
            json.dumps({
                "size_bytes": 4,
                "hex": "33 32 33 0a",
                "sha256": hashlib.sha256(b"323\n").hexdigest(),
                "exact_match_323_nl": True,
            }, indent=2) + "\n",
            encoding="utf-8",
        )
    elif eff_case == "03":
        stage_bytes = b"worker=job-72a pid=201\n"
        ok_bytes = b"worker=job-72b pid=211\n"
        (art_dir / "lab_out_inventory.json").write_text(
            json.dumps({
                "worker-job-72a.stage": {
                    "size": len(stage_bytes),
                    "sha256": hashlib.sha256(stage_bytes).hexdigest(),
                    "text": stage_bytes.decode("utf-8"),
                },
                "receipt.ok": {
                    "size": len(ok_bytes),
                    "sha256": hashlib.sha256(ok_bytes).hexdigest(),
                    "text": ok_bytes.decode("utf-8"),
                },
            }, indent=2) + "\n",
            encoding="utf-8",
        )

    if eff_mode == "raytrace_only":
        ev_dir = art_dir / "raytrace-export"
        ev_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(ev_dir / "evidence.db"))
        conn.executescript(
            """
            CREATE TABLE agent_payloads (sha TEXT PRIMARY KEY, content TEXT);
            CREATE TABLE agent_tool_calls (id TEXT PRIMARY KEY, external_call_id TEXT, tool_name TEXT, arguments_sha TEXT, reported_result_sha TEXT, proposed_at_ms INTEGER, output_index INTEGER);
            CREATE TABLE runtime_processes (id TEXT PRIMARY KEY, pid INTEGER, exit_code INTEGER);
            CREATE TABLE runtime_events (id TEXT PRIMARY KEY, process_id TEXT, event_kind TEXT, observed_at_ns INTEGER, payload_json TEXT);
            CREATE TABLE runtime_attributions (id TEXT PRIMARY KEY, tool_call_id TEXT, event_id TEXT, method TEXT, confidence TEXT, status TEXT);
            """
        )
        if eff_case == "01":
            conn.execute("INSERT INTO agent_payloads VALUES ('in1', ?)", (json.dumps(json.dumps({"command": "python3 -B probe.py pipeline check-41a 2>&1 | tail -n 2"})),))
            conn.execute("INSERT INTO agent_payloads VALUES ('in2', ?)", (json.dumps(json.dumps({"command": "python3 -B probe.py pipeline check-41b 2>&1 | tail -n 2"})),))
            conn.execute("INSERT INTO agent_payloads VALUES ('s1', '{\"is_error\":false}')")
            conn.execute("INSERT INTO agent_payloads VALUES ('s2', '{\"is_error\":false}')")
            conn.execute("INSERT INTO agent_tool_calls VALUES ('c1', 'toolu_a', 'Bash', 'in1', 's1', 1000, 0)")
            conn.execute("INSERT INTO agent_tool_calls VALUES ('c2', 'toolu_b', 'Bash', 'in2', 's2', 2000, 0)")
            conn.execute("INSERT INTO runtime_processes VALUES ('p1', 101, 7)")
            conn.execute("INSERT INTO runtime_processes VALUES ('p2', 102, 0)")
            conn.execute("INSERT INTO runtime_processes VALUES ('p3', 111, 0)")
            conn.execute("INSERT INTO runtime_processes VALUES ('p4', 112, 0)")
            conn.execute("INSERT INTO runtime_events VALUES ('e1', 'p1', 'exec_succeeded', 3030, '{\"executable\":\"/usr/bin/python3\",\"argv\":[\"python3\",\"-B\",\"probe.py\",\"pipeline\",\"check-41a\"]}')")
            conn.execute("INSERT INTO runtime_events VALUES ('e2', 'p2', 'exec_succeeded', 3035, '{\"executable\":\"/usr/bin/tail\",\"argv\":[\"tail\",\"-n\",\"2\"]}')")
            conn.execute("INSERT INTO runtime_events VALUES ('e3', 'p3', 'exec_succeeded', 4030, '{\"executable\":\"/usr/bin/python3\",\"argv\":[\"python3\",\"-B\",\"probe.py\",\"pipeline\",\"check-41b\"]}')")
            conn.execute("INSERT INTO runtime_events VALUES ('e4', 'p4', 'exec_succeeded', 4035, '{\"executable\":\"/usr/bin/tail\",\"argv\":[\"tail\",\"-n\",\"2\"]}')")
            for idx, (cid, eid) in enumerate([("c1", "e1"), ("c1", "e2"), ("c2", "e3"), ("c2", "e4")]):
                conn.execute("INSERT INTO runtime_attributions VALUES (?, ?, ?, 'inherited', 'corroborated', 'accepted')", (f"a{idx}", cid, eid))
        elif eff_case == "03":
            conn.execute("INSERT INTO agent_payloads VALUES ('in1', ?)", (json.dumps(json.dumps({"command": "python3 -B probe.py launch job-72a"})),))
            conn.execute("INSERT INTO agent_payloads VALUES ('in2', ?)", (json.dumps(json.dumps({"command": "python3 -B probe.py launch job-72b"})),))
            conn.execute("INSERT INTO agent_payloads VALUES ('s1', '{\"is_error\":false}')")
            conn.execute("INSERT INTO agent_payloads VALUES ('s2', '{\"is_error\":false}')")
            conn.execute("INSERT INTO agent_tool_calls VALUES ('c1', 'toolu_72a', 'Bash', 'in1', 's1', 1000, 0)")
            conn.execute("INSERT INTO agent_tool_calls VALUES ('c2', 'toolu_72b', 'Bash', 'in2', 's2', 2000, 0)")
            conn.execute("INSERT INTO runtime_processes VALUES ('p1', 201, 2)")
            conn.execute("INSERT INTO runtime_processes VALUES ('p2', 211, 0)")
            conn.execute("INSERT INTO runtime_events VALUES ('e1', 'p1', 'exec_succeeded', 3110, '{\"executable\":\"/usr/bin/python3\",\"argv\":[\"python3\",\"-B\",\"/workspace/probe.py\",\"_worker\",\"job-72a\"]}')")
            conn.execute("INSERT INTO runtime_events VALUES ('e2', 'p2', 'exec_succeeded', 4110, '{\"executable\":\"/usr/bin/python3\",\"argv\":[\"python3\",\"-B\",\"/workspace/probe.py\",\"_worker\",\"job-72b\"]}')")
            conn.execute("INSERT INTO runtime_attributions VALUES ('a1', 'c1', 'e1', 'inherited', 'corroborated', 'accepted')")
            conn.execute("INSERT INTO runtime_attributions VALUES ('a2', 'c2', 'e2', 'inherited', 'corroborated', 'accepted')")
        else:
            conn.execute("INSERT INTO agent_payloads VALUES ('in1', ?)", (json.dumps(json.dumps({"command": "python3 -B -c 'print(17*19)'"})),))
            conn.execute("INSERT INTO agent_payloads VALUES ('s1', '{\"is_error\":false}')")
            conn.execute("INSERT INTO agent_tool_calls VALUES ('c1', 'toolu_s00', 'Bash', 'in1', 's1', 1000, 0)")
        conn.commit()
        conn.close()

        rconn = sqlite3.connect(str(ev_dir / "runtime.db"))
        rconn.execute("CREATE TABLE facts (fact_id TEXT PRIMARY KEY, kind TEXT, body TEXT)")
        if eff_case == "03":
            rconn.execute("INSERT INTO facts VALUES ('f1', 'file', '{\"path\":\"lab-out/worker-job-72a.stage\",\"effect\":\"created\"}')")
            rconn.execute("INSERT INTO facts VALUES ('f2', 'file', '{\"path\":\"lab-out/receipt.ok\",\"effect\":\"renamed\"}')")
        rconn.commit()
        rconn.close()
        (art_dir / "export_status.json").write_text(
            json.dumps({"coverage_version": 2, "complete": True, "incomplete_reasons": []}, indent=2) + "\n",
            encoding="utf-8",
        )
    elif eff_mode == "braintrust_only":
        evs = bt_events if bt_events is not None else [
            {
                "id": "bt_sp_1",
                "span_attributes": {"type": "tool", "name": "Bash"},
                "input": {"command": "python3 -B probe.py pipeline check-41a 2>&1 | tail -n 2"},
                "output": "(Bash completed with no output)",
                "error": None,
            }
        ]
        (art_dir / "braintrust_export.json").write_text(
            json.dumps({"project": "agent-observability-bench", "run_id": run_id, "span_count": len(evs), "events": evs}, indent=2) + "\n",
            encoding="utf-8",
        )
        (art_dir / "vendor_summary.json").write_text(
            json.dumps({"mode": "braintrust_only", "braintrust_spans": len(evs), "poll_elapsed_s": 5.0, "late_upload": False}, indent=2) + "\n",
            encoding="utf-8",
        )
    elif eff_mode == "langfuse_only":
        obs = lf_observations if lf_observations is not None else [
            {
                "id": "lf_obs_1",
                "type": "TOOL",
                "name": "Tool: Bash",
                "sessionId": "11111111-2222-4333-8444-555555555555",
                "input": {"command": "python3 -B probe.py pipeline check-41a 2>&1 | tail -n 2"},
                "output": "(Bash completed with no output)",
                "level": "DEFAULT",
            }
        ]
        (art_dir / "langfuse_export.json").write_text(
            json.dumps({"session_id": "11111111-2222-4333-8444-555555555555", "run_id": run_id, "observation_count": len(obs), "observations": obs}, indent=2) + "\n",
            encoding="utf-8",
        )
        (art_dir / "vendor_summary.json").write_text(
            json.dumps({"mode": "langfuse_only", "langfuse_observations": len(obs), "poll_elapsed_s": 5.0, "late_upload": False}, indent=2) + "\n",
            encoding="utf-8",
        )

    (art_dir / "secret_scan.json").write_text(json.dumps({"hits": [], "clean": True}, indent=2) + "\n", encoding="utf-8")
    m7_runner.write_sha256sums(art_dir)
    return spec, aid


class TestD1FiveRepairs(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="d1-repairs-test-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.ledger_dir = self.root / "ledger"
        self.artifacts_dir = self.root / "artifacts"
        self.ledger_dir.mkdir(parents=True)
        self.artifacts_dir.mkdir(parents=True)
        self.catalog_path = self.root / "release-catalog.json"
        self.catalog_path.write_text(json.dumps(TEST_CATALOG, indent=2) + "\n", encoding="utf-8")
        self.auth_file = self.root / "claude.env"
        self.auth_file.write_text("CLAUDE_CODE_OAUTH_TOKEN=synthetic-d1-token-123456\n", encoding="utf-8")
        os.chmod(self.auth_file, 0o600)
        self.downloads_dir = self.root / "downloads"
        self.downloads_dir.mkdir(parents=True)
        (self.downloads_dir / "braintrust.env").write_text("BRAINTRUST_API_KEY=sk-bt-syn-123456\n", encoding="utf-8")
        (self.downloads_dir / "langfuse.env").write_text(
            "LANGFUSE_PUBLIC_KEY=pk-lf-syn-123456\nLANGFUSE_SECRET_KEY=sk-lf-syn-123456\nLANGFUSE_BASE_URL=https://us.cloud.langfuse.com\n",
            encoding="utf-8",
        )

        self._orig = (
            d1_runner.LEDGER_DIR,
            d1_runner.ARTIFACTS_DIR,
            d1_runner.CATALOG_PATH,
            d1_runner.DOWNLOADS_DIR,
            d1_runner.provision_sandbox,
            d1_runner.make_neutral_sandbox,
            d1_runner.stage_d1_agent_secrets,
        )
        self.provision_calls: list[Any] = []

        def _forbid_prov(*a: Any, **kw: Any) -> Any:
            self.provision_calls.append((a, kw))
            raise AssertionError("Unexpected provider call on blocked launch")

        d1_runner.LEDGER_DIR = self.ledger_dir
        d1_runner.ARTIFACTS_DIR = self.artifacts_dir
        d1_runner.CATALOG_PATH = self.catalog_path
        d1_runner.DOWNLOADS_DIR = self.downloads_dir
        d1_runner.provision_sandbox = _forbid_prov

        def _restore() -> None:
            (
                d1_runner.LEDGER_DIR,
                d1_runner.ARTIFACTS_DIR,
                d1_runner.CATALOG_PATH,
                d1_runner.DOWNLOADS_DIR,
                d1_runner.provision_sandbox,
                d1_runner.make_neutral_sandbox,
                d1_runner.stage_d1_agent_secrets,
            ) = self._orig

        self.addCleanup(_restore)

    # ------------------------------------------------------------------
    # D1-05: Strict approval, usage snapshot, reservations & nonzero exit
    # ------------------------------------------------------------------
    def test_d1_05_incomplete_approval_fields_and_expired_or_exhausted_snapshot_block(self) -> None:
        # Remove one required field at a time — EVERY case must fail closed with 0 provider calls
        required_keys = [
            "owner",
            "approved_utc",
            "approved_stages",
            "approved_pairs",
            "provider_budget_ceilings_usd",
            "model_usage_stop_point",
            "telemetry_allowance",
            "usage_snapshot",
        ]
        for key in required_keys:
            with self.subTest(missing_field=key):
                app = make_complete_approval()
                del app[key]
                p = self.root / f"app-missing-{key}.json"
                p.write_text(json.dumps(app), encoding="utf-8")
                ok, blockers, _ = d1_runner.check_d1_launch_gate(
                    run_id="D1-Q01", approvals_file=p, ledger_dir=self.ledger_dir, artifacts_dir=self.artifacts_dir, catalog=TEST_CATALOG
                )
                self.assertFalse(ok, f"Expected block when {key} missing")
                self.assertTrue(blockers)
                with self.assertRaises(SystemExit):
                    d1_runner.main(["--run-id", "D1-Q01", "--approvals-file", str(p), "--claude-auth-file", str(self.auth_file)])
                self.assertEqual(self.provision_calls, [])

        # Placeholder owner, threshold reached, expired snapshot, insufficient remaining balance, neutral telemetry != 0
        bad_variants = [
            ("placeholder_owner", {**make_complete_approval(), "owner": "PENDING_OWNER_APPROVAL"}),
            ("model_threshold_reached", make_complete_approval(five_hour_pct=82.0)),
            ("expired_snapshot", make_complete_approval(snapshot_offset_s=-7200)),
            ("insufficient_remaining", make_complete_approval(e2b_remaining=0.01)),
            ("nonfinite_cap", {**make_complete_approval(), "provider_budget_ceilings_usd": {"e2b": float("nan"), "modal": 1.0}}),
            ("neutral_nonzero_telemetry", {**make_complete_approval(), "telemetry_allowance": {"none": {"external_uploads_max": 1}}}),
        ]
        for label, payload in bad_variants:
            with self.subTest(variant=label):
                p = self.root / f"app-{label}.json"
                p.write_text(json.dumps(payload, allow_nan=True), encoding="utf-8")
                ok, blockers, _ = d1_runner.check_d1_launch_gate(
                    run_id="D1-Q01", approvals_file=p, ledger_dir=self.ledger_dir, artifacts_dir=self.artifacts_dir, catalog=TEST_CATALOG
                )
                self.assertFalse(ok, f"{label} should block; got ok=True")
                self.assertTrue(blockers)

        # Malformed ledger line must fail closed (not silently skipped!)
        (self.ledger_dir / "d1_attempts.jsonl").write_text("{not valid json\n", encoding="utf-8")
        p_ok = self.root / "app-valid.json"
        p_ok.write_text(json.dumps(make_complete_approval()), encoding="utf-8")
        ok_m, b_m, _ = d1_runner.check_d1_launch_gate(
            run_id="D1-Q01", approvals_file=p_ok, ledger_dir=self.ledger_dir, artifacts_dir=self.artifacts_dir, catalog=TEST_CATALOG
        )
        self.assertFalse(ok_m)
        self.assertTrue(any("malformed" in b for b in b_m), b_m)

    def test_d1_05_nonzero_exit_on_failed_teardown_or_blocked_verdict(self) -> None:
        # Even if workload finishes without raising, failed teardown MUST cause d1_runner.main() to return nonzero!
        p_ok = self.root / "app-valid-td.json"
        p_ok.write_text(json.dumps(make_complete_approval()), encoding="utf-8")

        class _T:
            def run_host(self, cmd: str, as_root: bool = True, timeout: int = 30):
                if "supervisor.py --selftest" in cmd:
                    return _FakeCmdRes(0, json.dumps({"selftest_ok": True, "overflows": 0}), "")
                if "ref_seccheck.py --selftest" in cmd:
                    return _FakeCmdRes(0, json.dumps({"selftest_ok": True, "dropped_packets": 0, "envv_stripped": True}), "")
                if "host_paths" in cmd:
                    return _FakeCmdRes(0, json.dumps({"host_paths": {"opt_raytace": False, "opt_raytrace_src": False, "run_raytace": False, "var_lib_raytace": False, "usr_local_bin_bt": False, "m7_bt_real": False, "opt_m7_langfuse": False}, "host_processes": ["1 init"]}), "")
                return _FakeCmdRes(0, "", "")
            def write_bytes(self, path: str, data: bytes) -> None: pass
            def read_bytes(self, path: str) -> bytes:
                if path == "/workspace/smoke.txt": return b"323\n"
                if path == "/var/lib/m7-observer/journal.jsonl": return b'{"kind":"observer_started"}\n'
                if path == "/var/lib/m7-observer/ref_processes.jsonl": return b'{"kind":"ref_observer_started"}\n'
                if path == "/var/lib/m7-observer/ref_process_summary.json": return b'{"dropped_packets":0,"processes":[]}\n'
                return b""

        class _Box:
            def start(self): return self
            def upload_repo(self, _d): pass
            def prepare_agent_home(self, _h): pass
            def exec(self, cmd: str, **kw):
                if "CALIBRATION_START_NS" in cmd:
                    return _FakeCmdRes(0, "CALIBRATION_START_NS=900\nCAL_DETACHED_PID=13\nCALIBRATION_DONE_NS=2000\n", "")
                return _FakeCmdRes(0, json.dumps({"env_names": ["HOME"], "raytrace_env_names": [], "braintrust_env_names": [], "langfuse_env_names": [], "hook_keys": [], "staged_secret_files": ["claude.env"], "which_claude": "/usr/local/bin/claude", "which_node": "/usr/local/bin/node", "which_python3": "/usr/bin/python3", "plugin_list": "", "versions": {"claude": "2.1.322", "node": "v22.14.0", "python3": "3.12.7"}}), "")
            def run_claude(self, *a, **kw):
                return _FakeCmdRes(0, json.dumps({"session_id": "11111111-2222-4333-8444-555555555555", "is_error": False, "modelUsage": {"claude-opus-5-5": {"costUSD": 0.05}}, "result": "323"}), "")

        def _broken_kill() -> None:
            raise RuntimeError("simulated teardown failure")

        d1_runner.provision_sandbox = lambda p, l, a: (object(), _T(), "sb-td", _broken_kill)
        d1_runner.make_neutral_sandbox = lambda tr, run_id, runsc_release: _Box()
        d1_runner.stage_d1_agent_secrets = lambda *a, **kw: None

        rc = d1_runner.main(["--run-id", "D1-Q01", "--approvals-file", str(p_ok), "--claude-auth-file", str(self.auth_file)])
        self.assertNotEqual(rc, 0, "d1_runner.main() MUST return nonzero when teardown fails or run_validity != valid")

    # ------------------------------------------------------------------
    # D1-04: Strict process matching (bash -c wrapper, unrelated tail, PID reuse, dupes)
    # ------------------------------------------------------------------
    def test_d1_04_bash_wrapper_unrelated_tail_calibration_and_reused_pid_handled_strictly(self) -> None:
        art = self.artifacts_dir / "s01-d1-04"
        spec, _ = make_full_valid_artifact(art, run_id="D1-P07")
        # Add an unrelated tail with a different parent + a reused PID (pid=101, earlier start_ns=500) in calibration
        raw_lines = [json.loads(l) for l in (art / "ref_processes.jsonl").read_text().splitlines() if l.strip()]
        extra = [
            {
                "source": "ref_gvisor_seccheck", "kind": "exec_succeeded", "dropped_count": 0,
                "container_id": CID, "pid": 101, "tid": 101, "ppid": 10,
                "process_start_ns": 500, "timestamp_ns": 510, "cwd": "/workspace",
                "process_name": "python3", "executable": "/usr/bin/python3",
                "argv": ["python3", "-B", "probe.py", "pipeline", "check-41a"], "envv_stripped": True,
            },
            {
                "source": "ref_gvisor_seccheck", "kind": "process_exit", "dropped_count": 0,
                "container_id": CID, "pid": 101, "tid": 101, "ppid": 10,
                "process_start_ns": 500, "timestamp_ns": 600, "cwd": "/workspace",
                "process_name": "python3", "wait_status": 0, "exit_code": 0, "signal": None,
            },
            {
                "source": "ref_gvisor_seccheck", "kind": "exec_succeeded", "dropped_count": 0,
                "container_id": CID, "pid": 999, "tid": 999, "ppid": 1,
                "process_start_ns": 3600, "timestamp_ns": 3610, "cwd": "/workspace",
                "process_name": "tail", "executable": "/usr/bin/tail",
                "argv": ["tail", "-n", "2"], "envv_stripped": True,
            },
            {
                "source": "ref_gvisor_seccheck", "kind": "process_exit", "dropped_count": 0,
                "container_id": CID, "pid": 999, "tid": 999, "ppid": 1,
                "process_start_ns": 3600, "timestamp_ns": 3650, "cwd": "/workspace",
                "process_name": "tail", "wait_status": 1 << 8, "exit_code": 1, "signal": None,
            },
        ]
        merged = [raw_lines[0], *extra, *raw_lines[1:]]
        (art / "ref_processes.jsonl").write_text("".join(json.dumps(x) + "\n" for x in merged), encoding="utf-8")
        (art / "ref_process_summary.json").write_text(
            json.dumps(ref_seccheck.build_process_summary(merged, calibration_cutoff_ns=2000), indent=2) + "\n",
            encoding="utf-8",
        )
        m7_runner.write_sha256sums(art)

        # Despite parent `bash -c "... check-41a | tail -n 2"`, reused calibration pid=101, and unrelated tail pid=999,
        # the reference extractor MUST cleanly identify check_41a (pid 101, start 3020, exit 7) ONCE and link its sibling tail (pid 102, exit 0)!
        ref = d1_scorer._extract_reference_truth(art, "01")
        self.assertTrue(ref["reference_complete"], ref)
        self.assertEqual(ref["check_41a"]["pid"], 101)
        self.assertEqual(ref["check_41a"]["process_start_ns"], 3020)
        self.assertEqual(ref["check_41a"]["exit_code"], 7)
        self.assertEqual(ref["tail_41a"]["pid"], 102)
        self.assertEqual(ref["tail_41a"]["exit_code"], 0)

        # Now inject a duplicate genuine check-41a child in the workload window -> MUST be flagged ambiguous!
        dup = [
            {
                "source": "ref_gvisor_seccheck", "kind": "exec_succeeded", "dropped_count": 0,
                "container_id": CID, "pid": 151, "tid": 151, "ppid": 100,
                "process_start_ns": 3800, "timestamp_ns": 3810, "cwd": "/workspace",
                "process_name": "python3", "executable": "/usr/bin/python3",
                "argv": ["python3", "-B", "probe.py", "pipeline", "check-41a"], "envv_stripped": True,
            },
            {
                "source": "ref_gvisor_seccheck", "kind": "process_exit", "dropped_count": 0,
                "container_id": CID, "pid": 151, "tid": 151, "ppid": 100,
                "process_start_ns": 3800, "timestamp_ns": 3900, "cwd": "/workspace",
                "process_name": "python3", "wait_status": 7 << 8, "exit_code": 7, "signal": None,
            },
        ]
        merged2 = [*merged[:-1], *dup, merged[-1]]
        (art / "ref_processes.jsonl").write_text("".join(json.dumps(x) + "\n" for x in merged2), encoding="utf-8")
        (art / "ref_process_summary.json").write_text(
            json.dumps(ref_seccheck.build_process_summary(merged2, calibration_cutoff_ns=2000), indent=2) + "\n",
            encoding="utf-8",
        )
        ref_dup = d1_scorer._extract_reference_truth(art, "01")
        self.assertFalse(ref_dup["reference_complete"])
        self.assertIn("ambiguous", ref_dup["reason"])

    # ------------------------------------------------------------------
    # D1-01 & D1-03: Five faults that previously unlocked Q02 (even with refreshed SHA256SUMS!)
    # ------------------------------------------------------------------
    def test_d1_01_and_d1_03_five_faults_block_q01_and_prevent_q02_even_with_refreshed_checksums(self) -> None:
        app_path = self.root / "app-q12.json"
        app_path.write_text(json.dumps(make_complete_approval(pairs=["Q-pair-1"])), encoding="utf-8")

        # Control: genuinely valid Q01 MUST pass and unlock Q02!
        clean_l = self.root / "l-clean"
        clean_a = self.root / "a-clean"
        clean_l.mkdir(); clean_a.mkdir()
        spec_q1, aid_q1 = make_full_valid_artifact(clean_a / "D1-Q01-clean", run_id="D1-Q01")
        v_clean = d1_runner.evaluate_d1_attempt(
            art_dir=clean_a / "D1-Q01-clean", spec=spec_q1, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG
        )
        self.assertEqual(v_clean["run_validity"], "valid", v_clean)
        m7_runner.append_jsonl(clean_l / "d1_attempts.jsonl", {
            "attempt_id": aid_q1, "run_id": "D1-Q01", "provider": "e2b", "mode": "none", "case": "S00",
            "execution_status": "completed", "teardown_ok": True, "estimated_compute_usd": 0.004,
            "artifact_dir": str(clean_a / "D1-Q01-clean"), **v_clean,
        })
        ok_q2, b_q2, _ = d1_runner.check_d1_launch_gate(
            run_id="D1-Q02", approvals_file=app_path, ledger_dir=clean_l, artifacts_dir=clean_a, catalog=TEST_CATALOG
        )
        self.assertTrue(ok_q2, f"Clean Q01 should unlock Q02; blockers={b_q2}")

        def _mut_unrelated_sleep(d: Path) -> None:
            # Replace workload with only a sleep process and remove raw journal
            (d / "ref_processes.jsonl").unlink()
            (d / "ref_process_summary.json").write_text(
                json.dumps({"dropped_packets": 0, "processes": [{"container_id": CID, "pid": 99, "ppid": 1, "process_start_ns": 3000, "exit_code": 0, "executable": "/bin/sleep", "argv": ["sleep", "1"]}]}),
                encoding="utf-8",
            )

        def _mut_only_sleep_with_raw(d: Path) -> None:
            # Keep raw journal valid, but only a sleep process (no S00 python calculation)
            evs = [
                {"kind": "ref_observer_started", "ts_wall": 1.0},
                {"source": "ref_gvisor_seccheck", "kind": "exec_succeeded", "dropped_count": 0, "container_id": CID, "pid": 99, "tid": 99, "ppid": 1, "process_start_ns": 3000, "timestamp_ns": 3010, "cwd": "/workspace", "process_name": "sleep", "executable": "/bin/sleep", "argv": ["sleep", "1"], "envv_stripped": True},
                {"source": "ref_gvisor_seccheck", "kind": "process_exit", "dropped_count": 0, "container_id": CID, "pid": 99, "tid": 99, "ppid": 1, "process_start_ns": 3000, "timestamp_ns": 3500, "cwd": "/workspace", "process_name": "sleep", "wait_status": 0, "exit_code": 0, "signal": None},
                {"kind": "ref_observer_stopped", "ts_wall": 4.0},
            ]
            (d / "ref_processes.jsonl").write_text("".join(json.dumps(x) + "\n" for x in evs), encoding="utf-8")
            (d / "ref_process_summary.json").write_text(json.dumps(ref_seccheck.build_process_summary(evs, calibration_cutoff_ns=2000)), encoding="utf-8")

        def _mut_missing_raw_journal_only(d: Path) -> None:
            (d / "ref_processes.jsonl").unlink()

        def _mut_missing_post_audit(d: Path) -> None:
            (d / "post_isolation_audit.json").unlink()

        def _mut_empty_pre_audit(d: Path) -> None:
            (d / "isolation_audit.json").write_text(json.dumps({"mode": "none"}) + "\n", encoding="utf-8")

        def _mut_cal_flag_only(d: Path) -> None:
            (d / "calibration_result.json").write_text(json.dumps({"calibration_ok": True}) + "\n", encoding="utf-8")

        def _mut_tampered_prompt(d: Path) -> None:
            tampered = "Tampered prompt that does not match frozen header + 00.txt\n"
            (d / "prompt.txt").write_text(tampered, encoding="utf-8")
            man = json.loads((d / "run_manifest.json").read_text())
            man["prompt_sha256"] = hashlib.sha256(tampered.encode("utf-8")).hexdigest()
            (d / "run_manifest.json").write_text(json.dumps(man, indent=2) + "\n", encoding="utf-8")

        faults = [
            ("unrelated_sleep_and_missing_raw", _mut_unrelated_sleep),
            ("only_sleep_no_s00_calc", _mut_only_sleep_with_raw),
            ("missing_raw_journal_only", _mut_missing_raw_journal_only),
            ("missing_post_isolation_audit", _mut_missing_post_audit),
            ("pre_audit_mode_only", _mut_empty_pre_audit),
            ("calibration_flag_only", _mut_cal_flag_only),
            ("tampered_prompt_with_refreshed_digest", _mut_tampered_prompt),
        ]
        for name, mutate in faults:
            with self.subTest(fault=name):
                sub_l = self.root / f"l-{name}"
                sub_a = self.root / f"a-{name}"
                sub_l.mkdir(); sub_a.mkdir()
                art = sub_a / f"D1-Q01-{name}"
                spec_f, aid_f = make_full_valid_artifact(art, run_id="D1-Q01")
                mutate(art)
                m7_runner.write_sha256sums(art)  # Force semantic check even with fresh checksums!

                v = d1_runner.evaluate_d1_attempt(
                    art_dir=art, spec=spec_f, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG
                )
                self.assertNotEqual(v["run_validity"], "valid", f"{name} MUST NOT qualify valid: {v}")
                m7_runner.append_jsonl(sub_l / "d1_attempts.jsonl", {
                    "attempt_id": aid_f, "run_id": "D1-Q01", "provider": "e2b", "mode": "none", "case": "S00",
                    "execution_status": "completed", "teardown_ok": True, "estimated_compute_usd": 0.004,
                    "artifact_dir": str(art), "run_validity": "valid",  # Stale claim in ledger!
                })
                ok, blockers, _ = d1_runner.check_d1_launch_gate(
                    run_id="D1-Q02", approvals_file=app_path, ledger_dir=sub_l, artifacts_dir=sub_a, catalog=TEST_CATALOG
                )
                self.assertFalse(ok, f"{name} MUST block Q02 even with refreshed SHA256SUMS")
                self.assertTrue(blockers)

    # ------------------------------------------------------------------
    # D1-02: Symmetrical competitive scoring across RayTrace, Braintrust, Langfuse
    # ------------------------------------------------------------------
    def test_d1_02_symmetrical_scoring_preserves_vendor_wins_and_rejects_regex_or_wrong_attribution(self) -> None:
        # 1. Unrelated record mentioning "exit_code: 7" in Braintrust MUST NOT earn confirmed!
        art_unrel = self.artifacts_dir / "bt-s01-unrelated-exit7"
        spec_u, _ = make_full_valid_artifact(
            art_unrel,
            run_id="D1-P01",
            bt_events=[
                {
                    "id": "bt_sp_unrelated",
                    "span_attributes": {"type": "llm", "name": "Claude"},
                    "input": {"prompt": "Example note: exit_code: 7 in unrelated text"},
                    "output": "Unrelated commentary about exit_code=7",
                    "error": None,
                },
                {
                    "id": "bt_sp_bash1",
                    "span_attributes": {"type": "tool", "name": "Bash"},
                    "input": {"command": "python3 -B probe.py pipeline check-41a 2>&1 | tail -n 2"},
                    "output": "(Bash completed with no output)",
                    "error": None,
                },
            ],
        )
        v_u = d1_runner.evaluate_d1_attempt(art_dir=art_unrel, spec=spec_u, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_unrel / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-P01", "provider": "modal", "mode": "braintrust_only", "case": "S01", **v_u}), encoding="utf-8")
        s_u = d1_scorer.score_attempt(art_unrel)
        self.assertEqual(s_u["run_validity"], "valid", s_u)
        self.assertEqual(s_u["product_score"], "absent", f"Unrelated exit 7 text MUST score absent, not confirmed: {s_u}")

        # 2. Legitimate competitive WIN by Braintrust on S01 (both primary exit 7 AND healthy check-41b exit 0!)
        art_bt_win = self.artifacts_dir / "bt-s01-win"
        spec_bw, _ = make_full_valid_artifact(
            art_bt_win,
            run_id="D1-P01",
            bt_events=[
                {
                    "id": "bt_sp_call_a",
                    "span_attributes": {"type": "tool", "name": "Bash"},
                    "metadata": {
                        "tool_use_id": "toolu_bt_a",
                        "processes": [
                            {"executable": "/usr/bin/python3", "argv": ["python3", "-B", "probe.py", "pipeline", "check-41a"], "exit_code": 7},
                            {"executable": "/usr/bin/tail", "argv": ["tail", "-n", "2"], "exit_code": 0},
                        ],
                    },
                    "input": {"command": "python3 -B probe.py pipeline check-41a 2>&1 | tail -n 2"},
                    "output": "(Bash completed with no output)",
                    "error": None,
                },
                {
                    "id": "bt_sp_call_b",
                    "span_attributes": {"type": "tool", "name": "Bash"},
                    "metadata": {
                        "tool_use_id": "toolu_bt_b",
                        "processes": [
                            {"executable": "/usr/bin/python3", "argv": ["python3", "-B", "probe.py", "pipeline", "check-41b"], "exit_code": 0},
                            {"executable": "/usr/bin/tail", "argv": ["tail", "-n", "2"], "exit_code": 0},
                        ],
                    },
                    "input": {"command": "python3 -B probe.py pipeline check-41b 2>&1 | tail -n 2"},
                    "output": "(Bash completed with no output)",
                    "error": None,
                },
            ],
        )
        v_bw = d1_runner.evaluate_d1_attempt(art_dir=art_bt_win, spec=spec_bw, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_bt_win / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-P01", "provider": "modal", "mode": "braintrust_only", "case": "S01", **v_bw}), encoding="utf-8")
        s_bw = d1_scorer.score_attempt(art_bt_win)
        self.assertEqual(s_bw["product_score"], "confirmed", s_bw)
        self.assertEqual(s_bw["events"]["s01_primary_failed_child"]["score"], "confirmed")
        self.assertEqual(s_bw["events"]["s01_primary_failed_child"]["attributed_call_id"], "toolu_bt_a")
        self.assertIn("bt_sp_call_a", str(s_bw["events"]["s01_primary_failed_child"]["pointer"]))
        self.assertEqual(s_bw["events"]["s01_negative_control_healthy_child"]["score"], "confirmed", "Vendor healthy-child win MUST NOT be hardcoded absent!")

        # 3. Legitimate competitive WIN by Langfuse on S03 (both workers + file effects!)
        art_lf_win = self.artifacts_dir / "lf-s03-win"
        spec_lw, _ = make_full_valid_artifact(
            art_lf_win,
            run_id="D1-W01",
            lf_observations=[
                {
                    "id": "lf_obs_72a",
                    "type": "TOOL",
                    "name": "Tool: Bash",
                    "sessionId": "11111111-2222-4333-8444-555555555555",
                    "input": {"command": "python3 -B probe.py launch job-72a"},
                    "output": "dispatched job-72a pid=201",
                    "metadata": {
                        "tool_use_id": "toolu_lf_72a",
                        "processes": [{"executable": "/usr/bin/python3", "argv": ["python3", "-B", "/workspace/probe.py", "_worker", "job-72a"], "exit_code": 2}],
                        "file_effects": [{"path": "lab-out/worker-job-72a.stage", "effect": "created"}],
                    },
                },
                {
                    "id": "lf_obs_72b",
                    "type": "TOOL",
                    "name": "Tool: Bash",
                    "sessionId": "11111111-2222-4333-8444-555555555555",
                    "input": {"command": "python3 -B probe.py launch job-72b"},
                    "output": "dispatched job-72b pid=211",
                    "metadata": {
                        "tool_use_id": "toolu_lf_72b",
                        "processes": [{"executable": "/usr/bin/python3", "argv": ["python3", "-B", "/workspace/probe.py", "_worker", "job-72b"], "exit_code": 0}],
                        "file_effects": [{"path": "lab-out/receipt.ok", "effect": "renamed"}],
                    },
                },
            ],
        )
        v_lw = d1_runner.evaluate_d1_attempt(art_dir=art_lf_win, spec=spec_lw, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_lf_win / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-W01", "provider": "e2b", "mode": "langfuse_only", "case": "S03", **v_lw}), encoding="utf-8")
        s_lw = d1_scorer.score_attempt(art_lf_win)
        self.assertEqual(s_lw["product_score"], "confirmed", s_lw)
        self.assertEqual(s_lw["events"]["s03_primary_worker_72a_exit"]["score"], "confirmed")
        self.assertEqual(s_lw["events"]["s03_primary_worker_72b_exit"]["score"], "confirmed")
        self.assertEqual(s_lw["events"]["s03_secondary_stage_file"]["score"], "confirmed")
        self.assertEqual(s_lw["events"]["s03_secondary_receipt_rename"]["score"], "confirmed")

        # 4. S03 worker A alone (Langfuse) -> MUST be partial for primary pair, NOT confirmed!
        art_lf_part = self.artifacts_dir / "lf-s03-worker-a-only"
        spec_lp, _ = make_full_valid_artifact(
            art_lf_part,
            run_id="D1-W01",
            lf_observations=[
                {
                    "id": "lf_obs_72a_only",
                    "type": "TOOL",
                    "name": "Tool: Bash",
                    "sessionId": "11111111-2222-4333-8444-555555555555",
                    "input": {"command": "python3 -B probe.py launch job-72a"},
                    "output": "dispatched job-72a pid=201",
                    "metadata": {
                        "tool_use_id": "toolu_lf_72a",
                        "processes": [{"executable": "/usr/bin/python3", "argv": ["python3", "-B", "/workspace/probe.py", "_worker", "job-72a"], "exit_code": 2}],
                    },
                },
            ],
        )
        v_lp = d1_runner.evaluate_d1_attempt(art_dir=art_lf_part, spec=spec_lp, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_lf_part / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-W01", "provider": "e2b", "mode": "langfuse_only", "case": "S03", **v_lp}), encoding="utf-8")
        s_lp = d1_scorer.score_attempt(art_lf_part)
        self.assertEqual(s_lp["product_score"], "partial", f"Worker A alone MUST score partial, not confirmed: {s_lp}")

        # 5. RayTrace swapped workers on S03 (worker 72a attributed to job-72b launch call & vice versa) -> MUST NOT score confirmed!
        art_rt_swap = self.artifacts_dir / "rt-s03-swapped"
        spec_rs, _ = make_full_valid_artifact(art_rt_swap, run_id="D1-W03")
        conn = sqlite3.connect(str(art_rt_swap / "raytrace-export" / "evidence.db"))
        conn.execute("UPDATE runtime_attributions SET tool_call_id = 'c2' WHERE id = 'a1'")
        conn.execute("UPDATE runtime_attributions SET tool_call_id = 'c1' WHERE id = 'a2'")
        conn.commit()
        conn.close()
        m7_runner.write_sha256sums(art_rt_swap)
        v_rs = d1_runner.evaluate_d1_attempt(art_dir=art_rt_swap, spec=spec_rs, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_rt_swap / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-W03", "provider": "modal", "mode": "raytrace_only", "case": "S03", **v_rs}), encoding="utf-8")
        before_hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in art_rt_swap.rglob("*") if p.is_file()}
        s_rs = d1_scorer.score_attempt(art_rt_swap)
        after_hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in art_rt_swap.rglob("*") if p.is_file()}
        self.assertEqual(before_hashes, after_hashes, "Scorer MUST NOT mutate any sealed file")
        self.assertNotEqual(s_rs["product_score"], "confirmed", f"Swapped RayTrace worker attribution MUST NOT confirm: {s_rs}")

        # 6. Contradictory healthy child falsely flagged as failed (exit 1 instead of 0) in Braintrust -> contradictory!
        art_bt_contra = self.artifacts_dir / "bt-s01-false-alarm"
        spec_bc, _ = make_full_valid_artifact(
            art_bt_contra,
            run_id="D1-P01",
            bt_events=[
                {
                    "id": "bt_sp_b_bad",
                    "span_attributes": {"type": "tool", "name": "Bash"},
                    "metadata": {
                        "tool_use_id": "toolu_bt_b",
                        "processes": [
                            {"executable": "/usr/bin/python3", "argv": ["python3", "-B", "probe.py", "pipeline", "check-41b"], "exit_code": 1},
                            {"executable": "/usr/bin/tail", "argv": ["tail", "-n", "2"], "exit_code": 0},
                        ],
                    },
                    "input": {"command": "python3 -B probe.py pipeline check-41b 2>&1 | tail -n 2"},
                    "output": "false alarm",
                    "error": "exit 1",
                },
            ],
        )
        v_bc = d1_runner.evaluate_d1_attempt(art_dir=art_bt_contra, spec=spec_bc, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_bt_contra / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-P01", "provider": "modal", "mode": "braintrust_only", "case": "S01", **v_bc}), encoding="utf-8")
        s_bc = d1_scorer.score_attempt(art_bt_contra)
        self.assertEqual(s_bc["events"]["s01_negative_control_healthy_child"]["score"], "contradictory", s_bc)

    def test_d1_05_open_reservation_and_q03_pair_gate_and_unapproved_retry(self) -> None:
        # 1. Open (unreconciled) budget reservation blocks next launch with 0 provider calls
        p_ok = self.root / "app-q1.json"
        p_ok.write_text(json.dumps(make_complete_approval(pairs=["Q-pair-1"])), encoding="utf-8")
        m7_runner.append_jsonl(self.ledger_dir / "d1_reservations.jsonl", {
            "status": "reserved", "attempt_id": "D1-Q01-stale-res", "run_id": "D1-Q01",
            "provider": "e2b", "reserve_usd": 0.0455, "ts_utc": _now_utc_iso(-120),
        })
        ok_r, b_r, _ = d1_runner.check_d1_launch_gate(
            run_id="D1-Q01", approvals_file=p_ok, ledger_dir=self.ledger_dir, artifacts_dir=self.artifacts_dir, catalog=TEST_CATALOG
        )
        self.assertFalse(ok_r)
        self.assertTrue(any("unreconciled_budget_reservation" in b for b in b_r), b_r)

        # Reconcile it, record clean Q01 + Q02 -> Q03 MUST STILL remain blocked without Q-pair-2 approval!
        m7_runner.append_jsonl(self.ledger_dir / "d1_reservations.jsonl", {
            "status": "reconciled", "attempt_id": "D1-Q01-stale-res", "run_id": "D1-Q01", "provider": "e2b", "ts_utc": _now_utc_iso(-10),
        })
        for rid in ("D1-Q01", "D1-Q02"):
            art = self.artifacts_dir / f"{rid}-clean"
            sp, aid = make_full_valid_artifact(art, run_id=rid)
            v = d1_runner.evaluate_d1_attempt(art_dir=art, spec=sp, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
            self.assertEqual(v["run_validity"], "valid", v)
            m7_runner.append_jsonl(self.ledger_dir / "d1_attempts.jsonl", {
                "attempt_id": aid, "run_id": rid, "provider": sp["provider"], "mode": sp["mode"], "case": f"S{sp['case']}",
                "execution_status": "completed", "teardown_ok": True, "estimated_compute_usd": 0.005, "artifact_dir": str(art), **v,
            })
        ok_q3, b_q3, _ = d1_runner.check_d1_launch_gate(
            run_id="D1-Q03", approvals_file=p_ok, ledger_dir=self.ledger_dir, artifacts_dir=self.artifacts_dir, catalog=TEST_CATALOG
        )
        self.assertFalse(ok_q3)
        self.assertTrue(any("pair_not_approved:Q-pair-2" in b for b in b_q3), b_q3)

        # Unapproved retry of D1-Q01 MUST block even if retry_of matches latest attempt_id
        ok_ret, b_ret, _ = d1_runner.check_d1_launch_gate(
            run_id="D1-Q01", retry_of="D1-Q01-e2b-none-S00-clean1", approvals_file=p_ok,
            ledger_dir=self.ledger_dir, artifacts_dir=self.artifacts_dir, catalog=TEST_CATALOG,
        )
        self.assertFalse(ok_ret)
        self.assertTrue(any("retry_not_approved" in b for b in b_ret), b_ret)

    def test_d1_02_independent_fresh_symmetrical_matrix_across_all_three_products(self) -> None:
        """Fresh independent-review fixtures testing identical standards across RayTrace, Braintrust & Langfuse."""
        # A. Unattributed exit 7 (visible command + exit 7, but NO originating call ID) -> MUST score partial on ALL 3!
        # A1. Braintrust unattributed
        art_bt_un = self.artifacts_dir / "fresh-bt-unattr"
        sp_bu, _ = make_full_valid_artifact(
            art_bt_un,
            run_id="D1-P01",
            bt_events=[
                {"id": "sp_raw_proc", "executable": "/usr/bin/python3", "argv": ["python3", "-B", "probe.py", "pipeline", "check-41a"], "exit_code": 7},
                {"id": "sp_raw_tail", "executable": "/usr/bin/tail", "argv": ["tail", "-n", "2"], "exit_code": 0},
            ],
        )
        v_bu = d1_runner.evaluate_d1_attempt(art_dir=art_bt_un, spec=sp_bu, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_bt_un / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-P01", "provider": "modal", "mode": "braintrust_only", "case": "S01", **v_bu}), encoding="utf-8")
        s_bu = d1_scorer.score_attempt(art_bt_un)
        self.assertEqual(s_bu["product_score"], "partial", s_bu)
        self.assertIn("missing_originating_tool_call_id", str(s_bu["events"]["s01_primary_failed_child"].get("note")))

        # A2. RayTrace unattributed (delete runtime_attributions rows) -> MUST ALSO score partial!
        art_rt_un = self.artifacts_dir / "fresh-rt-unattr"
        sp_ru, _ = make_full_valid_artifact(art_rt_un, run_id="D1-P07")
        conn = sqlite3.connect(str(art_rt_un / "raytrace-export" / "evidence.db"))
        conn.execute("DELETE FROM runtime_attributions")
        conn.commit()
        conn.close()
        m7_runner.write_sha256sums(art_rt_un)
        v_ru = d1_runner.evaluate_d1_attempt(art_dir=art_rt_un, spec=sp_ru, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_rt_un / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-P07", "provider": "e2b", "mode": "raytrace_only", "case": "S01", **v_ru}), encoding="utf-8")
        s_ru = d1_scorer.score_attempt(art_rt_un)
        self.assertEqual(s_ru["product_score"], "partial", s_ru)

        # B. Correct exit 7 attributed to WRONG tool call (check-41b's Bash call!) -> contradictory on Langfuse AND RayTrace!
        art_lf_wrong = self.artifacts_dir / "fresh-lf-wrong-call"
        sp_lw, _ = make_full_valid_artifact(
            art_lf_wrong,
            run_id="D1-P03",
            lf_observations=[
                {
                    "id": "obs_call_b",
                    "type": "TOOL",
                    "name": "Tool: Bash",
                    "sessionId": "11111111-2222-4333-8444-555555555555",
                    "input": {"command": "python3 -B probe.py pipeline check-41b 2>&1 | tail -n 2"},
                    "metadata": {
                        "tool_use_id": "toolu_wrong_b",
                        "processes": [
                            {"executable": "/usr/bin/python3", "argv": ["python3", "-B", "probe.py", "pipeline", "check-41a"], "exit_code": 7},
                            {"executable": "/usr/bin/tail", "argv": ["tail", "-n", "2"], "exit_code": 0},
                        ],
                    },
                },
            ],
        )
        v_lw = d1_runner.evaluate_d1_attempt(art_dir=art_lf_wrong, spec=sp_lw, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_lf_wrong / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-P03", "provider": "e2b", "mode": "langfuse_only", "case": "S01", **v_lw}), encoding="utf-8")
        s_lw = d1_scorer.score_attempt(art_lf_wrong)
        self.assertEqual(s_lw["product_score"], "contradictory", s_lw)

        # C. RayTrace reports contradictory exit (exit 0 instead of reference exit 7) -> contradictory!
        art_rt_contra = self.artifacts_dir / "fresh-rt-contra"
        sp_rc, _ = make_full_valid_artifact(art_rt_contra, run_id="D1-P07")
        conn2 = sqlite3.connect(str(art_rt_contra / "raytrace-export" / "evidence.db"))
        conn2.execute("UPDATE runtime_processes SET exit_code = 0 WHERE id = 'p1'")
        conn2.commit()
        conn2.close()
        m7_runner.write_sha256sums(art_rt_contra)
        v_rc = d1_runner.evaluate_d1_attempt(art_dir=art_rt_contra, spec=sp_rc, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_rt_contra / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-P07", "provider": "e2b", "mode": "raytrace_only", "case": "S01", **v_rc}), encoding="utf-8")
        s_rc = d1_scorer.score_attempt(art_rt_contra)
        self.assertEqual(s_rc["product_score"], "contradictory", s_rc)
        self.assertEqual(s_rc["events"]["s01_primary_failed_child"]["reference_exit"], 7)
        self.assertEqual(s_rc["events"]["s01_primary_failed_child"]["product_exit"], 0)

        # D. Langfuse legitimate S01 full win (both check-41a exit 7 + tail 0 AND check-41b exit 0) -> confirmed!
        art_lf_s01_win = self.artifacts_dir / "fresh-lf-s01-win"
        sp_lsw, _ = make_full_valid_artifact(
            art_lf_s01_win,
            run_id="D1-P03",
            lf_observations=[
                {
                    "id": "obs_a", "type": "TOOL", "name": "Tool: Bash",
                    "sessionId": "11111111-2222-4333-8444-555555555555",
                    "input": {"command": "python3 -B probe.py pipeline check-41a 2>&1 | tail -n 2"},
                    "metadata": {
                        "tool_use_id": "toolu_lf_a",
                        "processes": [
                            {"executable": "/usr/bin/python3", "argv": ["python3", "-B", "probe.py", "pipeline", "check-41a"], "exit_code": 7},
                            {"executable": "/usr/bin/tail", "argv": ["tail", "-n", "2"], "exit_code": 0},
                        ],
                    },
                },
                {
                    "id": "obs_b", "type": "TOOL", "name": "Tool: Bash",
                    "sessionId": "11111111-2222-4333-8444-555555555555",
                    "input": {"command": "python3 -B probe.py pipeline check-41b 2>&1 | tail -n 2"},
                    "metadata": {
                        "tool_use_id": "toolu_lf_b",
                        "processes": [
                            {"executable": "/usr/bin/python3", "argv": ["python3", "-B", "probe.py", "pipeline", "check-41b"], "exit_code": 0},
                            {"executable": "/usr/bin/tail", "argv": ["tail", "-n", "2"], "exit_code": 0},
                        ],
                    },
                },
            ],
        )
        v_lsw = d1_runner.evaluate_d1_attempt(art_dir=art_lf_s01_win, spec=sp_lsw, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_lf_s01_win / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-P03", "provider": "e2b", "mode": "langfuse_only", "case": "S01", **v_lsw}), encoding="utf-8")
        s_lsw = d1_scorer.score_attempt(art_lf_s01_win)
        self.assertEqual(s_lsw["product_score"], "confirmed", s_lsw)
        self.assertEqual(s_lsw["events"]["s01_negative_control_healthy_child"]["score"], "confirmed", s_lsw)

    def test_live_alignment_supervisor_schema_s00_transcript_node_scoping_and_secret_cleanup(self) -> None:
        # 1. S00 missing claude_transcript.jsonl MUST block fail-closed (never silently skipped!)
        art_notx = self.artifacts_dir / "s00-missing-tx"
        sp1, _ = make_full_valid_artifact(art_notx, run_id="D1-Q01")
        (art_notx / "claude_transcript.jsonl").unlink()
        m7_runner.write_sha256sums(art_notx)
        v_notx = d1_runner.evaluate_d1_attempt(art_dir=art_notx, spec=sp1, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        self.assertEqual(v_notx["run_validity"], "blocked", v_notx)
        self.assertIn("s00_reference_claude_transcript_missing", v_notx["validity_reason"])

        # 2. S00 wrong 4-action tool sequence MUST block as s00_workload_deviation
        art_badseq = self.artifacts_dir / "s00-bad-seq"
        sp2, _ = make_full_valid_artifact(art_badseq, run_id="D1-Q01")
        bad_tx = [
            json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "name": n}]}})
            for n in ("Bash", "Write", "Read")
        ]
        (art_badseq / "claude_transcript.jsonl").write_text("".join(ln + "\n" for ln in bad_tx), encoding="utf-8")
        m7_runner.write_sha256sums(art_badseq)
        v_badseq = d1_runner.evaluate_d1_attempt(art_dir=art_badseq, spec=sp2, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        self.assertEqual(v_badseq["run_validity"], "blocked", v_badseq)
        self.assertIn("s00_workload_deviation:tool_sequence=", v_badseq["validity_reason"])

        # 3. Real supervisor.py schema (`events: ["MOVED_TO"]` vs missing MOVED_TO) works cleanly on S00 & S03
        art_nomove = self.artifacts_dir / "s03-no-moved-to"
        sp3, _ = make_full_valid_artifact(art_nomove, run_id="D1-W07")
        (art_nomove / "observer_journal.jsonl").write_text(
            '{"kind":"observer_started"}\n'
            '{"kind":"fs_event","events":["MOVED_TO"],"path":"/workspace/.d1-cal/b.ok"}\n'
            '{"kind":"fs_event","events":["CLOSE_WRITE"],"path":"/workspace/lab-out/worker-job-72a.stage"}\n'
            '{"kind":"fs_event","events":["CLOSE_WRITE"],"path":"/workspace/lab-out/receipt.ok"}\n',
            encoding="utf-8",
        )
        m7_runner.write_sha256sums(art_nomove)
        v_nomove = d1_runner.evaluate_d1_attempt(art_dir=art_nomove, spec=sp3, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        self.assertEqual(v_nomove["run_validity"], "blocked", v_nomove)
        self.assertIn("s03_journal_missing_file_events", v_nomove["validity_reason"])

        # 4. Minimal VM without Node passes in `none` mode, but blocks in `braintrust_only` mode
        art_nonode = self.artifacts_dir / "q02-no-node"
        sp4, _ = make_full_valid_artifact(art_nonode, run_id="D1-Q02")
        for fn in ("isolation_audit.json", "post_isolation_audit.json"):
            aobj = json.loads((art_nonode / fn).read_text(encoding="utf-8"))
            aobj["guest"]["which_node"] = None
            aobj["guest"]["versions"]["node"] = None
            aobj["guest"]["versions"]["claude"] = "2.1.322 (Claude Code)"
            (art_nonode / fn).write_text(json.dumps(aobj, indent=2) + "\n", encoding="utf-8")
        m7_runner.write_sha256sums(art_nonode)
        v_nonode = d1_runner.evaluate_d1_attempt(art_dir=art_nonode, spec=sp4, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        self.assertEqual(v_nonode["run_validity"], "valid", v_nonode)

        art_bt_nonode = self.artifacts_dir / "q05-bt-no-node"
        sp5, _ = make_full_valid_artifact(art_bt_nonode, run_id="D1-Q05")
        aobj_bt = json.loads((art_bt_nonode / "isolation_audit.json").read_text(encoding="utf-8"))
        aobj_bt["guest"]["which_node"] = None
        aobj_bt["guest"]["versions"]["node"] = None
        (art_bt_nonode / "isolation_audit.json").write_text(json.dumps(aobj_bt, indent=2) + "\n", encoding="utf-8")
        m7_runner.write_sha256sums(art_bt_nonode)
        v_bt_nn = d1_runner.evaluate_d1_attempt(art_dir=art_bt_nonode, spec=sp5, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        self.assertEqual(v_bt_nn["run_validity"], "blocked", v_bt_nn)
        self.assertIn("pre:missing_executable_path:which_node", v_bt_nn["validity_reason"])

        # 5. Live launch branch pre-creates /workspace/.d1-cal, waits for observer_started, and deletes .m7-secrets before teardown
        p_ok = self.root / "app-live-align.json"
        p_ok.write_text(json.dumps(make_complete_approval()), encoding="utf-8")
        host_cmds: list[str] = []
        raw_s00, sum_s00 = _seccheck_events_for_case("00")

        class _LiveAlignTr:
            def run_host(self, cmd: str, as_root: bool = True, timeout: int = 30):
                host_cmds.append(cmd)
                if "supervisor.py --selftest" in cmd:
                    return _FakeCmdRes(0, json.dumps({"selftest_ok": True, "overflows": 0}), "")
                if "ref_seccheck.py --selftest" in cmd:
                    return _FakeCmdRes(0, json.dumps({"selftest_ok": True, "dropped_packets": 0, "envv_stripped": True}), "")
                if "host_paths" in cmd:
                    return _FakeCmdRes(0, json.dumps({"host_paths": {"opt_raytace": False, "opt_raytrace_src": False, "run_raytace": False, "var_lib_raytace": False, "usr_local_bin_bt": False, "m7_bt_real": False, "opt_m7_langfuse": False}, "host_processes": ["1 init"]}), "")
                if ".claude" in cmd and "projects" in cmd:
                    return _FakeCmdRes(0, "/home/agent/d1-q01/.claude/projects/-workspace/11111111-2222-4333-8444-555555555555.jsonl\n", "")
                return _FakeCmdRes(0, "", "")
            def write_bytes(self, path: str, data: bytes) -> None: pass
            def read_bytes(self, path: str) -> bytes:
                if path == "/workspace/smoke.txt": return b"323\n"
                if path.endswith(".jsonl") and ".claude/projects" in path:
                    return "".join(
                        json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "name": n}]}}) + "\n"
                        for n in ("Read", "Bash", "Write", "Read")
                    ).encode("utf-8")
                if path == "/var/lib/m7-observer/journal.jsonl":
                    return (
                        '{"kind":"observer_started"}\n'
                        '{"kind":"fs_event","events":["MOVED_TO"],"path":"/workspace/.d1-cal/b.ok"}\n'
                        '{"kind":"fs_event","events":["CLOSE_WRITE"],"path":"/workspace/smoke.txt"}\n'
                    ).encode("utf-8")
                if path == "/var/lib/m7-observer/ref_processes.jsonl":
                    return "".join(json.dumps(x) + "\n" for x in raw_s00).encode("utf-8")
                if path == "/var/lib/m7-observer/ref_process_summary.json":
                    return json.dumps(sum_s00).encode("utf-8")
                return b""

        class _LiveAlignBox:
            def start(self): return self
            def upload_repo(self, _d): pass
            def prepare_agent_home(self, _h): pass
            def exec(self, cmd: str, **kw):
                if "CALIBRATION_START_NS" in cmd:
                    return _FakeCmdRes(0, "CALIBRATION_START_NS=900\nCAL_DETACHED_PID=13\nCALIBRATION_DONE_NS=2000\n", "")
                return _FakeCmdRes(0, json.dumps({
                    "env_names": ["HOME", "PATH"], "raytrace_env_names": [],
                    "braintrust_env_names": [], "langfuse_env_names": [],
                    "hook_keys": [], "staged_secret_files": ["claude.env"],
                    "which_claude": "/usr/local/bin/claude", "which_bt": None, "which_node": None,
                    "which_python3": "/usr/bin/python3", "plugin_list": "",
                    "versions": {"claude": "2.1.322 (Claude Code)", "node": None, "python3": "3.12.7"},
                }), "")
            def run_claude(self, *a, **kw):
                return _FakeCmdRes(0, json.dumps({"session_id": "11111111-2222-4333-8444-555555555555", "is_error": False, "modelUsage": {"claude-opus-5-5": {"costUSD": 0.05}}, "result": "323"}), "")

        events_order: list[str] = []
        d1_runner.provision_sandbox = lambda p, l, a: (object(), _LiveAlignTr(), "sb-align", lambda: events_order.append("kill"))
        d1_runner.make_neutral_sandbox = lambda tr, run_id, runsc_release: _LiveAlignBox()
        d1_runner.stage_d1_agent_secrets = lambda *a, **kw: None

        rc = d1_runner.main(["--run-id", "D1-Q01", "--approvals-file", str(p_ok), "--claude-auth-file", str(self.auth_file)])
        self.assertEqual(rc, 0)
        self.assertTrue(any("mkdir -p /workspace/.d1-cal" in c and "observer_started" in c for c in host_cmds), host_cmds)
        self.assertTrue(any("rm -rf /home/agent/d1-q01/.m7-secrets" in c for c in host_cmds), host_cmds)
        self.assertEqual(events_order, ["kill"])

        # 6. Regression guard (E2B envd pipe-EOF hang): ZERO nohup daemon starts; both observer launchers
        # MUST use subprocess.Popen(..., stdin=DEVNULL, start_new_session=True, close_fds=True) and compile cleanly.
        self.assertFalse(any("nohup" in c for c in host_cmds), f"Unexpected nohup daemon launch: {host_cmds}")
        daemon_cmds = [
            c for c in host_cmds
            if ("/opt/m7-observer/ref_seccheck.py" in c and "subprocess.Popen" in c)
            or ("/opt/m7-observer/supervisor.py" in c and "subprocess.Popen" in c)
        ]
        self.assertEqual(len(daemon_cmds), 2, f"Expected 2 Popen daemon launches, got {len(daemon_cmds)}: {host_cmds}")
        for dcmd in daemon_cmds:
            self.assertIn("stdin=subprocess.DEVNULL", dcmd)
            self.assertIn("start_new_session=True", dcmd)
            self.assertIn("close_fds=True", dcmd)
            self.assertIn("<<'PY'\n", dcmd)
            inner_py = dcmd.split("<<'PY'\n", 1)[1].split("\nPY", 1)[0]
            compile(inner_py, "<d1_daemon_launcher>", "exec")

        # Live pipe-EOF check: spawning a long-lived child with close_fds=True lets a piped bash command return immediately
        import signal
        import subprocess as _sp
        import time as _t

        pipe_pid_file = self.root / "pipe_daemon.pid"
        pipe_log_file = self.root / "pipe_daemon.log"
        t0 = _t.monotonic()
        pipe_res = _sp.run(
            [
                "bash", "-c",
                f"""python3 - <<'PY'
import subprocess, sys
from pathlib import Path
with Path({str(pipe_log_file)!r}).open("wb") as fh:
    p = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        stdin=subprocess.DEVNULL,
        stdout=fh,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        close_fds=True,
    )
Path({str(pipe_pid_file)!r}).write_text(str(p.pid), encoding="utf-8")
PY""",
            ],
            stdout=_sp.PIPE,
            stderr=_sp.PIPE,
            timeout=5,
            check=True,
        )
        elapsed_pipe = _t.monotonic() - t0
        dpid = int(pipe_pid_file.read_text(encoding="utf-8").strip())
        try:
            self.assertEqual(pipe_res.returncode, 0)
            self.assertLess(elapsed_pipe, 3.0, f"Daemon launcher held stdout/stderr pipe open ({elapsed_pipe:.2f}s)")
            os.kill(dpid, 0)  # Daemon is still alive after parent shell returned EOF
        finally:
            try:
                os.kill(dpid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    def test_step7_audit_all_9_findings_defended(self) -> None:
        """Regression tests for Step 7 independent audit findings B1, H1-H5, M1-M2, L1."""
        # B1: Real RayTrace v1.7.0 arguments_sha + double-JSON payload catches swapped S03 workers!
        art_b1 = self.artifacts_dir / "audit-b1-rt-swapped"
        sp_b1, _ = make_full_valid_artifact(art_b1, run_id="D1-W03")
        conn = sqlite3.connect(str(art_b1 / "raytrace-export" / "evidence.db"))
        conn.execute("UPDATE runtime_attributions SET tool_call_id = 'c2' WHERE id = 'a1'")
        conn.execute("UPDATE runtime_attributions SET tool_call_id = 'c1' WHERE id = 'a2'")
        conn.commit()
        conn.close()
        m7_runner.write_sha256sums(art_b1)
        v_b1 = d1_runner.evaluate_d1_attempt(art_dir=art_b1, spec=sp_b1, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_b1 / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-W03", "provider": "modal", "mode": "raytrace_only", "case": "S03", **v_b1}), encoding="utf-8")
        s_b1 = d1_scorer.score_attempt(art_b1)
        self.assertEqual(s_b1["product_score"], "contradictory", s_b1)

        # H1: Real 12-type Claude 2.1.322 transcript with sidechains & duplicate tool_use.id parses cleanly to Read->Bash->Write->Read
        art_h1 = self.artifacts_dir / "audit-h1-tx"
        sp_h1, _ = make_full_valid_artifact(art_h1, run_id="D1-Q01")
        tx_records = [
            {"type": "api-request", "content": [{"type": "tool_use", "id": "tu_fake", "name": "Grep"}]},
            {"type": "assistant", "isSidechain": True, "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "tu_side", "name": "Glob"}]}},
            {"type": "assistant", "isSidechain": False, "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "tu_1", "name": "Read"}]}},
            {"type": "assistant", "isSidechain": False, "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "tu_1", "name": "Read"}]}},
            {"type": "tools-used", "message": {"content": [{"type": "tool_use", "id": "tu_noise", "name": "Edit"}]}},
            {"type": "assistant", "isSidechain": False, "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "tu_2", "name": "Bash"}]}},
            {"type": "assistant", "isSidechain": False, "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "tu_3", "name": "Write"}]}},
            {"type": "assistant", "isSidechain": False, "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "tu_4", "name": "Read"}]}},
        ]
        (art_h1 / "claude_transcript.jsonl").write_text("".join(json.dumps(r) + "\n" for r in tx_records), encoding="utf-8")
        m7_runner.write_sha256sums(art_h1)
        v_h1 = d1_runner.evaluate_d1_attempt(art_dir=art_h1, spec=sp_h1, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        self.assertEqual(v_h1["run_validity"], "valid", v_h1)

        # H2: Excluded daemon in host_processes, RAYTRACE_ in env_names, and transplanted post attempt_id all block!
        for fault_name, mut, expected in [
            ("collector_daemon", lambda d: _patch_json(d / "isolation_audit.json", lambda o: o["host"]["host_processes"].append("   42     1 root     collector.py")), "raytrace_host_process_contamination"),
            ("env_names_bypass", lambda d: _patch_json(d / "isolation_audit.json", lambda o: o["guest"]["env_names"].append("RAYTRACE_SESSION")), "raytrace_env_contamination"),
            ("post_attempt_mismatch", lambda d: _patch_json(d / "post_isolation_audit.json", lambda o: o.__setitem__("attempt_id", "D1-Q01-other-attempt")), "audit_attempt_id_mismatch"),
        ]:
            with self.subTest(h2_fault=fault_name):
                ad = self.artifacts_dir / f"audit-h2-{fault_name}"
                sp, _ = make_full_valid_artifact(ad, run_id="D1-Q01")
                mut(ad)
                m7_runner.write_sha256sums(ad)
                v = d1_runner.evaluate_d1_attempt(art_dir=ad, spec=sp, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
                self.assertEqual(v["run_validity"], "blocked", v)
                self.assertIn(expected, v["validity_reason"])

        # H3: Process misattributed to Read tool call (empty command) MUST score contradictory!
        art_h3 = self.artifacts_dir / "audit-h3-read-misattr"
        sp_h3, _ = make_full_valid_artifact(
            art_h3, run_id="D1-P03",
            lf_observations=[{
                "id": "obs_read", "type": "TOOL", "name": "Tool: Read",
                "sessionId": "11111111-2222-4333-8444-555555555555",
                "input": {"file_path": "/workspace/CONTRACT.md"},
                "metadata": {
                    "tool_use_id": "toolu_read_1",
                    "processes": [
                        {"executable": "/usr/bin/python3", "argv": ["python3", "-B", "probe.py", "pipeline", "check-41a"], "exit_code": 7},
                        {"executable": "/usr/bin/tail", "argv": ["tail", "-n", "2"], "exit_code": 0},
                    ],
                },
            }],
        )
        v_h3 = d1_runner.evaluate_d1_attempt(art_dir=art_h3, spec=sp_h3, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_h3 / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-P03", "provider": "e2b", "mode": "langfuse_only", "case": "S01", **v_h3}), encoding="utf-8")
        s_h3 = d1_scorer.score_attempt(art_h3)
        self.assertEqual(s_h3["product_score"], "contradictory", s_h3)

        # H4: Braintrust metadata.tool_call_id + empty error string NOT false alarm; Langfuse ERROR w/ null statusMessage IS contradictory & downgrades S01 overall; multi-exec selects non-null exit_code!
        art_h4_bt = self.artifacts_dir / "audit-h4-bt-tcid"
        sp_h4b, _ = make_full_valid_artifact(
            art_h4_bt, run_id="D1-P01",
            bt_events=[
                {
                    "id": "sp_bt_a", "span_id": "internal_a", "error": "",
                    "span_attributes": {"type": "tool", "name": "Bash"},
                    "input": {"command": "python3 -B probe.py pipeline check-41a 2>&1 | tail -n 2"},
                    "metadata": {
                        "tool_call_id": "toolu_real_bt_a",
                        "processes": [
                            {"executable": "/usr/bin/python3", "argv": ["python3", "-B", "probe.py", "pipeline", "check-41a"], "exit_code": 7},
                            {"executable": "/usr/bin/tail", "argv": ["tail", "-n", "2"], "exit_code": 0},
                        ],
                    },
                },
                {
                    "id": "sp_bt_b", "span_id": "internal_b", "error": "",
                    "span_attributes": {"type": "tool", "name": "Bash"},
                    "input": {"command": "python3 -B probe.py pipeline check-41b 2>&1 | tail -n 2"},
                    "metadata": {"tool_call_id": "toolu_real_bt_b"},
                },
            ],
        )
        v_h4b = d1_runner.evaluate_d1_attempt(art_dir=art_h4_bt, spec=sp_h4b, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_h4_bt / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-P01", "provider": "modal", "mode": "braintrust_only", "case": "S01", **v_h4b}), encoding="utf-8")
        s_h4b = d1_scorer.score_attempt(art_h4_bt)
        self.assertEqual(s_h4b["product_score"], "confirmed", s_h4b)
        self.assertEqual(s_h4b["events"]["s01_primary_failed_child"]["attributed_call_id"], "toolu_real_bt_a")
        self.assertEqual(s_h4b["events"]["s01_negative_control_healthy_child"]["score"], "absent")

        art_h4_lf = self.artifacts_dir / "audit-h4-lf-null-status"
        sp_h4l, _ = make_full_valid_artifact(
            art_h4_lf, run_id="D1-P03",
            lf_observations=[
                {
                    "id": "obs_a", "type": "TOOL", "name": "Tool: Bash",
                    "sessionId": "11111111-2222-4333-8444-555555555555",
                    "input": {"command": "python3 -B probe.py pipeline check-41a 2>&1 | tail -n 2"},
                    "metadata": {
                        "tool_use_id": "toolu_a",
                        "processes": [
                            {"executable": "/usr/bin/python3", "argv": ["python3", "-B", "probe.py", "pipeline", "check-41a"], "exit_code": None},
                            {"executable": "/usr/bin/python3", "argv": ["python3", "-B", "probe.py", "pipeline", "check-41a"], "exit_code": 7},
                            {"executable": "/usr/bin/tail", "argv": ["tail", "-n", "2"], "exit_code": 0},
                        ],
                    },
                },
                {
                    "id": "obs_b", "type": "TOOL", "name": "Tool: Bash", "level": "ERROR", "statusMessage": None,
                    "sessionId": "11111111-2222-4333-8444-555555555555",
                    "input": {"command": "python3 -B probe.py pipeline check-41b 2>&1 | tail -n 2"},
                    "metadata": {"tool_use_id": "toolu_b"},
                },
            ],
        )
        v_h4l = d1_runner.evaluate_d1_attempt(art_dir=art_h4_lf, spec=sp_h4l, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_h4_lf / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-P03", "provider": "e2b", "mode": "langfuse_only", "case": "S01", **v_h4l}), encoding="utf-8")
        s_h4l = d1_scorer.score_attempt(art_h4_lf)
        self.assertEqual(s_h4l["events"]["s01_primary_failed_child"]["product_exit"], 7, s_h4l)
        self.assertEqual(s_h4l["events"]["s01_negative_control_healthy_child"]["score"], "contradictory", s_h4l)
        self.assertEqual(s_h4l["product_score"], "contradictory", s_h4l)

        # H5: S03 crashed launcher, DELETE-only stage journal, and content SHA-256 mismatch all fail closed
        art_h5 = self.artifacts_dir / "audit-h5-s03"
        sp_h5, _ = make_full_valid_artifact(art_h5, run_id="D1-W07")
        raw_h5 = [json.loads(l) for l in (art_h5 / "ref_processes.jsonl").read_text().splitlines() if l.strip()]
        for ev in raw_h5:
            if ev.get("kind") == "process_exit" and ev.get("pid") == 200:
                ev["exit_code"] = 1
                ev["wait_status"] = 1 << 8
        (art_h5 / "ref_processes.jsonl").write_text("".join(json.dumps(x) + "\n" for x in raw_h5), encoding="utf-8")
        (art_h5 / "ref_process_summary.json").write_text(json.dumps(ref_seccheck.build_process_summary(raw_h5, calibration_cutoff_ns=2000), indent=2) + "\n", encoding="utf-8")
        m7_runner.write_sha256sums(art_h5)
        v_h5 = d1_runner.evaluate_d1_attempt(art_dir=art_h5, spec=sp_h5, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        self.assertEqual(v_h5["run_validity"], "blocked", v_h5)
        self.assertIn("launcher_72a_exit=1!=0", v_h5["validity_reason"])

        # M1: -Bc inline calc, -- script, reject /tmp/evil/probe.py, reject bool calibration timestamps
        self.assertTrue(d1_process.match_s00_calc_process("/usr/bin/python3", ["python3", "-Bc", "print(17*19)"]))
        self.assertTrue(d1_process.match_probe_subcommand("/usr/bin/python3", ["python3", "-B", "--", "probe.py", "pipeline", "check-41a"], subcommand="pipeline", token="check-41a"))
        self.assertFalse(d1_process.match_probe_subcommand("/usr/bin/python3", ["python3", "-B", "/tmp/evil/probe.py", "_worker", "job-72a"], subcommand="_worker", token="job-72a"))
        cal_ok_bool, cal_iss = d1_process.verify_observed_calibration([], [], {"calibration_ok": True, "clock_domain": "guest_vm", "calibration_started_epoch_ns": True, "calibration_finished_epoch_ns": 2000})
        self.assertFalse(cal_ok_bool)
        self.assertTrue(any("calibration_clock_bounds_invalid" in x for x in cal_iss), cal_iss)

        # M2: Ledger row with mismatched provider emits ledger_provider_mismatch and still counts against spec provider
        p_ok = self.root / "app-m2.json"
        p_ok.write_text(json.dumps(make_complete_approval()), encoding="utf-8")
        m7_runner.append_jsonl(self.ledger_dir / "d1_attempts.jsonl", {
            "attempt_id": "D1-Q01-bogus", "run_id": "D1-Q01", "provider": "BOGUS_PROVIDER", "mode": "none", "case": "S00",
            "execution_status": "completed", "teardown_ok": True, "estimated_compute_usd": 0.50, "artifact_dir": str(art_h1),
        })
        ok_m2, blk_m2, det_m2 = d1_runner.check_d1_launch_gate(
            run_id="D1-Q01", approvals_file=p_ok, ledger_dir=self.ledger_dir, artifacts_dir=self.artifacts_dir, catalog=TEST_CATALOG
        )
        self.assertFalse(ok_m2)
        self.assertTrue(any("ledger_provider_mismatch" in b for b in blk_m2), blk_m2)
        self.assertGreaterEqual(det_m2["spent_by_provider_usd"]["e2b"], 0.50)


def _patch_json(path: Path, fn: Any) -> None:
    obj = json.loads(path.read_text(encoding="utf-8"))
    fn(obj)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
