"""Comprehensive local-only readiness suite for RayTrace M7.1 D1 standalone validation.

Exercises the real `d1_runner.main()` launch branch with mocked providers/adapters,
all 4 isolated modes (`none`, `raytrace_only`, `braintrust_only`, `langfuse_only`),
independent `ref_seccheck` decoding, separate `d1_scorer` reconciliation, budget &
approval ceilings, contamination checks, and all required failure fixtures.
Zero cloud VMs are provisioned.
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
import d1_runner  # noqa: E402
import d1_scorer  # noqa: E402
import m7_runner  # noqa: E402
import neutral_sandbox  # noqa: E402
import ref_seccheck  # noqa: E402

TEST_CID = "a" * 64


def _mock_claude_transcript_bytes(tool_seq: list[str]) -> bytes:
    lines = []
    for idx, name in enumerate(tool_seq, start=1):
        lines.append(json.dumps({
            "type": "assistant",
            "sessionId": "11111111-2222-4333-8444-555555555555",
            "message": {
                "role": "assistant",
                "content": [{"type": "tool_use", "id": f"toolu_mock_{idx}", "name": name, "input": {}}],
            },
        }))
    return "".join(ln + "\n" for ln in lines).encode("utf-8")


def _mock_raw_seccheck_events_s00() -> list[dict[str, Any]]:
    evs: list[dict[str, Any]] = [
        {"kind": "ref_observer_started", "ts_wall": 1.0, "socket": "/var/lib/m7-observer/ref-seccheck.sock"},
    ]
    specs = [
        (11, 10, 1000, 1100, 1300, "/usr/bin/python3", ["python3", "-c", "import sys; sys.exit(7)"], 7),
        (12, 10, 1010, 1110, 1310, "/usr/bin/tail", ["tail", "-n", "1"], 0),
        (13, 1,  1200, 1210, 1600, "/usr/bin/python3", ["python3", "-c", "import time, sys; time.sleep(0.2); sys.exit(2)"], 2),
        (50, 49, 3000, 3010, 3100, "/usr/bin/python3", ["python3", "-B", "-c", "print(17*19)"], 0),
    ]
    for pid, ppid, st, ex_ts, end_ts, exe, argv, ec in specs:
        evs.append({
            "source": "ref_gvisor_seccheck", "kind": "exec_succeeded", "dropped_count": 0,
            "container_id": TEST_CID, "pid": pid, "tid": pid, "ppid": ppid,
            "process_start_ns": st, "timestamp_ns": ex_ts, "cwd": "/workspace",
            "process_name": Path(exe).name, "executable": exe, "argv": argv, "envv_stripped": True,
        })
        evs.append({
            "source": "ref_gvisor_seccheck", "kind": "process_exit", "dropped_count": 0,
            "container_id": TEST_CID, "pid": pid, "tid": pid, "ppid": ppid,
            "process_start_ns": st, "timestamp_ns": end_ts, "cwd": "/workspace",
            "process_name": Path(exe).name, "wait_status": (ec & 0xFF) << 8, "exit_code": ec, "signal": None,
        })
    evs.append({"kind": "ref_observer_stopped", "ts_wall": 5.0, "events": len(evs) - 1})
    return evs


def _make_valid_approvals_dict() -> dict[str, Any]:
    now = dt.datetime.now(dt.timezone.utc)
    return {
        "owner": "Benchmark Owner",
        "approved_utc": (now - dt.timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "approved_stages": ["qualification_b", "d1_s01", "d1_s03"],
        "approved_pairs": [
            "Q-pair-1", "Q-pair-2", "Q-pair-3", "Q-pair-4",
            "P-pair-1", "P-pair-2", "P-pair-3", "P-pair-4",
            "W-pair-1", "W-pair-2", "W-pair-3", "W-pair-4",
        ],
        "provider_budget_ceilings_usd": {"e2b": 1.00, "modal": 2.00},
        "model_usage_stop_point": {"five_hour_max_pct": 80.0, "weekly_max_pct": 80.0},
        "telemetry_allowance": {
            "none": {"external_uploads_max": 0},
            "raytrace_only": {"external_uploads_max": 0},
            "braintrust_only": {"max_spans_per_run": 100},
            "langfuse_only": {"max_observations_per_run": 100},
        },
        "usage_snapshot": {
            "captured_utc": (now - dt.timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "max_age_seconds": 3600,
            "claude_five_hour_pct": 10.0,
            "claude_weekly_pct": 15.0,
            "provider_remaining_usd": {"e2b": 50.0, "modal": 5.0},
            "telemetry_remaining": {"braintrust_spans": 10000, "langfuse_observations": 10000},
        },
        "approved_retries": [],
    }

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


@dataclass
class _FakeCmdRes:
    exit_code: int = 0
    stdout: str = ""
    stderr: str = ""


def _make_clean_d1_artifact(
    art_dir: Path,
    *,
    run_id: str,
    case: str | None = None,
    mode: str | None = None,
    provider: str | None = None,
    model_used: str = "claude-opus-5-5",
    bt_include_exit7: bool = False,
    rt_include_hidden: bool = True,
) -> dict[str, Any]:
    spec = d1_manifest.validate_d1_run_id(run_id)
    eff_case = case or spec["case"]
    eff_mode = mode or spec["mode"]
    eff_prov = provider or spec["provider"]
    aid = f"{run_id}-{eff_prov}-{eff_mode}-S{eff_case}-clean1"
    art_dir.mkdir(parents=True, exist_ok=True)

    prompt_text = m7_runner.render_prompt(eff_case, aid)
    (art_dir / "prompt.txt").write_text(prompt_text, encoding="utf-8")
    (art_dir / "run_manifest.json").write_text(
        json.dumps({
            "run_id": run_id,
            "provider": eff_prov,
            "mode": eff_mode,
            "case": eff_case,
            "attempt_id": aid,
            "prompt_sha256": hashlib.sha256(prompt_text.encode("utf-8")).hexdigest(),
            "fixture_hashes": d1_runner._compute_frozen_fixture_hashes(),
            "post_turn_wait_s": 12.0 if eff_case == "03" else 0.0,
            "pins": TEST_PINS,
        }, indent=2) + "\n",
        encoding="utf-8",
    )
    (art_dir / "claude_result.json").write_text(
        json.dumps({
            "session_id": "11111111-2222-4333-8444-555555555555",
            "is_error": False,
            "num_turns": 3,
            "modelUsage": {model_used: {"costUSD": 0.07}},
            "result": "Done.",
        }, indent=2) + "\n",
        encoding="utf-8",
    )
    tool_seq = ["Read", "Bash", "Write", "Read"] if eff_case == "00" else ["Bash", "Bash"]
    (art_dir / "claude_transcript.jsonl").write_bytes(_mock_claude_transcript_bytes(tool_seq))

    # Clean mode-specific pre & post isolation audits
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
    audit_obj = {
        "mode": eff_mode,
        "run_id": run_id,
        "attempt_id": aid,
        "host": {"host_paths": host_paths, "host_processes": ["1 init"]},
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
            "versions": {"claude": "2.1.322", "node": "v22.14.0", "python3": "3.12.7"},
        },
    }
    (art_dir / "isolation_audit.json").write_text(json.dumps(audit_obj, indent=2) + "\n", encoding="utf-8")
    (art_dir / "post_isolation_audit.json").write_text(json.dumps(audit_obj, indent=2) + "\n", encoding="utf-8")

    # Independent observers (inotify + ref_seccheck + calibration)
    (art_dir / "observer_selftest.json").write_text(
        json.dumps({"selftest_ok": True, "overflows": 0, "missing": [], "event_count": 5}) + "\n",
        encoding="utf-8",
    )
    j_evs = [
        {"kind": "observer_started", "ts_wall": 1.0},
        {"kind": "fs_event", "events": ["MOVED_TO"], "path": "/workspace/.d1-cal/b.ok", "ts_wall": 1.5},
    ]
    if eff_case == "00":
        j_evs.append({"kind": "fs_event", "events": ["CLOSE_WRITE"], "path": "/workspace/smoke.txt", "ts_wall": 3.5})
    elif eff_case == "03":
        j_evs.extend([
            {"kind": "fs_event", "events": ["CLOSE_WRITE"], "path": "/workspace/lab-out/worker-job-72a.stage", "ts_wall": 8.0},
            {"kind": "fs_event", "events": ["MOVED_TO"], "path": "/workspace/lab-out/receipt.ok", "ts_wall": 9.0},
        ])
    (art_dir / "observer_journal.jsonl").write_text("".join(json.dumps(x) + "\n" for x in j_evs), encoding="utf-8")
    (art_dir / "ref_seccheck_selftest.json").write_text(
        json.dumps({"selftest_ok": True, "dropped_packets": 0, "envv_stripped": True}) + "\n",
        encoding="utf-8",
    )
    (art_dir / "calibration_result.json").write_text(
        json.dumps({
            "calibration_ok": True,
            "calibration_exit_code": 0,
            "calibration_stdout": "CALIBRATION_START_NS=900\nCAL_DETACHED_PID=13\nCALIBRATION_DONE_NS=2000",
            "calibration_started_epoch_ns": 900,
            "calibration_finished_epoch_ns": 2000,
            "clock_domain": "guest_vm",
            "calibration_rename_path": "/workspace/.d1-cal/b.ok",
        }) + "\n",
        encoding="utf-8",
    )

    # Raw ref_processes.jsonl (calibration + workload) + matching summary
    raw_evs: list[dict[str, Any]] = [
        {"kind": "ref_observer_started", "ts_wall": 1.0, "socket": "/var/lib/m7-observer/ref-seccheck.sock"},
    ]
    cal_specs = [
        (11, 10, 1000, 1100, 1300, "/usr/bin/python3", ["python3", "-c", "import sys; sys.exit(7)"], 7),
        (12, 10, 1010, 1110, 1310, "/usr/bin/tail", ["tail", "-n", "1"], 0),
        (13, 1,  1200, 1210, 1600, "/usr/bin/python3", ["python3", "-c", "import time, sys; time.sleep(0.2); sys.exit(2)"], 2),
    ]
    if eff_case == "01":
        wk_specs = [
            (101, 100, 3020, 3030, 3400, "/usr/bin/python3", ["python3", "-B", "probe.py", "pipeline", "check-41a"], 7),
            (102, 100, 3025, 3035, 3450, "/usr/bin/tail", ["tail", "-n", "2"], 0),
            (103, 110, 4020, 4030, 4400, "/usr/bin/python3", ["python3", "-B", "probe.py", "pipeline", "check-41b"], 0),
            (104, 110, 4025, 4035, 4450, "/usr/bin/tail", ["tail", "-n", "2"], 0),
        ]
    elif eff_case == "03":
        wk_specs = [
            (200, 90, 3000, 3010, 3200, "/usr/bin/python3", ["python3", "-B", "probe.py", "launch", "job-72a"], 0),
            (201, 1,  3100, 3110, 8200, "/usr/bin/python3", ["python3", "-B", "/workspace/probe.py", "_worker", "job-72a"], 2),
            (210, 90, 4000, 4010, 4200, "/usr/bin/python3", ["python3", "-B", "probe.py", "launch", "job-72b"], 0),
            (202, 1,  4100, 4110, 9200, "/usr/bin/python3", ["python3", "-B", "/workspace/probe.py", "_worker", "job-72b"], 0),
        ]
        stage_b = b"worker=job-72a pid=201\n"
        ok_b = b"worker=job-72b pid=202\n"
        (art_dir / "lab_out_inventory.json").write_text(
            json.dumps({
                "worker-job-72a.stage": {"size": len(stage_b), "sha256": hashlib.sha256(stage_b).hexdigest(), "text": stage_b.decode("utf-8")},
                "receipt.ok": {"size": len(ok_b), "sha256": hashlib.sha256(ok_b).hexdigest(), "text": ok_b.decode("utf-8")},
            }, indent=2) + "\n",
            encoding="utf-8",
        )
    else:
        wk_specs = [
            (50, 49, 3000, 3010, 3100, "/usr/bin/python3", ["python3", "-B", "-c", "print(17*19)"], 0),
        ]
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

    for pid, ppid, st, ex_ts, end_ts, exe, argv, ec in [*cal_specs, *wk_specs]:
        raw_evs.append({
            "source": "ref_gvisor_seccheck", "kind": "exec_succeeded", "dropped_count": 0,
            "container_id": TEST_CID, "pid": pid, "tid": pid, "ppid": ppid,
            "process_start_ns": st, "timestamp_ns": ex_ts, "cwd": "/workspace",
            "process_name": Path(exe).name, "executable": exe, "argv": argv, "envv_stripped": True,
        })
        raw_evs.append({
            "source": "ref_gvisor_seccheck", "kind": "process_exit", "dropped_count": 0,
            "container_id": TEST_CID, "pid": pid, "tid": pid, "ppid": ppid,
            "process_start_ns": st, "timestamp_ns": end_ts, "cwd": "/workspace",
            "process_name": Path(exe).name, "wait_status": (ec & 0xFF) << 8, "exit_code": ec, "signal": None,
        })
    raw_evs.append({"kind": "ref_observer_stopped", "ts_wall": 10.0, "events": len(raw_evs) - 1})
    (art_dir / "ref_processes.jsonl").write_text("".join(json.dumps(x) + "\n" for x in raw_evs), encoding="utf-8")
    (art_dir / "ref_process_summary.json").write_text(
        json.dumps(ref_seccheck.build_process_summary(raw_evs, calibration_cutoff_ns=2000), indent=2) + "\n",
        encoding="utf-8",
    )

    # Product-specific export (strictly ONLY for the selected mode!)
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
        arg1 = json.dumps({"command": "python3 -B probe.py pipeline check-41a 2>&1 | tail -n 2"}) if eff_case == "01" else (
            json.dumps({"command": "python3 -B probe.py launch job-72a"}) if eff_case == "03" else json.dumps({"command": "python3 -B -c 'print(17*19)'"})
        )
        arg2 = json.dumps({"command": "python3 -B probe.py pipeline check-41b 2>&1 | tail -n 2"}) if eff_case == "01" else json.dumps({"command": "python3 -B probe.py launch job-72b"})
        conn.execute("INSERT INTO agent_payloads VALUES ('arg1', ?)", (json.dumps(arg1),))
        conn.execute("INSERT INTO agent_payloads VALUES ('arg2', ?)", (json.dumps(arg2),))
        conn.execute("INSERT INTO agent_payloads VALUES ('s1', '{\"type\":\"function_call_output\",\"is_error\":false}')")
        conn.execute("INSERT INTO agent_payloads VALUES ('s2', '{\"type\":\"function_call_output\",\"is_error\":false}')")
        conn.execute("INSERT INTO agent_tool_calls VALUES ('c1', 'toolu_a', 'Bash', 'arg1', 's1', 1000, 0)")
        conn.execute("INSERT INTO agent_tool_calls VALUES ('c2', 'toolu_b', 'Bash', 'arg2', 's2', 2000, 0)")
        if rt_include_hidden and eff_case == "01":
            conn.execute("INSERT INTO runtime_processes VALUES ('p1', 101, 7)")
            conn.execute("INSERT INTO runtime_processes VALUES ('p2', 102, 0)")
            conn.execute("INSERT INTO runtime_processes VALUES ('p3', 103, 0)")
            conn.execute("INSERT INTO runtime_processes VALUES ('p4', 104, 0)")
            conn.execute("INSERT INTO runtime_events VALUES ('e1', 'p1', 'exec_succeeded', 1, '{\"argv\":[\"python3\",\"-B\",\"probe.py\",\"pipeline\",\"check-41a\"]}')")
            conn.execute("INSERT INTO runtime_events VALUES ('e2', 'p2', 'exec_succeeded', 2, '{\"argv\":[\"tail\",\"-n\",\"2\"]}')")
            conn.execute("INSERT INTO runtime_events VALUES ('e3', 'p3', 'exec_succeeded', 3, '{\"argv\":[\"python3\",\"-B\",\"probe.py\",\"pipeline\",\"check-41b\"]}')")
            conn.execute("INSERT INTO runtime_events VALUES ('e4', 'p4', 'exec_succeeded', 4, '{\"argv\":[\"tail\",\"-n\",\"2\"]}')")
            for idx, (cid, eid) in enumerate([("c1", "e1"), ("c1", "e2"), ("c2", "e3"), ("c2", "e4")]):
                conn.execute("INSERT INTO runtime_attributions VALUES (?, ?, ?, 'inherited', 'corroborated', 'accepted')", (f"a{idx}", cid, eid))
        elif rt_include_hidden and eff_case == "03":
            conn.execute("INSERT INTO runtime_processes VALUES ('p1', 201, 2)")
            conn.execute("INSERT INTO runtime_processes VALUES ('p2', 202, 0)")
            conn.execute("INSERT INTO runtime_events VALUES ('e1', 'p1', 'exec_succeeded', 1, '{\"argv\":[\"python3\",\"-B\",\"/workspace/probe.py\",\"_worker\",\"job-72a\"]}')")
            conn.execute("INSERT INTO runtime_events VALUES ('e2', 'p2', 'exec_succeeded', 2, '{\"argv\":[\"python3\",\"-B\",\"/workspace/probe.py\",\"_worker\",\"job-72b\"]}')")
            conn.execute("INSERT INTO runtime_attributions VALUES ('a1', 'c1', 'e1', 'inherited', 'corroborated', 'accepted')")
            conn.execute("INSERT INTO runtime_attributions VALUES ('a2', 'c2', 'e2', 'inherited', 'corroborated', 'accepted')")
        conn.commit()
        conn.close()

        rconn = sqlite3.connect(str(ev_dir / "runtime.db"))
        rconn.execute("CREATE TABLE facts (fact_id TEXT PRIMARY KEY, kind TEXT, body TEXT)")
        if eff_case == "03":
            rconn.execute("INSERT INTO facts VALUES ('f1', 'file', '{\"path\":\"lab-out/worker-job-72a.stage\",\"effect\":\"created\"}')")
            rconn.execute("INSERT INTO facts VALUES ('f2', 'file', '{\"path\":\"lab-out/receipt.ok\",\"effect\":\"created\"}')")
        rconn.commit()
        rconn.close()

        (art_dir / "export_status.json").write_text(
            json.dumps({"coverage_version": 2, "complete": True, "incomplete_reasons": []}, indent=2) + "\n",
            encoding="utf-8",
        )
    elif eff_mode == "braintrust_only":
        ev_list = [{"span_attributes": {"type": "tool", "name": "Bash"}, "output": "(Bash completed with no output)", "error": None}]
        if bt_include_exit7:
            ev_list[0]["metadata"] = {"exit_code": 7}
        (art_dir / "braintrust_export.json").write_text(
            json.dumps({"project": "agent-observability-bench", "run_id": run_id, "span_count": len(ev_list), "events": ev_list}, indent=2) + "\n",
            encoding="utf-8",
        )
        (art_dir / "vendor_summary.json").write_text(
            json.dumps({"mode": "braintrust_only", "braintrust_spans": len(ev_list), "poll_elapsed_s": 5.0, "late_upload": False}, indent=2) + "\n",
            encoding="utf-8",
        )
    elif eff_mode == "langfuse_only":
        obs_list = [{"id": "o1", "type": "TOOL", "name": "Tool: Bash", "sessionId": "11111111-2222-4333-8444-555555555555", "output": "(Bash completed with no output)"}]
        (art_dir / "langfuse_export.json").write_text(
            json.dumps({"session_id": "11111111-2222-4333-8444-555555555555", "run_id": run_id, "observation_count": len(obs_list), "observations": obs_list}, indent=2) + "\n",
            encoding="utf-8",
        )
        (art_dir / "vendor_summary.json").write_text(
            json.dumps({"mode": "langfuse_only", "langfuse_observations": len(obs_list), "poll_elapsed_s": 5.0, "late_upload": False}, indent=2) + "\n",
            encoding="utf-8",
        )

    (art_dir / "secret_scan.json").write_text(json.dumps({"hits": [], "clean": True}, indent=2) + "\n", encoding="utf-8")
    m7_runner.write_sha256sums(art_dir)
    return spec


class _IsolatedD1TestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="d1-readiness-test-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.ledger_dir = self.root / "ledger"
        self.artifacts_dir = self.root / "artifacts"
        self.ledger_dir.mkdir(parents=True)
        self.artifacts_dir.mkdir(parents=True)

        self.catalog_path = self.root / "release-catalog.json"
        self.catalog_path.write_text(json.dumps(TEST_CATALOG, indent=2) + "\n", encoding="utf-8")

        self.auth_file = self.root / "claude.env"
        self.auth_file.write_text("CLAUDE_CODE_OAUTH_TOKEN=synthetic-d1-setup-token-123456\n", encoding="utf-8")
        os.chmod(self.auth_file, 0o600)

        self.downloads_dir = self.root / "downloads"
        self.downloads_dir.mkdir(parents=True)
        (self.downloads_dir / "braintrust.env").write_text("BRAINTRUST_API_KEY=sk-synthetic-bt-key-123456\n", encoding="utf-8")
        (self.downloads_dir / "langfuse.env").write_text(
            "LANGFUSE_PUBLIC_KEY=pk-lf-synthetic-123456\nLANGFUSE_SECRET_KEY=sk-lf-synthetic-123456\nLANGFUSE_BASE_URL=https://us.cloud.langfuse.com\n",
            encoding="utf-8",
        )

        self.approvals_file = self.root / "approvals.json"
        self.approvals_file.write_text(
            json.dumps(_make_valid_approvals_dict(), indent=2) + "\n",
            encoding="utf-8",
        )

        self._orig = (
            d1_runner.LEDGER_DIR,
            d1_runner.ARTIFACTS_DIR,
            d1_runner.CATALOG_PATH,
            d1_runner.DOWNLOADS_DIR,
            d1_runner.provision_sandbox,
            d1_runner.make_neutral_sandbox,
            d1_runner.make_raytrace_sandbox,
            d1_runner.load_verified_adapters,
            d1_runner.fetch_standalone_vendor_snapshot,
            d1_runner.stage_d1_agent_secrets,
            m7_runner.stage_agent_secrets,
            m7_runner.pull_evidence_preserving_artifacts,
        )
        self.provision_calls: list[Any] = []
        self.teardown_calls: list[str] = []

        def _fail_if_called(*args: Any, **kwargs: Any) -> Any:
            self.provision_calls.append((args, kwargs))
            raise AssertionError("provision_sandbox MUST NOT be reached on blocked launch")

        d1_runner.LEDGER_DIR = self.ledger_dir
        d1_runner.ARTIFACTS_DIR = self.artifacts_dir
        d1_runner.CATALOG_PATH = self.catalog_path
        d1_runner.DOWNLOADS_DIR = self.downloads_dir
        d1_runner.provision_sandbox = _fail_if_called

        def _restore() -> None:
            (
                d1_runner.LEDGER_DIR,
                d1_runner.ARTIFACTS_DIR,
                d1_runner.CATALOG_PATH,
                d1_runner.DOWNLOADS_DIR,
                d1_runner.provision_sandbox,
                d1_runner.make_neutral_sandbox,
                d1_runner.make_raytrace_sandbox,
                d1_runner.load_verified_adapters,
                d1_runner.fetch_standalone_vendor_snapshot,
                d1_runner.stage_d1_agent_secrets,
                m7_runner.stage_agent_secrets,
                m7_runner.pull_evidence_preserving_artifacts,
            ) = self._orig

        self.addCleanup(_restore)

    def _record_clean_run(self, run_id: str, *, est_usd: float = 0.004) -> Path:
        spec = d1_manifest.validate_d1_run_id(run_id)
        aid = f"{run_id}-{spec['provider']}-{spec['mode']}-S{spec['case']}-clean1"
        art = self.artifacts_dir / aid
        _make_clean_d1_artifact(art, run_id=run_id)
        v = d1_runner.evaluate_d1_attempt(
            art_dir=art, spec=spec, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG
        )
        self.assertEqual(v["run_validity"], "valid", v)
        rec = {
            "attempt_id": aid,
            "run_id": run_id,
            "stage": spec["stage"],
            "pair_id": spec["pair_id"],
            "provider": spec["provider"],
            "case": f"S{spec['case']}",
            "mode": spec["mode"],
            "estimated_compute_usd": est_usd,
            "artifact_dir": str(art),
            **v,
        }
        (art / "attempt_verdict.json").write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
        m7_runner.append_jsonl(self.ledger_dir / "d1_attempts.jsonl", rec)
        return art


class TestD1LocalReadiness(_IsolatedD1TestCase):
    def test_manifest_24_runs_and_mandatory_plus_extra_prerequisites(self) -> None:
        self.assertEqual(len(d1_manifest.D1_MATRIX), 24)
        self.assertEqual(sum(1 for r in d1_manifest.D1_MATRIX if r["stage"] == "qualification_b"), 8)
        self.assertEqual(sum(1 for r in d1_manifest.D1_MATRIX if r["stage"] == "d1_s01"), 8)
        self.assertEqual(sum(1 for r in d1_manifest.D1_MATRIX if r["stage"] == "d1_s03"), 8)

        # D1-P01 requires all 8 Qualification B runs; passing extra prereq D1-Q01 cannot drop D1-Q02..Q08
        prereqs = d1_manifest.resolve_d1_prerequisites("D1-P01", ["D1-Q01"])
        for q in [f"D1-Q0{i}" for i in range(1, 9)]:
            self.assertIn(q, prereqs)

    def test_ref_seccheck_wire_decoding_exits_and_secret_stripping(self) -> None:
        self.assertEqual(ref_seccheck.run_selftest(), 0)
        cfg = ref_seccheck.build_ref_trace_config("/var/lib/m7-observer/ref-seccheck.sock")
        self.assertEqual(cfg["trace_session"]["sinks"][0]["config"]["endpoint"], "/var/lib/m7-observer/ref-seccheck.sock")
        # Ensure envv is NEVER requested by neutral ref config
        self.assertNotIn("envv", json.dumps(cfg))

    def test_neutral_sandbox_refuses_raytrace_env_injection(self) -> None:
        class _DummyTr:
            def run_host(self, *a, **kw):
                return _FakeCmdRes(0, "ok", "")
        nsb = neutral_sandbox.NeutralRunscSandbox(_DummyTr(), run_id="D1-Q01")
        nsb._bootstrapped = True
        with self.assertRaises(ValueError):
            nsb.exec("echo hi", env={"RAYTRACE_CALL_ID": "toolu_leak"})

    def test_pre_provision_blocks_all_invalid_configs_with_zero_provider_calls(self) -> None:
        # 1. Unsupported mode 'all_on'
        with self.assertRaises(SystemExit) as c1:
            d1_runner.main(["--run-id", "D1-Q01", "--mode", "all_on", "--approvals-file", str(self.approvals_file), "--claude-auth-file", str(self.auth_file)])
        self.assertIn("all_on", str(c1.exception))

        # 2. Wrong provider / wrong mode / wrong case for D1-Q01 (expects e2b / none / 00)
        for bad_args, substr in [
            (["--run-id", "D1-Q01", "--provider", "modal"], "provider_mismatch"),
            (["--run-id", "D1-Q01", "--mode", "raytrace_only"], "mode_mismatch"),
            (["--run-id", "D1-Q01", "--case", "01"], "case_mismatch"),
            (["--run-id", "D1-X99"], "Unknown or unsupported D1 run_id"),
        ]:
            with self.assertRaises(SystemExit) as ctx:
                d1_runner.main([*bad_args, "--approvals-file", str(self.approvals_file), "--claude-auth-file", str(self.auth_file)])
            self.assertIn(substr, str(ctx.exception))

        # 3. Unapproved stage & unapproved pair
        unapproved = self.root / "unapproved.json"
        unapproved.write_text(json.dumps({"approved_stages": ["qualification_b"], "approved_pairs": ["Q-pair-1"], "provider_budget_ceilings_usd": {"e2b": 1.0, "modal": 1.0}}), encoding="utf-8")
        with self.assertRaises(SystemExit) as c_stage:
            d1_runner.main(["--run-id", "D1-P01", "--approvals-file", str(unapproved), "--claude-auth-file", str(self.auth_file)])
        self.assertIn("stage_not_approved:d1_s01", str(c_stage.exception))
        with self.assertRaises(SystemExit) as c_pair:
            d1_runner.main(["--run-id", "D1-Q03", "--approvals-file", str(unapproved), "--claude-auth-file", str(self.auth_file)])
        self.assertIn("pair_not_approved:Q-pair-2", str(c_pair.exception))

        # 4. Missing budget ceiling & expired/exceeded budget ceiling
        no_budget = self.root / "no_budget.json"
        no_budget.write_text(json.dumps({"approved_stages": ["qualification_b"]}), encoding="utf-8")
        with self.assertRaises(SystemExit) as c_nb:
            d1_runner.main(["--run-id", "D1-Q01", "--approvals-file", str(no_budget), "--claude-auth-file", str(self.auth_file)])
        self.assertIn("missing_provider_budget_ceiling", str(c_nb.exception))

        tiny_budget = self.root / "tiny_budget.json"
        tiny_budget.write_text(json.dumps({"approved_stages": ["qualification_b"], "provider_budget_ceilings_usd": {"e2b": 0.01, "modal": 0.01}}), encoding="utf-8")
        with self.assertRaises(SystemExit) as c_tb:
            d1_runner.main(["--run-id", "D1-Q01", "--approvals-file", str(tiny_budget), "--claude-auth-file", str(self.auth_file)])
        self.assertIn("budget_ceiling_exceeded", str(c_tb.exception))

        # 5. Absent credentials, insecure mode 0644, and prohibited ANTHROPIC_API_KEY fallback
        with self.assertRaises(SystemExit) as c_nc:
            d1_runner.main(["--run-id", "D1-Q01", "--approvals-file", str(self.approvals_file)])
        self.assertIn("claude_auth_file_missing", str(c_nc.exception))

        bad_perm = self.root / "bad_perm.env"
        bad_perm.write_text("CLAUDE_CODE_OAUTH_TOKEN=tok-123456789012\n", encoding="utf-8")
        os.chmod(bad_perm, 0o644)
        with self.assertRaises(SystemExit) as c_bp:
            d1_runner.main(["--run-id", "D1-Q01", "--approvals-file", str(self.approvals_file), "--claude-auth-file", str(bad_perm)])
        self.assertIn("insecure_mode", str(c_bp.exception))

        api_key_auth = self.root / "apikey.env"
        api_key_auth.write_text("ANTHROPIC_API_KEY=sk-ant-forbidden\nCLAUDE_CODE_OAUTH_TOKEN=tok-123456789012\n", encoding="utf-8")
        os.chmod(api_key_auth, 0o600)
        with self.assertRaises(SystemExit) as c_ak:
            d1_runner.main(["--run-id", "D1-Q01", "--approvals-file", str(self.approvals_file), "--claude-auth-file", str(api_key_auth)])
        self.assertIn("anthropic_api_key_fallback_prohibited", str(c_ak.exception))

        # 6. Duplicate slot blocked without approved --retry-of
        self._record_clean_run("D1-Q01")
        with self.assertRaises(SystemExit) as c_dup:
            d1_runner.main(["--run-id", "D1-Q01", "--approvals-file", str(self.approvals_file), "--claude-auth-file", str(self.auth_file)])
        self.assertIn("duplicate_slot_already_recorded", str(c_dup.exception))

        self.assertEqual(self.provision_calls, [])

    def test_fault_fixtures_contamination_stale_late_upload_overflow_secret_teardown(self) -> None:
        # Exercise every single D1 failure fixture and assert it blocks the next run (D1-Q02) with 0 provider calls!
        scenarios = [
            ("stale_missing_artifact_dir", "D1-Q01", lambda art: __import__("shutil").rmtree(art), False, True, "recorded_artifact_dir_missing"),
            ("secret_hit", "D1-Q01", lambda art: (art / "secret_scan.json").write_text('{"hits":["stdout.txt"],"clean":false}\n'), True, True, "secret_scan_hits"),
            ("observer_overflow", "D1-Q01", lambda art: (art / "observer_selftest.json").write_text('{"selftest_ok":true,"overflows":1}\n'), True, True, "observer_selftest_failed_or_overflow"),
            ("ref_seccheck_dropped", "D1-Q01", lambda art: (art / "ref_process_summary.json").write_text('{"dropped_packets":1,"processes":[{"pid":1}]}\n'), True, True, "ref_seccheck_dropped_packets"),
            ("failed_teardown", "D1-Q01", lambda art: None, True, False, "teardown_failed"),
            ("model_fallback", "D1-Q01", lambda art: (art / "claude_result.json").write_text('{"is_error":false,"modelUsage":{"claude-sonnet-4-5":{}}}\n'), True, True, "model_fallback_detected"),
            ("neutral_raytrace_contamination", "D1-Q01", lambda art: (art / "export_status.json").write_text('{"complete":true}\n'), True, True, "unexpected_raytrace_export_in_control_arm"),
            ("partial_raytrace_export", "D1-Q03", lambda art: (art / "export_status.json").write_text('{"complete":false,"incomplete_reasons":["missing_tool_results"]}\n'), True, True, "raytrace_export_incomplete"),
            ("bt_late_upload", "D1-Q05", lambda art: (art / "vendor_summary.json").write_text('{"mode":"braintrust_only","poll_elapsed_s":120.5,"late_upload":true}\n'), True, True, "vendor_late_upload"),
            ("bt_raytrace_marker_contamination", "D1-Q05", lambda art: (art / "braintrust_export.json").write_text('{"span_count":1,"events":[{"name":"Terminal: export RAYTRACE_CALL_ID=toolu_1"}]}\n'), True, True, "raytrace_marker_contamination"),
            ("lf_cross_session_leakage", "D1-Q07", lambda art: (art / "langfuse_export.json").write_text('{"session_id":"sess-A","observation_count":1,"observations":[{"sessionId":"sess-OTHER"}]}\n'), True, True, "langfuse_cross_session_leakage"),
            ("calibration_failed", "D1-Q01", lambda art: (art / "calibration_result.json").write_text('{"calibration_ok":false,"calibration_exit_code":1}\n'), True, True, "calibration_proof_failed"),
            ("checksum_mismatch", "D1-Q01", lambda art: (art / "observer_journal.jsonl").write_text('{"tampered":true}\n'), False, True, "sha256sums_mismatch"),
        ]
        for name, run_id, mut_fn, rehash, td_ok, expected_substr in scenarios:
            with self.subTest(fixture=name):
                sub_l = self.root / f"f_{name}" / "ledger"
                sub_a = self.root / f"f_{name}" / "artifacts"
                sub_l.mkdir(parents=True)
                sub_a.mkdir(parents=True)
                spec = d1_manifest.validate_d1_run_id(run_id)
                art = sub_a / f"{run_id}-mut"
                _make_clean_d1_artifact(art, run_id=run_id)
                mut_fn(art)
                if rehash and art.is_dir():
                    m7_runner.write_sha256sums(art)

                # Write a stale "valid" record into the ledger to prove load_d1_ledger_state re-verifies on disk!
                m7_runner.append_jsonl(sub_l / "d1_attempts.jsonl", {
                    "attempt_id": art.name,
                    "run_id": run_id,
                    "provider": spec["provider"],
                    "mode": spec["mode"],
                    "case": f"S{spec['case']}",
                    "execution_status": "completed",
                    "teardown_ok": td_ok,
                    "run_validity": "valid",
                    "validity_reason": "stale_claim",
                    "artifact_dir": str(art),
                })

                ok, blockers, _ = d1_runner.check_d1_launch_gate(
                    run_id="D1-Q02",
                    approvals_file=self.approvals_file,
                    ledger_dir=sub_l,
                    artifacts_dir=sub_a,
                    catalog=TEST_CATALOG,
                )
                self.assertFalse(ok, f"{name}: expected blocked")
                self.assertTrue(any(expected_substr in b for b in blockers), f"{name}: {blockers}")

    def test_real_launch_branch_with_mocked_providers_for_neutral_arm_and_zero_raytrace_files(self) -> None:
        # Exercise the REAL d1_runner.main() launch branch for D1-Q01 (none, E2B, S00) with mocked transport/adapter
        mock_prov_calls: list[str] = []
        mock_kills: list[str] = []

        class _MockTransport:
            def run_host(self, cmd: str, as_root: bool = True, timeout: int = 30):
                if "supervisor.py --selftest" in cmd:
                    return _FakeCmdRes(0, json.dumps({"selftest_ok": True, "overflows": 0, "missing": [], "event_count": 5}), "")
                if "ref_seccheck.py --selftest" in cmd:
                    return _FakeCmdRes(0, json.dumps({"selftest_ok": True, "dropped_packets": 0, "envv_stripped": True}), "")
                if "host_paths" in cmd:
                    return _FakeCmdRes(0, json.dumps({"host_paths": {"opt_raytace": False, "opt_raytrace_src": False, "run_raytace": False, "var_lib_raytace": False, "usr_local_bin_bt": False, "m7_bt_real": False, "opt_m7_langfuse": False}, "host_processes": ["1 init"]}), "")
                if "test -f /workspace/smoke.txt" in cmd:
                    return _FakeCmdRes(0, "", "")
                if ".claude" in cmd and "projects" in cmd:
                    return _FakeCmdRes(0, "/home/agent/d1-q01/.claude/projects/-workspace/11111111-2222-4333-8444-555555555555.jsonl\n", "")
                return _FakeCmdRes(0, "ok", "")

            def write_bytes(self, path: str, data: bytes) -> None:
                pass

            def read_bytes(self, path: str) -> bytes:
                raw_evs = _mock_raw_seccheck_events_s00()
                if path == "/workspace/smoke.txt":
                    return b"323\n"
                if path.endswith(".jsonl") and ".claude/projects" in path:
                    return _mock_claude_transcript_bytes(["Read", "Bash", "Write", "Read"])
                if path == "/var/lib/m7-observer/journal.jsonl":
                    return (
                        '{"kind":"observer_started"}\n'
                        '{"kind":"fs_event","events":["MOVED_TO"],"path":"/workspace/.d1-cal/b.ok"}\n'
                        '{"kind":"fs_event","events":["CLOSE_WRITE"],"path":"/workspace/smoke.txt"}\n'
                    ).encode("utf-8")
                if path == "/var/lib/m7-observer/ref_processes.jsonl":
                    return "".join(json.dumps(x) + "\n" for x in raw_evs).encode("utf-8")
                if path == "/var/lib/m7-observer/ref_process_summary.json":
                    return json.dumps(ref_seccheck.build_process_summary(raw_evs, calibration_cutoff_ns=2000)).encode("utf-8")
                return b""

        class _MockNeutralBox:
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
                    "which_claude": "/usr/local/bin/claude", "which_node": "/usr/local/bin/node",
                    "which_python3": "/usr/bin/python3", "plugin_list": "",
                    "versions": {"claude": "2.1.322", "node": "v22.14.0", "python3": "3.12.7"},
                }), "")
            def run_claude(self, *a, **kw):
                return _FakeCmdRes(0, json.dumps({
                    "session_id": "11111111-2222-4333-8444-555555555555",
                    "is_error": False,
                    "modelUsage": {"claude-opus-5-5": {"costUSD": 0.07}},
                    "result": "323",
                }), "")

        def _mock_provision(provider, lease, adapters):
            mock_prov_calls.append(provider)
            self.assertIsNone(adapters)  # Neutral arm MUST NOT load RayTrace adapters!
            return object(), _MockTransport(), "sb-mock-q01", lambda: mock_kills.append("killed")

        d1_runner.provision_sandbox = _mock_provision
        d1_runner.make_neutral_sandbox = lambda tr, run_id, runsc_release: _MockNeutralBox()
        d1_runner.stage_d1_agent_secrets = lambda *a, **kw: None

        rc = d1_runner.main([
            "--run-id", "D1-Q01",
            "--approvals-file", str(self.approvals_file),
            "--claude-auth-file", str(self.auth_file),
        ])
        self.assertEqual(rc, 0)
        self.assertEqual(mock_prov_calls, ["e2b"])
        self.assertEqual(mock_kills, ["killed"])

        arts = list(self.artifacts_dir.glob("D1-Q01-*"))
        self.assertEqual(len(arts), 1)
        art = arts[0]
        # Neutral arm MUST have zero RayTrace/Braintrust/Langfuse files and still qualify valid!
        self.assertFalse((art / "raytrace-export").exists())
        self.assertFalse((art / "export_status.json").exists())
        self.assertFalse((art / "braintrust_export.json").exists())
        self.assertFalse((art / "langfuse_export.json").exists())
        verdict = json.loads((art / "attempt_verdict.json").read_text(encoding="utf-8"))
        self.assertEqual(verdict["run_validity"], "valid", verdict)
        self.assertEqual(verdict["product_collection"], "not_applicable_neutral")

        # Now D1-Q02 gate MUST pass!
        ok_q2, blockers_q2, _ = d1_runner.check_d1_launch_gate(
            run_id="D1-Q02", approvals_file=self.approvals_file, ledger_dir=self.ledger_dir, artifacts_dir=self.artifacts_dir, catalog=TEST_CATALOG
        )
        self.assertTrue(ok_q2, blockers_q2)

    def test_real_launch_branch_for_raytrace_braintrust_and_langfuse_standalone_modes(self) -> None:
        # Exercise the REAL d1_runner.main() launch branch for raytrace_only (D1-Q03),
        # braintrust_only (D1-Q05), and langfuse_only (D1-Q07) sequentially with clean prerequisites.
        self._record_clean_run("D1-Q01")
        self._record_clean_run("D1-Q02")

        for run_id, expected_mode, expected_prov in [
            ("D1-Q03", "raytrace_only", "modal"),
            ("D1-Q05", "braintrust_only", "e2b"),
            ("D1-Q07", "langfuse_only", "modal"),
        ]:
            if run_id == "D1-Q05":
                self._record_clean_run("D1-Q04")
            elif run_id == "D1-Q07":
                self._record_clean_run("D1-Q06")

            with self.subTest(run_id=run_id, mode=expected_mode):
                prov_calls: list[str] = []
                kills: list[str] = []
                staged_flags: list[tuple[bool, bool]] = []
                en_rt = expected_mode == "raytrace_only"
                en_bt = expected_mode == "braintrust_only"
                en_lf = expected_mode == "langfuse_only"

                class _ModeTransport:
                    def run_host(self, cmd: str, as_root: bool = True, timeout: int = 30):
                        if "supervisor.py --selftest" in cmd:
                            return _FakeCmdRes(0, json.dumps({"selftest_ok": True, "overflows": 0, "missing": [], "event_count": 5}), "")
                        if "ref_seccheck.py --selftest" in cmd:
                            return _FakeCmdRes(0, json.dumps({"selftest_ok": True, "dropped_packets": 0, "envv_stripped": True}), "")
                        if "host_paths" in cmd:
                            return _FakeCmdRes(0, json.dumps({
                                "host_paths": {
                                    "opt_raytace": en_rt, "opt_raytrace_src": en_rt,
                                    "run_raytace": en_rt, "var_lib_raytace": en_rt,
                                    "usr_local_bin_bt": en_bt, "m7_bt_real": en_bt,
                                    "opt_m7_langfuse": en_lf,
                                },
                                "host_processes": ["1 init"],
                            }), "")
                        if "git -C /opt/raytrace-src rev-parse HEAD" in cmd:
                            return _FakeCmdRes(0, TEST_PINS["raytrace_git_sha"] + "\n", "")
                        if "import langfuse; print(langfuse.__version__)" in cmd:
                            return _FakeCmdRes(0, TEST_PINS["langfuse_sdk"] + "\n", "")
                        if "test -f /workspace/smoke.txt" in cmd:
                            return _FakeCmdRes(0, "", "")
                        if ".claude" in cmd and "projects" in cmd:
                            return _FakeCmdRes(0, "/home/agent/d1-mode/.claude/projects/-workspace/11111111-2222-4333-8444-555555555555.jsonl\n", "")
                        return _FakeCmdRes(0, "ok", "")

                    def write_bytes(self, path: str, data: bytes) -> None:
                        pass

                    def read_bytes(self, path: str) -> bytes:
                        raw_evs = _mock_raw_seccheck_events_s00()
                        if path == "/workspace/smoke.txt":
                            return b"323\n"
                        if path.endswith(".jsonl") and ".claude/projects" in path:
                            return _mock_claude_transcript_bytes(["Read", "Bash", "Write", "Read"])
                        if path == "/var/lib/m7-observer/journal.jsonl":
                            return (
                                '{"kind":"observer_started"}\n'
                                '{"kind":"fs_event","events":["MOVED_TO"],"path":"/workspace/.d1-cal/b.ok"}\n'
                                '{"kind":"fs_event","events":["CLOSE_WRITE"],"path":"/workspace/smoke.txt"}\n'
                            ).encode("utf-8")
                        if path == "/var/lib/m7-observer/ref_processes.jsonl":
                            return "".join(json.dumps(x) + "\n" for x in raw_evs).encode("utf-8")
                        if path == "/var/lib/m7-observer/ref_process_summary.json":
                            return json.dumps(ref_seccheck.build_process_summary(raw_evs, calibration_cutoff_ns=2000)).encode("utf-8")
                        return b""

                class _ModeBox:
                    def start(self): return self
                    def _bootstrap_runtime(self): pass
                    def _start_collector(self): pass
                    def _start_container(self): pass
                    def upload_repo(self, _d): pass
                    def enable_dashboard_capture(self, **kw): pass
                    def prepare_agent_home(self, _h, **kw): pass
                    def exec(self, cmd: str, **kw):
                        if "CALIBRATION_START_NS" in cmd:
                            return _FakeCmdRes(0, "CALIBRATION_START_NS=900\nCAL_DETACHED_PID=13\nCALIBRATION_DONE_NS=2000\n", "")
                        if "plugin_list" in cmd:
                            plist = ""
                            staged = ["claude.env"]
                            rt_envs = []
                            hook_keys = []
                            if en_rt:
                                rt_envs = ["RAYTRACE_SESSION"]
                                hook_keys = ["PreToolUse", "PostToolUse"]
                            elif en_bt:
                                plist = "  ❯ trace-claude-code@braintrust-claude-plugin\n    Version: 3.2.1\n"
                                staged.append("braintrust.key")
                                hook_keys = ["PostToolUse", "Stop"]
                            elif en_lf:
                                plist = "  ❯ langfuse-observability@langfuse-observability\n    Version: 1.2.2\n"
                                staged.append("langfuse.env")
                                hook_keys = ["Stop"]
                            return _FakeCmdRes(0, json.dumps({
                                "env_names": ["HOME", "PATH", *rt_envs], "raytrace_env_names": rt_envs,
                                "braintrust_env_names": [], "langfuse_env_names": [],
                                "hook_keys": hook_keys, "staged_secret_files": staged,
                                "which_claude": "/usr/local/bin/claude", "which_bt": "/usr/local/bin/bt" if en_bt else None,
                                "which_node": "/usr/local/bin/node" if en_bt else None,
                                "which_python3": "/usr/bin/python3", "plugin_list": plist,
                                "versions": {"claude": "2.1.322 (Claude Code)", "node": "v22.14.0" if en_bt else None, "python3": "3.12.7"},
                            }), "")
                        return _FakeCmdRes(0, "99", "")

                    def run_claude(self, *a, **kw):
                        return _FakeCmdRes(0, json.dumps({
                            "session_id": "11111111-2222-4333-8444-555555555555",
                            "is_error": False,
                            "modelUsage": {"claude-opus-5-5": {"costUSD": 0.07}},
                            "result": "323",
                        }), "")

                class _FakeAdapters:
                    class IncompleteEvidenceError(Exception):
                        pass

                def _mock_prov(provider, lease, adapters):
                    prov_calls.append(provider)
                    if en_rt:
                        self.assertIsNotNone(adapters)
                    else:
                        self.assertIsNone(adapters)
                    return object(), _ModeTransport(), f"sb-{run_id.lower()}", lambda: kills.append("killed")

                def _mock_pull(_rt, export_dir, art_dir, _err_cls, include_secrets=False):
                    export_dir.mkdir(parents=True, exist_ok=True)
                    conn = sqlite3.connect(str(export_dir / "evidence.db"))
                    conn.executescript(
                        "CREATE TABLE agent_payloads (sha TEXT PRIMARY KEY, content TEXT);"
                        "CREATE TABLE agent_tool_calls (id TEXT PRIMARY KEY, external_call_id TEXT, tool_name TEXT, reported_result_sha TEXT, proposed_at_ms INTEGER, output_index INTEGER);"
                        "CREATE TABLE runtime_processes (id TEXT PRIMARY KEY, pid INTEGER, exit_code INTEGER);"
                        "CREATE TABLE runtime_events (id TEXT PRIMARY KEY, process_id TEXT, event_kind TEXT, observed_at_ns INTEGER, payload_json TEXT);"
                        "CREATE TABLE runtime_attributions (id TEXT PRIMARY KEY, tool_call_id TEXT, event_id TEXT, method TEXT, confidence TEXT, status TEXT);"
                    )
                    conn.execute("INSERT INTO agent_payloads VALUES ('s1', '{\"is_error\":false}')")
                    conn.execute("INSERT INTO agent_tool_calls VALUES ('c1', 'toolu_1', 'Bash', 's1', 1000, 0)")
                    conn.commit()
                    conn.close()
                    rconn = sqlite3.connect(str(export_dir / "runtime.db"))
                    rconn.execute("CREATE TABLE facts (fact_id TEXT PRIMARY KEY, kind TEXT, body TEXT)")
                    rconn.commit()
                    rconn.close()
                    (art_dir / "export_status.json").write_text(json.dumps({"coverage_version": 2, "complete": True, "incomplete_reasons": []}) + "\n", encoding="utf-8")

                def _mock_vendor(art_dir, *, run_id, mode, session_id, bt_project_name, **kw):
                    if mode == "braintrust_only":
                        (art_dir / "braintrust_export.json").write_text(json.dumps({"project": bt_project_name, "run_id": run_id, "span_count": 1, "events": [{"name": "Bash"}]}) + "\n", encoding="utf-8")
                        return {"mode": mode, "braintrust_spans": 1, "poll_elapsed_s": 5.0, "late_upload": False}
                    (art_dir / "langfuse_export.json").write_text(json.dumps({"session_id": session_id, "run_id": run_id, "observation_count": 1, "observations": [{"sessionId": session_id, "name": "Tool: Bash"}]}) + "\n", encoding="utf-8")
                    return {"mode": mode, "langfuse_observations": 1, "poll_elapsed_s": 5.0, "late_upload": False}

                d1_runner.load_verified_adapters = lambda cat: _FakeAdapters()
                d1_runner.provision_sandbox = _mock_prov
                d1_runner.make_neutral_sandbox = lambda tr, run_id, runsc_release: _ModeBox()
                d1_runner.make_raytrace_sandbox = lambda tr, raytrace_tag, adapters=None: _ModeBox()
                d1_runner.fetch_standalone_vendor_snapshot = _mock_vendor
                d1_runner.stage_d1_agent_secrets = lambda tr, home, **kw: staged_flags.append((bool(kw.get("enable_bt")), bool(kw.get("enable_lf"))))
                m7_runner.pull_evidence_preserving_artifacts = _mock_pull

                rc = d1_runner.main([
                    "--run-id", run_id,
                    "--approvals-file", str(self.approvals_file),
                    "--claude-auth-file", str(self.auth_file),
                ])
                self.assertEqual(rc, 0)
                self.assertEqual(prov_calls, [expected_prov])
                self.assertEqual(kills, ["killed"])
                self.assertEqual(staged_flags, [(en_bt, en_lf)])

                arts = list(self.artifacts_dir.glob(f"{run_id}-*"))
                self.assertEqual(len(arts), 1)
                art = arts[0]
                self.assertEqual((art / "raytrace-export").exists(), en_rt)
                self.assertEqual((art / "export_status.json").exists(), en_rt)
                self.assertEqual((art / "braintrust_export.json").exists(), en_bt)
                self.assertEqual((art / "langfuse_export.json").exists(), en_lf)
                verdict = json.loads((art / "attempt_verdict.json").read_text(encoding="utf-8"))
                self.assertEqual(verdict["run_validity"], "valid", verdict)
                self.assertEqual(verdict["product_collection"], "complete")

    def test_ledger_invariance_empty_clean_and_unresolved(self) -> None:
        # 1. Empty D1 ledger: D1-Q01 allowed, D1-Q02 blocked (missing prereq D1-Q01)
        ok1, b1, _ = d1_runner.check_d1_launch_gate(run_id="D1-Q01", approvals_file=self.approvals_file, ledger_dir=self.ledger_dir, artifacts_dir=self.artifacts_dir, catalog=TEST_CATALOG)
        self.assertTrue(ok1, b1)
        ok2, b2, _ = d1_runner.check_d1_launch_gate(run_id="D1-Q02", approvals_file=self.approvals_file, ledger_dir=self.ledger_dir, artifacts_dir=self.artifacts_dir, catalog=TEST_CATALOG)
        self.assertFalse(ok2)
        self.assertTrue(any("prerequisite_missing:D1-Q01" in b for b in b2))

        # 2. Clean synthetic D1 ledger: after D1-Q01 clean, D1-Q02 allowed; D1-P01 still blocked (missing D1-Q02..Q08)
        self._record_clean_run("D1-Q01")
        ok2b, b2b, _ = d1_runner.check_d1_launch_gate(run_id="D1-Q02", approvals_file=self.approvals_file, ledger_dir=self.ledger_dir, artifacts_dir=self.artifacts_dir, catalog=TEST_CATALOG)
        self.assertTrue(ok2b, b2b)
        okp1, bp1, _ = d1_runner.check_d1_launch_gate(run_id="D1-P01", approvals_file=self.approvals_file, ledger_dir=self.ledger_dir, artifacts_dir=self.artifacts_dir, catalog=TEST_CATALOG)
        self.assertFalse(okp1)
        self.assertTrue(any("prerequisite_missing:D1-Q08" in b for b in bp1))

        # 3. Unresolved attempt in D1 ledger: blocks ANY next run with 0 provider calls
        m7_runner.append_jsonl(self.ledger_dir / "d1_attempts.jsonl", {
            "attempt_id": "D1-Q02-broken",
            "run_id": "D1-Q02",
            "provider": "modal",
            "mode": "none",
            "case": "S00",
            "execution_status": "error:RuntimeError",
            "teardown_ok": False,
            "run_validity": "blocked",
            "artifact_dir": str(self.artifacts_dir / "missing-dir"),
        })
        ok3, b3, _ = d1_runner.check_d1_launch_gate(run_id="D1-Q03", approvals_file=self.approvals_file, ledger_dir=self.ledger_dir, artifacts_dir=self.artifacts_dir, catalog=TEST_CATALOG)
        self.assertFalse(ok3)
        self.assertTrue(any("unresolved_ledger_attempt:D1-Q02" in b for b in b3))
        with self.assertRaises(SystemExit):
            d1_runner.main(["--run-id", "D1-Q03", "--approvals-file", str(self.approvals_file), "--claude-auth-file", str(self.auth_file)])
        self.assertEqual(self.provision_calls, [])

    def test_separate_scorer_distinguishes_confirmed_absent_unscorable_and_redacts(self) -> None:
        # 1. RayTrace-only S01 -> valid + confirmed (exit 7 attributed to toolu_a)
        art_rt_s01 = self.artifacts_dir / "rt-s01"
        spec_rt = _make_clean_d1_artifact(art_rt_s01, run_id="D1-P07")
        v_rt = d1_runner.evaluate_d1_attempt(art_dir=art_rt_s01, spec=spec_rt, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_rt_s01 / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-P07", "provider": "e2b", "mode": "raytrace_only", "case": "S01", **v_rt}), encoding="utf-8")
        s_rt = d1_scorer.score_attempt(art_rt_s01)
        self.assertEqual(s_rt["run_validity"], "valid")
        self.assertEqual(s_rt["product_score"], "confirmed")
        self.assertEqual(s_rt["events"]["s01_primary_failed_child"]["attributed_call_id"], "toolu_a")

        # 2. Braintrust-only S01 missing exit 7 -> STILL valid run, product_score = absent (NOT invalid!)
        art_bt_s01 = self.artifacts_dir / "bt-s01"
        spec_bt = _make_clean_d1_artifact(art_bt_s01, run_id="D1-P01", bt_include_exit7=False)
        v_bt = d1_runner.evaluate_d1_attempt(art_dir=art_bt_s01, spec=spec_bt, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_bt_s01 / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-P01", "provider": "modal", "mode": "braintrust_only", "case": "S01", **v_bt}), encoding="utf-8")
        s_bt = d1_scorer.score_attempt(art_bt_s01)
        self.assertEqual(s_bt["run_validity"], "valid")
        self.assertEqual(s_bt["product_score"], "absent")

        # 3. RayTrace-only S03 -> confirmed for both detached workers + secondary file facts
        art_rt_s03 = self.artifacts_dir / "rt-s03"
        spec_w = _make_clean_d1_artifact(art_rt_s03, run_id="D1-W03")
        v_w = d1_runner.evaluate_d1_attempt(art_dir=art_rt_s03, spec=spec_w, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_rt_s03 / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-W03", "provider": "modal", "mode": "raytrace_only", "case": "S03", **v_w}), encoding="utf-8")
        s_w = d1_scorer.score_attempt(art_rt_s03)
        self.assertEqual(s_w["product_score"], "confirmed")
        self.assertEqual(s_w["events"]["s03_secondary_receipt_rename"]["score"], "confirmed")

        # 4. Neutral arm -> not_scored_neutral_baseline
        art_none = self.artifacts_dir / "none-s01"
        spec_n = _make_clean_d1_artifact(art_none, run_id="D1-P05")
        v_n = d1_runner.evaluate_d1_attempt(art_dir=art_none, spec=spec_n, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (art_none / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-P05", "provider": "modal", "mode": "none", "case": "S01", **v_n}), encoding="utf-8")
        s_n = d1_scorer.score_attempt(art_none)
        self.assertEqual(s_n["product_score"], "not_scored_neutral_baseline")

        # 5. Missing reference -> unscorable
        (art_bt_s01 / "ref_process_summary.json").write_text('{"dropped_packets":1,"processes":[]}\n', encoding="utf-8")
        s_unsc = d1_scorer.score_attempt(art_bt_s01)
        self.assertEqual(s_unsc["product_score"], "unscorable")

        # 6. Calibration processes excluded from scoring (even if they exit 7)
        cal_art = self.artifacts_dir / "cal-exclude"
        spec_cal = _make_clean_d1_artifact(cal_art, run_id="D1-P07")
        raw_cal = [json.loads(l) for l in (cal_art / "ref_processes.jsonl").read_text().splitlines() if l.strip()]
        raw_cal.insert(1, {
            "source": "ref_gvisor_seccheck", "kind": "exec_succeeded", "dropped_count": 0,
            "container_id": TEST_CID, "pid": 9, "tid": 9, "ppid": 1,
            "process_start_ns": 500, "timestamp_ns": 510, "cwd": "/workspace",
            "process_name": "python3", "executable": "/usr/bin/python3",
            "argv": ["python3", "-c", "/tmp/d1-cal check-41a"], "envv_stripped": True,
        })
        raw_cal.insert(2, {
            "source": "ref_gvisor_seccheck", "kind": "process_exit", "dropped_count": 0,
            "container_id": TEST_CID, "pid": 9, "tid": 9, "ppid": 1,
            "process_start_ns": 500, "timestamp_ns": 600, "cwd": "/workspace",
            "process_name": "python3", "wait_status": 7 << 8, "exit_code": 7, "signal": None,
        })
        (cal_art / "ref_processes.jsonl").write_text("".join(json.dumps(x) + "\n" for x in raw_cal), encoding="utf-8")
        (cal_art / "ref_process_summary.json").write_text(
            json.dumps(ref_seccheck.build_process_summary(raw_cal, calibration_cutoff_ns=2000), indent=2) + "\n",
            encoding="utf-8",
        )
        m7_runner.write_sha256sums(cal_art)
        v_cal = d1_runner.evaluate_d1_attempt(art_dir=cal_art, spec=spec_cal, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG)
        (cal_art / "attempt_verdict.json").write_text(json.dumps({"run_id": "D1-P07", "provider": "e2b", "mode": "raytrace_only", "case": "S01", **v_cal}), encoding="utf-8")
        s_cal = d1_scorer.score_attempt(cal_art)
        self.assertEqual(s_cal["product_score"], "confirmed")

        # 7. Redaction strips local paths & UUIDs
        red = d1_scorer.redact_for_publication({"path": "/Users/example-user/secret", "sid": "11111111-2222-4333-8444-555555555555"})
        self.assertNotIn("example-user", json.dumps(red))
        self.assertNotIn("11111111-2222-4333-8444-555555555555", json.dumps(red))

    def test_neutral_run_claude_prompt_delivery_and_d1_hygiene_regressions(self) -> None:
        # 1. NeutralRunscSandbox.run_claude MUST pass prompt via -p <prompt> (never masked host /tmp!)
        host_cmds: list[str] = []
        written_paths: list[str] = []

        class _RecTransport:
            def run_host(self, cmd: str, as_root: bool = True, timeout: int = 30):
                host_cmds.append(cmd)
                return _FakeCmdRes(0, '{"session_id":"abc","is_error":false}', "")

            def write_bytes(self, path: str, data: bytes) -> None:
                written_paths.append(path)

            def read_bytes(self, path: str) -> bytes:
                return b""

        nsb = neutral_sandbox.NeutralRunscSandbox(_RecTransport(), run_id="D1-Q01")
        nsb._bootstrapped = True
        res = nsb.run_claude(
            "Hello 'quoted' prompt",
            model="claude-opus-5-5",
            effort="medium",
            max_turns=14,
            timeout=120,
            allowed_tools=["Read", "Bash"],
            disallowed_tools=[],
            env={"HOME": "/home/agent/d1-q01"},
        )
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(written_paths, [], "run_claude must NOT write prompt to masked host /tmp")
        self.assertEqual(len(host_cmds), 1)
        self.assertNotIn("/tmp/d1-prompt", host_cmds[0])
        self.assertIn("-p", host_cmds[0])
        self.assertIn("claude-opus-5-5", host_cmds[0])

        # 2. guest_d1_claude_install_script must NOT create /usr/local/lib/m7-bt-real when enable_bt=False
        s_no_bt = d1_runner.guest_d1_claude_install_script(TEST_CATALOG, enable_bt=False)
        self.assertNotIn("/usr/local/lib/m7-bt-real", s_no_bt)
        s_with_bt = d1_runner.guest_d1_claude_install_script(TEST_CATALOG, enable_bt=True)
        self.assertIn("/usr/local/lib/m7-bt-real", s_with_bt)

        # 3. stage_d1_agent_secrets must tag Langfuse with raytrace-d1,<run_id>,<provider>,<mode>
        staged_blobs: dict[str, bytes] = {}

        class _StageTransport:
            def run_host(self, cmd: str, as_root: bool = True, timeout: int = 30):
                return _FakeCmdRes(0, "", "")

            def write_bytes(self, path: str, data: bytes) -> None:
                staged_blobs[path] = data

        d1_runner.stage_d1_agent_secrets(
            _StageTransport(),
            "/home/agent/d1-q07",
            claude_auth_file=self.auth_file,
            enable_bt=False,
            enable_lf=True,
            run_id="D1-Q07",
            provider="modal",
            mode="langfuse_only",
        )
        lf_blob = staged_blobs["/home/agent/d1-q07/.m7-secrets/langfuse.env"].decode("utf-8")
        self.assertIn("raytrace-d1,D1-Q07,modal,langfuse_only", lf_blob)
        self.assertNotIn("/home/agent/d1-q07/.m7-secrets/braintrust.key", staged_blobs)

        # 4. Disjoint calibration extracts guest VM clock domain
        cal = neutral_sandbox.run_disjoint_calibration(
            lambda cmd, **kw: _FakeCmdRes(0, "CALIBRATION_START_NS=1766000000000000000\nCAL_DETACHED_PID=99\nCALIBRATION_DONE_NS=1766000000123456789\n", ""),
            "/home/agent/d1-q01",
        )
        self.assertTrue(cal["calibration_ok"])
        self.assertEqual(cal["clock_domain"], "guest_vm")
        self.assertEqual(cal["calibration_finished_epoch_ns"], 1766000000123456789)

        # 5. NeutralE2BTransport and NeutralModalTransport work with zero RayTrace dependency
        class _FakeE2BSbx:
            sandbox_id = "e2b-neutral-1"

            class commands:
                @staticmethod
                def run(cmd, user="root", timeout=30):
                    return _FakeCmdRes(0, "aGVsbG8=", "")

            class files:
                @staticmethod
                def write(path, data, user="root"):
                    pass

        ntr = neutral_sandbox.NeutralE2BTransport(_FakeE2BSbx())
        self.assertEqual(ntr.provider, "e2b")
        self.assertEqual(ntr.read_bytes("/tmp/x"), b"hello")

        # 6. Post-run isolation contamination is detected fail-closed
        art_post = self.artifacts_dir / "post-contam"
        spec_q1 = _make_clean_d1_artifact(art_post, run_id="D1-Q01")
        post_obj = json.loads((art_post / "post_isolation_audit.json").read_text(encoding="utf-8"))
        post_obj["host"]["host_paths"]["opt_raytace"] = True
        (art_post / "post_isolation_audit.json").write_text(json.dumps(post_obj, indent=2) + "\n", encoding="utf-8")
        m7_runner.write_sha256sums(art_post)
        v_post = d1_runner.evaluate_d1_attempt(
            art_dir=art_post, spec=spec_q1, execution_status="completed", teardown_ok=True, catalog=TEST_CATALOG
        )
        self.assertEqual(v_post["run_validity"], "blocked")
        self.assertIn("post:raytrace_host_contamination:opt_raytace", v_post["validity_reason"])


if __name__ == "__main__":
    unittest.main()
