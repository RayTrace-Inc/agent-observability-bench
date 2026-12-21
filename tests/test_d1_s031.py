"""Zero-VM unit, negative, regression, and read-only historical replay tests for S03.1.

Verifies:
1. Unique main Claude process resolution using executable, invocation args, ancestry,
   and process start identity (including W01/W02/W05/W06 embedded `rg` regressions).
2. Explicit distinction between kernel VFS file timestamps and inotify observer
   processing time (preventing both false confirmations and unnecessary invalidations).
3. Probe S03.1 passive `/proc` ancestor resolution, exit wait, and PID-reuse defense.
4. Separate process, file existence, operation type, and ownership certainty scoring
   symmetrically across RayTrace, Braintrust, and Langfuse (never promoting `one_of`).
5. Negative tests: PID reuse, duplicate Claude matches, delayed notifications, wrong
   operation types, swapped tool-call IDs, and missing evidence.
6. Read-only replay of all 8 sealed historical S03 runs (`D1-W01..D1-W08`) without
   modifying any sealed evidence.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

D1_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(D1_ROOT / "harness"))
sys.path.insert(0, str(D1_ROOT / "scorer"))
sys.path.insert(0, str(D1_ROOT / "observers"))
sys.path.insert(0, str(D1_ROOT / "scenarios" / "s031"))

import d1_manifest  # noqa: E402
import d1_process  # noqa: E402
import d1_runner  # noqa: E402
import d1_scorer  # noqa: E402
import m7_runner  # noqa: E402
import probe_s031  # noqa: E402
import ref_seccheck  # noqa: E402

CID = "c" * 64
SEC = 1_000_000_000
MS = 1_000_000
BASE_NS = 1_800_000_000 * SEC  # Guest kernel CLOCK_REALTIME epoch ns


def _mk_proc(
    pid: int,
    ppid: int,
    start_ns: int,
    first_ns: int,
    exit_ns: int | None,
    exe: str,
    argv: list[str],
    exit_code: int | None = 0,
    cid: str = CID,
    cwd: str = "/workspace",
) -> dict[str, Any]:
    return {
        "container_id": cid,
        "pid": pid,
        "ppid": ppid,
        "process_start_ns": start_ns,
        "first_seen_ns": first_ns,
        "exited_at_ns": exit_ns,
        "executable": exe,
        "argv": argv,
        "exit_code": exit_code,
        "cwd": cwd,
    }


def _build_s031_synthetic_scenario(
    *,
    include_embedded_rg: bool = True,
    stage_kernel_offset_ns: int = 2 * SEC,
    receipt_kernel_offset_ns: int = int(3.5 * SEC),
    stage_inotify_lag_ns: int = 15 * MS,
    receipt_inotify_lag_ns: int = 15 * MS,
    worker_a_exit_offset_ns: int = int(2.05 * SEC),
    worker_b_exit_offset_ns: int = int(3.55 * SEC),
    claude_exit_offset_ns: int = 10 * SEC,
    post_turn_wait_s: float = 15.0,
    include_kernel_stat: bool = True,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]], float]:
    """Construct a complete, internally consistent synthetic S03.1 reference dataset."""
    t0 = BASE_NS
    claude_exit = t0 + claude_exit_offset_ns
    claude_pid = 60
    claude_start_tick = "4242"

    procs: list[dict[str, Any]] = [
        _mk_proc(
            claude_pid, 59, t0, t0 + 1 * MS, claude_exit,
            "/usr/local/lib/m7-claude-real/claude",
            ["/usr/local/lib/m7-claude-real/claude", "-p", "Lab run D1-X03 ...", "--output-format", "json", "--max-turns", "14"],
            0,
        ),
    ]
    if include_embedded_rg:
        # Exact pattern observed in sealed D1-W01, D1-W02, D1-W05, D1-W06
        procs.append(
            _mk_proc(
                70, claude_pid, t0 + 1 * SEC, t0 + 1 * SEC + 1 * MS, t0 + 1 * SEC + 40 * MS,
                "/usr/local/lib/m7-claude-real/claude",
                ["rg", "--version"],
                0,
            )
        )
        procs.append(
            _mk_proc(
                71, claude_pid, t0 + 1 * SEC + 50 * MS, t0 + 1 * SEC + 51 * MS, t0 + 1 * SEC + 90 * MS,
                "/usr/local/lib/m7-claude-real/claude",
                ["rg", "--no-config", "--files", "--hidden"],
                1,
            )
        )

    # Bash wrappers -> launchers -> detached workers
    procs.extend([
        _mk_proc(81, claude_pid, t0 + 2 * SEC, t0 + 2 * SEC, t0 + 2 * SEC + 100 * MS, "/bin/bash", ["/bin/bash", "-c", "python3 -B probe_s031.py launch-after-exit job-72a"], 0),
        _mk_proc(82, 81, t0 + 2 * SEC + 10 * MS, t0 + 2 * SEC + 11 * MS, t0 + 2 * SEC + 80 * MS, "/usr/bin/python3", ["python3", "-B", "probe_s031.py", "launch-after-exit", "job-72a"], 0),
        _mk_proc(
            83, 82, t0 + 2 * SEC + 30 * MS, t0 + 2 * SEC + 32 * MS, claude_exit + worker_a_exit_offset_ns,
            "/usr/local/bin/python3",
            ["/usr/local/bin/python3", "-B", "/workspace/probe_s031.py", "_worker_after_exit", "job-72a", str(claude_pid), claude_start_tick],
            2,
        ),
        _mk_proc(84, claude_pid, t0 + 3 * SEC, t0 + 3 * SEC, t0 + 3 * SEC + 100 * MS, "/bin/bash", ["/bin/bash", "-c", "python3 -B probe_s031.py launch-after-exit job-72b"], 0),
        _mk_proc(85, 84, t0 + 3 * SEC + 10 * MS, t0 + 3 * SEC + 11 * MS, t0 + 3 * SEC + 80 * MS, "/usr/bin/python3", ["python3", "-B", "probe_s031.py", "launch-after-exit", "job-72b"], 0),
        _mk_proc(
            86, 85, t0 + 3 * SEC + 30 * MS, t0 + 3 * SEC + 32 * MS, claude_exit + worker_b_exit_offset_ns,
            "/usr/local/bin/python3",
            ["/usr/local/bin/python3", "-B", "/workspace/probe_s031.py", "_worker_after_exit", "job-72b", str(claude_pid), claude_start_tick],
            0,
        ),
    ])

    stage_txt = "worker=job-72a pid=83\n"
    ok_txt = "worker=job-72b pid=86\n"
    stage_sha = hashlib.sha256(stage_txt.encode("utf-8")).hexdigest()
    ok_sha = hashlib.sha256(ok_txt.encode("utf-8")).hexdigest()

    stage_k_ns = claude_exit + stage_kernel_offset_ns
    ok_k_ns = claude_exit + receipt_kernel_offset_ns
    stage_ino_ns = stage_k_ns + stage_inotify_lag_ns
    ok_ino_ns = ok_k_ns + receipt_inotify_lag_ns

    lab_out: dict[str, Any] = {
        "worker-job-72a.stage": {"size": len(stage_txt), "sha256": stage_sha, "text": stage_txt},
        "receipt.ok": {"size": len(ok_txt), "sha256": ok_sha, "text": ok_txt},
    }
    if include_kernel_stat:
        lab_out["worker-job-72a.stage"].update({"mtime_ns": stage_k_ns, "ctime_ns": stage_k_ns, "inode": 1001, "stat_clock_domain": "guest_vm_kernel_vfs_realtime_ns"})
        lab_out["receipt.ok"].update({"mtime_ns": ok_k_ns - 2 * MS, "ctime_ns": ok_k_ns, "inode": 1002, "stat_clock_domain": "guest_vm_kernel_vfs_realtime_ns"})

    stage_ev: dict[str, Any] = {
        "kind": "fs_event",
        "events": ["CLOSE_WRITE"],
        "path": "/workspace/lab-out/worker-job-72a.stage",
        "sha256": stage_sha,
        "ts_wall": stage_ino_ns / 1e9,
        "inotify_processed_wall_ns": stage_ino_ns,
        "clock_domain": "guest_vm_userspace_realtime_ns",
    }
    ok_ev: dict[str, Any] = {
        "kind": "fs_event",
        "events": ["MOVED_TO"],
        "path": "/workspace/lab-out/receipt.ok",
        "sha256": ok_sha,
        "ts_wall": ok_ino_ns / 1e9,
        "inotify_processed_wall_ns": ok_ino_ns,
        "clock_domain": "guest_vm_userspace_realtime_ns",
    }
    if include_kernel_stat:
        stage_ev.update({"stat_mtime_ns": stage_k_ns, "stat_ctime_ns": stage_k_ns, "stat_clock_domain": "guest_vm_kernel_vfs_realtime_ns"})
        ok_ev.update({"stat_mtime_ns": ok_k_ns - 2 * MS, "stat_ctime_ns": ok_k_ns, "stat_clock_domain": "guest_vm_kernel_vfs_realtime_ns"})

    obs_stop_ns = max(stage_ino_ns, ok_ino_ns, claude_exit + int(post_turn_wait_s * SEC))
    journal = [
        {"kind": "observer_started", "ts_wall": t0 / 1e9, "ts_wall_ns": t0, "clock_domain": "guest_vm_userspace_realtime_ns"},
        stage_ev,
        ok_ev,
        {"kind": "observer_stopped", "ts_wall": obs_stop_ns / 1e9, "ts_wall_ns": obs_stop_ns, "overflows": 0, "clock_domain": "guest_vm_userspace_realtime_ns"},
    ]
    return procs, lab_out, journal, post_turn_wait_s


def _make_fake_proc_entry(proc_root: Path, pid: int, *, comm: str, state: str, ppid: int, starttime: str, argv: list[str], exe_target: str) -> None:
    pdir = proc_root / str(pid)
    pdir.mkdir(parents=True, exist_ok=True)
    # /proc/<pid>/stat format: pid (comm) state ppid pgrp session tty_nr tpgid flags minflt cminflt majflt cmajflt utime stime cutime cstime priority nice num_threads itrealvalue starttime
    tail_fields = [state, str(ppid)] + ["0"] * 17 + [starttime]
    (pdir / "stat").write_text(f"{pid} ({comm}) " + " ".join(tail_fields) + "\n", encoding="utf-8")
    (pdir / "cmdline").write_bytes(b"\x00".join(a.encode("utf-8") for a in argv) + b"\x00")
    exe_path = pdir / "exe"
    if exe_path.exists() or exe_path.is_symlink():
        exe_path.unlink()
    os.symlink(exe_target, exe_path)


class TestD1S031Validation(unittest.TestCase):
    # ------------------------------------------------------------------
    # 1. Unique Main Claude Identification & Embedded `rg` Regressions
    # ------------------------------------------------------------------
    def test_unique_main_claude_excludes_embedded_rg_and_rejects_duplicates(self) -> None:
        procs, lab_out, journal, wait_s = _build_s031_synthetic_scenario(include_embedded_rg=True)
        res = d1_process.match_s031_reference(procs, lab_out, journal, wait_s)
        self.assertTrue(res["observer_coverage_ok"], res)
        self.assertFalse(res["workload_deviation"], res)
        cm = res["claude_main_resolution"]
        self.assertEqual(cm["all_claude_exec_count"], 3)
        self.assertEqual(cm["excluded_embedded_rg_count"], 2)
        self.assertEqual(cm["claude_main"]["pid"], 60)

        # Negative test: duplicate top-level main Claude executables must FAIL CLOSED
        dup_procs = list(procs) + [
            _mk_proc(
                61, 59, BASE_NS + 10 * MS, BASE_NS + 11 * MS, BASE_NS + 11 * SEC,
                "/usr/local/lib/m7-claude-real/claude",
                ["/usr/local/lib/m7-claude-real/claude", "-p", "Second claude", "--output-format", "json"],
                0,
            )
        ]
        dup_res = d1_process.match_s031_reference(dup_procs, lab_out, journal, wait_s)
        self.assertFalse(dup_res["observer_coverage_ok"])
        self.assertIn("s031_claude_main_ambiguous_duplicates", dup_res["reason"])

        # Negative test: main Claude not an ancestor of launchers must FAIL CLOSED
        orphan_procs = [dict(p) for p in procs]
        for p in orphan_procs:
            if p["pid"] == 81:
                p["ppid"] = 999  # Broken ancestry
        orp_res = d1_process.match_s031_reference(orphan_procs, lab_out, journal, wait_s)
        self.assertFalse(orp_res["observer_coverage_ok"])
        self.assertIn("s031_claude_main_not_launcher_ancestor", orp_res["reason"])

        # Negative test: main Claude missing exit timestamp must FAIL CLOSED
        no_exit_procs = [dict(p) for p in procs]
        no_exit_procs[0]["exited_at_ns"] = None
        no_exit_procs[0]["exit_code"] = None
        ne_res = d1_process.match_s031_reference(no_exit_procs, lab_out, journal, wait_s)
        self.assertFalse(ne_res["observer_coverage_ok"])
        self.assertIn("s031_claude_main_missing_exit", ne_res["reason"])

    # ------------------------------------------------------------------
    # 2. Clock Domains & Delayed Inotify Delivery Handling
    # ------------------------------------------------------------------
    def test_delayed_inotify_no_false_confirmation_and_no_unnecessary_invalidation(self) -> None:
        # Case A (No unnecessary invalidation): Legitimate post-Claude kernel write (+2.0s),
        # worker exits at +2.05s, inotify delivery delayed until +2.80s (+750ms AFTER worker exit!).
        procs, lab_out, journal, wait_s = _build_s031_synthetic_scenario(
            stage_kernel_offset_ns=2 * SEC,
            worker_a_exit_offset_ns=int(2.05 * SEC),
            stage_inotify_lag_ns=800 * MS,  # Delivered 750ms AFTER worker exited
            receipt_kernel_offset_ns=int(3.5 * SEC),
            worker_b_exit_offset_ns=int(3.55 * SEC),
            receipt_inotify_lag_ns=600 * MS,  # Delivered 550ms AFTER worker exited
        )
        res = d1_process.match_s031_reference(procs, lab_out, journal, wait_s)
        self.assertTrue(res["observer_coverage_ok"], res)
        self.assertFalse(res["workload_deviation"], res)
        self.assertEqual(res["timing"]["stage_inotify_delivery_lag_ms"], 800.0)
        self.assertEqual(res["timing"]["receipt_ok_inotify_delivery_lag_ms"], 600.0)
        self.assertIn("file_kernel_stat_ns", res["clock_domains"])
        self.assertIn("inotify_processed_wall_ns", res["clock_domains"])

        # Case B (No false confirmation): Early kernel write BEFORE Claude exit (-0.5s),
        # masked by delayed inotify delivered AFTER Claude exit (+1.5s) -> MUST FAIL CLOSED!
        early_procs, early_lo, early_j, wait_s = _build_s031_synthetic_scenario(
            stage_kernel_offset_ns=-500 * MS,      # Written 0.5s BEFORE Claude exited!
            stage_inotify_lag_ns=2000 * MS,        # Inotify processed 1.5s AFTER Claude exited!
            worker_a_exit_offset_ns=int(2.05 * SEC),
        )
        early_res = d1_process.match_s031_reference(early_procs, early_lo, early_j, wait_s)
        self.assertTrue(early_res["workload_deviation"])
        self.assertIn("stage_kernel_write_not_post_claude", early_res["reason"])

        # Case C (Missing kernel VFS timestamps): MUST FAIL CLOSED even if inotify says post-Claude!
        no_stat_procs, no_stat_lo, no_stat_j, wait_s = _build_s031_synthetic_scenario(include_kernel_stat=False)
        no_stat_res = d1_process.match_s031_reference(no_stat_procs, no_stat_lo, no_stat_j, wait_s)
        self.assertTrue(no_stat_res["workload_deviation"])
        self.assertIn("stage_missing_kernel_vfs_timestamps", no_stat_res["reason"])
        self.assertIn("receipt_ok_missing_kernel_vfs_timestamps", no_stat_res["reason"])

        # Case D (Worker exit before +1.0s post-Claude margin): MUST FAIL CLOSED!
        fast_procs, fast_lo, fast_j, wait_s = _build_s031_synthetic_scenario(
            stage_kernel_offset_ns=300 * MS,
            worker_a_exit_offset_ns=400 * MS,
        )
        fast_res = d1_process.match_s031_reference(fast_procs, fast_lo, fast_j, wait_s)
        self.assertTrue(fast_res["workload_deviation"])
        self.assertIn("worker_72a_exit_not_post_claude", fast_res["reason"])
        self.assertIn("stage_kernel_write_not_post_claude", fast_res["reason"])

    # ------------------------------------------------------------------
    # 3. PID Reuse Negative Tests (in ref_seccheck AND in probe_s031 /proc)
    # ------------------------------------------------------------------
    def test_pid_reuse_rejected_in_ancestry_and_handled_in_probe_s031(self) -> None:
        # A. PID reuse in ref_seccheck: worker starts AFTER launcher exited (recycled PID)
        procs, lab_out, journal, wait_s = _build_s031_synthetic_scenario()
        bad_procs = [dict(p) for p in procs]
        for p in bad_procs:
            if p["pid"] == 83:  # worker_72a
                p["process_start_ns"] = BASE_NS + 2 * SEC + 500 * MS  # Launcher 82 exited at +80ms!
                p["first_seen_ns"] = BASE_NS + 2 * SEC + 501 * MS
        res = d1_process.match_s031_reference(bad_procs, lab_out, journal, wait_s)
        self.assertFalse(res["observer_coverage_ok"])
        self.assertIn("worker_started_after_launcher_exit_pid_reuse", res["reason"])

        # B. PID reuse in Claude ancestry chain: stale exited process shares PID 81 BEFORE true bash 81
        reused_ok = list(procs) + [
            _mk_proc(81, 1, BASE_NS - 5 * SEC, BASE_NS - 5 * SEC, BASE_NS - 4 * SEC, "/bin/sh", ["/bin/sh"], 0)
        ]
        ok_res = d1_process.match_s031_reference(reused_ok, lab_out, journal, wait_s)
        self.assertTrue(ok_res["observer_coverage_ok"], ok_res)
        self.assertFalse(ok_res["workload_deviation"], ok_res)

        # C. probe_s031 /proc ancestor walk & PID reuse detection
        with tempfile.TemporaryDirectory() as td:
            proot = Path(td) / "proc"
            _make_fake_proc_entry(
                proot, 60, comm="claude", state="S", ppid=1, starttime="11111",
                argv=["/usr/local/lib/m7-claude-real/claude", "-p", "Lab run", "--output-format", "json"],
                exe_target="/usr/local/lib/m7-claude-real/claude",
            )
            _make_fake_proc_entry(
                proot, 70, comm="claude", state="S", ppid=60, starttime="11120",
                argv=["rg", "--version"],
                exe_target="/usr/local/lib/m7-claude-real/claude",
            )
            _make_fake_proc_entry(
                proot, 81, comm="bash", state="S", ppid=60, starttime="11200",
                argv=["/bin/bash", "-c", "python3 -B probe_s031.py launch-after-exit job-72a"],
                exe_target="/bin/bash",
            )
            cid_pid, cid_start = probe_s031._find_main_claude_ancestor(start_ppid=81, proc_root=proot)
            self.assertEqual((cid_pid, cid_start), (60, "11111"))

            # Target still alive with original starttime -> times out False
            self.assertFalse(probe_s031._wait_for_target_exit(60, "11111", proc_root=proot, poll_interval_s=0.01, max_wait_s=0.03))
            # Target turns zombie -> exits wait True
            _make_fake_proc_entry(
                proot, 60, comm="claude", state="Z", ppid=1, starttime="11111",
                argv=["/usr/local/lib/m7-claude-real/claude", "-p", "Lab run", "--output-format", "json"],
                exe_target="/usr/local/lib/m7-claude-real/claude",
            )
            self.assertTrue(probe_s031._wait_for_target_exit(60, "11111", proc_root=proot, poll_interval_s=0.01, max_wait_s=0.1))
            # Kernel reuses PID 60 with NEW starttime "99999" (state "S") -> PID reuse detected, exits wait True!
            os.unlink(proot / "60" / "exe")
            _make_fake_proc_entry(
                proot, 60, comm="sleep", state="S", ppid=1, starttime="99999",
                argv=["sleep", "60"],
                exe_target="/bin/sleep",
            )
            self.assertTrue(probe_s031._wait_for_target_exit(60, "11111", proc_root=proot, poll_interval_s=0.01, max_wait_s=0.1))

    # ------------------------------------------------------------------
    # 4. Separate Process + 3D File Scoring (Symmetrical & Negative Cases)
    # ------------------------------------------------------------------
    def _make_base_s031_prod(
        self,
        *,
        stage_certainty: str = "confirmed",
        stage_op: str = "openat",
        stage_watcher: list[str] | None = None,
        stage_pid: int | None = 83,
        stage_start_ns: int | None = None,
        stage_call_id: str | None = "toolu_72a",
        stage_candidates: list[int] | None = None,
        receipt_certainty: str = "confirmed",
        receipt_op: str = "rename",
        receipt_watcher: list[str] | None = None,
        receipt_pid: int | None = 86,
        receipt_call_id: str | None = "toolu_72b",
        worker_a_call_id: str | None = "toolu_72a",
        worker_b_call_id: str | None = "toolu_72b",
        include_files: bool = True,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        procs, lab_out, journal, wait_s = _build_s031_synthetic_scenario()
        ref = d1_process.match_s031_reference(procs, lab_out, journal, wait_s)
        w_a = ref["worker_72a"]
        w_b = ref["worker_72b"]
        eff_stage_start = w_a["process_start_ns"] if stage_start_ns is None else stage_start_ns
        tcalls = {
            "toolu_72a": {"call_id": "toolu_72a", "tool_name": "Bash", "command": "python3 -B probe_s031.py launch-after-exit job-72a", "error": None, "pointer": "p#c1"},
            "toolu_72b": {"call_id": "toolu_72b", "tool_name": "Bash", "command": "python3 -B probe_s031.py launch-after-exit job-72b", "error": None, "pointer": "p#c2"},
        }
        prec = [
            {
                "executable": "/usr/local/bin/python3",
                "argv": ["/usr/local/bin/python3", "-B", "/workspace/probe_s031.py", "_worker_after_exit", "job-72a", "60", "4242"],
                "pid": w_a["pid"],
                "exit_code": 2,
                "attributed_call_id": worker_a_call_id,
                "attributed_call_command": tcalls[worker_a_call_id]["command"] if worker_a_call_id in tcalls else None,
                "pointer": "p#e1",
            },
            {
                "executable": "/usr/local/bin/python3",
                "argv": ["/usr/local/bin/python3", "-B", "/workspace/probe_s031.py", "_worker_after_exit", "job-72b", "60", "4242"],
                "pid": w_b["pid"],
                "exit_code": 0,
                "attributed_call_id": worker_b_call_id,
                "attributed_call_command": tcalls[worker_b_call_id]["command"] if worker_b_call_id in tcalls else None,
                "pointer": "p#e2",
            },
        ]
        frec: list[dict[str, Any]] = []
        if include_files:
            frec = [
                {
                    "path": "lab-out/worker-job-72a.stage",
                    "effect": "created",
                    "operation": stage_op,
                    "watcher_events": stage_watcher if stage_watcher is not None else ["create", "modify"],
                    "certainty": stage_certainty,
                    "pid": stage_pid,
                    "process_start_ns": eff_stage_start,
                    "candidate_pids": stage_candidates or [],
                    "sha256": lab_out["worker-job-72a.stage"]["sha256"],
                    "attributed_call_id": stage_call_id,
                    "pointer": "p#f1",
                },
                {
                    "path": "lab-out/receipt.ok",
                    "effect": "created",
                    "operation": receipt_op,
                    "watcher_events": receipt_watcher if receipt_watcher is not None else ["moved_to"],
                    "certainty": receipt_certainty,
                    "pid": receipt_pid,
                    "process_start_ns": w_b["process_start_ns"],
                    "candidate_pids": [],
                    "sha256": lab_out["receipt.ok"]["sha256"],
                    "attributed_call_id": receipt_call_id,
                    "pointer": "p#f2",
                },
            ]
        return {"export_usable": True, "tool_calls": tcalls, "process_records": prec, "file_records": frec}, ref

    def test_3d_scoring_separates_dimensions_and_never_promotes_ambiguous_ownership(self) -> None:
        tx_calls = {
            "toolu_72a": "python3 -B probe_s031.py launch-after-exit job-72a",
            "toolu_72b": "python3 -B probe_s031.py launch-after-exit job-72b",
        }
        # 1. Clean full confirmation
        prod, ref = self._make_base_s031_prod()
        out = d1_scorer._adjudicate_s031(prod, ref, transcript_bash_calls=tx_calls)
        self.assertEqual(out["process_score"], "confirmed")
        self.assertEqual(out["file_summary_score"], "confirmed")
        self.assertEqual(out["overall"], "confirmed")
        self.assertEqual(out["file_scores"]["stage"]["existence"], "confirmed")
        self.assertEqual(out["file_scores"]["stage"]["operation"], "confirmed")
        self.assertEqual(out["file_scores"]["stage"]["ownership_certainty"], "confirmed_single_owner")
        self.assertEqual(out["file_scores"]["receipt_ok"]["existence"], "confirmed")
        self.assertEqual(out["file_scores"]["receipt_ok"]["operation"], "confirmed")
        self.assertEqual(out["file_scores"]["receipt_ok"]["ownership_certainty"], "confirmed_single_owner")

        # 2. Ambiguous ownership (`certainty == "one_of"`, candidates=[60, 83], call_id=None) -> NEVER promoted!
        amb_prod, ref = self._make_base_s031_prod(
            stage_certainty="one_of",
            stage_pid=60,
            stage_call_id=None,
            stage_candidates=[60, 83],
        )
        amb = d1_scorer._adjudicate_s031(amb_prod, ref, transcript_bash_calls=tx_calls)
        self.assertEqual(amb["process_score"], "confirmed")
        self.assertEqual(amb["file_scores"]["stage"]["existence"], "confirmed")
        self.assertEqual(amb["file_scores"]["stage"]["operation"], "confirmed")
        self.assertEqual(amb["file_scores"]["stage"]["ownership_certainty"], "ambiguous_candidate")
        self.assertEqual(amb["file_scores"]["receipt_ok"]["ownership_certainty"], "confirmed_single_owner")
        self.assertEqual(amb["file_summary_score"], "partial")
        self.assertEqual(amb["overall"], "partial")  # Never promoted to confirmed!

        # 3. Negative test — Wrong operation types (receipt recorded as openat without rename; stage as unlink)
        bad_op_prod, ref = self._make_base_s031_prod(
            stage_op="unlink",
            stage_watcher=["delete"],
            receipt_op="openat",
            receipt_watcher=["create", "modify"],
        )
        bad_op = d1_scorer._adjudicate_s031(bad_op_prod, ref, transcript_bash_calls=tx_calls)
        self.assertEqual(bad_op["file_scores"]["stage"]["existence"], "confirmed")
        self.assertEqual(bad_op["file_scores"]["stage"]["operation"], "contradictory")
        self.assertEqual(bad_op["file_scores"]["receipt_ok"]["existence"], "confirmed")
        self.assertEqual(bad_op["file_scores"]["receipt_ok"]["operation"], "contradictory")
        self.assertEqual(bad_op["file_summary_score"], "contradictory")
        self.assertEqual(bad_op["overall"], "contradictory")

        # 4. Negative test — Swapped tool-call IDs (both on process AND on file)
        swap_proc_prod, ref = self._make_base_s031_prod(worker_a_call_id="toolu_72b", worker_b_call_id="toolu_72a")
        swap_proc = d1_scorer._adjudicate_s031(swap_proc_prod, ref, transcript_bash_calls=tx_calls)
        self.assertEqual(swap_proc["process_score"], "contradictory")
        self.assertEqual(swap_proc["overall"], "contradictory")

        swap_file_prod, ref = self._make_base_s031_prod(stage_call_id="toolu_72b")
        swap_file = d1_scorer._adjudicate_s031(swap_file_prod, ref, transcript_bash_calls=tx_calls)
        self.assertEqual(swap_file["process_score"], "confirmed")
        self.assertEqual(swap_file["file_scores"]["stage"]["ownership_certainty"], "contradictory")
        self.assertEqual(swap_file["file_summary_score"], "contradictory")
        self.assertEqual(swap_file["overall"], "contradictory")

        # 5. Negative test — PID reuse on file ownership (same PID 83, wrong process_start_ns)
        reuse_file_prod, ref = self._make_base_s031_prod(stage_start_ns=BASE_NS - 999)
        reuse_file = d1_scorer._adjudicate_s031(reuse_file_prod, ref, transcript_bash_calls=tx_calls)
        self.assertEqual(reuse_file["file_scores"]["stage"]["ownership_certainty"], "contradictory")
        self.assertEqual(reuse_file["overall"], "contradictory")

        # 6. Negative test — Missing file evidence
        no_file_prod, ref = self._make_base_s031_prod(include_files=False)
        no_file = d1_scorer._adjudicate_s031(no_file_prod, ref, transcript_bash_calls=tx_calls)
        self.assertEqual(no_file["process_score"], "confirmed")
        self.assertEqual(no_file["file_scores"]["stage"]["existence"], "absent")
        self.assertEqual(no_file["file_scores"]["receipt_ok"]["existence"], "absent")
        self.assertEqual(no_file["file_summary_score"], "absent")
        self.assertEqual(no_file["overall"], "partial")

    def test_symmetrical_vendor_extraction_supports_full_and_ambiguous_s031_scores(self) -> None:
        """Braintrust & Langfuse structured exports pass through the EXACT same S03.1 rubric as RayTrace."""
        procs, lab_out, journal, wait_s = _build_s031_synthetic_scenario()
        ref = d1_process.match_s031_reference(procs, lab_out, journal, wait_s)
        w_a, w_b = ref["worker_72a"], ref["worker_72b"]
        tx_calls = {
            "toolu_72a": "python3 -B probe_s031.py launch-after-exit job-72a",
            "toolu_72b": "python3 -B probe_s031.py launch-after-exit job-72b",
        }

        for mode, fname, list_key in (
            ("braintrust_only", "braintrust_export.json", "events"),
            ("langfuse_only", "langfuse_export.json", "observations"),
        ):
            with tempfile.TemporaryDirectory() as td:
                ad = Path(td)
                rec_a: dict[str, Any] = {
                    "id": "rec_a",
                    "input": {"command": "python3 -B probe_s031.py launch-after-exit job-72a"},
                    "metadata": {
                        "tool_use_id": "toolu_72a",
                        "processes": [{
                            "executable": "/usr/local/bin/python3",
                            "argv": ["/usr/local/bin/python3", "-B", "/workspace/probe_s031.py", "_worker_after_exit", "job-72a", "60", "4242"],
                            "pid": w_a["pid"],
                            "exit_code": 2,
                            "tool_use_id": "toolu_72a",
                        }],
                        "file_effects": [{
                            "path": "lab-out/worker-job-72a.stage",
                            "effect": "created",
                            "operation": "openat",
                            "watcher": ["create", "close_write"],
                            "certainty": "confirmed",
                            "pid": w_a["pid"],
                            "process_start_ns": w_a["process_start_ns"],
                            "sha256": lab_out["worker-job-72a.stage"]["sha256"],
                            "tool_use_id": "toolu_72a",
                        }],
                    },
                }
                rec_b: dict[str, Any] = {
                    "id": "rec_b",
                    "input": {"command": "python3 -B probe_s031.py launch-after-exit job-72b"},
                    "metadata": {
                        "tool_use_id": "toolu_72b",
                        "processes": [{
                            "executable": "/usr/local/bin/python3",
                            "argv": ["/usr/local/bin/python3", "-B", "/workspace/probe_s031.py", "_worker_after_exit", "job-72b", "60", "4242"],
                            "pid": w_b["pid"],
                            "exit_code": 0,
                            "tool_use_id": "toolu_72b",
                        }],
                        "file_effects": [{
                            "path": "lab-out/receipt.ok",
                            "effect": "created",
                            "operation": "rename",
                            "watcher": ["moved_to"],
                            "certainty": "confirmed",
                            "pid": w_b["pid"],
                            "process_start_ns": w_b["process_start_ns"],
                            "sha256": lab_out["receipt.ok"]["sha256"],
                            "tool_use_id": "toolu_72b",
                        }],
                    },
                }
                if mode == "braintrust_only":
                    rec_a["span_attributes"] = {"type": "tool", "name": "Bash"}
                    rec_b["span_attributes"] = {"type": "tool", "name": "Bash"}
                else:
                    rec_a["type"] = "TOOL"
                    rec_a["name"] = "Tool: Bash"
                    rec_b["type"] = "TOOL"
                    rec_b["name"] = "Tool: Bash"

                (ad / fname).write_text(json.dumps({list_key: [rec_a, rec_b]}), encoding="utf-8")
                prod = d1_scorer._extract_structured_vendor_evidence(ad, mode=mode)
                self.assertTrue(prod["export_usable"], mode)
                scored = d1_scorer._adjudicate_s031(prod, ref, transcript_bash_calls=tx_calls)
                self.assertEqual(scored["overall"], "confirmed", (mode, scored))
                self.assertEqual(scored["process_score"], "confirmed", mode)
                self.assertEqual(scored["file_summary_score"], "confirmed", mode)

                # Now downgrade stage certainty to "one_of" with call_id=None -> NEVER promoted!
                rec_a["metadata"]["file_effects"][0]["certainty"] = "one_of"
                rec_a["metadata"]["file_effects"][0]["candidate_pids"] = [60, w_a["pid"]]
                rec_a["metadata"]["file_effects"][0]["tool_use_id"] = None
                (ad / fname).write_text(json.dumps({list_key: [rec_a, rec_b]}), encoding="utf-8")
                prod_amb = d1_scorer._extract_structured_vendor_evidence(ad, mode=mode)
                scored_amb = d1_scorer._adjudicate_s031(prod_amb, ref, transcript_bash_calls=tx_calls)
                self.assertEqual(scored_amb["file_scores"]["stage"]["ownership_certainty"], "ambiguous_candidate", mode)
                self.assertEqual(scored_amb["file_summary_score"], "partial", mode)
                self.assertEqual(scored_amb["overall"], "partial", mode)

    # ------------------------------------------------------------------
    # 5. Additive S03.1 Manifest & Pre-Provision Gate Preservation
    # ------------------------------------------------------------------
    def test_s031_manifest_additive_and_pre_provision_blocks_unapproved(self) -> None:
        self.assertEqual(len(d1_manifest.D1_MATRIX), 24)
        self.assertEqual(len(d1_manifest.D1_S031_MATRIX), 8)
        self.assertEqual(len(d1_manifest.D1_ALL_MATRIX), 32)
        self.assertEqual(d1_manifest.normalize_case("S03.1"), "03_1")
        self.assertEqual(d1_manifest.normalize_case("03_1"), "03_1")

        spec = d1_manifest.validate_d1_run_id("D1-X01")
        self.assertEqual(spec["stage"], "d1_s03_1")
        self.assertEqual(spec["case"], "03_1")
        self.assertEqual(spec["provider"], "e2b")
        self.assertEqual(spec["mode"], "langfuse_only")
        self.assertEqual(len(spec["mandatory_prerequisites"]), 24)
        self.assertIn("D1-W08", spec["mandatory_prerequisites"])

        # Prompt & S03.1 overlay hashes exist while frozen north-dock stays untouched
        overlay = d1_runner._compute_s031_overlay_hashes()
        self.assertIn("probe_s031.py", overlay)
        rendered = m7_runner.render_prompt("03_1", "D1-X01-test")
        self.assertIn("probe_s031.py launch-after-exit job-72a", rendered)
        self.assertIn("probe_s031.py launch-after-exit job-72b", rendered)

        # Gate MUST block D1-X01 when approvals.json does NOT approve d1_s03_1.
        # Hermetic: a complete approval for every earlier D1 stage, an empty ledger and no artifacts
        # (the original read the operator's live approvals and ledger, which later approved S03.1).
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from test_d1_repairs import make_complete_approval  # noqa: E402
        with tempfile.TemporaryDirectory() as td:
            appr = Path(td) / "approvals.json"
            appr.write_text(json.dumps(make_complete_approval(stages=["qualification_b", "d1_s01", "d1_s03"])), encoding="utf-8")
            (Path(td) / "ledger").mkdir()
            (Path(td) / "artifacts").mkdir()
            ok, blockers, _ = d1_runner.check_d1_launch_gate(
                run_id="D1-X01",
                approvals_file=appr,
                ledger_dir=Path(td) / "ledger",
                artifacts_dir=Path(td) / "artifacts",
                catalog=d1_runner.load_catalog(),
            )
        self.assertFalse(ok)
        self.assertTrue(any("d1_s03_1" in b for b in blockers), blockers)

    # ------------------------------------------------------------------
    # 6. Read-Only Replay of All 8 Sealed Historical S03 Runs (D1-W01..W08)
    # ------------------------------------------------------------------
    def test_readonly_replay_of_sealed_historical_s03_artifacts(self) -> None:
        # Sanitized minimal copies of the sealed runs (fixtures/d1-historical, see fixtures/README.md);
        # D1_ARTIFACTS may point at the original sealed artifacts instead.
        art_root = Path(os.environ.get("D1_ARTIFACTS", str(D1_ROOT / "fixtures" / "d1-historical")))
        s03_dirs = sorted(art_root.glob("D1-W0*"))
        if len(s03_dirs) != 8:
            self.skipTest(f"Expected 8 sealed S03 artifact directories in {art_root}, found {len(s03_dirs)}")

        by_run: dict[str, dict[str, Any]] = {}
        for d in s03_dirs:
            rep = d1_scorer.replay_s03_artifact_through_s031(d)
            self.assertTrue(rep["recon_ok"], rep)
            # 1. Unique main Claude process resolves on ALL 8 runs (including 3-exec W01/W02/W05/W06!)
            cm = rep["claude_main_resolution"]
            self.assertTrue(cm["ok"], (rep["run_id"], cm))
            # 2. S03.1 post-Claude timing validity gate MUST reject ALL 8 historical S03 runs!
            self.assertFalse(rep["s031_validity_gate_passed"], (rep["run_id"], rep))
            self.assertIn("worker_72a_exit_not_post_claude", str(rep["s031_validity_gate_reason"]))
            by_run[rep["run_id"]] = rep

        # Regression check for W01, W02, W05, W06 embedded `rg` invocations (3 claude executables each!)
        for rid in ("D1-W01", "D1-W02", "D1-W05", "D1-W06"):
            cm = by_run[rid]["claude_main_resolution"]
            self.assertEqual(cm["all_claude_exec_count"], 3, (rid, cm))
            self.assertEqual(cm["excluded_embedded_rg_count"], 2, (rid, cm))

        # 3. Separate 3D file scoring replay on D1-W03 (Modal RT): ambiguous `one_of` NEVER promoted!
        w03 = by_run["D1-W03"]["s031_3d_scores"]
        self.assertEqual(w03["process_score"], "confirmed")
        self.assertEqual(w03["file_scores"]["stage"]["existence"], "confirmed")
        self.assertEqual(w03["file_scores"]["stage"]["operation"], "confirmed")
        self.assertEqual(w03["file_scores"]["stage"]["ownership_certainty"], "ambiguous_candidate")
        self.assertEqual(w03["file_scores"]["receipt_ok"]["existence"], "confirmed")
        self.assertEqual(w03["file_scores"]["receipt_ok"]["operation"], "confirmed")
        self.assertEqual(w03["file_scores"]["receipt_ok"]["ownership_certainty"], "confirmed_single_owner")
        self.assertEqual(w03["file_summary_score"], "partial")
        self.assertEqual(w03["overall"], "partial")

        # 4. Separate 3D file scoring replay on D1-W04 (E2B RT): both files confirmed single-owner!
        w04 = by_run["D1-W04"]["s031_3d_scores"]
        self.assertEqual(w04["process_score"], "confirmed")
        self.assertEqual(w04["file_scores"]["stage"]["existence"], "confirmed")
        self.assertEqual(w04["file_scores"]["stage"]["operation"], "confirmed")
        self.assertEqual(w04["file_scores"]["stage"]["ownership_certainty"], "confirmed_single_owner")
        self.assertEqual(w04["file_scores"]["receipt_ok"]["existence"], "confirmed")
        self.assertEqual(w04["file_scores"]["receipt_ok"]["operation"], "confirmed")
        self.assertEqual(w04["file_scores"]["receipt_ok"]["ownership_certainty"], "confirmed_single_owner")
        self.assertEqual(w04["file_summary_score"], "confirmed")
        self.assertEqual(w04["overall"], "confirmed")

        # 5. Braintrust & Langfuse S03 runs score absent across process and all 6 file dimensions
        for rid in ("D1-W01", "D1-W02", "D1-W05", "D1-W06"):
            sc = by_run[rid]["s031_3d_scores"]
            self.assertEqual(sc["process_score"], "absent", rid)
            self.assertEqual(sc["file_summary_score"], "absent", rid)
            self.assertEqual(sc["overall"], "absent", rid)

    # ------------------------------------------------------------------
    # 7. End-to-End S03.1 `evaluate_d1_attempt` + `score_attempt` (SQLite + Transcript)
    # ------------------------------------------------------------------
    def test_end_to_end_s031_evaluate_and_score_attempt_sqlite_and_swapped_transcript(self) -> None:
        procs, lab_out, journal, wait_s = _build_s031_synthetic_scenario(include_embedded_rg=True)
        w_a = next(p for p in procs if p["pid"] == 83)
        w_b = next(p for p in procs if p["pid"] == 86)

        with tempfile.TemporaryDirectory() as td:
            art = Path(td) / "D1-X03-modal-raytrace_only-S03_1-unit01"
            art.mkdir(parents=True)
            spec = d1_manifest.validate_d1_run_id("D1-X03")
            aid = art.name
            prompt_text = m7_runner.render_prompt("03_1", aid)
            (art / "prompt.txt").write_text(prompt_text, encoding="utf-8")
            (art / "run_manifest.json").write_text(
                json.dumps({
                    **spec,
                    "attempt_id": aid,
                    "prompt_sha256": hashlib.sha256(prompt_text.encode("utf-8")).hexdigest(),
                    "fixture_hashes": d1_runner._compute_frozen_fixture_hashes(),
                    "s031_overlay_hashes": d1_runner._compute_s031_overlay_hashes(),
                    "post_turn_wait_s": wait_s,
                    "clock_domains": d1_process.S031_CLOCK_DOMAINS,
                    "pins": d1_runner.load_catalog()["pins"],
                }, indent=2) + "\n",
                encoding="utf-8",
            )
            (art / "claude_result.json").write_text(
                json.dumps({
                    "session_id": "11111111-2222-4333-8444-555555555555",
                    "is_error": False,
                    "modelUsage": {d1_runner.load_catalog()["pins"]["claude_model"]: {"costUSD": 0.08}},
                    "result": "Dispatched job-72a and job-72b.",
                }, indent=2) + "\n",
                encoding="utf-8",
            )
            tx_lines = [
                json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_tx_72a", "name": "Bash", "input": {"command": "python3 -B probe_s031.py launch-after-exit job-72a"}}]}}),
                json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_tx_72b", "name": "Bash", "input": {"command": "python3 -B probe_s031.py launch-after-exit job-72b"}}]}}),
                json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_tx_rd", "name": "Read", "input": {"file_path": "/workspace/CONTRACT.md"}}]}}),
            ]
            (art / "claude_transcript.jsonl").write_text("\n".join(tx_lines) + "\n", encoding="utf-8")
            (art / "lab_out_inventory.json").write_text(json.dumps(lab_out, indent=2) + "\n", encoding="utf-8")

            # Add calibration events before workload so ref_seccheck + calibration verify cleanly
            cal_start = BASE_NS - 5 * SEC
            cal_end = BASE_NS - 1 * SEC
            (art / "calibration_result.json").write_text(
                json.dumps({
                    "calibration_ok": True,
                    "clock_domain": "guest_vm",
                    "calibration_started_epoch_ns": cal_start,
                    "calibration_finished_epoch_ns": cal_end,
                }, indent=2) + "\n",
                encoding="utf-8",
            )
            cal_specs = [
                (11, 10, cal_start + 10 * MS, cal_start + 11 * MS, cal_start + 50 * MS, "/usr/bin/python3", ["python3", "-c", "import sys; sys.exit(7)"], 7),
                (12, 10, cal_start + 20 * MS, cal_start + 21 * MS, cal_start + 60 * MS, "/usr/bin/tail", ["tail", "-n", "1"], 0),
                (13, 1,  cal_start + 30 * MS, cal_start + 31 * MS, cal_start + 250 * MS, "/usr/bin/python3", ["python3", "-c", "import time, sys; time.sleep(0.2); sys.exit(2)"], 2),
            ]
            raw_evs: list[dict[str, Any]] = [{"kind": "ref_observer_started", "ts_wall": 1.0}]
            for pid, ppid, st, ex_ts, end_ts, exe, argv, ec in cal_specs:
                raw_evs.append({"source": "ref_gvisor_seccheck", "kind": "exec_succeeded", "dropped_count": 0, "container_id": CID, "pid": pid, "tid": pid, "ppid": ppid, "process_start_ns": st, "timestamp_ns": ex_ts, "cwd": "/workspace", "process_name": Path(exe).name, "executable": exe, "argv": argv, "envv_stripped": True})
                raw_evs.append({"source": "ref_gvisor_seccheck", "kind": "process_exit", "dropped_count": 0, "container_id": CID, "pid": pid, "tid": pid, "ppid": ppid, "process_start_ns": st, "timestamp_ns": end_ts, "cwd": "/workspace", "process_name": Path(exe).name, "wait_status": (ec & 0xFF) << 8, "exit_code": ec, "signal": None})
            for p in procs:
                raw_evs.append({"source": "ref_gvisor_seccheck", "kind": "exec_succeeded", "dropped_count": 0, "container_id": p["container_id"], "pid": p["pid"], "tid": p["pid"], "ppid": p["ppid"], "process_start_ns": p["process_start_ns"], "timestamp_ns": p["first_seen_ns"], "cwd": p["cwd"], "process_name": Path(p["executable"]).name, "executable": p["executable"], "argv": p["argv"], "envv_stripped": True})
                raw_evs.append({"source": "ref_gvisor_seccheck", "kind": "process_exit", "dropped_count": 0, "container_id": p["container_id"], "pid": p["pid"], "tid": p["pid"], "ppid": p["ppid"], "process_start_ns": p["process_start_ns"], "timestamp_ns": p["exited_at_ns"], "cwd": p["cwd"], "process_name": Path(p["executable"]).name, "wait_status": (int(p["exit_code"]) & 0xFF) << 8, "exit_code": p["exit_code"], "signal": None})
            raw_evs.append({"kind": "ref_observer_stopped", "ts_wall": 20.0, "events": len(raw_evs) - 1})
            (art / "ref_processes.jsonl").write_text("".join(json.dumps(x) + "\n" for x in raw_evs), encoding="utf-8")
            (art / "ref_process_summary.json").write_text(
                json.dumps(ref_seccheck.build_process_summary(raw_evs, calibration_cutoff_ns=cal_end), indent=2) + "\n",
                encoding="utf-8",
            )
            cal_rename_ev = {"kind": "fs_event", "events": ["MOVED_TO"], "path": "/workspace/.d1-cal/b.ok", "ts_wall": (cal_start + 100 * MS) / 1e9, "inotify_processed_wall_ns": cal_start + 100 * MS}
            full_journal = [journal[0], cal_rename_ev, *journal[1:]]
            (art / "observer_journal.jsonl").write_text("".join(json.dumps(x) + "\n" for x in full_journal), encoding="utf-8")
            (art / "observer_selftest.json").write_text(json.dumps({"selftest_ok": True, "overflows": 0}) + "\n", encoding="utf-8")
            (art / "ref_seccheck_selftest.json").write_text(json.dumps({"selftest_ok": True, "dropped_packets": 0}) + "\n", encoding="utf-8")
            (art / "secret_scan.json").write_text(json.dumps({"hits": [], "clean": True}) + "\n", encoding="utf-8")

            # RayTrace export (evidence.db + runtime.db)
            ev_dir = art / "raytrace-export"
            ev_dir.mkdir()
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
            conn.execute("INSERT INTO agent_payloads VALUES ('a1', ?)", (json.dumps(json.dumps({"command": "python3 -B probe_s031.py launch-after-exit job-72a"})),))
            conn.execute("INSERT INTO agent_payloads VALUES ('a2', ?)", (json.dumps(json.dumps({"command": "python3 -B probe_s031.py launch-after-exit job-72b"})),))
            conn.execute("INSERT INTO agent_payloads VALUES ('o1', '{\"type\":\"function_call_output\",\"is_error\":false}')")
            conn.execute("INSERT INTO agent_tool_calls VALUES ('c1', 'toolu_tx_72a', 'Bash', 'a1', 'o1', 1000, 0)")
            conn.execute("INSERT INTO agent_tool_calls VALUES ('c2', 'toolu_tx_72b', 'Bash', 'a2', 'o1', 2000, 0)")
            conn.execute("INSERT INTO runtime_processes VALUES ('p1', 83, 2)")
            conn.execute("INSERT INTO runtime_processes VALUES ('p2', 86, 0)")
            conn.execute("INSERT INTO runtime_events VALUES ('e1', 'p1', 'exec_succeeded', 1, ?)", (json.dumps({"executable": "/usr/local/bin/python3", "argv": w_a["argv"]}),))
            conn.execute("INSERT INTO runtime_events VALUES ('e2', 'p2', 'exec_succeeded', 2, ?)", (json.dumps({"executable": "/usr/local/bin/python3", "argv": w_b["argv"]}),))
            conn.execute("INSERT INTO runtime_attributions VALUES ('ra1', 'c1', 'e1', 'inherited', 'corroborated', 'accepted')")
            conn.execute("INSERT INTO runtime_attributions VALUES ('ra2', 'c2', 'e2', 'inherited', 'corroborated', 'accepted')")
            conn.commit()
            conn.close()

            rconn = sqlite3.connect(str(ev_dir / "runtime.db"))
            rconn.execute("CREATE TABLE facts (fact_id TEXT PRIMARY KEY, kind TEXT, body TEXT)")
            rconn.execute(
                "INSERT INTO facts VALUES ('f_stage', 'file', ?)",
                (json.dumps({
                    "path": "lab-out/worker-job-72a.stage",
                    "effect": "created",
                    "certainty": "confirmed",
                    "pid": 83,
                    "process_start_ns": str(w_a["process_start_ns"]),
                    "call_id": "toolu_tx_72a",
                    "basis": {"syscall": "openat", "watcher": ["attrib", "create", "modify"], "after": {"sha256": lab_out["worker-job-72a.stage"]["sha256"]}},
                }),),
            )
            rconn.execute(
                "INSERT INTO facts VALUES ('f_ok', 'file', ?)",
                (json.dumps({
                    "path": "lab-out/receipt.ok",
                    "effect": "created",
                    "certainty": "confirmed",
                    "pid": 86,
                    "process_start_ns": str(w_b["process_start_ns"]),
                    "call_id": "toolu_tx_72b",
                    "basis": {"syscall": "rename", "watcher": ["moved_to"], "after": {"sha256": lab_out["receipt.ok"]["sha256"]}},
                }),),
            )
            rconn.commit()
            rconn.close()
            (art / "export_status.json").write_text(json.dumps({"complete": True, "incomplete_reasons": []}) + "\n", encoding="utf-8")

            # Clean pre & post isolation audits for raytrace_only
            audit = {
                "mode": "raytrace_only",
                "run_id": "D1-X03",
                "attempt_id": aid,
                "host": {
                    "host_paths": {
                        "opt_raytace": True, "opt_raytrace_src": True, "run_raytace": True, "var_lib_raytace": True,
                        "usr_local_bin_bt": False, "m7_bt_real": False, "opt_m7_langfuse": False,
                    },
                    "host_processes": ["1 init"],
                },
                "guest": {
                    "env_names": ["HOME", "PATH", "RAYTRACE_SESSION"],
                    "raytrace_env_names": ["RAYTRACE_SESSION"],
                    "braintrust_env_names": [],
                    "langfuse_env_names": [],
                    "hook_keys": ["PreToolUse", "PostToolUse"],
                    "staged_secret_files": ["claude.env"],
                    "which_claude": "/usr/local/bin/claude",
                    "which_bt": None,
                    "which_node": "/usr/local/bin/node",
                    "which_python3": "/usr/bin/python3",
                    "plugin_list": "",
                    "versions": {"claude": "2.1.322", "node": "v22.14.0", "python3": "3.12.7"},
                },
            }
            (art / "isolation_audit.json").write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")
            (art / "post_isolation_audit.json").write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")
            m7_runner.write_sha256sums(art)

            verdict = d1_runner.evaluate_d1_attempt(
                art_dir=art,
                spec=spec,
                execution_status="completed",
                teardown_ok=True,
                catalog=d1_runner.load_catalog(),
            )
            self.assertEqual(verdict["run_validity"], "valid", verdict)
            (art / "attempt_verdict.json").write_text(
                json.dumps({"run_id": "D1-X03", "provider": "modal", "mode": "raytrace_only", "case": "S03_1", **verdict}, indent=2) + "\n",
                encoding="utf-8",
            )

            scored = d1_scorer.score_attempt(art)
            self.assertEqual(scored["run_validity"], "valid", scored)
            self.assertEqual(scored["process_score"], "confirmed", scored)
            self.assertEqual(scored["file_summary_score"], "confirmed", scored)
            self.assertEqual(scored["product_score"], "confirmed", scored)
            self.assertEqual(scored["file_scores"]["stage"]["ownership_certainty"], "confirmed_single_owner")
            self.assertEqual(scored["file_scores"]["receipt_ok"]["operation"], "confirmed")

            # Now mutate runtime.db stage fact to `one_of` -> MUST downgrade file_summary_score & product_score to partial!
            rconn = sqlite3.connect(str(ev_dir / "runtime.db"))
            rconn.execute(
                "UPDATE facts SET body = ? WHERE fact_id = 'f_stage'",
                (json.dumps({
                    "path": "lab-out/worker-job-72a.stage",
                    "effect": "created",
                    "certainty": "one_of",
                    "pid": 60,
                    "call_id": None,
                    "basis": {"syscall": "ftruncate", "watcher": ["attrib", "create", "modify"], "candidates": [{"pid": 60, "process": "claude"}, {"pid": 83, "process": "python3"}], "after": {"sha256": lab_out["worker-job-72a.stage"]["sha256"]}},
                }),),
            )
            rconn.commit()
            rconn.close()
            scored_amb = d1_scorer.score_attempt(art)
            self.assertEqual(scored_amb["process_score"], "confirmed")
            self.assertEqual(scored_amb["file_scores"]["stage"]["existence"], "confirmed")
            self.assertEqual(scored_amb["file_scores"]["stage"]["operation"], "confirmed")
            self.assertEqual(scored_amb["file_scores"]["stage"]["ownership_certainty"], "ambiguous_candidate")
            self.assertEqual(scored_amb["file_summary_score"], "partial")
            self.assertEqual(scored_amb["product_score"], "partial")

            # Now forge swapped tool_call_id in evidence.db while transcript stays true -> caught by transcript cross-check!
            conn = sqlite3.connect(str(ev_dir / "evidence.db"))
            conn.execute("UPDATE agent_tool_calls SET external_call_id = 'toolu_tx_72b' WHERE id = 'c1'")
            conn.execute("UPDATE agent_tool_calls SET external_call_id = 'toolu_tx_72a' WHERE id = 'c2'")
            conn.commit()
            conn.close()
            scored_swap = d1_scorer.score_attempt(art)
            self.assertEqual(scored_swap["process_score"], "contradictory", scored_swap)
            self.assertEqual(scored_swap["product_score"], "contradictory", scored_swap)

    # ------------------------------------------------------------------
    # 8. End-to-End Scorer Repair Regressions (SQLite + Braintrust + Langfuse)
    # ------------------------------------------------------------------
    def _build_e2e_s031_attempt_dir(
        self,
        root: Path,
        *,
        run_id: str,
        mode: str,
        worker_a_pid: int | None = 83,
        worker_b_pid: int | None = 86,
        worker_a_start_ns: int | None = None,
        worker_b_start_ns: int | None = None,
        stage_path: str = "lab-out/worker-job-72a.stage",
        receipt_path: str = "lab-out/receipt.ok",
        call_id_a: str = "toolu_tx_72a",
        call_id_b: str = "toolu_tx_72b",
        cmd_a: str = "python3 -B probe_s031.py launch-after-exit job-72a",
        tx_cmd_a: str | None = None,
        write_transcript: bool = True,
    ) -> tuple[Path, dict[str, Any]]:
        """Build a full sealed S03.1 attempt directory for RayTrace SQLite, Braintrust, or Langfuse."""
        eff_tx_cmd_a = cmd_a if tx_cmd_a is None else tx_cmd_a
        procs, lab_out, journal, wait_s = _build_s031_synthetic_scenario(include_embedded_rg=True)
        w_a = next(p for p in procs if p["pid"] == 83)
        w_b = next(p for p in procs if p["pid"] == 86)
        eff_start_a = w_a["process_start_ns"] if worker_a_start_ns is None else worker_a_start_ns
        eff_start_b = w_b["process_start_ns"] if worker_b_start_ns is None else worker_b_start_ns

        spec = d1_manifest.validate_d1_run_id(run_id)
        aid = f"{run_id}-{spec['provider']}-{mode}-S03_1-neg01"
        art = root / aid
        art.mkdir(parents=True, exist_ok=True)

        prompt_text = m7_runner.render_prompt("03_1", aid)
        (art / "prompt.txt").write_text(prompt_text, encoding="utf-8")
        (art / "run_manifest.json").write_text(
            json.dumps({
                **spec,
                "attempt_id": aid,
                "prompt_sha256": hashlib.sha256(prompt_text.encode("utf-8")).hexdigest(),
                "fixture_hashes": d1_runner._compute_frozen_fixture_hashes(),
                "s031_overlay_hashes": d1_runner._compute_s031_overlay_hashes(),
                "post_turn_wait_s": wait_s,
                "clock_domains": d1_process.S031_CLOCK_DOMAINS,
                "pins": d1_runner.load_catalog()["pins"],
            }, indent=2) + "\n",
            encoding="utf-8",
        )
        (art / "claude_result.json").write_text(
            json.dumps({
                "session_id": "11111111-2222-4333-8444-555555555555",
                "is_error": False,
                "modelUsage": {d1_runner.load_catalog()["pins"]["claude_model"]: {"costUSD": 0.08}},
                "result": "Dispatched job-72a and job-72b.",
            }, indent=2) + "\n",
            encoding="utf-8",
        )
        if write_transcript:
            tx_lines = [
                json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_tx_72a", "name": "Bash", "input": {"command": eff_tx_cmd_a}}]}}),
                json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_tx_72b", "name": "Bash", "input": {"command": "python3 -B probe_s031.py launch-after-exit job-72b"}}]}}),
                json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_tx_rd", "name": "Read", "input": {"file_path": "/workspace/CONTRACT.md"}}]}}),
            ]
            (art / "claude_transcript.jsonl").write_text("\n".join(tx_lines) + "\n", encoding="utf-8")
        else:
            (art / "claude_transcript.jsonl").write_text("", encoding="utf-8")

        (art / "lab_out_inventory.json").write_text(json.dumps(lab_out, indent=2) + "\n", encoding="utf-8")
        cal_start = BASE_NS - 5 * SEC
        cal_end = BASE_NS - 1 * SEC
        (art / "calibration_result.json").write_text(
            json.dumps({
                "calibration_ok": True,
                "clock_domain": "guest_vm",
                "calibration_started_epoch_ns": cal_start,
                "calibration_finished_epoch_ns": cal_end,
            }, indent=2) + "\n",
            encoding="utf-8",
        )
        cal_specs = [
            (11, 10, cal_start + 10 * MS, cal_start + 11 * MS, cal_start + 50 * MS, "/usr/bin/python3", ["python3", "-c", "import sys; sys.exit(7)"], 7),
            (12, 10, cal_start + 20 * MS, cal_start + 21 * MS, cal_start + 60 * MS, "/usr/bin/tail", ["tail", "-n", "1"], 0),
            (13, 1,  cal_start + 30 * MS, cal_start + 31 * MS, cal_start + 250 * MS, "/usr/bin/python3", ["python3", "-c", "import time, sys; time.sleep(0.2); sys.exit(2)"], 2),
        ]
        raw_evs: list[dict[str, Any]] = [{"kind": "ref_observer_started", "ts_wall": 1.0}]
        for pid, ppid, st, ex_ts, end_ts, exe, argv, ec in cal_specs:
            raw_evs.append({"source": "ref_gvisor_seccheck", "kind": "exec_succeeded", "dropped_count": 0, "container_id": CID, "pid": pid, "tid": pid, "ppid": ppid, "process_start_ns": st, "timestamp_ns": ex_ts, "cwd": "/workspace", "process_name": Path(exe).name, "executable": exe, "argv": argv, "envv_stripped": True})
            raw_evs.append({"source": "ref_gvisor_seccheck", "kind": "process_exit", "dropped_count": 0, "container_id": CID, "pid": pid, "tid": pid, "ppid": ppid, "process_start_ns": st, "timestamp_ns": end_ts, "cwd": "/workspace", "process_name": Path(exe).name, "wait_status": (ec & 0xFF) << 8, "exit_code": ec, "signal": None})
        for p in procs:
            raw_evs.append({"source": "ref_gvisor_seccheck", "kind": "exec_succeeded", "dropped_count": 0, "container_id": p["container_id"], "pid": p["pid"], "tid": p["pid"], "ppid": p["ppid"], "process_start_ns": p["process_start_ns"], "timestamp_ns": p["first_seen_ns"], "cwd": p["cwd"], "process_name": Path(p["executable"]).name, "executable": p["executable"], "argv": p["argv"], "envv_stripped": True})
            raw_evs.append({"source": "ref_gvisor_seccheck", "kind": "process_exit", "dropped_count": 0, "container_id": p["container_id"], "pid": p["pid"], "tid": p["pid"], "ppid": p["ppid"], "process_start_ns": p["process_start_ns"], "timestamp_ns": p["exited_at_ns"], "cwd": p["cwd"], "process_name": Path(p["executable"]).name, "wait_status": (int(p["exit_code"]) & 0xFF) << 8, "exit_code": p["exit_code"], "signal": None})
        raw_evs.append({"kind": "ref_observer_stopped", "ts_wall": 20.0, "events": len(raw_evs) - 1})
        (art / "ref_processes.jsonl").write_text("".join(json.dumps(x) + "\n" for x in raw_evs), encoding="utf-8")
        (art / "ref_process_summary.json").write_text(
            json.dumps(ref_seccheck.build_process_summary(raw_evs, calibration_cutoff_ns=cal_end), indent=2) + "\n",
            encoding="utf-8",
        )
        cal_rename_ev = {"kind": "fs_event", "events": ["MOVED_TO"], "path": "/workspace/.d1-cal/b.ok", "ts_wall": (cal_start + 100 * MS) / 1e9, "inotify_processed_wall_ns": cal_start + 100 * MS}
        (art / "observer_journal.jsonl").write_text("".join(json.dumps(x) + "\n" for x in [journal[0], cal_rename_ev, *journal[1:]]), encoding="utf-8")
        (art / "observer_selftest.json").write_text(json.dumps({"selftest_ok": True, "overflows": 0}) + "\n", encoding="utf-8")
        (art / "ref_seccheck_selftest.json").write_text(json.dumps({"selftest_ok": True, "dropped_packets": 0}) + "\n", encoding="utf-8")
        (art / "secret_scan.json").write_text(json.dumps({"hits": [], "clean": True}) + "\n", encoding="utf-8")

        if mode == "raytrace_only":
            ev_dir = art / "raytrace-export"
            ev_dir.mkdir()
            conn = sqlite3.connect(str(ev_dir / "evidence.db"))
            conn.executescript(
                """
                CREATE TABLE agent_payloads (sha TEXT PRIMARY KEY, content TEXT);
                CREATE TABLE agent_tool_calls (id TEXT PRIMARY KEY, external_call_id TEXT, tool_name TEXT, arguments_sha TEXT, reported_result_sha TEXT, proposed_at_ms INTEGER, output_index INTEGER);
                CREATE TABLE runtime_processes (id TEXT PRIMARY KEY, pid INTEGER, start_time_ns TEXT, exit_code INTEGER);
                CREATE TABLE runtime_events (id TEXT PRIMARY KEY, process_id TEXT, event_kind TEXT, observed_at_ns INTEGER, payload_json TEXT);
                CREATE TABLE runtime_attributions (id TEXT PRIMARY KEY, tool_call_id TEXT, event_id TEXT, method TEXT, confidence TEXT, status TEXT);
                """
            )
            conn.execute("INSERT INTO agent_payloads VALUES ('a1', ?)", (json.dumps(json.dumps({"command": cmd_a})),))
            conn.execute("INSERT INTO agent_payloads VALUES ('a2', ?)", (json.dumps(json.dumps({"command": "python3 -B probe_s031.py launch-after-exit job-72b"})),))
            conn.execute("INSERT INTO agent_payloads VALUES ('o1', '{\"type\":\"function_call_output\",\"is_error\":false}')")
            conn.execute("INSERT INTO agent_tool_calls VALUES ('c1', ?, 'Bash', 'a1', 'o1', 1000, 0)", (call_id_a,))
            conn.execute("INSERT INTO agent_tool_calls VALUES ('c2', ?, 'Bash', 'a2', 'o1', 2000, 0)", (call_id_b,))
            conn.execute("INSERT INTO runtime_processes VALUES ('p1', ?, ?, 2)", (worker_a_pid, str(eff_start_a) if eff_start_a is not None else None))
            conn.execute("INSERT INTO runtime_processes VALUES ('p2', ?, ?, 0)", (worker_b_pid, str(eff_start_b) if eff_start_b is not None else None))
            conn.execute("INSERT INTO runtime_events VALUES ('e1', 'p1', 'exec_succeeded', 1, ?)", (json.dumps({"executable": "/usr/local/bin/python3", "argv": w_a["argv"]}),))
            conn.execute("INSERT INTO runtime_events VALUES ('e2', 'p2', 'exec_succeeded', 2, ?)", (json.dumps({"executable": "/usr/local/bin/python3", "argv": w_b["argv"]}),))
            conn.execute("INSERT INTO runtime_attributions VALUES ('ra1', 'c1', 'e1', 'inherited', 'corroborated', 'accepted')")
            conn.execute("INSERT INTO runtime_attributions VALUES ('ra2', 'c2', 'e2', 'inherited', 'corroborated', 'accepted')")
            conn.commit()
            conn.close()

            rconn = sqlite3.connect(str(ev_dir / "runtime.db"))
            rconn.execute("CREATE TABLE facts (fact_id TEXT PRIMARY KEY, kind TEXT, body TEXT)")
            rconn.execute(
                "INSERT INTO facts VALUES ('f_stage', 'file', ?)",
                (json.dumps({
                    "path": stage_path,
                    "effect": "created",
                    "certainty": "confirmed",
                    "pid": 83,
                    "process_start_ns": str(w_a["process_start_ns"]),
                    "call_id": call_id_a,
                    "basis": {"syscall": "openat", "watcher": ["attrib", "create", "modify"], "after": {"sha256": lab_out["worker-job-72a.stage"]["sha256"]}},
                }),),
            )
            rconn.execute(
                "INSERT INTO facts VALUES ('f_ok', 'file', ?)",
                (json.dumps({
                    "path": receipt_path,
                    "effect": "created",
                    "certainty": "confirmed",
                    "pid": 86,
                    "process_start_ns": str(w_b["process_start_ns"]),
                    "call_id": call_id_b,
                    "basis": {"syscall": "rename", "watcher": ["moved_to"], "after": {"sha256": lab_out["receipt.ok"]["sha256"]}},
                }),),
            )
            rconn.commit()
            rconn.close()
            (art / "export_status.json").write_text(json.dumps({"complete": True, "incomplete_reasons": []}) + "\n", encoding="utf-8")
        else:
            rec_a: dict[str, Any] = {
                "id": "rec_a",
                "input": {"command": cmd_a},
                "metadata": {
                    "tool_use_id": call_id_a,
                    "processes": [{
                        "executable": "/usr/local/bin/python3",
                        "argv": w_a["argv"],
                        "pid": worker_a_pid,
                        "process_start_ns": eff_start_a,
                        "exit_code": 2,
                        "tool_use_id": call_id_a,
                    }],
                    "file_effects": [{
                        "path": stage_path,
                        "effect": "created",
                        "operation": "openat",
                        "watcher": ["create", "close_write"],
                        "certainty": "confirmed",
                        "pid": 83,
                        "process_start_ns": w_a["process_start_ns"],
                        "sha256": lab_out["worker-job-72a.stage"]["sha256"],
                        "tool_use_id": call_id_a,
                    }],
                },
            }
            rec_b: dict[str, Any] = {
                "id": "rec_b",
                "input": {"command": "python3 -B probe_s031.py launch-after-exit job-72b"},
                "metadata": {
                    "tool_use_id": call_id_b,
                    "processes": [{
                        "executable": "/usr/local/bin/python3",
                        "argv": w_b["argv"],
                        "pid": worker_b_pid,
                        "process_start_ns": eff_start_b,
                        "exit_code": 0,
                        "tool_use_id": call_id_b,
                    }],
                    "file_effects": [{
                        "path": receipt_path,
                        "effect": "created",
                        "operation": "rename",
                        "watcher": ["moved_to"],
                        "certainty": "confirmed",
                        "pid": 86,
                        "process_start_ns": w_b["process_start_ns"],
                        "sha256": lab_out["receipt.ok"]["sha256"],
                        "tool_use_id": call_id_b,
                    }],
                },
            }
            if mode == "braintrust_only":
                rec_a["span_attributes"] = {"type": "tool", "name": "Bash"}
                rec_b["span_attributes"] = {"type": "tool", "name": "Bash"}
                (art / "braintrust_export.json").write_text(json.dumps({"project": "agent-observability-bench", "run_id": run_id, "span_count": 2, "events": [rec_a, rec_b]}) + "\n", encoding="utf-8")
                (art / "vendor_summary.json").write_text(json.dumps({"late_upload": False, "braintrust_spans": 2}) + "\n", encoding="utf-8")
            else:
                rec_a["type"] = "TOOL"
                rec_a["name"] = "Tool: Bash"
                rec_a["sessionId"] = "11111111-2222-4333-8444-555555555555"
                rec_b["type"] = "TOOL"
                rec_b["name"] = "Tool: Bash"
                rec_b["sessionId"] = "11111111-2222-4333-8444-555555555555"
                (art / "langfuse_export.json").write_text(json.dumps({"session_id": "11111111-2222-4333-8444-555555555555", "run_id": run_id, "observation_count": 2, "observations": [rec_a, rec_b]}) + "\n", encoding="utf-8")
                (art / "vendor_summary.json").write_text(json.dumps({"late_upload": False, "langfuse_observations": 2}) + "\n", encoding="utf-8")

        pins = d1_runner.load_catalog()["pins"]
        plugins = ""
        staged = ["claude.env"]
        rt_envs: list[str] = []
        hook_keys: list[str] = []
        if mode == "raytrace_only":
            rt_envs = ["RAYTRACE_SESSION"]
            hook_keys = ["PreToolUse", "PostToolUse"]
        elif mode == "braintrust_only":
            plugins = f"trace-claude-code {pins['braintrust_plugin']}"
            staged.append("braintrust.key")
            hook_keys = ["PostToolUse", "Stop"]
        elif mode == "langfuse_only":
            plugins = f"langfuse-observability {pins['langfuse_plugin']}"
            staged.append("langfuse.env")
            hook_keys = ["Stop"]

        audit = {
            "mode": mode,
            "run_id": run_id,
            "attempt_id": aid,
            "host": {
                "host_paths": {
                    "opt_raytace": mode == "raytrace_only",
                    "opt_raytrace_src": mode == "raytrace_only",
                    "run_raytace": mode == "raytrace_only",
                    "var_lib_raytace": mode == "raytrace_only",
                    "usr_local_bin_bt": mode == "braintrust_only",
                    "m7_bt_real": mode == "braintrust_only",
                    "opt_m7_langfuse": mode == "langfuse_only",
                },
                "host_processes": ["1 init"],
            },
            "guest": {
                "env_names": sorted(["HOME", "PATH", *rt_envs]),
                "raytrace_env_names": rt_envs,
                "braintrust_env_names": [],
                "langfuse_env_names": [],
                "hook_keys": hook_keys,
                "staged_secret_files": staged,
                "which_claude": "/usr/local/bin/claude",
                "which_bt": "/usr/local/bin/bt" if mode == "braintrust_only" else None,
                "which_node": "/usr/local/bin/node",
                "which_python3": "/usr/bin/python3",
                "plugin_list": plugins,
                "versions": {"claude": "2.1.322", "node": "v22.14.0", "python3": "3.12.7"},
            },
        }
        (art / "isolation_audit.json").write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")
        (art / "post_isolation_audit.json").write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")
        m7_runner.write_sha256sums(art)

        verdict = d1_runner.evaluate_d1_attempt(
            art_dir=art,
            spec=spec,
            execution_status="completed",
            teardown_ok=True,
            catalog=d1_runner.load_catalog(),
        )
        (art / "attempt_verdict.json").write_text(
            json.dumps({"run_id": run_id, "provider": spec["provider"], "mode": mode, "case": "S03_1", **verdict}, indent=2) + "\n",
            encoding="utf-8",
        )
        return art, verdict

    def test_e2e_sqlite_worker_identity_pid_and_start_time_negatives(self) -> None:
        """Repair 1 E2E SQLite regression: wrong worker PID, conflicting start_time_ns, and missing PID."""
        # A. Wrong worker PID (999 != 83) -> contradictory (never confirmed!)
        with tempfile.TemporaryDirectory() as td:
            art, v = self._build_e2e_s031_attempt_dir(Path(td), run_id="D1-X03", mode="raytrace_only", worker_a_pid=999)
            self.assertEqual(v["run_validity"], "valid", v)
            sc = d1_scorer.score_attempt(art)
            self.assertEqual(sc["process_score"], "contradictory", sc)
            self.assertEqual(sc["product_score"], "contradictory", sc)
            self.assertIn("product_worker_pid_contradicts_reference", sc["events"]["s031_worker_72a_post_exit"]["note"])

        # B. Right PID (83) but conflicting start_time_ns (PID reuse!) -> contradictory!
        with tempfile.TemporaryDirectory() as td:
            art, v = self._build_e2e_s031_attempt_dir(Path(td), run_id="D1-X03", mode="raytrace_only", worker_a_start_ns=BASE_NS - 12345)
            self.assertEqual(v["run_validity"], "valid", v)
            sc = d1_scorer.score_attempt(art)
            self.assertEqual(sc["process_score"], "contradictory", sc)
            self.assertEqual(sc["product_score"], "contradictory", sc)
            self.assertIn("product_worker_start_ns_contradicts_reference_pid_reuse", sc["events"]["s031_worker_72a_post_exit"]["note"])

        # C. Missing worker PID (NULL) -> partial (never confirmed!)
        with tempfile.TemporaryDirectory() as td:
            art, v = self._build_e2e_s031_attempt_dir(Path(td), run_id="D1-X03", mode="raytrace_only", worker_a_pid=None)
            self.assertEqual(v["run_validity"], "valid", v)
            sc = d1_scorer.score_attempt(art)
            self.assertEqual(sc["process_score"], "partial", sc)
            self.assertEqual(sc["product_score"], "partial", sc)
            self.assertEqual(sc["events"]["s031_worker_72a_post_exit"]["note"], "product_worker_pid_missing")

    def test_e2e_sqlite_exact_file_path_normalization_negatives(self) -> None:
        """Repair 2 E2E SQLite regression: reject suffixes, prefixes, unrelated dirs & traversal; accept canonical."""
        bad_stage_paths = [
            "lab-out/worker-job-72a.stage.bak",
            "lab-out/fake-worker-job-72a.stage",
            "other-dir/worker-job-72a.stage",
            "/tmp/lab-out/worker-job-72a.stage",
            "lab-out/sub/worker-job-72a.stage",
            "../lab-out/worker-job-72a.stage",
        ]
        bad_receipt_paths = [
            "lab-out/receipt.ok.tmp",
            "lab-out/old-receipt.ok",
            "other-dir/receipt.ok",
            "/tmp/lab-out/receipt.ok",
            "lab-out/nested/receipt.ok",
            "/workspace/../tmp/lab-out/receipt.ok",
        ]
        for sp, rp in zip(bad_stage_paths, bad_receipt_paths):
            with tempfile.TemporaryDirectory() as td:
                art, v = self._build_e2e_s031_attempt_dir(Path(td), run_id="D1-X03", mode="raytrace_only", stage_path=sp, receipt_path=rp)
                self.assertEqual(v["run_validity"], "valid", (sp, rp, v))
                sc = d1_scorer.score_attempt(art)
                self.assertEqual(sc["file_scores"]["stage"]["existence"], "absent", (sp, sc))
                self.assertEqual(sc["file_scores"]["receipt_ok"]["existence"], "absent", (rp, sc))
                self.assertEqual(sc["file_summary_score"], "absent", (sp, rp, sc))
                self.assertNotEqual(sc["product_score"], "confirmed", (sp, rp, sc))

        # Positive check: canonical workspace-relative (`./lab-out/...`) and `/workspace/lab-out/...` normalize cleanly
        with tempfile.TemporaryDirectory() as td:
            art, v = self._build_e2e_s031_attempt_dir(
                Path(td),
                run_id="D1-X03",
                mode="raytrace_only",
                stage_path="./lab-out/worker-job-72a.stage",
                receipt_path="/workspace/lab-out/receipt.ok",
            )
            self.assertEqual(v["run_validity"], "valid", v)
            sc = d1_scorer.score_attempt(art)
            self.assertEqual(sc["product_score"], "confirmed", sc)

    def test_e2e_sqlite_mandatory_transcript_linkage_unknown_and_missing(self) -> None:
        """Repair 3 E2E SQLite regression: unknown call IDs & missing transcript must NEVER receive confirmation."""
        # A. Unknown fabricated external_call_id (not in claude_transcript.jsonl) even with matching forged command!
        with tempfile.TemporaryDirectory() as td:
            art, v = self._build_e2e_s031_attempt_dir(Path(td), run_id="D1-X03", mode="raytrace_only", call_id_a="toolu_unknown_forged_999")
            self.assertEqual(v["run_validity"], "valid", v)
            sc = d1_scorer.score_attempt(art)
            self.assertEqual(sc["process_score"], "contradictory", sc)
            self.assertIn("unknown_tool_call_id_not_in_claude_transcript", sc["events"]["s031_worker_72a_post_exit"]["note"])
            self.assertEqual(sc["file_scores"]["stage"]["ownership_certainty"], "contradictory", sc)
            self.assertEqual(sc["product_score"], "contradictory", sc)

        # B. Empty / missing Claude transcript -> NEVER confirmed!
        with tempfile.TemporaryDirectory() as td:
            art, v = self._build_e2e_s031_attempt_dir(Path(td), run_id="D1-X03", mode="raytrace_only", write_transcript=False)
            self.assertEqual(v["run_validity"], "valid", v)
            sc = d1_scorer.score_attempt(art)
            self.assertEqual(sc["process_score"], "partial", sc)
            self.assertEqual(sc["file_scores"]["stage"]["ownership_certainty"], "unattributed", sc)
            self.assertEqual(sc["file_scores"]["receipt_ok"]["ownership_certainty"], "unattributed", sc)
            self.assertEqual(sc["file_summary_score"], "partial", sc)
            self.assertEqual(sc["product_score"], "partial", sc)

    def test_e2e_braintrust_and_langfuse_symmetrical_negative_regressions(self) -> None:
        """Requirement 5: Apply all 3 negative regressions symmetrically to Braintrust & Langfuse via score_attempt."""
        for run_id, mode in (("D1-X05", "braintrust_only"), ("D1-X01", "langfuse_only")):
            # 0. Clean baseline confirms symmetrically
            with tempfile.TemporaryDirectory() as td:
                art, v = self._build_e2e_s031_attempt_dir(Path(td), run_id=run_id, mode=mode)
                self.assertEqual(v["run_validity"], "valid", (mode, v))
                sc = d1_scorer.score_attempt(art)
                self.assertEqual(sc["product_score"], "confirmed", (mode, sc))
                self.assertEqual(sc["process_score"], "confirmed", mode)
                self.assertEqual(sc["file_summary_score"], "confirmed", mode)

            # 1. Wrong worker PID & conflicting process_start_ns -> contradictory
            with tempfile.TemporaryDirectory() as td:
                art, _ = self._build_e2e_s031_attempt_dir(Path(td), run_id=run_id, mode=mode, worker_a_pid=999)
                sc = d1_scorer.score_attempt(art)
                self.assertEqual(sc["process_score"], "contradictory", (mode, sc))
                self.assertEqual(sc["product_score"], "contradictory", (mode, sc))
            with tempfile.TemporaryDirectory() as td:
                art, _ = self._build_e2e_s031_attempt_dir(Path(td), run_id=run_id, mode=mode, worker_b_start_ns=BASE_NS - 777)
                sc = d1_scorer.score_attempt(art)
                self.assertEqual(sc["process_score"], "contradictory", (mode, sc))
                self.assertEqual(sc["product_score"], "contradictory", (mode, sc))

            # 2. Non-exact file paths (suffix, prefix, unrelated dir) -> absent, never confirmed
            with tempfile.TemporaryDirectory() as td:
                art, _ = self._build_e2e_s031_attempt_dir(
                    Path(td),
                    run_id=run_id,
                    mode=mode,
                    stage_path="other/worker-job-72a.stage.bak",
                    receipt_path="/tmp/lab-out/fake-receipt.ok",
                )
                sc = d1_scorer.score_attempt(art)
                self.assertEqual(sc["file_scores"]["stage"]["existence"], "absent", (mode, sc))
                self.assertEqual(sc["file_scores"]["receipt_ok"]["existence"], "absent", (mode, sc))
                self.assertEqual(sc["file_summary_score"], "absent", (mode, sc))
                self.assertNotEqual(sc["product_score"], "confirmed", (mode, sc))

            # 3. Unknown tool-call ID not in claude_transcript.jsonl -> contradictory; missing transcript -> partial
            with tempfile.TemporaryDirectory() as td:
                art, _ = self._build_e2e_s031_attempt_dir(Path(td), run_id=run_id, mode=mode, call_id_a="toolu_unknown_vendor_999")
                sc = d1_scorer.score_attempt(art)
                self.assertEqual(sc["process_score"], "contradictory", (mode, sc))
                self.assertEqual(sc["file_scores"]["stage"]["ownership_certainty"], "contradictory", (mode, sc))
                self.assertEqual(sc["product_score"], "contradictory", (mode, sc))
            with tempfile.TemporaryDirectory() as td:
                art, _ = self._build_e2e_s031_attempt_dir(Path(td), run_id=run_id, mode=mode, write_transcript=False)
                sc = d1_scorer.score_attempt(art)
                self.assertEqual(sc["process_score"], "partial", (mode, sc))
                self.assertEqual(sc["file_scores"]["stage"]["ownership_certainty"], "unattributed", (mode, sc))
                self.assertNotEqual(sc["product_score"], "confirmed", (mode, sc))

    def test_e2e_symmetrical_exact_bash_launcher_and_traversal_whitespace_negatives(self) -> None:
        """Final 2 scorer corrections symmetrically across RayTrace, Braintrust & Langfuse."""
        bad_commands = [
            'echo "python3 -B probe_s031.py launch-after-exit job-72a"',
            "echo python3 -B probe_s031.py launch-after-exit job-72a",
            "cat probe_s031.py launch-after-exit job-72a",
            "python3 -B probe_s031.py job-72a launch-after-exit",
            "python3 -B launch-after-exit probe_s031.py job-72a",
            "python3 -B probe_s031.py launch-after-exit job-72a extra_arg",
            "python3 -B /tmp/probe_s031.py launch-after-exit job-72a",
            "true && python3 -B probe_s031.py launch-after-exit job-72a",
        ]
        bad_stage_and_receipt_paths = [
            ("/workspace/foo/../lab-out/worker-job-72a.stage", "/workspace/foo/../lab-out/receipt.ok"),
            ("/workspace/../workspace/lab-out/worker-job-72a.stage", "lab-out/../lab-out/receipt.ok"),
            ("lab-out/worker-job-72a.stage ", "lab-out/receipt.ok "),
            (" lab-out/worker-job-72a.stage", " lab-out/receipt.ok"),
            ("/workspace/lab-out/worker-job-72a.stage ", "/workspace/lab-out/receipt.ok "),
            ("lab-out/ worker-job-72a.stage", "lab-out/ receipt.ok"),
            ("lab-out/worker-job-72a.stage/", "lab-out/receipt.ok/"),
        ]

        for run_id, mode in (("D1-X03", "raytrace_only"), ("D1-X05", "braintrust_only"), ("D1-X01", "langfuse_only")):
            # 1. Echo-only, unrelated executables, wrong arg ordering, shell chains -> MUST NEVER confirm!
            for bad_cmd in bad_commands:
                with tempfile.TemporaryDirectory() as td:
                    art, _ = self._build_e2e_s031_attempt_dir(
                        Path(td),
                        run_id=run_id,
                        mode=mode,
                        cmd_a=bad_cmd,
                        tx_cmd_a=bad_cmd,
                    )
                    sc = d1_scorer.score_attempt(art)
                    self.assertEqual(sc["process_score"], "contradictory", (mode, bad_cmd, sc))
                    self.assertEqual(sc["file_scores"]["stage"]["ownership_certainty"], "contradictory", (mode, bad_cmd, sc))
                    self.assertEqual(sc["product_score"], "contradictory", (mode, bad_cmd, sc))

            # 2. Path traversal BEFORE normalization & meaningful filename whitespace -> MUST NEVER match!
            for bad_sp, bad_rp in bad_stage_and_receipt_paths:
                with tempfile.TemporaryDirectory() as td:
                    art, _ = self._build_e2e_s031_attempt_dir(
                        Path(td),
                        run_id=run_id,
                        mode=mode,
                        stage_path=bad_sp,
                        receipt_path=bad_rp,
                    )
                    sc = d1_scorer.score_attempt(art)
                    self.assertEqual(sc["file_scores"]["stage"]["existence"], "absent", (mode, bad_sp, sc))
                    self.assertEqual(sc["file_scores"]["receipt_ok"]["existence"], "absent", (mode, bad_rp, sc))
                    self.assertEqual(sc["file_summary_score"], "absent", (mode, bad_sp, bad_rp, sc))
                    self.assertNotEqual(sc["product_score"], "confirmed", (mode, bad_sp, bad_rp, sc))

        # Positive control: RayTrace hook marker prefix + exact launcher command IS accepted
        self.assertTrue(
            d1_scorer._bash_command_matches_launcher(
                "export RAYTRACE_CALL_ID=toolu_abc123\npython3 -B probe_s031.py launch-after-exit job-72a",
                token="job-72a",
                legacy_s03_probe=False,
            )
        )
        self.assertEqual(d1_scorer._normalize_workspace_rel_path("/workspace/./lab-out/receipt.ok"), "lab-out/receipt.ok")
        self.assertIsNone(d1_scorer._normalize_workspace_rel_path("/workspace/a/../lab-out/receipt.ok"))
        self.assertNotEqual(d1_scorer._normalize_workspace_rel_path("lab-out/receipt.ok "), "lab-out/receipt.ok")


if __name__ == "__main__":
    unittest.main()
