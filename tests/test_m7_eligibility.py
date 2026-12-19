"""Independent, ledger-isolated verification suite for LAB-01, LAB-02, and LAB-03.

Never reads or mutates the live lab ledger or live artifact directories.
All tests build disposable temporary fixtures and stub cloud provisioning.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))
import m7_runner  # noqa: E402

TEST_PINS: dict[str, Any] = {
    "raytrace_release": "1.7.0",
    "raytrace_tag": "v1.7.0",
    "raytrace_git_sha": "c72733b8d158f415be710b1d65b6dd1981a61e9c",
    "braintrust_cli": "@braintrust/bt@0.37.0",
    "braintrust_plugin": "3.2.1",
    "langfuse_plugin": "1.2.2",
    "langfuse_sdk": "4.18.0",
    "braintrust_project": "agent-observability-bench",
    "langfuse_project": "agent-observability-bench",
    "claude_model": "claude-opus-5-5",
    "claude_effort": "medium",
}
TEST_CATALOG: dict[str, Any] = {"pins": TEST_PINS}


class _FakeIncompleteError(RuntimeError):
    def __init__(self, status: dict, files: dict[str, Path]) -> None:
        super().__init__(f"Incomplete evidence export: {status.get('incomplete_reasons')}")
        self.status = status
        self.files = files


class _ReachedProvisioningSentinel(RuntimeError):
    """Raised by mocked provision_sandbox when a test expects launch gating to pass."""


def _make_evidence_db(
    path: Path,
    *,
    tool_calls: list[tuple[str, str, bool]] | None = None,
    unlink_indices: set[int] | None = None,
    collection_errors: int = 0,
) -> None:
    """Create a realistic evidence.db with agent_payloads, agent_tool_calls, and runtime_events."""
    if tool_calls is None:
        tool_calls = [
            ("toolu_01read1", "Read", False),
            ("toolu_01bash1", "Bash", False),
            ("toolu_01write1", "Write", False),
            ("toolu_01read2", "Read", False),
        ]
    unlink = unlink_indices or set()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript(
            """
            CREATE TABLE agent_payloads (sha TEXT PRIMARY KEY, content TEXT);
            CREATE TABLE agent_tool_calls (
                id INTEGER PRIMARY KEY,
                exchange_id INTEGER,
                external_call_id TEXT,
                output_index INTEGER,
                tool_name TEXT,
                arguments_sha TEXT,
                reported_result_sha TEXT,
                proposed_at_ms INTEGER
            );
            CREATE TABLE runtime_events (
                id INTEGER PRIMARY KEY,
                event_kind TEXT
            );
            """
        )
        for idx, (call_id, tool_name, is_error) in enumerate(tool_calls):
            payload_obj = {
                "type": "function_call_output",
                "call_id": call_id,
                "output": f"result for {tool_name}",
                "is_error": is_error,
            }
            payload_str = json.dumps(payload_obj)
            sha = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()
            if idx not in unlink:
                conn.execute("INSERT INTO agent_payloads (sha, content) VALUES (?, ?)", (sha, payload_str))
                res_sha: str | None = sha
            else:
                res_sha = None
            conn.execute(
                "INSERT INTO agent_tool_calls (id, exchange_id, external_call_id, output_index, tool_name, arguments_sha, reported_result_sha, proposed_at_ms) "
                "VALUES (?, 1, ?, ?, ?, ?, ?, ?)",
                (idx + 1, call_id, idx, tool_name, f"arg_{idx}", res_sha, 1797567800000 + idx * 1000),
            )
        for i in range(collection_errors):
            conn.execute("INSERT INTO runtime_events (id, event_kind) VALUES (?, 'collection_error')", (i + 1,))
        conn.commit()
    finally:
        conn.close()


def _make_runtime_db(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("CREATE TABLE runtime_events (id INTEGER PRIMARY KEY, kind TEXT)")
        conn.execute("INSERT INTO runtime_events VALUES (1, 'exec')")
        conn.commit()
    finally:
        conn.close()


def _base_status(
    *,
    complete: bool,
    reasons: list[str],
    expected_tools: int = 4,
    missing_results: int = 0,
    missing_sessions: list[str] | None = None,
    usable: int = 1,
    expected_count: int = 1,
    active_turns: int = 0,
    required_empty: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "coverage_version": 2,
        "complete": complete,
        "incomplete_reasons": reasons,
        "transcripts": {
            "scanned": 3 if reasons else 1,
            "usable": usable,
            "expected_count": expected_count,
            "missing_sessions": missing_sessions or [],
            "missing_session_count": max(0, expected_count - usable),
            "empty_transcripts": ["setup-1", "setup-2"] if ("empty_transcript" in reasons or "unowned_empty_transcript" in reasons) else [],
            "required_empty_transcripts": required_empty or [],
            "divergent_copies": [],
        },
        "coverage": {
            "runtime_events": {"state": "complete"},
            "facts": {"state": "complete"},
            "bridge": {"state": "healthy"},
            "tool_results": {
                "expected": expected_tools,
                "linked": expected_tools - missing_results,
                "missing": missing_results,
                "unresolved_payloads": 0,
            },
            "turns": {"total": 1, "active": active_turns},
        },
    }


def _make_complete_attempt_artifacts(
    art_dir: Path,
    *,
    slot: str = "M7.1-001",
    case: str = "S00",
    mode: str = "all_on",
    tool_calls: list[tuple[str, str, bool]] | None = None,
    export_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a complete, self-consistent disposable artifact bundle that passes all LAB-03 checks."""
    if tool_calls is None:
        if case == "S00":
            tool_calls = [
                ("toolu_01read1", "Read", False),
                ("toolu_01bash1", "Bash", False),
                ("toolu_01write1", "Write", False),
                ("toolu_01read2", "Read", False),
            ]
        else:
            tool_calls = [
                ("toolu_01read1", "Read", False),
                ("toolu_01bash1", "Bash", False),
            ]
    art_dir.mkdir(parents=True, exist_ok=True)
    ev_dir = art_dir / "raytrace-export"
    _make_evidence_db(ev_dir / "evidence.db", tool_calls=tool_calls)
    _make_runtime_db(ev_dir / "runtime.db")

    status = export_status if export_status is not None else _base_status(
        complete=True, reasons=[], expected_tools=len(tool_calls)
    )
    (art_dir / "export_status.json").write_text(json.dumps(status, indent=2) + "\n", encoding="utf-8")

    (art_dir / "observer_selftest.json").write_text(
        json.dumps({
            "selftest_ok": True,
            "overflows": 0,
            "seen": ["CLOSE_WRITE", "CREATE", "DELETE", "MOVED_FROM", "MOVED_TO"],
            "missing": [],
            "event_count": 5,
        }) + "\n",
        encoding="utf-8",
    )
    (art_dir / "observer_journal.jsonl").write_text(
        json.dumps({"ts": 1, "event": "CREATE", "path": "/workspace/smoke.txt"}) + "\n",
        encoding="utf-8",
    )

    if case == "S00":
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

    (art_dir / "claude_plugins.txt").write_text(
        "Installed plugins:\n\n"
        "  ❯ langfuse-observability@langfuse-observability\n"
        "    Version: 1.2.2\n"
        "    Scope: user\n"
        "    Status: ✔ enabled\n\n"
        "  ❯ trace-claude-code@braintrust-claude-plugin\n"
        "    Version: 3.2.1\n"
        "    Scope: user\n"
        "    Status: ✔ enabled\n",
        encoding="utf-8",
    )

    checkpoints = [
        {
            "checkpoint": "T0_dashboard_ready",
            "file_count": 0,
            "files": [],
            "meta": {
                "guest_git_sha": TEST_PINS["raytrace_git_sha"],
                "collector_healthy": True,
                "raytrace_release": TEST_PINS["raytrace_release"],
            },
        },
        {
            "checkpoint": "T1_braintrust_installed",
            "file_count": 0,
            "files": [],
            "meta": {"bt_version": "bt 0.37.0", "doctor_exit_code": 0},
        },
        {
            "checkpoint": "T2_langfuse_installed",
            "file_count": 0,
            "files": [],
            "meta": {"langfuse_sdk": "4.18.0", "interpreter": "/opt/m7-langfuse/bin/python3.real"},
        },
        {
            "checkpoint": "T3_plugin_list_complete",
            "file_count": 0,
            "files": [],
            "meta": {"braintrust_plugin_pin_ok": True, "langfuse_plugin_pin_ok": True},
        },
        {
            "checkpoint": "T5_after_export",
            "export_complete": status["complete"],
            "incomplete_reasons": status["incomplete_reasons"],
            "collection_error_count": 0,
            "observer_overflows": 0,
            "exported_secret_files": [],
        },
    ]
    (art_dir / "inventory_checkpoints.json").write_text(json.dumps(checkpoints, indent=2) + "\n", encoding="utf-8")

    # Build Braintrust spans (2 root/turn + len(tool_calls) llm + len(tool_calls) tool -> 10 for 4 S00 calls)
    bt_events: list[dict[str, Any]] = [
        {"span_attributes": {"type": "task", "name": "Claude Code: workspace"}, "is_root": True},
        {"span_attributes": {"type": "task", "name": "Turn 1"}, "is_root": False},
    ]
    for idx, (cid, tname, is_err) in enumerate(tool_calls):
        bt_events.append({"span_attributes": {"type": "llm", "name": "claude-opus-5-5"}, "metadata": {"step": idx}})
        bt_events.append({
            "span_attributes": {"type": "tool", "name": f"{tname}: step-{idx}"},
            "metadata": {"tool_call_id": cid, "tool_name": tname},
            "output": None if is_err else f"ok-{idx}",
            "error": "tool_failed" if is_err else None,
        })

    # Build Langfuse observations (1 SPAN + len(tool_calls) GENERATION + len(tool_calls) TOOL -> 9 for 4 S00 calls)
    lf_obs: list[dict[str, Any]] = [
        {"id": "span_root", "type": "SPAN", "name": "Conversational Turn", "level": "DEFAULT"},
    ]
    tool_results_summary = [
        {"tool_use_id": cid, "tool_name": tname, "output": f"ok-{idx}"}
        for idx, (cid, tname, _) in enumerate(tool_calls)
    ]
    for idx, (cid, tname, is_err) in enumerate(tool_calls):
        lf_obs.append({
            "id": f"gen_{idx}",
            "type": "GENERATION",
            "name": "LLM Call",
            "level": "DEFAULT",
            "input": json.dumps([{"role": "tool", "tool_results": tool_results_summary[: idx + 1]}]),
        })
        lf_obs.append({
            "id": f"tool_{idx}",
            "type": "TOOL",
            "name": f"Tool: {tname}",
            "level": "ERROR" if is_err else "DEFAULT",
            "input": json.dumps({"step": idx}),
            "output": f"ok-{idx}",
        })

    vsum: dict[str, Any] = {}
    if mode in ("all_on", "braintrust_only"):
        (art_dir / "braintrust_export.json").write_text(
            json.dumps({"project": "agent-observability-bench", "slot": slot, "span_count": len(bt_events), "events": bt_events}, indent=2) + "\n",
            encoding="utf-8",
        )
        vsum["braintrust_spans"] = len(bt_events)
    if mode in ("all_on", "langfuse_only"):
        (art_dir / "langfuse_export.json").write_text(
            json.dumps({"session_id": "sess-1", "observation_count": len(lf_obs), "observations": lf_obs}, indent=2) + "\n",
            encoding="utf-8",
        )
        vsum["langfuse_observations"] = len(lf_obs)
    (art_dir / "vendor_summary.json").write_text(json.dumps(vsum, indent=2) + "\n", encoding="utf-8")

    (art_dir / "secret_scan.json").write_text(json.dumps({"hits": [], "clean": True}, indent=2) + "\n", encoding="utf-8")
    m7_runner.write_sha256sums(art_dir)
    return status


def _write_ledger_attempt(
    ledger_dir: Path,
    art_dir: Path,
    *,
    attempt_id: str,
    slot: str,
    provider: str = "e2b",
    case: str = "S00",
    mode: str = "all_on",
    status: str = "completed",
    teardown_ok: bool = True,
    release: str = "1.7.0",
    write_eligibility_jsonl: bool = True,
    export_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if export_status is None and (art_dir / "export_status.json").is_file():
        export_status = json.loads((art_dir / "export_status.json").read_text(encoding="utf-8"))
    ev_db = art_dir / "raytrace-export" / "evidence.db"
    verdict = m7_runner.evaluate_attempt_eligibility(
        execution_status=status,
        teardown_ok=teardown_ok,
        export_status=export_status,
        evidence_db_path=ev_db if ev_db.is_file() else None,
        artifact_dir=art_dir if art_dir.is_dir() else None,
        case=case,
        mode=mode,
        slot=slot,
        catalog=TEST_CATALOG,
    )
    record = {
        "attempt_id": attempt_id,
        "slot": slot,
        "provider": provider,
        "case": case,
        "mode": mode,
        "raytrace_release": release,
        "artifact_dir": str(art_dir),
        **verdict,
    }
    m7_runner.append_csv(ledger_dir / "attempts.csv", m7_runner.ATTEMPT_FIELDS, {
        "attempt_id": attempt_id,
        "slot": slot,
        "provider": provider,
        "case": case,
        "mode": mode,
        "started_utc": "2026-12-18T00:00:00Z",
        "ended_utc": "2026-12-18T00:01:00Z",
        "sandbox_id": f"sb-{attempt_id}",
        "status": status,
        "execution_status": status,
        "teardown_ok": str(teardown_ok).lower(),
        "raytrace_release": release,
        "model": "claude-opus-5-5",
        "effort": "medium",
        "export_complete": str(verdict["export_complete"]).lower() if verdict["export_complete"] is not None else "",
        "evidence_integrity": verdict["evidence_integrity"],
        "benchmark_eligibility": verdict["benchmark_eligibility"],
        "eligibility_reason": verdict["eligibility_reason"],
        "incomplete_reasons": ",".join(verdict["incomplete_reasons"]),
        "artifact_dir": str(art_dir),
    })
    if write_eligibility_jsonl:
        m7_runner.append_jsonl(ledger_dir / "eligibility.jsonl", record)
    return record


class _IsolatedLabTestCase(unittest.TestCase):
    """Base TestCase redirecting LEDGER_DIR, ARTIFACTS_DIR, CATALOG_PATH and stubbing provisioning."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="m7-isolated-test-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.ledger_dir = self.root / "ledger"
        self.artifacts_dir = self.root / "artifacts"
        self.ledger_dir.mkdir(parents=True, exist_ok=True)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.catalog_path = self.root / "release-catalog.json"
        self.catalog_path.write_text(json.dumps(TEST_CATALOG, indent=2) + "\n", encoding="utf-8")
        self.auth_file = self.root / "claude.env"
        self.auth_file.write_text("CLAUDE_CODE_OAUTH_TOKEN=synthetic-test-token-do-not-use\n", encoding="utf-8")

        orig_ledger = m7_runner.LEDGER_DIR
        orig_artifacts = m7_runner.ARTIFACTS_DIR
        orig_catalog = m7_runner.CATALOG_PATH
        orig_provision = m7_runner.provision_sandbox
        orig_adapters = m7_runner.load_verified_adapters

        self.provision_calls: list[tuple[Any, Any]] = []

        def _spy_provision(*args: Any, **kwargs: Any) -> Any:
            self.provision_calls.append((args, kwargs))
            raise _ReachedProvisioningSentinel("mocked provision_sandbox reached")

        def _fake_adapters(_catalog: Any) -> Any:
            return object()

        m7_runner.LEDGER_DIR = self.ledger_dir
        m7_runner.ARTIFACTS_DIR = self.artifacts_dir
        m7_runner.CATALOG_PATH = self.catalog_path
        m7_runner.provision_sandbox = _spy_provision
        m7_runner.load_verified_adapters = _fake_adapters

        def _restore() -> None:
            m7_runner.LEDGER_DIR = orig_ledger
            m7_runner.ARTIFACTS_DIR = orig_artifacts
            m7_runner.CATALOG_PATH = orig_catalog
            m7_runner.provision_sandbox = orig_provision
            m7_runner.load_verified_adapters = orig_adapters

        self.addCleanup(_restore)


class TestLAB02LedgerIsolation(_IsolatedLabTestCase):
    """LAB-02: Historical and expansion-gate tests strictly isolated from the live lab ledger."""

    def _populate_clean_s00_pair(self) -> tuple[Path, Path]:
        art1 = self.artifacts_dir / "M7.1-001-e2b-S00-clean1"
        art2 = self.artifacts_dir / "M7.1-002-modal-S00-clean2"
        _make_complete_attempt_artifacts(art1, slot="M7.1-001", case="S00")
        _make_complete_attempt_artifacts(art2, slot="M7.1-002", case="S00")
        _write_ledger_attempt(self.ledger_dir, art1, attempt_id=art1.name, slot="M7.1-001", provider="e2b", case="S00")
        _write_ledger_attempt(self.ledger_dir, art2, attempt_id=art2.name, slot="M7.1-002", provider="modal", case="S00")
        return art1, art2

    def test_empty_ledger_blocks_expansion_and_provisioning(self) -> None:
        self.assertEqual(m7_runner.main(["--check-expansion-gate"]), 2)
        with self.assertRaises(SystemExit) as ctx:
            m7_runner.main([
                "--slot", "M7.1-011", "--provider", "e2b", "--case", "01",
                "--claude-auth-file", str(self.auth_file),
            ])
        self.assertIn("expansion gate blocked launch", str(ctx.exception))
        self.assertEqual(self.provision_calls, [])

    def test_eight_historical_v162_review_required_attempts_block_expansion(self) -> None:
        slots = [
            ("M7-001", "e2b", "S00"),
            ("M7-002", "modal", "S00"),
            ("M7-011", "e2b", "S01"),
            ("M7-012", "modal", "S01"),
            ("M7-013", "e2b", "S03"),
            ("M7-014", "modal", "S03"),
            ("M7-015", "e2b", "S10"),
            ("M7-016", "modal", "S10"),
        ]
        verdicts = []
        for slot, prov, case in slots:
            aid = f"{slot}-{prov}-{case}-hist01"
            art = self.artifacts_dir / aid
            art.mkdir(parents=True)
            _make_evidence_db(art / "raytrace-export" / "evidence.db")
            st = _base_status(complete=False, reasons=["empty_transcript"])
            (art / "export_status.json").write_text(json.dumps(st, indent=2) + "\n", encoding="utf-8")
            rec = _write_ledger_attempt(
                self.ledger_dir, art, attempt_id=aid, slot=slot, provider=prov, case=case,
                release="1.6.2", write_eligibility_jsonl=False, export_status=st,
            )
            self.assertEqual(rec["execution_status"], "completed")
            self.assertFalse(rec["export_complete"])
            self.assertEqual(rec["evidence_integrity"], "verified")
            self.assertEqual(rec["benchmark_eligibility"], "review_required")
            verdicts.append(rec)

        self.assertEqual(len(verdicts), 8)
        ok, blockers = m7_runner.enforce_expansion_gate(
            slot="M7-017", ledger_dir=self.ledger_dir, artifacts_dir=self.artifacts_dir, catalog=TEST_CATALOG
        )
        self.assertFalse(ok)
        self.assertEqual(len(blockers), 8)
        self.assertEqual(m7_runner.main(["--check-expansion-gate"]), 2)
        with self.assertRaises(SystemExit) as ctx:
            m7_runner.main([
                "--slot", "M7-017", "--provider", "e2b", "--case", "04",
                "--claude-auth-file", str(self.auth_file),
            ])
        self.assertIn("expansion gate blocked launch", str(ctx.exception))
        self.assertEqual(self.provision_calls, [])

    def test_clean_s00_pair_allows_expansion_gate_and_phase_c_launch(self) -> None:
        self._populate_clean_s00_pair()
        self.assertEqual(
            m7_runner.main(["--check-expansion-gate", "--require-eligible-slots", "M7.1-001,M7.1-002"]),
            0,
        )
        # Launching M7.1-011 with NO explicit gate flags passes automatic gate and reaches mocked provisioning
        with self.assertRaises(_ReachedProvisioningSentinel):
            m7_runner.main([
                "--slot", "M7.1-011", "--provider", "e2b", "--case", "01",
                "--claude-auth-file", str(self.auth_file),
            ])
        self.assertEqual(len(self.provision_calls), 1)

    def test_slot_gate_includes_mandatory_and_additional_prerequisites(self) -> None:
        self._populate_clean_s00_pair()
        check = ["--check-expansion-gate", "--slot"]
        self.assertEqual(m7_runner.main(check + ["M7.1-011"]), 0)
        self.assertEqual(m7_runner.main(check + ["M7.1-013"]), 2)
        self.assertEqual(m7_runner.main(check + ["M7.1-0999"]), 2)
        ok, blockers = m7_runner.enforce_expansion_gate(
            slot="M7.1-013", ledger_dir=self.ledger_dir, artifacts_dir=self.artifacts_dir,
            prerequisite_slots=["M7.1-001", "M7.1-001", "M7.1-016"], catalog=TEST_CATALOG,
        )
        self.assertFalse(ok)
        self.assertEqual([b.split(":")[0] for b in blockers], ["M7.1-011", "M7.1-012", "M7.1-016"])

    def test_explicit_list_cannot_relax_launch_gate(self) -> None:
        self._populate_clean_s00_pair()
        for extra in ("M7.1-001,M7.1-002", ","):
            with self.subTest(extra=extra):
                with self.assertRaises(SystemExit) as ctx:
                    m7_runner.main([
                        "--slot", "M7.1-013", "--case", "03", "--provider", "e2b",
                        "--require-eligible-slots", extra, "--claude-auth-file", str(self.auth_file),
                    ])
                for slot in ("M7.1-011", "M7.1-012"):
                    self.assertIn(slot + ":execution=missing", str(ctx.exception))
        self.assertEqual(self.provision_calls, [])

    def test_stale_eligible_claim_requires_current_artifacts(self) -> None:
        art, _ = self._populate_clean_s00_pair()
        for missing in (art / "export_status.json", art):
            with self.subTest(missing=missing.name):
                backup = missing.rename(self.root / missing.name)
                try:
                    for csv_present in (True, False):
                        csv = self.ledger_dir / "attempts.csv"
                        if not csv_present:
                            csv.rename(self.root / csv.name)
                        try:
                            self.assertEqual(m7_runner.main([
                                "--check-expansion-gate", "--slot", "M7.1-011", "--allow-scoped-exceptions",
                            ]), 2)
                            with self.assertRaises(SystemExit) as ctx:
                                m7_runner.main([
                                    "--slot", "M7.1-011", "--case", "01",
                                    "--claude-auth-file", str(self.auth_file),
                                ])
                            self.assertIn("export_status_missing", str(ctx.exception))
                        finally:
                            if not csv_present:
                                (self.root / csv.name).rename(csv)
                finally:
                    backup.rename(missing)
        self.assertEqual(self.provision_calls, [])

    def test_missing_prerequisite_slot_blocks_launch_with_zero_provider_calls(self) -> None:
        art1 = self.artifacts_dir / "M7.1-001-e2b-S00-only1"
        _make_complete_attempt_artifacts(art1, slot="M7.1-001", case="S00")
        _write_ledger_attempt(self.ledger_dir, art1, attempt_id=art1.name, slot="M7.1-001", provider="e2b", case="S00")

        self.assertEqual(
            m7_runner.main(["--check-expansion-gate", "--require-eligible-slots", "M7.1-001"]),
            0,
        )
        self.assertEqual(
            m7_runner.main(["--check-expansion-gate", "--require-eligible-slots", "M7.1-001,M7.1-002"]),
            2,
        )
        # M7.1-011 automatically requires both M7.1-001 and M7.1-002 (no explicit gate flags needed)
        with self.assertRaises(SystemExit) as ctx:
            m7_runner.main([
                "--slot", "M7.1-011", "--provider", "e2b", "--case", "01",
                "--claude-auth-file", str(self.auth_file),
            ])
        self.assertIn("prerequisite_slot_not_recorded", str(ctx.exception))
        self.assertEqual(self.provision_calls, [])

    def test_mixed_ledger_with_unresolved_attempt_blocks_even_when_s00_pair_clean(self) -> None:
        self._populate_clean_s00_pair()
        art3 = self.artifacts_dir / "M7.1-011-e2b-S01-unres1"
        _make_complete_attempt_artifacts(
            art3,
            slot="M7.1-011",
            case="S01",
            export_status=_base_status(complete=False, reasons=["unowned_empty_transcript"], expected_tools=2),
        )
        rec3 = _write_ledger_attempt(
            self.ledger_dir, art3, attempt_id=art3.name, slot="M7.1-011", provider="e2b", case="S01"
        )
        self.assertEqual(rec3["benchmark_eligibility"], "review_required")

        # Even checking --require-eligible-slots M7.1-001,M7.1-002 must block because M7.1-011 is unresolved
        self.assertEqual(
            m7_runner.main(["--check-expansion-gate", "--require-eligible-slots", "M7.1-001,M7.1-002"]),
            2,
        )
        with self.assertRaises(SystemExit) as ctx:
            m7_runner.main([
                "--slot", "M7.1-012", "--provider", "modal", "--case", "01",
                "--claude-auth-file", str(self.auth_file),
            ])
        self.assertIn("review_required", str(ctx.exception))
        self.assertEqual(self.provision_calls, [])


class TestLAB03EligibilityAndLaunchGating(_IsolatedLabTestCase):
    """LAB-03: Full acceptance check enforcement, fault injection, and M7.1 slot validation."""

    def test_slot_validation_distinguishes_pilot_scored_expansion_legacy_and_rejects_bad_slots(self) -> None:
        # M7.1 pilot slots
        self.assertFalse(m7_runner.is_expansion_slot("M7.1-001"))
        self.assertFalse(m7_runner.is_expansion_slot("M7.1-002"))
        self.assertEqual(m7_runner.default_prerequisites_for_slot("M7.1-001"), [])
        self.assertEqual(m7_runner.default_prerequisites_for_slot("M7.1-002"), ["M7.1-001"])

        # M7.1 Phase C scored slots
        for slot in ("M7.1-011", "M7.1-012", "M7.1-013", "M7.1-014", "M7.1-015", "M7.1-016"):
            self.assertTrue(m7_runner.is_expansion_slot(slot))
        self.assertEqual(m7_runner.default_prerequisites_for_slot("M7.1-011"), ["M7.1-001", "M7.1-002"])
        self.assertEqual(
            m7_runner.default_prerequisites_for_slot("M7.1-013"),
            ["M7.1-001", "M7.1-002", "M7.1-011", "M7.1-012"],
        )
        self.assertEqual(
            m7_runner.default_prerequisites_for_slot("M7.1-015"),
            ["M7.1-001", "M7.1-002", "M7.1-011", "M7.1-012", "M7.1-013", "M7.1-014"],
        )

        # M7.1 Phase D expansion slots & legacy M7 slots
        self.assertTrue(m7_runner.is_expansion_slot("M7.1-017"))
        self.assertFalse(m7_runner.is_expansion_slot("M7-001"))
        self.assertFalse(m7_runner.is_expansion_slot("M7-016"))
        self.assertTrue(m7_runner.is_expansion_slot("M7-017"))

        # Reject unknown / malformed slots BEFORE provisioning
        for bad_slot in ("", "M7.1-003", "M7.1-010", "M7.1-abc", "M7.2-001", "M7-000", "BOGUS"):
            with self.assertRaises(SystemExit) as ctx:
                m7_runner.main([
                    "--slot", bad_slot, "--provider", "e2b", "--case", "00",
                    "--claude-auth-file", str(self.auth_file),
                ])
            self.assertIn("unknown or malformed slot", str(ctx.exception))
        # Reject provider/case mismatch on defined M7.1 slots BEFORE provisioning
        with self.assertRaises(SystemExit) as p_ctx:
            m7_runner.main([
                "--slot", "M7.1-011", "--provider", "modal", "--case", "01",
                "--claude-auth-file", str(self.auth_file),
            ])
        self.assertIn("provider mismatch", str(p_ctx.exception))
        with self.assertRaises(SystemExit) as c_ctx:
            m7_runner.main([
                "--slot", "M7.1-011", "--provider", "e2b", "--case", "10",
                "--claude-auth-file", str(self.auth_file),
            ])
        self.assertIn("case mismatch", str(c_ctx.exception))
        self.assertEqual(self.provision_calls, [])

    def test_pull_evidence_preserves_incomplete_artifacts_and_scoped_exception_rules(self) -> None:
        art_dir = self.artifacts_dir / "M7-001-e2b-S00-sidecar"
        ev_dir = art_dir / "raytrace-export"
        art_dir.mkdir(parents=True)
        status = _base_status(complete=False, reasons=["unowned_empty_transcript"])

        class _SidecarRT:
            last_export_status = status

            def pull_evidence_db(self, dest: Path, *, include_secrets: bool = False):
                _make_evidence_db(dest / "evidence.db")
                _make_runtime_db(dest / "runtime.db")
                raise _FakeIncompleteError(status, {"evidence_db": dest / "evidence.db"})

        got_status, got_exc = m7_runner.pull_evidence_preserving_artifacts(
            _SidecarRT(), ev_dir, art_dir, _FakeIncompleteError, include_secrets=False
        )
        self.assertIsNotNone(got_exc)
        self.assertTrue((art_dir / "export_exception.txt").is_file())
        saved = json.loads((art_dir / "export_status.json").read_text(encoding="utf-8"))
        self.assertFalse(saved["complete"])
        self.assertEqual(saved["incomplete_reasons"], ["unowned_empty_transcript"])

        verdict = m7_runner.evaluate_attempt_eligibility(
            execution_status="completed",
            teardown_ok=True,
            export_status=got_status,
            evidence_db_path=ev_dir / "evidence.db",
            export_exception=got_exc,
        )
        self.assertFalse(verdict["export_complete"])
        self.assertEqual(verdict["benchmark_eligibility"], "review_required")
        self.assertFalse(m7_runner.can_promote_to_expansion([{"slot": "M7-001", **verdict}])[0])

        override = {
            "reviewer": "maintainer@raytrace",
            "affected_evidence": "2 setup sidecars",
            "decision": "scoped_exception",
            "rationale": "All expected sessions closed and 4/4 results verified",
        }
        overridden = m7_runner.evaluate_attempt_eligibility(
            execution_status="completed",
            teardown_ok=True,
            export_status=got_status,
            evidence_db_path=ev_dir / "evidence.db",
            export_exception=got_exc,
            review_override=override,
        )
        self.assertFalse(overridden["export_complete"])
        self.assertEqual(overridden["benchmark_eligibility"], "eligible_with_exception")
        self.assertFalse(m7_runner.can_promote_to_expansion([overridden])[0])
        self.assertTrue(m7_runner.can_promote_to_expansion([overridden], allow_scoped_exceptions=True)[0])

    def test_non_s00_skips_smoke_file_and_derives_vendor_expectations_dynamically(self) -> None:
        # S01 with 6 tool calls (14 BT spans, 13 LF observations) and NO smoke_txt.txt must pass cleanly!
        custom_calls = [
            ("toolu_s01_1", "Read", False),
            ("toolu_s01_2", "Bash", False),
            ("toolu_s01_3", "Bash", True),
            ("toolu_s01_4", "Read", False),
            ("toolu_s01_5", "Edit", False),
            ("toolu_s01_6", "Bash", False),
        ]
        art = self.artifacts_dir / "M7.1-011-e2b-S01-dyn01"
        st = _make_complete_attempt_artifacts(art, slot="M7.1-011", case="S01", tool_calls=custom_calls)
        self.assertFalse((art / "smoke_txt.txt").exists())
        verdict = m7_runner.evaluate_attempt_eligibility(
            execution_status="completed",
            teardown_ok=True,
            export_status=st,
            artifact_dir=art,
            case="S01",
            mode="all_on",
            slot="M7.1-011",
            catalog=TEST_CATALOG,
            require_acceptance_checks=True,
        )
        self.assertEqual(verdict["benchmark_eligibility"], "eligible", verdict)
        self.assertEqual(verdict["acceptance_checks"]["s00_smoke_file"]["status"], "skipped")
        self.assertEqual(verdict["acceptance_checks"]["vendor_evidence"]["detail"]["braintrust_spans"], 14)
        self.assertEqual(verdict["acceptance_checks"]["vendor_evidence"]["detail"]["langfuse_observations"], 13)

    def _run_mutation_case(
        self,
        name: str,
        mutate_fn,
        *,
        expected_reason_substr: str,
        expected_export_complete: bool | None = True,
        teardown_ok: bool = True,
        rehash: bool = True,
    ) -> dict[str, Any]:
        """Run one fault injection against a fresh S00 pair and prove it blocks eligibility & launch."""
        # Reset isolated ledger/artifacts for each sub-case
        sub_root = self.root / f"mut_{name}"
        sub_ledger = sub_root / "ledger"
        sub_artifacts = sub_root / "artifacts"
        sub_ledger.mkdir(parents=True)
        sub_artifacts.mkdir(parents=True)

        # M7.1-002 stays clean; M7.1-001 gets the exact single mutation
        art2 = sub_artifacts / "M7.1-002-modal-S00-clean"
        _make_complete_attempt_artifacts(art2, slot="M7.1-002", case="S00")
        _write_ledger_attempt(sub_ledger, art2, attempt_id=art2.name, slot="M7.1-002", provider="modal", case="S00")

        art1 = sub_artifacts / "M7.1-001-e2b-S00-mut"
        _make_complete_attempt_artifacts(art1, slot="M7.1-001", case="S00")
        mutate_fn(art1)
        if rehash:
            m7_runner.write_sha256sums(art1)

        export_status = None
        if (art1 / "export_status.json").is_file():
            try:
                export_status = json.loads((art1 / "export_status.json").read_text(encoding="utf-8"))
            except Exception:
                export_status = None

        verdict = m7_runner.evaluate_attempt_eligibility(
            execution_status="completed",
            teardown_ok=teardown_ok,
            export_status=export_status,
            artifact_dir=art1,
            case="S00",
            mode="all_on",
            slot="M7.1-001",
            catalog=TEST_CATALOG,
            require_acceptance_checks=True,
        )
        self.assertEqual(verdict["benchmark_eligibility"], "blocked", f"{name}: expected blocked, got {verdict}")
        self.assertEqual(verdict["export_complete"], expected_export_complete, f"{name}: export_complete altered")
        self.assertIn(expected_reason_substr, verdict["eligibility_reason"], f"{name}: reason={verdict['eligibility_reason']}")

        # Record in isolated ledger (even if a stale eligibility.jsonl entry tries to claim eligible!)
        stale_claim = {
            "attempt_id": art1.name,
            "slot": "M7.1-001",
            "provider": "e2b",
            "case": "S00",
            "mode": "all_on",
            "execution_status": "completed",
            "teardown_ok": teardown_ok,
            "export_complete": True,
            "evidence_integrity": "verified",
            "benchmark_eligibility": "eligible",
            "eligibility_reason": "stale_claim",
            "artifact_dir": str(art1),
        }
        m7_runner.append_jsonl(sub_ledger / "eligibility.jsonl", stale_claim)

        prev_l, prev_a = m7_runner.LEDGER_DIR, m7_runner.ARTIFACTS_DIR
        self.provision_calls.clear()
        try:
            m7_runner.LEDGER_DIR = sub_ledger
            m7_runner.ARTIFACTS_DIR = sub_artifacts
            with self.assertRaises(SystemExit) as ctx:
                m7_runner.main([
                    "--slot", "M7.1-011", "--provider", "e2b", "--case", "01",
                    "--claude-auth-file", str(self.auth_file),
                ])
            self.assertIn("expansion gate blocked launch", str(ctx.exception), f"{name}: launch was not blocked")
            self.assertEqual(self.provision_calls, [], f"{name}: provision_sandbox was called!")
        finally:
            m7_runner.LEDGER_DIR, m7_runner.ARTIFACTS_DIR = prev_l, prev_a
        return verdict

    def test_fault_injection_matrix_all_acceptance_gates_fail_closed(self) -> None:
        # 1. Secret scan: synthetic hit
        def mut_secret_hit(art: Path) -> None:
            (art / "secret_scan.json").write_text(json.dumps({"hits": ["claude_stderr.txt"], "clean": False}) + "\n", encoding="utf-8")
        self._run_mutation_case("secret_hit", mut_secret_hit, expected_reason_substr="secret_scan_hits")

        # 2. Secret scan: contradictory schema (clean=true with hits)
        def mut_secret_contradiction(art: Path) -> None:
            (art / "secret_scan.json").write_text(json.dumps({"hits": ["stdout.txt"], "clean": True}) + "\n", encoding="utf-8")
        self._run_mutation_case("secret_contradict", mut_secret_contradiction, expected_reason_substr="secret_scan_contradictory")

        # 3. Secret scan: removed file
        def mut_secret_missing(art: Path) -> None:
            (art / "secret_scan.json").unlink()
        self._run_mutation_case("secret_missing", mut_secret_missing, expected_reason_substr="secret_scan_missing")

        # 4. S00 smoke file: 1-byte mutation of 323\n -> 324\n
        def mut_smoke_byte(art: Path) -> None:
            (art / "smoke_txt.txt").write_bytes(b"324\n")
        self._run_mutation_case("smoke_1byte", mut_smoke_byte, expected_reason_substr="s00_smoke_file")

        # 5. Linked tool results: unlink 1 tool result in evidence.db
        def mut_unlinked_db(art: Path) -> None:
            _make_evidence_db(art / "raytrace-export" / "evidence.db", unlink_indices={2})
        self._run_mutation_case("unlinked_tool_result", mut_unlinked_db, expected_reason_substr="unlinked_tool_results_in_db")

        # 6. Vendor evidence: remove one required Langfuse TOOL observation
        def mut_lf_remove_tool(art: Path) -> None:
            lf = json.loads((art / "langfuse_export.json").read_text(encoding="utf-8"))
            removed = False
            new_obs = []
            for o in lf["observations"]:
                if not removed and o.get("type") == "TOOL":
                    removed = True
                    continue
                new_obs.append(o)
            lf["observations"] = new_obs
            lf["observation_count"] = len(new_obs)
            (art / "langfuse_export.json").write_text(json.dumps(lf, indent=2) + "\n", encoding="utf-8")
            vs = json.loads((art / "vendor_summary.json").read_text(encoding="utf-8"))
            vs["langfuse_observations"] = len(new_obs)
            (art / "vendor_summary.json").write_text(json.dumps(vs, indent=2) + "\n", encoding="utf-8")
        self._run_mutation_case("vendor_lf_drop_tool", mut_lf_remove_tool, expected_reason_substr="vendor_evidence")

        # 7. Vendor evidence: mismatch Braintrust tool outcome (error != DB is_error)
        def mut_bt_outcome_mismatch(art: Path) -> None:
            bt = json.loads((art / "braintrust_export.json").read_text(encoding="utf-8"))
            for ev in bt["events"]:
                if ev.get("span_attributes", {}).get("type") == "tool":
                    ev["error"] = "injected_error"
                    break
            (art / "braintrust_export.json").write_text(json.dumps(bt, indent=2) + "\n", encoding="utf-8")
        self._run_mutation_case("vendor_bt_outcome", mut_bt_outcome_mismatch, expected_reason_substr="braintrust_tool_outcome_mismatch")

        # 8. Observer health: set overflow count to 1
        def mut_obs_overflow(art: Path) -> None:
            st = json.loads((art / "observer_selftest.json").read_text(encoding="utf-8"))
            st["overflows"] = 1
            (art / "observer_selftest.json").write_text(json.dumps(st) + "\n", encoding="utf-8")
        self._run_mutation_case("obs_overflow_1", mut_obs_overflow, expected_reason_substr="observer_selftest_overflows")

        # 9. Observer health: remove observer_selftest.json
        def mut_obs_missing(art: Path) -> None:
            (art / "observer_selftest.json").unlink()
        self._run_mutation_case("obs_selftest_missing", mut_obs_missing, expected_reason_substr="observer_selftest_missing")

        # 10. Release & plugin pins: change plugin version in claude_plugins.txt
        def mut_plugin_ver(art: Path) -> None:
            txt = (art / "claude_plugins.txt").read_text(encoding="utf-8").replace("Version: 3.2.1", "Version: 3.2.0")
            (art / "claude_plugins.txt").write_text(txt, encoding="utf-8")
        self._run_mutation_case("plugin_ver_drift", mut_plugin_ver, expected_reason_substr="braintrust_plugin_version_mismatch")

        # 11. Release & plugin pins: omit required guest_git_sha pin from inventory
        def mut_omit_pin(art: Path) -> None:
            cps = json.loads((art / "inventory_checkpoints.json").read_text(encoding="utf-8"))
            cps[0]["meta"].pop("guest_git_sha", None)
            (art / "inventory_checkpoints.json").write_text(json.dumps(cps, indent=2) + "\n", encoding="utf-8")
        self._run_mutation_case("omit_git_sha_pin", mut_omit_pin, expected_reason_substr="guest_git_sha_mismatch")

        # 12. Export: inject missing session
        def mut_missing_session(art: Path) -> None:
            st = _base_status(
                complete=False,
                reasons=["missing_expected_sessions"],
                missing_sessions=["11111111-1111-4111-8111-111111111111"],
                usable=0,
                expected_count=1,
            )
            (art / "export_status.json").write_text(json.dumps(st, indent=2) + "\n", encoding="utf-8")
        self._run_mutation_case("missing_session", mut_missing_session, expected_reason_substr="missing_sessions=1", expected_export_complete=False)

        # 13. Export: inject active turn
        def mut_active_turn(art: Path) -> None:
            st = _base_status(complete=False, reasons=["active_turns_remaining"], active_turns=1)
            (art / "export_status.json").write_text(json.dumps(st, indent=2) + "\n", encoding="utf-8")
        self._run_mutation_case("active_turn", mut_active_turn, expected_reason_substr="active_turns=1", expected_export_complete=False)

        # 14. Export: invalid / corrupt database (runtime.db)
        def mut_corrupt_runtime_db(art: Path) -> None:
            (art / "raytrace-export" / "runtime.db").write_bytes(b"not-a-valid-sqlite-db")
        self._run_mutation_case("corrupt_runtime_db", mut_corrupt_runtime_db, expected_reason_substr="runtime_db_invalid")

        # 15. Export: failed SHA256SUMS (tamper without rehashing)
        def mut_bad_checksum(art: Path) -> None:
            (art / "observer_journal.jsonl").write_text('{"tampered": true}\n', encoding="utf-8")
        self._run_mutation_case("bad_checksum", mut_bad_checksum, expected_reason_substr="sha256sums_mismatch", rehash=False)

        # 16. Teardown failed
        self._run_mutation_case("teardown_failed", lambda _art: None, expected_reason_substr="teardown_failed", teardown_ok=False)


if __name__ == "__main__":
    unittest.main()
