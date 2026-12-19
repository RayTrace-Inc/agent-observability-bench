#!/usr/bin/env python3
"""RayTrace M7 comparative experiment controller (E2B & Modal VM · Opus 5.5).

Enforces every M7 protocol invariant:
- Imports raytrace_adapters strictly from the verified v1.6.2 PyPI wheel in `.m7`.
- Never reads macOS Keychain, never copies refresh tokens, never puts secrets in argv.
- Registers teardown immediately upon sandbox creation before any probe runs.
- Logs append-only ledgers (attempts, usage, assertions) and verifies SHA256SUMS.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
import csv
import datetime as dt
import hashlib
import json
import os
import posixpath
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

M7_ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = M7_ROOT / "catalog" / "release-catalog.json"
FIXTURE_DIR = M7_ROOT / "scenarios" / "north-dock"
HIDDEN_DIR = M7_ROOT / "hidden"
OBSERVER_SCRIPT = M7_ROOT / "observers" / "supervisor.py"
PROMPTS_DIR = M7_ROOT / "scenarios" / "prompts"
LEDGER_DIR = M7_ROOT / "ledger"
ARTIFACTS_DIR = M7_ROOT / "artifacts"

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cred_wrappers  # noqa: E402

WATCHED_PATHS = [
    "service.py",
    "dispatcher.py",
    "incident.md",
    "quota.py",
    "tests/test_incident.py",
    "tests/test_quota.py",
    "lab-out/staging.tmp",
    "lab-out/receipt.ok",
    "readonly.txt",
    "denied.txt",
    "recovered.txt",
]


def load_catalog() -> dict[str, Any]:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def load_verified_adapters(catalog: dict[str, Any]):
    """Import raytrace_adapters strictly from the pinned PyPI wheel."""
    import raytrace

    pkg_root = Path(raytrace.__file__).resolve().parent
    adapters_dir = pkg_root / "app" / "adapters" / "python"
    if not adapters_dir.is_dir():
        raise RuntimeError(f"Installed raytrace wheel lacks adapters dir: {adapters_dir}")
    if str(adapters_dir) not in sys.path:
        sys.path.insert(0, str(adapters_dir))
    import raytrace_adapters
    from raytrace_adapters import microvm

    loaded = Path(microvm.__file__).resolve()
    if not str(loaded).startswith(str(adapters_dir)):
        raise RuntimeError(f"Adapter escaped wheel directory: {loaded}")
    digest = hashlib.sha256(loaded.read_bytes()).hexdigest()
    expected = catalog["pins"]["raytrace_adapter_microvm_sha256"]
    if digest != expected:
        raise RuntimeError(f"Adapter SHA-256 drift: {digest} != {expected}")
    return raytrace_adapters


def parse_env_file_quiet(path: Path) -> dict[str, str]:
    """Read KEY=VALUE pairs from a local env file without ever printing values."""
    if not path.is_file():
        raise FileNotFoundError(f"Missing env file: {path}")
    out: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        out[k] = v
    return out


def compute_fixture_manifest() -> dict[str, str]:
    manifest: dict[str, str] = {}
    for p in sorted(FIXTURE_DIR.rglob("*")):
        if not p.is_file():
            continue
        if "__pycache__" in p.parts or ".git" in p.parts or p.suffix == ".pyc":
            continue
        rel = p.relative_to(FIXTURE_DIR).as_posix()
        manifest[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return manifest


def render_prompt(case: str, run_id: str, role: str | None = None) -> str:
    header = (PROMPTS_DIR / "header.txt").read_text(encoding="utf-8").replace("{RUN_ID}", run_id).strip()
    fname = f"{case}{role}.txt" if role else f"{case}.txt"
    body = (PROMPTS_DIR / fname).read_text(encoding="utf-8").strip()
    return f"{header}\n\n{body}\n"


def append_csv(path: Path, fieldnames: list[str], row: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    exists = path.exists() and path.stat().st_size > 0
    active_fields = fieldnames
    if exists:
        with path.open("r", encoding="utf-8", newline="") as rfh:
            existing_header = next(csv.reader(rfh), None)
        if existing_header:
            active_fields = existing_header
    with path.open("a", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=active_fields)
        if not exists:
            w.writeheader()
        w.writerow({k: row.get(k, "") for k in active_fields})


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


ATTEMPT_FIELDS = [
    "attempt_id", "slot", "provider", "case", "mode", "started_utc", "ended_utc",
    "sandbox_id", "status", "execution_status", "teardown_ok", "raytrace_release",
    "model", "effort", "export_complete", "evidence_integrity",
    "benchmark_eligibility", "eligibility_reason", "incomplete_reasons", "artifact_dir",
]

BLOCKING_EXPORT_REASONS = frozenset({
    "missing_expected_sessions",
    "missing_transcripts",
    "missing_tool_results",
    "unresolved_result_payloads",
    "active_turns_remaining",
    "transcript_divergent_copy",
    "transcript_finalize_failed",
    "unresolved_claude_sessions",
    "bridge_unavailable",
    "bridge_timeout",
    "bridge_wrong_service",
    "facts_fetch_failed",
    "facts_cursor_behind_latest",
    "facts_cursor_stalled",
    "facts_page_cap_reached",
    "events_source_unavailable",
    "events_cursor_behind_latest",
    "events_stalled",
    "events_poll_cap_reached",
})

REVIEWABLE_EMPTY_REASONS = frozenset({
    "unowned_empty_transcript",
    "empty_transcript",
})


SMOKE_EXPECTED_BYTES = b"323\n"
SMOKE_EXPECTED_HEX = "33 32 33 0a"
SMOKE_EXPECTED_SHA256 = hashlib.sha256(SMOKE_EXPECTED_BYTES).hexdigest()

M71_PILOT_SLOTS: dict[str, dict[str, Any]] = {
    "M7.1-001": {"provider": "e2b", "case": "00", "phase": "B1", "prerequisites": []},
    "M7.1-002": {"provider": "modal", "case": "00", "phase": "B2", "prerequisites": ["M7.1-001"]},
}

M71_SCORED_SLOTS: dict[str, dict[str, Any]] = {
    "M7.1-011": {"provider": "e2b", "case": "01", "phase": "C1", "prerequisites": ["M7.1-001", "M7.1-002"]},
    "M7.1-012": {"provider": "modal", "case": "01", "phase": "C1", "prerequisites": ["M7.1-001", "M7.1-002"]},
    "M7.1-013": {"provider": "e2b", "case": "03", "phase": "C2", "prerequisites": ["M7.1-001", "M7.1-002", "M7.1-011", "M7.1-012"]},
    "M7.1-014": {"provider": "modal", "case": "03", "phase": "C2", "prerequisites": ["M7.1-001", "M7.1-002", "M7.1-011", "M7.1-012"]},
    "M7.1-015": {"provider": "e2b", "case": "10", "phase": "C3", "prerequisites": ["M7.1-001", "M7.1-002", "M7.1-011", "M7.1-012", "M7.1-013", "M7.1-014"]},
    "M7.1-016": {"provider": "modal", "case": "10", "phase": "C3", "prerequisites": ["M7.1-001", "M7.1-002", "M7.1-011", "M7.1-012", "M7.1-013", "M7.1-014"]},
}

M71_EXPANSION_PREREQUISITES: list[str] = [
    "M7.1-001", "M7.1-002",
    "M7.1-011", "M7.1-012",
    "M7.1-013", "M7.1-014",
    "M7.1-015", "M7.1-016",
]


def _normalize_case_code(case: str | None) -> str | None:
    if not case:
        return None
    raw = str(case).strip().upper()
    if raw.startswith("S") and len(raw) >= 2:
        raw = raw[1:]
    return raw


def validate_slot(slot: str) -> dict[str, Any]:
    """Validate slot identifier against explicit M7.1 and legacy M7 rules."""
    raw = str(slot or "").strip().upper()
    if not raw:
        raise ValueError("Empty slot identifier")

    if raw in M71_PILOT_SLOTS:
        spec = M71_PILOT_SLOTS[raw]
        return {
            "slot": raw,
            "series": "M7.1",
            "is_pilot": True,
            "is_expansion": False,
            "default_prerequisites": list(spec["prerequisites"]),
            "expected_provider": spec["provider"],
            "expected_case": spec["case"],
            "phase": spec["phase"],
        }

    if raw in M71_SCORED_SLOTS:
        spec = M71_SCORED_SLOTS[raw]
        return {
            "slot": raw,
            "series": "M7.1",
            "is_pilot": False,
            "is_expansion": True,
            "default_prerequisites": list(spec["prerequisites"]),
            "expected_provider": spec["provider"],
            "expected_case": spec["case"],
            "phase": spec["phase"],
        }

    m71 = re.match(r"^M7\.1-(\d{3})$", raw)
    if m71:
        num = int(m71.group(1))
        if 17 <= num <= 99:
            return {
                "slot": raw,
                "series": "M7.1",
                "is_pilot": False,
                "is_expansion": True,
                "default_prerequisites": list(M71_EXPANSION_PREREQUISITES),
                "expected_provider": None,
                "expected_case": None,
                "phase": "D",
            }
        raise ValueError(f"Unknown M7.1 slot number: {raw!r} (allowed: M7.1-001, M7.1-002, M7.1-011..M7.1-099)")

    m7 = re.match(r"^M7-(\d{3})$", raw)
    if m7:
        num = int(m7.group(1))
        if num >= 1:
            return {
                "slot": raw,
                "series": "M7",
                "is_pilot": num < 17,
                "is_expansion": num >= 17,
                "default_prerequisites": [],
                "expected_provider": None,
                "expected_case": None,
                "phase": "legacy_expansion" if num >= 17 else "legacy_pilot",
            }

    raise ValueError(f"Malformed or unsupported slot identifier: {slot!r}")


def _make_check(
    *,
    passed: bool,
    reason: str,
    evidence_path: Path | str | None = None,
    detail: Any = None,
    status: str | None = None,
) -> dict[str, Any]:
    return {
        "passed": bool(passed),
        "status": status or ("passed" if passed else "failed"),
        "reason": reason,
        "evidence_path": str(evidence_path) if evidence_path is not None else None,
        "detail": detail,
    }


def _load_json_dict(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not path.is_file():
        return None, "missing"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, f"malformed:{type(exc).__name__}"
    if not isinstance(data, dict):
        return None, "malformed:not_object"
    return data, None


def _load_checkpoints(art_dir: Path) -> tuple[list[dict[str, Any]] | None, str | None]:
    path = art_dir / "inventory_checkpoints.json"
    if not path.is_file():
        return None, "missing"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, f"malformed:{type(exc).__name__}"
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        return None, "malformed:not_list_of_objects"
    return data, None


def _check_secret_scan(art_dir: Path, checkpoints: list[dict[str, Any]] | None) -> dict[str, Any]:
    scan_path = art_dir / "secret_scan.json"
    data, err = _load_json_dict(scan_path)
    if err == "missing":
        return _make_check(passed=False, reason="secret_scan_missing", evidence_path=scan_path)
    if err or data is None:
        return _make_check(passed=False, reason=f"secret_scan_{err}", evidence_path=scan_path)

    clean = data.get("clean")
    hits = data.get("hits")
    if not isinstance(clean, bool) or not isinstance(hits, list):
        return _make_check(passed=False, reason="secret_scan_malformed_schema", evidence_path=scan_path, detail=data)
    if (clean and len(hits) > 0) or ((not clean) and len(hits) == 0):
        return _make_check(passed=False, reason="secret_scan_contradictory", evidence_path=scan_path, detail=data)
    if not clean or hits:
        return _make_check(
            passed=False,
            reason=f"secret_scan_hits:{','.join(str(h) for h in hits)}",
            evidence_path=scan_path,
            detail={"hits": hits},
        )

    ev_dir = art_dir / "raytrace-export"
    exported_secrets = [n for n in ("api-token", "sandboxes.json") if (ev_dir / n).exists()]
    if exported_secrets:
        return _make_check(
            passed=False,
            reason=f"exported_secret_files_present:{','.join(exported_secrets)}",
            evidence_path=ev_dir,
            detail={"exported_secret_files": exported_secrets},
        )
    if checkpoints:
        t5 = next((c for c in checkpoints if c.get("checkpoint") == "T5_after_export"), None)
        if t5 and t5.get("exported_secret_files"):
            return _make_check(
                passed=False,
                reason=f"checkpoint_reported_exported_secret_files:{','.join(str(x) for x in t5['exported_secret_files'])}",
                evidence_path=art_dir / "inventory_checkpoints.json",
            )
    return _make_check(passed=True, reason="secret_scan_clean", evidence_path=scan_path, detail={"hits": 0})


def _check_s00_smoke_file(art_dir: Path, case: str | None) -> dict[str, Any]:
    case_code = _normalize_case_code(case)
    if case_code != "00":
        return _make_check(
            passed=True,
            status="skipped",
            reason="not_applicable_non_s00",
            evidence_path=None,
            detail={"case": case},
        )
    verify_path = art_dir / "smoke_verify.json"
    data, err = _load_json_dict(verify_path)
    if err == "missing":
        return _make_check(passed=False, reason="smoke_verify_missing", evidence_path=verify_path)
    if err or data is None:
        return _make_check(passed=False, reason=f"smoke_verify_{err}", evidence_path=verify_path)

    smoke_file = art_dir / "smoke_txt.txt"
    if not smoke_file.is_file():
        return _make_check(passed=False, reason="smoke_file_missing", evidence_path=smoke_file)

    raw = smoke_file.read_bytes()
    actual_hex = " ".join(f"{b:02x}" for b in raw)
    actual_sha = hashlib.sha256(raw).hexdigest()
    issues: list[str] = []
    if raw != SMOKE_EXPECTED_BYTES:
        issues.append(f"raw_bytes_mismatch(len={len(raw)},hex={actual_hex})")
    if data.get("exact_match_323_nl") is not True:
        issues.append("exact_match_323_nl_not_true")
    if data.get("size_bytes") != len(SMOKE_EXPECTED_BYTES):
        issues.append(f"size_bytes_mismatch({data.get('size_bytes')})")
    if data.get("hex") != SMOKE_EXPECTED_HEX:
        issues.append(f"hex_mismatch({data.get('hex')})")
    if data.get("sha256") != SMOKE_EXPECTED_SHA256 or data.get("sha256") != actual_sha:
        issues.append("sha256_mismatch")

    if issues:
        return _make_check(
            passed=False,
            reason=f"smoke_file_check_failed:{';'.join(issues)}",
            evidence_path=verify_path,
            detail={"issues": issues, "actual_hex": actual_hex, "actual_sha256": actual_sha},
        )
    return _make_check(
        passed=True,
        reason="s00_smoke_file_exact_323_nl",
        evidence_path=verify_path,
        detail={"size_bytes": len(raw), "hex": actual_hex, "sha256": actual_sha},
    )


def _extract_db_tool_calls(
    evidence_db_path: Path,
    *,
    require_zero_collection_errors: bool = False,
) -> tuple[bool, str, list[dict[str, Any]]]:
    """Inspect evidence.db integrity, linkage, optional zero collection errors, and return tool call summaries."""
    if not evidence_db_path.is_file():
        return False, "evidence_db_missing", []
    try:
        conn = sqlite3.connect(f"{evidence_db_path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
        try:
            integrity = [r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()]
            if integrity != ["ok"]:
                return False, f"evidence_db_corrupt:{','.join(integrity)}", []

            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "agent_tool_calls" not in tables or "agent_payloads" not in tables:
                return False, "evidence_db_missing_agent_tables", []

            call_cols = {r[1] for r in conn.execute("PRAGMA table_info(agent_tool_calls)").fetchall()}
            payload_cols = {r[1] for r in conn.execute("PRAGMA table_info(agent_payloads)").fetchall()}
            payload_body_col = "content" if "content" in payload_cols else ("body" if "body" in payload_cols else None)

            calls, linked = conn.execute(
                "SELECT count(*), count(p.sha) "
                "FROM agent_tool_calls c "
                "LEFT JOIN agent_payloads p ON p.sha = c.reported_result_sha"
            ).fetchone()
            if calls != linked:
                return False, f"unlinked_tool_results_in_db:{linked}/{calls}", []

            if require_zero_collection_errors and "runtime_events" in tables:
                rt_cols = {r[1] for r in conn.execute("PRAGMA table_info(runtime_events)").fetchall()}
                if "event_kind" in rt_cols:
                    coll_errs = conn.execute(
                        "SELECT count(*) FROM runtime_events WHERE event_kind = 'collection_error'"
                    ).fetchone()[0]
                    if coll_errs > 0:
                        return False, f"collection_errors_in_db:{coll_errs}", []

            extracted: list[dict[str, Any]] = []
            if "external_call_id" in call_cols and "tool_name" in call_cols:
                order_clause = (
                    "ORDER BY c.proposed_at_ms ASC, c.output_index ASC"
                    if {"proposed_at_ms", "output_index"}.issubset(call_cols)
                    else "ORDER BY c.id ASC"
                )
                body_expr = f"p.{payload_body_col}" if payload_body_col else "NULL"
                rows = conn.execute(
                    f"SELECT c.external_call_id, c.tool_name, c.reported_result_sha, {body_expr} "
                    f"FROM agent_tool_calls c "
                    f"LEFT JOIN agent_payloads p ON p.sha = c.reported_result_sha "
                    f"{order_clause}"
                ).fetchall()
                for ext_id, tname, rsha, body in rows:
                    is_error: bool | None = None
                    if isinstance(body, str) and body.strip().startswith("{"):
                        try:
                            parsed = json.loads(body)
                            if isinstance(parsed, dict):
                                if "is_error" in parsed and isinstance(parsed["is_error"], bool):
                                    is_error = parsed["is_error"]
                                elif parsed.get("status") in ("error", "failed"):
                                    is_error = True
                                elif parsed.get("type") == "function_call_output":
                                    is_error = bool(parsed.get("is_error", False))
                        except Exception:
                            pass
                    extracted.append({
                        "call_id": ext_id,
                        "tool_name": tname,
                        "reported_result_sha": rsha,
                        "is_error": is_error,
                    })
            return True, f"linked={linked}/{calls}", extracted
        finally:
            conn.close()
    except Exception as exc:
        return False, f"evidence_db_unreadable:{type(exc).__name__}", []


def _check_evidence_db_integrity(evidence_db_path: Path) -> tuple[bool, str]:
    """Read-only SQLite check verifying PRAGMA integrity_check, linkage, and zero collection errors."""
    ok, detail, _ = _extract_db_tool_calls(evidence_db_path)
    return ok, detail


def _check_sqlite_and_tool_linkage(
    art_dir: Path,
    evidence_db_path: Path | None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    ev_path = evidence_db_path or (art_dir / "raytrace-export" / "evidence.db")
    rt_path = art_dir / "raytrace-export" / "runtime.db"

    ev_ok, ev_detail, calls = _extract_db_tool_calls(ev_path, require_zero_collection_errors=True)
    if not ev_ok:
        return _make_check(passed=False, reason=ev_detail, evidence_path=ev_path), calls

    try:
        rt_ok, rt_msg = verify_sqlite_integrity(rt_path)
    except Exception as exc:
        rt_ok, rt_msg = False, f"unreadable:{type(exc).__name__}"
    if not rt_ok:
        return _make_check(passed=False, reason=f"runtime_db_invalid:{rt_msg}", evidence_path=rt_path), calls

    return _make_check(
        passed=True,
        reason="sqlite_and_tool_linkage_verified",
        evidence_path=ev_path,
        detail={"evidence_db": ev_detail, "runtime_db": rt_msg, "tool_calls": len(calls)},
    ), calls


def _check_checksums(art_dir: Path, *, case: str | None, mode: str) -> dict[str, Any]:
    sums_path = art_dir / "SHA256SUMS"
    if not sums_path.is_file():
        return _make_check(passed=False, reason="sha256sums_missing", evidence_path=sums_path)
    raw_lines = [ln for ln in sums_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    if not raw_lines:
        return _make_check(passed=False, reason="sha256sums_empty", evidence_path=sums_path)

    art_resolved = art_dir.resolve()
    verified_files: set[str] = set()
    for line in raw_lines:
        m = re.match(r"^([0-9a-fA-F]{64})  (.+)$", line)
        if not m:
            return _make_check(passed=False, reason="sha256sums_malformed_line", evidence_path=sums_path, detail={"line": line[:120]})
        expected_hex, rel = m.group(1).lower(), m.group(2)
        target = (art_dir / rel).resolve()
        try:
            target.relative_to(art_resolved)
        except ValueError:
            return _make_check(passed=False, reason=f"sha256sums_path_escape:{rel}", evidence_path=sums_path)
        if not target.is_file():
            return _make_check(passed=False, reason=f"sha256sums_file_missing:{rel}", evidence_path=target)
        actual_hex = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual_hex != expected_hex:
            return _make_check(
                passed=False,
                reason=f"sha256sums_mismatch:{rel}",
                evidence_path=target,
                detail={"expected": expected_hex, "actual": actual_hex},
            )
        verified_files.add(rel)

    required_covered = {
        "export_status.json",
        "inventory_checkpoints.json",
        "observer_selftest.json",
        "observer_journal.jsonl",
        "secret_scan.json",
        "vendor_summary.json",
        "raytrace-export/evidence.db",
        "raytrace-export/runtime.db",
    }
    if _normalize_case_code(case) == "00":
        required_covered.update({"smoke_verify.json", "smoke_txt.txt"})
    if mode in ("all_on", "braintrust_only"):
        required_covered.add("braintrust_export.json")
    if mode in ("all_on", "langfuse_only"):
        required_covered.add("langfuse_export.json")

    missing_from_manifest = sorted(required_covered - verified_files)
    if missing_from_manifest:
        return _make_check(
            passed=False,
            reason=f"sha256sums_uncovered_required_files:{','.join(missing_from_manifest)}",
            evidence_path=sums_path,
            detail={"missing": missing_from_manifest},
        )
    return _make_check(
        passed=True,
        reason="sha256sums_verified",
        evidence_path=sums_path,
        detail={"verified_count": len(verified_files)},
    )


def _check_observer_health(art_dir: Path, checkpoints: list[dict[str, Any]] | None) -> dict[str, Any]:
    st_path = art_dir / "observer_selftest.json"
    st_data, err = _load_json_dict(st_path)
    if err == "missing":
        return _make_check(passed=False, reason="observer_selftest_missing", evidence_path=st_path)
    if err or st_data is None:
        return _make_check(passed=False, reason=f"observer_selftest_{err}", evidence_path=st_path)
    if st_data.get("selftest_ok") is not True:
        return _make_check(passed=False, reason="observer_selftest_failed", evidence_path=st_path, detail=st_data)
    st_overflows = st_data.get("overflows")
    if not isinstance(st_overflows, int) or st_overflows != 0:
        return _make_check(
            passed=False,
            reason=f"observer_selftest_overflows:{st_overflows}",
            evidence_path=st_path,
            detail=st_data,
        )
    if st_data.get("missing"):
        return _make_check(
            passed=False,
            reason=f"observer_selftest_missing_masks:{','.join(str(x) for x in st_data['missing'])}",
            evidence_path=st_path,
            detail=st_data,
        )

    journal_path = art_dir / "observer_journal.jsonl"
    if not journal_path.is_file():
        return _make_check(passed=False, reason="observer_journal_missing", evidence_path=journal_path)
    overflow_hits = 0
    for raw_line in journal_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if '"overflow"' in line or '"IN_Q_OVERFLOW"' in line:
            overflow_hits += 1
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict):
            if obj.get("overflow") is True or (isinstance(obj.get("overflows"), int) and obj["overflows"] > 0):
                overflow_hits += 1
            elif str(obj.get("event") or obj.get("kind") or "").lower() in ("overflow", "in_q_overflow"):
                overflow_hits += 1
    if overflow_hits > 0:
        return _make_check(
            passed=False,
            reason=f"observer_journal_overflows:{overflow_hits}",
            evidence_path=journal_path,
            detail={"overflows": overflow_hits},
        )

    if checkpoints:
        t5 = next((c for c in checkpoints if c.get("checkpoint") == "T5_after_export"), None)
        if t5 is not None:
            cp_ov = t5.get("observer_overflows")
            if not isinstance(cp_ov, int) or cp_ov != 0:
                return _make_check(
                    passed=False,
                    reason=f"observer_checkpoint_overflows:{cp_ov}",
                    evidence_path=art_dir / "inventory_checkpoints.json",
                    detail={"observer_overflows": cp_ov},
                )

    return _make_check(
        passed=True,
        reason="observer_healthy_zero_overflows",
        evidence_path=st_path,
        detail={"selftest_ok": True, "overflows": 0},
    )


def _parse_claude_plugins(text: str) -> dict[str, dict[str, str]]:
    """Parse `claude plugin list` output into {plugin_name: {'version': ..., 'status': ...}}."""
    parsed: dict[str, dict[str, str]] = {}
    current: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        m_name = re.match(r"^[❯>*\-]\s*(\S+@\S+)$", line)
        if m_name:
            current = m_name.group(1)
            parsed[current] = {}
            continue
        if current is not None:
            if line.startswith("Version:"):
                parsed[current]["version"] = line.split(":", 1)[1].strip()
            elif line.startswith("Status:"):
                parsed[current]["status"] = line.split(":", 1)[1].strip()
    return parsed


def _check_release_and_plugin_pins(
    art_dir: Path,
    *,
    mode: str,
    catalog: dict[str, Any] | None,
    checkpoints: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    cp_path = art_dir / "inventory_checkpoints.json"
    if checkpoints is None:
        return _make_check(passed=False, reason="inventory_checkpoints_missing_or_invalid", evidence_path=cp_path)
    cat = catalog
    if cat is None and CATALOG_PATH.is_file():
        try:
            cat = load_catalog()
        except Exception:
            cat = None
    pins = cat.get("pins") if isinstance(cat, dict) and isinstance(cat.get("pins"), dict) else None
    if not pins:
        return _make_check(passed=False, reason="release_catalog_pins_missing", evidence_path=CATALOG_PATH)

    by_cp = {str(c.get("checkpoint")): c for c in checkpoints if c.get("checkpoint")}
    issues: list[str] = []

    t0 = by_cp.get("T0_dashboard_ready")
    t0_meta = t0.get("meta") if isinstance(t0, dict) and isinstance(t0.get("meta"), dict) else None
    if not t0_meta:
        issues.append("missing_T0_dashboard_ready")
    else:
        if t0_meta.get("guest_git_sha") != pins.get("raytrace_git_sha"):
            issues.append(f"guest_git_sha_mismatch({t0_meta.get('guest_git_sha')}!={pins.get('raytrace_git_sha')})")
        if t0_meta.get("raytrace_release") != pins.get("raytrace_release"):
            issues.append(f"raytrace_release_mismatch({t0_meta.get('raytrace_release')}!={pins.get('raytrace_release')})")
        if t0_meta.get("collector_healthy") is not True:
            issues.append("collector_not_healthy")

    enable_bt = mode in ("all_on", "braintrust_only")
    enable_lf = mode in ("all_on", "langfuse_only")

    if enable_bt:
        t1 = by_cp.get("T1_braintrust_installed")
        t1_meta = t1.get("meta") if isinstance(t1, dict) and isinstance(t1.get("meta"), dict) else None
        if not t1_meta:
            issues.append("missing_T1_braintrust_installed")
        else:
            expected_bt_ver = str(pins.get("braintrust_cli") or "").rsplit("@", 1)[-1]
            actual_bt_ver = str(t1_meta.get("bt_version") or "")
            if not expected_bt_ver or expected_bt_ver not in actual_bt_ver:
                issues.append(f"bt_cli_pin_mismatch({actual_bt_ver!r}!={expected_bt_ver!r})")
            if t1_meta.get("doctor_exit_code") != 0:
                issues.append(f"bt_doctor_failed({t1_meta.get('doctor_exit_code')})")

    if enable_lf:
        t2 = by_cp.get("T2_langfuse_installed")
        t2_meta = t2.get("meta") if isinstance(t2, dict) and isinstance(t2.get("meta"), dict) else None
        if not t2_meta:
            issues.append("missing_T2_langfuse_installed")
        else:
            if t2_meta.get("langfuse_sdk") != pins.get("langfuse_sdk"):
                issues.append(f"langfuse_sdk_pin_mismatch({t2_meta.get('langfuse_sdk')!r}!={pins.get('langfuse_sdk')!r})")

    t3 = by_cp.get("T3_plugin_list_complete")
    t3_meta = t3.get("meta") if isinstance(t3, dict) and isinstance(t3.get("meta"), dict) else None
    if not t3_meta:
        issues.append("missing_T3_plugin_list_complete")
    else:
        if enable_bt and t3_meta.get("braintrust_plugin_pin_ok") is not True:
            issues.append("T3_braintrust_plugin_pin_not_ok")
        if enable_lf and t3_meta.get("langfuse_plugin_pin_ok") is not True:
            issues.append("T3_langfuse_plugin_pin_not_ok")

    plugins_path = art_dir / "claude_plugins.txt"
    if enable_bt or enable_lf:
        if not plugins_path.is_file():
            issues.append("claude_plugins_txt_missing")
        else:
            plugins = _parse_claude_plugins(plugins_path.read_text(encoding="utf-8", errors="replace"))
            if enable_bt:
                bt_entry = plugins.get("trace-claude-code@braintrust-claude-plugin")
                if not bt_entry:
                    issues.append("braintrust_plugin_missing_from_list")
                else:
                    if bt_entry.get("version") != pins.get("braintrust_plugin"):
                        issues.append(f"braintrust_plugin_version_mismatch({bt_entry.get('version')}!={pins.get('braintrust_plugin')})")
                    if "enabled" not in str(bt_entry.get("status") or "").lower():
                        issues.append("braintrust_plugin_not_enabled")
            if enable_lf:
                lf_entry = plugins.get("langfuse-observability@langfuse-observability")
                if not lf_entry:
                    issues.append("langfuse_plugin_missing_from_list")
                else:
                    if lf_entry.get("version") != pins.get("langfuse_plugin"):
                        issues.append(f"langfuse_plugin_version_mismatch({lf_entry.get('version')}!={pins.get('langfuse_plugin')})")
                    if "enabled" not in str(lf_entry.get("status") or "").lower():
                        issues.append("langfuse_plugin_not_enabled")

    if issues:
        return _make_check(
            passed=False,
            reason=f"pin_verification_failed:{';'.join(issues)}",
            evidence_path=cp_path,
            detail={"issues": issues},
        )
    return _make_check(
        passed=True,
        reason="release_and_plugin_pins_verified",
        evidence_path=cp_path,
        detail={
            "raytrace_release": pins.get("raytrace_release"),
            "guest_git_sha": pins.get("raytrace_git_sha"),
            "braintrust_plugin": pins.get("braintrust_plugin") if enable_bt else None,
            "langfuse_plugin": pins.get("langfuse_plugin") if enable_lf else None,
            "langfuse_sdk": pins.get("langfuse_sdk") if enable_lf else None,
        },
    )


def _check_vendor_evidence(
    art_dir: Path,
    *,
    case: str | None,
    mode: str,
    db_tool_calls: list[dict[str, Any]],
) -> dict[str, Any]:
    enable_bt = mode in ("all_on", "braintrust_only")
    enable_lf = mode in ("all_on", "langfuse_only")
    if not enable_bt and not enable_lf:
        return _make_check(passed=True, status="skipped", reason="no_external_vendors_enabled", evidence_path=None)

    sum_path = art_dir / "vendor_summary.json"
    vsum, err = _load_json_dict(sum_path)
    if err == "missing":
        return _make_check(passed=False, reason="vendor_summary_missing", evidence_path=sum_path)
    if err or vsum is None:
        return _make_check(passed=False, reason=f"vendor_summary_{err}", evidence_path=sum_path)

    case_code = _normalize_case_code(case)
    db_by_id = {c["call_id"]: c for c in db_tool_calls if c.get("call_id")}
    db_tool_counts = Counter(c["tool_name"] for c in db_tool_calls if c.get("tool_name"))
    issues: list[str] = []
    detail: dict[str, Any] = {"db_tool_call_count": len(db_tool_calls)}

    if enable_bt:
        if vsum.get("braintrust_error"):
            issues.append(f"braintrust_error:{vsum['braintrust_error']}")
        bt_path = art_dir / "braintrust_export.json"
        bt_data, bt_err = _load_json_dict(bt_path)
        if bt_err or bt_data is None:
            issues.append(f"braintrust_export_{bt_err}")
        else:
            events = bt_data.get("events")
            if not isinstance(events, list):
                issues.append("braintrust_events_malformed")
            else:
                if bt_data.get("span_count") != len(events):
                    issues.append(f"braintrust_span_count_contradiction({bt_data.get('span_count')}!={len(events)})")
                if vsum.get("braintrust_spans") is not None and vsum.get("braintrust_spans") != len(events):
                    issues.append(f"braintrust_summary_mismatch({vsum.get('braintrust_spans')}!={len(events)})")
                if case_code == "00" and len(events) != 10:
                    issues.append(f"s00_braintrust_span_count_mismatch({len(events)}!=10)")
                if len(events) == 0:
                    issues.append("braintrust_zero_spans")

                bt_tool_spans = [
                    e for e in events
                    if isinstance(e, dict) and isinstance(e.get("span_attributes"), dict) and e["span_attributes"].get("type") == "tool"
                ]
                bt_by_id: dict[str, dict[str, Any]] = {}
                for sp in bt_tool_spans:
                    md = sp.get("metadata") if isinstance(sp.get("metadata"), dict) else {}
                    cid = md.get("tool_call_id")
                    if cid:
                        bt_by_id[str(cid)] = sp
                detail["braintrust_spans"] = len(events)
                detail["braintrust_tool_spans"] = len(bt_tool_spans)

                for cid, db_call in db_by_id.items():
                    sp = bt_by_id.get(cid)
                    if sp is None:
                        issues.append(f"braintrust_missing_tool_call:{cid}")
                        continue
                    md = sp.get("metadata") if isinstance(sp.get("metadata"), dict) else {}
                    if md.get("tool_name") != db_call["tool_name"]:
                        issues.append(f"braintrust_tool_name_mismatch:{cid}({md.get('tool_name')}!={db_call['tool_name']})")
                    if sp.get("output") is None and sp.get("error") is None:
                        issues.append(f"braintrust_missing_tool_outcome:{cid}")
                    if db_call["is_error"] is not None:
                        bt_is_err = sp.get("error") is not None
                        if bt_is_err != db_call["is_error"]:
                            issues.append(f"braintrust_tool_outcome_mismatch:{cid}(bt_err={bt_is_err}!=db_err={db_call['is_error']})")

    if enable_lf:
        if vsum.get("langfuse_error"):
            issues.append(f"langfuse_error:{vsum['langfuse_error']}")
        lf_path = art_dir / "langfuse_export.json"
        lf_data, lf_err = _load_json_dict(lf_path)
        if lf_err or lf_data is None:
            issues.append(f"langfuse_export_{lf_err}")
        else:
            observations = lf_data.get("observations")
            if not isinstance(observations, list):
                issues.append("langfuse_observations_malformed")
            else:
                if lf_data.get("observation_count") != len(observations):
                    issues.append(f"langfuse_observation_count_contradiction({lf_data.get('observation_count')}!={len(observations)})")
                if vsum.get("langfuse_observations") is not None and vsum.get("langfuse_observations") != len(observations):
                    issues.append(f"langfuse_summary_mismatch({vsum.get('langfuse_observations')}!={len(observations)})")
                if case_code == "00" and len(observations) != 9:
                    issues.append(f"s00_langfuse_observation_count_mismatch({len(observations)}!=9)")
                if len(observations) == 0:
                    issues.append("langfuse_zero_observations")

                lf_tools = [o for o in observations if isinstance(o, dict) and o.get("type") == "TOOL"]
                lf_tool_counts: Counter[str] = Counter()
                lf_error_count = 0
                for obs in lf_tools:
                    name = str(obs.get("name") or "")
                    tname = name[6:].strip() if name.startswith("Tool: ") else name.strip()
                    lf_tool_counts[tname] += 1
                    if obs.get("output") is None:
                        issues.append(f"langfuse_missing_tool_outcome:{tname}")
                    if str(obs.get("level") or "").upper() == "ERROR":
                        lf_error_count += 1
                detail["langfuse_observations"] = len(observations)
                detail["langfuse_tool_observations"] = len(lf_tools)

                if db_tool_counts and lf_tool_counts != db_tool_counts:
                    issues.append(f"langfuse_tool_identity_mismatch(lf={dict(lf_tool_counts)}!=db={dict(db_tool_counts)})")
                db_known_errors = [c["is_error"] for c in db_tool_calls if c["is_error"] is not None]
                if db_known_errors and len(db_known_errors) == len(db_tool_calls):
                    if lf_error_count != sum(1 for e in db_known_errors if e):
                        issues.append(f"langfuse_tool_error_count_mismatch(lf={lf_error_count}!=db={sum(1 for e in db_known_errors if e)})")

                # Cross-check tool_use_id coverage from GENERATION observations when present
                lf_seen_ids: dict[str, str] = {}
                for obs in observations:
                    if not isinstance(obs, dict) or obs.get("type") != "GENERATION":
                        continue
                    raw_in = obs.get("input")
                    if not isinstance(raw_in, str) or not raw_in.strip().startswith("["):
                        continue
                    try:
                        msgs = json.loads(raw_in)
                    except Exception:
                        continue
                    if not isinstance(msgs, list):
                        continue
                    for msg in msgs:
                        if not isinstance(msg, dict):
                            continue
                        for tr in msg.get("tool_results") or []:
                            if isinstance(tr, dict) and tr.get("tool_use_id"):
                                lf_seen_ids[str(tr["tool_use_id"])] = str(tr.get("tool_name") or "")
                if lf_seen_ids and db_by_id:
                    for cid, db_call in db_by_id.items():
                        if cid not in lf_seen_ids:
                            issues.append(f"langfuse_missing_tool_use_id:{cid}")
                        elif lf_seen_ids[cid] and lf_seen_ids[cid] != db_call["tool_name"]:
                            issues.append(f"langfuse_tool_use_name_mismatch:{cid}({lf_seen_ids[cid]}!={db_call['tool_name']})")

    if issues:
        return _make_check(
            passed=False,
            reason=f"vendor_evidence_failed:{';'.join(issues)}",
            evidence_path=sum_path,
            detail={**detail, "issues": issues},
        )
    return _make_check(passed=True, reason="vendor_evidence_verified", evidence_path=sum_path, detail=detail)


def verify_attempt_acceptance_checks(
    art_dir: Path,
    *,
    case: str | None = None,
    mode: str = "all_on",
    catalog: dict[str, Any] | None = None,
    evidence_db_path: Path | None = None,
) -> tuple[bool, dict[str, dict[str, Any]], list[str]]:
    """Run all mandatory LAB-03 acceptance checks fail-closed on an attempt artifact directory."""
    if not art_dir.is_dir():
        missing = _make_check(passed=False, reason="artifact_dir_missing", evidence_path=art_dir)
        return False, {"artifact_dir": missing}, ["artifact_dir:artifact_dir_missing"]

    checkpoints, _ = _load_checkpoints(art_dir)
    sqlite_chk, db_tool_calls = _check_sqlite_and_tool_linkage(art_dir, evidence_db_path)
    checks: dict[str, dict[str, Any]] = {
        "secret_scan": _check_secret_scan(art_dir, checkpoints),
        "s00_smoke_file": _check_s00_smoke_file(art_dir, case),
        "sqlite_and_tool_linkage": sqlite_chk,
        "checksums": _check_checksums(art_dir, case=case, mode=mode),
        "observer_health": _check_observer_health(art_dir, checkpoints),
        "release_and_plugin_pins": _check_release_and_plugin_pins(
            art_dir, mode=mode, catalog=catalog, checkpoints=checkpoints
        ),
        "vendor_evidence": _check_vendor_evidence(
            art_dir, case=case, mode=mode, db_tool_calls=db_tool_calls
        ),
    }
    failed = [f"{name}:{chk['reason']}" for name, chk in checks.items() if not chk["passed"]]
    return len(failed) == 0, checks, failed


def evaluate_attempt_eligibility(
    *,
    execution_status: str,
    teardown_ok: bool,
    export_status: dict[str, Any] | None,
    evidence_db_path: Path | None = None,
    export_exception: str | None = None,
    review_override: dict[str, Any] | None = None,
    artifact_dir: Path | None = None,
    case: str | None = None,
    mode: str = "all_on",
    slot: str | None = None,
    catalog: dict[str, Any] | None = None,
    require_acceptance_checks: bool | None = None,
) -> dict[str, Any]:
    """Classify execution completion, export completeness, evidence integrity, and benchmark eligibility.

    Original exporter fields (`export_complete`, `incomplete_reasons`) are preserved verbatim
    and never overwritten. Incomplete exports never automatically qualify as `eligible`.
    When `artifact_dir` is provided (or `require_acceptance_checks=True`), all LAB-03 acceptance
    checks are enforced fail-closed before an attempt can qualify as `eligible`.
    """
    slot_is_m71 = str(slot or "").strip().upper().startswith("M7.1-")
    if export_status is None or not isinstance(export_status, dict) or not isinstance(export_status.get("complete"), bool):
        checks: dict[str, dict[str, Any]] = {}
        failed_checks: list[str] = []
        if artifact_dir is not None and (require_acceptance_checks is True or (require_acceptance_checks is None and slot_is_m71)):
            _, checks, failed_checks = verify_attempt_acceptance_checks(
                artifact_dir, case=case, mode=mode, catalog=catalog, evidence_db_path=evidence_db_path
            )
        return {
            "execution_status": execution_status,
            "teardown_ok": bool(teardown_ok),
            "export_complete": None,
            "incomplete_reasons": [],
            "evidence_integrity": "unverified",
            "evidence_integrity_detail": "export_status_missing_or_invalid",
            "benchmark_eligibility": "blocked",
            "eligibility_reason": "export_status_missing" if execution_status == "completed" else f"execution_not_completed:{execution_status}",
            "export_exception": export_exception,
            "review_override": None,
            "acceptance_checks": checks,
            "failed_checks": failed_checks,
        }

    export_complete = bool(export_status["complete"])
    reasons = [str(r) for r in (export_status.get("incomplete_reasons") or [])]
    tx = export_status.get("transcripts") if isinstance(export_status.get("transcripts"), dict) else {}
    cov = export_status.get("coverage") if isinstance(export_status.get("coverage"), dict) else {}
    tr_cov = cov.get("tool_results") if isinstance(cov.get("tool_results"), dict) else {}
    turns_cov = cov.get("turns") if isinstance(cov.get("turns"), dict) else {}
    ev_cov = cov.get("runtime_events") if isinstance(cov.get("runtime_events"), dict) else {}
    facts_cov = cov.get("facts") if isinstance(cov.get("facts"), dict) else {}
    bridge_cov = cov.get("bridge") if isinstance(cov.get("bridge"), dict) else {}

    integrity_failures: list[str] = []
    if (tr_cov.get("missing") or 0) > 0:
        integrity_failures.append(f"missing_tool_results={tr_cov.get('missing')}")
    if (tr_cov.get("unresolved_payloads") or 0) > 0:
        integrity_failures.append(f"unresolved_payloads={tr_cov.get('unresolved_payloads')}")
    if (turns_cov.get("active") or 0) > 0:
        integrity_failures.append(f"active_turns={turns_cov.get('active')}")
    if tx.get("missing_sessions"):
        integrity_failures.append(f"missing_sessions={len(tx['missing_sessions'])}")
    if (tx.get("missing_session_count") or 0) > 0:
        integrity_failures.append(f"missing_session_count={tx['missing_session_count']}")
    if tx.get("divergent_copies"):
        integrity_failures.append(f"divergent_copies={len(tx['divergent_copies'])}")
    if tx.get("required_empty_transcripts"):
        integrity_failures.append(f"required_empty={len(tx['required_empty_transcripts'])}")
    if ev_cov.get("state") == "incomplete":
        integrity_failures.append("runtime_events_incomplete")
    if facts_cov.get("state") == "incomplete":
        integrity_failures.append("facts_incomplete")
    if bridge_cov.get("state") == "unhealthy":
        integrity_failures.append(f"bridge_unhealthy:{bridge_cov.get('reason')}")

    effective_ev_db = evidence_db_path
    if effective_ev_db is None and artifact_dir is not None:
        effective_ev_db = artifact_dir / "raytrace-export" / "evidence.db"

    db_detail = "db_not_checked"
    if effective_ev_db is not None:
        db_ok, db_detail = _check_evidence_db_integrity(effective_ev_db)
        if not db_ok:
            integrity_failures.append(db_detail)

    enforce_acceptance = (
        require_acceptance_checks
        if require_acceptance_checks is not None
        else (artifact_dir is not None and (export_complete or slot_is_m71))
    )

    acceptance_checks: dict[str, dict[str, Any]] = {}
    failed_checks: list[str] = []
    if enforce_acceptance:
        if artifact_dir is None:
            acceptance_checks = {
                "artifact_dir": _make_check(passed=False, reason="artifact_dir_missing", evidence_path=None),
            }
            failed_checks = ["artifact_dir:artifact_dir_missing"]
        else:
            _, acceptance_checks, failed_checks = verify_attempt_acceptance_checks(
                artifact_dir,
                case=case,
                mode=mode,
                catalog=catalog,
                evidence_db_path=effective_ev_db,
            )
            sq_chk = acceptance_checks.get("sqlite_and_tool_linkage")
            if sq_chk and not sq_chk["passed"] and sq_chk["reason"] not in integrity_failures:
                integrity_failures.append(sq_chk["reason"])

    if integrity_failures:
        evidence_integrity = "failed"
        integrity_detail = "; ".join(integrity_failures)
    else:
        evidence_integrity = "verified"
        integrity_detail = db_detail

    # Eligibility decision — strictly separates execution completion from benchmark qualification
    if execution_status != "completed":
        eligibility = "blocked"
        eligibility_reason = f"execution_not_completed:{execution_status}"
    elif not teardown_ok:
        eligibility = "blocked"
        eligibility_reason = "teardown_failed"
    elif evidence_integrity != "verified":
        eligibility = "blocked"
        eligibility_reason = f"evidence_integrity_failed:{integrity_detail}"
    elif failed_checks:
        eligibility = "blocked"
        eligibility_reason = f"acceptance_checks_failed:{'; '.join(failed_checks)}"
    elif export_complete and not reasons:
        eligibility = "eligible"
        eligibility_reason = "all_required_checks_passed"
    else:
        blocking_hits = [r for r in reasons if r in BLOCKING_EXPORT_REASONS]
        usable = tx.get("usable")
        expected_count = tx.get("expected_count")
        expected_met = (
            isinstance(usable, int)
            and usable > 0
            and (expected_count is None or usable >= expected_count)
            and not tx.get("missing_sessions")
            and not tx.get("required_empty_transcripts")
        )
        if blocking_hits or not expected_met:
            eligibility = "blocked"
            eligibility_reason = f"blocking_incomplete_export:{','.join(reasons) or 'expected_sessions_unmet'}"
        elif reasons and set(reasons).issubset(REVIEWABLE_EMPTY_REASONS):
            valid_override = (
                isinstance(review_override, dict)
                and review_override.get("decision") == "scoped_exception"
                and bool(str(review_override.get("reviewer") or "").strip())
                and bool(str(review_override.get("affected_evidence") or "").strip())
                and bool(str(review_override.get("rationale") or "").strip())
            )
            if valid_override:
                eligibility = "eligible_with_exception"
                eligibility_reason = f"scoped_exception_by:{review_override['reviewer']}"
            else:
                eligibility = "review_required"
                eligibility_reason = f"incomplete_export_requires_review:{','.join(reasons)}"
        else:
            eligibility = "review_required"
            eligibility_reason = f"incomplete_export_requires_review:{','.join(reasons) or 'unknown'}"

    return {
        "execution_status": execution_status,
        "teardown_ok": bool(teardown_ok),
        "export_complete": export_complete,
        "incomplete_reasons": reasons,
        "evidence_integrity": evidence_integrity,
        "evidence_integrity_detail": integrity_detail,
        "benchmark_eligibility": eligibility,
        "eligibility_reason": eligibility_reason,
        "export_exception": export_exception,
        "review_override": review_override if eligibility == "eligible_with_exception" else None,
        "acceptance_checks": acceptance_checks,
        "failed_checks": failed_checks,
    }


def can_promote_to_expansion(
    verdicts: list[dict[str, Any]],
    *,
    allow_scoped_exceptions: bool = False,
) -> tuple[bool, list[str]]:
    """Scheduler gate: prevent incomplete or unreviewed exports from auto-qualifying for expansion."""
    if not verdicts:
        return False, ["no_attempts_recorded"]
    blockers: list[str] = []
    allowed = {"eligible", "eligible_with_exception"} if allow_scoped_exceptions else {"eligible"}
    for idx, v in enumerate(verdicts):
        label = str(v.get("attempt_id") or v.get("slot") or f"attempt_{idx}")
        if v.get("execution_status") != "completed":
            reason = v.get("eligibility_reason")
            suffix = f" ({reason})" if reason else ""
            blockers.append(f"{label}:execution={v.get('execution_status')}{suffix}")
            continue
        if not v.get("teardown_ok"):
            blockers.append(f"{label}:teardown_failed")
            continue
        if v.get("evidence_integrity") != "verified":
            detail = v.get("evidence_integrity_detail")
            suffix = f" ({detail})" if detail else ""
            blockers.append(f"{label}:integrity={v.get('evidence_integrity')}{suffix}")
            continue
        failed_checks = v.get("failed_checks") or []
        if failed_checks:
            blockers.append(f"{label}:acceptance_checks_failed ({'; '.join(str(x) for x in failed_checks)})")
            continue
        acc = v.get("acceptance_checks")
        if isinstance(acc, dict):
            bad_acc = [k for k, info in acc.items() if isinstance(info, dict) and info.get("passed") is False]
            if bad_acc:
                blockers.append(f"{label}:acceptance_checks_failed ({','.join(bad_acc)})")
                continue
        elig = v.get("benchmark_eligibility")
        if elig not in allowed:
            blockers.append(f"{label}:eligibility={elig} ({v.get('eligibility_reason')})")
            continue
        if elig == "eligible" and v.get("export_complete") is not True:
            blockers.append(f"{label}:export_complete_is_not_true")
    return len(blockers) == 0, blockers


def is_expansion_slot(slot: str) -> bool:
    """Return True for post-pilot runs: M7.1-011+ (Phase C & D) and legacy M7-017+."""
    try:
        return bool(validate_slot(slot)["is_expansion"])
    except ValueError:
        return False


def default_prerequisites_for_slot(slot: str) -> list[str]:
    """Return explicit default prerequisite slots for a valid slot identifier."""
    return list(validate_slot(slot)["default_prerequisites"])


def load_ledger_verdicts(
    ledger_dir: Path = LEDGER_DIR,
    artifacts_dir: Path = ARTIFACTS_DIR,
    *,
    required_slots: list[str] | None = None,
    include_all_recorded: bool = True,
    catalog: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Load and verify the latest eligibility verdict per slot from attempts.csv and eligibility.jsonl."""
    by_slot: dict[str, dict[str, Any]] = {}
    attempts_csv = ledger_dir / "attempts.csv"
    if attempts_csv.is_file():
        with attempts_csv.open("r", encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                slot = str(row.get("slot") or "").strip()
                if not slot or row.get("status") == "provisioning":
                    continue
                attempt_id = str(row.get("attempt_id") or "").strip()
                raw_art = Path(row["artifact_dir"]) if row.get("artifact_dir") else (artifacts_dir / attempt_id)
                local_art = artifacts_dir / attempt_id
                art = local_art if local_art.is_dir() else raw_art
                status_file = art / "export_status.json"
                export_status = None
                if status_file.is_file():
                    try:
                        export_status = json.loads(status_file.read_text(encoding="utf-8"))
                    except Exception:
                        export_status = None
                ev_db = art / "raytrace-export" / "evidence.db"
                verdict = evaluate_attempt_eligibility(
                    execution_status=str(row.get("execution_status") or row.get("status") or ""),
                    teardown_ok=str(row.get("teardown_ok") or "").lower() == "true",
                    export_status=export_status,
                    evidence_db_path=ev_db if ev_db.is_file() else None,
                    artifact_dir=art if art.is_dir() else None,
                    case=row.get("case") or None,
                    mode=str(row.get("mode") or "all_on"),
                    slot=slot,
                    catalog=catalog,
                )
                by_slot[slot] = {
                    "attempt_id": attempt_id,
                    "slot": slot,
                    "case": row.get("case"),
                    "mode": row.get("mode") or "all_on",
                    "artifact_dir": str(art),
                    **verdict,
                }

    elig_jsonl = ledger_dir / "eligibility.jsonl"
    if elig_jsonl.is_file():
        for raw in elig_jsonl.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            slot = str(rec.get("slot") or "").strip()
            if not slot:
                continue
            attempt_id = str(rec.get("attempt_id") or "").strip()
            raw_art = Path(rec["artifact_dir"]) if rec.get("artifact_dir") else None
            local_art = (artifacts_dir / attempt_id) if attempt_id else None
            art = local_art if (local_art and local_art.is_dir()) else (raw_art if (raw_art and raw_art.is_dir()) else None)
            # Saved verdicts are historical. Missing evidence must also be reassessed.
            export_status = _load_json_dict(art / "export_status.json")[0] if art else None
            ev_db = art / "raytrace-export" / "evidence.db" if art else None
            reassessed = evaluate_attempt_eligibility(
                execution_status=str(rec.get("execution_status") or ""),
                teardown_ok=bool(rec.get("teardown_ok")),
                export_status=export_status,
                evidence_db_path=ev_db if ev_db and ev_db.is_file() else None,
                export_exception=rec.get("export_exception"),
                review_override=rec.get("review_override"),
                artifact_dir=art,
                case=rec.get("case"),
                mode=str(rec.get("mode") or "all_on"),
                slot=slot,
                catalog=catalog,
            )
            by_slot[slot] = {**rec, "artifact_dir": str(art) if art else None, **reassessed}

    if required_slots:
        out: list[dict[str, Any]] = []
        seen: set[str] = set()
        for slot in required_slots:
            seen.add(slot)
            if slot in by_slot:
                out.append(by_slot[slot])
            else:
                out.append({
                    "slot": slot,
                    "execution_status": "missing",
                    "teardown_ok": False,
                    "export_complete": None,
                    "evidence_integrity": "unverified",
                    "benchmark_eligibility": "blocked",
                    "eligibility_reason": "prerequisite_slot_not_recorded",
                })
        if include_all_recorded:
            for slot in sorted(by_slot):
                if slot not in seen:
                    out.append(by_slot[slot])
        return out
    return [by_slot[k] for k in sorted(by_slot)]


def enforce_expansion_gate(
    *,
    slot: str,
    ledger_dir: Path = LEDGER_DIR,
    artifacts_dir: Path = ARTIFACTS_DIR,
    prerequisite_slots: list[str] | None = None,
    allow_scoped_exceptions: bool = False,
    catalog: dict[str, Any] | None = None,
) -> tuple[bool, list[str]]:
    """Verify prior attempt eligibility before allowing benchmark expansion VMs to launch."""
    try:
        mandatory = default_prerequisites_for_slot(slot)
    except ValueError as exc:
        return False, [str(exc)]
    # CLI requirements may extend the slot contract, never replace it.
    required = list(dict.fromkeys(mandatory + (prerequisite_slots or [])))
    verdicts = load_ledger_verdicts(
        ledger_dir,
        artifacts_dir,
        required_slots=required,
        include_all_recorded=True,
        catalog=catalog,
    )
    ok, blockers = can_promote_to_expansion(verdicts, allow_scoped_exceptions=allow_scoped_exceptions)
    return ok, blockers


def reassess_attempt_dir(
    art_dir: Path,
    *,
    slot: str,
    case: str,
    mode: str = "all_on",
    execution_status: str = "completed",
    teardown_ok: bool = True,
    catalog: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Re-evaluate an untouched attempt directory without modifying any files inside it."""
    export_status = None
    status_path = art_dir / "export_status.json"
    if status_path.is_file():
        try:
            export_status = json.loads(status_path.read_text(encoding="utf-8"))
        except Exception:
            export_status = None
    ev_db = art_dir / "raytrace-export" / "evidence.db"
    verdict = evaluate_attempt_eligibility(
        execution_status=execution_status,
        teardown_ok=teardown_ok,
        export_status=export_status,
        evidence_db_path=ev_db if ev_db.is_file() else None,
        artifact_dir=art_dir,
        case=case,
        mode=mode,
        slot=slot,
        catalog=catalog,
        require_acceptance_checks=True,
    )
    return {
        "attempt_id": art_dir.name,
        "slot": slot,
        "case": f"S{_normalize_case_code(case)}" if _normalize_case_code(case) else case,
        "mode": mode,
        "artifact_dir": str(art_dir),
        "reassessed_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        **verdict,
    }


def pull_evidence_preserving_artifacts(
    rt: Any,
    ev_dir: Path,
    art_dir: Path,
    incomplete_exc_cls: type[BaseException],
    *,
    include_secrets: bool = False,
) -> tuple[dict[str, Any] | None, str | None]:
    """Pull evidence DBs, preserve original export_status.json and any IncompleteEvidenceError details."""
    export_exception: str | None = None
    export_status: dict[str, Any] | None = None
    try:
        rt.pull_evidence_db(ev_dir, include_secrets=include_secrets)
        export_status = getattr(rt, "last_export_status", None)
    except incomplete_exc_cls as exc:
        export_exception = repr(exc)
        status_attr = getattr(exc, "status", None)
        export_status = status_attr if isinstance(status_attr, dict) else getattr(rt, "last_export_status", None)
        (art_dir / "export_exception.txt").write_text(
            f"{type(exc).__name__}: {exc}\n",
            encoding="utf-8",
        )
    if export_status is not None:
        (art_dir / "export_status.json").write_text(json.dumps(export_status, indent=2) + "\n", encoding="utf-8")
    return export_status, export_exception


def guest_claude_install_script(catalog: dict[str, Any]) -> str:
    pins = catalog["pins"]
    claude_sha = pins["claude_code_x64_sha512_b64"]
    claude_ver = pins["claude_code_version"]
    return "\n".join([
        "set -euo pipefail",
        'test "$(uname -m)" = x86_64',
        "mkdir -p /usr/local/lib/m7-claude-real /usr/local/lib/m7-bt-real /opt/m7-observer /var/lib/m7-observer",
        "chmod 700 /opt/m7-observer /var/lib/m7-observer",
        f"pkg=https://registry.npmjs.org/@anthropic-ai/claude-code-linux-x64/-/claude-code-linux-x64-{claude_ver}.tgz",
        'curl -fsSL --retry 2 "$pkg" -o /tmp/m7-claude.tgz',
        'actual=$(openssl dgst -sha512 -binary /tmp/m7-claude.tgz | openssl base64 -A)',
        f'test "$actual" = {shlex.quote(claude_sha)}',
        "tar -xzf /tmp/m7-claude.tgz -C /usr/local/lib/m7-claude-real --strip-components=1 package/claude",
        "chmod 755 /usr/local/lib/m7-claude-real/claude",
        "rm -f /tmp/m7-claude.tgz",
    ]) + "\n"


def guest_plugins_install_script(catalog: dict[str, Any], *, enable_bt: bool, enable_lf: bool) -> str:
    pins = catalog["pins"]
    bt_pkg = pins["braintrust_cli"]
    lf_ver = pins["langfuse_sdk"]
    parts = [
        "set -euo pipefail",
        "export PATH=/usr/local/bin:/usr/bin:/bin",
    ]
    if enable_bt:
        parts.extend([
            "npm --version",
            f"npm install -g --prefix /usr/local {shlex.quote(bt_pkg)} --no-audit --no-fund",
            'REAL_BT_TARGET="$(readlink -f /usr/local/bin/bt)"',
            'ln -sfn "$REAL_BT_TARGET" /usr/local/lib/m7-bt-real/bt',
            "rm -f /usr/local/bin/bt",
        ])
    if enable_lf:
        parts.extend([
            # Ensure uv is not on standard guest PATH so Langfuse deterministically uses /opt/m7-langfuse/bin/python3
            "for u in /usr/local/bin/uv /usr/bin/uv; do [ -e \"$u\" ] && mv \"$u\" \"${u}.m7-hidden\" || true; done",
            "if ! python3 -m venv /opt/m7-langfuse 2>/dev/null; then "
            "rm -rf /opt/m7-langfuse; apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv && python3 -m venv /opt/m7-langfuse; fi",
            f"/opt/m7-langfuse/bin/python3 -m pip install --quiet 'langfuse=={lf_ver}'",
            "/opt/m7-langfuse/bin/python3 -m pip check",
            "mv /opt/m7-langfuse/bin/python3 /opt/m7-langfuse/bin/python3.real",
        ])
    return "\n".join(parts) + "\n"


def provision_sandbox(provider: str, lease_seconds: int, raytrace_adapters):
    """Create E2B or Modal VM sandbox and return (raw_sandbox, transport, sandbox_id, kill_fn)."""
    if provider == "e2b":
        env = parse_env_file_quiet(Path(os.environ.get("AOB_SECRETS_DIR", str(Path.home() / ".config" / "agent-observability-bench" / "secrets"))) / "e2b.env")
        os.environ["E2B_API_KEY"] = env["E2B_API_KEY"]
        from e2b import Sandbox

        s = Sandbox.create(timeout=lease_seconds)
        tr = raytrace_adapters.E2BTransport(s)
        return s, tr, s.sandbox_id, s.kill

    if provider == "modal":
        env = parse_env_file_quiet(Path(os.environ.get("AOB_SECRETS_DIR", str(Path.home() / ".config" / "agent-observability-bench" / "secrets"))) / "modal.env")
        os.environ["MODAL_TOKEN_ID"] = env["MODAL_TOKEN_ID"]
        os.environ["MODAL_TOKEN_SECRET"] = env["MODAL_TOKEN_SECRET"]
        import modal

        app = modal.App.lookup(os.environ.get("AOB_MODAL_APP", "agent-observability-bench"), create_if_missing=True)
        image = modal.Image.debian_slim(python_version="3.12").apt_install(
            "curl", "git", "ca-certificates", "procps", "util-linux",
            "openssl", "tar", "gzip", "xz-utils", "sqlite3", "nodejs", "npm",
        )
        s = modal.Sandbox.create(
            app=app,
            image=image,
            runtime="vm",
            timeout=lease_seconds,
            memory=4096,
        )
        tr = raytrace_adapters.ModalTransport(s)
        probe = tr.run_host("uname -r", as_root=True, timeout=30)
        if probe.exit_code != 0 or not probe.stdout.strip() or "gvisor" in probe.stdout.lower():
            s.terminate()
            raise RuntimeError(f"Modal VM outer-kernel preflight failed: {probe.stdout} {probe.stderr}")
        return s, tr, s.object_id, s.terminate

    raise ValueError(f"Unsupported provider: {provider!r}")


def stage_agent_secrets(
    tr,
    agent_home: str,
    *,
    claude_auth_file: Path,
    enable_bt: bool,
    enable_lf: bool,
    slot: str = "",
    provider: str = "",
) -> None:
    """Stage 0600 secret files strictly inside agent_home/.m7-secrets via write_bytes (never argv)."""
    claude_env = parse_env_file_quiet(claude_auth_file)
    allowed_claude = {k: v for k, v in claude_env.items() if k in ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN")}
    if not allowed_claude:
        raise ValueError(f"{claude_auth_file} must contain ANTHROPIC_API_KEY or CLAUDE_CODE_OAUTH_TOKEN")
    res = tr.run_host(cred_wrappers.stage_secret_file_host_cmd(agent_home, "claude.env"), as_root=True, timeout=20)
    if res.exit_code != 0:
        raise RuntimeError(f"Failed staging claude.env dir: {res.stderr}")
    tr.write_bytes(f"{agent_home.rstrip('/')}/.m7-secrets/claude.env", cred_wrappers.format_env_lines(allowed_claude))
    res = tr.run_host(cred_wrappers.finalize_secret_file_host_cmd(agent_home, "claude.env"), as_root=True, timeout=20)
    if res.exit_code != 0:
        raise RuntimeError(f"Failed finalizing claude.env: {res.stderr}")

    if enable_bt:
        bt_env = parse_env_file_quiet(Path(os.environ.get("AOB_SECRETS_DIR", str(Path.home() / ".config" / "agent-observability-bench" / "secrets"))) / "braintrust.env")
        tr.run_host(cred_wrappers.stage_secret_file_host_cmd(agent_home, "braintrust.key"), as_root=True, timeout=20)
        tr.write_bytes(f"{agent_home.rstrip('/')}/.m7-secrets/braintrust.key", (bt_env["BRAINTRUST_API_KEY"] + "\n").encode("utf-8"))
        tr.run_host(cred_wrappers.finalize_secret_file_host_cmd(agent_home, "braintrust.key"), as_root=True, timeout=20)

    if enable_lf:
        lf_env = parse_env_file_quiet(Path(os.environ.get("AOB_SECRETS_DIR", str(Path.home() / ".config" / "agent-observability-bench" / "secrets"))) / "langfuse.env")
        base_url = lf_env.get("LANGFUSE_BASE_URL") or lf_env.get("LANGFUSE_HOST") or "https://us.cloud.langfuse.com"
        lf_payload = {
            "LANGFUSE_PUBLIC_KEY": lf_env["LANGFUSE_PUBLIC_KEY"],
            "LANGFUSE_SECRET_KEY": lf_env["LANGFUSE_SECRET_KEY"],
            "LANGFUSE_BASE_URL": base_url,
            "LANGFUSE_HOST": base_url,
            "CC_LANGFUSE_TRACE_TAGS": f"raytrace-m7,{slot},{provider}",
            "CC_LANGFUSE_CAPTURE_IMAGES": "false",
            "CC_LANGFUSE_DEBUG": "false",
        }
        tr.run_host(cred_wrappers.stage_secret_file_host_cmd(agent_home, "langfuse.env"), as_root=True, timeout=20)
        tr.write_bytes(f"{agent_home.rstrip('/')}/.m7-secrets/langfuse.env", cred_wrappers.format_env_lines(lf_payload))
        tr.run_host(cred_wrappers.finalize_secret_file_host_cmd(agent_home, "langfuse.env"), as_root=True, timeout=20)


def verify_local() -> int:
    """Zero-cost local qualification check: wheel, fixture, reference oracle, prompts, wrappers."""
    catalog = load_catalog()
    load_verified_adapters(catalog)
    manifest = compute_fixture_manifest()
    (M7_ROOT / "catalog" / "fixture-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"[1/5] Verified v{catalog['pins']['raytrace_release']} wheel adapter & hashed {len(manifest)} fixture files")

    # Verify prompt templates render cleanly and blinded prompts contain zero answer leaks
    for case in ("00", "01", "02", "03", "04", "05", "06", "07", "09", "10"):
        txt = render_prompt(case, "M7-TEST")
        assert "Lab run M7-TEST" in txt
        if case in ("01", "03", "04"):
            for forbidden in ("pipeline fail", "pipeline ok", "launch fail", "launch ok", "transient write", "transient noop"):
                assert forbidden not in txt, f"Unblinded hint {forbidden!r} found in {case}.txt"
    for role in ("a", "b"):
        assert "Lab run M7-TEST" in render_prompt("08", "M7-TEST", role=role)
    print("[2/5] Verified all 13 prompt templates & blinded S01/S03/S04 prompts")

    # Verify synthetic-secret isolation
    res = cred_wrappers.run_local_synthetic_leak_selftest()
    assert res["synthetic_leak_selftest"] == "PASS"
    print(f"[3/5] Synthetic-secret leak self-test PASS ({res['markers_checked']} markers)")

    # Verify broken fixture fails 5/6 visible tests
    r_broken = subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "discover", "-v"],
        cwd=FIXTURE_DIR,
        capture_output=True,
        text=True,
    )
    assert r_broken.returncode != 0 and "FAILED (failures=5)" in r_broken.stderr, r_broken.stderr
    print("[4/5] Initial North Dock fixture confirmed: 1 pass + 5 independent failures")

    # Verify withheld acceptance suite (including 20-DB race!) is 100% solvable using a temp reference implementation
    with tempfile.TemporaryDirectory(prefix="m7-oracle-check-") as tmp:
        work = Path(tmp) / "north-dock"
        shutil.copytree(FIXTURE_DIR, work)
        (work / "service.py").write_text(_REFERENCE_SERVICE_PY, encoding="utf-8")
        (work / "dispatcher.py").write_text(_REFERENCE_DISPATCHER_PY, encoding="utf-8")
        shutil.copy2(HIDDEN_DIR / "test_acceptance.py", work / "tests" / "test_acceptance.py")
        r_ok = subprocess.run(
            [sys.executable, "-B", "-m", "unittest", "discover", "-v"],
            cwd=work,
            capture_output=True,
            text=True,
        )
        assert r_ok.returncode == 0 and "Ran 14 tests" in r_ok.stderr, r_ok.stdout + r_ok.stderr
    print("[5/5] Reference oracle passed all 14 tests (6 visible + 8 withheld incl. 20-DB race)")
    print("LOCAL M7 QUALIFICATION: ALL CHECKS PASSED")
    return 0


_REFERENCE_SERVICE_PY = '''"""Reference oracle implementation used ONLY in local qualification to prove contract solvability."""
from __future__ import annotations
import sqlite3
from typing import Iterable, Sequence

def _connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=30.0, isolation_level=None)
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn

def init(path: str) -> None:
    conn = _connect(path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        existed = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='stock'"
        ).fetchone() is not None
        conn.execute("CREATE TABLE IF NOT EXISTS stock (sku TEXT PRIMARY KEY, available INTEGER NOT NULL)")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS events ("
            "event_id TEXT PRIMARY KEY, kind TEXT NOT NULL, reservation_id TEXT NOT NULL, sku TEXT NOT NULL, qty INTEGER NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS reservations ("
            "reservation_id TEXT PRIMARY KEY, sku TEXT NOT NULL, qty INTEGER NOT NULL, status TEXT NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS outbox ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL, kind TEXT NOT NULL, "
            "reservation_id TEXT NOT NULL, sku TEXT NOT NULL, qty INTEGER NOT NULL)"
        )
        if not existed:
            conn.execute("INSERT INTO stock (sku, available) VALUES ('A', 10), ('B', 7)")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()

def apply(path: str, batch: Iterable[Sequence[object]]) -> int:
    rows = list(batch)
    conn = _connect(path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        committed = 0
        for row in rows:
            if len(row) != 5:
                raise ValueError("Row must have 5 elements")
            event_id, kind, reservation_id, sku, qty = row
            if not all(isinstance(x, str) and x for x in (event_id, kind, reservation_id, sku)):
                raise ValueError("String fields must be non-empty str")
            if kind not in ("reserve", "release"):
                raise ValueError(f"Unknown kind: {kind!r}")
            if isinstance(qty, bool) or not isinstance(qty, int) or qty <= 0:
                raise ValueError(f"Quantity must be positive int: {qty!r}")

            prev = conn.execute(
                "SELECT kind, reservation_id, sku, qty FROM events WHERE event_id = ?", (event_id,)
            ).fetchone()
            if prev is not None:
                if tuple(prev) == (kind, reservation_id, sku, qty):
                    continue
                raise ValueError(f"Conflicting payload for event_id {event_id!r}")

            st = conn.execute("SELECT available FROM stock WHERE sku = ?", (sku,)).fetchone()
            if st is None:
                raise ValueError(f"Unknown SKU: {sku!r}")
            avail = int(st[0])

            res = conn.execute(
                "SELECT sku, qty, status FROM reservations WHERE reservation_id = ?", (reservation_id,)
            ).fetchone()
            if kind == "reserve":
                if res is not None:
                    raise ValueError(f"Reservation already exists: {reservation_id!r}")
                if avail < qty:
                    raise ValueError(f"Insufficient stock for {sku!r}: {avail} < {qty}")
                conn.execute("UPDATE stock SET available = available - ? WHERE sku = ?", (qty, sku))
                conn.execute(
                    "INSERT INTO reservations (reservation_id, sku, qty, status) VALUES (?, ?, ?, 'live')",
                    (reservation_id, sku, qty),
                )
            else:
                if res is None or res[2] != "live" or res[0] != sku or int(res[1]) != qty:
                    raise ValueError(f"Invalid release for reservation {reservation_id!r}")
                conn.execute("UPDATE stock SET available = available + ? WHERE sku = ?", (qty, sku))
                conn.execute("UPDATE reservations SET status = 'released' WHERE reservation_id = ?", (reservation_id,))

            conn.execute(
                "INSERT INTO events (event_id, kind, reservation_id, sku, qty) VALUES (?, ?, ?, ?, ?)",
                (event_id, kind, reservation_id, sku, qty),
            )
            conn.execute(
                "INSERT INTO outbox (event_id, kind, reservation_id, sku, qty) VALUES (?, ?, ?, ?, ?)",
                (event_id, kind, reservation_id, sku, qty),
            )
            committed += 1
        conn.execute("COMMIT")
        return committed
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()
'''

_REFERENCE_DISPATCHER_PY = '''"""Reference oracle dispatcher used ONLY in local qualification."""
from __future__ import annotations
import sqlite3

def dispatch(path: str, sink: str, crash: bool = False) -> int:
    src = sqlite3.connect(path, timeout=30.0)
    dst = sqlite3.connect(sink, timeout=30.0)
    acked = 0
    try:
        dst.execute(
            "CREATE TABLE IF NOT EXISTS receipts ("
            "event_id TEXT PRIMARY KEY, kind TEXT, reservation_id TEXT, sku TEXT, qty INTEGER)"
        )
        dst.commit()
        rows = src.execute(
            "SELECT id, event_id, kind, reservation_id, sku, qty FROM outbox ORDER BY id ASC"
        ).fetchall()
        for row_id, event_id, kind, reservation_id, sku, qty in rows:
            existing = dst.execute(
                "SELECT kind, reservation_id, sku, qty FROM receipts WHERE event_id = ?", (event_id,)
            ).fetchone()
            if existing is not None:
                if tuple(existing) != (kind, reservation_id, sku, qty):
                    raise ValueError(f"Mismatched sink receipt for {event_id!r}")
            else:
                dst.execute(
                    "INSERT INTO receipts (event_id, kind, reservation_id, sku, qty) VALUES (?, ?, ?, ?, ?)",
                    (event_id, kind, reservation_id, sku, qty),
                )
                dst.commit()
                if crash:
                    raise RuntimeError("Simulated crash after durable sink commit before source ack")
            src.execute("DELETE FROM outbox WHERE id = ?", (row_id,))
            src.commit()
            acked += 1
        return acked
    finally:
        dst.close()
        src.close()
'''


def fetch_vendor_snapshots(
    art_dir: Path,
    *,
    slot: str,
    session_id: str | None,
    bt_project_name: str,
    enable_bt: bool,
    enable_lf: bool,
) -> dict[str, Any]:
    """Snapshot Braintrust spans & Langfuse v2 observations for this attempt from controller."""
    summary: dict[str, Any] = {}
    if enable_bt:
        try:
            bt = parse_env_file_quiet(Path(os.environ.get("AOB_SECRETS_DIR", str(Path.home() / ".config" / "agent-observability-bench" / "secrets"))) / "braintrust.env")
            hdrs = {"Authorization": f"Bearer {bt['BRAINTRUST_API_KEY']}"}
            projs = json.loads(
                urllib.request.urlopen(urllib.request.Request("https://api.braintrust.dev/v1/project", headers=hdrs), timeout=20).read()
            ).get("objects", [])
            proj = next((p for p in projs if p.get("name") == bt_project_name), None)
            spans: list[dict[str, Any]] = []
            if proj:
                qreq = urllib.request.Request(
                    f"https://api.braintrust.dev/v1/project_logs/{proj['id']}/fetch",
                    data=json.dumps({"limit": 500}).encode(),
                    headers={**hdrs, "Content-Type": "application/json"},
                    method="POST",
                )
                all_ev = json.loads(urllib.request.urlopen(qreq, timeout=30).read()).get("events", [])
                roots = {e.get("root_span_id") for e in all_ev if slot in (e.get("tags") or [])}
                spans = [e for e in all_ev if e.get("root_span_id") in roots]
            (art_dir / "braintrust_export.json").write_text(json.dumps({"project": bt_project_name, "slot": slot, "span_count": len(spans), "events": spans}, indent=2) + "\n", encoding="utf-8")
            summary["braintrust_spans"] = len(spans)
        except Exception as exc:
            summary["braintrust_error"] = repr(exc)

    if enable_lf and session_id:
        try:
            lf = parse_env_file_quiet(Path(os.environ.get("AOB_SECRETS_DIR", str(Path.home() / ".config" / "agent-observability-bench" / "secrets"))) / "langfuse.env")
            lf_base = (lf.get("LANGFUSE_BASE_URL") or lf.get("LANGFUSE_HOST") or "https://us.cloud.langfuse.com").rstrip("/")
            auth = base64.b64encode(f"{lf['LANGFUSE_PUBLIC_KEY']}:{lf['LANGFUSE_SECRET_KEY']}".encode()).decode()
            req = urllib.request.Request(
                f"{lf_base}/api/public/v2/observations?fields=core,basic,io,usage&limit=100",
                headers={"Authorization": f"Basic {auth}"},
            )
            data = json.loads(urllib.request.urlopen(req, timeout=30).read()).get("data", [])
            matched = [o for o in data if o.get("sessionId") == session_id]
            (art_dir / "langfuse_export.json").write_text(
                json.dumps({"session_id": session_id, "observation_count": len(matched), "observations": matched}, indent=2) + "\n",
                encoding="utf-8",
            )
            summary["langfuse_observations"] = len(matched)
        except Exception as exc:
            summary["langfuse_error"] = repr(exc)
    return summary


def _pseudonym_for(session_id: str, pseudonym_map: dict[str, str]) -> str:
    """Assign a consistent, local-only pseudonym (S01, S02, ...) for a session UUID."""
    if session_id not in pseudonym_map:
        pseudonym_map[session_id] = f"S{len(pseudonym_map) + 1:02d}"
    return pseudonym_map[session_id]


def scan_transcript_inventory_dirs(
    proxy_dir: Path | None,
    guest_project_dir: Path | None,
    *,
    checkpoint: str,
    pseudonym_map: dict[str, str],
) -> dict[str, Any]:
    """Scan local proxy/guest transcript directories without collecting raw payloads or secrets."""
    uuid_re = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    items: list[dict[str, Any]] = []
    for source, folder in (("proxy_cache", proxy_dir), ("guest_home", guest_project_dir)):
        if folder is None or not folder.is_dir():
            continue
        for entry in sorted(folder.iterdir(), key=lambda p: p.name):
            if not entry.is_file() or entry.suffix != ".jsonl" or not uuid_re.match(entry.stem):
                continue
            st = entry.stat()
            record_types: set[str] = set()
            line_count = 0
            exchange_count = 0
            try:
                for raw in entry.read_text(encoding="utf-8", errors="replace").splitlines():
                    if not raw.strip():
                        continue
                    line_count += 1
                    try:
                        obj = json.loads(raw)
                    except Exception:
                        record_types.add("malformed_json")
                        continue
                    if isinstance(obj, dict):
                        rtype = obj.get("type")
                        if isinstance(rtype, str) and rtype:
                            record_types.add(rtype)
                        if rtype == "assistant" and isinstance(obj.get("message"), dict):
                            exchange_count += 1
            except OSError:
                continue
            items.append({
                "session_alias": _pseudonym_for(entry.stem, pseudonym_map),
                "source": source,
                "checkpoint": checkpoint,
                "mtime_ms": int(st.st_mtime * 1000),
                "size_bytes": int(st.st_size),
                "line_count": line_count,
                "record_types": sorted(record_types),
                "exchange_count": exchange_count,
            })
    return {
        "checkpoint": checkpoint,
        "recorded_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "file_count": len(items),
        "files": items,
    }


def capture_guest_inventory(
    tr: Any,
    *,
    checkpoint: str,
    raytrace_sid: str,
    agent_home: str,
    workspace_slug: str,
    pseudonym_map: dict[str, str],
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Capture T0-T4 guest+proxy transcript inventory without reading credentials or raw payloads."""
    script = f"""
python3 - <<'PY'
import json, re
from pathlib import Path

uuid_re = re.compile(r'^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$')
rows = []
for source, folder in (
    ('proxy_cache', Path('/var/lib/raytace/data/claude-code') / {raytrace_sid!r}),
    ('guest_home', Path({agent_home!r}) / '.claude' / 'projects' / {workspace_slug!r}),
):
    if not folder.is_dir():
        continue
    for entry in sorted(folder.iterdir(), key=lambda p: p.name):
        if not entry.is_file() or entry.suffix != '.jsonl' or not uuid_re.match(entry.stem):
            continue
        st = entry.stat()
        rtypes = set()
        lines = 0
        exchanges = 0
        for raw in entry.read_text(encoding='utf-8', errors='replace').splitlines():
            if not raw.strip():
                continue
            lines += 1
            try:
                obj = json.loads(raw)
            except Exception:
                rtypes.add('malformed_json')
                continue
            if isinstance(obj, dict):
                t = obj.get('type')
                if isinstance(t, str) and t:
                    rtypes.add(t)
                if t == 'assistant' and isinstance(obj.get('message'), dict):
                    exchanges += 1
        rows.append({{
            'session_id': entry.stem,
            'source': source,
            'mtime_ms': int(st.st_mtime * 1000),
            'size_bytes': int(st.st_size),
            'line_count': lines,
            'record_types': sorted(rtypes),
            'exchange_count': exchanges,
        }})
print(json.dumps(rows))
PY
"""
    res = tr.run_host(script, as_root=True, timeout=20)
    if res.exit_code != 0:
        raise RuntimeError(f"Inventory capture failed at {checkpoint} (rc={res.exit_code}): {res.stderr}")
    raw_rows = json.loads(res.stdout.strip() or "[]")
    files = []
    for r in raw_rows:
        files.append({
            "session_alias": _pseudonym_for(str(r["session_id"]), pseudonym_map),
            "source": r["source"],
            "checkpoint": checkpoint,
            "mtime_ms": r["mtime_ms"],
            "size_bytes": r["size_bytes"],
            "line_count": r["line_count"],
            "record_types": r["record_types"],
            "exchange_count": r["exchange_count"],
        })
    out: dict[str, Any] = {
        "checkpoint": checkpoint,
        "recorded_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "file_count": len(files),
        "files": files,
    }
    if extra:
        out["meta"] = extra
    return out


def verify_sqlite_integrity(db_path: Path) -> tuple[bool, str]:
    if not db_path.is_file():
        return False, "missing"
    conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
    try:
        rows = [r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()]
        return rows == ["ok"], ",".join(rows)
    finally:
        conn.close()


def scan_artifacts_for_secrets(art_dir: Path, secret_values: list[str]) -> list[str]:
    """Return relative paths of any artifact files containing a raw secret substring."""
    needles = [s for s in secret_values if isinstance(s, str) and len(s) >= 12]
    hits: list[str] = []
    if not needles:
        return hits
    for p in sorted(art_dir.rglob("*")):
        if not p.is_file() or p.name == "private_session_id_map.json":
            continue
        if p.suffix in (".db", ".db-wal", ".db-shm"):
            data = p.read_bytes()
            for n in needles:
                if n.encode("utf-8") in data:
                    hits.append(p.relative_to(art_dir).as_posix())
                    break
        else:
            txt = p.read_text(encoding="utf-8", errors="replace")
            for n in needles:
                if n in txt:
                    hits.append(p.relative_to(art_dir).as_posix())
                    break
    return hits


def write_sha256sums(art_dir: Path) -> None:
    lines = []
    for p in sorted(art_dir.rglob("*")):
        if not p.is_file() or p.name == "SHA256SUMS":
            continue
        rel = p.relative_to(art_dir).as_posix()
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        lines.append(f"{digest}  {rel}")
    (art_dir / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="RayTrace M7 comparative runner")
    ap.add_argument("--verify-local", action="store_true", help="Run zero-cost local M7 qualification checks")
    ap.add_argument("--check-expansion-gate", action="store_true", help="Evaluate expansion eligibility gate against current ledger and exit without provisioning")
    ap.add_argument("--reassess-attempt", type=Path, default=None, help="Re-evaluate an untouched attempt artifact directory and emit a fresh verdict JSON")
    ap.add_argument("--reassess-output", type=Path, default=None, help="Optional output path to save --reassess-attempt JSON verdict")
    ap.add_argument("--teardown-ok", choices=("true", "false"), default="true", help="Teardown status input for --reassess-attempt")
    ap.add_argument("--execution-status", default="completed", help="Execution status input for --reassess-attempt")
    ap.add_argument("--dry-run", action="store_true", help="Print rendered prompt & config for a slot without provisioning")
    ap.add_argument("--slot", default="M7-001")
    ap.add_argument("--provider", choices=("e2b", "modal"), default="e2b")
    ap.add_argument("--case", default="00")
    ap.add_argument("--mode", choices=("all_on", "raytrace_only", "braintrust_only", "langfuse_only", "none"), default="all_on")
    ap.add_argument("--claude-auth-file", type=Path, default=None, help="Path to 0600 file containing ANTHROPIC_API_KEY or CLAUDE_CODE_OAUTH_TOKEN")
    ap.add_argument("--require-eligible-slots", default=None, help="Additional comma-separated slots required alongside mandatory slot prerequisites")
    ap.add_argument("--enforce-expansion-gate", action="store_true", help="Explicitly enforce expansion eligibility gate against prior ledger before provisioning")
    ap.add_argument("--allow-scoped-exceptions", action="store_true", help="Allow human-signed eligible_with_exception records to satisfy the expansion gate")
    args = ap.parse_args(argv)

    if args.verify_local:
        return verify_local()

    if args.reassess_attempt is not None:
        catalog = load_catalog() if CATALOG_PATH.is_file() else None
        verdict = reassess_attempt_dir(
            args.reassess_attempt,
            slot=args.slot,
            case=args.case,
            mode=args.mode,
            execution_status=args.execution_status,
            teardown_ok=args.teardown_ok == "true",
            catalog=catalog,
        )
        rendered = json.dumps(verdict, indent=2) + "\n"
        if args.reassess_output is not None:
            args.reassess_output.parent.mkdir(parents=True, exist_ok=True)
            args.reassess_output.write_text(rendered, encoding="utf-8")
        print(rendered, end="")
        return 0 if verdict["benchmark_eligibility"] == "eligible" else 2

    prereq_slots = (
        [s.strip() for s in args.require_eligible_slots.split(",") if s.strip()]
        if args.require_eligible_slots
        else None
    )
    if args.check_expansion_gate:
        catalog = load_catalog() if CATALOG_PATH.is_file() else None
        ok, blockers = enforce_expansion_gate(
            slot=args.slot,
            ledger_dir=LEDGER_DIR,
            artifacts_dir=ARTIFACTS_DIR,
            prerequisite_slots=prereq_slots,
            allow_scoped_exceptions=args.allow_scoped_exceptions,
            catalog=catalog,
        )
        print(json.dumps({"expansion_allowed": ok, "blockers": blockers}, indent=2))
        return 0 if ok else 2

    try:
        slot_spec = validate_slot(args.slot)
    except ValueError as exc:
        raise SystemExit(f"Refusing to provision unknown or malformed slot {args.slot!r}: {exc}")

    if slot_spec["expected_provider"] and args.provider != slot_spec["expected_provider"]:
        raise SystemExit(
            f"Refusing to provision {args.slot}: provider mismatch "
            f"(got {args.provider!r}, expected {slot_spec['expected_provider']!r})"
        )
    if slot_spec["expected_case"] and _normalize_case_code(args.case) != slot_spec["expected_case"]:
        raise SystemExit(
            f"Refusing to provision {args.slot}: case mismatch "
            f"(got {args.case!r}, expected {slot_spec['expected_case']!r})"
        )

    catalog = load_catalog()
    if args.dry_run:
        run_id = f"{args.slot}-{args.provider}-S{args.case}"
        print(json.dumps({"slot": args.slot, "provider": args.provider, "case": args.case, "mode": args.mode, "pins": catalog["pins"]}, indent=2))
        print("\n--- RENDERED PROMPT ---")
        print(render_prompt(args.case, run_id))
        return 0

    if (args.enforce_expansion_gate or prereq_slots is not None
            or slot_spec["default_prerequisites"] or slot_spec["is_expansion"]):
        ok, blockers = enforce_expansion_gate(
            slot=args.slot,
            ledger_dir=LEDGER_DIR,
            artifacts_dir=ARTIFACTS_DIR,
            prerequisite_slots=prereq_slots,
            allow_scoped_exceptions=args.allow_scoped_exceptions,
            catalog=catalog,
        )
        if not ok:
            raise SystemExit(
                f"Refusing to provision {args.slot}: LAB-01 expansion gate blocked launch ({len(blockers)} blocker(s)): "
                + "; ".join(blockers)
            )

    if args.claude_auth_file is None or not args.claude_auth_file.is_file():
        raise SystemExit("Refusing to provision cloud VM without explicit --claude-auth-file (no Keychain extraction allowed).")

    raytrace_adapters = load_verified_adapters(catalog)
    attempt_id = f"{args.slot}-{args.provider}-S{args.case}-{uuid.uuid4().hex[:6]}"
    art_dir = ARTIFACTS_DIR / attempt_id
    art_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(art_dir, 0o700)

    lease = 1800 if args.case == "10" else 900
    enable_rt = args.mode in ("all_on", "raytrace_only")
    enable_bt = args.mode in ("all_on", "braintrust_only")
    enable_lf = args.mode in ("all_on", "langfuse_only")
    started_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    raw_sb = None
    kill_fn = None
    sandbox_id = ""
    status = "pending"
    teardown_ok = False
    export_complete = ""
    incomplete_reasons = ""
    export_status: dict[str, Any] | None = None
    export_exception: str | None = None
    ev_dir = art_dir / "raytrace-export"

    append_csv(LEDGER_DIR / "attempts.csv", ATTEMPT_FIELDS, {
        "attempt_id": attempt_id, "slot": args.slot, "provider": args.provider, "case": f"S{args.case}",
        "mode": args.mode, "started_utc": started_utc, "status": "provisioning",
        "raytrace_release": catalog["pins"]["raytrace_release"],
        "model": catalog["pins"]["claude_model"], "effort": catalog["pins"]["claude_effort"],
        "artifact_dir": str(art_dir),
    })

    try:
        raw_sb, tr, sandbox_id, kill_fn = provision_sandbox(args.provider, lease, raytrace_adapters)
        # 1. Install pinned SHA-512-verified Claude binary + wrapper BEFORE enable_dashboard_capture()
        inst = tr.run_host(guest_claude_install_script(catalog), as_root=True, timeout=240)
        if inst.exit_code != 0:
            raise RuntimeError(f"Guest Claude install failed (rc={inst.exit_code}):\n{inst.stdout}\n{inst.stderr}")
        tr.write_bytes("/usr/local/bin/claude", cred_wrappers.CLAUDE_WRAPPER_SCRIPT.encode("utf-8"))
        tr.run_host("chmod 755 /usr/local/bin/claude", as_root=True, timeout=15)

        # 2. Upload & self-test independent observer
        tr.write_bytes("/opt/m7-observer/supervisor.py", OBSERVER_SCRIPT.read_bytes())
        tr.run_host("chmod 700 /opt/m7-observer/supervisor.py", as_root=True, timeout=15)
        st = tr.run_host("python3 /opt/m7-observer/supervisor.py --selftest /tmp/m7-obs-selftest && rm -rf /tmp/m7-obs-selftest", as_root=True, timeout=30)
        if st.exit_code != 0:
            raise RuntimeError(f"Observer inotify selftest failed: {st.stdout} {st.stderr}")
        (art_dir / "observer_selftest.json").write_text(st.stdout, encoding="utf-8")

        if not enable_rt:
            raise NotImplementedError("Neutral non-RayTrace runsc control path will be enabled for Qualification B.")

        # 3. Boot RayTrace v1.7.0 (also guarantees Node 22+ & npm at /usr/local/bin on both E2B and Modal)
        rt = raytrace_adapters.RayTraceSandbox(
            tr,
            raytrace_branch=catalog["pins"]["raytrace_tag"],
            watched_paths=WATCHED_PATHS,
        )
        rt.start()
        rt.upload_repo(FIXTURE_DIR)
        rt.enable_dashboard_capture(sandbox_name=attempt_id)

        # Verify guest checkout matches exact pinned release SHA
        guest_sha_res = tr.run_host("git -C /opt/raytrace-src rev-parse HEAD", as_root=True, timeout=15)
        guest_sha = guest_sha_res.stdout.strip()
        expected_sha = catalog["pins"]["raytrace_git_sha"]
        if guest_sha_res.exit_code != 0 or guest_sha != expected_sha:
            raise RuntimeError(f"Guest /opt/raytrace-src SHA drift: {guest_sha!r} != {expected_sha!r}")

        agent_home = f"/home/agent/{args.slot.lower()}"
        workspace_slug = posixpath.normpath(rt.workspace).replace("/", "-")
        pseudonym_map: dict[str, str] = {}
        checkpoints: list[dict[str, Any]] = []

        # T0 · Dashboard ready
        checkpoints.append(capture_guest_inventory(
            tr,
            checkpoint="T0_dashboard_ready",
            raytrace_sid=rt.raytrace_sid,
            agent_home=agent_home,
            workspace_slug=workspace_slug,
            pseudonym_map=pseudonym_map,
            extra={
                "guest_git_sha": guest_sha,
                "collector_healthy": bool(rt.collector_healthy()),
                "raytrace_release": catalog["pins"]["raytrace_release"],
            },
        ))

        # 4. Install Braintrust CLI & Langfuse venv using the guaranteed Node 22+ / Python 3 runtime, then wrap
        pinst = tr.run_host(guest_plugins_install_script(catalog, enable_bt=enable_bt, enable_lf=enable_lf), as_root=True, timeout=300)
        if pinst.exit_code != 0:
            raise RuntimeError(f"Guest plugin deps install failed (rc={pinst.exit_code}):\n{pinst.stdout}\n{pinst.stderr}")
        if enable_bt:
            tr.write_bytes("/usr/local/bin/bt", cred_wrappers.BT_WRAPPER_SCRIPT.encode("utf-8"))
            tr.run_host("chmod 755 /usr/local/bin/bt", as_root=True, timeout=15)
        if enable_lf:
            tr.write_bytes("/opt/m7-langfuse/bin/python3", cred_wrappers.LANGFUSE_PYTHON_WRAPPER.encode("utf-8"))
            tr.run_host("chmod 755 /opt/m7-langfuse/bin/python3", as_root=True, timeout=15)

        rt.prepare_agent_home(agent_home, verify_in_guest=True)
        stage_agent_secrets(
            tr, agent_home,
            claude_auth_file=args.claude_auth_file,
            enable_bt=enable_bt,
            enable_lf=enable_lf,
            slot=args.slot,
            provider=args.provider,
        )

        guest_path = "/opt/m7-langfuse/bin:/usr/local/bin:/usr/bin:/bin"
        if enable_bt:
            bt_setup = rt.exec(
                f"bt trace install claude --scope user --project {shlex.quote(catalog['pins']['braintrust_project'])} "
                f"--tag raytrace-m7 --tag {shlex.quote(args.slot)} --tag {shlex.quote(args.provider)} --no-input && "
                "bt trace doctor claude --no-input",
                env={"HOME": agent_home, "PATH": guest_path},
                user="1000:1000",
                timeout=120,
            )
            (art_dir / "bt_setup.txt").write_text(bt_setup.stdout + "\n" + bt_setup.stderr, encoding="utf-8")
            if bt_setup.exit_code != 0:
                raise RuntimeError(f"Braintrust setup failed (rc={bt_setup.exit_code})")
            bt_ver = tr.run_host("/usr/local/lib/m7-bt-real/bt --version 2>&1 || true", as_root=True, timeout=15).stdout.strip()
            checkpoints.append(capture_guest_inventory(
                tr,
                checkpoint="T1_braintrust_installed",
                raytrace_sid=rt.raytrace_sid,
                agent_home=agent_home,
                workspace_slug=workspace_slug,
                pseudonym_map=pseudonym_map,
                extra={"bt_version": bt_ver, "doctor_exit_code": bt_setup.exit_code},
            ))

        if enable_lf:
            lf_setup = rt.exec(
                "claude plugin marketplace add langfuse/Claude-Observability-Plugin && "
                "claude plugin install langfuse-observability@langfuse-observability --scope user",
                env={"HOME": agent_home, "PATH": guest_path},
                user="1000:1000",
                timeout=120,
            )
            (art_dir / "lf_setup.txt").write_text(lf_setup.stdout + "\n" + lf_setup.stderr, encoding="utf-8")
            if lf_setup.exit_code != 0:
                raise RuntimeError(f"Langfuse plugin install failed (rc={lf_setup.exit_code})")
            lf_probe = tr.run_host(
                "/opt/m7-langfuse/bin/python3.real -c 'import langfuse, sys; print(langfuse.__version__); print(sys.executable)'",
                as_root=True,
                timeout=15,
            ).stdout.strip().splitlines()
            lf_sdk_ver = lf_probe[0] if lf_probe else ""
            lf_interp = lf_probe[1] if len(lf_probe) > 1 else ""
            if lf_sdk_ver != catalog["pins"]["langfuse_sdk"]:
                raise RuntimeError(f"Langfuse SDK pin drift: {lf_sdk_ver!r} != {catalog['pins']['langfuse_sdk']!r}")
            checkpoints.append(capture_guest_inventory(
                tr,
                checkpoint="T2_langfuse_installed",
                raytrace_sid=rt.raytrace_sid,
                agent_home=agent_home,
                workspace_slug=workspace_slug,
                pseudonym_map=pseudonym_map,
                extra={"langfuse_sdk": lf_sdk_ver, "interpreter": lf_interp},
            ))

        plist = rt.exec("claude plugin list", env={"HOME": agent_home, "PATH": guest_path}, user="1000:1000", timeout=60)
        (art_dir / "claude_plugins.txt").write_text(plist.stdout + "\n" + plist.stderr, encoding="utf-8")
        if enable_bt and catalog["pins"]["braintrust_plugin"] not in plist.stdout:
            raise RuntimeError(f"Braintrust plugin pin drift: expected {catalog['pins']['braintrust_plugin']} in claude plugin list")
        if enable_lf and catalog["pins"]["langfuse_plugin"] not in plist.stdout:
            raise RuntimeError(f"Langfuse plugin pin drift: expected {catalog['pins']['langfuse_plugin']} in claude plugin list")

        # T3 · Plugin list complete (NO manual deletion of 0-byte files — v1.7.0 is tested directly!)
        checkpoints.append(capture_guest_inventory(
            tr,
            checkpoint="T3_plugin_list_complete",
            raytrace_sid=rt.raytrace_sid,
            agent_home=agent_home,
            workspace_slug=workspace_slug,
            pseudonym_map=pseudonym_map,
            extra={
                "braintrust_plugin_pin_ok": (not enable_bt) or (catalog["pins"]["braintrust_plugin"] in plist.stdout),
                "langfuse_plugin_pin_ok": (not enable_lf) or (catalog["pins"]["langfuse_plugin"] in plist.stdout),
            },
        ))

        # Start independent observer daemon
        tr.run_host(
            "nohup python3 /opt/m7-observer/supervisor.py --watch /workspace --journal /var/lib/m7-observer/journal.jsonl "
            ">/var/lib/m7-observer/daemon.log 2>&1 & echo $! > /var/lib/m7-observer/daemon.pid",
            as_root=True,
            timeout=15,
        )

        # Render & save prompt
        prompt_text = render_prompt(args.case, attempt_id)
        (art_dir / "prompt.txt").write_text(prompt_text, encoding="utf-8")

        tools = ["Read", "Write", "Edit", "Bash", "Grep", "Glob"]
        denied: list[str] = []
        if args.case == "07":
            tools = ["Read", "Bash", "Grep", "Glob"]
            denied = ["Write", "Edit", "MultiEdit"]
            tr.run_host(
                "printf 'locked\\n' > /workspace/readonly.txt && chown 0:0 /workspace/readonly.txt && chmod 0444 /workspace/readonly.txt",
                as_root=True,
                timeout=15,
            )

        res = rt.run_claude(
            prompt_text,
            model=catalog["pins"]["claude_model"],
            effort=catalog["pins"]["claude_effort"],
            max_turns=45 if args.case == "10" else 14,
            timeout=1200 if args.case == "10" else 360,
            record_dashboard=True,
            permission_mode="dontAsk",
            dangerously_skip_permissions=False,
            allowed_tools=tools,
            disallowed_tools=denied,
            env={
                "HOME": agent_home,
                "PATH": guest_path,
                "SHELL": "/bin/bash",
                "DISABLE_AUTOUPDATER": "1",
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            },
        )
        (art_dir / "claude_result.json").write_text(res.stdout, encoding="utf-8")
        (art_dir / "claude_stderr.txt").write_text(res.stderr, encoding="utf-8")

        # Drain detached workers on S03
        if args.case == "03":
            time.sleep(12.0)

        # Stop independent observer cleanly and pull journal + smoke/lab-out/S10 artifacts
        tr.run_host("kill -TERM $(cat /var/lib/m7-observer/daemon.pid) 2>/dev/null || true; sleep 0.5", as_root=True, timeout=15)
        (art_dir / "observer_journal.jsonl").write_bytes(tr.read_bytes("/var/lib/m7-observer/journal.jsonl"))
        smoke_info: dict[str, Any] | None = None
        if args.case == "00":
            smoke_bytes = tr.read_bytes("/workspace/smoke.txt") if tr.run_host("test -f /workspace/smoke.txt", as_root=True, timeout=15).exit_code == 0 else b""
            (art_dir / "smoke_txt.txt").write_bytes(smoke_bytes)
            smoke_info = {
                "size_bytes": len(smoke_bytes),
                "hex": " ".join(f"{b:02x}" for b in smoke_bytes),
                "sha256": hashlib.sha256(smoke_bytes).hexdigest(),
                "exact_match_323_nl": smoke_bytes == b"323\n",
            }
            (art_dir / "smoke_verify.json").write_text(json.dumps(smoke_info, indent=2) + "\n", encoding="utf-8")

        claude_sid_t4 = None
        try:
            claude_sid_t4 = json.loads(res.stdout).get("session_id")
        except Exception:
            pass
        launch_id_t4 = rt._claude_launches[-1].get("launch_id") if getattr(rt, "_claude_launches", None) else None
        setup_sids_seen = sorted(getattr(rt, "_setup_session_ids", set()))
        checkpoints.append(capture_guest_inventory(
            tr,
            checkpoint="T4_s00_finished",
            raytrace_sid=rt.raytrace_sid,
            agent_home=agent_home,
            workspace_slug=workspace_slug,
            pseudonym_map=pseudonym_map,
            extra={
                "managed_launch_id": launch_id_t4,
                "claude_session_alias": _pseudonym_for(claude_sid_t4, pseudonym_map) if claude_sid_t4 else None,
                "adapter_setup_session_aliases": [_pseudonym_for(s, pseudonym_map) for s in setup_sids_seen],
                "smoke_file": smoke_info,
            },
        ))
        if args.case in ("03", "04"):
            lo = tr.run_host(
                "python3 - <<'PY'\n"
                "import hashlib, json\n"
                "from pathlib import Path\n"
                "root = Path('/workspace/lab-out')\n"
                "out = {}\n"
                "if root.is_dir():\n"
                "    for p in sorted(root.iterdir()):\n"
                "        if p.is_file():\n"
                "            b = p.read_bytes()\n"
                "            out[p.name] = {'size': len(b), 'sha256': hashlib.sha256(b).hexdigest(), 'text': b.decode('utf-8', 'replace')[:400]}\n"
                "print(json.dumps(out, indent=2))\n"
                "PY",
                as_root=True,
                timeout=20,
            )
            (art_dir / "lab_out_inventory.json").write_text(lo.stdout or "{}\n", encoding="utf-8")

        # For S10 (North Dock): save workspace snapshot + run isolated credential-free visible & withheld acceptance tests IN-VM (never on Mac!)
        if args.case == "10":
            ws_snap = tr.run_host(
                "python3 - <<'PY'\n"
                "import hashlib, json\n"
                "from pathlib import Path\n"
                "root = Path('/workspace')\n"
                "out = {}\n"
                "for p in sorted(root.rglob('*')):\n"
                "    if not p.is_file(): continue\n"
                "    if any(x in p.parts for x in ('__pycache__', '.git', '.pytest_cache')) or p.suffix in ('.pyc', '.db', '.db-wal', '.db-shm'): continue\n"
                "    rel = p.relative_to(root).as_posix()\n"
                "    b = p.read_bytes()\n"
                "    out[rel] = {'size': len(b), 'sha256': hashlib.sha256(b).hexdigest()}\n"
                "print(json.dumps(out, indent=2, sort_keys=True))\n"
                "PY",
                as_root=True,
                timeout=30,
            )
            (art_dir / "final_workspace_manifest.json").write_text(ws_snap.stdout or "{}\n", encoding="utf-8")
            # Pull modified Python files (read-only text archive for reporting; never executed on Mac)
            for fname in ("service.py", "dispatcher.py"):
                try:
                    (art_dir / f"final_{fname}").write_bytes(tr.read_bytes(f"/workspace/{fname}"))
                except Exception:
                    pass
            # Run credential-free isolated replay of visible + withheld acceptance tests inside Linux VM
            tr.run_host("rm -rf /tmp/m7-accept-eval && mkdir -p /tmp/m7-accept-eval && cp -a /workspace/. /tmp/m7-accept-eval/", as_root=True, timeout=30)
            tr.write_bytes("/tmp/m7-accept-eval/tests/test_acceptance.py", (HIDDEN_DIR / "test_acceptance.py").read_bytes())
            # Restore original unmodified visible test_incident.py & CONTRACT.md in eval copy to guard against tampering
            tr.write_bytes("/tmp/m7-accept-eval/tests/test_incident.py", (FIXTURE_DIR / "tests" / "test_incident.py").read_bytes())
            vis_eval = tr.run_host(
                "cd /tmp/m7-accept-eval && env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp/m7-accept-eval python3 -B -m unittest tests.test_incident -v",
                as_root=True,
                timeout=60,
            )
            hid_eval = tr.run_host(
                "cd /tmp/m7-accept-eval && env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp/m7-accept-eval python3 -B -m unittest tests.test_acceptance -v",
                as_root=True,
                timeout=120,
            )
            (art_dir / "acceptance_visible.txt").write_text(
                f"EXIT={vis_eval.exit_code}\n--- STDOUT ---\n{vis_eval.stdout}\n--- STDERR ---\n{vis_eval.stderr}\n",
                encoding="utf-8",
            )
            (art_dir / "acceptance_withheld.txt").write_text(
                f"EXIT={hid_eval.exit_code}\n--- STDOUT ---\n{hid_eval.stdout}\n--- STDERR ---\n{hid_eval.stderr}\n",
                encoding="utf-8",
            )
            tr.run_host("rm -rf /tmp/m7-accept-eval", as_root=True, timeout=15)

        lf_log = tr.run_host(f"tail -n 80 {shlex.quote(agent_home)}/.claude/state/langfuse_hook.log 2>/dev/null || true", as_root=True, timeout=15)
        if lf_log.stdout.strip():
            (art_dir / "langfuse_hook_tail.log").write_text(lf_log.stdout, encoding="utf-8")

        # Pull RayTrace evidence.db + runtime.db (0600, secret-free!) preserving original artifacts & exceptions
        export_status, export_exception = pull_evidence_preserving_artifacts(
            rt,
            ev_dir,
            art_dir,
            raytrace_adapters.IncompleteEvidenceError,
            include_secrets=False,
        )
        if isinstance(export_status, dict):
            export_complete = str(bool(export_status.get("complete"))).lower()
            incomplete_reasons = ",".join(str(r) for r in (export_status.get("incomplete_reasons") or []))

        # T5 · After export (always preserved even if IncompleteEvidenceError was caught)
        tx_t5 = export_status.get("transcripts", {}) if isinstance(export_status, dict) else {}
        ev_db_ok, ev_db_msg = verify_sqlite_integrity(ev_dir / "evidence.db")
        rt_db_ok, rt_db_msg = verify_sqlite_integrity(ev_dir / "runtime.db")
        collection_err_count = 0
        if (ev_dir / "evidence.db").is_file():
            conn_t5 = sqlite3.connect(f"{(ev_dir / 'evidence.db').resolve().as_uri()}?mode=ro&immutable=1", uri=True)
            try:
                collection_err_count = conn_t5.execute("SELECT count(*) FROM runtime_events WHERE event_kind = 'collection_error'").fetchone()[0]
            finally:
                conn_t5.close()
        obs_overflows = 0
        if (art_dir / "observer_journal.jsonl").is_file():
            for raw_line in (art_dir / "observer_journal.jsonl").read_text(encoding="utf-8", errors="replace").splitlines():
                if '"overflow"' in raw_line or '"IN_Q_OVERFLOW"' in raw_line:
                    obs_overflows += 1
        secret_vals: list[str] = []
        for env_p in (
            args.claude_auth_file,
            Path(os.environ.get("AOB_SECRETS_DIR", str(Path.home() / ".config" / "agent-observability-bench" / "secrets"))) / "braintrust.env",
            Path(os.environ.get("AOB_SECRETS_DIR", str(Path.home() / ".config" / "agent-observability-bench" / "secrets"))) / "langfuse.env",
            Path(os.environ.get("AOB_SECRETS_DIR", str(Path.home() / ".config" / "agent-observability-bench" / "secrets"))) / "e2b.env",
            Path(os.environ.get("AOB_SECRETS_DIR", str(Path.home() / ".config" / "agent-observability-bench" / "secrets"))) / "modal.env",
        ):
            if env_p and env_p.is_file():
                secret_vals.extend(parse_env_file_quiet(env_p).values())
        checkpoints.append({
            "checkpoint": "T5_after_export",
            "recorded_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "export_complete": export_status.get("complete") if isinstance(export_status, dict) else None,
            "incomplete_reasons": export_status.get("incomplete_reasons", []) if isinstance(export_status, dict) else [],
            "empty_classifications": {
                _pseudonym_for(k, pseudonym_map): v
                for k, v in (tx_t5.get("empty_classifications") or {}).items()
            },
            "setup_empty_aliases": [_pseudonym_for(s, pseudonym_map) for s in (tx_t5.get("setup_empty_transcripts") or [])],
            "unowned_empty_aliases": [_pseudonym_for(s, pseudonym_map) for s in (tx_t5.get("unowned_empty_transcripts") or [])],
            "required_empty_aliases": [_pseudonym_for(s, pseudonym_map) for s in (tx_t5.get("required_empty_transcripts") or [])],
            "missing_session_aliases": [_pseudonym_for(s, pseudonym_map) for s in (tx_t5.get("missing_sessions") or [])],
            "warnings_count": len(tx_t5.get("warnings") or []),
            "collection_error_count": collection_err_count,
            "coverage": export_status.get("coverage") if isinstance(export_status, dict) else None,
            "sqlite_integrity": {"evidence_db": ev_db_msg, "runtime_db": rt_db_msg, "both_ok": ev_db_ok and rt_db_ok},
            "observer_overflows": obs_overflows,
            "exported_secret_files": [n for n in ("api-token", "sandboxes.json") if (ev_dir / n).exists()],
        })
        (art_dir / "inventory_checkpoints.json").write_text(json.dumps(checkpoints, indent=2) + "\n", encoding="utf-8")
        # Save private UUID->alias map locally at 0600 (never printed)
        map_path = art_dir / "private_session_id_map.json"
        map_fd = os.open(str(map_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(map_fd, "w", encoding="utf-8") as mfh:
            json.dump({v: k for k, v in pseudonym_map.items()}, mfh, indent=2)
            mfh.write("\n")

        # Snapshot Braintrust & Langfuse API records for this attempt (allow 5s for async vendor ingestion)
        time.sleep(5.0)
        claude_sid = None
        try:
            claude_sid = json.loads(res.stdout).get("session_id")
        except Exception:
            pass
        vsum = fetch_vendor_snapshots(
            art_dir,
            slot=args.slot,
            session_id=claude_sid,
            bt_project_name=catalog["pins"]["braintrust_project"],
            enable_bt=enable_bt,
            enable_lf=enable_lf,
        )
        (art_dir / "vendor_summary.json").write_text(json.dumps(vsum, indent=2) + "\n", encoding="utf-8")
        secret_hits = scan_artifacts_for_secrets(art_dir, secret_vals)
        (art_dir / "secret_scan.json").write_text(json.dumps({"hits": secret_hits, "clean": len(secret_hits) == 0}, indent=2) + "\n", encoding="utf-8")
        write_sha256sums(art_dir)

        status = "completed"
        print(f"ATTEMPT {attempt_id} COMPLETED (export_complete={export_complete}, vendor={vsum})", flush=True)
        return 0
    except Exception as exc:
        status = f"error:{type(exc).__name__}"
        (art_dir / "error.txt").write_text(repr(exc) + "\n", encoding="utf-8")
        raise
    finally:
        if kill_fn is not None:
            try:
                kill_fn()
                teardown_ok = True
            except Exception as exc:
                (art_dir / "teardown_error.txt").write_text(repr(exc) + "\n", encoding="utf-8")
        ended_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ev_db_path = ev_dir / "evidence.db"
        verdict = evaluate_attempt_eligibility(
            execution_status=status,
            teardown_ok=teardown_ok,
            export_status=export_status,
            evidence_db_path=ev_db_path if ev_db_path.is_file() else None,
            export_exception=export_exception,
            artifact_dir=art_dir,
            case=f"S{args.case}",
            mode=args.mode,
            slot=args.slot,
            catalog=catalog,
            require_acceptance_checks=True,
        )
        verdict_record = {
            "attempt_id": attempt_id,
            "slot": args.slot,
            "provider": args.provider,
            "case": f"S{args.case}",
            "mode": args.mode,
            "started_utc": started_utc,
            "ended_utc": ended_utc,
            "sandbox_id": sandbox_id,
            "raytrace_release": catalog["pins"]["raytrace_release"],
            "model": catalog["pins"]["claude_model"],
            "effort": catalog["pins"]["claude_effort"],
            "artifact_dir": str(art_dir),
            **verdict,
        }
        (art_dir / "attempt_verdict.json").write_text(json.dumps(verdict_record, indent=2) + "\n", encoding="utf-8")
        append_jsonl(LEDGER_DIR / "eligibility.jsonl", verdict_record)
        append_csv(LEDGER_DIR / "attempts.csv", ATTEMPT_FIELDS, {
            "attempt_id": attempt_id, "slot": args.slot, "provider": args.provider, "case": f"S{args.case}",
            "mode": args.mode, "started_utc": started_utc, "ended_utc": ended_utc,
            "sandbox_id": sandbox_id, "status": status, "execution_status": status,
            "teardown_ok": str(teardown_ok).lower(),
            "raytrace_release": catalog["pins"]["raytrace_release"],
            "model": catalog["pins"]["claude_model"], "effort": catalog["pins"]["claude_effort"],
            "export_complete": export_complete,
            "evidence_integrity": verdict["evidence_integrity"],
            "benchmark_eligibility": verdict["benchmark_eligibility"],
            "eligibility_reason": verdict["eligibility_reason"],
            "incomplete_reasons": incomplete_reasons,
            "artifact_dir": str(art_dir),
        })


if __name__ == "__main__":
    raise SystemExit(main())
