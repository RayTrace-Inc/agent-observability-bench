#!/usr/bin/env python3
"""R2/R7: Portable security, privacy, and exclusion scanner for packaged datasets/.

Scans every file under --datasets-dir (including SQLite databases cell by cell) for:
  * forbidden paths (sealed/, key.bin, codex_sample_seed.bin, approvals.json, .env, truth_raw/)
  * credential-shaped strings
  * host home directories outside {operator, example-user}
  * email addresses outside allowed service addresses
  * optional --private-terms (from local tools/private_terms.py)
  * optional --secret-dir literal credential values (compared only, never printed)
  * optional --private-id-map original cloud/session IDs
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import audit_exclusions as ae  # noqa: E402

FORBIDDEN_DATASET_PATHS = [
    (re.compile(r"(^|/)sealed/"), "sealed_material"),
    (re.compile(r"(^|/)key\.bin$|\.key$|(^|/)codex_sample_seed\.bin$"), "key_or_seed"),
    (re.compile(r"(^|/)approvals\.json$"), "live_approvals"),
    (re.compile(r"(^|/)\.env$|\.env$"), "env_file"),
    (re.compile(r"(^|/)private_session_id_map\.json$"), "private_session_map"),
    (re.compile(r"(^|/)truth_raw/"), "raw_truth_evidence"),
]


def as_text(path: Path, raw: bytes) -> tuple[str, bool]:
    if path.suffix == ".db" or raw[:16] == b"SQLite format 3\x00":
        with tempfile.NamedTemporaryFile(suffix=".db") as f:
            f.write(raw)
            f.flush()
            c = sqlite3.connect(f.name)
            out = []
            for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table'"):
                for r in c.execute(f'SELECT * FROM "{t}"'):
                    out.append(" ".join(str(x) for x in r if x is not None))
            c.close()
            return "\n".join(out), True
    return raw.decode("utf-8", errors="replace"), False


def load_original_ids(id_map_path: Path | None) -> list[str]:
    if id_map_path is None or not id_map_path.is_file():
        return []
    data = json.loads(id_map_path.read_text(encoding="utf-8"))
    return [k for k, v in (data.get("id_map") or {}).items() if len(k) >= 10 and k != v]


def scan_directory(
    datasets_dir: Path,
    *,
    use_private_terms: bool = False,
    secret_dir: Path | None = None,
    private_id_map: Path | None = None,
) -> dict[str, object]:
    terms = ae.private_terms() if use_private_terms else []
    term_rx = re.compile("|".join(re.escape(x) for x in terms), re.I) if terms else None
    secrets = ae.secret_values([secret_dir]) if (secret_dir and secret_dir.is_dir()) else []
    orig_ids = load_original_ids(private_id_map)
    orig_id_rx = re.compile("|".join(re.escape(x) for x in sorted(orig_ids, key=len, reverse=True))) if orig_ids else None

    files = sorted(p for p in datasets_dir.rglob("*") if p.is_file())
    findings: list[dict[str, str]] = []
    sqlite_count = 0

    for p in files:
        rel = p.relative_to(datasets_dir).as_posix()
        for rx, why in FORBIDDEN_DATASET_PATHS:
            if rx.search(rel):
                findings.append({"file": rel, "check": why})
        raw = p.read_bytes()
        text, is_db = as_text(p, raw)
        if is_db:
            sqlite_count += 1
        if ae.CREDENTIALS.search(text):
            findings.append({"file": rel, "check": "credential_shaped_string"})
        if any(m.group(1) not in ae.HOME_OK for m in ae.HOME.finditer(text)):
            findings.append({"file": rel, "check": "home_directory"})
        if any(m.group(0).lower() not in ae.EMAIL_OK for m in ae.EMAIL.finditer(text)):
            findings.append({"file": rel, "check": "email_address"})
        if term_rx and term_rx.search(text):
            findings.append({"file": rel, "check": "private_term"})
        if secrets and any(s in text for s in secrets):
            findings.append({"file": rel, "check": "secret_value"})
        if orig_id_rx and orig_id_rx.search(text):
            findings.append({"file": rel, "check": "unpseudonymized_cloud_or_session_id"})

    return {
        "ok": not findings,
        "files_scanned": len(files),
        "sqlite_files_scanned": sqlite_count,
        "private_terms_checked": len(terms),
        "secret_values_checked": len(secrets),
        "original_cloud_ids_checked": len(orig_ids),
        "findings_count": len(findings),
        "findings": findings[:50],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--datasets-dir", type=Path, default=REPO_ROOT / "datasets")
    ap.add_argument("--private-terms", action="store_true")
    ap.add_argument("--secret-dir", type=Path)
    ap.add_argument("--private-id-map", type=Path)
    ap.add_argument("--json-out", type=Path)
    a = ap.parse_args()

    res = scan_directory(
        a.datasets_dir,
        use_private_terms=a.private_terms,
        secret_dir=a.secret_dir,
        private_id_map=a.private_id_map,
    )
    if a.json_out:
        a.json_out.parent.mkdir(parents=True, exist_ok=True)
        a.json_out.write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
