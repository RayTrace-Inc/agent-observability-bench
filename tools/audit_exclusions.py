"""Exclusion audit: prove nothing sensitive is tracked by git.

  python3 -B tools/audit_exclusions.py [--rev HEAD] [--private-terms] [--secret-values DIR ...] [--json-out F]

Checks every file git tracks at --rev (default: the index), including SQLite fixtures cell by cell:

  forbidden paths   sealed material (keys, sealed plans and seeds, pointer maps), raw artifacts,
                    raw truth evidence, live approvals, .env and key files, SQLite outside fixtures
  credentials       Anthropic, Langfuse, E2B, GitHub, Braintrust-style keys, JWTs, private keys
  personal data     home directories other than the published placeholders, e-mail addresses
                    other than generic service addresses
  --private-terms   the operator's names, logins, handles, project names and workspace names from
                    the private terms file (tools/private_terms.py); local only
  --secret-values   literal values of every KEY=VALUE credential file in DIR (for example
                    $AOB_SECRETS_DIR); values are compared, never printed; local only

Exit 0 only if nothing is found. Findings name the file and the check, never the matched value.
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

FORBIDDEN_PATHS = [
    (re.compile(r"(^|/)sealed/"), "sealed_material"),
    (re.compile(r"(^|/)key\.bin$|\.key$|(^|/)codex_sample_seed\.bin$"), "key_or_seed"),
    (re.compile(r"^d2-randomized/artifacts/|^artifacts/"), "raw_artifacts"),
    (re.compile(r"(^|/)truth_raw/"), "raw_truth_evidence"),
    (re.compile(r"(^|/)config/approvals\.json$"), "live_approvals"),
    (re.compile(r"(^|/)\.env$|\.env$"), "env_file"),
    (re.compile(r"(^|/)claude_transcript\.jsonl$"), "transcript_outside_fixtures"),
]
FIXTURE_DIRS = ("fixtures/d1-historical/", "d2-randomized/fixtures/pilot-evidence/", "datasets/d1-v1/")
LOCAL_SYNTHETIC = ("d2-randomized/reports/local-gvisor-e2e/", "d2-randomized/reports/local-gvisor-e2e-rev3/")
CREDENTIALS = re.compile(
    r"sk-ant-(?:api|oat|admin)\d{2}-[A-Za-z0-9_-]{20,}|\b[ps]k-lf-[0-9a-f]{8}-[0-9a-f]{4}-|\be2b_[A-Za-z0-9]{20,}"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}|\bsk-[A-Za-z0-9]{32,}|eyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----")
HOME = re.compile(r"/Users/([A-Za-z0-9._-]+)")
HOME_OK = {"operator", "example-user"}
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
EMAIL_OK = {"noreply@anthropic.com", "git@github.com", "operator@example.invalid", "noreply@github.com"}


def tracked(rev: str | None) -> list[str]:
    args = ["git", "-C", str(REPO), "ls-tree", "-r", "--name-only", rev] if rev else ["git", "-C", str(REPO), "ls-files"]
    return subprocess.run(args, capture_output=True, text=True, check=True).stdout.splitlines()


def content(rel: str, rev: str | None) -> bytes:
    if rev:
        return subprocess.run(["git", "-C", str(REPO), "show", f"{rev}:{rel}"], capture_output=True, check=True).stdout
    return (REPO / rel).read_bytes()


def as_text(rel: str, raw: bytes) -> str:
    if rel.endswith(".db") or raw[:16] == b"SQLite format 3\x00":
        with tempfile.NamedTemporaryFile(suffix=".db") as f:
            f.write(raw)
            f.flush()
            c = sqlite3.connect(f.name)
            out = []
            for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table'"):
                for r in c.execute(f'SELECT * FROM "{t}"'):
                    out.append(" ".join(str(x) for x in r if x is not None))
            c.close()
            return "\n".join(out)
    return raw.decode("utf-8", errors="replace")


def secret_values(dirs: list[Path]) -> list[str]:
    vals = []
    for d in dirs:
        for f in sorted(Path(d).expanduser().glob("*.env")):
            for ln in f.read_text(errors="replace").splitlines():
                if "=" in ln and not ln.lstrip().startswith("#"):
                    k, v = ln.split("=", 1)
                    v = v.strip().strip('"').strip("'")
                    # credential-named keys only: hosts and project names are public configuration
                    if len(v) >= 12 and any(w in k.upper() for w in ("KEY", "TOKEN", "SECRET", "PASSWORD", "AUTH")):
                        vals.append(v)
    return vals


def private_terms() -> list[str]:
    sys.path.insert(0, str(REPO / "tools"))
    import private_terms as pt
    t = pt.load()
    return [x for x in [*t.full_names, *t.usernames, *t.name_fragments, *t.handles, t.workspace_dirname, *t.vendor_projects,
                        t.modal_app, t.langfuse_note, t.home, *t.private_doc_names, *t.workspaces.values()] if x and len(x) >= 4]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rev")
    ap.add_argument("--private-terms", action="store_true")
    ap.add_argument("--secret-values", nargs="*", type=Path, default=[])
    ap.add_argument("--json-out", type=Path)
    a = ap.parse_args()
    files = tracked(a.rev)
    terms = private_terms() if a.private_terms else []
    secrets = secret_values(a.secret_values)
    term_rx = re.compile("|".join(re.escape(x) for x in terms), re.I) if terms else None
    findings: list[dict[str, str]] = []
    counts = {"files": len(files), "sqlite_files": 0, "private_terms_checked": len(terms), "secret_values_checked": len(secrets)}
    for rel in files:
        for rx, why in FORBIDDEN_PATHS:
            if rx.search(rel) and not (why == "transcript_outside_fixtures" and rel.startswith(FIXTURE_DIRS + LOCAL_SYNTHETIC)):
                findings.append({"file": rel, "check": why})
        raw = content(rel, a.rev)
        is_db = rel.endswith(".db") or raw[:16] == b"SQLite format 3\x00"
        if is_db:
            counts["sqlite_files"] += 1
            if not rel.startswith(FIXTURE_DIRS):
                findings.append({"file": rel, "check": "sqlite_outside_fixtures"})
        text = as_text(rel, raw)
        if CREDENTIALS.search(text):
            findings.append({"file": rel, "check": "credential_shaped_string"})
        if any(m.group(1) not in HOME_OK for m in HOME.finditer(text)):
            findings.append({"file": rel, "check": "home_directory"})
        if any(m.group(0).lower() not in EMAIL_OK for m in EMAIL.finditer(text)):
            findings.append({"file": rel, "check": "email_address"})
        if term_rx and term_rx.search(text):
            findings.append({"file": rel, "check": "private_term"})
        if secrets and any(s in text for s in secrets):
            findings.append({"file": rel, "check": "secret_value"})
    res = {"ok": not findings, **counts, "findings": findings}
    if a.json_out:
        a.json_out.parent.mkdir(parents=True, exist_ok=True)
        a.json_out.write_text(json.dumps(res, indent=1) + "\n")
    print(json.dumps(res, indent=1))
    return 0 if not findings else 1


if __name__ == "__main__":
    raise SystemExit(main())
