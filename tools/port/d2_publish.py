"""Publish the D2 benchmark tree from the private D2 workspace into d2-randomized/.

  python3 -B tools/port/d2_publish.py --src <D2 git checkout at the revision> \\
      --scoring <D2 workspace>/scoring --dst d2-randomized

* Copies every file git tracks at --src, plus committed pilot scoring outputs (claims, truth
  bundles, primary scores, results) from --scoring, byte for byte.
* Never copies sealed/ (encryption key, sealed plans and seeds, pointer maps), artifacts/ (raw
  exports and transcripts), scoring/*/truth_raw/ (raw reference evidence and transcripts) or the
  live config/approvals.json.
* Files scrubbed by tools/sanitize/build.py (d2-files target) are left to that tool.
* Applies the literal substitutions from subst() (built from the private terms file, so the
  values they remove are not in this repository) to the listed files, each with an exact expected
  count, and records every file whose bytes differ from the registered bytes in
  prereg/SANITIZATION.json (registered sha256, published sha256, reason, substitutions).
  tools/verify_registration.py checks the published tree against it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import private_terms  # noqa: E402
from d1_bench_layout import MODAL_APP_EXPR, NEUTRAL_PROJECT, SECRETS_DIR_EXPR  # noqa: E402

ADAPTER_REL = ".d1/lib/python3.12/site-packages/raytrace/app/adapters/python/raytrace_adapters/microvm.py"
NEUTRAL_NOTE = ("Dedicated benchmark project recommended; alternatively isolate runs via unique sessionId "
                "and AOB_TRACE_TAGS (default: aob-d1,<run_id>,<provider>,<mode>).")
HISTORICAL_NOTE = "Historical D1/D2 runs used the operator's own project names and credential directory (not published)."

SECRETS = "operator credential directory -> $AOB_SECRETS_DIR (same convention as harness/)"
MODAL = "operator Modal app name -> $AOB_MODAL_APP (default agent-observability-bench)"
PROJECT = "operator vendor project names -> agent-observability-bench"
HOMEPATH = "operator home-directory path -> <D1_WORKSPACE> placeholder"
FIXTURE = "test fixture location -> sanitized in-repo fixtures (see fixtures/README.md)"

def subst(t: "private_terms.Terms") -> dict[str, list[tuple[str, str, int, str]]]:
    """path -> list of (old, new, expected count, reason). Operator values come from the private terms."""
    cred = f'Path.home() / "{t.credential_dir}"'
    modal_old = f'modal.App.lookup("{t.modal_app}", create_if_missing=True)'
    modal_new = f"modal.App.lookup({MODAL_APP_EXPR}, create_if_missing=True)"
    d1_dir = t.workspaces["D1_WORKSPACE"]
    bt_proj, lf_proj = t.vendor_projects[1], t.vendor_projects[0]
    out: dict[str, list[tuple[str, str, int, str]]] = {
        "d2/runner.py": [(f"DOWNLOADS = {cred}", f"DOWNLOADS = {SECRETS_DIR_EXPR}", 1, SECRETS)],
        "vendor_d1/controller/d1_runner.py": [
            (f"DOWNLOADS_DIR = {cred}", f"DOWNLOADS_DIR = {SECRETS_DIR_EXPR}", 1, SECRETS),
            (modal_old, modal_new, 1, MODAL),
        ],
        "vendor_d1/controller/m7_runner.py": [
            (f"{cred} / ", f"{SECRETS_DIR_EXPR} / ", 10, SECRETS),
            (modal_old, modal_new, 1, MODAL),
        ],
        "tests/test_d1_replay.py": [
            (f'str(ROOT.parent / "{d1_dir}" / "artifacts")', 'str(ROOT.parent / "fixtures" / "d1-historical")', 1, FIXTURE),
        ],
        "tests/test_audit_r10_r12.py": [('ART = ROOT / "artifacts"', 'ART = ROOT / "fixtures" / "pilot-evidence"', 1, FIXTURE)],
        "tests/test_audit_r13.py": [('ART = ROOT / "artifacts"', 'ART = ROOT / "fixtures" / "pilot-evidence"', 1, FIXTURE)],
    }
    adapter_old = f"{t.home}/Documents/{t.workspace_dirname}/{d1_dir}/{ADAPTER_REL}"
    for cat in ("catalog/release-catalog.json", "catalog/d1-release-catalog.json"):
        out[cat] = [
            (adapter_old, "<D1_WORKSPACE>/" + ADAPTER_REL, 1, HOMEPATH),
            (f'"braintrust_project": "{bt_proj}"', f'"braintrust_project": "{NEUTRAL_PROJECT}"', 1, PROJECT),
            (f'"langfuse_project": "{lf_proj}"', f'"langfuse_project": "{NEUTRAL_PROJECT}"', 1, PROJECT),
            (f'"langfuse_project_note": "{t.langfuse_note}"', f'"langfuse_project_note": "{NEUTRAL_NOTE} {HISTORICAL_NOTE}"', 1, SECRETS),
        ]
    out["catalog/d1-release-catalog.json"].append(
        (f'"experiment": "{bt_proj}-standalone"', '"experiment": "d1-standalone"', 1, PROJECT))
    out["catalog/release-catalog.json"].append(
        (f'"pins_source": "identical to {d1_dir}/catalog/release-catalog.json',
         '"pins_source": "identical to the D1 standalone catalog (catalog/d1-release-catalog.json)', 1, HOMEPATH))
    return out


NEVER = ("sealed/", "artifacts/", "config/approvals.json")
SCRUBBED_ELSEWHERE = ("ledger/d2_attempts.jsonl", "reports/rev4-pilot-reanalysis/", "reports/rev5-pilot-reanalysis/",
                      "README.md")
SCORING_KEEP = ("claims", "primary", "truth", "primary_scores.json", "results.json")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", type=Path, required=True)
    ap.add_argument("--scoring", type=Path, required=True)
    ap.add_argument("--dst", type=Path, required=True)
    a = ap.parse_args()
    src, dst = a.src.resolve(), a.dst.resolve()
    SUBST = subst(private_terms.load())
    tracked = subprocess.run(["git", "-C", str(src), "ls-files"], capture_output=True, text=True, check=True).stdout.split()
    changed: dict[str, dict] = {}
    copied = 0
    for rel in tracked:
        if rel.startswith(NEVER) or rel.startswith(SCRUBBED_ELSEWHERE) or rel == ".gitignore":
            continue
        raw = (src / rel).read_bytes()
        out = raw
        subs = []
        for old, new, n, why in SUBST.get(rel, []):
            text = out.decode("utf-8")
            got = text.count(old)
            if got != n:
                raise SystemExit(f"{rel}: expected {n} x {old[:60]!r}, found {got}")
            out = text.replace(old, new).encode("utf-8")
            subs.append({"replaced": n, "reason": why})
        p = dst / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(out)
        copied += 1
        if out != raw:
            changed[rel] = {"registered_sha256": sha(raw), "published_sha256": sha(out), "substitutions": subs}
    sc_dst = dst / "scoring" / a.scoring.name
    for name in SCORING_KEEP:
        s = a.scoring / name
        if s.is_dir():
            shutil.copytree(s, sc_dst / name, dirs_exist_ok=True)
        elif s.exists():
            sc_dst.mkdir(parents=True, exist_ok=True)
            shutil.copy2(s, sc_dst / name)
    man = json.loads((src / "prereg" / "manifest.json").read_text())
    registered = man["files"]
    for rel, info in changed.items():
        info["registered_in_manifest"] = registered.get(rel) == info["registered_sha256"]
    out = {
        "purpose": "Files whose published bytes differ from the registered bytes, and why. Every change is a literal "
                   "substitution removing operator-specific paths, account names or fixture locations; none changes "
                   "a scoring rule. The registered originals are kept in the operator's private D2 workspace.",
        "manifest_revision": man.get("revision"),
        "manifest_sha256": sha((src / "prereg" / "manifest.json").read_bytes()),
        "source_commit": subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip(),
        "files": dict(sorted(changed.items())),
    }
    (dst / "prereg" / "SANITIZATION.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({"copied": copied, "changed": sorted(changed), "scoring": str(sc_dst.relative_to(dst))}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
