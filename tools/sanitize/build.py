"""Build the repository's sanitized fixtures and publishable copies from the private workspaces.

Run locally by the operator; it reads the private D1 and D2 workspaces read-only and writes only
into this repository. The salt (never committed) lives outside the repository; keep it to
reproduce byte-identical output.

  python3 -B tools/sanitize/build.py --d1-work <private D1 workspace> --d2-work <private D2 workspace> \\
      [--salt-file ~/.config/agent-observability-bench/sanitize-salt] TARGET...

Needs the private terms file (tools/private_terms.py).

Targets:
  d1-fixtures     fixtures/d1-historical/<run>/       24 scored D1 runs (S01 P, S03 W, S03.1 X)
  pilot-fixtures  d2-randomized/fixtures/pilot-evidence/<attempt>/raytrace-export/
                  pilot RayTrace exports cited by the audit tests (D2-P01, D2-P08, D2-P10)
  d1-results      results/d1-standalone/              frozen D1 verdicts, ledger and reports
  d2-files        d2-randomized/{ledger,reports}/...  scrubbed copies of D2 records with identifiers
  all             every target above
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import private_terms  # noqa: E402
from reduce import collect_sqlite_ids, reduce_raytrace_export, reduce_transcript, reduce_vendor  # noqa: E402
from scrub import Scrubber  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
D1_RUN_PREFIXES = ("D1-P", "D1-W", "D1-X")
D1_JSON = ("attempt_verdict.json", "run_manifest.json", "lab_out_inventory.json", "ref_process_summary.json",
           "calibration_result.json")
D1_JSONL = ("observer_journal.jsonl", "ref_processes.jsonl")
PILOT_TRIALS = ("D2-P01", "D2-P08", "D2-P10")
D1_REPORTS = ("consolidated-reconciliation.json", "prior-ac-verdicts.json", "s031-replay-results.json",
              "s031-xpair1-evidence.json", "s031-xpair2-4-evidence.json", "s031-implementation-digests.json",
              "d1-run-manifest.json", "d1-readiness-summary.json", "d1-independent-review-check.json",
              "before-protected-hashes.json", "after-protected-hashes.json", "s031-live-linux-lifecycle.json")
D2_SCRUBBED = ("ledger/d2_attempts.jsonl",
               "reports/rev4-pilot-reanalysis/CHANGES.md", "reports/rev4-pilot-reanalysis/reanalysis.json",
               "reports/rev5-pilot-reanalysis/CHANGES.md", "reports/rev5-pilot-reanalysis/reanalysis.json")


def load_salt(path: Path) -> bytes:
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_bytes(secrets.token_bytes(32))
        os.chmod(path, 0o600)
    return path.read_bytes()


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _json_load(p: Path) -> Any:
    return json.loads(p.read_text(encoding="utf-8", errors="replace"))


def _collect_file(sc: Scrubber, p: Path) -> None:
    if p.suffix == ".json":
        try:
            sc.collect(_json_load(p))
        except Exception:
            pass
    elif p.suffix == ".jsonl":
        for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                sc.collect(json.loads(ln))
            except Exception:
                pass


def d1_runs(d1: Path) -> list[Path]:
    return sorted(p for p in (d1 / "artifacts").iterdir() if p.is_dir() and p.name.startswith(D1_RUN_PREFIXES))


def pilot_dirs(d2: Path) -> list[Path]:
    return [next(iter(sorted((d2 / "artifacts").glob(f"{t}-*")))) for t in PILOT_TRIALS]


def collect_all(sc: Scrubber, d1: Path, d2: Path) -> None:
    for run in sorted((d1 / "artifacts").iterdir()):
        if run.is_dir():
            for p in run.rglob("*"):
                if p.is_file():
                    _collect_file(sc, p)
            if (run / "raytrace-export").is_dir():
                collect_sqlite_ids(run / "raytrace-export", sc)
    for p in list((d1 / "ledger").glob("*.jsonl")) + [d1 / "reports" / r for r in D1_REPORTS]:
        if p.exists():
            _collect_file(sc, p)
    for run in sorted((d2 / "artifacts").iterdir()):
        if run.is_dir():
            for p in run.rglob("*"):
                if p.is_file():
                    _collect_file(sc, p)
            if (run / "raytrace-export").is_dir():
                collect_sqlite_ids(run / "raytrace-export", sc)
    _collect_file(sc, d2 / "ledger" / "d2_attempts.jsonl")


def _write_json(p: Path, obj: Any, *, indent: int | None = 2, sort_keys: bool = False) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=indent, sort_keys=sort_keys, ensure_ascii=False) + "\n", encoding="utf-8")


def build_d1_fixtures(sc: Scrubber, d1: Path) -> list[dict[str, Any]]:
    out_root = REPO / "fixtures" / "d1-historical"
    manifest = []
    for run in d1_runs(d1):
        dst = out_root / run.name
        dst.mkdir(parents=True, exist_ok=True)
        src_files = []
        for n in D1_JSON:
            if (run / n).exists():
                _write_json(dst / n, sc.json(_json_load(run / n)))
                src_files.append(n)
        for n in D1_JSONL:
            if (run / n).exists():
                (dst / n).write_text(sc.jsonl((run / n).read_text(encoding="utf-8", errors="replace")), encoding="utf-8")
                src_files.append(n)
        if (run / "claude_transcript.jsonl").exists():
            recs = reduce_transcript((run / "claude_transcript.jsonl").read_text(encoding="utf-8", errors="replace"))
            (dst / "claude_transcript.jsonl").write_text("".join(json.dumps(sc.json(r), ensure_ascii=False) + "\n" for r in recs), encoding="utf-8")
            src_files.append("claude_transcript.jsonl")
        for n, kind in (("braintrust_export.json", "braintrust"), ("langfuse_export.json", "langfuse")):
            if (run / n).exists():
                _write_json(dst / n, sc.json(reduce_vendor(_json_load(run / n), kind)))
                src_files.append(n)
        if (run / "raytrace-export").is_dir():
            reduce_raytrace_export(run / "raytrace-export", dst / "raytrace-export", sc)
            src_files += ["raytrace-export/evidence.db", "raytrace-export/runtime.db"]
        manifest.append({"run": run.name, "files": src_files,
                         "source_sha256": {n: sha(run / n) for n in src_files if (run / n).exists()}})
    _write_json(out_root / "PROVENANCE.json", {"source": "private D1 workspace artifacts/ (sealed, not published)",
                                               "runs": manifest})
    return manifest


def build_pilot_fixtures(sc: Scrubber, d2: Path) -> list[dict[str, Any]]:
    out_root = REPO / "d2-randomized" / "fixtures" / "pilot-evidence"
    manifest = []
    for run in pilot_dirs(d2):
        counts = reduce_raytrace_export(run / "raytrace-export", out_root / run.name / "raytrace-export", sc)
        manifest.append({"attempt": run.name, "rows_kept": counts,
                         "source_sha256": {n: sha(run / "raytrace-export" / n) for n in ("evidence.db", "runtime.db")}})
    _write_json(out_root / "PROVENANCE.json", {"source": "private D2 workspace artifacts/ (sealed, not published)",
                                               "attempts": manifest})
    return manifest


def build_d1_results(sc: Scrubber, d1: Path) -> None:
    out = REPO / "results" / "d1-standalone"
    prov: dict[str, str] = {}
    for run in sorted((d1 / "artifacts").iterdir()):
        v = run / "attempt_verdict.json"
        if run.is_dir() and v.exists():
            rel = f"verdicts/{run.name}.json"
            _write_json(out / rel, sc.json(_json_load(v)))
            prov[rel] = sha(v)
    for n in ("d1_attempts.jsonl", "d1_reservations.jsonl"):
        p = d1 / "ledger" / n
        if p.exists():
            (out / "ledger").mkdir(parents=True, exist_ok=True)
            (out / "ledger" / n).write_text(sc.jsonl(p.read_text(encoding="utf-8")), encoding="utf-8")
            prov[f"ledger/{n}"] = sha(p)
    for n in D1_REPORTS:
        p = d1 / "reports" / n
        if p.exists():
            _write_json(out / "reports" / n, sc.json(_json_load(p)))
            prov[f"reports/{n}"] = sha(p)
    _write_json(out / "PROVENANCE.json", {"source": "private D1 workspace (artifacts/*/attempt_verdict.json, ledger/, reports/)",
                                          "scrubbed_copy_of": prov})


def build_d2_files(sc: Scrubber, d2: Path, rels: tuple[str, ...]) -> None:
    out = REPO / "d2-randomized"
    for rel in rels:
        p = d2 / rel
        if not p.exists():
            continue
        dst = out / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if p.suffix == ".jsonl":
            txt = sc.jsonl(p.read_text(encoding="utf-8"))
            if rel == "ledger/d2_attempts.jsonl":  # absolute host paths -> repository-relative
                rows = [json.loads(x) for x in txt.splitlines()]
                for r in rows:
                    if r.get("artifact_dir"):
                        r["artifact_dir"] = "artifacts/" + Path(r["artifact_dir"]).name
                txt = "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows)
            dst.write_text(txt, encoding="utf-8")
        elif p.suffix == ".json":
            _write_json(dst, sc.json(_json_load(p)), indent=1, sort_keys=True)
        else:
            dst.write_text(sc.text(p.read_text(encoding="utf-8")), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--d1-work", type=Path, required=True)
    ap.add_argument("--d2-work", type=Path, required=True)
    ap.add_argument("--salt-file", type=Path, default=Path.home() / ".config" / "agent-observability-bench" / "sanitize-salt")
    ap.add_argument("--d2-files", nargs="*", default=list(D2_SCRUBBED))
    ap.add_argument("targets", nargs="+", choices=["d1-fixtures", "pilot-fixtures", "d1-results", "d2-files", "all"])
    a = ap.parse_args()
    sc = Scrubber(load_salt(a.salt_file), private_terms.load())
    collect_all(sc, a.d1_work, a.d2_work)
    t = set(a.targets)
    if t & {"d1-fixtures", "all"}:
        print(json.dumps({"d1_fixture_runs": len(build_d1_fixtures(sc, a.d1_work))}))
    if t & {"pilot-fixtures", "all"}:
        print(json.dumps({"pilot_fixtures": [m["rows_kept"] for m in build_pilot_fixtures(sc, a.d2_work)]}))
    if t & {"d1-results", "all"}:
        build_d1_results(sc, a.d1_work)
        print(json.dumps({"d1_results": "written"}))
    if t & {"d2-files", "all"}:
        build_d2_files(sc, a.d2_work, tuple(a.d2_files))
        print(json.dumps({"d2_files": a.d2_files}))
    print(json.dumps({"identifiers_pseudonymized": len(sc.known_ids)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
