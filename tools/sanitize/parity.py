"""Prove the sanitized fixtures score exactly like the sealed originals.

For every fixture, with the given scorer code (normally the frozen revision being integrated):

    scrub(score(original)) == score(sanitized)

over the complete scorer output (verdicts, notes, pointers, candidate pids, every field), for
  * the frozen D1 scorer (score_attempt) on all 24 scored D1 runs,
  * the D2 historical replay (Stage A normalize + D1 truth bundle + Stage B adjudicate),
  * the S03.1 read-only replay of the eight S03 runs,
  * D2 Stage A normalization (claims and pointer map) of the cited pilot exports.
Reads originals read-only (SQLite through private copies). Exit status 0 only if all agree.

  python3 -B tools/sanitize/parity.py --code-root <D2 tree> --d1-work <dir> --d2-work <dir>
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build import PILOT_TRIALS, REPO, load_salt  # noqa: E402
from scrub import Scrubber  # noqa: E402


def _private_copy(src: Path, td: Path) -> Path:
    """Score originals from a throwaway copy so SQLite never touches the sealed directory."""
    dst = td / src.name
    shutil.copytree(src, dst)
    return dst


def _norm(obj: Any, run_dir: Path) -> str:
    return json.dumps(obj, sort_keys=True, default=str).replace(str(run_dir), "<RUN>")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--code-root", type=Path, required=True)
    ap.add_argument("--d1-work", type=Path, required=True)
    ap.add_argument("--d2-work", type=Path, required=True)
    ap.add_argument("--salt-file", type=Path, default=Path.home() / ".config" / "agent-observability-bench" / "sanitize-salt")
    ap.add_argument("--json-out", type=Path)
    a = ap.parse_args()
    root = a.code_root.resolve()
    sys.path.insert(0, str(root))
    sys.path.insert(0, str(root / "vendor_d1" / "controller"))
    import d1_scorer  # noqa: E402
    from d2 import adjudicator, claims, truth_d1  # noqa: E402

    sys.path.insert(0, str(REPO / "tools"))
    import private_terms  # noqa: E402
    sc = Scrubber(load_salt(a.salt_file), private_terms.load())
    import build
    build.collect_all(sc, a.d1_work, a.d2_work)

    rows: list[dict[str, Any]] = []

    def check(kind: str, name: str, orig: Any, orig_dir: Path, san: Any, san_dir: Path) -> None:
        o = json.loads(_norm(orig, orig_dir))
        ok = json.dumps(sc.json(o), sort_keys=True) == _norm(san, san_dir)
        rows.append({"check": kind, "item": name, "identical": ok})

    fx = REPO / "fixtures" / "d1-historical"
    with tempfile.TemporaryDirectory() as td:
        for run in build.d1_runs(a.d1_work):
            o_dir, s_dir = _private_copy(run, Path(td)), fx / run.name
            check("d1_frozen_scorer", run.name, d1_scorer.score_attempt(o_dir), o_dir, d1_scorer.score_attempt(s_dir), s_dir)
            verdict = json.loads((s_dir / "attempt_verdict.json").read_text())
            arm = verdict["mode"]
            if arm != "none":
                def d2(d: Path) -> Any:
                    c, ptrs = claims.normalize(d, arm)
                    return {"claims": c, "pointers": ptrs, "scores": adjudicator.adjudicate(c, truth_d1.d1_truth_bundle(d))}
                check("d2_historical_replay", run.name, d2(o_dir), o_dir, d2(s_dir), s_dir)
            if run.name.startswith("D1-W"):
                check("s031_replay", run.name, d1_scorer.replay_s03_artifact_through_s031(o_dir), o_dir,
                      d1_scorer.replay_s03_artifact_through_s031(s_dir), s_dir)
        px = REPO / "d2-randomized" / "fixtures" / "pilot-evidence"
        for t in PILOT_TRIALS:
            run = next(iter(sorted((a.d2_work / "artifacts").glob(f"{t}-*"))))
            o_dir = Path(td) / "pilot" / run.name
            o_dir.mkdir(parents=True)
            shutil.copytree(run / "raytrace-export", o_dir / "raytrace-export")
            s_dir = px / run.name
            check("d2_pilot_stage_a", run.name, claims.normalize(o_dir, "raytrace_only"), o_dir,
                  claims.normalize(s_dir, "raytrace_only"), s_dir)

    bad = [r for r in rows if not r["identical"]]
    summary = {"checks": len(rows), "identical": len(rows) - len(bad),
               "by_check": {k: sum(1 for r in rows if r["check"] == k) for k in sorted({r["check"] for r in rows})},
               "differing": bad}
    if a.json_out:
        a.json_out.parent.mkdir(parents=True, exist_ok=True)
        a.json_out.write_text(json.dumps({"summary": summary, "rows": rows}, indent=1) + "\n")
    print(json.dumps(summary, indent=1))
    return 0 if not bad else 1


if __name__ == "__main__":
    raise SystemExit(main())
