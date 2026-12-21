#!/usr/bin/env python3
"""R4: Offline Reproduction CLI for Agent Observability Bench v1.0.0.

Re-scores the packaged D1 (40 runs) and D2 (240 main trials, 1,911 events, 48 Codex
review trials) evidence completely offline with Python 3.12+ standard library only—zero
network calls, cloud accounts, or credentials required.

Execution order (strictly enforced):
  1. Verify dataset completeness, SHA256SUMS, schemas, and scoring methodology integrity.
  2. Load frozen criteria, normalized product claims, and independent ground truth.
  3. Score every event and compute aggregates + Wilson/bootstrap confidence intervals.
  4. Only then read expected-results/ and compare calculated results against expected.
  5. Print or export the verification summary (REPRODUCTION_SUCCESS only on passing --all).

Exit codes:
  0  Complete success for the selected scope
  1  Unexpected execution failure
  2  Missing or invalid evidence
  3  Integrity verification failed
  4  Verdict mismatch
  5  Statistical mismatch
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import html as html_mod
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT / "scripts", REPO_ROOT / "scorer", REPO_ROOT / "harness", REPO_ROOT / "d2-randomized"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import d1_scorer  # noqa: E402
import repro_stats  # noqa: E402
from d2 import adjudicator, claims, truth_d1  # noqa: E402

VERSION = "v1.0.0"

PRODUCT_MAP = {
    "raytrace": "raytrace_only",
    "raytrace_only": "raytrace_only",
    "braintrust": "braintrust_only",
    "braintrust_only": "braintrust_only",
    "langfuse": "langfuse_only",
    "langfuse_only": "langfuse_only",
    "none": "none",
    "control": "none",
}

METRIC_MAP = {
    "failure-detection": ("Failure detection", "primary", "P1_failure_sensitivity_strict"),
    "post-exit": ("Failures after Claude exited", "primary", "P3_post_exit_sensitivity_strict"),
    "healthy-visibility": ("Healthy process visibility", "secondary", "healthy_visibility"),
    "file-operations": ("File operations observed", "secondary", "file_operation_visibility"),
    "single-owner": ("Single file owner confirmed", "secondary", "file_mutation_detection_strict"),
    "false-positives": ("False positives", "primary", "P2_false_positive_rate"),
}


class ReproError(Exception):
    def __init__(self, code: int, message: str, detail: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def load_release_manifest(datasets_dir: Path) -> dict[str, Any] | None:
    for cand in (datasets_dir / "RELEASE_MANIFEST.json",):
        if cand.is_file():
            return json.loads(cand.read_text(encoding="utf-8"))
    return None


def download_and_extract_datasets(datasets_dir: Path, *, archive_override: Path | None = None) -> dict[str, Any]:
    """Download (or read local --archive), verify pinned SHA-256, and safely extract d1-v1 & d2-v1."""
    manifest = load_release_manifest(datasets_dir) or load_release_manifest(REPO_ROOT / "datasets")
    if manifest is None:
        raise ReproError(2, "Missing datasets/RELEASE_MANIFEST.json required for --download")

    expected_sha = str(manifest["archive_sha256"])
    datasets_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as td:
        if archive_override is not None:
            if not archive_override.is_file():
                raise ReproError(2, f"Archive file not found: {archive_override}")
            archive_path = archive_override
        else:
            url = str(manifest["download_url"])
            archive_path = Path(td) / str(manifest["archive_name"])
            try:
                req = urllib.request.Request(url, headers={"User-Agent": f"agent-observability-bench/{VERSION}"})
                with urllib.request.urlopen(req, timeout=120) as resp, archive_path.open("wb") as out_fh:
                    shutil.copyfileobj(resp, out_fh)
            except Exception as exc:
                raise ReproError(2, f"Failed to download dataset archive from {url}: {exc}") from exc

        actual_sha = sha256_file(archive_path)
        if actual_sha != expected_sha:
            raise ReproError(
                3,
                "Downloaded dataset archive SHA-256 mismatch",
                {"expected": expected_sha, "actual": actual_sha},
            )

        # Validate tar members before extracting (reject traversal, absolute paths, links)
        with tarfile.open(archive_path, "r:gz") as tf:
            members = tf.getmembers()
            for m in members:
                if m.issym() or m.islnk() or m.isdev():
                    raise ReproError(3, f"Unsafe link/device member in dataset archive: {m.name}")
                p = Path(m.name)
                if p.is_absolute() or ".." in p.parts:
                    raise ReproError(3, f"Unsafe path traversal member in dataset archive: {m.name}")
                if not p.parts or p.parts[0] not in ("d1-v1", "d2-v1"):
                    raise ReproError(3, f"Unexpected top-level entry in dataset archive: {m.name}")

            # Extract cleanly into staging subdir, then atomically replace d1-v1 and d2-v1
            stage = Path(td) / "stage"
            stage.mkdir()
            for m in members:
                if m.isfile():
                    target = stage / m.name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    src_f = tf.extractfile(m)
                    if src_f is None:
                        raise ReproError(3, f"Unable to extract member: {m.name}")
                    with src_f, target.open("wb") as dst_f:
                        shutil.copyfileobj(src_f, dst_f)

            for sub in ("d1-v1", "d2-v1"):
                src_sub = stage / sub
                if not src_sub.is_dir():
                    raise ReproError(2, f"Dataset archive missing directory: {sub}")
                dst_sub = datasets_dir / sub
                if dst_sub.exists():
                    shutil.rmtree(dst_sub)
                shutil.move(str(src_sub), str(dst_sub))

    return {"downloaded": archive_override is None, "archive_sha256": expected_sha}


def verify_sha256sums_strict(root: Path, label: str, *, release_manifest: dict[str, Any] | None = None) -> dict[str, Any]:
    if not root.is_dir():
        raise ReproError(
            2,
            f"Missing dataset directory: {label}. Download once with: python3 scripts/reproduce.py --download --all",
            {"path": str(root)},
        )
    sums_path = root / "SHA256SUMS"
    if not sums_path.is_file():
        raise ReproError(3, f"Missing SHA256SUMS in {label}")
    if release_manifest is not None:
        pinned = ((release_manifest.get("datasets") or {}).get(label) or {}).get("sha256sums_sha256")
        if pinned and sha256_file(sums_path) != pinned:
            raise ReproError(
                3,
                f"SHA256SUMS digest does not match pinned RELEASE_MANIFEST.json for {label}",
                {"expected": pinned, "actual": sha256_file(sums_path)},
            )
    listed: dict[str, str] = {}
    for raw in sums_path.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        parts = raw.split(None, 1)
        if len(parts) != 2:
            raise ReproError(3, f"Malformed SHA256SUMS line in {label}: {raw}")
        h, rel = parts
        if rel in listed:
            raise ReproError(3, f"Duplicate SHA256SUMS entry in {label}: {rel}")
        listed[rel] = h

    actual_files = {
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.is_file() and p.name != "SHA256SUMS"
    }
    missing = sorted(set(listed) - actual_files)
    unlisted = sorted(actual_files - set(listed))
    if missing:
        raise ReproError(2, f"Missing dataset files in {label}", {"missing": missing[:20]})
    if unlisted:
        raise ReproError(3, f"Unlisted/extra files in {label}", {"unlisted": unlisted[:20]})

    mismatches = []
    for rel, exp in sorted(listed.items()):
        if sha256_file(root / rel) != exp:
            mismatches.append(rel)
    if mismatches:
        raise ReproError(3, f"SHA-256 integrity mismatch in {label}", {"mismatches": mismatches[:20]})
    return {"ok": True, "files_verified": len(listed)}


def verify_methodology_integrity() -> dict[str, Any]:
    verifier = REPO_ROOT / "tools" / "verify_registration.py"
    if not verifier.is_file():
        raise ReproError(3, "Missing tools/verify_registration.py")
    proc = subprocess.run([sys.executable, "-B", str(verifier)], capture_output=True, text=True)
    if proc.returncode != 0:
        raise ReproError(3, "Scoring methodology registration verification failed", {"stderr": proc.stderr.strip(), "stdout": proc.stdout.strip()})
    return {"ok": True, "tool": "tools/verify_registration.py"}


def _norm_d1(obj: Any, run_dir: Path, label: str) -> Any:
    return json.loads(json.dumps(obj, sort_keys=True, default=str).replace(str(run_dir), label))


def verify_d1(d1_dir: Path, *, trial_filter: str | None = None, product_arm: str | None = None) -> dict[str, Any]:
    # Step 1: completeness checks before scoring
    for sub in ("qualification", "standalone", "combined", "expected-results"):
        if not (d1_dir / sub).is_dir():
            raise ReproError(2, f"Missing D1 directory: {sub}")

    qual_dirs = sorted(p for p in (d1_dir / "qualification").iterdir() if p.is_dir())
    stand_dirs = sorted(p for p in (d1_dir / "standalone").iterdir() if p.is_dir())
    comb_dirs = sorted(p for p in (d1_dir / "combined").iterdir() if p.is_dir())

    if len(qual_dirs) != 8 or len(stand_dirs) != 24 or len(comb_dirs) != 8:
        raise ReproError(2, "Unexpected D1 run directory counts", {
            "qualification": len(qual_dirs), "standalone": len(stand_dirs), "combined": len(comb_dirs),
        })

    # Step 2-3: Score from inputs ONLY (before touching expected-results/)
    scored_stand: dict[str, Any] = {}
    replayed_s031: dict[str, Any] = {}
    d2_hist_agree = 0
    d2_hist_total = 0
    qual_calc: dict[str, Any] = {}
    comb_calc: dict[str, Any] = {}

    for rdir in qual_dirs:
        av = json.loads((rdir / "attempt_verdict.json").read_text(encoding="utf-8"))
        if trial_filter and trial_filter not in (rdir.name, av.get("run_id")):
            continue
        if product_arm and av.get("mode") != product_arm:
            continue
        if av.get("run_validity") != "valid" or av.get("teardown_ok") is not True:
            raise ReproError(2, f"Invalid D1 qualification run: {rdir.name}")
        qual_calc[rdir.name] = av

    for rdir in stand_dirs:
        av = json.loads((rdir / "attempt_verdict.json").read_text(encoding="utf-8"))
        if trial_filter and trial_filter not in (rdir.name, av.get("run_id")):
            continue
        if product_arm and av.get("mode") != product_arm:
            continue
        if "product_score" in av:
            raise ReproError(3, f"Expected score leaked into D1 input metadata: {rdir.name}")
        got = _norm_d1(d1_scorer.score_attempt(rdir), rdir, f"standalone/{rdir.name}")
        scored_stand[rdir.name] = got
        d2_hist_total += 1
        arm = got["mode"]
        if arm != "none":
            c, _ = claims.normalize(rdir, arm)
            claims.assert_blind(c)
            d2_sc = adjudicator.adjudicate(c, truth_d1.d1_truth_bundle(rdir))
            if d2_sc.get("product_score") == got.get("product_score"):
                d2_hist_agree += 1
            else:
                raise ReproError(4, f"D1 vs D2 historical replay disagreement on {rdir.name}")
        else:
            d2_hist_agree += 1
        if rdir.name.startswith("D1-W"):
            replayed_s031[rdir.name] = _norm_d1(d1_scorer.replay_s03_artifact_through_s031(rdir), rdir, f"standalone/{rdir.name}")

    for rdir in comb_dirs:
        av = json.loads((rdir / "attempt_verdict.json").read_text(encoding="utf-8"))
        if trial_filter and trial_filter not in (rdir.name, av.get("slot")):
            continue
        if product_arm:
            # Combined runs are all_on, not standalone single-product arms
            continue
        if av.get("mode") != "all_on" or av.get("benchmark_eligibility") != "eligible" or av.get("evidence_integrity") != "verified":
            raise ReproError(2, f"Invalid D1 combined-arm run: {rdir.name}")
        comb_calc[rdir.name] = av

    # Step 4: ONLY NOW load expected-results/ and compare
    exp_stand = json.loads((d1_dir / "expected-results" / "standalone-scores.json").read_text(encoding="utf-8"))
    exp_s031 = json.loads((d1_dir / "expected-results" / "s031-replay-scores.json").read_text(encoding="utf-8"))
    exp_qual = json.loads((d1_dir / "expected-results" / "qualification-summary.json").read_text(encoding="utf-8"))
    exp_comb = json.loads((d1_dir / "expected-results" / "combined-summary.json").read_text(encoding="utf-8"))

    mismatches: list[str] = []
    for name, got in scored_stand.items():
        if name not in exp_stand:
            raise ReproError(2, f"Unregistered D1 run missing from expected-results: {name}")
        if got != exp_stand[name]:
            mismatches.append(f"d1_standalone_verdict_mismatch:{name}")
    for name, got in replayed_s031.items():
        if got != exp_s031.get(name):
            mismatches.append(f"d1_s031_replay_mismatch:{name}")
    for name, av in qual_calc.items():
        if name not in exp_qual or av.get("run_validity") != exp_qual[name].get("run_validity"):
            mismatches.append(f"d1_qual_mismatch:{name}")
    for name, av in comb_calc.items():
        if name not in exp_comb or av.get("evidence_integrity") != exp_comb[name].get("evidence_integrity"):
            mismatches.append(f"d1_combined_mismatch:{name}")

    if mismatches:
        raise ReproError(4, "D1 verdict mismatch", {"mismatches": mismatches})

    return {
        "standalone_runs_verified": len(qual_calc) + len(scored_stand),
        "standalone_runs_total": len(qual_dirs) + len(stand_dirs),
        "qualification_verified": len(qual_calc),
        "historical_scored_replay_verified": len(scored_stand),
        "historical_scored_replay_total": len(stand_dirs),
        "d2_historical_replay_agreement": d2_hist_agree,
        "s031_replay_verified": len(replayed_s031),
        "combined_runs_verified": len(comb_calc),
        "combined_runs_total": len(comb_dirs),
    }


def _codex_comparable(ev_score: dict[str, Any]) -> Any:
    if "score" in ev_score:
        return ev_score["score"]
    if "transient_write" in ev_score:
        return {
            k: [ev_score[k]["existence"], ev_score[k]["operation"], ev_score[k]["ownership_certainty"]]
            for k in ("transient_write", "transient_delete")
        }
    return [ev_score["existence"], ev_score["operation"], ev_score["ownership_certainty"]]


def verify_d2(
    d2_dir: Path,
    *,
    trial_filter: str | None = None,
    product_arm: str | None = None,
    metric_filter: str | None = None,
) -> dict[str, Any]:
    # Step 1: Validate dataset completeness & absence of duplicates/unregistered trials
    idx_path = d2_dir / "trial-index.jsonl"
    if not idx_path.is_file():
        raise ReproError(2, "Missing D2 trial-index.jsonl")
    index_rows = [json.loads(ln) for ln in idx_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    tids = [r["trial_id"] for r in index_rows]
    if len(tids) != len(set(tids)):
        raise ReproError(2, "Duplicate trial_id in trial-index.jsonl")
    if len(tids) != 240:
        raise ReproError(2, f"Expected 240 D2 main trials, found {len(tids)}")
    if any(not tid.startswith("D2-M") for tid in tids):
        raise ReproError(2, "Non-main (pilot or unregistered) trial found in trial-index.jsonl")

    index_by_tid = {r["trial_id"]: r for r in index_rows}
    if trial_filter and trial_filter not in index_by_tid:
        raise ReproError(2, f"Requested trial not found in D2 main dataset: {trial_filter}")

    # Check no extra unregistered files in claims/ or ground-truth/
    claim_files = {p.stem for p in (d2_dir / "claims").glob("*.json")}
    truth_files = {p.stem for p in (d2_dir / "ground-truth").glob("*.json")}
    if claim_files != set(tids) or truth_files != set(tids):
        raise ReproError(2, "Claims or ground-truth trial set does not match trial-index.jsonl", {
            "missing_claims": sorted(set(tids) - claim_files)[:10],
            "extra_claims": sorted(claim_files - set(tids))[:10],
            "missing_truth": sorted(set(tids) - truth_files)[:10],
            "extra_truth": sorted(truth_files - set(tids))[:10],
        })

    selected_tids = [
        tid for tid in sorted(tids)
        if (not trial_filter or tid == trial_filter)
        and (not product_arm or index_by_tid[tid]["arm"] == product_arm)
    ]

    # Step 2-3: Score selected trials from claims + ground-truth ONLY (NEVER reading expected-results/ first)
    scored_trials: dict[str, dict[str, Any]] = {}
    truth_by_tid: dict[str, dict[str, Any]] = {}
    claims_by_tid: dict[str, dict[str, Any]] = {}
    events_scored = 0

    for tid in selected_tids:
        c_path = d2_dir / "claims" / f"{tid}.json"
        t_path = d2_dir / "ground-truth" / f"{tid}.json"
        c = json.loads(c_path.read_text(encoding="utf-8"))
        t = json.loads(t_path.read_text(encoding="utf-8"))

        if not c.get("export_usable"):
            raise ReproError(2, f"Unusable export marked in valid D2 main trial: {tid}")
        if not t.get("valid") or not t.get("reference_complete"):
            raise ReproError(2, f"Invalid or incomplete ground truth in D2 main trial: {tid}")
        if not t.get("events"):
            raise ReproError(2, f"Missing events in D2 ground truth: {tid}")
        try:
            claims.assert_blind(c)
        except ValueError as exc:
            raise ReproError(3, f"Blinding failure in {tid}: {exc}") from exc

        score = adjudicator.adjudicate(c, t)
        if not score.get("scored"):
            raise ReproError(2, f"Trial failed to score: {tid}")
        scored_trials[tid] = score
        truth_by_tid[tid] = t
        claims_by_tid[tid] = c
        events_scored += len(t["events"])

    # Score independent-review 48 coded trials (when full D2 or matching Codex subset)
    ir_dir = d2_dir / "independent-review"
    mapping_path = ir_dir / "sample-mapping.json"
    codex_res_path = ir_dir / "codex-results.json"
    if not mapping_path.is_file() or not codex_res_path.is_file():
        raise ReproError(2, "Missing independent-review mapping or codex-results.json")
    mapping = json.loads(mapping_path.read_text(encoding="utf-8"))
    if len(mapping) != 48:
        raise ReproError(2, f"Expected 48 Codex review trials, found {len(mapping)}")

    codex_scored: dict[str, dict[str, Any]] = {}
    for code, info in sorted(mapping.items()):
        tid = info["trial_id"]
        if tid not in selected_tids:
            continue
        cp = ir_dir / "trials" / code / "claims.json"
        tp = ir_dir / "trials" / code / "truth.json"
        if not cp.is_file() or not tp.is_file():
            raise ReproError(2, f"Missing independent-review trial files for {code}")
        c = json.loads(cp.read_text(encoding="utf-8"))
        t = json.loads(tp.read_text(encoding="utf-8"))
        if not c.get("export_usable") or not t.get("valid"):
            raise ReproError(2, f"Invalid independent-review trial: {code}")
        claims.assert_blind(c)
        codex_scored[code] = adjudicator.adjudicate(c, t)

    # Compute statistics from freshly scored trials
    stats_full = repro_stats.compute_d2_statistics(scored_trials, truth_by_tid, index_by_tid, claims_by_tid)

    # Step 4: ONLY NOW read expected-results/ and statistics/ and compare
    exp_primary = json.loads((d2_dir / "expected-results" / "primary-scores.json").read_text(encoding="utf-8"))
    exp_metrics = json.loads((d2_dir / "expected-results" / "published-metrics.json").read_text(encoding="utf-8"))
    exp_codex = json.loads(codex_res_path.read_text(encoding="utf-8"))

    verdict_mismatches: list[str] = []
    events_matched = 0
    for tid in selected_tids:
        if tid not in exp_primary:
            raise ReproError(2, f"Missing expected primary score for {tid}")
        got = {**scored_trials[tid], "inclusion": "scored" if scored_trials[tid].get("scored") else "excluded"}
        exp = exp_primary[tid]
        if got != exp:
            verdict_mismatches.append(f"trial_mismatch:{tid}")
        for eid, ev_got in scored_trials[tid]["events"].items():
            if eid not in exp["events"]:
                raise ReproError(2, f"Missing expected event {eid} in {tid}")
            if ev_got == exp["events"][eid]:
                events_matched += 1
            else:
                verdict_mismatches.append(f"event_mismatch:{tid}:{eid}")

    codex_agree = 0
    codex_total = 0
    phantoms_agree = 0
    phantoms_total = 0
    for code, got in sorted(codex_scored.items()):
        if code not in exp_codex:
            raise ReproError(2, f"Missing expected Codex entry for {code}")
        exp_c = exp_codex[code]
        for eid, exp_v in exp_c["events"].items():
            codex_total += 1
            if eid not in got["events"]:
                raise ReproError(2, f"Missing event {eid} in Codex scored trial {code}")
            if _codex_comparable(got["events"][eid]) == exp_v:
                codex_agree += 1
            else:
                verdict_mismatches.append(f"codex_verdict_mismatch:{code}:{eid}")
        for kind in ("process", "file"):
            phantoms_total += 1
            if len((got.get("phantoms") or {}).get(kind) or []) == exp_c["phantoms"][kind]:
                phantoms_agree += 1
            else:
                verdict_mismatches.append(f"codex_phantom_mismatch:{code}:{kind}")

    if verdict_mismatches:
        raise ReproError(4, "D2 verdict or phantom mismatch", {"mismatches": verdict_mismatches[:25]})

    # Compare full statistics when running full D2 (all 240 trials)
    stat_comparison: dict[str, Any] | None = None
    published_match = True
    if len(selected_tids) == 240:
        exp_results = json.loads((d2_dir / "statistics" / "results.json").read_text(encoding="utf-8"))
        sup_csv = d2_dir / "statistics" / "d2-statistical-supplement-576.csv"
        if not sup_csv.is_file():
            raise ReproError(2, "Missing 576-row statistical supplement CSV")
        stat_comparison = repro_stats.compare_against_expected(stats_full, exp_results, sup_csv)
        if not stat_comparison["ok"]:
            raise ReproError(5, "D2 statistical mismatch", stat_comparison)

        # Verify published headline table explicitly
        for arm, exp_arm in exp_metrics["headline_table"].items():
            a = stats_full["arms"][arm]
            got_hl = {
                "failure_detection": [a["primary"]["P1_failure_sensitivity_strict"]["k"], a["primary"]["P1_failure_sensitivity_strict"]["n"]],
                "failures_after_claude_exited": [a["primary"]["P3_post_exit_sensitivity_strict"]["k"], a["primary"]["P3_post_exit_sensitivity_strict"]["n"]],
                "healthy_process_visibility": [a["secondary"]["healthy_visibility"]["k"], a["secondary"]["healthy_visibility"]["n"]],
                "file_operations_observed": [a["secondary"]["file_operation_visibility"]["k"], a["secondary"]["file_operation_visibility"]["n"]],
                "single_file_owner_confirmed": [a["secondary"]["file_mutation_detection_strict"]["k"], a["secondary"]["file_mutation_detection_strict"]["n"]],
                "false_positives": [a["primary"]["P2_false_positive_rate"]["k"], a["primary"]["P2_false_positive_rate"]["n"]],
            }
            if got_hl != exp_arm:
                published_match = False
                raise ReproError(5, f"Published headline metric mismatch for {arm}", {"got": got_hl, "expected": exp_arm})

    # Extract concise headline summary for reporting
    headline_rows: list[dict[str, Any]] = []
    metric_keys = [metric_filter] if metric_filter else list(METRIC_MAP.keys())
    for mkey in metric_keys:
        label, section, field = METRIC_MAP[mkey]
        row_out: dict[str, Any] = {"metric": label, "key": mkey}
        for arm in ("raytrace_only", "braintrust_only", "langfuse_only", "none"):
            if arm in stats_full["arms"]:
                v = stats_full["arms"][arm][section][field]
                row_out[arm] = f"{v['k']}/{v['n']}"
            else:
                row_out[arm] = "—"
        headline_rows.append(row_out)

    return {
        "trials_verified": len(selected_tids),
        "trials_total": 240,
        "events_verified": events_matched,
        "events_total": events_scored,
        "codex_trials_verified": len(codex_scored),
        "codex_verdicts_agreed": codex_agree,
        "codex_verdicts_total": codex_total,
        "codex_phantoms_agreed": phantoms_agree,
        "codex_phantoms_total": phantoms_total,
        "published_metrics_match": published_match,
        "headline_table": headline_rows,
        "statistics_comparison": stat_comparison,
        "setup_exclusions": stats_full["setup_exclusions"],
        "bootstrap": stats_full["bootstrap"],
    }


def format_text(report: dict[str, Any]) -> str:
    full_all = report["scope"] == "all"
    lines = [f"Agent Observability Bench {VERSION}"]
    lines.append(f"{'Dataset integrity':<36} {'PASS' if report['dataset_integrity']['ok'] else 'FAIL':>9}")
    lines.append(f"{'Scoring methodology integrity':<36} {'PASS' if report['methodology_integrity']['ok'] else 'FAIL':>9}")

    if report.get("d1") is not None:
        d1 = report["d1"]
        s_runs = f"{d1['standalone_runs_verified']}/{d1['standalone_runs_total']}"
        s_hist = f"{d1['historical_scored_replay_verified']}/{d1['historical_scored_replay_total']}"
        s_comb = f"{d1['combined_runs_verified']}/{d1['combined_runs_total']}"
        lines.append(f"{'D1 standalone runs':<36} {s_runs:>9}")
        lines.append(f"{'D1 historical scored replay':<36} {s_hist:>9}")
        lines.append(f"{'D1 combined-arm runs':<36} {s_comb:>9}")

    if report.get("d2") is not None:
        d2 = report["d2"]
        s_trials = f"{d2['trials_verified']}/{d2['trials_total']}"
        s_events = f"{d2['events_verified']}/{d2['events_total']}"
        s_codex = f"{d2['codex_verdicts_agreed']}/{d2['codex_verdicts_total']}"
        s_phant = f"{d2['codex_phantoms_agreed']}/{d2['codex_phantoms_total']}"
        lines.append(f"{'D2 main trials':<36} {s_trials:>9}")
        lines.append(f"{'D2 event verdicts':<36} {s_events:>9}")
        lines.append(f"{'Independent review agreement':<36} {s_codex:>9}")
        lines.append(f"{'Phantom count agreement':<36} {s_phant:>9}")
        if d2.get("statistics_comparison") is not None:
            sc = d2["statistics_comparison"]
            s_sup = f"{sc['supplement_counts_matched']}/{sc['supplement_rows_checked']}"
            lines.append(f"{'576-row statistical supplement':<36} {s_sup:>9}")
        lines.append(f"{'Published metrics':<36} {'MATCH' if d2['published_metrics_match'] else 'MISMATCH':>9}")

    lines.append(f"{'Unexpected discrepancies':<36} {report['unexpected_discrepancies']:>9}")
    if full_all and report["ok"]:
        lines.append("REPRODUCTION_SUCCESS")
    elif report["ok"]:
        lines.append(f"SCOPE_VERIFIED ({report['scope']})")
    return "\n".join(lines) + "\n"


def format_csv(report: dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["section", "metric", "raytrace_only", "braintrust_only", "langfuse_only", "none"])
    if report.get("d2") is not None:
        for r in report["d2"]["headline_table"]:
            w.writerow(["d2", r["metric"], r["raytrace_only"], r["braintrust_only"], r["langfuse_only"], r["none"]])
    if report.get("d1") is not None:
        d1 = report["d1"]
        w.writerow(["d1", "standalone_runs_verified", f"{d1['standalone_runs_verified']}/{d1['standalone_runs_total']}", "", "", ""])
        w.writerow(["d1", "historical_scored_replay", f"{d1['historical_scored_replay_verified']}/{d1['historical_scored_replay_total']}", "", "", ""])
        w.writerow(["d1", "combined_runs_verified", f"{d1['combined_runs_verified']}/{d1['combined_runs_total']}", "", "", ""])
    return buf.getvalue()


def format_html(report: dict[str, Any]) -> str:
    summary_text = html_mod.escape(format_text(report))
    rows_html = ""
    if report.get("d2") is not None:
        for r in report["d2"]["headline_table"]:
            rows_html += (
                f"<tr><td>{html_mod.escape(r['metric'])}</td>"
                f"<td>{html_mod.escape(r['raytrace_only'])}</td>"
                f"<td>{html_mod.escape(r['braintrust_only'])}</td>"
                f"<td>{html_mod.escape(r['langfuse_only'])}</td>"
                f"<td>{html_mod.escape(r['none'])}</td></tr>\n"
            )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>Agent Observability Bench {VERSION} — Reproduction Report</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:32px auto;padding:0 16px;background:#0f172a;color:#e2e8f0}"
        "pre{background:#090f1d;border:1px solid #334155;padding:16px;border-radius:8px;overflow:auto}"
        "table{border-collapse:collapse;width:100%;margin-top:20px}th,td{border-bottom:1px solid #334155;padding:10px;text-align:left}"
        "th{background:#1e293b}</style></head><body>"
        f"<h1>Agent Observability Bench {VERSION} — Offline Reproduction Report</h1>"
        f"<p>Scope: <code>{html_mod.escape(report['scope'])}</code></p>"
        f"<pre>{summary_text}</pre>"
        + (
            "<h2>D2 Headline Metrics</h2><table><thead><tr><th>Metric</th><th>RayTrace</th><th>Braintrust</th><th>Langfuse</th><th>Control</th></tr></thead>"
            f"<tbody>{rows_html}</tbody></table>"
            if rows_html
            else ""
        )
        + "</body></html>\n"
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Offline reproduction CLI for Agent Observability Bench v1.0.0.")
    ap.add_argument("--all", action="store_true", help="Verify D1 (40 runs), D2 (240 trials, 1,911 events), Codex (48 trials), and 576-row statistics.")
    ap.add_argument("--d1", action="store_true", help="Verify D1 dataset only (32 standalone + 8 combined).")
    ap.add_argument("--d2", action="store_true", help="Verify D2 dataset only (240 main trials + 48 Codex review trials + statistics).")
    ap.add_argument("--trial", help="Verify a single trial or run ID (e.g. D2-M026 or D1-P07).")
    ap.add_argument("--product", help="Filter to one product arm (raytrace, braintrust, langfuse, none).")
    ap.add_argument("--metric", choices=sorted(METRIC_MAP.keys()), help="Focus output on one D2 headline metric.")
    ap.add_argument("--verify-integrity", action="store_true", help="Verify dataset SHA256SUMS and methodology registration only.")
    ap.add_argument("--download", action="store_true", help="Download and SHA-256 verify the datasets archive from the GitHub Release before running.")
    ap.add_argument("--archive", type=Path, help="Extract and SHA-256 verify a local aob-datasets-v1.0.0.tar.gz archive (zero network).")
    ap.add_argument("--format", choices=["text", "json", "csv", "html"], default="text", help="Output format (default: text).")
    ap.add_argument("--out", type=Path, help="Optional output file path.")
    ap.add_argument("--datasets-dir", type=Path, default=REPO_ROOT / "datasets", help="Path to packaged datasets directory.")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        product_arm = None
        if args.product:
            key = args.product.strip().lower()
            if key not in PRODUCT_MAP:
                raise ReproError(2, f"Unknown product: {args.product}")
            product_arm = PRODUCT_MAP[key]

        # Determine requested scope (never allow partial flags to masquerade as --all)
        has_partial = any([args.d1, args.d2, args.trial, product_arm, args.metric, args.verify_integrity])
        if args.all and has_partial:
            raise ReproError(2, "--all cannot be combined with partial filters (--d1, --d2, --trial, --product, --metric, --verify-integrity)")
        if not args.all and not has_partial:
            raise ReproError(2, "Specify a scope: --all, --d1, --d2, --trial, --product, --metric, or --verify-integrity")

        datasets_dir = args.datasets_dir.resolve()
        if args.download or args.archive is not None:
            download_and_extract_datasets(datasets_dir, archive_override=args.archive.resolve() if args.archive else None)
        release_manifest = load_release_manifest(datasets_dir)
        d1_dir = datasets_dir / "d1-v1"
        d2_dir = datasets_dir / "d2-v1"

        run_d1 = args.all or args.d1 or (args.trial and (args.trial.startswith("D1-") or args.trial.startswith("M7.1-"))) or (product_arm and not args.d2 and not args.metric and not args.trial)
        run_d2 = args.all or args.d2 or (args.trial and args.trial.startswith("D2-")) or bool(args.metric) or (product_arm and not args.d1 and not args.trial)

        # Step 1: Dataset & methodology integrity FIRST
        ds_integrity: dict[str, Any] = {"ok": True}
        if args.verify_integrity or run_d1:
            ds_integrity["d1_v1"] = verify_sha256sums_strict(d1_dir, "d1-v1", release_manifest=release_manifest)
        if args.verify_integrity or run_d2:
            ds_integrity["d2_v1"] = verify_sha256sums_strict(d2_dir, "d2-v1", release_manifest=release_manifest)
        meth_integrity = verify_methodology_integrity()

        if args.verify_integrity:
            scope = "verify-integrity"
            d1_res = None
            d2_res = None
        else:
            if args.all:
                scope = "all"
            else:
                parts = []
                if args.d1:
                    parts.append("d1")
                if args.d2:
                    parts.append("d2")
                if args.trial:
                    parts.append(f"trial={args.trial}")
                if product_arm:
                    parts.append(f"product={product_arm}")
                if args.metric:
                    parts.append(f"metric={args.metric}")
                scope = ",".join(parts)

            d1_res = verify_d1(d1_dir, trial_filter=args.trial, product_arm=product_arm) if run_d1 else None
            d2_res = verify_d2(d2_dir, trial_filter=args.trial, product_arm=product_arm, metric_filter=args.metric) if run_d2 else None

        report = {
            "version": VERSION,
            "scope": scope,
            "ok": True,
            "dataset_integrity": ds_integrity,
            "methodology_integrity": meth_integrity,
            "d1": d1_res,
            "d2": d2_res,
            "unexpected_discrepancies": 0,
        }

        if args.format == "json":
            rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
        elif args.format == "csv":
            rendered = format_csv(report)
        elif args.format == "html":
            rendered = format_html(report)
        else:
            rendered = format_text(report)

        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0

    except ReproError as err:
        payload = {"ok": False, "exit_code": err.code, "error": err.message, "detail": err.detail}
        sys.stderr.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        return err.code
    except Exception as exc:
        payload = {"ok": False, "exit_code": 1, "error": f"unexpected_error:{type(exc).__name__}:{exc}"}
        sys.stderr.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
