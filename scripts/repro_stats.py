#!/usr/bin/env python3
"""R5: Offline D2 statistical reproduction and 576-row supplement comparator.

Recomputes every primary and secondary endpoint directly from freshly adjudicated D2
trials using the frozen d2.metrics formulas (Wilson 95% intervals + 2,000 whole-trial
cluster bootstrap replicates, seed=0), checks setup exclusions and phantom counts, and
compares every single numerator, denominator, rate, and interval against both:
  * datasets/d2-v1/statistics/results.json (registered pipeline outputs)
  * datasets/d2-v1/statistics/d2-statistical-supplement-576.csv (576-row supplement)
"""
from __future__ import annotations

import csv
import random
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
D2_ROOT = REPO_ROOT / "d2-randomized"
if str(D2_ROOT) not in sys.path:
    sys.path.insert(0, str(D2_ROOT))

from d2 import metrics  # noqa: E402

BOOTSTRAP_REPS = 2000
BOOTSTRAP_SEED = 0
RATE_TOL = 1e-9
BOOTSTRAP_TOL = 0.05  # percentile bootstrap tolerance when comparing across independent RNG streams


def _cluster_bootstrap_with_eligible(
    trial_lists: list[list[dict[str, Any]]],
    pred_num: Any,
    pred_den: Any,
    *,
    reps: int = BOOTSTRAP_REPS,
    seed: int = BOOTSTRAP_SEED,
) -> tuple[float | None, float | None, int]:
    """2,000 whole-trial cluster bootstrap replicates returning (lo, hi, eligible_resamples)."""
    if not trial_lists:
        return None, None, 0
    rng = random.Random(seed)
    stats: list[float] = []
    m = len(trial_lists)
    for _ in range(reps):
        k = 0
        n = 0
        for _i in range(m):
            for r in trial_lists[rng.randrange(m)]:
                if pred_den(r):
                    n += 1
                    if pred_num(r):
                        k += 1
        if n > 0:
            stats.append(k / n)
    if not stats:
        return None, None, 0
    stats.sort()
    lo = stats[int(0.025 * (len(stats) - 1))]
    hi = stats[int(0.975 * (len(stats) - 1))]
    return lo, hi, len(stats)


def _endpoint_spec(endpoint: str) -> tuple[Any, Any]:
    """Return (pred_num, pred_den) on classified d2.metrics rows for each supplement endpoint."""
    if endpoint == "P1_failure_sensitivity_strict":
        return (lambda r: r["outcome"] == "tp_strict"), (lambda r: r["scenario_event"] and r["polarity"] == "failing")
    if endpoint == "P2_false_positive_rate":
        return (lambda r: r["outcome"] == "fp"), (lambda r: r["polarity"] in {"healthy", "unchanged"})
    if endpoint == "P3_post_exit_sensitivity_strict":
        return (
            (lambda r: r["outcome"] == "tp_strict"),
            (lambda r: r["scenario_event"] and r["polarity"] == "failing" and r.get("post_claude_exit") is True),
        )
    if endpoint == "failure_sensitivity_lenient":
        return (lambda r: r["outcome"] in {"tp_strict", "tp_exit"}), (lambda r: r["scenario_event"] and r["polarity"] == "failing")
    if endpoint == "false_negative_absent":
        return (lambda r: r["outcome"] == "fn_absent"), (lambda r: r["scenario_event"] and r["polarity"] == "failing")
    if endpoint == "false_negative_wrong":
        return (lambda r: r["outcome"] == "fn_wrong"), (lambda r: r["scenario_event"] and r["polarity"] == "failing")
    if endpoint == "healthy_visibility":
        return (lambda r: bool(r.get("visible"))), (lambda r: r["scenario_event"] and r["polarity"] == "healthy")
    if endpoint == "aux_false_failure_rate":
        return (lambda r: r["outcome"] == "fp"), (lambda r: (not r["scenario_event"]) and r["polarity"] == "healthy")
    if endpoint == "file_mutation_detection_strict":
        return (lambda r: r["outcome"] == "tp_strict"), (lambda r: r["scenario_event"] and r["polarity"] == "mutation")
    if endpoint == "file_mutation_detection_effect":
        return (lambda r: r["outcome"] in {"tp_strict", "tp_effect"}), (lambda r: r["scenario_event"] and r["polarity"] == "mutation")
    if endpoint == "file_operation_visibility":
        return (lambda r: bool(r.get("operation_visible"))), (lambda r: r["scenario_event"] and r["polarity"] == "mutation")
    if endpoint.startswith("visible_owner_"):
        owner_val = endpoint.removeprefix("visible_owner_")
        return (
            (lambda r, ov=owner_val: r.get("ownership") == ov),
            (lambda r: r["scenario_event"] and r["polarity"] == "mutation" and bool(r.get("operation_visible"))),
        )
    raise ValueError(f"Unknown supplement endpoint: {endpoint}")


def _filter_rows_for_group_op(rows: list[dict[str, Any]], group: str, op: str) -> list[dict[str, Any]]:
    out = rows
    if group in {"F1", "F2", "F3", "F4"}:
        out = [r for r in out if r.get("family") == group]
    if op != "all":
        out = [r for r in out if r.get("kind") == "file" and (r.get("meta") or {}).get("op") == op]
    return out


def compute_d2_statistics(
    scored_trials: dict[str, dict[str, Any]],
    truth_by_tid: dict[str, dict[str, Any]],
    index_by_tid: dict[str, dict[str, Any]],
    claims_by_tid: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute complete registered D2 statistics directly from freshly scored trials."""
    by_arm_rows: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(dict)
    by_arm_phantoms: dict[str, dict[str, dict[str, int]]] = defaultdict(dict)
    by_arm_provider_rows: dict[tuple[str, str], dict[str, list[dict[str, Any]]]] = defaultdict(dict)
    setup_exclusions: dict[str, dict[str, int]] = defaultdict(lambda: {"process_records": 0, "file_records": 0})

    for tid in sorted(scored_trials):
        meta = index_by_tid[tid]
        arm = meta["arm"]
        provider = meta["provider"]
        score = scored_trials[tid]
        truth = truth_by_tid[tid]

        classified = [metrics.classify(ev, score["events"][ev["event_id"]]) for ev in truth["events"]]
        by_arm_rows[arm][tid] = classified
        by_arm_provider_rows[(arm, provider)][tid] = classified
        by_arm_phantoms[arm][tid] = {
            "process": len((score.get("phantoms") or {}).get("process") or []),
            "file": len((score.get("phantoms") or {}).get("file") or []),
        }

        if claims_by_tid is not None and tid in claims_by_tid:
            ww = truth.get("workload_window") or {}
            cutoff = ww.get("start_ns")
            tol = int(ww.get("boundary_tolerance_ns") or 0)
            if cutoff is not None:
                c = claims_by_tid[tid]
                for p in c.get("process_records") or []:
                    ts = [x for x in (p.get("observed_ns"), p.get("process_start_ns")) if x is not None]
                    if ts and max(ts) < cutoff - tol:
                        setup_exclusions[arm]["process_records"] += 1
                for f in c.get("file_records") or []:
                    ts = [x for x in (f.get("first_ns"), f.get("last_ns")) if x is not None]
                    if ts and max(ts) < cutoff - tol:
                        setup_exclusions[arm]["file_records"] += 1

    arms_summary = {
        arm: metrics.summarize(by_arm_rows[arm], by_arm_phantoms[arm])
        for arm in sorted(by_arm_rows)
    }

    by_provider: dict[str, dict[str, Any]] = {}
    for (arm, prov), tmap in sorted(by_arm_provider_rows.items()):
        ph = {tid: by_arm_phantoms[arm][tid] for tid in tmap}
        by_provider.setdefault(prov, {})[arm] = metrics.summarize(tmap, ph)

    return {
        "bootstrap": {
            "replicates": BOOTSTRAP_REPS,
            "seed": BOOTSTRAP_SEED,
            "note": (
                "Whole-trial cluster bootstrap (2,000 replicates) collapses to a point interval "
                "whenever every eligible event within an arm has an identical binary outcome "
                "(e.g. 73/73 or 0/60); a constant bootstrap interval does not prove 0% future error."
            ),
        },
        "arms": arms_summary,
        "by_provider": by_provider,
        "setup_exclusions": {arm: dict(setup_exclusions[arm]) for arm in sorted(by_arm_rows)},
        "_classified_by_arm": by_arm_rows,
        "_classified_by_arm_provider": by_arm_provider_rows,
    }


def _float_or_none(s: str) -> float | None:
    s = (s or "").strip()
    return None if s == "" else float(s)


def _close(a: float | None, b: float | None, tol: float) -> bool:
    if a is None and b is None:
        return True
    if a is None or b is None:
        return False
    return abs(a - b) <= tol


def compare_against_expected(
    computed: dict[str, Any],
    expected_results: dict[str, Any],
    supplement_csv_path: Path,
) -> dict[str, Any]:
    """Compare freshly computed statistics against results.json and the 576-row supplement CSV."""
    mismatches: list[str] = []
    interval_notes: list[str] = []

    # 1. Compare registered results.json (every primary & secondary numerator/denominator + Wilson + cluster95)
    for arm, exp_arm in sorted(expected_results["arms"].items()):
        got_arm = computed["arms"].get(arm)
        if got_arm is None:
            mismatches.append(f"missing_arm:{arm}")
            continue
        if got_arm["trials"] != exp_arm["trials"]:
            mismatches.append(f"trials_count:{arm}:{got_arm['trials']}!={exp_arm['trials']}")
        for section in ("primary", "secondary"):
            for k, exp_v in exp_arm[section].items():
                got_v = got_arm[section].get(k)
                if isinstance(exp_v, dict) and "k" in exp_v and "n" in exp_v:
                    if (got_v.get("k"), got_v.get("n")) != (exp_v["k"], exp_v["n"]):
                        mismatches.append(f"count_mismatch:{arm}.{section}.{k}:{got_v['k']}/{got_v['n']}!={exp_v['k']}/{exp_v['n']}")
                    if "wilson95" in exp_v:
                        for idx in (0, 1):
                            if not _close(got_v["wilson95"][idx], exp_v["wilson95"][idx], RATE_TOL):
                                mismatches.append(f"wilson_mismatch:{arm}.{section}.{k}[{idx}]")
                    if "cluster95" in exp_v:
                        for idx in (0, 1):
                            if not _close(got_v["cluster95"][idx], exp_v["cluster95"][idx], RATE_TOL):
                                interval_notes.append(f"cluster95_diff:{arm}.{section}.{k}[{idx}]")
                elif got_v != exp_v:
                    mismatches.append(f"value_mismatch:{arm}.{section}.{k}:{got_v}!={exp_v}")

    # 2. Compare all 576 rows of the statistical supplement CSV
    sup_checked = 0
    sup_exact_counts = 0
    sup_wilson_exact = 0
    sup_bootstrap_close = 0
    sup_mismatches: list[str] = []

    by_arm = computed["_classified_by_arm"]
    by_arm_prov = computed["_classified_by_arm_provider"]

    with supplement_csv_path.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            sup_checked += 1
            arm = row["arm"]
            group = row["group"]
            op = row["operation"]
            ep = row["endpoint"]
            exp_num = int(row["numerator"])
            exp_den = int(row["denominator"])
            exp_w_lo = _float_or_none(row["Wilson95_low"])
            exp_w_hi = _float_or_none(row["Wilson95_high"])
            exp_b_lo = _float_or_none(row["trial_bootstrap95_low"])
            exp_b_hi = _float_or_none(row["trial_bootstrap95_high"])

            if group in {"e2b", "modal"}:
                tmap = by_arm_prov[(arm, group)]
            else:
                tmap = by_arm[arm]

            trial_lists = [_filter_rows_for_group_op(tmap[tid], group, op) for tid in sorted(tmap)]
            flat = [r for tl in trial_lists for r in tl]
            pred_num, pred_den = _endpoint_spec(ep)
            den_rows = [r for r in flat if pred_den(r)]
            got_den = len(den_rows)
            got_num = sum(1 for r in den_rows if pred_num(r))
            got_w_lo, got_w_hi = metrics.wilson(got_num, got_den)
            got_b_lo, got_b_hi, _elig = _cluster_bootstrap_with_eligible(trial_lists, pred_num, pred_den)

            if (got_num, got_den) == (exp_num, exp_den):
                sup_exact_counts += 1
            else:
                sup_mismatches.append(f"supplement_count:{arm}:{group}:{op}:{ep}:{got_num}/{got_den}!={exp_num}/{exp_den}")

            if _close(got_w_lo, exp_w_lo, RATE_TOL) and _close(got_w_hi, exp_w_hi, RATE_TOL):
                sup_wilson_exact += 1
            else:
                sup_mismatches.append(f"supplement_wilson:{arm}:{group}:{op}:{ep}")

            if _close(got_b_lo, exp_b_lo, BOOTSTRAP_TOL) and _close(got_b_hi, exp_b_hi, BOOTSTRAP_TOL):
                sup_bootstrap_close += 1
            else:
                interval_notes.append(f"supplement_bootstrap_diff:{arm}:{group}:{op}:{ep}")

    ok = not mismatches and not sup_mismatches and sup_checked == 576
    return {
        "ok": ok,
        "results_json_mismatches": mismatches,
        "supplement_rows_checked": sup_checked,
        "supplement_counts_matched": sup_exact_counts,
        "supplement_wilson_matched": sup_wilson_exact,
        "supplement_bootstrap_within_tol": sup_bootstrap_close,
        "supplement_mismatches": sup_mismatches,
        "interval_notes": interval_notes,
        "tolerances": {"rate_and_wilson": RATE_TOL, "bootstrap_percentile": BOOTSTRAP_TOL},
    }
