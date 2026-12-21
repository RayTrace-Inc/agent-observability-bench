"""D2 metrics: event classification, Wilson intervals, trial-cluster bootstrap.

All definitions here are pre-registered (prereg/criteria.md). Classification reads only
Stage B scores and truth-event metadata; it never sees which product was scored.
"""
from __future__ import annotations

import math
import random
from collections import defaultdict
from typing import Any

STRICT_FILE_OK = ("confirmed", "confirmed", "confirmed_single_owner")


def _dims(ev: dict[str, Any]) -> tuple[str, str, str]:
    return ev["existence"], ev["operation"], ev["ownership_certainty"]


def classify(truth_event: dict[str, Any], score: dict[str, Any]) -> dict[str, Any]:
    """Return one classified row for a truth event.

    Process events
      failing (truth exit != 0):
        tp_strict  score == confirmed (exact exit, correct call, transcript-linked, exact pid/start)
        tp_exit    reported the exact failing exit, attribution incomplete (partial with product_exit == truth)
        fn_wrong   contradictory (wrong exit, wrong call, wrong pid ...)
        fn_absent  absent, or partial with no exit code
      healthy (truth exit == 0):
        fp         contradictory (claimed a failure / wrong exit / false error flag / wrong attribution)
        tn         anything else; `visible` marks confirmed
    File events
      mutation (op != noop):
        tp_strict  every dimension confirmed incl. single owner (both halves for transient)
        tp_effect  existence + operation confirmed, ownership not single-owner
        fn_wrong   any dimension contradictory
        fn_absent  otherwise
      noop:
        fp  mutation claimed on the unchanged path, else tn
    """
    kind = truth_event["kind"]
    meta = truth_event.get("meta") or {}
    row = {"event_id": truth_event["event_id"], "kind": kind, "family": truth_event.get("family"),
           "role": truth_event.get("role"), "scenario_event": bool(meta.get("scenario_event")),
           "post_claude_exit": meta.get("post_claude_exit"), "meta": meta}
    if kind == "process":
        failing = int(truth_event["truth"]["exit_code"]) != 0
        s = score["score"]
        row["polarity"] = "failing" if failing else "healthy"
        if failing:
            if s == "confirmed":
                row["outcome"] = "tp_strict"
            elif s == "partial" and score.get("product_exit") == truth_event["truth"]["exit_code"]:
                row["outcome"] = "tp_exit"
            elif s == "contradictory":
                row["outcome"] = "fn_wrong"
            else:
                row["outcome"] = "fn_absent"
        else:
            row["outcome"] = "fp" if s == "contradictory" else "tn"
            row["visible"] = s == "confirmed"
        return row
    op = truth_event["truth"]["op_class"]
    if op == "noop":
        row["polarity"] = "unchanged"
        row["outcome"] = "fp" if score.get("score") == "contradictory" else "tn"
        return row
    row["polarity"] = "mutation"
    parts = [score["transient_write"], score["transient_delete"]] if op == "transient" else [score]
    dims = [_dims(p) for p in parts]
    # rev 4 (R11): operation visibility is scored apart from ownership. Visible = existence and
    # operation confirmed (both halves for transient), whatever the ownership verdict was.
    row["operation_visible"] = all(d[0] == "confirmed" and d[1] == "confirmed" for d in dims)
    owners = [d[2] for d in dims]
    row["ownership"] = next((o for o in ("contradictory", "absent", "unattributed", "ambiguous_candidate") if o in owners),
                            "confirmed_single_owner")
    if any("contradictory" in d for d in dims):
        row["outcome"] = "fn_wrong"
    elif all(d == STRICT_FILE_OK for d in dims):
        row["outcome"] = "tp_strict"
    elif all(d[0] == "confirmed" and d[1] == "confirmed" for d in dims):
        row["outcome"] = "tp_effect"
    else:
        row["outcome"] = "fn_absent"
    return row


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float | None, float | None]:
    if n == 0:
        return None, None
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return max(0.0, centre - half), min(1.0, centre + half)


def _rate(rows: list[dict[str, Any]], num: set[str], den_pol: set[str]) -> dict[str, Any]:
    den = [r for r in rows if r["polarity"] in den_pol]
    k = sum(1 for r in den if r["outcome"] in num)
    lo, hi = wilson(k, len(den))
    return {"k": k, "n": len(den), "rate": (k / len(den)) if den else None, "wilson95": [lo, hi]}


def _count(rows: list[dict[str, Any]], pol: str, pred: Any) -> dict[str, Any]:
    den = [r for r in rows if r["polarity"] == pol]
    k = sum(1 for r in den if pred(r))
    lo, hi = wilson(k, len(den))
    return {"k": k, "n": len(den), "rate": (k / len(den)) if den else None, "wilson95": [lo, hi]}


def _tally(items: Any) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for x in items:
        out[x] += 1
    return dict(out)


def cluster_bootstrap(trials: list[list[dict[str, Any]]], num: set[str], den_pol: set[str],
                      reps: int = 2000, seed: int = 0) -> list[float | None]:
    """95% percentile interval resampling whole trials (events within a trial are correlated)."""
    rng = random.Random(seed)
    if not trials:
        return [None, None]
    stats = []
    for _ in range(reps):
        k = n = 0
        for _i in range(len(trials)):
            t = trials[rng.randrange(len(trials))]
            for r in t:
                if r["polarity"] in den_pol:
                    n += 1
                    k += r["outcome"] in num
        if n:
            stats.append(k / n)
    if not stats:
        return [None, None]
    stats.sort()
    return [stats[int(0.025 * (len(stats) - 1))], stats[int(0.975 * (len(stats) - 1))]]


def summarize(trial_rows: dict[str, list[dict[str, Any]]], phantoms: dict[str, dict[str, int]]) -> dict[str, Any]:
    """trial_rows: trial_id -> classified rows (one arm). phantoms: trial_id -> {process, file}."""
    rows = [r for rs in trial_rows.values() for r in rs]
    scen = [r for r in rows if r["scenario_event"]]
    aux = [r for r in rows if not r["scenario_event"]]
    trials = list(trial_rows.values())
    scen_trials = [[r for r in t if r["scenario_event"]] for t in trials]
    out: dict[str, Any] = {
        "trials": len(trial_rows),
        "primary": {
            "P1_failure_sensitivity_strict": {**_rate(scen, {"tp_strict"}, {"failing"}),
                                              "cluster95": cluster_bootstrap(scen_trials, {"tp_strict"}, {"failing"})},
            "P2_false_positive_rate": {**_rate(scen + aux, {"fp"}, {"healthy", "unchanged"}),
                                       "cluster95": cluster_bootstrap(trials, {"fp"}, {"healthy", "unchanged"})},
            "P2_phantom_claims_total": {"process": sum(p.get("process", 0) for p in phantoms.values()),
                                        "file": sum(p.get("file", 0) for p in phantoms.values()),
                                        "trials_with_any": sum(1 for p in phantoms.values() if p.get("process") or p.get("file"))},
            "P3_post_exit_sensitivity_strict": _rate([r for r in scen if r["post_claude_exit"] is True], {"tp_strict"}, {"failing"}),
        },
        "secondary": {
            "failure_sensitivity_lenient": _rate(scen, {"tp_strict", "tp_exit"}, {"failing"}),
            "false_negative_absent": _rate(scen, {"fn_absent"}, {"failing"}),
            "false_negative_wrong": _rate(scen, {"fn_wrong"}, {"failing"}),
            "healthy_visibility": {"k": sum(1 for r in scen if r["polarity"] == "healthy" and r.get("visible")),
                                   "n": sum(1 for r in scen if r["polarity"] == "healthy")},
            "file_mutation_detection_strict": _rate(scen, {"tp_strict"}, {"mutation"}),
            "file_mutation_detection_effect": _rate(scen, {"tp_strict", "tp_effect"}, {"mutation"}),
            "aux_false_failure_rate": _rate(aux, {"fp"}, {"healthy"}),
            # rev 4 (R11)
            "file_operation_visibility": _count(scen, "mutation", lambda r: r.get("operation_visible")),
            "file_ownership_when_visible": dict(sorted(
                _tally(r["ownership"] for r in scen if r["polarity"] == "mutation" and r.get("operation_visible")).items())),
        },
        "by_family": {},
        "by_file_op": {},
    }
    fam: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in scen:
        fam[r["family"]].append(r)
    for f, rs in sorted(fam.items()):
        out["by_family"][f] = {"sensitivity_strict": _rate(rs, {"tp_strict"}, {"failing", "mutation"}),
                               "false_positive": _rate(rs, {"fp"}, {"healthy", "unchanged"})}
    ops: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in scen:
        if r["kind"] == "file":
            ops[r["meta"].get("op")].append(r)
    for op, rs in sorted(ops.items()):
        out["by_file_op"][op] = {"strict": _rate(rs, {"tp_strict"}, {"mutation"}), "fp": _rate(rs, {"fp"}, {"unchanged"})}
    return out
