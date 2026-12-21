"""Read-only counterfactual reanalysis of the D2-1 pilot under revision 5 (R10, R11, R12, R13).

Nothing committed is rewritten. Inputs are re-verified against their commitments first; outputs
go only to reports/rev5-pilot-reanalysis/ (the revision 4 report in reports/rev4-pilot-reanalysis/
is kept as issued). The pilot stays scored under revision 2.

For every trial the current claims and truth are built from the sealed evidence, then scored
with each fix switched on alone, all on, and all off. All-off must reproduce the
committed revision 2 verdicts exactly; otherwise the reanalysis stops. Each changed verdict is
attributed to the fix (or fixes) that change it when switched on alone.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from d2 import adjudicator, claims, metrics, pipeline, prereg, seal, truth  # noqa: E402

OUT = ROOT / "reports" / "rev5-pilot-reanalysis"
FIXES = ("R10", "R11", "R12", "R13")
SCOPE = "pilot"


def _verdict(ev: dict[str, Any]) -> Any:
    return pipeline._verdict(ev)


def ablate(c: dict[str, Any], t: dict[str, Any], on: set[str]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Revision 4 claims/truth with only the fixes in `on` kept."""
    c = copy.deepcopy(c)
    t = copy.deepcopy(t)
    if "R10" not in on:
        for p in c["process_records"]:
            for f in p.get("identity_from_record") or []:
                p[f] = None
            for f in p.get("identity_reconciled") or []:
                p[f] = None
                if f == "attributed_call_id":
                    p["attributed_call_command"] = None
    if "R11" not in on:
        for f in c["file_records"]:
            f["dest_path"] = f["source_path"] = None
        for e in t["events"]:
            e["match"].pop("source_path", None)
    if "R12" not in on:
        t.pop("workload_window", None)
    if "R13" not in on:
        for e in t["events"]:
            e["rubric"].pop("consolidated_transient", None)
    return c, t


def _real(ptrs: dict[str, str], opaque: Any) -> Any:
    return ptrs.get(opaque, opaque) if opaque else None


def _pointers(ev: dict[str, Any]) -> list[str]:
    if "score" in ev:
        return [ev.get("pointer")]
    if "transient_write" in ev:
        return [ev["transient_write"].get("pointer"), ev["transient_delete"].get("pointer")]
    return [ev.get("pointer")]


def _note(ev: dict[str, Any]) -> Any:
    if "score" in ev:
        return ev.get("note")
    if "transient_write" in ev:
        return {k: {**ev[k]["notes"], **({"side_evidence": ev[k]["side_evidence"]} if ev[k].get("side_evidence") else {})}
                for k in ("transient_write", "transient_delete")}
    return ev.get("notes")


def run() -> dict[str, Any]:
    pipeline.verify_claims(SCOPE)    # committed claims untouched
    pipeline.verify_primary(SCOPE)   # committed primary scores and truth bundles untouched
    committed = json.loads((pipeline.SCORING / SCOPE / "primary_scores.json").read_text())
    rows = {r["trial_id"]: r for r in prereg.load_schedule()}
    trials: dict[str, Any] = {}
    changes: list[dict[str, Any]] = []
    per_arm: dict[str, dict[str, dict[str, Any]]] = {"original": {}, "corrected": {}}

    for a in pipeline._attempts(SCOPE):
        tid, arm = a["trial_id"], a["arm"]
        art = Path(a["artifact_dir"])
        old_ptrs = json.loads(seal.decrypt((seal.SEALED / "pointers" / f"{tid}.bin").read_bytes()))
        c4, ptrs4 = claims.normalize(art, arm, revision=4)
        t4 = truth.build_truth(pipeline.SCORING / SCOPE / "truth_raw" / tid, prereg.open_plan(tid), host_workspace="/workspace")
        t2 = json.loads((pipeline.SCORING / SCOPE / "truth" / f"{tid}.json").read_text())
        orig = committed[tid]
        entry: dict[str, Any] = {"arm": arm, "provider": rows[tid]["provider"], "inclusion_rev2": orig["inclusion"],
                                 "truth_valid_rev2": bool(t2.get("valid")), "truth_valid_rev4": bool(t4.get("valid")),
                                 "truth_reasons_rev4": t4.get("reasons")}
        if orig["inclusion"] == "scored":
            # Truth events must be the committed ones; revisions 4-5 only add the window, rename source and R13 rubric flag.
            strip = lambda evs: [{**e, "match": {k: v for k, v in e["match"].items() if k != "source_path"},
                                  "rubric": {k: v for k, v in e["rubric"].items() if k != "consolidated_transient"}} for e in evs]
            if strip(t4["events"]) != t2["events"]:
                raise ValueError(f"{tid}: rebuilt truth events differ from the committed bundle")
        # Same rule as revision 2 except that truth validity is the revision 3/4 rebuild (R8, R9).
        scorable = entry["truth_valid_rev4"] and c4.get("export_usable") and a.get("teardown_ok")
        if not scorable:
            entry["note"] = "not scorable under revision 5 either"
            trials[tid] = entry
            continue
        runs = {}
        for name, on in [("off", set()), ("R10", {"R10"}), ("R11", {"R11"}), ("R12", {"R12"}), ("R13", {"R13"}), ("all", set(FIXES))]:
            cc, tt = ablate(c4, t4, on)
            runs[name] = adjudicator.adjudicate(cc, tt)
        if orig["inclusion"] == "scored":
            off = {e: _verdict(v) for e, v in runs["off"]["events"].items()}
            ref = {e: _verdict(v) for e, v in orig["events"].items()}
            same_ph = all(sorted(_real(old_ptrs, x.get("pointer")) for x in orig["phantoms"][k])
                          == sorted(_real(ptrs4, x.get("pointer")) for x in runs["off"]["phantoms"][k]) for k in ("process", "file"))
            if off != ref or not same_ph:
                raise ValueError(f"{tid}: current code with every fix off does not reproduce the committed verdicts")
        base = orig["events"] if orig["inclusion"] == "scored" else runs["off"]["events"]
        base_src = "committed revision 2" if orig["inclusion"] == "scored" else f"not scored under revision 2 ({orig['inclusion']}); revision 3 validity, all fixes off"
        full = runs["all"]
        for eid, ev in full["events"].items():
            before, after = _verdict(base[eid]), _verdict(ev)
            if before == after:
                continue
            by = [f for f in FIXES if _verdict(runs[f]["events"][eid]) == after] or \
                 [f for f in FIXES if _verdict(runs[f]["events"][eid]) != before]
            bptrs = old_ptrs if orig["inclusion"] == "scored" else ptrs4
            changes.append({"trial": tid, "arm": arm, "event": eid, "baseline": base_src,
                            "original": before, "corrected": after, "fixes": by,
                            "original_reason": _note(base[eid]), "corrected_reason": _note(ev),
                            "original_evidence": [_real(bptrs, p) for p in _pointers(base[eid]) if p],
                            "corrected_evidence": [_real(ptrs4, p) for p in _pointers(ev) if p]})
        ph_before = orig.get("phantoms") if orig["inclusion"] == "scored" else runs["off"]["phantoms"]
        bptrs = old_ptrs if orig["inclusion"] == "scored" else ptrs4
        for kind in ("process", "file"):
            b = [_real(bptrs, x.get("pointer")) for x in ph_before[kind]]
            n = [_real(ptrs4, x.get("pointer")) for x in full["phantoms"][kind]]
            for p in sorted(set(b) - set(n)):
                by = [f for f in FIXES if p not in {_real(ptrs4, x.get("pointer")) for x in runs[f]["phantoms"][kind]}]
                changes.append({"trial": tid, "arm": arm, "event": f"phantom:{kind}", "baseline": base_src,
                                "original": "phantom", "corrected": "not a phantom", "fixes": by,
                                "original_reason": "claimed mutation under lab-out/ on a path no event mutated",
                                "corrected_reason": _setup_reason(full, ptrs4, p),
                                "original_evidence": [p], "corrected_evidence": [p]})
            for p in sorted(set(n) - set(b)):
                changes.append({"trial": tid, "arm": arm, "event": f"phantom:{kind}", "baseline": base_src,
                                "original": "not a phantom", "corrected": "phantom", "fixes": list(FIXES),
                                "original_reason": None, "corrected_reason": "claimed mutation on a path no event mutated",
                                "original_evidence": [], "corrected_evidence": [p]})
        win = full.get("workload_window") or {}
        entry["workload_window"] = {
            "start_ns": win.get("start_ns"), "untimed": win.get("untimed"),
            "setup_time_records": {k: [{**x, "pointer": _real(ptrs4, x.get("pointer"))} for x in v]
                                   for k, v in (win.get("setup_time_records") or {}).items()}}
        entry["reconciled_process_records"] = [
            {"pointer": ptrs4.get(p["pointer"]), "pid": p.get("pid"), "process_start_ns": p.get("process_start_ns"),
             "from_record": p.get("identity_from_record"), "reconciled": p.get("identity_reconciled"),
             "values": {k: p.get(k) for k in (p.get("identity_reconciled") or [])},
             # the other records of the same lifetime that carry the copied values
             "same_lifetime_sources": [
                 {"pointer": ptrs4.get(q["pointer"]), "argv0": (q.get("argv") or [None])[0], "exit_code": q.get("exit_code"),
                  "attributed_call_id": q.get("attributed_call_id")}
                 for q in c4["process_records"]
                 if q is not p and (q.get("pid"), q.get("process_start_ns")) == (p.get("pid"), p.get("process_start_ns"))
                 and not q.get("identity_reconciled")]}
            for p in c4["process_records"] if p.get("identity_reconciled")]
        entry["two_ended_file_records"] = [
            {"pointer": ptrs4.get(f["pointer"]), "path": f.get("path"), "source_path": f.get("source_path"),
             "dest_path": f.get("dest_path"), "effect": f.get("effect"), "certainty": f.get("certainty")}
            for f in c4["file_records"] if f.get("dest_path") or f.get("source_path")]
        entry["consolidated_transient_records"] = [
            {"pointer": ptrs4.get(f["pointer"]), "path": f.get("path"), "effect": f.get("effect"), "certainty": f.get("certainty"),
             "candidate_pids": f.get("candidate_pids"), "sha256": f.get("sha256"),
             "write": adjudicator.transient_side_evidence(f, "write"), "delete": adjudicator.transient_side_evidence(f, "delete")}
            for f in c4["file_records"] if adjudicator.is_consolidated_transient(f)]
        entry["scored_in"] = "both" if orig["inclusion"] == "scored" else "corrected_only"
        trials[tid] = entry
        rows_orig = [metrics.classify(ev, base[ev["event_id"]]) for ev in t4["events"]]
        rows_new = [metrics.classify(ev, full["events"][ev["event_id"]]) for ev in t4["events"]]
        if orig["inclusion"] == "scored":
            per_arm["original"].setdefault(arm, {})[tid] = (rows_orig, _ph_counts(ph_before))
            per_arm["corrected"].setdefault(arm, {})[tid] = (rows_new, _ph_counts(full["phantoms"]), entry["workload_window"])
        else:
            per_arm.setdefault("corrected_with_rev3_validity", {}).setdefault(arm, {})[tid] = (rows_new, _ph_counts(full["phantoms"]), entry["workload_window"])

    summary = {}
    for label, arms in per_arm.items():
        summary[label] = {}
        for arm, tr in sorted(arms.items()):
            s = metrics.summarize({k: v[0] for k, v in tr.items()}, {k: v[1] for k, v in tr.items()})
            if label != "original":
                setup = [x for v in tr.values() for x in (v[2].get("setup_time_records") or {}).get("file", [])]
                s["setup_time_file_records"] = {"total": len(setup), "mutation_claimed": sum(1 for x in setup if x["mutation_claimed"])}
            summary[label][arm] = s
    if "corrected_with_rev3_validity" in per_arm:
        merged: dict[str, dict[str, Any]] = {}
        for label in ("corrected", "corrected_with_rev3_validity"):
            for arm, tr in per_arm[label].items():
                merged.setdefault(arm, {}).update(tr)
        summary["corrected_all_rev3_valid"] = {
            arm: metrics.summarize({k: v[0] for k, v in tr.items()}, {k: v[1] for k, v in tr.items()}) for arm, tr in sorted(merged.items())}
        del summary["corrected_with_rev3_validity"]
    return {"scope": SCOPE, "fixes": FIXES, "trials": trials, "changes": changes, "summary": summary}


def _ph_counts(ph: dict[str, Any]) -> dict[str, int]:
    return {"process": len(ph.get("process") or []), "file": len(ph.get("file") or [])}


def _setup_reason(full: dict[str, Any], ptrs: dict[str, str], real_ptr: str) -> str:
    win = full.get("workload_window") or {}
    for x in (win.get("setup_time_records") or {}).get("file", []):
        if ptrs.get(x["pointer"]) == real_ptr:
            return (f"setup-time record: latest timestamp {x['seconds_before_window']} s before Claude main started "
                    f"(window opens at start minus the 1.0 s tolerance)")
    return "no longer a claimed mutation on an unknown path"


WHY = {
    "R10": "the same process lifetime (identical PID and start time) carries the exit code and call in another record of the same export",
    "R11": "the export's file fact names the rename destination, which the revision 2 extractor dropped",
    "R12": "the record's own timestamp is before the workload window opened (setup time)",
    "R13": "one file record carries explicit, separate syscall/watcher signals for both the write and the delete of the transient file",
}


def _fmt(v: Any) -> str:
    if isinstance(v, list):
        return "[" + ", ".join(map(str, v)) + "]"
    return str(v)


def render_md(res: dict[str, Any]) -> str:
    L = ["# D2-1 pilot: counterfactual reanalysis under revision 5", "",
         "Read-only. Committed revision 2 claims, truth bundles and primary scores were re-verified against "
         "their commitments first and are unchanged. The pilot stays scored under revision 2.", "",
         "With every revision 4 and 5 fix switched off, the current code reproduces every committed revision 2 "
         "verdict and phantom (the run stops otherwise). Each change below is attributed to the fix that "
         "produces it when switched on alone.", "",
         f"## Every changed verdict ({len(res['changes'])})", ""]
    for i, c in enumerate(res["changes"], 1):
        L += [f"### {i}. {c['trial']} · {c['arm']} · `{c['event']}`", "",
              f"* Original ({c['baseline']}): `{_fmt(c['original'])}`, reason `{_fmt(c['original_reason'])}`",
              f"* Corrected (revision 5): `{_fmt(c['corrected'])}`, reason `{_fmt(c['corrected_reason'])}`",
              f"* Fix: {', '.join(c['fixes'])}: {'; '.join(WHY[f] for f in c['fixes'])}.",
              f"* Original evidence: {', '.join('`' + p + '`' for p in c['original_evidence']) or 'none (nothing matched)'}",
              f"* Corrected evidence: {', '.join('`' + p + '`' for p in c['corrected_evidence']) or 'none (nothing in the window matched)'}", ""]
    L += ["## Per-arm endpoints", "",
          "Original = committed revision 2 (13 scored trials). Corrected = same 13 trials, revision 5. "
          "Corrected, revision 3 validity = adds D2-P10 and D2-P14, which revision 3 (R8) makes valid; D2-P13 stays invalid.", "",
          "| Arm | Set | Trials | P1 strict | P2 FP | Phantoms proc/file | P3 post-exit | File strict | File operation visible | Ownership when visible |",
          "|---|---|---|---|---|---|---|---|---|---|"]
    names = {"original": "original", "corrected": "corrected", "corrected_all_rev3_valid": "corrected, rev 3 validity"}
    for arm in sorted(res["summary"]["original"]):
        for label in ("original", "corrected", "corrected_all_rev3_valid"):
            s = res["summary"].get(label, {}).get(arm)
            if not s:
                continue
            p, sec = s["primary"], s["secondary"]
            k = lambda x: f"{x['k']}/{x['n']}"
            own = ", ".join(f"{a} {b}" for a, b in sec["file_ownership_when_visible"].items()) or "—"
            L.append(f"| {arm} | {names[label]} | {s['trials']} | {k(p['P1_failure_sensitivity_strict'])} | {k(p['P2_false_positive_rate'])} | "
                     f"{p['P2_phantom_claims_total']['process']}/{p['P2_phantom_claims_total']['file']} | {k(p['P3_post_exit_sensitivity_strict'])} | "
                     f"{k(sec['file_mutation_detection_strict'])} | {k(sec['file_operation_visibility'])} | {own} |")
    L += ["", "## Setup-time records (outside the workload window, reported, never scored)", "",
          "| Trial | Arm | Process records | File records | Closest to window (s) | File records claiming a mutation |", "|---|---|---|---|---|---|"]
    for tid, e in sorted(res["trials"].items()):
        st = ((e.get("workload_window") or {}).get("setup_time_records") or {})
        if not st:
            continue
        lead = [x["seconds_before_window"] for k in ("process", "file") for x in st.get(k, [])]
        files = "; ".join(f"`{x['path'] or '(no path)'}` {x['effect']} −{x['seconds_before_window']} s" for x in st.get("file", []) if x["mutation_claimed"])
        L.append(f"| {tid} | {e['arm']} | {len(st.get('process', []))} | {len(st.get('file', []))} | {min(lead) if lead else '—'} | {files or '—'} |")
    L += ["", "## Records changed by Stage A revision 4, and consolidated transient records (R13)", ""]
    for tid, e in sorted(res["trials"].items()):
        for r in e.get("reconciled_process_records") or []:
            L.append(f"* {tid} R10 `{r['pointer']}`: PID {r['pid']}, start {r['process_start_ns']}; from the record itself "
                     f"{_fmt(r['from_record'])}; copied from the same lifetime {r['values']}")
            for s in r["same_lifetime_sources"]:
                L.append(f"  * source `{s['pointer']}` ({s['argv0']}): exit {s['exit_code']}, call {s['attributed_call_id']}")
        for r in e.get("two_ended_file_records") or []:
            L.append(f"* {tid} R11 `{r['pointer']}`: {r['effect']} `{r['path']}` → `{r['dest_path']}` (certainty {r['certainty']})")
        for r in e.get("consolidated_transient_records") or []:
            L.append(f"* {tid} R13 `{r['pointer']}`: {r['effect']} `{r['path']}` (certainty {r['certainty']}, candidates {r['candidate_pids']}); "
                     f"write signals {r['write']}, delete signals {r['delete']}; contents never observed (no hash)")
    L += ["", "## Not scorable", ""]
    for tid, e in sorted(res["trials"].items()):
        if e.get("note"):
            L.append(f"* {tid} ({e['arm']}): {e['note']}; truth reasons {e['truth_reasons_rev4']}")
    return "\n".join(L) + "\n"


def main() -> int:
    res = run()
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "reanalysis.json").write_text(json.dumps(res, indent=1, sort_keys=True, default=str) + "\n")
    (OUT / "CHANGES.md").write_text(render_md(res))
    print(json.dumps({"changes": len(res["changes"]), "trials": len(res["trials"])}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
