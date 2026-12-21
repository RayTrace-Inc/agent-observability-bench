"""D2 scoring pipeline. Each step refuses to run out of order.

  claims  <scope>    Stage A for every completed attempt; commit claims hashes
  truth   <scope>    unseal truth-side files (needs claims_committed); build truth bundles
  primary <scope>    Stage B for every trial; commit primary score hash
  codex-packet main  stratified 6/cell sample of valid trials; coded claims + truth only
  codex-commit main <results.json>
  report  <scope>    per-arm metrics (pilot: after primary; main: only after codex_committed)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import shutil
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from d2 import adjudicator, claims, metrics, prereg, seal, truth  # noqa: E402

SCORING = ROOT / "scoring"
ATTEMPTS = ROOT / "ledger" / "d2_attempts.jsonl"


def _sha_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _ledger(scope: str) -> list[dict[str, Any]]:
    """Every attempt in scope, whatever happened to it (crashes and teardown failures included)."""
    stages = {"pilot": {"pilot"}, "main": {"main", "replacement"}}[scope]
    rows = [json.loads(l) for l in ATTEMPTS.read_text().splitlines() if l.strip()] if ATTEMPTS.exists() else []
    return [r for r in rows if r.get("stage") in stages]


def _attempts(scope: str) -> list[dict[str, Any]]:
    """Attempts that produced artifacts to score (execution completed)."""
    return [r for r in _ledger(scope) if r.get("execution_status") == "completed"]


def _phase_digests(phase: str, scope: str) -> dict[str, str]:
    rows = [json.loads(l) for l in seal.PHASE_LOG.read_text().splitlines() if l.strip()] if seal.PHASE_LOG.exists() else []
    rec = next((r for r in rows if r["phase"] == phase and r.get("scope") == scope), None)
    if rec is None:
        raise PermissionError(f"blocked: phase {phase!r} has not been committed for {scope}")
    return rec["digests"]


def _check_set(label: str, committed: dict[str, str], present: dict[str, Path]) -> None:
    """Reject modified, missing or unexpected evidence against a committed digest set."""
    missing = sorted(set(committed) - set(present))
    unexpected = sorted(set(present) - set(committed))
    if missing:
        raise ValueError(f"{label}: missing committed evidence {missing}")
    if unexpected:
        raise ValueError(f"{label}: unexpected evidence not in commitment {unexpected}")
    modified = sorted(k for k, path in present.items() if _sha_file(path) != committed[k])
    if modified:
        raise ValueError(f"{label}: modified after commitment (hash mismatch) {modified}")


def verify_claims(scope: str) -> None:
    committed = _phase_digests("claims_committed", scope)
    expected = {a["trial_id"] for a in _attempts(scope)}
    if expected != set(committed):
        raise ValueError(f"claims: ledger attempts differ from commitment "
                         f"(missing {sorted(expected - set(committed))}, unexpected {sorted(set(committed) - expected)})")
    cdir = SCORING / scope / "claims"
    present = {f.stem: f for f in cdir.glob("*.json")} if cdir.is_dir() else {}
    _check_set("claims", committed, present)


def verify_primary(scope: str) -> None:
    """Primary commitment covers primary_scores.json AND every truth bundle it was scored against."""
    committed = _phase_digests("primary_committed", scope)
    present = {"primary_scores.json": SCORING / scope / "primary_scores.json"}
    tdir = SCORING / scope / "truth"
    for f in (tdir.glob("*.json") if tdir.is_dir() else []):
        present[f"truth/{f.name}"] = f
    present = {k: v for k, v in present.items() if v.exists()}
    try:
        _check_set("primary", committed, present)
    except ValueError as exc:
        kind = "truth" if "truth/" in str(exc) else "primary"
        raise ValueError(f"{kind} evidence rejected: {exc}") from None


def step_claims(scope: str) -> None:
    out = SCORING / scope / "claims"
    out.mkdir(parents=True, exist_ok=True)
    ptr_dir = seal.SEALED / "pointers"
    ptr_dir.mkdir(mode=0o700, exist_ok=True)
    digests = {}
    for a in _attempts(scope):
        art = Path(a["artifact_dir"])
        c, ptrs = claims.normalize(art, a["arm"])
        digests[a["trial_id"]] = claims.write_claims(out / f"{a['trial_id']}.json", c)
        (ptr_dir / f"{a['trial_id']}.bin").write_bytes(seal.encrypt(json.dumps(ptrs).encode()))
    rec = seal.commit_phase("claims_committed", scope, digests, note="Stage A claims, opaque pointers")
    print(json.dumps({k: rec[k] for k in ("phase", "scope", "count", "digest_of_digests")}))


def step_truth(scope: str) -> None:
    verify_claims(scope)
    out = SCORING / scope / "truth"
    raw_root = SCORING / scope / "truth_raw"
    out.mkdir(parents=True, exist_ok=True)
    for a in _attempts(scope):
        art = Path(a["artifact_dir"])
        dest = raw_root / a["trial_id"]
        seal.unseal_files(art, dest, scope=scope, purpose="truth_bundle")
        for f in art.iterdir():  # observer reconstruction also reads these clear files
            if f.name in ("attempt_verdict.json", "run_manifest.json") and f.is_file():
                shutil.copy(f, dest / f.name)
        t = truth.build_truth(dest, prereg.open_plan(a["trial_id"]), host_workspace="/workspace")
        (out / f"{a['trial_id']}.json").write_text(json.dumps(t, indent=1, sort_keys=True))
    print(json.dumps({"truth_bundles": len(list(out.glob("*.json")))}))


def inclusion(a: dict[str, Any], c: dict[str, Any] | None, t: dict[str, Any] | None) -> str:
    """Why a ledger attempt is or is not scored. Scored needs ledger AND independent truth validity."""
    if a.get("execution_status") != "completed":
        return "crashed"
    if not a.get("teardown_ok"):
        return "teardown_failed"
    if a.get("run_validity") != "valid":
        return "ledger_invalid"
    if not t or not t.get("valid"):
        return "truth_invalid"
    if not c or not c.get("export_usable"):
        return "export_unusable"
    return "scored"


def step_primary(scope: str) -> None:
    verify_claims(scope)
    out = SCORING / scope / "primary"
    out.mkdir(parents=True, exist_ok=True)
    combined = {}
    tdir = SCORING / scope / "truth"
    for a in _attempts(scope):
        tid = a["trial_id"]
        c = json.loads((SCORING / scope / "claims" / f"{tid}.json").read_text())
        t = json.loads((tdir / f"{tid}.json").read_text())
        why = inclusion(a, c, t)
        s = adjudicator.adjudicate(c, t) if why == "scored" else {"scored": False, "reason": why, "events": {}}
        s["inclusion"] = why
        combined[tid] = s
        (out / f"{tid}.json").write_text(json.dumps(s, indent=1, sort_keys=True))
    path = SCORING / scope / "primary_scores.json"
    path.write_text(json.dumps(combined, indent=1, sort_keys=True))
    digests = {"primary_scores.json": _sha_file(path)}
    digests.update({f"truth/{f.name}": _sha_file(f) for f in tdir.glob("*.json")})
    rec = seal.commit_phase("primary_committed", scope, digests)
    print(json.dumps({k: rec[k] for k in ("phase", "scope", "count", "digest_of_digests")}))


def step_codex_packet() -> None:
    verify_claims("main")
    verify_primary("main")
    rows = {r["trial_id"]: r for r in prereg.load_schedule()}
    primary = json.loads((SCORING / "main" / "primary_scores.json").read_text())
    cells: dict[tuple[str, str], list[str]] = defaultdict(list)
    for r in rows.values():
        if r["stage"] in ("main", "replacement") and r.get("arm"):
            cells.setdefault((r["arm"], r["provider"]), [])
    for tid, s in primary.items():
        if s.get("inclusion") == "scored":
            r = rows[tid]
            cells[(r["arm"], r["provider"])].append(tid)
    short = {f"{a}/{p}": len(v) for (a, p), v in cells.items() if len(v) < prereg.CODEX_SAMPLE_PER_CELL}
    if short:
        raise ValueError(f"codex sample needs {prereg.CODEX_SAMPLE_PER_CELL} scored trials per cell; short: {short}")
    rng = random.Random(prereg.codex_sample_seed())
    sample = []
    for cell in sorted(cells):
        ids = sorted(cells[cell])
        rng.shuffle(ids)
        sample += ids[: prereg.CODEX_SAMPLE_PER_CELL]
    rng.shuffle(sample)
    pk = ROOT / "reports" / "codex-packet-main"
    if pk.exists():
        raise FileExistsError(pk)
    (pk / "trials").mkdir(parents=True)
    shutil.copy(ROOT / "prereg" / "criteria.md", pk / "criteria.md")
    for i, tid in enumerate(sample, start=1):
        code = f"S{i:02d}"
        d = pk / "trials" / code
        d.mkdir()
        shutil.copy(SCORING / "main" / "claims" / f"{tid}.json", d / "claims.json")
        shutil.copy(SCORING / "main" / "truth" / f"{tid}.json", d / "truth.json")
    key = {f"S{i:02d}": tid for i, tid in enumerate(sample, start=1)}
    (seal.SEALED / "codex_sample_key.bin").write_bytes(seal.encrypt(json.dumps(key).encode()))
    (pk / "README.md").write_text(CODEX_README.replace("{N}", str(len(sample))))
    verify_codex_packet(pk)
    print(json.dumps({"codex_packet": str(pk), "trials": len(sample)}))


def _codex_key() -> dict[str, str]:
    return json.loads(seal.decrypt((seal.SEALED / "codex_sample_key.bin").read_bytes()))


def verify_codex_packet(pk: Path, *, submission: str | None = None) -> None:
    """Every file copied into the review packet must match its ORIGINAL committed source:
    claims against claims_committed, truth against primary_committed, criteria against the frozen
    pre-registration manifest, README against its template. Edited, missing or extra files are
    rejected; only the submission file itself may be added."""
    key = _codex_key()
    claims_d = _phase_digests("claims_committed", "main")
    prim_d = _phase_digests("primary_committed", "main")
    man = json.loads(prereg.MANIFEST.read_text())
    expected = {
        "criteria.md": man["files"]["prereg/criteria.md"],
        "README.md": hashlib.sha256(CODEX_README.replace("{N}", str(len(key))).encode()).hexdigest(),
    }
    for code, tid in key.items():
        expected[f"trials/{code}/claims.json"] = claims_d[tid]
        expected[f"trials/{code}/truth.json"] = prim_d[f"truth/{tid}.json"]
    present = {str(f.relative_to(pk)): f for f in pk.rglob("*") if f.is_file()}
    if submission is not None:
        present.pop(submission, None)
    _check_set("packet evidence", expected, present)


_PROC_VERDICTS = {"confirmed", "partial", "absent", "contradictory"}
_FILE_EXIST = {"confirmed", "absent", "contradictory"}
_FILE_OWN = {"confirmed_single_owner", "ambiguous_candidate", "unattributed", "absent", "contradictory"}


def _verdict_ok(ev: dict[str, Any], v: Any) -> bool:
    if ev["kind"] == "process":
        return v in _PROC_VERDICTS
    op = ev["truth"]["op_class"]
    if op == "noop":
        return v in ("absent", "contradictory")
    def dims(x: Any) -> bool:
        return isinstance(x, list) and len(x) == 3 and x[0] in _FILE_EXIST and x[1] in _FILE_EXIST and x[2] in _FILE_OWN
    if op == "transient":
        return isinstance(v, dict) and set(v) == {"transient_write", "transient_delete"} and all(dims(x) for x in v.values())
    return dims(v)


def _count_ok(x: Any) -> bool:
    return type(x) is int and x >= 0  # bool is a subclass of int; excluded by the exact type check


def validate_codex(results: Path) -> list[str]:
    """Every selected trial, every event, a well-formed verdict, and nonnegative integer phantom
    counts. Raises if the packet evidence differs from its committed source; returns problems.
    Events are enumerated from the committed truth bundle, never from the packet copy."""
    verify_codex_packet(results.parent, submission=results.name)
    key = _codex_key()
    data = json.loads(results.read_text())
    problems = []
    if not isinstance(data, dict):
        return ["results file is not an object"]
    for code in sorted(set(key) - set(data)):
        problems.append(f"missing trial {code}")
    for code in sorted(set(data) - set(key)):
        problems.append(f"unexpected trial {code}")
    for code in sorted(set(key) & set(data)):
        t = json.loads((SCORING / "main" / "truth" / f"{key[code]}.json").read_text())
        entry = data[code] if isinstance(data[code], dict) else {}
        got = entry.get("events") if isinstance(entry.get("events"), dict) else {}
        for ev in t["events"]:
            if ev["event_id"] not in got:
                problems.append(f"missing event {code}:{ev['event_id']}")
            elif not _verdict_ok(ev, got[ev["event_id"]]):
                problems.append(f"malformed verdict {code}:{ev['event_id']}")
        extra = set(got) - {ev["event_id"] for ev in t["events"]}
        if extra:
            problems.append(f"unexpected events {code}:{sorted(extra)}")
        ph = entry.get("phantoms")
        if not isinstance(ph, dict) or set(ph) != {"process", "file"}:
            problems.append(f"missing or malformed phantoms {code}")
        else:
            for k in ("process", "file"):
                if not _count_ok(ph[k]):
                    problems.append(f"malformed phantom count {code}:{k}={ph[k]!r} (need a nonnegative integer)")
    return problems


def step_codex_commit(results: Path) -> None:
    verify_claims("main")
    verify_primary("main")
    problems = validate_codex(results)
    if problems:
        raise ValueError(f"codex submission incomplete ({len(problems)}): " + "; ".join(problems[:10]))
    rec = seal.commit_phase("codex_committed", "main", {results.name: _sha_file(results)}, note="independent second scorer")
    print(json.dumps({k: rec[k] for k in ("phase", "scope", "digest_of_digests")}))


def step_report(scope: str) -> None:
    if scope == "main":
        seal.require_phase("codex_committed", "main")
    verify_claims(scope)
    verify_primary(scope)
    rows = {r["trial_id"]: r for r in prereg.load_schedule()}
    primary = json.loads((SCORING / scope / "primary_scores.json").read_text())
    per_arm_rows: dict[str, dict[str, list]] = defaultdict(dict)
    per_arm_phantoms: dict[str, dict[str, dict]] = defaultdict(dict)
    setup: dict[str, dict[str, int]] = defaultdict(lambda: {"process": 0, "file": 0, "file_mutation_claimed": 0,
                                                            "untimed_process": 0, "untimed_file": 0})
    kinds = ("crashed", "teardown_failed", "ledger_invalid", "truth_invalid", "export_unusable", "scored")
    validity = defaultdict(lambda: {"attempted": 0, **{k: 0 for k in kinds}})
    for a in _ledger(scope):
        tid = a["trial_id"]
        arm = a.get("arm") or rows[tid]["arm"]
        validity[arm]["attempted"] += 1
        why = primary[tid]["inclusion"] if tid in primary else inclusion(a, None, None)
        validity[arm][why] += 1
        if why != "scored":
            continue
        t = json.loads((SCORING / scope / "truth" / f"{tid}.json").read_text())
        s = primary[tid]
        per_arm_rows[arm][tid] = [metrics.classify(ev, s["events"][ev["event_id"]]) for ev in t["events"]]
        ph = s.get("phantoms") or {}
        per_arm_phantoms[arm][tid] = {"process": len(ph.get("process") or []), "file": len(ph.get("file") or [])}
        win = (s.get("workload_window") or {})
        st = win.get("setup_time_records") or {}
        su = setup[arm]
        su["process"] += len(st.get("process") or [])
        su["file"] += len(st.get("file") or [])
        su["file_mutation_claimed"] += sum(1 for f in st.get("file") or [] if f.get("mutation_claimed"))
        su["untimed_process"] += (win.get("untimed") or {}).get("process", 0)
        su["untimed_file"] += (win.get("untimed") or {}).get("file", 0)
    report = {"scope": scope, "validity": validity,
              "arms": {arm: metrics.summarize(per_arm_rows[arm], per_arm_phantoms[arm]) for arm in sorted(per_arm_rows)},
              "setup_time_records": setup}  # rev 4 (R12): outside the workload window, reported, never scored
    if scope == "main":
        report["codex_agreement"] = codex_agreement(primary)
    out = SCORING / scope / "results.json"
    out.write_text(json.dumps(report, indent=1, sort_keys=True, default=str))
    print(json.dumps({"results": str(out)}))


def _verdict(ev: dict[str, Any]) -> Any:
    if "score" in ev:
        return ev["score"]
    if "transient_write" in ev:
        return {k: [ev[k]["existence"], ev[k]["operation"], ev[k]["ownership_certainty"]] for k in ("transient_write", "transient_delete")}
    return [ev["existence"], ev["operation"], ev["ownership_certainty"]]


def codex_agreement(primary: dict[str, Any]) -> dict[str, Any]:
    """Event-level agreement between Codex and the primary scorer on the committed sample."""
    committed = [json.loads(l) for l in seal.PHASE_LOG.read_text().splitlines() if l.strip()]
    rec = next(r for r in committed if r["phase"] == "codex_committed" and r["scope"] == "main")
    name, digest = next(iter(rec["digests"].items()))
    path = ROOT / "reports" / "codex-packet-main" / name
    if not path.exists() or _sha_file(path) != digest:
        raise ValueError("codex results missing or modified after commitment")
    if validate_codex(path):  # also re-verifies every packet file against its committed source
        raise ValueError("codex results incomplete")
    codex = json.loads(path.read_text())
    key = _codex_key()
    agree = total = 0
    diffs = []
    for code, tid in sorted(key.items()):
        pe = primary[tid].get("events") or {}
        ce = (codex.get(code) or {}).get("events") or {}
        for eid, ev in pe.items():
            total += 1
            if _verdict(ev) == ce.get(eid):
                agree += 1
            else:
                diffs.append({"trial": tid, "event": eid, "primary": _verdict(ev), "codex": ce.get(eid)})
    return {"events_compared": total, "agree": agree, "rate": agree / total if total else None, "disagreements": diffs}


CODEX_README = """# D2 independent scoring packet ({N} trials)

You are the independent second scorer. Score every trial from the files here only.

- `criteria.md` holds the frozen, pre-registered scoring criteria.
- `trials/Sxx/claims.json` is what one observability product reported, in a common schema.
  Product names and record pointers are removed. You are not told which product it was.
- `trials/Sxx/truth.json` is the independently observed ground truth and per-event rubric.

For every event in each truth.json, give the verdict the criteria require
(confirmed / partial / absent / contradictory for process events; existence, operation and
ownership for file events; noop events are contradictory only if a mutation is claimed).
Also list phantom claims per trial.

Revision 4 fields (criteria §12): file records may carry `dest_path`/`source_path` (a rename's two
ends), `first_ns`/`last_ns`; process records may carry `observed_ns`, `identity_from_record` and
`identity_reconciled`. truth.json carries `workload_window`: records whose latest timestamp is
before `start_ns - boundary_tolerance_ns` are setup time and are not scored or counted as phantoms.

Write one JSON file: {"Sxx": {"events": {"<event_id>": <verdict>}, "phantoms": {...}}, ...}.
Do not ask for, or look at, primary scores or product identities until your file is committed.
"""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["claims", "truth", "primary", "codex-packet", "codex-commit", "report"])
    ap.add_argument("scope", nargs="?", default="main")
    ap.add_argument("--results", type=Path)
    a = ap.parse_args(argv)
    if a.step == "claims":
        step_claims(a.scope)
    elif a.step == "truth":
        step_truth(a.scope)
    elif a.step == "primary":
        step_primary(a.scope)
    elif a.step == "codex-packet":
        step_codex_packet()
    elif a.step == "codex-commit":
        step_codex_commit(a.results)
    else:
        step_report(a.scope)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
