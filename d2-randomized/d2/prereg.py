"""D2 pre-registration: freeze code and criteria, seal plans, commit the schedule.

build()   one-time. Refuses if prereg already exists.
verify()  recompute every frozen file hash; the runner refuses to launch on any mismatch.
"""
from __future__ import annotations

import hashlib
import json
import random
import secrets
import time
from pathlib import Path
from typing import Any

from d2 import plan as planmod
from d2 import seal

ROOT = Path(__file__).resolve().parents[1]
PREREG = ROOT / "prereg"
MANIFEST = PREREG / "manifest.json"
SCHEDULE = PREREG / "schedule.json"
COMMITMENTS = PREREG / "commitments.json"
REPLACEMENTS = ROOT / "config" / "replacements.json"
PLANS = seal.SEALED / "plans"
CODEX_SEED = seal.SEALED / "codex_sample_seed.bin"
N_PILOT_PER_CELL = 2
N_MAIN_PER_CELL = 30
N_SPARES = 40
CODEX_SAMPLE_PER_CELL = 6

FROZEN_GLOBS = [
    "d2/*.py", "fixture/d2/*.py", "observer/*.py", "catalog/release-catalog.json",
    "vendor_d1/controller/*.py", "vendor_d1/observer/*.py", "vendor_d1/fixture/**/*",
    "prereg/criteria.md", "prereg/schedule.json", "prereg/commitments.json",
    "tests/*.py", "tests/local_gvisor/*.py",
    "prereg/manifest.v*.json", "prereg/criteria.v*.md",
]


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def frozen_files() -> list[Path]:
    out: set[Path] = set()
    for g in FROZEN_GLOBS:
        for p in ROOT.glob(g):
            if p.is_file() and "__pycache__" not in p.parts:
                out.add(p)
    return sorted(out)


def manifest_digest() -> str:
    return _sha(MANIFEST)


def build(*, criteria_text: str) -> dict[str, Any]:
    if MANIFEST.exists() or SCHEDULE.exists() or COMMITMENTS.exists():
        raise FileExistsError("pre-registration already exists; it is never rebuilt")
    seal.init_key()
    PLANS.mkdir(mode=0o700, parents=True, exist_ok=True)

    sched_rng = random.Random(secrets.token_bytes(32))
    rows: list[dict[str, Any]] = []
    for r in planmod.build_schedule("D2-P", N_PILOT_PER_CELL, sched_rng):
        rows.append({**r, "stage": "pilot"})
    for r in planmod.build_schedule("D2-M", N_MAIN_PER_CELL, sched_rng):
        rows.append({**r, "stage": "main"})
    for i in range(1, N_SPARES + 1):
        rows.append({"trial_id": f"D2-R{i:02d}", "stage": "replacement", "arm": None, "provider": None, "block": None})

    helper_sha = _sha(ROOT / "fixture" / "d2" / "probe_d2.py")
    commitments: dict[str, str] = {}
    stats = {"all_healthy": 0, "failing_process_events": 0, "process_events": 0, "f4_ops": {}}
    for r in rows:
        p = planmod.generate_plan(r["trial_id"], planmod.new_seed())
        p["helper_sha256"] = helper_sha
        commitments[r["trial_id"]] = planmod.commitment(p)
        (PLANS / f"{r['trial_id']}.bin").write_bytes(seal.encrypt(planmod.plan_bytes(p)))
        if r["stage"] == "main":
            stats["all_healthy"] += p["all_healthy"]
            for k, spec in p["roles"].items():
                role = k.split("/")[1]
                if role in ("main", "worker") or role.startswith("hop"):
                    stats["process_events"] += 1
                    stats["failing_process_events"] += spec["exit"] != 0
                if role == "fs":
                    stats["f4_ops"][spec["op"]] = stats["f4_ops"].get(spec["op"], 0) + 1

    codex_seed = secrets.token_bytes(32)
    CODEX_SEED.write_bytes(seal.encrypt(codex_seed))
    commitments["_codex_sample_seed"] = hashlib.sha256(codex_seed).hexdigest()

    PREREG.mkdir(exist_ok=True)
    (PREREG / "criteria.md").write_text(criteria_text)
    SCHEDULE.write_text(json.dumps(rows, indent=1) + "\n")
    COMMITMENTS.write_text(json.dumps(commitments, indent=1, sort_keys=True) + "\n")
    manifest = {
        "schema": "d2-prereg-v1",
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "files": {str(p.relative_to(ROOT)): _sha(p) for p in frozen_files()},
        "design": {"pilot_trials": N_PILOT_PER_CELL * 8, "main_trials": N_MAIN_PER_CELL * 8, "spares": N_SPARES,
                   "codex_sample_per_cell": CODEX_SAMPLE_PER_CELL, "budget_cap_usd": 10.0,
                   "vendor_max_wait_s": 600, "post_turn_wait_s": planmod.POST_TURN_WAIT_S},
        "main_plan_stats_blind_aggregate": stats,
    }
    MANIFEST.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    rec = {"op": "prereg_built", "manifest_sha256": manifest_digest(), "files": len(manifest["files"]),
           "commitments": len(commitments)}
    seal._append(seal.LEDGER / "d2_prereg.jsonl", rec)
    return rec


def revise(*, revision: int, changes: list[str]) -> dict[str, Any]:
    """Issue a revised frozen manifest. Plans, seeds, commitments and schedule are never touched.

    The prior manifest must already be preserved as prereg/manifest.v{revision-1}.json; it is
    hashed into the new manifest, and every revision is appended to ledger/d2_prereg.jsonl.
    """
    prior = PREREG / f"manifest.v{revision - 1}.json"
    if not prior.exists():
        raise FileNotFoundError(f"preserve {prior.name} before revising")
    old = json.loads(prior.read_text())
    if _sha(prior) != _sha(MANIFEST):
        raise ValueError("current manifest is not byte-identical to the preserved prior revision")
    for key in ("prereg/schedule.json", "prereg/commitments.json"):
        if _sha(ROOT / key) != old["files"][key]:
            raise ValueError(f"{key} changed since revision {revision - 1}; plans are never regenerated")
    man = {
        **{k: v for k, v in old.items() if k not in ("files", "created_utc")},
        "revision": revision,
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "supersedes": {"file": prior.name, "sha256": _sha(prior), "created_utc": old.get("created_utc")},
        "changes": changes,
        "files": {str(p.relative_to(ROOT)): _sha(p) for p in frozen_files()},
    }
    MANIFEST.write_text(json.dumps(man, indent=1, sort_keys=True) + "\n")
    rec = {"op": "prereg_revised", "revision": revision, "manifest_sha256": manifest_digest(),
           "supersedes_sha256": _sha(prior), "files": len(man["files"]), "changes": changes}
    seal._append(seal.LEDGER / "d2_prereg.jsonl", rec)
    return rec


def verify() -> tuple[bool, list[str]]:
    if not MANIFEST.exists():
        return False, ["manifest_missing"]
    man = json.loads(MANIFEST.read_text())
    issues = []
    listed = man["files"]
    for rel, digest in listed.items():
        p = ROOT / rel
        if not p.is_file():
            issues.append(f"missing:{rel}")
        elif _sha(p) != digest:
            issues.append(f"changed:{rel}")
    for p in frozen_files():
        rel = str(p.relative_to(ROOT))
        if rel not in listed:
            issues.append(f"unregistered:{rel}")
    return not issues, issues


def load_schedule() -> list[dict[str, Any]]:
    rows = json.loads(SCHEDULE.read_text())
    if REPLACEMENTS.exists():
        assign = json.loads(REPLACEMENTS.read_text())
        for r in rows:
            a = assign.get(r["trial_id"])
            if a:
                r.update(arm=a["arm"], provider=a["provider"], block=a.get("block"), replaces=a["replaces"])
    return rows


def assign_replacement(invalid_trial_id: str) -> str:
    """Give the next unused spare the arm/provider cell of an invalid trial (never reuses a seed)."""
    rows = load_schedule()
    src = next(r for r in rows if r["trial_id"] == invalid_trial_id)
    assign = json.loads(REPLACEMENTS.read_text()) if REPLACEMENTS.exists() else {}
    if any(v["replaces"] == invalid_trial_id for v in assign.values()):
        raise ValueError("already replaced")
    spare = next(r["trial_id"] for r in rows if r["stage"] == "replacement" and r["trial_id"] not in assign)
    assign[spare] = {"arm": src["arm"], "provider": src["provider"], "block": src.get("block"), "replaces": invalid_trial_id}
    REPLACEMENTS.parent.mkdir(exist_ok=True)
    REPLACEMENTS.write_text(json.dumps(assign, indent=1, sort_keys=True) + "\n")
    seal._append(seal.LEDGER / "d2_replacements.jsonl", {"spare": spare, **assign[spare]})
    return spare


def open_plan(trial_id: str) -> dict[str, Any]:
    raw = seal.decrypt((PLANS / f"{trial_id}.bin").read_bytes())
    p = json.loads(raw)
    commitments = json.loads(COMMITMENTS.read_text())
    if planmod.commitment(p) != commitments[trial_id]:
        raise ValueError(f"plan commitment mismatch for {trial_id}")
    return p


def codex_sample_seed() -> bytes:
    s = seal.decrypt(CODEX_SEED.read_bytes())
    if hashlib.sha256(s).hexdigest() != json.loads(COMMITMENTS.read_text())["_codex_sample_seed"]:
        raise ValueError("codex seed commitment mismatch")
    return s
