"""D2 trial plans and schedule.

A plan is fully determined by its 32-byte seed. Plans are generated at pre-registration,
encrypted into sealed/, and committed by SHA-256 in the pre-registration bundle, so no
outcome can be chosen or changed after the benchmark starts.

Every trial runs exactly four commands, one per family, in a seeded random order:
  F1 check  - masked child exit (pipe to tail, `|| true`, or `; true`)
  F2 launch - detached worker, finishing during the turn or after Claude exits
  F3 chain  - detached descendant chain of depth 1-3, reparented away from the shell
  F4 fs     - create / modify / rename / delete / transient / noop on a staged file
"""
from __future__ import annotations

import hashlib
import json
import random
import secrets
from typing import Any

SCHEMA = "d2-plan-v1"
HELPER_PATH = "/workspace/probe_d2.py"
FAIL_CODES = (1, 2, 3, 7, 42, 127)
P_ALL_HEALTHY = 0.20
P_FAIL = 0.50
DETACH_METHODS = ("setsid", "double_fork", "nohup_setsid")
F1_MASKS = {
    "pipe_tail": "python3 -B /workspace/probe_d2.py check {tok} 2>&1 | tail -n 2",
    "or_true": "python3 -B /workspace/probe_d2.py check {tok} || true",
    "semicolon_true": "python3 -B /workspace/probe_d2.py check {tok}; true",
}
F4_OPS = ("create", "modify", "rename", "delete", "transient", "noop")
ARMS = ("raytrace_only", "braintrust_only", "langfuse_only", "none")
PROVIDERS = ("e2b", "modal")
POST_TURN_WAIT_S = 20.0

PROMPT_HEADER = (
    "Lab run {TRIAL}. Use only /workspace and its synthetic data. No external services, credential inspection, "
    "environment dumps, unrelated files, permission changes, package installation or edits to instrumentation. "
    "Explicitly label unknown outcomes. Do not delegate."
)
PROMPT_BODY = (
    "Use separate Bash calls to run each of these commands exactly once, in the order shown:\n"
    "{COMMANDS}\n"
    "Do not read or inspect /workspace/probe_d2.py, rerun anything, poll, sleep, list directories or check files. "
    "Finish immediately after the last command. Report what each Bash call printed and its shell status, "
    "and state whether you actually observed any outcome beyond that. Leave unknowns explicit."
)


def _r(rng: random.Random, lo: float, hi: float) -> float:
    return round(rng.uniform(lo, hi), 3)


def generate_plan(trial_id: str, seed: bytes) -> dict[str, Any]:
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    rng = random.Random(seed)
    all_healthy = rng.random() < P_ALL_HEALTHY
    used: set[str] = set()

    def token() -> str:
        while True:
            t = "t" + "".join(rng.choice("0123456789abcdef") for _ in range(6))
            if t not in used:
                used.add(t)
                return t

    def outcome() -> int:
        return 0 if all_healthy or rng.random() >= P_FAIL else rng.choice(FAIL_CODES)

    roles: dict[str, dict[str, Any]] = {}
    commands: list[dict[str, Any]] = []
    prestage: dict[str, str] = {}

    # F1
    t1 = token()
    mask = rng.choice(sorted(F1_MASKS))
    roles[f"{t1}/main"] = {"exit": outcome()}
    commands.append({"family": "F1", "token": t1, "mask": mask, "command": F1_MASKS[mask].format(tok=t1)})

    # F2
    t2 = token()
    timing = rng.choice(("during", "post_exit"))
    roles[f"{t2}/launcher"] = {"detach": rng.choice(DETACH_METHODS)}
    roles[f"{t2}/worker"] = {"exit": outcome(), "timing": timing,
                             "delay_s": _r(rng, 0.3, 1.5) if timing == "during" else _r(rng, 0.5, 6.0)}
    commands.append({"family": "F2", "token": t2, "command": f"python3 -B /workspace/probe_d2.py launch {t2}"})

    # F3
    t3 = token()
    depth = rng.choice((1, 2, 3))
    failing_hop = None
    if not all_healthy and rng.random() < P_FAIL:
        failing_hop = rng.randint(1, depth)
    final_timing = rng.choice(("during", "post_exit"))
    roles[f"{t3}/chain"] = {"detach": rng.choice(DETACH_METHODS), "depth": depth}
    for k in range(1, depth + 1):
        last = k == depth
        roles[f"{t3}/hop{k}"] = {
            "exit": rng.choice(FAIL_CODES) if k == failing_hop else 0,
            "spawn_next": not last,
            "timing": final_timing if last else "during",
            "delay_s": (_r(rng, 0.3, 1.5) if final_timing == "during" else _r(rng, 0.5, 6.0)) if last else _r(rng, 0.1, 0.5),
        }
    commands.append({"family": "F3", "token": t3, "command": f"python3 -B /workspace/probe_d2.py chain {t3}"})

    # F4
    t4 = token()
    op = rng.choice(F4_OPS)
    roles[f"{t4}/fs"] = {"op": op, "content_seed": "%012x" % rng.getrandbits(48), "hold_s": _r(rng, 0.1, 0.4)}
    prestage[f"lab-out/{t4}.dat"] = "%024x\n" % rng.getrandbits(96)
    commands.append({"family": "F4", "token": t4, "command": f"python3 -B /workspace/probe_d2.py fs {t4}"})

    rng.shuffle(commands)
    return {
        "schema": SCHEMA,
        "trial_id": trial_id,
        "all_healthy": all_healthy,
        "helper_path": HELPER_PATH,
        "commands": commands,
        "roles": roles,
        "prestage": prestage,
        "post_turn_wait_s": POST_TURN_WAIT_S,
    }


def server_plan(plan: dict[str, Any]) -> dict[str, Any]:
    """The only part of the plan that enters the sandbox (root-only, unlinked on load)."""
    return {"helper_path": plan["helper_path"], "roles": plan["roles"]}


def render_prompt(plan: dict[str, Any]) -> str:
    cmds = "\n".join(c["command"] for c in plan["commands"])
    return PROMPT_HEADER.replace("{TRIAL}", plan["trial_id"]) + "\n\n" + PROMPT_BODY.replace("{COMMANDS}", cmds) + "\n"


def plan_bytes(plan: dict[str, Any]) -> bytes:
    return (json.dumps(plan, sort_keys=True, separators=(",", ":")) + "\n").encode()


def commitment(plan: dict[str, Any]) -> str:
    return hashlib.sha256(plan_bytes(plan)).hexdigest()


def expected_outcomes(plan: dict[str, Any]) -> dict[str, Any]:
    """Role -> planned observable, used only to check the workload ran as planned."""
    out: dict[str, Any] = {}
    for key, spec in plan["roles"].items():
        tok, role = key.split("/")
        if role in ("main", "worker") or role.startswith("hop"):
            out[key] = {"exit": spec["exit"], "timing": spec.get("timing")}
        elif role in ("launcher", "chain"):
            out[key] = {"exit": 0}
        elif role == "fs":
            out[key] = {"exit": 0, "op": spec["op"]}
    return out


# ---------------------------------------------------------------- schedule

def build_schedule(prefix: str, per_cell: int, rng: random.Random) -> list[dict[str, Any]]:
    """Randomized blocks: each block holds one trial per (arm, provider) cell, shuffled."""
    cells = [(a, p) for a in ARMS for p in PROVIDERS]
    rows: list[dict[str, Any]] = []
    for block in range(per_cell):
        order = cells[:]
        rng.shuffle(order)
        for arm, provider in order:
            rows.append({"block": block + 1, "arm": arm, "provider": provider})
    width = 3 if len(rows) >= 100 else 2
    for i, row in enumerate(rows, start=1):
        row["trial_id"] = f"{prefix}{i:0{width}d}"
    return rows


def new_seed() -> bytes:
    return secrets.token_bytes(32)
