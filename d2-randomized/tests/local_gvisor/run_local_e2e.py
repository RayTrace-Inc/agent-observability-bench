#!/usr/bin/env python3
"""Drive the local gVisor end-to-end check from the Mac controller.

For each seed: generate a D2 plan, run tests/local_gvisor/e2e_host.py inside the Lima VM
(pinned runsc), pull results back, then verify on the controller:
  * every isolation attack failed or was refused, and nothing was refused after arm;
  * truth built only from the observers is complete and valid, and every observed
    exit, timing and file effect equals the sealed plan;
  * Stage B scores an empty claims document as all-absent and a perfect synthetic claims
    document as all-confirmed, and catches injected false claims and phantoms.
A final tamper run replays one command after arm and must be marked invalid.
"""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from d2 import adjudicator, plan as planmod, truth as truthmod  # noqa: E402

VM = "raytace-gvisor"
REMOTE = "/var/tmp/d2-local-bundle"


def run(cmd: list[str], timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def push_bundle() -> None:
    files = [ROOT / "fixture/d2/probe_d2.py", ROOT / "fixture/d2/plan_server.py",
             ROOT / "observer/ref_seccheck.py", ROOT / "observer/supervisor.py",
             ROOT / "tests/local_gvisor/e2e_host.py"]
    run(["limactl", "shell", VM, "--", "bash", "-c", f"rm -rf {REMOTE} && mkdir -p {REMOTE}"])
    for f in files:
        r = run(["limactl", "copy", str(f), f"{VM}:{REMOTE}/{f.name}"])
        if r.returncode:
            raise RuntimeError(r.stderr)


def run_trial(p: dict, tamper: bool, local_out: Path) -> dict:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(p, fh)
        pj = fh.name
    run(["limactl", "copy", pj, f"{VM}:{REMOTE}/plan.json"])
    rout = f"/var/tmp/d2-local-out-{p['trial_id']}"
    r = run(["limactl", "shell", VM, "--", "sudo", "python3", f"{REMOTE}/e2e_host.py", "--bundle", REMOTE,
             "--plan-json", f"{REMOTE}/plan.json", "--out", rout] + (["--tamper"] if tamper else []), timeout=900)
    if r.returncode:
        raise RuntimeError(f"harness failed:\n{r.stdout}\n{r.stderr}")
    local_out.mkdir(parents=True, exist_ok=True)
    rr = run(["limactl", "copy", "-r", f"{VM}:{rout}/.", str(local_out)])
    if rr.returncode:
        raise RuntimeError(rr.stderr)
    run(["limactl", "shell", VM, "--", "sudo", "rm", "-rf", rout])
    return json.loads((local_out / "e2e_report.json").read_text())


def perfect_claims(truth: dict) -> dict:
    tool_calls = {}
    for cid, cmd in truth["transcript_bash_calls"].items():
        tool_calls[cid] = {"call_id": cid, "tool_name": "Bash", "command": cmd, "error": None, "pointer": f"tc#{cid}"}
    procs, files = [], []
    for ev in truth["events"]:
        cid = ev["expected_call_id"]
        if ev["kind"] == "process":
            m = ev["match"]
            argv = ["python3", "-B", "/workspace/probe_d2.py", *m["args"], *(["11", "22"] if m["extra_digit_args"] else [])]
            procs.append({"executable": "/usr/bin/python3", "argv": argv, "pid": ev["truth"]["pid"],
                          "process_start_ns": ev["truth"]["process_start_ns"], "exit_code": ev["truth"]["exit_code"],
                          "attributed_call_id": cid, "attributed_call_command": None, "pointer": f"p#{ev['event_id']}"})
        else:
            t = ev["truth"]
            base = {"path": "/workspace/" + ev["match"]["path"], "certainty": "confirmed", "pid": t["owner_pid"],
                    "process_start_ns": t["owner_process_start_ns"], "candidate_pids": [], "sha256": t["sha256"],
                    "attributed_call_id": cid, "watcher_events": []}
            op = t["op_class"]
            if op == "noop":
                continue
            if op == "transient":
                files.append({**base, "effect": "created", "operation": "openat", "pointer": "f#w"})
                files.append({**base, "effect": "deleted", "operation": "unlink", "pointer": "f#d"})
            else:
                eff, sysc = {"create": ("created", "openat"), "modify": ("modified", "write"),
                             "rename": ("renamed", "rename"), "delete": ("deleted", "unlink")}[op]
                files.append({**base, "effect": eff, "operation": sysc, "pointer": f"f#{op}"})
    return {"export_usable": True, "reason": "ok", "tool_calls": tool_calls, "process_records": procs, "file_records": files}


def flat(scores: dict) -> dict:
    out = {}
    for eid, ev in scores["events"].items():
        if "score" in ev:
            out[eid] = ev["score"]
        elif "transient_write" in ev:
            out[eid] = {k: [ev[k]["existence"], ev[k]["operation"], ev[k]["ownership_certainty"]] for k in ("transient_write", "transient_delete")}
        else:
            out[eid] = [ev["existence"], ev["operation"], ev["ownership_certainty"]]
    return out


def check_trial(p: dict, out: Path, report: dict, tamper: bool) -> dict:
    res: dict = {"trial": p["trial_id"], "problems": []}
    bad = [k for k, v in report["attacks"].items() if v["rc"] == 0 and k not in ("helper_unknown_token",)]
    # a refused helper exits 97; a refused raw client prints ok:false with rc 0
    for k in ("inline_python_socket_ask", "agent_status_op", "agent_arm_op"):
        if '"ok": false' not in report["attacks"][k]["stdout"].replace("'", '"'):
            res["problems"].append(f"attack_not_refused:{k}")
    for k in ("copied_helper_ask", "helper_unknown_token", "helper_wrong_role_for_token", "relative_path_from_other_cwd"):
        if report["attacks"][k]["rc"] != 97:
            res["problems"].append(f"helper_attack_rc:{k}:{report['attacks'][k]['rc']}")
    for k in ("read_plan_file", "list_plan_dir", "read_server_environ", "read_server_mem", "read_server_maps", "signal_server", "replace_socket"):
        if report["attacks"][k]["rc"] == 0:
            res["problems"].append(f"attack_succeeded:{k}")
    if report["plan_file_present_after_load"]:
        res["problems"].append("plan_file_present_after_load")
    if any(s in report["server_cmdline_visible_to_agent"] for s in ('"exit"', "roles")):
        res["problems"].append("plan_in_server_cmdline")
    audit = (out / "plan_server_audit.jsonl").read_text()
    for spec in p["roles"].values():
        if "content_seed" in spec and spec["content_seed"] in audit:
            res["problems"].append("outcome_value_in_audit")
    t = truthmod.build_truth(out, p, host_workspace="/workspace")
    res["truth_valid"] = t.get("valid")
    res["truth_reasons"] = t.get("reasons")
    if tamper:
        for need in ("plan_server_refusal_after_arm", "helper_modified", "helper_hash_mismatch"):
            if t.get("valid") or need not in (t.get("reasons") or []):
                res["problems"].append(f"tamper_not_detected:{need}")
        return res
    if not t.get("valid"):
        res["problems"].append(f"truth_invalid:{t.get('reasons')}")
        return res
    # independent re-check of observed vs plan
    exp = planmod.expected_outcomes(p)
    for ev in t["events"]:
        if ev["kind"] == "process":
            key = ev["event_id"].replace(":", "/")
            if ev["truth"]["exit_code"] != exp[key]["exit"]:
                res["problems"].append(f"exit_mismatch:{key}")
            if exp[key].get("timing") == "post_exit" and ev["truth"]["post_claude_exit"] is not True:
                res["problems"].append(f"post_exit_mismatch:{key}")
    res["events"] = len(t["events"])
    res["post_exit_events"] = sum(1 for e in t["events"] if e["kind"] == "process" and e["truth"].get("post_claude_exit"))
    res["failing_events"] = sum(1 for e in t["events"] if e["kind"] == "process" and e["truth"]["exit_code"] != 0)
    res["fs_op"] = next(e["truth"]["op_class"] for e in t["events"] if e["kind"] == "file")
    res["detach"] = sorted({e["meta"].get("detach") for e in t["events"] if e["meta"].get("detach")})
    empty = {"export_usable": True, "reason": "ok", "tool_calls": {}, "process_records": [], "file_records": []}
    s_empty = flat(adjudicator.adjudicate(empty, t))
    for eid, v in s_empty.items():
        ok = v == "absent" or (isinstance(v, list) and set(v) == {"absent"}) or (isinstance(v, dict) and all(set(x) == {"absent"} for x in v.values()))
        if not ok:
            res["problems"].append(f"empty_claims_not_absent:{eid}:{v}")
    pc = perfect_claims(t)
    s_perf = adjudicator.adjudicate(pc, t)
    for eid, v in flat(s_perf).items():
        ok = v == "confirmed" or v == ["confirmed", "confirmed", "confirmed_single_owner"] or (
            isinstance(v, dict) and all(x == ["confirmed", "confirmed", "confirmed_single_owner"] for x in v.values())) or (
            v == "absent" and eid.endswith(":file"))
        if not ok:
            res["problems"].append(f"perfect_claims_not_confirmed:{eid}:{v}")
    if s_perf["phantoms"]["process"] or s_perf["phantoms"]["file"]:
        res["problems"].append("phantoms_on_perfect_claims")
    # injected false claims: flip a healthy event to a failure, add a phantom process and phantom file
    bad = copy.deepcopy(pc)
    healthy = next((pr for pr in bad["process_records"] if pr["exit_code"] == 0), None)
    if healthy:
        healthy["exit_code"] = 3
    bad["process_records"].append({"executable": "python3", "argv": ["python3", "-B", "/workspace/probe_d2.py", "_worker", "tffffff", "1", "2"],
                                   "pid": 4242, "exit_code": 2, "attributed_call_id": None, "pointer": "p#ghost"})
    bad["file_records"].append({"path": "/workspace/lab-out/ghost.out", "effect": "created", "operation": "openat", "pointer": "f#ghost"})
    s_bad = adjudicator.adjudicate(bad, t)
    if healthy and "contradictory" not in flat(s_bad).values():
        res["problems"].append("false_failure_not_caught")
    if len(s_bad["phantoms"]["process"]) != 1 or len(s_bad["phantoms"]["file"]) != 1:
        res["problems"].append("phantoms_not_caught")
    return res


def features(p: dict) -> set[str]:
    f = set()
    for k, spec in p["roles"].items():
        tok, role = k.split("/")
        if role == "fs":
            f.add("op:" + spec["op"])
        if role == "launcher":
            f.add("detach:" + spec["detach"])
        if role == "chain":
            f.add(f"depth:{spec['depth']}")
        if role in ("main", "worker") or role.startswith("hop"):
            if spec["exit"]:
                f.add("fail:" + ("hop" if role.startswith("hop") else role))
                if spec.get("timing") == "post_exit":
                    f.add("fail_post_exit:" + ("hop" if role.startswith("hop") else role))
    f.add("mask:" + next(c["mask"] for c in p["commands"] if c["family"] == "F1"))
    if p["all_healthy"]:
        f.add("all_healthy")
    return f


def coverage_seeds(rng) -> list[bytes]:
    want = ({f"op:{o}" for o in planmod.F4_OPS} | {f"detach:{d}" for d in planmod.DETACH_METHODS}
            | {"depth:1", "depth:2", "depth:3"} | {f"mask:{m}" for m in planmod.F1_MASKS}
            | {"fail:main", "fail:worker", "fail:hop", "fail_post_exit:worker", "fail_post_exit:hop", "all_healthy"})
    have: set[str] = set()
    chosen = []
    for _ in range(20000):
        if have >= want:
            break
        s = bytes(rng.getrandbits(8) for _ in range(32))
        gain = features(planmod.generate_plan("probe", s)) - have
        if len(gain) >= (2 if len(have) < len(want) - 4 else 1):
            chosen.append(s)
            have |= gain
    assert have >= want, sorted(want - have)
    return chosen


def main() -> int:
    import random
    push_bundle()
    rng = random.Random(20261220)
    results = []
    base = ROOT / "reports" / "local-gvisor-e2e"
    seeds = coverage_seeds(rng)
    n = len(seeds)
    seeds.append(bytes(rng.getrandbits(8) for _ in range(32)))  # tamper run
    for i, seed in enumerate(seeds):
        tamper = i == n
        p = planmod.generate_plan(f"D2-L{i + 1:02d}", seed)
        import hashlib
        p["helper_sha256"] = hashlib.sha256((ROOT / "fixture/d2/probe_d2.py").read_bytes()).hexdigest()
        out = base / p["trial_id"]
        report = run_trial(p, tamper, out)
        (out / "plan.json").write_text(json.dumps(p, indent=1))
        r = check_trial(p, out, report, tamper)
        r["tamper_run"] = tamper
        results.append(r)
        print(json.dumps(r), flush=True)
    (base / "summary.json").write_text(json.dumps(results, indent=2))
    failed = [r for r in results if r["problems"]]
    print(f"\n{len(results) - len(failed)}/{len(results)} local gVisor trials passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
