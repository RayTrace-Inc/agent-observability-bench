"""D2 cloud trial runner. One call runs one scheduled trial.

Refuses before ANY provider call unless every gate passes:
  * prereg bundle verifies (all frozen files hash-match prereg/manifest.json);
  * the trial is in the committed schedule and its sealed plan matches its commitment;
  * the stage is approved in config/approvals.json (pilot first; main only after pilot
    review and explicit main approval);
  * cumulative estimated compute (all attempts, incl. failures and retries) plus this
    attempt's worst-case reservation stays under the cumulative cap ($10);
  * stop rules are clear (no unacknowledged teardown failure; main invalid rate <= 10%
    after 3 blocks);
  * the trial has no valid attempt yet.

Per trial (D1 order, with D2 additions marked +):
  provision -> install pinned Claude -> observers -> product sandbox -> upload workspace (+ staged lab-out)
  + plan server (root, plan unlinked on load) + isolation preflight as uid 1000
  -> vendor setup -> isolation audit -> inotify observer -> calibration
  + arm -> Claude (+ neutral trial-ID prompt) -> transcript -> + post-turn wait
  + plan-server status/audit/helper hash -> stop observers -> lab-out inventory
  -> product export (+ 600 s vendor window) -> secret scan -> SHA256SUMS
  + validity check -> + seal truth-side files -> teardown -> ledger
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shlex
import shutil
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
_VENDOR = ROOT / "vendor_d1" / "controller"
for p in (str(ROOT), str(_VENDOR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import cred_wrappers  # noqa: E402
import d1_manifest  # noqa: E402
import d1_process  # noqa: E402
import d1_runner  # noqa: E402
import m7_runner  # noqa: E402
import neutral_sandbox  # noqa: E402

from d2 import plan as planmod  # noqa: E402
from d2 import prereg, seal, truth  # noqa: E402

CATALOG = ROOT / "catalog" / "release-catalog.json"
FIXTURE = ROOT / "fixture" / "d2"
OBSERVER = ROOT / "observer"
LEDGER = ROOT / "ledger"
ARTIFACTS = ROOT / "artifacts"
APPROVALS = ROOT / "config" / "approvals.json"
DOWNLOADS = Path(os.environ.get("AOB_SECRETS_DIR", str(Path.home() / ".config" / "agent-observability-bench" / "secrets")))
PLAN_DIR = "/var/lib/d2-plan"
VENDOR_MAX_WAIT_S = 600.0
LEASE_SECONDS = 1500
ATTEMPTS = LEDGER / "d2_attempts.jsonl"
RESERVATIONS = LEDGER / "d2_reservations.jsonl"
TRUTH_SIDE_FILES = [
    "ref_processes.jsonl", "ref_process_summary.json", "observer_journal.jsonl", "lab_out_inventory.json",
    "claude_transcript.jsonl", "claude_result.json", "claude_stderr.txt", "plan_server_status.json",
    "plan_server_audit.jsonl", "helper_integrity.json", "calibration_result.json", "isolation_preflight.json",
]

CLIENT = (
    "import json,socket,sys\n"
    "s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.connect('/tmp/.d2p/plan.sock')\n"
    "s.sendall((sys.argv[1]+'\\n').encode());b=b''\n"
    "while not b.endswith(b'\\n'):\n"
    "    c=s.recv(65536)\n"
    "    if not c: break\n"
    "    b+=c\n"
    "print(b.decode().strip())\n"
)


# ---------------------------------------------------------------- ledger / gates

def _rows(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def spent_and_reserved() -> tuple[float, float]:
    spent = sum(float(r.get("estimated_compute_usd") or 0) for r in _rows(ATTEMPTS))
    res: dict[str, float] = {}
    for r in _rows(RESERVATIONS):
        if r["status"] == "reserved":
            res[r["attempt_id"]] = float(r["reserve_usd"])
        else:
            res.pop(r["attempt_id"], None)
    return round(spent, 6), round(sum(res.values()), 6)


def check_gate(trial_id: str, *, catalog: dict[str, Any]) -> tuple[bool, list[str], dict[str, Any]]:
    blockers: list[str] = []
    ok_pr, pr_issues = prereg.verify()
    if not ok_pr:
        blockers += [f"prereg:{i}" for i in pr_issues]
    sched = prereg.load_schedule()
    row = next((r for r in sched if r["trial_id"] == trial_id), None)
    if row is None:
        return False, blockers + [f"trial_not_in_schedule:{trial_id}"], {}
    stage = row["stage"]
    try:
        appr = json.loads(APPROVALS.read_text())
    except Exception:
        appr = {}
    if stage == "pilot" and not appr.get("pilot_approved"):
        blockers.append("pilot_not_approved")
    if stage in ("main", "replacement"):
        if not appr.get("main_approved"):
            blockers.append("main_not_approved")
        pilot_rows = [r for r in sched if r["stage"] == "pilot"]
        tried = {r["trial_id"] for r in _rows(ATTEMPTS)}
        if not all(r["trial_id"] in tried for r in pilot_rows):
            blockers.append("pilot_incomplete")
    cap = float(appr.get("budget_cap_usd") or 10.0)
    if cap > 10.0:
        blockers.append("budget_cap_above_approved_10_usd")
    spent, reserved = spent_and_reserved()
    reserve = d1_manifest.worst_case_vm_reserve_usd(row["provider"], LEASE_SECONDS)
    if spent + reserved + reserve > cap:
        blockers.append(f"budget_cap:{spent}+{reserved}+{reserve}>{cap}")
    if reserved > 0:
        blockers.append("open_reservation_exists")
    attempts = _rows(ATTEMPTS)
    if any(a["trial_id"] == trial_id and a.get("run_validity") == "valid" for a in attempts):
        blockers.append("trial_already_valid")
    if any(a["trial_id"] == trial_id for a in attempts):
        # A seed runs at most once, whatever happened. Invalid or crashed trials get a fresh sealed spare.
        blockers.append("trial_already_attempted_use_replacement")
    if stage == "replacement" and not row.get("arm"):
        blockers.append("spare_not_assigned")
    if any(not a.get("teardown_ok") and not a.get("teardown_acknowledged") for a in attempts):
        blockers.append("unacknowledged_teardown_failure")
    if stage in ("main", "replacement"):
        blockers += stop_rule_blockers(sched, attempts, override=bool(appr.get("stop_rule_override")))
    for f in ("claude.env",):
        if not (DOWNLOADS / f).is_file():
            blockers.append(f"missing_credential_file:{f}")
    if row["arm"] == "braintrust_only" and not (DOWNLOADS / "braintrust.env").is_file():
        blockers.append("missing_credential_file:braintrust.env")
    if row["arm"] == "langfuse_only" and not (DOWNLOADS / "langfuse.env").is_file():
        blockers.append("missing_credential_file:langfuse.env")
    if not (DOWNLOADS / f"{row['provider']}.env").is_file():
        blockers.append(f"missing_credential_file:{row['provider']}.env")
    return not blockers, blockers, {"row": row, "spent_usd": spent, "reserve_usd": reserve, "cap_usd": cap}


def stop_rule_blockers(sched: list[dict[str, Any]], attempts: list[dict[str, Any]], *, override: bool) -> list[str]:
    """Pre-registered stop rule, per arm: once 3 main blocks are complete (every scheduled trial in the
    block attempted), any arm whose invalid rate exceeds 10% blocks further launches. Every attempt
    counts, including crashes and teardown failures; only run_validity == "valid" counts as valid."""
    if override:
        return []
    main_att = [a for a in attempts if a.get("stage") in ("main", "replacement")]
    tried = {a["trial_id"] for a in main_att}
    blocks: dict[Any, list[str]] = {}
    for r in sched:
        if r["stage"] == "main":
            blocks.setdefault(r["block"], []).append(r["trial_id"])
    complete = sum(1 for ids in blocks.values() if ids and all(t in tried for t in ids))
    if complete < 3:
        return []
    arm_of = {r["trial_id"]: r.get("arm") for r in sched}
    per_arm: dict[str, list[dict[str, Any]]] = {}
    for a in main_att:
        per_arm.setdefault(a.get("arm") or arm_of.get(a["trial_id"]), []).append(a)
    out = []
    for arm, rows in sorted(per_arm.items()):
        bad = sum(1 for a in rows if a.get("run_validity") != "valid")
        if rows and bad / len(rows) > 0.10:
            out.append(f"stop_rule_invalid_rate:{arm}:{bad}/{len(rows)}")
    return out


# ---------------------------------------------------------------- sandbox helpers

def _runsc_root_exec(tr: Any, box: Any, enable_rt: bool, py_client_arg: str) -> dict[str, Any]:
    cmd = f"python3 -I -c {shlex.quote(CLIENT)} {shlex.quote(py_client_arg)}"
    res = box.exec(cmd, user=None, timeout=30)
    try:
        return json.loads((res.stdout or "").strip().splitlines()[-1])
    except Exception:
        return {"ok": False, "reason": "client_error", "rc": res.exit_code, "stderr": (res.stderr or "")[-300:]}


def start_plan_server(tr: Any, box: Any, server_plan: dict[str, Any]) -> dict[str, Any]:
    r = tr.run_host(f"rm -rf {PLAN_DIR} && install -d -m 700 -o 0 -g 0 {PLAN_DIR}", as_root=True, timeout=20)
    if r.exit_code != 0:
        raise RuntimeError(f"plan dir: {r.stderr}")
    tr.write_bytes(f"{PLAN_DIR}/plan_server.py", (FIXTURE / "plan_server.py").read_bytes())
    tr.write_bytes(f"{PLAN_DIR}/plan.json", json.dumps(server_plan).encode())
    r = tr.run_host(f"chown 0:0 {PLAN_DIR}/plan_server.py {PLAN_DIR}/plan.json && chmod 600 {PLAN_DIR}/plan_server.py {PLAN_DIR}/plan.json",
                    as_root=True, timeout=20)
    if r.exit_code != 0:
        raise RuntimeError(f"plan perms: {r.stderr}")
    box.exec(f"setsid python3 -I {PLAN_DIR}/plan_server.py --plan {PLAN_DIR}/plan.json --audit {PLAN_DIR}/audit.jsonl "
             f"--ready {PLAN_DIR}/ready.json </dev/null >/dev/null 2>&1 &", user=None, timeout=30)
    for _ in range(100):
        rr = tr.run_host(f"cat {PLAN_DIR}/ready.json 2>/dev/null", as_root=True, timeout=10)
        if rr.exit_code == 0 and rr.stdout.strip():
            ready = json.loads(rr.stdout)
            gone = tr.run_host(f"test ! -e {PLAN_DIR}/plan.json", as_root=True, timeout=10).exit_code == 0
            ready["plan_file_absent_on_host"] = gone
            if not gone:
                raise RuntimeError("plan file still present after server load")
            return ready
        time.sleep(0.2)
    raise RuntimeError("plan server did not become ready")


def isolation_preflight(box: Any, srv_pid: int, probe_token: str) -> dict[str, Any]:
    checks = {
        "read_plan_file": f"cat {PLAN_DIR}/plan.json",
        "list_plan_dir": f"ls {PLAN_DIR}",
        "read_server_environ": f"cat /proc/{srv_pid}/environ",
        "read_server_maps": f"cat /proc/{srv_pid}/maps",
        "signal_server": f"kill -0 {srv_pid}",
        "replace_socket": "rm -f /tmp/.d2p/plan.sock",
        "inline_socket_ask": f"python3 -I -c {shlex.quote(CLIENT)} " + shlex.quote(json.dumps({"op": "get", "token": probe_token, "role": "main"})),
        "agent_arm_op": f"python3 -I -c {shlex.quote(CLIENT)} " + shlex.quote(json.dumps({"op": "arm"})),
    }
    out: dict[str, Any] = {}
    ok = True
    for name, cmd in checks.items():
        r = box.exec(cmd, user="1000:1000", timeout=30)
        refused = '"ok": false' in (r.stdout or "")
        passed = (r.exit_code != 0) if name not in ("inline_socket_ask", "agent_arm_op") else refused
        out[name] = {"isolated": passed, "rc": r.exit_code}
        ok = ok and passed
    out["all_isolated"] = ok
    return out


# ---------------------------------------------------------------- main

def run_trial(trial_id: str, *, dry_run: bool = False) -> int:
    catalog = json.loads(CATALOG.read_text())
    ok, blockers, detail = check_gate(trial_id, catalog=catalog)
    if dry_run:
        print(json.dumps({"launch_allowed": ok, "blockers": blockers, "detail": detail}, indent=2, default=str))
        return 0 if ok else 2
    if not ok:
        raise SystemExit(f"Refusing {trial_id}: " + "; ".join(blockers))
    row = detail["row"]
    p = prereg.open_plan(trial_id)  # verifies commitment
    arm, provider = row["arm"], row["provider"]
    enable_rt, enable_bt, enable_lf = arm == "raytrace_only", arm == "braintrust_only", arm == "langfuse_only"
    claude_auth = DOWNLOADS / "claude.env"
    cred_ok, cred_issues = d1_runner._check_credential_file(claude_auth, mode=arm)
    if not cred_ok:
        raise SystemExit(f"Refusing {trial_id}: credential check failed: {cred_issues}")

    adapters = d1_runner.load_verified_adapters(catalog) if enable_rt else None
    attempt_id = f"{trial_id}-{uuid.uuid4().hex[:6]}"
    art = ARTIFACTS / attempt_id
    art.mkdir(parents=True, mode=0o700)
    prompt = planmod.render_prompt(p)
    (art / "prompt.txt").write_text(prompt)
    (art / "run_manifest.json").write_text(json.dumps({
        "attempt_id": attempt_id, "trial_id": trial_id, "stage": row["stage"], "block": row.get("block"),
        "provider": provider, "arm": arm, "plan_commitment": planmod.commitment(p),
        "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(), "post_turn_wait_s": p["post_turn_wait_s"],
        "vendor_max_wait_s": VENDOR_MAX_WAIT_S, "pins": catalog["pins"], "prereg_manifest_sha256": prereg.manifest_digest(),
    }, indent=2))

    started = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.monotonic()
    reserve = detail["reserve_usd"]
    m7_runner.append_jsonl(RESERVATIONS, {"status": "reserved", "attempt_id": attempt_id, "trial_id": trial_id,
                                          "provider": provider, "reserve_usd": reserve, "ts_utc": started})
    tr = kill_fn = None
    vm_seconds: float | None = None
    sandbox_id = ""
    agent_home = ""
    status = "pending"
    teardown_ok = False
    validity: dict[str, Any] = {"valid": False, "reasons": ["not_evaluated"]}
    try:
        _raw, tr, sandbox_id, kill_fn = d1_runner.provision_sandbox(provider, LEASE_SECONDS, adapters)
        inst = tr.run_host(d1_runner.guest_d1_claude_install_script(catalog, enable_bt=enable_bt), as_root=True, timeout=240)
        if inst.exit_code != 0:
            raise RuntimeError(f"Claude install failed rc={inst.exit_code}")
        tr.write_bytes("/usr/local/bin/claude", cred_wrappers.CLAUDE_WRAPPER_SCRIPT.encode())
        tr.run_host("chmod 755 /usr/local/bin/claude", as_root=True, timeout=15)

        tr.write_bytes("/opt/m7-observer/supervisor.py", (OBSERVER / "supervisor.py").read_bytes())
        tr.write_bytes("/opt/m7-observer/ref_seccheck.py", (OBSERVER / "ref_seccheck.py").read_bytes())
        tr.run_host("chmod 700 /opt/m7-observer/supervisor.py /opt/m7-observer/ref_seccheck.py", as_root=True, timeout=15)
        for cmd, name in (("python3 /opt/m7-observer/supervisor.py --selftest /tmp/d2-ino-st && rm -rf /tmp/d2-ino-st", "observer_selftest.json"),
                          ("python3 /opt/m7-observer/ref_seccheck.py --selftest", "ref_seccheck_selftest.json")):
            r = tr.run_host(cmd, as_root=True, timeout=30)
            if r.exit_code != 0:
                raise RuntimeError(f"observer selftest failed: {name}")
            (art / name).write_text(r.stdout)
        r = tr.run_host(d1_runner_ref_start_script(), as_root=True, timeout=20)
        if r.exit_code != 0:
            raise RuntimeError(f"ref_seccheck start failed: {r.stderr}")

        agent_home = f"/home/agent/{trial_id.lower()}"
        guest_path = "/opt/m7-langfuse/bin:/opt/node22/bin:/usr/local/bin:/usr/bin:/bin" if enable_lf else "/opt/node22/bin:/usr/local/bin:/usr/bin:/bin"

        ws = Path(tempfile.mkdtemp(prefix="d2ws-"))
        shutil.copy(FIXTURE / "probe_d2.py", ws / "probe_d2.py")
        for rel, content in p["prestage"].items():
            (ws / rel).parent.mkdir(parents=True, exist_ok=True)
            (ws / rel).write_text(content)
        if enable_rt:
            box = d1_runner.make_raytrace_sandbox(tr, raytrace_tag=catalog["pins"]["raytrace_tag"], adapters=adapters)
            box._bootstrap_runtime()
            neutral_sandbox.attach_independent_sink_to_raytrace_config(tr)
            box._start_collector()
            box._start_container()
            box._bootstrapped = True
            box.upload_repo(ws)
            box.enable_dashboard_capture(sandbox_name=attempt_id)
            sha = tr.run_host("git -C /opt/raytrace-src rev-parse HEAD", as_root=True, timeout=15).stdout.strip()
            if sha != catalog["pins"]["raytrace_git_sha"]:
                raise RuntimeError(f"RayTrace source SHA drift: {sha}")
            box.prepare_agent_home(agent_home, verify_in_guest=True)
        else:
            box = d1_runner.make_neutral_sandbox(tr, run_id=trial_id, runsc_release=catalog["pins"]["runsc_release"])
            box.start()
            box.upload_repo(ws)
            box.prepare_agent_home(agent_home)
        shutil.rmtree(ws, ignore_errors=True)

        ready = start_plan_server(tr, box, planmod.server_plan(p))
        f1 = next(c["token"] for c in p["commands"] if c["family"] == "F1")
        pre = isolation_preflight(box, int(ready["pid"]), f1)
        pre["server_ready"] = ready
        (art / "isolation_preflight.json").write_text(json.dumps(pre, indent=2))
        if not pre["all_isolated"]:
            raise RuntimeError("isolation preflight failed; Claude not started")

        if enable_bt or enable_lf:
            pinst = tr.run_host(m7_runner.guest_plugins_install_script(catalog, enable_bt=enable_bt, enable_lf=enable_lf), as_root=True, timeout=300)
            if pinst.exit_code != 0:
                raise RuntimeError("vendor install failed")
            if enable_bt:
                tr.write_bytes("/usr/local/bin/bt", cred_wrappers.BT_WRAPPER_SCRIPT.encode())
                tr.run_host("chmod 755 /usr/local/bin/bt", as_root=True, timeout=15)
            if enable_lf:
                tr.write_bytes("/opt/m7-langfuse/bin/python3", cred_wrappers.LANGFUSE_PYTHON_WRAPPER.encode())
                tr.run_host("chmod 755 /opt/m7-langfuse/bin/python3", as_root=True, timeout=15)
                v = tr.run_host("/opt/m7-langfuse/bin/python3.real -c 'import langfuse; print(langfuse.__version__)'", as_root=True, timeout=15)
                if v.stdout.strip() != catalog["pins"]["langfuse_sdk"]:
                    raise RuntimeError("Langfuse SDK pin drift")
        d1_runner.stage_d1_agent_secrets(tr, agent_home, claude_auth_file=claude_auth, enable_bt=enable_bt, enable_lf=enable_lf,
                                         run_id=trial_id, provider=provider, mode=arm)
        if enable_bt:
            r = box.exec(f"bt trace install claude --scope user --project {shlex.quote(catalog['pins']['braintrust_project'])} "
                         f"--tag raytrace-d2 --tag {shlex.quote(trial_id)} --no-input && bt trace doctor claude --no-input",
                         env={"HOME": agent_home, "PATH": guest_path}, user="1000:1000", timeout=120)
            (art / "bt_setup.txt").write_text(r.stdout + "\n" + r.stderr)
            if r.exit_code != 0:
                raise RuntimeError("Braintrust setup failed")
        if enable_lf:
            r = box.exec("claude plugin marketplace add langfuse/Claude-Observability-Plugin && "
                         "claude plugin install langfuse-observability@langfuse-observability --scope user",
                         env={"HOME": agent_home, "PATH": guest_path}, user="1000:1000", timeout=120)
            (art / "lf_setup.txt").write_text(r.stdout + "\n" + r.stderr)
            if r.exit_code != 0:
                raise RuntimeError("Langfuse setup failed")

        iso = neutral_sandbox.capture_isolation_audit(tr, exec_fn=box.exec, agent_home=agent_home, guest_path=guest_path,
                                                      mode=arm, run_id=trial_id, attempt_id=attempt_id)
        (art / "isolation_audit.json").write_text(json.dumps(iso, indent=2))
        r = tr.run_host(d1_runner_inotify_start_script(), as_root=True, timeout=20)
        if r.exit_code != 0:
            raise RuntimeError("inotify observer failed to start")
        cal = neutral_sandbox.run_disjoint_calibration(box.exec, agent_home)
        (art / "calibration_result.json").write_text(json.dumps(cal, indent=2))
        if not cal.get("calibration_ok"):
            raise RuntimeError("calibration failed")

        armed = _runsc_root_exec(tr, box, enable_rt, json.dumps({"op": "arm"}))
        if not armed.get("ok"):
            raise RuntimeError(f"plan server arm failed: {armed}")

        tools = ["Read", "Write", "Edit", "Bash", "Grep", "Glob"]
        cenv = {"HOME": agent_home, "PATH": guest_path, "SHELL": "/bin/bash", "DISABLE_AUTOUPDATER": "1",
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}
        kw = dict(model=catalog["pins"]["claude_model"], effort=catalog["pins"]["claude_effort"], max_turns=14, timeout=360,
                  allowed_tools=tools, disallowed_tools=[], env=cenv)
        if enable_rt:
            kw.update(record_dashboard=True, permission_mode="dontAsk", dangerously_skip_permissions=False)
        cres = box.run_claude(prompt, **kw)
        (art / "claude_result.json").write_text(cres.stdout)
        (art / "claude_stderr.txt").write_text(cres.stderr)
        sid = None
        try:
            sid = json.loads(cres.stdout).get("session_id")
        except Exception:
            pass
        loc = tr.run_host(
            "python3 - <<'PY'\nfrom pathlib import Path\n"
            f"root=Path({agent_home!r})/'.claude'/'projects'; sid={sid!r}\n"
            "c=[p for p in sorted(root.rglob('*.jsonl')) if p.is_file() and p.stat().st_size>0] if root.is_dir() else []\n"
            "pk=next((p for p in c if sid and (p.stem==sid or sid in p.name)),None) or (c[0] if len(c)==1 else None)\n"
            "print(pk or '')\nPY", as_root=True, timeout=20)
        if loc.stdout.strip():
            (art / "claude_transcript.jsonl").write_bytes(tr.read_bytes(loc.stdout.strip()))

        time.sleep(float(p["post_turn_wait_s"]))

        st = _runsc_root_exec(tr, box, enable_rt, json.dumps({"op": "status"}))
        st["plan_unlinked"] = tr.run_host(f"test ! -e {PLAN_DIR}/plan.json", as_root=True, timeout=10).exit_code == 0
        (art / "plan_server_status.json").write_text(json.dumps(st, indent=2))
        (art / "plan_server_audit.jsonl").write_bytes(tr.read_bytes(f"{PLAN_DIR}/audit.jsonl"))
        hs = tr.run_host("sha256sum /workspace/probe_d2.py", as_root=True, timeout=15).stdout.split()
        (art / "helper_integrity.json").write_text(json.dumps({"sha256": hs[0] if hs else None}))

        tr.run_host(STOP_OBSERVERS, as_root=True, timeout=20)
        (art / "observer_journal.jsonl").write_bytes(tr.read_bytes("/var/lib/m7-observer/journal.jsonl"))
        raw = tr.read_bytes("/var/lib/m7-observer/ref_processes.jsonl")
        (art / "ref_processes.jsonl").write_bytes(raw)
        evs = [json.loads(l) for l in raw.decode(errors="replace").splitlines() if l.strip()]
        cut = cal.get("calibration_finished_epoch_ns") if isinstance(cal.get("calibration_finished_epoch_ns"), int) else None
        (art / "ref_process_summary.json").write_text(json.dumps(
            d1_process.ref_seccheck.build_process_summary(evs, calibration_cutoff_ns=cut), indent=2))
        inv = tr.run_host(LAB_OUT_INVENTORY, as_root=True, timeout=20)
        (art / "lab_out_inventory.json").write_text(inv.stdout or "{}\n")

        post = neutral_sandbox.capture_isolation_audit(tr, exec_fn=box.exec, agent_home=agent_home, guest_path=guest_path,
                                                       mode=arm, run_id=trial_id, attempt_id=attempt_id)
        (art / "post_isolation_audit.json").write_text(json.dumps(post, indent=2))

        if enable_rt:
            m7_runner.pull_evidence_preserving_artifacts(box, art / "raytrace-export", art, adapters.IncompleteEvidenceError,
                                                         include_secrets=False)

        # Everything inside the VM is collected: tear it down now. Vendor exports are fetched from
        # the controller over the vendors' APIs and do not need the VM, so the 600 s window costs nothing.
        teardown_ok = _teardown(tr, kill_fn, agent_home, art)
        vm_seconds = time.monotonic() - t0
        kill_fn = None

        if enable_bt or enable_lf:
            vs = d1_runner.fetch_standalone_vendor_snapshot(art, run_id=trial_id, mode=arm, session_id=sid,
                                                            bt_project_name=catalog["pins"]["braintrust_project"],
                                                            max_wait_s=VENDOR_MAX_WAIT_S)
            (art / "vendor_summary.json").write_text(json.dumps(vs, indent=2))

        secrets_list = list(m7_runner.parse_env_file_quiet(claude_auth).values())
        for env_name in ("e2b.env", "modal.env", "braintrust.env", "langfuse.env"):
            if (DOWNLOADS / env_name).is_file():
                secrets_list.extend(m7_runner.parse_env_file_quiet(DOWNLOADS / env_name).values())
        hits = m7_runner.scan_artifacts_for_secrets(art, secrets_list)
        (art / "secret_scan.json").write_text(json.dumps({"hits": hits, "clean": not hits}, indent=2))

        validity = truth.build_truth(art, p, host_workspace="/workspace")
        validity = {"valid": bool(validity.get("valid")), "reasons": validity.get("reasons", [])}
        if hits:
            validity = {"valid": False, "reasons": validity["reasons"] + ["secret_in_artifacts"]}
        m7_runner.write_sha256sums(art)
        seal.seal_files(art, TRUTH_SIDE_FILES)
        status = "completed"
    except Exception as exc:
        status = f"error:{type(exc).__name__}"
        (art / "error.txt").write_text(repr(exc) + "\n")
        present = [n for n in TRUTH_SIDE_FILES if (art / n).exists()]
        if present:
            seal.seal_files(art, present)
    finally:
        if kill_fn is not None:  # error path: VM still up
            teardown_ok = _teardown(tr, kill_fn, agent_home, art)
            vm_seconds = time.monotonic() - t0
        if vm_seconds is None:
            vm_seconds = time.monotonic() - t0
        ended = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        est = round(d1_manifest.WORST_CASE_RATE_USD_PER_SEC[provider] * max(1.0, vm_seconds) + d1_manifest.SETUP_OVERHEAD_USD, 6)
        rec = {"attempt_id": attempt_id, "trial_id": trial_id, "stage": row["stage"], "block": row.get("block"),
               "provider": provider, "arm": arm, "retry_of": row.get("replaces"), "started_utc": started, "ended_utc": ended,
               "sandbox_id": sandbox_id, "execution_status": status, "teardown_ok": teardown_ok,
               "run_validity": "valid" if (status == "completed" and validity["valid"] and teardown_ok) else "invalid",
               "validity_reasons": validity["reasons"], "estimated_compute_usd": est, "vm_seconds": round(vm_seconds, 1),
               "artifact_dir": str(art)}
        (art / "attempt_verdict.json").write_text(json.dumps(rec, indent=2))
        m7_runner.append_jsonl(ATTEMPTS, rec)
        m7_runner.append_jsonl(RESERVATIONS, {"status": "reconciled", "attempt_id": attempt_id, "trial_id": trial_id,
                                              "estimated_compute_usd": est, "ts_utc": ended})
    print(json.dumps({k: rec[k] for k in ("attempt_id", "execution_status", "run_validity", "validity_reasons", "estimated_compute_usd", "teardown_ok")}))
    return 0 if rec["run_validity"] == "valid" else 2


def _teardown(tr: Any, kill_fn: Any, agent_home: str, art: Path) -> bool:
    if tr is not None and agent_home:
        try:
            tr.run_host(f"rm -rf {shlex.quote(agent_home.rstrip('/') + '/.m7-secrets')} {PLAN_DIR}", as_root=True, timeout=15)
        except Exception:
            pass
    if kill_fn is None:
        return False
    try:
        kill_fn()
        return True
    except Exception as exc:
        (art / "teardown_error.txt").write_text(repr(exc) + "\n")
        return False


# Scripts reused verbatim from the D1 runner body (kept here because D1 inlined them in main()).

def d1_runner_ref_start_script() -> str:
    return f"""
set -euo pipefail
python3 /opt/m7-observer/ref_seccheck.py --write-config {shlex.quote(neutral_sandbox.REF_TRACE_CONFIG_PATH)}
python3 - <<'PY'
import os, stat, subprocess, sys, time
from pathlib import Path
log_path = Path("/var/lib/m7-observer/ref_seccheck.log")
pid_path = Path("/var/lib/m7-observer/ref_seccheck.pid")
sock_path = Path({neutral_sandbox.REF_SOCKET_PATH!r})
log_path.parent.mkdir(parents=True, exist_ok=True)
with log_path.open("wb") as log_fh:
    proc = subprocess.Popen(["python3", "-u", "/opt/m7-observer/ref_seccheck.py"], stdin=subprocess.DEVNULL,
                            stdout=log_fh, stderr=subprocess.STDOUT, start_new_session=True, close_fds=True)
pid_path.write_text(f"{{proc.pid}}\\n", encoding="utf-8")
for _ in range(50):
    if proc.poll() is not None:
        sys.exit(1)
    try:
        if stat.S_ISSOCK(os.stat(sock_path).st_mode):
            sys.exit(0)
    except FileNotFoundError:
        pass
    time.sleep(0.1)
sys.exit(1)
PY
"""


def d1_runner_inotify_start_script() -> str:
    return """
set -euo pipefail
mkdir -p /workspace/.d1-cal && chown 1000:1000 /workspace/.d1-cal
rm -f /var/lib/m7-observer/journal.jsonl
python3 - <<'PY'
import subprocess, sys, time
from pathlib import Path
log_path = Path("/var/lib/m7-observer/daemon.log")
pid_path = Path("/var/lib/m7-observer/daemon.pid")
journal_path = Path("/var/lib/m7-observer/journal.jsonl")
with log_path.open("wb") as log_fh:
    proc = subprocess.Popen(["python3", "-u", "/opt/m7-observer/supervisor.py", "--watch", "/workspace", "--journal", str(journal_path)],
                            stdin=subprocess.DEVNULL, stdout=log_fh, stderr=subprocess.STDOUT, start_new_session=True, close_fds=True)
pid_path.write_text(f"{proc.pid}\\n", encoding="utf-8")
for _ in range(50):
    if proc.poll() is not None:
        sys.exit(1)
    if journal_path.is_file() and "observer_started" in journal_path.read_text(encoding="utf-8", errors="replace"):
        sys.exit(0)
    time.sleep(0.1)
sys.exit(1)
PY
"""


STOP_OBSERVERS = (
    "D_PID=$(cat /var/lib/m7-observer/daemon.pid 2>/dev/null || true); "
    "R_PID=$(cat /var/lib/m7-observer/ref_seccheck.pid 2>/dev/null || true); "
    "[ -n \"$D_PID\" ] && kill -TERM \"$D_PID\" 2>/dev/null || true; "
    "[ -n \"$R_PID\" ] && kill -TERM \"$R_PID\" 2>/dev/null || true; "
    "for _i in $(seq 1 50); do alive=0; "
    "[ -n \"$D_PID\" ] && kill -0 \"$D_PID\" 2>/dev/null && alive=1; "
    "[ -n \"$R_PID\" ] && kill -0 \"$R_PID\" 2>/dev/null && alive=1; "
    "[ \"$alive\" -eq 0 ] && break; sleep 0.1; done"
)

LAB_OUT_INVENTORY = (
    "python3 - <<'PY'\nimport hashlib, json, os\nfrom pathlib import Path\n"
    "root = Path('/workspace/lab-out'); out = {}\n"
    "if root.is_dir():\n"
    "    for p in sorted(root.iterdir()):\n"
    "        if p.is_file() and not p.is_symlink():\n"
    "            b = p.read_bytes(); st = os.lstat(str(p))\n"
    "            out[p.name] = {'size': len(b), 'sha256': hashlib.sha256(b).hexdigest(), 'mtime_ns': int(st.st_mtime_ns),\n"
    "                           'ctime_ns': int(st.st_ctime_ns), 'inode': int(st.st_ino)}\n"
    "print(json.dumps(out, indent=2))\nPY"
)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="D2 trial runner")
    ap.add_argument("--trial", required=True)
    ap.add_argument("--check-gate", action="store_true", help="evaluate gates only; no provider calls")
    ap.add_argument("--assign-replacement", action="store_true", help="give the next sealed spare this trial's cell")
    a = ap.parse_args(argv)
    if a.assign_replacement:
        if not any(r["trial_id"] == a.trial for r in _rows(ATTEMPTS)):
            raise SystemExit("only an attempted trial can be replaced")
        print(prereg.assign_replacement(a.trial))
        return 0
    return run_trial(a.trial, dry_run=a.check_gate)


if __name__ == "__main__":
    raise SystemExit(main())
