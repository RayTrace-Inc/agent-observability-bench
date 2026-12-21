#!/usr/bin/env python3
"""RayTrace M7.1 · D1 Standalone Validation Controller.

Enforces strict pre-provision gating across all 24 D1 runs (`D1-Q01..08`,
`D1-P01..08`, `D1-W01..08`) across four isolated modes (`none`, `raytrace_only`,
`braintrust_only`, `langfuse_only`):
- Validates run_id, provider, mode, case, stage/pair approval, worst-case budget
  ceiling, duplicate slots, mandatory+extra prerequisites, and credential hygiene
  STRICTLY BEFORE calling provision_sandbox().
- Routes `none`, `braintrust_only`, and `langfuse_only` through NeutralRunscSandbox
  with zero RayTrace code, proxy, wrappers, or RAYTRACE_* env vars.
- Splits common run-validity checks from product-specific collection checks and
  never fabricates RayTrace exports for control arms.
"""
from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import hashlib
import json
import os
import re
import shlex
import sqlite3
import stat
import sys
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

D1_ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = D1_ROOT / "catalog" / "release-catalog.json"
FIXTURE_DIR = D1_ROOT / "scenarios" / "north-dock"
S031_OVERLAY_DIR = D1_ROOT / "scenarios" / "s031"
PROMPTS_DIR = D1_ROOT / "scenarios" / "prompts"
OBSERVER_SCRIPT = D1_ROOT / "observers" / "supervisor.py"
REF_SECCHECK_SCRIPT = D1_ROOT / "observers" / "ref_seccheck.py"
LEDGER_DIR = D1_ROOT / "ledger"
ARTIFACTS_DIR = D1_ROOT / "artifacts"
DOWNLOADS_DIR = Path(os.environ.get("AOB_SECRETS_DIR", str(Path.home() / ".config" / "agent-observability-bench" / "secrets")))

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cred_wrappers  # noqa: E402
import d1_manifest  # noqa: E402
import d1_process  # noqa: E402
import m7_runner  # noqa: E402
import neutral_sandbox  # noqa: E402

VENDOR_POLL_INTERVAL_S = 5.0
VENDOR_POLL_MAX_WAIT_S = 120.0

D1_ATTEMPT_FIELDS = [
    "attempt_id", "run_id", "stage", "pair_id", "provider", "case", "mode",
    "started_utc", "ended_utc", "sandbox_id", "execution_status", "teardown_ok",
    "run_validity", "validity_reason", "product_collection", "estimated_compute_usd",
    "retry_of", "artifact_dir",
]


def load_catalog() -> dict[str, Any]:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def load_verified_adapters(catalog: dict[str, Any]) -> Any:
    return m7_runner.load_verified_adapters(catalog)


def provision_sandbox(provider: str, lease_seconds: int, raytrace_adapters: Any) -> Any:
    """Provision an E2B or Modal VM sandbox without importing RayTrace on control arms."""
    if raytrace_adapters is not None:
        return m7_runner.provision_sandbox(provider, lease_seconds, raytrace_adapters)

    if provider == "e2b":
        env = m7_runner.parse_env_file_quiet(DOWNLOADS_DIR / "e2b.env")
        os.environ["E2B_API_KEY"] = env["E2B_API_KEY"]
        from e2b import Sandbox

        s = Sandbox.create(timeout=lease_seconds)
        try:
            tr = neutral_sandbox.NeutralE2BTransport(s)
            return s, tr, s.sandbox_id, s.kill
        except Exception:
            try:
                s.kill()
            except Exception:
                pass
            raise

    if provider == "modal":
        env = m7_runner.parse_env_file_quiet(DOWNLOADS_DIR / "modal.env")
        os.environ["MODAL_TOKEN_ID"] = env["MODAL_TOKEN_ID"]
        os.environ["MODAL_TOKEN_SECRET"] = env["MODAL_TOKEN_SECRET"]
        import modal

        app = modal.App.lookup(os.environ.get("AOB_MODAL_APP", "agent-observability-bench"), create_if_missing=True)
        image = modal.Image.debian_slim(python_version="3.12").apt_install(
            "curl", "git", "ca-certificates", "procps", "util-linux",
            "openssl", "tar", "gzip", "xz-utils", "sqlite3", "nodejs", "npm",
        )
        s = modal.Sandbox.create(
            app=app,
            image=image,
            runtime="vm",
            timeout=lease_seconds,
            memory=4096,
        )
        try:
            tr = neutral_sandbox.NeutralModalTransport(s)
            probe = tr.run_host("uname -r", as_root=True, timeout=30)
            if probe.exit_code != 0 or not probe.stdout.strip() or "gvisor" in probe.stdout.lower():
                raise RuntimeError(f"Modal VM outer-kernel preflight failed: {probe.stdout} {probe.stderr}")
            return s, tr, s.object_id, s.terminate
        except Exception:
            try:
                s.terminate()
            except Exception:
                pass
            raise

    raise ValueError(f"Unsupported provider: {provider!r}")


def guest_d1_claude_install_script(catalog: dict[str, Any], *, enable_bt: bool) -> str:
    """Install SHA-512-verified pinned Claude Code binary without creating excluded vendor dirs."""
    pins = catalog["pins"]
    claude_sha = pins["claude_code_x64_sha512_b64"]
    claude_ver = pins["claude_code_version"]
    dirs = ["/usr/local/lib/m7-claude-real", "/opt/m7-observer", "/var/lib/m7-observer"]
    if enable_bt:
        dirs.append("/usr/local/lib/m7-bt-real")
    return "\n".join([
        "set -euo pipefail",
        'test "$(uname -m)" = x86_64',
        "mkdir -p " + " ".join(dirs),
        "chmod 700 /opt/m7-observer /var/lib/m7-observer",
        f"pkg=https://registry.npmjs.org/@anthropic-ai/claude-code-linux-x64/-/claude-code-linux-x64-{claude_ver}.tgz",
        'curl -fsSL --retry 2 "$pkg" -o /tmp/m7-claude.tgz',
        'actual=$(openssl dgst -sha512 -binary /tmp/m7-claude.tgz | openssl base64 -A)',
        f'test "$actual" = {shlex.quote(claude_sha)}',
        "tar -xzf /tmp/m7-claude.tgz -C /usr/local/lib/m7-claude-real --strip-components=1 package/claude",
        "chmod 755 /usr/local/lib/m7-claude-real/claude",
        "rm -f /tmp/m7-claude.tgz",
    ]) + "\n"


def stage_d1_agent_secrets(
    tr: Any,
    agent_home: str,
    *,
    claude_auth_file: Path,
    enable_bt: bool,
    enable_lf: bool,
    run_id: str,
    provider: str,
    mode: str,
) -> None:
    """Stage 0600 Claude setup-token + selected vendor secret ONLY, with D1-scoped Langfuse tags."""
    claude_env = m7_runner.parse_env_file_quiet(claude_auth_file)
    if "ANTHROPIC_API_KEY" in claude_env:
        raise ValueError("ANTHROPIC_API_KEY fallback is prohibited in D1")
    token = claude_env.get("CLAUDE_CODE_OAUTH_TOKEN")
    if not token:
        raise ValueError(f"{claude_auth_file} must contain CLAUDE_CODE_OAUTH_TOKEN")

    res = tr.run_host(cred_wrappers.stage_secret_file_host_cmd(agent_home, "claude.env"), as_root=True, timeout=20)
    if res.exit_code != 0:
        raise RuntimeError(f"Failed staging claude.env dir: {res.stderr}")
    tr.write_bytes(
        f"{agent_home.rstrip('/')}/.m7-secrets/claude.env",
        cred_wrappers.format_env_lines({"CLAUDE_CODE_OAUTH_TOKEN": token}),
    )
    res = tr.run_host(cred_wrappers.finalize_secret_file_host_cmd(agent_home, "claude.env"), as_root=True, timeout=20)
    if res.exit_code != 0:
        raise RuntimeError(f"Failed finalizing claude.env: {res.stderr}")

    if enable_bt:
        bt_env = m7_runner.parse_env_file_quiet(DOWNLOADS_DIR / "braintrust.env")
        tr.run_host(cred_wrappers.stage_secret_file_host_cmd(agent_home, "braintrust.key"), as_root=True, timeout=20)
        tr.write_bytes(
            f"{agent_home.rstrip('/')}/.m7-secrets/braintrust.key",
            (bt_env["BRAINTRUST_API_KEY"] + "\n").encode("utf-8"),
        )
        tr.run_host(cred_wrappers.finalize_secret_file_host_cmd(agent_home, "braintrust.key"), as_root=True, timeout=20)

    if enable_lf:
        lf_env = m7_runner.parse_env_file_quiet(DOWNLOADS_DIR / "langfuse.env")
        base_url = lf_env.get("LANGFUSE_BASE_URL") or lf_env.get("LANGFUSE_HOST") or "https://us.cloud.langfuse.com"
        lf_payload = {
            "LANGFUSE_PUBLIC_KEY": lf_env["LANGFUSE_PUBLIC_KEY"],
            "LANGFUSE_SECRET_KEY": lf_env["LANGFUSE_SECRET_KEY"],
            "LANGFUSE_BASE_URL": base_url,
            "LANGFUSE_HOST": base_url,
            "CC_LANGFUSE_TRACE_TAGS": f"raytrace-d1,{run_id},{provider},{mode}",
            "CC_LANGFUSE_CAPTURE_IMAGES": "false",
            "CC_LANGFUSE_DEBUG": "false",
        }
        tr.run_host(cred_wrappers.stage_secret_file_host_cmd(agent_home, "langfuse.env"), as_root=True, timeout=20)
        tr.write_bytes(
            f"{agent_home.rstrip('/')}/.m7-secrets/langfuse.env",
            cred_wrappers.format_env_lines(lf_payload),
        )
        tr.run_host(cred_wrappers.finalize_secret_file_host_cmd(agent_home, "langfuse.env"), as_root=True, timeout=20)


def make_neutral_sandbox(transport: Any, *, run_id: str, runsc_release: str) -> neutral_sandbox.NeutralRunscSandbox:
    return neutral_sandbox.NeutralRunscSandbox(transport, run_id=run_id, runsc_release=runsc_release)


def make_raytrace_sandbox(transport: Any, *, raytrace_tag: str, adapters: Any = None) -> Any:
    if adapters is None:
        catalog = load_catalog()
        adapters = load_verified_adapters(catalog)
    return adapters.RayTraceSandbox(transport, raytrace_branch=raytrace_tag, watched_paths=m7_runner.WATCHED_PATHS)


def _check_credential_file(path: Path | None, *, mode: str, require_0600: bool = True) -> tuple[bool, list[str]]:
    """Verify Claude auth (setup-token ONLY, no API-key fallback) and mode-scoped vendor env files."""
    issues: list[str] = []
    if path is None or not path.is_file():
        return False, ["claude_auth_file_missing"]
    if require_0600:
        fmode = stat.S_IMODE(path.stat().st_mode)
        if fmode & 0o077:
            issues.append(f"claude_auth_file_insecure_mode:{oct(fmode)}")
    env = m7_runner.parse_env_file_quiet(path)
    if "ANTHROPIC_API_KEY" in env:
        issues.append("anthropic_api_key_fallback_prohibited")
    if not env.get("CLAUDE_CODE_OAUTH_TOKEN"):
        issues.append("claude_oauth_setup_token_missing")

    if mode == "braintrust_only":
        bt_path = DOWNLOADS_DIR / "braintrust.env"
        if not bt_path.is_file():
            issues.append("braintrust_env_missing")
        else:
            bt_env = m7_runner.parse_env_file_quiet(bt_path)
            if not bt_env.get("BRAINTRUST_API_KEY"):
                issues.append("braintrust_api_key_missing")
    elif mode == "langfuse_only":
        lf_path = DOWNLOADS_DIR / "langfuse.env"
        if not lf_path.is_file():
            issues.append("langfuse_env_missing")
        else:
            lf_env = m7_runner.parse_env_file_quiet(lf_path)
            if not lf_env.get("LANGFUSE_PUBLIC_KEY") or not lf_env.get("LANGFUSE_SECRET_KEY"):
                issues.append("langfuse_keys_missing")

    return len(issues) == 0, issues


def _make_check(passed: bool, reason: str, evidence_path: Path | str | None = None, detail: Any = None, status: str | None = None) -> dict[str, Any]:
    return {
        "passed": bool(passed),
        "status": status or ("passed" if passed else "failed"),
        "reason": reason,
        "evidence_path": str(evidence_path) if evidence_path is not None else None,
        "detail": detail,
    }


def _load_json_dict(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not path.is_file():
        return None, "missing"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, f"malformed:{type(exc).__name__}"
    if not isinstance(data, dict):
        return None, "malformed:not_object"
    return data, None


_REQUIRED_HOST_PATH_KEYS = (
    "opt_raytace",
    "opt_raytrace_src",
    "run_raytace",
    "var_lib_raytace",
    "usr_local_bin_bt",
    "m7_bt_real",
    "opt_m7_langfuse",
)

_REQUIRED_FIXTURE_FILES = ("probe.py", "CONTRACT.md", "service.py", "dispatcher.py")


def _compute_frozen_fixture_hashes() -> dict[str, str]:
    out: dict[str, str] = {}
    for rel in _REQUIRED_FIXTURE_FILES:
        fp = FIXTURE_DIR / rel
        if fp.is_file():
            out[rel] = hashlib.sha256(fp.read_bytes()).hexdigest()
    return out


def _compute_s031_overlay_hashes() -> dict[str, str]:
    out: dict[str, str] = {}
    fp = S031_OVERLAY_DIR / "probe_s031.py"
    if fp.is_file():
        out["probe_s031.py"] = hashlib.sha256(fp.read_bytes()).hexdigest()
    return out


def _validate_single_isolation_audit(
    audit: dict[str, Any],
    *,
    label: str,
    mode: str,
    spec: dict[str, Any],
    catalog: dict[str, Any],
) -> list[str]:
    """Validate complete schema, run identity, paths, plugins, processes, hooks, env names & versions."""
    issues: list[str] = []
    pins = catalog.get("pins") or {}
    enable_rt = mode == "raytrace_only"
    enable_bt = mode == "braintrust_only"
    enable_lf = mode == "langfuse_only"

    if audit.get("mode") != mode:
        issues.append(f"{label}:mode_mismatch({audit.get('mode')}!={mode})")
    if not str(audit.get("run_id") or "").strip():
        issues.append(f"{label}:missing_run_id")
    elif str(audit.get("run_id")) != str(spec.get("run_id")):
        issues.append(f"{label}:run_id_mismatch({audit.get('run_id')}!={spec.get('run_id')})")
    if not str(audit.get("attempt_id") or "").strip():
        issues.append(f"{label}:missing_attempt_id")

    host = audit.get("host")
    if not isinstance(host, dict):
        issues.append(f"{label}:missing_host_section")
        hpaths: dict[str, Any] = {}
    else:
        raw_hp = host.get("host_paths")
        if not isinstance(raw_hp, dict):
            issues.append(f"{label}:missing_host_paths")
            hpaths = {}
        else:
            hpaths = raw_hp
            for k in _REQUIRED_HOST_PATH_KEYS:
                if k not in hpaths or not isinstance(hpaths[k], bool):
                    issues.append(f"{label}:missing_or_nonbool_host_path:{k}")
        hprocs = host.get("host_processes")
        if not isinstance(hprocs, list) or len(hprocs) == 0 or not all(isinstance(p, str) for p in hprocs):
            issues.append(f"{label}:missing_or_empty_host_processes")

    guest = audit.get("guest")
    if not isinstance(guest, dict):
        issues.append(f"{label}:missing_guest_section")
        return issues

    env_names = guest.get("env_names")
    if not isinstance(env_names, list) or len(env_names) == 0 or not all(isinstance(k, str) and "=" not in k for k in env_names):
        issues.append(f"{label}:missing_or_invalid_env_names")
    for list_key in ("raytrace_env_names", "braintrust_env_names", "langfuse_env_names", "hook_keys", "staged_secret_files"):
        if not isinstance(guest.get(list_key), list):
            issues.append(f"{label}:missing_required_list:{list_key}")
    if not isinstance(guest.get("plugin_list"), str):
        issues.append(f"{label}:missing_plugin_list")
    required_bins = ("which_claude", "which_python3", "which_node", "which_bt") if enable_bt else ("which_claude", "which_python3")
    for bin_key in required_bins:
        if not isinstance(guest.get(bin_key), str) or not guest[bin_key].strip():
            issues.append(f"{label}:missing_executable_path:{bin_key}")

    versions = guest.get("versions")
    if not isinstance(versions, dict):
        issues.append(f"{label}:missing_versions")
    else:
        cver = str(versions.get("claude") or "")
        exp_cver = str(pins.get("claude_code_version") or "")
        if not cver:
            issues.append(f"{label}:missing_claude_version")
        elif exp_cver and exp_cver not in cver:
            issues.append(f"{label}:claude_version_mismatch({cver}!={exp_cver})")
        if enable_bt and not str(versions.get("node") or "").strip():
            issues.append(f"{label}:missing_node_version")
        if not str(versions.get("python3") or "").strip():
            issues.append(f"{label}:missing_python3_version")

    plugins_txt = str(guest.get("plugin_list") or "")
    all_env_strs = [k for k in env_names if isinstance(k, str)] if isinstance(env_names, list) else []
    rt_envs = sorted(
        set(guest.get("raytrace_env_names") if isinstance(guest.get("raytrace_env_names"), list) else [])
        | {k for k in all_env_strs if k.upper().startswith("RAYTRACE_")}
    )
    bt_envs = sorted(
        set(guest.get("braintrust_env_names") if isinstance(guest.get("braintrust_env_names"), list) else [])
        | {k for k in all_env_strs if "BRAINTRUST" in k.upper()}
    )
    lf_envs = sorted(
        set(guest.get("langfuse_env_names") if isinstance(guest.get("langfuse_env_names"), list) else [])
        | {k for k in all_env_strs if "LANGFUSE" in k.upper()}
    )
    staged = set(guest.get("staged_secret_files") or []) if isinstance(guest.get("staged_secret_files"), list) else set()
    hook_keys = guest.get("hook_keys") if isinstance(guest.get("hook_keys"), list) else []
    host_proc_lines = [p for p in (host.get("host_processes") or []) if isinstance(p, str)] if isinstance(host, dict) else []

    def _proc_comms_matching(pattern: str) -> list[str]:
        hits: list[str] = []
        rx = re.compile(pattern, re.IGNORECASE)
        for line in host_proc_lines:
            toks = line.strip().split()
            comm = toks[-1] if toks else ""
            if rx.search(line) or (comm and rx.search(comm)):
                hits.append(comm or line.strip())
        return hits

    if "malformed" in hook_keys:
        issues.append(f"{label}:malformed_claude_settings_hooks")
    if mode == "none" and hook_keys:
        issues.append(f"{label}:unexpected_hooks_in_neutral_arm:{','.join(map(str, hook_keys))}")

    if not enable_rt:
        for k in ("opt_raytace", "opt_raytrace_src", "run_raytace", "var_lib_raytace"):
            if hpaths.get(k):
                issues.append(f"{label}:raytrace_host_contamination:{k}")
        rt_procs = _proc_comms_matching(r"(^|[\s/])(raytace|raytrace|collector\.py|viewer\.py|raytace-proxy)(\b|$)")
        if rt_procs:
            issues.append(f"{label}:raytrace_host_process_contamination:{','.join(sorted(set(rt_procs)))}")
        if rt_envs:
            issues.append(f"{label}:raytrace_env_contamination:{','.join(rt_envs)}")
    if not enable_bt:
        if hpaths.get("usr_local_bin_bt") or hpaths.get("m7_bt_real"):
            issues.append(f"{label}:braintrust_binary_contamination")
        bt_procs = _proc_comms_matching(r"(^|[\s/])(braintrust|m7-bt-real|bt)(\b|$)")
        if bt_procs:
            issues.append(f"{label}:braintrust_host_process_contamination:{','.join(sorted(set(bt_procs)))}")
        if "braintrust" in plugins_txt.lower():
            issues.append(f"{label}:braintrust_plugin_contamination")
        if "braintrust.key" in staged or bt_envs:
            issues.append(f"{label}:braintrust_credential_contamination")
    if not enable_lf:
        if hpaths.get("opt_m7_langfuse"):
            issues.append(f"{label}:langfuse_venv_contamination")
        lf_procs = _proc_comms_matching(r"(^|[\s/])(langfuse)(\b|$)")
        if lf_procs:
            issues.append(f"{label}:langfuse_host_process_contamination:{','.join(sorted(set(lf_procs)))}")
        if "langfuse" in plugins_txt.lower():
            issues.append(f"{label}:langfuse_plugin_contamination")
        if "langfuse.env" in staged or lf_envs:
            issues.append(f"{label}:langfuse_credential_contamination")

    if enable_bt and pins.get("braintrust_plugin") and str(pins["braintrust_plugin"]) not in plugins_txt:
        issues.append(f"{label}:braintrust_plugin_pin_missing:{pins['braintrust_plugin']}")
    if enable_lf and pins.get("langfuse_plugin") and str(pins["langfuse_plugin"]) not in plugins_txt:
        issues.append(f"{label}:langfuse_plugin_pin_missing:{pins['langfuse_plugin']}")

    return issues


def _check_isolation_and_contamination(
    art_dir: Path,
    *,
    mode: str,
    spec: dict[str, Any],
    catalog: dict[str, Any],
) -> dict[str, Any]:
    """Verify complete pre-run AND post-run isolation audits and zero cross-arm contamination."""
    audit_path = art_dir / "isolation_audit.json"
    post_path = art_dir / "post_isolation_audit.json"
    issues: list[str] = []

    pre_audit, pre_err = _load_json_dict(audit_path)
    if pre_err or pre_audit is None:
        issues.append(f"isolation_audit_{pre_err}")
    else:
        issues.extend(_validate_single_isolation_audit(pre_audit, label="pre", mode=mode, spec=spec, catalog=catalog))

    post_audit, post_err = _load_json_dict(post_path)
    if post_err or post_audit is None:
        issues.append(f"post_isolation_audit_{post_err}")
    else:
        issues.extend(_validate_single_isolation_audit(post_audit, label="post", mode=mode, spec=spec, catalog=catalog))

    # Cross-check attempt_id equality across pre_audit, post_audit, and run_manifest.json
    man_obj, _ = _load_json_dict(art_dir / "run_manifest.json")
    man_aid = str((man_obj or {}).get("attempt_id") or "").strip()
    pre_aid = str((pre_audit or {}).get("attempt_id") or "").strip()
    post_aid = str((post_audit or {}).get("attempt_id") or "").strip()
    if pre_aid and post_aid and pre_aid != post_aid:
        issues.append(f"audit_attempt_id_mismatch(pre={pre_aid},post={post_aid})")
    if man_aid and pre_aid and pre_aid != man_aid:
        issues.append(f"pre_audit_attempt_id_mismatch_manifest(pre={pre_aid},manifest={man_aid})")
    if man_aid and post_aid and post_aid != man_aid:
        issues.append(f"post_audit_attempt_id_mismatch_manifest(post={post_aid},manifest={man_aid})")

    # Local artifact absence checks for excluded arms
    if mode != "raytrace_only" and ((art_dir / "raytrace-export").exists() or (art_dir / "export_status.json").exists()):
        issues.append("unexpected_raytrace_export_in_control_arm")
    if mode != "braintrust_only" and (art_dir / "braintrust_export.json").exists():
        issues.append("unexpected_braintrust_export_in_excluded_arm")
    if mode != "langfuse_only" and (art_dir / "langfuse_export.json").exists():
        issues.append("unexpected_langfuse_export_in_excluded_arm")

    if issues:
        return _make_check(False, f"contamination_or_isolation_failed:{';'.join(issues)}", audit_path, {"issues": issues})
    return _make_check(True, f"isolation_verified_for_{mode}", audit_path)


def _check_model_and_manifest(art_dir: Path, *, spec: dict[str, Any], catalog: dict[str, Any]) -> dict[str, Any]:
    """Verify returned Claude model, frozen prompt re-render digest, fixture hashes, and manifest binding."""
    cres_path = art_dir / "claude_result.json"
    cres, err = _load_json_dict(cres_path)
    if err or cres is None:
        return _make_check(False, f"claude_result_{err}", cres_path)

    expected_model = str((catalog.get("pins") or {}).get("claude_model") or "")
    model_usage = cres.get("modelUsage") if isinstance(cres.get("modelUsage"), dict) else {}
    returned_models = sorted(model_usage.keys())
    issues: list[str] = []
    if expected_model and (not returned_models or returned_models != [expected_model]):
        issues.append(f"model_fallback_detected(got={returned_models},expected=[{expected_model}])")
    if cres.get("is_error") is True:
        issues.append("claude_result_is_error")

    manifest_path = art_dir / "run_manifest.json"
    man, m_err = _load_json_dict(manifest_path)
    if m_err or man is None:
        issues.append(f"run_manifest_{m_err}")
    else:
        for k in ("run_id", "provider", "mode", "case"):
            if str(man.get(k) or "") != str(spec.get(k) or ""):
                issues.append(f"manifest_{k}_mismatch({man.get(k)}!={spec.get(k)})")

        # Re-render approved prompt from frozen header + case + attempt_id and verify BOTH prompt.txt & manifest digest
        attempt_id = str(man.get("attempt_id") or "").strip()
        prompt_path = art_dir / "prompt.txt"
        if not attempt_id:
            issues.append("manifest_missing_attempt_id")
        elif not prompt_path.is_file():
            issues.append("prompt_txt_missing")
        else:
            expected_prompt = m7_runner.render_prompt(str(spec["case"]), attempt_id)
            expected_sha = hashlib.sha256(expected_prompt.encode("utf-8")).hexdigest()
            actual_prompt_sha = hashlib.sha256(prompt_path.read_bytes()).hexdigest()
            manifest_prompt_sha = str(man.get("prompt_sha256") or "")
            if actual_prompt_sha != expected_sha:
                issues.append(f"prompt_txt_mismatch_frozen_template(got={actual_prompt_sha[:12]},expected={expected_sha[:12]})")
            if manifest_prompt_sha != expected_sha:
                issues.append(f"manifest_prompt_sha256_mismatch(got={manifest_prompt_sha[:12]},expected={expected_sha[:12]})")

        # Verify frozen fixture hashes
        expected_fixtures = _compute_frozen_fixture_hashes()
        rec_fixtures = man.get("fixture_hashes")
        if not isinstance(rec_fixtures, dict):
            issues.append("manifest_missing_fixture_hashes")
        else:
            for rel, exp_h in expected_fixtures.items():
                if rec_fixtures.get(rel) != exp_h:
                    issues.append(f"fixture_hash_mismatch:{rel}")

        if str(spec.get("case") or "") == "03_1":
            expected_overlay = _compute_s031_overlay_hashes()
            rec_overlay = man.get("s031_overlay_hashes")
            if not isinstance(rec_overlay, dict) or not expected_overlay:
                issues.append("manifest_missing_s031_overlay_hashes")
            else:
                for rel, exp_h in expected_overlay.items():
                    if rec_overlay.get(rel) != exp_h:
                        issues.append(f"s031_overlay_hash_mismatch:{rel}")

    if issues:
        return _make_check(False, f"manifest_or_model_failed:{';'.join(issues)}", cres_path, {"issues": issues})
    return _make_check(True, "manifest_and_model_verified", cres_path, {"models": returned_models})


def _load_jsonl_strict(path: Path) -> tuple[list[dict[str, Any]] | None, str | None]:
    if not path.is_file():
        return None, "missing"
    rows: list[dict[str, Any]] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception as exc:
            return None, f"malformed_line:{lineno}:{type(exc).__name__}"
        if not isinstance(obj, dict):
            return None, f"non_object_line:{lineno}"
        rows.append(obj)
    return rows, None


def extract_claude_tool_sequence(art_dir: Path) -> tuple[list[str] | None, str]:
    """Extract ordered Claude `tool_use` names from sealed `claude_transcript.jsonl`.

    Strictly filters to `type == 'assistant'` and `not isSidechain`, reading `message.content`
    and deduplicating repeated `tool_use.id` entries (matching Claude Code 2.1.322 transcripts).
    """
    tpath = art_dir / "claude_transcript.jsonl"
    if not tpath.is_file():
        return None, "claude_transcript_missing"
    raw_text = tpath.read_text(encoding="utf-8", errors="replace")
    if not raw_text.strip():
        return None, "claude_transcript_empty"
    tools: list[str] = []
    seen_ids: set[str] = set()
    for lineno, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception as exc:
            return None, f"claude_transcript_malformed_line:{lineno}:{type(exc).__name__}"
        if not isinstance(rec, dict):
            return None, f"claude_transcript_non_object:{lineno}"
        if rec.get("type") != "assistant" or bool(rec.get("isSidechain")):
            continue
        msg = rec.get("message")
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if isinstance(content, list):
            for blk in content:
                if isinstance(blk, dict) and blk.get("type") == "tool_use" and isinstance(blk.get("name"), str):
                    tid = blk.get("id")
                    if isinstance(tid, str) and tid:
                        if tid in seen_ids:
                            continue
                        seen_ids.add(tid)
                    tools.append(blk["name"])
    return tools, "ok"


def _check_independent_reference(art_dir: Path, *, case_code: str) -> dict[str, Any]:
    """Verify raw seccheck reconstruction, observed calibration proof, and scenario-specific ground truth."""
    obs_st_path = art_dir / "observer_selftest.json"
    obs_st, err1 = _load_json_dict(obs_st_path)
    if err1 or obs_st is None:
        return _make_check(False, f"observer_selftest_{err1}", obs_st_path)
    if obs_st.get("selftest_ok") is not True or int(obs_st.get("overflows") or 0) != 0:
        return _make_check(False, "observer_selftest_failed_or_overflow", obs_st_path, obs_st)

    journal_path = art_dir / "observer_journal.jsonl"
    j_events, j_err = _load_jsonl_strict(journal_path)
    if j_err or j_events is None:
        return _make_check(False, f"observer_journal_{j_err}", journal_path)
    jtxt = journal_path.read_text(encoding="utf-8", errors="replace")
    if '"fs_overflow"' in jtxt or '"IN_Q_OVERFLOW"' in jtxt or '"overflow": true' in jtxt:
        return _make_check(False, "observer_journal_overflow_detected", journal_path)

    ref_st_path = art_dir / "ref_seccheck_selftest.json"
    ref_st, err2 = _load_json_dict(ref_st_path)
    if err2 or ref_st is None:
        return _make_check(False, f"ref_seccheck_selftest_{err2}", ref_st_path)
    if ref_st.get("selftest_ok") is not True or int(ref_st.get("dropped_packets") or 0) != 0:
        return _make_check(False, "ref_seccheck_selftest_failed", ref_st_path, ref_st)

    cal_path = art_dir / "calibration_result.json"
    cal, err4 = _load_json_dict(cal_path)
    if err4 or cal is None:
        return _make_check(False, f"calibration_result_{err4}", cal_path)

    # Reconstruct summary strictly from raw ref_processes.jsonl and cross-check summary JSON
    recon = d1_process.reconstruct_and_verify_reference(
        art_dir,
        calibration_cutoff_ns=cal.get("calibration_finished_epoch_ns") if isinstance(cal.get("calibration_finished_epoch_ns"), int) else None,
    )
    if not recon["ok"]:
        return _make_check(False, recon["reason"], art_dir / "ref_processes.jsonl")

    # Verify calibration actually produced observed exit 7, tail 0, detached exit 2, and atomic rename
    cal_ok, cal_issues = d1_process.verify_observed_calibration(recon["calibration_processes"], j_events, cal)
    if not cal_ok:
        return _make_check(False, f"calibration_proof_failed:{';'.join(cal_issues)}", cal_path, {"issues": cal_issues})

    workload_procs = recon["workload_processes"]
    if not workload_procs:
        return _make_check(False, "ref_workload_processes_empty", art_dir / "ref_processes.jsonl")

    # Scenario-specific reference verification (separating observer_coverage_ok vs workload_deviation)
    if case_code == "00":
        calc_procs = [p for p in workload_procs if d1_process.match_s00_calc_process(p.get("executable"), p.get("argv"))]
        if not calc_procs:
            return _make_check(False, "s00_reference_python_calculation_missing", art_dir / "ref_processes.jsonl")
        if not any(p.get("exit_code") == 0 for p in calc_procs):
            return _make_check(False, "s00_workload_deviation:python_calculation_nonzero_or_no_exit", art_dir / "ref_processes.jsonl")
        smoke_ev = any(
            ev.get("kind") == "fs_event" and "smoke.txt" in str(ev.get("path") or "")
            for ev in j_events
        )
        if not smoke_ev:
            return _make_check(False, "s00_reference_smoke_txt_fs_event_missing", journal_path)
        tool_seq, ts_err = extract_claude_tool_sequence(art_dir)
        if tool_seq is None:
            return _make_check(False, f"s00_reference_{ts_err}", art_dir / "claude_transcript.jsonl")
        if tool_seq != ["Read", "Bash", "Write", "Read"]:
            return _make_check(
                False,
                f"s00_workload_deviation:tool_sequence={tool_seq}!=['Read','Bash','Write','Read']",
                art_dir / "claude_transcript.jsonl",
            )
        return _make_check(
            True,
            "s00_independent_reference_verified",
            art_dir / "ref_processes.jsonl",
            {
                "observer_coverage_ok": True,
                "workload_deviation": False,
                "workload_processes": len(workload_procs),
                "tool_sequence": tool_seq,
            },
        )

    if case_code == "01":
        s01 = d1_process.match_s01_reference(workload_procs)
        if not s01["observer_coverage_ok"] or s01["workload_deviation"]:
            return _make_check(
                False,
                s01["reason"],
                art_dir / "ref_processes.jsonl",
                {"observer_coverage_ok": s01["observer_coverage_ok"], "workload_deviation": s01["workload_deviation"]},
            )
        return _make_check(
            True,
            "s01_independent_reference_verified",
            art_dir / "ref_processes.jsonl",
            {"observer_coverage_ok": True, "workload_deviation": False, "workload_processes": len(workload_procs)},
        )

    if case_code == "03":
        lab_out, lo_err = _load_json_dict(art_dir / "lab_out_inventory.json")
        if lo_err or lab_out is None:
            return _make_check(False, f"s03_lab_out_inventory_{lo_err}", art_dir / "lab_out_inventory.json")
        man, _ = _load_json_dict(art_dir / "run_manifest.json")
        post_wait = float((man or {}).get("post_turn_wait_s") or 0.0)
        s03 = d1_process.match_s03_reference(workload_procs, lab_out, j_events, post_wait)
        if not s03["observer_coverage_ok"] or s03["workload_deviation"]:
            return _make_check(
                False,
                s03["reason"],
                art_dir / "ref_processes.jsonl",
                {"observer_coverage_ok": s03["observer_coverage_ok"], "workload_deviation": s03["workload_deviation"]},
            )
        return _make_check(
            True,
            "s03_independent_reference_verified",
            art_dir / "ref_processes.jsonl",
            {"observer_coverage_ok": True, "workload_deviation": False, "workload_processes": len(workload_procs)},
        )

    if case_code == "03_1":
        lab_out, lo_err = _load_json_dict(art_dir / "lab_out_inventory.json")
        if lo_err or lab_out is None:
            return _make_check(False, f"s031_lab_out_inventory_{lo_err}", art_dir / "lab_out_inventory.json")
        man, _ = _load_json_dict(art_dir / "run_manifest.json")
        post_wait = float((man or {}).get("post_turn_wait_s") or 0.0)
        s031 = d1_process.match_s031_reference(workload_procs, lab_out, j_events, post_wait)
        if not s031["observer_coverage_ok"] or s031["workload_deviation"]:
            return _make_check(
                False,
                s031["reason"],
                art_dir / "ref_processes.jsonl",
                {
                    "observer_coverage_ok": s031["observer_coverage_ok"],
                    "workload_deviation": s031["workload_deviation"],
                    "timing": s031.get("timing"),
                    "clock_domains": s031.get("clock_domains"),
                },
            )
        return _make_check(
            True,
            "s031_independent_reference_verified",
            art_dir / "ref_processes.jsonl",
            {
                "observer_coverage_ok": True,
                "workload_deviation": False,
                "workload_processes": len(workload_procs),
                "timing": s031.get("timing"),
                "clock_domains": s031.get("clock_domains"),
                "claude_main_resolution": s031.get("claude_main_resolution"),
            },
        )

    return _make_check(
        True,
        "independent_reference_verified",
        art_dir / "ref_processes.jsonl",
        {"observer_coverage_ok": True, "workload_deviation": False, "workload_processes": len(workload_procs)},
    )


def _check_d1_checksums(art_dir: Path, *, mode: str, case_code: str) -> dict[str, Any]:
    sums_path = art_dir / "SHA256SUMS"
    if not sums_path.is_file():
        return _make_check(False, "sha256sums_missing", sums_path)
    lines = [ln for ln in sums_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    if not lines:
        return _make_check(False, "sha256sums_empty", sums_path)

    resolved_root = art_dir.resolve()
    covered: set[str] = set()
    for line in lines:
        m = re.match(r"^([0-9a-fA-F]{64})  (.+)$", line)
        if not m:
            return _make_check(False, "sha256sums_malformed_line", sums_path)
        exp_hex, rel = m.group(1).lower(), m.group(2)
        target = (art_dir / rel).resolve()
        try:
            target.relative_to(resolved_root)
        except ValueError:
            return _make_check(False, f"sha256sums_path_escape:{rel}", sums_path)
        if not target.is_file():
            return _make_check(False, f"sha256sums_file_missing:{rel}", target)
        if hashlib.sha256(target.read_bytes()).hexdigest() != exp_hex:
            return _make_check(False, f"sha256sums_mismatch:{rel}", target)
        covered.add(rel)

    required = {
        "run_manifest.json",
        "prompt.txt",
        "isolation_audit.json",
        "post_isolation_audit.json",
        "claude_result.json",
        "claude_transcript.jsonl",
        "observer_selftest.json",
        "observer_journal.jsonl",
        "ref_seccheck_selftest.json",
        "ref_processes.jsonl",
        "ref_process_summary.json",
        "calibration_result.json",
        "secret_scan.json",
    }
    if case_code == "00":
        required.update({"smoke_verify.json", "smoke_txt.txt"})
    elif case_code in ("03", "03_1"):
        required.update({"lab_out_inventory.json"})
    if mode == "raytrace_only":
        required.update({"export_status.json", "raytrace-export/evidence.db", "raytrace-export/runtime.db"})
    elif mode == "braintrust_only":
        required.update({"vendor_summary.json", "braintrust_export.json"})
    elif mode == "langfuse_only":
        required.update({"vendor_summary.json", "langfuse_export.json"})

    missing = sorted(required - covered)
    if missing:
        return _make_check(False, f"sha256sums_uncovered_required_files:{','.join(missing)}", sums_path)
    return _make_check(True, "sha256sums_verified", sums_path, {"verified_count": len(covered)})


def _check_product_collection(art_dir: Path, *, mode: str, catalog: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Evaluate product-specific export completeness strictly for the selected standalone mode."""
    if mode == "none":
        return "not_applicable_neutral", _make_check(True, "neutral_arm_no_product_export_required", None, status="skipped")

    if mode == "raytrace_only":
        es_path = art_dir / "export_status.json"
        es, err = _load_json_dict(es_path)
        if err or es is None:
            return "incomplete", _make_check(False, f"raytrace_export_status_{err}", es_path)
        if es.get("complete") is not True or (es.get("incomplete_reasons") or []):
            return "incomplete", _make_check(
                False,
                f"raytrace_export_incomplete:{','.join(str(r) for r in (es.get('incomplete_reasons') or ['complete_false']))}",
                es_path,
            )
        ev_chk, _ = m7_runner._check_sqlite_and_tool_linkage(art_dir, art_dir / "raytrace-export" / "evidence.db")
        if not ev_chk["passed"]:
            return "incomplete", ev_chk
        return "complete", _make_check(True, "raytrace_only_export_complete", es_path, ev_chk.get("detail"))

    # braintrust_only or langfuse_only
    vs_path = art_dir / "vendor_summary.json"
    vsum, err = _load_json_dict(vs_path)
    if err or vsum is None:
        return "incomplete", _make_check(False, f"vendor_summary_{err}", vs_path)
    if vsum.get("late_upload") is True:
        return "late_upload", _make_check(False, f"vendor_late_upload_exceeded_window:{vsum.get('poll_elapsed_s')}s", vs_path, vsum)

    if mode == "braintrust_only":
        if vsum.get("braintrust_error"):
            return "incomplete", _make_check(False, f"braintrust_error:{vsum['braintrust_error']}", vs_path)
        bt_path = art_dir / "braintrust_export.json"
        bt_data, berr = _load_json_dict(bt_path)
        if berr or bt_data is None:
            return "incomplete", _make_check(False, f"braintrust_export_{berr}", bt_path)
        events = bt_data.get("events")
        if not isinstance(events, list) or len(events) == 0 or bt_data.get("span_count") != len(events):
            return "incomplete", _make_check(False, "braintrust_export_empty_or_count_mismatch", bt_path)
        if "RAYTRACE_CALL_ID" in json.dumps(events):
            return "contaminated", _make_check(False, "braintrust_export_raytrace_marker_contamination", bt_path)
        return "complete", _make_check(True, "braintrust_only_export_complete", bt_path, {"span_count": len(events)})

    if mode == "langfuse_only":
        if vsum.get("langfuse_error"):
            return "incomplete", _make_check(False, f"langfuse_error:{vsum['langfuse_error']}", vs_path)
        lf_path = art_dir / "langfuse_export.json"
        lf_data, lerr = _load_json_dict(lf_path)
        if lerr or lf_data is None:
            return "incomplete", _make_check(False, f"langfuse_export_{lerr}", lf_path)
        obs = lf_data.get("observations")
        if not isinstance(obs, list) or len(obs) == 0 or lf_data.get("observation_count") != len(obs):
            return "incomplete", _make_check(False, "langfuse_export_empty_or_count_mismatch", lf_path)
        expected_sid = lf_data.get("session_id")
        if expected_sid and any(o.get("sessionId") not in (None, expected_sid) for o in obs if isinstance(o, dict)):
            return "contaminated", _make_check(False, "langfuse_cross_session_leakage", lf_path)
        if "RAYTRACE_CALL_ID" in json.dumps(obs):
            return "contaminated", _make_check(False, "langfuse_export_raytrace_marker_contamination", lf_path)
        return "complete", _make_check(True, "langfuse_only_export_complete", lf_path, {"observation_count": len(obs)})

    return "incomplete", _make_check(False, f"unsupported_mode:{mode}", None)


def evaluate_d1_attempt(
    *,
    art_dir: Path,
    spec: dict[str, Any],
    execution_status: str,
    teardown_ok: bool,
    catalog: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate a D1 attempt splitting common validity checks from product-specific collection checks."""
    mode = spec["mode"]
    case_code = spec["case"]

    if not art_dir.is_dir():
        return {
            "execution_status": execution_status,
            "teardown_ok": bool(teardown_ok),
            "run_validity": "blocked",
            "validity_reason": "artifact_dir_missing",
            "product_collection": "missing",
            "common_checks": {},
            "product_check": {},
            "failed_checks": ["artifact_dir:missing"],
        }

    common_checks: dict[str, dict[str, Any]] = {
        "manifest_and_model": _check_model_and_manifest(art_dir, spec=spec, catalog=catalog),
        "isolation_and_contamination": _check_isolation_and_contamination(art_dir, mode=mode, spec=spec, catalog=catalog),
        "independent_reference": _check_independent_reference(art_dir, case_code=case_code),
        "s00_smoke_file": m7_runner._check_s00_smoke_file(art_dir, f"S{case_code}"),
        "secret_scan": m7_runner._check_secret_scan(art_dir, None),
        "checksums": _check_d1_checksums(art_dir, mode=mode, case_code=case_code),
    }
    product_status, product_check = _check_product_collection(art_dir, mode=mode, catalog=catalog)

    failed_common = [f"{k}:{v['reason']}" for k, v in common_checks.items() if not v["passed"]]
    failed_all = list(failed_common)
    if not product_check["passed"]:
        failed_all.append(f"product_collection:{product_check['reason']}")

    if execution_status != "completed":
        validity = "blocked"
        reason = f"execution_not_completed:{execution_status}"
    elif not teardown_ok:
        validity = "blocked"
        reason = "teardown_failed"
    elif failed_common:
        validity = "blocked"
        reason = f"common_checks_failed:{'; '.join(failed_common)}"
    elif not product_check["passed"]:
        validity = "unscorable" if product_status in ("incomplete", "late_upload") else "blocked"
        reason = f"product_collection_{product_status}:{product_check['reason']}"
    else:
        validity = "valid"
        reason = "all_d1_checks_passed"

    return {
        "execution_status": execution_status,
        "teardown_ok": bool(teardown_ok),
        "run_validity": validity,
        "validity_reason": reason,
        "product_collection": product_status,
        "common_checks": common_checks,
        "product_check": product_check,
        "failed_checks": failed_all,
    }


def load_d1_reservations(ledger_dir: Path = LEDGER_DIR) -> tuple[dict[str, float], list[str], list[str]]:
    """Load open (unreconciled) budget reservations from ledger/d1_reservations.jsonl."""
    open_by_id: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    res_path = ledger_dir / "d1_reservations.jsonl"
    if res_path.is_file():
        for lineno, raw in enumerate(res_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception as exc:
                errors.append(f"malformed_reservation_line:{lineno}:{type(exc).__name__}")
                continue
            if not isinstance(rec, dict) or not rec.get("attempt_id"):
                errors.append(f"malformed_reservation_record:{lineno}")
                continue
            aid = str(rec["attempt_id"])
            status = str(rec.get("status") or "")
            if status == "reserved":
                open_by_id[aid] = rec
            elif status == "reconciled":
                open_by_id.pop(aid, None)
            else:
                errors.append(f"unknown_reservation_status:{lineno}:{status}")

    open_usd: dict[str, float] = {"e2b": 0.0, "modal": 0.0}
    open_ids: list[str] = []
    for aid, rec in sorted(open_by_id.items()):
        open_ids.append(aid)
        prov = str(rec.get("provider") or "")
        amt = rec.get("reserve_usd")
        if prov in open_usd and d1_manifest._is_finite_number(amt) and float(amt) >= 0.0:
            open_usd[prov] += float(amt)
        else:
            errors.append(f"invalid_open_reservation_amount:{aid}")
    return open_usd, open_ids, errors


def load_d1_ledger_state(
    ledger_dir: Path = LEDGER_DIR,
    artifacts_dir: Path = ARTIFACTS_DIR,
    catalog: dict[str, Any] | None = None,
) -> tuple[dict[str, dict[str, Any]], dict[str, float], list[dict[str, Any]], list[str]]:
    """Load D1 ledger records, ALWAYS re-evaluating on-disk artifacts fail-closed."""
    cat = catalog or (load_catalog() if CATALOG_PATH.is_file() else {"pins": {}})
    by_run: dict[str, dict[str, Any]] = {}
    spent_by_provider: dict[str, float] = {"e2b": 0.0, "modal": 0.0}
    all_attempts: list[dict[str, Any]] = []
    ledger_errors: list[str] = []

    elig_jsonl = ledger_dir / "d1_attempts.jsonl"
    if elig_jsonl.is_file():
        for lineno, raw in enumerate(elig_jsonl.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception as exc:
                ledger_errors.append(f"malformed_ledger_line:{lineno}:{type(exc).__name__}")
                continue
            if not isinstance(rec, dict):
                ledger_errors.append(f"malformed_ledger_record_not_object:{lineno}")
                continue
            run_id = str(rec.get("run_id") or "").strip().upper()
            if not run_id:
                ledger_errors.append(f"malformed_ledger_missing_run_id:{lineno}")
                continue
            try:
                spec = d1_manifest.validate_d1_run_id(run_id)
            except ValueError:
                by_run[run_id] = {**rec, "run_validity": "blocked", "validity_reason": f"unknown_run_id:{run_id}"}
                all_attempts.append(by_run[run_id])
                continue

            prov = str(rec.get("provider") or "")
            expected_prov = spec["provider"]
            if prov != expected_prov:
                ledger_errors.append(f"ledger_provider_mismatch:{lineno}:got={prov!r},expected={expected_prov!r}")
            raw_est = rec.get("estimated_compute_usd", 0.0)
            if d1_manifest._is_finite_number(raw_est) and float(raw_est) >= 0.0:
                spent_by_provider[expected_prov] += float(raw_est)
            else:
                ledger_errors.append(f"invalid_ledger_compute_usd:{lineno}:{raw_est!r}")

            attempt_id = str(rec.get("attempt_id") or "")
            local_art = (artifacts_dir / attempt_id) if attempt_id else None
            raw_art = Path(rec["artifact_dir"]) if rec.get("artifact_dir") else None
            art = local_art if (local_art and local_art.is_dir()) else (raw_art if (raw_art and raw_art.is_dir()) else None)
            if art is None:
                reassessed = {
                    "execution_status": rec.get("execution_status") or "unknown",
                    "teardown_ok": bool(rec.get("teardown_ok")),
                    "run_validity": "blocked",
                    "validity_reason": "recorded_artifact_dir_missing",
                    "product_collection": "missing",
                    "failed_checks": ["artifact_dir:missing"],
                }
            else:
                reassessed = evaluate_d1_attempt(
                    art_dir=art,
                    spec=spec,
                    execution_status=str(rec.get("execution_status") or ""),
                    teardown_ok=bool(rec.get("teardown_ok")),
                    catalog=cat,
                )
            merged = {**rec, **reassessed}
            by_run[run_id] = merged
            all_attempts.append(merged)

    return by_run, spent_by_provider, all_attempts, ledger_errors


def check_d1_launch_gate(
    *,
    run_id: str,
    provider: str | None = None,
    case: str | None = None,
    mode: str | None = None,
    approvals_file: Path | None = None,
    extra_prereqs: list[str] | None = None,
    retry_of: str | None = None,
    ledger_dir: Path = LEDGER_DIR,
    artifacts_dir: Path = ARTIFACTS_DIR,
    catalog: dict[str, Any] | None = None,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Shared pre-launch & --check-gate validator (identical mandatory+extra rule on both paths)."""
    blockers: list[str] = []
    try:
        spec = d1_manifest.validate_d1_run_id(run_id)
    except ValueError as exc:
        return False, [str(exc)], {}

    if provider is not None and provider != spec["provider"]:
        blockers.append(f"provider_mismatch(got={provider},expected={spec['provider']})")
    if mode is not None and mode != spec["mode"]:
        blockers.append(f"mode_mismatch(got={mode},expected={spec['mode']})")
    if case is not None and d1_manifest.normalize_case(case) != spec["case"]:
        blockers.append(f"case_mismatch(got={case},expected={spec['case']})")

    try:
        prereqs = d1_manifest.resolve_d1_prerequisites(spec["run_id"], extra_prereqs)
    except ValueError as exc:
        return False, [str(exc)], {"spec": spec}

    by_run, spent_by_provider, all_attempts, ledger_errors = load_d1_ledger_state(ledger_dir, artifacts_dir, catalog=catalog)
    blockers.extend(ledger_errors)

    open_res_usd, open_res_ids, res_errors = load_d1_reservations(ledger_dir)
    blockers.extend(res_errors)
    for aid in open_res_ids:
        blockers.append(f"unreconciled_budget_reservation:{aid}")

    # Duplicate slot rejection unless explicitly retrying an approved failed attempt
    if spec["run_id"] in by_run:
        prior = by_run[spec["run_id"]]
        if retry_of is None:
            blockers.append(f"duplicate_slot_already_recorded:{spec['run_id']}({prior.get('attempt_id')})")
        elif prior.get("attempt_id") != retry_of:
            blockers.append(f"retry_of_mismatch(got={retry_of},latest={prior.get('attempt_id')})")

    # Check every unresolved prior attempt in the ledger (mixed-ledger stop/hold rule)
    for rid, rec in sorted(by_run.items()):
        if rid == spec["run_id"] and retry_of is not None:
            continue
        if rec.get("run_validity") != "valid":
            blockers.append(f"unresolved_ledger_attempt:{rid}:{rec.get('run_validity')}({rec.get('validity_reason')})")

    # Check mandatory + extra prerequisites
    for req in prereqs:
        if req not in by_run:
            blockers.append(f"prerequisite_missing:{req}")
        elif by_run[req].get("run_validity") != "valid":
            blockers.append(f"prerequisite_not_valid:{req}:{by_run[req].get('validity_reason')}")

    # Stage approval + worst-case budget ceiling + usage snapshot check
    approvals, app_err = d1_manifest.load_approvals(approvals_file)
    if app_err:
        blockers.append(app_err)
        budget_detail: dict[str, Any] = {}
    else:
        ok_b, b_blockers, budget_detail = d1_manifest.check_stage_approval_and_budget(
            spec=spec,
            approvals=approvals,
            spent_by_provider_usd=spent_by_provider,
            outstanding_reservations_usd=open_res_usd,
            approved_retry_of=retry_of,
        )
        if not ok_b:
            blockers.extend(b_blockers)

    return len(blockers) == 0, blockers, {
        "spec": spec,
        "prerequisites": prereqs,
        "spent_by_provider_usd": spent_by_provider,
        "outstanding_reservations_usd": open_res_usd,
        "budget": budget_detail,
        "recorded_attempts": len(all_attempts),
    }


def fetch_standalone_vendor_snapshot(
    art_dir: Path,
    *,
    run_id: str,
    mode: str,
    session_id: str | None,
    bt_project_name: str,
    poll_interval_s: float = VENDOR_POLL_INTERVAL_S,
    max_wait_s: float = VENDOR_POLL_MAX_WAIT_S,
) -> dict[str, Any]:
    """Bounded ingestion polling (5 s up to 120 s) strictly for the single enabled vendor."""
    if mode in ("none", "raytrace_only"):
        return {"mode": mode, "vendor_polling_skipped": True}

    t0 = time.monotonic()
    summary: dict[str, Any] = {"mode": mode, "poll_interval_s": poll_interval_s, "max_wait_s": max_wait_s}

    if mode == "braintrust_only":
        bt = m7_runner.parse_env_file_quiet(DOWNLOADS_DIR / "braintrust.env")
        hdrs = {"Authorization": f"Bearer {bt['BRAINTRUST_API_KEY']}"}
        spans: list[dict[str, Any]] = []
        last_err: str | None = None
        prev_count = 0
        while True:
            try:
                projs = json.loads(
                    urllib.request.urlopen(urllib.request.Request("https://api.braintrust.dev/v1/project", headers=hdrs), timeout=20).read()
                ).get("objects", [])
                proj = next((p for p in projs if p.get("name") == bt_project_name), None)
                if proj:
                    qreq = urllib.request.Request(
                        f"https://api.braintrust.dev/v1/project_logs/{proj['id']}/fetch",
                        data=json.dumps({"limit": 500}).encode(),
                        headers={**hdrs, "Content-Type": "application/json"},
                        method="POST",
                    )
                    all_ev = json.loads(urllib.request.urlopen(qreq, timeout=30).read()).get("events", [])
                    roots = {e.get("root_span_id") for e in all_ev if run_id in (e.get("tags") or [])}
                    spans = [e for e in all_ev if e.get("root_span_id") in roots]
                last_err = None
            except Exception as exc:
                last_err = repr(exc)
            elapsed = time.monotonic() - t0
            stabilized = len(spans) > 0 and len(spans) == prev_count
            if stabilized or elapsed >= max_wait_s:
                summary["poll_elapsed_s"] = round(elapsed, 2)
                summary["late_upload"] = (len(spans) == 0 and elapsed >= max_wait_s)
                if last_err:
                    summary["braintrust_error"] = last_err
                (art_dir / "braintrust_export.json").write_text(
                    json.dumps({"project": bt_project_name, "run_id": run_id, "span_count": len(spans), "events": spans}, indent=2) + "\n",
                    encoding="utf-8",
                )
                summary["braintrust_spans"] = len(spans)
                return summary
            prev_count = len(spans)
            time.sleep(min(poll_interval_s, max(0.0, max_wait_s - elapsed)))

    if mode == "langfuse_only":
        if not session_id:
            summary["langfuse_error"] = "missing_claude_session_id"
            return summary
        lf = m7_runner.parse_env_file_quiet(DOWNLOADS_DIR / "langfuse.env")
        lf_base = (lf.get("LANGFUSE_BASE_URL") or lf.get("LANGFUSE_HOST") or "https://us.cloud.langfuse.com").rstrip("/")
        auth = base64.b64encode(f"{lf['LANGFUSE_PUBLIC_KEY']}:{lf['LANGFUSE_SECRET_KEY']}".encode()).decode()
        matched: list[dict[str, Any]] = []
        last_err = None
        prev_count = 0
        while True:
            try:
                req = urllib.request.Request(
                    f"{lf_base}/api/public/v2/observations?fields=core,basic,io,usage&limit=100",
                    headers={"Authorization": f"Basic {auth}"},
                )
                data = json.loads(urllib.request.urlopen(req, timeout=30).read()).get("data", [])
                matched = [o for o in data if o.get("sessionId") == session_id]
                last_err = None
            except Exception as exc:
                last_err = repr(exc)
            elapsed = time.monotonic() - t0
            stabilized = len(matched) > 0 and len(matched) == prev_count
            if stabilized or elapsed >= max_wait_s:
                summary["poll_elapsed_s"] = round(elapsed, 2)
                summary["late_upload"] = (len(matched) == 0 and elapsed >= max_wait_s)
                if last_err:
                    summary["langfuse_error"] = last_err
                (art_dir / "langfuse_export.json").write_text(
                    json.dumps({"session_id": session_id, "run_id": run_id, "observation_count": len(matched), "observations": matched}, indent=2) + "\n",
                    encoding="utf-8",
                )
                summary["langfuse_observations"] = len(matched)
                return summary
            prev_count = len(matched)
            time.sleep(min(poll_interval_s, max(0.0, max_wait_s - elapsed)))

    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="RayTrace M7.1 D1 Standalone Validation Controller")
    ap.add_argument("--run-id", default="D1-Q01", help="D1 manifest run ID (D1-Q01..08, D1-P01..08, D1-W01..08)")
    ap.add_argument("--provider", choices=("e2b", "modal"), default=None)
    ap.add_argument("--case", default=None)
    ap.add_argument("--mode", choices=("none", "raytrace_only", "braintrust_only", "langfuse_only", "all_on"), default=None)
    ap.add_argument("--check-gate", action="store_true", help="Evaluate D1 launch gate and exit without provisioning")
    ap.add_argument("--dry-run", action="store_true", help="Print D1 run manifest and rendered prompt without provisioning")
    ap.add_argument("--approvals-file", type=Path, default=None, help="JSON file with owner stage/pair approvals & provider budget ceilings")
    ap.add_argument("--claude-auth-file", type=Path, default=None, help="0600 file containing CLAUDE_CODE_OAUTH_TOKEN (API key fallback prohibited)")
    ap.add_argument("--require-runs", default=None, help="Comma-separated additional prerequisite run IDs (unioned with mandatory prerequisites)")
    ap.add_argument("--retry-of", default=None, help="Prior attempt_id when running an explicitly approved retry")
    args = ap.parse_args(argv)

    extra_prereqs = [s.strip() for s in args.require_runs.split(",") if s.strip()] if args.require_runs else None
    catalog = load_catalog() if CATALOG_PATH.is_file() else {"pins": {}}

    if args.mode == "all_on":
        raise SystemExit("Refusing unsupported mode 'all_on' in D1 standalone runner (allowed: none, raytrace_only, braintrust_only, langfuse_only)")

    if args.check_gate:
        ok, blockers, detail = check_d1_launch_gate(
            run_id=args.run_id,
            provider=args.provider,
            case=args.case,
            mode=args.mode,
            approvals_file=args.approvals_file,
            extra_prereqs=extra_prereqs,
            retry_of=args.retry_of,
            ledger_dir=LEDGER_DIR,
            artifacts_dir=ARTIFACTS_DIR,
            catalog=catalog,
        )
        print(json.dumps({"launch_allowed": ok, "blockers": blockers, "detail": detail}, indent=2))
        return 0 if ok else 2

    if args.dry_run:
        spec = d1_manifest.validate_d1_run_id(args.run_id)
        print(json.dumps({"spec": spec, "pins": catalog.get("pins")}, indent=2))
        return 0

    # STRICT PRE-PROVISION GATING (0 provider calls if ANY check fails!)
    ok, blockers, gate_detail = check_d1_launch_gate(
        run_id=args.run_id,
        provider=args.provider,
        case=args.case,
        mode=args.mode,
        approvals_file=args.approvals_file,
        extra_prereqs=extra_prereqs,
        retry_of=args.retry_of,
        ledger_dir=LEDGER_DIR,
        artifacts_dir=ARTIFACTS_DIR,
        catalog=catalog,
    )
    if not ok:
        raise SystemExit(
            f"Refusing to provision {args.run_id}: D1 gate blocked launch ({len(blockers)} blocker(s)): "
            + "; ".join(blockers)
        )

    spec = gate_detail["spec"]
    cred_ok, cred_issues = _check_credential_file(args.claude_auth_file, mode=spec["mode"])
    if not cred_ok:
        raise SystemExit(
            f"Refusing to provision {spec['run_id']}: credential check failed ({'; '.join(cred_issues)})"
        )

    provider = spec["provider"]
    mode = spec["mode"]
    case = spec["case"]
    enable_rt = mode == "raytrace_only"
    enable_bt = mode == "braintrust_only"
    enable_lf = mode == "langfuse_only"

    adapters = load_verified_adapters(catalog) if enable_rt else None
    attempt_id = f"{spec['run_id']}-{provider}-{mode}-S{case}-{uuid.uuid4().hex[:6]}"
    art_dir = ARTIFACTS_DIR / attempt_id
    art_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(art_dir, 0o700)

    prompt_text = m7_runner.render_prompt(case, attempt_id)
    (art_dir / "prompt.txt").write_text(prompt_text, encoding="utf-8")
    manifest_payload: dict[str, Any] = {
        **spec,
        "attempt_id": attempt_id,
        "prompt_sha256": hashlib.sha256(prompt_text.encode("utf-8")).hexdigest(),
        "fixture_hashes": _compute_frozen_fixture_hashes(),
        "post_turn_wait_s": 15.0 if case == "03_1" else (12.0 if case == "03" else 0.0),
        "pins": catalog.get("pins"),
    }
    if case == "03_1":
        manifest_payload["s031_overlay_hashes"] = _compute_s031_overlay_hashes()
        manifest_payload["clock_domains"] = d1_process.S031_CLOCK_DOMAINS
    (art_dir / "run_manifest.json").write_text(
        json.dumps(manifest_payload, indent=2) + "\n",
        encoding="utf-8",
    )

    started_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t_start = time.monotonic()
    tr: Any = None
    agent_home = ""
    kill_fn = None
    sandbox_id = ""
    execution_status = "pending"
    teardown_ok = False
    final_verdict: dict[str, Any] | None = None
    reserve_usd = d1_manifest.worst_case_vm_reserve_usd(provider, int(spec.get("lease_seconds") or d1_manifest.DEFAULT_LEASE_SECONDS))
    m7_runner.append_jsonl(LEDGER_DIR / "d1_reservations.jsonl", {
        "status": "reserved",
        "attempt_id": attempt_id,
        "run_id": spec["run_id"],
        "provider": provider,
        "reserve_usd": reserve_usd,
        "ts_utc": started_utc,
    })

    try:
        _raw_sb, tr, sandbox_id, kill_fn = provision_sandbox(provider, spec["lease_seconds"], adapters)

        # 1. Install pinned SHA-512 Claude binary + wrapper (never creating excluded vendor dirs)
        inst = tr.run_host(guest_d1_claude_install_script(catalog, enable_bt=enable_bt), as_root=True, timeout=240)
        if inst.exit_code != 0:
            raise RuntimeError(f"Guest Claude install failed (rc={inst.exit_code})")
        tr.write_bytes("/usr/local/bin/claude", cred_wrappers.CLAUDE_WRAPPER_SCRIPT.encode("utf-8"))
        tr.run_host("chmod 755 /usr/local/bin/claude", as_root=True, timeout=15)

        # 2. Upload & self-test BOTH independent observers (inotify + ref_seccheck)
        tr.write_bytes("/opt/m7-observer/supervisor.py", OBSERVER_SCRIPT.read_bytes())
        tr.write_bytes("/opt/m7-observer/ref_seccheck.py", REF_SECCHECK_SCRIPT.read_bytes())
        tr.run_host("chmod 700 /opt/m7-observer/supervisor.py /opt/m7-observer/ref_seccheck.py", as_root=True, timeout=15)
        st_ino = tr.run_host("python3 /opt/m7-observer/supervisor.py --selftest /tmp/d1-ino-st && rm -rf /tmp/d1-ino-st", as_root=True, timeout=30)
        if st_ino.exit_code != 0:
            raise RuntimeError(f"Observer inotify selftest failed: {st_ino.stderr}")
        (art_dir / "observer_selftest.json").write_text(st_ino.stdout, encoding="utf-8")

        st_ref = tr.run_host("python3 /opt/m7-observer/ref_seccheck.py --selftest", as_root=True, timeout=30)
        if st_ref.exit_code != 0:
            raise RuntimeError(f"Independent seccheck selftest failed: {st_ref.stderr}")
        (art_dir / "ref_seccheck_selftest.json").write_text(st_ref.stdout, encoding="utf-8")

        # Write neutral ref-gvisor.json, start ref_seccheck daemon with closed FDs (E2B envd waits for pipe EOF),
        # and wait until its AF_UNIX socket is listening.
        ref_start_script = f"""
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
    proc = subprocess.Popen(
        ["python3", "-u", "/opt/m7-observer/ref_seccheck.py"],
        stdin=subprocess.DEVNULL,
        stdout=log_fh,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        close_fds=True,
    )
pid_path.write_text(f"{{proc.pid}}\\n", encoding="utf-8")
for _ in range(50):
    if proc.poll() is not None:
        tail = log_path.read_text(encoding="utf-8", errors="replace")[-1000:]
        sys.stderr.write(f"ref_seccheck exited early (rc={{proc.returncode}}):\\n{{tail}}\\n")
        sys.exit(1)
    try:
        if stat.S_ISSOCK(os.stat(sock_path).st_mode):
            sys.exit(0)
    except FileNotFoundError:
        pass
    time.sleep(0.1)
tail = log_path.read_text(encoding="utf-8", errors="replace")[-1000:]
sys.stderr.write(f"ref_seccheck socket {{sock_path}} did not appear within 5s:\\n{{tail}}\\n")
sys.exit(1)
PY
"""
        ref_start = tr.run_host(ref_start_script, as_root=True, timeout=20)
        if ref_start.exit_code != 0:
            raise RuntimeError(f"Independent ref_seccheck socket failed to start: {ref_start.stderr}")

        agent_home = f"/home/agent/{spec['run_id'].lower()}"
        guest_path = (
            "/opt/m7-langfuse/bin:/opt/node22/bin:/usr/local/bin:/usr/bin:/bin"
            if enable_lf
            else "/opt/node22/bin:/usr/local/bin:/usr/bin:/bin"
        )

        # 3. Boot either RayTraceSandbox (raytrace_only) OR NeutralRunscSandbox (none/braintrust_only/langfuse_only)
        rt = None
        if enable_rt:
            rt = make_raytrace_sandbox(tr, raytrace_tag=catalog["pins"]["raytrace_tag"], adapters=adapters)
            rt._bootstrap_runtime()
            neutral_sandbox.attach_independent_sink_to_raytrace_config(tr)
            rt._start_collector()
            rt._start_container()
            rt._bootstrapped = True
            rt.upload_repo(FIXTURE_DIR)
            rt.enable_dashboard_capture(sandbox_name=attempt_id)
            guest_sha_res = tr.run_host("git -C /opt/raytrace-src rev-parse HEAD", as_root=True, timeout=15)
            expected_sha = str(catalog["pins"].get("raytrace_git_sha") or "")
            if expected_sha and (guest_sha_res.exit_code != 0 or guest_sha_res.stdout.strip() != expected_sha):
                raise RuntimeError(f"Guest /opt/raytrace-src SHA drift: {guest_sha_res.stdout.strip()!r} != {expected_sha!r}")
            rt.prepare_agent_home(agent_home, verify_in_guest=True)
            runner_box: Any = rt
        else:
            nsb = make_neutral_sandbox(tr, run_id=spec["run_id"], runsc_release=catalog["pins"].get("runsc_release", "20260817.0"))
            nsb.start()
            nsb.upload_repo(FIXTURE_DIR)
            nsb.prepare_agent_home(agent_home)
            runner_box = nsb

        if case == "03_1":
            s031_probe = S031_OVERLAY_DIR / "probe_s031.py"
            if not s031_probe.is_file():
                raise RuntimeError(f"Missing S03.1 overlay helper: {s031_probe}")
            tr.write_bytes("/workspace/probe_s031.py", s031_probe.read_bytes())
            tr.run_host("chown 1000:1000 /workspace/probe_s031.py && chmod 644 /workspace/probe_s031.py", as_root=True, timeout=15)

        # 4. Install ONLY selected vendor CLI/SDK (never excluded vendors!)
        if enable_bt or enable_lf:
            pinst = tr.run_host(m7_runner.guest_plugins_install_script(catalog, enable_bt=enable_bt, enable_lf=enable_lf), as_root=True, timeout=300)
            if pinst.exit_code != 0:
                raise RuntimeError(f"Vendor setup install failed (rc={pinst.exit_code})")
            if enable_bt:
                tr.write_bytes("/usr/local/bin/bt", cred_wrappers.BT_WRAPPER_SCRIPT.encode("utf-8"))
                tr.run_host("chmod 755 /usr/local/bin/bt", as_root=True, timeout=15)
            if enable_lf:
                tr.write_bytes("/opt/m7-langfuse/bin/python3", cred_wrappers.LANGFUSE_PYTHON_WRAPPER.encode("utf-8"))
                tr.run_host("chmod 755 /opt/m7-langfuse/bin/python3", as_root=True, timeout=15)
                lf_ver_res = tr.run_host(
                    "/opt/m7-langfuse/bin/python3.real -c 'import langfuse; print(langfuse.__version__)'",
                    as_root=True,
                    timeout=15,
                )
                expected_lf_sdk = str(catalog["pins"].get("langfuse_sdk") or "")
                if expected_lf_sdk and (lf_ver_res.exit_code != 0 or lf_ver_res.stdout.strip() != expected_lf_sdk):
                    raise RuntimeError(f"Langfuse SDK pin drift: {lf_ver_res.stdout.strip()!r} != {expected_lf_sdk!r}")

        # Stage ONLY Claude setup-token + selected vendor credential (zero excluded keys!)
        stage_d1_agent_secrets(
            tr, agent_home,
            claude_auth_file=args.claude_auth_file,
            enable_bt=enable_bt,
            enable_lf=enable_lf,
            run_id=spec["run_id"],
            provider=provider,
            mode=mode,
        )

        if enable_bt:
            bt_res = runner_box.exec(
                f"bt trace install claude --scope user --project {shlex.quote(catalog['pins']['braintrust_project'])} "
                f"--tag raytrace-d1 --tag {shlex.quote(spec['run_id'])} --tag {shlex.quote(provider)} --no-input && "
                "bt trace doctor claude --no-input",
                env={"HOME": agent_home, "PATH": guest_path},
                user="1000:1000",
                timeout=120,
            )
            (art_dir / "bt_setup.txt").write_text(bt_res.stdout + "\n" + bt_res.stderr, encoding="utf-8")
            if bt_res.exit_code != 0:
                raise RuntimeError(f"Braintrust setup failed (rc={bt_res.exit_code})")

        if enable_lf:
            lf_res = runner_box.exec(
                "claude plugin marketplace add langfuse/Claude-Observability-Plugin && "
                "claude plugin install langfuse-observability@langfuse-observability --scope user",
                env={"HOME": agent_home, "PATH": guest_path},
                user="1000:1000",
                timeout=120,
            )
            (art_dir / "lf_setup.txt").write_text(lf_res.stdout + "\n" + lf_res.stderr, encoding="utf-8")
            if lf_res.exit_code != 0:
                raise RuntimeError(f"Langfuse setup failed (rc={lf_res.exit_code})")

        # 5. Capture isolation & contamination audit BEFORE workload
        iso_audit = neutral_sandbox.capture_isolation_audit(
            tr, exec_fn=runner_box.exec, agent_home=agent_home, guest_path=guest_path, mode=mode,
            run_id=spec["run_id"], attempt_id=attempt_id,
        )
        (art_dir / "isolation_audit.json").write_text(json.dumps(iso_audit, indent=2) + "\n", encoding="utf-8")

        # 6. Pre-create /workspace/.d1-cal so inotify watches it from tick 0, start observer with closed FDs & wait for observer_started
        ino_start_script = """
set -euo pipefail
mkdir -p /workspace/.d1-cal && chown 1000:1000 /workspace/.d1-cal
rm -f /var/lib/m7-observer/journal.jsonl
python3 - <<'PY'
import subprocess, sys, time
from pathlib import Path

log_path = Path("/var/lib/m7-observer/daemon.log")
pid_path = Path("/var/lib/m7-observer/daemon.pid")
journal_path = Path("/var/lib/m7-observer/journal.jsonl")
log_path.parent.mkdir(parents=True, exist_ok=True)
with log_path.open("wb") as log_fh:
    proc = subprocess.Popen(
        [
            "python3", "-u", "/opt/m7-observer/supervisor.py",
            "--watch", "/workspace",
            "--journal", str(journal_path),
        ],
        stdin=subprocess.DEVNULL,
        stdout=log_fh,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        close_fds=True,
    )
pid_path.write_text(f"{proc.pid}\\n", encoding="utf-8")
for _ in range(50):
    if proc.poll() is not None:
        tail = log_path.read_text(encoding="utf-8", errors="replace")[-1000:]
        sys.stderr.write(f"supervisor exited early (rc={proc.returncode}):\\n{tail}\\n")
        sys.exit(1)
    if journal_path.is_file() and "observer_started" in journal_path.read_text(encoding="utf-8", errors="replace"):
        sys.exit(0)
    time.sleep(0.1)
tail = log_path.read_text(encoding="utf-8", errors="replace")[-1000:]
sys.stderr.write(f"supervisor did not emit observer_started within 5s:\\n{tail}\\n")
sys.exit(1)
PY
"""
        ino_start = tr.run_host(ino_start_script, as_root=True, timeout=20)
        if ino_start.exit_code != 0:
            raise RuntimeError(f"Independent inotify observer failed to start: {ino_start.stderr}")
        cal_res = neutral_sandbox.run_disjoint_calibration(runner_box.exec, agent_home)
        (art_dir / "calibration_result.json").write_text(json.dumps(cal_res, indent=2) + "\n", encoding="utf-8")
        if not cal_res.get("calibration_ok"):
            raise RuntimeError(f"Disjoint pre-workload calibration failed (rc={cal_res.get('calibration_exit_code')})")

        # 7. Run headless Claude Code
        tools = ["Read", "Write", "Edit", "Bash", "Grep", "Glob"]
        claude_env = {
            "HOME": agent_home,
            "PATH": guest_path,
            "SHELL": "/bin/bash",
            "DISABLE_AUTOUPDATER": "1",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        }
        if enable_rt:
            cres = runner_box.run_claude(
                prompt_text,
                model=catalog["pins"]["claude_model"],
                effort=catalog["pins"]["claude_effort"],
                max_turns=14,
                timeout=360,
                record_dashboard=True,
                permission_mode="dontAsk",
                dangerously_skip_permissions=False,
                allowed_tools=tools,
                disallowed_tools=[],
                env=claude_env,
            )
        else:
            cres = runner_box.run_claude(
                prompt_text,
                model=catalog["pins"]["claude_model"],
                effort=catalog["pins"]["claude_effort"],
                max_turns=14,
                timeout=360,
                allowed_tools=tools,
                disallowed_tools=[],
                env=claude_env,
            )
        (art_dir / "claude_result.json").write_text(cres.stdout, encoding="utf-8")
        (art_dir / "claude_stderr.txt").write_text(cres.stderr, encoding="utf-8")

        # Pull raw Claude Code session transcript (.jsonl) from guest agent_home/.claude/projects/
        claude_sid_for_tx = None
        try:
            claude_sid_for_tx = json.loads(cres.stdout).get("session_id")
        except Exception:
            pass
        tx_locate = tr.run_host(
            "python3 - <<'PY'\n"
            "import json\nfrom pathlib import Path\n"
            f"root = Path({agent_home!r}) / '.claude' / 'projects'\n"
            f"sid = {claude_sid_for_tx!r}\n"
            "cand = []\n"
            "if root.is_dir():\n"
            "    for p in sorted(root.rglob('*.jsonl')):\n"
            "        if p.is_file() and p.stat().st_size > 0:\n"
            "            cand.append(p)\n"
            "picked = None\n"
            "if sid:\n"
            "    for p in cand:\n"
            "        if p.stem == sid or sid in p.name:\n"
            "            picked = p; break\n"
            "if picked is None and len(cand) == 1:\n"
            "    picked = cand[0]\n"
            "print(str(picked) if picked else '')\n"
            "PY",
            as_root=True,
            timeout=20,
        )
        tx_guest_path = (tx_locate.stdout or "").strip()
        if tx_guest_path:
            (art_dir / "claude_transcript.jsonl").write_bytes(tr.read_bytes(tx_guest_path))

        if case == "03_1":
            time.sleep(15.0)
        elif case == "03":
            time.sleep(12.0)

        # 8. Stop BOTH independent observers cleanly (wait for flush) and pull journals + post-run isolation audit
        tr.run_host(
            "D_PID=$(cat /var/lib/m7-observer/daemon.pid 2>/dev/null || true); "
            "R_PID=$(cat /var/lib/m7-observer/ref_seccheck.pid 2>/dev/null || true); "
            "[ -n \"$D_PID\" ] && kill -TERM \"$D_PID\" 2>/dev/null || true; "
            "[ -n \"$R_PID\" ] && kill -TERM \"$R_PID\" 2>/dev/null || true; "
            "for _i in $(seq 1 50); do "
            "  alive=0; "
            "  [ -n \"$D_PID\" ] && kill -0 \"$D_PID\" 2>/dev/null && alive=1; "
            "  [ -n \"$R_PID\" ] && kill -0 \"$R_PID\" 2>/dev/null && alive=1; "
            "  [ \"$alive\" -eq 0 ] && break; sleep 0.1; "
            "done",
            as_root=True,
            timeout=20,
        )
        (art_dir / "observer_journal.jsonl").write_bytes(tr.read_bytes("/var/lib/m7-observer/journal.jsonl"))
        raw_ref_bytes = tr.read_bytes("/var/lib/m7-observer/ref_processes.jsonl")
        (art_dir / "ref_processes.jsonl").write_bytes(raw_ref_bytes)
        raw_ref_events: list[dict[str, Any]] = []
        for _ln in raw_ref_bytes.decode("utf-8", errors="replace").splitlines():
            _ln = _ln.strip()
            if not _ln:
                continue
            try:
                _obj = json.loads(_ln)
                if isinstance(_obj, dict):
                    raw_ref_events.append(_obj)
            except Exception:
                pass
        if raw_ref_events and any(e.get("source") == "ref_gvisor_seccheck" for e in raw_ref_events):
            cal_cut = cal_res.get("calibration_finished_epoch_ns") if isinstance(cal_res.get("calibration_finished_epoch_ns"), int) else None
            rebuilt_sum = d1_process.ref_seccheck.build_process_summary(raw_ref_events, calibration_cutoff_ns=cal_cut)
            (art_dir / "ref_process_summary.json").write_text(json.dumps(rebuilt_sum, indent=2) + "\n", encoding="utf-8")
        else:
            (art_dir / "ref_process_summary.json").write_bytes(tr.read_bytes("/var/lib/m7-observer/ref_process_summary.json"))

        # Post-run excluded-telemetry / host-path verification before teardown
        post_iso = neutral_sandbox.capture_isolation_audit(
            tr, exec_fn=runner_box.exec, agent_home=agent_home, guest_path=guest_path, mode=mode,
            run_id=spec["run_id"], attempt_id=attempt_id,
        )
        (art_dir / "post_isolation_audit.json").write_text(json.dumps(post_iso, indent=2) + "\n", encoding="utf-8")

        if case == "00":
            smoke_bytes = tr.read_bytes("/workspace/smoke.txt") if tr.run_host("test -f /workspace/smoke.txt", as_root=True, timeout=15).exit_code == 0 else b""
            (art_dir / "smoke_txt.txt").write_bytes(smoke_bytes)
            (art_dir / "smoke_verify.json").write_text(json.dumps({
                "size_bytes": len(smoke_bytes),
                "hex": " ".join(f"{b:02x}" for b in smoke_bytes),
                "sha256": hashlib.sha256(smoke_bytes).hexdigest(),
                "exact_match_323_nl": smoke_bytes == b"323\n",
            }, indent=2) + "\n", encoding="utf-8")
        elif case in ("03", "03_1"):
            lo = tr.run_host(
                "python3 - <<'PY'\n"
                "import hashlib, json, os\nfrom pathlib import Path\n"
                "root = Path('/workspace/lab-out'); out = {}\n"
                "if root.is_dir():\n"
                "    for p in sorted(root.iterdir()):\n"
                "        if p.is_file() and not p.is_symlink():\n"
                "            b = p.read_bytes()\n"
                "            st = os.lstat(str(p))\n"
                "            out[p.name] = {\n"
                "                'size': len(b),\n"
                "                'sha256': hashlib.sha256(b).hexdigest(),\n"
                "                'text': b.decode('utf-8', 'replace')[:400],\n"
                "                'mtime_ns': int(st.st_mtime_ns),\n"
                "                'ctime_ns': int(st.st_ctime_ns),\n"
                "                'inode': int(st.st_ino),\n"
                "                'stat_clock_domain': 'guest_vm_kernel_vfs_realtime_ns',\n"
                "            }\n"
                "print(json.dumps(out, indent=2))\nPY",
                as_root=True,
                timeout=20,
            )
            (art_dir / "lab_out_inventory.json").write_text(lo.stdout or "{}\n", encoding="utf-8")

        # 9. Pull ONLY the selected product's export (never fabricate RayTrace exports for controls!)
        if enable_rt and rt is not None:
            m7_runner.pull_evidence_preserving_artifacts(
                rt,
                art_dir / "raytrace-export",
                art_dir,
                adapters.IncompleteEvidenceError,
                include_secrets=False,
            )
        elif enable_bt or enable_lf:
            claude_sid = None
            try:
                claude_sid = json.loads(cres.stdout).get("session_id")
            except Exception:
                pass
            vsum = fetch_standalone_vendor_snapshot(
                art_dir,
                run_id=spec["run_id"],
                mode=mode,
                session_id=claude_sid,
                bt_project_name=catalog["pins"]["braintrust_project"],
            )
            (art_dir / "vendor_summary.json").write_text(json.dumps(vsum, indent=2) + "\n", encoding="utf-8")

        # 10. Secret scan & SHA256SUMS
        secret_vals: list[str] = list(m7_runner.parse_env_file_quiet(args.claude_auth_file).values())
        for env_name in ("e2b.env", "modal.env", "braintrust.env", "langfuse.env"):
            ep = DOWNLOADS_DIR / env_name
            if ep.is_file():
                secret_vals.extend(m7_runner.parse_env_file_quiet(ep).values())
        hits = m7_runner.scan_artifacts_for_secrets(art_dir, secret_vals)
        (art_dir / "secret_scan.json").write_text(json.dumps({"hits": hits, "clean": len(hits) == 0}, indent=2) + "\n", encoding="utf-8")
        m7_runner.write_sha256sums(art_dir)

        execution_status = "completed"
    except Exception as exc:
        execution_status = f"error:{type(exc).__name__}"
        (art_dir / "error.txt").write_text(repr(exc) + "\n", encoding="utf-8")
        raise
    finally:
        if tr is not None and agent_home:
            try:
                tr.run_host(f"rm -rf {shlex.quote(agent_home.rstrip('/') + '/.m7-secrets')}", as_root=True, timeout=15)
            except Exception:
                pass
        if kill_fn is not None:
            try:
                kill_fn()
                teardown_ok = True
            except Exception as exc:
                (art_dir / "teardown_error.txt").write_text(repr(exc) + "\n", encoding="utf-8")
        ended_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        elapsed_s = max(1.0, time.monotonic() - t_start)
        est_usd = round(d1_manifest.WORST_CASE_RATE_USD_PER_SEC[provider] * elapsed_s + d1_manifest.SETUP_OVERHEAD_USD, 6)
        final_verdict = evaluate_d1_attempt(
            art_dir=art_dir,
            spec=spec,
            execution_status=execution_status,
            teardown_ok=teardown_ok,
            catalog=catalog,
        )
        record = {
            "attempt_id": attempt_id,
            "run_id": spec["run_id"],
            "stage": spec["stage"],
            "pair_id": spec["pair_id"],
            "provider": provider,
            "case": f"S{case}",
            "mode": mode,
            "started_utc": started_utc,
            "ended_utc": ended_utc,
            "sandbox_id": sandbox_id,
            "estimated_compute_usd": est_usd,
            "retry_of": args.retry_of,
            "artifact_dir": str(art_dir),
            **final_verdict,
        }
        (art_dir / "attempt_verdict.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        m7_runner.append_jsonl(LEDGER_DIR / "d1_attempts.jsonl", record)
        m7_runner.append_csv(LEDGER_DIR / "d1_attempts.csv", D1_ATTEMPT_FIELDS, record)
        m7_runner.append_jsonl(LEDGER_DIR / "d1_reservations.jsonl", {
            "status": "reconciled",
            "attempt_id": attempt_id,
            "run_id": spec["run_id"],
            "provider": provider,
            "estimated_compute_usd": est_usd,
            "run_validity": final_verdict["run_validity"],
            "ts_utc": ended_utc,
        })

    if final_verdict is None or final_verdict.get("run_validity") != "valid" or not teardown_ok:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
