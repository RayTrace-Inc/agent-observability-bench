"""Explicit 24-run D1 standalone validation manifest, stage approvals, and budget guardrails.

Binds every D1 run ID (`D1-Q01..08`, `D1-P01..08`, `D1-W01..08`) to one provider,
case, integration mode, approval stage, pair ID, and mandatory prerequisites.
Uses the exact same mandatory-plus-additional prerequisite union for both
`--check-gate` and the real launch branch.
"""
from __future__ import annotations

import datetime as dt
import json
import math
import re
from pathlib import Path
from typing import Any

# Conservative worst-case per-second rates for pre-launch budget reservation
# (actuals are ~3x lower, ensuring strict fail-closed ceiling enforcement).
WORST_CASE_RATE_USD_PER_SEC: dict[str, float] = {
    "e2b": 0.000045,      # ~$0.162/hr conservative upper bound on 2 vCPU / 1 GiB
    "modal": 0.000120,    # ~$0.432/hr conservative upper bound on 4 GiB VM w/ burst
}
SETUP_OVERHEAD_USD: float = 0.005
DEFAULT_LEASE_SECONDS: int = 900

D1_STAGES = ("qualification_b", "d1_s01", "d1_s03", "d1_s03_1")
VALID_MODES = ("none", "raytrace_only", "braintrust_only", "langfuse_only")
VALID_PROVIDERS = ("e2b", "modal")
VALID_CASES = ("00", "01", "03", "03_1")


def _build_d1_matrix() -> list[dict[str, Any]]:
    raw_rows: list[tuple[str, str, str, str, str, str]] = [
        # Qualification B · S00 (8 unscored prerequisite runs, 4 pairs)
        ("D1-Q01", "e2b",   "none",            "00", "qualification_b", "Q-pair-1"),
        ("D1-Q02", "modal", "none",            "00", "qualification_b", "Q-pair-1"),
        ("D1-Q03", "modal", "raytrace_only",   "00", "qualification_b", "Q-pair-2"),
        ("D1-Q04", "e2b",   "raytrace_only",   "00", "qualification_b", "Q-pair-2"),
        ("D1-Q05", "e2b",   "braintrust_only", "00", "qualification_b", "Q-pair-3"),
        ("D1-Q06", "modal", "braintrust_only", "00", "qualification_b", "Q-pair-3"),
        ("D1-Q07", "modal", "langfuse_only",   "00", "qualification_b", "Q-pair-4"),
        ("D1-Q08", "e2b",   "langfuse_only",   "00", "qualification_b", "Q-pair-4"),
        # D1 pipelines · S01 (8 scored runs, 4 pairs)
        ("D1-P01", "modal", "braintrust_only", "01", "d1_s01", "P-pair-1"),
        ("D1-P02", "e2b",   "braintrust_only", "01", "d1_s01", "P-pair-1"),
        ("D1-P03", "e2b",   "langfuse_only",   "01", "d1_s01", "P-pair-2"),
        ("D1-P04", "modal", "langfuse_only",   "01", "d1_s01", "P-pair-2"),
        ("D1-P05", "modal", "none",            "01", "d1_s01", "P-pair-3"),
        ("D1-P06", "e2b",   "none",            "01", "d1_s01", "P-pair-3"),
        ("D1-P07", "e2b",   "raytrace_only",   "01", "d1_s01", "P-pair-4"),
        ("D1-P08", "modal", "raytrace_only",   "01", "d1_s01", "P-pair-4"),
        # D1 workers · S03 (8 scored runs, 4 pairs)
        ("D1-W01", "e2b",   "langfuse_only",   "03", "d1_s03", "W-pair-1"),
        ("D1-W02", "modal", "langfuse_only",   "03", "d1_s03", "W-pair-1"),
        ("D1-W03", "modal", "raytrace_only",   "03", "d1_s03", "W-pair-2"),
        ("D1-W04", "e2b",   "raytrace_only",   "03", "d1_s03", "W-pair-2"),
        ("D1-W05", "e2b",   "braintrust_only", "03", "d1_s03", "W-pair-3"),
        ("D1-W06", "modal", "braintrust_only", "03", "d1_s03", "W-pair-3"),
        ("D1-W07", "modal", "none",            "03", "d1_s03", "W-pair-4"),
        ("D1-W08", "e2b",   "none",            "03", "d1_s03", "W-pair-4"),
    ]
    q_ids = [r[0] for r in raw_rows if r[4] == "qualification_b"]
    p_ids = [r[0] for r in raw_rows if r[4] == "d1_s01"]

    matrix: list[dict[str, Any]] = []
    pair_order: list[str] = []
    for r in raw_rows:
        if r[5] not in pair_order:
            pair_order.append(r[5])
    pair_to_ids: dict[str, list[str]] = {pid: [r[0] for r in raw_rows if r[5] == pid] for pid in pair_order}

    for idx, (run_id, provider, mode, case, stage, pair_id) in enumerate(raw_rows):
        prereqs: list[str] = []
        # Pair-by-pair serial progression within each stage + full prior stage prerequisites
        if stage == "qualification_b":
            # Every later Q pair requires all earlier Q pairs (strict pair review gate)
            p_idx = pair_order.index(pair_id)
            for earlier_pair in pair_order[:p_idx]:
                prereqs.extend(pair_to_ids[earlier_pair])
        elif stage == "d1_s01":
            prereqs.extend(q_ids)
            p_idx = pair_order.index(pair_id)
            for earlier_pair in pair_order[:p_idx]:
                if earlier_pair.startswith("P-"):
                    prereqs.extend(pair_to_ids[earlier_pair])
        elif stage == "d1_s03":
            prereqs.extend(q_ids)
            prereqs.extend(p_ids)
            p_idx = pair_order.index(pair_id)
            for earlier_pair in pair_order[:p_idx]:
                if earlier_pair.startswith("W-"):
                    prereqs.extend(pair_to_ids[earlier_pair])

        # Second run in a pair also requires first run in the same pair (strict serial execution)
        same_pair = pair_to_ids[pair_id]
        if same_pair[1] == run_id and same_pair[0] not in prereqs:
            prereqs.append(same_pair[0])

        matrix.append({
            "order": idx + 1,
            "run_id": run_id,
            "provider": provider,
            "mode": mode,
            "case": case,
            "case_label": f"S{case}",
            "stage": stage,
            "pair_id": pair_id,
            "scored": stage != "qualification_b",
            "lease_seconds": DEFAULT_LEASE_SECONDS,
            "mandatory_prerequisites": prereqs,
        })
    return matrix


def _build_d1_s031_matrix(base_matrix: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Additive 8-run targeted S03.1 post-Claude-termination validation matrix (4 pairs x 2 clouds)."""
    raw_rows: list[tuple[str, str, str, str, str, str]] = [
        ("D1-X01", "e2b",   "langfuse_only",   "03_1", "d1_s03_1", "X-pair-1"),
        ("D1-X02", "modal", "langfuse_only",   "03_1", "d1_s03_1", "X-pair-1"),
        ("D1-X03", "modal", "raytrace_only",   "03_1", "d1_s03_1", "X-pair-2"),
        ("D1-X04", "e2b",   "raytrace_only",   "03_1", "d1_s03_1", "X-pair-2"),
        ("D1-X05", "e2b",   "braintrust_only", "03_1", "d1_s03_1", "X-pair-3"),
        ("D1-X06", "modal", "braintrust_only", "03_1", "d1_s03_1", "X-pair-3"),
        ("D1-X07", "modal", "none",            "03_1", "d1_s03_1", "X-pair-4"),
        ("D1-X08", "e2b",   "none",            "03_1", "d1_s03_1", "X-pair-4"),
    ]
    base_ids = [r["run_id"] for r in base_matrix]
    pair_order: list[str] = []
    for r in raw_rows:
        if r[5] not in pair_order:
            pair_order.append(r[5])
    pair_to_ids: dict[str, list[str]] = {pid: [r[0] for r in raw_rows if r[5] == pid] for pid in pair_order}

    out: list[dict[str, Any]] = []
    base_len = len(base_matrix)
    for idx, (run_id, provider, mode, case, stage, pair_id) in enumerate(raw_rows):
        prereqs: list[str] = list(base_ids)
        p_idx = pair_order.index(pair_id)
        for earlier_pair in pair_order[:p_idx]:
            prereqs.extend(pair_to_ids[earlier_pair])
        same_pair = pair_to_ids[pair_id]
        if same_pair[1] == run_id and same_pair[0] not in prereqs:
            prereqs.append(same_pair[0])
        out.append({
            "order": base_len + idx + 1,
            "run_id": run_id,
            "provider": provider,
            "mode": mode,
            "case": case,
            "case_label": "S03.1",
            "stage": stage,
            "pair_id": pair_id,
            "scored": True,
            "lease_seconds": DEFAULT_LEASE_SECONDS,
            "mandatory_prerequisites": prereqs,
        })
    return out


D1_MATRIX: list[dict[str, Any]] = _build_d1_matrix()
D1_S031_MATRIX: list[dict[str, Any]] = _build_d1_s031_matrix(D1_MATRIX)
D1_ALL_MATRIX: list[dict[str, Any]] = D1_MATRIX + D1_S031_MATRIX
D1_SPECS: dict[str, dict[str, Any]] = {row["run_id"]: row for row in D1_ALL_MATRIX}


def normalize_case(case: str | None) -> str:
    raw = str(case or "").strip().upper()
    if raw.startswith("S") and len(raw) >= 2:
        raw = raw[1:]
    if raw in ("03.1", "03_1", "3.1", "3_1"):
        return "03_1"
    return raw


def validate_d1_run_id(run_id: str) -> dict[str, Any]:
    key = str(run_id or "").strip().upper()
    if key not in D1_SPECS:
        raise ValueError(
            f"Unknown or unsupported D1 run_id {run_id!r} "
            f"(allowed: D1-Q01..D1-Q08, D1-P01..D1-P08, D1-W01..D1-W08, D1-X01..D1-X08)"
        )
    return dict(D1_SPECS[key])


def resolve_d1_prerequisites(run_id: str, extra_prereqs: list[str] | None = None) -> list[str]:
    """Union mandatory D1 run prerequisites with any caller-supplied extra prerequisites."""
    spec = validate_d1_run_id(run_id)
    out: list[str] = list(spec["mandatory_prerequisites"])
    for item in (extra_prereqs or []):
        cand = str(item or "").strip().upper()
        if not cand:
            continue
        validate_d1_run_id(cand)
        if cand not in out:
            out.append(cand)
    return out


def worst_case_vm_reserve_usd(provider: str, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> float:
    if provider not in WORST_CASE_RATE_USD_PER_SEC:
        raise ValueError(f"Unsupported provider for budget reserve: {provider!r}")
    return round(WORST_CASE_RATE_USD_PER_SEC[provider] * lease_seconds + SETUP_OVERHEAD_USD, 6)


_PLACEHOLDER_OWNERS = {"", "PENDING", "PENDING_OWNER_APPROVAL", "TBD", "TODO", "NONE", "UNKNOWN", "UNAPPROVED"}


def _is_finite_number(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, (int, float)) and math.isfinite(float(val))


def _parse_iso_utc(raw: Any) -> dt.datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(dt.timezone.utc)


def load_approvals(path: Path | None) -> tuple[dict[str, Any] | None, str | None]:
    if path is None or not path.is_file():
        return None, "approvals_file_missing"
    try:
        def _reject_nonfinite(tok: str) -> Any:
            raise ValueError(f"nonfinite_json_constant:{tok}")

        data = json.loads(path.read_text(encoding="utf-8"), parse_constant=_reject_nonfinite)
    except Exception as exc:
        return None, f"approvals_file_malformed:{type(exc).__name__}"
    if not isinstance(data, dict):
        return None, "approvals_file_not_object"
    return data, None


def check_stage_approval_and_budget(
    *,
    spec: dict[str, Any],
    approvals: dict[str, Any] | None,
    spent_by_provider_usd: dict[str, float],
    outstanding_reservations_usd: dict[str, float] | None = None,
    approved_retry_of: str | None = None,
    now_utc: dt.datetime | None = None,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Enforce complete owner approval, pair allowlist, fresh usage snapshot, and fail-closed budget ceilings."""
    blockers: list[str] = []
    provider = spec["provider"]
    stage = spec["stage"]
    pair_id = spec["pair_id"]
    mode = spec["mode"]
    reserve = worst_case_vm_reserve_usd(provider, int(spec.get("lease_seconds") or DEFAULT_LEASE_SECONDS))
    spent = float(spent_by_provider_usd.get(provider, 0.0))
    reserved_open = float((outstanding_reservations_usd or {}).get(provider, 0.0))
    now = now_utc or dt.datetime.now(dt.timezone.utc)

    detail: dict[str, Any] = {
        "stage": stage,
        "pair_id": pair_id,
        "provider": provider,
        "mode": mode,
        "spent_usd": round(spent, 6),
        "outstanding_reservations_usd": round(reserved_open, 6),
        "worst_case_reserve_usd": reserve,
        "projected_usd": round(spent + reserved_open + reserve, 6),
        "ceiling_usd": None,
    }

    if approvals is None:
        return False, ["missing_owner_approval_file"], detail

    # 1. Named owner (reject missing or placeholder)
    owner = approvals.get("owner")
    if not isinstance(owner, str) or owner.strip().upper() in _PLACEHOLDER_OWNERS or len(owner.strip()) < 2:
        blockers.append(f"invalid_or_missing_owner:{owner!r}")

    # 2. Valid ISO-8601 UTC approval timestamp
    app_ts = _parse_iso_utc(approvals.get("approved_utc"))
    if app_ts is None:
        blockers.append("invalid_or_missing_approved_utc")
    elif app_ts > now + dt.timedelta(seconds=60):
        blockers.append("approved_utc_in_future")

    # 3. Matching stage & explicit pair allowlist (BOTH mandatory)
    approved_stages = approvals.get("approved_stages")
    if not isinstance(approved_stages, list) or stage not in approved_stages:
        blockers.append(f"stage_not_approved:{stage}")

    approved_pairs = approvals.get("approved_pairs")
    if not isinstance(approved_pairs, list) or not approved_pairs or pair_id not in approved_pairs:
        blockers.append(f"pair_not_approved:{pair_id}")

    # 4. Provider dollar ceiling (finite, positive, covers spent + outstanding + reserve)
    ceilings = approvals.get("provider_budget_ceilings_usd")
    if not isinstance(ceilings, dict) or provider not in ceilings:
        blockers.append(f"missing_provider_budget_ceiling:{provider}")
    else:
        raw_cap = ceilings[provider]
        if not _is_finite_number(raw_cap) or float(raw_cap) <= 0:
            blockers.append(f"invalid_provider_budget_ceiling:{provider}={raw_cap!r}")
        else:
            cap = float(raw_cap)
            detail["ceiling_usd"] = cap
            if spent + reserved_open + reserve > cap:
                blockers.append(
                    f"budget_ceiling_exceeded:{provider}(spent={spent:.4f}+reserved={reserved_open:.4f}+reserve={reserve:.4f}>cap={cap:.4f})"
                )

    # 5. Measurable model usage stop point
    stop_pt = approvals.get("model_usage_stop_point")
    five_hr_max: float | None = None
    weekly_max: float | None = None
    if not isinstance(stop_pt, dict):
        blockers.append("invalid_or_missing_model_usage_stop_point")
    else:
        fh = stop_pt.get("five_hour_max_pct")
        wk = stop_pt.get("weekly_max_pct")
        if not _is_finite_number(fh) or not (0.0 < float(fh) <= 100.0):
            blockers.append(f"invalid_five_hour_max_pct:{fh!r}")
        else:
            five_hr_max = float(fh)
        if not _is_finite_number(wk) or not (0.0 < float(wk) <= 100.0):
            blockers.append(f"invalid_weekly_max_pct:{wk!r}")
        else:
            weekly_max = float(wk)

    if approvals.get("model_usage_stop_reached") is True:
        blockers.append("model_usage_stop_reached")

    # 6. Explicit telemetry allowance (zero external uploads mandatory for none and raytrace_only)
    tel_allow = approvals.get("telemetry_allowance")
    required_tel_units: tuple[str, float] | None = None
    if not isinstance(tel_allow, dict) or mode not in tel_allow or not isinstance(tel_allow.get(mode), dict):
        blockers.append(f"missing_telemetry_allowance:{mode}")
    else:
        mode_tel = tel_allow[mode]
        if mode in ("none", "raytrace_only"):
            ext_max = mode_tel.get("external_uploads_max")
            if not _is_finite_number(ext_max) or float(ext_max) != 0.0:
                blockers.append(f"invalid_zero_telemetry_allowance:{mode}={ext_max!r}")
        elif mode == "braintrust_only":
            ms = mode_tel.get("max_spans_per_run")
            if not _is_finite_number(ms) or float(ms) <= 0:
                blockers.append(f"invalid_braintrust_telemetry_allowance:{ms!r}")
            else:
                required_tel_units = ("braintrust_spans", float(ms))
        elif mode == "langfuse_only":
            mo = mode_tel.get("max_observations_per_run")
            if not _is_finite_number(mo) or float(mo) <= 0:
                blockers.append(f"invalid_langfuse_telemetry_allowance:{mo!r}")
            else:
                required_tel_units = ("langfuse_observations", float(mo))

    # 7. Fresh usage snapshot (age, model allowance, provider remaining balance, telemetry remaining)
    snap = approvals.get("usage_snapshot")
    if not isinstance(snap, dict):
        blockers.append("missing_usage_snapshot")
    else:
        cap_ts = _parse_iso_utc(snap.get("captured_utc"))
        max_age = snap.get("max_age_seconds", 3600)
        if cap_ts is None:
            blockers.append("invalid_usage_snapshot_captured_utc")
        elif not _is_finite_number(max_age) or float(max_age) <= 0:
            blockers.append(f"invalid_usage_snapshot_max_age:{max_age!r}")
        else:
            age_s = (now - cap_ts).total_seconds()
            detail["usage_snapshot_age_s"] = round(age_s, 1)
            if age_s < -60.0:
                blockers.append("usage_snapshot_in_future")
            elif age_s > float(max_age):
                blockers.append(f"usage_snapshot_expired(age={age_s:.0f}s>max={float(max_age):.0f}s)")

        cur_fh = snap.get("claude_five_hour_pct")
        cur_wk = snap.get("claude_weekly_pct")
        if not _is_finite_number(cur_fh) or not (0.0 <= float(cur_fh) <= 100.0):
            blockers.append(f"invalid_claude_five_hour_pct:{cur_fh!r}")
        elif five_hr_max is not None and float(cur_fh) >= five_hr_max:
            blockers.append(f"model_five_hour_threshold_reached({float(cur_fh):.1f}%>={five_hr_max:.1f}%)")

        if not _is_finite_number(cur_wk) or not (0.0 <= float(cur_wk) <= 100.0):
            blockers.append(f"invalid_claude_weekly_pct:{cur_wk!r}")
        elif weekly_max is not None and float(cur_wk) >= weekly_max:
            blockers.append(f"model_weekly_threshold_reached({float(cur_wk):.1f}%>={weekly_max:.1f}%)")

        rem_map = snap.get("provider_remaining_usd")
        if not isinstance(rem_map, dict) or provider not in rem_map:
            blockers.append(f"missing_provider_remaining_usd:{provider}")
        else:
            rem_val = rem_map[provider]
            if not _is_finite_number(rem_val) or float(rem_val) < 0.0:
                blockers.append(f"invalid_provider_remaining_usd:{provider}={rem_val!r}")
            else:
                detail["provider_remaining_usd"] = float(rem_val)
                if float(rem_val) < reserved_open + reserve:
                    blockers.append(
                        f"insufficient_provider_remaining_usd:{provider}(rem={float(rem_val):.4f}<needed={reserved_open + reserve:.4f})"
                    )

        if required_tel_units is not None:
            t_key, t_need = required_tel_units
            t_rem_map = snap.get("telemetry_remaining")
            if not isinstance(t_rem_map, dict) or t_key not in t_rem_map:
                blockers.append(f"missing_telemetry_remaining:{t_key}")
            else:
                t_val = t_rem_map[t_key]
                if not _is_finite_number(t_val) or float(t_val) < 0.0:
                    blockers.append(f"invalid_telemetry_remaining:{t_key}={t_val!r}")
                elif float(t_val) < t_need:
                    blockers.append(f"insufficient_telemetry_remaining:{t_key}({float(t_val)}<{t_need})")

    if approved_retry_of is not None:
        approved_retries = approvals.get("approved_retries")
        if not isinstance(approved_retries, list) or approved_retry_of not in approved_retries:
            blockers.append(f"retry_not_approved:{approved_retry_of}")

    return len(blockers) == 0, blockers, detail


def export_manifest_json(path: Path) -> None:
    payload = {
        "protocol_version": "m7.1-d1-v1",
        "total_runs": len(D1_MATRIX),
        "qualification_b_runs": sum(1 for r in D1_MATRIX if r["stage"] == "qualification_b"),
        "scored_s01_runs": sum(1 for r in D1_MATRIX if r["stage"] == "d1_s01"),
        "scored_s03_runs": sum(1 for r in D1_MATRIX if r["stage"] == "d1_s03"),
        "runs": D1_MATRIX,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
