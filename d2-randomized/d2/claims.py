"""D2 Stage A: per-product normalizers (parse only, no judgement).

Each normalizer reads ONE product's sealed export and emits the shared claims schema:
  {export_usable, reason, tool_calls{call_id: {...}}, process_records[...], file_records[...]}

Stage A never opens truth files (observer journals, plan, reference summaries).

The parsing logic is the frozen D1 extractor code (vendor_d1/controller/d1_scorer.py),
called unchanged. D2 adds only blinding, applied identically to every product:
  * every record pointer is replaced by an opaque id (`p0001`, ...); the real pointers
    go to a sidecar that is sealed with the arm map until unblinding;
  * leading `export NAME=VALUE` lines are removed from tool-call commands (the same
    generic rule Stage B applies), so command text does not reveal which product ran.

Revision 4 (after the independent pilot audit) adds, for every format alike: the rename
destination/source, record timing, the record's own process identity, and reconciliation of
records that report one process lifetime (see `reconcile_process_identity`).
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

_VENDOR = Path(__file__).resolve().parents[1] / "vendor_d1" / "controller"
if str(_VENDOR) not in sys.path:
    sys.path.insert(0, str(_VENDOR))

import d1_scorer  # noqa: E402  (frozen D1 extractors)

NORMALIZERS = {
    # arm -> callable(art_dir) -> raw claims (D1 schema, real pointers)
    "raytrace_only": lambda art_dir: d1_scorer._extract_raytrace_product_evidence(art_dir),
    "braintrust_only": lambda art_dir: d1_scorer._extract_structured_vendor_evidence(art_dir, mode="braintrust_only"),
    "langfuse_only": lambda art_dir: d1_scorer._extract_structured_vendor_evidence(art_dir, mode="langfuse_only"),
    "none": lambda art_dir: {"export_usable": True, "reason": "no_product_installed", "tool_calls": {},
                             "process_records": [], "file_records": []},
}

_ENV_EXPORT_LINE_RE = re.compile(r"^export\s+[A-Za-z_][A-Za-z0-9_]*=[A-Za-z0-9_-]+$")
# rev 3: the same generic env-export line, embedded anywhere in a string (for example inside an
# `eval '...'` in a shell wrapper's captured argv). Product-agnostic: any NAME is removed.
_ENV_EXPORT_EMBEDDED_RE = re.compile(r"export\s+[A-Za-z_][A-Za-z0-9_]*=[A-Za-z0-9_-]+\n")
_PRODUCT_TERMS_RE = re.compile(r"raytrace|raytace|braintrust|langfuse", re.I)


def _strip_embedded_exports(v: Any) -> Any:
    """Remove embedded env-export lines, then redact any product name to `[product]`. Applied to
    every free-text field of every arm alike; command text Stage B matches on never names a product."""
    if isinstance(v, str):
        return _PRODUCT_TERMS_RE.sub("[product]", _ENV_EXPORT_EMBEDDED_RE.sub("", v))
    if isinstance(v, list):
        return [_strip_embedded_exports(x) for x in v]
    return v


def assert_blind(claims_obj: dict[str, Any]) -> None:
    """Fail closed: coded claims must not name a product anywhere (rev 3)."""
    hits = sorted({m.group(0).lower() for m in _PRODUCT_TERMS_RE.finditer(json.dumps(claims_obj))})
    if hits:
        raise ValueError(f"blinding failure: product name in coded claims {hits}; fix blinding before scoring")


def _strip_env_exports(cmd: Any) -> Any:
    if not isinstance(cmd, str):
        return cmd
    lines = cmd.splitlines()
    i = 0
    while i < len(lines) and (not lines[i].strip() or _ENV_EXPORT_LINE_RE.match(lines[i].strip())):
        i += 1
    return "\n".join(lines[i:]) if i else cmd


def blind(raw: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    """Return (blinded claims, pointer sidecar). Deterministic: same input -> same output."""
    pointer_map: dict[str, str] = {}

    def opaque(ptr: Any) -> str | None:
        if not ptr:
            return None
        key = f"p{len(pointer_map) + 1:04d}"
        pointer_map[key] = str(ptr)
        return key

    if not raw.get("export_usable"):
        return {"export_usable": False, "reason": "export_unusable", "tool_calls": {}, "process_records": [], "file_records": []}, {
            "_unusable_reason": str(raw.get("reason"))
        }

    tool_calls = {}
    # Keep the export's own record order: D1 rules that pick "the first matching call" depend on it.
    for cid in (raw.get("tool_calls") or {}):
        tc = dict(raw["tool_calls"][cid])
        tc["command"] = _strip_embedded_exports(_strip_env_exports(tc.get("command")))
        tc["pointer"] = opaque(tc.get("pointer"))
        tool_calls[cid] = tc
    procs = []
    for p in raw.get("process_records") or []:
        q = dict(p)
        q["attributed_call_command"] = _strip_env_exports(q.get("attributed_call_command"))
        for k in ("argv", "executable", "attributed_call_command"):
            if k in q:
                q[k] = _strip_embedded_exports(q[k])
        q["pointer"] = opaque(q.get("pointer"))
        q.pop("attribution_method", None)  # method strings are product vocabulary; Stage B never reads them
        procs.append(q)
    files = []
    for f in raw.get("file_records") or []:
        g = dict(f)
        g["pointer"] = opaque(g.get("pointer"))
        for k in ("path", "dest_path", "source_path"):
            if k in g:
                g[k] = _strip_embedded_exports(g[k])
        files.append(g)
    out = {
        "export_usable": True,
        "reason": "ok",
        "tool_calls": tool_calls,
        "process_records": procs,
        "file_records": files,
    }
    assert_blind(out)
    return out, pointer_map


# ---------------------------------------------------------------------------
# Revision 4: field preservation and process-identity reconciliation.
#
# The frozen D1 extractors stay byte-identical. Revision 4 re-reads each extracted record's own
# source (found through its real pointer, before blinding) and keeps fields the extractors drop.
# One key vocabulary is used for every format, so the same fact gets the same claim whichever
# product exported it.
# ---------------------------------------------------------------------------

# R11: where a rename's other end is recorded. `path` stays exactly what the export says.
DEST_KEYS = ("to", "dest", "destination", "dest_path", "new_path", "target_path")
SOURCE_KEYS = ("from", "source", "src", "source_path", "old_path")
# R12: when the product says the record happened (nanoseconds, same clock as process start times).
FIRST_TIME_KEYS = ("first_ns", "observed_at_ns", "timestamp_ns", "time_ns", "at_ns")
LAST_TIME_KEYS = ("last_ns",)
# R10: the process identity the record itself reports.
PID_KEYS = ("pid",)
START_KEYS = ("process_start_ns", "start_time_ns")


def _first(src: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for k in keys:
        if src.get(k) not in (None, ""):
            return src[k]
    return None


def _ns(v: Any) -> int | None:
    return d1_scorer._parse_ns_int_or_none(v)


def _supplement_file(rec: dict[str, Any], src: dict[str, Any]) -> None:
    dest = _first(src, DEST_KEYS)
    source = _first(src, SOURCE_KEYS)
    rec["dest_path"] = str(dest) if dest is not None else None
    rec["source_path"] = str(source) if source is not None else None
    rec["first_ns"] = _ns(_first(src, FIRST_TIME_KEYS))
    rec["last_ns"] = _ns(_first(src, LAST_TIME_KEYS))


def _supplement_process(rec: dict[str, Any], src: dict[str, Any]) -> None:
    filled = []
    if rec.get("pid") is None:
        pid = d1_scorer._parse_int_or_none(_first(src, PID_KEYS))
        if pid is not None:
            rec["pid"] = pid
            filled.append("pid")
    if rec.get("process_start_ns") is None:
        st = _ns(_first(src, START_KEYS))
        if st is not None:
            rec["process_start_ns"] = st
            filled.append("process_start_ns")
    rec["observed_ns"] = _ns(_first(src, FIRST_TIME_KEYS))
    rec["identity_from_record"] = filled


def _sqlite_ro(p: Path) -> Any:
    import sqlite3
    return sqlite3.connect(f"{p.resolve().as_uri()}?mode=ro&immutable=1", uri=True)


def _supplement_sqlite_export(art_dir: Path, raw: dict[str, Any]) -> None:
    """Sources: an exec event's payload (plus its observed time) and a file fact's body."""
    ex = art_dir / "raytrace-export"
    ev_src: dict[str, dict[str, Any]] = {}
    conn = _sqlite_ro(ex / "evidence.db")
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(runtime_events)").fetchall()}
        obs = "observed_at_ns" if "observed_at_ns" in cols else "NULL"
        for rid, pj, ob in conn.execute(f"SELECT id, payload_json, {obs} FROM runtime_events WHERE event_kind = 'exec_succeeded'"):
            try:
                payload = json.loads(pj) if isinstance(pj, str) else {}
            except Exception:
                payload = {}
            payload = payload if isinstance(payload, dict) else {}
            ev_src[str(rid)] = {**payload, "observed_at_ns": ob if ob is not None else payload.get("timestamp_ns")}
    finally:
        conn.close()
    fact_src: dict[str, dict[str, Any]] = {}
    rconn = _sqlite_ro(ex / "runtime.db")
    try:
        for fid, body in rconn.execute("SELECT fact_id, body FROM facts WHERE kind = 'file'"):
            try:
                obj = json.loads(body)
            except Exception:
                continue
            if isinstance(obj, dict):
                fact_src[str(fid)] = obj
    finally:
        rconn.close()
    for p in raw.get("process_records") or []:
        key = str(p.get("pointer") or "").split("#runtime_events.id=", 1)[-1]
        _supplement_process(p, ev_src.get(key, {}))
    for f in raw.get("file_records") or []:
        key = str(f.get("pointer") or "").split("#facts.fact_id=", 1)[-1]
        _supplement_file(f, fact_src.get(key, {}))


_VENDOR_PTR_RE = re.compile(r"^(?P<file>[^#]+)#(?P<list>\w+)\[(?P<idx>\d+)\]:id=[^#]*(?:#(?P<key>\w+)\[(?P<j>\d+)\])?$")


def _supplement_json_export(art_dir: Path, raw: dict[str, Any], *, fname: str) -> None:
    """Sources: the span/observation item a record came from. A child pointer can name the same
    position under `metadata` and then under `output` (the extractor reads metadata first), so
    repeated pointers are resolved in that order."""
    data = d1_scorer._load_json(art_dir / fname)
    seen: dict[str, int] = {}

    def source(ptr: str) -> dict[str, Any]:
        m = _VENDOR_PTR_RE.match(ptr or "")
        if not m or not isinstance(data, dict):
            return {}
        recs = data.get(m["list"])
        idx = int(m["idx"])
        if not isinstance(recs, list) or idx >= len(recs) or not isinstance(recs[idx], dict):
            return {}
        rec = recs[idx]
        if m["key"] is None:
            return rec
        n = seen.get(ptr, 0)
        seen[ptr] = n + 1
        containers = [c for c in (rec.get("metadata"), rec.get("output")) if isinstance(c, dict)]
        hits = [c[m["key"]][int(m["j"])] for c in containers
                if isinstance(c.get(m["key"]), list) and int(m["j"]) < len(c[m["key"]])]
        hit = hits[n] if n < len(hits) else None
        return hit if isinstance(hit, dict) else {}

    for p in raw.get("process_records") or []:
        _supplement_process(p, source(str(p.get("pointer") or "")))
    for f in raw.get("file_records") or []:
        _supplement_file(f, source(str(f.get("pointer") or "")))


SUPPLEMENTS = {
    "raytrace_only": _supplement_sqlite_export,
    "braintrust_only": lambda art_dir, raw: _supplement_json_export(art_dir, raw, fname="braintrust_export.json"),
    "langfuse_only": lambda art_dir, raw: _supplement_json_export(art_dir, raw, fname="langfuse_export.json"),
    "none": lambda art_dir, raw: None,
}


def reconcile_process_identity(raw: dict[str, Any]) -> None:
    """R10, applied to every arm alike. Records that report the same process identity (pid AND
    process start time, both present) describe one process lifetime: an exec keeps the pid and
    start time. A field one record of that lifetime lacks is copied from another record of the
    same lifetime only when every record that has it agrees. Nothing is inferred from parents,
    command text or timing, and no value is created where no record of the lifetime has one."""
    groups: dict[tuple[int, int], list[dict[str, Any]]] = {}
    for p in raw.get("process_records") or []:
        if p.get("pid") is not None and p.get("process_start_ns") is not None:
            groups.setdefault((int(p["pid"]), int(p["process_start_ns"])), []).append(p)
    for members in groups.values():
        if len(members) < 2:
            continue
        exits = {m["exit_code"] for m in members if m.get("exit_code") is not None}
        calls = {m["attributed_call_id"] for m in members if m.get("attributed_call_id")}
        cmd_by_call = {m["attributed_call_id"]: m.get("attributed_call_command") for m in members
                       if m.get("attributed_call_id") and m.get("attributed_call_command")}
        for m in members:
            filled = []
            if m.get("exit_code") is None and len(exits) == 1:
                m["exit_code"] = next(iter(exits))
                filled.append("exit_code")
            if not m.get("attributed_call_id") and len(calls) == 1:
                cid = next(iter(calls))
                m["attributed_call_id"] = cid
                if not m.get("attributed_call_command") and cid in cmd_by_call:
                    m["attributed_call_command"] = cmd_by_call[cid]
                filled.append("attributed_call_id")
            if filled:
                m["identity_reconciled"] = filled


def normalize(art_dir: Path, arm: str, *, revision: int = 4) -> tuple[dict[str, Any], dict[str, str]]:
    """revision=3 reproduces the revision 3 claims exactly (used only for the pilot comparison)."""
    if arm not in NORMALIZERS:
        raise ValueError(f"unknown arm {arm!r}")
    raw = NORMALIZERS[arm](art_dir)
    if revision >= 4 and raw.get("export_usable"):
        SUPPLEMENTS[arm](art_dir, raw)
        reconcile_process_identity(raw)
    return blind(raw)


def write_claims(out_path: Path, claims: dict[str, Any]) -> str:
    data = json.dumps(claims, indent=2, sort_keys=True) + "\n"
    out_path.write_text(data, encoding="utf-8")
    import hashlib
    return hashlib.sha256(data.encode("utf-8")).hexdigest()
