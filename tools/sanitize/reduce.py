"""Reduce sealed evidence to the minimum the scorers read, then scrub it.

Each reducer keeps only fields a scorer reads (D1 frozen scorer, D2 Stage A/B, S03.1 replay) and
drops everything else: model prompts and responses, assistant text and thinking, API payloads,
usage and cost data, account metadata, network facts and search indexes. Parity with the
originals is checked by tools/sanitize/parity.py, never assumed.
"""
from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

from scrub import NEUTRAL_PROJECT, Scrubber

TOOL_INPUT_KEYS = ("command", "cmd", "script", "file_path")


# ---- Claude transcript ------------------------------------------------------------------
def reduce_transcript(raw: str) -> list[dict[str, Any]]:
    """Only tool_use blocks (id, name, command/file_path), each under its record's own type."""
    out: list[dict[str, Any]] = []
    for ln in raw.splitlines():
        try:
            obj = json.loads(ln)
        except Exception:
            continue
        msg = obj.get("message") if isinstance(obj, dict) else None
        content = msg.get("content") if isinstance(msg, dict) else None
        if not isinstance(content, list):
            continue
        uses = []
        for it in content:
            if isinstance(it, dict) and it.get("type") == "tool_use":
                inp = it.get("input")
                if isinstance(inp, dict):
                    inp = {k: inp[k] for k in TOOL_INPUT_KEYS if k in inp}
                uses.append({"type": "tool_use", "id": it.get("id"), "name": it.get("name"), "input": inp})
        if uses:
            rec: dict[str, Any] = {"message": {"content": uses}}
            if "type" in obj:
                rec = {"type": obj["type"], **rec}
            out.append(rec)
    return out


# ---- Braintrust / Langfuse exports ------------------------------------------------------
BT_KEEP = ("id", "span_id", "root_span_id", "span_parents", "span_attributes", "is_root", "created",
           "input", "output", "error", "metadata")
LF_KEEP = ("id", "traceId", "parentObservationId", "type", "name", "level", "statusMessage",
           "startTime", "endTime", "input", "output", "metadata", "isRootObservation")


def _is_tool(rec: dict[str, Any]) -> bool:
    t = (rec.get("span_attributes") or {}).get("type") if isinstance(rec.get("span_attributes"), dict) else rec.get("type")
    return str(t or "").lower() == "tool"


def reduce_vendor(doc: Any, kind: str) -> Any:
    if not isinstance(doc, dict):
        return doc
    key, keep = ("events", BT_KEEP) if kind == "braintrust" else ("observations", LF_KEEP)
    recs = []
    for r in doc.get(key) or []:
        if not isinstance(r, dict):
            continue
        n = {k: r[k] for k in keep if k in r}
        if not _is_tool(r):
            # model and task spans: structure only, never prompts, responses or metadata
            for k in ("input", "output"):
                if k in n:
                    n[k] = None
            if "metadata" in n:
                n["metadata"] = {}
        recs.append(n)
    out = {k: v for k, v in doc.items() if k not in (key, "project")}
    if "project" in doc:
        out["project"] = NEUTRAL_PROJECT
    out[key] = recs
    return out


# ---- RayTrace SQLite export -------------------------------------------------------------
EVIDENCE_TABLES = ("agent_tool_calls", "agent_payloads", "runtime_events", "runtime_processes", "runtime_attributions")
KEPT_EVENT_KINDS = ("exec_succeeded", "process_exit")


def _open_copy(db: Path, td: Path) -> sqlite3.Connection:
    """Open a private copy (with its WAL) so the sealed original is never touched."""
    for suffix in ("", "-wal", "-shm"):
        src = Path(str(db) + suffix)
        if src.exists():
            shutil.copy2(src, td / (db.name + suffix))
    return sqlite3.connect(td / db.name)


def _scrub_cell(sc: Scrubber, v: Any) -> Any:
    if not isinstance(v, str):
        return v
    try:
        parsed = json.loads(v)
    except Exception:
        return sc.text(v)
    if isinstance(parsed, (dict, list)):
        return json.dumps(sc.json(parsed), ensure_ascii=False)
    return sc.text(v)


def _copy_table(src: sqlite3.Connection, dst: sqlite3.Connection, table: str, sc: Scrubber,
                where: str = "", params: tuple = ()) -> int:
    row = src.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
    if not row:
        return 0
    dst.execute(row[0])
    cols = [r[1] for r in src.execute(f'PRAGMA table_info("{table}")')]
    n = 0
    for r in src.execute(f'SELECT * FROM "{table}" {where}', params):
        dst.execute(f'INSERT INTO "{table}" ({",".join(cols)}) VALUES ({",".join("?" * len(cols))})',
                    [_scrub_cell(sc, v) for v in r])
        n += 1
    return n


def collect_sqlite_ids(export_dir: Path, sc: Scrubber) -> None:
    with tempfile.TemporaryDirectory() as td:
        for name in ("evidence.db", "runtime.db"):
            db = export_dir / name
            if not db.exists():
                continue
            c = _open_copy(db, Path(td))
            tables = [t for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            for t in tables:
                if t not in EVIDENCE_TABLES + ("facts",):
                    continue
                for r in c.execute(f'SELECT * FROM "{t}"'):
                    for v in r:
                        if isinstance(v, str) and v[:1] in "{[":
                            try:
                                sc.collect(json.loads(v))
                            except Exception:
                                pass
            c.close()


def reduce_raytrace_export(src_dir: Path, dst_dir: Path, sc: Scrubber) -> dict[str, int]:
    dst_dir.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}
    with tempfile.TemporaryDirectory() as td:
        ev = src_dir / "evidence.db"
        if ev.exists():
            s = _open_copy(ev, Path(td))
            d = sqlite3.connect(dst_dir / "evidence.db")
            counts["agent_tool_calls"] = _copy_table(s, d, "agent_tool_calls", sc)
            shas = sorted({x for r in s.execute("SELECT arguments_sha, reported_result_sha FROM agent_tool_calls") for x in r if x})
            ph = ",".join("?" * len(shas)) or "''"
            counts["agent_payloads"] = _copy_table(s, d, "agent_payloads", sc, f"WHERE sha IN ({ph})", tuple(shas))
            counts["runtime_events"] = _copy_table(s, d, "runtime_events", sc, "WHERE event_kind IN (?, ?)", KEPT_EVENT_KINDS)
            counts["runtime_processes"] = _copy_table(s, d, "runtime_processes", sc)
            counts["runtime_attributions"] = _copy_table(s, d, "runtime_attributions", sc)
            d.commit()
            d.execute("VACUUM")
            d.close()
            s.close()
        rt = src_dir / "runtime.db"
        if rt.exists():
            s = _open_copy(rt, Path(td))
            d = sqlite3.connect(dst_dir / "runtime.db")
            counts["facts"] = _copy_table(s, d, "facts", sc, "WHERE kind = 'file'")
            d.commit()
            d.execute("VACUUM")
            d.close()
            s.close()
    return counts
