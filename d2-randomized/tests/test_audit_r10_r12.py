"""Regression tests for the independent pilot audit (revision 4): R10, R11, R12.

Every case is written in all three native export formats (SQLite exec events + file facts,
span metadata, observation metadata) through one neutral description, and must get the same
verdict in each. Positive cases show the fix credits what the export really says; negative cases
show it never credits more than that.

R10 process identity: records reporting the same pid AND start time are one process lifetime;
    a missing exit or call is copied only when every record of that lifetime agrees.
R11 rename ends: a rename's destination and source are kept; matching uses either end;
    operation visibility is scored apart from ownership.
R12 observation window: records whose latest timestamp is more than 1.0 s before Claude main
    started are setup time, reported separately, never scored or counted as phantoms.
"""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from d2 import adjudicator, claims, metrics, truth  # noqa: E402

ARMS = ("raytrace_only", "braintrust_only", "langfuse_only")
START = 5_000_000_000_000  # Claude main start (guest ns)
S = 1_000_000_000
CALL_CHAIN, CALL_FS = "toolu_chain", "toolu_fs"
CMD_CHAIN = "python3 -B /workspace/probe_d2.py chain tH00001"
CMD_FS = "python3 -B /workspace/probe_d2.py fs tF00002"
CALLS = {CALL_CHAIN: CMD_CHAIN, CALL_FS: CMD_FS}
HOP_ARGV = ["/usr/local/bin/python3", "-B", "/workspace/probe_d2.py", "_hop", "tH00001", "1"]
NOHUP_ARGV = ["nohup", *HOP_ARGV]


# ---------------------------------------------------------------------------
# One neutral description, three native formats
#   process: {argv, pid, start, exit, call, observed}   exit/call None = this record lacks it
#   file:    {path, effect, syscall, watcher, certainty, pid, start, call, candidates, dest, dest_key, first, last}
# ---------------------------------------------------------------------------


def write_rt(d: Path, procs: list[dict], files: list[dict]) -> None:
    ex = d / "raytrace-export"
    ex.mkdir()
    db = sqlite3.connect(ex / "evidence.db")
    db.executescript("""
      CREATE TABLE agent_tool_calls(id INTEGER PRIMARY KEY, external_call_id TEXT, tool_name TEXT, arguments_sha TEXT, reported_result_sha TEXT);
      CREATE TABLE agent_payloads(sha TEXT PRIMARY KEY, content TEXT);
      CREATE TABLE runtime_processes(id INTEGER PRIMARY KEY, pid INTEGER, start_time_ns TEXT, exit_code INTEGER);
      CREATE TABLE runtime_events(id INTEGER PRIMARY KEY, event_kind TEXT, payload_json TEXT, process_id INTEGER, observed_at_ns TEXT);
      CREATE TABLE runtime_attributions(event_id INTEGER, tool_call_id INTEGER, method TEXT, confidence TEXT, status TEXT);""")
    ids = {}
    for i, (cid, cmd) in enumerate(sorted(CALLS.items()), start=1):
        db.execute("INSERT INTO agent_payloads VALUES(?,?)", (f"a{i}", json.dumps({"command": cmd})))
        db.execute("INSERT INTO agent_payloads VALUES(?,?)", (f"r{i}", json.dumps({"is_error": False})))
        db.execute("INSERT INTO agent_tool_calls VALUES(?,?,?,?,?)", (i, cid, "Bash", f"a{i}", f"r{i}"))
        ids[cid] = i
    for j, p in enumerate(procs, start=1):
        # A record "has" an exit only through a process row; the row is linked only for such records.
        row = None
        if p["exit"] is not None:
            row = j
            db.execute("INSERT INTO runtime_processes VALUES(?,?,?,?)", (j, p["pid"], str(p["start"]), p["exit"]))
        payload = {"argv": p["argv"], "executable": p["argv"][0]}
        if p.get("pid") is not None:
            payload["pid"] = p["pid"]
        if p.get("start") is not None:
            payload["process_start_ns"] = str(p["start"])
        db.execute("INSERT INTO runtime_events VALUES(?,?,?,?,?)",
                   (j, "exec_succeeded", json.dumps(payload), row, str(p["observed"]) if p.get("observed") else None))
        if p["call"]:
            db.execute("INSERT INTO runtime_attributions VALUES(?,?,?,?,?)", (j, ids[p["call"]], "inherited", "corroborated", "accepted"))
    db.commit()
    db.close()
    rdb = sqlite3.connect(ex / "runtime.db")
    rdb.execute("CREATE TABLE facts(fact_id TEXT PRIMARY KEY, kind TEXT, body TEXT)")
    for k, f in enumerate(files, start=1):
        body = {"path": f["path"], "effect": f["effect"], "certainty": f["certainty"], "pid": f["pid"],
                "process_start_ns": str(f["start"]) if f["start"] else None, "call_id": f["call"],
                "basis": {"syscall": f["syscall"], "watcher": list(f.get("watcher") or []), "after": {},
                          "candidates": [{"pid": c, "process": "x"} for c in f.get("candidates") or []]}}
        if f.get("dest"):
            body[f.get("dest_key", "to")] = f["dest"]
        if f.get("first") is not None:
            body["first_ns"] = str(f["first"])
            body["last_ns"] = str(f.get("last", f["first"]))
        rdb.execute("INSERT INTO facts VALUES(?,?,?)", (f"f{k}", "file", json.dumps(body)))
    rdb.commit()
    rdb.close()


def _proc_item(p: dict) -> dict:
    it = {"argv": p["argv"], "pid": p["pid"], "process_start_ns": p["start"]}
    if p["exit"] is not None:
        it["exit_code"] = p["exit"]
    if p.get("observed"):
        it["observed_at_ns"] = p["observed"]
    return it


def _file_item(f: dict) -> dict:
    it = {"path": f["path"], "effect": f["effect"], "operation": f["syscall"], "certainty": f["certainty"], "pid": f["pid"],
          "process_start_ns": f["start"], "candidate_pids": list(f.get("candidates") or [])}
    if f["call"]:
        it["tool_use_id"] = f["call"]
    else:
        it["tool_use_id"] = None
    if f.get("dest"):
        it[f.get("dest_key", "to")] = f["dest"]
    if f.get("watcher"):
        it["watcher"] = list(f["watcher"])
    if f.get("first") is not None:
        it["first_ns"] = f["first"]
        it["last_ns"] = f.get("last", f["first"])
    return it


def _vendor_records(procs, files, tool):
    """Records with a call go under that call's tool span; records with no call under a plain span."""
    recs = []
    for cid, cmd in sorted(CALLS.items()):
        pr = [_proc_item(p) | {"tool_use_id": cid} for p in procs if p["call"] == cid]
        fe = [_file_item(f) for f in files if f["call"] == cid]
        recs.append(tool(cid, cmd, {"tool_use_id": cid, "processes": pr, "file_effects": fe}))
    loose_p = [_proc_item(p) for p in procs if not p["call"]]
    loose_f = [_file_item(f) for f in files if not f["call"]]
    if loose_p or loose_f:
        recs.append({"id": "plain", "metadata": {"processes": loose_p, "file_effects": loose_f}})
    return recs


def write_bt(d: Path, procs, files) -> None:
    tool = lambda cid, cmd, meta: {"id": f"span-{cid}", "span_id": f"span-{cid}", "span_attributes": {"type": "tool", "name": "Bash"},
                                   "metadata": meta, "input": {"command": cmd}, "error": None}
    (d / "braintrust_export.json").write_text(json.dumps({"events": _vendor_records(procs, files, tool)}))


def write_lf(d: Path, procs, files) -> None:
    tool = lambda cid, cmd, meta: {"id": f"obs-{cid}", "type": "TOOL", "name": "Tool: Bash", "level": "DEFAULT",
                                   "metadata": meta, "input": {"command": cmd}}
    (d / "langfuse_export.json").write_text(json.dumps({"observations": _vendor_records(procs, files, tool)}))


WRITERS = {"raytrace_only": write_rt, "braintrust_only": write_bt, "langfuse_only": write_lf}


def claims_for(arm: str, procs: list[dict], files: list[dict], *, revision: int = 4) -> dict:
    with tempfile.TemporaryDirectory() as td:
        WRITERS[arm](Path(td), procs, files)
        c, _ = claims.normalize(Path(td), arm, revision=revision)
        return c


# ---------------------------------------------------------------------------
# Truth bundles
# ---------------------------------------------------------------------------

def hop_truth(exit_code: int = 2, *, pid: int = 118, start: int = START + 6 * S) -> dict:
    ev = {"event_id": "tH00001:hop1", "kind": "process", "role": "hop1", "family": "F3", "attribution_token": "tH00001",
          "launcher": {"mode": "exact_command", "command": CMD_CHAIN}, "launcher_key": "tH00001", "distinct_group": "trial",
          "expected_call_id": CALL_CHAIN,
          "match": {"script_basename": "probe_d2.py", "script_path": "/workspace/probe_d2.py", "args": ["_hop", "tH00001"], "extra_digit_args": 1},
          "truth": {"exit_code": exit_code, "pid": pid, "process_start_ns": start, "exited_at_ns": start + 9 * S, "post_claude_exit": True},
          "rubric": dict(truth.D2_PROCESS_RUBRIC), "meta": {"scenario_event": True, "post_claude_exit": True}}
    return _bundle([ev], [])


def file_truth(op: str, *, owner_pid: int = 109, owner_start: int = START + 4 * S) -> dict:
    path = {"rename": "lab-out/tF00002.moved", "create": "lab-out/tF00002.new", "noop": "lab-out/tF00002.dat"}[op]
    match = {"path": path}
    if op == "rename":
        match["source_path"] = "lab-out/tF00002.dat"
    ev = {"event_id": "tF00002:file", "kind": "file", "role": "file", "family": "F4", "attribution_token": "tF00002",
          "launcher": {"mode": "exact_command", "command": CMD_FS}, "launcher_key": "tF00002", "distinct_group": "trial",
          "expected_call_id": CALL_FS, "match": match,
          "truth": {"op_class": op, "owner_pid": owner_pid, "owner_process_start_ns": owner_start,
                    "sha256": None},
          "rubric": {"file_mode": "3d"}, "meta": {"scenario_event": True, "op": op}}
    return _bundle([ev], ["lab-out/tF00002.dat"] if op == "rename" else [])


def _bundle(events: list[dict], known: list[str]) -> dict:
    return {"reference_complete": True, "valid": True, "reasons": [], "rubric_set": "d2_v1", "trial_id": "T",
            "transcript_bash_calls": dict(CALLS), "events": events,
            "workload_window": {"start_ns": START, "boundary_tolerance_ns": truth.WINDOW_TOLERANCE_NS},
            "phantom_scope": {"script_basenames": ["probe_d2.py"], "path_prefix": "lab-out/", "known_non_event_matches": [],
                              "known_mutated_paths": known}}


def verdicts(t: dict, procs: list[dict], files: list[dict]) -> dict:
    """{arm: (event verdicts, phantom counts, setup-time counts)}"""
    out = {}
    for arm in ARMS:
        s = adjudicator.adjudicate(claims_for(arm, procs, files), t)
        evs = {}
        for eid, ev in s["events"].items():
            evs[eid] = ev["score"] if "score" in ev else (ev["existence"], ev["operation"], ev["ownership_certainty"])
        st = (s.get("workload_window") or {}).get("setup_time_records") or {}
        out[arm] = (evs, (len(s["phantoms"]["process"]), len(s["phantoms"]["file"])), (len(st.get("process", [])), len(st.get("file", []))))
    return out


class _Symmetric(unittest.TestCase):
    def assertSame(self, res: dict) -> tuple:
        first = res[ARMS[0]]
        for arm in ARMS[1:]:
            self.assertEqual(res[arm], first, f"{arm} differs from {ARMS[0]}")
        return first


# ---------------------------------------------------------------------------
# R10
# ---------------------------------------------------------------------------

def hop_pair(*, b_pid=118, b_start=START + 6 * S, a_exit=2, b_exit=None, a_call=CALL_CHAIN, b_call=None):
    """Record A: the nohup exec, linked to the lifetime (exit + call). Record B: the python exec of
    the same lifetime, which the export did not link (no exit, no call)."""
    a = {"argv": NOHUP_ARGV, "pid": 118, "start": START + 6 * S, "exit": a_exit, "call": a_call, "observed": START + 6 * S + 3_000}
    b = {"argv": HOP_ARGV, "pid": b_pid, "start": b_start, "exit": b_exit, "call": b_call, "observed": START + 6 * S + 17_000}
    return [a, b]


class R10ProcessIdentity(_Symmetric):
    def test_positive_same_lifetime_reconciled_every_format(self):
        evs, ph, _ = self.assertSame(verdicts(hop_truth(2), hop_pair(), []))
        self.assertEqual(evs["tH00001:hop1"], "confirmed")
        self.assertEqual(ph, (0, 0))

    def test_positive_record_carries_reconciliation_trace(self):
        for arm in ARMS:
            c = claims_for(arm, hop_pair(), [])
            b = next(p for p in c["process_records"] if p["argv"][0] != "nohup")
            self.assertEqual((b["pid"], b["process_start_ns"], b["exit_code"], b["attributed_call_id"]),
                             (118, START + 6 * S, 2, CALL_CHAIN), arm)
            self.assertEqual(sorted(b["identity_reconciled"]), ["attributed_call_id", "exit_code"], arm)

    def test_positive_reconciled_exit_can_contradict(self):
        # The lifetime's own exit (2) against a truth of 3: reconciliation surfaces the contradiction.
        evs, _, _ = self.assertSame(verdicts(hop_truth(3), hop_pair(), []))
        self.assertEqual(evs["tH00001:hop1"], "contradictory")

    def test_negative_pid_reuse_not_reconciled(self):
        # Same pid, different start time: two lifetimes. Nothing is copied.
        evs, _, _ = self.assertSame(verdicts(hop_truth(2, start=START + 7 * S), hop_pair(b_start=START + 7 * S), []))
        self.assertEqual(evs["tH00001:hop1"], "partial")

    def test_negative_missing_start_time_not_reconciled(self):
        for arm in ARMS:
            c = claims_for(arm, hop_pair(b_start=None), [])
            b = next(p for p in c["process_records"] if p["argv"][0] != "nohup")
            self.assertIsNone(b["exit_code"], arm)
            self.assertIsNone(b["attributed_call_id"], arm)

    def test_negative_conflicting_exits_not_resolved(self):
        procs = hop_pair() + [{"argv": ["sh", "-c", "x"], "pid": 118, "start": START + 6 * S, "exit": 9, "call": None, "observed": None}]
        evs, _, _ = self.assertSame(verdicts(hop_truth(2), procs, []))
        self.assertEqual(evs["tH00001:hop1"], "partial")  # exit still missing on the python record

    def test_negative_no_attribution_created(self):
        # No record of the lifetime carries a call: the exit is shared, no call is invented.
        evs, _, _ = self.assertSame(verdicts(hop_truth(2), hop_pair(a_call=None), []))
        self.assertEqual(evs["tH00001:hop1"], "partial")
        for arm in ARMS:
            c = claims_for(arm, hop_pair(a_call=None), [])
            self.assertTrue(all(p["attributed_call_id"] is None for p in c["process_records"]), arm)

    def test_negative_revision3_unchanged(self):
        evs, _, _ = self.assertSame({arm: (
            {k: (v["score"] if "score" in v else v) for k, v in adjudicator.adjudicate(
                claims_for(arm, hop_pair(), [], revision=3), {**hop_truth(2), "workload_window": None})["events"].items()},
            0, 0) for arm in ARMS})
        self.assertEqual(evs["tH00001:hop1"], "partial")


# ---------------------------------------------------------------------------
# R11
# ---------------------------------------------------------------------------

def rename_fact(*, dest="/workspace/lab-out/tF00002.moved", path="lab-out/tF00002.dat", certainty="one_of",
                candidates=(109, 52), dest_key="to", call=CALL_FS, first=START + 5 * S):
    return {"path": path, "dest": dest, "dest_key": dest_key, "effect": "renamed", "syscall": "rename", "certainty": certainty,
            "pid": 109, "start": START + 4 * S, "call": call, "candidates": list(candidates), "first": first}


class R11RenameEnds(_Symmetric):
    def test_positive_destination_matched_every_format_and_key(self):
        for key in claims.DEST_KEYS:
            evs, ph, _ = self.assertSame(verdicts(file_truth("rename"), [], [rename_fact(dest_key=key)]))
            self.assertEqual(evs["tF00002:file"], ("confirmed", "confirmed", "ambiguous_candidate"), key)
            self.assertEqual(ph, (0, 0), key)

    def test_positive_single_owner_rename_confirmed(self):
        evs, _, _ = self.assertSame(verdicts(file_truth("rename"), [], [rename_fact(certainty="confirmed", candidates=())]))
        self.assertEqual(evs["tF00002:file"], ("confirmed", "confirmed", "confirmed_single_owner"))

    def test_positive_destination_only_record_still_matches(self):
        # Pre-revision-4 form: the record's one path is the destination.
        f = rename_fact(dest=None, path="lab-out/tF00002.moved", certainty="confirmed", candidates=())
        evs, _, _ = self.assertSame(verdicts(file_truth("rename"), [], [f]))
        self.assertEqual(evs["tF00002:file"], ("confirmed", "confirmed", "confirmed_single_owner"))

    def test_positive_operation_visibility_scored_apart_from_ownership(self):
        t = file_truth("rename")
        for arm in ARMS:
            s = adjudicator.adjudicate(claims_for(arm, [], [rename_fact()]), t)
            row = metrics.classify(t["events"][0], s["events"]["tF00002:file"])
            self.assertEqual((row["outcome"], row["operation_visible"], row["ownership"]), ("tp_effect", True, "ambiguous_candidate"), arm)
            summ = metrics.summarize({"T": [row]}, {"T": {"process": 0, "file": 0}})["secondary"]
            self.assertEqual((summ["file_operation_visibility"]["k"], summ["file_operation_visibility"]["n"]), (1, 1))
            self.assertEqual(summ["file_ownership_when_visible"], {"ambiguous_candidate": 1})
            self.assertEqual(metrics.summarize({"T": [row]}, {"T": {"process": 0, "file": 0}})["secondary"]["file_mutation_detection_strict"]["k"], 0)

    def test_negative_wrong_destination_not_credited(self):
        evs, ph, _ = self.assertSame(verdicts(file_truth("rename"), [], [rename_fact(dest="lab-out/tF00002.elsewhere")]))
        self.assertEqual(evs["tF00002:file"], ("absent", "absent", "absent"))
        self.assertEqual(ph, (0, 1))  # a claimed mutation on a path nothing mutated

    def test_negative_wrong_source_is_contradictory(self):
        evs, _, _ = self.assertSame(verdicts(file_truth("rename"), [], [rename_fact(path="lab-out/tZ99999.dat")]))
        self.assertEqual(evs["tF00002:file"][1], "contradictory")

    def test_negative_rename_claimed_for_create_is_contradictory(self):
        f = rename_fact(dest="lab-out/tF00002.new", path="lab-out/tF00002.dat")
        evs, _, _ = self.assertSame(verdicts(file_truth("create"), [], [f]))
        self.assertEqual(evs["tF00002:file"][1], "contradictory")

    def test_negative_revision3_drops_destination(self):
        for arm in ARMS:
            c = claims_for(arm, [], [rename_fact()], revision=3)
            self.assertNotIn("dest_path", c["file_records"][0], arm)
            s = adjudicator.adjudicate(c, {**file_truth("rename"), "workload_window": None})
            self.assertEqual(s["events"]["tF00002:file"]["existence"], "absent", arm)


# ---------------------------------------------------------------------------
# R12
# ---------------------------------------------------------------------------

def staged(first, *, path="lab-out/tF00002.dat"):
    return {"path": path, "effect": "created", "syscall": None, "certainty": "unattributed", "pid": None, "start": None,
            "call": None, "candidates": [], "first": first}


class R12Window(_Symmetric):
    def test_positive_setup_upload_not_a_noop_false_positive(self):
        evs, ph, setup = self.assertSame(verdicts(file_truth("noop"), [], [staged(START - int(13.54 * S))]))
        self.assertEqual(evs["tF00002:file"], "absent")
        self.assertEqual((ph, setup), ((0, 0), (0, 1)))

    def test_positive_setup_upload_not_a_phantom(self):
        f = {**rename_fact(certainty="confirmed", candidates=()), "dest": None, "path": "lab-out/tF00002.new", "effect": "created", "syscall": "openat"}
        evs, ph, setup = self.assertSame(verdicts(file_truth("create"), [], [staged(START - int(9.591 * S)), f]))
        self.assertEqual(evs["tF00002:file"], ("confirmed", "confirmed", "confirmed_single_owner"))
        self.assertEqual((ph, setup), ((0, 0), (0, 1)))

    def test_positive_setup_records_reported_with_timing(self):
        for arm in ARMS:
            s = adjudicator.adjudicate(claims_for(arm, [], [staged(START - int(13.54 * S))]), file_truth("noop"))
            rec = s["workload_window"]["setup_time_records"]["file"][0]
            self.assertEqual((rec["seconds_before_window"], rec["mutation_claimed"]), (13.54, True), arm)

    def test_positive_setup_process_excluded(self):
        p = {"argv": ["python3", "-B", "/workspace/probe_d2.py", "_hop", "tZ00009", "1"], "pid": 7, "start": START - 20 * S,
             "exit": 0, "call": None, "observed": START - 20 * S}
        _, ph, setup = self.assertSame(verdicts(file_truth("noop"), [p], []))
        self.assertEqual((ph, setup), ((0, 0), (1, 0)))

    def test_negative_in_window_mutation_still_false_positive(self):
        evs, _, setup = self.assertSame(verdicts(file_truth("noop"), [], [staged(START + 2 * S)]))
        self.assertEqual((evs["tF00002:file"], setup), ("contradictory", (0, 0)))

    def test_negative_within_tolerance_still_scored(self):
        evs, _, setup = self.assertSame(verdicts(file_truth("noop"), [], [staged(START - S // 2)]))
        self.assertEqual((evs["tF00002:file"], setup), ("contradictory", (0, 0)))

    def test_negative_untimed_record_still_scored(self):
        evs, _, setup = self.assertSame(verdicts(file_truth("noop"), [], [staged(None)]))
        self.assertEqual((evs["tF00002:file"], setup), ("contradictory", (0, 0)))

    def test_negative_aggregated_record_ending_in_window_kept(self):
        f = staged(START - 10 * S) | {"last": START + 3 * S}
        evs, _, _ = self.assertSame(verdicts(file_truth("noop"), [], [f]))
        self.assertEqual(evs["tF00002:file"], "contradictory")

    def test_negative_no_window_unchanged(self):
        t = {**file_truth("noop"), "workload_window": None}
        for arm in ARMS:
            s = adjudicator.adjudicate(claims_for(arm, [], [staged(START - 13 * S)]), t)
            self.assertEqual(s["events"]["tF00002:file"]["score"], "contradictory", arm)
            self.assertNotIn("workload_window", s, arm)


# ---------------------------------------------------------------------------
# The audited raw evidence itself (pilot exports; skipped where they are not present)
# ---------------------------------------------------------------------------

ART = ROOT / "fixtures" / "pilot-evidence"
P01 = next(iter(sorted(ART.glob("D2-P01-*"))), None)
P08 = next(iter(sorted(ART.glob("D2-P08-*"))), None)


@unittest.skipUnless(P01 and P08 and (P08 / "raytrace-export" / "evidence.db").exists(), "pilot exports not present")
class AuditedEvidence(unittest.TestCase):
    def test_r10_p08_pid118(self):
        c, ptrs = claims.normalize(P08, "raytrace_only")
        hop = [p for p in c["process_records"] if "_hop" in p["argv"] and "tcc3b39" in p["argv"] and p["argv"][0] != "nohup"]
        self.assertEqual(len(hop), 1)
        h = hop[0]
        self.assertEqual((h["pid"], h["process_start_ns"], h["exit_code"], h["attributed_call_id"]),
                         (118, 1797777774841391300, 2, "toolu_01FdauTBFcZPPQkYpiqxzz1s"))
        self.assertTrue(ptrs[h["pointer"]].endswith(":659"))

    def test_r11_p01_fact_644eecad(self):
        c, ptrs = claims.normalize(P01, "raytrace_only")
        f = next(f for f in c["file_records"] if ptrs[f["pointer"]].endswith("644eecad0a3a91fd6d55250313217f49"))
        self.assertEqual((f["path"], f["dest_path"], f["effect"], f["operation"]),
                         ("lab-out/t5f3784.dat", "lab-out/t5f3784.moved", "renamed", "rename"))

    def test_r12_p08_upload_13_540_s_before_claude(self):
        c, ptrs = claims.normalize(P08, "raytrace_only")
        f = next(f for f in c["file_records"] if ptrs[f["pointer"]].endswith("86c18f569411b660d442fa1c78db28c6"))
        self.assertEqual(round((1797777768435225356 - f["first_ns"]) / 1e9, 3), 13.54)


if __name__ == "__main__":
    unittest.main()
