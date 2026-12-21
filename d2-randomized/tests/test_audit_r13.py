"""Regression tests for the post-revision-4 review finding (revision 5): R13.

R13 consolidated transient records: one file record may establish BOTH halves of a transient file
(write, then delete) only when it carries an explicit, separate signal for each half (syscall,
watcher event or single-half effect). Each half is scored on the record restricted to its own
signals; ownership is scored exactly as the record states it, and no content is inferred. A combined
label such as effect "created_and_deleted" is never sufficient by itself.

Every case is written in all three native export formats (SQLite file facts, span metadata,
observation metadata) through the neutral description in test_audit_r10_r12, and must get the same
verdict in each.
"""
from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from d2 import adjudicator, claims, metrics  # noqa: E402
from tests.test_audit_r10_r12 import (  # noqa: E402
    ARMS, CALL_FS, CMD_FS, START, S, _bundle, _Symmetric, claims_for,
)

TOK = "tF00002"
TMP = f"lab-out/{TOK}.tmp"
EID = f"{TOK}:file"
OWNER, OTHER = 109, 52
OWNER_START = START + 4 * S
ALL_WATCH = ["attrib", "close_write", "create", "delete", "modify"]
AMBIG = ("confirmed", "confirmed", "ambiguous_candidate")
SINGLE = ("confirmed", "confirmed", "confirmed_single_owner")
ABSENT = ("absent", "absent", "absent")


def file_truth(op: str, path: str = TMP) -> dict:
    ev = {"event_id": EID, "kind": "file", "role": "file", "family": "F4", "attribution_token": TOK,
          "launcher": {"mode": "exact_command", "command": CMD_FS}, "launcher_key": TOK, "distinct_group": "trial",
          "expected_call_id": CALL_FS, "match": {"path": path},
          "truth": {"op_class": op, "owner_pid": OWNER, "owner_process_start_ns": OWNER_START, "sha256": None},
          "rubric": {"file_mode": "3d", **({"consolidated_transient": True} if op == "transient" else {})},
          "meta": {"scenario_event": True, "op": op}}
    return _bundle([ev], [])


def without_r13(t: dict) -> dict:
    """The same bundle as built before revision 5: no consolidated_transient in any rubric."""
    t = copy.deepcopy(t)
    for e in t["events"]:
        e["rubric"].pop("consolidated_transient", None)
    return t


def fact(*, syscall="unlink", watcher=ALL_WATCH, effect="created_and_deleted", certainty="one_of",
         candidates=(OWNER, OTHER), call=CALL_FS, path=TMP, first=START + 5 * S) -> dict:
    return {"path": path, "effect": effect, "syscall": syscall, "watcher": list(watcher), "certainty": certainty,
            "pid": OWNER, "start": OWNER_START, "call": call, "candidates": list(candidates), "first": first}


def halves(ev: dict) -> tuple:
    if "transient_write" in ev:
        return tuple((ev[k]["existence"], ev[k]["operation"], ev[k]["ownership_certainty"])
                     for k in ("transient_write", "transient_delete"))
    return (ev["existence"], ev["operation"], ev["ownership_certainty"])


def verdicts(t: dict, files: list[dict]) -> dict:
    return {arm: halves(adjudicator.adjudicate(claims_for(arm, [], files), t)["events"][EID]) for arm in ARMS}


class R13ConsolidatedTransient(_Symmetric):
    # ---- positive -------------------------------------------------------------------------
    def test_positive_consolidated_record_establishes_both_halves(self):
        self.assertEqual(self.assertSame(verdicts(file_truth("transient"), [fact()])), (AMBIG, AMBIG))

    def test_positive_single_owner_consolidated_record(self):
        f = fact(certainty="confirmed", candidates=())
        self.assertEqual(self.assertSame(verdicts(file_truth("transient"), [f])), (SINGLE, SINGLE))

    def test_positive_each_half_cites_only_its_own_signals(self):
        for arm in ARMS:
            ev = adjudicator.adjudicate(claims_for(arm, [], [fact()]), file_truth("transient"))["events"][EID]
            w, d = ev["transient_write"], ev["transient_delete"]
            self.assertTrue(w["consolidated_record"] and d["consolidated_record"], arm)
            self.assertEqual(w["pointer"], d["pointer"], arm)
            self.assertEqual(w["side_evidence"], ["watcher:close_write", "watcher:create", "watcher:modify"], arm)
            self.assertEqual(d["side_evidence"], ["operation:unlink", "watcher:delete"], arm)

    def test_positive_mirror_write_syscall_delete_watcher(self):
        f = fact(syscall="openat", watcher=["delete"], effect="")
        self.assertEqual(self.assertSame(verdicts(file_truth("transient"), [f])), (AMBIG, AMBIG))

    def test_positive_operation_visible_ownership_still_ambiguous(self):
        t = file_truth("transient")
        for arm in ARMS:
            s = adjudicator.adjudicate(claims_for(arm, [], [fact()]), t)
            row = metrics.classify(t["events"][0], s["events"][EID])
            self.assertTrue(row["operation_visible"], arm)
            self.assertEqual(row["ownership"], "ambiguous_candidate", arm)
            self.assertNotEqual(row["outcome"], "tp_strict", arm)

    def test_positive_dedicated_record_preferred_over_consolidated(self):
        dedicated = fact(syscall="openat", watcher=["create", "close_write"], effect="created",
                         certainty="confirmed", candidates=())
        evs = self.assertSame(verdicts(file_truth("transient"), [fact(), dedicated]))
        self.assertEqual(evs, (SINGLE, AMBIG))

    # ---- negative -------------------------------------------------------------------------
    def test_negative_delete_only_record_gives_no_write(self):
        f = fact(syscall="unlink", watcher=["delete"], effect="deleted")
        self.assertEqual(self.assertSame(verdicts(file_truth("transient"), [f])), (ABSENT, AMBIG))

    def test_negative_write_only_record_gives_no_delete(self):
        f = fact(syscall=None, watcher=["create", "close_write"], effect="created")
        self.assertEqual(self.assertSame(verdicts(file_truth("transient"), [f])), (AMBIG, ABSENT))

    def test_negative_combined_label_alone_is_not_evidence(self):
        f = fact(syscall=None, watcher=[], effect="created_and_deleted")
        self.assertEqual(self.assertSame(verdicts(file_truth("transient"), [f])), (ABSENT, ABSENT))

    def test_negative_candidates_excluding_worker_stay_contradictory(self):
        f = fact(candidates=(OTHER, 77), call=None)
        w, d = self.assertSame(verdicts(file_truth("transient"), [f]))
        self.assertEqual((w[2], d[2]), ("contradictory", "contradictory"))

    def test_negative_other_path_not_credited(self):
        f = fact(path=f"lab-out/tZ99999.tmp")
        self.assertEqual(self.assertSame(verdicts(file_truth("transient"), [f])), (ABSENT, ABSENT))

    def test_negative_rename_signal_not_laundered(self):
        f = fact(watcher=["create", "moved_to", "delete"])
        w, d = self.assertSame(verdicts(file_truth("transient"), [f]))
        self.assertEqual(w[1], "contradictory")

    def test_negative_rule_only_on_transient_rubric(self):
        self.assertNotIn("consolidated_transient", file_truth("create")["events"][0]["rubric"])

    def test_negative_non_transient_event_unchanged(self):
        t = file_truth("create")
        on = self.assertSame(verdicts(t, [fact()]))
        off = self.assertSame(verdicts(without_r13(t), [fact()]))
        self.assertEqual(on, off)
        self.assertEqual(on[1], "contradictory")

    def test_negative_switched_off_reproduces_revision4(self):
        evs = self.assertSame(verdicts(without_r13(file_truth("transient")), [fact()]))
        self.assertEqual(evs, (ABSENT, AMBIG))


ART = ROOT / "fixtures" / "pilot-evidence"
P10 = next(iter(sorted(ART.glob("D2-P10-*"))), None)


@unittest.skipUnless(P10 and (P10 / "raytrace-export" / "runtime.db").exists(), "pilot exports not present")
class AuditedEvidenceR13(unittest.TestCase):
    def test_r13_p10_fact_d55fcff2(self):
        c, ptrs = claims.normalize(P10, "raytrace_only")
        f = next(f for f in c["file_records"] if ptrs[f["pointer"]].endswith("d55fcff27fe17afc6a2919396e4a5962"))
        self.assertEqual((f["path"], f["effect"], f["operation"], f["certainty"]),
                         ("lab-out/t90b1b2.tmp", "created_and_deleted", "unlink", "one_of"))
        self.assertTrue(adjudicator.is_consolidated_transient(f))
        self.assertEqual(adjudicator.transient_side_evidence(f, "write"),
                         ["watcher:close_write", "watcher:create", "watcher:modify"])
        self.assertEqual(adjudicator.transient_side_evidence(f, "delete"), ["operation:unlink", "watcher:delete"])
        self.assertIsNone(f.get("sha256"))  # contents never seen, never inferred


if __name__ == "__main__":
    unittest.main()
