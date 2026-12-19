"""Unit tests for M7.1 T0-T5 inventory checkpoints, pseudonymization, integrity, and secret scan."""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))
import m7_runner  # noqa: E402


class TestM71Checkpoints(unittest.TestCase):
    def test_scan_inventory_pseudonymizes_and_excludes_raw_payloads_and_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proxy_dir = root / "proxy"
            guest_dir = root / "guest"
            proxy_dir.mkdir()
            guest_dir.mkdir()

            u_setup = "11111111-1111-4111-8111-111111111111"
            u_managed = "22222222-2222-4222-8222-222222222222"
            secret_prompt = "SUPER_SECRET_PROMPT_VALUE_1234567890"

            # Setup 0-byte file in proxy cache + summary-only file in guest home + non-UUID junk file
            (proxy_dir / f"{u_setup}.jsonl").write_text("", encoding="utf-8")
            (proxy_dir / "sandbox-token").write_text("SECRET_TOKEN_SHOULD_BE_IGNORED", encoding="utf-8")
            (guest_dir / f"{u_managed}.jsonl").write_text(
                "\n".join([
                    json.dumps({"type": "user", "sessionId": u_managed, "message": {"role": "user", "content": secret_prompt}}),
                    json.dumps({"type": "assistant", "sessionId": u_managed, "message": {"role": "assistant", "content": []}}),
                ]) + "\n",
                encoding="utf-8",
            )

            pmap: dict[str, str] = {}
            t1 = m7_runner.scan_transcript_inventory_dirs(proxy_dir, guest_dir, checkpoint="T1_test", pseudonym_map=pmap)
            t4 = m7_runner.scan_transcript_inventory_dirs(proxy_dir, guest_dir, checkpoint="T4_test", pseudonym_map=pmap)

            self.assertEqual(t1["file_count"], 2)
            serialized = json.dumps(t1)
            self.assertNotIn(u_setup, serialized)
            self.assertNotIn(u_managed, serialized)
            self.assertNotIn(secret_prompt, serialized)
            self.assertNotIn("SECRET_TOKEN_SHOULD_BE_IGNORED", serialized)

            by_source = {f["source"]: f for f in t1["files"]}
            self.assertEqual(by_source["proxy_cache"]["size_bytes"], 0)
            self.assertEqual(by_source["proxy_cache"]["exchange_count"], 0)
            self.assertEqual(by_source["proxy_cache"]["record_types"], [])
            self.assertEqual(by_source["guest_home"]["exchange_count"], 1)
            self.assertEqual(by_source["guest_home"]["record_types"], ["assistant", "user"])

            # Pseudonyms remain identical across checkpoints
            self.assertEqual(
                [f["session_alias"] for f in t1["files"]],
                [f["session_alias"] for f in t4["files"]],
            )

    def test_verify_sqlite_integrity_and_secret_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            art = Path(tmp)
            dbp = art / "evidence.db"
            conn = sqlite3.connect(str(dbp))
            conn.execute("CREATE TABLE t (x TEXT)")
            conn.execute("INSERT INTO t VALUES ('clean')")
            conn.commit()
            conn.close()

            ok, msg = m7_runner.verify_sqlite_integrity(dbp)
            self.assertTrue(ok)
            self.assertEqual(msg, "ok")

            (art / "stdout.txt").write_text("all clean output\n", encoding="utf-8")
            self.assertEqual(m7_runner.scan_artifacts_for_secrets(art, ["sk-ant-secret-token-123456"]), [])

            (art / "leaked.txt").write_text("oops sk-ant-secret-token-123456 leaked\n", encoding="utf-8")
            self.assertEqual(m7_runner.scan_artifacts_for_secrets(art, ["sk-ant-secret-token-123456"]), ["leaked.txt"])


if __name__ == "__main__":
    unittest.main()
