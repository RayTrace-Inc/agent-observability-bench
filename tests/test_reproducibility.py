#!/usr/bin/env python3
"""R7: Automated reproducibility, negative-control, and determinism test suite.

Split cleanly into two suites:
  * TestOfflineReproCore: always runs in 0-VM CI without downloading the dataset tarball
    (worked examples, credential/email leak scanner, Stage B identity/call rejection,
    absent preservation, missing-dataset rc=2, bad archive SHA-256 rc=3).
  * TestFullDatasetReproducibility: runs automatically whenever datasets/d2-v1/ is present
    (in reproduce-d2.yml, release-verification.yml, and locally after --download/--archive),
    exercising all dataset tampering, manifest-pin, Codex, determinism, and partial-scope checks.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DATASETS_DIR = REPO_ROOT / "datasets"
EVIDENCE_DIR = REPO_ROOT / "examples" / "evidence"
REPRODUCE_PY = REPO_ROOT / "scripts" / "reproduce.py"

for p in (REPO_ROOT / "d2-randomized", REPO_ROOT / "tools" / "sanitize"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from d2 import adjudicator  # noqa: E402
from scan_public_dataset import scan_directory  # noqa: E402


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _rewrite_sha256sums(root: Path) -> None:
    rows = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.name == "SHA256SUMS":
            continue
        rows.append(f"{_sha256(p)}  {p.relative_to(root).as_posix()}")
    (root / "SHA256SUMS").write_text("\n".join(rows) + "\n", encoding="utf-8")


def _run_repro(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(REPRODUCE_PY), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class TestOfflineReproCore(unittest.TestCase):
    """Always-run 0-VM tests requiring zero downloads or external datasets."""

    def test_missing_dataset_directory_fails_rc2_with_download_hint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = _run_repro("--d2", "--datasets-dir", str(Path(td) / "empty-ds"))
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("--download", res.stderr)

    def test_tampered_archive_sha256_rejected_rc3(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.tar.gz"
            bad.write_bytes(b"not a valid archive")
            res = _run_repro("--verify-integrity", "--archive", str(bad), "--datasets-dir", str(Path(td) / "ds"))
            self.assertEqual(res.returncode, 3, res.stderr)

    def test_wrong_process_identity_or_swapped_call_rejected(self) -> None:
        case1 = EVIDENCE_DIR / "01-hidden-failure"
        c = json.loads((case1 / "raytrace" / "claims.json").read_text(encoding="utf-8"))
        t = json.loads((case1 / "ground-truth" / "raytrace_truth.json").read_text(encoding="utf-8"))
        for p in c["process_records"]:
            if p.get("pid") == 94:
                p["process_start_ns"] = int(p["process_start_ns"]) + 12345
        scored = adjudicator.adjudicate(c, t)
        self.assertEqual(scored["events"]["tbb5d48:main"]["score"], "contradictory")

        c2 = json.loads((case1 / "raytrace" / "claims.json").read_text(encoding="utf-8"))
        other_cid = next(cid for cid in t["transcript_bash_calls"] if cid != "toolu_01LGBaC4JBpJyjw9LF4fkuZe")
        for p in c2["process_records"]:
            if p.get("pid") == 94:
                p["attributed_call_id"] = other_cid
                p["attributed_call_command"] = t["transcript_bash_calls"][other_cid]
        scored2 = adjudicator.adjudicate(c2, t)
        self.assertEqual(scored2["events"]["tbb5d48:main"]["score"], "contradictory")

    def test_valid_export_with_no_matching_evidence_preserves_absent(self) -> None:
        case1 = EVIDENCE_DIR / "01-hidden-failure"
        c = json.loads((case1 / "braintrust" / "claims.json").read_text(encoding="utf-8"))
        t = json.loads((case1 / "ground-truth" / "braintrust_truth.json").read_text(encoding="utf-8"))
        self.assertTrue(c["export_usable"])
        self.assertEqual(c["process_records"], [])
        scored = adjudicator.adjudicate(c, t)
        self.assertTrue(scored["scored"])
        self.assertEqual(scored["events"]["t2dbbd4:main"]["score"], "absent")

    def test_sensitive_credential_or_email_blocked_by_scanner(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "leak.json").write_text(
                json.dumps({"token": "e2b_" + "A" * 24, "contact": "realperson" + "@" + "corp-example.org"}),
                encoding="utf-8",
            )
            res = scan_directory(root)
            self.assertFalse(res["ok"])
            checks = {f["check"] for f in res["findings"]}
            self.assertIn("credential_shaped_string", checks)
            self.assertIn("email_address", checks)

    def test_six_worked_examples_run_offline(self) -> None:
        scripts = sorted(EVIDENCE_DIR.glob("*/reproduce.py"))
        self.assertEqual(len(scripts), 6)
        for s in scripts:
            r = subprocess.run([sys.executable, "-B", str(s)], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, f"{s.parent.name} failed: {r.stderr}")
            out = json.loads(r.stdout)
            for arm in ("raytrace", "braintrust", "langfuse"):
                self.assertTrue(out["arms"][arm]["match"])


class TestFullDatasetReproducibility(unittest.TestCase):
    """Full-dataset tampering, integrity, determinism, and partial-scope tests (run when datasets/ is present)."""

    @classmethod
    def setUpClass(cls) -> None:
        if not (DATASETS_DIR / "d2-v1" / "SHA256SUMS").is_file():
            raise unittest.SkipTest("Full datasets/ not downloaded (run `python3 scripts/reproduce.py --download --verify-integrity`)")

    def _copy_d2_only(self, td: Path) -> Path:
        dst_root = td / "datasets"
        shutil.copytree(DATASETS_DIR / "d2-v1", dst_root / "d2-v1")
        return dst_root

    def test_01_missing_trial_or_reference_evidence_fails_rc2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ds = self._copy_d2_only(Path(td))
            (ds / "d2-v1" / "ground-truth" / "D2-M026.json").unlink()
            res = _run_repro("--trial", "D2-M026", "--datasets-dir", str(ds))
            self.assertEqual(res.returncode, 2, res.stderr)

    def test_02_duplicate_or_unregistered_trial_rejected_rc2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ds = self._copy_d2_only(Path(td))
            idx = ds / "d2-v1" / "trial-index.jsonl"
            lines = idx.read_text(encoding="utf-8").splitlines()
            lines.append(lines[0])
            idx.write_text("\n".join(lines) + "\n", encoding="utf-8")
            _rewrite_sha256sums(ds / "d2-v1")
            res = _run_repro("--trial", "D2-M001", "--datasets-dir", str(ds))
            self.assertEqual(res.returncode, 2, res.stderr)

    def test_03a_altered_file_without_hash_update_fails_integrity_rc3(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ds = self._copy_d2_only(Path(td))
            tp = ds / "d2-v1" / "ground-truth" / "D2-M026.json"
            obj = json.loads(tp.read_text(encoding="utf-8"))
            obj["events"][0]["truth"]["exit_code"] = 99
            tp.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
            res = _run_repro("--trial", "D2-M026", "--datasets-dir", str(ds))
            self.assertEqual(res.returncode, 3, res.stderr)

    def test_03b_altered_exit_code_with_resigned_hashes_fails_verdict_rc4(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ds = self._copy_d2_only(Path(td))
            tp = ds / "d2-v1" / "ground-truth" / "D2-M026.json"
            obj = json.loads(tp.read_text(encoding="utf-8"))
            obj["events"][0]["truth"]["exit_code"] = 99
            tp.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
            _rewrite_sha256sums(ds / "d2-v1")
            res = _run_repro("--trial", "D2-M026", "--datasets-dir", str(ds))
            self.assertEqual(res.returncode, 4, res.stderr)

    def test_03c_release_manifest_pin_mismatch_fails_rc3(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ds = self._copy_d2_only(Path(td))
            rm = json.loads((DATASETS_DIR / "RELEASE_MANIFEST.json").read_text(encoding="utf-8"))
            rm["datasets"]["d2-v1"]["sha256sums_sha256"] = "0" * 64
            (ds / "RELEASE_MANIFEST.json").write_text(json.dumps(rm, indent=2) + "\n", encoding="utf-8")
            res = _run_repro("--trial", "D2-M026", "--datasets-dir", str(ds))
            self.assertEqual(res.returncode, 3, res.stderr)

    def test_05_ambiguous_one_of_promoted_to_single_owner_fails_rc4(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ds = self._copy_d2_only(Path(td))
            ps_path = ds / "d2-v1" / "expected-results" / "primary-scores.json"
            ps = json.loads(ps_path.read_text(encoding="utf-8"))
            self.assertEqual(ps["D2-M095"]["events"]["t311d45:file"]["ownership_certainty"], "ambiguous_candidate")
            ps["D2-M095"]["events"]["t311d45:file"]["ownership_certainty"] = "confirmed_single_owner"
            ps_path.write_text(json.dumps(ps, indent=2) + "\n", encoding="utf-8")
            _rewrite_sha256sums(ds / "d2-v1")
            res = _run_repro("--trial", "D2-M095", "--datasets-dir", str(ds))
            self.assertEqual(res.returncode, 4, res.stderr)

    def test_06_missing_codex_review_entry_fails_rc2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ds = self._copy_d2_only(Path(td))
            cr_path = ds / "d2-v1" / "independent-review" / "codex-results.json"
            cr = json.loads(cr_path.read_text(encoding="utf-8"))
            mapping = json.loads((ds / "d2-v1" / "independent-review" / "sample-mapping.json").read_text(encoding="utf-8"))
            code = next(iter(sorted(mapping)))
            tid = mapping[code]["trial_id"]
            del cr[code]
            cr_path.write_text(json.dumps(cr, indent=2) + "\n", encoding="utf-8")
            _rewrite_sha256sums(ds / "d2-v1")
            res = _run_repro("--trial", tid, "--datasets-dir", str(ds))
            self.assertEqual(res.returncode, 2, res.stderr)

    def test_08_unusable_export_presented_as_valid_fails_rc2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ds = self._copy_d2_only(Path(td))
            cp = ds / "d2-v1" / "claims" / "D2-M001.json"
            obj = json.loads(cp.read_text(encoding="utf-8"))
            obj["export_usable"] = False
            cp.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
            _rewrite_sha256sums(ds / "d2-v1")
            res = _run_repro("--trial", "D2-M001", "--datasets-dir", str(ds))
            self.assertEqual(res.returncode, 2, res.stderr)

    def test_10_deterministic_repeated_runs_byte_identical(self) -> None:
        r1 = _run_repro("--trial", "D2-M026", "--format", "json")
        r2 = _run_repro("--trial", "D2-M026", "--format", "json")
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(r1.stdout, r2.stdout)

    def test_11_partial_selection_never_prints_reproduction_success(self) -> None:
        for args in (("--d1",), ("--trial", "D2-M026"), ("--verify-integrity",)):
            r = _run_repro(*args)
            self.assertEqual(r.returncode, 0, f"{args}: {r.stderr}")
            self.assertNotIn("REPRODUCTION_SUCCESS", r.stdout)
            self.assertIn("SCOPE_VERIFIED", r.stdout)


if __name__ == "__main__":
    unittest.main()
