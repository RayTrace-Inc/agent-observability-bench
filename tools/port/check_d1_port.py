"""Check that this repository's D1 harness is the layout port of a D1 workspace.

  python3 -B tools/port/check_d1_port.py --d1-work <private D1 workspace> [--reverse-s031] [--base <rev>]

For each file in d1_bench_layout.FILE_MAP, prints whether port(source) equals the repository
file. With --reverse-s031 the S03.1 implementation diff recorded in the workspace
(reports/s031-implementation.diff) is first reversed on a private copy, and the result must equal
the v0.1 harness at the repository's base commit (pass --base to compare against git).

tests/test_d1_s031.py carries two documented hermeticity edits (the launch-gate test builds its
own approval and empty ledger; the historical replay reads fixtures/d1-historical), so it is
expected to differ from the raw port in exactly those two places.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import d1_bench_layout as L  # noqa: E402
import private_terms  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
EXPECTED_LOCAL_EDITS = {"tests/test_d1_s031.py"}


def repo_text(rel: str, base: str | None) -> str | None:
    if base:
        r = subprocess.run(["git", "-C", str(REPO), "show", f"{base}:{rel}"], capture_output=True, text=True)
        return r.stdout if r.returncode == 0 else None
    p = REPO / rel
    return p.read_text() if p.exists() else None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--d1-work", type=Path, required=True)
    ap.add_argument("--reverse-s031", action="store_true")
    ap.add_argument("--base", help="git revision to compare against (default: working tree)")
    a = ap.parse_args()
    t = private_terms.load()
    src = a.d1_work.resolve()
    with tempfile.TemporaryDirectory() as td:
        if a.reverse_s031:
            work = Path(td) / "d1"
            for d in ("controller", "observer", "fixture", "prompts"):
                shutil.copytree(src / d, work / d)
            subprocess.run(["patch", "-R", "-s", "-p1", "-i", str(src / "reports" / "s031-implementation.diff")],
                           cwd=work, check=True)
            src = work
        bad = 0
        for s, r in L.FILE_MAP.items():
            sp = src / s
            want = repo_text(r, a.base)
            if not sp.exists() or want is None:
                print(f"absent   {r}")
                continue
            got = L.port(r, sp.read_text(), t)
            if got == want:
                print(f"same     {r}")
            elif r in EXPECTED_LOCAL_EDITS and not a.reverse_s031:
                print(f"edited   {r} (documented hermeticity edits)")
            else:
                bad += 1
                print(f"DIFFERS  {r}")
            if L.leftovers(got, t):
                bad += 1
                print(f"PRIVATE  {r}: {len(L.leftovers(got, t))} operator-specific string(s) left")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
