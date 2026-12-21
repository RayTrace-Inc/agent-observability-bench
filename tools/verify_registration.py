"""Verify the published D2 pre-registration against its registered hashes.

  python3 -B tools/verify_registration.py [--root d2-randomized]

D2's own `prereg.verify()` compares every frozen file with the bytes registered in the private
workspace. A few published files differ by design (operator paths, account names and fixture
locations removed; prereg/SANITIZATION.json lists each one), so inside this repository
`prereg.verify()` reports them as changed and the run gate stays closed, which is intended:
nothing can be launched from the published tree without a new registration.

This script checks instead that
  1. every frozen file is registered, present, and either byte-identical to its registered hash or
     listed in SANITIZATION.json with that registered hash and its current published hash;
  2. SANITIZATION.json describes the current manifest;
  3. the manifest chain v1 -> v2 -> ... -> current is intact (each `supersedes` hash matches the
     preserved prior manifest byte for byte);
  4. the append-only registration ledger names exactly that chain;
  5. prereg/vendor_d1.sha256 (the frozen D1 code) matches the vendored files, through the same map.
Exit 0 only if every check passes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1] / "d2-randomized")
    a = ap.parse_args()
    root = a.root.resolve()
    sys.path.insert(0, str(root))
    from d2 import prereg  # noqa: E402

    issues: list[str] = []
    notes: dict[str, object] = {}
    man_p = root / "prereg" / "manifest.json"
    man = json.loads(man_p.read_text())
    san = json.loads((root / "prereg" / "SANITIZATION.json").read_text())
    smap = san["files"]

    # 2. the map describes this manifest
    if san.get("manifest_sha256") != sha(man_p):
        issues.append("sanitization_map_describes_a_different_manifest")

    # 1. every frozen file
    identical = sanitized = 0
    listed = man["files"]
    for rel, digest in listed.items():
        p = root / rel
        if not p.is_file():
            issues.append(f"missing:{rel}")
            continue
        cur = sha(p)
        if cur == digest:
            identical += 1
        elif rel in smap and smap[rel]["registered_sha256"] == digest and smap[rel]["published_sha256"] == cur:
            sanitized += 1
        else:
            issues.append(f"changed_without_record:{rel}")
    for p in prereg.frozen_files():
        rel = str(p.relative_to(root))
        if rel not in listed:
            issues.append(f"unregistered:{rel}")
    for rel, info in smap.items():
        if rel in listed and (root / rel).is_file() and sha(root / rel) != info["published_sha256"]:
            issues.append(f"published_bytes_differ_from_record:{rel}")
    notes["frozen_files"] = {"registered": len(listed), "identical": identical, "sanitized_per_record": sanitized}

    # 3. manifest chain
    rev = int(man.get("revision") or 1)
    chain = {rev: sha(man_p)}
    cur_m = man
    for r in range(rev - 1, 0, -1):
        prior = root / "prereg" / f"manifest.v{r}.json"
        if not prior.exists():
            issues.append(f"missing_preserved_manifest:v{r}")
            break
        sup = cur_m.get("supersedes") or {}
        if sup.get("sha256") != sha(prior):
            issues.append(f"broken_chain:v{r + 1}_supersedes")
        chain[r] = sha(prior)
        cur_m = json.loads(prior.read_text())
    notes["manifest_chain"] = {f"v{k}": v[:16] for k, v in sorted(chain.items())}

    # 4. ledger names the chain
    recs = [json.loads(x) for x in (root / "ledger" / "d2_prereg.jsonl").read_text().splitlines() if x.strip()]
    ledger_chain = {}
    for r in recs:
        if r.get("op") == "prereg_built":
            ledger_chain[1] = r["manifest_sha256"]
        elif r.get("op") == "prereg_revised":
            ledger_chain[int(r["revision"])] = r["manifest_sha256"]
            if chain.get(int(r["revision"]) - 1) and r.get("supersedes_sha256") != chain[int(r["revision"]) - 1]:
                issues.append(f"ledger_supersedes_mismatch:v{r['revision']}")
    if ledger_chain != chain:
        issues.append(f"ledger_chain_mismatch:{sorted(ledger_chain)}!={sorted(chain)}")
    notes["ledger_revisions"] = sorted(ledger_chain)

    # 5. vendored D1 code
    vend = 0
    for ln in (root / "prereg" / "vendor_d1.sha256").read_text().splitlines():
        if not ln.strip():
            continue
        digest, rel = ln.split(None, 1)
        rel = "vendor_d1/" + rel.strip().removeprefix("./")
        p = root / rel
        if not p.is_file():
            issues.append(f"vendor_missing:{rel}")
            continue
        cur = sha(p)
        if cur == digest or (rel in smap and smap[rel]["registered_sha256"] == digest and smap[rel]["published_sha256"] == cur):
            vend += 1
        else:
            issues.append(f"vendor_changed_without_record:{rel}")
    notes["vendor_d1_files_verified"] = vend

    ok_raw, raw_issues = prereg.verify()
    notes["prereg.verify() in this tree"] = {"ok": ok_raw, "changed": sorted(i.split(":", 1)[1] for i in raw_issues if i.startswith("changed:")),
                                              "other": [i for i in raw_issues if not i.startswith("changed:")]}
    expected_changed = sorted(r for r in smap if r in listed)
    if notes["prereg.verify() in this tree"]["changed"] != expected_changed or notes["prereg.verify() in this tree"]["other"]:
        issues.append("prereg.verify() reports changes beyond the sanitization record")

    print(json.dumps({"ok": not issues, "issues": issues, **notes}, indent=1))
    return 0 if not issues else 1


if __name__ == "__main__":
    raise SystemExit(main())
