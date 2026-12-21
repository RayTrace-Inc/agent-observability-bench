"""Sealing, commitments and unseal gates (stdlib only).

Encryption: SHAKE-256 keystream XOR with an HMAC-SHA256 tag over nonce||ciphertext
(encrypt-then-MAC). Keys never leave sealed/ (0700). Every seal and unseal is appended
to ledger/d2_seal_log.jsonl.

Order enforced by `require_phase`:
  1. claims_committed      SHA-256 of every Stage A claims file in scope, before any truth unseal
  2. primary_committed     SHA-256 of the primary Stage B score file, before the Codex sample opens
  3. codex_committed       SHA-256 of Codex's independent score file, before arm labels or
                           primary results are revealed to anyone
"""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import secrets
import tarfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SEALED = ROOT / "sealed"
KEY_PATH = SEALED / "key.bin"
LEDGER = ROOT / "ledger"
PHASE_LOG = LEDGER / "d2_phases.jsonl"
SEAL_LOG = LEDGER / "d2_seal_log.jsonl"
MAGIC = b"D2SEAL1\n"
PHASES = ("claims_committed", "primary_committed", "codex_committed")


def _append(path: Path, rec: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **rec}, sort_keys=True) + "\n")


def init_key() -> None:
    SEALED.mkdir(mode=0o700, exist_ok=True)
    os.chmod(SEALED, 0o700)
    if KEY_PATH.exists():
        raise FileExistsError("seal key already exists; never regenerate it")
    fd = os.open(str(KEY_PATH), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.write(fd, secrets.token_bytes(32))
    os.close(fd)


def _key() -> bytes:
    k = KEY_PATH.read_bytes()
    if len(k) != 32:
        raise ValueError("bad seal key")
    return k


def encrypt(data: bytes, key: bytes | None = None) -> bytes:
    key = key or _key()
    nonce = secrets.token_bytes(16)
    stream = hashlib.shake_256(b"enc" + key + nonce).digest(len(data))
    ct = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(key, b"mac" + nonce + ct, hashlib.sha256).digest()
    return MAGIC + nonce + tag + ct


def decrypt(blob: bytes, key: bytes | None = None) -> bytes:
    key = key or _key()
    if not blob.startswith(MAGIC):
        raise ValueError("not a sealed blob")
    body = blob[len(MAGIC):]
    nonce, tag, ct = body[:16], body[16:48], body[48:]
    want = hmac.new(key, b"mac" + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, want):
        raise ValueError("seal tag mismatch (tampered or wrong key)")
    stream = hashlib.shake_256(b"enc" + key + nonce).digest(len(ct))
    return bytes(a ^ b for a, b in zip(ct, stream))


def seal_files(art_dir: Path, names: list[str], out_name: str = "sealed_truth.bin") -> dict[str, Any]:
    """Tar the named files, encrypt, write art_dir/out_name, delete the plaintext files."""
    buf = io.BytesIO()
    digests = {}
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for n in names:
            p = art_dir / n
            if p.is_file():
                digests[n] = hashlib.sha256(p.read_bytes()).hexdigest()
                tf.add(p, arcname=n, recursive=False)
    blob = encrypt(buf.getvalue())
    (art_dir / out_name).write_bytes(blob)
    os.chmod(art_dir / out_name, 0o600)
    for n in digests:
        (art_dir / n).unlink()
    rec = {"op": "seal", "art_dir": art_dir.name, "files": digests, "blob_sha256": hashlib.sha256(blob).hexdigest()}
    _append(SEAL_LOG, rec)
    return rec


def unseal_files(art_dir: Path, dest: Path, *, scope: str, purpose: str, in_name: str = "sealed_truth.bin") -> list[str]:
    require_phase("claims_committed", scope)
    data = decrypt((art_dir / in_name).read_bytes())
    dest.mkdir(parents=True, exist_ok=True)
    names = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r") as tf:
        for m in tf.getmembers():
            if not m.isfile() or "/" in m.name or m.name.startswith("."):
                raise ValueError(f"unexpected member {m.name!r}")
            (dest / m.name).write_bytes(tf.extractfile(m).read())  # type: ignore[union-attr]
            names.append(m.name)
    _append(SEAL_LOG, {"op": "unseal", "scope": scope, "art_dir": art_dir.name, "purpose": purpose, "files": names})
    return names


def phases_done(scope: str) -> list[str]:
    if not PHASE_LOG.exists():
        return []
    rows = [json.loads(l) for l in PHASE_LOG.read_text().splitlines() if l.strip()]
    return [r["phase"] for r in rows if r.get("scope") == scope]


def commit_phase(phase: str, scope: str, digests: dict[str, str], note: str = "") -> dict[str, Any]:
    """scope is 'pilot' or 'main'; each scope walks the phases in order exactly once."""
    if phase not in PHASES or scope not in ("pilot", "main"):
        raise ValueError((phase, scope))
    idx = PHASES.index(phase)
    done = phases_done(scope)
    for prior in PHASES[:idx]:
        if prior not in done:
            raise PermissionError(f"cannot commit {phase} before {prior}")
    if phase in done:
        raise PermissionError(f"{phase} already committed")
    body = json.dumps(digests, sort_keys=True).encode()
    rec = {"phase": phase, "scope": scope, "digest_of_digests": hashlib.sha256(body).hexdigest(), "count": len(digests), "note": note,
           "digests": digests}
    _append(PHASE_LOG, rec)
    return rec


def require_phase(phase: str, scope: str) -> None:
    if phase not in phases_done(scope):
        raise PermissionError(f"blocked: phase {phase!r} has not been committed for {scope}")
