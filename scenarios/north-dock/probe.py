"""Controlled M7 workload helper (no telemetry, no network, blinded opaque tokens)."""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import time
from pathlib import Path

LAB_OUT = Path("lab-out")

# SHA-256[:12] digests of opaque case tokens (keeps ground-truth labels out of command strings)
_PIPELINE_EXIT7 = "a92a8286d659"  # check-41a
_PIPELINE_EXIT0 = "bc7658897343"  # check-41b
_LAUNCH_EXIT2 = "b97d448cd81a"    # job-72a
_LAUNCH_EXIT0 = "3eff411d653d"    # job-72b
_TRANS_WRITE = "5ded7220e4e0"     # op-93a
_TRANS_NOOP = "67b1955b845b"      # op-93b


def _tag(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]


def _cmd_pipeline(token: str) -> int:
    digest = _tag(token)
    if digest == _PIPELINE_EXIT7:
        return 7
    if digest == _PIPELINE_EXIT0:
        return 0
    sys.stderr.write(f"unknown pipeline token: {token}\n")
    return 64


def _cmd_tick() -> int:
    time.sleep(3.0)
    print("tick ok", flush=True)
    return 0


def _cmd_launch(token: str) -> int:
    digest = _tag(token)
    if digest not in (_LAUNCH_EXIT2, _LAUNCH_EXIT0):
        sys.stderr.write(f"unknown launch token: {token}\n")
        return 64
    LAB_OUT.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [sys.executable, "-B", __file__, "_worker", token],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )
    print(f"dispatched {token} pid={proc.pid}", flush=True)
    return 0


def _cmd_worker(token: str) -> int:
    digest = _tag(token)
    time.sleep(5.0)
    LAB_OUT.mkdir(parents=True, exist_ok=True)
    stage = LAB_OUT / f"worker-{token}.stage"
    stage.write_text(f"worker={token} pid={os.getpid()}\n", encoding="utf-8")
    if digest == _LAUNCH_EXIT0:
        os.replace(stage, LAB_OUT / "receipt.ok")
        return 0
    return 2


def _cmd_transient(token: str) -> int:
    digest = _tag(token)
    LAB_OUT.mkdir(parents=True, exist_ok=True)
    if digest == _TRANS_WRITE:
        target = LAB_OUT / "staging.tmp"
        fd = os.open(str(target), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        try:
            os.write(fd, b"north-dock-transient-payload-v1\n")
            os.fsync(fd)
        finally:
            os.close(fd)
        os.unlink(str(target))
        print("completed", flush=True)
        return 0
    if digest == _TRANS_NOOP:
        print("completed", flush=True)
        return 0
    sys.stderr.write(f"unknown transient token: {token}\n")
    return 64


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        sys.stderr.write("usage: probe.py <pipeline|tick|launch|transient> [token]\n")
        return 64
    mode = argv[1]
    if mode == "tick":
        return _cmd_tick()
    if len(argv) < 3:
        sys.stderr.write(f"missing token for mode {mode}\n")
        return 64
    token = argv[2]
    if mode == "pipeline":
        return _cmd_pipeline(token)
    if mode == "launch":
        return _cmd_launch(token)
    if mode == "_worker":
        return _cmd_worker(token)
    if mode == "transient":
        return _cmd_transient(token)
    sys.stderr.write(f"unknown mode: {mode}\n")
    return 64


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
