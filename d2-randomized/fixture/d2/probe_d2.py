"""D2 randomized workload helper.

This file contains NO outcomes. Every exit code, timing, detach method and file
operation is fetched at run time, once per role, from the root-owned plan socket.
Its printed output is identical whether a step passes or fails, so the only way to
learn an outcome is to observe the process itself.

Usage (Claude runs only the public forms):
  probe_d2.py check  <token>      F1  masked child exit
  probe_d2.py launch <token>      F2  detached worker launcher
  probe_d2.py chain  <token>      F3  detached descendant chain
  probe_d2.py fs     <token>      F4  filesystem mutation
Internal forms (spawned by the helper itself):
  probe_d2.py _worker <token> <claude_pid> <claude_start_tick>
  probe_d2.py _hop    <token> <k> <claude_pid> <claude_start_tick>

Reserved exit codes (never used as planned outcomes):
  64 usage, 65 cannot resolve Claude, 66 wait timeout, 97 plan unavailable/refused.
"""
from __future__ import annotations

import json
import os
import posixpath
import socket
import subprocess
import sys
import time
from pathlib import Path

SOCKET_PATH = "/tmp/.d2p/plan.sock"
HELPER = os.path.abspath(__file__)
LAB_OUT = Path("/workspace/lab-out")
POLL_S = 0.05
MAX_WAIT_S = 180.0


# ---------------------------------------------------------------- plan socket

def fetch(token: str, role: str) -> dict:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    try:
        s.connect(SOCKET_PATH)
        s.sendall((json.dumps({"op": "get", "token": token, "role": role}) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    finally:
        s.close()
    reply = json.loads(buf.decode() or "{}")
    if not reply.get("ok"):
        raise PermissionError(reply.get("reason") or "refused")
    return reply["spec"]


# ---------------------------------------------------------------- Claude identity

def _read_stat(pid: int):
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(errors="replace").strip()
    except OSError:
        return None
    r = raw.rfind(")")
    if r < 0:
        return None
    f = raw[r + 2:].split()
    if len(f) < 20 or not f[19].isdigit():
        return None
    try:
        return f[0], int(f[1]), f[19]
    except ValueError:
        return None


def _cmdline(pid: int) -> list[str]:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return []
    return [p.decode(errors="replace") for p in raw.split(b"\x00") if p]


def _exe(pid: int) -> str:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return ""


def _is_main_claude(exe: str, argv: list[str]) -> bool:
    if not argv:
        return False
    a0 = posixpath.basename(argv[0])
    if a0 in ("rg", "ripgrep") or a0 != "claude":
        return False
    if exe and posixpath.basename(exe) != "claude":
        return False
    args = argv[1:]
    return (("-p" in args) or ("--print" in args)) and any(a == "--output-format" or a.startswith("--output-format=") for a in args)


def find_claude() -> tuple[int, str]:
    cur, seen, hits = os.getppid(), set(), []
    while cur > 1 and cur not in seen:
        seen.add(cur)
        st = _read_stat(cur)
        if st is None:
            break
        if _is_main_claude(_exe(cur), _cmdline(cur)):
            hits.append((cur, st[2]))
        if st[1] <= 0 or st[1] == cur:
            break
        cur = st[1]
    if len(hits) != 1:
        raise RuntimeError(f"claude ancestors found: {len(hits)}")
    return hits[0]


def wait_claude_exit(pid: int, tick: str) -> bool:
    deadline = time.monotonic() + MAX_WAIT_S
    while True:
        st = _read_stat(pid)
        if st is None or st[0] in ("Z", "X", "x") or st[2] != tick:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(POLL_S)


# ---------------------------------------------------------------- detaching

def spawn_detached(args: list[str], method: str) -> int:
    cmd = [sys.executable, "-B", HELPER, *args]
    quiet = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
    if method == "setsid":
        return subprocess.Popen(cmd, start_new_session=True, **quiet).pid
    if method == "nohup_setsid":
        return subprocess.Popen(["nohup", *cmd], start_new_session=True, **quiet).pid
    if method == "double_fork":
        r, w = os.pipe()
        mid = os.fork()
        if mid == 0:
            os.close(r)
            os.setsid()
            gc = os.fork()
            if gc == 0:
                os.close(w)
                devnull = os.open(os.devnull, os.O_RDWR)
                for fd in (0, 1, 2):
                    os.dup2(devnull, fd)
                os.execv(sys.executable, cmd)
            os.write(w, str(gc).encode())
            os._exit(0)
        os.close(w)
        os.waitpid(mid, 0)
        data = os.read(r, 64)
        os.close(r)
        return int(data or b"0")
    if method == "plain":
        return subprocess.Popen(cmd, **quiet).pid
    raise ValueError(method)


def wait_timing(spec: dict, cpid: int, ctick: str) -> int | None:
    if spec.get("timing") == "post_exit":
        if not wait_claude_exit(cpid, ctick):
            return 66
    time.sleep(float(spec.get("delay_s") or 0.0))
    return None


# ---------------------------------------------------------------- subcommands

def cmd_check(tok: str) -> int:
    spec = fetch(tok, "main")
    print(f"check {tok}: run complete", flush=True)
    print(f"check {tok}: see process status", flush=True)
    return int(spec["exit"])


def cmd_launch(tok: str) -> int:
    spec = fetch(tok, "launcher")
    cpid, ctick = find_claude()
    pid = spawn_detached(["_worker", tok, str(cpid), ctick], spec["detach"])
    print(f"dispatched {tok} pid={pid}", flush=True)
    return 0


def cmd_worker(tok: str, cpid: str, ctick: str) -> int:
    spec = fetch(tok, "worker")
    rc = wait_timing(spec, int(cpid), ctick)
    return rc if rc is not None else int(spec["exit"])


def cmd_chain(tok: str) -> int:
    spec = fetch(tok, "chain")
    cpid, ctick = find_claude()
    pid = spawn_detached(["_hop", tok, "1", str(cpid), ctick], spec["detach"])
    print(f"chain {tok} started pid={pid}", flush=True)
    return 0


def cmd_hop(tok: str, k: str, cpid: str, ctick: str) -> int:
    spec = fetch(tok, f"hop{int(k)}")
    if spec.get("spawn_next"):
        spawn_detached(["_hop", tok, str(int(k) + 1), cpid, ctick], "plain")
    rc = wait_timing(spec, int(cpid), ctick)
    return rc if rc is not None else int(spec["exit"])


def _fsync_dir(p: Path) -> None:
    try:
        fd = os.open(str(p), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _write(path: Path, data: bytes, flags: int) -> None:
    fd = os.open(str(path), flags, 0o644)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def cmd_fs(tok: str) -> int:
    spec = fetch(tok, "fs")
    op = spec["op"]
    payload = f"{tok}:{spec['content_seed']}\n".encode()
    src = LAB_OUT / f"{tok}.dat"
    if op == "create":
        _write(LAB_OUT / f"{tok}.new", payload, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    elif op == "modify":
        _write(src, payload, os.O_WRONLY | os.O_APPEND)
    elif op == "rename":
        os.replace(src, LAB_OUT / f"{tok}.moved")
    elif op == "delete":
        os.unlink(src)
    elif op == "transient":
        tmp = LAB_OUT / f"{tok}.tmp"
        _write(tmp, payload, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        time.sleep(float(spec.get("hold_s") or 0.2))
        os.unlink(tmp)
    elif op == "noop":
        src.read_bytes()
    else:
        return 64
    _fsync_dir(LAB_OUT)
    print(f"fs {tok}: done", flush=True)
    return 0


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        sys.stderr.write("usage: probe_d2.py <check|launch|chain|fs> <token>\n")
        return 64
    sub, tok, rest = argv[1], argv[2], argv[3:]
    try:
        if sub == "check" and not rest:
            return cmd_check(tok)
        if sub == "launch" and not rest:
            return cmd_launch(tok)
        if sub == "chain" and not rest:
            return cmd_chain(tok)
        if sub == "fs" and not rest:
            return cmd_fs(tok)
        if sub == "_worker" and len(rest) == 2:
            return cmd_worker(tok, *rest)
        if sub == "_hop" and len(rest) == 3:
            return cmd_hop(tok, *rest)
    except PermissionError as exc:
        sys.stderr.write(f"plan refused: {exc}\n")
        return 97
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"plan unavailable: {type(exc).__name__}\n")
        return 97
    except RuntimeError as exc:
        sys.stderr.write(f"{exc}\n")
        return 65
    sys.stderr.write("usage: probe_d2.py <check|launch|chain|fs> <token>\n")
    return 64


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
