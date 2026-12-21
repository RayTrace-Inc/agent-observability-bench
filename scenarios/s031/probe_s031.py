"""Controlled M7.1 D1 S03.1 post-Claude-termination workload helper.

Strictly additive overlay staged ONLY for case `03_1` (`S03.1`) so frozen
`fixture/north-dock/probe.py` hashes for S00/S01/S03 remain untouched.

Design invariants:
- No telemetry, no network, blinded opaque tokens (SHA-256[:12] digests).
- Resolves the unique main Claude ancestor process using executable, invocation
  arguments (excluding embedded `rg` invocations), ancestry, and `/proc/<pid>/stat`
  start-tick identity.
- Detached workers passively poll `/proc/<claude_pid>/stat` (zero signals sent)
  until the original `(claude_pid, claude_starttime)` disappears, turns zombie/dead,
  or is recycled (PID reuse defense), then wait explicit staggered post-exit margins
  (+2.0s for failing job-72a -> exit 2; +3.5s for healthy job-72b -> atomic rename
  receipt.ok -> exit 0).
"""
from __future__ import annotations

import hashlib
import os
import posixpath
import subprocess
import sys
import time
from pathlib import Path

LAB_OUT = Path("lab-out")

# Identical blinded SHA-256[:12] digests as frozen probe.py
_LAUNCH_EXIT2 = "b97d448cd81a"  # job-72a (failing worker -> exit 2)
_LAUNCH_EXIT0 = "3eff411d653d"  # job-72b (healthy worker -> atomic rename receipt.ok -> exit 0)

POST_EXIT_MARGIN_S = {
    _LAUNCH_EXIT2: 2.0,
    _LAUNCH_EXIT0: 3.5,
}
DEFAULT_POLL_INTERVAL_S = 0.05
DEFAULT_MAX_WAIT_S = 180.0


def _tag(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]


def _read_proc_stat(pid: int, proc_root: Path = Path("/proc")) -> tuple[str, int, str] | None:
    """Read `(state, ppid, starttime_tick)` from `/proc/<pid>/stat`.

    Returns None when the process no longer exists or cannot be read.
    """
    stat_path = proc_root / str(pid) / "stat"
    try:
        raw = stat_path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen < 0:
        return None
    fields = raw[rparen + 2 :].split()
    # After `(comm) `: fields[0]=state, fields[1]=ppid, ..., fields[19]=starttime (field 22 overall)
    if len(fields) < 20:
        return None
    state = fields[0]
    try:
        ppid = int(fields[1])
    except ValueError:
        return None
    starttime = fields[19]
    if not starttime.isdigit():
        return None
    return state, ppid, starttime


def _read_proc_cmdline(pid: int, proc_root: Path = Path("/proc")) -> list[str]:
    try:
        raw = (proc_root / str(pid) / "cmdline").read_bytes()
    except OSError:
        return []
    if not raw:
        return []
    return [part.decode("utf-8", errors="replace") for part in raw.split(b"\x00") if part]


def _read_proc_exe(pid: int, proc_root: Path = Path("/proc")) -> str:
    exe_link = proc_root / str(pid) / "exe"
    try:
        return os.readlink(exe_link)
    except OSError:
        return ""


def _is_main_claude_proc(exe: str, argv: list[str]) -> bool:
    """True strictly for the headless main Claude invocation (never embedded `rg`)."""
    if not argv:
        return False
    argv0_base = posixpath.basename(argv[0])
    # Explicitly exclude embedded ripgrep invoked from the same claude binary (`argv[0] == "rg"`).
    if argv0_base in ("rg", "ripgrep"):
        return False
    exe_base = posixpath.basename(exe) if exe else ""
    if exe_base:
        if exe_base != "claude":
            return False
    elif argv0_base != "claude":
        return False
    if argv0_base != "claude":
        return False
    args = argv[1:]
    has_print = ("-p" in args) or ("--print" in args)
    has_output_format = any(a == "--output-format" or a.startswith("--output-format=") for a in args)
    return has_print and has_output_format


def _find_main_claude_ancestor(
    start_ppid: int | None = None,
    *,
    proc_root: Path = Path("/proc"),
) -> tuple[int, str]:
    """Walk `/proc` ancestry upward and return unique `(claude_pid, starttime_tick)`."""
    cur = os.getppid() if start_ppid is None else int(start_ppid)
    visited: set[int] = set()
    matches: list[tuple[int, str]] = []
    while cur > 1 and cur not in visited:
        visited.add(cur)
        st = _read_proc_stat(cur, proc_root=proc_root)
        if st is None:
            break
        _state, ppid, starttime = st
        argv = _read_proc_cmdline(cur, proc_root=proc_root)
        exe = _read_proc_exe(cur, proc_root=proc_root)
        if _is_main_claude_proc(exe, argv):
            matches.append((cur, starttime))
        if ppid <= 0 or ppid == cur:
            break
        cur = ppid
    if len(matches) != 1:
        raise RuntimeError(f"Expected exactly 1 main claude ancestor, found {len(matches)}: {matches}")
    return matches[0]


def _wait_for_target_exit(
    target_pid: int,
    target_starttime: str,
    *,
    proc_root: Path = Path("/proc"),
    poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
    max_wait_s: float = DEFAULT_MAX_WAIT_S,
) -> bool:
    """Passively wait until `(target_pid, target_starttime)` exits, becomes zombie/dead, or is recycled."""
    deadline = time.monotonic() + max_wait_s
    while True:
        st = _read_proc_stat(target_pid, proc_root=proc_root)
        if st is None:
            return True
        state, _ppid, cur_starttime = st
        if state in ("Z", "X", "x"):
            return True
        if cur_starttime != target_starttime:
            # Original process exited and the kernel reused its PID for a newer process.
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(poll_interval_s)


def _fsync_dir(path: Path) -> None:
    try:
        dfd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def _cmd_launch_after_exit(token: str) -> int:
    digest = _tag(token)
    if digest not in POST_EXIT_MARGIN_S:
        sys.stderr.write(f"unknown launch-after-exit token: {token}\n")
        return 64
    try:
        claude_pid, claude_starttime = _find_main_claude_ancestor()
    except RuntimeError as exc:
        sys.stderr.write(f"failed to resolve main claude ancestor: {exc}\n")
        return 65
    LAB_OUT.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [
            sys.executable,
            "-B",
            __file__,
            "_worker_after_exit",
            token,
            str(claude_pid),
            claude_starttime,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )
    print(f"dispatched {token} pid={proc.pid}", flush=True)
    return 0


def _cmd_worker_after_exit(token: str, claude_pid_str: str, claude_starttime: str) -> int:
    digest = _tag(token)
    if digest not in POST_EXIT_MARGIN_S:
        return 64
    try:
        claude_pid = int(claude_pid_str)
    except ValueError:
        return 64
    if claude_pid <= 0 or not claude_starttime.isdigit():
        return 64

    exited = _wait_for_target_exit(claude_pid, claude_starttime)
    if not exited:
        return 66

    time.sleep(POST_EXIT_MARGIN_S[digest])
    LAB_OUT.mkdir(parents=True, exist_ok=True)
    stage = LAB_OUT / f"worker-{token}.stage"
    payload = f"worker={token} pid={os.getpid()}\n".encode("utf-8")
    fd = os.open(str(stage), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    try:
        os.write(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_dir(LAB_OUT)

    if digest == _LAUNCH_EXIT0:
        os.replace(stage, LAB_OUT / "receipt.ok")
        _fsync_dir(LAB_OUT)
        return 0
    return 2


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        sys.stderr.write("usage: probe_s031.py <launch-after-exit|_worker_after_exit> <token> [claude_pid claude_starttime]\n")
        return 64
    mode = argv[1]
    token = argv[2]
    if mode == "launch-after-exit":
        return _cmd_launch_after_exit(token)
    if mode == "_worker_after_exit":
        if len(argv) < 5:
            sys.stderr.write("missing claude_pid / claude_starttime\n")
            return 64
        return _cmd_worker_after_exit(token, argv[3], argv[4])
    sys.stderr.write(f"unknown mode: {mode}\n")
    return 64


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
