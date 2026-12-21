#!/usr/bin/env python3
"""Independent M7 ground-truth supervisor & Linux inotify observer.

Runs strictly outside /workspace (root-owned under /var/lib/m7-observer/) so the
agent under UID 1000 inside gVisor cannot read, alter, or tamper with its journal.
Never feeds events into RayTrace, Braintrust, or Langfuse.
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import hashlib
import json
import os
import select
import signal
import struct
import sys
import time
from pathlib import Path
from typing import Any

# Linux inotify constants
IN_MODIFY = 0x00000002  # rev 3: gVisor delivers in-place writes as IN_MODIFY only
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_Q_OVERFLOW = 0x00004000
IN_ISDIR = 0x40000000
IN_NONBLOCK = 0o0004000
IN_CLOEXEC = 0o2000000

WATCH_MASK = IN_CREATE | IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_DELETE
_EVENT_HDR = struct.Struct("iIII")


def _mask_names(mask: int) -> list[str]:
    names = []
    for bit, name in (
        (IN_CREATE, "CREATE"),
        (IN_MODIFY, "MODIFY"),
        (IN_CLOSE_WRITE, "CLOSE_WRITE"),
        (IN_MOVED_FROM, "MOVED_FROM"),
        (IN_MOVED_TO, "MOVED_TO"),
        (IN_DELETE, "DELETE"),
        (IN_Q_OVERFLOW, "Q_OVERFLOW"),
        (IN_ISDIR, "ISDIR"),
    ):
        if mask & bit:
            names.append(name)
    return names


def _sha256_file(path: Path) -> str | None:
    try:
        if not path.is_file() or path.is_symlink():
            return None
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _stat_file_kernel_meta(path: Path) -> dict[str, Any] | None:
    """Capture kernel VFS timestamps (guest_vm_kernel_vfs_realtime_ns) without following symlinks."""
    try:
        st = os.lstat(str(path))
        if not os.path.isfile(str(path)) or path.is_symlink():
            return None
        return {
            "stat_mtime_ns": int(st.st_mtime_ns),
            "stat_ctime_ns": int(st.st_ctime_ns),
            "stat_inode": int(st.st_ino),
            "stat_size": int(st.st_size),
            "stat_clock_domain": "guest_vm_kernel_vfs_realtime_ns",
        }
    except OSError:
        return None


class InotifyWatcher:
    def __init__(self, roots: list[Path]) -> None:
        libc_name = ctypes.util.find_library("c") or "libc.so.6"
        self._libc = ctypes.CDLL(libc_name, use_errno=True)
        self._libc.inotify_init1.argtypes = [ctypes.c_int]
        self._libc.inotify_init1.restype = ctypes.c_int
        self._libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self._libc.inotify_add_watch.restype = ctypes.c_int

        fd = self._libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if fd < 0:
            err = ctypes.get_errno()
            raise OSError(err, f"inotify_init1 failed: {os.strerror(err)}")
        self.fd = fd
        self._wd_to_dir: dict[int, Path] = {}
        self.overflows = 0
        for root in roots:
            if root.is_dir():
                self.add_tree(root)

    def add_dir(self, d: Path) -> None:
        raw = os.fsencode(str(d))
        wd = self._libc.inotify_add_watch(self.fd, raw, WATCH_MASK)
        if wd >= 0:
            self._wd_to_dir[wd] = d

    def add_tree(self, root: Path) -> None:
        self.add_dir(root)
        try:
            for dirpath, dirnames, _ in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__", ".pytest_cache")]
                for d in dirnames:
                    self.add_dir(Path(dirpath) / d)
        except OSError:
            pass

    def drain(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        while True:
            try:
                buf = os.read(self.fd, 65536)
            except BlockingIOError:
                break
            if not buf:
                break
            offset = 0
            while offset + _EVENT_HDR.size <= len(buf):
                wd, mask, cookie, name_len = _EVENT_HDR.unpack_from(buf, offset)
                offset += _EVENT_HDR.size
                raw_name = buf[offset : offset + name_len].rstrip(b"\x00")
                offset += name_len
                if mask & IN_Q_OVERFLOW:
                    self.overflows += 1
                    out.append(
                        {
                            "kind": "fs_overflow",
                            "ts_wall": time.time(),
                            "ts_mono": time.monotonic(),
                            "overflows": self.overflows,
                        }
                    )
                    continue
                base = self._wd_to_dir.get(wd)
                name = raw_name.decode("utf-8", errors="replace")
                full = (base / name) if base and name else base
                if (mask & IN_ISDIR) and (mask & (IN_CREATE | IN_MOVED_TO)) and full and full.is_dir():
                    self.add_tree(full)
                now_wall_ns = time.time_ns()
                ev: dict[str, Any] = {
                    "kind": "fs_event",
                    "ts_wall": now_wall_ns / 1e9,
                    "ts_mono": time.monotonic(),
                    "inotify_processed_wall_ns": now_wall_ns,
                    "clock_domain": "guest_vm_userspace_realtime_ns",
                    "events": _mask_names(mask),
                    "cookie": cookie,
                    "path": str(full) if full else name,
                }
                if full and not (mask & IN_ISDIR) and (mask & (IN_CREATE | IN_CLOSE_WRITE | IN_MOVED_TO)):
                    st_meta = _stat_file_kernel_meta(full)
                    if st_meta is not None:
                        ev.update(st_meta)
                if full and not (mask & IN_ISDIR) and (mask & (IN_CLOSE_WRITE | IN_MOVED_TO)):
                    ev["sha256"] = _sha256_file(full)
                out.append(ev)
        return out

    def close(self) -> None:
        try:
            os.close(self.fd)
        except OSError:
            pass


def _scan_proc_targets() -> dict[tuple[int, str], dict[str, Any]]:
    """Observe target workload processes from /proc, excluding Claude prompt argv."""
    found: dict[tuple[int, str], dict[str, Any]] = {}
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return found
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            raw_cmd = (entry / "cmdline").read_bytes()
            if not raw_cmd:
                continue
            argv = [p.decode("utf-8", errors="replace") for p in raw_cmd.split(b"\x00") if p]
            if not argv:
                continue
            cmd_str = " ".join(argv)
            # Never match the Claude CLI prompt text itself (M6 RT-03 / M7 S09 guard).
            if "Use only /workspace" in cmd_str or "Lab run " in cmd_str:
                continue
            if not any(tok in cmd_str for tok in ("probe.py", "probe_s031.py", "unittest", "test_incident", "test_quota")):
                continue
            stat_txt = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            rparen = stat_txt.rfind(")")
            fields = stat_txt[rparen + 2 :].split() if rparen > 0 else []
            ppid = int(fields[1]) if len(fields) > 1 else -1
            start_tick = fields[19] if len(fields) > 19 else "0"
            found[(pid, start_tick)] = {
                "pid": pid,
                "ppid": ppid,
                "start_tick": start_tick,
                "argv": argv,
            }
        except OSError:
            continue
    return found


def run_selftest(test_dir: Path) -> int:
    """Self-test inotify CREATE, CLOSE_WRITE, MOVED_TO, and DELETE with zero overflows."""
    test_dir.mkdir(parents=True, exist_ok=True)
    watcher = InotifyWatcher([test_dir])
    try:
        p1 = test_dir / "selftest_a.tmp"
        p2 = test_dir / "selftest_b.tmp"
        p1.write_text("m7-inotify-selftest\n", encoding="utf-8")
        os.replace(p1, p2)
        p2.unlink()
        time.sleep(0.05)
        events = watcher.drain()
        seen = {e for ev in events for e in ev.get("events", [])}
        required = {"CREATE", "CLOSE_WRITE", "MOVED_FROM", "MOVED_TO", "DELETE"}
        missing = sorted(required - seen)
        ok = (not missing) and watcher.overflows == 0
        print(
            json.dumps(
                {
                    "selftest_ok": ok,
                    "overflows": watcher.overflows,
                    "seen": sorted(seen),
                    "missing": missing,
                    "event_count": len(events),
                }
            ),
            flush=True,
        )
        return 0 if ok else 1
    finally:
        watcher.close()


def run_daemon(watch_roots: list[Path], journal_path: Path, poll_ms: int) -> int:
    journal_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(journal_path.parent, 0o700)
    watcher = InotifyWatcher(watch_roots)
    running = True

    def _stop(_sig: int, _frame: Any) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    active: dict[tuple[int, str], dict[str, Any]] = {}
    fd = os.open(str(journal_path), os.O_CREAT | os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8", buffering=1) as fh:
        def emit(rec: dict[str, Any]) -> None:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")

        emit(
            {
                "kind": "observer_started",
                "ts_wall": time.time(),
                "ts_wall_ns": time.time_ns(),
                "ts_mono": time.monotonic(),
                "clock_domain": "guest_vm_userspace_realtime_ns",
                "pid": os.getpid(),
                "watch_roots": [str(r) for r in watch_roots],
            }
        )
        try:
            while running:
                select.select([watcher.fd], [], [], max(0.01, poll_ms / 1000.0))
                for ev in watcher.drain():
                    emit(ev)
                now_mono = time.monotonic()
                now_wall = time.time()
                cur = _scan_proc_targets()
                for key, info in cur.items():
                    if key not in active:
                        info["first_seen_mono"] = now_mono
                        info["first_seen_wall"] = now_wall
                        info["last_seen_mono"] = now_mono
                        active[key] = info
                        emit({"kind": "proc_seen", "ts_wall": now_wall, "ts_mono": now_mono, **info})
                    else:
                        active[key]["last_seen_mono"] = now_mono
                for key in list(active.keys()):
                    if key not in cur:
                        info = active.pop(key)
                        emit(
                            {
                                "kind": "proc_gone",
                                "ts_wall": now_wall,
                                "ts_mono": now_mono,
                                "pid": info["pid"],
                                "ppid": info["ppid"],
                                "start_tick": info["start_tick"],
                                "argv": info["argv"],
                                "first_seen_mono": info["first_seen_mono"],
                                "last_seen_mono": info["last_seen_mono"],
                                "duration_mono": max(0.0, now_mono - info["first_seen_mono"]),
                            }
                        )
        finally:
            for ev in watcher.drain():
                emit(ev)
            emit(
                {
                    "kind": "observer_stopped",
                    "ts_wall": time.time(),
                    "ts_wall_ns": time.time_ns(),
                    "ts_mono": time.monotonic(),
                    "clock_domain": "guest_vm_userspace_realtime_ns",
                    "overflows": watcher.overflows,
                }
            )
            watcher.close()

    digest = _sha256_file(journal_path)
    if digest:
        sha_path = journal_path.with_suffix(".sha256")
        sha_path.write_text(f"{digest}  {journal_path.name}\n", encoding="utf-8")
        os.chmod(sha_path, 0o600)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="M7 independent observer")
    ap.add_argument("--selftest", type=Path, default=None, help="Run inotify self-test in directory and exit")
    ap.add_argument("--watch", action="append", default=[], help="Directory to watch recursively")
    ap.add_argument("--journal", type=Path, default=Path("/var/lib/m7-observer/journal.jsonl"))
    ap.add_argument("--poll-ms", type=int, default=40)
    args = ap.parse_args()
    if args.selftest is not None:
        return run_selftest(args.selftest)
    roots = [Path(w) for w in (args.watch or ["/workspace"])]
    return run_daemon(roots, args.journal, args.poll_ms)


if __name__ == "__main__":
    raise SystemExit(main())
