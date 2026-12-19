#!/usr/bin/env python3
"""Independent D1 gVisor SecCheck v1 process-lifecycle reference observer.

Zero RayTrace dependencies (Python stdlib only). Runs strictly outside the guest
workspace (root-owned under /var/lib/m7-observer/, masked out inside runsc).
Captures ONLY process clone/exec/exit events (PID, start_ns, PPID, argv, cwd,
timestamps, exit_code, signal) and NEVER stores environment blocks (envv).
"""
from __future__ import annotations

import argparse
import json
import os
import select
import signal
import socket
import struct
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

MAX_PACKET = 1024 * 1024

REF_CONTEXT_FIELDS = [
    "time",
    "thread_id",
    "group_id",
    "thread_group_start_time",
    "container_id",
    "cwd",
    "process_name",
    "parent_thread_group_id",
]

REF_PROCESS_POINTS = [
    "sentry/clone",
    "sentry/execve",
    "sentry/exit_notify_parent",
    "sentry/task_exit",
]


def build_ref_trace_config(endpoint: str = "/var/lib/m7-observer/ref-seccheck.sock") -> dict[str, Any]:
    """Minimal neutral gVisor pod_init_config capturing process lifecycle only (no envv)."""
    points = []
    for point in REF_PROCESS_POINTS:
        ctx = [f for f in REF_CONTEXT_FIELDS if not (point == "sentry/exit_notify_parent" and f == "cwd")]
        points.append({"name": point, "context_fields": ctx})
    return {
        "trace_session": {
            "name": "Default",
            "points": points,
            "sinks": [
                {
                    "name": "remote",
                    "ignore_setup_error": False,
                    "config": {"endpoint": endpoint, "retries": 8},
                }
            ],
        }
    }


def _parse_proto_fields(data: bytes) -> dict[int, list[Any]]:
    result: dict[int, list[Any]] = {}
    pos = 0

    def varint() -> int:
        nonlocal pos
        value = 0
        for shift in range(0, 70, 7):
            if pos >= len(data):
                raise ValueError("truncated varint")
            byte = data[pos]
            pos += 1
            if shift == 63 and byte > 1:
                raise ValueError("varint overflow")
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("invalid varint")

    while pos < len(data):
        tag = varint()
        number, wire = tag >> 3, tag & 7
        if not number:
            raise ValueError("invalid field zero")
        if wire == 0:
            value: Any = varint()
        elif wire in (1, 2, 5):
            size = varint() if wire == 2 else (8 if wire == 1 else 4)
            if pos + size > len(data):
                raise ValueError("truncated field")
            value = data[pos : pos + size]
            pos += size
        else:
            raise ValueError("unsupported wire type")
        result.setdefault(number, []).append(value)
    return result


def _one(parsed: dict[int, list[Any]], key: int, default: Any = 0) -> Any:
    return parsed.get(key, [default])[-1]


def _pstr(val: Any) -> str:
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return ""


def decode_seccheck_packet(packet: bytes) -> dict[str, Any] | None:
    """Decode a gVisor seccheck v1 packet into a secret-free process-lifecycle record.

    Drops envv (field 4 on sentry/execve) completely and ignores non-process events.
    """
    if len(packet) < 8 or len(packet) > MAX_PACKET:
        raise ValueError("invalid seccheck packet size")
    hdr_size, kind, dropped = struct.unpack_from("<HHI", packet)
    if hdr_size < 8 or hdr_size > len(packet):
        raise ValueError("invalid seccheck header size")
    if kind not in (2, 3, 4, 5):
        return None

    data = _parse_proto_fields(packet[hdr_size:])
    ctx = _parse_proto_fields(_one(data, 1, b""))

    rec: dict[str, Any] = {
        "source": "ref_gvisor_seccheck",
        "message_type": kind,
        "dropped_count": int(dropped),
        "timestamp_ns": int(_one(ctx, 1, 0)),
        "tid": int(_one(ctx, 2, 0)),
        "pid": int(_one(ctx, 4, 0)),
        "process_start_ns": int(_one(ctx, 5, 0)),
        "container_id": _pstr(_one(ctx, 6, b"")),
        "cwd": _pstr(_one(ctx, 8, b"")),
        "process_name": _pstr(_one(ctx, 9, b"")),
        "ppid": int(_one(ctx, 10, 0)),
        "recorded_wall": time.time(),
    }

    if kind == 2:
        rec.update(
            kind="clone",
            child_pid=int(_one(data, 4, 0)),
            child_tid=int(_one(data, 3, 0)),
            child_start_ns=int(_one(data, 5, 0)),
        )
    elif kind == 3:
        # Explicitly ignore field 4 (envv) so zero environment secrets are ever retained.
        raw_argv = [_pstr(v) for v in data.get(3, [])]
        rec.update(
            kind="exec_succeeded",
            executable=_pstr(_one(data, 2, b"")),
            argv=raw_argv,
            envv_stripped=True,
        )
    elif kind in (4, 5):
        status = int(_one(data, 2, 0))
        sig = status & 127
        rec.update(
            kind="process_exit" if kind == 4 else "thread_exit",
            wait_status=status,
            exit_code=((status >> 8) & 255) if sig == 0 else None,
            signal=sig if sig != 0 else None,
        )
    return rec


def _encode_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _pb_varint(field_no: int, val: int) -> bytes:
    return _encode_varint((field_no << 3) | 0) + _encode_varint(val)


def _pb_bytes(field_no: int, raw: bytes) -> bytes:
    return _encode_varint((field_no << 3) | 2) + _encode_varint(len(raw)) + raw


def encode_test_packet(
    *,
    kind: int,
    container_id: str,
    pid: int,
    ppid: int,
    process_start_ns: int,
    timestamp_ns: int,
    cwd: str = "/workspace",
    process_name: str = "python3",
    executable: str = "",
    argv: list[str] | None = None,
    envv: list[str] | None = None,
    exit_code: int | None = None,
    signal_num: int = 0,
    child_pid: int = 0,
    child_start_ns: int = 0,
    dropped: int = 0,
) -> bytes:
    """Build a valid gVisor seccheck v1 binary packet for local self-tests and unit tests."""
    ctx = b"".join([
        _pb_varint(1, timestamp_ns),
        _pb_varint(2, pid),
        _pb_varint(4, pid),
        _pb_varint(5, process_start_ns),
        _pb_bytes(6, container_id.encode("utf-8")),
        _pb_bytes(8, cwd.encode("utf-8")),
        _pb_bytes(9, process_name.encode("utf-8")),
        _pb_varint(10, ppid),
    ])
    body_parts = [_pb_bytes(1, ctx)]
    if kind == 2:
        body_parts.append(_pb_varint(3, child_pid))
        body_parts.append(_pb_varint(4, child_pid))
        body_parts.append(_pb_varint(5, child_start_ns))
    elif kind == 3:
        if executable:
            body_parts.append(_pb_bytes(2, executable.encode("utf-8")))
        for a in (argv or []):
            body_parts.append(_pb_bytes(3, a.encode("utf-8")))
        for e in (envv or []):
            body_parts.append(_pb_bytes(4, e.encode("utf-8")))
    elif kind in (4, 5):
        wait_status = ((exit_code & 0xFF) << 8) if exit_code is not None else (signal_num & 0x7F)
        body_parts.append(_pb_varint(2, wait_status))
    body = b"".join(body_parts)
    header = struct.pack("<HHI", 8, kind, dropped)
    return header + body


def build_process_summary(
    events: list[dict[str, Any]],
    *,
    calibration_cutoff_ns: int | None = None,
) -> dict[str, Any]:
    """Assemble linked process table by (container_id, pid, process_start_ns)."""
    procs: dict[tuple[str, int, int], dict[str, Any]] = {}
    order_seq = 0
    dropped_total = 0

    for ev in events:
        if ev.get("source") != "ref_gvisor_seccheck":
            continue
        dropped_total += int(ev.get("dropped_count") or 0)
        cid = str(ev.get("container_id") or "")
        pid = int(ev.get("pid") or 0)
        start_ns = int(ev.get("process_start_ns") or 0)
        ts_ns = int(ev.get("timestamp_ns") or 0)
        key = (cid, pid, start_ns)

        is_cal = bool(ev.get("calibration")) or (
            calibration_cutoff_ns is not None and ts_ns > 0 and ts_ns <= calibration_cutoff_ns
        )

        if key not in procs:
            order_seq += 1
            procs[key] = {
                "identity": f"{cid}:{pid}:{start_ns}",
                "container_id": cid,
                "pid": pid,
                "ppid": int(ev.get("ppid") or 0),
                "process_start_ns": start_ns,
                "command_order": order_seq,
                "first_seen_ns": ts_ns,
                "exited_at_ns": None,
                "exit_code": None,
                "signal": None,
                "executable": None,
                "argv": [],
                "cwd": ev.get("cwd") or "",
                "process_name": ev.get("process_name") or "",
                "calibration": is_cal,
            }

        row = procs[key]
        if is_cal:
            row["calibration"] = True
        if ts_ns and (not row["first_seen_ns"] or ts_ns < row["first_seen_ns"]):
            row["first_seen_ns"] = ts_ns
        if ev.get("kind") == "exec_succeeded":
            row["executable"] = ev.get("executable")
            row["argv"] = list(ev.get("argv") or [])
            if ev.get("cwd"):
                row["cwd"] = ev["cwd"]
            if ev.get("process_name"):
                row["process_name"] = ev["process_name"]
            if ev.get("ppid"):
                row["ppid"] = int(ev["ppid"])
        elif ev.get("kind") in ("process_exit", "thread_exit"):
            if ev.get("kind") == "process_exit" or row["exit_code"] is None:
                row["exit_code"] = ev.get("exit_code")
                row["signal"] = ev.get("signal")
                row["exited_at_ns"] = ts_ns

    all_rows = sorted(procs.values(), key=lambda r: (r["first_seen_ns"], r["command_order"]))
    workload_rows = [r for r in all_rows if not r["calibration"]]
    calibration_rows = [r for r in all_rows if r["calibration"]]
    return {
        "dropped_packets": dropped_total,
        "total_processes": len(all_rows),
        "calibration_processes": len(calibration_rows),
        "workload_processes": len(workload_rows),
        "processes": workload_rows,
        "calibration_records": calibration_rows,
    }


def run_selftest() -> int:
    """Self-test seccheck wire decoding, secret envv stripping, exit 7 vs tail 0, and detached exit 2."""
    cid = "a" * 64
    secret_marker = "SYNTHETIC_SECRET_ENV_VALUE_MUST_NEVER_APPEAR"
    packets = [
        # Failed child exit 7 with secret envv that MUST be stripped
        encode_test_packet(
            kind=3, container_id=cid, pid=101, ppid=100, process_start_ns=1000, timestamp_ns=1001,
            executable="/usr/bin/python3", argv=["python3", "-B", "probe.py", "pipeline", "check-41a"],
            envv=[f"SECRET_TOKEN={secret_marker}"],
        ),
        encode_test_packet(
            kind=4, container_id=cid, pid=101, ppid=100, process_start_ns=1000, timestamp_ns=1500, exit_code=7
        ),
        # Successful tail exit 0
        encode_test_packet(
            kind=3, container_id=cid, pid=102, ppid=100, process_start_ns=1010, timestamp_ns=1011,
            executable="/usr/bin/tail", argv=["tail", "-n", "2"],
        ),
        encode_test_packet(
            kind=4, container_id=cid, pid=102, ppid=100, process_start_ns=1010, timestamp_ns=1520, exit_code=0
        ),
        # Detached worker exit 2
        encode_test_packet(
            kind=3, container_id=cid, pid=205, ppid=1, process_start_ns=2000, timestamp_ns=2001,
            executable="/usr/bin/python3", argv=["python3", "-B", "/workspace/probe.py", "_worker", "job-72a"],
        ),
        encode_test_packet(
            kind=4, container_id=cid, pid=205, ppid=1, process_start_ns=2000, timestamp_ns=7000, exit_code=2
        ),
    ]

    with tempfile.TemporaryDirectory(prefix="d1-ref-seccheck-st-") as tmp:
        sock_path = Path(tmp) / "ref.sock"
        use_seqpacket = hasattr(socket, "SOCK_SEQPACKET")
        srv = None
        try:
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET if use_seqpacket else socket.SOCK_DGRAM)
            srv.bind(str(sock_path))
            if use_seqpacket:
                srv.listen(4)
        except OSError:
            if srv is not None:
                srv.close()
            use_seqpacket = False
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            srv.bind(str(sock_path))

        cli = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET if use_seqpacket else socket.SOCK_DGRAM)
        try:
            cli.connect(str(sock_path))
            conn = srv.accept()[0] if use_seqpacket else srv
            decoded = []
            for pkt in packets:
                cli.send(pkt)
                raw = conn.recv(MAX_PACKET)
                ev = decode_seccheck_packet(raw)
                assert ev is not None
                decoded.append(ev)
            if use_seqpacket:
                conn.close()
        finally:
            cli.close()
            srv.close()

    serialized = json.dumps(decoded)
    assert secret_marker not in serialized, "Secret envv leaked into decoded seccheck output!"
    summary = build_process_summary(decoded)
    by_pid = {p["pid"]: p for p in summary["processes"]}
    ok = (
        summary["dropped_packets"] == 0
        and by_pid[101]["exit_code"] == 7
        and by_pid[102]["exit_code"] == 0
        and by_pid[205]["exit_code"] == 2
        and secret_marker not in json.dumps(summary)
    )
    print(json.dumps({
        "selftest_ok": ok,
        "dropped_packets": summary["dropped_packets"],
        "verified_exits": {str(pid): by_pid[pid]["exit_code"] for pid in (101, 102, 205)},
        "envv_stripped": True,
    }), flush=True)
    return 0 if ok else 1


def run_daemon(sock_path: Path, journal_path: Path, summary_path: Path) -> int:
    """Listen on Unix SEQPACKET socket (gVisor remote sink protocol) and record process events."""
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(sock_path.parent, 0o700)
    journal_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        sock_path.unlink()
    except FileNotFoundError:
        pass

    sock_type = getattr(socket, "SOCK_SEQPACKET", socket.SOCK_STREAM)
    srv = socket.socket(socket.AF_UNIX, sock_type)
    srv.bind(str(sock_path))
    os.chmod(sock_path, 0o600)
    srv.listen(16)
    srv.setblocking(False)

    running = True

    def _stop(_sig: int, _frame: Any) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    clients: list[socket.socket] = []
    recorded_events: list[dict[str, Any]] = []
    fd = os.open(str(journal_path), os.O_CREAT | os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    os.fchmod(fd, 0o600)

    try:
        with os.fdopen(fd, "a", encoding="utf-8", buffering=1) as fh:
            fh.write(json.dumps({"kind": "ref_observer_started", "ts_wall": time.time(), "socket": str(sock_path)}) + "\n")
            while running:
                rlist, _, _ = select.select([srv, *clients], [], [], 0.1)
                for s in rlist:
                    if s is srv:
                        try:
                            conn, _ = srv.accept()
                            # gVisor seccheck v1 handshake: validate client Handshake version=1, reply version=1
                            conn.settimeout(5.0)
                            try:
                                greeting, _, hs_flags, _ = conn.recvmsg(4096)
                                if (hs_flags & getattr(socket, "MSG_TRUNC", 0)) or int(_one(_parse_proto_fields(greeting), 1, 0)) != 1:
                                    fh.write(json.dumps({"kind": "handshake_error", "ts_wall": time.time()}) + "\n")
                                    conn.close()
                                    continue
                                conn.sendall(_pb_varint(1, 1))
                            except (TimeoutError, BlockingIOError, OSError, ValueError) as exc:
                                fh.write(json.dumps({"kind": "handshake_error", "error": repr(exc), "ts_wall": time.time()}) + "\n")
                                conn.close()
                                continue
                            conn.setblocking(False)
                            clients.append(conn)
                        except OSError:
                            continue
                    else:
                        try:
                            pkt, _, rflags, _ = s.recvmsg(MAX_PACKET)
                        except BlockingIOError:
                            continue
                        except OSError:
                            pkt, rflags = b"", 0
                        if not pkt:
                            try:
                                s.close()
                            except OSError:
                                pass
                            if s in clients:
                                clients.remove(s)
                            continue
                        if rflags & getattr(socket, "MSG_TRUNC", 0):
                            fh.write(json.dumps({"kind": "oversized_packet", "ts_wall": time.time()}) + "\n")
                            continue
                        try:
                            ev = decode_seccheck_packet(pkt)
                        except Exception as exc:
                            fh.write(json.dumps({"kind": "decode_error", "error": repr(exc), "ts_wall": time.time()}) + "\n")
                            continue
                        if ev is not None:
                            recorded_events.append(ev)
                            fh.write(json.dumps(ev, sort_keys=True) + "\n")
            # Final non-blocking drain of any packets queued in connected client sockets on SIGTERM
            for _drain_round in range(16):
                if not clients:
                    break
                r_drain, _, _ = select.select(clients, [], [], 0.0)
                if not r_drain:
                    break
                for s in r_drain:
                    try:
                        pkt, _, rflags, _ = s.recvmsg(MAX_PACKET)
                    except (BlockingIOError, OSError):
                        continue
                    if not pkt:
                        if s in clients:
                            clients.remove(s)
                        continue
                    if rflags & getattr(socket, "MSG_TRUNC", 0):
                        fh.write(json.dumps({"kind": "oversized_packet", "ts_wall": time.time()}) + "\n")
                        continue
                    try:
                        ev = decode_seccheck_packet(pkt)
                    except Exception as exc:
                        fh.write(json.dumps({"kind": "decode_error", "error": repr(exc), "ts_wall": time.time()}) + "\n")
                        continue
                    if ev is not None:
                        recorded_events.append(ev)
                        fh.write(json.dumps(ev, sort_keys=True) + "\n")
            fh.write(json.dumps({"kind": "ref_observer_stopped", "ts_wall": time.time(), "events": len(recorded_events)}) + "\n")
    finally:
        for c in clients:
            try:
                c.close()
            except OSError:
                pass
        try:
            srv.close()
        except OSError:
            pass
        summary = build_process_summary(recorded_events)
        summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Independent D1 gVisor SecCheck process observer")
    ap.add_argument("--selftest", action="store_true", help="Run local seccheck decode & exit self-test")
    ap.add_argument("--socket", type=Path, default=Path("/var/lib/m7-observer/ref-seccheck.sock"))
    ap.add_argument("--journal", type=Path, default=Path("/var/lib/m7-observer/ref_processes.jsonl"))
    ap.add_argument("--summary", type=Path, default=Path("/var/lib/m7-observer/ref_process_summary.json"))
    ap.add_argument("--write-config", type=Path, default=None, help="Write minimal neutral gVisor pod_init_config JSON and exit")
    args = ap.parse_args(argv)

    if args.write_config is not None:
        cfg = build_ref_trace_config(str(args.socket))
        args.write_config.parent.mkdir(parents=True, exist_ok=True)
        args.write_config.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        return 0
    if args.selftest:
        return run_selftest()
    return run_daemon(args.socket, args.journal, args.summary)


if __name__ == "__main__":
    raise SystemExit(main())
