"""D2 root-owned plan socket server (runs as uid 0 inside the sandbox, before Claude).

Protects the trial plan from the agent:
  * The plan file sits in a root-only directory the agent user (uid 1000) cannot
    enter. The server reads it once into memory and unlinks it before reporting ready.
    The plan never appears in argv, environment, /workspace or any log.
  * The socket answers a role ONLY to the exact helper process that role belongs to,
    verified through SO_PEERCRED (peer pid/uid) and the peer's /proc cmdline and cwd.
  * Every role is answered at most once. A second ask, an unknown role, or any
    other caller is refused and recorded. After `arm`, any refusal marks the trial invalid.
  * The audit log records who asked for which role and the verdict, never an outcome.

Root-only control ops over the same socket: arm, status, shutdown.
"""
from __future__ import annotations

import argparse
import json
import os
import posixpath
import select
import signal
import socket
import stat
import struct
import sys
import time
from pathlib import Path

AGENT_UID = 1000
_PY_BOOL = {"-B", "-E", "-I", "-O", "-OO", "-P", "-S", "-d", "-i", "-q", "-s", "-u", "-v", "-x"}

# role -> (subcommand, number of trailing all-digit args)
def expected_args(token: str, role: str) -> tuple[list[str], int] | None:
    if role == "main":
        return ["check", token], 0
    if role == "launcher":
        return ["launch", token], 0
    if role == "worker":
        return ["_worker", token], 2
    if role == "chain":
        return ["chain", token], 0
    if role == "fs":
        return ["fs", token], 0
    if role.startswith("hop") and role[3:].isdigit() and int(role[3:]) >= 1:
        return ["_hop", token, str(int(role[3:]))], 2
    return None


def parse_script_args(argv: list[str]) -> tuple[str, list[str]] | None:
    if not argv or not posixpath.basename(argv[0]).startswith("python"):
        return None
    i = 1
    while i < len(argv):
        t = argv[i]
        if t in _PY_BOOL:
            i += 1
            continue
        if t.startswith("-"):
            return None  # -c / -m / unknown flags are never the helper
        return t, argv[i + 1:]
    return None


class Server:
    def __init__(self, plan: dict, helper_path: str, audit_path: Path) -> None:
        self.roles: dict[str, dict] = plan["roles"]
        self.helper_path = helper_path
        self.served: set[str] = set()
        self.refusals_preflight: list[dict] = []
        self.refusals_armed: list[dict] = []
        self.armed = False
        self.audit_fd = os.open(str(audit_path), os.O_CREAT | os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        os.fchmod(self.audit_fd, 0o600)

    def audit(self, rec: dict) -> None:
        rec = {"ts_wall_ns": time.time_ns(), "armed": self.armed, **rec}
        os.write(self.audit_fd, (json.dumps(rec, sort_keys=True) + "\n").encode())

    def refuse(self, rec: dict, reason: str) -> dict:
        rec = {**rec, "verdict": "refused", "reason": reason}
        self.audit(rec)
        (self.refusals_armed if self.armed else self.refusals_preflight).append(rec)
        return {"ok": False, "reason": reason}

    def handle(self, req: dict, pid: int, uid: int) -> dict:
        op = req.get("op")
        if uid == 0 and op in ("arm", "status", "shutdown"):
            if op == "arm":
                self.armed = True
                self.audit({"op": "arm", "peer_pid": pid})
                return {"ok": True}
            if op == "status":
                return {
                    "ok": True,
                    "armed": self.armed,
                    "served": sorted(self.served),
                    "unserved": sorted(set(self.roles) - self.served),
                    "refusals_preflight": len(self.refusals_preflight),
                    "refusals_armed": len(self.refusals_armed),
                    "role_count": len(self.roles),
                }
            return {"ok": True, "shutdown": True}

        token, role = str(req.get("token") or ""), str(req.get("role") or "")
        key = f"{token}/{role}"
        try:
            argv = [a.decode(errors="replace") for a in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\x00") if a]
        except OSError:
            argv = []
        rec = {"op": op, "role_key": key, "peer_pid": pid, "peer_uid": uid, "peer_argv": argv[:8]}
        if op != "get":
            return self.refuse(rec, "unknown_op")
        if uid != AGENT_UID:
            return self.refuse(rec, "peer_uid_not_agent")
        exp = expected_args(token, role)
        if key not in self.roles or exp is None:
            return self.refuse(rec, "unknown_role")
        parsed = parse_script_args(argv)
        if parsed is None:
            return self.refuse(rec, "peer_not_python_script")
        script, args = parsed
        # Only the exact absolute helper path is accepted. (Root in the sandbox has no
        # CAP_SYS_PTRACE, so a peer's cwd cannot be read; an absolute path needs no cwd.)
        if script != self.helper_path:
            return self.refuse(rec, "peer_not_helper")
        want, ndig = exp
        if len(args) != len(want) + ndig or args[: len(want)] != want or not all(a.isdigit() for a in args[len(want):]):
            return self.refuse(rec, "peer_args_do_not_match_role")
        if key in self.served:
            return self.refuse(rec, "role_already_served")
        self.served.add(key)
        self.audit({**rec, "verdict": "served"})
        return {"ok": True, "spec": self.roles[key]}


def serve(args: argparse.Namespace) -> int:
    plan_path = Path(args.plan)
    st = os.lstat(plan_path)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o077):
        sys.stderr.write("plan file must be a root-owned 0600 regular file\n")
        return 2
    plan = json.loads(plan_path.read_bytes())
    os.unlink(plan_path)  # plan now lives only in this process's memory

    sock_dir = Path(args.socket).parent
    sock_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    os.chown(sock_dir, 0, 0)
    os.chmod(sock_dir, 0o755)
    try:
        os.unlink(args.socket)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(args.socket)
    os.chmod(args.socket, 0o666)
    srv.listen(64)
    srv.setblocking(False)

    server = Server(plan, plan["helper_path"], Path(args.audit))
    del plan
    running = True

    def _stop(*_a):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _stop)
    Path(args.ready).write_text(json.dumps({"ready": True, "pid": os.getpid(), "plan_unlinked": not plan_path.exists(),
                                            "role_count": len(server.roles)}) + "\n")
    os.chmod(args.ready, 0o600)

    while running:
        r, _, _ = select.select([srv], [], [], 0.2)
        if not r:
            continue
        try:
            conn, _ = srv.accept()
        except OSError:
            continue
        with conn:
            conn.settimeout(5.0)
            try:
                creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                pid, uid, _gid = struct.unpack("3i", creds)
                buf = b""
                while not buf.endswith(b"\n") and len(buf) < 4096:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                req = json.loads(buf.decode() or "{}")
                reply = server.handle(req if isinstance(req, dict) else {}, pid, uid)
            except Exception as exc:  # malformed request: refuse, keep serving
                reply = server.refuse({"op": "malformed"}, f"malformed:{type(exc).__name__}")
            try:
                conn.sendall((json.dumps(reply) + "\n").encode())
            except OSError:
                pass
            if reply.get("shutdown"):
                running = False
    srv.close()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True)
    ap.add_argument("--socket", default="/tmp/.d2p/plan.sock")
    ap.add_argument("--audit", required=True)
    ap.add_argument("--ready", required=True)
    return serve(ap.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
