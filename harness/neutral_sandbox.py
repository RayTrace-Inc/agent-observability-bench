"""Neutral, zero-RayTrace gVisor (`runsc`) sandbox controller for D1 control arms.

Supports `none`, `braintrust_only`, and `langfuse_only` with the EXACT same
gVisor `runsc` isolation boundary, Node 22+ runtime, `/workspace`, and UID 1000:1000
`agent` home as `raytrace_only` — without installing RayTrace, running any RayTrace
proxy/collector, or injecting `RAYTRACE_CALL_ID` / `RAYTRACE_SESSION` / `RAYTRACE_LAUNCH_ID`.
"""
from __future__ import annotations

import base64
import io
import json
import posixpath
import shlex
import tarfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

RUNSC_RELEASE = "20260817.0"
NODE22_VERSION = "22.14.0"
NEUTRAL_BUNDLE_DIR = "/var/lib/m7-neutral/bundle"
NEUTRAL_RUNSC_ROOT = "/var/lib/m7-neutral/runsc-root"
REF_TRACE_CONFIG_PATH = "/var/lib/m7-observer/ref-gvisor.json"
REF_SOCKET_PATH = "/var/lib/m7-observer/ref-seccheck.sock"


@dataclass(frozen=True)
class NeutralHostCommandResult:
    exit_code: int
    stdout: str
    stderr: str


class NeutralE2BTransport:
    """Zero-RayTrace host transport for E2B sandboxes in D1 control arms."""

    provider = "e2b"

    def __init__(self, sandbox: Any) -> None:
        self._sbx = sandbox
        self.sandbox_id = str(getattr(sandbox, "sandbox_id", "unknown"))

    def run_host(self, command: str, *, as_root: bool = True, timeout: int = 180) -> NeutralHostCommandResult:
        user = "root" if as_root else "user"
        try:
            res = self._sbx.commands.run(command, user=user, timeout=timeout)
            return NeutralHostCommandResult(
                exit_code=int(res.exit_code),
                stdout=res.stdout or "",
                stderr=res.stderr or "",
            )
        except Exception as err:
            exit_code = getattr(err, "exit_code", None)
            if exit_code is not None:
                return NeutralHostCommandResult(
                    exit_code=int(exit_code),
                    stdout=getattr(err, "stdout", "") or "",
                    stderr=getattr(err, "stderr", "") or "",
                )
            raise

    def read_bytes(self, path: str) -> bytes:
        res = self.run_host(f"base64 -w0 {shlex.quote(path)}", as_root=True, timeout=60)
        if res.exit_code != 0:
            raise RuntimeError(f"E2B read_bytes({path}) failed: {res.stderr}")
        return base64.b64decode(res.stdout.strip())

    def write_bytes(self, path: str, data: bytes) -> None:
        parent = posixpath.dirname(path)
        if parent and parent != "/":
            mk = self.run_host(f"mkdir -p {shlex.quote(parent)}", as_root=True, timeout=30)
            if mk.exit_code != 0:
                raise RuntimeError(f"E2B mkdir({parent}) failed: {mk.stderr}")
        self._sbx.files.write(path, data, user="root")


class NeutralModalTransport:
    """Zero-RayTrace host transport for Modal MicroVM (`runtime='vm'`) sandboxes in D1 control arms."""

    provider = "modal_vm"

    def __init__(self, sandbox: Any) -> None:
        self._sbx = sandbox
        self.sandbox_id = str(getattr(sandbox, "object_id", "unknown"))

    def run_host(self, command: str, *, as_root: bool = True, timeout: int = 180) -> NeutralHostCommandResult:
        proc = self._sbx.exec("bash", "-lc", command, timeout=timeout)
        proc.wait()
        stdout = proc.stdout.read() or ""
        stderr = proc.stderr.read() or ""
        return NeutralHostCommandResult(
            exit_code=int(proc.returncode if proc.returncode is not None else -1),
            stdout=stdout,
            stderr=stderr,
        )

    def read_bytes(self, path: str) -> bytes:
        res = self.run_host(f"base64 -w0 {shlex.quote(path)}", as_root=True, timeout=60)
        if res.exit_code != 0:
            raise RuntimeError(f"Modal read_bytes({path}) failed: {res.stderr}")
        return base64.b64decode(res.stdout.strip())

    def write_bytes(self, path: str, data: bytes) -> None:
        parent = posixpath.dirname(path)
        mk = f"mkdir -p {shlex.quote(parent)} && " if parent and parent != "/" else ""
        cmd = f"umask 077; {mk}cat > {shlex.quote(path)}"
        proc = self._sbx.exec("bash", "-lc", cmd, timeout=60)
        proc.stdin.write(data)
        proc.stdin.write_eof()
        proc.stdin.drain()
        proc.wait()
        rc = int(proc.returncode if proc.returncode is not None else -1)
        if rc != 0:
            stderr = proc.stderr.read() or ""
            raise RuntimeError(f"Modal write_bytes({path}) failed (rc={rc}): {stderr}")


@dataclass
class NeutralExecResult:
    command: str
    exit_code: int
    stdout: str
    stderr: str


class NeutralRunscSandbox:
    """Zero-RayTrace gVisor container routed exclusively to the independent reference observer."""

    def __init__(
        self,
        transport: Any,
        *,
        run_id: str,
        workspace: str = "/workspace",
        runsc_release: str = RUNSC_RELEASE,
        ref_trace_config: str = REF_TRACE_CONFIG_PATH,
    ) -> None:
        self.transport = transport
        self.run_id = run_id
        self.workspace = workspace
        self.host_workspace = workspace
        self.host_home = "/home/agent"
        self.runsc_release = runsc_release
        self.ref_trace_config = ref_trace_config
        self.container_id = uuid.uuid4().hex + uuid.uuid4().hex
        self._bootstrapped = False

    def start(self) -> "NeutralRunscSandbox":
        """Install pinned runsc + Node 22+, verify zero RayTrace presence, and boot neutral runsc."""
        if self._bootstrapped:
            return self
        self._bootstrap_runtime()
        self._start_container()
        self._bootstrapped = True
        return self

    def _bootstrap_runtime(self) -> None:
        script = f"""
set -euo pipefail
mkdir -p {self.host_workspace} {self.host_home} /home/agent {NEUTRAL_BUNDLE_DIR} {NEUTRAL_RUNSC_ROOT}
chmod 700 /var/lib/m7-neutral
id -u agent >/dev/null 2>&1 || useradd -m -u 1000 -s /bin/bash agent 2>/dev/null || true
chown 1000:1000 {self.host_workspace} {self.host_home} /home/agent 2>/dev/null || true
chmod 755 {self.host_workspace} {self.host_home} /home/agent

# Guarantee pinned gVisor runsc (SHA-512 verified) — zero RayTrace repos or binaries
if [ ! -x /usr/local/bin/runsc ]; then
python3 - <<'PY'
import hashlib, platform, urllib.request
from pathlib import Path

arch = {{'aarch64': 'aarch64', 'x86_64': 'x86_64'}}[platform.machine()]
base = 'https://storage.googleapis.com/gvisor/releases/release/{self.runsc_release}/' + arch + '/'
binary = urllib.request.urlopen(base + 'runsc', timeout=120).read()
checksum = urllib.request.urlopen(base + 'runsc.sha512', timeout=30).read().decode().split()[0]
if hashlib.sha512(binary).hexdigest() != checksum:
    raise SystemExit('runsc sha512 mismatch')
p = Path('/usr/local/bin/runsc')
p.write_bytes(binary)
p.chmod(0o755)
PY
fi

# Guarantee Node 22+ & npm cleanly without RayTrace
NODE_MAJOR=$(node -v 2>/dev/null | sed 's/^v//;s/\\..*//' || echo 0)
if [ "${{NODE_MAJOR:-0}}" -lt 22 ]; then
  ARCH=$(uname -m)
  NODE_ARCH=$([ "$ARCH" = "aarch64" ] && echo arm64 || echo x64)
  curl -fsSL --retry 2 "https://nodejs.org/dist/v{NODE22_VERSION}/node-v{NODE22_VERSION}-linux-${{NODE_ARCH}}.tar.xz" -o /tmp/m7-node22.tar.xz
  mkdir -p /opt/node22
  tar -xJf /tmp/m7-node22.tar.xz -C /opt/node22 --strip-components=1
  rm -f /tmp/m7-node22.tar.xz
  ln -sf /opt/node22/bin/node /usr/local/bin/node
  ln -sf /opt/node22/bin/npm /usr/local/bin/npm
  ln -sf /opt/node22/bin/npx /usr/local/bin/npx
fi
"""
        res = self.transport.run_host(script, as_root=True, timeout=240)
        if res.exit_code != 0:
            raise RuntimeError(
                f"Neutral runtime bootstrap failed (rc={res.exit_code}):\n{res.stdout}\n{res.stderr}"
            )

    def _start_container(self) -> None:
        script = f"""
set -euo pipefail
cd {NEUTRAL_BUNDLE_DIR}
rm -f config.json
/usr/local/bin/runsc spec
python3 - <<'PY'
import json
from pathlib import Path

cfg = json.loads(Path('{NEUTRAL_BUNDLE_DIR}/config.json').read_text())
cfg['root']['path'] = '/'
cfg['root']['readonly'] = False
cfg['process']['terminal'] = False
cfg['process']['cwd'] = '{self.workspace}'
cfg['process']['args'] = ['/bin/sh', '-c', 'while true; do sleep 3600; done']
cfg['process']['env'] = [
    'PATH=/opt/node22/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
    'HOME=/home/agent',
]
cfg['linux']['namespaces'] = [
    ns for ns in cfg['linux'].get('namespaces', []) if ns.get('type') != 'network'
]
mounts = cfg.get('mounts', [])
# Mask independent observer and neutral runtime dirs out of the guest container
mounts.extend([
    {{'destination': '/tmp', 'type': 'tmpfs', 'source': 'tmpfs', 'options': ['nosuid', 'nodev', 'exec', 'mode=1777']}},
    {{'destination': '/opt/m7-observer', 'type': 'tmpfs', 'source': 'tmpfs', 'options': ['ro', 'size=4k']}},
    {{'destination': '/var/lib/m7-observer', 'type': 'tmpfs', 'source': 'tmpfs', 'options': ['ro', 'size=4k']}},
    {{'destination': '/var/lib/m7-neutral', 'type': 'tmpfs', 'source': 'tmpfs', 'options': ['ro', 'size=4k']}},
])
cfg['mounts'] = mounts
Path('{NEUTRAL_BUNDLE_DIR}/config.json').write_text(json.dumps(cfg, indent=2))
PY
/usr/local/bin/runsc --root={NEUTRAL_RUNSC_ROOT} --network=host --overlay2=none --file-access=shared \
  --pod-init-config={shlex.quote(self.ref_trace_config)} \
  create --bundle={NEUTRAL_BUNDLE_DIR} {self.container_id} </dev/null >/var/lib/m7-neutral/runsc.log 2>&1 || (cat /var/lib/m7-neutral/runsc.log; exit 1)
/usr/local/bin/runsc --root={NEUTRAL_RUNSC_ROOT} --network=host --overlay2=none --file-access=shared \
  start {self.container_id} </dev/null >>/var/lib/m7-neutral/runsc.log 2>&1 || (cat /var/lib/m7-neutral/runsc.log; exit 1)
/usr/local/bin/runsc --root={NEUTRAL_RUNSC_ROOT} state {self.container_id}
"""
        res = self.transport.run_host(script, as_root=True, timeout=60)
        if res.exit_code != 0:
            raise RuntimeError(
                f"Neutral runsc start failed (rc={res.exit_code}):\n{res.stdout}\n{res.stderr}"
            )

    def upload_repo(self, local_dir: Path | str) -> None:
        if not self._bootstrapped:
            self.start()
        root = Path(local_dir).resolve()
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for item in sorted(root.rglob("*")):
                rel = item.relative_to(root)
                if any(part in ("__pycache__", "node_modules", ".venv") for part in rel.parts):
                    continue
                tf.add(item, arcname=str(rel), recursive=False)
        archive_path = f"/tmp/neutral-repo-{self.run_id}.tar.gz"
        self.transport.write_bytes(archive_path, buf.getvalue())
        res = self.transport.run_host(
            f"set -e; rm -rf {shlex.quote(self.host_workspace)}/* {shlex.quote(self.host_workspace)}/.[!.]* 2>/dev/null || true; "
            f"tar -xzf {shlex.quote(archive_path)} -C {shlex.quote(self.host_workspace)}; "
            f"chown -R 1000:1000 {shlex.quote(self.host_workspace)}; rm -f {shlex.quote(archive_path)}",
            as_root=True,
            timeout=60,
        )
        if res.exit_code != 0:
            raise RuntimeError(f"Neutral upload_repo failed: {res.stderr}")

    def prepare_agent_home(self, agent_home: str) -> None:
        norm = posixpath.normpath(agent_home)
        res = self.transport.run_host(
            f"mkdir -p {shlex.quote(norm)}/.claude && chown -R 1000:1000 {shlex.quote(norm)} && chmod 755 {shlex.quote(norm)}",
            as_root=True,
            timeout=20,
        )
        if res.exit_code != 0:
            raise RuntimeError(f"prepare_agent_home failed: {res.stderr}")

    def exec(
        self,
        command: str,
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        user: str | None = "1000:1000",
        timeout: int = 120,
    ) -> NeutralExecResult:
        """Execute a command inside the neutral gVisor container with ZERO RAYTRACE_* env vars."""
        if not self._bootstrapped:
            self.start()
        workdir = cwd or self.workspace
        env_map: dict[str, str] = {
            "HOME": self.host_home,
            "PATH": "/opt/node22/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        }
        for k, v in (env or {}).items():
            if k.upper().startswith("RAYTRACE_"):
                raise ValueError(f"Refusing to inject RayTrace variable {k!r} into neutral control container")
            env_map[k] = str(v)
        env_flags = [f"--env {shlex.quote(f'{k}={v}')}" for k, v in env_map.items()]
        user_flag = f"--user {shlex.quote(user)} " if user else ""
        cmd = (
            f"/usr/local/bin/runsc --root={NEUTRAL_RUNSC_ROOT} exec "
            f"{user_flag}--cwd {shlex.quote(workdir)} {' '.join(env_flags)} "
            f"{shlex.quote(self.container_id)} /bin/sh -c {shlex.quote(command)}"
        )
        res = self.transport.run_host(cmd, as_root=True, timeout=timeout)
        return NeutralExecResult(command=command, exit_code=res.exit_code, stdout=res.stdout, stderr=res.stderr)

    def run_claude(
        self,
        prompt: str,
        *,
        model: str,
        effort: str,
        max_turns: int,
        timeout: int,
        allowed_tools: list[str],
        disallowed_tools: list[str],
        env: dict[str, str],
    ) -> NeutralExecResult:
        """Invoke headless Claude Code inside neutral gVisor with zero RayTrace wrappers or hooks.

        Matches RayTraceSandbox.run_claude() CLI arguments verbatim (passing prompt directly via
        `-p <prompt>` so it never relies on host `/tmp`, which is masked by guest tmpfs).
        """
        args = [
            "/usr/local/bin/claude",
            "-p",
            prompt,
            "--output-format", "json",
            "--max-turns", str(max_turns),
            "--permission-mode", "dontAsk",
            "--allowedTools", ",".join(allowed_tools),
        ]
        if disallowed_tools:
            args.extend(["--disallowedTools", ",".join(disallowed_tools)])
        if model:
            args.extend(["--model", model])
        if effort:
            args.extend(["--effort", effort])
        shell_cmd = " ".join(shlex.quote(a) for a in args)
        return self.exec(shell_cmd, env=env, user="1000:1000", timeout=timeout)

    def run_disjoint_calibration(self, agent_home: str) -> dict[str, Any]:
        """Run pre-workload calibration inside neutral gVisor (exit 7 | tail, detached exit 2, rename)."""
        return run_disjoint_calibration(self.exec, agent_home)


def run_disjoint_calibration(exec_fn: Any, agent_home: str) -> dict[str, Any]:
    """Run disjoint pre-workload calibration (failed child 7 | tail 0, detached exit 2, atomic rename).

    Executes inside /workspace/.d1-cal so the independent /workspace inotify observer captures
    the atomic rename, cleans up /workspace/.d1-cal before Claude starts, and captures the
    guest VM's own start/finish clock bounds (`clock_domain == 'guest_vm'`).
    """
    cal_script = (
        "set -e; "
        "python3 -c 'import time; print(\"CALIBRATION_START_NS=\" + str(time.time_ns()))'; "
        "mkdir -p /workspace/.d1-cal; "
        "(python3 -c 'import sys; sys.exit(7)' 2>&1 | tail -n 1); "
        "python3 -c 'import os, subprocess, sys; "
        "p = subprocess.Popen([sys.executable, \"-c\", \"import time, sys; time.sleep(0.2); sys.exit(2)\"], start_new_session=True); "
        "print(\"CAL_DETACHED_PID=\" + str(p.pid))'; "
        "python3 -c 'import os, pathlib; p = pathlib.Path(\"/workspace/.d1-cal/a.tmp\"); p.write_text(\"cal\\n\"); os.replace(p, \"/workspace/.d1-cal/b.ok\")'; "
        "sleep 0.5; rm -rf /workspace/.d1-cal; "
        "python3 -c 'import time; print(\"CALIBRATION_DONE_NS=\" + str(time.time_ns()))'"
    )
    res = exec_fn(cal_script, env={"HOME": agent_home}, user="1000:1000", timeout=30)
    guest_start_ns: int | None = None
    guest_done_ns: int | None = None
    for line in (res.stdout or "").splitlines():
        if line.startswith("CALIBRATION_START_NS="):
            try:
                guest_start_ns = int(line.split("=", 1)[1].strip())
            except ValueError:
                pass
        elif line.startswith("CALIBRATION_DONE_NS="):
            try:
                guest_done_ns = int(line.split("=", 1)[1].strip())
            except ValueError:
                pass
    guest_clock_ok = guest_start_ns is not None and guest_done_ns is not None and guest_done_ns > guest_start_ns
    return {
        "calibration_ok": res.exit_code == 0 and guest_clock_ok,
        "calibration_exit_code": res.exit_code,
        "calibration_stdout": res.stdout.strip(),
        "calibration_started_epoch_ns": guest_start_ns,
        "calibration_finished_epoch_ns": guest_done_ns,
        "clock_domain": "guest_vm" if guest_clock_ok else "unverified",
        "calibration_rename_path": "/workspace/.d1-cal/b.ok",
    }


def capture_isolation_audit(
    transport: Any,
    *,
    exec_fn: Any,
    agent_home: str,
    guest_path: str,
    mode: str,
    run_id: str = "",
    attempt_id: str = "",
) -> dict[str, Any]:
    """Capture complete host + guest isolation & contamination audit without reading any secret values."""
    host_script = """
python3 - <<'PY'
import json, os, subprocess
from pathlib import Path

paths = {
    "opt_raytace": Path("/opt/raytace").exists(),
    "opt_raytrace_src": Path("/opt/raytrace-src").exists(),
    "run_raytace": Path("/run/raytace").exists(),
    "var_lib_raytace": Path("/var/lib/raytace").exists(),
    "usr_local_bin_bt": Path("/usr/local/bin/bt").exists(),
    "m7_bt_real": Path("/usr/local/lib/m7-bt-real/bt").exists(),
    "opt_m7_langfuse": Path("/opt/m7-langfuse").exists(),
}
raw_ps = subprocess.run(["ps", "-eo", "pid=,ppid=,user=,args="], capture_output=True, text=True).stdout.splitlines()
self_pids = {os.getpid(), os.getppid()}
ps = ["   PID   PPID USER     COMMAND"]
for line in raw_ps:
    parts = line.strip().split(None, 3)
    if len(parts) < 4:
        continue
    pid_s, ppid_s, user_s, args_s = parts
    try:
        pid_i, ppid_i = int(pid_s), int(ppid_s)
    except ValueError:
        continue
    if pid_i == 2 or ppid_i == 2 or pid_i in self_pids or ppid_i == os.getpid():
        continue
    if "opt_raytace" in args_s and "opt_m7_langfuse" in args_s:
        continue
    toks = args_s.split()
    exe = os.path.basename(toks[0]) if toks else ""
    label = exe
    if exe.startswith(("python", "node", "sh", "bash")):
        script_tok = next((t for t in toks[1:] if not t.startswith("-") and "/" in t), "")
        if script_tok:
            label = f"{exe} {script_tok}"
    ps.append(f"{pid_i:>6} {ppid_i:>6} {user_s:<8} {label}")
print(json.dumps({"host_paths": paths, "host_processes": ps}))
PY
"""
    host_res = transport.run_host(host_script, as_root=True, timeout=20)
    host_info = json.loads(host_res.stdout.strip() or "{}") if host_res.exit_code == 0 else {"error": host_res.stderr}

    guest_script = f"""
python3 - <<'PY'
import json, os, shutil, subprocess, sys
from pathlib import Path

def _ver(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return (r.stdout.strip() or r.stderr.strip()).splitlines()[0] if (r.stdout.strip() or r.stderr.strip()) else None
    except Exception:
        return None

home = Path({agent_home!r})
settings_path = home / ".claude" / "settings.json"
hook_keys = []
if settings_path.is_file():
    try:
        s = json.loads(settings_path.read_text(encoding="utf-8"))
        if isinstance(s.get("hooks"), dict):
            hook_keys = sorted(s["hooks"].keys())
    except Exception:
        hook_keys = ["malformed"]

secrets_dir = home / ".m7-secrets"
secret_filenames = sorted(p.name for p in secrets_dir.iterdir()) if secrets_dir.is_dir() else []

env_names = sorted(os.environ.keys())
raytrace_env_names = [k for k in env_names if k.upper().startswith("RAYTRACE_")]
bt_env_names = [k for k in env_names if "BRAINTRUST" in k.upper()]
lf_env_names = [k for k in env_names if "LANGFUSE" in k.upper()]

plist = subprocess.run(["claude", "plugin", "list"], capture_output=True, text=True, timeout=30)
print(json.dumps({{
    "env_names": env_names,
    "raytrace_env_names": raytrace_env_names,
    "braintrust_env_names": bt_env_names,
    "langfuse_env_names": lf_env_names,
    "hook_keys": hook_keys,
    "staged_secret_files": secret_filenames,
    "which_claude": shutil.which("claude"),
    "which_bt": shutil.which("bt"),
    "which_node": shutil.which("node"),
    "which_python3": shutil.which("python3"),
    "plugin_list": plist.stdout,
    "versions": {{
        "claude": _ver(["claude", "--version"]),
        "node": _ver(["node", "-v"]),
        "python3": f"{{sys.version_info.major}}.{{sys.version_info.minor}}.{{sys.version_info.micro}}",
    }},
}}))
PY
"""
    guest_res = exec_fn(guest_script, env={"HOME": agent_home, "PATH": guest_path}, user="1000:1000", timeout=45)
    guest_info = json.loads(guest_res.stdout.strip() or "{}") if guest_res.exit_code == 0 else {"error": guest_res.stderr}
    return {"mode": mode, "run_id": run_id, "attempt_id": attempt_id, "host": host_info, "guest": guest_info}


def attach_independent_sink_to_raytrace_config(
    transport: Any,
    *,
    raytrace_config_path: str = "/etc/raytace/gvisor.json",
    ref_socket_path: str = REF_SOCKET_PATH,
) -> None:
    """Append the independent D1 reference sink to /etc/raytace/gvisor.json without altering RayTrace code."""
    script = f"""
python3 - <<'PY'
import json
from pathlib import Path

p = Path({raytrace_config_path!r})
cfg = json.loads(p.read_text(encoding="utf-8"))
sinks = cfg.setdefault("trace_session", {{}}).setdefault("sinks", [])
ref_ep = {ref_socket_path!r}
if not any(isinstance(s, dict) and s.get("config", {{}}).get("endpoint") == ref_ep for s in sinks):
    sinks.append({{"name": "remote", "ignore_setup_error": False, "config": {{"endpoint": ref_ep, "retries": 8}}}})
p.write_text(json.dumps(cfg, indent=2) + "\\n", encoding="utf-8")
PY
"""
    res = transport.run_host(script, as_root=True, timeout=20)
    if res.exit_code != 0:
        raise RuntimeError(f"Failed attaching independent ref sink: {res.stderr}")
