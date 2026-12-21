"""Secret-isolated launchers for Braintrust, Langfuse, and Claude inside M7 guest VMs.

Design invariant:
- No plaintext API keys or tokens ever appear in `runsc --env` argv, `ps` command lines,
  setup logs, or unrelated workload processes (`probe.py`, `unittest`).
- Each agent HOME gets a `0700` `.m7-secrets` directory (owned by UID 1000) with `0600`
  secret files created via `O_NOFOLLOW`.
- Root-owned wrapper binaries read only the file meant for their specific tool and `exec`
  the real binary with unchanged stdin, stdout, stderr, cwd, argv, and exit code.
"""
from __future__ import annotations

import base64
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

BT_WRAPPER_SCRIPT = """#!/bin/sh
set -e
SECRET_FILE="${HOME:-/home/agent}/.m7-secrets/braintrust.key"
if [ -f "$SECRET_FILE" ] && [ ! -L "$SECRET_FILE" ]; then
  BRAINTRUST_API_KEY="$(cat "$SECRET_FILE")"
  export BRAINTRUST_API_KEY
fi
exec /usr/local/lib/m7-bt-real/bt "$@"
"""

# Wraps /opt/m7-langfuse/bin/python3 so Langfuse credentials are injected ONLY when
# the Langfuse observability hook script is being executed — never into workload Python!
LANGFUSE_PYTHON_WRAPPER = """#!/bin/sh
set -e
IS_LF_HOOK=0
for arg in "$@"; do
  case "$arg" in
    *langfuse_hook.py*) IS_LF_HOOK=1; break ;;
  esac
done
if [ "$IS_LF_HOOK" = "1" ]; then
  LF_FILE="${HOME:-/home/agent}/.m7-secrets/langfuse.env"
  if [ -f "$LF_FILE" ] && [ ! -L "$LF_FILE" ]; then
    set -a
    . "$LF_FILE"
    set +a
    # Export both LANGFUSE_BASE_URL and LANGFUSE_HOST for SDK 4.x / plugin compatibility.
    if [ -n "${LANGFUSE_HOST:-}" ] && [ -z "${LANGFUSE_BASE_URL:-}" ]; then
      export LANGFUSE_BASE_URL="$LANGFUSE_HOST"
    elif [ -n "${LANGFUSE_BASE_URL:-}" ] && [ -z "${LANGFUSE_HOST:-}" ]; then
      export LANGFUSE_HOST="$LANGFUSE_BASE_URL"
    fi
  fi
fi
exec /opt/m7-langfuse/bin/python3.real "$@"
"""

CLAUDE_WRAPPER_SCRIPT = """#!/bin/sh
set -e
CLAUDE_AUTH_FILE="${HOME:-/home/agent}/.m7-secrets/claude.env"
if [ -f "$CLAUDE_AUTH_FILE" ] && [ ! -L "$CLAUDE_AUTH_FILE" ]; then
  set -a
  . "$CLAUDE_AUTH_FILE"
  set +a
fi
exec /usr/local/lib/m7-claude-real/claude "$@"
"""


def format_env_lines(pairs: dict[str, str]) -> bytes:
    """Serialize KEY=VALUE lines safely for POSIX `.` sourcing without printing values."""
    lines = []
    for k, v in pairs.items():
        if not k or any(c in k for c in " \t\n='\""):
            raise ValueError(f"Invalid env var name: {k!r}")
        lines.append(f"{k}={shlex.quote(v)}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def stage_secret_file_host_cmd(agent_home: str, filename: str) -> str:
    """Prepare 0700 .m7-secrets directory under an approved /home/agent path (no secrets in cmd)."""
    if not agent_home.startswith("/home/agent"):
        raise ValueError(f"Refusing to stage secrets outside /home/agent: {agent_home!r}")
    sec_dir = f"{agent_home.rstrip('/')}/.m7-secrets"
    return (
        f"set -euo pipefail; "
        f"test ! -L {shlex.quote(sec_dir)}; "
        f"install -d -m 700 -o 1000 -g 1000 {shlex.quote(sec_dir)}; "
        f"test ! -L {shlex.quote(sec_dir + '/' + filename)}"
    )


def finalize_secret_file_host_cmd(agent_home: str, filename: str) -> str:
    sec_path = f"{agent_home.rstrip('/')}/.m7-secrets/{filename}"
    return (
        f"set -euo pipefail; "
        f"test -f {shlex.quote(sec_path)} && test ! -L {shlex.quote(sec_path)}; "
        f"chown 1000:1000 {shlex.quote(sec_path)}; "
        f"chmod 600 {shlex.quote(sec_path)}"
    )


def run_local_synthetic_leak_selftest() -> dict[str, object]:
    """Qualify secret launchers locally with a synthetic marker before any real key is touched."""
    marker_bt = "M7_SYNTH_BT_MARKER_88412"
    marker_lf_pub = "M7_SYNTH_LFPUB_MARKER_55129"
    marker_lf_sec = "M7_SYNTH_LFSEC_MARKER_77391"
    marker_cl = "M7_SYNTH_CLAUDE_MARKER_33904"
    all_markers = [marker_bt, marker_lf_pub, marker_lf_sec, marker_cl]

    with tempfile.TemporaryDirectory(prefix="m7-cred-selftest-") as tmp:
        root = Path(tmp)
        home = root / "home"
        sec = home / ".m7-secrets"
        sec.mkdir(parents=True, mode=0o700)
        os.chmod(sec, 0o700)

        (sec / "braintrust.key").write_text(marker_bt + "\n", encoding="utf-8")
        os.chmod(sec / "braintrust.key", 0o600)
        (sec / "langfuse.env").write_bytes(
            format_env_lines(
                {
                    "LANGFUSE_PUBLIC_KEY": marker_lf_pub,
                    "LANGFUSE_SECRET_KEY": marker_lf_sec,
                    "LANGFUSE_HOST": "https://us.cloud.langfuse.com",
                }
            )
        )
        os.chmod(sec / "langfuse.env", 0o600)
        (sec / "claude.env").write_bytes(format_env_lines({"ANTHROPIC_API_KEY": marker_cl}))
        os.chmod(sec / "claude.env", 0o600)

        # Fake target binaries that report ONLY whether expected env var arrived
        fake_bt = root / "bt.real"
        fake_bt.write_text(
            "#!/bin/sh\necho \"BT_HAS_KEY=$([ \"$BRAINTRUST_API_KEY\" = '" + marker_bt + "' ] && echo YES || echo NO)\"\n"
            "echo \"BT_HAS_LF=$([ -n \"$LANGFUSE_SECRET_KEY\" ] && echo LEAK || echo CLEAN)\"\n",
            encoding="utf-8",
        )
        os.chmod(fake_bt, 0o755)

        fake_py = root / "python3.real"
        fake_py.write_text(
            "#!/bin/sh\necho \"ARGV=$*\"\n"
            "echo \"LF_BASE=${LANGFUSE_BASE_URL:-NONE}\"\n"
            "echo \"LF_HAS_SEC=$([ \"$LANGFUSE_SECRET_KEY\" = '" + marker_lf_sec + "' ] && echo YES || echo NO)\"\n"
            "echo \"LF_HAS_BT=$([ -n \"$BRAINTRUST_API_KEY\" ] && echo LEAK || echo CLEAN)\"\n",
            encoding="utf-8",
        )
        os.chmod(fake_py, 0o755)

        bt_wrap = root / "bt"
        bt_wrap.write_text(BT_WRAPPER_SCRIPT.replace("/usr/local/lib/m7-bt-real/bt", str(fake_bt)), encoding="utf-8")
        os.chmod(bt_wrap, 0o755)

        py_wrap = root / "python3"
        py_wrap.write_text(
            LANGFUSE_PYTHON_WRAPPER.replace("/opt/m7-langfuse/bin/python3.real", str(fake_py)),
            encoding="utf-8",
        )
        os.chmod(py_wrap, 0o755)

        clean_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home)}

        # 1. bt wrapper gets ONLY BT key
        r_bt = subprocess.run([str(bt_wrap), "trace", "doctor"], env=clean_env, capture_output=True, text=True, check=True)
        assert "BT_HAS_KEY=YES" in r_bt.stdout and "BT_HAS_LF=CLEAN" in r_bt.stdout, r_bt.stdout

        # 2. Langfuse python wrapper gets LF keys + LANGFUSE_BASE_URL ONLY for langfuse_hook.py
        r_lf_hook = subprocess.run(
            [str(py_wrap), "/home/agent/.claude/plugins/langfuse_hook.py"],
            env=clean_env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert "LF_HAS_SEC=YES" in r_lf_hook.stdout, r_lf_hook.stdout
        assert "LF_BASE=https://us.cloud.langfuse.com" in r_lf_hook.stdout, r_lf_hook.stdout
        assert "LF_HAS_BT=CLEAN" in r_lf_hook.stdout, r_lf_hook.stdout

        # 3. Ordinary python workload (probe.py) receives ZERO Langfuse secrets!
        r_probe = subprocess.run(
            [str(py_wrap), "-B", "probe.py", "tick"],
            env=clean_env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert "LF_HAS_SEC=NO" in r_probe.stdout and "LF_BASE=NONE" in r_probe.stdout, r_probe.stdout

        # 4. Ensure no marker (raw or base64) appears in any output or argv
        combined = r_bt.stdout + r_bt.stderr + r_lf_hook.stdout + r_lf_hook.stderr + r_probe.stdout + r_probe.stderr
        for m in all_markers:
            assert m not in combined, f"raw marker leaked: {m}"
            assert base64.b64encode(m.encode()).decode() not in combined, f"base64 marker leaked: {m}"

    return {"synthetic_leak_selftest": "PASS", "markers_checked": len(all_markers)}


if __name__ == "__main__":
    import json
    print(json.dumps(run_local_synthetic_leak_selftest()))
