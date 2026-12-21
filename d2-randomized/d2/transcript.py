"""Claude transcript reader shared by truth extraction (no product logic)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

_ENV_EXPORT_LINE_RE = re.compile(r"^export\s+[A-Za-z_][A-Za-z0-9_]*=[A-Za-z0-9_-]+$")


def _command_from_input(inp: Any, depth: int = 0) -> str:
    if depth > 3:
        return ""
    if isinstance(inp, dict):
        for key in ("command", "cmd", "script"):
            if isinstance(inp.get(key), str) and inp[key].strip():
                return inp[key]
        return ""
    if isinstance(inp, str):
        s = inp.strip()
        if s.startswith("{") or s.startswith('"'):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, (dict, str)):
                    return _command_from_input(parsed, depth + 1)
            except Exception:
                pass
        return s
    return ""


def strip_env_exports(cmd: str) -> str:
    lines = cmd.splitlines()
    i = 0
    while i < len(lines) and (not lines[i].strip() or _ENV_EXPORT_LINE_RE.match(lines[i].strip())):
        i += 1
    return "\n".join(lines[i:]) if i else cmd


def transcript_tool_uses(path: Path) -> list[dict[str, Any]]:
    """All tool_use blocks in order: {id, name, command(or None), input_keys}."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    if not path.is_file():
        return out
    for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except Exception:
            continue
        # rev 3: only the assistant's own records are tool calls. Other record types (for example
        # Claude Code's api-request-blob) replay earlier tool_use blocks and must not count again.
        # Records without a type (older or stand-in transcripts) are read as before; ids are deduped.
        if not isinstance(obj, dict) or obj.get("type", "assistant") != "assistant":
            continue
        msg = obj.get("message")
        content = msg.get("content") if isinstance(msg, dict) else None
        if not isinstance(content, list):
            continue
        for item in content:
            if not isinstance(item, dict) or item.get("type") != "tool_use":
                continue
            name = str(item.get("name") or "")
            inp = item.get("input")
            uid = str(item.get("id") or "").strip()
            if uid and uid in seen:
                continue
            seen.add(uid)
            out.append({
                "id": uid,
                "name": name,
                "command": strip_env_exports(_command_from_input(inp)) if name == "Bash" else None,
                "file_path": inp.get("file_path") if isinstance(inp, dict) else None,
            })
    return out


def transcript_bash_calls(path: Path) -> dict[str, str]:
    """Map Bash tool_use id -> command, with generic env-export lines removed."""
    return {u["id"]: u["command"] for u in transcript_tool_uses(path) if u["name"] == "Bash" and u["id"]}
