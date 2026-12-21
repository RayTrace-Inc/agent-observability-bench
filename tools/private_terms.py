"""Operator-specific strings the porting and sanitizing tools remove.

They are never committed. They are loaded from $AOB_PRIVATE_TERMS, by default
~/.config/agent-observability-bench/private-terms.json (mode 0600), a JSON object:

  home               the operator's home directory (default: Path.home())
  full_names         the operator's full name(s)
  usernames          login names appearing in paths
  name_fragments     case-insensitive name fragments that must not survive
  handles            other personal handles
  workspace_dirname  the directory holding the private workspaces under home
  credential_dir     the directory under home where the operator kept credential files
  vendor_projects    the operator's Braintrust / Langfuse project names
  modal_app          the operator's Modal app name
  langfuse_note      the catalog note that named the credential location
  private_doc_names  private document names cited in sources
  workspaces         {"D1_WORKSPACE": dirname, "D2_WORKSPACE": dirname, ...}

Every tool that needs these refuses to run without them, so a missing file can never produce an
unsanitized output.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_PATH = Path.home() / ".config" / "agent-observability-bench" / "private-terms.json"


@dataclass(frozen=True)
class Terms:
    home: str
    full_names: tuple[str, ...]
    usernames: tuple[str, ...]
    name_fragments: tuple[str, ...]
    handles: tuple[str, ...]
    workspace_dirname: str
    credential_dir: str
    vendor_projects: tuple[str, ...]
    modal_app: str
    langfuse_note: str
    private_doc_names: tuple[str, ...]
    workspaces: dict[str, str] = field(default_factory=dict)


def load(path: str | Path | None = None) -> Terms:
    p = Path(path or os.environ.get("AOB_PRIVATE_TERMS") or DEFAULT_PATH).expanduser()
    if not p.is_file():
        raise SystemExit(f"private terms file not found: {p} (see tools/private_terms.py)")
    d = json.loads(p.read_text())
    return Terms(
        home=str(d.get("home") or Path.home()),
        full_names=tuple(d["full_names"]),
        usernames=tuple(d["usernames"]),
        name_fragments=tuple(d["name_fragments"]),
        handles=tuple(d.get("handles") or ()),
        workspace_dirname=d["workspace_dirname"],
        credential_dir=d["credential_dir"],
        vendor_projects=tuple(d["vendor_projects"]),
        modal_app=d["modal_app"],
        langfuse_note=d.get("langfuse_note", ""),
        private_doc_names=tuple(d.get("private_doc_names") or ()),
        workspaces=dict(d.get("workspaces") or {}),
    )
