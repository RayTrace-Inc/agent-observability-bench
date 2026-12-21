"""Deterministic, relation-preserving scrubbing of benchmark evidence for publication.

Every identifier is replaced by a keyed pseudonym (HMAC-SHA256 with a local salt that is never
committed), so the same value maps to the same pseudonym in every file. Cross-file references
(transcript tool-call ids, export pointers, session ids) therefore still line up, and the scorers
reach the same verdicts, while the original values cannot be recovered from the repository.

What is replaced:
  * values of identifier keys (sandbox, organisation, project, user, session, trace, log ids),
    collected from every source file first and then replaced as literals everywhere;
  * UUIDs; Modal resource ids;
  * the operator's home directory, username, name and e-mail;
  * the operator's credential directory and vendor project names (these rules are built from the
    private terms file, tools/private_terms.py, so their values are never committed);
  * anything shaped like a credential, which is an error (it must never reach this point).
What is kept: tool-call ids (toolu_*), content hashes, gVisor container ids, sandbox-local paths
(/workspace, /home/agent), process ids, timestamps and exit codes, which the scorers need.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from private_terms import Terms

NEUTRAL_PROJECT = "agent-observability-bench"
GENERIC_EMAILS = {"noreply@anthropic.com", "git@github.com"}

ID_KEYS = {
    "sandbox_id", "e2b_sandbox_id", "modal_sandbox_id", "external_container_id",
    "org_id", "orgId", "organization_id", "project_id", "projectId", "log_id", "user_id", "userId",
    "account_id", "session_id", "sessionId", "external_session_id", "agent_session_id",
    "traceId", "trace_id", "source_instance_id", "source_connection_id", "instance_id", "collector_id",
    "launch_id",
}

UUID_RE = re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
MODAL_RE = re.compile(r"\b(sb|ta|ap|in|im|fu|ac|wk|de|vo|se)-([0-9A-Za-z]{20,32})\b")
HOME_RE = re.compile(r"/Users/[^/\s\"'\\]+")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
CREDENTIAL_RE = re.compile(
    r"sk-ant-(?:api|oat|admin)\d{2}-[A-Za-z0-9_-]{20,}|\b[ps]k-lf-[0-9a-f]{8}-|\be2b_[A-Za-z0-9]{20,}"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}|\bak-[A-Za-z0-9]{24,}|eyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}")
def identity_rules(t: "Terms") -> tuple[list[tuple[re.Pattern[str], str]], list[tuple[re.Pattern[str], str]]]:
    """Operator-specific rules, built from the private terms file (never committed)."""
    frag = "[ _.-]?".join(re.escape(f) for f in t.name_fragments)
    who = [frag] + [re.escape(h) for h in t.handles]
    cred = re.escape(t.credential_dir)
    literals = [
        (re.compile("(?i)" + re.escape(t.workspace_dirname)), "workspace"),
        (re.compile("(?i)" + "|".join(who)), "operator"),
        (re.compile("(?i)" + "|".join(re.escape(f) for f in t.name_fragments)), "operator"),
        (re.compile("|".join(re.escape(p) + r"(?![\w-])" for p in t.vendor_projects)), NEUTRAL_PROJECT),
        (re.compile(r"(?:~|<HOME>|/Users/operator)/" + cred + "/"), "$AOB_SECRETS_DIR/"),
        (re.compile(r"\b" + cred + r"/(?=[a-z]+\.env)"), "$AOB_SECRETS_DIR/"),
    ]
    # Host locations of the private workspaces become named placeholders (after the home rewrite).
    post = [(re.compile("/Users/operator/Documents/workspace/" + re.escape(d)), f"<{k}>") for k, d in t.workspaces.items()]
    post += [(re.compile(r"(?<![\w-])" + re.escape(d) + r"(?![\w-])"), f"<{k}>") for k, d in t.workspaces.items()]
    return literals, post


class CredentialFound(RuntimeError):
    pass


class Scrubber:
    def __init__(self, salt: bytes, terms: "Terms"):
        if len(salt) < 16:
            raise ValueError("salt too short")
        self._salt = salt
        self._literals_rules, self._post_rules = identity_rules(terms)
        self.known_ids: dict[str, str] = {}
        self._literal_re: re.Pattern[str] | None = None

    # ---- pseudonyms -------------------------------------------------------------------
    def _digest(self, kind: str, value: str) -> bytes:
        return hmac.new(self._salt, f"{kind}\x00{value}".encode(), hashlib.sha256).digest()

    def pseudo_uuid(self, value: str) -> str:
        h = self._digest("uuid", value.lower()).hex()
        return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"

    def pseudo_id(self, value: str) -> str:
        """Same length and character classes as the original (so formats stay valid)."""
        d = self._digest("id", value)
        out, i = [], 0
        for ch in value:
            b = d[i % len(d)]
            i += 1
            if ch.isdigit():
                out.append(str(b % 10))
            elif ch.isupper():
                out.append(chr(ord("A") + b % 26))
            elif ch.islower():
                out.append(chr(ord("a") + b % 26))
            else:
                out.append(ch)
        return "".join(out)

    # ---- pass 1: collect identifier values --------------------------------------------
    def collect(self, obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in ID_KEYS and isinstance(v, str) and len(v) >= 6 and not UUID_RE.fullmatch(v):
                    self.known_ids.setdefault(v, self.pseudo_id(v))
                self.collect(v)
        elif isinstance(obj, list):
            for v in obj:
                self.collect(v)
        self._literal_re = None

    def _literals(self) -> re.Pattern[str] | None:
        if self._literal_re is None and self.known_ids:
            alts = sorted(self.known_ids, key=len, reverse=True)
            self._literal_re = re.compile("|".join(re.escape(a) for a in alts))
        return self._literal_re

    # ---- pass 2: scrub ----------------------------------------------------------------
    def text(self, s: str) -> str:
        if CREDENTIAL_RE.search(s):
            raise CredentialFound("credential-shaped string in evidence; refusing to publish")
        lit = self._literals()
        if lit is not None:
            s = lit.sub(lambda m: self.known_ids[m.group(0)], s)
        s = UUID_RE.sub(lambda m: self.pseudo_uuid(m.group(0)), s)
        s = MODAL_RE.sub(lambda m: f"{m.group(1)}-{self.pseudo_id(m.group(2))}", s)
        s = HOME_RE.sub("/Users/operator", s)
        for rx, rep in self._literals_rules:
            s = rx.sub(rep, s)
        for rx, rep in self._post_rules:
            s = rx.sub(rep, s)
        s = EMAIL_RE.sub(lambda m: m.group(0) if m.group(0).lower() in GENERIC_EMAILS else "operator@example.invalid", s)
        return s

    def json(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, dict):
            return {self.text(k): self.json(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.json(v) for v in obj]
        return obj

    def jsonl(self, raw: str) -> str:
        out = []
        for ln in raw.splitlines():
            if not ln.strip():
                continue
            try:
                out.append(json.dumps(self.json(json.loads(ln)), ensure_ascii=False))
            except json.JSONDecodeError:
                out.append(self.text(ln))
        return "\n".join(out) + ("\n" if out else "")
