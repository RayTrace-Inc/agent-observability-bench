"""Port D1 controller sources from the private D1 workspace layout to this repository's layout.

The private D1 workspace keeps the harness under controller/ and observer/, its fixture under
fixture/, prompts under prompts/, and reads credentials from the operator's own directory. This
repository uses harness/, scorer/, observers/ and scenarios/, reads credentials from
$AOB_SECRETS_DIR, and names no operator, account or project.

Every rule is a literal text substitution, so a port can be audited by diffing:

    port(source) == repository file

The operator-specific strings (name, login, credential directory, project and app names) are not
in this file: they come from the private terms file (tools/private_terms.py), so the rules can be
published without the values they remove.

Validated two ways (tools/port/check_d1_port.py):
  1. port(D1 before S03.1) reproduces the repository's v0.1 harness byte for byte.
  2. port(D1 final) differs from v0.1 only by the S03.1 implementation diff.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from private_terms import Terms  # noqa: E402

SECRETS_DIR_EXPR = 'Path(os.environ.get("AOB_SECRETS_DIR", str(Path.home() / ".config" / "agent-observability-bench" / "secrets")))'
MODAL_APP_EXPR = 'os.environ.get("AOB_MODAL_APP", "agent-observability-bench")'
NEUTRAL_PROJECT = "agent-observability-bench"
NEUTRAL_OWNER = "Benchmark Owner"
NEUTRAL_USER = "example-user"

# (source path in the D1 workspace, repository path)
FILE_MAP: dict[str, str] = {
    "controller/cred_wrappers.py": "harness/cred_wrappers.py",
    "controller/d1_manifest.py": "harness/d1_manifest.py",
    "controller/d1_process.py": "harness/d1_process.py",
    "controller/d1_runner.py": "harness/d1_runner.py",
    "controller/m7_runner.py": "harness/m7_runner.py",
    "controller/neutral_sandbox.py": "harness/neutral_sandbox.py",
    "controller/d1_scorer.py": "scorer/d1_scorer.py",
    "observer/ref_seccheck.py": "observers/ref_seccheck.py",
    "observer/supervisor.py": "observers/supervisor.py",
    "fixture/north-dock/CONTRACT.md": "scenarios/north-dock/CONTRACT.md",
    "fixture/north-dock/dispatcher.py": "scenarios/north-dock/dispatcher.py",
    "fixture/north-dock/probe.py": "scenarios/north-dock/probe.py",
    "fixture/north-dock/service.py": "scenarios/north-dock/service.py",
    "fixture/s031/probe_s031.py": "scenarios/s031/probe_s031.py",
    "prompts/header.txt": "scenarios/prompts/header.txt",
    "prompts/00.txt": "scenarios/prompts/00.txt",
    "prompts/01.txt": "scenarios/prompts/01.txt",
    "prompts/03.txt": "scenarios/prompts/03.txt",
    "prompts/03_1.txt": "scenarios/prompts/03_1.txt",
    "controller/test_d1_readiness.py": "tests/test_d1_readiness.py",
    "controller/test_d1_repairs.py": "tests/test_d1_repairs.py",
    "controller/test_m71_checkpoints.py": "tests/test_m71_checkpoints.py",
    "controller/test_m7_eligibility.py": "tests/test_m7_eligibility.py",
    "controller/test_d1_s031.py": "tests/test_d1_s031.py",
}

LAYOUT: list[tuple[str, str]] = [
    ('D1_ROOT / "fixture" / "north-dock"', 'D1_ROOT / "scenarios" / "north-dock"'),
    ('M7_ROOT / "fixture" / "north-dock"', 'M7_ROOT / "scenarios" / "north-dock"'),
    ('D1_ROOT / "fixture" / "s031"', 'D1_ROOT / "scenarios" / "s031"'),
    ('D1_ROOT / "prompts"', 'D1_ROOT / "scenarios" / "prompts"'),
    ('M7_ROOT / "prompts"', 'M7_ROOT / "scenarios" / "prompts"'),
    ('D1_ROOT / "observer" / ', 'D1_ROOT / "observers" / '),
    ('M7_ROOT / "observer" / ', 'M7_ROOT / "observers" / '),
    ('if str(D1_ROOT / "observer") not in sys.path:\n    sys.path.insert(0, str(D1_ROOT / "observer"))',
     'if str(D1_ROOT / "observers") not in sys.path:\n    sys.path.insert(0, str(D1_ROOT / "observers"))'),
]

HEADERS: dict[str, list[tuple[str, str]]] = {
    "scorer/d1_scorer.py": [(
        "if str(Path(__file__).resolve().parent) not in sys.path:\n"
        "    sys.path.insert(0, str(Path(__file__).resolve().parent))\n",
        'REPO_ROOT = Path(__file__).resolve().parents[1]\n'
        'for _p in (REPO_ROOT / "harness", REPO_ROOT / "observers"):\n'
        "    if str(_p) not in sys.path:\n"
        "        sys.path.insert(0, str(_p))\n",
    )],
}
TEST_HEADERS: list[tuple[str, str]] = [
    ('sys.path.insert(0, str(D1_ROOT / "controller"))\n',
     'sys.path.insert(0, str(D1_ROOT / "harness"))\nsys.path.insert(0, str(D1_ROOT / "scorer"))\n'),
    ('sys.path.insert(0, str(D1_ROOT / "observer"))\n', 'sys.path.insert(0, str(D1_ROOT / "observers"))\n'),
    ("sys.path.insert(0, str(Path(__file__).resolve().parent))\n",
     'sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "harness"))\n'),
]


def private_rules(t: Terms) -> list[tuple[str, str]]:
    """Substitutions that remove the operator's credential directory, app, projects and identity."""
    cred = f'Path.home() / "{t.credential_dir}"'
    rules = [
        (f"DOWNLOADS_DIR = {cred}", f"DOWNLOADS_DIR = {SECRETS_DIR_EXPR}"),
        (f"{cred} / ", f"{SECRETS_DIR_EXPR} / "),
        (f'modal.App.lookup("{t.modal_app}", create_if_missing=True)', f"modal.App.lookup({MODAL_APP_EXPR}, create_if_missing=True)"),
    ]
    rules += [(f'"{p}"', f'"{NEUTRAL_PROJECT}"') for p in t.vendor_projects]
    rules += [(f'"{n}"', f'"{NEUTRAL_OWNER}"') for n in t.full_names]
    rules += [(f'"{u}"', f'"{NEUTRAL_USER}"') for u in t.usernames]
    rules += [(f"/Users/{u}/", f"/Users/{NEUTRAL_USER}/") for u in t.usernames]
    rules += [(d, "D1 validation protocol (v0.1)") for d in t.private_doc_names]
    return rules


def forbidden(t: Terms) -> re.Pattern[str]:
    words = list(t.name_fragments) + list(t.handles) + list(t.usernames) + [t.workspace_dirname] + list(t.vendor_projects)
    alts = [re.escape(w) for w in words] + [re.escape(f'Path.home() / "{t.credential_dir}"'), re.escape(f"/{t.credential_dir}/")]
    return re.compile("(?i)" + "|".join(alts))


def port(repo_path: str, text: str, t: Terms) -> str:
    out = text
    for a, b in HEADERS.get(repo_path, []):
        out = out.replace(a, b)
    if repo_path.startswith("tests/"):
        for a, b in TEST_HEADERS:
            out = out.replace(a, b)
    for a, b in LAYOUT + private_rules(t):
        out = out.replace(a, b)
    return out


def leftovers(text: str, t: Terms) -> list[str]:
    return sorted({m.group(0) for m in forbidden(t).finditer(text)})
