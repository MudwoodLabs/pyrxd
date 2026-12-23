"""Workflow `run:` and github-script bodies never interpolate attacker-controllable event text.

Enforces the rule that PR and issue text reaches a CI shell through `env:`, never through `${{ }}`
inside `run:` (script injection: the expression is substituted before the shell parses the line).

Every `.github/workflows/*.yml` is parsed; for each step's `run:` string and each `with: script:`
of an `actions/github-script` step, every `${{ ... }}` expression is checked. An expression is
refused when it names `github.head_ref`, or a `github.event.*` path that is under `commits` or
`pages`, or whose last component (index brackets stripped) is one of title, body, message, ref,
label, name, email, page_name, default_branch. Numbers and SHAs (`.number`, `.sha`, `.base.sha`)
are fine.

What it cannot see: `inputs.*` and `matrix.*` values (workflow_dispatch string inputs are
caller-controlled, not third-party; the repo routes them through `env:` by convention and
`test_workflow_shell_safety.py` covers the shell side), `steps.*.outputs` derived from event text,
and expressions built by concatenation inside a `fromJSON`.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

_WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
_EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_CONTEXT = re.compile(r"github\.(?:head_ref\b|event(?:\.[A-Za-z_][\w-]*(?:\[[^\]]*\])?)+)")
_TAINTED_LAST = {"title", "body", "message", "ref", "label", "name", "email", "page_name", "default_branch"}
_TAINTED_UNDER = {"commits", "pages"}

# Existing violations: "workflow.yml:job:step" -> reason. None today.
_PINNED: dict[str, str] = {}


def _tainted_refs(text: str) -> list[str]:
    bad: list[str] = []
    for expr in _EXPR.findall(text):
        for ref in _CONTEXT.findall(expr):
            if ref == "github.head_ref":
                bad.append(ref)
                continue
            parts = [re.sub(r"\[.*\]$", "", p) for p in ref.split(".")[2:]]
            if parts and (parts[-1] in _TAINTED_LAST or parts[0] in _TAINTED_UNDER):
                bad.append(ref)
    return bad


def _bodies(doc: dict) -> list[tuple[str, str, str]]:
    """(job, step label, text) for every run string and github-script `script`."""
    out = []
    for job, spec in (doc.get("jobs") or {}).items():
        for i, step in enumerate(spec.get("steps") or []):
            label = step.get("name") or step.get("id") or f"#{i}"
            if isinstance(step.get("run"), str):
                out.append((job, label, step["run"]))
            if "github-script" in str(step.get("uses", "")):
                script = (step.get("with") or {}).get("script")
                if isinstance(script, str):
                    out.append((job, label, script))
    return out


def _violations() -> tuple[dict[str, list[str]], int, int]:
    found: dict[str, list[str]] = {}
    files = sorted(_WORKFLOWS.glob("*.yml"))
    bodies = 0
    for wf in files:
        for job, label, text in _bodies(yaml.safe_load(wf.read_text(encoding="utf-8"))):
            bodies += 1
            bad = _tainted_refs(text)
            if bad:
                found[f"{wf.name}:{job}:{label}"] = bad
    return found, len(files), bodies


def test_no_event_text_interpolated_into_run_or_script():
    found, files, bodies = _violations()
    assert files > 5 and bodies > 20, (files, bodies)  # non-vacuity
    new = {k: v for k, v in found.items() if k not in _PINNED}
    assert not new, (
        f"attacker-controllable text interpolated into a run:/script: body: {new}. "
        "Pass it through `env:` and read the variable in the shell."
    )
    stale = sorted(set(_PINNED) - set(found))
    assert not stale, f"{stale} no longer violate: remove them from _PINNED."
    print(f"WORKFLOW_EVENT_TEXT_THROUGH_ENV: PASS ({files} workflows, {bodies} bodies)")


def test_refuses_attacker_controlled_expressions():
    for expr in (
        "github.event.pull_request.title",
        "github.event.pull_request.body",
        "github.event.pull_request.head.ref",
        "github.event.pull_request.head.repo.default_branch",
        "github.event.issue.title",
        "github.event.comment.body",
        "github.event.review.body",
        "github.event.head_commit.message",
        "github.event.head_commit.author.email",
        "github.event.commits[0].message",
        "github.event.commits[0].id",
        "github.event.pages[0].page_name",
        "github.head_ref",
    ):
        assert _tainted_refs(f'echo "${{{{ {expr} }}}}"') == [expr], expr
    assert _tainted_refs("x ${{ format('{0}', github.event.issue.title) }}")


def test_allows_numbers_shas_and_trusted_context():
    for expr in (
        "github.event.pull_request.number",
        "github.event.pull_request.head.sha",
        "github.event.pull_request.base.sha",
        "github.event.before",
        "github.sha",
        "github.ref",
        "github.repository",
        "inputs.base",
        "matrix.name",
        "secrets.GITHUB_TOKEN",
    ):
        assert _tainted_refs(f"echo ${{{{ {expr} }}}}") == [], expr
    assert _tainted_refs('echo "$PR_TITLE"') == []


def test_scans_github_script_blocks():
    doc = yaml.safe_load(
        "jobs:\n  j:\n    steps:\n"
        "      - uses: actions/github-script@v7\n"
        "        with:\n          script: |\n            core.info('${{ github.event.issue.title }}')\n"
    )
    bodies = _bodies(doc)
    assert len(bodies) == 1 and _tainted_refs(bodies[0][2])
