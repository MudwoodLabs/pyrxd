"""The funnel workflow is advisory except for `commit trailers`, injection-safe, and wired to scripts that exist."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from tests._funnel_support import FUNNEL_DIR, ROOT, load

_WF = ROOT / ".github" / "workflows" / "funnel.yml"


def _doc() -> dict:
    return yaml.safe_load(_WF.read_text(encoding="utf-8"))


def _steps() -> list[tuple[str, dict]]:
    return [(job, step) for job, body in _doc()["jobs"].items() for step in body["steps"]]


def test_no_expression_inside_a_run_block() -> None:
    """PR title, body and refs reach the scripts through `env:` only."""
    runs = [s["run"] for _, s in _steps() if "run" in s]
    assert len(runs) >= 6
    offenders = [r for r in runs if "${{" in r]
    assert not offenders, offenders


def test_review_tier_step_takes_the_author_from_the_event() -> None:
    """N5 exempts Dependabot by PR_AUTHOR, so only that step gets it, and only from the event."""
    holders = [s for _, s in _steps() if "PR_AUTHOR" in s.get("env", {})]
    assert [s["run"].split()[1] for s in holders] == ["scripts/funnel/review_tier.py"]
    assert holders[0]["env"]["PR_AUTHOR"] == "${{ github.event.pull_request.user.login }}"


def test_every_script_the_workflow_runs_exists_and_every_pr_script_is_wired() -> None:
    called = {m for _, s in _steps() for m in re.findall(r"scripts/funnel/(\w+\.py)", s.get("run", ""))}
    assert called, "the workflow runs no funnel script"
    assert all((FUNNEL_DIR / name).is_file() for name in called)
    assert called == {
        "review_tier.py",
        "changelog_or_reason.py",
        "pr_text_leaks.py",
        "commit_trailers.py",
        "fails_on_base.py",
        "merged_tree_equals_tested.py",
    }


def test_pull_request_trigger_has_no_filters_and_jobs_are_not_continue_on_error() -> None:
    doc = _doc()
    pr = doc[True]["pull_request"]
    assert set(pr) == {"types"} and {"edited", "synchronize"} <= set(pr["types"])
    for name, job in doc["jobs"].items():
        assert "continue-on-error" not in job, name
        assert job.get("timeout-minutes"), name
    assert doc["jobs"]["fails-on-base"]["timeout-minutes"] == 30


def test_commit_trailers_is_the_only_required_funnel_job() -> None:
    """The rest are advisory until the maintainer changes branch protection, `_REQUIRED_CHECKS` and the flip script."""
    names = {job.get("name", k) for k, job in _doc()["jobs"].items()}
    assert names & set(load("_common").required_checks(ROOT)) == {"commit trailers"}
    assert "advisory" in Path(_WF).read_text(encoding="utf-8").lower()


def test_commit_trailers_is_the_only_check_in_its_job_and_never_skips_a_pr() -> None:
    """The job is required alone, so no other funnel check may ride along in it. It judges
    closed PRs too: a skipped run counts as passing, on a commit an open PR may share."""
    job = _doc()["jobs"]["commit-trailers"]
    assert job["name"] == "commit trailers"
    scripts = [m for s in job["steps"] for m in re.findall(r"scripts/funnel/(\w+\.py)", s.get("run", ""))]
    assert scripts == ["commit_trailers.py"]
    assert not [s for s in job["steps"] if "if" in s or "continue-on-error" in s]
    assert job["if"] == "github.event_name == 'pull_request'"
    runs = [s["run"] for s in job["steps"] if "run" in s]
    assert runs[0] == 'git fetch --no-tags origin "refs/pull/$PR_NUMBER/head"'
