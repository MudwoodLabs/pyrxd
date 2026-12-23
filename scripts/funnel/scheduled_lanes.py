#!/usr/bin/env python3
"""N11: no scheduled lane may have failed its last three completed scheduled runs.

The lanes are every workflow in .github/workflows with a `schedule:` trigger. Reads
`gh api repos/{repo}/actions/workflows/{file}/runs?event=schedule&status=completed`. A lane with
fewer than three completed scheduled runs is reported, not failed; finding no scheduled lane at
all, or no run history for any lane, is a FAIL (a check that saw nothing).

Usage: scheduled_lanes.py [--repo OWNER/NAME] [--workflows DIR] [-n 3]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import ROOT, finish, gh_json_lines, guarded, repo_slug

NAME = "SCHEDULED-LANES"
FAILING = frozenset({"failure", "timed_out", "startup_failure"})


def scheduled_workflows(directory: Path) -> list[str]:
    found = []
    for path in sorted([*directory.glob("*.yml"), *directory.glob("*.yaml")]):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            continue
        on = doc[True] if True in doc else doc.get("on")  # YAML 1.1 reads a bare `on` as True
        if isinstance(on, (dict, list)) and "schedule" in on:
            found.append(path.name)
    return found


def check(slug: str, directory: Path, n: int) -> int:
    lanes = scheduled_workflows(directory)
    if not lanes:
        return finish(NAME, False, f"no workflow with a schedule: trigger found in {directory}")
    red: list[str] = []
    with_history = 0
    for lane in lanes:
        outcomes = gh_json_lines(
            [
                "api",
                f"repos/{slug}/actions/workflows/{lane}/runs?event=schedule&status=completed&per_page={n}",
                "--jq",
                '.workflow_runs[] | (.conclusion // "")',
            ]
        )[:n]
        if outcomes:
            with_history += 1
        if len(outcomes) < n:
            print(f"  {lane}: only {len(outcomes)} completed scheduled run(s); not judged")
            continue
        if all(o in FAILING for o in outcomes):
            red.append(lane)
    if with_history == 0:
        return finish(NAME, False, f"no completed scheduled runs found for any of {len(lanes)} lane(s)")
    if red:
        return finish(NAME, False, f"last {n} scheduled runs all failed: {', '.join(red)}")
    print(f"{len(lanes)} scheduled lane(s) read")
    return finish(NAME, True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo")
    ap.add_argument("--workflows", type=Path, default=ROOT / ".github" / "workflows")
    ap.add_argument("-n", type=int, default=3)
    args = ap.parse_args(argv)
    return guarded(NAME, lambda: check(repo_slug(args.repo), args.workflows, args.n))


if __name__ == "__main__":
    sys.exit(main())
