#!/usr/bin/env python3
"""N12: live branch protection equals the reviewed pin.

Compares the required contexts GitHub reports for main with `_REQUIRED_CHECKS` in
tests/test_ci_workflows_check_every_pr_base.py and with the contexts in scripts/post-public-flip.sh.
Agent-run only: reading protection needs an admin token, so no workflow runs it.

Usage: protection_matches_pin.py [--repo OWNER/NAME] [--root DIR]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import ROOT, finish, gh_json_lines, guarded, repo_slug, required_checks

NAME = "PROTECTION-MATCHES-PIN"
FLIP_SCRIPT = Path("scripts") / "post-public-flip.sh"
_CONTEXT = re.compile(r'"context"\s*:\s*"([^"]+)"')


def script_contexts(root: Path) -> list[str]:
    return _CONTEXT.findall((root / FLIP_SCRIPT).read_text(encoding="utf-8"))


def check(slug: str, root: Path) -> int:
    pin = set(required_checks(root))
    script = set(script_contexts(root))
    live_raw = "\n".join(
        gh_json_lines(["api", f"repos/{slug}/branches/main/protection", "--jq", ".required_status_checks.contexts"])
    )
    live_val = json.loads(live_raw) if live_raw else None
    if not isinstance(live_val, list) or not live_val:
        return finish(NAME, False, "GitHub reported no required contexts for main")
    live = set(live_val)
    if not script:
        return finish(NAME, False, f"no contexts parsed from {FLIP_SCRIPT}")
    problems = []
    for label, other in (("_REQUIRED_CHECKS", pin), (str(FLIP_SCRIPT), script)):
        if live - other:
            problems.append(f"live has, {label} lacks: {sorted(live - other)}")
        if other - live:
            problems.append(f"{label} has, live lacks: {sorted(other - live)}")
    if problems:
        return finish(NAME, False, "; ".join(problems))
    print(f"{len(live)} contexts: live == _REQUIRED_CHECKS == {FLIP_SCRIPT}")
    return finish(NAME, True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo")
    ap.add_argument("--root", type=Path, default=ROOT)
    args = ap.parse_args(argv)
    return guarded(NAME, lambda: check(repo_slug(args.repo), args.root))


if __name__ == "__main__":
    sys.exit(main())
