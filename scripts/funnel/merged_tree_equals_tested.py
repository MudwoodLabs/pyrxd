#!/usr/bin/env python3
"""N10: the tree that landed on main is the tree whose checks passed.

For a commit on main: find the merged PR (`gh api repos/{repo}/commits/{sha}/pulls`), compare
`<sha>^{tree}` with `<PR head>^{tree}`, then require every required context named in
tests/test_ci_workflows_check_every_pr_base.py (`_REQUIRED_CHECKS`, parsed, not copied) to have a
successful check run on that PR head. An unknown PR is a FAIL. Needs `gh` and a token that can
read pull requests and checks.

Usage: merged_tree_equals_tested.py [SHA] [--repo OWNER/NAME] [--repo-dir DIR]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import ROOT, finish, gh_json_lines, git, guarded, repo_slug, required_checks, run

NAME = "MERGED-TREE-EQUALS-TESTED"


def tree_of(repo_dir: Path, rev: str) -> str:
    return git(repo_dir, "rev-parse", f"{rev}^{{tree}}").strip()


def check(sha_arg: str, slug: str, repo_dir: Path, root: Path = ROOT) -> int:
    required = required_checks(root)
    sha = git(repo_dir, "rev-parse", f"{sha_arg}^{{commit}}").strip()
    rows = gh_json_lines(
        [
            "api",
            f"repos/{slug}/commits/{sha}/pulls",
            "--jq",
            '.[] | [.number, (.merged_at // ""), .head.sha, .base.ref] | @tsv',
        ]
    )
    merged = [r.split("\t") for r in rows]
    merged = [r for r in merged if len(r) == 4 and r[1] and r[3] == "main"]
    if not merged:
        return finish(NAME, False, f"no merged PR into main is associated with {sha[:10]}")
    if len(merged) > 1:
        return finish(NAME, False, f"{len(merged)} merged PRs claim {sha[:10]}; cannot pick the tested head")
    number, _merged_at, head, _base = merged[0]
    if run(["git", "cat-file", "-e", f"{head}^{{commit}}"], cwd=repo_dir).returncode != 0:
        fetched = run(["git", "fetch", "--quiet", "origin", head], cwd=repo_dir, timeout=300)
        if fetched.returncode != 0:
            return finish(NAME, False, f"PR #{number} head {head[:10]} could not be fetched")
    merged_tree, tested_tree = tree_of(repo_dir, sha), tree_of(repo_dir, head)
    if merged_tree != tested_tree:
        return finish(
            NAME,
            False,
            f"tree of {sha[:10]} ({merged_tree[:10]}) differs from the tree of PR #{number}'s head "
            f"{head[:10]} ({tested_tree[:10]}); the merged result was not what the checks ran on",
        )
    runs = gh_json_lines(
        [
            "api",
            f"repos/{slug}/commits/{head}/check-runs",
            "--paginate",
            "--jq",
            '.check_runs[] | [.name, (.conclusion // "")] | @tsv',
        ]
    )
    outcomes: dict[str, set[str]] = {}
    for row in runs:
        name, _, conclusion = row.partition("\t")
        outcomes.setdefault(name, set()).add(conclusion)
    not_green = [c for c in required if "success" not in outcomes.get(c, set())]
    if not_green:
        return finish(NAME, False, f"PR #{number} head {head[:10]} has no successful run of: {', '.join(not_green)}")
    print(f"PR #{number}: tree {merged_tree[:10]} matches head {head[:10]}; {len(required)} required checks green")
    return finish(NAME, True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("sha", nargs="?", default="HEAD")
    ap.add_argument("--repo")
    ap.add_argument("--repo-dir", type=Path, default=Path.cwd())
    args = ap.parse_args(argv)
    return guarded(NAME, lambda: check(args.sha, repo_slug(args.repo), args.repo_dir))


if __name__ == "__main__":
    sys.exit(main())
