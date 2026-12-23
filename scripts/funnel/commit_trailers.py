#!/usr/bin/env python3
"""N9: every commit in BASE..HEAD carries a DCO `Signed-off-by:` trailer and no Claude co-author line.

One exemption from the sign-off: a merge commit that adds nothing of its own (an empty combined
diff, `git show --cc`), such as GitHub's "Update branch" merge of main into a PR. It authors no
line, and the squash merge drops it. A merge that resolved a conflict by hand has a non-empty
combined diff and still needs the trailer. The co-author rule applies to every commit.

Prints offending short shas only, never message text.

Usage: commit_trailers.py BASE HEAD [--repo-dir DIR]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import finish, git, guarded

NAME = "COMMIT-TRAILERS"
_SIGNED = re.compile(r"^Signed-off-by:[ \t]*\S", re.M | re.I)
_CLAUDE_COAUTHOR = re.compile(r"^Co-Authored-By:.*(claude|anthropic\.com)", re.M | re.I)


def _is_clean_merge(repo: Path, sha: str) -> bool:
    """True for a merge commit whose combined diff is empty: it changes no line its parents lack."""
    parents = git(repo, "rev-list", "--parents", "-n", "1", sha).split()[1:]
    if len(parents) < 2:
        return False
    return git(repo, "show", "--format=", "--cc", sha).strip() == ""


def check(base: str, head: str, repo: Path) -> int:
    raw = git(repo, "log", "--format=%H%x1f%B%x1e", f"{base}..{head}")
    commits = [c.strip("\n") for c in raw.split("\x1e") if c.strip()]
    if not commits:
        return finish(NAME, False, f"no commits in {base[:12]}..{head[:12]}")
    unsigned: list[str] = []
    coauthored: list[str] = []
    clean_merges = 0
    for c in commits:
        sha, _, message = c.partition("\x1f")
        sha = sha.strip()
        if not _SIGNED.search(message):
            if _is_clean_merge(repo, sha):
                clean_merges += 1
            else:
                unsigned.append(sha[:10])
        if _CLAUDE_COAUTHOR.search(message):
            coauthored.append(sha[:10])
    if unsigned or coauthored:
        parts = []
        if unsigned:
            parts.append("no Signed-off-by: " + ", ".join(unsigned))
        if coauthored:
            parts.append("Claude/anthropic Co-Authored-By: " + ", ".join(coauthored))
        return finish(NAME, False, "; ".join(parts))
    note = f" ({clean_merges} clean merge(s) need no sign-off)" if clean_merges else ""
    print(f"{len(commits)} commit(s) checked{note}")
    return finish(NAME, True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("base")
    ap.add_argument("head")
    ap.add_argument("--repo-dir", type=Path, default=Path.cwd())
    args = ap.parse_args(argv)
    return guarded(NAME, lambda: check(args.base, args.head, args.repo_dir))


if __name__ == "__main__":
    sys.exit(main())
