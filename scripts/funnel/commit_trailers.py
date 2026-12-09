#!/usr/bin/env python3
"""N9: every commit in BASE..HEAD carries a DCO `Signed-off-by:` trailer and no Claude co-author line.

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


def check(base: str, head: str, repo: Path) -> int:
    raw = git(repo, "log", "--format=%H%x1f%B%x1e", f"{base}..{head}")
    commits = [c.strip("\n") for c in raw.split("\x1e") if c.strip()]
    if not commits:
        return finish(NAME, False, f"no commits in {base[:12]}..{head[:12]}")
    unsigned: list[str] = []
    coauthored: list[str] = []
    for c in commits:
        sha, _, message = c.partition("\x1f")
        sha = sha.strip()
        if not _SIGNED.search(message):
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
    print(f"{len(commits)} commit(s) checked")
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
