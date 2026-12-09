#!/usr/bin/env python3
"""N7: a PR that changes `src/` must update CHANGELOG.md, or say why not.

PASS when no `src/` file changed; or CHANGELOG.md changed; or every changed `src/` file is a
checkpoint data file (refreshed by an operator script, never user-facing); or the PR body has
`Changelog: none — <reason>` (separator may be an em dash, en dash, "-" or ":") with a real reason.

Usage: changelog_or_reason.py [CHANGED_FILES|-]   (env PR_BODY)
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import env_text, finish, guarded, is_placeholder, read_lines

NAME = "CHANGELOG-OR-REASON"
#: Checkpoint data refreshed by scripts/refresh_radiant_checkpoints.py (see commit 051814c).
CHECKPOINT_FILES = frozenset({"src/pyrxd/spv/radiant_checkpoints.py"})
_NONE_LINE = re.compile(r"^[ \t]*Changelog:[ \t]*none[ \t]*(?:—|–|-|:)[ \t]*(\S.*)$", re.M | re.I)


def reason_from(body: str) -> str | None:
    for m in _NONE_LINE.finditer(body):
        reason = m.group(1).strip()
        if reason and not is_placeholder(reason):
            return reason
    return None


def check(changed: list[str], body: str) -> int:
    if not changed:
        return finish(NAME, False, "no changed files given")
    src = [f for f in changed if f.startswith("src/")]
    if not src:
        print("no src/ change; nothing to record")
        return finish(NAME, True)
    if "CHANGELOG.md" in changed:
        return finish(NAME, True)
    if all(f in CHECKPOINT_FILES for f in src):
        print("only checkpoint data changed")
        return finish(NAME, True)
    if reason_from(body) is not None:
        return finish(NAME, True)
    return finish(
        NAME,
        False,
        f"{len(src)} src/ file(s) changed, CHANGELOG.md did not, and the body has no `Changelog: none — <reason>` line",
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("changed", nargs="?", help="file listing changed paths (default: stdin)")
    args = ap.parse_args(argv)
    return guarded(NAME, lambda: check(read_lines(args.changed), env_text("PR_BODY")))


if __name__ == "__main__":
    sys.exit(main())
