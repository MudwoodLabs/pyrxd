#!/usr/bin/env python3
"""N5: the PR body must declare a review tier at least as high as the one the diff computes.

Tier 2 paths are parsed from the table in `.claude/defensive-profile.md`, so the profile and this
check cannot drift apart: an empty parse, or a listed path that no longer exists, is a FAIL.

Computed tier: 2 if a changed file is under a Tier 2 path; else 1 if a `src/` file changed; else 0.
The body needs `Review tier: <0|1|2>` (value >= computed) and, for tier 2, `Mythos: <text>`.
The one exception: a PR authored by `dependabot[bot]` whose computed tier is 0 passes without a
`Review tier:` line.

Usage: review_tier.py [CHANGED_FILES|-]   (env PR_BODY, PR_AUTHOR)
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import ROOT, env_text, finish, guarded, is_placeholder, read_lines

NAME = "REVIEW-TIER"
PROFILE = Path(".claude") / "defensive-profile.md"
DEPENDABOT = "dependabot[bot]"
_REPO_PREFIXES = ("tests/", "conformance/", "docs/")
_BACKTICKED = re.compile(r"`([^`]+)`")
_PAREN = re.compile(r"\(([^()]*)\)")


def _cell_tokens(cell: str) -> list[str]:
    """Backticked tokens of one cell, in order.

    A token inside parentheses is kept only if it names a file (has an extension) or a directory
    (ends in "/"); it is resolved against the last directory token seen before it in the cell
    (`glyph/` then `payload.py` means glyph/payload.py). A parenthesised bare identifier such as
    `decide` is prose about a function, not a path, and is dropped.
    """
    spans = [(m.start(), m.end()) for m in _PAREN.finditer(cell)]

    def inside(pos: int) -> bool:
        return any(a <= pos < b for a, b in spans)

    out: list[str] = []
    last_dir = ""
    for m in _BACKTICKED.finditer(cell):
        tok = m.group(1).strip()
        if not tok:
            continue
        if inside(m.start()):
            if not (tok.endswith("/") or re.search(r"\.\w+$", tok)):
                continue
            if "/" not in tok.rstrip("/") and last_dir and not tok.startswith(_REPO_PREFIXES):
                tok = last_dir + tok
        out.append(tok)
        if tok.endswith("/") and not tok.startswith(_REPO_PREFIXES):
            last_dir = tok
    return out


def parse_tier2(profile_text: str) -> list[str]:
    """Repo-relative Tier 2 paths from the "Tier 2 paths" table. Entries ending "/" are directories."""
    m = re.search(r"^##\s+Tier 2 paths\s*$(.*?)(?=^##\s|\Z)", profile_text, re.S | re.M)
    if not m:
        return []
    paths: list[str] = []
    for line in m.group(1).splitlines():
        line = line.strip()
        if not line.startswith("|") or set(line) <= set("|- :"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 2 or cells[0].lower() == "component":
            continue
        for tok in _cell_tokens(cells[1]):
            full = tok if tok.startswith(_REPO_PREFIXES) else f"src/pyrxd/{tok}"
            if full not in paths:
                paths.append(full)
    return paths


def is_under(changed: str, tier2_path: str) -> bool:
    return changed.startswith(tier2_path) if tier2_path.endswith("/") else changed == tier2_path


def computed_tier(changed: list[str], tier2: list[str]) -> tuple[int, list[str]]:
    matched = sorted({p for p in tier2 for f in changed if is_under(f, p)})
    if matched:
        return 2, matched
    if any(f.startswith("src/") for f in changed):
        return 1, []
    return 0, []


def declared(body: str) -> tuple[int | None, str | None]:
    tier = re.search(r"^[ \t]*Review tier:[ \t]*([012])\b", body, re.M | re.I)
    mythos = re.search(r"^[ \t]*Mythos:[ \t]*(\S.*)$", body, re.M | re.I)
    myth_text = mythos.group(1).strip() if mythos else None
    if myth_text is not None and is_placeholder(myth_text):
        myth_text = None
    return (int(tier.group(1)) if tier else None), myth_text


def check(changed: list[str], body: str, author: str, root: Path) -> int:
    profile = root / PROFILE
    if not profile.is_file():
        return finish(NAME, False, f"{PROFILE} not found")
    tier2 = parse_tier2(profile.read_text(encoding="utf-8"))
    if not tier2:
        return finish(NAME, False, f"no Tier 2 paths parsed from {PROFILE}")
    missing = [p for p in tier2 if not (root / p).exists()]
    if missing:
        return finish(NAME, False, f"{PROFILE} lists paths that do not exist: {', '.join(missing)}")
    if not changed:
        return finish(NAME, False, "no changed files given")
    tier, matched = computed_tier(changed, tier2)
    print(f"computed tier: {tier}")
    for p in matched:
        print(f"  matched Tier 2 path: {p}")
    value, mythos = declared(body)
    if value is None and tier == 0 and author == DEPENDABOT:
        print(f"exempt: author is {DEPENDABOT} and computed tier is {tier}; no `Review tier:` line needed")
        return finish(NAME, True)
    if value is None:
        return finish(NAME, False, f"computed tier {tier}; the PR body has no `Review tier: <0|1|2>` line")
    if value < tier:
        return finish(NAME, False, f"computed tier {tier} but the body declares {value}")
    if tier == 2 and mythos is None:
        return finish(NAME, False, "tier 2 needs a `Mythos: <requested | not needed: reason>` line")
    return finish(NAME, True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("changed", nargs="?", help="file listing changed paths, one per line (default: stdin)")
    ap.add_argument("--root", type=Path, default=ROOT)
    args = ap.parse_args(argv)
    return guarded(NAME, lambda: check(read_lines(args.changed), env_text("PR_BODY"), env_text("PR_AUTHOR"), args.root))


if __name__ == "__main__":
    sys.exit(main())
