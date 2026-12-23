#!/usr/bin/env python3
"""Check that the test shards of one Python version passed and ran the whole suite exactly once.

The gate job `test (<version>)` in `.github/workflows/ci.yml` runs this over the artifacts its
version's shard jobs uploaded. A shard uploads `shard-<version>-<k>/{coverage,ids.txt}` only when
every one of its steps passed, so:

* a shard that failed, was cancelled or was skipped has no directory here, and this refuses;
* the ids each shard reported a result for (`--test-shard-ids`, written at the end of its session)
  must be disjoint, and their union must equal this job's own collection of the same suite
  (`--collect-only --test-shard 1/1`, written by the same option). A test in no shard, in two, or
  selected but never reported, refuses.

Usage::

    python scripts/check_test_shards.py shards/ --shards 3 --python-version 3.12
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path


def read_ids(path: Path) -> list[str]:
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line]


def collect_suite(out: Path) -> list[str]:
    """Collect the suite the way a shard does, with the shard option (as one shard of one)."""
    # The console script, as CI runs it: `python -m pytest` would also put the cwd on sys.path.
    cmd = [
        str(Path(sys.executable).with_name("pytest")),
        "tests/",
        "-o",
        "addopts=",
        "-p",
        "no:cacheprovider",
        "--collect-only",
        "-q",
        "--test-shard",
        "1/1",
        "--test-shard-ids",
        str(out),
    ]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    return read_ids(out)


def check(shard_root: Path, shards: int, version: str, collected: list[str]) -> list[str]:
    """Every problem found, as a sentence; empty when the shards are complete and exact."""
    problems = []
    want = {f"shard-{version}-{k}" for k in range(1, shards + 1)}
    have = {p.name for p in shard_root.iterdir() if p.is_dir()} if shard_root.is_dir() else set()
    mine = {name for name in have if name.startswith(f"shard-{version}-")}
    for name in sorted(want - mine):
        problems.append(f"{name}: no results, so that shard failed, was cancelled or never ran")
    for name in sorted(mine - want):
        problems.append(f"{name}: not one of the {shards} shards this gate expects")
    ran: Counter[str] = Counter()
    for name in sorted(want & mine):
        for part in ("coverage", "ids.txt"):
            if not (shard_root / name / part).is_file():
                problems.append(f"{name}: {part} is missing")
        if (shard_root / name / "ids.txt").is_file():
            ids = read_ids(shard_root / name / "ids.txt")
            if not ids:
                problems.append(f"{name}: ran no tests")
            ran.update(ids)
    if problems:
        return problems
    twice = sorted(i for i, n in ran.items() if n > 1)
    missed = sorted(set(collected) - set(ran))
    extra = sorted(set(ran) - set(collected))
    if not collected:
        problems.append("the suite collected no tests, so there is nothing to compare the shards against")
    for label, ids in (("in more than one shard", twice), ("in no shard", missed), ("not in this collection", extra)):
        if ids:
            problems.append(f"{len(ids)} test(s) {label}, e.g. {ids[:5]}")
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("shard_root", type=Path)
    ap.add_argument("--shards", type=int, required=True)
    ap.add_argument("--python-version", required=True)
    args = ap.parse_args(argv)
    with tempfile.TemporaryDirectory() as tmp:
        collected = collect_suite(Path(tmp) / "all-ids.txt")
    problems = check(args.shard_root, args.shards, args.python_version, collected)
    for problem in problems:
        print(f"::error::{problem}")
    if problems:
        return 1
    print(f"{args.shards} shards of Python {args.python_version} ran {len(collected)} tests, each exactly once")
    return 0


if __name__ == "__main__":
    sys.exit(main())
