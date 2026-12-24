"""The `--test-shard K/N` split, shared by tests/conftest.py and tests/test_ci_test_shards.py.

A module of its own so the test can import it without importing conftest a second time (which would
re-run conftest's module-level setup, such as wrapping the assertion counters again).
"""

from __future__ import annotations

import heapq
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

#: Recorded seconds per nodeid, written by scripts/refresh_test_durations.py. It lists only the
#: tests that round to 0.1 s or more, which keeps it a fraction of the size of the whole suite.
DURATIONS_FILE = Path(__file__).with_name("test_durations.json")

#: The weight of a test the file does not list: a fast one, or one added since it was written. In the
#: run the first file came from, the unlisted tests averaged about this.
DEFAULT_SECONDS = 0.005

_SHARD_RE = re.compile(r"([1-9][0-9]*)/([1-9][0-9]*)")


def parse_shard(value: str) -> tuple[int, int]:
    m = _SHARD_RE.fullmatch(value)
    if not m or int(m[1]) > int(m[2]):
        raise pytest.UsageError(f"--test-shard wants K/N with 1 <= K <= N, got {value!r}")
    return int(m[1]), int(m[2])


def load_durations(path: Path = DURATIONS_FILE) -> dict[str, float]:
    """nodeid -> seconds from `path`. A missing, unreadable or malformed file gives `{}`, and an entry
    that is not a number from 0 to a day is dropped. Neither is an error: the durations only steer
    the balance, and `shard_indices` places every test whatever they say."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: float(v) for k, v in data.items() if type(v) in (int, float) and 0 <= v <= 86_400}


def shard_indices(nodeids: Sequence[str], shard: int, shards: int, durations: Mapping[str, float]) -> list[int]:
    """The positions in `nodeids` (the collection, in order) that shard `shard` of `shards` runs.

    Longest first, each test to the shard with the smallest total so far; equal durations go in
    collection order and equal totals to the lowest shard number. A test with no recorded duration
    weighs `DEFAULT_SECONDS`. With no durations at all every test weighs the same,
    which is item i to shard (i mod N) + 1. The result depends only on the arguments, so every job
    and every xdist worker computes the same split."""
    # Whole milliseconds, so totals are exact. The minimum of 1 keeps tests recorded as 0.0 from all
    # landing on whichever shard happens to be lightest.
    weights = [max(1, round(durations.get(n, DEFAULT_SECONDS) * 1000)) for n in nodeids]
    totals = [(0, k) for k in range(1, shards + 1)]
    mine = []
    for i in sorted(range(len(nodeids)), key=lambda i: (-weights[i], i)):
        total, k = totals[0]
        heapq.heapreplace(totals, (total + weights[i], k))
        if k == shard:
            mine.append(i)
    return sorted(mine)


_XDIST_GROUP_SUFFIX = re.compile(r"@[^/:\[\]@]+$")


def strip_xdist_group(nodeid: str) -> str:
    """`path::test@group` -> `path::test`. The gate's collection (no xdist) never has the suffix.

    pytest-xdist 3.9 leaves a test's own nodeid alone and appends `@<xdist_group>` only in the
    scheduler's copy of the collection. One report is built from that copy: the failure xdist writes
    for a test whose worker crashed. This turns it back into the test's id. A `@` inside
    parametrize brackets is left alone."""
    return _XDIST_GROUP_SUFFIX.sub("", nodeid)
