"""The `--test-shard K/N` split, shared by tests/conftest.py and tests/test_ci_test_shards.py.

A module of its own so the test can import it without importing conftest a second time (which would
re-run conftest's module-level setup, such as wrapping the assertion counters again).
"""

from __future__ import annotations

import re

import pytest

_SHARD_RE = re.compile(r"([1-9][0-9]*)/([1-9][0-9]*)")


def parse_shard(value: str) -> tuple[int, int]:
    m = _SHARD_RE.fullmatch(value)
    if not m or int(m[1]) > int(m[2]):
        raise pytest.UsageError(f"--test-shard wants K/N with 1 <= K <= N, got {value!r}")
    return int(m[1]), int(m[2])


def shard_indices(count: int, shard: int, shards: int) -> list[int]:
    """The positions, out of `count` collected items, that shard `shard` of `shards` runs."""
    return list(range(shard - 1, count, shards))
