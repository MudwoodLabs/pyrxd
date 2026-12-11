"""The environment variables that opt a test run into the node-backed (docker) suites.

Derived, never typed: a node-backed module skips unless its opt-in is set, and says so with
``pytest.skip("<NAME> not set (opt-in ...")``. Those suites start and remove containers with fixed
names, so two xdist workers running them would remove each other's live node, and
``--dist loadgroup`` cannot keep them on one worker: with pytest 9.2 and pytest-xdist 3.8 it groups
nothing (xdist renames ``item._nodeid``; pytest 9.2 reads ``item._id``). tests/conftest.py refuses
``-n`` while any of these is set; tests/test_node_suites_refuse_xdist.py pins both halves."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

_TESTS = Path(__file__).resolve().parent
_OPT_IN_SKIP = re.compile(r'pytest\.skip\(f?"([A-Z][A-Z0-9_]*) not set \(opt-in')


def node_optin_names(tests_dir: Path = _TESTS) -> frozenset[str]:
    """Every NAME in a ``pytest.skip("NAME not set (opt-in`` under ``tests_dir``, this module
    excepted: its own docstrings spell the pattern with a placeholder."""
    names: set[str] = set()
    for path in tests_dir.rglob("*.py"):
        if path.resolve() == Path(__file__).resolve():
            continue
        names.update(_OPT_IN_SKIP.findall(path.read_text(encoding="utf-8")))
    return frozenset(names)


def optins_set_in(environ: Mapping[str, str]) -> list[str]:
    """The opt-ins that are set (non-empty, which is what the modules' ``if not ...get(NAME)`` reads)."""
    return sorted(name for name in node_optin_names() if environ.get(name))
