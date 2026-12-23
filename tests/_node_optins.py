"""The environment variables that opt a test run into the node-backed (docker) suites.

Derived, never typed: a node-backed module skips unless its opt-in is set, and says so with
``pytest.skip("<NAME> not set (opt-in ...")``. Those suites start and remove containers by name.
Each name is suffixed per xdist worker (tests/_xdist_names.py), so they run under ``-n``; nothing
else would keep them apart, since ``--dist loadgroup`` groups nothing with pytest 9.2 and
pytest-xdist 3.8 (xdist renames ``item._nodeid``; pytest 9.2 reads ``item._id``).

Under ``-n`` they need ``--dist loadfile`` (or ``loadscope``): a module's tests share its node and
some read what an earlier test left in a module fixture, so a module must stay on one worker.
Plain ``-n`` spreads it (measured: two tests in test_glyph_timelock_regtest_e2e.py failed), and
tests/conftest.py refuses that.

The exception is a module that binds to a node it did not start, one chain named by the operator.
It declares ``XDIST_SERIAL_ONLY = "<reason>"``, and tests/conftest.py refuses ``-n`` while its
opt-in is set. tests/test_node_suites_refuse_xdist.py and
tests/test_node_suites_name_containers_per_worker.py pin both halves."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

_TESTS = Path(__file__).resolve().parent
_OPT_IN_SKIP = re.compile(r'pytest\.skip\(f?"([A-Z][A-Z0-9_]*) not set \(opt-in')
_SERIAL_ONLY = re.compile(r"^XDIST_SERIAL_ONLY = ", re.MULTILINE)


def node_optin_names(tests_dir: Path = _TESTS) -> frozenset[str]:
    """Every NAME in a ``pytest.skip("NAME not set (opt-in`` under ``tests_dir``, this module
    excepted: its own docstrings spell the pattern with a placeholder."""
    names: set[str] = set()
    for path in tests_dir.rglob("*.py"):
        if path.resolve() == Path(__file__).resolve():
            continue
        names.update(_OPT_IN_SKIP.findall(path.read_text(encoding="utf-8")))
    return frozenset(names)


def serial_only_modules(tests_dir: Path = _TESTS) -> frozenset[str]:
    """The modules (``tests/...`` paths) that declare ``XDIST_SERIAL_ONLY`` at top level."""
    return frozenset(
        path.relative_to(tests_dir.parent).as_posix()
        for path in tests_dir.rglob("*.py")
        if _SERIAL_ONLY.search(path.read_text(encoding="utf-8"))
    )


def serial_only_optin_names(tests_dir: Path = _TESTS) -> frozenset[str]:
    """The opt-ins named by a module that declares ``XDIST_SERIAL_ONLY``."""
    names: set[str] = set()
    for module in serial_only_modules(tests_dir):
        names.update(_OPT_IN_SKIP.findall((tests_dir.parent / module).read_text(encoding="utf-8")))
    return frozenset(names)


def optins_set_in(environ: Mapping[str, str]) -> list[str]:
    """The opt-ins that are set (non-empty, which is what the modules' ``if not ...get(NAME)`` reads)."""
    return sorted(name for name in node_optin_names() if environ.get(name))


def serial_only_optins_set_in(environ: Mapping[str, str]) -> list[str]:
    """The serial-only opt-ins that are set (non-empty, which is what the modules'
    ``if not ...get(NAME)`` reads)."""
    return sorted(name for name in serial_only_optin_names() if environ.get(name))
