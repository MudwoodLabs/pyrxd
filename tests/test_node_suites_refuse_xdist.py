"""The node-backed suites run on parallel xdist workers only with one module per worker.

The suites that start their own node name it per worker (tests/_xdist_names.py) and run under
``-n --dist loadfile``; plain ``-n`` would spread a module whose tests share state. One that binds
to the operator's node (``XDIST_SERIAL_ONLY``) would share that chain with every worker, so it
cannot run under ``-n`` at all; ``--dist loadgroup`` cannot keep it on one worker, since with
pytest 9.2 and pytest-xdist 3.8 it groups nothing. tests/conftest.py refuses both; these tests pin
the refusals, the honest paths beside them, and that every node-backed module names an opt-in.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tests._node_optins import node_optin_names, serial_only_optin_names

_ROOT = Path(__file__).resolve().parent.parent
#: A fast offline test to run in the subprocesses, from this module (no opt-in needed).
_TARGET = "tests/test_node_suites_refuse_xdist.py::test_the_opt_in_set_is_derived_and_not_empty"


def _run(*extra: str, optin: str | None) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k not in node_optin_names()}
    if optin is not None:
        env[optin] = "1"
    pytest_bin = str(Path(sys.executable).with_name("pytest"))
    args = [pytest_bin, _TARGET, "-o", "addopts=", "-p", "no:cacheprovider", "-q", *extra]
    return subprocess.run(args, cwd=_ROOT, env=env, capture_output=True, text=True, timeout=300)


def test_the_opt_in_set_is_derived_and_not_empty() -> None:
    names = node_optin_names()
    assert "RADIANT_REGTEST" in names
    assert all(re.fullmatch(r"[A-Z][A-Z0-9_]*", n) for n in names)
    # Each name is one a suite actually reads, so a placeholder in prose cannot enter the set
    # (it would refuse `-n` for a variable no test opts in with).
    read = set()
    for path in (_ROOT / "tests").rglob("*.py"):
        read.update(re.findall(r'os\.environ\.get\("([A-Z][A-Z0-9_]*)"\)', path.read_text(encoding="utf-8")))
    assert names <= read, sorted(names - read)


def test_every_node_backed_module_names_a_known_opt_in() -> None:
    """A module that drives docker under the ``integration`` mark must name an opt-in the refusal
    derives; one phrased differently would otherwise run on parallel workers unrefused."""
    names = node_optin_names()
    node_backed = re.compile(r'"docker"|_RegtestNode|pyrxd\.devnet|from pyrxd import devnet')
    checked = []
    for path in sorted((_ROOT / "tests").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "pytest.mark.integration" in text and node_backed.search(text):
            checked.append(path.name)
            assert any(n in text for n in names), f"{path.name} names none of {sorted(names)}"
    assert "test_htlc_regtest_e2e.py" in checked


def test_the_serial_only_set_is_derived_and_excludes_the_per_worker_suites() -> None:
    serial = serial_only_optin_names()
    assert serial == {"XCHAIN_ETH_GLYPH_REAL"}, serial
    assert serial < node_optin_names()


@pytest.mark.parametrize("dist", ["load", "loadfile"])
def test_a_serial_only_opt_in_with_parallel_workers_is_refused(dist: str) -> None:
    r = _run("-n", "2", "--dist", dist, optin="XCHAIN_ETH_GLYPH_REAL")
    assert r.returncode == 4, r.stdout + r.stderr
    assert "XCHAIN_ETH_GLYPH_REAL set with -n/--tx:" in r.stderr


@pytest.mark.parametrize(
    "dist", [[], ["--dist", "load"], ["--dist", "loadgroup"]], ids=["default", "load", "loadgroup"]
)
def test_a_per_worker_opt_in_that_would_spread_a_module_is_refused(dist: list[str]) -> None:
    r = _run("-n", "2", *dist, optin="RADIANT_REGTEST")
    assert r.returncode == 4, r.stdout + r.stderr
    assert "RADIANT_REGTEST set with -n/--tx and --dist load" in r.stderr


def test_tx_workers_without_n_are_refused_the_same_way() -> None:
    r = _run("--tx", "2*popen", "--dist", "load", optin="RADIANT_REGTEST")
    assert r.returncode == 4, r.stdout + r.stderr
    assert "RADIANT_REGTEST set with -n/--tx and --dist load" in r.stderr
    r = _run("--tx", "2*popen", "--dist", "loadfile", optin="XCHAIN_ETH_GLYPH_REAL")
    assert r.returncode == 4, r.stdout + r.stderr
    assert "XCHAIN_ETH_GLYPH_REAL set with -n/--tx:" in r.stderr


@pytest.mark.parametrize("dist", ["loadfile", "loadscope"])
def test_a_per_worker_opt_in_with_one_worker_per_module_still_runs(dist: str) -> None:
    r = _run("-n", "2", "--dist", dist, optin="RADIANT_REGTEST")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "1 passed" in r.stdout


def test_a_serial_only_opt_in_without_workers_still_runs() -> None:
    r = _run(optin="XCHAIN_ETH_GLYPH_REAL")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "1 passed" in r.stdout


def test_parallel_workers_without_an_opt_in_still_run() -> None:
    r = _run("-n", "2", optin=None)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "1 passed" in r.stdout
