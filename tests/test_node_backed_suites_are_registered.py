"""Every node-backed test module is registered in the integration workflow, or says it is operator-run.

Enforces CLAUDE.md, "Regtest and node-backed tests": a new node-backed module goes into
`.github/workflows/integration.yml` (and `task test-regtest` if per-push), or its docstring says it
is operator-run and why.

The set is derived, not typed: every `test_*.py` under `tests/` whose AST applies the `integration`
marker (`pytestmark = pytest.mark.integration`, `@pytest.mark.integration`, `marks=...`). The match
is on the attribute chain `pytest.mark.integration`, so `conftest.py` and modules that only mention
the word in a string or docstring (e.g. `test_run_tests_in_chunks.py`) are not in the set.

A module is registered when its path appears in a `run:` command of integration.yml, or in the
`test-regtest` task of pyproject.toml, or its module docstring contains "operator-run".

Also asserted: every module `task test-regtest` names is also named in integration.yml.

What it cannot see: a module named in a workflow `run:` that is in a job gated off by `if:`, or a
node-backed module that never applies the marker (it would then run, and fail, in the unit lane).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import yaml

_ROOT = Path(__file__).resolve().parent.parent
_TESTS = _ROOT / "tests"
_WORKFLOW = _ROOT / ".github" / "workflows" / "integration.yml"
_PYPROJECT = _ROOT / "pyproject.toml"
_MODULE = re.compile(r"tests/(?:[\w./-]*/)?(test_\w+\.py)")

# Node-backed modules in no workflow and not self-declared operator-run. Each is a known gap: the
# list may only shrink (a module registered or marked operator-run must be removed from here).
_UNREGISTERED = {
    "test_dmint_commit_echo_recovery_regtest_e2e.py": "named in CLAUDE.md as in no workflow",
    "test_dmint_deploy_integration.py": "named in CLAUDE.md as in no workflow",
    "test_erc20_leg_fork_integration.py": "named in CLAUDE.md as in no workflow",
    "test_xchain_eth_glyph_real_rxindexer_e2e.py": "needs a real RXinDexer; in no workflow",
}

# `test-regtest` modules missing from integration.yml (none expected).
_REGTEST_NOT_IN_WORKFLOW: dict[str, str] = {}


def _toml_text() -> str:
    return _PYPROJECT.read_text(encoding="utf-8")


def _marks_integration(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "integration"
            and isinstance(node.value, ast.Attribute)
            and node.value.attr == "mark"
            and isinstance(node.value.value, ast.Name)
            and node.value.value.id == "pytest"
        ):
            return True
    return False


def _is_operator_run(tree: ast.Module) -> bool:
    return "operator-run" in (ast.get_docstring(tree) or "").lower()


def _node_backed(root: Path) -> dict[str, ast.Module]:
    found: dict[str, ast.Module] = {}
    for path in sorted(root.rglob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        if _marks_integration(tree):
            found[path.name] = tree
    return found


def _workflow_modules() -> set[str]:
    doc = yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8"))
    names: set[str] = set()
    for job in doc["jobs"].values():
        for step in job.get("steps", []):
            names.update(_MODULE.findall(step.get("run", "")))
    return names


def _regtest_task_modules() -> set[str]:
    for line in _toml_text().splitlines():
        if line.startswith("test-regtest"):
            return set(_MODULE.findall(line))
    raise AssertionError("pyproject.toml has no `test-regtest` task")


def _unregistered(node_backed: dict[str, ast.Module], registered: set[str]) -> set[str]:
    return {n for n, tree in node_backed.items() if n not in registered and not _is_operator_run(tree)}


def test_every_node_backed_module_is_registered_or_pinned():
    node_backed = _node_backed(_TESTS)
    workflow = _workflow_modules()
    registered = workflow | _regtest_task_modules()
    assert len(node_backed) > 10, "derived set is implausibly small"
    assert workflow, "no modules parsed out of integration.yml"
    missing = _unregistered(node_backed, registered)
    new = sorted(missing - set(_UNREGISTERED))
    assert not new, (
        f"node-backed module(s) {new} are in no integration.yml command and do not say 'operator-run' "
        "in the module docstring. Add them to integration.yml (and `task test-regtest` if per-push), "
        "or declare them operator-run and why (CLAUDE.md, Regtest and node-backed tests)."
    )
    stale = sorted(set(_UNREGISTERED) - missing)
    assert not stale, f"{stale} are now registered or operator-run (or gone): remove them from _UNREGISTERED."
    print(f"NODE_BACKED_SUITES_REGISTERED: PASS ({len(node_backed)} modules, {len(_UNREGISTERED)} pinned)")


def test_test_regtest_task_is_a_subset_of_the_workflow():
    task = _regtest_task_modules()
    assert task, "test-regtest names no modules"
    diff = task - _workflow_modules()
    new = sorted(diff - set(_REGTEST_NOT_IN_WORKFLOW))
    assert not new, f"`task test-regtest` runs {new} but integration.yml does not."
    stale = sorted(set(_REGTEST_NOT_IN_WORKFLOW) - diff)
    assert not stale, f"{stale} are now in integration.yml: remove them from _REGTEST_NOT_IN_WORKFLOW."
    for name in task:
        assert (_TESTS / name).exists(), f"test-regtest names a missing module {name}"


def test_detector_honest_and_refusal_cases():
    marked = ast.parse("import pytest\npytestmark = pytest.mark.integration\n")
    deco = ast.parse("import pytest\n@pytest.mark.integration\ndef test_a():\n    pass\n")
    mention = ast.parse('"""the integration marker"""\nX = "pytest.mark.integration"\n')
    assert _marks_integration(marked) and _marks_integration(deco)
    assert not _marks_integration(mention)
    assert _is_operator_run(ast.parse('"""Operator-run: needs a live node."""'))
    assert not _is_operator_run(ast.parse('"""A test."""'))
    assert _unregistered({"test_x.py": marked}, set()) == {"test_x.py"}
    assert _unregistered({"test_x.py": marked}, {"test_x.py"}) == set()
    assert _unregistered({"test_x.py": ast.parse('"""operator-run"""\n')}, set()) == set()
