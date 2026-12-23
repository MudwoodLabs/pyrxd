"""N6: scripts/funnel/fails_on_base.py, on a throwaway git repo built per test (no network).

The module `calc.py` is buggy at BASE; HEAD fixes it. The script must see the new test FAIL on
base and PASS on head. A test that errors on base (it imports a symbol the fix adds) must not count.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests._funnel_support import commit_all, git, init_repo, load

fob = load("fails_on_base")

PYPROJECT = '[tool.pytest.ini_options]\npythonpath = ["."]\n'
BUGGY = "def add(a, b):\n    return a - b\n"
FIXED = "def add(a, b):\n    return a + b\n"
TEST = "from calc import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n"


def _repo(tmp_path: Path, head_files: dict[str, str], base_files: dict[str, str] | None = None):
    repo = init_repo(tmp_path / "repo")
    base = commit_all(repo, "base", {"pyproject.toml": PYPROJECT, "calc.py": BUGGY, **(base_files or {})})
    head = commit_all(repo, "head", head_files)
    return repo, base, head


def _run(repo, base, head, title, monkeypatch, capsys):
    monkeypatch.setenv("PR_TITLE", title)
    rc = fob.main([base, head, "--repo-dir", str(repo)])
    out = capsys.readouterr().out
    return rc, out.strip().splitlines()[-1], out


def test_honest_fix_fails_on_base_passes_on_head_and_cleans_up(tmp_path, monkeypatch, capsys) -> None:
    repo, base, head = _repo(tmp_path, {"calc.py": FIXED, "tests/test_calc.py": TEST})
    rc, line, out = _run(repo, base, head, "fix: add subtracted", monkeypatch, capsys)
    assert (rc, line) == (0, "FAILS-ON-BASE: PASS")
    assert "test_add" in out
    assert git(repo, "worktree", "list").count("\n") == 0, "a temporary worktree was left behind"


def test_not_a_fix_pr_is_an_explicit_not_applicable(tmp_path, monkeypatch, capsys) -> None:
    repo, base, head = _repo(tmp_path, {"calc.py": FIXED})
    rc, line, _ = _run(repo, base, head, "feat: something", monkeypatch, capsys)
    assert (rc, line) == (0, "FAILS-ON-BASE: PASS (not a fix PR)")


def test_refuses_a_fix_with_a_test_that_passes_on_base(tmp_path, monkeypatch, capsys) -> None:
    passes_anywhere = "def test_nothing():\n    assert True\n"
    repo, base, head = _repo(tmp_path, {"calc.py": FIXED, "tests/test_calc.py": passes_anywhere})
    rc, line, _ = _run(repo, base, head, "fix: x", monkeypatch, capsys)
    assert rc == 1 and line.startswith("FAILS-ON-BASE: FAIL — no test failed on base")


def test_refuses_when_the_test_only_errors_on_base(tmp_path, monkeypatch, capsys) -> None:
    """An import of a symbol the fix adds is a collection ERROR on base, not a failing test."""
    mul_test = "from calc import mul\n\n\ndef test_mul():\n    assert mul(2, 3) == 6\n"
    repo, base, head = _repo(
        tmp_path, {"calc.py": FIXED + "\n\ndef mul(a, b):\n    return a * b\n", "tests/test_mul.py": mul_test}
    )
    rc, line, _ = _run(repo, base, head, "fix: add mul", monkeypatch, capsys)
    assert rc == 1
    assert line == "FAILS-ON-BASE: FAIL — no test failed on base; 1 errored (pytest exit 2)", line


def test_refuses_a_fix_that_changes_no_test(tmp_path, monkeypatch, capsys) -> None:
    repo, base, head = _repo(tmp_path, {"calc.py": FIXED})
    rc, line, _ = _run(repo, base, head, "fix: x", monkeypatch, capsys)
    assert rc == 1 and "changed no tests" in line


def test_refuses_when_a_test_still_fails_on_head(tmp_path, monkeypatch, capsys) -> None:
    repo, base, head = _repo(tmp_path, {"calc.py": BUGGY + "# still broken\n", "tests/test_calc.py": TEST})
    rc, line, _ = _run(repo, base, head, "fix: x", monkeypatch, capsys)
    assert rc == 1 and "do not pass on head" in line


def test_added_fixtures_are_copied_to_base(tmp_path, monkeypatch, capsys) -> None:
    """A new helper under tests/ that the new test needs must be present on base, or the test would
    error there for the wrong reason."""
    helper = "VALUE = 5\n"
    test = "from calc import add\nfrom tests_helper import VALUE\n\n\ndef test_add():\n    assert add(2, 3) == VALUE\n"
    repo, base, head = _repo(
        tmp_path,
        {"calc.py": FIXED, "tests/tests_helper.py": helper, "tests/test_calc.py": test},
        base_files={"conftest.py": "import sys\nsys.path.insert(0, 'tests')\n"},
    )
    rc, line, _ = _run(repo, base, head, "fix: x", monkeypatch, capsys)
    assert (rc, line) == (0, "FAILS-ON-BASE: PASS")


@pytest.mark.parametrize("title", ["", "  "])
def test_empty_title_fails(title, tmp_path, monkeypatch, capsys) -> None:
    repo, base, head = _repo(tmp_path, {"calc.py": FIXED})
    rc, line, _ = _run(repo, base, head, title, monkeypatch, capsys)
    assert rc == 1 and "PR_TITLE is empty" in line
