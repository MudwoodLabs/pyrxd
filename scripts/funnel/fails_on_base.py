#!/usr/bin/env python3
"""N6: a PR titled `fix...` must ship a test that fails without the fix.

Test files added or modified between BASE and HEAD are copied (head versions, plus any added
non-test files under tests/ they may need) into a temporary detached worktree of BASE and run
there. PASS only if at least one test FAILED on base (a failure, not an error: a collection error
such as an import of a symbol the fix adds proves nothing) and every test passes on HEAD.
Titles not starting with `fix` are an explicit not-applicable.

Usage: fails_on_base.py BASE HEAD [--repo-dir DIR]   (env PR_TITLE)
"""

from __future__ import annotations

import argparse
import fnmatch
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import env_text, finish, git, guarded, run

NAME = "FAILS-ON-BASE"
PYTEST_TIMEOUT = 1500


@contextmanager
def worktree(repo: Path, sha: str):
    parent = Path(tempfile.mkdtemp(prefix="funnel-wt-"))
    wt = parent / "wt"
    try:
        git(repo, "worktree", "add", "--detach", str(wt), sha)
        yield wt
    finally:
        run(["git", "worktree", "remove", "--force", str(wt)], cwd=repo)
        run(["git", "worktree", "prune"], cwd=repo)
        shutil.rmtree(parent, ignore_errors=True)


def _changed(repo: Path, base: str, head: str, filt: str) -> list[str]:
    out = git(repo, "diff", "--name-only", f"--diff-filter={filt}", base, head, "--", "tests/")
    return [p for p in out.splitlines() if p and "__pycache__" not in p]


def is_test_file(path: str) -> bool:
    return path.startswith("tests/") and path.endswith(".py") and fnmatch.fnmatch(Path(path).name, "test_*.py")


def pytest_command() -> list[str]:
    sibling = Path(sys.executable).parent / "pytest"
    if sibling.is_file():
        return [str(sibling)]
    found = shutil.which("pytest")
    return [found] if found else [sys.executable, "-m", "pytest"]


def run_tests(wt: Path, files: list[str]) -> tuple[dict[str, str], int]:
    """(test id -> 'passed'|'failed'|'error'|'skipped', pytest exit code) for *files* run in *wt*."""
    xml = wt / ".funnel-junit.xml"
    proc = run(
        [*pytest_command(), "-p", "no:cacheprovider", "-o", "addopts=", "-q", f"--junitxml={xml}", *files],
        cwd=wt,
        timeout=PYTEST_TIMEOUT,
    )
    results: dict[str, str] = {}
    if xml.is_file():
        root = ET.parse(xml).getroot()  # noqa: S314 - junit written by our own pytest run
        for i, case in enumerate(root.iter("testcase")):
            tid = f"{case.get('classname', '')}::{case.get('name', '')}"
            if tid in results:
                tid += f"#{i}"
            if case.find("failure") is not None:
                results[tid] = "failed"
            elif case.find("error") is not None:
                results[tid] = "error"
            elif case.find("skipped") is not None:
                results[tid] = "skipped"
            else:
                results[tid] = "passed"
    return results, proc.returncode


def check(base: str, head: str, repo: Path, title: str) -> int:
    if not title.strip():
        return finish(NAME, False, "PR_TITLE is empty; cannot tell whether this is a fix PR")
    if not title.strip().lower().startswith("fix"):
        print(f"{NAME}: PASS (not a fix PR)")  # an explicit not-applicable, not a silent pass
        return 0
    # Judge against the merge base, not the base branch's tip: when main has moved since the PR
    # branched, a two-dot diff against the tip would count main's own new tests as the PR's.
    base = git(repo, "merge-base", base, head).strip()
    tests = [p for p in _changed(repo, base, head, "AM") if is_test_file(p)]
    if not tests:
        return finish(NAME, False, "a fix PR changed no tests/**/test_*.py file")
    helpers = [p for p in _changed(repo, base, head, "A") if not is_test_file(p)]
    with worktree(repo, base) as base_wt:
        for rel in [*tests, *helpers]:
            dest = base_wt / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(_blob(repo, head, rel))
        on_base, base_rc = run_tests(base_wt, tests)
    with worktree(repo, head) as head_wt:
        on_head, head_rc = run_tests(head_wt, tests)
    if not on_head:
        return finish(NAME, False, f"no test results on head (pytest exit {head_rc})")
    bad_head = sorted(t for t, r in on_head.items() if r in ("failed", "error"))
    if bad_head or head_rc != 0:
        return finish(NAME, False, f"{len(bad_head)} test(s) do not pass on head (pytest exit {head_rc})")
    if not any(r == "passed" for r in on_head.values()):
        return finish(NAME, False, "no test passed on head")
    failed = sorted(t for t, r in on_base.items() if r == "failed")
    errored = sum(1 for r in on_base.values() if r == "error")
    if not on_base:
        errored = max(errored, 1)  # a collection error with no junit entry at all
    if not failed:
        return finish(NAME, False, f"no test failed on base; {errored} errored (pytest exit {base_rc})")
    print(f"{len(failed)} test(s) fail on base and pass on head:")
    for tid in failed[:10]:
        print(f"  {tid}")
    return finish(NAME, True)


def _blob(repo: Path, rev: str, rel: str) -> bytes:
    return subprocess.run(["git", "show", f"{rev}:{rel}"], cwd=repo, capture_output=True, check=True).stdout


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("base")
    ap.add_argument("head")
    ap.add_argument("--repo-dir", type=Path, default=Path.cwd())
    args = ap.parse_args(argv)
    return guarded(NAME, lambda: check(args.base, args.head, args.repo_dir, env_text("PR_TITLE")))


if __name__ == "__main__":
    sys.exit(main())
