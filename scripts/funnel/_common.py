"""Shared helpers for the funnel scripts: stdlib only (plus pyyaml where a script reads a workflow).

Every script prints exactly one final line, `<NAME>: PASS` or `<NAME>: FAIL — <reason>`, and returns
0 or 1. A check that cannot see its input (no changed files, an unparsable table, a gh call that
failed) is a FAIL: a gate that passes on silence proves nothing.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_REPO = "MudwoodLabs/pyrxd"
REQUIRED_CHECKS_FILE = Path("tests") / "test_ci_workflows_check_every_pr_base.py"


def finish(name: str, ok: bool, reason: str = "") -> int:
    """Print the single verdict line and return the exit code."""
    if ok:
        print(f"{name}: PASS")
        return 0
    print(f"{name}: FAIL — {reason}")
    return 1


def guarded(name: str, fn: Callable[[], int]) -> int:
    """Run *fn*; a crash is a FAIL, never a pass and never a traceback with the last line missing."""
    try:
        return fn()
    except SystemExit:
        raise
    except Exception as exc:
        return finish(name, False, f"crashed: {type(exc).__name__}: {str(exc)[:120]}")


def run(args: list[str], cwd: Path | None = None, timeout: int = 600, env: dict[str, str] | None = None):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, check=False, timeout=timeout, env=env)


def git(cwd: Path, *args: str, check: bool = True) -> str:
    proc = run(["git", *args], cwd=cwd)
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed (exit {proc.returncode}): {proc.stderr.strip()[:160]}")
    return proc.stdout


def read_lines(source: str | None) -> list[str]:
    """Non-empty stripped lines from a file path, or from stdin when *source* is None or '-'."""
    text = sys.stdin.read() if source in (None, "-") else Path(source).read_text(encoding="utf-8")
    return [ln.strip() for ln in text.splitlines() if ln.strip()]


def env_text(name: str) -> str:
    return os.environ.get(name, "")


def required_checks(root: Path = ROOT) -> tuple[str, ...]:
    """`_REQUIRED_CHECKS` parsed out of the guard test with ast, so it is never hand-copied."""
    tree = ast.parse((root / REQUIRED_CHECKS_FILE).read_text(encoding="utf-8"))
    for node in tree.body:
        targets = []
        if isinstance(node, ast.Assign):
            targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            targets = [node.target.id]
        if "_REQUIRED_CHECKS" in targets and node.value is not None:
            value = ast.literal_eval(node.value)
            if isinstance(value, tuple) and value and all(isinstance(v, str) for v in value):
                return value
    raise RuntimeError(f"_REQUIRED_CHECKS not found as a non-empty tuple of strings in {REQUIRED_CHECKS_FILE}")


def gh_json_lines(args: list[str]) -> list[str]:
    """Run `gh` and return its non-empty stdout lines; a non-zero exit is an error."""
    proc = run(["gh", *args], timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:2])} failed (exit {proc.returncode}): {proc.stderr.strip()[:160]}")
    return [ln for ln in proc.stdout.splitlines() if ln.strip()]


def repo_slug(explicit: str | None) -> str:
    return explicit or os.environ.get("GITHUB_REPOSITORY") or DEFAULT_REPO


_PLACEHOLDER = re.compile(r"^\s*<.*>\s*$")


def is_placeholder(text: str) -> bool:
    """True for an unfilled template field such as `<requested | not needed: reason>`."""
    return bool(_PLACEHOLDER.match(text)) or text.strip().startswith("<")
