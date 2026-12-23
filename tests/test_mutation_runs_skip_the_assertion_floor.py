"""Mutation runs switch the assertion floor (tests/conftest.py, N13) off, and nothing else can.

scripts/mutation_test.sh passes `-o enable_assertion_pass_hook=false` and exports
PYRXD_MUTATION_RUN=1: with the hook on, Python 3.12 ran the `transaction` group's tests ~13x slower
(145 s against 11 s, 2026-12-15) and the weekly lane timed out. The audit turns off only when BOTH
are set, so a stray env var or a stray `-o` alone cannot silence it.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_SMALL = "tests/test_compactsize.py"


def _pytest(tmp_path: Path, *opts: str, mutation_env: bool) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "PYRXD_MUTATION_RUN"}
    # A fresh bytecode cache: pytest reuses a rewritten module whatever the hook setting it was
    # written under, so a cache from a normal run would turn the hook back on.
    env["PYTHONPYCACHEPREFIX"] = str(tmp_path / "pycache")
    if mutation_env:
        env["PYRXD_MUTATION_RUN"] = "1"
    exe = str(Path(sys.executable).parent / "pytest")
    return subprocess.run(
        [exe, _SMALL, "-q", "-p", "no:randomly", "-p", "no:cacheprovider", "-o", "addopts=", "--no-cov", *opts],
        cwd=_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )


def test_a_mutation_run_skips_the_floor_and_says_so(tmp_path: Path) -> None:
    r = _pytest(tmp_path, "-o", "enable_assertion_pass_hook=false", mutation_env=True)
    assert r.returncode == 0, r.stdout[-500:]
    assert "ASSERTIONS-RAN: SKIPPED (mutation run" in r.stdout


def test_the_hook_off_without_the_env_var_still_fails(tmp_path: Path) -> None:
    r = _pytest(tmp_path, "-o", "enable_assertion_pass_hook=false", mutation_env=False)
    assert r.returncode == 1, r.stdout[-500:]
    assert "ASSERTION FLOOR" in r.stdout and "passed having run no assertion" in r.stdout
    assert "SKIPPED" not in r.stdout


def test_the_env_var_with_the_hook_on_still_audits(tmp_path: Path) -> None:
    r = _pytest(tmp_path, mutation_env=True)
    assert r.returncode == 0, r.stdout[-500:]
    assert re.search(r"ASSERTIONS-RAN: PASS \(\d+ tests, [1-9]\d* assertions\)", r.stdout), r.stdout[-300:]


def test_the_script_turns_the_hook_off_in_both_commands_and_exports_the_flag() -> None:
    script = (_ROOT / "scripts" / "mutation_test.sh").read_text(encoding="utf-8")
    commands = [line for line in script.splitlines() if "-o addopts=" in line and "--no-cov" in line]
    assert len(commands) == 2, commands  # the clean baseline and cosmic-ray's test-command
    assert all("-o enable_assertion_pass_hook=false" in c for c in commands), commands
    assert re.search(r"^export PYRXD_MUTATION_RUN=1$", script, re.M)
    assert re.search(r'^export PYTHONPYCACHEPREFIX="\$WORK/pycache"$', script, re.M)
