"""The sharded `test (<version>)` gate in ci.yml must fail whenever a shard did not pass, and the
shards must run every collected test exactly once.

`.github/workflows/ci.yml` splits the suite into `test-shard` jobs (Python version x shard) and
makes `test (<version>)`, the check branch protection requires, a gate over them. Each way the gate
could go green without the whole suite having passed is a property of the workflow's SHAPE or of
the split, and nothing else looks at either:

* the gate lacks `always()`: a failed shard SKIPS it, and a skipped required check is not red;
* the `shard` axis lists fewer shards than `--test-shard K/N` divides by: a slice of the suite
  never runs, and every job that does run is green;
* the gate's count of shard artifacts, or its `needs`, stops covering every shard;
* the split drops or repeats a test.

The split is by recorded duration (tests/test_durations.json); it is tested below as a function and
through the option. The workflow checks read the YAML. The split is checked twice: here, through the real
`--test-shard` option on a real directory of this suite, and at run time by the gate itself
(`scripts/check_test_shards.py`, against the gate's own collection), which is the check that sees
the actual runners. The helper's refusals are tested below with an honest case beside each.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

_ROOT = Path(__file__).resolve().parent.parent
_CI = _ROOT / ".github" / "workflows" / "ci.yml"
sys.path.insert(0, str(_ROOT / "scripts"))
from check_test_shards import check

from tests._test_shards import DEFAULT_SECONDS, load_durations, shard_indices, strip_xdist_group


def _ci() -> dict[str, Any]:
    doc = yaml.safe_load(_CI.read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    return doc


def _shards() -> int:
    return int(_ci()["env"]["TEST_SHARDS"])


def _job(job_id: str) -> dict[str, Any]:
    job = _ci()["jobs"][job_id]
    assert isinstance(job, dict), f"ci.yml has no job {job_id!r}"
    return job


def _step(job_id: str, name_prefix: str) -> dict[str, Any]:
    found = [s for s in _job(job_id)["steps"] if str(s.get("name", "")).startswith(name_prefix)]
    assert len(found) == 1, f"{job_id}: expected one step named {name_prefix!r}..., found {len(found)}"
    return found[0]


def _uses(job_id: str, action: str) -> list[dict[str, Any]]:
    return [s for s in _job(job_id)["steps"] if str(s.get("uses", "")).startswith(f"{action}@")]


# --- the workflow's shape ------------------------------------------------------------------------


def test_the_shard_axis_lists_every_shard_the_split_divides_by() -> None:
    """`--test-shard K/$TEST_SHARDS` with K drawn from the `shard` axis: if the axis lists fewer
    values, the missing slices run nowhere and every job that does run is green."""
    n = _shards()
    assert n >= 1
    matrix = _job("test-shard")["strategy"]["matrix"]
    assert matrix["shard"] == list(range(1, n + 1))
    run = _step("test-shard", "Tests (shard")["run"]
    assert '--test-shard "${{ matrix.shard }}/$TEST_SHARDS"' in run
    assert "--test-shard-ids shard-out/ids.txt" in run


def test_every_gated_version_has_shards_and_every_sharded_version_a_gate() -> None:
    shard_versions = _job("test-shard")["strategy"]["matrix"]["python-version"]
    gate_versions = _job("test")["strategy"]["matrix"]["python-version"]
    assert shard_versions and shard_versions == gate_versions


def test_the_gate_runs_after_every_shard_even_a_failed_one() -> None:
    gate = _job("test")
    needs = gate["needs"] if isinstance(gate["needs"], list) else [gate["needs"]]
    assert "test-shard" in needs, "the gate no longer waits for the shards"
    assert "always()" in str(gate.get("if", "")), (
        "without always() a failed shard SKIPS the gate, and branch protection does not treat a "
        "skipped required check as a failure"
    )
    assert gate["strategy"].get("fail-fast") is False


def test_the_gate_requires_every_shard_of_its_version_and_every_shard_job() -> None:
    gate_check = _step("test", "Every shard passed")["run"]
    assert "scripts/check_test_shards.py shards/" in gate_check
    assert '--shards "$TEST_SHARDS"' in gate_check
    assert '--python-version "${{ matrix.python-version }}"' in gate_check
    (download,) = _uses("test", "actions/download-artifact")
    assert download["with"]["pattern"] == "shard-${{ matrix.python-version }}-*"
    assert download["with"]["path"] == "shards/"
    result = _step("test", "Every shard job of every version succeeded")
    assert result["if"] == "needs.test-shard.result != 'success'"
    assert "exit 1" in result["run"]


def test_a_shard_uploads_its_results_only_when_every_step_passed() -> None:
    """The gate reads a missing artifact as a failed shard. An `if:` on the upload (always(),
    failure()) would hand the gate the results of a shard that failed."""
    (upload,) = _uses("test-shard", "actions/upload-artifact")
    assert "if" not in upload
    assert upload["with"]["name"] == "shard-${{ matrix.python-version }}-${{ matrix.shard }}"
    assert upload["with"]["path"] == "shard-out/"
    assert upload["with"]["if-no-files-found"] == "error"
    for step in _job("test-shard")["steps"]:
        assert "continue-on-error" not in step, f"{step.get('name')}: a failure would still upload"


def test_the_coverage_gates_are_kept() -> None:
    """85% moved from each job to the gate, over the combined data; 100% for pyrxd.security stays
    once per version. A shard covers a slice, so a threshold on one would refuse honest work, and
    leaving the option out is not enough: pytest-cov then applies `fail_under = 85` from
    pyproject.toml to the shard (its slices measured 84.50-84.74%, passing only by rounding)."""
    combined = _step("test", "Combined coverage")["run"]
    assert "coverage combine shards/*/coverage" in combined
    assert "coverage report --fail-under=85" in combined
    security = _step("test-shard", "Security module coverage")
    assert "--cov=pyrxd.security --cov-fail-under=100" in security["run"]
    shard_run = _step("test-shard", "Tests (shard")["run"]
    assert shard_run.count("--cov-fail-under") == 1 and "--cov-fail-under=0" in shard_run


@pytest.mark.parametrize(
    ("name", "condition"),
    [
        ("Security module coverage", "matrix.shard == 1"),
        ("Bandit security scan", "matrix.shard == 1"),
        ("Type check", "matrix.shard == 1"),
        ("check-manifest", "matrix.python-version == '3.12' && matrix.shard == 1"),
    ],
)
def test_the_once_per_version_checks_run_once_per_version(name: str, condition: str) -> None:
    assert _step("test-shard", name)["if"] == condition


# --- the split ------------------------------------------------------------------------------------


@pytest.mark.parametrize("shards", [1, 2, 3, 4, 7])
@pytest.mark.parametrize("count", [0, 1, 2, 3, 10, 23506])
def test_the_split_puts_every_index_in_exactly_one_shard(count: int, shards: int) -> None:
    ids = [f"t{i}" for i in range(count)]
    # Some long, some recorded as 0.0, most ties, and every third test not recorded at all.
    durations = {n: float(i % 5) for i, n in enumerate(ids) if i % 3}
    for recorded in ({}, durations):
        taken = [i for k in range(1, shards + 1) for i in shard_indices(ids, k, shards, recorded)]
        assert sorted(taken) == list(range(count))


def _split(ids: list[str], shards: int, durations: dict[str, float]) -> list[list[str]]:
    return [[ids[i] for i in shard_indices(ids, k, shards, durations)] for k in range(1, shards + 1)]


def test_the_longest_test_goes_first_to_the_lightest_shard() -> None:
    durations = {"a": 3.0, "b": 3.0, "c": 5.0, "d": 4.0, "e": 3.0}
    # c (5) to shard 1, d (4) to shard 2, then a, b, e in collection order to whichever is lighter.
    assert _split(list("abcde"), 2, durations) == [["b", "c"], ["a", "d", "e"]]


def test_a_test_with_no_recorded_duration_weighs_the_default() -> None:
    known = {"a": 3 * DEFAULT_SECONDS}
    ids = ["a", "new1", "new2", "new3", "new4", "new5"]
    spelled_out = {**known, **dict.fromkeys(ids[1:], DEFAULT_SECONDS)}
    # `a` weighs as much as three unlisted tests, so its shard gets one of them to the other's four.
    assert _split(ids, 2, known) == _split(ids, 2, spelled_out) == [["a", "new4"], ["new1", "new2", "new3", "new5"]]


def test_the_split_does_not_depend_on_hash_or_dict_order() -> None:
    """Every shard job and xdist worker is its own process with its own string hashing."""
    ids = [f"tests/t.py::test_{i}" for i in range(60)]
    durations = {n: float(i % 2) for i, n in enumerate(ids)}
    assert _split(ids, 3, durations) == _split(ids, 3, dict(reversed(durations.items())))
    code = (
        "import json, sys\n"
        "from tests._test_shards import shard_indices\n"
        "ids, durations = json.load(sys.stdin)\n"
        "print(json.dumps([shard_indices(ids, k, 3, durations) for k in (1, 2, 3)]))\n"
    )
    seen = set()
    for seed in ("1", "2", "3"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        r = subprocess.run(
            [sys.executable, "-c", code],
            input=json.dumps([ids, durations]),
            cwd=_ROOT,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        seen.add(r.stdout)
    assert len(seen) == 1, "two processes split the same collection differently"


@pytest.mark.parametrize(
    "content",
    [
        None,
        b"",
        b"{",
        b"\xff\xfe",
        b"[1, 2]",
        b"null",
        b"[" * 100_000,
        b'{"t0": "3", "t1": -1, "t2": NaN, "t3": Infinity, "t4": true, "t5": null}',
    ],
    ids=["missing", "empty", "truncated", "not-utf8", "list", "null", "too-deep", "bad-values"],
)
def test_a_durations_file_with_nothing_usable_still_splits_everything(content: bytes | None, tmp_path: Path) -> None:
    path = tmp_path / "durations.json"
    if content is not None:
        path.write_bytes(content)
    durations = load_durations(path)
    assert durations == {}
    ids = [f"t{i}" for i in range(8)]
    assert [shard_indices(ids, k, 3, durations) for k in (1, 2, 3)] == [[0, 3, 6], [1, 4, 7], [2, 5]]


def test_a_bad_entry_costs_only_itself(tmp_path: Path) -> None:
    path = tmp_path / "durations.json"
    path.write_text('{"a": 2.5, "b": "x", "c": 0}', encoding="utf-8")
    assert load_durations(path) == {"a": 2.5, "c": 0.0}


def test_the_committed_durations_balance_the_shards() -> None:
    """Over the recorded tests themselves: CI's own times differ, and a stale file costs balance
    only, so this says the split uses what is recorded, not that the jobs finish together."""
    durations = load_durations()
    assert len(durations) > 1000, "tests/test_durations.json is missing or nearly empty"
    totals = [sum(durations[n] for n in part) for part in _split(sorted(durations), _shards(), durations)]
    mean = sum(totals) / len(totals)
    assert max(totals) <= 1.02 * mean, f"shard totals {totals}"


def _collect(*extra: str, ids: Path) -> list[str]:
    pytest_bin = str(Path(sys.executable).with_name("pytest"))
    args = [pytest_bin, "tests/security/", "-o", "addopts=", "-p", "no:cacheprovider", "--collect-only", "-q"]
    subprocess.run([*args, *extra, "--test-shard-ids", str(ids)], cwd=_ROOT, check=True, capture_output=True)
    return [line for line in ids.read_text(encoding="utf-8").splitlines() if line]


def test_the_shard_option_partitions_a_real_collection(tmp_path: Path) -> None:
    """Through the CLI option CI passes, on a real directory of this suite."""
    n = _shards()
    whole = _collect("--test-shard", "1/1", ids=tmp_path / "all.txt")
    parts = [_collect("--test-shard", f"{k}/{n}", ids=tmp_path / f"{k}.txt") for k in range(1, n + 1)]
    assert len(whole) > n, "the directory collected too few tests to show a split"
    assert all(parts), "a shard got no tests"
    union = [i for part in parts for i in part]
    assert len(union) == len(set(union)), "a test is in more than one shard"
    assert set(union) == set(whole)
    # The option splits by the committed durations, not by some other rule.
    assert parts == _split(whole, n, load_durations())


@pytest.mark.parametrize("dist", [["-n", "2"], ["-p", "no:xdist"]], ids=["xdist", "no-xdist"])
def test_a_shard_that_runs_writes_what_reported_and_the_shards_cover_the_file(dist: list[str], tmp_path: Path) -> None:
    """Outside --collect-only the ids are the tests that REPORTED, written at session end by the
    controller (or the only process), so a test that was selected but never ran is missing."""
    pytest_bin = str(Path(sys.executable).with_name("pytest"))
    target = "tests/test_compactsize.py"
    base = [pytest_bin, target, "-o", "addopts=", "-p", "no:cacheprovider", "-q", *dist]
    n = _shards()
    whole = tmp_path / "all.txt"
    subprocess.run(
        [*base, "--collect-only", "--test-shard", "1/1", "--test-shard-ids", str(whole)], cwd=_ROOT, check=True
    )
    ran: list[str] = []
    for k in range(1, n + 1):
        ids = tmp_path / f"{k}.txt"
        subprocess.run([*base, "--test-shard", f"{k}/{n}", "--test-shard-ids", str(ids)], cwd=_ROOT, check=True)
        ran += [line for line in ids.read_text(encoding="utf-8").splitlines() if line]
    expected = [line for line in whole.read_text(encoding="utf-8").splitlines() if line]
    assert len(expected) > n
    assert sorted(ran) == sorted(expected)


@pytest.mark.parametrize("dist", [["-n", "2"], ["-p", "no:xdist"]], ids=["xdist", "no-xdist"])
def test_a_shard_that_stops_early_and_green_leaves_its_unrun_tests_out(dist: list[str], tmp_path: Path) -> None:
    """The case writing what REPORTED exists for: a selected test that never reports. Without
    xdist, `pytest.exit(returncode=0)` ends the session GREEN with tests unrun; under xdist the
    same stop crashes the controller (rc 3), which the shard's exit code already catches. Either
    way the unrun ids must be missing. Writing what was SELECTED (the behaviour before) lists
    them all, and this fails for both."""
    (tmp_path / "stop_early.py").write_text(
        "import pytest\n\n\n"
        "def pytest_runtest_teardown(item):\n"
        "    if item.config.getoption('--test-shard') and item.name.startswith('test_'):\n"
        "        pytest.exit('stopping after one test', returncode=0)\n",
        encoding="utf-8",
    )
    pytest_bin = str(Path(sys.executable).with_name("pytest"))
    target = "tests/test_compactsize.py"
    base = [pytest_bin, target, "-o", "addopts=", "-p", "no:cacheprovider", "-q", *dist]
    selected, ran = tmp_path / "selected.txt", tmp_path / "ran.txt"
    subprocess.run(
        [*base, "--collect-only", "--test-shard", "1/1", "--test-shard-ids", str(selected)], cwd=_ROOT, check=True
    )
    # No trailing separator when PYTHONPATH is unset: an empty entry would put the cwd on sys.path.
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [str(tmp_path), os.environ.get("PYTHONPATH")]))}
    r = subprocess.run(
        [*base, "-p", "stop_early", "--test-shard", "1/1", "--test-shard-ids", str(ran)], cwd=_ROOT, env=env
    )
    wanted = [line for line in selected.read_text(encoding="utf-8").splitlines() if line]
    got = [line for line in ran.read_text(encoding="utf-8").splitlines() if line] if ran.exists() else []
    assert len(wanted) > 5
    assert len(got) < len(wanted), f"rc={r.returncode}: every selected test is listed, though the session stopped early"
    assert set(got) < set(wanted)


@pytest.mark.parametrize(
    ("nodeid", "expected"),
    [
        ("tests/a.py::test_x@regtest", "tests/a.py::test_x"),
        ("tests/a.py::C::test_x[p-1]@regtest", "tests/a.py::C::test_x[p-1]"),
        ("tests/a.py::test_x[user@host]", "tests/a.py::test_x[user@host]"),
        ("tests/a.py::test_x", "tests/a.py::test_x"),
    ],
)
def test_an_xdist_group_suffix_is_stripped_and_nothing_else(nodeid: str, expected: str) -> None:
    assert strip_xdist_group(nodeid) == expected


@pytest.mark.parametrize("bad", ["0/3", "4/3", "3", "1/0", "a/b", "1/3/5"])
def test_a_malformed_shard_is_refused(bad: str, tmp_path: Path) -> None:
    pytest_bin = str(Path(sys.executable).with_name("pytest"))
    args = [pytest_bin, "tests/security/", "-o", "addopts=", "-p", "no:cacheprovider", "--collect-only", "-q"]
    r = subprocess.run([*args, "--test-shard", bad], cwd=_ROOT, capture_output=True, text=True)
    assert r.returncode == pytest.ExitCode.USAGE_ERROR
    assert "--test-shard wants K/N" in r.stderr


# --- the gate's helper ----------------------------------------------------------------------------

_SUITE = [f"tests/test_x.py::test_{i}" for i in range(7)]


def _write_shards(root: Path, version: str, parts: dict[int, list[str]]) -> Path:
    for k, ids in parts.items():
        d = root / f"shard-{version}-{k}"
        d.mkdir(parents=True)
        (d / "coverage").write_bytes(b"")
        (d / "ids.txt").write_text("".join(f"{i}\n" for i in ids), encoding="utf-8")
    return root


def _honest(n: int = 3) -> dict[int, list[str]]:
    return dict(enumerate(_split(_SUITE, n, {}), start=1))


def test_complete_exact_shards_pass(tmp_path: Path) -> None:
    root = _write_shards(tmp_path, "3.12", _honest())
    _write_shards(tmp_path, "3.10", {1: ["tests/test_other.py::test_y"]})  # another version's: ignored
    assert check(root, 3, "3.12", _SUITE) == []


def test_a_missing_shard_is_refused(tmp_path: Path) -> None:
    parts = _honest()
    del parts[2]
    problems = check(_write_shards(tmp_path, "3.12", parts), 3, "3.12", _SUITE)
    assert any(p.startswith("shard-3.12-2: no results") for p in problems), problems


def test_no_shards_at_all_is_refused(tmp_path: Path) -> None:
    assert check(tmp_path / "absent", 3, "3.12", _SUITE)


def test_a_test_in_no_shard_is_refused(tmp_path: Path) -> None:
    parts = _honest()
    parts[3] = parts[3][1:]
    problems = check(_write_shards(tmp_path, "3.12", parts), 3, "3.12", _SUITE)
    assert any("in no shard" in p for p in problems), problems


def test_a_test_in_two_shards_is_refused(tmp_path: Path) -> None:
    parts = _honest()
    parts[1].append(parts[2][0])
    problems = check(_write_shards(tmp_path, "3.12", parts), 3, "3.12", _SUITE)
    assert any("in more than one shard" in p for p in problems), problems


def test_a_shard_that_ran_nothing_or_lost_its_coverage_is_refused(tmp_path: Path) -> None:
    parts = _honest()
    parts[2] = []
    root = _write_shards(tmp_path, "3.12", parts)
    (root / "shard-3.12-3" / "coverage").unlink()
    problems = check(root, 3, "3.12", _SUITE)
    assert "shard-3.12-2: ran no tests" in problems
    assert "shard-3.12-3: coverage is missing" in problems


def test_an_empty_collection_is_refused(tmp_path: Path) -> None:
    problems = check(_write_shards(tmp_path, "3.12", _honest()), 3, "3.12", [])
    assert any("collected no tests" in p for p in problems), problems
