#   ---------------------------------------------------------------------------------
#   Copyright (c) Microsoft Corporation. All rights reserved.
#   Licensed under the MIT License. See LICENSE in project root for information.
#   ---------------------------------------------------------------------------------
"""
This is a configuration file for pytest containing customizations and fixtures.

In VSCode, Code Coverage is recorded in config.xml. Delete this file to reset reporting.
"""

from __future__ import annotations

import os
import pathlib
import re
import sys

import pytest

# Make ``from tests.X import ...`` resolvable for the integration e2e files that share helpers
# across test modules. pytest's console-script entrypoint only puts ``src`` on sys.path (pyproject
# ``pythonpath=["src"]``) and there is no ``tests/__init__.py``, so without this those modules fail
# to COLLECT under plain ``pytest`` (even though they are deselected as integration) — only
# ``python -m pytest`` worked, because it adds the CWD. conftest is imported before any test module,
# so adding the repo root here fixes collection for the whole suite regardless of file order.
_REPO_ROOT = str(pathlib.Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

# Hypothesis profiles for fuzz tests. The default `max_examples` is set per
# test (via @settings) and aimed at fast CI feedback. The "deep" profile
# overrides every test globally for a thorough one-off run — selected with
# HYPOTHESIS_PROFILE=deep (used by scripts/fuzz_deep.sh).
#
# Profile values:
#   ci       — CI default; no override (per-test settings win).
#   deep     — overnight run: 25_000 examples, no deadline.
#   overnight — extreme: 250_000 examples, no deadline. Hours per file.
try:
    from hypothesis import HealthCheck, settings
    from hypothesis.database import DirectoryBasedExampleDatabase

    # COMMITTED example database (tests/.hypothesis-corpus/) so a shrunk counterexample found by any
    # fuzz test PERSISTS and is replayed on every future run until fixed. The default .hypothesis/ dir is
    # gitignored and ephemeral on CI runners, so found failures were silently discarded (audit follow-up).
    # A developer who reproduces a failure commits the corpus entry; it then regresses until the
    # test is RENAMED. Entries are keyed by `_hash(function_digest(test))` and function_digest
    # includes the name, so a rename orphans them silently while the files remain (measured: a
    # body edit does NOT orphan; a rename does). Detecting an orphan from outside Hypothesis is
    # HARDER THAN IT LOOKS and an earlier attempt here got it wrong — see the README in the corpus
    # directory. NOT gitignored (the ignore
    # is `.hypothesis/`, a different name).
    _corpus = DirectoryBasedExampleDatabase(os.path.join(os.path.dirname(__file__), ".hypothesis-corpus"))

    # ci: keep random exploration but replay the committed corpus first, so a previously-found
    # counterexample regresses on every run. (Hypothesis makes derandomize and a database mutually
    # exclusive — derandomize implies database=None — and the persistent corpus is the load-bearing half.)
    settings.register_profile("ci", database=_corpus)
    settings.register_profile(
        "deep",
        max_examples=25_000,
        deadline=None,
        database=_corpus,
        suppress_health_check=[HealthCheck.too_slow, HealthCheck.large_base_example],
    )
    settings.register_profile(
        "overnight",
        max_examples=250_000,
        deadline=None,
        database=_corpus,
        suppress_health_check=[HealthCheck.too_slow, HealthCheck.large_base_example],
    )
    settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "ci"))
except ImportError:
    # Hypothesis not installed — non-fuzz tests should still run.
    pass


# NOTE: there is deliberately no auto-marking hook here.
#
# This used to be:
#
#     def pytest_collection_modifyitems(items):
#         for item in items:
#             if "_int_" in item.nodeid:
#                 item.add_marker(pytest.mark.integration)
#
# ``"_int_"`` is a substring, not a word, so it matched any test whose name contained
# ``..._int_...`` — ``test_finite_int_refuses...``, ``test_nonneg_int_accepts...``,
# ``test_encode_int_zero_is_op_0``, ``test_reader_var_int_fd``, and so on. The default
# ``-m 'not integration'`` in ``pyproject.toml`` then dropped every one of them from
# every run: 55 pure-offline unit tests that had never executed in CI, including most of
# ``tests/network/test_guards.py`` — the hostile-server coercions whose whole job is to
# fail closed on an attacker-supplied number.
#
# It also never marked anything it was meant to: ``test_integration_*`` contains
# ``_integration_``, which does NOT contain ``_int_``. Every real integration module
# carries an explicit module-level ``pytestmark = pytest.mark.integration`` instead, so
# nothing depended on this hook. Deselection count with it: 193; without: 138.
#
# If a marker is ever needed by name again, match a whole path/name component — never a
# bare substring of an identifier.


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config, items):
    """Put every test already marked ``integration`` in one xdist group.

    This marks nothing new (see the note above). Under ``--dist loadgroup`` it keeps those tests on
    one worker (pytest-xdist 3.9, pinned in pyproject.toml). It does not replace per-worker
    container names (tests/_xdist_names.py): ``pytest_configure`` below still refuses ``loadgroup``
    for the node-backed suites, and refuses ``-n`` altogether for a suite bound to a node it did not
    start (tests/_node_optins.py). Without xdist nothing is marked (the marker would be unknown).
    ``tryfirst`` runs this before the other collection hooks; xdist itself reads the marks after all
    of them, in ``pytest_collection_finish``."""
    if not config.pluginmanager.hasplugin("xdist"):
        return
    for item in items:
        if item.get_closest_marker("integration") is not None:
            item.add_marker(pytest.mark.xdist_group("regtest"))


# ---------------------------------------------------------------------------------
# Sharding: `--test-shard K/N` runs the K-th of N slices of whatever was collected.
#
# CI (.github/workflows/ci.yml) runs the suite as N shard jobs per Python version and a gate job,
# named `test (<version>)`, that combines their coverage. The split balances the shards by recorded
# duration (tests/test_durations.json), test by test, so the parametrizations of one slow test can
# land in different shards. It is computed from the collected nodeids and that file alone
# (tests/_test_shards.py, shard_indices). Every shard collects the WHOLE suite and then deselects,
# which is what lets two things stay exact:
#   * the gate compares the union of the ids each shard REPORTED a result for (`--test-shard-ids`)
#     against its own unsharded collection, so a test in no shard, in two, or selected but never
#     reported fails the run. That is defence in depth: in CI's xdist runs every early stop seen
#     so far also exits non-zero, and a non-zero shard never uploads. Without xdist a
#     `pytest.exit(returncode=0)` exits green with tests unrun, and only this check sees it;
#   * the assertion audit below checks every pin in tests/expected_assertionless.py against the
#     full collection, not just this shard's slice, so a deleted pinned test still fails.
# Guarded by tests/test_ci_test_shards.py.
# ---------------------------------------------------------------------------------

#: function keys of every collected test, before the shard deselected any; filled on the controller.
_collected_funcs: set[str] = set()


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("pyrxd sharding")
    group.addoption("--test-shard", default=None, metavar="K/N", help="run only the K-th of N slices (1-based)")
    group.addoption(
        "--test-shard-ids",
        default=None,
        metavar="PATH",
        help="write the ids that reported a result (under --collect-only: the ids selected)",
    )


class _ShardSelection:
    def __init__(self, shard: int, shards: int, ids_path: str | None) -> None:
        self.shard, self.shards, self.ids_path = shard, shards, ids_path
        self.reported: set[str] = set()

    # trylast: slice the final list, after every other plugin has deselected or reordered.
    @pytest.hookimpl(trylast=True)
    def pytest_collection_modifyitems(self, config: pytest.Config, items: list[pytest.Item]) -> None:
        funcs = sorted({_function_key(item.nodeid) for item in items})
        worker = getattr(config, "workerinput", None)
        if worker is None:
            _collected_funcs.update(funcs)
        else:
            config.workeroutput["pyrxd_collected_funcs"] = funcs  # type: ignore[attr-defined]
        from tests._test_shards import load_durations, shard_indices

        keep = set(shard_indices([item.nodeid for item in items], self.shard, self.shards, load_durations()))
        selected = [item for i, item in enumerate(items) if i in keep]
        config.hook.pytest_deselected(items=[item for i, item in enumerate(items) if i not in keep])
        items[:] = selected
        # Under --collect-only nothing runs, so the ids are what was selected (the gate's reference
        # collection is written this way). Otherwise pytest_sessionfinish writes what REPORTED.
        if self.ids_path and config.option.collectonly and worker is None:
            pathlib.Path(self.ids_path).write_text("".join(f"{item.nodeid}\n" for item in selected), encoding="utf-8")

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        from tests._test_shards import strip_xdist_group

        self.reported.add(strip_xdist_group(report.nodeid))

    def pytest_sessionfinish(self, session: pytest.Session) -> None:
        # The controller (or the only process) has every test's reports; a worker has only its own.
        if self.ids_path and not session.config.option.collectonly and not hasattr(session.config, "workerinput"):
            pathlib.Path(self.ids_path).write_text("".join(f"{n}\n" for n in sorted(self.reported)), encoding="utf-8")


def pytest_configure(config: pytest.Config) -> None:
    # The node-backed suites name their node per worker (tests/_xdist_names.py), but a module's tests
    # share that node and some read what an earlier test left behind, so a module must stay on one
    # worker: `--dist loadfile` or `loadscope`. `load` spreads it. `loadgroup` is refused too: it
    # keeps together only tests carrying an `xdist_group` mark, and this guard does not rely on every
    # node-backed module carrying one. A suite bound to a node it did not start (XDIST_SERIAL_ONLY)
    # shares that chain with every worker and cannot run under -n at all. Refuse before any worker
    # starts, for both of xdist's ways to start workers: `-n N` and `--tx` specs (which run without
    # `-n`).
    parallel = getattr(config.option, "numprocesses", None) or getattr(config.option, "tx", None)
    if parallel and not hasattr(config, "workerinput"):
        from tests._node_optins import optins_set_in, serial_only_optins_set_in

        if optin := serial_only_optins_set_in(os.environ):
            raise pytest.UsageError(
                f"{', '.join(optin)} set with -n/--tx: that suite binds to one node it did not start, "
                "which parallel workers would share. Run it without -n or unset the variable."
            )
        dist = getattr(config.option, "dist", "no")
        if (optin := optins_set_in(os.environ)) and dist not in ("loadfile", "loadscope"):
            raise pytest.UsageError(
                f"{', '.join(optin)} set with -n/--tx and --dist {dist}: a node-backed module's tests share "
                "state and must stay on one worker. Add --dist loadfile."
            )
    value = config.getoption("--test-shard")
    if value is not None:
        from tests._test_shards import parse_shard

        config.pluginmanager.register(_ShardSelection(*parse_shard(value), config.getoption("--test-shard-ids")))


@pytest.hookimpl(optionalhook=True)
def pytest_testnodedown(node, error) -> None:
    _collected_funcs.update(getattr(node, "workeroutput", {}).get("pyrxd_collected_funcs", ()))


@pytest.fixture
def unit_test_mocks(monkeypatch: None):
    """Include Mocks here to execute all commands offline and fast."""
    pass


#: How long after the newest shipped checkpoint the pinned horizon clock may read.
_PINNED_HORIZON_AGE_S = 86_400


@pytest.fixture(autouse=True)
def _pin_the_checkpoint_horizon_clock(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the taker coordinator's checkpoint-horizon check from reading the table's real age.

    The construction-time check (``funding_spv.checkpoint_horizon_failure``, called by
    ``SwapCoordinator``) refuses once the shipped checkpoint table is too old for the clock it is
    given — and many tests build mainnet coordinators or run the swap scripts with the wall clock,
    so without this they would start failing on a calendar date unrelated to anything they test.
    The REAL function still runs; only the ``now`` it is handed is capped at one day after the
    newest checkpoint's timestamp (an earlier clock, such as a test's fixed ``_NOW``, is passed
    through). A test about the horizon itself opts out with ``@pytest.mark.real_checkpoint_clock``.
    """
    if request.node.get_closest_marker("real_checkpoint_clock"):
        return
    from pyrxd.gravity import swap_coordinator

    real = swap_coordinator.checkpoint_horizon_failure

    def pinned(*, chain, now_unix_s, **kw):  # type: ignore[no-untyped-def]
        t0 = chain.newest_checkpoint_time
        if t0 is not None:
            now_unix_s = min(int(now_unix_s), int(t0) + _PINNED_HORIZON_AGE_S)
        return real(chain=chain, now_unix_s=now_unix_s, **kw)

    monkeypatch.setattr(swap_coordinator, "checkpoint_horizon_failure", pinned)


@pytest.fixture(autouse=True)
def _header_cache_in_tmp(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    """Point the verified-header cache (``pyrxd headers sync``, read by every ``pyrxd verify``)
    at an empty per-test directory, so a cache a developer synced in their own ``~/.pyrxd`` can
    never change what a verify test sees. Tests that exercise the cache write into this one."""
    from pyrxd.cli import header_store

    where = tmp_path_factory.mktemp("header-cache")
    monkeypatch.setattr(header_store, "cache_dir", lambda: where)
    return where


# ---------------------------------------------------------------------------------
# Unexpected-skip guard
#
# A skip reports as green, so a test that stops running for an accidental reason is
# indistinguishable from one that passes. That is not hypothetical here: sixteen
# golden-vector tests skipped on every clean checkout including CI — because the
# fixture they read is gitignored — and among them were the only tests covering a
# fail-closed broadcast guard. See tests/expected_skips.py for the full account.
#
# Every skip must be declared in EXPECTED_SKIPS with a reason. Anything else fails the
# run. Deliberate skips (optional dependency, artifact built by another CI job) pass
# untouched; a fixture that quietly vanishes does not.
# ---------------------------------------------------------------------------------

_unexpected_skips: list[tuple[str, str]] = []
_seen_skips: set[str] = set()


def _skip_reason(report: pytest.TestReport) -> str:
    """Best-effort reason text from a skip report (``(path, lineno, "Skipped: why")``)."""
    longrepr = getattr(report, "longrepr", None)
    if isinstance(longrepr, tuple) and len(longrepr) == 3:
        text = str(longrepr[2])
        return text[len("Skipped: ") :] if text.startswith("Skipped: ") else text
    return str(longrepr) if longrepr is not None else ""


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    _record_checks(report)
    if not report.skipped:
        return
    if hasattr(report, "wasxfail"):
        return  # an xfail is a recorded expected failure, not a skipped test
    if report.nodeid in _seen_skips:
        return  # setup+call can both report; count each test once
    _seen_skips.add(report.nodeid)

    from tests.expected_skips import EXPECTED_SKIPS

    reason = _skip_reason(report)
    for entry in EXPECTED_SKIPS:
        if re.search(entry.reason, reason) and (not entry.nodeid or re.search(entry.nodeid, report.nodeid)):
            return
    _unexpected_skips.append((report.nodeid, reason))


# ---------------------------------------------------------------------------------
# Assertion-count floor
#
# A test that ran no assertion proves nothing, and reports green. Every passed test must have run at
# least one counted check, or be pinned in tests/expected_assertionless.py (see there for the design).
#
# What counts as a check, all counted at runtime in the process that ran the test:
#   * a passing bare ``assert`` in a rewritten module (``pytest_assertion_pass``; needs
#     ``enable_assertion_pass_hook = true`` in pyproject.toml). Hypothesis tests run their body inside
#     the call phase, so their asserts are counted too.
#   * ``pytest.raises`` / ``pytest.warns`` (and RaisesGroup) context exits that matched,
#   * ``unittest.TestCase.assert*`` methods and ``unittest.mock`` ``assert_*`` methods that returned.
# NOT counted (such a test must be pinned): asserts in helper modules that pytest does not rewrite,
# ``pytest.fail``, and anything that runs only in a fixture or subprocess.
# The per-test count rides on ``report.user_properties``, so the xdist controller sees it.
# ---------------------------------------------------------------------------------

_CHECK_PROP = "pyrxd_checks"
_checks = 0


def _count_check() -> None:
    global _checks
    _checks += 1


def pytest_assertion_pass(item, lineno, orig, expl) -> None:
    _count_check()


def _install_check_counters() -> None:
    import functools
    import unittest
    import unittest.mock as um

    import _pytest.raises as _raises
    import _pytest.recwarn as _recwarn

    def counted_exit(cls):
        orig = cls.__exit__

        @functools.wraps(orig)
        def __exit__(self, *a):
            result = orig(self, *a)
            if result is not False:  # raised on mismatch, so reaching here means the check held
                _count_check()
            return result

        cls.__exit__ = __exit__

    counted_exit(_raises.RaisesExc)
    counted_exit(_raises.RaisesGroup)
    counted_exit(_recwarn.WarningsChecker)

    def counted_method(cls, name):
        orig = getattr(cls, name)

        if getattr(orig, "_pyrxd_counted", False):
            return

        @functools.wraps(orig)
        def wrapper(*a, **kw):
            result = orig(*a, **kw)
            _count_check()
            return result

        wrapper._pyrxd_counted = True  # type: ignore[attr-defined]
        setattr(cls, name, wrapper)

    for cls in (unittest.TestCase,):
        for name in [n for n in dir(cls) if n.startswith("assert") and callable(getattr(cls, n))]:
            counted_method(cls, name)
    for name in [
        n for n in dir(um.NonCallableMock) if n.startswith("assert") and callable(getattr(um.NonCallableMock, n))
    ]:
        counted_method(um.NonCallableMock, name)
    for name in [
        n for n in dir(um.AsyncMockMixin) if n.startswith("assert") and callable(getattr(um.AsyncMockMixin, n))
    ]:
        counted_method(um.AsyncMockMixin, name)


_install_check_counters()


@pytest.hookimpl(tryfirst=True, hookwrapper=True)
def pytest_runtest_call(item):
    global _checks
    _checks = 0
    yield


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    if call.when == "call":
        outcome.get_result().user_properties.append((_CHECK_PROP, _checks))


#: nodeid -> checks, for every test whose call phase passed; filled on the process that prints the summary.
_passed_checks: dict[str, int] = {}
_reported_nodeids: set[str] = set()
_assertion_audit: dict = {}


def _function_key(nodeid: str) -> str:
    """``file::Class::func[params]`` -> ``file::Class::func`` (a pin covers every parametrization)."""
    return nodeid.split("[", 1)[0]


def _record_checks(report: pytest.TestReport) -> None:
    _reported_nodeids.add(report.nodeid)
    if report.when != "call" or not report.passed or hasattr(report, "wasxfail"):
        return
    for key, value in report.user_properties:
        if key == _CHECK_PROP:
            _passed_checks[report.nodeid] = int(value)
            return
    _passed_checks[report.nodeid] = -1  # a passed call with no count: the hook did not reach it


def _is_full_run(config: pytest.Config) -> bool:
    opt = config.option
    args = [a.rstrip("/") for a in config.args]
    return (
        args in ([], ["tests"])
        and not opt.keyword
        and not opt.deselect
        # "" is CI's own command (`-o "addopts="` drops the marker expression; integration tests
        # then skip through tests/expected_skips.py), "not integration" is `task test`'s.
        and opt.markexpr in ("", "not integration")
        and not opt.collectonly
        and not getattr(opt, "lf", False)
        and not getattr(opt, "failedfirst", False)
        and not getattr(opt, "maxfail", 0)
    )


#: Set by scripts/mutation_test.sh, which also turns enable_assertion_pass_hook off. With the hook on,
#: Python 3.12 ran the `transaction` mutation group's test list in 145 s instead of 11 s (local, pytest
#: 9.2, 2026-12-15; 3.13: 12.7 s against 11.7 s), so every mutant cost 10x and the lane timed out. A
#: mutant run's verdict is its exit code, which the audit must not change, and nothing reads its counts.
_MUTATION_RUN_ENV = "PYRXD_MUTATION_RUN"


def _audit_is_off_for_a_mutation_run(config: pytest.Config) -> bool:
    """Only both together: the env var alone leaves the audit on, and the hook off alone fails the run
    (zero assertions counted), so neither can switch the floor off by accident."""
    return os.environ.get(_MUTATION_RUN_ENV) == "1" and not config.getini("enable_assertion_pass_hook")


def _audit_assertions(session: pytest.Session, exitstatus: int) -> None:
    from tests.expected_assertionless import EXPECTED_ASSERTIONLESS

    audit = _assertion_audit
    if _audit_is_off_for_a_mutation_run(session.config):
        audit["off"] = True
        audit["failed"] = False
        return
    audit["tests"] = len(_passed_checks)
    audit["assertions"] = sum(c for c in _passed_checks.values() if c > 0)
    audit["unpinned"] = sorted(
        n for n, c in _passed_checks.items() if c <= 0 and _function_key(n) not in EXPECTED_ASSERTIONLESS
    )
    audit["uncounted"] = sorted(n for n, c in _passed_checks.items() if c < 0)
    zero_funcs = {_function_key(n) for n, c in _passed_checks.items() if c <= 0}
    reported_funcs = {_function_key(n) for n in _reported_nodeids}
    if session.config.getoption("--test-shard") is not None:
        # A shard reports only its slice, so a pin is stale only if the WHOLE collection lacks it.
        # An empty set (the collection never reached the controller) flags every pin: fails closed.
        reported_funcs = set(_collected_funcs)
    audit["full"] = _is_full_run(session.config) and exitstatus in (0, 1)
    audit["stale_asserts"] = []
    audit["stale_missing"] = []
    if audit["full"]:
        for key in sorted(EXPECTED_ASSERTIONLESS):
            if key not in reported_funcs:
                audit["stale_missing"].append(key)
            elif key not in zero_funcs and any(_function_key(n) == key for n in _passed_checks):
                audit["stale_asserts"].append(key)
    pinned_only = all(_function_key(n) in EXPECTED_ASSERTIONLESS for n in _passed_checks)
    audit["zero_total"] = bool(_passed_checks) and audit["assertions"] == 0 and not pinned_only
    # "A pin now asserts" is REPORTED, not enforced. Whether a pinned test counts an assert depends on
    # the environment, not only on the test: Hypothesis draws new examples each run; an assert in a shared
    # helper counts only if that helper module was rewritten, which depends on import order (e.g.
    # pytester's `assert_outcomes`, reached from tests/test_pyrxd_testing.py:283); and a test that
    # imports other test modules runs their import-time code during its own call
    # (tests/test_hypothesis_corpus_is_live.py:75-77). The first CI run of this audit flagged three such
    # pins on every Python job while three local full runs did not. A deleted pinned test is still a
    # hard failure, so the list still cannot keep entries for tests that are gone.
    audit["failed"] = bool(audit["unpinned"] or audit["stale_missing"] or audit["zero_total"])


def pytest_terminal_summary(terminalreporter, exitstatus, config) -> None:
    write = terminalreporter.write_line
    audit = _assertion_audit
    if audit.get("off"):
        write(f"ASSERTIONS-RAN: SKIPPED (mutation run: {_MUTATION_RUN_ENV}=1 and enable_assertion_pass_hook off)")
    elif audit and not audit["failed"]:
        write(f"ASSERTIONS-RAN: PASS ({audit['tests']} tests, {audit['assertions']} assertions)")
    elif audit:
        terminalreporter.section("ASSERTION FLOOR", sep="=", red=True, bold=True)
        if audit["zero_total"]:
            write("Tests passed but the session counted zero assertions: the counting hook is not firing.")
            write("Check enable_assertion_pass_hook in pyproject.toml.")
        if audit["unpinned"]:
            write(
                f"{len(audit['unpinned'])} test(s) passed having run no assertion, and are not in tests/expected_assertionless.py."
            )
            write(
                "A test that checks nothing proves nothing. Add an assertion; pin it only if it is a deliberate smoke test."
            )
            for nodeid in audit["unpinned"]:
                write(f"  {nodeid}")
        for key in audit["stale_missing"]:
            write(f"  pinned test no longer exists, remove its pin from tests/expected_assertionless.py: {key}")
    for key in audit.get("stale_asserts", []):
        write(f"NOTE (not a failure): pinned test asserted this run, review its pin: {key}")
    if not _unexpected_skips:
        return
    write = terminalreporter.write_line
    terminalreporter.section("UNEXPECTED SKIPS", sep="=", red=True, bold=True)
    write(f"{len(_unexpected_skips)} test(s) skipped without an entry in tests/expected_skips.py.")
    write("A skip reports as green, so an undeclared skip is a silent hole in the suite.")
    write("")
    for nodeid, reason in _unexpected_skips:
        write(f"  {nodeid}")
        write(f"      reason: {reason}")
    write("")
    write("If the skip is accidental (a fixture went missing), restore it — and prefer")
    write("committing a sanitized vector so the test cannot skip at all.")
    write("If it is deliberate, add an ExpectedSkip to tests/expected_skips.py saying why.")


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if hasattr(session.config, "workerinput"):
        return  # an xdist worker: the controller audits
    _audit_assertions(session, exitstatus)
    if _unexpected_skips or _assertion_audit.get("failed"):
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
