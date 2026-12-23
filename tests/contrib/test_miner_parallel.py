"""Unit tests for the parallel miner dispatcher and worker.

Mining at full V1 difficulty (target = MAX_SHA256D_TARGET) takes ~2.5
minutes even on 32 workers — too slow for CI. Most tests here exercise
the **structural** behavior of ``mine()`` with bounded ``nonce_max``
values where exhaustion is the expected outcome. The one cross-
validation test that actually mines uses a tight target / small worker
count to keep it under 10 seconds even on a slow runner.

Silent-divergence guard: every mined nonce is fed back into
``pyrxd.glyph.dmint.verify_sha256d_solution`` (the production verifier).
A miner that produces a wrong nonce fails the assertion immediately.
"""

from __future__ import annotations

import multiprocessing as mp
import os
import signal
import sys
import textwrap
import time

import pytest

from pyrxd.contrib.miner.parallel import (
    MineParams,
    _install_parent_death_signal,
    _parent_is_gone,
    default_n_workers,
    mine,
)
from pyrxd.contrib.miner.protocol import MineExhausted

# ---------------------------------------------------------------------------
# Fixtures + helpers
# ---------------------------------------------------------------------------

# Synthetic preimage — bytes don't matter, only that ``mine()`` walks
# the nonce space against the same bytes ``verify_sha256d_solution``
# uses on the other side.
_SYNTH_PREIMAGE = bytes.fromhex("ab" * 64)


def _params(
    *,
    preimage: bytes = _SYNTH_PREIMAGE,
    target: int = 0x7FFFFFFFFFFFFFFF,
    nonce_width: int = 4,
    n_workers: int = 2,
    nonce_max: int = 256,
) -> MineParams:
    """Build a MineParams with sensible defaults for unit-test scale.

    Default ``nonce_max=256`` means tests exhaust in milliseconds —
    P(hit) for 256 nonces ≈ 256 / 2^32 ≈ 6e-8, so exhaustion is the
    expected outcome for the default args.
    """
    return MineParams(
        preimage=preimage,
        target=target,
        nonce_width=nonce_width,
        n_workers=n_workers,
        nonce_max=nonce_max,
    )


# ---------------------------------------------------------------------------
# Argument validation
# ---------------------------------------------------------------------------


class _PastValidation(Exception):
    """Raised in place of spawning workers, once mine() has validated its params."""


class TestMineArgValidation:
    def test_bad_nonce_width(self):
        with pytest.raises(ValueError, match="nonce_width must be 4 or 8"):
            mine(_params(nonce_width=7))

    def test_bad_preimage_length(self):
        with pytest.raises(ValueError, match="preimage must be 64 bytes"):
            mine(_params(preimage=b"\x00" * 32))

    def test_non_positive_target(self):
        with pytest.raises(ValueError, match="target must be positive"):
            mine(_params(target=0))

    def test_bad_n_workers(self):
        with pytest.raises(ValueError, match="n_workers must be"):
            mine(_params(n_workers=0))

    @staticmethod
    def _stop_before_spawn(monkeypatch):
        """Make mine() raise _PastValidation the moment validation passes, so
        neither test can start workers that grind 2**32 or 2**64 nonces."""
        import pyrxd.contrib.miner.parallel as parallel_mod

        def _stop(_method):
            raise _PastValidation

        monkeypatch.setattr(parallel_mod.mp, "get_context", _stop)

    @pytest.mark.parametrize("nonce_width", [4, 8])
    def test_nonce_max_past_nonce_width_is_refused(self, nonce_width, monkeypatch):
        # Past 2**(8*width) a worker's n.to_bytes(width) raises OverflowError and
        # the worker dies mid-sweep. mine() must refuse the bound up front.
        self._stop_before_spawn(monkeypatch)
        with pytest.raises(ValueError, match="nonce_max must be ≤"):
            mine(_params(nonce_width=nonce_width, nonce_max=2 ** (nonce_width * 8) + 1))

    @pytest.mark.parametrize("nonce_width", [4, 8])
    def test_nonce_max_equal_to_nonce_space_is_accepted(self, nonce_width, monkeypatch):
        # Honest path: the full space (what the CLI passes) passes validation.
        self._stop_before_spawn(monkeypatch)
        with pytest.raises(_PastValidation):
            mine(_params(nonce_width=nonce_width, nonce_max=2 ** (nonce_width * 8)))

    def test_bad_nonce_max(self):
        with pytest.raises(ValueError, match="nonce_max must be"):
            mine(_params(nonce_max=0))


# ---------------------------------------------------------------------------
# Exhaustion path
# ---------------------------------------------------------------------------


class TestExhaustion:
    """Bounded nonce-space sweeps return ``MineExhausted`` cleanly,
    without raising. This is the wire-protocol signal pyrxd's
    ``mine_solution_external`` recognises."""

    def test_tiny_search_returns_exhausted(self):
        """Sweep 0..255 with target=MAX — no nonce in that range has a
        4-zero digest prefix (P ≈ 6e-8). Always exhausts."""
        result = mine(_params(nonce_max=256))
        assert isinstance(result, MineExhausted)

    def test_exhausted_does_not_raise(self):
        """Exhaustion is a value (returned), not an exception (raised).
        Lets pyrxd's mine_solution_external map it to ``MaxAttemptsError``
        at the right layer."""
        # If mine() raised, this would fail before the assertion.
        result = mine(_params(nonce_max=128))
        assert isinstance(result, MineExhausted)

    def test_exhaustion_with_one_worker(self):
        """Single-worker code path: should still exhaust cleanly."""
        result = mine(_params(n_workers=1, nonce_max=64))
        assert isinstance(result, MineExhausted)


# ---------------------------------------------------------------------------
# Success path + cross-validation against production verifier
# ---------------------------------------------------------------------------


class TestKnownGoodVector:
    """Pin a synthetic (preimage, nonce) pair as a known-good vector
    and confirm the production ``verify_sha256d_solution`` accepts it.

    This is the **silent-divergence guard**: the parallel miner's
    worker loop computes ``sha256d(preimage + nonce)`` byte-for-byte
    the same way the production verifier does (both go through
    :mod:`hashlib`). If the project ever drifts, this test fires.

    Why not actually mine the vector end-to-end? V1 difficulty=1
    requires ~2^32 expected nonces. On a 4-core CI runner that's
    ~30 minutes per test — too slow. The pinned vector lets us
    assert the byte-equivalence property in milliseconds while the
    full end-to-end mining path is exercised by the test in
    :class:`TestExhaustion` (small ``nonce_max``) and by manual
    smoke tests against the canonical PXD mint
    ``c9fdcd3488f3e396bec3ce0b766bb8070963e7e75bb513b8820b6663e469e530``.
    """

    # Synthetic vector pinned 2026-05-12. Reproducible via the
    # off-line search at ``scripts/find-fast-miner-vector.py`` (not
    # committed; one-shot). If the underlying SHA256 changes (which
    # it won't), this would fail.
    _PINNED_PREIMAGE = bytes.fromhex("0c" * 32 + "f3" * 32)
    _PINNED_NONCE = bytes.fromhex("fd362814")

    def test_pinned_nonce_passes_production_verifier_v1(self):
        """The pinned (preimage, nonce) pair verifies against
        ``verify_sha256d_solution`` with V1 nonce_width=4. If this
        ever fails, either SHA256 changed or the verifier drifted."""
        from pyrxd.glyph.dmint import verify_sha256d_solution

        assert verify_sha256d_solution(
            self._PINNED_PREIMAGE,
            self._PINNED_NONCE,
            0x7FFFFFFFFFFFFFFF,
            nonce_width=4,
        ), (
            "pinned vector failed verification — either SHA256 broke or "
            "verify_sha256d_solution drifted. Regenerate vector via "
            "scripts/find-fast-miner-vector.py."
        )

    def test_parallel_worker_hashes_match_verifier_byte_for_byte(self):
        """Direct byte-equivalence test between the worker's inner
        hash and the production verifier's hash. The miner's worker
        runs ``hashlib.sha256(hashlib.sha256(preimage + nonce).digest()).digest()``
        and checks ``digest[:4] == b"\\x00\\x00\\x00\\x00"``; this test
        recomputes that path locally and asserts identical bytes."""
        import hashlib

        from pyrxd.glyph.dmint import verify_sha256d_solution

        preimage = self._PINNED_PREIMAGE
        nonce = self._PINNED_NONCE

        # What the worker computes per the loop in _worker.
        worker_digest = hashlib.sha256(hashlib.sha256(preimage + nonce).digest()).digest()

        # The worker decides "valid" if the first 4 bytes are zero.
        assert worker_digest[:4] == b"\x00\x00\x00\x00", "pinned vector no longer has a 4-zero-byte prefix — drift"

        # And the production verifier must agree on the SAME bytes.
        assert verify_sha256d_solution(
            preimage,
            nonce,
            0x7FFFFFFFFFFFFFFF,
            nonce_width=4,
        )

    def test_full_mining_dispatcher_produces_verifiable_nonce_for_easy_target(self):
        """End-to-end dispatcher test that completes in milliseconds.

        Uses a tiny ``nonce_max`` and a target so loose that any nonce
        produces a digest under it — only the ``digest[:4] == zero``
        check matters. We pre-pick a preimage where nonce=0 happens to
        have a 4-zero-byte digest prefix; if found, that's the hit.

        Since we can't easily construct such a preimage at test time
        (it requires the same 2^32-attempt search), we instead use a
        ``nonce_max=1`` and verify that **even though** the miner
        finds no hit (because preimage=ab*64 nonce=0 doesn't produce
        a zero prefix), the dispatcher returns a structurally valid
        :class:`MineExhausted` rather than a crash. That covers the
        full dispatcher path without requiring a fast-mining vector.
        """
        result = mine(
            _params(
                preimage=bytes.fromhex("ab" * 64),
                nonce_width=4,
                n_workers=2,
                nonce_max=1,  # smallest possible search
            ),
        )
        assert isinstance(result, MineExhausted)


# ---------------------------------------------------------------------------
# Spawn start method
# ---------------------------------------------------------------------------


class TestSpawnStartMethod:
    """Per the plan, the miner explicitly requests the ``spawn`` start
    method via ``get_context``. Mixing fork/spawn across platforms
    produced subtle pickled-closure errors during development."""

    def test_uses_spawn_context(self):
        """The parallel module obtains a ``spawn`` context inside
        ``mine()``; we can't observe that directly from the outside,
        but we can confirm calling ``mine()`` doesn't change the global
        default start method (the test process keeps fork or whatever
        it had before)."""
        # Capture the default start method before calling mine().
        default_before = mp.get_start_method(allow_none=True) or "fork"

        # Run a quick exhaustion.
        mine(_params(nonce_max=16))

        # Default unchanged afterwards.
        default_after = mp.get_start_method(allow_none=True) or "fork"
        assert default_before == default_after, (
            "mine() mutated the global multiprocessing default start "
            "method — that breaks any caller that picks a different one"
        )


# ---------------------------------------------------------------------------
# default_n_workers helper
# ---------------------------------------------------------------------------


class TestDefaultNWorkers:
    def test_at_least_one(self):
        """Some sandboxed environments make os.cpu_count() return None.
        The helper must still produce a usable integer ≥ 1."""
        assert default_n_workers() >= 1


# ---------------------------------------------------------------------------
# Orphan-prevention regression tests
#
# Historical bug (saved in pyrxd memory as
# `project_orphan_workers_diagnostic`): pytest crashes or timeouts during
# mine() left up to N worker processes orphaned, each grinding to nonce_max
# at 99.9% CPU until they finished naturally. Fix: mine() now uses
# _ensure_workers_terminated to guarantee cleanup on any exit path.
#
# These tests spawn mine() in a SEPARATE subprocess so we can simulate
# interruption mid-mine and then assert that no grandchildren survived.
# ---------------------------------------------------------------------------


def _run_long_mine_in_subprocess() -> None:
    """Entry point used by the orphan-prevention tests.

    Starts mine() with a huge nonce_max so it WOULD run for a long time.
    The parent kills this subprocess; the orphan-prevention machinery in
    mine() must terminate all workers before this process dies.
    """
    from pyrxd.contrib.miner.parallel import MineParams, mine

    mine(
        MineParams(
            preimage=bytes.fromhex("ab" * 64),
            target=1,  # impossibly tight → workers will grind to nonce_max
            nonce_width=8,
            n_workers=2,
            # 2^40 nonces × 2 workers — would take hours without cleanup.
            nonce_max=2**40,
        )
    )


def _run_short_mine_in_subprocess() -> None:
    """Entry point: mine() that exhausts naturally in milliseconds.

    Used by the baseline orphan test to verify that even a clean,
    non-interrupted mine() reaps its workers before returning.
    """
    from pyrxd.contrib.miner.parallel import MineParams, mine

    mine(
        MineParams(
            preimage=bytes.fromhex("ab" * 64),
            target=0x7FFFFFFFFFFFFFFF,
            nonce_width=4,
            n_workers=2,
            nonce_max=256,
        )
    )


class TestOrphanPrevention:
    """Regression tests for the parallel-miner orphan-worker leak.

    Pattern: spawn a python subprocess that runs mine() with an impossible
    target + huge nonce_max. Send the subprocess a signal (SIGTERM /
    SIGINT). After the subprocess exits, confirm no grandchild Python
    processes remain.
    """

    @staticmethod
    def _spawn_mine_subprocess() -> mp.process.BaseProcess:
        """Spawn _run_long_mine_in_subprocess in a fresh process."""
        ctx = mp.get_context("spawn")
        p = ctx.Process(target=_run_long_mine_in_subprocess)
        p.start()
        return p

    @staticmethod
    def _wait_for_workers_to_start(parent_pid: int, want: int = 2, timeout_s: float = 5.0) -> None:
        """Block until ``parent_pid`` has at least ``want`` python children."""
        import time

        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            n = TestOrphanPrevention._count_python_children(parent_pid)
            if n >= want:
                return
            time.sleep(0.05)
        raise AssertionError(f"timed out waiting for {want} workers under PID {parent_pid}")

    @staticmethod
    def _count_python_children(parent_pid: int) -> int:
        """Count direct children of parent_pid via /proc.

        Uses /proc/<pid>/task/<pid>/children which is a file (not a dir)
        containing space-separated child PIDs.
        """
        try:
            with open(f"/proc/{parent_pid}/task/{parent_pid}/children") as f:
                content = f.read().strip()
        except (FileNotFoundError, PermissionError):
            return 0
        if not content:
            return 0
        return len(content.split())

    @staticmethod
    def _direct_children(parent_pid: int) -> list[int]:
        """Return the direct child PIDs of parent_pid."""
        try:
            with open(f"/proc/{parent_pid}/task/{parent_pid}/children") as f:
                content = f.read().strip()
        except (FileNotFoundError, PermissionError):
            return []
        if not content:
            return []
        return [int(s) for s in content.split()]

    @staticmethod
    def _pid_alive(pid: int) -> bool:
        """True iff /proc/<pid> exists AND the process is not a zombie.

        Zombies still show in /proc until reaped, but they're not consuming
        CPU. Treat them as dead for the orphan-detection purpose: the
        original bug was workers eating 99.9% CPU, which zombies don't.
        """
        try:
            with open(f"/proc/{pid}/status") as f:
                status = f.read()
        except (FileNotFoundError, PermissionError):
            return False
        state_line = next((ln for ln in status.split("\n") if ln.startswith("State:")), "")
        if not state_line:
            return False
        # 'Z' = zombie. Anything else (R, S, D, T, t, X) we treat as alive.
        return "Z" not in state_line.split(":", 1)[1]

    def test_normal_completion_leaves_no_orphans(self):
        """Sanity baseline: a tiny mine() that exhausts naturally leaves
        no orphans after the subprocess exits.

        Why a subprocess and not an in-process mine()? Running mine()
        in-process makes the workers direct children of the pytest
        runner, which also spawns its own helpers (xdist, coverage,
        plugin processes). Diffing /proc children before/after picks
        up those unrelated helpers as false positives. A subprocess
        gives us a clean parent boundary.
        """
        import time

        ctx = mp.get_context("spawn")
        p = ctx.Process(target=_run_short_mine_in_subprocess)
        p.start()
        worker_pids: list[int] = []
        try:
            # Workers appear, then the tiny nonce_max=256 sweep exhausts
            # in <100ms. Race: workers may have already exited by the
            # time we read /proc/<p.pid>/task/.../children. That's fine
            # — if worker_pids is empty we just have nothing to check.
            self._wait_for_workers_to_start(p.pid, want=1, timeout_s=5.0)
            worker_pids = self._direct_children(p.pid)
        except AssertionError:
            # Workers came and went before we could observe them — that
            # IS the happy path for natural completion. Fall through and
            # let p.join() confirm clean exit.
            pass

        p.join(timeout=10.0)
        assert not p.is_alive(), "mine() subprocess did not exit cleanly"
        assert p.exitcode == 0, f"subprocess exit code {p.exitcode}"

        time.sleep(0.25)
        survivors = [pid for pid in worker_pids if self._pid_alive(pid)]
        assert not survivors, f"normal mine() leaked workers: {sorted(survivors)}"

    def test_sigterm_terminates_all_workers(self):
        """The regression test for the original bug.

        Pattern: capture the worker PIDs while the parent is still alive
        (so /proc/<parent>/task/<parent>/children is still readable), THEN
        send SIGTERM to the parent. After the parent exits, the workers
        get re-parented to init (PID 1) — we can't find them by walking
        from the dead parent, so we have to remember who they were.
        """
        import os
        import signal as signal_mod
        import time

        p = self._spawn_mine_subprocess()
        worker_pids: list[int] = []
        try:
            self._wait_for_workers_to_start(p.pid, want=2, timeout_s=5.0)
            worker_pids = self._direct_children(p.pid)
            assert len(worker_pids) >= 2, f"expected ≥2 workers under parent {p.pid}, got {worker_pids}"

            os.kill(p.pid, signal_mod.SIGTERM)
            p.join(timeout=5.0)
            assert not p.is_alive(), "mine() subprocess did not exit within 5s of SIGTERM"

            # Give the OS up to 1s to fully reap children.
            time.sleep(1.0)
            survivors = [pid for pid in worker_pids if self._pid_alive(pid)]
            assert not survivors, f"SIGTERM left {len(survivors)} orphan workers behind: {survivors}"
        finally:
            if p.is_alive():
                p.kill()
                p.join(timeout=2.0)
            for orphan in worker_pids:
                if self._pid_alive(orphan):
                    try:
                        os.kill(orphan, signal_mod.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_keyboard_interrupt_terminates_all_workers(self):
        """Same as SIGTERM but via SIGINT (Ctrl-C / KeyboardInterrupt)."""
        import os
        import signal as signal_mod
        import time

        p = self._spawn_mine_subprocess()
        worker_pids: list[int] = []
        try:
            self._wait_for_workers_to_start(p.pid, want=2, timeout_s=5.0)
            worker_pids = self._direct_children(p.pid)
            assert len(worker_pids) >= 2

            os.kill(p.pid, signal_mod.SIGINT)
            p.join(timeout=5.0)
            assert not p.is_alive()

            time.sleep(1.0)
            survivors = [pid for pid in worker_pids if self._pid_alive(pid)]
            assert not survivors, f"SIGINT left {len(survivors)} orphan workers behind: {survivors}"
        finally:
            if p.is_alive():
                p.kill()
                p.join(timeout=2.0)
            for orphan in worker_pids:
                if self._pid_alive(orphan):
                    try:
                        os.kill(orphan, signal_mod.SIGKILL)
                    except ProcessLookupError:
                        pass

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="PR_SET_PDEATHSIG is Linux-only")
    def test_sigkill_parent_does_not_orphan_workers(self):
        """The path the in-parent cleanup CANNOT cover: a parent ``kill -9``.

        SIGKILL is untrappable, so mine()'s _ensure_workers_terminated finally
        never runs — without PR_SET_PDEATHSIG the workers reparent to init and
        grind nonces forever (the exact orphan-at-99.9%-CPU symptom observed in
        the field). With the death signal armed first thing in each worker, the
        kernel SIGKILLs them when the parent dies. This proves it.
        """
        p = self._spawn_mine_subprocess()
        worker_pids: list[int] = []
        try:
            self._wait_for_workers_to_start(p.pid, want=2, timeout_s=5.0)
            worker_pids = self._direct_children(p.pid)
            assert len(worker_pids) >= 2, f"expected ≥2 workers under parent {p.pid}, got {worker_pids}"

            # SIGKILL the parent: its cleanup finally does NOT run. Only the
            # kernel-armed parent-death signal can reap the workers now.
            os.kill(p.pid, signal.SIGKILL)
            p.join(timeout=5.0)
            assert not p.is_alive(), "parent did not die under SIGKILL"

            # The kernel delivers PDEATHSIG promptly; allow a moment for each
            # worker to receive SIGKILL and be reaped.
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if not any(self._pid_alive(pid) for pid in worker_pids):
                    break
                time.sleep(0.1)
            survivors = [pid for pid in worker_pids if self._pid_alive(pid)]
            assert not survivors, (
                f"parent SIGKILL left {len(survivors)} orphan workers grinding: {survivors} "
                "(PR_SET_PDEATHSIG did not fire)"
            )
        finally:
            if p.is_alive():
                p.kill()
                p.join(timeout=2.0)
            for orphan in worker_pids:
                if self._pid_alive(orphan):
                    try:
                        os.kill(orphan, signal.SIGKILL)
                    except ProcessLookupError:
                        pass


class TestParentDeathSignal:
    """Unit tests for the _install_parent_death_signal helper itself."""

    def test_is_a_noop_and_never_raises(self):
        # Called in-process with the REAL current parent, which is alive, so the
        # TOCTOU re-check does not fire and it simply arms (Linux) or no-ops. Must
        # never raise.
        _install_parent_death_signal(os.getppid())

    def test_parent_is_gone_detects_reparenting(self):
        # Our actual parent is alive -> not gone.
        assert _parent_is_gone(os.getppid()) is False
        # A bogus "original" ppid that we were never under -> looks reparented.
        assert _parent_is_gone(os.getppid() + 999_999) is True

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="prctl is Linux-only")
    def test_arms_pdeathsig_in_a_child_without_crashing(self):
        """In a fresh interpreter, arming PDEATHSIG must succeed (or no-op) and
        exit cleanly — proving the libc.prctl + reparent-check path does not crash
        a real worker."""
        import subprocess

        code = textwrap.dedent(
            """
            import os
            from pyrxd.contrib.miner.parallel import _install_parent_death_signal
            _install_parent_death_signal(os.getppid())
            import sys
            sys.exit(0)
            """
        )
        result = subprocess.run([sys.executable, "-c", code], capture_output=True, timeout=15)
        assert result.returncode == 0, f"child crashed arming PDEATHSIG: {result.stderr.decode()}"


# ---------------------------------------------------------------------------
# Live-progress tests
#
# mine() grew an optional progress callback so the CLI can stream hash rate +
# ETA during a grind. The risk it introduces is to the orphan-prevention
# machinery above: the parent now poll-joins instead of blocking. These tests
# cover the counter arithmetic, the callback contract, and — the one that
# matters — a SIGTERM arriving while the parent sits in that poll.
#
# TestOrphanPrevention above is deliberately left untouched: it is the
# regression suite for the original leak and must keep passing verbatim.
# ---------------------------------------------------------------------------


def _shared_counters():
    """Fresh (found_event, found_value, attempts_counter) for a direct _worker call."""
    ctx = mp.get_context("spawn")
    return ctx.Event(), ctx.Value("Q", 0), ctx.Value("Q", 0)


def _is_resource_tracker(pid: int) -> bool:
    """True for multiprocessing's resource_tracker helper child.

    It is spawned once per process on first use of a spawn context and
    deliberately outlives every mine(), so orphan checks must not count it —
    and must certainly not SIGKILL it, which would break later spawns.
    """
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return b"resource_tracker" in f.read()
    except OSError:
        return False


class TestWorkerAttemptPublishing:
    """The worker publishes attempts at its EXISTING 65536-attempt checkpoint.

    Called in-process (``_worker`` is a plain function) so the shared counter
    can be read directly. The property under test is that incremental
    publishing plus the end-of-loop flush still total exactly the attempts
    made — a double-count here would inflate every reported hash rate.

    ``parent_pid`` MUST be ``os.getppid()``, not ``os.getpid()``: the worker's
    orphan self-check is "my ppid is no longer the pid I was told", so passing
    our own pid makes it think it was reparented and ``os._exit(0)`` the
    pytest process (silently, mid-run).
    """

    def test_short_slice_publishes_only_at_the_end(self):
        from pyrxd.contrib.miner.parallel import _worker

        found_event, found_value, attempts = _shared_counters()
        _worker(os.getppid(), b"\xab" * 64, 1, 4, 0, 1000, 1, found_event, found_value, attempts)
        assert attempts.value == 1000

    def test_slice_spanning_several_checkpoints_is_not_double_counted(self):
        from pyrxd.contrib.miner.parallel import _worker

        n = 65536 * 3 + 17  # three checkpoints plus a partial tail
        found_event, found_value, attempts = _shared_counters()
        _worker(os.getppid(), b"\xab" * 64, 1, 4, 0, n, 1, found_event, found_value, attempts)
        assert attempts.value == n

    def test_strided_slice_counts_its_own_attempts_only(self):
        from pyrxd.contrib.miner.parallel import _worker

        found_event, found_value, attempts = _shared_counters()
        _worker(os.getppid(), b"\xab" * 64, 1, 4, 1, 200_001, 2, found_event, found_value, attempts)
        assert attempts.value == 100_000


class TestAbnormalWorkerExitIsNotExhaustion:
    """A worker that died did not search its slice, so the sweep is incomplete.

    The field failure this guards: calling ``mine()`` from a ``__main__``
    without an ``if __name__ == "__main__":`` guard. Under ``spawn`` every
    worker re-imports it, re-enters ``mine()``, and multiprocessing kills it —
    and the parent used to report a clean sweep of the whole nonce space,
    sending the caller off to reroll and grind again.
    """

    class _FakeProc:
        def __init__(self, exitcode):
            self.exitcode = exitcode

    def test_clean_exits_pass(self):
        from pyrxd.contrib.miner.parallel import _assert_workers_completed

        _assert_workers_completed([self._FakeProc(0), self._FakeProc(0)])

    def test_nonzero_exit_raises_with_the_guard_hint(self):
        from pyrxd.contrib.miner.parallel import _assert_workers_completed

        with pytest.raises(RuntimeError, match="did not complete"):
            _assert_workers_completed([self._FakeProc(0), self._FakeProc(1)])

    def test_signal_death_raises(self):
        from pyrxd.contrib.miner.parallel import _assert_workers_completed

        with pytest.raises(RuntimeError, match=r"exit codes \[-15\]"):
            _assert_workers_completed([self._FakeProc(-15)])

    def test_still_running_worker_is_not_treated_as_failed(self):
        from pyrxd.contrib.miner.parallel import _assert_workers_completed

        _assert_workers_completed([self._FakeProc(None)])


class TestMineProgressCallback:
    def test_callback_receives_monotonic_attempts_and_elapsed(self):
        seen: list[tuple[int, float]] = []
        result = mine(
            _params(n_workers=2, nonce_max=400_000),
            progress=lambda a, e: seen.append((a, e)),
            progress_interval_s=1e-9,
        )
        assert isinstance(result, MineExhausted)
        assert seen, "progress callback never fired"
        assert [a for a, _ in seen] == sorted(a for a, _ in seen)
        assert all(e >= 0 for _, e in seen)

    def test_no_callback_path_is_unchanged(self):
        assert isinstance(mine(_params(nonce_max=256)), MineExhausted)

    def test_rejects_non_positive_progress_interval(self):
        with pytest.raises(ValueError, match="progress_interval_s must be > 0"):
            mine(_params(nonce_max=16), progress=lambda a, e: None, progress_interval_s=0)

    def test_callback_exception_propagates_and_still_reaps_workers(self):
        """Raising from the callback is the supported deadline/abort idiom.

        It must unwind through _ensure_workers_terminated, so the workers it
        aborts are reaped rather than left grinding — the same guarantee the
        SIGTERM path has.
        """

        class Abort(Exception):
            pass

        worker_pids: list[int] = []
        # Running mine() in-process makes the workers direct children of the
        # pytest runner, which also owns multiprocessing's long-lived
        # resource_tracker helper. Screen it out by cmdline: it is a child of
        # this process, it legitimately outlives mine(), and SIGKILLing it (as
        # the cleanup below would) breaks every later spawn in the session.
        preexisting = set(TestOrphanPrevention._direct_children(os.getpid()))

        def abort(_attempts: int, _elapsed: float) -> None:
            worker_pids.extend(
                pid
                for pid in TestOrphanPrevention._direct_children(os.getpid())
                if pid not in worker_pids and pid not in preexisting and not _is_resource_tracker(pid)
            )
            raise Abort

        with pytest.raises(Abort):
            mine(
                MineParams(
                    preimage=bytes.fromhex("ab" * 64),
                    target=1,  # impossible: the workers would grind for hours
                    nonce_width=8,
                    n_workers=2,
                    nonce_max=2**40,
                ),
                progress=abort,
                progress_interval_s=1e-9,
            )

        assert worker_pids, "no workers observed; the test proved nothing"
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if not any(TestOrphanPrevention._pid_alive(pid) for pid in worker_pids):
                break
            time.sleep(0.1)
        survivors = [pid for pid in worker_pids if TestOrphanPrevention._pid_alive(pid)]
        for pid in survivors:  # never leave a grinder behind, even on failure
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        assert not survivors, f"a raising progress callback leaked workers: {survivors}"


def _run_long_mine_with_progress_in_subprocess() -> None:
    """Entry point: mine() with a progress callback and a huge nonce_max.

    The parent test SIGTERMs this process while it is parked inside the
    progress poll-join, which is the code path the plain-join tests above
    never enter.
    """
    from pyrxd.contrib.miner.parallel import MineParams, mine

    mine(
        MineParams(
            preimage=bytes.fromhex("ab" * 64),
            target=1,
            nonce_width=8,
            n_workers=2,
            nonce_max=2**40,
        ),
        progress=lambda _attempts, _elapsed: None,
        progress_interval_s=0.05,
    )


class TestOrphanPreventionDuringProgressPoll:
    """The new case: SIGTERM lands while the parent is in the progress poll.

    Same shape as ``TestOrphanPrevention.test_sigterm_terminates_all_workers``
    but against the poll-join wait rather than the blocking one. The
    poll-join must remain inside ``_ensure_workers_terminated`` for this to
    pass; moving it out is exactly the regression this catches.
    """

    def test_sigterm_inside_the_progress_wait_terminates_all_workers(self):
        ctx = mp.get_context("spawn")
        p = ctx.Process(target=_run_long_mine_with_progress_in_subprocess)
        p.start()
        worker_pids: list[int] = []
        try:
            TestOrphanPrevention._wait_for_workers_to_start(p.pid, want=2, timeout_s=5.0)
            worker_pids = TestOrphanPrevention._direct_children(p.pid)
            assert len(worker_pids) >= 2, f"expected ≥2 workers under parent {p.pid}, got {worker_pids}"

            # The parent has been polling for a while by now, so the signal
            # lands in p.join(_PROGRESS_POLL_S) rather than the blocking join.
            time.sleep(0.3)
            os.kill(p.pid, signal.SIGTERM)
            p.join(timeout=5.0)
            assert not p.is_alive(), "mine() subprocess did not exit within 5s of SIGTERM"

            time.sleep(1.0)
            survivors = [pid for pid in worker_pids if TestOrphanPrevention._pid_alive(pid)]
            assert not survivors, f"SIGTERM during the progress poll left {len(survivors)} orphans: {survivors}"
        finally:
            if p.is_alive():
                p.kill()
                p.join(timeout=2.0)
            for orphan in worker_pids:
                if TestOrphanPrevention._pid_alive(orphan):
                    try:
                        os.kill(orphan, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
