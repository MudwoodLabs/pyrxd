"""Second-channel escalation monitor (`pyrxd.gravity.watch.escalation`).

The producer side of this signal shipped first: the tower re-pages a CRITICAL claim/squeeze
race every tick, an operator ACK inbox quiets it, and the un-ACK'd count rides on the
heartbeat. What was missing is a consumer -- an *automatic* escalation to a DIFFERENT channel
when that count persists, i.e. when the primary channel is not reaching anyone.

Everything here is about the ways such a monitor silently does nothing:

* it reads a count that is absent and calls it zero,
* it counts its own iterations instead of the tower's clock,
* it keeps its clock in memory, so a crash loop restarts the countdown forever,
* it escalates to the channel that is already being ignored,
* it double-pages the dead-man's-switch's alarm until the operator mutes both.

Each of those has a test below. Time is injected everywhere -- no wall clock, no sleeps.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from pyrxd.gravity.watch import DedupAlerter, FileAckInbox, FileHeartbeat
from pyrxd.gravity.watch.alerts import Severity
from pyrxd.gravity.watch.decide import Decision, Intent
from pyrxd.gravity.watch.escalation import (
    EscalationMonitor,
    EscalationState,
    check_distinct_channels,
    default_state_path,
    preflight_heartbeat,
    read_beat,
    run_escalation_monitor,
)
from pyrxd.gravity.watch.escalation import main as escalation_main
from pyrxd.gravity.watch.heartbeat import HEARTBEAT_SCHEMA_VERSION
from pyrxd.gravity.watch.reconciler import ReconcileResult
from pyrxd.security.errors import ValidationError

TOWER_TS = 1_000_000.0


class RecordingChannel:
    """Collects pages. `fail_next` makes one send raise, to model a flaky endpoint."""

    def __init__(self) -> None:
        self.pages: list = []
        self.fail_next = 0

    async def send(self, page) -> None:
        if self.fail_next > 0:
            self.fail_next -= 1
            raise RuntimeError("escalation endpoint unreachable")
        self.pages.append(page)

    @property
    def severities(self) -> list[Severity]:
        return [p.severity for p in self.pages]


def write_beat(path: Path, *, ts: float = TOWER_TS, unacked: int | None = 0, schema: int | None = -1) -> None:
    """Write a heartbeat by hand. `schema=-1` means "use the current version"; `None` omits the
    key entirely (an older tower); `unacked=None` omits the count (an unwired tower)."""
    data: dict = {"ts": ts, "tick": 1, "swaps": 0, "paged": 0}
    if schema is not None:
        data["schema_version"] = HEARTBEAT_SCHEMA_VERSION if schema == -1 else schema
    if unacked is not None:
        data["unacked_critical"] = unacked
    path.write_text(json.dumps(data))


def make_monitor(
    hb: Path,
    channel: RecordingChannel,
    *,
    escalate_after_s: float = 900.0,
    max_silence_s: float = 180.0,
    now: float = TOWER_TS,
    **kwargs,
) -> EscalationMonitor:
    return EscalationMonitor(
        heartbeat_path=hb,
        channel=channel,
        escalate_after_s=escalate_after_s,
        max_silence_s=max_silence_s,
        clock=lambda: now,
        **kwargs,
    )


# --- the heartbeat producer contract -------------------------------------------------


def test_heartbeat_carries_the_schema_version(tmp_path: Path) -> None:
    """The version is what lets a consumer refuse to guess at the fields' meaning."""
    beat = FileHeartbeat(tmp_path / "hb.json", clock=lambda: TOWER_TS)
    beat(1, [ReconcileResult("a", Decision(Intent.WATCH, reason="x"))])

    payload = json.loads((tmp_path / "hb.json").read_text())
    assert payload["schema_version"] == HEARTBEAT_SCHEMA_VERSION
    assert payload["ts"] == TOWER_TS  # purely additive: the dead-man's-switch still reads ts


def test_read_beat_distinguishes_every_failure_mode(tmp_path: Path) -> None:
    """Absent / unparseable / key-missing / zero must NOT collapse into one value."""
    hb = tmp_path / "hb.json"
    assert read_beat(hb).error is not None  # absent

    hb.write_text("{not json")
    assert read_beat(hb).error is not None

    write_beat(hb, unacked=None)
    reading = read_beat(hb)
    assert reading.error is None and reading.unacked is None  # key ABSENT, not zero

    write_beat(hb, unacked=0)
    assert read_beat(hb).unacked == 0

    write_beat(hb, unacked=-1)
    assert read_beat(hb).unacked == -1


# --- startup refusals ----------------------------------------------------------------


def test_preflight_refuses_an_absent_heartbeat(tmp_path: Path) -> None:
    """A typo'd path would otherwise report "nothing to escalate" forever."""
    with pytest.raises(ValidationError, match="refusing to start"):
        preflight_heartbeat(tmp_path / "nope.json")


def test_preflight_refuses_a_heartbeat_with_no_count(tmp_path: Path) -> None:
    """The core fail-closed reading: an ABSENT count is not zero, it is "not wired"."""
    hb = tmp_path / "hb.json"
    write_beat(hb, unacked=None)
    with pytest.raises(ValidationError, match="no `unacked_critical` key"):
        preflight_heartbeat(hb)


def test_preflight_refuses_an_unknown_schema_version(tmp_path: Path) -> None:
    hb = tmp_path / "hb.json"
    write_beat(hb, unacked=0, schema=HEARTBEAT_SCHEMA_VERSION + 7)
    with pytest.raises(ValidationError, match="schema_version"):
        preflight_heartbeat(hb)

    write_beat(hb, unacked=0, schema=None)  # an older tower: no version at all
    with pytest.raises(ValidationError, match="schema_version"):
        preflight_heartbeat(hb)


def test_preflight_accepts_a_stale_but_well_formed_beat(tmp_path: Path) -> None:
    """Staleness is the dead-man's-switch's alarm; the tower may simply be starting up."""
    hb = tmp_path / "hb.json"
    write_beat(hb, ts=1.0, unacked=0)
    assert preflight_heartbeat(hb).unacked == 0


# --- channel distinctness ------------------------------------------------------------


def test_identical_channel_is_refused() -> None:
    with pytest.raises(ValidationError, match="same endpoint"):
        check_distinct_channels("https://ntfy.sh/wt", "https://ntfy.sh/wt")


def test_identical_channel_is_detected_through_url_normalization() -> None:
    """Case, default port and a trailing slash must not disguise the same endpoint."""
    with pytest.raises(ValidationError, match="same endpoint"):
        check_distinct_channels("https://NTFY.sh:443/wt/", "https://ntfy.sh/wt")


def test_distinct_topics_on_one_host_are_allowed() -> None:
    """Path case is significant -- two ntfy topics are genuinely different endpoints."""
    check_distinct_channels("https://ntfy.sh/wt-escalate", "https://ntfy.sh/wt")


def test_allow_same_channel_is_an_explicit_opt_out() -> None:
    check_distinct_channels("https://ntfy.sh/wt", "https://ntfy.sh/wt", allow_same=True)


# --- the time-based threshold --------------------------------------------------------


async def test_no_escalation_before_the_threshold(tmp_path: Path) -> None:
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)

    write_beat(hb, ts=TOWER_TS, unacked=1)
    verdict = await monitor.check(now=TOWER_TS)
    assert verdict.escalated is False and verdict.unacked_for_s == 0.0

    write_beat(hb, ts=TOWER_TS + 899, unacked=1)
    assert (await monitor.check(now=TOWER_TS + 899)).escalated is False
    assert channel.pages == []


async def test_escalates_on_the_towers_clock_not_on_tick_count(tmp_path: Path) -> None:
    """The decisive property: the monitor does not tick with the tower, so the threshold is
    measured between BEAT timestamps. One hundred fast checks must not escalate early, and a
    single check that observes an old-enough first beat must."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)

    write_beat(hb, ts=TOWER_TS, unacked=2)
    for _ in range(100):  # a monitor counting its own iterations would have fired by now
        await monitor.check(now=TOWER_TS)
    assert channel.pages == []

    write_beat(hb, ts=TOWER_TS + 900, unacked=2)
    verdict = await monitor.check(now=TOWER_TS + 900)
    assert verdict.escalated is True
    assert verdict.unacked_for_s == 900.0
    assert channel.severities == [Severity.CRITICAL]
    assert "UNACKNOWLEDGED" in channel.pages[0].message


async def test_escalation_is_edge_triggered(tmp_path: Path) -> None:
    """One page per episode -- an escalation channel that repeats becomes the channel the
    operator is already ignoring."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=10.0)

    for offset in (0, 10, 20, 30):
        write_beat(hb, ts=TOWER_TS + offset, unacked=1)
        await monitor.check(now=TOWER_TS + offset)
    assert len(channel.pages) == 1


async def test_re_escalation_reminder_is_opt_in_and_rate_limited(tmp_path: Path) -> None:
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=0.0, re_escalate_every_s=100.0)

    write_beat(hb, ts=TOWER_TS, unacked=1)
    await monitor.check(now=TOWER_TS)
    assert len(channel.pages) == 1

    write_beat(hb, ts=TOWER_TS + 50, unacked=1)  # too soon for a reminder
    await monitor.check(now=TOWER_TS + 50)
    assert len(channel.pages) == 1

    write_beat(hb, ts=TOWER_TS + 100, unacked=1)
    await monitor.check(now=TOWER_TS + 100)
    assert len(channel.pages) == 2


# --- fail-closed readings of the count -----------------------------------------------


async def test_minus_one_sentinel_escalates_immediately(tmp_path: Path) -> None:
    """`FileHeartbeat` writes -1 when the count source raises. That is "blind", not "zero" --
    and blind must not wait out a threshold that assumes we can see."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=9_000.0)

    write_beat(hb, ts=TOWER_TS, unacked=-1)
    verdict = await monitor.check(now=TOWER_TS)

    assert verdict.escalated is True
    assert channel.severities == [Severity.CRITICAL]
    assert "-1 sentinel" in channel.pages[0].message


async def test_a_count_that_vanishes_at_runtime_escalates_immediately(tmp_path: Path) -> None:
    """Startup refuses an absent key; at runtime we cannot refuse, so we escalate. Reading it
    as zero here would be the same bug one process later."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=9_000.0)

    write_beat(hb, ts=TOWER_TS, unacked=None)
    assert (await monitor.check(now=TOWER_TS)).escalated is True
    assert "not wired" in channel.pages[0].message


async def test_an_unknown_schema_at_runtime_escalates_immediately(tmp_path: Path) -> None:
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel)

    write_beat(hb, ts=TOWER_TS, unacked=0, schema=HEARTBEAT_SCHEMA_VERSION + 1)
    assert (await monitor.check(now=TOWER_TS)).escalated is True
    assert "does not understand" in channel.pages[0].message


# --- staleness belongs to the dead-man's-switch --------------------------------------


async def test_a_stale_beat_warns_once_and_never_escalates_on_the_count(tmp_path: Path) -> None:
    """Double-paging one condition from two processes trains the operator to ignore both.
    The WARN is one-shot and doubles as proof the escalation channel is alive."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, max_silence_s=180.0)

    write_beat(hb, ts=TOWER_TS, unacked=5)
    for offset in (500, 600, 700):
        verdict = await monitor.check(now=TOWER_TS + offset)
        assert verdict.fresh is False and verdict.escalated is False
    assert channel.severities == [Severity.WARN]
    assert "BLIND" in channel.pages[0].message


async def test_a_future_dated_beat_is_a_fault_not_freshness(tmp_path: Path) -> None:
    """Same fail-closed skew guard the dead-man's-switch applies: a ts ahead of our clock is a
    stuck/forged/skewed beat, so we must not act on the count it carries."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=0.0)

    write_beat(hb, ts=TOWER_TS + 5_000, unacked=3)
    verdict = await monitor.check(now=TOWER_TS)

    assert verdict.fresh is False and verdict.escalated is False
    assert channel.severities == [Severity.WARN]
    assert "future-dated" in channel.pages[0].message


async def test_an_absent_heartbeat_at_runtime_does_not_escalate_on_the_count(tmp_path: Path) -> None:
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=0.0)

    verdict = await monitor.check(now=TOWER_TS)
    assert verdict.fresh is False and verdict.escalated is False
    assert channel.severities == [Severity.WARN]


async def test_going_blind_does_not_rewind_the_escalation_clock(tmp_path: Path) -> None:
    """A tower that dies WHILE a CRITICAL is un-ACK'd must not buy itself a fresh countdown."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=300.0, max_silence_s=180.0)

    write_beat(hb, ts=TOWER_TS, unacked=1)
    await monitor.check(now=TOWER_TS)  # clock starts
    await monitor.check(now=TOWER_TS + 1_000)  # tower silent -> blind WARN
    assert monitor.state.first_unacked_ts == TOWER_TS

    write_beat(hb, ts=TOWER_TS + 1_100, unacked=1)  # tower back, still un-ACK'd
    verdict = await monitor.check(now=TOWER_TS + 1_100)
    assert verdict.escalated is True  # would be False had the blind window reset `first_unacked_ts`


# --- recovery ------------------------------------------------------------------------


async def test_recovery_pages_info_and_resets(tmp_path: Path) -> None:
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=0.0)

    write_beat(hb, ts=TOWER_TS, unacked=1)
    await monitor.check(now=TOWER_TS)
    write_beat(hb, ts=TOWER_TS + 10, unacked=0)
    verdict = await monitor.check(now=TOWER_TS + 10)

    assert verdict.recovered is True
    assert channel.severities == [Severity.CRITICAL, Severity.INFO]
    assert monitor.state == EscalationState()  # fully reset -> the next episode escalates again

    write_beat(hb, ts=TOWER_TS + 20, unacked=1)
    assert (await monitor.check(now=TOWER_TS + 20)).escalated is True


async def test_zero_without_a_prior_escalation_pages_nothing(tmp_path: Path) -> None:
    """The healthy steady state must be silent."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel)

    write_beat(hb, ts=TOWER_TS, unacked=0)
    await monitor.check(now=TOWER_TS)
    assert channel.pages == []


async def test_a_transient_non_zero_that_clears_never_escalates(tmp_path: Path) -> None:
    """An operator who ACKs promptly must reset the clock, not shorten the next episode."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=300.0)

    write_beat(hb, ts=TOWER_TS, unacked=1)
    await monitor.check(now=TOWER_TS)
    write_beat(hb, ts=TOWER_TS + 60, unacked=0)  # ACK'd well inside the window
    await monitor.check(now=TOWER_TS + 60)
    write_beat(hb, ts=TOWER_TS + 120, unacked=1)  # a new situation
    await monitor.check(now=TOWER_TS + 120)
    write_beat(hb, ts=TOWER_TS + 320, unacked=1)  # 200s into the NEW episode, not 320
    await monitor.check(now=TOWER_TS + 320)

    assert channel.pages == []


# --- delivery failures ---------------------------------------------------------------


async def test_a_failed_send_never_advances_fired_and_never_crashes(tmp_path: Path) -> None:
    """The escalation channel being down is the least surprising failure here. It must retry,
    not crash, and must not record an escalation that never left the building."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    channel.fail_next = 1
    monitor = make_monitor(hb, channel, escalate_after_s=0.0)

    write_beat(hb, ts=TOWER_TS, unacked=1)
    verdict = await monitor.check(now=TOWER_TS)
    assert verdict.escalated is False
    assert monitor.state.fired is False

    write_beat(hb, ts=TOWER_TS + 60, unacked=1)
    assert (await monitor.check(now=TOWER_TS + 60)).escalated is True


async def test_a_failed_recovery_send_is_retried(tmp_path: Path) -> None:
    """Leaving the operator on a CRITICAL that has already passed is its own alert-fatigue bug."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=0.0)

    write_beat(hb, ts=TOWER_TS, unacked=1)
    await monitor.check(now=TOWER_TS)
    channel.fail_next = 1
    write_beat(hb, ts=TOWER_TS + 10, unacked=0)
    assert (await monitor.check(now=TOWER_TS + 10)).recovered is False
    assert monitor.state.fired is True  # not cleared -> the recovery is still owed

    write_beat(hb, ts=TOWER_TS + 20, unacked=0)
    assert (await monitor.check(now=TOWER_TS + 20)).recovered is True


# --- persisted state ------------------------------------------------------------------


async def test_a_restart_loop_cannot_defer_escalation(tmp_path: Path) -> None:
    """The reason the clock is on disk. With in-memory state, a process that dies every check
    restarts the countdown forever -- and "the host is sick" is exactly when you want the page."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()

    write_beat(hb, ts=TOWER_TS, unacked=1)
    await make_monitor(hb, channel, escalate_after_s=300.0).check(now=TOWER_TS)

    for offset in (60, 120, 180, 240):  # a fresh process each time
        write_beat(hb, ts=TOWER_TS + offset, unacked=1)
        assert (await make_monitor(hb, channel, escalate_after_s=300.0).check(now=TOWER_TS + offset)).escalated is False

    write_beat(hb, ts=TOWER_TS + 300, unacked=1)
    reborn = make_monitor(hb, channel, escalate_after_s=300.0)
    assert reborn.state.first_unacked_ts == TOWER_TS  # loaded from disk, not reset
    assert (await reborn.check(now=TOWER_TS + 300)).escalated is True


async def test_the_state_file_is_created_0600_beside_the_heartbeat(tmp_path: Path) -> None:
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel)
    write_beat(hb, ts=TOWER_TS, unacked=1)
    await monitor.check(now=TOWER_TS)

    state_file = default_state_path(hb)
    assert monitor.state_path == state_file
    assert state_file.parent == hb.parent
    assert json.loads(state_file.read_text())["first_unacked_ts"] == TOWER_TS
    if os.name == "posix":
        assert state_file.stat().st_mode & 0o777 == 0o600


async def test_a_corrupt_state_file_starts_fresh_rather_than_bricking_the_monitor(tmp_path: Path) -> None:
    """Refusing to start on a corrupt state file would convert cosmetic damage into no
    escalation at all -- strictly the worse failure. The deferral is one window, not unbounded."""
    hb = tmp_path / "hb.json"
    state = default_state_path(hb)
    state.write_text("}{ not json")
    state.chmod(0o600)
    channel = RecordingChannel()

    write_beat(hb, ts=TOWER_TS, unacked=1)
    monitor = make_monitor(hb, channel, escalate_after_s=0.0)
    assert monitor.state == EscalationState()
    assert (await monitor.check(now=TOWER_TS)).escalated is True


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits")
async def test_a_group_writable_state_file_is_not_trusted(tmp_path: Path) -> None:
    """Anyone who can write this file can defer an escalation, so it is held to the same 0600
    bar as the ACK inbox and the webhook secret."""
    hb = tmp_path / "hb.json"
    state = default_state_path(hb)
    state.write_text(json.dumps({"first_unacked_ts": TOWER_TS - 10_000, "fired": False}))
    state.chmod(0o666)

    write_beat(hb, ts=TOWER_TS, unacked=1)
    monitor = make_monitor(hb, RecordingChannel(), escalate_after_s=300.0)

    assert monitor.state == EscalationState()  # the planted early timestamp is ignored
    assert (await monitor.check(now=TOWER_TS)).escalated is False


async def test_an_unpersistable_state_file_logs_but_does_not_crash(tmp_path: Path) -> None:
    """A read-only or full filesystem costs restart-durability, not the escalation itself."""
    hb = tmp_path / "hb.json"
    write_beat(hb, ts=TOWER_TS, unacked=1)
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=0.0, state_path=tmp_path / "no-such-dir" / "state.json")

    assert (await monitor.check(now=TOWER_TS)).escalated is True
    assert monitor.state.fired is True


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only path types")
async def test_a_state_path_that_is_not_a_regular_file_starts_fresh(tmp_path: Path) -> None:
    hb = tmp_path / "hb.json"
    directory = tmp_path / "state-dir"
    directory.mkdir()
    monitor = make_monitor(hb, RecordingChannel(), state_path=directory)
    assert monitor.state == EscalationState()


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only symlink refusal")
async def test_a_symlinked_state_file_is_refused(tmp_path: Path) -> None:
    """O_NOFOLLOW: a symlink lets someone point our 0600-checked read at a file they control."""
    hb = tmp_path / "hb.json"
    real = tmp_path / "real.json"
    real.write_text(json.dumps({"first_unacked_ts": 1.0, "fired": False}))
    real.chmod(0o600)
    link = tmp_path / "state.json"
    link.symlink_to(real)

    assert make_monitor(hb, RecordingChannel(), state_path=link).state == EscalationState()


async def test_an_oversized_state_file_starts_fresh(tmp_path: Path) -> None:
    from pyrxd.gravity.watch.escalation import MAX_STATE_FILE_BYTES

    hb = tmp_path / "hb.json"
    state = default_state_path(hb)
    state.write_text(" " * (MAX_STATE_FILE_BYTES + 10))
    state.chmod(0o600)
    assert make_monitor(hb, RecordingChannel()).state == EscalationState()


def test_beat_reading_validates_its_fields() -> None:
    from pyrxd.gravity.watch.escalation import BeatReading

    with pytest.raises(ValidationError):
        BeatReading(ts="now", unacked=0, schema_version=1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        BeatReading(ts=1.0, unacked=1.5, schema_version=1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        BeatReading(ts=1.0, unacked=0, schema_version="1")  # type: ignore[arg-type]


def test_a_malformed_url_still_compares_conservatively() -> None:
    """An unparseable port must not make two identical URLs look like distinct channels."""
    with pytest.raises(ValidationError, match="same endpoint"):
        check_distinct_channels("https://host:notaport/x", "https://host:notaport/x")


def test_escalation_state_validates_its_fields() -> None:
    with pytest.raises(ValidationError):
        EscalationState(first_unacked_ts="soon")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        EscalationState(fired="yes")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        EscalationState(fired=True)  # fired with nothing recorded is not a reachable state


# --- the loop -------------------------------------------------------------------------


async def test_run_escalation_monitor_honors_max_iterations(tmp_path: Path) -> None:
    hb = tmp_path / "hb.json"
    write_beat(hb, ts=TOWER_TS, unacked=0)
    monitor = make_monitor(hb, RecordingChannel())
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    checks = await run_escalation_monitor(monitor, interval_s=30.0, sleep=fake_sleep, max_iterations=3)

    assert checks == 3
    assert slept == [30.0, 30.0]  # no trailing sleep after the last check


async def test_run_escalation_monitor_rejects_a_wrong_type() -> None:
    with pytest.raises(ValidationError):
        await run_escalation_monitor(object(), interval_s=1.0)  # type: ignore[arg-type]


def test_monitor_validates_its_thresholds(tmp_path: Path) -> None:
    for kwargs in ({"escalate_after_s": -1.0}, {"max_silence_s": 0.0}, {"re_escalate_every_s": -5.0}):
        with pytest.raises(ValidationError):
            make_monitor(tmp_path / "hb.json", RecordingChannel(), **kwargs)


# --- the console-script shell ---------------------------------------------------------


def test_main_runs_a_single_check_and_exits_clean(tmp_path) -> None:
    """The happy path end to end through the real shell: gates pass, one check runs, state is
    written. Nothing is sent (the count is zero), so no network is touched."""
    hb = tmp_path / "hb.json"
    write_beat(hb, ts=TOWER_TS, unacked=1)
    code = escalation_main(
        [
            "--heartbeat-file",
            str(hb),
            "--webhook-url",
            "https://escalate.example/x",
            "--primary-webhook-url",
            "https://ntfy.sh/wt",
            # The fixed test timestamp is ancient in wall-clock terms, and the threshold is set
            # past the heat death of the test suite: the beat counts as fresh, the count is
            # observed and recorded, and nothing is ever sent.
            "--max-silence-s",
            "1e12",
            "--escalate-after-s",
            "1e12",
            "--state-file",
            str(tmp_path / "state.json"),
            "--once",
        ]
    )
    assert code == 0
    state = json.loads((tmp_path / "state.json").read_text())
    assert state["fired"] is False
    assert state["first_unacked_ts"] == TOWER_TS  # the clock started, on disk, from one check


def test_main_refuses_a_bad_webhook_secret_file(tmp_path, capsys) -> None:
    """Secret handling is `cli_secrets.resolve_secret`, not a re-implementation: its 0600 gate
    surfaces here as the same exit code every other watchtower entrypoint produces."""
    hb = tmp_path / "hb.json"
    write_beat(hb, ts=TOWER_TS, unacked=0)
    secret = tmp_path / "secret"
    secret.write_text("hunter2")
    secret.chmod(0o644)
    code = escalation_main(
        [
            "--heartbeat-file",
            str(hb),
            "--webhook-url",
            "https://escalate.example/x",
            "--primary-webhook-url",
            "https://ntfy.sh/wt",
            "--webhook-secret-file",
            str(secret),
            "--once",
        ]
    )
    assert code == 1
    assert "must be 0o600" in capsys.readouterr().err


def test_main_refuses_a_same_channel_config(tmp_path, capsys) -> None:
    """A typed error out of package code, an exit CODE out of the shell -- never a
    process-killing SystemExit an embedder cannot catch."""
    hb = tmp_path / "hb.json"
    write_beat(hb, unacked=0)
    code = escalation_main(
        [
            "--heartbeat-file",
            str(hb),
            "--webhook-url",
            "https://ntfy.sh/wt",
            "--primary-webhook-url",
            "https://ntfy.sh/wt",
            "--once",
        ]
    )
    assert code == 1
    assert "same endpoint" in capsys.readouterr().err


def test_main_requires_the_primary_url_for_the_distinctness_check(tmp_path, capsys) -> None:
    """Distinctness is ENFORCED, so the monitor needs to be told what it must differ from."""
    hb = tmp_path / "hb.json"
    write_beat(hb, unacked=0)
    code = escalation_main(["--heartbeat-file", str(hb), "--webhook-url", "https://escalate.example/x", "--once"])
    assert code == 1
    assert "--primary-webhook-url is required" in capsys.readouterr().err


def test_main_refuses_an_unwired_heartbeat(tmp_path, capsys) -> None:
    hb = tmp_path / "hb.json"
    write_beat(hb, unacked=None)
    code = escalation_main(
        [
            "--heartbeat-file",
            str(hb),
            "--webhook-url",
            "https://escalate.example/x",
            "--primary-webhook-url",
            "https://ntfy.sh/wt",
            "--once",
        ]
    )
    assert code == 1
    assert "unacked_critical" in capsys.readouterr().err


# --- end to end against the real producer ---------------------------------------------


async def test_ack_then_escalation_to_a_different_intent_re_arms_the_count(tmp_path: Path) -> None:
    """The reason `DedupAlerter.ack` keys on the EXACT intent, proven through the whole chain.

    The operator ACKs a claim race; the situation then worsens into a *different* CRITICAL
    (SQUEEZED). If the ACK were keyed by swap_id alone, the count would stay at zero and this
    monitor would never escalate the worse situation. It is keyed by intent, so the count rises
    again -- and once it persists, the escalation fires on the second channel.
    """
    hb = tmp_path / "hb.json"
    inbox_path = tmp_path / "acks"
    alerter = DedupAlerter(channel=RecordingChannel())
    inbox = FileAckInbox(inbox_path)
    tower_clock = {"ts": TOWER_TS}
    beat = FileHeartbeat(hb, clock=lambda: tower_clock["ts"], unacked_critical=alerter.unacked_critical_count)
    escalation_channel = RecordingChannel()
    monitor = make_monitor(hb, escalation_channel, escalate_after_s=300.0)

    results = [ReconcileResult("swap-1", Decision(Intent.PAGE_CLAIM, reason="claim race"))]

    # 1) a CRITICAL claim race is paged and rides the heartbeat
    await alerter.handle("swap-1", Decision(Intent.PAGE_CLAIM, reason="claim race"))
    beat(1, results)
    assert json.loads(hb.read_text())["unacked_critical"] == 1
    assert (await monitor.check(now=tower_clock["ts"])).escalated is False

    # 2) the operator ACKs it -> the count clears, the escalation clock resets
    inbox_path.write_text("swap-1\n")
    inbox_path.chmod(0o600)
    for swap_id in inbox.drain():
        alerter.ack(swap_id)
    tower_clock["ts"] += 60
    beat(2, results)
    assert json.loads(hb.read_text())["unacked_critical"] == 0
    await monitor.check(now=tower_clock["ts"])
    assert monitor.state.first_unacked_ts is None

    # 3) the situation ESCALATES to a different CRITICAL intent -- the ACK does not cover it
    await alerter.handle("swap-1", Decision(Intent.PAGE_SQUEEZED, reason="winner-take-all"))
    tower_clock["ts"] += 60
    beat(3, results)
    assert json.loads(hb.read_text())["unacked_critical"] == 1
    assert (await monitor.check(now=tower_clock["ts"])).escalated is False  # clock restarts here

    # 4) it stays unacknowledged past the threshold -> the SECOND channel is paged
    tower_clock["ts"] += 300
    beat(4, results)
    verdict = await monitor.check(now=tower_clock["ts"])
    assert verdict.escalated is True
    assert escalation_channel.severities == [Severity.CRITICAL]


# --- a CRITICAL that opens after the escalation, while the count never returns to zero ---------


def write_counted_beat(path: Path, *, ts: float, unacked: int, opened: int | None) -> None:
    """A current-schema beat with the tower's `critical_opened` counter (`None` omits it: an older tower)."""
    data: dict = {"schema_version": HEARTBEAT_SCHEMA_VERSION, "ts": ts, "unacked_critical": unacked}
    if opened is not None:
        data["critical_opened"] = opened
    path.write_text(json.dumps(data))


async def _run_beats(monitor: EscalationMonitor, hb: Path, beats: list[tuple[float, int, int | None]]) -> None:
    for offset, unacked, opened in beats:
        write_counted_beat(hb, ts=TOWER_TS + offset, unacked=unacked, opened=opened)
        await monitor.check(now=TOWER_TS + offset)


async def test_a_second_swaps_page_that_overlaps_an_escalated_one_escalates_too(tmp_path: Path) -> None:
    """Swap A escalates; swap B's CRITICAL opens before A is ACKed, then A is ACKed. The count reads 1, 1,
    2, 1, ... and never returns to zero, so B, un-ACKed for an hour, used to get no escalation at all."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)
    await _run_beats(monitor, hb, [(0, 1, 1), (900, 1, 1), (1000, 2, 2), (1100, 1, 2), (1800, 1, 2)])
    assert len(channel.pages) == 1  # B has been un-ACKed for 800 s: not yet
    await _run_beats(monitor, hb, [(1900, 1, 2)])
    assert len(channel.pages) == 2
    assert "opened after the last escalation" in channel.pages[1].message
    assert "900s" in channel.pages[1].message
    # And once only: B's escalation is edge-triggered like the first.
    await _run_beats(monitor, hb, [(2800, 1, 2), (3700, 1, 2), (9000, 1, 2)])
    assert len(channel.pages) == 2


async def test_an_ack_and_a_new_page_between_two_checks_still_escalates(tmp_path: Path) -> None:
    """A is ACKed and B opens between two checks: the count the monitor reads stays 1 throughout. Only the
    tower's opened counter shows that the page now outstanding is a different one."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)
    await _run_beats(monitor, hb, [(0, 1, 1), (900, 1, 1), (960, 1, 2), (1860, 1, 2)])
    assert len(channel.pages) == 2


async def test_a_tower_without_the_counter_falls_back_to_a_rising_count(tmp_path: Path) -> None:
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)
    await _run_beats(monitor, hb, [(0, 1, None), (900, 1, None), (1000, 2, None), (1100, 1, None)])
    # The count fell back to the escalated 1, so the rise's wait is dropped (it cannot tell A from B).
    assert monitor.state.rearm_since_ts is None
    await _run_beats(monitor, hb, [(1200, 2, None), (2099, 2, None)])
    assert len(channel.pages) == 1
    await _run_beats(monitor, hb, [(2100, 2, None)])
    assert len(channel.pages) == 2


async def test_one_long_episode_with_an_unchanged_counter_escalates_once(tmp_path: Path) -> None:
    """Honest path: the same page, un-ACKed for hours, with the counter where it was, is one escalation."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)
    await _run_beats(monitor, hb, [(0, 2, 2), (900, 2, 2), (5000, 2, 2), (20000, 1, 2), (40000, 1, 2)])
    assert len(channel.pages) == 1


async def test_a_tower_restart_that_resets_the_counter_counts_as_new(tmp_path: Path) -> None:
    """The restarted tower lost its ACKs and re-opens what is still live: its counter starts again from 0."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)
    await _run_beats(monitor, hb, [(0, 1, 5), (900, 1, 5), (1000, 1, 1), (1900, 1, 1)])
    assert len(channel.pages) == 2


async def test_a_restarted_tower_whose_counter_climbs_back_still_escalates_a_new_page(tmp_path: Path) -> None:
    """Release panel M1. B escalates at counter 2, count 1. The tower restarts: B re-opens (counter 1) and
    a new page C opens (counter 2, count 2) before the monitor's next check. The counter is back at the
    escalated value, so only the count shows C; it must escalate once C has been un-ACKed for the
    threshold."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)
    await _run_beats(monitor, hb, [(0, 1, 1), (900, 1, 1), (1000, 2, 2), (1100, 1, 2), (1900, 1, 2)])
    assert len(channel.pages) == 2
    assert (monitor.state.escalated_opened, monitor.state.escalated_count) == (2, 1)
    # The monitor's next check already sees both opens: counter 2 again, count 2.
    await _run_beats(monitor, hb, [(2000, 2, 2), (2899, 2, 2)])
    assert len(channel.pages) == 2
    await _run_beats(monitor, hb, [(2900, 2, 2)])
    assert len(channel.pages) == 3
    assert "opened after the last escalation" in channel.pages[2].message


async def test_a_state_file_from_before_the_counter_keys_re_arms_on_a_later_rise(tmp_path: Path) -> None:
    """Release panel lane 6 L2. A 0.28.0 monitor wrote `fired` with no record of what it covered. The
    upgraded monitor takes its first beat as the baseline, so a later rise escalates, and an unchanged
    episode still escalates only once."""
    hb = tmp_path / "hb.json"
    state_path = default_state_path(hb)
    state_path.write_text(
        json.dumps({"first_unacked_ts": TOWER_TS, "last_escalated_ts": TOWER_TS + 900, "fired": True})
    )
    os.chmod(state_path, 0o600)
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)
    assert (monitor.state.fired, monitor.state.escalated_count) == (True, None)
    await _run_beats(monitor, hb, [(1000, 1, 3), (5000, 1, 3)])
    assert channel.pages == []
    assert (monitor.state.escalated_opened, monitor.state.escalated_count) == (3, 1)
    await _run_beats(monitor, hb, [(6000, 2, 4), (6900, 2, 4)])
    assert len(channel.pages) == 1


async def test_the_rearm_wait_survives_a_monitor_restart(tmp_path: Path) -> None:
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)
    await _run_beats(monitor, hb, [(0, 1, 1), (900, 1, 1), (1000, 2, 2)])
    restarted = make_monitor(hb, channel, escalate_after_s=900.0)
    assert restarted.state.escalated_opened == 1
    assert restarted.state.rearm_since_ts == TOWER_TS + 1000
    await _run_beats(restarted, hb, [(1900, 2, 2)])
    assert len(channel.pages) == 2


async def test_recovery_clears_the_rearm_state(tmp_path: Path) -> None:
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)
    await _run_beats(monitor, hb, [(0, 1, 1), (900, 1, 1), (1000, 2, 2), (1100, 0, 2)])
    st = monitor.state
    assert (st.fired, st.escalated_opened, st.escalated_count, st.rearm_since_ts) == (False, None, None, None)


def test_read_beat_takes_the_opened_counter_only_as_a_non_negative_int(tmp_path: Path) -> None:
    hb = tmp_path / "hb.json"
    for raw, expected in ((3, 3), (0, 0), (-1, None), (True, None), ("3", None), (1.5, None)):
        hb.write_text(json.dumps({"schema_version": HEARTBEAT_SCHEMA_VERSION, "ts": 1.0, "critical_opened": raw}))
        assert read_beat(hb).opened == expected
    with pytest.raises(ValidationError):
        EscalationState(escalated_opened=-1)


async def test_two_overlapping_swaps_end_to_end_through_the_real_producer(tmp_path: Path) -> None:
    """DedupAlerter -> FileHeartbeat -> EscalationMonitor: swap B's page, opened while swap A's escalated
    page is still un-ACKed, escalates once B has been un-ACKed past the threshold."""
    hb = tmp_path / "hb.json"
    alerter = DedupAlerter(channel=RecordingChannel())
    tower_clock = {"ts": TOWER_TS}
    beat = FileHeartbeat(
        hb,
        clock=lambda: tower_clock["ts"],
        unacked_critical=alerter.unacked_critical_count,
        critical_opened=alerter.critical_opened_count,
    )
    escalation_channel = RecordingChannel()
    monitor = make_monitor(hb, escalation_channel, escalate_after_s=300.0)
    claim = Decision(Intent.PAGE_CLAIM, reason="claim race", situation="claim_race")

    async def tick(advance: float, *swaps: str) -> None:
        tower_clock["ts"] += advance
        for swap_id in swaps:
            await alerter.handle(swap_id, claim)
        beat(1, [])
        await monitor.check(now=tower_clock["ts"])

    await tick(0, "swap-a")
    await tick(300, "swap-a")
    assert len(escalation_channel.pages) == 1
    await tick(30, "swap-a", "swap-b")
    assert json.loads(hb.read_text())["unacked_critical"] == 2
    assert alerter.ack("swap-a", "page_claim:claim_race") is True
    await tick(30, "swap-a", "swap-b")
    assert json.loads(hb.read_text())["unacked_critical"] == 1
    await tick(240, "swap-a", "swap-b")
    assert len(escalation_channel.pages) == 1  # B un-ACKed for 270 s of the tower's clock
    await tick(30, "swap-a", "swap-b")
    assert len(escalation_channel.pages) == 2


async def test_the_opened_counter_counts_opens_not_repages(tmp_path: Path) -> None:
    alerter = DedupAlerter(channel=RecordingChannel(), situation_hold_ticks=1)
    claim = Decision(Intent.PAGE_CLAIM, reason="claim race", situation="claim_race")
    for _ in range(5):  # one situation re-paged every tick
        await alerter.handle("swap-a", claim)
    assert alerter.critical_opened_count() == 1
    await alerter.handle("swap-a", Decision(Intent.PAGE_SQUEEZED, reason="squeeze", situation="claim_race"))
    assert alerter.critical_opened_count() == 2
    for _ in range(3):  # quiet ticks close both situations
        alerter.resolve("swap-a")
    await alerter.handle("swap-a", claim)  # the same danger coming back is a new open
    assert alerter.critical_opened_count() == 3
    await alerter.handle("swap-b", Decision(Intent.PAGE_REFUND, reason="refund", situation="btc_refund_due"))
    assert alerter.critical_opened_count() == 3  # a WARN is not CRITICAL
    await alerter.handle(
        "swap-b", Decision(Intent.PAGE_REFUND, reason="refund", situation="btc_refund_due", urgent=True)
    )
    assert alerter.critical_opened_count() == 4  # ...until it turns urgent


async def test_an_undelivered_critical_counts_once_when_it_opens(tmp_path: Path) -> None:
    channel = RecordingChannel()
    alerter = DedupAlerter(channel=channel)
    claim = Decision(Intent.PAGE_CLAIM, reason="claim race", situation="claim_race")
    channel.fail_next = 2
    for _ in range(2):
        with pytest.raises(RuntimeError):
            await alerter.handle("swap-a", claim)
    await alerter.handle("swap-a", claim)  # delivered at last: the same open situation
    assert alerter.critical_opened_count() == 1


@pytest.mark.parametrize("raw_ts", ["NaN", "Infinity"])
async def test_a_non_finite_beat_ts_reads_as_no_timestamp(tmp_path: Path, raw_ts: str) -> None:
    hb = tmp_path / "hb.json"
    hb.write_text(f'{{"schema_version": {HEARTBEAT_SCHEMA_VERSION}, "ts": {raw_ts}, "unacked_critical": 1}}')
    assert read_beat(hb).ts is None
    channel = RecordingChannel()
    verdict = await make_monitor(hb, channel).check(now=TOWER_TS)
    assert verdict.fresh is False
    assert "absent or unreadable" in channel.pages[0].message


@pytest.mark.parametrize("field", ["escalate_after_s", "max_silence_s", "re_escalate_every_s"])
@pytest.mark.parametrize("bad", [float("nan"), float("inf")])
def test_monitor_refuses_a_non_finite_threshold(tmp_path: Path, field: str, bad: float) -> None:
    kwargs = {"escalate_after_s": 900.0, "max_silence_s": 180.0, "re_escalate_every_s": 0.0, field: bad}
    with pytest.raises(ValidationError):
        EscalationMonitor(heartbeat_path=tmp_path / "hb.json", channel=RecordingChannel(), **kwargs)


# ── release Mythos C-1, C-2 ──


class _Tower:
    """One tower process: a real `FileHeartbeat` (its own boot token) over a settable count and counter."""

    def __init__(self, hb: Path) -> None:
        self.ts = TOWER_TS
        self.unacked = 0
        self.opened = 0
        self._beat = FileHeartbeat(
            hb, clock=lambda: self.ts, unacked_critical=lambda: self.unacked, critical_opened=lambda: self.opened
        )

    async def beat(self, monitor: EscalationMonitor, offset: float, unacked: int, opened: int) -> None:
        self.ts, self.unacked, self.opened = TOWER_TS + offset, unacked, opened
        self._beat(1, [])
        await monitor.check(now=self.ts)


async def test_a_restarted_tower_whose_first_beat_repeats_the_escalated_pair_still_escalates(tmp_path: Path) -> None:
    """Release Mythos C-1. A's CRITICAL escalates at (opened 1, count 1). The tower restarts; A resolved
    while it was down, and B's claim race now pages: the new process's first beat is again (1, 1). The
    pair alone cannot tell B from A, so B stayed un-ACKed for hours with no second-channel page. The
    heartbeat's boot token shows the restart."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)
    first = _Tower(hb)
    await first.beat(monitor, 0, 1, 1)
    await first.beat(monitor, 900, 1, 1)
    assert len(channel.pages) == 1
    second = _Tower(hb)  # the restarted tower process
    await second.beat(monitor, 1000, 1, 1)
    await second.beat(monitor, 1899, 1, 1)
    assert len(channel.pages) == 1  # B un-ACKed for 899 s: not yet
    await second.beat(monitor, 1900, 1, 1)
    assert len(channel.pages) == 2
    # And once: B's escalation is edge-triggered like the first.
    await second.beat(monitor, 9000, 1, 1)
    assert len(channel.pages) == 2


async def test_the_same_tower_repeating_the_escalated_pair_does_not_re_escalate(tmp_path: Path) -> None:
    # The pair: without a restart, an unchanged (1, 1) for hours is the one episode already escalated.
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)
    tower = _Tower(hb)
    for offset in (0, 900, 1000, 1900, 9000, 40000):
        await tower.beat(monitor, offset, 1, 1)
    assert len(channel.pages) == 1


async def test_the_escalated_boot_survives_a_monitor_restart(tmp_path: Path) -> None:
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)
    first = _Tower(hb)
    await first.beat(monitor, 0, 1, 1)
    await first.beat(monitor, 900, 1, 1)
    restarted_monitor = make_monitor(hb, channel, escalate_after_s=900.0)
    assert restarted_monitor.state.escalated_boot == json.loads(hb.read_text())["boot"]
    second = _Tower(hb)
    await second.beat(restarted_monitor, 1000, 1, 1)
    await second.beat(restarted_monitor, 1900, 1, 1)
    assert len(channel.pages) == 2


async def test_a_state_file_without_the_boot_key_takes_the_next_beat_as_its_baseline(tmp_path: Path) -> None:
    # A monitor upgraded mid-episode: no escalated_boot recorded. The next beat's boot is the baseline,
    # so the same tower does not re-escalate, and a later restart does.
    hb = tmp_path / "hb.json"
    state_path = default_state_path(hb)
    state_path.write_text(
        json.dumps(
            {
                "first_unacked_ts": TOWER_TS,
                "last_escalated_ts": TOWER_TS + 900,
                "fired": True,
                "escalated_opened": 1,
                "escalated_count": 1,
            }
        )
    )
    os.chmod(state_path, 0o600)
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)
    tower = _Tower(hb)
    await tower.beat(monitor, 1000, 1, 1)
    await tower.beat(monitor, 5000, 1, 1)
    assert channel.pages == []
    second = _Tower(hb)
    await second.beat(monitor, 6000, 1, 1)
    await second.beat(monitor, 6900, 1, 1)
    assert len(channel.pages) == 1


@pytest.mark.parametrize("boot", ["", "XYZ", "ab" * 40, 7, None])
def test_a_malformed_boot_token_reads_as_none(tmp_path: Path, boot) -> None:
    hb = tmp_path / "hb.json"
    data = {"schema_version": HEARTBEAT_SCHEMA_VERSION, "ts": TOWER_TS, "unacked_critical": 1, "boot": boot}
    hb.write_text(json.dumps(data))
    assert read_beat(hb).boot is None


async def test_the_recovery_page_does_not_claim_an_acknowledgement(tmp_path: Path) -> None:
    """Release Mythos C-2: the count also returns to 0 when the situation closes or the tower restarts
    with nothing live. The recovery page said every page was acknowledged when nobody had ACKed."""
    hb = tmp_path / "hb.json"
    channel = RecordingChannel()
    monitor = make_monitor(hb, channel, escalate_after_s=900.0)
    await _run_beats(monitor, hb, [(0, 1, 1), (900, 1, 1), (1000, 0, 1)])
    assert len(channel.pages) == 2
    text = channel.pages[1].message
    assert "escalation cleared" in text
    assert "are acknowledged" not in text and "does not mean anyone acknowledged" in text
