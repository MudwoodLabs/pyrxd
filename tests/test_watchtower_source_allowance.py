"""When one slow chain source is cut for the rest of a tick, and what a call without an answer says.

Everything here runs on the simulated clock of ``test_watchtower_arm_claim``, so the times are exact.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import pytest

from pyrxd.gravity.watch import adapters
from pyrxd.gravity.watch.source_allowance import (
    AllowanceExhausted,
    BoundedSource,
    SourceAllowance,
    SourceAllowances,
)
from pyrxd.network.source_identity import source_key
from pyrxd.security.errors import NetworkError, TransportError

from test_watchtower_arm_claim import _warp  # isort: skip

_OUTPOINT = f"{'ab' * 32}:0"


class _Source:
    async def read(self, seconds: float) -> str:
        await asyncio.sleep(seconds)
        return "read"


def _group(count: int, seconds: float = 120.0, kind: str = "ElectrumX") -> tuple[SourceAllowances, list[Any]]:
    allowances = SourceAllowances(seconds)
    names = ("alpha", "beta", "gamma", "delta")[:count]
    return allowances, [
        BoundedSource(_Source(), allowances.for_source(kind, source_key(f"wss://electrum.{n}.example"))) for n in names
    ]


async def _reads(source: Any, seconds: float, times: int = 1) -> None:
    for _ in range(times):
        assert await source.read(seconds) == "read"


async def _is_cut(source: Any) -> bool:
    loop = asyncio.get_running_loop()
    started = loop.time()
    try:
        await source.read(1)
    except AllowanceExhausted:
        assert loop.time() - started < 0.01  # at once
        return True
    return False


# --------------------------------------------------------------------------- the rule


def test_a_source_far_slower_than_two_others_is_cut_when_its_allowance_runs_out() -> None:
    async def run() -> None:
        allowances, (a, b, c) = _group(3)
        await _reads(b, 1)
        await _reads(c, 4)
        started = asyncio.get_running_loop().time()
        with pytest.raises(AllowanceExhausted):
            await _reads(a, 9, 20)
        assert asyncio.get_running_loop().time() - started == pytest.approx(120, abs=0.1)
        assert await _is_cut(a) and not await _is_cut(b) and not await _is_cut(c)
        allowances.new_tick()
        assert not await _is_cut(a)

    _warp(run())


@pytest.mark.parametrize("slowest_other", [4.5, 5, 9])
def test_a_source_at_most_twice_as_slow_as_another_is_not_cut(slowest_other) -> None:
    async def run() -> None:
        _allowances, (a, b, c) = _group(3)
        await _reads(b, 0)
        await _reads(c, slowest_other)
        await _reads(a, 9, 40)

    _warp(run())


@pytest.mark.parametrize("sources", [1, 2, 3], ids=["alone", "one-other", "one-other-called"])
def test_a_source_is_not_cut_beside_fewer_than_two_others_called_in_the_tick(sources) -> None:
    async def run() -> None:
        allowances, (a, *others) = _group(sources)
        for other in others:
            await _reads(other, 0)
        allowances.new_tick()  # those calls were in the last tick
        for other in others[:1]:
            await _reads(other, 0)
        await _reads(a, 9, 40)

    _warp(run())


def test_the_time_of_a_call_still_open_counts_and_the_source_is_looked_at_again() -> None:
    """The second of two calls stays open: at 120 s the mean is 60 s, less than twice the 40 s of the
    slowest other. It passes 80 s when the call has been open for 160 s."""

    async def run() -> float:
        _allowances, (a, b, c) = _group(3)
        await _reads(a, 0)
        await _reads(b, 0)
        await _reads(c, 40)
        looks: list[float] = []
        loop = asyncio.get_running_loop()
        real = SourceAllowance._look

        def look(self: SourceAllowance) -> None:
            looks.append(loop.time())
            real(self)

        SourceAllowance._look = look  # type: ignore[method-assign]
        started = loop.time()
        try:
            with pytest.raises(AllowanceExhausted):
                await a.read(1_000)
        finally:
            SourceAllowance._look = real  # type: ignore[method-assign]
        # Not a tight loop: a hundredth of the allowance (1.2 s) between two looks.
        assert 2 < len(looks) <= 1 + 40 / 1.2 + 2, len(looks)
        assert looks[0] - started == pytest.approx(120, abs=0.1)
        return loop.time() - started

    assert _warp(run()) == pytest.approx(160, abs=1.5)


def test_one_source_of_a_group_is_cut_in_a_tick_and_stays_cut() -> None:
    """The first cut makes room for no second one: the next source would pass the rule by itself."""

    async def run() -> None:
        allowances, (a, b, c, d) = _group(4)
        await _reads(b, 0)
        await _reads(c, 0)
        await _reads(d, 0)
        with pytest.raises(AllowanceExhausted):
            await _reads(a, 9, 20)
        await _reads(b, 100, 5)
        assert allowances._groups["Radiant"].cut is a._allowance
        assert b._allowance.mean_wait() > 2 * max(s._allowance.mean_wait() for s in (a, c, d))
        assert await _is_cut(a)  # though it is no longer the slowest

    _warp(run())


def test_the_two_groups_are_judged_apart() -> None:
    async def run() -> None:
        allowances = SourceAllowances(120)

        def one(kind: str, name: str) -> Any:
            return BoundedSource(_Source(), allowances.for_source(kind, source_key(f"wss://{name}.example")))

        radiant = [one("ElectrumX", "alpha"), one("ElectrumX", "beta"), one("own node over ssh", "gamma")]
        esplora = [one("Esplora", "alpha"), one("Esplora", "beta"), one("Esplora", "gamma")]
        assert allowances.groups_never_cut() == ()
        # Equally slow Radiant sources, beside Esploras that answer at once: nothing is cut there.
        for source in (*radiant, *esplora):
            await _reads(source, 9 if source in radiant else 0)
        await _reads(radiant[0], 9, 40)
        # One of each group can be cut in the same tick, the node over ssh among them.
        with pytest.raises(AllowanceExhausted):
            await _reads(radiant[2], 90, 20)
        with pytest.raises(AllowanceExhausted):
            await _reads(esplora[1], 9, 20)
        assert await _is_cut(radiant[2]) and await _is_cut(esplora[1])
        assert not await _is_cut(radiant[0]) and not await _is_cut(esplora[0])

    _warp(run())


@pytest.mark.parametrize(("sources", "never"), [(2, ("Radiant", "Esplora")), (3, ("Esplora",))])
def test_a_group_of_two_sources_is_named_as_never_cut(sources, never) -> None:
    allowances, _sources = _group(sources)
    assert allowances.groups_never_cut() == never


def test_the_cut_is_logged_once_a_tick(caplog) -> None:
    async def run() -> None:
        allowances, (a, b, c) = _group(3)
        for _ in range(2):
            allowances.new_tick()
            await asyncio.gather(_reads(b, 0), _reads(c, 0))
            ended = await asyncio.gather(*(a.read(1_000) for _ in range(3)), return_exceptions=True)
            assert [type(e) for e in ended] == [AllowanceExhausted] * 3
            assert await _is_cut(a)

    _warp(run())
    said = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(said) == 2 and all("alpha" in s and "120 s" in s for s in said), said


# --------------------------------------------------------------------------- calls that overlap the edges


def test_a_call_that_starts_while_the_cut_ones_are_ending_fails_at_once() -> None:
    class _Lingers:
        async def read(self, seconds: float) -> None:
            try:
                await asyncio.sleep(seconds)
            finally:
                await asyncio.sleep(5)  # a request that takes a while to stop

    async def run() -> None:
        _allowances, (a, b, c) = _group(3)
        await asyncio.gather(_reads(b, 0), _reads(c, 0))
        a._target = _Lingers()
        first = asyncio.ensure_future(a.read(1_000))
        await asyncio.sleep(121)
        assert not first.done() and await _is_cut(a)
        with pytest.raises(AllowanceExhausted):
            await first

    _warp(run())


def test_a_call_open_across_the_start_of_a_tick_has_the_whole_allowance_again() -> None:
    async def run() -> None:
        allowances, (a, b, c) = _group(3)
        loop = asyncio.get_running_loop()
        started = loop.time()
        call = asyncio.ensure_future(a.read(1_000))
        await asyncio.sleep(100)
        allowances.new_tick()
        await asyncio.gather(_reads(b, 0), _reads(c, 0))
        await asyncio.sleep(1)
        assert a._allowance.calls == 1 and a._allowance.mean_wait() == pytest.approx(1, abs=0.1)
        with pytest.raises(AllowanceExhausted):
            await call
        assert loop.time() - started == pytest.approx(220, abs=0.1)

    _warp(run())


def test_a_sources_own_timeout_error_is_not_its_allowance() -> None:
    async def run() -> None:
        _allowances, (a, _b, _c) = _group(3)

        async def own(_seconds: float) -> None:
            raise TimeoutError("its own")

        a._target.read = own
        with pytest.raises(TimeoutError, match="its own"):
            await a.read(0)

    _warp(run())


@pytest.mark.parametrize("error", [ValueError, NetworkError, TimeoutError])
def test_whatever_a_call_raises_as_it_is_cut_it_gave_no_answer(error) -> None:
    async def run() -> None:
        _allowances, (a, b, c) = _group(3)
        await asyncio.gather(_reads(b, 0), _reads(c, 0))

        async def replaces(seconds: float) -> None:
            try:
                await asyncio.sleep(seconds)
            except asyncio.CancelledError:
                raise error("made of the cancellation") from None

        a._target.read = replaces
        with pytest.raises(AllowanceExhausted):
            await a.read(1_000)

    _warp(run())


@pytest.mark.parametrize("name", ["close", "aclose"])
def test_closing_a_source_is_not_bounded(name) -> None:
    async def run() -> None:
        _allowances, (a, b, c) = _group(3)
        await asyncio.gather(_reads(b, 0), _reads(c, 0))
        with pytest.raises(AllowanceExhausted):
            await a.read(1_000)

        async def close() -> str:
            await asyncio.sleep(30)
            return "closed"

        setattr(a._target, name, close)
        a._timeout_s = 10.0
        assert await getattr(a, name)() == "closed"  # cut, and past the limit on a call
        assert a._allowance.calls == 1

    _warp(run())


# --------------------------------------------------------------------------- the covenant's depth without an answer


class _Client:
    """A server that is reachable, and whose covenant read does what *read* does."""

    def __init__(self, name: str, read: Any) -> None:
        self.source_key = source_key(f"wss://electrum.{name}.example")
        self._read = read

    async def get_tip_height(self) -> int:
        return 100

    async def get_transaction_verbose(self, txid: str) -> dict:
        return await self._read()


async def _absent() -> dict:
    raise NetworkError("not found")


def _chain(*clients: Any) -> adapters.MultiSourceRxdChainSource:
    return adapters.MultiSourceRxdChainSource([adapters.ElectrumRxdChainSource(c) for c in clients], quorum=2)


def _wrapped_transport_error() -> NetworkError:
    exc = NetworkError("failed on all 1 endpoint(s)")
    exc.__cause__ = TransportError("ElectrumX connection lost")
    return exc


@pytest.mark.parametrize("at", [0, 1])
@pytest.mark.parametrize(
    "error",
    [TransportError("ElectrumX request timed out"), TimeoutError(), _wrapped_transport_error()],
    ids=["timed-out", "timeout-error", "failover-client"],
)
async def test_a_server_that_does_not_answer_the_covenant_read_casts_no_absent_vote(error, at) -> None:
    async def fails() -> dict:
        raise error

    clients = [_Client("alpha", _absent), _Client("beta", _absent)]
    clients[at] = _Client("gamma", fails)
    with pytest.raises(NetworkError, match="uncorroborated: only 1 reachable"):
        await _chain(*clients).covenant_confirmations(_OUTPOINT)
    # Alone, it raises too: "no answer" is not "not locked".
    with pytest.raises(type(error)):
        await adapters.ElectrumRxdChainSource(clients[at]).covenant_confirmations(_OUTPOINT)


@pytest.mark.parametrize("at", [0, 1, 2])
async def test_two_servers_that_answer_without_the_covenant_beside_a_silent_one_say_absent(at) -> None:
    async def fails() -> dict:
        raise TransportError("ElectrumX request timed out")

    clients = [_Client(n, _absent) for n in ("alpha", "beta", "gamma")]
    clients[at] = _Client("delta", fails)
    assert await _chain(*clients).covenant_confirmations(_OUTPOINT) is None


@pytest.mark.parametrize("limit", [119.99, 120.0, 120.01])
def test_a_call_limit_that_ends_with_the_allowance_casts_no_absent_vote(limit) -> None:
    """The limit on the call and the allowance expire together, or one just before the other."""

    async def silent() -> dict:
        await asyncio.sleep(10_000)
        return {}

    async def run() -> None:
        allowances = SourceAllowances(120)
        clients = [_Client("alpha", silent), _Client("beta", _absent), _Client("gamma", silent)]
        bounded = [BoundedSource(c, allowances.for_source("ElectrumX", c.source_key), limit) for c in clients]
        await bounded[2].get_tip_height()  # a third source called in this tick
        with pytest.raises(NetworkError, match="uncorroborated: only 1 reachable"):
            await _chain(*bounded[:2]).covenant_confirmations(_OUTPOINT)

    _warp(run())
