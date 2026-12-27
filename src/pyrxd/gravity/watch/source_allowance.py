"""How long one chain source may keep an armed tower's calls waiting in one tick.

A limit on each call does not limit a tick: a source that is slow on every call adds one limit per
call, and the number of calls grows with the swaps and with what the sources answer. So each source
also has one allowance of wall time per tick (:class:`SourceAllowance`), and every call to it goes
through a :class:`BoundedSource` that spends it.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

from pyrxd.network.source_identity import SourceKey, describe_source
from pyrxd.security.errors import TransportError

__all__ = [
    "SOURCE_ALLOWANCE_SHARE",
    "AllowanceExhausted",
    "BoundedBroadcaster",
    "BoundedSource",
    "SourceAllowance",
    "SourceAllowances",
]

logger = logging.getLogger(__name__)

#: The share of the tick budget one source may keep calls waiting.
SOURCE_ALLOWANCE_SHARE = 0.75

#: Methods that release a source's resources. They are not reads of it, so nothing bounds them.
_NOT_BOUNDED = frozenset({"close", "aclose"})


class AllowanceExhausted(TransportError):
    """The source used its time for this tick: the call failed without an answer."""


class SourceAllowance:
    """The time one source has left in this tick.

    It is spent while at least one call to the source is open, so calls that overlap count once.
    When it is used up the open calls end and further calls fail at once, each with
    :class:`AllowanceExhausted`, until :meth:`new_tick`.
    """

    def __init__(self, name: str, seconds: float) -> None:
        self.name = name
        self.seconds = float(seconds)
        self._used = 0.0
        self._since = 0.0
        self._open: set[asyncio.Timeout] = set()
        self._timer: asyncio.TimerHandle | None = None
        self._logged = False

    def new_tick(self) -> None:
        self._used = 0.0
        self._logged = False
        if self._open:
            self._start_clock()

    @contextlib.asynccontextmanager
    async def waiting(self) -> AsyncIterator[None]:
        """Run the body as one open call to the source."""
        if not self._open and self._used >= self.seconds:
            raise self._exhausted()
        try:
            async with asyncio.timeout(None) as scope:
                self._open.add(scope)
                if len(self._open) == 1:
                    self._start_clock()
                elif self._used >= self.seconds:
                    scope.reschedule(asyncio.get_running_loop().time())
                try:
                    yield
                finally:
                    self._open.discard(scope)
                    if not self._open:
                        self._stop_clock()
        except TimeoutError:
            if not scope.expired():
                raise
            raise self._exhausted() from None

    def _start_clock(self) -> None:
        loop = asyncio.get_running_loop()
        if self._timer is not None:
            self._timer.cancel()
        self._since = loop.time()
        self._timer = loop.call_at(self._since + max(0.0, self.seconds - self._used), self._expire)

    def _stop_clock(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        self._used += asyncio.get_running_loop().time() - self._since

    def _expire(self) -> None:
        self._timer = None
        self._used = self.seconds
        now = asyncio.get_running_loop().time()
        for scope in self._open:
            if not scope.expired():
                scope.reschedule(now)

    def _exhausted(self) -> AllowanceExhausted:
        if not self._logged:
            self._logged = True
            logger.warning(
                "%s used its %g s of this tick: its calls fail until the next tick starts", self.name, self.seconds
            )
        return AllowanceExhausted("request not answered: this source used its time for this tick")


class SourceAllowances:
    """One :class:`SourceAllowance` of ``seconds`` per source, made when first asked for."""

    def __init__(self, seconds: float) -> None:
        self.seconds = float(seconds)
        self._sources: dict[tuple[str, SourceKey], SourceAllowance] = {}

    def for_source(self, kind: str, key: SourceKey) -> SourceAllowance:
        allowance = self._sources.get((kind, key))
        if allowance is None:
            allowance = SourceAllowance(f"{kind} {describe_source(key)}", self.seconds)
            self._sources[(kind, key)] = allowance
        return allowance

    def new_tick(self) -> None:
        for allowance in self._sources.values():
            allowance.new_tick()


class BoundedSource:
    """*target* (a client, a reader or one async function) with every async call bounded.

    Each call spends *allowance*, when one is given, and ends after *timeout_s*, when one is given,
    connecting included: past that it raises ``TransportError``, as the ElectrumX client's own
    timeout does. That client's own ``timeout`` applies separately to connecting, sending and
    waiting for the reply.
    """

    def __init__(self, target: Any, allowance: SourceAllowance | None = None, timeout_s: float | None = None) -> None:
        self._target = target
        self._allowance = allowance
        self._timeout_s = timeout_s

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._target, name)
        if name in _NOT_BOUNDED or not inspect.iscoroutinefunction(value):
            return value

        async def bounded(*args: Any, **kwargs: Any) -> Any:
            return await self._run(lambda: value(*args, **kwargs))

        return bounded

    async def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return await self._run(lambda: self._target(*args, **kwargs))

    async def _run(self, call: Callable[[], Awaitable[Any]]) -> Any:
        if self._timeout_s is None:
            return await self._spend(call)
        try:
            async with asyncio.timeout(self._timeout_s):
                return await self._spend(call)
        except TimeoutError:
            raise TransportError("ElectrumX request timed out") from None

    async def _spend(self, call: Callable[[], Awaitable[Any]]) -> Any:
        if self._allowance is None:
            return await call()
        async with self._allowance.waiting():
            return await call()


class BoundedBroadcaster(BoundedSource):
    """A :class:`BoundedSource` over a BTC broadcaster that is still a ``BtcBroadcaster``: that
    check does not see a method served by ``__getattr__``."""

    async def broadcast(self, raw_tx: bytes) -> str:
        return str(await self._run(lambda: self._target.broadcast(raw_tx)))
