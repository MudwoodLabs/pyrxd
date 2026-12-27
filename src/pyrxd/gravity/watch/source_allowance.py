"""When an armed tower stops waiting for one slow chain source for the rest of a tick.

A limit on each call does not limit a tick: a source that is slow on every call adds one limit per
call, and the number of calls grows with the swaps and with what the sources answer. So each source
has an allowance of wall time per tick (:class:`SourceAllowance`), and every call to it goes through
a :class:`BoundedSource` that spends it. Using it up is not enough to be cut: the source must also be
the odd one out among the sources it is compared with (:class:`_Group`). When the sources are all
slow none is cut, and only the tick budget ends the tick.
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

#: The share of the tick budget one source may keep calls waiting before it can be cut.
SOURCE_ALLOWANCE_SHARE = 0.75

#: A source is cut only beside this many others of its group called in the same tick.
_OTHERS_NEEDED = 2

#: A source is cut only when its mean wait is more than this many times the largest mean of the
#: others. One call makes one request or two (an Esplora spender or depth read), so the means of
#: sources that take equally long over each request differ by at most this factor.
_OUTLIER_FACTOR = 2.0

#: A source over its allowance that is not the odd one out is looked at again after this share of the
#: allowance (1.2 s at the default budget) while a call to it is open, and when a call to it starts.
_LOOK_AGAIN_SHARE = 0.01

#: Which sources are compared with each other, by the kind each is registered under.
_GROUP_OF = {"ElectrumX": "Radiant", "own node over ssh": "Radiant", "Esplora": "Esplora"}

#: Methods that release a source's resources. They are not reads of it, so nothing bounds them.
_NOT_BOUNDED = frozenset({"close", "aclose"})


class AllowanceExhausted(TransportError):
    """The source was cut for the rest of this tick: the call failed without an answer."""


class _Group:
    """The sources compared with each other, and the one of them cut in this tick, if any."""

    def __init__(self) -> None:
        self.members: list[SourceAllowance] = []
        self.cut: SourceAllowance | None = None

    def cut_if_odd_one_out(self, source: SourceAllowance) -> bool:
        """Cut *source*, which has used its allowance, if it is far slower than every other.

        At most one source is cut in a tick, whatever the others do afterwards."""
        if self.cut is not None:
            return self.cut is source
        others = [m.mean_wait() for m in self.members if m is not source and m.calls]
        if len(others) < _OTHERS_NEEDED or source.mean_wait() <= _OUTLIER_FACTOR * max(others):
            return False
        self.cut = source
        return True


class SourceAllowance:
    """The time one source has kept calls waiting in this tick, and whether it is cut.

    The allowance is spent while at least one call to the source is open, so calls that overlap
    count once. Once it is used up and the source is the odd one out of *group*, the open calls end
    and further calls fail at once, each with :class:`AllowanceExhausted`, until :meth:`new_tick`.
    """

    def __init__(self, name: str, seconds: float, group: _Group) -> None:
        self.name = name
        self.seconds = float(seconds)
        #: The calls made in this tick, the open ones included.
        self.calls = 0
        self._waited = 0.0  # the time of each finished call, added up
        self._used = 0.0
        self._since = 0.0
        self._open: dict[asyncio.Timeout, float] = {}  # each open call and when it started
        self._timer: asyncio.TimerHandle | None = None
        self._group = group
        group.members.append(self)

    @property
    def cut(self) -> bool:
        return self._group.cut is self

    def mean_wait(self) -> float:
        """Seconds per call in this tick, the time so far of the open calls included."""
        if not self.calls:
            return 0.0
        now = asyncio.get_running_loop().time() if self._open else 0.0
        return (self._waited + sum(now - started for started in self._open.values())) / self.calls

    def new_tick(self) -> None:
        """Forget the last tick. A call still open counts from now."""
        self._waited = self._used = 0.0
        self.calls = len(self._open)
        if self._open:
            now = asyncio.get_running_loop().time()
            self._open = dict.fromkeys(self._open, now)
            self._start_clock()

    @contextlib.asynccontextmanager
    async def waiting(self) -> AsyncIterator[None]:
        """Run the body as one open call to the source."""
        if not self.cut and not self._open and self._used >= self.seconds:
            self._look()
        if self.cut:
            raise self._exhausted()
        scope = asyncio.timeout(None)
        try:
            async with scope:
                self.calls += 1
                self._open[scope] = asyncio.get_running_loop().time()
                if len(self._open) == 1:
                    self._start_clock()
                try:
                    yield
                finally:
                    self._waited += asyncio.get_running_loop().time() - self._open.pop(scope)
                    if not self._open:
                        self._stop_clock()
        except Exception:
            # Whatever a call raises as it is ended, it gave no answer.
            if not scope.expired():
                raise
            raise self._exhausted() from None

    def _start_clock(self) -> None:
        self._since = asyncio.get_running_loop().time()
        self._look_in(max(0.0, self.seconds - self._used))

    def _stop_clock(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        self._used += asyncio.get_running_loop().time() - self._since

    def _look_in(self, seconds: float) -> None:
        if self._timer is not None:
            self._timer.cancel()
        self._timer = asyncio.get_running_loop().call_later(seconds, self._look)

    def _look(self) -> None:
        """The allowance is used up: cut the source, or look again later while a call is open."""
        if not self._group.cut_if_odd_one_out(self):
            if self._open:
                self._look_in(_LOOK_AGAIN_SHARE * self.seconds)
            return
        logger.warning(
            "%s used its %g s of this tick and is far slower than the others: its calls fail until the next tick "
            "starts",
            self.name,
            self.seconds,
        )
        now = asyncio.get_running_loop().time()
        for scope in self._open:
            if not scope.expired():
                scope.reschedule(now)

    def _exhausted(self) -> AllowanceExhausted:
        return AllowanceExhausted("request not answered: this source used its time for this tick")


class SourceAllowances:
    """One :class:`SourceAllowance` of ``seconds`` per source, made when first asked for."""

    def __init__(self, seconds: float) -> None:
        self.seconds = float(seconds)
        self._sources: dict[tuple[str, SourceKey], SourceAllowance] = {}
        self._groups: dict[str, _Group] = {name: _Group() for name in _GROUP_OF.values()}

    def for_source(self, kind: str, key: SourceKey) -> SourceAllowance:
        allowance = self._sources.get((kind, key))
        if allowance is None:
            group = self._groups[_GROUP_OF[kind]]
            allowance = SourceAllowance(f"{kind} {describe_source(key)}", self.seconds, group)
            self._sources[(kind, key)] = allowance
        return allowance

    def groups_never_cut(self) -> tuple[str, ...]:
        """The groups with too few sources for one of them ever to be cut."""
        return tuple(name for name, group in self._groups.items() if len(group.members) <= _OTHERS_NEEDED)

    def new_tick(self) -> None:
        for group in self._groups.values():
            group.cut = None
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
