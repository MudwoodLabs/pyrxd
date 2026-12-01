"""``SameSourceFailover.close`` closes every member, even when one fails to close.

It awaited each member's ``close`` in turn, so the first member whose close raised stopped
the loop and every later member (another URL of the same source, with its own HTTP session)
was never closed. Every member is closed now, and the first failure is still raised.
"""

from __future__ import annotations

import pytest

from pyrxd.network.source_identity import SameSourceFailover, source_key
from pyrxd.security.errors import NetworkError


class _Member:
    def __init__(self, url: str, *, fails: bool = False, sync: bool = False) -> None:
        self.source_key = source_key(url)
        self.fails = fails
        self.closed = 0
        if sync:
            self.close = self._close_sync  # type: ignore[method-assign]

    async def close(self) -> None:
        self.closed += 1
        if self.fails:
            raise NetworkError("session already torn down")

    def _close_sync(self) -> None:
        self.closed += 1
        if self.fails:
            raise RuntimeError("sync close failed")


@pytest.mark.parametrize("failing", [0, 1, 2])
async def test_one_failing_close_does_not_leave_the_others_open(failing: int) -> None:
    members = [_Member(f"https://h.example:{443 + i}/", fails=(i == failing)) for i in range(3)]
    with pytest.raises(NetworkError, match="torn down"):
        await SameSourceFailover(members).close()
    assert [m.closed for m in members] == [1, 1, 1]


async def test_the_first_failure_is_the_one_raised() -> None:
    members = [
        _Member("https://h.example/", fails=True, sync=True),
        _Member("https://h.example:443/", fails=True),
    ]
    with pytest.raises(RuntimeError, match="sync close failed"):
        await SameSourceFailover(members).close()
    assert [m.closed for m in members] == [1, 1]


async def test_a_clean_close_closes_every_member_and_raises_nothing() -> None:
    members = [_Member("https://h.example/"), _Member("https://h.example:443/", sync=True)]
    await SameSourceFailover(members).close()
    assert [m.closed for m in members] == [1, 1]
