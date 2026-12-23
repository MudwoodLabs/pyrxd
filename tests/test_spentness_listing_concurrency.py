"""The glyph-list cross-check bounds how many listings it asks one operator for at once.

Release panel, lane 5: ``listed_token_outpoints`` gathered every hash for every owner in one
``gather``. With a hostile operator answering each listing at the client's 10 MB response cap,
that measured about 22 MB of memory per listing (937 MB at 8 owners). It now keeps at most
:data:`MAX_CONCURRENT_LISTINGS` in flight.
"""

from __future__ import annotations

import asyncio
import os

import pytest

from pyrxd.glyph.scanner import owned_token_script_hashes
from pyrxd.glyph.spentness import (
    MAX_CONCURRENT_LISTINGS,
    OperatorNotTrusted,
    cross_check_unspent,
    listed_token_outpoints,
    outpoint_of,
)
from pyrxd.network.electrumx import UtxoRecord
from pyrxd.security.errors import NetworkError, TlsPinMismatchError
from pyrxd.security.types import Hex20


def _owners(n: int) -> list[Hex20]:
    return [Hex20(os.urandom(20)) for _ in range(n)]


class _Counting:
    """Lists one distinct outpoint per script hash and records the most reads in flight."""

    def __init__(self) -> None:
        self.in_flight = 0
        self.peak = 0
        self.asked: list = []

    async def get_utxos(self, script_hash):
        self.in_flight += 1
        self.peak = max(self.peak, self.in_flight)
        self.asked.append(script_hash)
        try:
            await asyncio.sleep(0.001)
            return [UtxoRecord(tx_hash=bytes(script_hash).hex(), tx_pos=0, value=1, height=1)]
        finally:
            self.in_flight -= 1


def test_the_listings_in_flight_are_bounded_and_none_is_dropped() -> None:
    owners = _owners(20)
    hashes = [h for o in owners for h in owned_token_script_hashes(o)]
    assert len(hashes) > MAX_CONCURRENT_LISTINGS * 2
    client = _Counting()
    listed = asyncio.run(listed_token_outpoints(client, owners))
    assert 1 < client.peak <= MAX_CONCURRENT_LISTINGS
    assert sorted(client.asked) == sorted(hashes)
    assert listed == frozenset(outpoint_of(bytes(h).hex(), 0) for h in hashes)


def test_no_owners_lists_nothing() -> None:
    assert asyncio.run(listed_token_outpoints(_Counting(), [])) == frozenset()


class _Raising:
    def __init__(self, exc: BaseException) -> None:
        self.exc = exc

    async def get_utxos(self, script_hash):
        raise self.exc


def test_a_network_fault_leaves_that_operator_unread_and_keeps_the_other() -> None:
    owners = _owners(2)
    check = asyncio.run(cross_check_unspent(_Raising(NetworkError("down")), _Counting(), owners, labels=("a", "b")))
    assert check.unreadable == ("a",)
    assert set(check.answered) == {"b"}


def test_a_pin_failure_is_not_read_as_silence() -> None:
    with pytest.raises(OperatorNotTrusted, match="b: its TLS"):
        asyncio.run(
            cross_check_unspent(_Counting(), _Raising(TlsPinMismatchError("pin")), _owners(1), labels=("a", "b"))
        )


def test_an_error_that_is_not_a_network_fault_propagates() -> None:
    """Release panel lane 4: this branch had no test. A bug in a client is raised, not taken as
    "that operator could not be read"."""
    with pytest.raises(KeyError):
        asyncio.run(cross_check_unspent(_Counting(), _Raising(KeyError("bug")), _owners(1), labels=("a", "b")))


def test_a_failed_listing_stops_the_ones_still_waiting() -> None:
    """Once one listing raises, the listings still queued behind the cap are not asked for."""
    owners = _owners(20)
    hashes = [h for o in owners for h in owned_token_script_hashes(o)]
    assert len(hashes) > MAX_CONCURRENT_LISTINGS * 2

    class _FirstFails(_Counting):
        async def get_utxos(self, script_hash):
            first = not self.asked
            self.asked.append(script_hash)
            await asyncio.sleep(0.01)
            if first:
                raise NetworkError("listing failed")
            return []

    client = _FirstFails()

    async def _run() -> int:
        with pytest.raises(NetworkError):
            await listed_token_outpoints(client, owners)
        asked_at_raise = len(client.asked)
        await asyncio.sleep(0.2)
        assert len(client.asked) == asked_at_raise, "listings kept being asked for after the raise"
        return asked_at_raise

    assert asyncio.run(_run()) < len(hashes)
