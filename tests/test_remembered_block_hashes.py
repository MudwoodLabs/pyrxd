"""``pyrxd.hash.remembered_block_hashes``: a memo changes how often a header is hashed, never its hash (#808).

The headers are the 34 real mainnet ones of ``tests/fixtures/mark_block_fixtures_2026-09-30.json``.
"Hashed" is counted by a wrapper around ``pyrxd.hash._sha512_256``, which still does the work: one
block hash is two calls.
"""

from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path

import pytest

import pyrxd.hash as pyrxd_hash
from pyrxd.hash import radiant_block_hash


def remembered_block_hashes(memo):
    """Looked up at call time, so on a pyrxd without it each test FAILS rather than the module
    erroring at collection (the funnel's fails-on-base check counts failures, not errors)."""
    return pyrxd_hash.remembered_block_hashes(memo)


_FIXTURE = Path(__file__).parent / "fixtures" / "mark_block_fixtures_2026-09-30.json"


def _headers() -> list[bytes]:
    out = []
    for mark in json.loads(_FIXTURE.read_text(encoding="utf-8"))["fixtures"].values():
        raw = bytes.fromhex(mark["headers_hex"])
        out += [raw[i : i + 80] for i in range(0, len(raw), 80)]
    return out


HEADERS = _headers()


@pytest.fixture
def hashed(monkeypatch) -> list[bytes]:
    """Every payload ``_sha512_256`` was asked for; the real function still answers."""
    real = pyrxd_hash._sha512_256
    calls: list[bytes] = []

    def counting(payload: bytes) -> bytes:
        calls.append(payload)
        return real(payload)

    monkeypatch.setattr(pyrxd_hash, "_sha512_256", counting)
    return calls


def test_the_headers_are_here_and_distinct() -> None:
    assert len(HEADERS) == len(set(HEADERS)) == 34


def test_remembered_hashes_are_the_uncached_ones(hashed: list[bytes]) -> None:
    uncached = [radiant_block_hash(h) for h in HEADERS]
    memo: dict[bytes, str] = {}
    with remembered_block_hashes(memo):
        first = [radiant_block_hash(h) for h in HEADERS]
        assert len(hashed) == 4 * len(HEADERS), "the premise: a miss computes both rounds"
        second = [radiant_block_hash(bytearray(h)) for h in HEADERS]
    assert first == second == uncached
    assert len(hashed) == 4 * len(HEADERS), "a remembered header was hashed again"
    assert memo == dict(zip(HEADERS, uncached, strict=True)), "a miss stores the hash under the exact 80 bytes"


def test_headers_one_bit_apart_do_not_share_an_entry() -> None:
    flipped = HEADERS[0][:-1] + bytes([HEADERS[0][-1] ^ 1])
    want = radiant_block_hash(flipped)
    with remembered_block_hashes({}):
        assert radiant_block_hash(HEADERS[0]) != radiant_block_hash(flipped) == want


def test_outside_the_context_the_memo_is_neither_read_nor_written(hashed: list[bytes]) -> None:
    memo: dict[bytes, str] = {}
    radiant_block_hash(HEADERS[0])
    assert memo == {} and len(hashed) == 2
    with remembered_block_hashes(memo):
        radiant_block_hash(HEADERS[0])
    before = dict(memo)
    assert len(hashed) == 4
    radiant_block_hash(HEADERS[0])  # not read: hashed again
    radiant_block_hash(HEADERS[1])  # not written
    assert len(hashed) == 8 and memo == before


def test_nested_use_restores_the_previous_memo() -> None:
    outer: dict[bytes, str] = {}
    inner: dict[bytes, str] = {}
    with remembered_block_hashes(outer):
        with pytest.raises(RuntimeError, match="inside"), remembered_block_hashes(inner):
            radiant_block_hash(HEADERS[0])
            raise RuntimeError("inside")
        radiant_block_hash(HEADERS[1])
    radiant_block_hash(HEADERS[2])
    assert list(inner) == [HEADERS[0]] and list(outer) == [HEADERS[1]]


def test_another_thread_does_not_see_the_memo() -> None:
    memo: dict[bytes, str] = {}
    answers: list[str] = []
    with remembered_block_hashes(memo):
        worker = threading.Thread(target=lambda: answers.append(radiant_block_hash(HEADERS[0])))
        worker.start()
        worker.join(timeout=30)
    assert answers == [radiant_block_hash(HEADERS[0])] and memo == {}


async def test_a_task_started_inside_keeps_the_memo_and_one_started_outside_never_has_it() -> None:
    """A task copies the context it is created in, so the ``with`` exiting does not reach it."""
    want = [radiant_block_hash(h) for h in HEADERS[:2]]
    memo: dict[bytes, str] = {}
    inside_with, exited = asyncio.Event(), asyncio.Event()

    async def hash_when(event: asyncio.Event, header: bytes) -> str:
        await event.wait()
        return radiant_block_hash(header)

    outside = asyncio.create_task(hash_when(inside_with, HEADERS[0]))
    with remembered_block_hashes(memo):
        child = asyncio.create_task(hash_when(exited, HEADERS[1]))
        inside_with.set()
        assert await outside == want[0]
        assert memo == {}, "a task created outside used the memo"
    exited.set()
    assert await child == want[1]
    assert memo == {HEADERS[1]: want[1]}, "the child wrote it after the with had exited"


async def test_a_to_thread_call_started_inside_has_the_memo() -> None:
    memo: dict[bytes, str] = {}
    with remembered_block_hashes(memo):
        answer = await asyncio.to_thread(radiant_block_hash, HEADERS[0])
    assert memo == {HEADERS[0]: answer}


@pytest.mark.parametrize("bad", [HEADERS[0][:79], HEADERS[0] + b"\x00", b"", "00" * 80, None])
def test_a_header_that_is_not_80_bytes_raises_before_any_lookup(bad) -> None:
    """The memo holds an entry FOR the bad value, so a lookup made first would answer."""

    class Watched(dict):
        looked_up = 0

        def get(self, *args):
            type(self).looked_up += 1
            return super().get(*args)

    memo = Watched({bad: "ab" * 32})
    with remembered_block_hashes(memo):
        with pytest.raises(ValueError, match="exactly 80 bytes"):
            radiant_block_hash(bad)
        assert Watched.looked_up == 0
        # The honest path, through the same object: a real header IS looked up.
        assert radiant_block_hash(HEADERS[0]) and Watched.looked_up == 1
