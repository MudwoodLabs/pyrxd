"""Tests for ChainTracker.

The header fixtures are real Bitcoin mainnet headers (blocks 840000 and 840001, the same bytes
``tests/test_spv.py`` pins), so their proof of work is genuine and no network is needed.

What these tests pin:

* the header must come from a majority of distinct operators (``MultiSourceBtcDataSource`` over at
  least two sources), or the caller must opt in with ``allow_single_source=True``. One server can
  write any Merkle root into a header, so a lone source used to make every proof pass;
* every header is checked for length and for proof of work against its own ``nBits``;
* an honest, corroborated header still verifies its own Merkle root and rejects any other.
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from pyrxd.network.bitcoin import MempoolSpaceSource, MultiSourceBtcDataSource
from pyrxd.network.chaintracker import ChainTracker
from pyrxd.security.errors import NetworkError, SpvVerificationError, ValidationError
from pyrxd.security.types import BlockHeight, Hex32
from tests._source_hosts import distinct_host

_BLOCK_840000 = bytes.fromhex(
    "00e05f2aab948491071265ad552351d0ad625745668da54b01720100000000000000"
    "00004f89a5d73bd4d4887f25981fe81892ccafda10c27f52d6f3dd28183a7c411b03"
    "b7072366194203177d9863ea"
)
_BLOCK_840001 = bytes.fromhex(
    "04002020a583da1c3ff29b687248ff737822f8ce4827033a28200300000000000000"
    "0000bcc07f8618b7b063f833100724e2b40d6ee9dfa78087bfbe5d3441058a63de38"
    "0e082366194203176d9026cc"
)
_REAL_ROOT = _BLOCK_840000[36:68]
_FORGED_ROOT = b"\xbb" * 32
# A server's forgery: the real header with the Merkle root of its choosing written in.
_FORGED_HEADER = _BLOCK_840000[:36] + _FORGED_ROOT + _BLOCK_840000[68:]


class _HeaderSource(MempoolSpaceSource):
    """A source that answers every header read with fixed bytes, as a distinct operator."""

    def __init__(self, header: bytes) -> None:
        super().__init__()
        self.source_key = distinct_host()
        self._header = header

    async def get_block_header_hex(self, height: BlockHeight) -> bytes:
        return self._header


def _quorum(*headers: bytes) -> MultiSourceBtcDataSource:
    return MultiSourceBtcDataSource([_HeaderSource(h) for h in headers], quorum=2)


# ── Honest path ──────────────────────────────────────────────────────────────


async def test_corroborated_header_verifies_its_own_root():
    tracker = ChainTracker(_quorum(_BLOCK_840000, _BLOCK_840000))
    assert await tracker.is_valid_root(Hex32(_REAL_ROOT), BlockHeight(840000)) is True


async def test_corroborated_header_rejects_another_root():
    tracker = ChainTracker(_quorum(_BLOCK_840000, _BLOCK_840000))
    assert await tracker.is_valid_root(Hex32(_FORGED_ROOT), BlockHeight(840000)) is False


async def test_is_valid_root_for_height_takes_display_order_hex():
    tracker = ChainTracker(_quorum(_BLOCK_840000, _BLOCK_840000))
    assert await tracker.is_valid_root_for_height(_REAL_ROOT[::-1].hex(), 840000) is True
    assert await tracker.is_valid_root_for_height(_REAL_ROOT.hex(), 840000) is False


async def test_plain_int_height_and_bytes_root_are_coerced():
    tracker = ChainTracker(_quorum(_BLOCK_840000, _BLOCK_840000))
    assert await tracker.is_valid_root(_REAL_ROOT, 840000) is True  # type: ignore[arg-type]


async def test_single_source_works_when_explicitly_trusted():
    tracker = ChainTracker(_HeaderSource(_BLOCK_840000), allow_single_source=True)
    assert await tracker.is_valid_root(Hex32(_REAL_ROOT), BlockHeight(840000)) is True


# ── One source must not decide the header ────────────────────────────────────


def test_single_source_is_refused_by_default():
    with pytest.raises(ValidationError, match="allow_single_source"):
        ChainTracker(_HeaderSource(_BLOCK_840000))


def test_quorum_of_one_source_is_refused_by_default():
    one = MultiSourceBtcDataSource([_HeaderSource(_BLOCK_840000)], quorum=1)
    with pytest.raises(ValidationError, match="allow_single_source"):
        ChainTracker(one)


@pytest.mark.parametrize("flag", [1, "yes", None])
def test_allow_single_source_must_be_a_bool(flag):
    with pytest.raises(ValidationError, match="bool"):
        ChainTracker(_HeaderSource(_BLOCK_840000), allow_single_source=flag)  # type: ignore[arg-type]


@pytest.mark.parametrize("liar_first", [True, False])
async def test_one_lying_source_cannot_place_a_forged_root(liar_first):
    """A liar at index 0 or at the last index: the forged header never reaches the root check."""
    headers = (_FORGED_HEADER, _BLOCK_840000) if liar_first else (_BLOCK_840000, _FORGED_HEADER)
    tracker = ChainTracker(_quorum(*headers))
    with pytest.raises(NetworkError):
        await tracker.is_valid_root(Hex32(_FORGED_ROOT), BlockHeight(840000))


# ── Header shape and proof of work ───────────────────────────────────────────


async def test_forged_root_fails_proof_of_work_even_from_a_trusted_source():
    """Writing a chosen root into a real header breaks its proof of work."""
    tracker = ChainTracker(_HeaderSource(_FORGED_HEADER), allow_single_source=True)
    with pytest.raises(SpvVerificationError):
        await tracker.is_valid_root(Hex32(_FORGED_ROOT), BlockHeight(840000))


async def test_header_without_proof_of_work_is_refused_even_when_corroborated():
    """The old fixture shape (zeros around a root) passed before; it has no valid nBits or PoW."""
    zero_header = b"\x00" * 36 + _FORGED_ROOT + b"\x00" * 12
    tracker = ChainTracker(_quorum(zero_header, zero_header))
    with pytest.raises((ValidationError, SpvVerificationError)):
        await tracker.is_valid_root(Hex32(_FORGED_ROOT), BlockHeight(1))


@pytest.mark.parametrize("length", [0, 79, 81])
async def test_header_of_wrong_length_is_refused(length):
    header = (_BLOCK_840000 * 2)[:length]
    tracker = ChainTracker(_HeaderSource(header), allow_single_source=True)
    with pytest.raises(ValidationError, match="80 bytes"):
        await tracker.is_valid_root(Hex32(_REAL_ROOT), BlockHeight(840000))


async def test_second_real_header_also_verifies():
    tracker = ChainTracker(_quorum(_BLOCK_840001, _BLOCK_840001))
    assert await tracker.is_valid_root(Hex32(_BLOCK_840001[36:68]), BlockHeight(840001)) is True


async def test_merkle_path_verify_integration():
    """MerklePath.verify() hands the computed root and height to the tracker."""
    from pyrxd.merkle_path import MerklePath

    txid_hash = "a" * 64
    path = [[{"offset": 0, "hash_str": txid_hash, "txid": True}, {"offset": 1, "hash_str": "b" * 64}]]
    mp = MerklePath(1, path)
    tracker = AsyncMock()
    tracker.is_valid_root_for_height = AsyncMock(return_value=True)
    assert await mp.verify(txid_hash, tracker) is True
    tracker.is_valid_root_for_height.assert_called_once_with(mp.compute_root(txid_hash), 1)


# ── Non-mainnet difficulty and malformed nBits ───────────────────────────────


def _mine(nbits: int, root: bytes = _REAL_ROOT) -> bytes:
    """A header with genuine proof of work at an easy target (deterministic: first passing nonce)."""
    from pyrxd.hash import hash256

    exponent, mantissa = nbits >> 24, nbits & 0x007FFFFF
    target = mantissa << (8 * (exponent - 3))
    prefix = (4).to_bytes(4, "little") + b"\x11" * 32 + root + (1_700_000_000).to_bytes(4, "little")
    for nonce in range(1 << 16):
        header = prefix + nbits.to_bytes(4, "little") + nonce.to_bytes(4, "little")
        if int.from_bytes(hash256(header), "little") <= target:
            return header
    raise AssertionError("no nonce found")  # pragma: no cover


async def test_regtest_difficulty_header_verifies():
    """Regtest's nBits 0x207fffff has exponent 32; the covenant-mirroring PoW check refuses it."""
    header = _mine(0x207FFFFF)
    tracker = ChainTracker(_quorum(header, header))
    assert await tracker.is_valid_root(Hex32(_REAL_ROOT), BlockHeight(1)) is True


@pytest.mark.parametrize(
    "nbits",
    [0x20800001, 0x21010000, 0x03000000, 0x01003456],
    ids=["negative", "overflow", "zero-mantissa", "zero-after-shift"],
)
async def test_malformed_nbits_is_refused(nbits):
    header = _BLOCK_840000[:72] + nbits.to_bytes(4, "little") + _BLOCK_840000[76:]
    tracker = ChainTracker(_HeaderSource(header), allow_single_source=True)
    with pytest.raises(ValidationError, match="nBits"):
        await tracker.is_valid_root(Hex32(_REAL_ROOT), BlockHeight(840000))
