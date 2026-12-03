"""Tests for BtcDataSource implementations.

Uses unittest.mock to avoid real network calls.
"""

from __future__ import annotations

import hashlib
import json
import re
from unittest.mock import AsyncMock, MagicMock

import pytest

from pyrxd.network.bitcoin import (
    BlockstreamSource,
    MempoolSpaceSource,
    MultiSourceBtcDataSource,
)
from pyrxd.security.errors import NetworkError, ValidationError
from pyrxd.security.types import BlockHeight, RawTx, Txid
from tests._source_hosts import distinct_host

# A real, parseable legacy tx + its locally-derived txid, so get_raw_tx's F-004
# txid-binding (returned bytes must hash to the requested txid) is satisfied.
_VALID_RAW = (
    bytes.fromhex("02000000")  # version
    + b"\x01"  # 1 input
    + b"\x00" * 32  # prevout txid
    + b"\x00\x00\x00\x00"  # prevout vout
    + b"\x00"  # empty scriptSig
    + b"\xff\xff\xff\xff"  # sequence
    + b"\x01"  # 1 output
    + b"\x00" * 8  # value 0
    + b"\x19"  # script len 25
    + b"\x76\xa9\x14"
    + b"\x00" * 20
    + b"\x88\xac"  # P2PKH (>64-byte tx for RawTx)
    + bytes.fromhex("00000000")  # locktime
)
_VALID_RAW_HEX = _VALID_RAW.hex()
_VALID_TXID = hashlib.sha256(hashlib.sha256(_VALID_RAW).digest()).digest()[::-1].hex()


# ── aiohttp response mock helpers ─────────────────────────────────────────────


def _make_response(status: int, body: bytes, content_type: str = "application/json"):
    """Return a mock aiohttp response object."""
    resp = AsyncMock()
    resp.status = status
    resp.content_type = content_type
    resp.read = AsyncMock(return_value=body)
    # Make it work as an async context manager.
    resp.__aenter__ = AsyncMock(return_value=resp)
    resp.__aexit__ = AsyncMock(return_value=None)
    return resp


def _make_session(responses: list):
    """Return a mock aiohttp.ClientSession where .get() cycles through responses."""
    session = MagicMock()
    session.closed = False
    get_mock = MagicMock(side_effect=responses)
    session.get = get_mock
    return session


# ── MempoolSpaceSource.get_raw_tx confirmation enforcement ────────────────────


async def test_get_raw_tx_rejects_below_min_confirmations():
    """get_raw_tx with 5 confirmations when 6 required must raise NetworkError.

    block_height=839996, tip=840000 → 840000-839996+1 = 5 confirmations < 6.
    """
    source = MempoolSpaceSource()

    status_body = json.dumps({"confirmed": True, "block_height": 839996}).encode()
    tip_body = b"840000"

    status_resp = _make_response(200, status_body, "application/json")
    tip_resp = _make_response(200, tip_body, "text/plain")

    session = MagicMock()
    session.closed = False
    # Calls in order: status URL, then tip height URL.
    session.get = MagicMock(side_effect=[status_resp, tip_resp])
    source._session = session

    with pytest.raises(NetworkError, match="confirmations"):
        await source.get_raw_tx(Txid(_VALID_TXID), min_confirmations=6)


async def test_get_raw_tx_accepts_exact_min_confirmations():
    """get_raw_tx with exactly 6 confirmations must succeed."""
    source = MempoolSpaceSource()

    # block_height=839995, tip=840000 → 840000-839995+1 = 6 confs
    status_body = json.dumps({"confirmed": True, "block_height": 839995}).encode()
    tip_body = b"840000"
    raw_body = _VALID_RAW_HEX.encode()

    status_resp = _make_response(200, status_body, "application/json")
    tip_resp = _make_response(200, tip_body, "text/plain")
    raw_resp = _make_response(200, raw_body, "text/plain")

    session = MagicMock()
    session.closed = False
    session.get = MagicMock(side_effect=[status_resp, tip_resp, raw_resp])
    source._session = session

    result = await source.get_raw_tx(Txid(_VALID_TXID), min_confirmations=6)
    assert isinstance(result, RawTx)


async def test_get_raw_tx_rejects_unconfirmed_tx():
    """get_raw_tx for an unconfirmed tx must raise NetworkError."""
    source = MempoolSpaceSource()
    status_body = json.dumps({"confirmed": False}).encode()
    status_resp = _make_response(200, status_body, "application/json")

    session = MagicMock()
    session.closed = False
    session.get = MagicMock(return_value=status_resp)
    source._session = session

    with pytest.raises(NetworkError, match="confirmations"):
        await source.get_raw_tx(Txid(_VALID_TXID), min_confirmations=6)


# ── URL / input validation ────────────────────────────────────────────────────


async def test_path_traversal_rejected_by_txid_validation():
    """Txid validation must reject '../../../etc/passwd' before URL construction."""
    source = MempoolSpaceSource()
    with pytest.raises(ValidationError):
        await source.get_raw_tx(Txid("../../../etc/passwd"))  # type: ignore[arg-type]


async def test_path_traversal_non_hex_rejected():
    """Any non-hex txid input must raise ValidationError."""
    source = MempoolSpaceSource()
    with pytest.raises((ValidationError, Exception)):
        # Txid constructor validates; if caller passes plain str it should fail.
        bad = "../../../etc/passwd"
        # Direct call without Txid wrapper — source validates internally.
        await source.get_raw_tx(bad)  # type: ignore[arg-type]


# ── Response size limit ───────────────────────────────────────────────────────


async def test_response_size_limit_raises_network_error():
    """A response body larger than 10 MB must raise NetworkError."""
    source = MempoolSpaceSource()
    # Build a response whose body is 11 MB.
    huge_body = b"x" * (11 * 1024 * 1024)
    huge_resp = _make_response(200, huge_body, "application/json")

    session = MagicMock()
    session.closed = False
    session.get = MagicMock(return_value=huge_resp)
    source._session = session

    with pytest.raises(NetworkError, match="size"):
        await source.get_raw_tx(Txid(_VALID_TXID))


# ── MultiSourceBtcDataSource ──────────────────────────────────────────────────


class _MockSource(MempoolSpaceSource):
    """Minimal BtcDataSource stub for multi-source tests."""

    def __init__(self, tip: int):
        super().__init__()
        self.source_key = distinct_host()  # each stub plays a different host, as a quorum requires
        self._tip = tip

    async def get_tip_height(self) -> BlockHeight:
        return BlockHeight(self._tip)


async def test_multi_source_agrees_returns_result():
    """Two sources agreeing on tip height must return the agreed value."""
    s1 = _MockSource(tip=840000)
    s2 = _MockSource(tip=840000)
    multi = MultiSourceBtcDataSource([s1, s2], quorum=2)
    result = await multi.get_tip_height()
    assert result == 840000


async def test_multi_source_one_block_apart_returns_the_corroborated_lower_bound():
    """Two sources one block apart are BOTH honest — that is block propagation, not a lie.

    This asserted a refusal, which made ordinary skew abort a caller (an HTLC confirmation wait
    on a chain with no RBF or CPFP). The answer is the height both sources corroborate.
    """
    s1 = _MockSource(tip=840000)
    s2 = _MockSource(tip=840001)
    multi = MultiSourceBtcDataSource([s1, s2], quorum=2)
    assert await multi.get_tip_height() == 840000


async def test_multi_source_tip_ignores_a_lying_minority_in_both_directions():
    """The property the quorum gate exists for, kept: a minority moves the answer neither up
    (an inflated tip overstates confirmation depth) nor down (a stuck source stalls the wait)."""
    honest = [_MockSource(tip=840000), _MockSource(tip=840000)]
    assert await MultiSourceBtcDataSource([*honest, _MockSource(tip=999999)], quorum=2).get_tip_height() == 840000
    assert await MultiSourceBtcDataSource([*honest, _MockSource(tip=0)], quorum=2).get_tip_height() == 840000


async def test_multi_source_insufficient_sources_raises_network_error():
    """Single source with quorum=2 must raise NetworkError immediately."""
    s1 = _MockSource(tip=840000)
    multi = MultiSourceBtcDataSource([s1], quorum=2)
    with pytest.raises(NetworkError, match="enough"):
        await multi.get_tip_height()


async def test_multi_source_one_failing_still_reaches_quorum():
    """If 2 of 3 sources agree and quorum=2, the result must be returned."""

    class _FailSource(MempoolSpaceSource):
        async def get_tip_height(self) -> BlockHeight:
            raise NetworkError("simulated failure")

    s1 = _MockSource(tip=840000)
    s2 = _MockSource(tip=840000)
    sf = _FailSource()
    multi = MultiSourceBtcDataSource([s1, s2, sf], quorum=2)
    result = await multi.get_tip_height()
    assert result == 840000


# ── Esplora merkle-proof endpoint ─────────────────────────────────────────────
#
# The Esplora HTTP API (which mempool.space and blockstream.info both serve) has two proof
# endpoints: `GET /tx/:txid/merkle-proof` answers JSON `{block_height, merkle, pos}`, and
# `GET /tx/:txid/merkleblock-proof` answers a HEX-encoded `merkleblock`, as plain text.
# `MempoolSpaceSource.get_merkle_proof` asked the second and parsed it as the first, so it
# could never succeed against a real server. Settled from the API documentation and from the
# sibling `BlockstreamSource`; not checked against the live service from this suite.

_PROOF_JSON = json.dumps({"block_height": 840000, "merkle": ["11" * 32, "22" * 32], "pos": 3}).encode()
_PATH_RE = re.compile(r"^https://[^/]+/api/tx/[0-9a-f]{64}/(merkle-proof|merkleblock-proof)$")


def _esplora_session(requested: list[str]):
    """Answer each Esplora proof endpoint with the body shape the API documents for it."""

    def _get(url, **_kwargs):
        requested.append(url)
        m = _PATH_RE.match(url)
        if m is None:
            return _make_response(404, b"not found", "text/plain")
        if m.group(1) == "merkle-proof":
            return _make_response(200, _PROOF_JSON, "application/json")
        return _make_response(200, ("00" * 200).encode(), "text/plain")  # a hex merkleblock

    session = MagicMock()
    session.closed = False
    session.get = MagicMock(side_effect=_get)
    return session


@pytest.mark.parametrize(
    "source_cls,base",
    [(MempoolSpaceSource, "https://mempool.space/api"), (BlockstreamSource, "https://blockstream.info/api")],
)
async def test_esplora_merkle_proof_reads_the_json_endpoint(source_cls, base):
    source = source_cls(base_url=base)
    requested: list[str] = []
    source._session = _esplora_session(requested)

    branch, pos = await source.get_merkle_proof(Txid(_VALID_TXID), BlockHeight(840000))

    assert (branch, pos) == (["11" * 32, "22" * 32], 3)
    assert len(requested) == 1
    assert _PATH_RE.match(requested[0]).group(1) == "merkle-proof"


# ── Bitcoin Core JSON-RPC envelope shape ──────────────────────────────────────
#
# `_rpc` read `data.get("error")` and `data["result"]` from whatever JSON the endpoint sent.
# `[]` and `null` raised AttributeError and `{}` raised KeyError, none of them a NetworkError,
# so they escaped every caller that contains a bad source with `except NetworkError`.


def _core_source_answering(body: bytes):
    from pyrxd.network.bitcoin import BitcoinCoreRpcSource

    source = BitcoinCoreRpcSource("http://127.0.0.1:18443/", "user", "pass")
    session = MagicMock()
    session.closed = False
    session.post = MagicMock(return_value=_make_response(200, body))
    source._session = session
    return source


@pytest.mark.parametrize("body", [b"[]", b"{}", b"null", b'"ok"', b"7", b'{"error": null}', b'{"id": 1}'])
async def test_core_rpc_refuses_a_reply_that_is_not_a_json_rpc_envelope(body):
    with pytest.raises(NetworkError):
        await _core_source_answering(body)._rpc("getblockcount", [])


@pytest.mark.parametrize(
    "body,expected",
    [
        (b'{"result": 840000, "error": null, "id": 1}', 840000),
        (b'{"result": null, "error": null, "id": 1}', None),  # gettxout's answer for a spent output
    ],
)
async def test_core_rpc_still_returns_the_result_of_a_well_formed_reply(body, expected):
    assert await _core_source_answering(body)._rpc("getblockcount", []) == expected


# ── get_raw_tx(min_confirmations=0) on a mempool transaction ──────────────────
#
# Both Esplora sources raised "0 confirmations, required 0" for a transaction in the mempool,
# where Bitcoin Core returns it. `GravityTrade.wait_confirmations` probes visibility with
# `min_confirmations=0`, so behind an Esplora source a mempool tx read as "not found". Returning
# it must not let anything treat it as confirmed: the depth probe that follows still refuses.

_ESPLORA_RE = re.compile(r"^https://[^/]+/api/tx/([0-9a-f]{64})/(status|hex)$")


def _mempool_only_session(requested: list[str]):
    """An Esplora server holding the tx in its mempool only. A tip read is not expected."""

    def _get(url, **_kwargs):
        requested.append(url)
        m = _ESPLORA_RE.match(url)
        if m is None:
            return _make_response(404, b"not found", "text/plain")
        if m.group(2) == "status":
            return _make_response(200, json.dumps({"confirmed": False}).encode())
        return _make_response(200, _VALID_RAW_HEX.encode(), "text/plain")

    session = MagicMock()
    session.closed = False
    session.get = MagicMock(side_effect=_get)
    return session


_ESPLORA_SOURCES = [
    (MempoolSpaceSource, "https://mempool.space/api"),
    (BlockstreamSource, "https://blockstream.info/api"),
]


@pytest.mark.parametrize("source_cls,base", _ESPLORA_SOURCES)
async def test_esplora_get_raw_tx_returns_a_mempool_tx_when_no_depth_is_asked(source_cls, base):
    source = source_cls(base_url=base)
    source._session = _mempool_only_session([])
    assert bytes(await source.get_raw_tx(Txid(_VALID_TXID), min_confirmations=0)) == _VALID_RAW


@pytest.mark.parametrize("source_cls,base", _ESPLORA_SOURCES)
async def test_esplora_get_raw_tx_still_refuses_a_mempool_tx_when_one_confirmation_is_asked(source_cls, base):
    from pyrxd.security.errors import InsufficientConfirmationsError

    source = source_cls(base_url=base)
    requested: list[str] = []
    source._session = _mempool_only_session(requested)
    with pytest.raises(InsufficientConfirmationsError) as ei:
        await source.get_raw_tx(Txid(_VALID_TXID), min_confirmations=1)
    assert ei.value.have == 0
    assert not any(_ESPLORA_RE.match(u).group(2) == "hex" for u in requested), "the bytes must not be fetched"


@pytest.mark.parametrize("source_cls,base", _ESPLORA_SOURCES)
async def test_a_mempool_tx_behind_esplora_is_visible_but_never_confirmed_to_the_trade_wait(
    source_cls, base, monkeypatch
):
    from pyrxd.gravity.trade import GravityTrade, TradeConfig

    async def _instant(_seconds: float) -> None:
        return None

    monkeypatch.setattr("pyrxd.gravity.trade.asyncio.sleep", _instant)
    source = source_cls(base_url=base)
    source._session = _mempool_only_session([])
    with pytest.warns(DeprecationWarning):
        trade = GravityTrade(
            radiant_network=object(),  # type: ignore[arg-type]
            bitcoin_source=source,
            config=TradeConfig(max_poll_attempts=2, poll_interval_seconds=1),
        )
    # The visibility probe now succeeds, so the failure is the DEPTH one, not "not found".
    with pytest.raises(NetworkError, match="did not reach 1 confirmations"):
        await trade.wait_confirmations(_VALID_TXID, min_confirmations=1)
