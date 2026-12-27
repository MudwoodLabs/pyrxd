"""Tests for ElectrumXClient.

Uses lightweight asyncio mocks — no real network connections.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from pyrxd.network.electrumx import ElectrumXClient
from pyrxd.security.errors import BroadcastEchoMismatch, NetworkError, ValidationError
from pyrxd.security.types import BTC_MAX_SATS, RADIANT_MAX_PHOTONS, BlockHeight, RawTx, Txid

# ── Helpers ───────────────────────────────────────────────────────────────────

# Derived from _VALID_RAW_TX below, not invented: `get_transaction` binds the returned
# bytes to the requested txid (a server may return ANY transaction), so a fixture whose
# hex does not hash to its txid is not a response an honest server can produce.
_VALID_TXID = hashlib.sha256(hashlib.sha256(bytes(65)).digest()).digest()[::-1].hex()
# A minimal but valid raw tx (65+ bytes so RawTx validates).
_VALID_RAW_TX = bytes(65)
_VALID_RAW_HEX = _VALID_RAW_TX.hex()


def _make_ws_mock(response_payload: dict):
    """Return a mock websocket that yields *response_payload* once, then hangs.

    The post-correlation reader loop calls ``recv()`` repeatedly until the
    socket closes or errors. A naive ``AsyncMock(return_value=...)`` would
    return the same string on every call without ever yielding control,
    starving the rest of the event loop. Real WebSockets suspend until a
    message arrives — this fixture matches that by hanging on the second
    call so the reader cooperatively waits.
    """
    ws = AsyncMock()
    ws.send = AsyncMock(return_value=None)

    response_str = json.dumps(response_payload)
    state = {"sent": False}

    async def _recv(*args, **kwargs):
        if not state["sent"]:
            state["sent"] = True
            return response_str
        # Mimic a real socket — block until cancelled.
        await asyncio.Event().wait()
        return None  # unreachable; satisfies static analyzers

    ws.recv = _recv
    ws.close = AsyncMock(return_value=None)
    ws.__aenter__ = AsyncMock(return_value=ws)
    ws.__aexit__ = AsyncMock(return_value=None)
    return ws


def _patch_connect(ws_mock):
    """Context-manager that replaces websockets.connect with *ws_mock*."""
    return patch(
        "pyrxd.network.electrumx.websockets.connect",
        return_value=_awaitable(ws_mock),
    )


def _awaitable(value):
    """Wrap a value in a coroutine so await works on it."""

    async def _inner(*args, **kwargs):
        return value

    return _inner()


# ── TLS enforcement tests ─────────────────────────────────────────────────────


def test_insecure_url_raises_without_flag():
    """ws:// without allow_insecure=True must raise NetworkError immediately."""
    with pytest.raises(NetworkError, match="Insecure"):
        ElectrumXClient(["ws://localhost:50001"])


def test_insecure_url_allowed_with_flag():
    """ws:// with allow_insecure=True must not raise at construction."""
    client = ElectrumXClient(["ws://localhost:50001"], allow_insecure=True)
    assert client is not None


def test_wss_url_is_accepted():
    """wss:// URL must not raise at construction."""
    client = ElectrumXClient(["wss://electrumx.example.com"])
    assert client is not None


def test_invalid_scheme_raises():
    """Non-ws/wss scheme must raise NetworkError."""
    with pytest.raises(NetworkError):
        ElectrumXClient(["http://example.com"])


# ── Input validation tests ────────────────────────────────────────────────────


async def test_txid_validated_before_network_call():
    """Non-hex txid must raise ValidationError before any network call."""
    client = ElectrumXClient(["wss://example.com"])
    with pytest.raises(ValidationError):
        await client.get_transaction("../../../etc/passwd")


async def test_txid_wrong_length_raises():
    """A txid shorter than 64 chars must raise ValidationError."""
    client = ElectrumXClient(["wss://example.com"])
    with pytest.raises(ValidationError):
        await client.get_transaction("abcd")


# ── Successful response tests ─────────────────────────────────────────────────


async def test_get_transaction_returns_rawtx():
    """get_transaction with a valid hex response returns RawTx."""
    ws = _make_ws_mock({"id": 1, "result": _VALID_RAW_HEX})

    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            result = await client.get_transaction(Txid(_VALID_TXID))

    assert isinstance(result, RawTx)
    assert bytes(result) == _VALID_RAW_TX


async def test_get_transaction_verbose_returns_dict_with_confirmations():
    """get_transaction_verbose returns the full ElectrumX dict.

    Distinct from get_transaction (raw bytes for crypto operations).
    The deploy ceremony's confirmation polling needs the dict form so
    `tx_info.get("confirmations", 0)` actually works — pre-fix it called
    .get() on a RawTx (bytes) and silently AttributeError'd inside a
    broad except, polling forever until timeout.
    """
    verbose_response = {
        "txid": _VALID_TXID,
        "hex": _VALID_RAW_HEX,
        "confirmations": 3,
        "blockhash": "00" * 32,
        "blocktime": 1700000000,
    }
    ws = _make_ws_mock({"id": 1, "result": verbose_response})

    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            result = await client.get_transaction_verbose(Txid(_VALID_TXID))

    assert isinstance(result, dict)
    assert result["confirmations"] == 3
    assert result["blockhash"] == "00" * 32


async def test_get_transaction_verbose_rejects_non_dict_response():
    """A non-dict response from the server must raise NetworkError —
    don't silently coerce or return surprising types."""
    from pyrxd.security.errors import NetworkError as _NE

    ws = _make_ws_mock({"id": 1, "result": "not a dict"})

    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            with pytest.raises(_NE):
                await client.get_transaction_verbose(Txid(_VALID_TXID))


async def test_get_tip_height_returns_block_height():
    """get_tip_height with a valid response returns BlockHeight."""
    ws = _make_ws_mock({"id": 1, "result": {"height": 840000, "hex": "00" * 80}})

    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            result = await client.get_tip_height()

    assert isinstance(result, BlockHeight)
    assert result == 840000


# ── Error handling tests ──────────────────────────────────────────────────────


async def test_json_rpc_error_raises_network_error():
    """A JSON-RPC error response must raise NetworkError."""
    ws = _make_ws_mock({"id": 1, "error": {"code": -32601, "message": "Method not found"}})

    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            with pytest.raises(NetworkError, match="RPC error"):
                await client.get_tip_height()


async def test_missing_result_field_raises_network_error():
    """A response without a 'result' field must raise NetworkError."""
    ws = _make_ws_mock({"id": 1})  # no 'result', no 'error'

    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            with pytest.raises(NetworkError, match="missing 'result'"):
                await client.get_tip_height()


async def test_timeout_raises_network_error():
    """A request that times out must raise NetworkError."""
    ws = AsyncMock()
    ws.send = AsyncMock(return_value=None)

    # Make recv hang to trigger timeout.
    async def _hang(*args, **kwargs):
        await asyncio.sleep(9999)

    ws.recv = _hang
    ws.close = AsyncMock(return_value=None)

    with _patch_connect(ws):
        client = ElectrumXClient(["wss://example.com"], timeout=0.05)
        # Pre-inject the mock ws to skip initial connect overhead.
        client._ws = ws
        with pytest.raises(NetworkError):
            await client.get_tip_height()


async def test_rpc_error_message_not_leaked_in_exception():
    """The raw server error response must not appear verbatim in the exception str."""
    sensitive_payload = "SECRET_SERVER_DATA_" + "x" * 100
    ws = _make_ws_mock({"id": 1, "error": {"code": -1, "message": sensitive_payload}})

    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            with pytest.raises(NetworkError) as exc_info:
                await client.get_tip_height()

    # The exception message must not contain the raw server message verbatim.
    # (It may contain short parts of it, but not the identifying secret prefix.)
    exc_str = str(exc_info.value)
    assert "SECRET_SERVER_DATA_" not in exc_str


async def test_connection_failure_raises_network_error():
    """A connection failure must raise NetworkError (not propagate raw exception)."""
    import websockets

    async def _failing_connect(*args, **kwargs):
        raise websockets.exceptions.WebSocketException("refused")

    with patch(
        "pyrxd.network.electrumx.websockets.connect",
        side_effect=_failing_connect,
    ):
        client = ElectrumXClient(["wss://example.com"])
        with pytest.raises(NetworkError):
            await client.get_tip_height()


# ── script_hash coercion (0.2.0) ─────────────────────────────────────────────

from pyrxd.network.electrumx import _coerce_hex32
from pyrxd.security.types import Hex32


def test_coerce_hex32_accepts_hex32_passthrough():
    h = Hex32(b"\x00" * 32)
    assert _coerce_hex32(h) is h


def test_coerce_hex32_accepts_raw_bytes():
    result = _coerce_hex32(b"\x11" * 32)
    assert isinstance(result, Hex32)
    assert bytes(result) == b"\x11" * 32


def test_coerce_hex32_accepts_hex_string():
    result = _coerce_hex32("ab" * 32)
    assert isinstance(result, Hex32)
    assert bytes(result) == b"\xab" * 32


def test_coerce_hex32_rejects_wrong_length_hex():
    with pytest.raises(ValidationError):
        _coerce_hex32("ab" * 16)  # too short


def test_coerce_hex32_rejects_invalid_hex():
    with pytest.raises(ValidationError):
        _coerce_hex32("zz" * 32)


def test_coerce_hex32_rejects_other_types():
    with pytest.raises(ValidationError, match="script_hash must be"):
        _coerce_hex32(12345)


async def test_get_utxos_accepts_hex_string():
    """Callers may pass the script_hash as a hex string — the client coerces."""
    ws = _make_ws_mock({"id": 1, "result": []})
    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            result = await client.get_utxos("ab" * 32)
    assert result == []


async def test_get_balance_accepts_raw_bytes():
    ws = _make_ws_mock({"id": 1, "result": {"confirmed": 0, "unconfirmed": 0}})
    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            confirmed, unconfirmed = await client.get_balance(b"\x11" * 32)
    assert int(confirmed) == 0
    assert int(unconfirmed) == 0


# ---------------------------------------------------------------------------
# Amounts on THIS client are photons, and Radiant's MAX_MONEY is 1000x Bitcoin's.
#
# `listunspent`/`get_balance` were bounded by `Satoshis` (cap 2.1e15 = 21,000,000 BTC).
# Radiant's cap is 2.1e18. Anything above 21,000,000 RXD — a whale, an exchange, a
# funded covenant, or a Glyph FT whose UNIT COUNT is its photon value — was reported to
# the caller as a malformed server response.
# ---------------------------------------------------------------------------

_WHALE_PHOTONS = BTC_MAX_SATS + 1  # one photon past the cap that used to be applied here


def _utxo_entry(tx_hash_byte: str, pos: int, value: int, height: int) -> dict:
    return {"tx_hash": tx_hash_byte * 32, "tx_pos": pos, "value": value, "height": height}


async def _utxos_from(items: list[dict]):
    client = ElectrumXClient(["wss://example.com"])
    with patch.object(client, "_call", new=AsyncMock(return_value=items)):
        return await client.get_utxos("ab" * 32)


async def test_get_utxos_accepts_a_utxo_above_the_bitcoin_supply_cap():
    """21,000,000 RXD is 0.1% of Radiant's supply, not an impossible number."""
    got = await _utxos_from([_utxo_entry("22", 1, _WHALE_PHOTONS, 901)])
    assert [u.value for u in got] == [_WHALE_PHOTONS]


async def test_get_utxos_accepts_a_utxo_at_radiant_max_money():
    got = await _utxos_from([_utxo_entry("22", 0, RADIANT_MAX_PHOTONS, 901)])
    assert [u.value for u in got] == [RADIANT_MAX_PHOTONS]


async def test_one_large_utxo_does_not_take_its_siblings_with_it():
    """The blast radius, not just the boundary.

    The bound was applied inside a LIST COMPREHENSION, so a single over-cap entry
    aborted the whole list: every other UTXO on that address vanished and the address
    became unspendable, not merely under-reported.
    """
    small = _utxo_entry("11", 0, 100_000, 900)
    got = await _utxos_from([small, _utxo_entry("22", 1, _WHALE_PHOTONS, 901)])
    assert [u.value for u in got] == [100_000, _WHALE_PHOTONS]
    assert got[0].tx_hash == "11" * 32


async def test_get_utxos_still_refuses_what_no_radiant_node_can_produce():
    """The guard is narrowed to the right chain, not removed."""
    for bad in (RADIANT_MAX_PHOTONS + 1, -1, 1.9, "100", None, True):
        with pytest.raises(NetworkError, match="Malformed UTXO entry"):
            await _utxos_from([_utxo_entry("11", 0, bad, 900)])  # type: ignore[arg-type]


async def test_get_balance_accepts_a_balance_above_the_bitcoin_supply_cap():
    """Pre-existing at v0.15.0 rather than newly introduced — and the same bug.

    An address balance is a SUM, so it crosses 21,000,000 RXD sooner than any single
    UTXO does.
    """
    ws = _make_ws_mock({"id": 1, "result": {"confirmed": _WHALE_PHOTONS, "unconfirmed": 0}})
    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            confirmed, unconfirmed = await client.get_balance(b"\x11" * 32)
    assert int(confirmed) == _WHALE_PHOTONS
    assert int(unconfirmed) == 0


async def test_get_balance_still_refuses_a_balance_above_radiant_max_money():
    ws = _make_ws_mock({"id": 1, "result": {"confirmed": RADIANT_MAX_PHOTONS + 1, "unconfirmed": 0}})
    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            with pytest.raises(NetworkError, match="Malformed balance"):
                await client.get_balance(b"\x11" * 32)


# ---------------------------------------------------------------------------
# broadcast() malformed-response handling — re-review N19 / P0.6
# ---------------------------------------------------------------------------


class TestBroadcastMalformedResponse:
    """ElectrumX servers can return malformed txids in the broadcast response
    (network corruption, buggy server, malicious proxy). Without explicit
    handling these would propagate as untyped errors. The implementation at
    `electrumx.py:241-246` validates the response is a string AND wraps the
    Txid construction so a non-hex response raises NetworkError, not the
    raw ValidationError.
    """

    @pytest.mark.asyncio
    async def test_non_string_response_raises_network_error(self):
        """Server returns a number instead of a hex string."""
        ws = _make_ws_mock({"id": 1, "result": 12345})
        with _patch_connect(ws):
            async with ElectrumXClient(["wss://example.com"]) as client:
                with pytest.raises(NetworkError, match="Unexpected response type for broadcast"):
                    await client.broadcast(_VALID_RAW_TX)

    @pytest.mark.asyncio
    async def test_dict_response_raises_network_error(self):
        """Server returns a dict instead of a hex string."""
        ws = _make_ws_mock({"id": 1, "result": {"txid": "abc"}})
        with _patch_connect(ws):
            async with ElectrumXClient(["wss://example.com"]) as client:
                with pytest.raises(NetworkError, match="Unexpected response type"):
                    await client.broadcast(_VALID_RAW_TX)

    @pytest.mark.asyncio
    async def test_invalid_hex_response_raises_network_error(self):
        """Server returns a string but it's not valid hex (contains 'zz')."""
        bad_txid = "z" * 64
        ws = _make_ws_mock({"id": 1, "result": bad_txid})
        with _patch_connect(ws):
            async with ElectrumXClient(["wss://example.com"]) as client:
                with pytest.raises(NetworkError, match="invalid txid"):
                    await client.broadcast(_VALID_RAW_TX)

    @pytest.mark.asyncio
    async def test_short_txid_response_raises_network_error(self):
        """Server returns hex but wrong length (32 chars instead of 64)."""
        short_txid = "ab" * 16
        ws = _make_ws_mock({"id": 1, "result": short_txid})
        with _patch_connect(ws):
            async with ElectrumXClient(["wss://example.com"]) as client:
                with pytest.raises(NetworkError, match="invalid txid"):
                    await client.broadcast(_VALID_RAW_TX)

    @pytest.mark.asyncio
    async def test_long_txid_response_raises_network_error(self):
        """Server returns hex but too long (128 chars instead of 64)."""
        long_txid = "ab" * 64
        ws = _make_ws_mock({"id": 1, "result": long_txid})
        with _patch_connect(ws):
            async with ElectrumXClient(["wss://example.com"]) as client:
                with pytest.raises(NetworkError, match="invalid txid"):
                    await client.broadcast(_VALID_RAW_TX)

    @pytest.mark.asyncio
    async def test_empty_string_response_raises_network_error(self):
        """Server returns an empty string."""
        ws = _make_ws_mock({"id": 1, "result": ""})
        with _patch_connect(ws):
            async with ElectrumXClient(["wss://example.com"]) as client:
                with pytest.raises(NetworkError, match="invalid txid"):
                    await client.broadcast(_VALID_RAW_TX)

    @pytest.mark.asyncio
    async def test_valid_txid_response_succeeds(self):
        """Sanity: the txid of the sent bytes, echoed back, is returned as a Txid."""
        ws = _make_ws_mock({"id": 1, "result": _VALID_TXID})
        with _patch_connect(ws):
            async with ElectrumXClient(["wss://example.com"]) as client:
                result = await client.broadcast(_VALID_RAW_TX)
        assert str(result) == _VALID_TXID

    @pytest.mark.asyncio
    async def test_a_well_formed_echo_of_another_txid_is_refused(self):
        """#780: a well-formed txid that is not the hash of what was sent is refused.

        Format-checking the echo is not enough — a lying server can name any real txid."""
        other = "a" * 64
        ws = _make_ws_mock({"id": 1, "result": other})
        with _patch_connect(ws):
            async with ElectrumXClient(["wss://example.com"]) as client:
                with pytest.raises(BroadcastEchoMismatch, match="may not have relayed") as info:
                    await client.broadcast(_VALID_RAW_TX)
        assert info.value.local_txid == _VALID_TXID
        assert info.value.echoed == other


# ---------------------------------------------------------------------------
# JSON-RPC response correlation — Stream C #4
# ---------------------------------------------------------------------------
# Pre-fix: a single recv() in _call() meant that whichever caller awaited
# first got whatever message came in first, regardless of id. Two concurrent
# _call() invocations could swap responses. These tests prove the post-fix
# behavior: each _call() future is resolved by the matching id.


async def _drain_until(predicate, *, max_yields: int = 10_000) -> None:
    """Yield the event loop until ``predicate()`` is true (bounded). A deterministic, slow-runner-robust
    replacement for a fixed number of ``await asyncio.sleep(0)`` — the fixed-yield form raced and failed
    on 3.10/3.11 CI runners (the awaited tasks hadn't reached their send yet). Bounded so a never-true
    predicate fails fast instead of hanging."""
    for _ in range(max_yields):
        if predicate():
            return
        await asyncio.sleep(0)
    raise AssertionError("condition not reached within the yield bound")


class TestResponseCorrelation:
    """Concurrent _call() invocations must each receive the response whose
    JSON-RPC id matches the request they sent — never another caller's.
    """

    def _make_recorded_ws(self, responses_by_method: dict[str, Any]):
        """Mock that records every send and replies based on the *method* the
        caller used. The reply is delivered out-of-order to maximize the
        chance of catching a swap bug.
        """
        ws = AsyncMock()
        send_log: list[dict] = []
        outbox: asyncio.Queue[str] = asyncio.Queue()
        delivered = asyncio.Event()

        async def _send(payload: str) -> None:
            send_log.append(json.loads(payload))

        async def _recv() -> str:
            try:
                msg = await asyncio.wait_for(outbox.get(), timeout=5.0)
            except asyncio.TimeoutError:
                # No more queued — block so the reader doesn't hot-spin.
                await asyncio.Event().wait()
                raise  # pragma: no cover
            return msg

        ws.send = _send
        ws.recv = _recv
        ws.close = AsyncMock(return_value=None)
        ws.__aenter__ = AsyncMock(return_value=ws)
        ws.__aexit__ = AsyncMock(return_value=None)
        return ws, send_log, outbox, delivered, responses_by_method

    @pytest.mark.asyncio
    async def test_two_concurrent_calls_get_their_own_responses(self):
        """Fire two _call()s back-to-back, deliver the responses in REVERSE
        order, and assert each caller gets the result keyed to its own id.

        Pre-fix: caller-A would receive caller-B's response (whichever
        message recv() pulled off the wire first). Post-fix: each future
        is resolved by the matching id regardless of arrival order.
        """
        ws = AsyncMock()
        send_log: list[dict] = []
        outbox: asyncio.Queue[str] = asyncio.Queue()

        async def _send(payload: str) -> None:
            send_log.append(json.loads(payload))

        async def _recv() -> str:
            try:
                return await asyncio.wait_for(outbox.get(), timeout=5.0)
            except asyncio.TimeoutError:
                await asyncio.Event().wait()
                raise  # pragma: no cover

        ws.send = _send
        ws.recv = _recv
        ws.close = AsyncMock(return_value=None)

        # Connect once, inject ws to skip handshake.
        client = ElectrumXClient(["wss://example.com"])
        client._ws = ws

        # Fire two concurrent calls. They will register ids 1 and 2.
        task_a = asyncio.create_task(client._call("blockchain.transaction.get", ["a" * 64, False]))
        task_b = asyncio.create_task(client._call("blockchain.transaction.get", ["b" * 64, False]))
        # Let both register and send.
        await _drain_until(lambda: len(send_log) == 2)

        # Both sends should have happened.
        assert len(send_log) == 2
        # ids are assigned in send order.
        id_a = send_log[0]["id"]
        id_b = send_log[1]["id"]
        assert id_a != id_b

        # Deliver B's response FIRST, then A's. Pre-fix this would swap.
        await outbox.put(json.dumps({"id": id_b, "result": "B-RESULT"}))
        await outbox.put(json.dumps({"id": id_a, "result": "A-RESULT"}))

        result_a = await task_a
        result_b = await task_b

        assert result_a == "A-RESULT"
        assert result_b == "B-RESULT"

        await client.close()

    @pytest.mark.asyncio
    async def test_orphan_response_dropped_does_not_break_pending(self):
        """A response with an id no caller is waiting for must be dropped
        without breaking subsequent _call()s.
        """
        ws = AsyncMock()
        send_log: list[dict] = []
        outbox: asyncio.Queue[str] = asyncio.Queue()

        async def _send(payload: str) -> None:
            send_log.append(json.loads(payload))

        async def _recv() -> str:
            try:
                return await asyncio.wait_for(outbox.get(), timeout=5.0)
            except asyncio.TimeoutError:
                await asyncio.Event().wait()
                raise  # pragma: no cover

        ws.send = _send
        ws.recv = _recv
        ws.close = AsyncMock(return_value=None)

        client = ElectrumXClient(["wss://example.com"])
        client._ws = ws

        # Push an orphan response with no matching pending future.
        await outbox.put(json.dumps({"id": 9999, "result": "orphan"}))

        # Now make a real call.
        task = asyncio.create_task(client.broadcast(_VALID_RAW_TX))
        await _drain_until(lambda: len(send_log) == 1)
        assert len(send_log) == 1
        good = _VALID_TXID  # the echo must be the txid of what was sent (#780)
        await outbox.put(json.dumps({"id": send_log[0]["id"], "result": good}))

        result = await task
        assert str(result) == good

        await client.close()

    @pytest.mark.asyncio
    async def test_close_fails_pending_calls_with_network_error(self):
        """Closing the client must resolve every in-flight _call() with
        NetworkError — never leave a future hanging.
        """
        ws = AsyncMock()
        outbox: asyncio.Queue[str] = asyncio.Queue()

        async def _send(payload: str) -> None:
            pass

        async def _recv() -> str:
            try:
                return await asyncio.wait_for(outbox.get(), timeout=5.0)
            except asyncio.TimeoutError:
                await asyncio.Event().wait()
                raise  # pragma: no cover

        ws.send = _send
        ws.recv = _recv
        ws.close = AsyncMock(return_value=None)

        client = ElectrumXClient(["wss://example.com"])
        client._ws = ws

        # Fire a call that will never receive a response.
        task = asyncio.create_task(client.get_tip_height())
        await _drain_until(lambda: len(client._pending) >= 1)

        # Close while the call is pending.
        await client.close()

        with pytest.raises(NetworkError, match="closed|lost"):
            _ = await task

    @pytest.mark.asyncio
    async def test_per_call_timeout_does_not_affect_siblings(self):
        """If one _call() times out, other concurrent calls must still
        resolve when their own response arrives.
        """
        ws = AsyncMock()
        send_log: list[dict] = []
        outbox: asyncio.Queue[str] = asyncio.Queue()

        async def _send(payload: str) -> None:
            send_log.append(json.loads(payload))

        async def _recv() -> str:
            try:
                return await asyncio.wait_for(outbox.get(), timeout=5.0)
            except asyncio.TimeoutError:
                await asyncio.Event().wait()
                raise  # pragma: no cover

        ws.send = _send
        ws.recv = _recv
        ws.close = AsyncMock(return_value=None)

        # Short overall timeout — but long enough that B's response arrives.
        client = ElectrumXClient(["wss://example.com"], timeout=0.5)
        client._ws = ws

        task_a = asyncio.create_task(client.get_tip_height())  # will time out
        task_b = asyncio.create_task(client.broadcast(_VALID_RAW_TX))
        await _drain_until(lambda: len(send_log) == 2)
        assert len(send_log) == 2
        id_b = send_log[1]["id"]

        # Resolve B; leave A's response unsent → A times out.
        good_txid = _VALID_TXID  # the echo must be the txid of what was sent (#780)
        await outbox.put(json.dumps({"id": id_b, "result": good_txid}))

        result_b = await task_b
        assert str(result_b) == good_txid

        # A must time out as NetworkError, not propagate the raw
        # asyncio.TimeoutError.
        with pytest.raises(NetworkError, match="timed out"):
            _ = await task_a

        await client.close()

    @pytest.mark.asyncio
    async def test_send_lock_serializes_writes(self):
        """Multiple concurrent _call()s must funnel sends through the
        send_lock so websockets.send is never called concurrently from
        two tasks (which can interleave fragments on the same connection).
        """
        send_in_progress = 0
        max_concurrent_sends = 0
        outbox: asyncio.Queue[str] = asyncio.Queue()
        send_log: list[dict] = []

        async def _send(payload: str) -> None:
            nonlocal send_in_progress, max_concurrent_sends
            send_in_progress += 1
            max_concurrent_sends = max(max_concurrent_sends, send_in_progress)
            # Yield so a second task can attempt to enter if the lock isn't
            # holding it back.
            await asyncio.sleep(0)
            send_in_progress -= 1
            send_log.append(json.loads(payload))

        async def _recv() -> str:
            try:
                return await asyncio.wait_for(outbox.get(), timeout=5.0)
            except asyncio.TimeoutError:
                await asyncio.Event().wait()
                raise  # pragma: no cover

        ws = AsyncMock()
        ws.send = _send
        ws.recv = _recv
        ws.close = AsyncMock(return_value=None)

        client = ElectrumXClient(["wss://example.com"])
        client._ws = ws

        tasks = [asyncio.create_task(client.get_tip_height()) for _ in range(5)]
        # Wait until all five have funneled through the send lock.
        await _drain_until(lambda: len(send_log) == 5)

        assert max_concurrent_sends == 1, f"send_lock should serialize sends; max concurrent was {max_concurrent_sends}"

        # Resolve all.
        for entry in send_log:
            await outbox.put(json.dumps({"id": entry["id"], "result": {"height": 1, "hex": "00" * 80}}))
        await asyncio.gather(*tasks)
        await client.close()

    @pytest.mark.asyncio
    async def test_response_without_int_id_is_dropped(self):
        """Server pushes (no id, or non-int id) must be dropped without
        affecting any pending caller.
        """
        ws = AsyncMock()
        send_log: list[dict] = []
        outbox: asyncio.Queue[str] = asyncio.Queue()

        async def _send(payload: str) -> None:
            send_log.append(json.loads(payload))

        async def _recv() -> str:
            try:
                return await asyncio.wait_for(outbox.get(), timeout=5.0)
            except asyncio.TimeoutError:
                await asyncio.Event().wait()
                raise  # pragma: no cover

        ws.send = _send
        ws.recv = _recv
        ws.close = AsyncMock(return_value=None)

        client = ElectrumXClient(["wss://example.com"])
        client._ws = ws

        task = asyncio.create_task(client.get_tip_height())
        await _drain_until(lambda: len(send_log) >= 1)

        # Push two malformed messages (no id, then string id), then the real one.
        await outbox.put(json.dumps({"method": "blockchain.headers.subscribe", "params": [{"height": 999}]}))
        await outbox.put(json.dumps({"id": "not-an-int", "result": "bad"}))
        await outbox.put(json.dumps({"id": send_log[0]["id"], "result": {"height": 42, "hex": "00" * 80}}))

        result = await task
        assert int(result) == 42

        await client.close()


# ---------------------------------------------------------------------------
# _connect_first: parallel failover race (N18)
# ---------------------------------------------------------------------------


class TestConnectFirstRace:
    """_connect_first races all URLs simultaneously instead of sequentially.

    A single dead endpoint must not delay failover by a full timeout period.
    Tests use asyncio primitives to simulate fast-responders and slow-dead
    endpoints without any real network I/O.
    """

    async def test_single_url_success(self):
        """Single URL path: _connect_first works trivially."""
        ws_mock = MagicMock()
        ws_mock.close = AsyncMock(return_value=None)

        async def _connect(url, **_kw):
            return ws_mock

        client = ElectrumXClient(["wss://live.example.com"], allow_insecure=False)
        with patch("pyrxd.network.electrumx.websockets.connect", side_effect=_connect):
            result = await client._connect_first(["wss://live.example.com"], timeout=5.0)
        assert result is ws_mock

    async def test_first_dead_second_live_resolves_fast(self):
        """Dead first URL must not block; the live second URL wins the race.

        The dead URL never resolves within the test timeout (it hangs until
        cancelled). The live URL resolves instantly. Without parallel racing
        the sequential loop would wait up to `timeout` seconds on the dead
        URL before trying the second — the test would be slow.
        With racing the result arrives almost immediately.
        """
        live_ws = MagicMock()
        live_ws.close = AsyncMock(return_value=None)

        async def _dead(url):
            await asyncio.Event().wait()  # blocks until cancelled

        async def _live(url):
            return live_ws

        connect_map = {
            "wss://dead.example.com": _dead,
            "wss://live.example.com": _live,
        }

        async def _connect(url, **_kw):
            return await connect_map[url](url)

        client = ElectrumXClient(
            ["wss://dead.example.com", "wss://live.example.com"],
            allow_insecure=False,
        )
        with patch("pyrxd.network.electrumx.websockets.connect", side_effect=_connect):
            result = await asyncio.wait_for(
                client._connect_first(
                    ["wss://dead.example.com", "wss://live.example.com"],
                    timeout=5.0,
                ),
                timeout=1.0,  # must complete well before the 5s endpoint timeout
            )
        assert result is live_ws

    async def test_all_dead_raises_network_error(self):
        """All failing URLs must raise NetworkError."""
        import websockets

        async def _fail(url, **_kw):
            raise websockets.exceptions.WebSocketException("refused")

        client = ElectrumXClient(["wss://a.example.com", "wss://b.example.com"])
        with patch("pyrxd.network.electrumx.websockets.connect", side_effect=_fail):
            with pytest.raises(NetworkError):
                await client._connect_first(["wss://a.example.com", "wss://b.example.com"], timeout=5.0)

    async def test_winner_is_returned_only_once_on_simultaneous_success(self):
        """When two URLs succeed almost simultaneously only one winner is returned.

        The extra winner must be closed to avoid leaking the socket.
        """
        ws_a = MagicMock()
        ws_a.close = AsyncMock(return_value=None)
        ws_b = MagicMock()
        ws_b.close = AsyncMock(return_value=None)

        call_order: list[str] = []

        async def _connect(url, **_kw):
            # Both resolve instantly — simulates a near-simultaneous race.
            await asyncio.sleep(0)
            if url == "wss://a.example.com":
                call_order.append("a")
                return ws_a
            call_order.append("b")
            return ws_b

        client = ElectrumXClient(["wss://a.example.com", "wss://b.example.com"])
        with patch("pyrxd.network.electrumx.websockets.connect", side_effect=_connect):
            result = await client._connect_first(["wss://a.example.com", "wss://b.example.com"], timeout=5.0)

        # Exactly one of the two should be the result.
        assert result is ws_a or result is ws_b
        # The losing connection must have been closed.
        if result is ws_a:
            ws_b.close.assert_awaited_once()
        else:
            ws_a.close.assert_awaited_once()

    async def test_timeout_raises_network_error(self):
        """Overall timeout with all-hanging URLs must raise NetworkError promptly."""

        async def _hang(url, **_kw):
            await asyncio.Event().wait()

        client = ElectrumXClient(["wss://a.example.com", "wss://b.example.com"])
        with patch("pyrxd.network.electrumx.websockets.connect", side_effect=_hang):
            with pytest.raises(NetworkError):
                await client._connect_first(
                    ["wss://a.example.com", "wss://b.example.com"],
                    timeout=0.05,  # very short so the test is fast
                )

    async def test_every_produced_socket_except_winner_gets_closed(self):
        """Regression for the cancelled-but-connected socket leak.

        Pre-fix the close ran only from the inline ``else: ws.close()``
        branch inside the for-loop over ``done``. That covered the
        "two completed in the same wait() iteration" case but missed
        any task that completed *between* wait() returning and the
        ``task.cancel()`` in finally taking effect — those sockets stayed
        inside the cancelled coroutine frame and ``gather(return_exceptions
        =True)`` consumed the CancelledError without retrieving them.

        Post-fix every successful ``websockets.connect()`` registers the
        ws in a shared ``created`` list, and finally closes every entry
        that isn't the winner. This test exercises the invariant: with
        N URLs all returning real sockets, exactly N-1 get closed,
        regardless of which one wins.
        """
        # Three sockets so the test catches any "off by one" in the
        # close loop — and proves the fix handles >2 endpoints.
        sockets = {
            url: MagicMock(name=url)
            for url in (
                "wss://a.example.com",
                "wss://b.example.com",
                "wss://c.example.com",
            )
        }
        for ws in sockets.values():
            ws.close = AsyncMock(return_value=None)

        async def _connect(url, **_kw):
            await asyncio.sleep(0)  # one tick: all three race in parallel
            return sockets[url]

        client = ElectrumXClient(list(sockets.keys()))
        with patch("pyrxd.network.electrumx.websockets.connect", side_effect=_connect):
            result = await client._connect_first(list(sockets.keys()), timeout=5.0)

        # Exactly one survived as the winner.
        assert result in sockets.values()
        # The other two must have been closed.
        losers = [ws for ws in sockets.values() if ws is not result]
        assert len(losers) == 2
        for loser in losers:
            loser.close.assert_awaited_once()
        # And the winner must NOT have been closed.
        result.close.assert_not_awaited()

    async def test_ensure_connected_uses_connect_first(self):
        """_ensure_connected delegates to _connect_first (not a sequential loop)."""
        ws_mock = _make_ws_mock({"id": 1, "result": 100})

        async def _connect(url, **_kw):
            return ws_mock

        client = ElectrumXClient(["wss://a.example.com", "wss://b.example.com"])
        with patch("pyrxd.network.electrumx.websockets.connect", side_effect=_connect):
            # Patch _connect_first to verify it's called.
            original = client._connect_first
            calls: list[tuple] = []

            async def _tracked(*args, **kwargs):
                calls.append(args)
                return await original(*args, **kwargs)

            client._connect_first = _tracked  # type: ignore[method-assign]
            await client._ensure_connected()

        assert len(calls) == 1, "_connect_first should be called exactly once"


# ── Connect serialization (#732) ──────────────────────────────────────────────
#
# `_ensure_connected` had no lock: two calls on a fresh client each saw `_ws is None`,
# each opened a socket, and the second overwrote the first. The reader could then be
# blocked on the discarded socket, so one call's reply was never read and it waited
# out its whole timeout. Every wait below is bounded so a regression fails, not hangs.

_BOUND = 2.0  # seconds; well above any honest run, well below a hung test's patience


class _EchoServer:
    """Fake ``websockets.connect``: each connect yields to the loop (opening the race
    window a real handshake has) and returns a NEW socket that answers every request
    with ``{"id": <id>, "result": "pong"}``. ``sockets`` records each one opened."""

    def __init__(self, *, fail_first: int = 0) -> None:
        self.sockets: list[Any] = []
        self._fail_left = fail_first

    async def connect(self, url: str, **_kw: Any) -> Any:
        await asyncio.sleep(0)
        if self._fail_left > 0:
            self._fail_left -= 1
            raise OSError("connection refused")
        inbox: asyncio.Queue[str] = asyncio.Queue()
        ws = MagicMock()

        async def _send(payload: str) -> None:
            await inbox.put(json.dumps({"id": json.loads(payload)["id"], "result": "pong"}))

        async def _recv() -> str:
            return await inbox.get()

        ws.send = _send
        ws.recv = _recv
        ws.close = AsyncMock(return_value=None)
        self.sockets.append(ws)
        return ws


class TestConnectIsSerialized:
    async def test_concurrent_first_calls_share_one_socket(self):
        """Two calls gathered on a fresh client open exactly ONE socket and both answer."""
        server = _EchoServer()
        client = ElectrumXClient(["wss://a.example.com"], timeout=_BOUND)
        with patch("pyrxd.network.electrumx.websockets.connect", side_effect=server.connect):
            results = await asyncio.wait_for(
                asyncio.gather(
                    client._call("server.ping", []),
                    client._call("server.ping", []),
                    return_exceptions=True,
                ),
                timeout=2 * _BOUND,
            )
        try:
            assert len(server.sockets) == 1, f"opened {len(server.sockets)} sockets for one client"
            assert results == ["pong", "pong"]
        finally:
            await client.close()

    async def test_a_single_first_call_still_connects(self):
        """Honest path: one call on a fresh client connects once and gets its answer."""
        server = _EchoServer()
        client = ElectrumXClient(["wss://a.example.com"], timeout=_BOUND)
        with patch("pyrxd.network.electrumx.websockets.connect", side_effect=server.connect):
            result = await asyncio.wait_for(client._call("server.ping", []), timeout=2 * _BOUND)
        try:
            assert result == "pong"
            assert len(server.sockets) == 1
        finally:
            await client.close()

    async def test_a_call_after_close_reconnects(self):
        """The lock does not pin the old connection: after close() the next call opens a new socket."""
        server = _EchoServer()
        client = ElectrumXClient(["wss://a.example.com"], timeout=_BOUND)
        with patch("pyrxd.network.electrumx.websockets.connect", side_effect=server.connect):
            assert await asyncio.wait_for(client._call("server.ping", []), timeout=2 * _BOUND) == "pong"
            await client.close()
            assert await asyncio.wait_for(client._call("server.ping", []), timeout=2 * _BOUND) == "pong"
        try:
            # Whether close() actually closes the old socket is close()'s concern, not the
            # connect path's; this test only pins that the lock lets a fresh connect happen.
            assert len(server.sockets) == 2
        finally:
            await client.close()

    async def test_a_failed_connect_does_not_wedge_later_calls(self):
        """A connect that raises under the lock releases it: the failing call gets NetworkError
        and the next call connects normally instead of waiting forever on the lock."""
        server = _EchoServer(fail_first=1)
        client = ElectrumXClient(["wss://a.example.com"], timeout=_BOUND)
        with patch("pyrxd.network.electrumx.websockets.connect", side_effect=server.connect):
            with pytest.raises(NetworkError):
                await asyncio.wait_for(client._call("server.ping", []), timeout=2 * _BOUND)
            result = await asyncio.wait_for(client._call("server.ping", []), timeout=2 * _BOUND)
        try:
            assert result == "pong"
            assert len(server.sockets) == 1
        finally:
            await client.close()


# ── Node-rejection classification (PolicyRejection) ───────────────────────────
#
# Every RPC error used to collapse to NetworkError("ElectrumX RPC error (code N)") with
# the server's message discarded, so mandatory-script-verify-flag-failed, dust and
# min-relay-fee were indistinguishable from a dropped socket. That masking hid a dMint
# covenant-rejection bug for weeks.

import time

from pyrxd.network import electrumx
from pyrxd.network.electrumx import _rpc_error, _sanitize_server_message
from pyrxd.security.errors import CovenantError, PolicyRejection, RpcMethodNotFound, redact


def _broadcast_error(code, message) -> NetworkError:
    """The exception ``ElectrumXClient.broadcast`` raises when the server answers with this
    error object. Code 1 is a verdict only on a broadcast, and only ``broadcast`` turns it into
    one, so the classification is exercised through ``broadcast`` itself."""
    client = ElectrumXClient(["wss://example.com"])

    async def fake_call(method, params):
        assert method == "blockchain.transaction.broadcast"
        raise _rpc_error(code, message)

    client._call = fake_call
    with pytest.raises(NetworkError) as caught:
        asyncio.run(client.broadcast(_VALID_RAW_TX))
    return caught.value


class TestPolicyRejectionClassification:
    @pytest.mark.parametrize("code", [1, -25, -26, -27])
    def test_transaction_verdict_codes_map_to_policy_rejection(self, code) -> None:
        err = _broadcast_error(code, "the transaction was rejected by network rules")
        assert isinstance(err, PolicyRejection)
        assert err.code == code

    @pytest.mark.parametrize(
        ("method", "message"),
        [
            # Recorded 2026-10-30 from the shipped servers (tests/fixtures/recorded_endpoint_replies.json).
            ("blockchain.block.header", "height 577,275 out of range"),
            ("blockchain.transaction.get_merkle", "tx " + "00" * 32 + " not in block at height 1"),
            ("blockchain.transaction.get", "zz should be a transaction hash"),
        ],
    )
    def test_code_1_on_a_read_is_a_fault_not_a_verdict(self, method, message) -> None:
        # ElectrumX's BAD_REQUEST. A verdict is never retried on another server, so reading this
        # as one let a server that had not reached a height end the read for every server.
        err = _rpc_error(1, message)
        assert isinstance(err, NetworkError), method
        assert not isinstance(err, (PolicyRejection, RpcMethodNotFound)), method
        assert str(err) == "ElectrumX RPC error (code 1)"  # no server text in a fault's message

    @pytest.mark.parametrize(
        ("code", "message"),
        [
            # Radiant-Core's own wording (src/node/transaction.cpp, read 2026-10-31). None of these
            # reasons carries a marker, so the code alone must make them verdicts.
            (-25, "Missing inputs"),
            (-26, "some-rule-this-client-does-not-know (code 16)"),
            (-27, "transaction already in block chain"),
        ],
    )
    def test_each_verdict_code_alone_makes_a_broadcast_answer_a_verdict(self, code, message) -> None:
        assert not any(marker in message.lower() for marker in electrumx._POLICY_MESSAGE_MARKERS)
        err = _broadcast_error(code, message)
        assert isinstance(err, PolicyRejection)
        assert err.code == code
        assert err.reason == message

    def test_code_1_on_a_broadcast_with_no_reason_is_still_a_verdict(self) -> None:
        # Honest pair of the read case: a broadcast rejection is classified by code alone.
        err = _broadcast_error(1, "")
        assert isinstance(err, PolicyRejection)
        assert err.code == 1

    @pytest.mark.parametrize(
        "message",
        [
            "the transaction was rejected by network rules",
            "mandatory-script-verify-flag-failed (Script failed an OP_EQUALVERIFY operation)",
            "non-mandatory-script-verify-flag (Non-canonical signature)",
            "min relay fee not met",
            "dust",
            "bad-txns-inputs-missingorspent",
            "txn-already-in-mempool",
            "too-long-mempool-chain",
            "scriptsig-not-pushonly",
            "absurdly-high-fee",
        ],
    )
    def test_policy_shaped_reasons_map_to_policy_rejection_under_any_code(self, message) -> None:
        # Deliberately an unremarkable code: on a broadcast the reason alone must be enough.
        assert isinstance(_broadcast_error(-99, message), PolicyRejection)

    @pytest.mark.parametrize(
        ("code", "message"),
        [(-99, "dust"), (-99, "non-final"), (2, "height 9 out of range, dust"), (-26, "rejected"), (-27, "")],
    )
    def test_a_reject_code_or_reason_on_a_read_is_not_a_verdict(self, code, message) -> None:
        """Only a broadcast asks a node to judge a transaction. A verdict is never retried on
        another server, so a liar answering a read with "dust" or -26 ended the read for all."""
        err = _rpc_error(code, message)
        assert isinstance(err, NetworkError)
        assert not isinstance(err, (PolicyRejection, RpcMethodNotFound))
        assert str(err) == f"ElectrumX RPC error (code {code})"  # no server text in a fault's message

    def test_a_read_refusal_carries_only_sanitized_server_text(self) -> None:
        """It leaves the module as a NetworkError (see _VerdictShaped): its message stays static and
        its ``reason`` is the sanitizer's output, never the raw server text."""
        raw_hex = "cd" * 300
        err = _rpc_error(-26, f"dust \x1b[31mred {raw_hex}\nsecond line")
        assert str(err) == "ElectrumX RPC error (code -26)"
        assert err.reason == "dust [31mred <redacted>"

    @pytest.mark.parametrize(
        ("code", "message"),
        [
            (-32700, "Parse error"),
            (-32603, "Internal error"),
            (-5, "No such mempool or blockchain transaction"),
            (-99, "server is shutting down"),
        ],
    )
    def test_transport_and_protocol_errors_stay_plain_network_error(self, code, message) -> None:
        # EXACT type, not isinstance: every subclass is a NetworkError, so `isinstance` would
        # pass if these were misclassified as RpcMethodNotFound — which the failover layer
        # passes over without dropping the server, for an indexer read.
        assert type(_rpc_error(code, message)) is NetworkError

    def test_only_minus_32601_is_method_not_found(self) -> None:
        err = _rpc_error(-32601, 'unknown method "wave.resolve"')
        assert type(err) is RpcMethodNotFound
        assert str(err) == "ElectrumX RPC error (code -32601)"  # the message did not change

    def test_policy_rejection_is_catchable_as_network_error(self) -> None:
        # ~30 sites in the SDK already wrap broadcasts in `except NetworkError`. Now
        # that this class is actually raised, none of them may silently stop catching.
        with pytest.raises(NetworkError):
            raise _broadcast_error(1, "the transaction was rejected by network rules")

    def test_policy_rejection_is_catchable_as_covenant_error(self) -> None:
        with pytest.raises(CovenantError):
            raise _broadcast_error(1, "mandatory-script-verify-flag-failed")

    def test_reason_survives_so_the_failure_is_diagnosable(self) -> None:
        err = _broadcast_error(1, "mandatory-script-verify-flag-failed (Script evaluated without error)")
        assert "mandatory-script-verify-flag-failed" in str(err)
        assert "mandatory-script-verify-flag-failed" in err.reason

    def test_missing_message_still_classifies_by_code(self) -> None:
        err = _broadcast_error(1, None)
        assert isinstance(err, PolicyRejection)
        assert err.reason == ""
        assert str(err) == "node rejected the transaction (code 1)"


class TestServerMessageSanitization:
    """The node message is attacker-influencable text; it never reaches a caller raw."""

    def test_embedded_raw_tx_hex_is_redacted(self) -> None:
        # ElectrumX has historically appended the whole raw transaction to a reject
        # reason. That token is pure hex and must collapse, not land in a traceback.
        raw_hex = "0100000001" + "ab" * 300
        err = _broadcast_error(1, f"the transaction was rejected by network rules {raw_hex}")
        assert raw_hex not in str(err)
        assert "<redacted>" in str(err)
        assert "rejected by network rules" in str(err)

    def test_wif_shaped_token_is_redacted(self) -> None:
        wif = "L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ"
        err = _broadcast_error(1, f"dust {wif}")
        assert wif not in str(err)

    def test_ordinary_prose_survives_redaction(self) -> None:
        # redact()'s base58 heuristic eats plain English words ("transaction" is all
        # base58 characters), so it is applied per-token above a length floor only.
        err = _broadcast_error(1, "the transaction was rejected by network rules")
        assert "transaction" in str(err)
        assert "<redacted>" not in str(err)

    def test_only_the_first_line_is_kept(self) -> None:
        err = _broadcast_error(1, "dust\nsecond line with detail\nthird line")
        assert "second line" not in str(err)
        assert "third line" not in str(err)

    # ElectrumX's own wording of a failed broadcast (Radiant-Core/ElectrumX and
    # Radiant-Core/RXinDexer, electrumx/server/session.py, read 2026-10-31): the node's reason is
    # on the third line and the raw transaction on the fourth.
    _WRAPPER = "the transaction was rejected by network rules.\n\n{}\n[{}]"

    def test_electrumx_wrapper_keeps_the_node_reason_line(self) -> None:
        raw_hex = "02000000" + "ab" * 200
        err = _broadcast_error(1, self._WRAPPER.format("txn-mempool-conflict (code 18)", raw_hex))
        assert err.reason == "the transaction was rejected by network rules. txn-mempool-conflict (code 18)"
        assert raw_hex[:20] not in str(err)

    def test_electrumx_wrapper_with_an_empty_reason_does_not_keep_the_raw_tx(self) -> None:
        raw_hex = "02000000" + "ab" * 200
        err = _broadcast_error(1, self._WRAPPER.format("", raw_hex))
        assert err.reason == "the transaction was rejected by network rules."

    def test_electrumx_wrapper_keeps_one_line_only(self) -> None:
        err = _broadcast_error(1, "the transaction was rejected by network rules.\n\nMissing inputs\nthird\nfourth")
        assert err.reason == "the transaction was rejected by network rules. Missing inputs"

    def test_electrumx_wrapper_reason_line_is_sanitized(self) -> None:
        err = _broadcast_error(1, self._WRAPPER.format("dust \x1b[31mred " + "cd" * 300, "00"))
        assert "\x1b" not in str(err)
        assert "cd" * 20 not in str(err)
        assert "<redacted>" in str(err)

    def test_a_short_fragment_at_the_clip_inside_the_wrapper_reason_is_not_leaked(self) -> None:
        # The clip can land inside the reason line now that it is kept: the same short-fragment
        # rule must apply to it as to a first line.
        secret = "c0ffee" * 2_000_000
        padded = "the transaction was rejected by network rules.\n\ndust " + "x" * electrumx._MAX_SCANNED_CHARS
        out = _sanitize_server_message(padded[: electrumx._MAX_SCANNED_CHARS - 4] + " " + secret)
        assert out.endswith("dust <redacted>"), out  # the 3-char fragment "c0f" is dropped
        assert "c0f" not in out

    def test_control_characters_are_stripped(self) -> None:
        err = _broadcast_error(1, "dust \x1b[31mred\x00nul\ttab")
        text = str(err)
        assert "\x1b" not in text
        assert "\x00" not in text
        assert "\t" not in text

    def test_message_length_is_bounded(self) -> None:
        err = _broadcast_error(1, "dust " + "word " * 500)
        assert len(err.reason) <= 210

    def test_unflagged_long_token_is_clipped_not_dropped(self) -> None:
        # A long hyphenated reject code is not key-material-shaped, so redact() lets it
        # through — it still must not be an unbounded server-controlled run.
        token = "mandatory-" + "x" * 200
        err = _broadcast_error(1, token)
        assert token not in str(err)
        assert "mandatory-" in str(err)

    def test_non_string_message_is_ignored(self) -> None:
        for message in ({"nested": "object"}, 42, [1, 2], None):
            err = _broadcast_error(1, message)
            assert err.reason == ""

    def test_no_raw_server_text_is_chained_into_the_traceback(self) -> None:
        err = _broadcast_error(1, "dust " + "ab" * 300)
        assert err.__cause__ is None
        assert err.__context__ is None


class TestServerMessageSanitizationIsBounded:
    """Frames are capped at 10 MB and this runs on the receive-loop coroutine, so an
    O(len(message)) sanitize blocks the whole client's event loop. It used to: the line
    split, the per-character printability scan and the per-token redact all ran over the
    ENTIRE message before the 200-char clip at the end (measured ~201 ms on a 10 MB
    single-line message, repeatable on every RPC error). The message is clipped first
    now; these tests pin both halves — still correct, and bounded."""

    _BIG = 10 * 1024 * 1024

    @pytest.mark.parametrize(
        ("name", "message"),
        [
            ("one huge hex token", "rejected by network rules " + "ab" * (10 * 1024 * 1024 // 2)),
            ("many short tokens", "dust " + "word " * (10 * 1024 * 1024 // 5)),
            ("many short lines", "dust\n" + ("x" * 79 + "\n") * 130_000),
            ("one huge base58 token", "dust " + "L1aW4aubDFB7yfras2S1mN3bqg9nwySY" * 300_000),
            ("escape flood", "dust " + "\x1b[31m" * (10 * 1024 * 1024 // 5)),
        ],
    )
    def test_a_ten_megabyte_hostile_message_is_sanitized_fast(self, name: str, message: str) -> None:
        assert len(message) >= self._BIG // 2  # the inputs really are large
        start = time.perf_counter()
        out = _sanitize_server_message(message)
        elapsed_ms = (time.perf_counter() - start) * 1000

        # Generous vs. the ~200 ms it took before, tight vs. anything O(10 MB).
        assert elapsed_ms < 25, f"{name}: {elapsed_ms:.1f} ms"
        assert len(out) <= 210
        assert "\x1b" not in out and "\x00" not in out

    def test_a_huge_hex_payload_still_collapses_to_redacted(self) -> None:
        # The behaviour the clip must not cost us: the historical failure was an
        # ElectrumX reject reason with the whole raw tx appended.
        raw_hex = "ab" * (5 * 1024 * 1024)
        out = _sanitize_server_message(f"rejected by network rules {raw_hex}")
        assert "<redacted>" in out
        assert "ababababab" not in out
        assert "rejected by network rules" in out

    def test_a_huge_wif_shaped_payload_still_collapses(self) -> None:
        wif_ish = "L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ" * 100_000
        out = _sanitize_server_message(f"dust {wif_ish}")
        assert "<redacted>" in out
        assert "L1aW4aubDFB7" not in out

    def test_a_short_fragment_at_the_clip_boundary_is_not_leaked(self) -> None:
        # The clip can land inside a token. A fragment long enough to still be redacted
        # is kept; a SHORT fragment (below the redaction floor) is dropped rather than
        # emitted unredacted. Either way nothing key-material-shaped survives verbatim.
        secret = "c0ffee" * 2_000_000
        padded = "dust " + "x" * (electrumx._MAX_SCANNED_CHARS - 6) + " " + secret
        out = _sanitize_server_message(padded)
        assert "c0ffee" not in out

    def test_control_characters_beyond_the_clip_cannot_reach_the_output(self) -> None:
        message = "dust " + "y" * (electrumx._MAX_SCANNED_CHARS * 4) + "\x1b[31mred‮"
        out = _sanitize_server_message(message)
        assert "\x1b" not in out
        assert "‮" not in out

    @staticmethod
    def _unclipped_reference(message: object) -> str:
        """The pre-fix implementation, verbatim — the semantics to preserve."""
        if not isinstance(message, str) or not message:
            return ""
        first_line = message.splitlines()[0]
        cleaned = "".join(ch if ch.isprintable() else " " for ch in first_line)
        tokens = []
        for token in cleaned.split():
            if len(token) >= electrumx._REDACT_TOKEN_MIN_CHARS:
                scrubbed = str(redact(token))
                token = scrubbed if scrubbed != token else token[: electrumx._MAX_TOKEN_CHARS]
            tokens.append(token)
        out = " ".join(tokens)
        if len(out) > electrumx._MAX_SERVER_MESSAGE_CHARS:
            out = out[: electrumx._MAX_SERVER_MESSAGE_CHARS] + "..."
        return out

    @pytest.mark.parametrize(
        "message",
        [
            "the transaction was rejected by network rules. mandatory-script-verify-flag-failed",
            "dust\nsecond line with detail\nthird line",
            "min relay fee not met",
            "dust " + "ab" * 300,
            "dust L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ",
            "dust \x1b[31mred\x00nul\ttab",
            "mandatory-" + "x" * 200,
            "dust " + "word " * 500,
            "‮gnirts-desrever",
            "",
        ],
    )
    def test_output_is_identical_to_the_unclipped_implementation(self, message: str) -> None:
        # Every message a real node sends is orders of magnitude below the clip, so the
        # fix must be invisible for them. Compared against the old code, not a literal.
        assert _sanitize_server_message(message) == self._unclipped_reference(message)


async def test_policy_rejection_surfaces_through_a_broadcast() -> None:
    """End-to-end through the reader loop: a rejected broadcast must arrive typed."""
    ws = _make_ws_mock(
        {
            "id": 1,
            "error": {
                "code": 1,
                "message": ("the transaction was rejected by network rules. mandatory-script-verify-flag-failed"),
            },
        }
    )

    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            with pytest.raises(PolicyRejection) as ei:
                await client.broadcast(_VALID_RAW_TX)

    assert "mandatory-script-verify-flag-failed" in str(ei.value)
    assert ei.value.code == 1


async def test_a_code_1_answer_to_a_broadcast_arrives_as_a_verdict_by_code_alone() -> None:
    """The reader must tell _rpc_error which method the reply answers: with no reason marker in the
    message, only the method makes a code-1 broadcast rejection a verdict."""
    ws = _make_ws_mock({"jsonrpc": "2.0", "id": 1, "error": {"code": 1, "message": "rejected"}})

    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            with pytest.raises(PolicyRejection) as ei:
                await client.broadcast(_VALID_RAW_TX)

    assert ei.value.code == 1


async def test_a_reject_reason_answering_a_header_read_arrives_as_a_fault() -> None:
    """End to end: a liar's "dust" on a read must not arrive as a verdict."""
    ws = _make_ws_mock({"jsonrpc": "2.0", "id": 1, "error": {"code": -99, "message": "dust"}})

    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            with pytest.raises(NetworkError) as ei:
                await client.get_block_header(577_275)

    assert not isinstance(ei.value, (PolicyRejection, RpcMethodNotFound))


async def test_a_code_1_answer_to_a_header_read_arrives_as_a_fault() -> None:
    """End-to-end through the reader loop: the same code on a read must NOT arrive as a verdict.

    The reply is the one all three shipped servers sent on 2026-10-30 for a height past their tip
    (tests/fixtures/recorded_endpoint_replies.json). As a PolicyRejection, FailoverElectrumXClient
    would never ask the next server, so one lagging server ended the read."""
    ws = _make_ws_mock({"jsonrpc": "2.0", "id": 1, "error": {"code": 1, "message": "height 577,275 out of range"}})

    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            with pytest.raises(NetworkError) as ei:
                await client.get_block_header(577_275)

    assert not isinstance(ei.value, (PolicyRejection, RpcMethodNotFound))


# ── Chain binding (assert_chain) ──────────────────────────────────────────────
#
# An ElectrumX URL says nothing about which chain is behind it. `assert_chain` is
# what turns a DECLARED network binding into a verified one — the same discipline
# the ETH leg has had since it shipped (EthRpc.assert_chain).

_MAINNET_GENESIS_HEADER = bytes.fromhex(
    "01000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "372cbaf89794aeed5e711b02e78ec4502ad8b315a987c2e2758a85e36a3f7c02"
    "aadeaf62"
    "ffff001d"
    "7980b72a"
)
_MAINNET_GENESIS = "0000000065d8ed5d8be28d6876b3ffb660ac2a6c0ca59e437e1f7a6f4e003fb4"
_REGTEST_GENESIS = "7c1797514a165b0d99953a993a2a42081d6c0706026c36c06fc6fe728f93a5dd"


def _client_serving(header: bytes) -> ElectrumXClient:
    client = ElectrumXClient(["wss://example.com"])

    async def _header(height):
        assert int(height) == 0
        return header

    client.get_block_header = _header  # type: ignore[method-assign]
    return client


@pytest.mark.asyncio
async def test_assert_chain_accepts_the_matching_genesis() -> None:
    client = _client_serving(_MAINNET_GENESIS_HEADER)
    assert await client.assert_chain(_MAINNET_GENESIS) == _MAINNET_GENESIS


@pytest.mark.asyncio
async def test_assert_chain_is_case_insensitive_about_the_expected_value() -> None:
    client = _client_serving(_MAINNET_GENESIS_HEADER)
    assert await client.assert_chain(_MAINNET_GENESIS.upper()) == _MAINNET_GENESIS


@pytest.mark.asyncio
async def test_assert_chain_refuses_a_mainnet_server_asked_for_regtest() -> None:
    """The exact misconfiguration behind the network-binding bug: the endpoint is
    real and healthy, it is just on the wrong chain."""
    client = _client_serving(_MAINNET_GENESIS_HEADER)
    with pytest.raises(ValidationError) as exc:
        await client.assert_chain(_REGTEST_GENESIS)
    message = str(exc.value)
    # Both values are public chain data and both are named — that is what makes
    # the failure fixable rather than mysterious.
    assert _MAINNET_GENESIS in message
    assert _REGTEST_GENESIS in message


@pytest.mark.asyncio
async def test_assert_chain_rejects_a_malformed_header() -> None:
    client = _client_serving(b"\x00" * 79)
    with pytest.raises(ValidationError, match="80 bytes"):
        await client.assert_chain(_MAINNET_GENESIS)


# ── close() releases the socket (#731) ────────────────────────────────────────


def _hanging_ws() -> AsyncMock:
    """A socket whose recv() suspends until cancelled, like an idle real one."""
    ws = AsyncMock()

    async def _recv(*args: Any, **kwargs: Any) -> str:
        await asyncio.Event().wait()
        raise AssertionError("unreachable")  # pragma: no cover

    ws.recv = _recv
    ws.close = AsyncMock(return_value=None)
    return ws


@pytest.mark.asyncio
async def test_close_closes_the_socket_while_the_reader_is_running() -> None:
    """The reader's `finally` clears `_ws`; close() read `_ws` only after awaiting the
    cancelled reader, found None, and never closed the socket (#731). Every close(),
    `__aexit__` and failover discard leaked one."""
    ws = _hanging_ws()
    client = ElectrumXClient(["wss://example.com"])
    client._ws = ws
    await client._ensure_connected()  # starts the reader on the existing socket
    await asyncio.sleep(0)
    assert client._reader_task is not None and not client._reader_task.done()

    await client.close()

    ws.close.assert_awaited_once()
    assert client._ws is None
    assert client._reader_task is None


@pytest.mark.asyncio
async def test_close_closes_a_socket_with_no_reader_and_is_idempotent() -> None:
    """Honest path: a socket with no reader is closed too, and a second close() is a
    no-op rather than a second close on the same socket."""
    ws = _hanging_ws()
    client = ElectrumXClient(["wss://example.com"])
    client._ws = ws

    await client.close()
    await client.close()

    ws.close.assert_awaited_once()
    assert client._ws is None


@pytest.mark.asyncio
async def test_aexit_closes_the_socket() -> None:
    ws = _hanging_ws()
    client = ElectrumXClient(["wss://example.com"])
    client._ws = ws
    async with client:
        await asyncio.sleep(0)
    ws.close.assert_awaited_once()


# ---------------------------------------------------------------------------
# `unconfirmed` is the MEMPOOL DELTA, and it is signed. A wallet that has spent confirmed
# coins in a transaction not yet mined gets a negative value from every honest ElectrumX
# server (the Electrum protocol documents this). It was read through `nonneg_int`, so the
# truthful answer raised "Malformed balance response", and `FailoverElectrumXClient`
# discarded a healthy endpoint for it. The bound that still holds: the mempool cannot spend
# more than is confirmed, so `confirmed + unconfirmed` is a balance in `[0, MAX_MONEY]`.
# ---------------------------------------------------------------------------


async def _balance_from(result: dict):
    ws = _make_ws_mock({"id": 1, "result": result})
    with _patch_connect(ws):
        async with ElectrumXClient(["wss://example.com"]) as client:
            return await client.get_balance(b"\x11" * 32)


async def test_get_balance_accepts_a_negative_unconfirmed_delta():
    confirmed, unconfirmed = await _balance_from({"confirmed": 100_000, "unconfirmed": -40_000})
    assert int(confirmed) == 100_000
    assert int(unconfirmed) == -40_000


async def test_get_balance_accepts_a_mempool_spend_of_the_whole_confirmed_balance():
    confirmed, unconfirmed = await _balance_from({"confirmed": 100_000, "unconfirmed": -100_000})
    assert int(confirmed) + int(unconfirmed) == 0


@pytest.mark.parametrize(
    "result",
    [
        {"confirmed": 100_000, "unconfirmed": -100_001},  # spends more than is confirmed
        {"confirmed": 0, "unconfirmed": -1},
        {"confirmed": RADIANT_MAX_PHOTONS, "unconfirmed": 1},  # total past MAX_MONEY
        {"confirmed": 0, "unconfirmed": 1.5},
        {"confirmed": 0, "unconfirmed": True},
        {"confirmed": 0, "unconfirmed": None},
        {"confirmed": -1, "unconfirmed": 0},
    ],
)
async def test_get_balance_still_refuses_a_balance_no_node_can_produce(result):
    with pytest.raises(NetworkError, match="Malformed balance"):
        await _balance_from(result)


# ---------------------------------------------------------------------------
# A frame nested deeper than the interpreter's recursion limit made `json.loads` raise
# `RecursionError`, which no `except` in `_reader_loop` named. The reader task died, and every
# call in flight on the connection hung until its own timeout instead of failing at once.
# ---------------------------------------------------------------------------


def _ws_answering_once(frame: str):
    ws = AsyncMock()
    sent: list[dict] = []
    state = {"delivered": False}

    async def _send(payload: str) -> None:
        sent.append(json.loads(payload))

    async def _recv() -> str:
        if not state["delivered"] and sent:
            state["delivered"] = True
            return frame
        await asyncio.sleep(0.01)
        return json.dumps({"method": "noise"})  # a push with no id: dropped, keeps the loop polling

    ws.send = _send
    ws.recv = _recv
    ws.close = AsyncMock(return_value=None)
    return ws


async def test_a_deeply_nested_frame_fails_the_calls_in_flight_at_once():
    depth = 200_000  # far past the recursion limit, far under the response size cap
    client = ElectrumXClient(["wss://example.com"], timeout=60)
    client._ws = _ws_answering_once("[" * depth + "]" * depth)
    with pytest.raises(NetworkError):
        # Bounded well below the client timeout: a hang here is the defect.
        await asyncio.wait_for(client._call("server.ping", []), timeout=5)
    await client.close()


async def test_an_ordinary_frame_still_answers_after_the_nesting_guard():
    client = ElectrumXClient(["wss://example.com"], timeout=60)
    client._ws = _ws_answering_once(json.dumps({"id": 1, "result": None}))
    assert await asyncio.wait_for(client._call("server.ping", []), timeout=5) is None
    await client.close()
