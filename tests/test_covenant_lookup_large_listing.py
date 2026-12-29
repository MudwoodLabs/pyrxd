"""Finding a covenant when the listing for its scriptPubKey is large or cannot be read.

The client is the real :class:`ElectrumXClient`; the server is a websocket server on 127.0.0.1
that answers the reads and broadcasts the covenant leg makes.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json

import pytest
import websockets

from pyrxd.gravity.htlc_spend import FeeInput
from pyrxd.gravity.radiant_leg import RadiantChainIO, RadiantCovenantLeg
from pyrxd.gravity.swap_state import SwapRecord, SwapState
from pyrxd.hash import hash256
from pyrxd.keys import PrivateKey
from pyrxd.network import electrumx
from pyrxd.network.electrumx import ElectrumXClient
from pyrxd.script.script import Script
from pyrxd.security.errors import NetworkError, TlsPinMismatchError, TransportError
from pyrxd.transaction.transaction import Transaction
from pyrxd.transaction.transaction_input import TransactionInput
from pyrxd.transaction.transaction_output import TransactionOutput
from tests.test_radiant_leg import _MAKER_PKH, _TAKER_PKH, _rxd_terms

_P = b"\xaa" * 32  # the preimage of the hashlock in ``_rxd_terms``
_VALUE = 100_000
_TIP = 500
_LIMIT = electrumx._MAX_RESPONSE_BYTES


def _funding(spk: bytes, value: int = _VALUE) -> tuple[str, bytes]:
    tx = Transaction(
        [TransactionInput(source_txid="11" * 32, source_output_index=0, unlocking_script=Script(b"\x51"))],
        [TransactionOutput(Script(spk), value)],
    )
    raw = tx.serialize()
    return hash256(raw)[::-1].hex(), raw


class Server:
    """What the fake server holds, and what it was asked."""

    def __init__(self) -> None:
        self.listing: list[dict] = []
        self.listing_error = False
        self.raw: dict[str, bytes] = {}
        self.confirmations = 10
        self.tip = _TIP
        self.reply_bytes = 0  # ``test.sized``: the exact size of the next reply
        self.reply_fill = "a"
        self.methods: list[str] = []
        self.broadcasts: list[bytes] = []
        self.closed = 0
        self.url = ""

    def answer(self, request: dict) -> str:
        rid, method, params = request["id"], request["method"], request["params"]
        self.methods.append(method)
        if method == "test.sized":
            head, tail = f'{{"id":{rid},"result":"', '"}'
            room = self.reply_bytes - len(head) - len(tail)
            width = len(self.reply_fill.encode())
            return head + self.reply_fill * (room // width) + "a" * (room % width) + tail
        if method == "blockchain.scripthash.listunspent":
            if self.listing_error:
                return json.dumps({"id": rid, "error": {"code": 1, "message": "history too large"}})
            result: object = self.listing
        elif method == "blockchain.headers.subscribe":
            result = {"height": self.tip, "hex": "00" * 80}
        elif method == "blockchain.transaction.get":
            txid, verbose = params
            if txid not in self.raw:
                return json.dumps({"id": rid, "error": {"code": 2, "message": "no such transaction"}})
            result = {"txid": txid, "confirmations": self.confirmations} if verbose else self.raw[txid].hex()
        elif method == "blockchain.transaction.broadcast":
            self.broadcasts.append(bytes.fromhex(params[0]))
            result = hash256(self.broadcasts[-1])[::-1].hex()
        else:
            result = "pong"
        return json.dumps({"id": rid, "result": result})

    async def serve(self, ws) -> None:
        with contextlib.suppress(websockets.exceptions.ConnectionClosed):
            async for message in ws:
                await ws.send(self.answer(json.loads(message)))
        self.closed += 1


@contextlib.asynccontextmanager
async def _running():
    state = Server()
    async with websockets.serve(state.serve, "127.0.0.1", 0) as server:
        state.url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        yield state


@contextlib.asynccontextmanager
async def _client(state: Server):
    client = ElectrumXClient([state.url], allow_insecure=True, timeout=20.0)
    try:
        yield client
    finally:
        await client.close()


def _entry(txid: str, value: int = _VALUE, height: int = 100) -> dict:
    return {"tx_hash": txid, "tx_pos": 0, "value": value, "height": height}


def _others(count: int) -> list[dict]:
    return [_entry(hashlib.sha256(str(i).encode()).hexdigest(), value=1, height=200) for i in range(count)]


def _fee_input() -> FeeInput:
    key = PrivateKey()
    script = b"\x76\xa9\x14" + key.public_key().hash160() + b"\x88\xac"
    return FeeInput(txid="ef" * 32, vout=0, value=10_000_000, scriptpubkey=script, wif=key.wif())


class _FeeSource:
    def next_fee_input(self) -> FeeInput:
        return _fee_input()


def _leg(client: ElectrumXClient) -> RadiantCovenantLeg:
    return RadiantCovenantLeg(
        network="bcrt",
        taker_pkh=_TAKER_PKH,
        maker_pkh=_MAKER_PKH,
        chain_io=RadiantChainIO(client),
        fee_source=_FeeSource(),
        min_confirmations=1,
    )


async def _covenant() -> tuple[object, bytes, str, bytes]:
    terms = _rxd_terms(amount=_VALUE)
    spk = await _leg(ElectrumXClient(["ws://127.0.0.1:1"], allow_insecure=True)).expected_covenant_scriptpubkey(terms)
    txid, raw = _funding(spk)
    return terms, spk, txid, raw


# --------------------------------------------------------------------------- reply size


@pytest.mark.parametrize("size", [9 * 1024 * 1024, _LIMIT], ids=["9MB", "at-limit"])
async def test_a_reply_within_the_limit_is_read(size: int) -> None:
    async with _running() as state, _client(state) as client:
        state.reply_bytes = size
        result = await client.call_extension("test.sized")
        assert len(result) > size - 100


@pytest.mark.parametrize(
    ("size", "fill"),
    [(_LIMIT + 1, "a"), (_LIMIT + 2, "é"), (2 * _LIMIT + 1024, "a")],
    ids=["one-byte-over", "bytes-over-characters-under", "over-the-library-limit"],
)
async def test_a_reply_over_the_limit_fails_cleanly_and_the_next_call_works(size: int, fill: str) -> None:
    async with _running() as state, _client(state) as client:
        state.reply_bytes, state.reply_fill = size, fill
        with pytest.raises(NetworkError, match="exceeds maximum allowed size") as caught:
            await client.call_extension("test.sized")
        assert not isinstance(caught.value, TransportError)
        assert await client.call_extension("test.ping") == "pong"
        async with asyncio.timeout(10):
            while state.closed < 1:  # the refused connection is closed, not left open
                await asyncio.sleep(0.01)


async def test_a_server_that_closes_with_1009_is_a_lost_connection() -> None:
    async def _close(ws) -> None:
        await ws.recv()
        await ws.close(1009)

    async with websockets.serve(_close, "127.0.0.1", 0) as server:
        url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        client = ElectrumXClient([url], allow_insecure=True, timeout=20.0)
        try:
            with pytest.raises(TransportError, match="connection lost"):
                await client.call_extension("test.ping")
        finally:
            await client.close()


# --------------------------------------------------------------------------- finding the covenant


async def test_a_listing_over_one_mebibyte_is_read() -> None:
    _terms, spk, txid, _raw = await _covenant()
    async with _running() as state, _client(state) as client:
        state.listing = [*_others(12_000), _entry(txid)]
        found = await RadiantChainIO(client).find_covenant_utxo(spk, expected_value=_VALUE)
        assert found == (f"{txid}:0", _VALUE, 100)
        assert "blockchain.transaction.get" not in state.methods


@pytest.mark.parametrize("failure", ["over-limit", "refused"])
async def test_the_recorded_outpoint_is_read_when_the_listing_fails(failure: str) -> None:
    _terms, spk, txid, raw = await _covenant()
    async with _running() as state, _client(state) as client:
        state.raw[txid] = raw
        if failure == "refused":
            state.listing_error = True
        else:
            state.listing = [*_others(90_000), _entry(txid)]
            assert len(json.dumps(state.listing)) > _LIMIT
        found = await RadiantChainIO(client).find_covenant_utxo(spk, expected_value=_VALUE, pin_outpoint=f"{txid}:0")
        assert found == (f"{txid}:0", _VALUE, _TIP - state.confirmations + 1)


async def test_an_unconfirmed_recorded_outpoint_has_height_zero() -> None:
    _terms, spk, txid, raw = await _covenant()
    async with _running() as state, _client(state) as client:
        state.raw[txid], state.listing_error, state.confirmations = raw, True, 0
        _outpoint, _value, height = await RadiantChainIO(client).find_covenant_utxo(spk, pin_outpoint=f"{txid}:0")
        assert height == 0


async def test_a_block_mined_between_the_tip_and_depth_reads_does_not_raise_the_funding_height() -> None:
    """The height is ``tip - confirmations + 1``, from two reads. The server mines a block right after
    whichever it answers first. With the tip read first, the depth is one more and the height one lower
    than the true one. The other order would give a height one higher, a funding block that is later
    than the real one."""
    _terms, spk, txid, raw = await _covenant()
    async with _running() as state, _client(state) as client:
        state.raw[txid], state.listing_error = raw, True
        true_height = state.tip - state.confirmations + 1
        answer, mined = state.answer, []

        def answer_then_mine(request: dict) -> str:
            reply = answer(request)
            method, params = request["method"], request["params"]
            tip_read = method == "blockchain.headers.subscribe"
            depth_read = method == "blockchain.transaction.get" and params[1]
            if (tip_read or depth_read) and not mined:
                mined.append(method)
                state.tip += 1
                state.confirmations += 1
            return reply

        state.answer = answer_then_mine
        _outpoint, _value, height = await RadiantChainIO(client).find_covenant_utxo(spk, pin_outpoint=f"{txid}:0")
        assert mined and height <= true_height, (height, true_height, mined)


@pytest.mark.parametrize("path", ["claim", "refund"])
async def test_a_spend_is_broadcast_when_the_listing_fails(path: str) -> None:
    terms, _spk, txid, raw = await _covenant()
    async with _running() as state, _client(state) as client:
        state.raw[txid], state.listing_error = raw, True
        leg = _leg(client)
        if path == "claim":
            record = SwapRecord(state=SwapState.SECRET_REVEALED, terms=terms, radiant_covenant_outpoint=f"{txid}:0")
            sent = await leg.claim_asset(record, _P)
        else:
            record = SwapRecord(state=SwapState.MAKER_STALLS, terms=terms, radiant_covenant_outpoint=f"{txid}:0")
            sent = await leg.refund_asset(record)
        assert len(state.broadcasts) == 1
        assert sent == hash256(state.broadcasts[0])[::-1].hex()
        spent = Transaction.from_hex(state.broadcasts[0]).inputs[0]
        assert (spent.source_txid, spent.source_output_index) == (txid, 0)


# --------------------------------------------------------------------------- what the read refuses


@pytest.mark.parametrize(
    ("case", "message"),
    [
        ("script", "does not pay this scriptPubKey"),
        ("value", "matches the expected carrier value"),
        ("hash", "history too large|RPC error"),
        ("vout", "is not an output of its transaction"),
        ("depth", "deeper than the chain"),
    ],
)
async def test_the_recorded_transaction_is_checked(case: str, message: str) -> None:
    _terms, spk, txid, raw = await _covenant()
    pin = f"{txid}:0"
    if case == "script":
        txid, raw = _funding(spk[:-1] + bytes([spk[-1] ^ 1]))
        pin = f"{txid}:0"
    elif case == "value":
        txid, raw = _funding(spk, _VALUE - 1)
        pin = f"{txid}:0"
    elif case == "hash":
        raw = _funding(spk, _VALUE + 1)[1]  # served under the pinned txid
    elif case == "vout":
        pin = f"{txid}:1"
    async with _running() as state, _client(state) as client:
        state.raw[txid], state.listing_error = raw, True
        if case == "depth":
            state.confirmations = _TIP + 5
        with pytest.raises(NetworkError, match=message):
            await RadiantChainIO(client).find_covenant_utxo(spk, expected_value=_VALUE, pin_outpoint=pin)


async def test_bytes_that_do_not_hash_to_the_txid_are_refused_by_the_chain_io_itself() -> None:
    """A client that does not bind the bytes it returns to the txid asked for."""
    _terms, spk, txid, _raw = await _covenant()
    other = _funding(spk, _VALUE)[1][:-4] + b"\x01\x00\x00\x00"
    with pytest.raises(NetworkError, match="do not hash to its txid"):
        await RadiantChainIO(_Unbound(other)).find_covenant_utxo(spk, expected_value=_VALUE, pin_outpoint=f"{txid}:0")


class _Unbound:
    def __init__(self, raw: bytes, error: NetworkError | None = None) -> None:
        self._raw = raw
        self._error = error or NetworkError("listing failed")
        self.reads = 0

    async def broadcast(self, raw_tx):  # pragma: no cover - not reached
        raise AssertionError("nothing is broadcast")

    async def get_utxos(self, script_hash):
        raise self._error

    async def get_transaction(self, txid):
        self.reads += 1
        return self._raw

    async def get_transaction_verbose(self, txid):
        return {"confirmations": 3}

    async def get_tip_height(self):
        return _TIP


async def test_a_tls_pin_mismatch_is_raised_without_another_read() -> None:
    _terms, spk, txid, raw = await _covenant()
    client = _Unbound(raw, TlsPinMismatchError("pin mismatch"))
    with pytest.raises(TlsPinMismatchError):
        await RadiantChainIO(client).find_covenant_utxo(spk, pin_outpoint=f"{txid}:0")
    assert client.reads == 0


@pytest.mark.parametrize("listed", [[], [_entry("cd" * 32)]], ids=["empty", "without-the-pin"])
async def test_an_answered_listing_without_the_recorded_outpoint_is_still_refused(listed: list[dict]) -> None:
    _terms, spk, txid, raw = await _covenant()
    async with _running() as state, _client(state) as client:
        state.raw[txid], state.listing = raw, listed
        message = "not in this scriptPubKey" if listed else "no UTXO found"
        with pytest.raises(NetworkError, match=message):
            await RadiantChainIO(client).find_covenant_utxo(spk, expected_value=_VALUE, pin_outpoint=f"{txid}:0")
        assert "blockchain.transaction.get" not in state.methods


async def test_a_failed_listing_with_no_recorded_outpoint_still_raises() -> None:
    _terms, spk, txid, raw = await _covenant()
    async with _running() as state, _client(state) as client:
        state.raw[txid], state.listing_error = raw, True
        with pytest.raises(NetworkError, match="RPC error"):
            await RadiantChainIO(client).find_covenant_utxo(spk, expected_value=_VALUE)
        assert "blockchain.transaction.get" not in state.methods
