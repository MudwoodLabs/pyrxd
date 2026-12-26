"""``ClaimRxdClient``: the claim leg reads through every operator, not one.

The clients are fakes with a ``source_key`` derived from their own URL by
``pyrxd.network.source_identity``. Each lying-operator test runs with the liar first and last.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
from typing import Any

import pytest

from pyrxd.gravity.radiant_leg import RadiantChainIO
from pyrxd.gravity.watch.claim_client import ClaimRxdClient
from pyrxd.hash import hash256
from pyrxd.network.electrumx import UtxoRecord
from pyrxd.network.source_identity import source_key
from pyrxd.security.errors import BroadcastEchoMismatch, NetworkError, PolicyRejection, ValidationError

_SPK = b"\x51" * 40
_LIAR_AT = pytest.mark.parametrize("at", [0, 2], ids=["liar-first", "liar-last"])


def _utxo(txid: str, value: int = 1_000, height: int = 10, vout: int = 0) -> UtxoRecord:
    return UtxoRecord(tx_hash=txid, tx_pos=vout, value=value, height=height)


class _Op:
    def __init__(self, name: str) -> None:
        self.source_key = source_key(f"wss://electrum.{name}.example/")
        self.utxos: list[UtxoRecord] = []
        self.verbose: Any = {"confirmations": 1}
        self.raw: bytes | None = None
        self.fail: Exception | None = None
        self.hang = False
        self.sent: list[bytes] = []
        self.echo: str | None = None

    async def _gate(self) -> None:
        if self.hang:
            await asyncio.Event().wait()
        if self.fail is not None:
            raise self.fail

    async def broadcast(self, raw_tx: bytes) -> str:
        self.sent.append(raw_tx)
        await self._gate()
        return hash256(raw_tx)[::-1].hex() if self.echo is None else self.echo

    async def get_transaction(self, txid: str) -> bytes:
        await self._gate()
        if self.raw is None:
            raise NetworkError("unknown transaction")
        return self.raw

    async def get_transaction_verbose(self, txid: str) -> Any:
        await self._gate()
        return self.verbose

    async def get_utxos(self, script_hash: bytes) -> list[UtxoRecord]:
        await self._gate()
        return list(self.utxos)


def _ops() -> list[_Op]:
    return [_Op("alpha"), _Op("beta"), _Op("gamma")]


def _txid() -> str:
    return os.urandom(32).hex()


def _client(ops: list[_Op], **kw: Any) -> ClaimRxdClient:
    return ClaimRxdClient(ops, **kw)


# --------------------------------------------------------------------------- construction


def test_no_clients_is_refused() -> None:
    with pytest.raises(ValidationError, match="at least one"):
        ClaimRxdClient([])


def test_one_operator_twice_is_refused() -> None:
    with pytest.raises(ValidationError, match="same source"):
        ClaimRxdClient([_Op("alpha"), _Op("alpha")])


@pytest.mark.parametrize("bad", [0, -1, float("inf"), float("nan"), True])
def test_a_bad_timeout_is_refused(bad: float) -> None:
    with pytest.raises(ValidationError, match="read_timeout_s"):
        ClaimRxdClient([_Op("alpha")], read_timeout_s=bad)


def test_distinct_operators_give_the_first_key_and_the_rest_as_others() -> None:
    ops = _ops()
    client = _client(ops)
    assert client.source_key == ops[0].source_key
    assert client.others == (ops[1], ops[2])
    chain_io = RadiantChainIO(client).with_second_opinion(client.others)
    assert chain_io.second_opinion == (ops[1], ops[2])


# --------------------------------------------------------------------------- broadcast and raw reads


async def test_broadcast_uses_the_first_client_only() -> None:
    ops = _ops()
    assert await _client(ops).broadcast(b"\x01") == hash256(b"\x01")[::-1].hex()
    assert [o.sent for o in ops] == [[b"\x01"], [], []]


@pytest.mark.parametrize("reply_within", [None, 0.0], ids=["hangs", "answers"])
async def test_a_broadcast_that_hangs_raises_a_network_error(reply_within: float | None) -> None:
    ops = _ops()
    ops[0].hang = reply_within is None
    client = _client(ops, read_timeout_s=0.05)
    if reply_within is None:
        with pytest.raises(NetworkError, match="did not answer within"):
            await asyncio.wait_for(client.broadcast(b"\x01"), 5)
    else:
        assert await client.broadcast(b"\x01") == hash256(b"\x01")[::-1].hex()


async def test_a_broadcast_error_is_raised_unchanged() -> None:
    ops = _ops()
    ops[0].fail = rejection = PolicyRejection("refused")
    with pytest.raises(PolicyRejection) as info:
        await _client(ops).broadcast(b"\x01")
    assert info.value is rejection
    assert ops[1].sent == []


async def test_a_reply_naming_another_txid_is_refused() -> None:
    ops = _ops()
    ops[0].echo = "ee" * 32
    with pytest.raises(BroadcastEchoMismatch):
        await _client(ops).broadcast(b"\x01")


async def test_get_transaction_takes_the_first_client_that_serves_it() -> None:
    ops = _ops()
    ops[1].raw, ops[2].raw = b"second", b"third"
    assert await _client(ops).get_transaction("aa") == b"second"


async def test_get_transaction_nobody_serves_is_a_network_error() -> None:
    with pytest.raises(NetworkError, match="no operator served"):
        await _client(_ops()).get_transaction("aa")


async def test_a_hanging_client_does_not_hold_get_transaction() -> None:
    ops = _ops()
    ops[0].hang, ops[1].raw = True, b"second"
    assert await asyncio.wait_for(_client(ops, read_timeout_s=0.01).get_transaction("aa"), 5) == b"second"


# --------------------------------------------------------------------------- get_utxos


async def test_the_same_output_from_every_operator_is_one_record_at_the_lowest_positive_height() -> None:
    ops, txid = _ops(), _txid()
    ops[0].utxos, ops[1].utxos, ops[2].utxos = [_utxo(txid, height=0)], [_utxo(txid, height=12)], [_utxo(txid)]
    records = await _client(ops).get_utxos(b"\x00" * 32)
    assert [(r.tx_hash, r.value, r.height) for r in records] == [(txid, 1_000, 10)]


async def test_height_zero_only_when_nobody_reports_a_positive_one() -> None:
    ops, txid = _ops(), _txid()
    for op in ops:
        op.utxos = [_utxo(txid, height=0)]
    assert [r.height for r in await _client(ops).get_utxos(b"\x00" * 32)] == [0]


@_LIAR_AT
async def test_a_different_value_for_the_same_output_stays_a_separate_record(at: int) -> None:
    ops, txid = _ops(), _txid()
    for i, op in enumerate(ops):
        op.utxos = [_utxo(txid, value=999 if i == at else 1_000)]
    records = await _client(ops).get_utxos(b"\x00" * 32)
    assert sorted(r.value for r in records) == [999, 1_000]


@_LIAR_AT
async def test_a_false_record_from_one_operator_does_not_displace_the_true_one(at: int) -> None:
    ops, true, false = _ops(), _txid(), _txid()
    for i, op in enumerate(ops):
        op.utxos = [_utxo(true)] + ([_utxo(false, value=5, height=1)] if i == at else [])
    chain_io = RadiantChainIO(_client(ops))
    outpoint, value, _ = await chain_io.find_covenant_utxo(_SPK, expected_value=1_000)
    assert (outpoint, value) == (f"{true}:0", 1_000)


@_LIAR_AT
async def test_one_operator_hiding_the_output_does_not_hide_it(at: int) -> None:
    ops, txid = _ops(), _txid()
    for i, op in enumerate(ops):
        op.utxos = [] if i == at else [_utxo(txid)]
    outpoint, _, _ = await RadiantChainIO(_client(ops)).find_covenant_utxo(_SPK, expected_value=1_000)
    assert outpoint == f"{txid}:0"


@_LIAR_AT
async def test_nothing_listed_with_one_operator_failing_is_not_an_absent_covenant(at: int) -> None:
    ops = _ops()
    # A server's error text that carries the very phrase a caller reads as "spent".
    ops[at].fail = NetworkError("no UTXO found")
    with pytest.raises(NetworkError) as info:
        await RadiantChainIO(_client(ops)).find_covenant_utxo(hashlib.sha256(b"x").digest())
    assert "no utxo found" not in str(info.value).lower()


async def test_nothing_listed_by_every_operator_is_empty_and_reads_as_absent() -> None:
    client = _client(_ops())
    assert await client.get_utxos(b"\x00" * 32) == []
    with pytest.raises(NetworkError, match="no UTXO found"):
        await RadiantChainIO(client).find_covenant_utxo(_SPK)


async def test_every_operator_failing_is_a_network_error() -> None:
    ops = _ops()
    for op in ops:
        op.fail = NetworkError("down")
    with pytest.raises(NetworkError, match="3 of 3"):
        await _client(ops).get_utxos(b"\x00" * 32)


async def test_a_hanging_operator_is_timed_out_and_the_rest_answer() -> None:
    ops, txid = _ops(), _txid()
    ops[0].hang = True
    ops[1].utxos = [_utxo(txid)]
    records = await asyncio.wait_for(_client(ops, read_timeout_s=0.01).get_utxos(b"\x00" * 32), 5)
    assert [r.tx_hash for r in records] == [txid]


# --------------------------------------------------------------------------- get_transaction_verbose


@_LIAR_AT
async def test_the_deepest_reply_wins_over_an_under_report(at: int) -> None:
    ops = _ops()
    for i, op in enumerate(ops):
        op.verbose = {"confirmations": 1 if i == at else 40}
    assert await RadiantChainIO(_client(ops)).confirmations("aa") == 40


@_LIAR_AT
@pytest.mark.parametrize("bad", ["not-a-dict", {"confirmations": float("inf")}, {"confirmations": "many"}])
async def test_an_unreadable_reply_is_ignored(at: int, bad: Any) -> None:
    ops = _ops()
    for i, op in enumerate(ops):
        op.verbose = bad if i == at else {"confirmations": 7}
    assert await _client(ops).get_transaction_verbose("aa") == {"confirmations": 7}


async def test_a_reply_without_confirmations_is_depth_zero_and_still_readable() -> None:
    ops = _ops()
    for op in ops:
        op.verbose = {"txid": "aa"}
    assert await RadiantChainIO(_client(ops)).confirmations("aa") == 0


async def test_no_readable_reply_is_a_network_error() -> None:
    ops = _ops()
    ops[0].verbose, ops[1].verbose = None, {"confirmations": "many"}
    ops[2].fail = NetworkError("down")
    with pytest.raises(NetworkError, match="readable"):
        await _client(ops).get_transaction_verbose("aa")


# --------------------------------------------------------------------------- cancellation


@pytest.mark.parametrize("method", ["get_utxos", "get_transaction", "get_transaction_verbose"])
async def test_cancelling_a_read_cancels_it(method: str) -> None:
    ops = _ops()
    for op in ops:
        op.hang = True
    task = asyncio.create_task(getattr(_client(ops), method)("aa"))
    await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 5)


@pytest.mark.parametrize("method", ["get_utxos", "get_transaction", "get_transaction_verbose"])
async def test_a_cancellation_from_a_client_is_not_counted_as_a_failure(method: str) -> None:
    ops = _ops()
    ops[0].fail = asyncio.CancelledError()  # type: ignore[assignment]
    ops[1].raw = b"raw"
    with pytest.raises(asyncio.CancelledError):
        await getattr(_client(ops), method)("aa")
