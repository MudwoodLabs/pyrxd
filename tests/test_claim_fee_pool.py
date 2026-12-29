"""``load_claim_fee_pool``: the capped claim fee pool built from the fee outputs the operator names.

The clients are fakes serving real serialized transactions. Every key is generated.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
from typing import Any

import pytest
import websockets

import pyrxd.gravity.watch.claim_fee_pool as module
from pyrxd.constants import Network
from pyrxd.gravity.htlc_covenant import build_htlc_covenant_rxd
from pyrxd.gravity.htlc_spend import FeeInput, build_htlc_claim_tx
from pyrxd.gravity.watch.claim_fee_pool import (
    MAX_FEE_OUTPOINTS,
    MAX_FEE_TX_BYTES,
    RXD_CLAIM_TX_BYTES,
    default_min_input_photons,
    load_claim_fee_pool,
    parse_fee_outpoints,
)
from pyrxd.hash import hash256
from pyrxd.keys import PrivateKey
from pyrxd.network.electrumx import ElectrumXClient, UtxoRecord
from pyrxd.network.source_identity import source_key
from pyrxd.script.script import Script
from pyrxd.security.errors import FeePoolExhaustedError, InsufficientFundsError, NetworkError, ValidationError
from pyrxd.transaction.transaction import Transaction
from pyrxd.transaction.transaction_input import TransactionInput
from pyrxd.transaction.transaction_output import TransactionOutput

_FLOOR = default_min_input_photons()
_MAX = _FLOOR * 4
_CAP = _FLOOR * 100
_LIAR_AT = pytest.mark.parametrize("at", [0, -1], ids=["liar-first", "liar-last"])


def _key() -> PrivateKey:
    return PrivateKey(os.urandom(32))


def _wif(key: PrivateKey) -> str:
    return key.wif(network=Network.MAINNET)


def _spk(key: PrivateKey) -> bytes:
    return b"\x76\xa9\x14" + key.public_key().hash160() + b"\x88\xac"


def _funding(spk: bytes, value: int) -> tuple[str, bytes]:
    """A transaction paying ``value`` to ``spk`` at output 0, as ``(txid, raw)``."""
    tx = Transaction(
        tx_inputs=[
            TransactionInput(source_txid=os.urandom(32).hex(), source_output_index=0, unlocking_script=Script(b""))
        ],
        tx_outputs=[TransactionOutput(Script(spk), value)],
    )
    raw = tx.serialize()
    return hash256(raw)[::-1].hex(), raw


class _Op:
    def __init__(self, name: str) -> None:
        self.source_key = source_key(f"wss://electrum.{name}.example/")
        self.listing: list[UtxoRecord] = []
        self.txs: dict[str, bytes] = {}
        self.asked: list[bytes] = []
        self.fetched: list[str] = []
        self.fail: Exception | None = None

    def list(self, txid: str, value: int, *, height: int = 5, vout: int = 0) -> None:
        self.listing.append(UtxoRecord(tx_hash=txid, tx_pos=vout, value=value, height=height))

    async def get_utxos(self, script_hash: bytes) -> list[UtxoRecord]:
        self.asked.append(script_hash)
        if self.fail is not None:
            raise self.fail
        return list(self.listing)

    async def get_transaction(self, txid: str) -> bytes:
        self.fetched.append(str(txid))
        if str(txid) not in self.txs:
            raise NetworkError("unknown transaction")
        return self.txs[str(txid)]


class _Ops(list):
    """The operators, and the outpoints the pool is told to use."""

    def __init__(self, ops: list[_Op]) -> None:
        super().__init__(ops)
        self.named: list[str] = []


def _ops(n: int = 3) -> _Ops:
    return _Ops([_Op(name) for name in ("alpha", "beta", "gamma")[:n]])


def _fund(ops: _Ops, key: PrivateKey, value: int, *, height: int = 5, name: bool = True) -> str:
    txid, raw = _funding(_spk(key), value)
    for op in ops:
        op.list(txid, value, height=height)
        op.txs[txid] = raw
    if name:
        ops.named.append(f"{txid}:0")
    return txid


async def _load(ops: _Ops, key: PrivateKey, **kw: Any):
    args: dict[str, Any] = {
        "outpoints": ops.named or [f"{os.urandom(32).hex()}:0"],
        "total_cap_photons": _CAP,
        "max_input_photons": _MAX,
    }
    args.update(kw)
    return await load_claim_fee_pool(wif=_wif(key), clients=ops, **args)


def _drain(source) -> list[FeeInput]:
    out = []
    while True:
        try:
            out.append(source.next_fee_input())
        except FeePoolExhaustedError:
            return out


# --------------------------------------------------------------------------- the honest path


async def test_the_pool_holds_the_wallets_outputs_smallest_first() -> None:
    ops, key = _ops(), _key()
    big = _fund(ops, key, _FLOOR * 3)
    small = _fund(ops, key, _FLOOR)
    source = await _load(ops, key)
    inputs = _drain(source)
    assert [(i.txid, i.value) for i in inputs] == [(small, _FLOOR), (big, _FLOOR * 3)]
    assert source.total_cap_photons == _CAP and source.funded_photons == _FLOOR * 4
    assert all(i.scriptpubkey == _spk(key) and i.wif == _wif(key) for i in inputs)
    assert ops[0].asked == [hashlib.sha256(_spk(key)).digest()[::-1]]


async def test_equal_values_are_ordered_by_outpoint() -> None:
    ops, key = _ops(), _key()
    txids = [_fund(ops, key, _FLOOR) for _ in range(4)]
    assert [i.txid for i in _drain(await _load(ops, key))] == sorted(txids)


async def test_one_info_line_and_the_wif_is_never_logged(caplog: pytest.LogCaptureFixture) -> None:
    ops, key = _ops(), _key()
    _fund(ops, key, _FLOOR)
    with caplog.at_level(logging.DEBUG):
        await _load(ops, key)
    ours = [r for r in caplog.records if r.name.endswith("claim_fee_pool")]
    assert [(r.levelno, r.getMessage()) for r in ours] == [
        (logging.INFO, f"claim fee pool: 1 input(s), {_FLOOR} photons, cap {_CAP} photons")
    ]
    assert _wif(key) not in caplog.text


# --------------------------------------------------------------------------- only named outputs


@_LIAR_AT
async def test_an_output_that_is_not_named_is_never_used_whoever_lists_it(at: int) -> None:
    ops, key = _ops(), _key()
    named = _fund(ops, key, _FLOOR * 2)
    real = _fund(ops, key, _FLOOR, name=False)
    invented, raw = _funding(_spk(key), _FLOOR)
    ops[at].list(invented, _FLOOR)
    ops[at].txs[invented] = raw
    assert [i.txid for i in _drain(await _load(ops, key))] == [named]
    assert all(real not in op.fetched and invented not in op.fetched for op in ops)


# --------------------------------------------------------------------------- the listings only order

_UNLISTED = "so they may be spent or unconfirmed; they are dispensed after the others"


def _unlist(op: _Op, txid: str) -> None:
    op.listing = [r for r in op.listing if r.tx_hash != txid]


@pytest.mark.parametrize("n", [2, 3])
@_LIAR_AT
async def test_an_output_two_operators_list_confirmed_comes_before_a_smaller_one_they_do_not(
    n: int, at: int, caplog: pytest.LogCaptureFixture
) -> None:
    ops, key = _ops(n), _key()
    big = _fund(ops, key, _FLOOR * 2)
    small = _fund(ops, key, _FLOOR)
    for op in ops:
        if op is not ops[at]:
            _unlist(op, small)  # only one operator still lists the small one
    assert [i.txid for i in _drain(await _load(ops, key))] == [big, small]
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert warnings == [f"claim fee pool: 1 input(s) are not listed confirmed by two operators, {_UNLISTED}"]


async def test_no_warning_when_every_named_output_is_listed(caplog: pytest.LogCaptureFixture) -> None:
    ops, key = _ops(2), _key()
    _fund(ops, key, _FLOOR)
    await _load(ops, key)
    assert "spent or unconfirmed" not in caplog.text


@_LIAR_AT
async def test_one_of_three_operators_hiding_an_output_does_not_move_it_back(at: int) -> None:
    ops, key = _ops(), _key()
    big = _fund(ops, key, _FLOOR * 2)
    small = _fund(ops, key, _FLOOR)
    ops[at].listing.clear()
    assert [i.txid for i in _drain(await _load(ops, key))] == [small, big]


async def test_one_client_is_enough_to_put_an_output_first(caplog: pytest.LogCaptureFixture) -> None:
    ops, key = _ops(1), _key()
    big = _fund(ops, key, _FLOOR * 2)
    small = _fund(ops, key, _FLOOR)
    _unlist(ops[0], small)
    assert [i.txid for i in _drain(await _load(ops, key))] == [big, small]
    assert "not listed confirmed by the server" in caplog.text


@_LIAR_AT
@pytest.mark.parametrize("fault", ["down", "empty", "garbage", "hang"])
async def test_one_listing_fault_leaves_every_named_output_in_the_pool(
    at: int, fault: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(module, "_LOAD_TIMEOUT_S", 0.2)
    ops, key = _ops(2), _key()
    big = _fund(ops, key, _FLOOR * 2)
    small = _fund(ops, key, _FLOOR)
    faulty = ops[at]

    async def hang(_sh: bytes) -> list[UtxoRecord]:
        await asyncio.sleep(3600)
        return []

    if fault == "down":
        faulty.fail = NetworkError("down")
    elif fault == "empty":
        faulty.listing.clear()
    elif fault == "garbage":
        faulty.listing = [object()]  # type: ignore[list-item]
    else:
        faulty.get_utxos = hang  # type: ignore[method-assign]
    assert [i.txid for i in _drain(await _load(ops, key))] == [small, big]


async def test_every_listing_failing_still_loads_the_named_outputs(caplog: pytest.LogCaptureFixture) -> None:
    ops, key = _ops(), _key()
    txid = _fund(ops, key, _FLOOR)
    for op in ops:
        op.fail = NetworkError("down")
    assert [i.txid for i in _drain(await _load(ops, key))] == [txid]
    assert "failed to list UTXOs" in caplog.text and _UNLISTED in caplog.text


async def test_an_unconfirmed_named_output_comes_after_the_confirmed_ones() -> None:
    ops, key = _ops(), _key()
    pending = _fund(ops, key, _FLOOR, height=0)
    confirmed = _fund(ops, key, _FLOOR * 2)
    assert [i.txid for i in _drain(await _load(ops, key))] == [confirmed, pending]


@_LIAR_AT
async def test_a_listed_value_is_ignored(at: int) -> None:
    ops, key = _ops(), _key()
    txid = _fund(ops, key, _FLOOR)
    ops[at].listing[0] = UtxoRecord(tx_hash=txid, tx_pos=0, value=_FLOOR * 2, height=5)
    assert [i.value for i in _drain(await _load(ops, key))] == [_FLOOR]


# --------------------------------------------------------------------------- the raw transaction


@_LIAR_AT
async def test_wrong_bytes_from_one_operator_are_passed_over(at: int) -> None:
    ops, key = _ops(), _key()
    txid = _fund(ops, key, _FLOOR)
    ops[at].txs[txid] = _funding(_spk(key), _FLOOR * 2)[1]
    assert [i.value for i in _drain(await _load(ops, key))] == [_FLOOR]


@pytest.mark.parametrize("served", ["nothing", "wrong-bytes"])
async def test_no_named_transaction_read_is_a_network_error(served: str) -> None:
    ops, key = _ops(), _key()
    txid = _fund(ops, key, _FLOOR)
    for op in ops:
        if served == "nothing":
            del op.txs[txid]
        else:
            op.txs[txid] = _funding(_spk(key), _FLOOR * 2)[1]
    with pytest.raises(NetworkError, match="no named output could be read"):
        await _load(ops, key)


async def test_a_named_output_not_served_leaves_the_others_and_says_a_restart_is_needed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    ops, key = _ops(), _key()
    real = _fund(ops, key, _FLOOR)
    missing = f"{os.urandom(32).hex()}:0"
    ops.named.append(missing)
    assert [i.txid for i in _drain(await _load(ops, key))] == [real]
    said = [r.getMessage() for r in caplog.records if missing in r.getMessage()]
    assert said == [
        f"claim fee pool: not using {missing}: no operator served the raw transaction; restart the tower to try it again"
    ]


async def test_an_output_paying_another_script_is_not_used() -> None:
    ops, key = _ops(), _key()
    txid, raw = _funding(_spk(_key()), _FLOOR)
    for op in ops:
        op.list(txid, _FLOOR)
        op.txs[txid] = raw
    ops.named.append(f"{txid}:0")
    with pytest.raises(ValidationError, match="not the fee wallet's P2PKH"):
        await _load(ops, key)


async def test_an_output_index_the_transaction_lacks_is_not_used() -> None:
    ops, key = _ops(), _key()
    txid = _fund(ops, key, _FLOOR)
    ops.named[0] = f"{txid}:3"
    with pytest.raises(ValidationError, match="no such output"):
        await _load(ops, key)


async def test_one_client_is_enough_on_its_own() -> None:
    ops, key = _ops(1), _key()
    txid = _fund(ops, key, _FLOOR)
    assert [i.txid for i in _drain(await _load(ops, key))] == [txid]


async def test_one_operator_twice_is_refused() -> None:
    key = _key()
    ops = _Ops([_Op("alpha"), _Op("alpha")])
    _fund(ops, key, _FLOOR)
    with pytest.raises(ValidationError, match="same source"):
        await _load(ops, key)


# --------------------------------------------------------------------------- size band and cap


@pytest.mark.parametrize(
    ("value", "why"),
    [(_MAX + 1, "split it into smaller outputs"), (_FLOOR - 1, "below min_input_photons")],
)
async def test_an_input_outside_the_band_is_skipped(value: int, why: str, caplog: pytest.LogCaptureFixture) -> None:
    ops, key = _ops(), _key()
    skipped = _fund(ops, key, value)
    kept = _fund(ops, key, _FLOOR)
    assert [i.txid for i in _drain(await _load(ops, key))] == [kept]
    assert f"not using {skipped}:0" in caplog.text and why in caplog.text


async def test_the_band_edges_are_used() -> None:
    ops, key = _ops(), _key()
    _fund(ops, key, _FLOOR)
    _fund(ops, key, _MAX)
    assert [i.value for i in _drain(await _load(ops, key))] == [_FLOOR, _MAX]


async def test_a_minimum_the_caller_gives_replaces_the_default() -> None:
    ops, key = _ops(), _key()
    _fund(ops, key, _FLOOR - 1)
    assert [i.value for i in _drain(await _load(ops, key, min_input_photons=1))] == [_FLOOR - 1]


async def test_nothing_usable_is_refused_with_the_reasons() -> None:
    ops, key = _ops(), _key()
    low = _fund(ops, key, _FLOOR - 1)
    high = _fund(ops, key, _MAX + 1)
    with pytest.raises(ValidationError, match="no usable claim fee input") as info:
        await _load(ops, key)
    assert f"{low}:0" in str(info.value) and "below min_input_photons" in str(info.value)
    assert f"{high}:0" in str(info.value) and "split it into smaller outputs" in str(info.value)


async def test_a_smallest_input_above_the_cap_is_refused() -> None:
    ops, key = _ops(), _key()
    _fund(ops, key, _FLOOR * 2)
    with pytest.raises(ValidationError, match="raise the cap"):
        await _load(ops, key, total_cap_photons=_FLOOR * 2 - 1)


async def test_a_smallest_input_equal_to_the_cap_is_dispensed() -> None:
    ops, key = _ops(), _key()
    _fund(ops, key, _FLOOR * 2)
    source = await _load(ops, key, total_cap_photons=_FLOOR * 2)
    assert [i.value for i in _drain(source)] == [_FLOOR * 2]


async def test_a_first_input_above_the_cap_does_not_block_one_that_fits() -> None:
    ops, key = _ops(2), _key()
    listed = _fund(ops, key, _FLOOR * 3)
    fits = _fund(ops, key, _FLOOR)
    _unlist(ops[0], fits)  # the large one is ordered first
    source = await _load(ops, key, total_cap_photons=_FLOOR * 2)
    assert source.remaining_photons == _FLOOR
    assert [i.txid for i in _drain(source)] == [fits] and listed != fits


async def test_an_input_that_no_longer_fits_the_cap_does_not_block_a_later_one() -> None:
    """The second fits the cap, but not what is left of it after the first."""
    ops, key = _ops(2), _key()
    first = _fund(ops, key, _FLOOR)
    second = _fund(ops, key, _FLOOR * 2)
    later = _fund(ops, key, _FLOOR)
    _unlist(ops[0], later)
    source = await _load(ops, key, total_cap_photons=_FLOOR * 2)
    assert [i.txid for i in _drain(source)] == [first, later] and second != later


async def test_a_balance_above_the_cap_is_warned_about(caplog: pytest.LogCaptureFixture) -> None:
    ops, key = _ops(), _key()
    _fund(ops, key, _FLOOR)
    _fund(ops, key, _FLOOR * 50)  # skipped as oversized, still spendable by the key
    await _load(ops, key, total_cap_photons=_FLOOR * 2)
    assert f"the named outputs hold {_FLOOR * 51} photons" in caplog.text


async def test_a_balance_within_the_cap_is_not_warned_about(caplog: pytest.LogCaptureFixture) -> None:
    ops, key = _ops(), _key()
    _fund(ops, key, _FLOOR)
    await _load(ops, key, total_cap_photons=_FLOOR)
    assert "stolen key" not in caplog.text


async def test_the_per_input_ceiling_reaches_the_source(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}
    real = module.CappedFeeWalletSource

    def spy(pool, **kw):
        seen.update(kw)
        return real(pool, **kw)

    monkeypatch.setattr(module, "CappedFeeWalletSource", spy)
    ops, key = _ops(), _key()
    _fund(ops, key, _FLOOR)
    await _load(ops, key)
    assert seen == {"total_cap_photons": _CAP, "max_per_input_photons": _MAX}


@pytest.mark.parametrize("name", ["total_cap_photons", "max_input_photons", "min_input_photons"])
@pytest.mark.parametrize("bad", [0, -1, True, 1.5])
async def test_a_bad_amount_is_refused(name: str, bad: Any) -> None:
    ops, key = _ops(), _key()
    _fund(ops, key, _FLOOR)
    with pytest.raises(ValidationError, match=f"{name} must be a positive int"):
        await _load(ops, key, **{name: bad})


# --------------------------------------------------------------------------- the WIF


@pytest.mark.parametrize("spoil", [lambda w: w[:-1] + ("2" if w[-1] != "2" else "3"), lambda w: w[:-4], lambda w: ""])
async def test_a_bad_wif_is_refused_without_repeating_it(spoil) -> None:
    ops = _ops()
    good = _wif(_key())
    bad = spoil(good)
    with pytest.raises(ValidationError, match="WIF is invalid") as info:
        await load_claim_fee_pool(
            wif=bad, clients=ops, outpoints=["ab" * 32 + ":0"], total_cap_photons=_CAP, max_input_photons=_MAX
        )
    error = info.value
    assert error.__cause__ is None and error.__suppress_context__
    assert not bad or bad not in str(error)
    assert all(op.asked == [] for op in ops)


# --------------------------------------------------------------------------- the default minimum


def _claim_size(fee_key: PrivateKey) -> int:
    preimage = os.urandom(32)
    cov = build_htlc_covenant_rxd(
        amount=1_000_000,
        taker_pkh=_key().public_key().hash160(),
        maker_pkh=_key().public_key().hash160(),
        hashlock=hashlib.sha256(preimage).digest(),
        refund_csv=72,
    )
    fee = FeeInput(txid=os.urandom(32).hex(), vout=0, value=_FLOOR * 2, scriptpubkey=_spk(fee_key), wif=_wif(fee_key))
    tx = build_htlc_claim_tx(
        covenant=cov, covenant_outpoint=f"{os.urandom(32).hex()}:0", carrier_value=1_000_000, preimage=preimage, fee=fee
    )
    return len(tx.serialize())


def test_the_claim_size_constant_matches_built_claims() -> None:
    sizes = {_claim_size(_key()) for _ in range(40)}
    assert RXD_CLAIM_TX_BYTES - 2 <= max(sizes) <= RXD_CLAIM_TX_BYTES, sorted(sizes)


def test_a_floor_sized_input_builds_a_claim_and_a_much_smaller_one_does_not() -> None:
    preimage, taker, fee_key = os.urandom(32), _key(), _key()
    cov = build_htlc_covenant_rxd(
        amount=1_000_000,
        taker_pkh=taker.public_key().hash160(),
        maker_pkh=_key().public_key().hash160(),
        hashlock=hashlib.sha256(preimage).digest(),
        refund_csv=72,
    )

    def build(value: int) -> None:
        fee = FeeInput(txid=os.urandom(32).hex(), vout=0, value=value, scriptpubkey=_spk(fee_key), wif=_wif(fee_key))
        build_htlc_claim_tx(
            covenant=cov,
            covenant_outpoint=f"{os.urandom(32).hex()}:0",
            carrier_value=1_000_000,
            preimage=preimage,
            fee=fee,
        )

    build(_FLOOR)
    with pytest.raises(InsufficientFundsError):
        build(_FLOOR * 98 // 100)


async def test_an_uncompressed_fee_key_has_a_larger_default_minimum() -> None:
    key = _key()
    key.compressed = False
    size = _claim_size(key)
    assert default_min_input_photons(65) >= size * (_FLOOR // RXD_CLAIM_TX_BYTES)
    ops = _ops()
    _fund(ops, key, _FLOOR)
    with pytest.raises(ValidationError, match=f"below min_input_photons={default_min_input_photons(65)}"):
        await _load(ops, key)


# --------------------------------------------------------------------------- the size limit


def _tx(outputs: list[tuple[bytes, int]], *, coinbase: bool = False) -> tuple[str, bytes]:
    """A transaction with these ``(script, value)`` outputs, as ``(txid, raw)``."""
    spent = ("00" * 32, 0xFFFFFFFF) if coinbase else (os.urandom(32).hex(), 0)
    tx = Transaction(
        tx_inputs=[TransactionInput(source_txid=spent[0], source_output_index=spent[1], unlocking_script=Script(b""))],
        tx_outputs=[TransactionOutput(Script(script), value) for script, value in outputs],
    )
    raw = tx.serialize()
    return hash256(raw)[::-1].hex(), raw


def _sized(spk: bytes, value: int, size: int) -> tuple[str, bytes]:
    """A transaction of exactly ``size`` bytes paying ``value`` to ``spk`` at output 0."""
    pad = 70_000
    pad += size - len(_tx([(spk, value), (bytes(pad), 0)])[1])
    txid, raw = _tx([(spk, value), (bytes(pad), 0)])
    assert len(raw) == size
    return txid, raw


@pytest.fixture
def parsed(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """The size of every transaction the pool parses."""
    sizes: list[int] = []

    class Spy:
        @staticmethod
        def from_hex(raw: bytes) -> Transaction | None:
            sizes.append(len(raw))
            return Transaction.from_hex(raw)

    monkeypatch.setattr(module, "Transaction", Spy)
    return sizes


@_LIAR_AT
async def test_oversized_transactions_from_one_operator_are_not_parsed(
    at: int, parsed: list[int], caplog: pytest.LogCaptureFixture
) -> None:
    ops, key = _ops(), _key()
    real = _fund(ops, key, _FLOOR)
    decoys = set()
    for _ in range(4):
        txid, raw = _sized(_spk(key), _FLOOR, MAX_FEE_TX_BYTES + 1)
        ops[at].txs[txid] = raw
        ops.named.append(f"{txid}:0")
        decoys.add(txid)
    assert [i.txid for i in _drain(await _load(ops, key))] == [real]
    assert decoys <= set(ops[at].fetched)
    assert parsed and max(parsed) <= MAX_FEE_TX_BYTES
    assert f"larger than {MAX_FEE_TX_BYTES} bytes; send the output again in a smaller transaction" in caplog.text


class _SlowOp(_Op):
    """Answers a fetch only after other ready answers have been read."""

    async def get_transaction(self, txid: str) -> bytes:
        for _ in range(20):
            await asyncio.sleep(0)
        return await super().get_transaction(txid)


@_LIAR_AT
async def test_an_oversized_answer_does_not_stop_a_good_one_for_the_same_txid(at: int, parsed: list[int]) -> None:
    ops, key = _Ops([_SlowOp("alpha"), _SlowOp("beta"), _SlowOp("gamma")]), _key()
    ops[at] = _Op(("alpha", "beta", "gamma")[at])  # the liar answers first
    txid = _fund(ops, key, _FLOOR)
    ops[at].txs[txid] = bytes(MAX_FEE_TX_BYTES + 1)
    assert [i.txid for i in _drain(await _load(ops, key))] == [txid]
    assert ops[at].fetched == [txid]
    assert parsed and max(parsed) <= MAX_FEE_TX_BYTES


@pytest.mark.parametrize(("over", "used"), [(0, True), (1, False)], ids=["at-the-limit", "one-byte-over"])
async def test_the_size_limit_is_inclusive(over: int, used: bool, parsed: list[int]) -> None:
    ops, key = _ops(), _key()
    txid, raw = _sized(_spk(key), _FLOOR, MAX_FEE_TX_BYTES + over)
    for op in ops:
        op.txs[txid] = raw
    ops.named.append(f"{txid}:0")
    if used:
        assert [i.txid for i in _drain(await _load(ops, key))] == [txid]
        assert set(parsed) == {MAX_FEE_TX_BYTES}
    else:
        with pytest.raises(ValidationError, match=f"larger than {MAX_FEE_TX_BYTES} bytes"):
            await _load(ops, key)
        assert parsed == []


def test_the_size_limit_is_100_kb() -> None:
    assert MAX_FEE_TX_BYTES == 100_000


# --------------------------------------------------------------------------- one read for each txid


async def test_the_outputs_of_one_transaction_are_read_once(parsed: list[int]) -> None:
    ops, key = _ops(), _key()
    txid, raw = _tx([(_spk(key), _FLOOR)] * 20)
    for op in ops:
        op.txs[txid] = raw
    ops.named += [f"{txid}:{vout}" for vout in range(20)]
    assert sorted((i.txid, i.vout) for i in _drain(await _load(ops, key))) == [(txid, v) for v in range(20)]
    assert [op.fetched for op in ops] == [[txid]] * 3
    assert len(parsed) == 1


async def test_a_coinbase_is_not_used_and_is_read_once(parsed: list[int]) -> None:
    ops, key = _ops(), _key()
    real = _fund(ops, key, _FLOOR * 2)
    txid, raw = _tx([(_spk(key), _FLOOR)] * 20, coinbase=True)
    for op in ops:
        op.txs[txid] = raw
    ops.named += [f"{txid}:{vout}" for vout in range(20)]
    assert [i.txid for i in _drain(await _load(ops, key))] == [real]
    assert all(op.fetched.count(txid) == 1 for op in ops)
    assert len(parsed) == 2


# --------------------------------------------------------------------------- the outpoints


def test_outpoints_are_parsed_with_the_txid_in_lower_case() -> None:
    assert parse_fee_outpoints(["AB" * 32 + ":007", "cd" * 32 + ":4294967295"]) == [
        ("ab" * 32, 7),
        ("cd" * 32, 0xFFFFFFFF),
    ]


@pytest.mark.parametrize(
    "bad",
    [
        None,
        7,
        "ab" * 32,
        "ab" * 31 + ":0",
        "ab" * 32 + ":-1",
        "ab" * 32 + ":1\n",
        " " + "ab" * 32 + ":1",
        "ab" * 32 + ":4294967296",
        "ab" * 32 + ":" + "0" * 11,
    ],
)
def test_a_bad_outpoint_is_refused_without_repeating_it(bad: Any) -> None:
    with pytest.raises(ValidationError, match="number 2 is not TXID:VOUT") as info:
        parse_fee_outpoints(["cd" * 32 + ":0", bad])
    assert "abab" not in str(info.value)


@pytest.mark.parametrize("values", [[], "ab" * 32 + ":0"])
def test_no_outpoints_or_a_bare_string_is_refused(values: Any) -> None:
    with pytest.raises(ValidationError, match="from 1 to 64"):
        parse_fee_outpoints(values)


def test_the_most_outpoints_is_64() -> None:
    many = [f"{os.urandom(32).hex()}:0" for _ in range(65)]
    assert MAX_FEE_OUTPOINTS == 64 and len(parse_fee_outpoints(many[:64])) == 64
    with pytest.raises(ValidationError, match="from 1 to 64"):
        parse_fee_outpoints(many)


def test_the_same_outpoint_twice_is_refused() -> None:
    with pytest.raises(ValidationError, match="number 2 is given twice"):
        parse_fee_outpoints(["ab" * 32 + ":0", "AB" * 32 + ":00"])


async def test_a_load_cancelled_while_waiting_leaves_no_tasks() -> None:
    ops, key = _ops(), _key()
    _fund(ops, key, _FLOOR)

    async def hang(_arg: Any) -> Any:
        await asyncio.sleep(3600)

    for op in ops:
        op.get_transaction = op.get_utxos = hang  # type: ignore[method-assign]
    load = asyncio.ensure_future(_load(ops, key))
    for _ in range(5):
        await asyncio.sleep(0)
    load.cancel()
    with pytest.raises(asyncio.CancelledError):
        await load
    assert len(asyncio.all_tasks()) == 1


# --------------------------------------------------------------------------- the real client


class _Named:
    """A real client under the operator name a public URL would give it."""

    def __init__(self, client: ElectrumXClient, name: str) -> None:
        self.source_key = source_key(f"wss://electrum.{name}.example/")
        self.get_utxos = client.get_utxos
        self.get_transaction = client.get_transaction


@pytest.mark.parametrize("operators", [2, 3])
@pytest.mark.parametrize("others", [0, 12_000], ids=["short-listing", "long-listing"])
async def test_a_long_listing_does_not_disturb_the_transaction_reads(operators: int, others: int) -> None:
    """Each client has one connection, and the server answers a listing sooner than a transaction."""
    key = _key()
    named = dict(_funding(_spk(key), _FLOOR + n) for n in range(4))
    entry = {"tx_hash": "cd" * 32, "tx_pos": 0, "height": 5, "value": 1}
    listing = [entry | {"tx_pos": n} for n in range(others)]
    listing += [entry | {"tx_hash": txid, "value": _FLOOR} for txid in named]
    listed = 0

    async def serve(ws: Any) -> None:
        async def answer(request: dict[str, Any]) -> None:
            nonlocal listed
            result: Any = ["fake", "1.4"]
            if request["method"].endswith("listunspent"):
                listed += 1
                result = listing
            elif request["method"].endswith("transaction.get"):
                await asyncio.sleep(0.05)
                result = named[request["params"][0]].hex()
            with contextlib.suppress(websockets.ConnectionClosed):
                await ws.send(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}))

        async with asyncio.TaskGroup() as tasks:
            with contextlib.suppress(websockets.ConnectionClosed):
                async for message in ws:
                    tasks.create_task(answer(json.loads(message)))

    async with websockets.serve(serve, "127.0.0.1", 0, max_size=None) as server:
        url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        clients = [ElectrumXClient([url], allow_insecure=True) for _ in range(operators)]
        try:
            source = await load_claim_fee_pool(
                wif=_wif(key),
                clients=[_Named(c, n) for c, n in zip(clients, ("alpha", "beta", "gamma"))],
                outpoints=[f"{txid}:0" for txid in named],
                total_cap_photons=_CAP,
                max_input_photons=_MAX,
            )
        finally:
            for client in clients:
                await client.close()
    assert [i.txid for i in _drain(source)] == list(named)
    assert listed == operators


@pytest.mark.parametrize("served", [False, True], ids=["nothing-served", "nothing-usable"])
async def test_no_listing_is_asked_for_without_a_usable_output(served: bool) -> None:
    ops, key = _ops(), _key()
    txid, raw = _funding(_spk(key), 1)
    for op in ops:
        if served:
            op.txs[txid] = raw
    with pytest.raises(ValidationError if served else NetworkError):
        await load_claim_fee_pool(
            wif=_wif(key), clients=ops, outpoints=[f"{txid}:0"], total_cap_photons=_CAP, max_input_photons=_MAX
        )
    assert [op.fetched for op in ops] == [[txid]] * 3
    assert [op.asked for op in ops] == [[], [], []]
