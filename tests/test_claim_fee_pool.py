"""``load_claim_fee_pool``: the capped claim fee pool built from a fee wallet's UTXOs.

The clients are fakes serving real serialized transactions. Every key is generated.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
from typing import Any

import pytest

import pyrxd.gravity.watch.claim_fee_pool as module
from pyrxd.constants import Network
from pyrxd.gravity.htlc_covenant import build_htlc_covenant_rxd
from pyrxd.gravity.htlc_spend import FeeInput, build_htlc_claim_tx
from pyrxd.gravity.watch.claim_fee_pool import (
    MAX_FEE_TX_BYTES,
    RXD_CLAIM_TX_BYTES,
    default_min_input_photons,
    load_claim_fee_pool,
)
from pyrxd.hash import hash256
from pyrxd.keys import PrivateKey
from pyrxd.network.electrumx import UtxoRecord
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


def _ops(n: int = 3) -> list[_Op]:
    return [_Op(name) for name in ("alpha", "beta", "gamma")[:n]]


def _fund(ops: list[_Op], key: PrivateKey, value: int, **kw: Any) -> str:
    txid, raw = _funding(_spk(key), value)
    for op in ops:
        op.list(txid, value, **kw)
        op.txs[txid] = raw
    return txid


async def _load(ops: list[_Op], key: PrivateKey, **kw: Any):
    args: dict[str, Any] = {"total_cap_photons": _CAP, "max_input_photons": _MAX}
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


# --------------------------------------------------------------------------- lying operators


def _invent(op: _Op, key: PrivateKey, value: int) -> str:
    """One operator lists an output that only it knows, with a raw transaction that proves it."""
    return _fund([op], key, value)


@_LIAR_AT
async def test_an_output_only_one_operator_lists_comes_last(at: int, caplog: pytest.LogCaptureFixture) -> None:
    ops, key = _ops(), _key()
    real = _fund(ops, key, _FLOOR * 2)
    false = _invent(ops[at], key, _FLOOR)
    assert [i.txid for i in _drain(await _load(ops, key))] == [real, false]
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert warnings == [
        "claim fee pool: 1 input(s) are listed confirmed, at that value, by only one operator; "
        "they are dispensed as a fallback"
    ]


async def test_no_fallback_warning_when_every_output_is_corroborated(caplog: pytest.LogCaptureFixture) -> None:
    ops, key = _ops(2), _key()
    _fund(ops, key, _FLOOR)
    await _load(ops, key)
    assert "only one operator" not in caplog.text


async def test_one_client_has_no_fallback(caplog: pytest.LogCaptureFixture) -> None:
    ops, key = _ops(1), _key()
    big = _fund(ops, key, _FLOOR * 2)
    small = _fund(ops, key, _FLOOR)
    assert [i.txid for i in _drain(await _load(ops, key))] == [small, big]
    assert "only one operator" not in caplog.text


@_LIAR_AT
async def test_one_of_two_operators_hiding_everything_does_not_empty_the_pool(at: int) -> None:
    ops, key = _ops(2), _key()
    big = _fund(ops, key, _FLOOR * 2)
    small = _fund(ops, key, _FLOOR)
    ops[at].listing.clear()
    assert [i.txid for i in _drain(await _load(ops, key))] == [small, big]


@_LIAR_AT
async def test_one_of_two_operators_being_down_does_not_empty_the_pool(at: int) -> None:
    ops, key = _ops(2), _key()
    big = _fund(ops, key, _FLOOR * 2)
    small = _fund(ops, key, _FLOOR)
    ops[at].fail = NetworkError("down")
    assert [i.txid for i in _drain(await _load(ops, key))] == [small, big]


@_LIAR_AT
async def test_invented_outputs_do_not_push_the_real_ones_back(at: int) -> None:
    """The liar hides the real outputs too, so those are fallback inputs, listed by one operator."""
    ops, key = _ops(2), _key()
    real = [_fund(ops, key, _FLOOR * 3) for _ in range(2)]
    ops[at].listing.clear()
    invented = {_invent(ops[at], key, _FLOOR) for _ in range(8)}
    order = [i.txid for i in _drain(await _load(ops, key))]
    assert len(order) == 10
    honest = 1 - ops.index(ops[at])
    assert order[honest:4:2] == sorted(real)
    assert {order[1 - honest], order[3 - honest]} <= invented


@_LIAR_AT
async def test_outputs_two_operators_list_come_before_any_fallback(at: int) -> None:
    ops, key = _ops(), _key()
    shared = _fund(ops, key, _FLOOR * 3)
    invented = {_invent(ops[at], key, _FLOOR) for _ in range(3)}
    hidden_by_two = _invent(ops[1], key, _FLOOR * 2)
    order = [i.txid for i in _drain(await _load(ops, key))]
    assert order[0] == shared and set(order[1:]) == invented | {hidden_by_two}


@_LIAR_AT
async def test_an_invented_output_still_has_to_pass_the_proof_and_the_band(at: int) -> None:
    ops, key = _ops(2), _key()
    real = _fund(ops, key, _FLOOR)
    _invent(ops[at], key, _MAX + 1)
    _invent(ops[at], key, _FLOOR - 1)
    ops[at].list(os.urandom(32).hex(), _FLOOR)  # no raw transaction anywhere
    assert [i.txid for i in _drain(await _load(ops, key))] == [real]


@_LIAR_AT
async def test_a_false_listed_value_is_replaced_by_the_value_in_the_bytes(at: int) -> None:
    ops, key = _ops(), _key()
    txid = _fund(ops, key, _FLOOR)
    ops[at].listing[0] = UtxoRecord(tx_hash=txid, tx_pos=0, value=_FLOOR * 2, height=5)
    assert [i.value for i in _drain(await _load(ops, key))] == [_FLOOR]


@_LIAR_AT
async def test_one_of_three_operators_hiding_an_output_does_not_drop_it(at: int) -> None:
    ops, key = _ops(), _key()
    txid = _fund(ops, key, _FLOOR)
    ops[at].listing.clear()
    assert [i.txid for i in _drain(await _load(ops, key))] == [txid]


@_LIAR_AT
async def test_with_two_operators_a_hidden_output_becomes_a_fallback(at: int) -> None:
    ops, key = _ops(2), _key()
    hidden = _fund(ops, key, _FLOOR)
    other = _fund(ops, key, _FLOOR * 2)
    ops[at].listing = [r for r in ops[at].listing if r.tx_hash != hidden]
    assert [i.txid for i in _drain(await _load(ops, key))] == [other, hidden]


@_LIAR_AT
async def test_wrong_bytes_from_one_operator_are_passed_over(at: int) -> None:
    ops, key = _ops(), _key()
    txid = _fund(ops, key, _FLOOR)
    ops[at].txs[txid] = _funding(_spk(key), _FLOOR * 2)[1]
    assert [i.value for i in _drain(await _load(ops, key))] == [_FLOOR]


async def test_bytes_nobody_serves_right_leave_the_output_unused() -> None:
    ops, key = _ops(), _key()
    txid = _fund(ops, key, _FLOOR)
    for op in ops:
        op.txs[txid] = _funding(_spk(key), _FLOOR * 2)[1]
    with pytest.raises(ValidationError, match="does not hash to the txid"):
        await _load(ops, key)


async def test_an_output_paying_another_script_is_not_used() -> None:
    ops, key = _ops(), _key()
    txid, raw = _funding(_spk(_key()), _FLOOR)
    for op in ops:
        op.list(txid, _FLOOR)
        op.txs[txid] = raw
    with pytest.raises(ValidationError, match="not the fee wallet's P2PKH"):
        await _load(ops, key)


async def test_an_output_index_the_transaction_lacks_is_not_used() -> None:
    ops, key = _ops(), _key()
    txid = _fund(ops, key, _FLOOR)
    for op in ops:
        op.listing = [UtxoRecord(tx_hash=txid, tx_pos=3, value=_FLOOR, height=5)]
    with pytest.raises(ValidationError, match="no such output"):
        await _load(ops, key)


async def test_an_unconfirmed_output_is_not_used() -> None:
    ops, key = _ops(), _key()
    pending = _fund(ops, key, _FLOOR, height=0)
    confirmed = _fund(ops, key, _FLOOR * 2)
    assert [i.txid for i in _drain(await _load(ops, key))] == [confirmed]
    assert pending != confirmed


async def test_one_client_is_enough_on_its_own() -> None:
    ops, key = _ops(1), _key()
    txid = _fund(ops, key, _FLOOR)
    assert [i.txid for i in _drain(await _load(ops, key))] == [txid]


async def test_a_failing_operator_is_dropped_and_the_others_still_load() -> None:
    ops, key = _ops(), _key()
    _fund(ops, key, _FLOOR)
    ops[0].fail = NetworkError("down")
    assert len(_drain(await _load(ops, key))) == 1


async def test_one_operator_twice_is_refused() -> None:
    key = _key()
    ops = [_Op("alpha"), _Op("alpha")]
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


async def test_nothing_usable_is_refused_with_what_was_found() -> None:
    ops, key = _ops(), _key()
    with pytest.raises(ValidationError, match=r"3 of 3 operators answered, 0 output\(s\) listed"):
        await _load(ops, key)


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


async def test_a_fallback_above_the_cap_does_not_block_one_that_fits() -> None:
    ops, key = _ops(2), _key()
    _invent(ops[0], key, _FLOOR * 3)
    fits = _invent(ops[1], key, _FLOOR)
    source = await _load(ops, key, total_cap_photons=_FLOOR * 2)
    assert source.remaining_photons == _FLOOR
    assert [i.txid for i in _drain(source)] == [fits]


async def test_an_input_that_no_longer_fits_the_cap_does_not_block_a_later_one() -> None:
    """The head fits the cap, but not what is left of it after the input before."""
    ops, key = _ops(2), _key()
    first = _fund(ops, key, _FLOOR)
    _invent(ops[0], key, _FLOOR * 2)
    later = _invent(ops[1], key, _FLOOR)
    source = await _load(ops, key, total_cap_photons=_FLOOR * 2)
    assert [i.txid for i in _drain(source)] == [first, later]


async def test_no_operator_answering_is_a_network_error() -> None:
    ops, key = _ops(2), _key()
    _fund(ops, key, _FLOOR)
    for op in ops:
        op.fail = NetworkError("down")
    with pytest.raises(NetworkError, match="none of 2 operators answered"):
        await _load(ops, key)


async def test_one_operator_answering_with_nothing_is_not_a_network_error() -> None:
    ops, key = _ops(2), _key()
    ops[0].fail = NetworkError("down")
    with pytest.raises(ValidationError, match=r"1 of 2 operators answered, 0 output\(s\) listed"):
        await _load(ops, key)


async def test_a_balance_above_the_cap_is_warned_about(caplog: pytest.LogCaptureFixture) -> None:
    ops, key = _ops(), _key()
    _fund(ops, key, _FLOOR)
    _fund(ops, key, _FLOOR * 50)  # skipped as oversized, still spendable by the key
    await _load(ops, key, total_cap_photons=_FLOOR * 2)
    assert f"the wallet lists {_FLOOR * 51} photons" in caplog.text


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
        await load_claim_fee_pool(wif=bad, clients=ops, total_cap_photons=_CAP, max_input_photons=_MAX)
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
        ops[at].list(txid, _FLOOR)
        ops[at].txs[txid] = raw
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
    ops, key = [_SlowOp("alpha"), _SlowOp("beta"), _SlowOp("gamma")], _key()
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
        op.list(txid, _FLOOR)
        op.txs[txid] = raw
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
        for vout in range(20):
            op.list(txid, _FLOOR, vout=vout)
    assert sorted((i.txid, i.vout) for i in _drain(await _load(ops, key))) == [(txid, v) for v in range(20)]
    assert [op.fetched for op in ops] == [[txid]] * 3
    assert len(parsed) == 1


async def test_a_coinbase_with_many_outputs_is_read_once(parsed: list[int]) -> None:
    ops, key = _ops(), _key()
    real = _fund(ops, key, _FLOOR * 2)
    txid, raw = _tx([(_spk(key), _FLOOR)] * 800, coinbase=True)
    for op in ops:
        op.txs[txid] = raw
        for vout in range(800):
            op.list(txid, _FLOOR, vout=vout)
    assert [i.txid for i in _drain(await _load(ops, key))] == [real]
    assert all(op.fetched.count(txid) == 1 for op in ops)
    assert len(parsed) == 2


@_LIAR_AT
async def test_each_queue_reads_for_itself(at: int) -> None:
    """One output of the transaction is vouched for and another is one operator's claim."""
    ops, key = _ops(), _key()
    txid, raw = _tx([(_spk(key), _FLOOR)] * 2)
    for op in ops:
        op.txs[txid] = raw
        op.list(txid, _FLOOR, vout=0)
    ops[at].list(txid, _FLOOR, vout=1)
    assert [i.vout for i in _drain(await _load(ops, key))] == [0, 1]
    assert [len(op.fetched) for op in ops] == [2 if op is ops[at] else 1 for op in ops]


@pytest.mark.parametrize("first", ["unserved", "wrong-bytes", "oversized"])
async def test_a_read_without_matching_bytes_is_not_remembered(first: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "_FETCH_CONCURRENCY", 1)  # the second output is asked after the first failed
    ops, key = _ops(1), _key()
    txid, raw = _tx([(_spk(key), _FLOOR)] * 2)
    ops[0].txs[txid] = raw
    for vout in range(2):
        ops[0].list(txid, _FLOOR, vout=vout)
    serve = ops[0].get_transaction

    async def fail_once(asked: str) -> bytes:
        good = await serve(asked)
        if len(ops[0].fetched) > 1:
            return good
        if first == "unserved":
            raise NetworkError("timed out")
        return bytes(100 if first == "wrong-bytes" else MAX_FEE_TX_BYTES + 1)

    ops[0].get_transaction = fail_once  # type: ignore[method-assign]
    assert [i.vout for i in _drain(await _load(ops, key))] == [1]
    assert ops[0].fetched == [txid, txid]


async def test_cancelling_one_worker_leaves_the_shared_read_to_the_others() -> None:
    ops, key = _ops(1), _key()
    txid = _fund(ops, key, _FLOOR)
    release = asyncio.Event()
    serve = ops[0].get_transaction

    async def held(asked: str) -> bytes:
        await release.wait()
        return await serve(asked)

    ops[0].get_transaction = held  # type: ignore[method-assign]
    queue = module._Queue(tuple(ops))
    first, second = (asyncio.ensure_future(module._proven_output(queue, txid, 0, _spk(key))) for _ in range(2))
    for _ in range(5):
        await asyncio.sleep(0)
    first.cancel()
    release.set()
    assert await second == (_FLOOR, "")
    assert first.cancelled() and ops[0].fetched == [txid]


async def test_answers_already_read_let_other_tasks_run() -> None:
    ops, key = _ops(1), _key()
    txid, raw = _tx([(_spk(key), _FLOOR)], coinbase=True)
    ops[0].txs[txid] = raw
    queue = module._Queue(tuple(ops))
    queue.waiting.extend((_FLOOR, txid, vout) for vout in range(500))
    work = asyncio.ensure_future(module._work(queue, _spk(key), _FLOOR, _MAX))
    turns = 0
    while not work.done():
        await asyncio.sleep(0)
        turns += 1
    await work
    assert len(queue.failed) == 500 and turns >= 500, turns
