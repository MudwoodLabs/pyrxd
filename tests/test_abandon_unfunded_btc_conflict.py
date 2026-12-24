"""A BTC record whose funding transaction can never confirm ends by ``abandon_unfunded`` (#983).

The record holds the signed funding bytes (``pending_btc_funding_tx``), written before the broadcast.
They can never confirm once one of their inputs is spent, buried, by another transaction; until then
``abandon_unfunded`` refuses, as it did for every such record before #983. The proof is read from the
BTC leg's sources (:func:`pyrxd.btc_wallet.disposition.read_btc_funding_conflict`): a quorum must name
one conflicting spender, none may name the funding transaction or hold its input unspent, and the
spender must not pay the HTLC (a replacement that does funds the swap).

The transactions are real signed BTC transactions; the chain is a small fake of who spends what, how
deep, and in which block, read by sources that can lie.
"""

from __future__ import annotations

import dataclasses
import os

import pytest

from pyrxd.btc_wallet import taproot as t
from pyrxd.btc_wallet.disposition import read_btc_funding_conflict
from pyrxd.btc_wallet.htlc_leg import htlc_for_terms
from pyrxd.btc_wallet.keys import generate_keypair
from pyrxd.btc_wallet.payment import BtcUtxo, build_payment_tx
from pyrxd.gravity.record_sink import JsonFileRecordSink
from pyrxd.gravity.swap_state import AbortReason, RecordRole, SwapRecord, SwapState
from pyrxd.security.errors import NetworkError, ValidationError
from tests._source_hosts import distinct_host
from tests.test_abandon_unfunded import _setup
from tests.test_swap_coordinator import _terms

BURIAL = 6  # _eth_finality_policy's btc_claim_reorg_depth, in BTC blocks
HEAD = 500


class _Chain:
    """Who spends each outpoint, at what height, in which block; and every transaction's bytes."""

    def __init__(self) -> None:
        self.spender: dict[bytes, str] = {}  # prevout -> txid (mined or in the mempool)
        self.height: dict[str, int] = {}  # txid -> height, mined only
        self.raws: dict[str, bytes] = {}

    def add(self, raw: bytes, *, height: int | None) -> str:
        txid = t.btc_txid_from_raw(raw)
        self.raws[txid] = raw
        for prevout in t.btc_input_outpoints_from_raw(raw):
            self.spender[prevout] = txid
        if height is not None:
            self.height[txid] = height
        return txid


class _Source:
    """One source's view; honest unless told otherwise."""

    def __init__(
        self, chain: _Chain, *, forge: bytes | None = None, hide: bool = False, depth=None, down=False, no_spends=False
    ):
        self.chain, self.forge, self.hide, self.depth, self.down = chain, forge, hide, depth, down
        self.no_spends = no_spends  # the spender read fails (a rate limit), the depth reads answer
        self.source_key = distinct_host()

    def _up(self) -> None:
        if self.down:
            raise NetworkError("connection refused")

    async def outpoint_spender(self, txid: str, vout: int):
        self._up()
        if self.no_spends:
            raise NetworkError("outspend: 429 Too Many Requests")
        if self.forge is not None:
            return self.forge
        if self.hide:
            return None
        spender = self.chain.spender.get(t.BtcOutpoint(txid=txid, vout=vout).prevout_bytes())
        return None if spender is None else self.chain.raws[spender]

    async def confirmations(self, txid: str) -> int:
        self._up()
        if txid not in self.chain.raws:
            raise NetworkError("not found")
        if self.depth is not None:
            return self.depth
        h = self.chain.height.get(txid)
        return 0 if h is None else HEAD - h + 1

    async def tx_block(self, txid: str):
        self._up()
        h = self.chain.height.get(txid)
        return None if h is None else (h, f"{h:064x}")


class _Panel:
    def __init__(self, sources, quorum=2) -> None:
        self.sources, self.quorum = tuple(sources), quorum

    def panel(self):
        return self.sources, self.quorum


class _BtcLeg:
    def __init__(self, reader, network="bc") -> None:
        self.funding_reader, self.network = reader, network


def _spend(utxo: BtcUtxo, kp, *, to_hash: bytes, amount: int, fee: int = 1_000) -> bytes:
    return bytes.fromhex(
        build_payment_tx(kp, utxo, to_hash=to_hash, to_type="p2tr", amount_sats=amount, fee_sats=fee).tx_hex
    )


def _world(*, conflict_height: int | None = HEAD - 20, conflict_pays_htlc: bool = False, funding_height=None):
    """The record's funding transaction, and (unless *conflict_height* is ``False``) another
    transaction spending its input."""
    terms = _terms()
    htlc = htlc_for_terms(terms, network="bcrt")
    kp = generate_keypair("bcrt")
    utxo = BtcUtxo(txid=os.urandom(32).hex(), vout=0, value=terms.btc_sats * 3)
    funding = _spend(utxo, kp, to_hash=htlc.output_key, amount=terms.btc_sats)
    chain = _Chain()
    if funding_height is not None:
        chain.add(funding, height=funding_height)
    elif conflict_height is not False:
        to = htlc.output_key if conflict_pays_htlc else os.urandom(32)
        chain.add(_spend(utxo, kp, to_hash=to, amount=terms.btc_sats, fee=2_000), height=conflict_height)
    return terms, htlc, funding, chain, kp, utxo


async def _coord(tmp_path, terms, funding, sources, *, quorum=2, network="bc"):
    coord, _c, _leg = _setup(contract=False)
    coord.record = SwapRecord(
        state=SwapState.NEGOTIATED, terms=terms, role=RecordRole.TAKER, pending_btc_funding_tx=funding.hex()
    )
    assert coord.seen_store.reserve(terms.hashlock)
    coord.counter_leg = _BtcLeg(_Panel(sources, quorum), network)
    sink = JsonFileRecordSink(tmp_path / "swap.json")
    await sink(coord.record)
    coord._persist = sink
    return coord, sink


# --------------------------------------------------------------------------- accepted


async def test_a_funding_whose_input_is_spent_deep_by_another_tx_is_abandoned(tmp_path):
    terms, _h, funding, chain, _kp, _u = _world()
    coord, sink = await _coord(tmp_path, terms, funding, [_Source(chain) for _ in range(3)])
    rec = await coord.abandon_unfunded()
    assert rec.state is SwapState.ABORTED and rec.abort_reason is AbortReason.TAKER_NEVER_FUNDS
    assert sink.load_record() == rec
    assert coord.seen_store.reserve(terms.hashlock) is False  # H stays reserved


async def test_one_source_down_of_three_still_proves_it(tmp_path):
    terms, _h, funding, chain, _kp, _u = _world()
    coord, _s = await _coord(tmp_path, terms, funding, [_Source(chain), _Source(chain), _Source(chain, down=True)])
    assert (await coord.abandon_unfunded()).state is SwapState.ABORTED


async def test_one_source_on_regtest_may_decide(tmp_path):
    terms, _h, funding, chain, _kp, _u = _world()
    coord, _s = await _coord(tmp_path, terms, funding, [_Source(chain)], quorum=1, network="bcrt")
    assert (await coord.abandon_unfunded()).state is SwapState.ABORTED


# --------------------------------------------------------------------------- refused, nothing recorded


async def _refused(coord, sink, exc=ValidationError, match=None):
    before, on_disk = coord.record, sink.load_record()
    with pytest.raises(exc, match=match):
        await coord.abandon_unfunded()
    assert coord.record == before and sink.load_record() == on_disk
    assert on_disk.state is SwapState.NEGOTIATED


async def test_HONEST_a_funding_no_source_has_seen_is_refused(tmp_path):
    """Absence is not evidence: the bytes may sit in a mempool no source reads."""
    terms, _h, funding, chain, _kp, _u = _world(conflict_height=False)
    coord, sink = await _coord(tmp_path, terms, funding, [_Source(chain) for _ in range(3)])
    await _refused(coord, sink, match="unspent, so the funding transaction can still confirm")


async def test_HONEST_a_mined_funding_is_refused(tmp_path):
    terms, _h, funding, chain, _kp, _u = _world(funding_height=HEAD - 30)
    coord, sink = await _coord(tmp_path, terms, funding, [_Source(chain) for _ in range(3)])
    await _refused(coord, sink, match="reports the funding transaction")


async def test_a_funding_in_a_mempool_is_refused(tmp_path):
    terms, _h, funding, chain, _kp, _u = _world(conflict_height=False)
    chain.add(funding, height=None)
    coord, sink = await _coord(tmp_path, terms, funding, [_Source(chain) for _ in range(3)])
    await _refused(coord, sink, match="names the funding transaction .* as the spender")


async def test_a_conflict_not_yet_buried_is_refused(tmp_path):
    terms, _h, funding, chain, _kp, _u = _world(conflict_height=HEAD - BURIAL + 2)  # BURIAL - 1 deep
    coord, sink = await _coord(tmp_path, terms, funding, [_Source(chain) for _ in range(3)])
    await _refused(coord, sink, match=f"depth {BURIAL - 1} of {BURIAL}")


async def test_a_conflict_in_the_mempool_is_refused(tmp_path):
    terms, _h, funding, chain, _kp, _u = _world(conflict_height=None)
    coord, sink = await _coord(tmp_path, terms, funding, [_Source(chain) for _ in range(3)])
    await _refused(coord, sink, match="depth 0 of")


async def test_a_replacement_that_pays_the_htlc_is_refused(tmp_path):
    """A fee bump of the funding pays the HTLC too: the swap is funded, by the replacement."""
    terms, _h, funding, chain, _kp, _u = _world(conflict_pays_htlc=True)
    coord, sink = await _coord(tmp_path, terms, funding, [_Source(chain) for _ in range(3)])
    await _refused(coord, sink, match="it pays the HTLC")


@pytest.mark.parametrize("index", [0, 2])
async def test_one_lying_source_cannot_prove_a_decoy(tmp_path, index):
    """ADD: one source serves a buried decoy spender of the input, the others see the input unspent."""
    terms, _h, funding, chain, kp, utxo = _world(conflict_height=False)
    decoy = _spend(utxo, kp, to_hash=os.urandom(32), amount=terms.btc_sats, fee=3_000)
    decoy_chain = _Chain()
    decoy_chain.add(decoy, height=HEAD - 50)
    sources = [_Source(chain) for _ in range(3)]
    sources[index] = _Source(decoy_chain)
    coord, sink = await _coord(tmp_path, terms, funding, sources)
    await _refused(coord, sink, match="unspent")


async def test_a_lying_primary_that_adds_a_decoy_and_hides_the_funding_is_refused(tmp_path):
    """ADD and HIDE at index 0: the funding is in the honest sources' mempools; the primary serves a
    buried decoy, and a second source is down, so the decoy has no rival in what answered."""
    terms, _h, funding, chain, kp, utxo = _world(conflict_height=False)
    chain.add(funding, height=None)
    decoy = _spend(utxo, kp, to_hash=os.urandom(32), amount=terms.btc_sats, fee=3_000)
    decoy_chain = _Chain()
    decoy_chain.add(decoy, height=HEAD - 50)
    sources = [_Source(decoy_chain), _Source(chain), _Source(chain, down=True)]
    coord, sink = await _coord(tmp_path, terms, funding, sources)
    await _refused(coord, sink, match="names the funding transaction")


async def test_a_conflict_one_source_names_is_not_proven_by_the_others_depth(tmp_path):
    """Only one source answers the spender read; the others vouch for its depth, which is not a
    nomination."""
    terms, _h, funding, chain, _kp, _u = _world()
    sources = [_Source(chain), _Source(chain, no_spends=True), _Source(chain, no_spends=True)]
    coord, sink = await _coord(tmp_path, terms, funding, sources)
    await _refused(coord, sink, match="named by 1 source")


async def test_two_sources_naming_a_decoy_with_one_down_still_need_the_block(tmp_path):
    """The quorum names the conflict but none places it in a block: not buried."""
    terms, _h, funding, chain, _kp, _u = _world(conflict_height=None)
    sources = [_Source(chain, depth=100), _Source(chain, depth=100), _Source(chain)]
    coord, sink = await _coord(tmp_path, terms, funding, sources)
    await _refused(coord, sink, match="in no block")


async def test_one_source_on_a_network_that_carries_value_is_refused(tmp_path):
    terms, _h, funding, chain, _kp, _u = _world()
    coord, sink = await _coord(tmp_path, terms, funding, [_Source(chain)], quorum=1, network="bc")
    await _refused(coord, sink, exc=NetworkError, match="one source")


async def test_a_leg_that_cannot_read_is_refused(tmp_path):
    terms, _h, funding, chain, _kp, _u = _world()
    coord, sink = await _coord(tmp_path, terms, funding, [_Source(chain) for _ in range(3)])
    coord.counter_leg = object()
    await _refused(coord, sink, match="cannot read its inputs")


async def test_bytes_that_do_not_pay_the_htlc_are_refused(tmp_path):
    terms, _h, _funding, chain, kp, utxo = _world()
    other = _spend(utxo, kp, to_hash=os.urandom(32), amount=terms.btc_sats, fee=1_500)
    coord, sink = await _coord(tmp_path, terms, other, [_Source(chain) for _ in range(3)])
    await _refused(coord, sink, match="does not pay this swap's HTLC")


# --------------------------------------------------------------------------- the reader alone


async def test_the_reader_names_the_conflict_and_its_depth():
    _t, htlc, funding, chain, _kp, _u = _world()
    got = await read_btc_funding_conflict(
        [_Source(chain) for _ in range(3)], funding, htlc_scriptpubkey=htlc.scriptpubkey, burial_blocks=BURIAL, quorum=2
    )
    assert got.proven and got.confirmations == 21 and got.block == (HEAD - 20, f"{HEAD - 20:064x}")
    assert got.conflicting_txid != got.funding_txid == t.btc_txid_from_raw(funding)
    assert not got.single_source


async def test_the_reader_refuses_two_readers_of_one_source():
    _t, htlc, funding, chain, _kp, _u = _world()
    a, b = _Source(chain), _Source(chain)
    b.source_key = a.source_key
    with pytest.raises(ValidationError):
        await read_btc_funding_conflict(
            [a, b], funding, htlc_scriptpubkey=htlc.scriptpubkey, burial_blocks=BURIAL, quorum=2
        )


def test_the_shipped_readers_have_the_three_reads():
    from pyrxd.network.bitcoin import BitcoinCoreFundingReader, MempoolSpaceFundingReader

    for cls in (MempoolSpaceFundingReader, BitcoinCoreFundingReader):
        for name in ("outpoint_spender", "confirmations", "tx_block"):
            assert callable(getattr(cls, name)), (cls, name)
    assert dataclasses.is_dataclass(SwapRecord)
