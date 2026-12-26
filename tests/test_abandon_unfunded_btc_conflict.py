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
    await _refused(coord, sink, match="can still confirm: .* hold\\(s\\) it unspent")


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
    await _refused(coord, sink, exc=NetworkError, match="named by 1 source")


async def test_a_conflict_two_sources_call_deep_but_none_places_in_a_block_is_refused(tmp_path):
    """The quorum names the conflict and reports it deep, but no source places it in a block: not buried."""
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


# --------------------------------------------------------------------------- review of #1058


def _raw_tx(inputs: list[bytes], outputs: list[tuple[int, bytes]]) -> bytes:
    """A legacy-serialised transaction spending *inputs* (36-byte prevouts) to *outputs*; unsigned,
    which is all the conflict read parses."""
    body = (2).to_bytes(4, "little") + bytes([len(inputs)])
    for prevout in inputs:
        body += prevout + b"\x00" + (0xFFFFFFFD).to_bytes(4, "little")
    body += bytes([len(outputs)])
    for value, spk in outputs:
        body += value.to_bytes(8, "little") + bytes([len(spk)]) + spk
    return body + (0).to_bytes(4, "little")


@pytest.mark.parametrize("spent_first", [True, False], ids=["spent-input-first", "spent-input-second"])
async def test_one_input_spent_by_another_tx_proves_it_whatever_the_input_order(tmp_path, spent_first):
    """A transaction confirms with all of its inputs or not at all, so one input spent elsewhere is
    enough, wherever it sits (review of #1058, finding 4)."""
    terms = _terms()
    htlc = htlc_for_terms(terms, network="bcrt")
    a, b = (t.BtcOutpoint(txid=os.urandom(32).hex(), vout=0).prevout_bytes() for _ in range(2))
    spent, unspent = (a, b) if spent_first else (b, a)
    funding = _raw_tx([a, b], [(terms.btc_sats, htlc.scriptpubkey)])
    chain = _Chain()
    chain.add(_raw_tx([spent], [(5_000, b"\x00\x14" + b"\x66" * 20)]), height=HEAD - 20)
    assert unspent not in chain.spender
    coord, sink = await _coord(tmp_path, terms, funding, [_Source(chain) for _ in range(3)])
    assert (await coord.abandon_unfunded()).state is SwapState.ABORTED
    assert sink.load_record().state is SwapState.ABORTED


async def test_every_source_down_is_a_retryable_network_error_naming_the_causes(tmp_path):
    terms, _h, funding, chain, _kp, _u = _world()
    coord, sink = await _coord(tmp_path, terms, funding, [_Source(chain, down=True) for _ in range(3)])
    await _refused(coord, sink, exc=NetworkError, match="connection refused.*retry once the sources answer")


async def test_a_conflict_buried_less_than_six_is_refused_whatever_the_policy_says(tmp_path):
    """``btc_claim_reorg_depth`` may be 2; ending the record needs at least six (review of #1058, 7)."""
    import dataclasses

    terms, _h, funding, chain, _kp, _u = _world(conflict_height=HEAD - 3)  # 4 deep
    coord, sink = await _coord(tmp_path, terms, funding, [_Source(chain) for _ in range(3)])
    coord.config = dataclasses.replace(
        coord.config,
        margin_policy=dataclasses.replace(
            coord.config.margin_policy, btc_claim_reorg_depth=t.Timelock(2, t.TimeUnit.BLOCKS)
        ),
    )
    await _refused(coord, sink, match="depth 4 of 6")


async def test_sources_naming_two_different_spenders_are_refused(tmp_path):
    terms, _h, funding, chain, kp, utxo = _world()
    other = _Chain()
    other.add(_spend(utxo, kp, to_hash=os.urandom(32), amount=terms.btc_sats, fee=4_000), height=HEAD - 30)
    sources = [_Source(chain), _Source(chain), _Source(other)]
    coord, sink = await _coord(tmp_path, terms, funding, sources)
    await _refused(coord, sink, match="2 different spenders")


async def test_an_input_two_sources_hold_unspent_is_refused_without_a_retry_whatever_the_third_says(tmp_path):
    """One "unspent" already blocks the proof, so the down source cannot change the answer: a refusal,
    not a retryable NetworkError (re-review of #1058, N3)."""
    terms, _h, funding, chain, _kp, _u = _world(conflict_height=False)
    sources = [_Source(chain), _Source(chain), _Source(chain, down=True)]
    coord, sink = await _coord(tmp_path, terms, funding, sources)
    await _refused(coord, sink, exc=ValidationError, match="hold.s. it unspent")


async def test_one_unspent_answer_with_two_sources_down_is_refused_without_a_retry(tmp_path):
    """A one-input fund: one source holds the input unspent and two are down. That "unspent" already
    blocks the proof, so a refusal, not "retry once the sources answer" (re-review 4 of #1058, finding 3)."""
    terms, _h, funding, chain, _kp, _u = _world(conflict_height=False)
    sources = [_Source(chain), _Source(chain, down=True), _Source(chain, down=True)]
    coord, sink = await _coord(tmp_path, terms, funding, sources)
    await _refused(coord, sink, exc=ValidationError, match="hold.s. it unspent")


class _NoDepth(_Source):
    """Names spenders, but every depth and block read fails."""

    async def confirmations(self, txid: str) -> int:
        raise NetworkError("tx status: 503")

    async def tx_block(self, txid: str):
        raise NetworkError("tx block: 503")


async def test_a_spender_whose_depth_no_source_answers_is_a_retryable_network_error(tmp_path):
    """Every source names the conflict but no depth or block read answers: a retry may prove it, so a
    NetworkError naming the causes, not "it can still confirm" (re-review of #1058, finding 6)."""
    terms, _h, funding, chain, _kp, _u = _world()
    coord, sink = await _coord(tmp_path, terms, funding, [_NoDepth(chain) for _ in range(3)])
    await _refused(coord, sink, exc=NetworkError, match="tx status: 503.*retry once the sources answer")


@pytest.mark.parametrize("order", ["ab", "ba", "cab"])
async def test_an_input_spent_by_a_tx_paying_the_htlc_refuses_whatever_the_input_order(tmp_path, order):
    """Input a is spent elsewhere, input b by a transaction that pays the HTLC, so the swap may be
    funded: every input is read before a proof is accepted (re-review of #1058, N4)."""
    terms = _terms()
    htlc = htlc_for_terms(terms, network="bcrt")
    ins = {k: t.BtcOutpoint(txid=os.urandom(32).hex(), vout=0).prevout_bytes() for k in "abc"}
    funding = _raw_tx([ins[k] for k in order], [(terms.btc_sats, htlc.scriptpubkey)])
    chain = _Chain()
    chain.add(_raw_tx([ins["a"]], [(5_000, b"\x00\x14" + b"\x66" * 20)]), height=HEAD - 20)
    chain.add(_raw_tx([ins["b"]], [(terms.btc_sats, htlc.scriptpubkey)]), height=HEAD - 20)
    coord, sink = await _coord(tmp_path, terms, funding, [_Source(chain) for _ in range(3)])
    await _refused(coord, sink, match="pays the HTLC")


class _OneDepthFails(_Source):
    async def confirmations(self, txid: str) -> int:
        if txid in self.chain.height:
            raise NetworkError("tx status: 503")
        return await super().confirmations(txid)


async def test_a_shallow_conflict_with_one_depth_read_failing_is_refused_without_a_retry(tmp_path):
    """Two good reads already hold the conflict 2 deep, short of the burial: the failed read cannot
    change that, so a refusal and not "retry once the sources answer" (re-review 2 of #1058, N3)."""
    terms, _h, funding, chain, _kp, _u = _world(conflict_height=HEAD - 1)
    sources = [_Source(chain), _Source(chain), _OneDepthFails(chain)]
    coord, sink = await _coord(tmp_path, terms, funding, sources)
    await _refused(coord, sink, exc=ValidationError, match="depth 2 of 6")


class _FailsFor(_Source):
    def __init__(self, chain, prevout: bytes) -> None:
        super().__init__(chain)
        self.prevout = prevout

    async def outpoint_spender(self, txid: str, vout: int):
        if t.BtcOutpoint(txid=txid, vout=vout).prevout_bytes() == self.prevout:
            raise NetworkError("outspend: 503")
        return await super().outpoint_spender(txid, vout)


@pytest.mark.parametrize("order", ["ab", "ba"])
async def test_a_proof_with_another_input_no_source_answered_is_a_retryable_network_error(tmp_path, order):
    """Input a is spent elsewhere; input b, which a transaction paying the HTLC spends, reads on no
    source. A refusal at b is unread, so the proof waits for a retry (re-review 2 of #1058, R4)."""
    terms = _terms()
    htlc = htlc_for_terms(terms, network="bcrt")
    ins = {k: t.BtcOutpoint(txid=os.urandom(32).hex(), vout=0).prevout_bytes() for k in "ab"}
    funding = _raw_tx([ins[k] for k in order], [(terms.btc_sats, htlc.scriptpubkey)])
    chain = _Chain()
    chain.add(_raw_tx([ins["a"]], [(5_000, b"\x00\x14" + b"\x66" * 20)]), height=HEAD - 20)
    chain.add(_raw_tx([ins["b"]], [(terms.btc_sats, htlc.scriptpubkey)]), height=HEAD - 20)
    coord, sink = await _coord(tmp_path, terms, funding, [_FailsFor(chain, ins["b"]) for _ in range(3)])
    await _refused(coord, sink, exc=NetworkError, match="answered for the funding input")


@pytest.mark.parametrize("order", ["ab", "ba"])
async def test_one_unspent_answer_for_another_input_does_not_let_a_proof_through(tmp_path, order):
    """Two sources fail on input b and the third, lagging or lying, holds it unspent: fewer than a quorum
    answered for b, so the proof at a waits for a retry (re-review 3 of #1058, S3)."""
    terms = _terms()
    htlc = htlc_for_terms(terms, network="bcrt")
    ins = {k: t.BtcOutpoint(txid=os.urandom(32).hex(), vout=0).prevout_bytes() for k in "ab"}
    funding = _raw_tx([ins[k] for k in order], [(terms.btc_sats, htlc.scriptpubkey)])
    chain = _Chain()
    chain.add(_raw_tx([ins["a"]], [(5_000, b"\x00\x14" + b"\x66" * 20)]), height=HEAD - 20)
    chain.add(_raw_tx([ins["b"]], [(terms.btc_sats, htlc.scriptpubkey)]), height=HEAD - 20)
    lagging = _Chain()
    lagging.add(_raw_tx([ins["a"]], [(5_000, b"\x00\x14" + b"\x66" * 20)]), height=HEAD - 20)
    lagging.height.update(chain.height)
    lagging.raws.update(chain.raws)
    sources = [_FailsFor(chain, ins["b"]), _FailsFor(chain, ins["b"]), _Source(lagging)]
    coord, sink = await _coord(tmp_path, terms, funding, sources)
    await _refused(coord, sink, exc=NetworkError, match="fewer than 2 source.s. answered for the funding input")


class _OtherBlock(_Source):
    async def tx_block(self, txid: str):
        h = self.chain.height.get(txid)
        return None if h is None else (h, "ff" * 32)


async def test_sources_placing_the_conflict_in_different_blocks_are_refused(tmp_path):
    terms, _h, funding, chain, _kp, _u = _world()
    sources = [_Source(chain), _Source(chain), _OtherBlock(chain)]
    coord, sink = await _coord(tmp_path, terms, funding, sources)
    await _refused(coord, sink, match="in no block")


async def test_through_the_shipped_leg_and_quorum_reader(tmp_path):
    """The production path: ``BitcoinTaprootLeg`` over ``MultiSourceBtcFundingReader``, whose ``panel()``
    hands the conflict read each source and the quorum."""
    from pyrxd.btc_wallet.htlc_leg import BitcoinTaprootLeg
    from pyrxd.network.bitcoin import MultiSourceBtcFundingReader

    terms, _h, funding, chain, kp, utxo = _world()

    class _Broadcaster:
        async def broadcast(self, raw_tx: bytes) -> str:
            raise AssertionError("abandon_unfunded must broadcast nothing")

    class _Readable(_Source):
        async def read_output_amount_sats(self, txid, vout, *, min_confirmations):
            raise NetworkError("not used")

        async def txid_of(self, raw_tx):
            return t.btc_txid_from_raw(bytes(raw_tx))

    sources = [_Readable(chain) for _ in range(3)]
    leg = BitcoinTaprootLeg(
        network="bcrt",
        taker_keypair=kp,
        funding_utxo=utxo,
        maker_claim_pubkey_xonly=terms.btc_claim_pubkey_xonly,
        broadcaster=_Broadcaster(),
        funding_reader=MultiSourceBtcFundingReader(sources, quorum=2),
        refund_to_scriptpubkey=b"\x00\x14" + b"\x33" * 20,
        claim_to_scriptpubkey=b"\x00\x14" + b"\x44" * 20,
    )
    coord, _sink = await _coord(tmp_path, terms, funding, sources)
    coord.counter_leg = leg
    assert (await coord.abandon_unfunded()).state is SwapState.ABORTED
    # ... and its honest twin over the same leg: the funding in the sources' mempools is refused.
    terms2, _h2, funding2, chain2, _kp2, _u2 = _world(conflict_height=False)
    chain2.add(funding2, height=None)
    (tmp_path / "2").mkdir()
    coord2, sink2 = await _coord(tmp_path / "2", terms2, funding2, [])
    coord2.counter_leg = BitcoinTaprootLeg(
        network="bcrt",
        taker_keypair=kp,
        funding_utxo=utxo,
        maker_claim_pubkey_xonly=terms2.btc_claim_pubkey_xonly,
        broadcaster=_Broadcaster(),
        funding_reader=MultiSourceBtcFundingReader([_Readable(chain2) for _ in range(3)], quorum=2),
        refund_to_scriptpubkey=b"\x00\x14" + b"\x33" * 20,
        claim_to_scriptpubkey=b"\x00\x14" + b"\x44" * 20,
    )
    await _refused(coord2, sink2, match="names the funding transaction")


# --------------------------------------------------------------------------- guards a mutation review found unpinned


async def _read(sources, funding, htlc, *, quorum=2, burial=BURIAL):
    return await read_btc_funding_conflict(
        sources, funding, htlc_scriptpubkey=htlc.scriptpubkey, burial_blocks=burial, quorum=quorum
    )


def _with_reorg_depth(coord, blocks: int) -> None:
    coord.config = dataclasses.replace(
        coord.config,
        margin_policy=dataclasses.replace(
            coord.config.margin_policy, btc_claim_reorg_depth=t.Timelock(blocks, t.TimeUnit.BLOCKS)
        ),
    )


@pytest.mark.parametrize("liar", [0, 2])
async def test_one_source_reporting_the_conflict_deep_does_not_bury_it(tmp_path, liar):
    """The conflict's depth is the vouch-th deepest answer: one source that reports it 100 deep, at index
    0 or last, while the others see it 1 deep, does not bury it (Mythos review of #1058, D19)."""
    terms, _h, funding, chain, _kp, _u = _world(conflict_height=HEAD)  # 1 deep
    sources = [_Source(chain) for _ in range(3)]
    sources[liar] = _Source(chain, depth=100)
    coord, sink = await _coord(tmp_path, terms, funding, sources)
    await _refused(coord, sink, match=f"depth 1 of {BURIAL}")


@pytest.mark.parametrize("depth,accepted", [(8, False), (12, True)])
async def test_a_policy_reorg_depth_above_six_is_the_burial(tmp_path, depth, accepted):
    """``btc_claim_reorg_depth`` above the floor of six is honoured: at 12, a conflict 8 deep is refused and
    one 12 deep ends the record (Mythos review of #1058, S11)."""
    terms, _h, funding, chain, _kp, _u = _world(conflict_height=HEAD - depth + 1)
    coord, sink = await _coord(tmp_path, terms, funding, [_Source(chain) for _ in range(3)])
    _with_reorg_depth(coord, 12)
    if accepted:
        assert (await coord.abandon_unfunded()).state is SwapState.ABORTED
    else:
        await _refused(coord, sink, match=f"depth {depth} of 12")


class _FundingOneDeep(_Source):
    def __init__(self, chain: _Chain, funding_txid: str) -> None:
        super().__init__(chain)
        self.funding_txid = funding_txid

    async def confirmations(self, txid: str) -> int:
        if txid == self.funding_txid:
            return 1
        return await super().confirmations(txid)


@pytest.mark.parametrize("index", [0, 2])
async def test_one_source_seeing_the_funding_one_deep_keeps_the_refusal(tmp_path, index):
    """A funding transaction one source reports exactly 1 deep is mined, whatever buried conflict the
    others show (Mythos review of #1058, D01). Honest twin:
    ``test_a_funding_whose_input_is_spent_deep_by_another_tx_is_abandoned``."""
    terms, _h, funding, chain, _kp, _u = _world()
    sources = [_Source(chain) for _ in range(3)]
    sources[index] = _FundingOneDeep(chain, t.btc_txid_from_raw(funding))
    coord, sink = await _coord(tmp_path, terms, funding, sources)
    await _refused(coord, sink, match="reports the funding transaction .* 1 deep")


@pytest.mark.parametrize("depth,proven", [(BURIAL, True), (BURIAL - 1, False)])
async def test_a_conflict_exactly_the_burial_deep_is_enough(depth, proven):
    """``burial_blocks`` deep proves it; one block less does not (Mythos review of #1058, D14)."""
    _t, htlc, funding, chain, _kp, _u = _world(conflict_height=HEAD - depth + 1)
    got = await _read([_Source(chain) for _ in range(3)], funding, htlc)
    assert got.proven is proven, got.reason


class _NoBlock(_Source):
    """Answers depths; its block read fails, or says "in no block"."""

    def __init__(self, chain: _Chain, *, fails: bool) -> None:
        super().__init__(chain)
        self.fails = fails

    async def tx_block(self, txid: str):
        if self.fails:
            raise NetworkError("tx block: 503")
        return None


@pytest.mark.parametrize("fails", [True, False], ids=["block-read-fails", "says-no-block"])
async def test_one_source_placing_the_conflict_in_a_block_is_not_enough(tmp_path, fails):
    """The conflict's block must be placed by as many sources as vouch for its depth, not by one (Mythos
    review of #1058, D18). Honest twin: ``test_a_funding_whose_input_is_spent_deep_by_another_tx_is_abandoned``."""
    terms, _h, funding, chain, _kp, _u = _world()
    sources = [_Source(chain), _NoBlock(chain, fails=fails), _NoBlock(chain, fails=fails)]
    coord, sink = await _coord(tmp_path, terms, funding, sources)
    await _refused(coord, sink, exc=NetworkError if fails else ValidationError, match="in no block")


@pytest.mark.parametrize("answering,proven", [(1, False), (2, True)])
async def test_quorum_one_of_three_still_needs_a_majority(answering, proven):
    """vouch is max(quorum, n//2+1): at quorum 1 of 3 one answering source proves nothing, two do
    (Mythos review of #1058, D03)."""
    _t, htlc, funding, chain, _kp, _u = _world()
    sources = [_Source(chain, down=i >= answering) for i in range(3)]
    got = await _read(sources, funding, htlc, quorum=1)
    assert got.proven is proven, got.reason


@pytest.mark.parametrize("answering,proven", [(2, False), (3, True)])
async def test_quorum_three_of_three_needs_all_three(answering, proven):
    """vouch is max(quorum, n//2+1): at quorum 3 of 3 a majority is not enough (Mythos review of #1058, D04)."""
    _t, htlc, funding, chain, _kp, _u = _world()
    sources = [_Source(chain, down=i >= answering) for i in range(3)]
    got = await _read(sources, funding, htlc, quorum=3)
    assert got.proven is proven, got.reason


async def test_a_served_spender_that_does_not_spend_the_input_proves_nothing(tmp_path):
    """Two sources serve a buried transaction that spends some other output: it is not a conflict, and the
    failure says so (Mythos review of #1058, D07). Honest twin:
    ``test_a_funding_whose_input_is_spent_deep_by_another_tx_is_abandoned``."""
    terms, _h, funding, chain, kp, utxo = _world(conflict_height=False)
    elsewhere = BtcUtxo(txid=os.urandom(32).hex(), vout=0, value=utxo.value)
    unrelated = _spend(elsewhere, kp, to_hash=os.urandom(32), amount=terms.btc_sats)
    chain.add(unrelated, height=HEAD - 50)
    sources = [_Source(chain, forge=unrelated), _Source(chain, forge=unrelated), _Source(chain, down=True)]
    coord, sink = await _coord(tmp_path, terms, funding, sources)
    await _refused(coord, sink, exc=NetworkError, match="does not spend")


@pytest.mark.parametrize("quorum", [0, 4])
async def test_a_quorum_outside_the_sources_is_refused(quorum):
    """A quorum outside 1..n is refused (Mythos review of #1058, D33). Honest twins: quorum 1 and 3 of 3,
    ``test_quorum_one_of_three_still_needs_a_majority`` and ``test_quorum_three_of_three_needs_all_three``."""
    _t, htlc, funding, chain, _kp, _u = _world()
    with pytest.raises(ValidationError, match="quorum must be an int in 1..3"):
        await _read([_Source(chain) for _ in range(3)], funding, htlc, quorum=quorum)


class _NoBlockRead(_Source):
    """Answers depths; its block read fails."""

    async def tx_block(self, txid: str):
        raise NetworkError("tx block: 503")


@pytest.mark.parametrize("failing", [0, 2])
async def test_sources_that_disagree_on_the_block_are_refused_without_a_retry(tmp_path, failing):
    """Every source that places the conflict in a block must place it in the same one. Two that already
    disagree cannot be reconciled by the third's failed block read, so this is a refusal and not "retry
    once the sources answer"."""
    terms, _h, funding, chain, _kp, _u = _world()
    sources = [_Source(chain), _OtherBlock(chain)]
    sources.insert(failing, _NoBlockRead(chain))
    coord, sink = await _coord(tmp_path, terms, funding, sources)
    with pytest.raises(Exception) as caught:
        await coord.abandon_unfunded()
    assert type(caught.value) is ValidationError, repr(caught.value)
    assert "in no block" in str(caught.value)
    assert sink.load_record().state is SwapState.NEGOTIATED


async def test_HONEST_one_failed_block_read_beside_two_that_agree_still_proves_it(tmp_path):
    terms, _h, funding, chain, _kp, _u = _world()
    sources = [_NoBlockRead(chain), _Source(chain), _Source(chain)]
    coord, _sink = await _coord(tmp_path, terms, funding, sources)
    assert (await coord.abandon_unfunded()).state is SwapState.ABORTED


class _NoDepthRead(_Source):
    """Fails the depth read of the conflicting spender only; places it in its block."""

    def __init__(self, chain: _Chain, funding_txid: str) -> None:
        super().__init__(chain)
        self.funding_txid = funding_txid

    async def confirmations(self, txid: str) -> int:
        if txid != self.funding_txid:
            raise NetworkError("tx status: 503")
        return await super().confirmations(txid)


async def test_a_failed_depth_read_is_reported_as_unread_never_as_depth_0():
    _t, htlc, funding, chain, _kp, _u = _world()
    txid = t.btc_txid_from_raw(funding)
    sources = [_Source(chain), _NoDepthRead(chain, txid), _NoDepthRead(chain, txid)]
    got = await _read(sources, funding, htlc)
    assert not got.proven and got.retryable, got.reason
    assert "depth unread" in got.reason and "depth 0 of" not in got.reason, got.reason


@pytest.mark.parametrize("leg", [_BtcLeg(None), type("_NoReaderLeg", (), {"network": "bc"})()], ids=["none", "absent"])
async def test_a_leg_with_no_reader_is_refused_up_front_and_not_as_a_retry(tmp_path, leg):
    """A leg that names its network but has no funding reader can never answer, so retrying cannot help."""
    terms, _h, funding, chain, _kp, _u = _world()
    coord, sink = await _coord(tmp_path, terms, funding, [_Source(chain) for _ in range(3)])
    coord.counter_leg = leg
    before = coord.record
    with pytest.raises(Exception) as caught:
        await coord.abandon_unfunded()
    assert type(caught.value) is ValidationError, repr(caught.value)
    assert "cannot read its inputs" in str(caught.value)
    assert coord.record == before and sink.load_record().state is SwapState.NEGOTIATED


@pytest.mark.parametrize("order", ["ab", "ba"])
async def test_the_success_warning_names_the_first_input_that_proved_it(tmp_path, caplog, order):
    """Later inputs are read only for the refusals, so one that would also prove the conflict does not
    replace the proof."""
    terms = _terms()
    htlc = htlc_for_terms(terms, network="bcrt")
    ins = {k: t.BtcOutpoint(txid=os.urandom(32).hex(), vout=0) for k in "ab"}
    funding = _raw_tx([ins[k].prevout_bytes() for k in order], [(terms.btc_sats, htlc.scriptpubkey)])
    chain = _Chain()
    for k in "ab":
        chain.add(_raw_tx([ins[k].prevout_bytes()], [(5_000, b"\x00\x14" + b"\x66" * 20)]), height=HEAD - 20)
    coord, _sink = await _coord(tmp_path, terms, funding, [_Source(chain) for _ in range(3)])
    with caplog.at_level("WARNING", logger="pyrxd.gravity.swap_coordinator"):
        assert (await coord.abandon_unfunded()).state is SwapState.ABORTED
    (said,) = [r.getMessage() for r in caplog.records if "can never confirm" in r.getMessage()]
    first, later = (f"funding input {ins[k].txid}:0" for k in order)
    assert first in said and later not in said, said
