"""A minority of sources must not set a confirmation depth (0.29.0 release review residual of B-1).

#1019 made :meth:`pyrxd.network.bitcoin.MultiSourceBtcFundingReader.confirmations` take the depth a
majority of the configured sources vouch for, ``max(quorum, n // 2 + 1)``, not the bare quorum. The
BTC counter-leg disposition reader still used the bare quorum: on a 5-source, quorum-2 panel, two
colluding sources reporting a shallow refund 100 deep made it REFUNDED (terminal) against three honest
sources answering 1.
"""

from __future__ import annotations

from pyrxd.btc_wallet.disposition import BtcDispositionKind, read_btc_counter_disposition
from tests._fake_btc_chain import FakeBtcChain, FakeBtcSource

BURIAL = 6
K = BtcDispositionKind


async def _read(chain: FakeBtcChain, sources, *, quorum: int = 2):
    return await read_btc_counter_disposition(
        sources, chain.locator, hashlock=chain.hashlock, burial_blocks=BURIAL, quorum=quorum
    )


async def test_two_colluders_of_five_cannot_bury_a_shallow_refund():
    chain = FakeBtcChain()
    chain.submit(chain.refund_tx())
    chain.mine(1)
    colluders = [FakeBtcSource(chain, lie_depth=100) for _ in range(2)]
    honest = [FakeBtcSource(chain) for _ in range(3)]
    d = await _read(chain, [*colluders, *honest])
    assert d.kind is K.REFUND_PENDING, d.reason
    assert d.refunds_seen[0].confirmations == 1


async def test_two_colluders_of_five_cannot_bury_a_shallow_claim():
    chain = FakeBtcChain()
    chain.submit(chain.claim_tx())
    chain.mine(1)
    colluders = [FakeBtcSource(chain, lie_depth=100) for _ in range(2)]
    d = await _read(chain, [*colluders, *(FakeBtcSource(chain) for _ in range(3))])
    assert d.kind is K.CLAIM_SEEN, d.reason


async def test_a_majority_of_five_buries_a_refund_beside_two_lagging_sources():
    """Honest twin: three of five at the burial depth bury it, whatever two laggards say."""
    chain = FakeBtcChain()
    chain.submit(chain.refund_tx())
    chain.mine(BURIAL)
    d = await _read(
        chain, [*(FakeBtcSource(chain, lag=4) for _ in range(2)), *(FakeBtcSource(chain) for _ in range(3))]
    )
    assert d.kind is K.REFUNDED, d.reason
    assert d.refunds_seen[0].confirmations == BURIAL


async def test_a_quorum_below_a_majority_of_answers_is_not_a_depth():
    """Two of five answering (three down) is the quorum but not a majority of the panel: no depth,
    as :class:`MultiSourceBtcFundingReader` refuses it above dust."""
    chain = FakeBtcChain()
    chain.submit(chain.refund_tx())
    chain.mine(BURIAL)
    d = await _read(
        chain, [*(FakeBtcSource(chain) for _ in range(2)), *(FakeBtcSource(chain, down=True) for _ in range(3))]
    )
    assert d.kind is K.REFUND_PENDING, d.reason
    assert d.refunds_seen[0].confirmations is None


async def test_a_block_placed_by_a_quorum_below_a_majority_is_not_a_placement():
    """Every source answers the depth, but only two of five place the refund in a block: the block,
    like the depth, needs a majority of the panel, so the refund is not terminal."""
    from pyrxd.security.errors import NetworkError

    chain = FakeBtcChain()
    chain.submit(chain.refund_tx())
    chain.mine(BURIAL)
    sources = [FakeBtcSource(chain) for _ in range(5)]

    async def no_block(_txid):
        raise NetworkError("block read failed")

    for s in sources[2:]:
        s.tx_block = no_block
    d = await _read(chain, sources)
    assert d.kind is K.REFUND_PENDING, d.reason
    assert d.refunds_seen[0].confirmations == BURIAL and d.refunds_seen[0].block is None


async def test_the_shipped_three_source_quorum_two_panel_is_unchanged():
    """On 3 sources with quorum 2 the majority is the quorum: one over-reporter cannot bury, one
    laggard cannot hold back."""
    chain = FakeBtcChain()
    chain.submit(chain.refund_tx())
    chain.mine(1)
    d = await _read(chain, [FakeBtcSource(chain, lie_depth=100), FakeBtcSource(chain), FakeBtcSource(chain)])
    assert d.kind is K.REFUND_PENDING
    chain.mine(BURIAL)
    d = await _read(chain, [FakeBtcSource(chain, lag=3), FakeBtcSource(chain), FakeBtcSource(chain)])
    assert d.kind is K.REFUNDED


# --------------------------------------------------------------------------- Radiant covenant spend
#
# The same class in RadiantCovenantLeg.covenant_spend: the depth was the one MIN_REPORTING_OPERATORS
# (2) operators vouch for, whatever the panel size, so two colluding operators of five buried a
# mempool refund.


def _covenant_swap(sources: int):
    from tests.test_maker_covenant_exit import _Swap

    return _Swap(sources=sources)


async def _spend(swap):
    from pyrxd.gravity.swap_state import SwapRecord, SwapState

    rec = SwapRecord(state=SwapState.NEGOTIATED, terms=swap.terms).with_radiant_lock(
        swap.outpoint, swap.cov.funded_spk.hex()
    )
    return await swap.leg().covenant_spend(rec, burial_blocks=6)


async def test_two_colluding_operators_of_five_cannot_bury_a_mempool_covenant_refund():
    swap = _covenant_swap(5)
    swap.chain.add(swap.refund_tx())  # in the mempool
    for liar in swap.sources[:2]:
        liar.depth_bonus = 100
    spend = await _spend(swap)
    assert not spend.buried, spend.reason
    assert spend.depth == 0 and spend.disputed


async def test_a_majority_of_five_operators_buries_a_covenant_refund_beside_two_laggards():
    """Honest twin: three of five operators see it 10 deep; two that under-report do not hold it."""
    swap = _covenant_swap(5)
    swap.chain.add(swap.refund_tx(), height=swap.chain.tip - 9)
    for laggard in swap.sources[:2]:
        laggard.depth_bonus = -1000
    spend = await _spend(swap)
    assert spend.buried and spend.depth == 10, spend.reason


async def test_two_colluding_operators_answering_alone_of_five_cannot_bury_a_mempool_refund():
    """Three of five operators down: the two that answer are the quorum but not a majority of the
    operators asked, so even agreeing they do not bury it, and the read is disputed, not silent."""
    swap = _covenant_swap(5)
    swap.chain.add(swap.refund_tx())  # in the mempool
    for liar in swap.sources[:2]:
        liar.depth_bonus = 100
    for down in swap.sources[2:]:
        down.down = True
    spend = await _spend(swap)
    assert not spend.buried and spend.disputed, spend.reason
    assert "only 2 of 5 operators answered" in spend.reason


async def test_three_operators_still_bury_a_refund_with_one_down():
    """Honest twin on the shipped shape: three operators asked, one down, two at depth 10 bury it."""
    swap = _covenant_swap(3)
    swap.chain.add(swap.refund_tx(), height=swap.chain.tip - 9)
    swap.sources[2].down = True
    spend = await _spend(swap)
    assert spend.buried and spend.depth == 10, spend.reason


async def test_one_operator_answering_alone_of_five_cannot_bury_a_mempool_refund():
    """Re-review F1: one operator answering alone of five fell to the least-reported branch and
    buried the refund, while two could not."""
    swap = _covenant_swap(5)
    swap.chain.add(swap.refund_tx())  # in the mempool
    swap.sources[0].depth_bonus = 100
    for down in swap.sources[1:]:
        down.down = True
    spend = await _spend(swap)
    assert not spend.buried and spend.disputed, spend.reason


async def test_HONEST_one_operator_asked_still_buries_on_its_own_depth():
    """The single-source shape (regtest): one operator asked, at depth 10, buries; whether that ends
    a record on a value-bearing chain is the coordinator's rule."""
    swap = _covenant_swap(1)
    swap.chain.add(swap.refund_tx(), height=swap.chain.tip - 9)
    spend = await _spend(swap)
    assert spend.buried and spend.depth == 10, spend.reason
