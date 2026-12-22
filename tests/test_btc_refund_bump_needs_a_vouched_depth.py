"""One BTC source's word that our refund is mined must not stop the fee bump (0.30.0 release review, B-1).

Since #1021 a spender's depth needs ``max(quorum, n // 2 + 1)`` sources, and reads ``None`` when fewer
answer. The coordinator took the deepest SINGLE answer in place of that missing depth, so on a panel of
four or more one source saying "1 deep" held the refund at its first fee for good, logged at INFO only.

The panels here: the sources that hold the refund in their mempool answer its depth; the rest never saw it
and answer "not found" for its txid, as an Esplora 404 does. The liar is tried at index 0 (the broadcaster)
and at the last index. On three sources two answers are a majority, so that panel is the control.
"""

from __future__ import annotations

import logging

import pytest

from pyrxd.btc_wallet import disposition as dp
from pyrxd.btc_wallet import taproot as t
from pyrxd.gravity import swap_coordinator as sc
from pyrxd.gravity.swap_state import SwapState
from pyrxd.security.errors import CounterLegRefundNeedsOperator, NetworkError
from pyrxd.security.types import BlockHeight
from tests._fake_btc_chain import FakeBtcSource
from tests.test_btc_counter_refund_coordinator import BURIAL, _fee, _Swap


def _never_saw_the_refund(src: FakeBtcSource) -> None:
    """*src* reads the HTLC unspent and answers "not found" for every transaction but the funding."""
    funding, honest_depth, honest_block = src.chain.funding_txid, src.confirmations, src.tx_block
    src.hide_spender = True

    async def confirmations(txid):
        if txid != funding:
            raise NetworkError("404 Transaction not found")
        return await honest_depth(txid)

    async def tx_block(txid):
        if txid != funding:
            raise NetworkError("404 Transaction not found")
        return await honest_block(txid)

    src.confirmations, src.tx_block = confirmations, tx_block


def _sees_the_refund_again(src: FakeBtcSource) -> None:
    del src.confirmations, src.tx_block  # back to the class's honest answers
    src.hide_spender = False


def _panel(tmp_path, n: int, holders: set[int], liars: dict[int, int]) -> _Swap:
    """*n* sources at quorum 2: *holders* see the refund, *liars* maps an index to the depth it claims."""
    s = _Swap(tmp_path, n=n)
    for i, src in enumerate(s.sources):
        if i not in holders:
            _never_saw_the_refund(src)
        if i in liars:
            src.lie_depth = liars[i]
    return s


def _clock(monkeypatch) -> list[float]:
    clock = [0.0]
    monkeypatch.setattr(sc, "_monotonic", lambda: clock[0])
    return clock


async def _send_then_wait(s: _Swap, clock: list[float]):
    """Send the refund, first see it pending, and run one pass after the wait."""
    coord = s.coord()
    await coord.taker_refund_btc()
    await coord.taker_refund_btc()
    assert len(s.sent) == 1, "bumped before REFUND_REPLACE_AFTER_S"
    clock[0] += sc.REFUND_REPLACE_AFTER_S + 1
    return await coord.taker_refund_btc()


def _assert_bumped(s: _Swap, rec) -> None:
    assert rec.state is SwapState.BTC_LOCKED and rec.counter_disposition is None
    assert len(s.sent) == 2, "one source's depth stopped the fee bump"
    assert _fee(s.sent[1]) == 2 * _fee(s.sent[0])
    assert bytes.fromhex(s.on_disk().counter_refund_raw) == s.sent[1]
    assert s.chain.mempool == t.btc_txid_from_raw(s.sent[1])


@pytest.mark.parametrize("liar", ["first", "last"])
@pytest.mark.parametrize("n", [3, 4, 5])
async def test_one_liar_beside_one_honest_answer_does_not_stop_the_bump(tmp_path, monkeypatch, n, liar):
    at = 0 if liar == "first" else n - 1
    s = _panel(tmp_path, n, {0, 1} if at == 0 else {0, at}, {at: 1})
    _assert_bumped(s, await _send_then_wait(s, _clock(monkeypatch)))


@pytest.mark.parametrize("n", [3, 4, 5])
async def test_a_liar_answering_alone_does_not_stop_the_bump(tmp_path, monkeypatch, n):
    s = _panel(tmp_path, n, {0}, {0: 1})
    _assert_bumped(s, await _send_then_wait(s, _clock(monkeypatch)))


@pytest.mark.parametrize("n", [3, 4, 5])
async def test_HONEST_a_refund_pending_at_two_sources_is_bumped(tmp_path, monkeypatch, n):
    """The control: the same panels with nobody lying."""
    s = _panel(tmp_path, n, {0, 1}, {})
    _assert_bumped(s, await _send_then_wait(s, _clock(monkeypatch)))


@pytest.mark.parametrize("n", [4, 5])
async def test_two_colluders_answering_alone_neither_stop_the_bump_nor_end_the_record(tmp_path, monkeypatch, n):
    """The other side of the same read (#1021): two of *n* saying "100 deep" are not a majority. They
    must not bury the refund, and they must not hold it at its first fee either."""
    s = _panel(tmp_path, n, {0, 1}, {0: 100, 1: 100})
    _assert_bumped(s, await _send_then_wait(s, _clock(monkeypatch)))


@pytest.mark.parametrize("n", [4, 5])
async def test_a_depth_nobody_can_vouch_for_is_waited_on_with_a_warning(tmp_path, monkeypatch, caplog, n):
    s = _panel(tmp_path, n, {0, 1}, {0: 1})
    _clock(monkeypatch)
    coord = s.coord()
    await coord.taker_refund_btc()
    with caplog.at_level(logging.WARNING, logger="pyrxd"):
        await coord.taker_refund_btc()
    txid = t.btc_txid_from_raw(s.sent[0])
    said = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING and txid in r.getMessage()]
    assert len(said) == 1, "the wait on an unvouched depth was silent"
    assert f"2 of {n} source(s)" in said[0]


@pytest.mark.parametrize("n", [3, 4, 5])
async def test_HONEST_a_vouched_wait_does_not_warn(tmp_path, monkeypatch, caplog, n):
    s = _Swap(tmp_path, n=n)
    _clock(monkeypatch)
    coord = s.coord()
    await coord.taker_refund_btc()
    with caplog.at_level(logging.WARNING, logger="pyrxd"):
        await coord.taker_refund_btc()
        s.chain.mine(1)
        await coord.taker_refund_btc()
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


@pytest.mark.parametrize("n", [3, 4, 5])
async def test_HONEST_a_refund_a_majority_holds_mined_is_waited_on_and_ends_the_record(tmp_path, monkeypatch, n):
    """A vouched depth above zero does stop the bump, one lagging source or not, until it is buried."""
    s = _Swap(tmp_path, n=n)
    s.sources[-1].lag = 1
    clock = _clock(monkeypatch)
    coord = s.coord()
    await coord.taker_refund_btc()
    s.chain.mine(1)
    for _ in range(3):
        clock[0] += sc.REFUND_REPLACE_AFTER_S + 1
        assert (await coord.taker_refund_btc()).state is SwapState.BTC_LOCKED
    assert len(s.sent) == 1, "a mined refund was bumped"
    s.sources[-1].lag = 0
    s.chain.mine(BURIAL - 1)
    rec = await coord.taker_refund_btc()
    assert rec.state is SwapState.ABORTED and rec.counter_disposition.tx_hash == t.btc_txid_from_raw(s.sent[0])


@pytest.mark.parametrize("n", [3, 4, 5])
async def test_HONEST_a_mined_refund_survives_a_bump_tried_while_too_few_sources_answer(tmp_path, monkeypatch, n):
    """The cost of not believing one source: the refund IS mined, only one source has it yet, and the
    bump is tried. The node refuses it for its spent input, nothing is replaced, and the mined
    refund ends the record once a majority answers again."""
    s = _Swap(tmp_path, n=n)
    clock = _clock(monkeypatch)
    coord = s.coord()
    await coord.taker_refund_btc()
    mined = t.btc_txid_from_raw(s.sent[0])
    s.chain.mine(1)
    for src in s.sources[1:]:
        _never_saw_the_refund(src)
    await coord.taker_refund_btc()
    fees = set()
    for _ in range(3):
        clock[0] += sc.REFUND_REPLACE_AFTER_S + 1
        with pytest.raises(NetworkError, match="missingorspent"):
            await coord.taker_refund_btc()
        fees.add(_fee(s.sent[-1]))
    assert fees == {2 * _fee(s.sent[0])}, "the refused bumps ratcheted the fee"
    assert s.on_disk().state is SwapState.BTC_LOCKED
    for src in s.sources[1:]:
        _sees_the_refund_again(src)
    s.chain.mine(BURIAL - 1)
    rec = await coord.taker_refund_btc()
    assert rec.state is SwapState.ABORTED and rec.counter_disposition.tx_hash == mined


@pytest.mark.parametrize("n", [3, 4, 5])
async def test_with_the_other_sources_down_nothing_is_sent_and_it_raises(tmp_path, monkeypatch, n):
    """A bump signs over the funding's depth, which needs a majority too: an outage is not silent, and
    re-signs nothing."""
    s = _Swap(tmp_path, n=n)
    clock = _clock(monkeypatch)
    coord = s.coord()
    await coord.taker_refund_btc()
    s.chain.mine(1)
    for src in s.sources[1:]:
        src.down = True
    await coord.taker_refund_btc()
    clock[0] += sc.REFUND_REPLACE_AFTER_S + 1
    with pytest.raises(NetworkError, match="corroborated by only 1 source"):
        await coord.taker_refund_btc()
    assert len(s.sent) == 1 and bytes.fromhex(s.on_disk().counter_refund_raw) == s.sent[0]


# ── a bump past the cap, while too few sources answer (0.30.0 release re-reviews, N-1 and R-1) ─────────

_EXPENSIVE = 6_000  # of 100,000 sats locked: a bump doubles it, past the cap of one tenth


def _go_down(src: FakeBtcSource) -> None:
    src.down = True


async def _wait_on_an_expensive_refund(tmp_path, monkeypatch, n, silence):
    """Our refund at a near-cap fee (the watchtower's pre-signed one, say), in the mempool source 0
    sees; every other source is *silence*-d. Returns the swap and the pass run after the wait."""
    s = _Swap(tmp_path, n=n)
    expensive = s.chain.refund_tx(fee_sats=_EXPENSIVE)
    s.chain.submit(expensive)
    for src in s.sources[1:]:
        silence(src)
    clock = _clock(monkeypatch)
    coord = s.coord()
    await coord.taker_refund_btc()
    clock[0] += sc.REFUND_REPLACE_AFTER_S + 1
    return s, coord, t.btc_txid_from_raw(expensive)


@pytest.mark.parametrize("silence", [_go_down, _never_saw_the_refund], ids=["down", "404"])
@pytest.mark.parametrize("n", [3, 4, 5])
async def test_a_mined_refund_only_one_source_shows_reaches_the_operator_with_the_claim(
    tmp_path, monkeypatch, n, silence
):
    """The refund IS mined and one source says so: the operator is told what it said, as unvouched."""
    s, coord, txid = await _wait_on_an_expensive_refund(tmp_path, monkeypatch, n, silence)
    s.chain.mine(BURIAL + 50)
    with pytest.raises(CounterLegRefundNeedsOperator) as exc:
        await coord.taker_refund_btc()
    said = str(exc.value)
    assert f"source {s.sources[0].source_key} says the BTC refund {txid} is {BURIAL + 50} deep" in said
    assert "unvouched claim" in said
    assert s.sent == [] and s.on_disk().state is SwapState.BTC_LOCKED


async def _assert_operator_on_every_pass(s: _Swap, coord, liar: FakeBtcSource, pending: str, claimed: str) -> None:
    """Every pass raises for the operator, naming who said what about which refund."""
    for _ in range(3):
        with pytest.raises(CounterLegRefundNeedsOperator) as exc:  # not a NetworkError a runner retries
            await coord.taker_refund_btc()
        assert exc.value.cause == "fee_cap" and exc.value.tx_hash == pending
        said = str(exc.value)
        assert f"source {liar.source_key} says the BTC refund {claimed} is 100 deep" in said
        assert said.count("100 deep") == 1, "the depth was attributed to a second refund or source"
        assert "unvouched claim" in said and "before bumping it from a wallet" in said
    assert s.sent == [] and s.on_disk().state is SwapState.BTC_LOCKED


@pytest.mark.parametrize("liar", ["first", "last"])
@pytest.mark.parametrize("n", [3, 5, 7])
async def test_a_liar_serving_a_replaced_refund_as_deep_does_not_hide_the_operator(tmp_path, monkeypatch, n, liar):
    """Every honest source holds our near-cap bump in its mempool and 404s the refund it replaced."""
    s = _Swap(tmp_path, n=n)
    old, expensive = s.chain.refund_tx(fee_sats=500), s.chain.refund_tx(fee_sats=_EXPENSIVE)
    s.chain.submit(old)
    s.chain.submit(expensive)
    old_txid, txid = t.btc_txid_from_raw(old), t.btc_txid_from_raw(expensive)
    at = 0 if liar == "first" else n - 1
    for i, src in enumerate(s.sources):
        honest = src.confirmations

        async def confirmations(asked, *, lying=i == at, honest=honest):
            if asked == old_txid:
                if lying:
                    return 100
                raise NetworkError("404 Transaction not found")
            return await honest(asked)

        src.confirmations = confirmations
    s.sources[at].forge_spender = old
    clock = _clock(monkeypatch)
    coord = s.coord()
    await coord.taker_refund_btc()
    clock[0] += sc.REFUND_REPLACE_AFTER_S + 1
    await _assert_operator_on_every_pass(s, coord, s.sources[at], txid, old_txid)


@pytest.mark.parametrize("liar", ["first", "last"])
@pytest.mark.parametrize("n", [3, 5, 7])
async def test_one_source_saying_mined_past_the_cap_reaches_the_operator(tmp_path, monkeypatch, n, liar):
    """The other sources hold the outpoint unspent and 404 the refund."""
    at = 0 if liar == "first" else n - 1
    s = _Swap(tmp_path, n=n)
    expensive = s.chain.refund_tx(fee_sats=_EXPENSIVE)
    s.chain.submit(expensive)
    s.sources[at].lie_depth = 100
    for i, src in enumerate(s.sources):
        if i != at:
            _never_saw_the_refund(src)
    clock = _clock(monkeypatch)
    coord = s.coord()
    await coord.taker_refund_btc()
    clock[0] += sc.REFUND_REPLACE_AFTER_S + 1
    txid = t.btc_txid_from_raw(expensive)
    await _assert_operator_on_every_pass(s, coord, s.sources[at], txid, txid)


@pytest.mark.parametrize("n", [3, 4, 5])
async def test_HONEST_past_the_cap_with_no_source_saying_mined_the_operator_is_told(tmp_path, monkeypatch, n):
    s, coord, txid = await _wait_on_an_expensive_refund(tmp_path, monkeypatch, n, _go_down)
    with pytest.raises(CounterLegRefundNeedsOperator) as exc:
        await coord.taker_refund_btc()
    assert exc.value.cause == "fee_cap" and exc.value.tx_hash == txid and s.sent == []
    assert "deep" not in str(exc.value) and "unvouched" not in str(exc.value)


# ── an absurd depth, and how long the operator message can get (0.30.0 release re-review, N-A to N-C) ──

_HUGE = 10**5000  # past CPython's int-to-str limit of 4300 digits
_MESSAGE_LIMIT = 1_000


@pytest.mark.parametrize(
    "value",
    [_HUGE, BlockHeight.MAX + 1, -1, True, 1.0, "5", None],
    ids=["huge", "max+1", "negative", "bool", "float", "str", "none"],
)
def test_an_absurd_depth_is_no_answer(value):
    assert dp._depth_or_none(value) is None


@pytest.mark.parametrize("value", [0, 1, 900_000, BlockHeight.MAX])
def test_HONEST_an_ordinary_depth_is_an_answer(value):
    assert dp._depth_or_none(value) == value


async def test_an_absurd_depth_below_the_cap_does_not_stop_the_bump(tmp_path, monkeypatch):
    s = _panel(tmp_path, 5, {0, 4}, {4: _HUGE})
    _assert_bumped(s, await _send_then_wait(s, _clock(monkeypatch)))


async def _past_the_cap(tmp_path, monkeypatch, n: int, claims: dict[int, int]):
    """A near-cap refund is mined according to *claims* (index to depth) and unknown to the rest."""
    s = _Swap(tmp_path, n=n)
    expensive = s.chain.refund_tx(fee_sats=_EXPENSIVE)
    s.chain.submit(expensive)
    for i, src in enumerate(s.sources):
        if i in claims:
            src.lie_depth = claims[i]
        elif i:
            _never_saw_the_refund(src)
    clock = _clock(monkeypatch)
    coord = s.coord()
    await coord.taker_refund_btc()
    clock[0] += sc.REFUND_REPLACE_AFTER_S + 1
    with pytest.raises(CounterLegRefundNeedsOperator) as exc:
        await coord.taker_refund_btc()
    assert exc.value.cause == "fee_cap" and s.sent == []
    return s, str(exc.value), t.btc_txid_from_raw(expensive)


async def test_an_absurd_depth_past_the_cap_still_reaches_the_operator(tmp_path, monkeypatch):
    _s, said, _txid = await _past_the_cap(tmp_path, monkeypatch, 5, {4: _HUGE})
    assert "deep" not in said and "unvouched" not in said and len(said) < _MESSAGE_LIMIT


async def test_several_sources_saying_mined_are_said_once_with_the_count(tmp_path, monkeypatch):
    _s, said, txid = await _past_the_cap(tmp_path, monkeypatch, 7, {0: 5, 1: 4, 2: 5})
    assert f"3 of 7 sources say the BTC refund {txid} is mined (depths 4, 5, 5); 4 needed to vouch." in said
    assert said.count("is mined") == 1 and "deep." not in said
    assert "Check that on other sources before bumping it from a wallet that holds the refund key." in said


@pytest.mark.parametrize("claimants", [1, 3])
async def test_the_operator_message_is_bounded_at_the_greatest_depth(tmp_path, monkeypatch, claimants):
    claims = dict.fromkeys(range(claimants), BlockHeight.MAX)
    _s, said, _txid = await _past_the_cap(tmp_path, monkeypatch, 7, claims)
    assert str(BlockHeight.MAX) in said and len(said) < _MESSAGE_LIMIT


async def test_the_claims_text_is_built_only_past_the_cap(tmp_path, monkeypatch):
    def built(refunds):
        raise AssertionError("claims text built below the fee cap")

    monkeypatch.setattr(sc, "_unvouched_refund_claims", built)
    s = _panel(tmp_path, 5, {0}, {0: 1})
    _assert_bumped(s, await _send_then_wait(s, _clock(monkeypatch)))
