"""One server cannot block the autonomous claim.

Two places. The claim TRANSACTION: ``claim_status`` names the first spender any discovery endpoint
reports, so a status source with ``spend_disposition`` also gives the executor its claim candidates,
each checked on its own, and the deepest one decides the finality gate. The BROADCAST: with
``corroborate_acceptance`` a claim the first endpoint says it took is marked seen only when a second
operator takes it too.

The BTC side is ``tests._fake_btc_chain`` (real signed claims, three sources behind the production
``MultiSourceBtcFundingReader`` and ``OutspendBtcClaimSource``). The Radiant broadcast side is the
``_OpNode`` mempool model: real ``ElectrumXClient`` objects with only the wire faked.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from types import SimpleNamespace
from typing import Any

import pytest

from pyrxd.btc_wallet import taproot as t
from pyrxd.gravity.radiant_leg import RadiantChainIO, RadiantEchoMismatch, SecondOpinionTxid, SeenStore, _AlreadyKnown
from pyrxd.gravity.swap_coordinator import MarginPolicy
from pyrxd.gravity.swap_state import SwapRecord, SwapState
from pyrxd.gravity.watch import BtcClaimStatus, ClaimExecutor, ExecOutcome
from pyrxd.gravity.watch.adapters import OutspendBtcClaimSource
from pyrxd.gravity.watch.claim_executor import CovenantClaimContext, make_radiant_claim_leg, sidecar_leg_resolver
from pyrxd.network.bitcoin import MultiSourceBtcFundingReader
from pyrxd.network.electrumx import ElectrumXClient
from pyrxd.network.source_identity import source_key
from pyrxd.security.errors import NetworkError, PolicyRejection, TlsPinMismatchError, ValidationError
from tests._fake_btc_chain import FakeBtcChain, FakeBtcSource

from test_claim_executor_echo_mismatch import _LIE, _armed, _txid  # isort: skip
from test_claim_second_opinion import _OpNode, _second  # isort: skip
from test_watch_claim_executor import (  # isort: skip
    _claim_decision,
    _FakeBytesSource,
    _FakeChainIO,
    _FakeRadiantLeg,
    _resolver,
    _terms,
)

_BOGUS = "ee" * 32

# --------------------------------------------------------------------------- which claim transaction


def _outspend(src: FakeBtcSource, *, names: str | None = None):
    """The discovery read over one source; *names* makes it report that txid as the spender."""

    async def outspend(txid: str, vout: int):
        if names is not None:
            return True, names
        raw = await src.outpoint_spender(txid, vout)
        return (raw is not None, None if raw is None else t.btc_txid_from_raw(raw))

    return outspend


class _Btc:
    """A claim mined 20 deep on a fake chain, three sources, and the executor watching them."""

    def __init__(self) -> None:
        self.chain = FakeBtcChain()
        self.claim = self.chain.claim_tx()
        self.claim_txid = self.chain.submit(self.claim)
        self.chain.mine(20)
        self.sources = [FakeBtcSource(self.chain) for _ in range(3)]
        #: The discovery endpoints, one per source unless a lie replaces one.
        self.outspends = [_outspend(s) for s in self.sources]
        #: What the claim-bytes server serves.
        self.bytes = {self.claim_txid: self.claim}
        terms = _terms(maker_kp=self.chain.maker, taker_kp=self.chain.taker, hashlock=self.chain.hashlock)
        self.record = SwapRecord(state=SwapState.SECRET_REVEALED, terms=terms, counterchain_locator=self.chain.locator)
        self.leg = _FakeRadiantLeg(_FakeChainIO())

    def forged(self, *, known: bool) -> bytes:
        """Another signed claim of the same outpoint, carrying the now-public p, never mined.
        *known*: every source can answer its depth (0); otherwise only nobody has heard of it."""
        raw = self.chain.claim_tx(fee_sats=900)
        txid = t.btc_txid_from_raw(raw)
        if known:
            self.chain.raws[txid] = raw
        self.bytes[txid] = raw
        return raw

    def lie(self, index: int, kind: str) -> None:
        source = self.sources[index]
        if kind == "bogus-txid":
            source.hide_spender = True
            self.outspends[index] = _outspend(source, names=_BOGUS)
        elif kind == "hides-it":
            source.hide_spender = True
        else:
            source.forge_spender = self.forged(known=kind == "forged-depth-0")

    def status(self) -> OutspendBtcClaimSource:
        return OutspendBtcClaimSource(
            outspend_fns=self.outspends, funding_reader=MultiSourceBtcFundingReader(self.sources, quorum=2)
        )

    async def execute(self, status: Any = None, **kw: Any):
        ex = ClaimExecutor(
            resolve_leg=_resolver(self.leg),
            claim_status_source=status or self.status(),
            claim_bytes_source=_FakeBytesSource(self.bytes),
            policy=MarginPolicy.estimated(),
            network="bcrt",
            **kw,
        )
        outcome = await ex.execute("swap-1", self.record, _claim_decision())
        said = ex.take_reason("swap-1")
        return outcome, "" if said is None else said.text


@pytest.mark.parametrize("index", [0, 2], ids=["first", "last"])
@pytest.mark.parametrize("kind", ["bogus-txid", "forged-depth-0", "forged-unknown", "hides-it"])
async def test_one_lying_status_source_cannot_block_the_claim(index, kind) -> None:
    btc = _Btc()
    btc.lie(index, kind)
    outcome, reason = await btc.execute()
    assert outcome is ExecOutcome.BROADCAST, reason
    assert btc.leg.claim_calls == 1 and btc.leg.claimed_with == btc.chain.preimage


@pytest.mark.parametrize(
    ("kind", "expected", "why"),
    [
        ("bogus-txid", ExecOutcome.FAILED, f"claim tx bytes for {_BOGUS} not retrievable"),
        ("forged-depth-0", ExecOutcome.DECLINED, "fresh re-assess"),
        ("forged-unknown", ExecOutcome.FAILED, "fresh depth read failed"),
        ("hides-it", ExecOutcome.DECLINED, "no maker BTC claim observed"),
    ],
)
async def test_when_every_source_lies_nothing_is_broadcast(kind, expected, why) -> None:
    btc = _Btc()
    # One forged transaction for all three, so they agree with each other.
    forged = btc.forged(known=kind == "forged-depth-0") if kind.startswith("forged") else None
    for index, source in enumerate(btc.sources):
        if forged is None:
            btc.lie(index, kind)
        else:
            source.forge_spender = forged
    outcome, reason = await btc.execute()
    assert outcome is expected and why in reason, (outcome, reason)
    assert btc.leg.claim_calls == 0


async def test_the_claim_is_found_when_discovery_says_unspent() -> None:
    btc = _Btc()

    async def unspent(txid: str, vout: int):
        return False, None

    btc.outspends = [unspent]
    outcome, reason = await btc.execute()
    assert outcome is ExecOutcome.BROADCAST, reason


async def test_the_claim_is_found_when_discovery_fails() -> None:
    btc = _Btc()

    async def down(txid: str, vout: int):
        raise NetworkError("connection refused")

    btc.outspends = [down]
    outcome, reason = await btc.execute()
    assert outcome is ExecOutcome.BROADCAST, reason


async def test_the_disposition_candidates_need_no_claim_bytes_server() -> None:
    btc = _Btc()
    btc.bytes = {}
    outcome, reason = await btc.execute()
    assert outcome is ExecOutcome.BROADCAST, reason


class _BrokenDisposition(OutspendBtcClaimSource):
    async def spend_disposition(self, locator, *, hashlock, burial_blocks):
        self.asked_burial = burial_blocks
        raise RuntimeError("disposition read broke")


def _broken(btc: _Btc) -> _BrokenDisposition:
    return _BrokenDisposition(
        outspend_fns=btc.outspends, funding_reader=MultiSourceBtcFundingReader(btc.sources, quorum=2)
    )


async def test_a_disposition_read_that_raises_falls_back_to_claim_status() -> None:
    btc = _Btc()
    status = _broken(btc)
    outcome, reason = await btc.execute(status)
    assert outcome is ExecOutcome.BROADCAST, reason
    assert status.asked_burial == MarginPolicy.estimated().btc_claim_reorg_depth.value


async def test_both_reads_failing_is_failed() -> None:
    btc = _Btc()

    async def down(txid: str, vout: int):
        raise NetworkError("connection refused")

    btc.outspends = [down]
    outcome, reason = await btc.execute(_broken(btc))
    assert outcome is ExecOutcome.FAILED and "claim_status read failed" in reason, reason
    assert btc.leg.claim_calls == 0


class _Listed:
    """A status source whose disposition read reports exactly *claims*, all buried."""

    def __init__(self, claims: list[tuple[str, bytes]], nominee: str) -> None:
        self.claims, self.nominee = claims, nominee

    async def spend_disposition(self, locator, *, hashlock, burial_blocks):
        seen = tuple(SimpleNamespace(txid=txid, raw=raw, verified=False) for txid, raw in self.claims)
        return SimpleNamespace(claims_seen=seen)

    async def claim_status(self, funding_txid: str, funding_vout: int) -> BtcClaimStatus:
        return BtcClaimStatus(claimed=True, claim_txid=self.nominee)

    async def confirmations(self, claim_txid: str) -> int:
        return 20


def _bad_candidates(btc: _Btc) -> list[tuple[str, bytes]]:
    """A claim of some OTHER swap's outpoint, the real txid with other bytes, and junk."""
    other = FakeBtcChain().claim_tx()
    return [(t.btc_txid_from_raw(other), other), (btc.claim_txid, other), (_BOGUS, b"\x00" * 12)]


async def test_a_candidate_that_fails_a_check_is_skipped() -> None:
    btc = _Btc()
    status = _Listed([*_bad_candidates(btc), (btc.claim_txid, btc.claim)], nominee=_BOGUS)
    outcome, reason = await btc.execute(status)
    assert outcome is ExecOutcome.BROADCAST, reason
    assert btc.leg.claimed_with == btc.chain.preimage


async def test_with_no_passing_candidate_the_nominee_gives_the_reason() -> None:
    btc = _Btc()
    other = FakeBtcChain().claim_tx()
    btc.bytes[t.btc_txid_from_raw(other)] = other
    status = _Listed(_bad_candidates(btc), nominee=t.btc_txid_from_raw(other))
    outcome, reason = await btc.execute(status)
    assert outcome is ExecOutcome.DECLINED and reason == "claim tx does not spend this swap's funding outpoint", reason
    assert btc.leg.claim_calls == 0


# --------------------------------------------------------------------------- an acceptance one server claims


def _primary() -> _OpNode:
    return _OpNode("wss://electrum.alpha.example/")


def _seen_key(rec: SwapRecord) -> bytes:
    return f"claim:{rec.radiant_covenant_outpoint}".encode()


async def _corroborating(primary: _OpNode, second: _OpNode, *, resend_ticks: int | None = None):
    seen = SeenStore()
    ex, rec, fees = await _armed(primary, seen)
    leg = await ex._resolve_leg("swap-1", rec)
    leg.chain_io = leg.chain_io.with_second_opinion((second,), corroborate_acceptance=True)
    if resend_ticks is not None:
        ex._resend_ticks = resend_ticks

    async def tick() -> tuple[ExecOutcome | None, str]:
        outcome = await ex.execute("swap-1", rec, _claim_decision())
        said = ex.take_reason("swap-1")
        return outcome, "" if said is None else said.text

    return ex, rec, fees, seen, tick


async def test_a_claim_a_lying_primary_dropped_lands_through_the_second_operator() -> None:
    primary, second = _primary(), _second()
    primary.relay = False
    _ex, rec, fees, seen, tick = await _corroborating(primary, second)
    outcome, reason = await tick()
    assert outcome is ExecOutcome.BROADCAST, reason
    assert primary.mempool == {} and set(second.mempool) == {_txid(primary.broadcasts[0])}
    assert seen.has_seen(_seen_key(rec)) and len(fees.outpoints) == 1


async def test_a_lying_primary_alone_never_marks_the_claim_seen() -> None:
    primary, second = _primary(), _second()
    primary.relay, second.fail = False, NetworkError("connection reset")
    ex, rec, fees, seen, tick = await _corroborating(primary, second)
    outcome, reason = await tick()
    assert outcome is ExecOutcome.BROADCAST, reason
    assert ex._held and not seen.has_seen(_seen_key(rec))
    claim = primary.broadcasts[0]

    # "accepted" again, then "already known": neither marks it seen on its own.
    for reply in (None, (-27, "txn-already-known")):
        primary.reject = reply
        outcome, reason = await tick()
        assert outcome is ExecOutcome.DECLINED and "one server's word only" in reason, reason
        assert ex._held and not seen.has_seen(_seen_key(rec))

    second.fail = None
    outcome, reason = await tick()
    assert outcome is ExecOutcome.DECLINED and "now taken by the broadcast client" in reason, reason
    assert seen.has_seen(_seen_key(rec)) and ex._held == {}
    assert set(second.mempool) == {_txid(claim)} and len(fees.outpoints) == 1


@pytest.mark.parametrize("second_already_has_it", [False, True], ids=["takes-it", "already-has-it"])
async def test_an_honest_pair_builds_once_and_is_marked_seen(second_already_has_it) -> None:
    primary, second = _primary(), _second()
    _ex, rec, fees, seen, tick = await _corroborating(primary, second)
    if second_already_has_it:
        # It got the claim over the p2p network before this client asked.
        real = second._call

        async def relayed(method: str, params: list[Any]) -> Any:
            if method == "blockchain.transaction.broadcast":
                raw = bytes.fromhex(params[0])
                second.mempool[_txid(raw)] = raw
                second.broadcasts.append(raw)
                raise PolicyRejection("already", code=-27, reason="txn-already-known")
            return await real(method, params)

        second._call = relayed
    outcome, reason = await tick()
    assert outcome is ExecOutcome.BROADCAST, reason
    assert seen.has_seen(_seen_key(rec))
    outcome, reason = await tick()
    assert outcome is ExecOutcome.DECLINED and "already broadcast" in reason, reason
    assert len(primary.broadcasts) == 1 and len(second.broadcasts) == 1 and len(fees.outpoints) == 1


async def test_a_second_operator_that_is_down_is_waited_out_without_a_new_fee_input() -> None:
    primary, second = _primary(), _second()
    second.fail = NetworkError("connection reset")
    _ex, rec, fees, seen, tick = await _corroborating(primary, second, resend_ticks=2)
    outcome, reason = await tick()
    assert outcome is ExecOutcome.BROADCAST, reason
    claim = primary.broadcasts[0]
    for left in (1, 0):
        outcome, reason = await tick()
        assert outcome is ExecOutcome.DECLINED and f"({left} re-sends left)" in reason, reason
    assert primary.broadcasts == [claim] * 3 and len(fees.outpoints) == 1
    await tick()
    assert len(fees.outpoints) == 2, "rebuilt once the re-sends ran out"
    assert not seen.has_seen(_seen_key(rec))


class _HangingNode(_OpNode):
    async def _call(self, method: str, params: list[Any]) -> Any:
        if method == "blockchain.transaction.broadcast":
            await asyncio.sleep(30)
        return await super()._call(method, params)


async def test_a_tick_cancelled_while_the_second_operator_is_asked_holds_the_claim() -> None:
    primary, second = _primary(), _HangingNode("wss://electrum.beta.example/")
    ex, rec, fees, seen, tick = await _corroborating(primary, second)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(tick(), 0.5)
    assert [raw for raw, _left in ex._held.values()] == primary.broadcasts
    assert not seen.has_seen(_seen_key(rec)) and len(fees.outpoints) == 1


# --------------------------------------------------------------------------- RadiantChainIO


def _io(primary: _OpNode, second: _OpNode, *, on: bool) -> RadiantChainIO:
    return RadiantChainIO(primary).with_second_opinion((second,), corroborate_acceptance=on)


async def test_off_an_acceptance_asks_nobody_else() -> None:
    primary, second, raw = _primary(), _second(), os.urandom(80)
    for io in (_io(primary, second, on=False), RadiantChainIO(primary).with_second_opinion((second,))):
        txid = await io.broadcast(raw)
        assert type(txid) is str and txid == _txid(raw)
    assert second.broadcasts == []


async def test_off_already_known_is_still_raised() -> None:
    primary, second = _primary(), _second()
    primary.reject = (-27, "txn-already-known")
    with pytest.raises(_AlreadyKnown):
        await _io(primary, second, on=False).broadcast(os.urandom(80))
    assert second.broadcasts == []


@pytest.mark.parametrize("reply", [None, (-27, "txn-already-known")], ids=["accepted", "already-known"])
async def test_on_the_second_operator_decides_what_the_txid_says(reply, caplog) -> None:
    primary, second, raw = _primary(), _second(), os.urandom(80)
    primary.reject = reply
    io = _io(primary, second, on=True)
    with caplog.at_level(logging.INFO):
        txid = await io.broadcast(raw)
    assert type(txid) is str and txid == _txid(raw) and second.broadcasts == [raw]
    said = " | ".join(r.getMessage() for r in caplog.records)
    assert ("accepted" if reply is None else "already has") in said and "beta.example took it" in said, said

    second.fail = NetworkError("connection reset")
    txid = await io.broadcast(raw)
    assert isinstance(txid, SecondOpinionTxid) and txid == _txid(raw) and txid.raw == raw


async def test_on_a_tls_pin_mismatch_in_the_round_is_logged_not_raised(caplog) -> None:
    primary, second, raw = _primary(), _second(), os.urandom(80)
    second.fail = TlsPinMismatchError("pin mismatch")
    with caplog.at_level(logging.ERROR):
        txid = await _io(primary, second, on=True).broadcast(raw)
    assert isinstance(txid, SecondOpinionTxid)
    assert any("TLS pin" in r.getMessage() for r in caplog.records)


async def test_on_a_custom_client_reply_naming_another_txid_is_a_mismatch() -> None:
    class _Unchecked:
        source_key = source_key("wss://electrum.alpha.example/")

        async def broadcast(self, raw: bytes) -> str:
            return _LIE

        async def get_transaction_verbose(self, txid: str) -> dict:  # pragma: no cover - not reached
            raise AssertionError

        async def get_utxos(self, script_hash: bytes) -> list:  # pragma: no cover - not reached
            raise AssertionError

    second = _second()
    second.fail = NetworkError("connection reset")
    io = RadiantChainIO(_Unchecked()).with_second_opinion((second,), corroborate_acceptance=True)
    with pytest.raises(RadiantEchoMismatch):
        await io.broadcast(os.urandom(80))


async def test_on_a_wrong_echo_and_a_rejection_behave_as_before() -> None:
    primary, second, raw = _primary(), _second(), os.urandom(80)
    io = _io(primary, second, on=True)
    second.fail = NetworkError("connection reset")
    primary.reject = (-26, "refused here")
    with pytest.raises(PolicyRejection) as info:
        await io.broadcast(raw)
    assert info.value.reason == "refused here"

    second.fail = None
    txid = await io.broadcast(raw)
    assert isinstance(txid, SecondOpinionTxid), "one operator refused it, so one word holds it"

    primary.reject, second.fail = None, NetworkError("connection reset")
    primary.lie = True
    primary.mempool[_txid(raw)] = raw
    with pytest.raises(RadiantEchoMismatch):
        await io.broadcast(raw)


def test_the_flag_is_refused_where_it_could_not_corroborate() -> None:
    primary = _primary()
    with pytest.raises(ValidationError, match="non-empty second_opinion"):
        RadiantChainIO(primary).with_second_opinion((), corroborate_acceptance=True)
    with pytest.raises(ValidationError, match="must be a bool"):
        RadiantChainIO(primary).with_second_opinion((_second(),), corroborate_acceptance="false")
    # A client over two operators could be its own second opinion.
    several = ElectrumXClient(["wss://electrum.alpha.example/", "wss://electrum.beta.example/"])
    with pytest.raises(ValidationError, match="run by one operator"):
        RadiantChainIO(several).with_second_opinion(several.per_source_clients(), corroborate_acceptance=True)


class _NoFees:
    def next_fee_input(self):  # pragma: no cover - no claim is built here
        raise AssertionError("no claim is built here")


@pytest.mark.parametrize("flag", [True, False])
async def test_the_flag_reaches_the_resolved_leg(tmp_path, flag) -> None:
    ctx = CovenantClaimContext(swap_id="swap-1", taker_pkh=os.urandom(20), maker_pkh=os.urandom(20))
    (tmp_path / "swap-1.claim.json").write_text(json.dumps(ctx.to_dict()))
    second, raw = _second(), os.urandom(80)
    second.fail = NetworkError("connection reset")
    resolve = sidecar_leg_resolver(
        tmp_path,
        chain_io=RadiantChainIO(_primary()),
        fee_source=_NoFees(),
        network="bcrt",
        second_opinion=(second,),
        corroborate_acceptance=flag,
    )
    leg = await resolve("swap-1", None)
    assert leg is not None
    assert isinstance(await leg.chain_io.broadcast(raw), SecondOpinionTxid) is flag


@pytest.mark.parametrize("flag", [True, ""], ids=["true", "empty-string"])
def test_the_wiring_refuses_the_flag_without_a_second_opinion(tmp_path, flag) -> None:
    io = RadiantChainIO(_primary())
    ctx = CovenantClaimContext(swap_id="swap-1", taker_pkh=os.urandom(20), maker_pkh=os.urandom(20))
    kw: dict[str, Any] = {"chain_io": io, "fee_source": _NoFees(), "network": "bcrt", "corroborate_acceptance": flag}
    with pytest.raises(ValidationError):
        make_radiant_claim_leg(ctx, **kw)
    with pytest.raises(ValidationError):
        sidecar_leg_resolver(tmp_path, **kw)


# --------------------------------------------------------------------------- the first endpoint gives no reply

_NO_REPLY = NetworkError("connection refused")


async def test_an_unreachable_primary_does_not_hold_the_claim_back(caplog) -> None:
    primary, second = _primary(), _second()
    primary.fail = _NO_REPLY
    ex, rec, fees, seen, tick = await _corroborating(primary, second)
    with caplog.at_level(logging.WARNING):
        outcome, reason = await tick()
    assert outcome is ExecOutcome.BROADCAST, reason
    claim = primary.broadcasts[0]
    assert set(second.mempool) == {_txid(claim)} and ex._held and not seen.has_seen(_seen_key(rec))
    said = " | ".join(r.getMessage() for r in caplog.records)
    assert "gave no usable reply for" in said and "beta.example took it" in said, said

    outcome, reason = await tick()
    assert outcome is ExecOutcome.DECLINED and "one server's word only" in reason, reason
    assert second.broadcasts == [claim, claim] and not seen.has_seen(_seen_key(rec))

    primary.fail = None
    outcome, reason = await tick()
    assert outcome is ExecOutcome.DECLINED and "now taken by the broadcast client" in reason, reason
    assert seen.has_seen(_seen_key(rec)) and ex._held == {}
    assert primary.broadcasts == second.broadcasts == [claim] * 3 and len(fees.outpoints) == 1


@pytest.mark.parametrize(
    "refusal", [NetworkError("connection reset"), TlsPinMismatchError("pin mismatch"), None], ids=["down", "pin", "no"]
)
async def test_when_no_operator_takes_it_nothing_is_held(refusal) -> None:
    primary, second = _primary(), _second()
    primary.fail = _NO_REPLY
    second.fail = refusal
    if refusal is None:
        second.reject = (-26, "refused here")
    ex, rec, _fees, seen, tick = await _corroborating(primary, second)
    outcome, reason = await tick()
    assert outcome is ExecOutcome.FAILED and "claim broadcast failed" in reason, reason
    assert "connection refused" in reason
    assert len(second.broadcasts) == 1 and ex._held == {} and not seen.has_seen(_seen_key(rec))


async def test_off_an_unreachable_primary_asks_nobody_else() -> None:
    primary, second = _primary(), _second()
    primary.fail = _NO_REPLY
    with pytest.raises(NetworkError, match="radiant broadcast failed: connection refused") as info:
        await _io(primary, second, on=False).broadcast(os.urandom(80))
    assert info.value.__cause__ is _NO_REPLY and second.broadcasts == []


@pytest.mark.parametrize(
    "failure", [NetworkError("timed out"), TlsPinMismatchError("pin mismatch"), RuntimeError("client broke")]
)
async def test_on_a_primary_failure_goes_to_the_second_operator(failure) -> None:
    primary, second, raw = _primary(), _second(), os.urandom(80)
    primary.fail = failure
    io = _io(primary, second, on=True)
    txid = await io.broadcast(raw)
    assert isinstance(txid, SecondOpinionTxid) and txid == _txid(raw) and txid.raw == raw
    assert second.broadcasts == [raw]

    second.fail = NetworkError("connection reset")
    with pytest.raises(NetworkError) as info:
        await io.broadcast(raw)
    assert type(info.value) is NetworkError and info.value.__cause__ is failure
    assert str(info.value) == f"radiant broadcast failed: {failure}"


async def test_on_a_pin_mismatch_in_the_round_raises_the_primary_failure(caplog) -> None:
    primary, second = _primary(), _second()
    primary.fail, second.fail = _NO_REPLY, TlsPinMismatchError("pin mismatch")
    with caplog.at_level(logging.ERROR), pytest.raises(NetworkError) as info:
        await _io(primary, second, on=True).broadcast(os.urandom(80))
    assert type(info.value) is NetworkError and info.value.__cause__ is _NO_REPLY
    assert any("TLS pin" in r.getMessage() for r in caplog.records)


async def test_a_tick_cancelled_after_an_unreachable_primary_holds_the_claim() -> None:
    primary, second = _primary(), _HangingNode("wss://electrum.beta.example/")
    primary.fail = _NO_REPLY
    ex, rec, fees, seen, tick = await _corroborating(primary, second)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(tick(), 0.5)
    assert [raw for raw, _left in ex._held.values()] == primary.broadcasts
    assert not seen.has_seen(_seen_key(rec)) and len(fees.outpoints) == 1
