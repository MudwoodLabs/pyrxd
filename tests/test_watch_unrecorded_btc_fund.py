"""The watchtower pages a BTC fund the record never took as its lock (#842).

``taker_funds_btc`` writes the signed funding transaction to the record before it broadcasts
(``pending_btc_funding_tx``) and replaces it with the locator once the lock confirms. A fund
interrupted in between leaves a NEGOTIATED record whose BTC may be on chain. The tower read that as
"no action due", so a maker claim with ``p`` on that HTLC went unobserved. Now it watches the HTLC the
record's own bytes pay, as a lock, and pages:

* a claim race or a refund that falls due through the BTC_LOCKED rules, each action starting with
  ``resume_interrupted_fund``, with no autonomy and situation tags of their own;
* a fund that went quiet (``PAGE_RESUME_FUND``, WARN, once) when some source sees it ``G`` deep;
* nothing for a healthy fund in flight, and no covenant read until the BTC side gives a reason. A
  fund not yet engaged pages CRITICAL once one confirming now could no longer be refunded before t_rxd
  (#982), read from the covenant's depth as a quorum of RXD sources vouches for it; a source without
  that read keeps the old silence (combined Mythos pass, 1.1).

The chain is ``tests._fake_btc_chain`` with a real funding transaction paying a real Taproot HTLC
built from the terms' keys. Reads go through the production ``MultiSourceBtcFundingReader`` (quorum 2
of 3), ``OutspendBtcClaimSource`` and ``ChainObserver``; pages through the production ``Reconciler``
and ``DedupAlerter``. Every refusal here has its honest twin.
"""

from __future__ import annotations

import dataclasses
import json
import os
import time

import pytest

from pyrxd.btc_wallet import taproot as t
from pyrxd.gravity.swap_coordinator import assert_timelock_margin, taker_refund_window_open
from pyrxd.gravity.swap_state import RecordRole, SwapRecord, SwapState
from pyrxd.gravity.watch.adapters import JsonDirRecordStore, OutspendBtcClaimSource
from pyrxd.gravity.watch.alerts import _ACK_LINE_RE, DedupAlerter, Severity
from pyrxd.gravity.watch.decide import (
    SITUATION_BTC_REFUND_DUE,
    SITUATION_CLAIM_RACE,
    SITUATION_CLAIM_RACE_UNASSESSABLE,
    SITUATION_UNRECORDED_FUND_PREFIX,
    SITUATION_UNRECORDED_FUND_STOPPED,
    SITUATION_UNRECORDED_FUND_TOO_LATE,
    SITUATION_UNRECORDED_FUND_TOO_LATE_CONFIRMED,
    SITUATION_UNRECORDED_FUND_TOO_LATE_CONFIRMED_SPENT,
    SITUATION_UNRECORDED_FUND_TOO_LATE_SPENT,
    SITUATION_UNRECORDED_FUND_TOO_LATE_SUFFIX,
    Intent,
    Observations,
    decide,
)
from pyrxd.gravity.watch.executor import ExecOutcome, PresignedRefund, RefundExecutor
from pyrxd.gravity.watch.quorum import ChainObserver
from pyrxd.gravity.watch.reconciler import SITUATION_RECONCILE_ERROR, Reconciler, reconcile_error_repage_s
from pyrxd.gravity.watch.unrecorded_fund import (
    DEFAULT_UNRECORDED_FUND_GRACE_BLOCKS,
    is_unrecorded_btc_fund,
    unrecorded_btc_fund_locator,
    unrecorded_fund_engaged,
    unrecorded_lock_view,
)
from pyrxd.network.bitcoin import MultiSourceBtcFundingReader
from pyrxd.security.errors import NetworkError, ValidationError
from pyrxd.security.units import ChainHeight, Confirmations
from tests._fake_btc_chain import AMOUNT_SATS, REFUND_SPK, T_BTC_BLOCKS, FakeBtcChain, FakeBtcSource, _xonly
from tests.test_swap_coordinator import _terms
from tests.test_watch_btc_spender_classification import BURIAL, COV_CONFS, T_RXD, TIP, _outspend, _policy

SWAP = "u1"
G = DEFAULT_UNRECORDED_FUND_GRACE_BLOCKS
_COVENANT = "ef" * 32 + ":0"
LOCKED_AT = TIP - COV_CONFS + 1
T_RXD_OPENS = LOCKED_AT + T_RXD
RESUME = "resume_interrupted_fund"


def _funding_tx(htlc_spk: bytes, *, amount: int = AMOUNT_SATS, change_first: bool = False) -> bytes:
    """A real (unsigned, legacy-serialised) transaction whose output 0 pays *htlc_spk* *amount*, with
    a change output: what ``taker_funds_btc`` records before its broadcast, as far as the tower reads it.
    ``change_first`` puts the change at output 0 and the HTLC at output 1."""
    change_spk = b"\x00\x14" + b"\x55" * 20
    htlc_out = amount.to_bytes(8, "little") + bytes([len(htlc_spk)]) + htlc_spk
    change_out = (5_000).to_bytes(8, "little") + bytes([len(change_spk)]) + change_spk
    outs = change_out + htlc_out if change_first else htlc_out + change_out
    return (
        (2).to_bytes(4, "little")
        + b"\x01"
        + os.urandom(32)
        + (0).to_bytes(4, "little")
        + b"\x00"
        + b"\xff\xff\xff\xff"
        + b"\x02"
        + outs
        + (0).to_bytes(4, "little")
    )


class _PendingChain(FakeBtcChain):
    """The fake chain, funded by a real transaction (so its txid is the one the record's bytes give),
    whose funding may be unmined (``funding_height=None``) or seen by no source (``funding_seen``)."""

    def __post_init__(self) -> None:
        super().__post_init__()
        self.funding_raw = _funding_tx(self.htlc.scriptpubkey)
        self.funding_txid = t.btc_txid_from_raw(self.funding_raw)
        self.locator = self.htlc.with_funding(t.BtcOutpoint(txid=self.funding_txid, vout=0), AMOUNT_SATS)
        self.funding_seen = True

    def funding_confirmations(self, at_head: int | None = None) -> int:
        if self.funding_height is None:
            return 0
        return super().funding_confirmations(at_head)

    def block_hash(self, height: int) -> str:
        if self.funding_height is None:
            return f"{self.fork}h{height}"
        return super().block_hash(height)

    def at_depth(self, depth: int) -> None:
        """Put the funding *depth* blocks deep (0: in the mempool)."""
        self.funding_height = None if depth == 0 else self.head - depth + 1


class _PendingSource(FakeBtcSource):
    """A fake source that also reads an unmined or unknown funding tx, and can lie about its depth."""

    def __init__(self, chain: _PendingChain, *, lie_funding_depth: int | None = None, **kw) -> None:
        super().__init__(chain, **kw)
        self.lie_funding_depth = lie_funding_depth
        self.funding_reads_fail = False

    def _height_of(self, txid: str) -> int | None:
        if txid == self.chain.funding_txid:
            if not self.chain.funding_seen:
                raise NetworkError(f"transaction {txid[:16]}… not found")
            height = self.chain.funding_height
            return height if height is not None and height <= self.head else None
        return super()._height_of(txid)

    async def confirmations(self, txid: str) -> int:
        if txid == self.chain.funding_txid and self.funding_reads_fail:
            raise NetworkError("tx status: 503")
        if txid == self.chain.funding_txid and self.lie_funding_depth is not None:
            self._up()
            return self.lie_funding_depth
        return await super().confirmations(txid)


class _Rxd:
    """A Radiant source that counts covenant reads."""

    def __init__(self) -> None:
        self.tip = TIP
        self.cov_confs: int | None = COV_CONFS
        self.covenant_reads = 0
        self.covenant_fails = False  # below quorum: every covenant read raises

    async def tip_height(self) -> ChainHeight:
        return ChainHeight(self.tip)

    async def covenant_confirmations(self, outpoint: str) -> Confirmations | None:
        self.covenant_reads += 1
        if self.covenant_fails:
            raise NetworkError("covenant depth below quorum")
        return None if self.cov_confs is None else Confirmations(self.cov_confs)


class _Channel:
    def __init__(self) -> None:
        self.sent: list = []

    async def send(self, page) -> None:
        self.sent.append(page)


class _Tower:
    """One taker's interrupted BTC fund, watched by the production observer, store and reconciler."""

    def __init__(
        self,
        tmp_path,
        *,
        depth: int = 1,
        role: RecordRole | None = RecordRole.TAKER,
        grace: int = G,
        hold: int = 2,
    ) -> None:
        self.chain = _PendingChain()
        self.chain.at_depth(depth)
        self.sources = [_PendingSource(self.chain) for _ in range(3)]
        self.reader = MultiSourceBtcFundingReader(self.sources, quorum=2)
        self.dir = tmp_path / "records"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.terms = dataclasses.replace(
            _terms(hashlock=self.chain.hashlock, t_btc_blocks=self.chain.t_btc_blocks, t_rxd_blocks=T_RXD),
            btc_claim_pubkey_xonly=_xonly(self.chain.maker),
            btc_refund_pubkey_xonly=_xonly(self.chain.taker),
        )
        # As taker_funds_btc leaves it: the covenant pinned, the funding bytes written, no locator.
        self.write(
            dataclasses.replace(
                SwapRecord(state=SwapState.NEGOTIATED, terms=self.terms, role=role).with_radiant_lock(_COVENANT, "51"),
                pending_btc_funding_tx=self.chain.funding_raw.hex(),
            )
        )
        self.rxd = _Rxd()
        self.grace = grace
        self.channel = _Channel()
        self.alerter = DedupAlerter(channel=self.channel, situation_hold_ticks=hold)
        self.store = JsonDirRecordStore(self.dir)
        self.build_observer()

    def build_observer(self, outspend_fns=None) -> None:
        src = OutspendBtcClaimSource(
            outspend_fns=outspend_fns or [_outspend(s) for s in self.sources], funding_reader=self.reader
        )
        self.observer = ChainObserver(
            btc=src, rxd=self.rxd, btc_burial_blocks=BURIAL, btc_network="bcrt", unrecorded_fund_grace_blocks=self.grace
        )

    def write(self, record: SwapRecord) -> None:
        (self.dir / f"{SWAP}.json").write_text(json.dumps(record.to_dict()))

    def record(self) -> SwapRecord:
        return SwapRecord.from_dict(json.loads((self.dir / f"{SWAP}.json").read_text()))

    def record_the_lock(self) -> None:
        """What a runner still alive (or ``resume_interrupted_fund``) does once the fund confirms."""
        self.write(self.record().with_counter_lock(self.chain.locator).with_state(SwapState.BTC_LOCKED))

    def reconciler(self, *, executor=None, clock=time.monotonic) -> Reconciler:
        return Reconciler(
            store=self.store,
            observer=self.observer,
            alerter=self.alerter,
            policy=_policy(),
            safety_window_blocks=6,
            executor=executor,
            clock=clock,
        )

    async def observe(self) -> Observations:
        return await self.observer.observe(SWAP, self.record())

    async def decide(self):
        return decide(record=self.record(), observations=await self.observe(), policy=_policy(), safety_window_blocks=6)

    def presign(self) -> None:
        blob = PresignedRefund(raw_tx=self.chain.refund_tx(), swap_id=SWAP)
        (self.dir / f"{SWAP}.refund.json").write_text(json.dumps(blob.to_dict()))

    def executor(self) -> RefundExecutor:
        return RefundExecutor(
            broadcaster=self.sources[0],
            blobs_dir=self.dir,
            network="bcrt",
            cap_sats=AMOUNT_SATS,
            refund_spk=REFUND_SPK,
            accept_single_source=True,
        )

    def near_t_rxd(self) -> None:
        self.rxd.tip = T_RXD_OPENS - 3
        self.rxd.cov_confs = self.rxd.tip - LOCKED_AT + 1


def _mine_claim(w: _Tower, *, buried: int = BURIAL) -> None:
    w.chain.submit(w.chain.claim_tx())
    w.chain.mine(buried)


# --------------------------------------------------------------------------- the record and the outpoint


def test_the_outpoint_is_output_0_of_the_records_own_bytes(tmp_path):
    w = _Tower(tmp_path)
    rec = w.record()
    assert is_unrecorded_btc_fund(rec)
    loc = unrecorded_btc_fund_locator(rec, network="bcrt")
    assert loc.funding_outpoint == t.BtcOutpoint(txid=w.chain.funding_txid, vout=0)
    assert loc.amount_sats == AMOUNT_SATS
    assert loc.script_tree.claim_script == w.chain.htlc.script_tree.claim_script


def test_bytes_that_do_not_pay_this_swaps_htlc_are_refused(tmp_path):
    w = _Tower(tmp_path)
    for raw in (
        _funding_tx(b"\x51\x20" + b"\x66" * 32),
        _funding_tx(w.chain.htlc.scriptpubkey, amount=AMOUNT_SATS - 1),
        # P12 (combined Mythos pass, 1.5): the HTLC at output 1 is not the fund's outpoint.
        _funding_tx(w.chain.htlc.scriptpubkey, change_first=True),
    ):
        rec = dataclasses.replace(w.record(), pending_btc_funding_tx=raw.hex())
        with pytest.raises(ValidationError, match="does not pay this swap's HTLC"):
            unrecorded_btc_fund_locator(rec, network="bcrt")


def test_the_lock_view_refuses_a_record_without_an_unrecorded_fund(tmp_path):
    """P11 (combined Mythos pass, 1.5): the BTC_LOCKED view is only for a record that is one."""
    w = _Tower(tmp_path)
    rec = w.record()
    assert unrecorded_lock_view(rec).state is SwapState.BTC_LOCKED, "the honest twin"
    for other in (
        dataclasses.replace(rec, pending_btc_funding_tx=None),
        dataclasses.replace(rec, role=RecordRole.MAKER),
        dataclasses.replace(rec, state=SwapState.BTC_LOCKED),
    ):
        with pytest.raises(ValidationError, match="needs a record with an unrecorded BTC fund"):
            unrecorded_lock_view(other)


def test_only_a_negotiated_takers_unrecorded_btc_fund_is_one(tmp_path):
    w = _Tower(tmp_path)
    rec = w.record()
    assert is_unrecorded_btc_fund(rec)
    assert is_unrecorded_btc_fund(dataclasses.replace(rec, role=None)), "a role-less record is the taker's"
    assert is_unrecorded_btc_fund(dataclasses.replace(rec, role=RecordRole.NONE))
    assert not is_unrecorded_btc_fund(dataclasses.replace(rec, role=RecordRole.MAKER))
    assert not is_unrecorded_btc_fund(dataclasses.replace(rec, pending_btc_funding_tx=None))
    assert not is_unrecorded_btc_fund(rec.with_counter_lock(w.chain.locator))


def test_engaged_threshold_is_the_grace_or_t_btc_when_that_is_sooner(tmp_path):
    rec = _Tower(tmp_path).record()  # t_btc 10 blocks
    kw = {"spend_seen": False, "grace_blocks": 3}
    assert not unrecorded_fund_engaged(rec, deepest_confirmations=None, **kw)
    assert not unrecorded_fund_engaged(rec, deepest_confirmations=2, **kw)
    assert unrecorded_fund_engaged(rec, deepest_confirmations=3, **kw)
    assert unrecorded_fund_engaged(rec, deepest_confirmations=0, spend_seen=True, grace_blocks=3)
    assert not unrecorded_fund_engaged(rec, deepest_confirmations=9, spend_seen=False, grace_blocks=50)
    assert unrecorded_fund_engaged(rec, deepest_confirmations=10, spend_seen=False, grace_blocks=50), "t_btc first"


def test_the_observer_refuses_a_grace_that_is_not_a_positive_int(tmp_path):
    w = _Tower(tmp_path)
    src = OutspendBtcClaimSource(outspend_fns=[_outspend(w.sources[0])], funding_reader=w.reader)
    for bad in (0, -1, True, 2.5):
        with pytest.raises(ValidationError, match="unrecorded_fund_grace_blocks"):
            ChainObserver(btc=src, rxd=w.rxd, btc_burial_blocks=BURIAL, unrecorded_fund_grace_blocks=bad)
    with pytest.raises(ValidationError, match="btc_network"):
        ChainObserver(btc=src, rxd=w.rxd, btc_burial_blocks=BURIAL, btc_network="")


# --------------------------------------------------------------------------- a healthy fund pages nothing


async def test_a_healthy_fund_pages_nothing_and_reads_no_covenant_until_it_is_recorded(tmp_path):
    w = _Tower(tmp_path, depth=0)
    rec = w.reconciler()
    for depth in (0, 0, 1, 1):
        w.chain.at_depth(depth)
        (res,) = await rec.tick()
        assert res.decision.intent is Intent.WATCH, res.decision.reason
        assert w.alerter.unacked_critical_count() == 0
    assert w.rxd.covenant_reads == 0, "a covenant read during a healthy fund pages an RXD source below quorum"
    w.record_the_lock()
    for _ in range(3):
        (res,) = await rec.tick()
        assert res.decision.intent is Intent.WATCH
    assert w.channel.sent == []
    assert w.alerter.unacked_critical_count() == 0


async def test_a_fund_no_source_has_seen_is_watched_and_reads_no_covenant(tmp_path):
    w = _Tower(tmp_path, depth=0)
    w.chain.funding_seen = False  # evicted, conflicted, or never sent
    for _ in range(3):
        (res,) = await w.reconciler().tick()
        assert res.decision.intent is Intent.WATCH
        assert "no source reports it" in res.decision.reason
    assert w.channel.sent == [] and w.rxd.covenant_reads == 0


async def test_a_failed_covenant_read_once_engaged_still_pages(tmp_path):
    """Once the BTC side engages, the lock rules need the covenant, so a failed read is the reconcile
    error it is for a recorded lock (the observer engages on the deepest depth, as decide())."""
    w = _Tower(tmp_path, depth=0)
    w.sources[0].lie_funding_depth = G
    w.rxd.covenant_fails = True
    (res,) = await w.reconciler().tick()
    assert res.error is not None
    assert [p.severity for p in w.channel.sent] == [Severity.CRITICAL]


# --------------------------------------------------------------------------- a fund that went quiet


async def test_an_interrupted_fund_at_the_grace_depth_pages_warn_once_with_a_source_lagging(tmp_path):
    w = _Tower(tmp_path, depth=G)
    w.sources[2].lag = G  # this source has not seen the funding block yet
    rec = w.reconciler()
    for _ in range(4):
        (res,) = await rec.tick()
        assert res.decision.intent is Intent.PAGE_RESUME_FUND, res.decision.reason
        assert res.decision.situation == SITUATION_UNRECORDED_FUND_STOPPED
        assert res.decision.recommended_action.startswith(RESUME)
        assert not (res.decision.autonomous_btc_refund or res.decision.autonomous_asset_claim)
    assert [p.severity for p in w.channel.sent] == [Severity.WARN]
    assert w.rxd.covenant_reads > 0


async def test_the_resume_warn_quotes_the_lock_rules_without_saying_nothing_else_is_due(tmp_path):
    """Combined Mythos pass, 1.4b: the WARN said "Nothing else is due yet: maker revealed p; awaiting
    burial", which reads as calm while p is public. It now quotes the lock rules as what they are."""
    w = _Tower(tmp_path, depth=G)
    _mine_claim(w, buried=1)
    d = await w.decide()
    assert d.intent is Intent.PAGE_RESUME_FUND, d.reason
    assert "Nothing else is due" not in d.reason
    assert "The rules for a recorded lock read: maker revealed p" in d.reason


async def test_an_unrecorded_fund_below_the_grace_depth_does_not_page(tmp_path):
    """The honest twin: a runner still inside its poll window is left alone."""
    w = _Tower(tmp_path, depth=G - 1)
    for _ in range(3):
        (res,) = await w.reconciler().tick()
        assert res.decision.intent is Intent.WATCH
    assert w.channel.sent == []


async def test_one_source_reporting_the_grace_depth_is_enough_to_page(tmp_path):
    """The WARN reads the deepest source, not the quorum: two sources at 0 cannot hold it down. One
    lying source can raise it: a spurious page, the safe direction."""
    w = _Tower(tmp_path, depth=0)
    w.sources[0].lie_funding_depth = G
    d = await w.decide()
    assert d.intent is Intent.PAGE_RESUME_FUND, d.reason
    assert (await w.observe()).btc_funding_confirmations == 0, "the quorum depth is still 0"


async def test_the_observer_reads_the_covenant_when_only_the_deepest_source_reaches_the_grace(tmp_path):
    """The observer and decide() must engage on the same depth: decide() reads the deepest source, so an
    observer gating on the quorum depth would leave the covenant unread under rules that need it."""
    w = _Tower(tmp_path, depth=0)
    w.sources[0].lie_funding_depth = G
    obs = await w.observe()
    assert w.rxd.covenant_reads == 1
    assert obs.asset_locked_at_height == ChainHeight(LOCKED_AT)


async def test_the_observer_reads_the_covenant_when_a_spender_is_named_that_is_not_a_claim(tmp_path):
    """Our own refund in the mempool names a spender without setting the claim trigger. decide() engages
    on it, so the observer must read the covenant too."""
    w = _Tower(tmp_path, depth=w_depth_past_t_btc())
    w.chain.submit(w.chain.refund_tx())
    for s in w.sources:
        s.funding_reads_fail = True  # no depth at all: only the spender engages
    obs = await w.observe()
    assert obs.btc_spenders_named and not obs.maker_has_claimed_btc and obs.btc_unrecorded_fund_deepest is None
    assert w.rxd.covenant_reads == 1
    # P10 (combined Mythos pass, 1.5): decide() engages on the named spender alone, so the reason is the
    # lock rules' (behind the lead), not the pre-engagement "nothing spends it".
    d = await w.decide()
    assert "the record never took the lock" in d.reason and "nothing spends it" not in d.reason, d.reason
    # ... and the observer engaged too: a failed covenant read is now the reconcile error.
    w.rxd.covenant_fails = True
    with pytest.raises(NetworkError):
        await w.observe()


async def test_one_source_claiming_an_unseen_fund_near_t_rxd_pages_critical_and_never_broadcasts(tmp_path):
    """Pinned on purpose (review of #842): one source is then the only evidence that BTC sits in an HTLC
    the maker can claim after refunding the covenant at t_rxd. The tower fails toward the page, which
    says the maturity could not be read; it never arms a broadcast."""
    w = _Tower(tmp_path, depth=0)
    w.chain.funding_seen = False
    w.sources[0].lie_funding_depth = G
    w.near_t_rxd()
    w.presign()
    (res,) = await w.reconciler(executor=w.executor()).tick()
    d = res.decision
    assert d.intent is Intent.PAGE_REFUND and d.urgent is True, d.reason
    assert "could not be read" in d.reason
    assert d.autonomous_btc_refund is False and res.executed is None
    assert [p.severity for p in w.channel.sent] == [Severity.CRITICAL]


@pytest.mark.parametrize("seen", [True, False], ids=["in-mempool", "seen-by-no-source"])
async def test_a_source_without_the_quorum_read_keeps_a_fund_not_yet_engaged_silent(tmp_path, seen):
    """Before #982 every tower watched a fund not yet engaged in silence near t_rxd (combined Mythos pass,
    1.1). The page now needs the covenant's depth from a quorum of RXD sources; a source without that
    read (one source, or a reader that cannot vouch) keeps the old silence, and reads no covenant."""
    w = _Tower(tmp_path, depth=0)
    w.chain.funding_seen = seen
    w.near_t_rxd()
    (res,) = await w.reconciler().tick()
    assert res.decision.intent is Intent.WATCH and w.channel.sent == []
    assert w.rxd.covenant_reads == 0


# --------------------------------------------------------------------------- too late to refund (#982)


class _QuorumRxd(_Rxd):
    """A Radiant source that also answers the covenant's depth by quorum (``None``: too few see it)."""

    def __init__(self) -> None:
        super().__init__()
        self.vouched: int | None = COV_CONFS
        self.vouched_fails = False
        self.vouched_reads = 0

    async def covenant_confirmations_by_quorum(self, outpoint: str) -> Confirmations | None:
        self.vouched_reads += 1
        if self.vouched_fails:
            raise NetworkError("covenant depth below quorum")
        return None if self.vouched is None else Confirmations(self.vouched)


def _quorum_tower(tmp_path, **kw) -> _Tower:
    w = _Tower(tmp_path, **kw)
    w.rxd = _QuorumRxd()
    w.build_observer()
    return w


def _age_to(w: _Tower, confs: int) -> None:
    w.rxd.tip = LOCKED_AT + confs - 1
    w.rxd.cov_confs = confs
    w.rxd.vouched = confs


def _first_paging_depth(funding_depth: int = 0) -> int:
    """The covenant depth from which a fund of this module's terms, *funding_depth* deep by a quorum (0:
    confirming now), could no longer have its refund buried before t_rxd less the safety window, by the
    rule itself: ``max(0, t_btc - d) + burial`` BTC blocks at the 2:1 block intervals of ``_policy``, plus 6."""
    needed = -(-(max(0, T_BTC_BLOCKS - funding_depth) + BURIAL) * 600 // 300) + 6
    return T_RXD + 2 - needed


@pytest.mark.parametrize("seen", [True, False], ids=["in-mempool", "seen-by-no-source"])
async def test_a_fund_not_yet_engaged_that_could_no_longer_be_refunded_pages_critical(tmp_path, seen):
    w = _quorum_tower(tmp_path, depth=0)
    w.chain.funding_seen = seen
    w.near_t_rxd()
    w.rxd.vouched = w.rxd.cov_confs
    w.presign()
    (res,) = await w.reconciler(executor=w.executor()).tick()
    d = res.decision
    assert d.intent is Intent.PAGE_SQUEEZED, d.reason
    assert d.situation == SITUATION_UNRECORDED_FUND_TOO_LATE
    assert "double-spend its funding input" in d.recommended_action and "abandon_unfunded" in d.recommended_action
    assert d.autonomous_btc_refund is False and d.autonomous_asset_claim is False and res.executed is None
    assert d.deadline_rxd_height == ChainHeight(T_RXD_OPENS)
    assert [p.severity for p in w.channel.sent] == [Severity.CRITICAL]
    assert w.rxd.covenant_reads == 0, "the max-depth covenant read stays off before engagement (F3)"


async def test_the_page_starts_at_the_depth_the_rule_names_and_not_before(tmp_path):
    first = _first_paging_depth()
    assert 1 < first < T_RXD, first
    w = _quorum_tower(tmp_path, depth=0)
    _age_to(w, first - 1)
    assert (await w.decide()).intent is Intent.WATCH
    _age_to(w, first)
    assert (await w.decide()).situation == SITUATION_UNRECORDED_FUND_TOO_LATE


async def test_HONEST_a_healthy_fund_a_runner_admitted_pages_nothing_while_it_confirms(tmp_path):
    """A runner on ``MarginPolicy.estimated()`` admits a fund only while ``assert_timelock_margin`` passes
    at the covenant's age. Funded at the last such age and still unconfirmed some blocks later, the fund
    pages nothing when the tower runs the same policy: the rule has no margin, and this margin (36 BTC
    blocks) exceeds the burial plus the safety window. A smaller margin, or a tower on other block
    intervals, can page a fund it admitted (review of #1058, finding 2; said in the rule's docstring)."""
    from pyrxd.gravity.swap_coordinator import MarginPolicy
    from pyrxd.gravity.watch.unrecorded_fund import unrecorded_fund_too_late

    runner = MarginPolicy.estimated()
    for t_btc, t_rxd in ((10, 200), (144, 400), (6, 144), (72, 288)):
        terms = dataclasses.replace(
            _terms(), t_btc=t.Timelock(t_btc, t.TimeUnit.BLOCKS), t_rxd=t.Timelock(t_rxd, t.TimeUnit.BLOCKS)
        )
        admitted = []
        for age in range(t_rxd):
            try:
                assert_timelock_margin(terms.t_btc, terms.t_rxd, runner, elapsed_blocks=age)
            except ValidationError:
                continue
            admitted.append(age)
        assert admitted, (t_btc, t_rxd)
        last = max(admitted)
        for later in range(last, last + 20):  # ~100 min of RXD blocks for the fund to confirm
            assert (
                unrecorded_fund_too_late(terms, covenant_confirmations=later + 1, policy=runner, safety_window_blocks=6)
                is None
            ), (t_btc, t_rxd, later)


@pytest.mark.parametrize("liar", [0, 2])
async def test_one_btc_source_over_reporting_the_fund_cannot_take_the_too_late_page_away(tmp_path, liar):
    """Engagement rests on the deepest BTC source. One that reports the unconfirmed fund G deep engages
    the lock rules, which alone would page only the resume WARN; a quorum sees no confirmation, so the
    too-late page stands (review of #1058, finding 1), at index 0 and at a later index."""
    w = _quorum_tower(tmp_path, depth=0)
    w.sources[liar].lie_funding_depth = G
    w.near_t_rxd()
    w.rxd.vouched = w.rxd.cov_confs
    (res,) = await w.reconciler().tick()
    d = res.decision
    assert d.situation == SITUATION_UNRECORDED_FUND_TOO_LATE, d.reason
    assert "double-spend its funding input" in d.recommended_action
    assert [p.severity for p in w.channel.sent] == [Severity.CRITICAL]


async def test_a_fund_a_quorum_sees_confirmed_is_judged_from_its_own_block(tmp_path):
    """A fund 2 deep needs 2 BTC blocks less than one confirming now: it does not page at the depth an
    unconfirmed fund would, does at its own, and is told to record the lock, not to double-spend
    (review of #1058, finding 3)."""
    w = _quorum_tower(tmp_path, depth=2)
    first = _first_paging_depth(2)
    assert first > _first_paging_depth(0)
    _age_to(w, _first_paging_depth(0))
    assert (await w.decide()).intent is Intent.WATCH
    _age_to(w, first)
    d = await w.decide()
    assert d.situation == SITUATION_UNRECORDED_FUND_TOO_LATE_CONFIRMED, d.reason
    assert d.recommended_action.startswith(f"the fund is confirmed: run {RESUME} to record the lock")
    assert "double-spend" not in d.recommended_action


async def test_past_t_rxd_the_page_says_how_long_ago_and_its_deadline_is_a_height(tmp_path):
    w = _quorum_tower(tmp_path, depth=0)
    _age_to(w, T_RXD + 30)
    w.rxd.tip = 5  # a stale tip on the one source answering it
    d = await w.decide()
    assert d.situation == SITUATION_UNRECORDED_FUND_TOO_LATE
    assert "t_rxd opened 29 RXD block(s) ago" in d.reason, d.reason
    assert d.deadline_rxd_height is not None and d.deadline_rxd_height >= 0


async def test_a_failed_quorum_read_pages_nothing(tmp_path):
    """F3 (Mythos review of #891): an RXD source below quorum must not page a healthy fund every tick.
    The quorum read failing is silent, as before #982."""
    w = _quorum_tower(tmp_path, depth=0)
    w.near_t_rxd()
    w.rxd.vouched_fails = True
    for _ in range(3):
        (res,) = await w.reconciler().tick()
        assert res.decision.intent is Intent.WATCH
    assert w.channel.sent == [] and w.rxd.vouched_reads == 3


async def test_a_young_covenant_pages_nothing(tmp_path):
    w = _quorum_tower(tmp_path, depth=0)
    for _ in range(3):
        (res,) = await w.reconciler().tick()
        assert res.decision.intent is Intent.WATCH, res.decision.reason
    assert w.channel.sent == [] and w.rxd.vouched_reads == 3


async def test_an_engaged_fund_nothing_spends_still_reads_the_quorum_depth(tmp_path):
    """A fund a quorum sees engaged can still be too late (re-review of #1058, finding 3), so the quorum
    read runs on every tick, a spend seen or not (test below)."""
    w = _quorum_tower(tmp_path, depth=G)
    obs = await w.observe()
    assert obs.btc_unrecorded_fund_covenant_confs == COV_CONFS and w.rxd.vouched_reads == 1


async def test_a_spend_seen_still_reads_the_quorum_depth(tmp_path):
    """One source naming a spender must not stop the too-late rule (re-review 2 of #1058, R1)."""
    w = _quorum_tower(tmp_path, depth=1)
    w.chain.submit(w.chain.claim_tx())
    obs = await w.observe()
    assert obs.maker_has_claimed_btc is True
    assert obs.btc_unrecorded_fund_covenant_confs == COV_CONFS and w.rxd.vouched_reads == 1


@pytest.mark.parametrize("depth", [0, 1, 2])
async def test_a_claim_the_lock_rules_only_watch_still_pages_critical_leading_with_the_spend(tmp_path, depth):
    """The maker's claim is in a mempool and the lock rules only watch ("maker revealed p"). Too late to
    refund, the tower pages CRITICAL, leading with the spend: unconfirmed, the advice checks the spend
    before any double-spend; confirmed, it follows the recorded swap (re-review N1; re-review 2, R1;
    re-review 3, S1)."""
    w = _quorum_tower(tmp_path, depth=max(depth, 1))
    w.chain.submit(w.chain.claim_tx())
    if depth == 0:
        w.chain.at_depth(0)
    _age_to(w, _first_paging_depth(depth) + 2)
    (res,) = await w.reconciler().tick()
    d = res.decision
    want = SITUATION_UNRECORDED_FUND_TOO_LATE_CONFIRMED_SPENT if depth else SITUATION_UNRECORDED_FUND_TOO_LATE_SPENT
    assert d.intent is Intent.PAGE_SQUEEZED and d.situation == want, d.reason
    assert "names a spender of its HTLC" in d.reason and "revealed p" in d.reason, d.reason
    if depth:
        assert d.recommended_action.startswith("a spender of the HTLC is named and the fund is confirmed: run")
        assert "double-spend" not in d.recommended_action
    else:
        assert d.recommended_action.startswith("a spender of the HTLC is named: check it and the fund")
    assert [p.severity for p in w.channel.sent] == [Severity.CRITICAL]


async def test_one_source_naming_an_unrelated_spender_cannot_silence_the_page(tmp_path):
    """One outspend source names a real but unrelated mempool transaction as the HTLC's spender. The lock
    rules read a claim 0 deep and watch; the too-late page still fires (re-review 2, R1). Driven through
    decide() with the observation such a source produces: a claim seen, 0 deep."""
    w = _quorum_tower(tmp_path, depth=0)
    _age_to(w, _first_paging_depth(0) + 2)  # too late, but before the claim race's own window
    # A real mempool transaction: every source reads it 0 deep, so the lock rules watch for its burial. A
    # spend seen engages the fund, so the observer reads the covenant's lock height too.
    obs = dataclasses.replace(
        await w.observe(),
        maker_has_claimed_btc=True,
        btc_claim_confirmations=Confirmations(0),
        asset_locked_at_height=ChainHeight(LOCKED_AT),
    )
    inner = decide(record=unrecorded_lock_view(w.record()), observations=obs, policy=_policy(), safety_window_blocks=6)
    assert inner.intent is Intent.WATCH, inner.reason  # the premise: the lock rules alone would only watch
    d = decide(record=w.record(), observations=obs, policy=_policy(), safety_window_blocks=6)
    assert d.intent is Intent.PAGE_SQUEEZED and d.situation == SITUATION_UNRECORDED_FUND_TOO_LATE_SPENT, d.reason
    # One source's word must not drop the double-spend (re-review 3 of #1058, S1).
    assert "one source's word" in d.reason and "mined or in a mempool" not in d.reason, d.reason
    assert "If they show neither, double-spend its funding input" in d.recommended_action, d.recommended_action


@pytest.mark.parametrize("quorum_depth", [None, 3], ids=["fund-unconfirmed", "fund-confirmed"])
async def test_a_buried_spender_one_source_names_keeps_the_double_spend_branch(tmp_path, quorum_depth):
    """One source names an unrelated transaction 100 deep as the HTLC's spender. The lock rules page it as
    a claim; while no quorum sees the fund confirmed, that page keeps the check-then-double-spend step,
    and with a quorum seeing the fund confirmed it does not (re-review 4 of #1058, S1)."""
    w = _quorum_tower(tmp_path, depth=0)
    _age_to(w, _first_paging_depth(0) + 2)
    obs = dataclasses.replace(
        await w.observe(),
        maker_has_claimed_btc=True,
        btc_claim_confirmations=Confirmations(100),
        asset_locked_at_height=ChainHeight(LOCKED_AT),
        btc_funding_confirmations=None if quorum_depth is None else Confirmations(quorum_depth),
    )
    d = decide(record=w.record(), observations=obs, policy=_policy(), safety_window_blocks=6)
    assert d.intent in (Intent.PAGE_CLAIM, Intent.PAGE_SQUEEZED), d.reason
    assert d.situation.startswith(SITUATION_UNRECORDED_FUND_PREFIX), d.situation
    branch = "the spender is one source's word: skip the steps below and double-spend its funding input"
    assert (branch in (d.recommended_action or "")) is (quorum_depth is None), d.recommended_action
    # The check leads the action, and the step has its own situation (re-review 5 of #1058, findings 1, 2).
    late = quorum_depth is None
    assert (d.recommended_action or "").startswith("First check the spender") is late, d.recommended_action
    assert "neither the spender nor the fund confirmed" in (d.recommended_action or "") or not late
    assert d.situation.endswith(SITUATION_UNRECORDED_FUND_TOO_LATE_SUFFIX) is late, d.situation


def _one_source_names(w: _Tower, other: str, confs: int, liar: int = 0):
    """Outspend reads where source *liar* names *other* as the HTLC's spender, and every source reads it
    *confs* deep (a real transaction, unrelated to the swap)."""
    for s in w.sources:
        real = s.confirmations

        async def confirmations(txid, real=real):
            return confs if txid == other else await real(txid)

        s.confirmations = confirmations
    fns = [_outspend(s) for s in w.sources]

    async def names_it(_txid, _vout):
        return True, other

    fns[liar] = names_it
    return fns


async def test_an_ack_of_the_claim_page_does_not_silence_its_too_late_step(tmp_path):
    """One source names a buried unrelated transaction while there is time left: a claim page goes out
    (unassessable: nothing shows that transaction spends the HTLC, so its depth is not a claim's)
    without the double-spend step, and the operator ACKs it. Once a fund confirming could no longer be
    refunded, the page gains the step under its own situation and goes out again (re-review 5 of #1058,
    finding 1)."""
    w = _quorum_tower(tmp_path, depth=0)
    w.build_observer(_one_source_names(w, os.urandom(32).hex(), 100))
    rec = w.reconciler()
    _age_to(w, T_RXD + 1 - 60)
    (res,) = await rec.tick()
    early = res.decision
    assert early.situation == SITUATION_UNRECORDED_FUND_PREFIX + SITUATION_CLAIM_RACE_UNASSESSABLE, early.reason
    assert "double-spend" not in (early.recommended_action or ""), early.recommended_action
    assert w.alerter.ack(SWAP, f"{early.intent.value}:{early.situation}") is True
    sent = len(w.channel.sent)
    _age_to(w, _first_paging_depth(0) + 2)
    (res,) = await rec.tick()
    d = res.decision
    assert d.situation == early.situation + SITUATION_UNRECORDED_FUND_TOO_LATE_SUFFIX, d.situation
    assert (d.recommended_action or "").startswith("First check the spender"), d.recommended_action
    assert len(w.channel.sent) == sent + 1 and w.channel.sent[-1].severity is Severity.CRITICAL


async def test_an_ack_of_the_confirmed_page_does_not_silence_the_page_for_a_claim(tmp_path):
    """The confirmed page says refund later; a claim seen after it says claim with p. An ACK of the first
    must not hold back the second (re-review 4 of #1058, finding 1)."""
    w = _quorum_tower(tmp_path, depth=1)
    _age_to(w, _first_paging_depth(1) + 2)
    rec = w.reconciler()
    (res,) = await rec.tick()
    assert res.decision.situation == SITUATION_UNRECORDED_FUND_TOO_LATE_CONFIRMED, res.decision.reason
    assert w.alerter.ack(SWAP, f"{Intent.PAGE_SQUEEZED.value}:{res.decision.situation}") is True
    w.chain.submit(w.chain.claim_tx())
    (res,) = await rec.tick()
    assert res.decision.situation == SITUATION_UNRECORDED_FUND_TOO_LATE_CONFIRMED_SPENT, res.decision.reason
    assert len(w.channel.sent) == 2 and w.channel.sent[-1].severity is Severity.CRITICAL


@pytest.mark.parametrize("fund_depth", [1, 7])
async def test_a_buried_claim_keeps_its_claim_page_even_when_too_late(tmp_path, fund_depth):
    """A page of the lock rules other than WATCH or the resume WARN stands when a spend is seen: the
    claim race is the page that matters (re-review of #1058, N1)."""
    w = _quorum_tower(tmp_path, depth=1)
    _mine_claim(w)
    _age_to(w, _first_paging_depth(fund_depth) + 2)
    obs = await w.observe()
    assert obs.btc_unrecorded_fund_covenant_confs is not None
    d = decide(record=w.record(), observations=obs, policy=_policy(), safety_window_blocks=6)
    assert d.intent is Intent.PAGE_CLAIM, d.reason
    assert d.situation.startswith(SITUATION_UNRECORDED_FUND_PREFIX), d.situation


async def test_an_ack_of_the_double_spend_page_does_not_silence_the_confirmed_page(tmp_path):
    """The advice flips once a quorum sees the fund confirmed, so the situation does too: an ACK given to
    "double-spend it" must not hold back "record the lock and refund" (re-review 2 of #1058, R2)."""
    w = _quorum_tower(tmp_path, depth=0)
    w.near_t_rxd()
    w.rxd.vouched = w.rxd.cov_confs
    rec = w.reconciler()
    (res,) = await rec.tick()
    assert res.decision.situation == SITUATION_UNRECORDED_FUND_TOO_LATE
    assert w.alerter.ack(SWAP, f"{Intent.PAGE_SQUEEZED.value}:{res.decision.situation}") is True
    await rec.tick()
    assert len(w.channel.sent) == 1, "the ACK held while the advice was the same"
    w.chain.at_depth(1)
    (res,) = await rec.tick()
    assert res.decision.situation == SITUATION_UNRECORDED_FUND_TOO_LATE_CONFIRMED, res.decision.reason
    assert len(w.channel.sent) == 2 and w.channel.sent[-1].severity is Severity.CRITICAL


@pytest.mark.parametrize(
    "depth,left,urgent",
    [(T_BTC_BLOCKS + 1, 10, True), (T_BTC_BLOCKS + 4, 13, True), (60, 17, True), (T_BTC_BLOCKS + 1, 30, False)],
)
async def test_a_refund_page_that_falls_due_too_late_is_urgent(tmp_path, depth, left, urgent):
    """Past t_btc the lock rules page the refund at WARN. While the refund can no longer be buried before
    t_rxd less the window it is urgent (CRITICAL), however deep the fund: no refund is on the record, so
    the burial is still owed in full (re-review 2 of #1058, R3; re-review 3, R3). With time left it is not."""
    assert -(-BURIAL * 600 // 300) + 6 > 17, "every urgent case is one the full burial cannot meet"
    w = _quorum_tower(tmp_path, depth=depth)
    _age_to(w, T_RXD - left + 1)
    (res,) = await w.reconciler().tick()
    d = res.decision
    assert d.intent is Intent.PAGE_REFUND, d.reason
    assert d.urgent is urgent, d.reason
    assert ("Urgent: the refund can no longer be buried" in d.reason) is urgent
    assert [p.severity for p in w.channel.sent] == [Severity.CRITICAL if urgent else Severity.WARN]


async def test_a_fund_a_quorum_sees_engaged_still_pages_critical_once_too_late(tmp_path):
    """At the grace depth a quorum sees the fund engaged, and the lock rules alone give the resume WARN.
    Once its refund can no longer be buried before t_rxd less the window it pages CRITICAL, with the
    confirmed fund's advice, and not a block earlier (re-review of #1058, finding 3)."""
    w = _quorum_tower(tmp_path, depth=G)
    first = _first_paging_depth(G)
    _age_to(w, first - 1)
    assert (await w.decide()).situation != SITUATION_UNRECORDED_FUND_TOO_LATE
    _age_to(w, first)
    (res,) = await w.reconciler().tick()
    d = res.decision
    assert d.intent is Intent.PAGE_SQUEEZED and d.situation == SITUATION_UNRECORDED_FUND_TOO_LATE_CONFIRMED, d.reason
    assert d.recommended_action.startswith(f"the fund is confirmed: run {RESUME} to record the lock")
    assert f"sees it {G} deep" in d.reason and "These bytes are confirmed" in d.reason, d.reason
    assert [p.severity for p in w.channel.sent] == [Severity.CRITICAL]


@pytest.mark.parametrize("liar", [0, 2])
async def test_one_btc_source_reporting_an_unseen_fund_deep_cannot_swap_the_page_for_a_refund_page(tmp_path, liar):
    """No honest source sees the fund, so no quorum depth is read, and the lock rules alone page the
    refund with a resume. The too-late page stands, saying the depth is unread and leading with a check
    (re-review of #1058, N5 and N2), at index 0 and at a later index."""
    w = _quorum_tower(tmp_path, depth=0)
    w.chain.funding_seen = False
    w.sources[liar].lie_funding_depth = G
    w.near_t_rxd()
    w.rxd.vouched = w.rxd.cov_confs
    d = await w.decide()
    assert d.intent is Intent.PAGE_SQUEEZED and d.situation == SITUATION_UNRECORDED_FUND_TOO_LATE, d.reason
    assert "no quorum depth was read" in d.reason, d.reason
    assert d.recommended_action.startswith(f"a source reports the fund {G} deep but no quorum depth was read")
    assert "None conf" not in d.reason


class _RxdOne:
    """One RXD source for the production quorum reader."""

    def __init__(self, cov: int | None, *, tip: int = TIP) -> None:
        from tests._source_hosts import distinct_host

        self.source_key = distinct_host()
        self.cov, self.tip = cov, tip

    async def tip_height(self) -> ChainHeight:
        return ChainHeight(self.tip)

    async def covenant_confirmations(self, outpoint: str) -> Confirmations | None:
        return None if self.cov is None else Confirmations(self.cov)


@pytest.mark.parametrize("liar", [0, 2])
async def test_one_rxd_source_over_reporting_the_covenant_depth_cannot_raise_the_page(tmp_path, liar):
    """The page reads the covenant's age from a quorum, not the deepest source: one source that reports
    the covenant near t_rxd, at index 0 or 2, moves nothing while the others see it young."""
    from pyrxd.gravity.watch.adapters import MultiSourceRxdChainSource

    sources = [_RxdOne(COV_CONFS) for _ in range(3)]
    sources[liar] = _RxdOne(T_RXD)
    rxd = MultiSourceRxdChainSource(sources, quorum=2)
    assert await rxd.covenant_confirmations(_COVENANT) == T_RXD  # the claim gate's MAX read is unchanged
    assert await rxd.covenant_confirmations_by_quorum(_COVENANT) == COV_CONFS
    w = _Tower(tmp_path, depth=0)
    w.rxd = rxd
    w.build_observer()
    (res,) = await w.reconciler().tick()
    assert res.decision.intent is Intent.WATCH and w.channel.sent == []


async def test_HONEST_two_rxd_sources_that_agree_the_covenant_is_old_raise_the_page(tmp_path):
    from pyrxd.gravity.watch.adapters import MultiSourceRxdChainSource

    old = T_RXD - 2
    rxd = MultiSourceRxdChainSource([_RxdOne(old), _RxdOne(old), _RxdOne(COV_CONFS)], quorum=2)
    assert await rxd.covenant_confirmations_by_quorum(_COVENANT) == old
    w = _Tower(tmp_path, depth=0)
    w.rxd = rxd
    w.build_observer()
    (res,) = await w.reconciler().tick()
    assert res.decision.situation == SITUATION_UNRECORDED_FUND_TOO_LATE, res.decision.reason


async def test_the_quorum_read_needs_a_majority_of_sources_to_see_the_covenant():
    from pyrxd.gravity.watch.adapters import MultiSourceRxdChainSource

    rxd = MultiSourceRxdChainSource([_RxdOne(T_RXD), _RxdOne(None), _RxdOne(None)], quorum=2)
    assert await rxd.covenant_confirmations_by_quorum(_COVENANT) is None


async def test_the_deepest_source_survives_the_others_failing(tmp_path):
    w = _Tower(tmp_path, depth=G)
    w.sources[0].down = True
    w.sources[1].down = True
    assert (await w.observe()).btc_unrecorded_fund_deepest == G


# --------------------------------------------------------------------------- a claim on the unrecorded fund


async def test_a_buried_claim_on_an_unrecorded_fund_pages_the_claim_race_naming_the_resume_first(tmp_path):
    w = _Tower(tmp_path, depth=1)
    _mine_claim(w)
    rec = w.reconciler()
    (res,) = await rec.tick()
    d = res.decision
    assert d.intent is Intent.PAGE_CLAIM, d.reason
    assert d.situation == SITUATION_UNRECORDED_FUND_PREFIX + SITUATION_CLAIM_RACE
    assert d.recommended_action.startswith(RESUME + " ")
    assert "reconcile_counter_leg" in d.recommended_action
    assert d.autonomous_asset_claim is False, "a claim the record cannot run must not arm the ClaimExecutor"
    assert [p.severity for p in w.channel.sent] == [Severity.CRITICAL]
    assert w.alerter.unacked_critical_count() == 1


async def test_the_same_claim_on_a_recorded_lock_arms_the_claim(tmp_path):
    """The honest twin: once the lock is on the record the BTC_LOCKED rules apply unchanged."""
    w = _Tower(tmp_path, depth=1)
    _mine_claim(w)
    w.record_the_lock()
    d = await w.decide()
    assert d.intent is Intent.PAGE_CLAIM and d.situation == SITUATION_CLAIM_RACE
    assert d.autonomous_asset_claim is True
    assert not d.recommended_action.startswith(RESUME)


async def test_a_lying_primary_that_hides_the_claim_does_not_suppress_the_page(tmp_path):
    w = _Tower(tmp_path, depth=1)
    _mine_claim(w)
    w.sources[0].hide_spender = True  # the first source reads the outpoint unspent
    d = await w.decide()
    assert d.intent is Intent.PAGE_CLAIM, d.reason


async def test_an_ack_before_the_resume_does_not_carry_over_to_the_recorded_swap(tmp_path):
    w = _Tower(tmp_path, depth=1)
    _mine_claim(w)
    rec = w.reconciler()
    (res,) = await rec.tick()
    key = f"{Intent.PAGE_CLAIM.value}:{res.decision.situation}"
    assert _ACK_LINE_RE.match(f"{SWAP} {key}"), "the inbox must accept the page's ack: line"
    assert w.alerter.ack(SWAP, key) is True
    await rec.tick()
    assert len(w.channel.sent) == 1, "the ACK held while the situation was open"
    w.record_the_lock()
    (res,) = await rec.tick()
    # The recorded swap's claim may be armed, so #976 suffixes the executor's outcome (claim_race:none).
    situation = res.decision.situation
    assert situation == SITUATION_CLAIM_RACE or situation.startswith(SITUATION_CLAIM_RACE + ":"), situation
    assert len(w.channel.sent) == 2, "the recorded swap's claim page was silenced by the unrecorded one's ACK"
    assert w.alerter.unacked_critical_count() == 1


# --------------------------------------------------------------------------- a refund that falls due


async def test_a_matured_unrecorded_fund_pages_the_refund_and_never_broadcasts(tmp_path):
    w = _Tower(tmp_path, depth=w_depth_past_t_btc())
    w.presign()  # even with a pre-signed refund on disk beside the record
    (res,) = await w.reconciler(executor=w.executor()).tick()
    d = res.decision
    assert d.intent is Intent.PAGE_REFUND, d.reason
    assert d.situation == SITUATION_UNRECORDED_FUND_PREFIX + SITUATION_BTC_REFUND_DUE
    assert d.recommended_action.startswith(RESUME) and "taker_refund_btc" in d.recommended_action
    assert d.autonomous_btc_refund is False
    assert res.executed is None
    assert w.chain.mempool is None and all(not s.broadcasts for s in w.sources)
    # 1.4a/1.4c: the recorded lock's armed-refund note is false here, and every sentence ends.
    assert "If this tower is armed" not in d.reason
    assert ". Not autonomous: the lock is not on the record." in d.reason


async def test_a_matured_unrecorded_fund_with_no_covenant_ends_each_sentence(tmp_path):
    """1.4c: the never-locked page's reason ends without a full stop; the suffix must not run on."""
    w = _Tower(tmp_path, depth=w_depth_past_t_btc())
    w.write(dataclasses.replace(w.record(), radiant_covenant_outpoint=None))
    d = await w.decide()
    assert d.intent is Intent.PAGE_REFUND and "maker never locked" in d.reason, d.reason
    assert "leg. Not autonomous: the lock is not on the record." in d.reason
    # With the spender unclassified the inner reason has no note and no full stop of its own.
    obs = dataclasses.replace(
        await w.observe(), btc_spend_classified=False, btc_disposition=None, btc_disposition_reason=None
    )
    d = decide(record=w.record(), observations=obs, policy=_policy(), safety_window_blocks=6)
    assert d.intent is Intent.PAGE_REFUND and "If this tower is armed" not in d.reason, d.reason
    assert "leg. Not autonomous: the lock is not on the record." in d.reason


async def test_the_same_matured_fund_once_recorded_is_autonomous(tmp_path):
    """The honest twin: the recorded lock with its pre-signed refund broadcasts as before."""
    w = _Tower(tmp_path, depth=w_depth_past_t_btc())
    w.presign()
    w.record_the_lock()
    (res,) = await w.reconciler(executor=w.executor()).tick()
    assert res.decision.autonomous_btc_refund is True
    assert res.executed is ExecOutcome.BROADCAST


async def test_a_matured_unrecorded_fund_near_t_rxd_is_critical(tmp_path):
    w = _Tower(tmp_path, depth=w_depth_past_t_btc())
    w.near_t_rxd()
    rec = w.reconciler()
    for _ in range(2):
        (res,) = await rec.tick()
        assert res.decision.intent is Intent.PAGE_REFUND and res.decision.urgent is True
    assert [p.severity for p in w.channel.sent] == [Severity.CRITICAL, Severity.CRITICAL]


def w_depth_past_t_btc() -> int:
    return FakeBtcChain().t_btc_blocks + 1


# --------------------------------------------------------------------------- what it leaves alone


async def test_a_corrupt_pending_fund_pages_rather_than_watching(tmp_path):
    w = _Tower(tmp_path)
    w.write(dataclasses.replace(w.record(), pending_btc_funding_tx=_funding_tx(b"\x51\x20" + b"\x66" * 32).hex()))
    (res,) = await w.reconciler().tick()
    assert res.decision.intent is Intent.PAGE_SQUEEZED
    assert "does not pay this swap's HTLC" in res.decision.reason
    assert [p.severity for p in w.channel.sent] == [Severity.CRITICAL]


async def test_a_makers_record_carrying_funding_bytes_is_not_read_as_a_taker_fund(tmp_path):
    w = _Tower(tmp_path, depth=G, role=RecordRole.MAKER)
    d = await w.decide()
    assert d.intent is Intent.WATCH and d.reason == "no action due in negotiated"
    assert w.rxd.covenant_reads == 0


async def test_an_observer_that_does_not_read_the_fund_keeps_the_old_watch(tmp_path):
    w = _Tower(tmp_path, depth=G)
    obs = Observations(maker_has_claimed_btc=False, now_rxd_height=ChainHeight(TIP))
    d = decide(record=w.record(), observations=obs, policy=_policy(), safety_window_blocks=6)
    assert d.intent is Intent.WATCH and "does not read the unrecorded BTC fund" in d.reason


def test_the_unrecorded_fund_fields_are_validated():
    base = {"maker_has_claimed_btc": False, "now_rxd_height": ChainHeight(TIP)}
    with pytest.raises(ValidationError, match="grace_blocks is set exactly"):
        Observations(**base, btc_unrecorded_fund=True)
    with pytest.raises(ValidationError, match="grace_blocks is set exactly"):
        Observations(**base, btc_unrecorded_fund_grace_blocks=3)
    with pytest.raises(ValidationError, match="deepest needs it"):
        Observations(**base, btc_unrecorded_fund_deepest=Confirmations(1))
    with pytest.raises(ValidationError, match="positive int"):
        Observations(**base, btc_unrecorded_fund=True, btc_unrecorded_fund_grace_blocks=0)
    Observations(**base, btc_unrecorded_fund=True, btc_unrecorded_fund_grace_blocks=3)  # the honest twin


def test_the_resume_gate_refuses_a_re_send_wherever_the_tower_says_t_rxd_is_near(tmp_path):
    """Combined Mythos pass, 1.3: near t_rxd the pages for an unrecorded fund start with
    ``resume_interrupted_fund``. Pin the order of the two rules: the resume's own pre-lock gate
    (``assert_timelock_margin`` with the covenant's age elapsed) refuses a re-send at every covenant age
    where the tower's safety window is open, so near t_rxd a resume can only record a fund that has
    already confirmed (``resume_interrupted_fund`` records that with no gate), never send one. The two
    rules use different margins, so this holds for the policy here, not for every pairing."""
    # This module's terms fail the margin at age 0 already, which would make the pin vacuous: widen t_rxd
    # so the gate passes at a young covenant (asserted below) and the pin can fail.
    terms = dataclasses.replace(_Tower(tmp_path).record().terms, t_rxd=t.Timelock(200, t.TimeUnit.BLOCKS))
    policy = _policy()
    assert_timelock_margin(terms.t_btc, terms.t_rxd, policy, elapsed_blocks=1)  # the honest twin
    window_open_ages = []
    for age in range(1, terms.t_rxd.value + 10):
        if not taker_refund_window_open(
            now_block_height=ChainHeight(LOCKED_AT + age - 1),
            asset_locked_at_height=ChainHeight(LOCKED_AT),
            t_rxd=terms.t_rxd,
            safety_window_blocks=6,
            maker_has_claimed_btc=False,
            block_interval_s=policy.block_interval_s,
        ):
            continue
        window_open_ages.append(age)
        with pytest.raises(ValidationError):
            assert_timelock_margin(terms.t_btc, terms.t_rxd, policy, elapsed_blocks=age)
    assert window_open_ages, "the window never opened: the pin checked nothing"


# --------------------------------------------------------------------------- guards a mutation review found unpinned


@pytest.mark.parametrize("liar", [0, 2])
async def test_a_spender_no_source_knows_does_not_turn_the_too_late_page_into_an_error(tmp_path, liar):
    """One outspend source, at index 0 or 2, names a txid no source knows, so its depth read raises
    NetworkError. The fund is unconfirmed and too late: the tick still pages it, asking for a check of the
    spender, and is not a reconcile error (Mythos review of #1058, F2). Honest twin for a spender every
    source knows: ``test_a_buried_claim_keeps_its_claim_page_even_when_too_late``."""
    w = _quorum_tower(tmp_path, depth=0)
    fns = [_outspend(s) for s in w.sources]
    unknown = os.urandom(32).hex()

    async def names_it(_txid, _vout):
        return True, unknown

    fns[liar] = names_it
    w.build_observer(fns)
    _age_to(w, _first_paging_depth(0) + 2)
    (res,) = await w.reconciler().tick()
    d = res.decision
    assert not d.situation.startswith("reconcile_error"), d.reason
    assert d.situation.endswith(SITUATION_UNRECORDED_FUND_TOO_LATE_SUFFIX), (d.situation, d.reason)
    assert (d.recommended_action or "").startswith("First check the spender"), d.recommended_action


def _names_an_unknown_spender(w: _Tower, liar: int) -> None:
    """Outspend source *liar* names a txid no source knows; the others read the chain."""
    fns = [_outspend(s) for s in w.sources]
    unknown = os.urandom(32).hex()

    async def names_it(_txid, _vout):
        return True, unknown

    fns[liar] = names_it
    w.build_observer(fns)


@pytest.mark.parametrize("liar", [0, 2])
async def test_an_ack_of_an_unassessable_claim_page_holds_for_one_repage_bound(tmp_path, liar):
    """The fund is confirmed and one source names a spender no source knows. An ACK of the unassessable
    claim page holds inside one repage bound; past it the page goes out again under a new situation
    (final re-review of #1058, 1)."""
    w = _quorum_tower(tmp_path, depth=1)
    _names_an_unknown_spender(w, liar)
    now = [1000.0]
    rec = w.reconciler(clock=lambda: now[0])
    bound = reconcile_error_repage_s(_policy(), 6)
    (first,) = await rec.tick()
    d = first.decision
    unassessable = SITUATION_UNRECORDED_FUND_PREFIX + SITUATION_CLAIM_RACE_UNASSESSABLE
    assert d.situation.startswith(unassessable), (d.situation, d.reason)
    assert [p.severity for p in w.channel.sent] == [Severity.CRITICAL]
    assert w.alerter.ack(SWAP, f"{d.intent.value}:{d.situation}") is True

    now[0] += bound - 1.0  # inside the bound: the ACK holds
    await rec.tick()
    assert len(w.channel.sent) == 1 and w.alerter.unacked_critical_count() == 0

    now[0] += 2.0  # past the bound: the same lie pages again
    (later,) = await rec.tick()
    assert later.decision.situation.startswith(unassessable), later.decision.situation
    assert later.decision.situation != d.situation, later.decision.situation
    assert len(w.channel.sent) == 2 and w.channel.sent[-1].severity is Severity.CRITICAL
    assert w.alerter.unacked_critical_count() == 1


async def _assert_an_ack_holds_for_one_repage_bound(w: _Tower) -> tuple[str, str]:
    """Tick, ACK the CRITICAL it sends, tick just inside one repage bound (nothing new goes out) and just
    past it (a new CRITICAL goes out under another situation). Returns both situations."""
    now = [1000.0]
    rec = w.reconciler(clock=lambda: now[0])
    bound = reconcile_error_repage_s(_policy(), 6)
    (first,) = await rec.tick()
    d = first.decision
    assert [p.severity for p in w.channel.sent] == [Severity.CRITICAL], (d.situation, d.reason)
    assert w.alerter.ack(SWAP, f"{d.intent.value}:{d.situation}") is True

    now[0] += bound - 1.0  # inside the bound: the ACK holds
    await rec.tick()
    assert len(w.channel.sent) == 1 and w.alerter.unacked_critical_count() == 0

    now[0] += 2.0  # past the bound: the same lie pages again
    (later,) = await rec.tick()
    assert later.decision.intent is d.intent, later.decision.reason
    assert later.decision.situation != d.situation, later.decision.situation
    assert len(w.channel.sent) == 2 and w.channel.sent[-1].severity is Severity.CRITICAL
    assert w.alerter.unacked_critical_count() == 1
    return d.situation, later.decision.situation


@pytest.mark.parametrize("liar", [0, 2])
async def test_an_ack_of_a_too_late_unassessable_claim_page_holds_for_one_repage_bound(tmp_path, liar):
    """The fund is unconfirmed and too late to refund, and one source names a spender no source knows.
    An ACK of that page holds inside one repage bound; past it the page goes out again under a new
    situation (re-review of the final round of #1058, 1 and 3)."""
    w = _quorum_tower(tmp_path, depth=0)
    _names_an_unknown_spender(w, liar)
    _age_to(w, _first_paging_depth(0) + 2)
    first, later = await _assert_an_ack_holds_for_one_repage_bound(w)
    unassessable = SITUATION_UNRECORDED_FUND_PREFIX + SITUATION_CLAIM_RACE_UNASSESSABLE
    assert first == unassessable + SITUATION_UNRECORDED_FUND_TOO_LATE_SUFFIX, first
    assert later.startswith(first), later


async def test_an_ack_of_an_assessable_claim_page_holds_for_one_repage_bound(tmp_path):
    """The fund is confirmed, there is time left, and the maker's claim is buried. An ACK of the claim page holds inside one repage bound; past it the page goes
    out again under a new situation (re-review of the final round of #1058, 1 and 3)."""
    w = _quorum_tower(tmp_path, depth=1)
    _mine_claim(w)
    _age_to(w, T_RXD + 1 - 60)
    d = await w.decide()
    assert d.intent is Intent.PAGE_CLAIM, d.reason
    first, later = await _assert_an_ack_holds_for_one_repage_bound(w)
    assert first == SITUATION_UNRECORDED_FUND_PREFIX + SITUATION_CLAIM_RACE, first
    assert later.startswith(first), later


@pytest.mark.parametrize("liar", [0, 1, 2])
async def test_an_unrelated_mined_transaction_one_source_names_is_not_a_final_claim(tmp_path, liar):
    """Every source reads the transaction 100 deep, and none serves bytes of it that spend the HTLC."""
    w = _quorum_tower(tmp_path, depth=1)
    w.record_the_lock()
    w.build_observer(_one_source_names(w, os.urandom(32).hex(), 100, liar))
    _age_to(w, T_RXD + 1 - 60)
    obs = await w.observe()
    assert obs.maker_has_claimed_btc and obs.btc_claim_confirmations is None
    d = await w.decide()
    assert d.situation == SITUATION_CLAIM_RACE_UNASSESSABLE and not d.autonomous_asset_claim, d.reason


async def test_a_mined_claim_every_source_serves_is_a_final_claim(tmp_path):
    w = _quorum_tower(tmp_path, depth=1)
    w.record_the_lock()
    _mine_claim(w)
    _age_to(w, T_RXD + 1 - 60)
    d = await w.decide()
    assert d.intent is Intent.PAGE_CLAIM and d.situation == SITUATION_CLAIM_RACE, d.reason


@pytest.mark.parametrize("liar", [0, 2])
async def test_the_too_late_step_on_an_unassessable_claim_carries_the_too_late_deadline(tmp_path, liar):
    """The unassessable claim page has no deadline of its own. With the too-late step it carries the one
    the same tower's too-late page has with no liar (final re-review of #1058, 2)."""
    w = _quorum_tower(tmp_path, depth=0)
    _age_to(w, _first_paging_depth(0) + 2)
    honest = await w.decide()
    assert honest.situation == SITUATION_UNRECORDED_FUND_TOO_LATE, honest.reason
    assert honest.deadline_rxd_height is not None
    _names_an_unknown_spender(w, liar)
    (res,) = await w.reconciler().tick()
    d = res.decision
    assert d.situation.startswith(SITUATION_UNRECORDED_FUND_PREFIX + SITUATION_CLAIM_RACE_UNASSESSABLE), d.situation
    assert d.situation.endswith(SITUATION_UNRECORDED_FUND_TOO_LATE_SUFFIX), d.situation
    assert d.deadline_rxd_height == honest.deadline_rxd_height, (d.deadline_rxd_height, d.reason)


@pytest.mark.parametrize("liar", [0, 2])
async def test_an_unknown_spender_of_a_recorded_lock_is_still_a_reconcile_error(tmp_path, liar):
    """With the lock on the record (BTC_LOCKED), a claim depth no quorum can read still raises into the
    reconcile error page: only an unrecorded fund tolerates it. Honest twin, the unrecorded fund:
    ``test_a_spender_no_source_knows_does_not_turn_the_too_late_page_into_an_error``
    (final re-review of #1058, 4)."""
    w = _quorum_tower(tmp_path, depth=1)
    w.record_the_lock()
    assert w.record().state is SwapState.BTC_LOCKED and w.record().btc_locator is not None
    _names_an_unknown_spender(w, liar)
    (res,) = await w.reconciler().tick()
    d = res.decision
    assert d.situation.startswith(SITUATION_RECONCILE_ERROR), (d.situation, d.reason)
    assert [p.severity for p in w.channel.sent] == [Severity.CRITICAL]


@pytest.mark.parametrize("fund_depth", [1, 2, G, T_BTC_BLOCKS - 1])
async def test_a_confirmed_fund_is_credited_exactly_its_depth(tmp_path, fund_depth):
    """A fund a quorum sees d deep (0 < d < t_btc) is credited d blocks, no more and no fewer: it pages at
    the depth the rule names for d and not one block before (Mythos review of #1058, U11)."""
    assert 0 < fund_depth < T_BTC_BLOCKS
    w = _quorum_tower(tmp_path, depth=fund_depth)
    first = _first_paging_depth(fund_depth)
    _age_to(w, first - 1)
    assert (await w.decide()).situation != SITUATION_UNRECORDED_FUND_TOO_LATE_CONFIRMED
    _age_to(w, first)
    assert (await w.decide()).situation == SITUATION_UNRECORDED_FUND_TOO_LATE_CONFIRMED


def _first_page_is_at(terms, policy, *, left: int, needed: int) -> None:
    """The rule pages from the covenant depth that leaves *left* RXD blocks, and not one block before."""
    from pyrxd.gravity.watch.unrecorded_fund import unrecorded_fund_too_late

    confs = terms.t_rxd.value - left + 1
    kw = {"policy": policy, "safety_window_blocks": 6}
    assert unrecorded_fund_too_late(terms, covenant_confirmations=confs - 1, **kw) is None
    assert unrecorded_fund_too_late(terms, covenant_confirmations=confs, **kw) == (left, needed)


def test_a_t_btc_in_seconds_is_converted_to_blocks_rounding_up():
    """6001 s is 11 BTC blocks at 600 s (up, not 10), so needed = (11 + 6) * 2 + 6 = 40 RXD blocks
    (Mythos review of #1058, U07 and U08)."""
    terms = dataclasses.replace(
        _terms(), t_btc=t.Timelock(6001, t.TimeUnit.SECONDS), t_rxd=t.Timelock(200, t.TimeUnit.BLOCKS)
    )
    _first_page_is_at(terms, _policy(), left=39, needed=40)


def test_a_reorg_depth_in_seconds_is_converted_to_blocks_rounding_up():
    """3601 s is 7 BTC blocks at 600 s (up, not 6), so needed = (10 + 7) * 2 + 6 = 40 RXD blocks
    (Mythos review of #1058, U09)."""
    terms = dataclasses.replace(
        _terms(), t_btc=t.Timelock(10, t.TimeUnit.BLOCKS), t_rxd=t.Timelock(200, t.TimeUnit.BLOCKS)
    )
    policy = dataclasses.replace(_policy(), btc_claim_reorg_depth=t.Timelock(3601, t.TimeUnit.SECONDS))
    _first_page_is_at(terms, policy, left=39, needed=40)


@pytest.mark.parametrize("liars", [(0, 1), (2, 3)], ids=["liars-first", "liars-last"])
async def test_a_minority_of_four_rxd_sources_cannot_set_the_quorum_depth(liars):
    """Two of four sources reach quorum 2, but the depth needs ``max(quorum, n // 2 + 1)`` = 3."""
    from pyrxd.gravity.watch.adapters import MultiSourceRxdChainSource

    deep = [T_RXD if i in liars else COV_CONFS for i in range(4)]
    rxd = MultiSourceRxdChainSource([_RxdOne(d) for d in deep], quorum=2)
    assert await rxd.covenant_confirmations_by_quorum(_COVENANT) == COV_CONFS
    only = [T_RXD if i in liars else None for i in range(4)]
    rxd = MultiSourceRxdChainSource([_RxdOne(d) for d in only], quorum=2)
    assert await rxd.covenant_confirmations_by_quorum(_COVENANT) is None


@pytest.mark.parametrize("liars", [(0, 1, 2), (1, 2, 3)], ids=["low-last", "low-first"])
async def test_HONEST_three_of_four_rxd_sources_that_agree_are_read(liars):
    from pyrxd.gravity.watch.adapters import MultiSourceRxdChainSource

    deep = [T_RXD if i in liars else COV_CONFS for i in range(4)]
    rxd = MultiSourceRxdChainSource([_RxdOne(d) for d in deep], quorum=2)
    assert await rxd.covenant_confirmations_by_quorum(_COVENANT) == T_RXD


@pytest.mark.parametrize("answering,read", [(2, False), (3, True)])
async def test_a_quorum_of_all_three_rxd_sources_is_not_met_by_a_majority(answering, read):
    """``max(quorum, n // 2 + 1)`` is the quorum itself when it is above the majority."""
    from pyrxd.gravity.watch.adapters import MultiSourceRxdChainSource

    rxd = MultiSourceRxdChainSource([_RxdOne(COV_CONFS if i < answering else None) for i in range(3)], quorum=3)
    got = await rxd.covenant_confirmations_by_quorum(_COVENANT)
    assert got == (COV_CONFS if read else None), got


class _RawQuorumRxd(_QuorumRxd):
    """A quorum read that answers with whatever it is given, unvalidated."""

    async def covenant_confirmations_by_quorum(self, outpoint: str):
        self.vouched_reads += 1
        return self.vouched


@pytest.mark.parametrize("bad", [0, True, str(T_RXD)], ids=["zero", "bool", "str"])
async def test_the_observer_drops_a_quorum_depth_that_is_not_a_positive_int(tmp_path, bad):
    """The read is optional and can raise a page, never an error: an invalid answer reads as unread."""
    w = _Tower(tmp_path, depth=0)
    w.rxd = _RawQuorumRxd()
    w.rxd.vouched = bad
    w.build_observer()
    (res,) = await w.reconciler().tick()
    assert res.error is None, res.error
    assert res.decision.intent is Intent.WATCH and w.channel.sent == [], res.decision.reason
    assert (await w.observe()).btc_unrecorded_fund_covenant_confs is None
    w.rxd.vouched = T_RXD  # the honest twin: a positive int is taken
    assert (await w.observe()).btc_unrecorded_fund_covenant_confs == T_RXD


def test_the_quorum_covenant_depth_is_a_positive_int_of_an_unrecorded_fund():
    base = {"maker_has_claimed_btc": False, "now_rxd_height": ChainHeight(TIP)}
    fund = {"btc_unrecorded_fund": True, "btc_unrecorded_fund_grace_blocks": G}
    with pytest.raises(ValidationError, match="needs btc_unrecorded_fund"):
        Observations(**base, btc_unrecorded_fund_covenant_confs=Confirmations(1))
    with pytest.raises(ValidationError, match="covenant_confs must be a positive int"):
        Observations(**base, **fund, btc_unrecorded_fund_covenant_confs=Confirmations(0))
    ok = Observations(**base, **fund, btc_unrecorded_fund_covenant_confs=Confirmations(1))
    assert ok.btc_unrecorded_fund_covenant_confs == 1


@pytest.mark.parametrize(
    "rxd_low,btc_single,low",
    [(False, False, False), (True, False, True), (False, True, True)],
    ids=["corroborated", "one-rxd-source", "one-btc-source"],
)
async def test_the_too_late_page_is_low_corroboration_exactly_when_the_read_is(tmp_path, rxd_low, btc_single, low):
    w = _quorum_tower(tmp_path, depth=0)
    _age_to(w, _first_paging_depth(0))
    obs = dataclasses.replace(await w.observe(), low_corroboration=rxd_low, btc_single_source=btc_single)
    d = decide(record=w.record(), observations=obs, policy=_policy(), safety_window_blocks=6)
    assert d.situation == SITUATION_UNRECORDED_FUND_TOO_LATE, d.reason
    assert d.low_corroboration is low


async def test_a_refund_page_already_urgent_does_not_gain_the_too_late_sentence(tmp_path):
    """The lock rules mark the refund urgent on their own near t_rxd; the sentence is for the page they
    would have left at WARN (``test_a_refund_page_that_falls_due_too_late_is_urgent``)."""
    w = _quorum_tower(tmp_path, depth=w_depth_past_t_btc())
    _age_to(w, T_RXD - 2)
    obs = await w.observe()
    inner = decide(record=unrecorded_lock_view(w.record()), observations=obs, policy=_policy(), safety_window_blocks=6)
    assert inner.intent is Intent.PAGE_REFUND and inner.urgent is True, inner.reason  # the premise
    d = decide(record=w.record(), observations=obs, policy=_policy(), safety_window_blocks=6)
    assert d.intent is Intent.PAGE_REFUND and d.urgent is True, d.reason
    assert "Urgent: the refund can no longer be buried" not in d.reason, d.reason


@pytest.mark.parametrize(
    "past,said",
    [
        (-1, "t_rxd opens in 1 RXD block(s)"),
        (0, "t_rxd opened 0 RXD block(s) ago"),
        (1, "t_rxd opened 1 RXD block(s) ago"),
    ],
)
async def test_the_too_late_page_says_opened_from_0_blocks_left(tmp_path, past, said):
    """Blocks left is ``t_rxd - covenant_confirmations + 1``."""
    w = _quorum_tower(tmp_path, depth=0)
    _age_to(w, T_RXD + 1 + past)
    d = await w.decide()
    assert d.situation == SITUATION_UNRECORDED_FUND_TOO_LATE, d.reason
    assert said in d.reason, d.reason
