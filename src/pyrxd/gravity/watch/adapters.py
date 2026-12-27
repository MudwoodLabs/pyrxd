"""Concrete transports for the watchtower daemon shell (v1 alert-only, BTC).

Thin adapters that satisfy the watchtower ports by composing EXISTING pyrxd network
code — they add no new heavy dependencies, so they can live in the package while the
operational entrypoint (arg parsing, real-client construction, the poll loop) stays in
``pyrxd.gravity.watch.run`` (console script ``pyrxd-watchtower``).

* :class:`JsonDirRecordStore` — discovers the operator's in-flight swaps from a
  directory of ``SwapRecord`` JSON files (the same JSON the coordinator persists),
  skipping terminal swaps and unreadable files, and lists a bounded number of legacy
  terminal BTC and ETH records for the D9 net (#850 PR 9b, PR 10).
* :class:`ElectrumRxdChainSource` — ``RxdChainSource`` over any client exposing
  ``get_tip_height()`` + ``get_transaction_verbose(txid)`` (ElectrumXClient, or a thin
  ssh-tr shim). RXD is single-source in v1 (the ``ChainObserver`` flags it).
* :class:`OutspendBtcClaimSource` — ``BtcClaimSource`` from an injected ``outspend``
  callable (spend detection) + a ``BtcFundingReader`` for the quorum-agreed depth
  (wire ``MultiSourceBtcFundingReader`` here), and the spender classification over that
  reader's sources (``spend_disposition``, #850 PR 9b). :func:`mempool_space_outspend` is the
  default outspend backend.
* :class:`LoggingAlertChannel` / :class:`CallbackAlertChannel` — the page sinks; the
  callback channel is where the shell plugs an authenticated webhook / push.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from pyrxd.btc_wallet.disposition import BtcCounterDisposition, read_btc_counter_disposition
from pyrxd.btc_wallet.taproot import BtcHtlcLocator
from pyrxd.eth_wallet.locator import EthHtlcLocator
from pyrxd.gravity.record_sink import JsonFileRecordSink
from pyrxd.gravity.swap_state import AbortReason, RecordFromNewerPyrxd, RecordRole, SwapRecord, is_terminal
from pyrxd.gravity.watch.alerts import Page, Severity
from pyrxd.gravity.watch.decide import LEGACY_TERMINAL_STATES
from pyrxd.gravity.watch.quorum import BtcClaimStatus
from pyrxd.network.source_identity import SourceKey, require_distinct_sources
from pyrxd.security.errors import NetworkError, ValidationError, is_transport_failure
from pyrxd.security.units import ChainHeight, Confirmations

logger = logging.getLogger(__name__)

__all__ = [
    "LEGACY_CHECKS_PER_TICK",
    "LEGACY_MARKER_SUFFIX",
    "CallbackAlertChannel",
    "CompositeAlertChannel",
    "ElectrumRxdChainSource",
    "JsonDirRecordStore",
    "LoggingAlertChannel",
    "MempoolClaimBytesSource",
    "MultiSourceRxdChainSource",
    "OutspendBtcClaimSource",
    "WebhookAlertChannel",
    "mempool_space_outspend",
    "mempool_space_outspend_status",
    "mempool_space_tx_hex",
    "page_to_dict",
]


def page_to_dict(page: Page) -> dict:
    """Stable JSON shape for a :class:`Page` (the webhook body / dead-man payload)."""
    return {
        "swap_id": page.swap_id,
        "intent": page.intent.value if page.intent is not None else None,
        "severity": page.severity.value,
        "message": page.message,
        "recommended_action": page.recommended_action,
        "deadline_rxd_height": page.deadline_rxd_height,
        "low_corroboration": page.low_corroboration,
    }


#: At most this many legacy terminal records are read per tick (design §5.2 item 2), so the chain reads
#: the D9 net adds are bounded however many old records a directory holds. CHOSEN, not measured.
LEGACY_CHECKS_PER_TICK = 5
#: The tower's marker beside a legacy record it has checked conclusively (D13): ``<swap_id>`` + this.
LEGACY_MARKER_SUFFIX = ".legacy-checked.json"


def is_legacy_candidate(record: SwapRecord) -> bool:
    """A terminal record that an old pyrxd ended on its counter-leg refund's broadcast (D9, design
    §5.2): BTC since PR 9b, ETH since PR 10.

    ABORTED or MUTUAL_REFUND, a counter leg that was funded (a BTC or ETH locator for its chain), no
    ``counter_disposition`` (a 0.27 coordinator records the chain read that ends a record), not a
    maker's record (the counter leg is the taker's), and not ended by an explicit 0.27 step that
    reads no refund: the operator's abandon, or the taker's ``abandon_unfunded``. Whether the marker
    exists is the store's question."""
    locator = record.counterchain_locator
    funded = (record.terms.counter_chain == "btc" and isinstance(locator, BtcHtlcLocator)) or (
        record.terms.counter_chain == "eth" and isinstance(locator, EthHtlcLocator)
    )
    return (
        record.state in LEGACY_TERMINAL_STATES
        and funded
        and record.counter_disposition is None
        and record.role is not RecordRole.MAKER
        and record.abort_reason not in (AbortReason.OPERATOR_ABANDONED, AbortReason.TAKER_NEVER_FUNDS)
    )


class JsonDirRecordStore:
    """``RecordStore`` over a directory of ``SwapRecord`` JSON files (``<swap_id>.json``).

    The swap id is the file stem. ONE corrupt file is skipped (logged) — it must not blind the
    tower to the rest. But two BLIND conditions RAISE (red-team MEDIUM — the reconciler turns a
    raise into a PAGE, so "watching nothing" can never masquerade as a healthy swaps=0 tick):
      * the records dir does not exist (typo / unmounted / wrong path);
      * files are present but EVERY one is unreadable (we can read none of them).
    A genuinely empty existing dir returns ``[]`` (0 swaps, healthy).

    It never writes a record. Its one write is the D9 marker (:meth:`mark_legacy_checked`), a sidecar
    beside a legacy terminal record (D13).
    """

    def __init__(self, records_dir: str | Path) -> None:
        self._dir = Path(records_dir)
        #: ``(swap_id, reason)`` for every record the last :meth:`list_active` could not read. The
        #: reconciler pages each one by name (#850 PR 3): a skipped record is a swap the tower is not
        #: watching, and a log line alone left that silent unless EVERY record failed.
        self.unreadable: list[tuple[str, str]] = []
        #: Legacy terminal records to read this tick (D9): at most :data:`LEGACY_CHECKS_PER_TICK`,
        #: in turn, so a record whose read never concludes cannot hold the others out.
        self.legacy: list[tuple[str, SwapRecord]] = []
        self._legacy_after: str | None = None
        self._legacy_from: str | None = None

    def legacy_marker_path(self, swap_id: str) -> Path:
        return self._dir / f"{swap_id}{LEGACY_MARKER_SUFFIX}"

    def mark_legacy_checked(self, swap_id: str, verdict: str, *, rxd_height: int, evidence: dict[str, Any]) -> Path:
        """Write the D9 marker for *swap_id*: atomically, mode 600, by the same temp-file, fsync and
        rename as :class:`~pyrxd.gravity.record_sink.JsonFileRecordSink`. It carries the verdict and
        what it rests on (the RXD height, and the spender read), so a restart does not read the
        record again. Raises :class:`NetworkError` when it cannot be written; the record is then
        read again on a later tick."""
        payload = {
            "version": 1,
            "swap_id": swap_id,
            "verdict": verdict,
            "rxd_height": int(rxd_height),
            "evidence": evidence,
        }
        path = self.legacy_marker_path(swap_id)
        JsonFileRecordSink._atomic_replace(
            path, json.dumps(payload, sort_keys=True).encode(), what="the legacy-checked marker"
        )
        return path

    async def list_active(self) -> list[tuple[str, SwapRecord]]:
        if not self._dir.is_dir():
            raise NetworkError(
                f"watchtower records dir {self._dir} does not exist (typo/unmounted?) — refusing to "
                "report 0 swaps as healthy"
            )
        out: list[tuple[str, SwapRecord]] = []
        # Exclude the executor sidecars that live beside the records and are NOT SwapRecords: the v2
        # pre-signed-refund blob (``<swap_id>.refund.json``) and the autonomous-claim covenant context
        # (``<swap_id>.claim.json``). Counting them here would spam per-tick "unreadable record" warnings
        # and could trip the all-unreadable "watching nothing" page (and their file stem isn't the swap_id
        # either). They are loaded separately, keyed by swap_id, in the executor.
        # The D9 marker (``<swap_id>.legacy-checked.json``) is the tower's own sidecar, excluded alike.
        _SIDECARS = (".refund.json", ".claim.json", LEGACY_MARKER_SUFFIX)
        paths = [p for p in sorted(self._dir.glob("*.json")) if not p.name.endswith(_SIDECARS)]
        failed = 0
        unreadable: list[tuple[str, str]] = []
        self.unreadable = unreadable
        legacy: list[tuple[str, SwapRecord]] = []
        for path in paths:
            try:
                rec = SwapRecord.from_dict(json.loads(path.read_text()))
            except RecordFromNewerPyrxd as exc:
                failed += 1
                logger.warning("swap record %s is from a newer pyrxd: %s", path, exc)
                unreadable.append(
                    (path.stem, f"written by a newer pyrxd than this watchtower reads ({exc}); upgrade the tower")
                )
                continue
            except Exception as exc:
                failed += 1
                logger.warning("skipping unreadable swap record %s", path, exc_info=True)
                unreadable.append((path.stem, f"unreadable ({type(exc).__name__}: {str(exc)[:160]})"))
                continue
            if is_terminal(rec.state):
                if is_legacy_candidate(rec) and not self.legacy_marker_path(path.stem).exists():
                    legacy.append((path.stem, rec))
                continue
            out.append((path.stem, rec))
        self.legacy = self._next_legacy(legacy)
        if failed and failed == len(paths):
            # Every record present failed to parse → we are BLIND, not "0 active". Page.
            raise NetworkError(f"all {failed} record(s) in {self._dir} are unreadable — the tower is watching nothing")
        return out

    def legacy_from(self, swap_id: str) -> None:
        """Start the next :attr:`legacy` with *swap_id*, or the one after it if it is gone: the last
        tick was cut short before it was read."""
        self._legacy_from = swap_id

    def _next_legacy(self, candidates: list[tuple[str, SwapRecord]]) -> list[tuple[str, SwapRecord]]:
        """The next :data:`LEGACY_CHECKS_PER_TICK` candidates in the order of their ids, wrapping: after
        the last one taken, or from the one :meth:`legacy_from` named."""
        after, start_at = self._legacy_after, self._legacy_from
        self._legacy_from = None
        if not candidates:
            return []
        candidates = sorted(candidates, key=lambda c: c[0])  # file names sort "a-1.json" before "a.json"
        ids = [sid for sid, _r in candidates]
        if start_at is not None:
            start = next((i for i, sid in enumerate(ids) if sid >= start_at), 0)
        else:
            start = next((i for i, sid in enumerate(ids) if after is None or sid > after), 0)
        n = min(LEGACY_CHECKS_PER_TICK, len(candidates))
        chosen = [candidates[(start + i) % len(candidates)] for i in range(n)]
        self._legacy_after = chosen[-1][0]
        return chosen


def _gave_no_answer(exc: BaseException) -> bool:
    """Whether a read failed without a usable reply (timed out, connection lost), so
    it says nothing about what was asked."""
    return isinstance(exc, TimeoutError) or is_transport_failure(exc)


class ElectrumRxdChainSource:
    """``RxdChainSource`` over a client with ``get_tip_height()`` +
    ``get_transaction_verbose(txid) -> dict`` (with a ``confirmations`` field)."""

    def __init__(self, client) -> None:
        self._c = client
        #: The source behind *client* (its own ``source_key``: its operator group), which is how
        #: :class:`MultiSourceRxdChainSource` counts this source. ``None`` when the client cannot say.
        self.source_key: SourceKey | None = getattr(client, "source_key", None)

    async def tip_height(self) -> ChainHeight:
        # A failure here propagates → the reconciler fails closed (PAGE_SQUEEZED), which is
        # correct: a down RXD node during a swap must alert, not silently watch.
        return ChainHeight(int(await self._c.get_tip_height()))

    async def covenant_confirmations(self, outpoint: str) -> Confirmations | None:
        txid = outpoint.split(":", 1)[0]
        try:
            verbose = await self._c.get_transaction_verbose(txid)
        except Exception as exc:
            if _gave_no_answer(exc):
                raise  # it has not said the covenant is absent
            # The server answered, without the transaction: it is not resolvable yet (unmined)
            # → None (no lock height), which the gate treats fail-closed.
            logger.debug("covenant tx %s not resolvable yet", txid, exc_info=True)
            return None
        confs = verbose.get("confirmations")
        if not isinstance(confs, int) or isinstance(confs, bool) or confs < 1:
            return None
        return Confirmations(confs)


class MultiSourceRxdChainSource:
    """Quorum ``RxdChainSource`` over N Radiant readers of DISTINCT OPERATORS (the operator's own
    node + public ElectrumX servers), mirroring :class:`network.bitcoin.MultiSourceBtcFundingReader`.

    ONE OPERATOR, ONE VOTE. Each source names its source key (``source_key``, derived from its URL
    by :func:`pyrxd.network.source_identity.source_key`: known operator, else registered domain;
    the watchtower takes no declarations), and two sources with one key are REFUSED at construction: ``wss://h`` and
    ``wss://h:443`` are one server, radiant4people's two servers one operator, and one operator's
    "not locked" must never be a corroborated absence. The grouping is not proof of independence:
    see the operator limit in :mod:`pyrxd.network.source_identity`.

    A single RXD source is flagged low-corroboration (a wrong read → a false page, never a
    false broadcast). Composing >= ``quorum`` distinct sources lets a lone lagging/lying/down
    source NOT drive a decision; wire this and pass ``rxd_corroborated=True`` to the
    :class:`ChainObserver` to clear the flag. The daemon shell (``pyrxd.gravity.watch.run``)
    wires this by default over public ElectrumX endpoints of 2 operators, so a default tower run
    is corroborated; a single-source run is the explicit fallback.

    Semantics (conservative; fail-closed toward NOT auto-acting):

    * ``tip_height`` — the MINIMUM height across responders (the chain is only as advanced
      as its most-pessimistic source, defeating an over-reporter); fail-closed
      (:class:`NetworkError`) below quorum.
    * ``covenant_confirmations`` — answers "is the maker's asset locked, and how deep?". The two
      conclusions have OPPOSITE safety directions, so they get different evidence bars:
        - **LOCKED** is believed on ANY single source that sees the covenant (returns the
          **MAX** depth among those that see it). MAX — not min — is the fail-closed depth because
          this value feeds the autonomous CLAIM gate, where ``blocks_left = t_rxd − cov_confs + 1``:
          a SMALLER ``cov_confs`` makes the gate read SAFE, so a single source UNDER-reporting depth
          could drag an autonomous claim into a closing ``t_rxd`` window (false-SAFE → one-sided loss
          on a cheap-reorg chain — review HIGH-2). MAX is also conservative for the maker-stall refund
          timing (a larger depth ⇒ an older lock ⇒ act sooner). An over-reporter can only make the gate
          MORE cautious (SQUEEZED → decline), which is fail-safe.
        - **NOT locked** (``None``, which ENABLES a broadcast) is returned ONLY when
          >= ``quorum`` sources were provably REACHABLE this cycle (their ``tip_height``
          succeeded) AND none saw the covenant — a corroborated absence.
        - otherwise (too few reachable sources to corroborate absence) it raises
          :class:`NetworkError`, which the reconciler turns into a PAGE, never a refund.
      The reachability gate closes the absent-vs-unreachable trap: an underlying adapter may
      map both "unmined" and "unreachable" to ``None``, so a down source could otherwise
      masquerade as "the asset is not locked" → a wrongful autonomous refund. Only a source
      that proved reachable (tip read OK) and then answered the covenant read may cast an "absent" vote.

    A failing source is dropped from each read; if that drops the responding/reachable count
    below quorum, the read fails closed as above.
    """

    def __init__(self, sources: list, *, quorum: int = 2) -> None:
        sources = list(sources)
        require_distinct_sources(sources, what="MultiSourceRxdChainSource")
        if quorum < 1:
            raise ValidationError("quorum must be >= 1")
        if len(sources) < quorum:
            raise ValidationError(f"need at least quorum={quorum} RXD sources, got {len(sources)}")
        self._sources = sources
        self._quorum = quorum

    @property
    def corroborated(self) -> bool:
        """True iff this is a genuine multi-source quorum (>= 2 sources AND quorum >= 2).

        The :class:`ChainObserver` reads this to STRUCTURALLY justify ``rxd_corroborated=True``
        — so corroboration cannot be asserted over a single source (audit LOW-R2). A single
        source (or quorum 1) is not corroboration however the flag is set.
        """
        return self._quorum >= 2 and len(self._sources) >= self._quorum

    async def _gather(self, coro_fn) -> list:
        """Run ``coro_fn`` on every source; return only the successful (non-Exception)
        results. A failing source is dropped — it never fails the whole read."""
        results = await asyncio.gather(*(coro_fn(s) for s in self._sources), return_exceptions=True)
        return [x for x in results if not isinstance(x, Exception)]

    async def tip_height(self) -> ChainHeight:
        oks = [int(h) for h in await self._gather(lambda s: s.tip_height())]
        if len(oks) < self._quorum:
            raise NetworkError(
                f"RXD tip height corroborated by only {len(oks)} source(s); require "
                f"quorum={self._quorum} of {len(self._sources)}. Fail-closed."
            )
        return ChainHeight(min(oks))  # only as advanced as the most-pessimistic source

    async def _live_and_covenant(self, src, outpoint: str) -> tuple[bool, Confirmations | None]:
        """``(reachable, covenant_depth_or_None)`` for one source. Reachability is proven by
        a successful ``tip_height``; ONLY a reachable source may later count as an "absent"
        vote (a down node's ``None`` must never read as "the asset is not locked")."""
        try:
            await src.tip_height()
        except Exception:
            return (False, None)  # unreachable → no vote on covenant presence/absence
        try:
            depth = await src.covenant_confirmations(outpoint)
        except Exception as exc:
            if _gave_no_answer(exc):
                return (False, None)  # reachable a moment ago, silent now → no vote either way
            depth = None
        if depth is not None and (not isinstance(depth, int) or isinstance(depth, bool) or depth < 1):
            depth = None
        return (True, None if depth is None else Confirmations(depth))

    async def covenant_confirmations(self, outpoint: str) -> Confirmations | None:
        results = await asyncio.gather(
            *(self._live_and_covenant(s, outpoint) for s in self._sources), return_exceptions=True
        )
        ok = [r for r in results if not isinstance(r, Exception)]
        present = [d for (_live, d) in ok if d is not None]
        reachable = sum(1 for (live, _d) in ok if live)
        if present:
            # LOCKED — believed on any sighting. MAX depth is the fail-closed direction for the CLAIM
            # gate (blocks_left = t_rxd − cov_confs + 1; a small cov_confs reads SAFE), so a single
            # under-reporting source cannot drag an autonomous claim into a closing window (HIGH-2).
            return Confirmations(max(present))
        if reachable >= self._quorum:
            return None  # >= quorum reachable sources, none saw it → corroborated NOT locked
        raise NetworkError(
            f"RXD covenant lock status uncorroborated: only {reachable} reachable source(s) "
            f"< quorum={self._quorum}; fail-closed (refusing to conclude 'not locked')."
        )

    async def covenant_confirmations_by_quorum(self, outpoint: str) -> Confirmations | None:
        """The covenant's depth that ``max(quorum, n // 2 + 1)`` of the ``n`` sources vouch for
        (:func:`~pyrxd.network.quorum_depth.depth_vouched_by_quorum` over the sources that see it), or
        ``None`` when fewer see it. Unlike :meth:`covenant_confirmations` (the MAX, for the claim gate),
        one source that over-reports cannot raise this: it decides a page that tells the operator to
        abandon a fund (#982), where an older covenant is the side that pages."""
        from pyrxd.network.quorum_depth import depth_vouched_by_quorum

        results = await asyncio.gather(
            *(self._live_and_covenant(s, outpoint) for s in self._sources), return_exceptions=True
        )
        present = [int(r[1]) for r in results if not isinstance(r, BaseException) and r[1] is not None]
        # floor-is-deliberate: n // 2 + 1 is the smallest strict majority of n, exactly (not a rounding).
        vouch = max(self._quorum, len(self._sources) // 2 + 1)
        if len(present) < vouch:
            return None
        return Confirmations(depth_vouched_by_quorum(present, vouch))

    async def close(self) -> None:
        await asyncio.gather(*(s.close() for s in self._sources if hasattr(s, "close")), return_exceptions=True)


# outspend(funding_txid, vout) -> (spent, spending_txid_or_None)
OutspendFn = Callable[[str, int], Awaitable[tuple[bool, "str | None"]]]


def _is_hex64(value: str) -> bool:
    """True for exactly 64 hex characters — a txid, and nothing that can escape a URL path."""
    return len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value)


class OutspendBtcClaimSource:
    """``BtcClaimSource`` = injected outspend backend(s) (spend DETECTION) + a ``BtcFundingReader``
    for the quorum-agreed depth (wire ``MultiSourceBtcFundingReader``), and the spender
    CLASSIFICATION over that reader's sources (:meth:`spend_disposition`, #850 PR 9b).

    :meth:`claim_status` reports ANY spend of the outpoint (with a txid) as claimed: it cannot tell
    our refund from the maker's claim (``watch/adapters.py`` before 9b; design §6). The
    :class:`~pyrxd.gravity.watch.quorum.ChainObserver` therefore also reads :meth:`spend_disposition`
    and takes a spender out of the claim trigger only when that read proves it spends the refund leaf.

    Multi-source detection (red-team MEDIUM): the maker-claim DETECTION boolean is the trigger that
    arms the whole claim-race assessment, so a SINGLE lagging/lying/MITM'd ``/outspend`` source that
    reports "unspent" silently SUPPRESSES the PAGE_CLAIM — the worst failure for an alert-only tower.
    Pass several outspend backends of distinct operators (the same Esplora set used for depth): detection then
    fails TOWARD paging — if ANY source sees the outpoint spent (with a txid) we treat it as claimed
    (a missed claim is the real harm; a false page is cheap — the operator just verifies, and the
    DEPTH read below is still the depth a quorum vouches for, so a single lying "spent" cannot fake
    reorg-safety into a SAFE auto-claim). If EVERY detection source errors we fail closed (raise →
    the reconciler pages a decision-required), never a silent "unspent". One source still works
    (degrades to v1 behaviour)."""

    def __init__(self, *, outspend_fn: OutspendFn | None = None, outspend_fns=None, funding_reader) -> None:
        fns = list(outspend_fns) if outspend_fns is not None else ([outspend_fn] if outspend_fn is not None else [])
        if not fns:
            raise ValidationError("OutspendBtcClaimSource requires outspend_fn or a non-empty outspend_fns")
        self._outspends = fns
        self._reader = funding_reader

    async def claim_status(self, funding_txid: str, funding_vout: int) -> BtcClaimStatus:
        errors: list[Exception] = []
        for outspend in self._outspends:
            try:
                spent, spender = await outspend(funding_txid, funding_vout)
            except Exception as exc:  # one source down must not blind detection
                errors.append(exc)
                logger.warning("claim-detection source failed for %s:%d: %r", funding_txid, funding_vout, exc)
                continue
            if spent and spender:
                return BtcClaimStatus(claimed=True, claim_txid=spender)
        if errors and len(errors) == len(self._outspends):
            # Every detection source failed → blind to the claim. Fail-closed.
            raise NetworkError(f"all {len(errors)} claim-detection source(s) failed: {errors[0]!r}")
        return BtcClaimStatus(claimed=False)

    async def confirmations(self, claim_txid: str) -> Confirmations:
        return Confirmations(int(await self._reader.confirmations(claim_txid)))

    async def spend_disposition(
        self, locator: BtcHtlcLocator, *, hashlock: bytes, burial_blocks: int
    ) -> BtcCounterDisposition:
        """What spends *locator*'s funding outpoint, classified by the leaf it spends: the shared
        reader the coordinator uses (:func:`pyrxd.btc_wallet.disposition.read_btc_counter_disposition`,
        #850 PR 9a), over the funding reader's own sources and quorum (``panel()``), or that reader
        alone. Never raises for an unreadable chain: that answer is ``UNKNOWN``."""
        panel = getattr(self._reader, "panel", None)
        readers, quorum = panel() if callable(panel) else ((self._reader,), 1)
        return await read_btc_counter_disposition(
            readers, locator, hashlock=hashlock, burial_blocks=burial_blocks, quorum=quorum
        )

    async def deepest_funding_confirmations(self, funding_txid: str) -> Confirmations | None:
        """The deepest depth any ONE of the funding reader's sources reports for *funding_txid*, or
        ``None`` when none answers (#842).

        Not a value gate: it only decides whether the tower applies the lock rules to a fund the record
        never took, so it errs toward paging. One source over-reporting raises a spurious page (CRITICAL
        near t_rxd, where the refund's maturity is then unread; ``unrecorded_fund``); a source that lags,
        withholds or errors is outvoted by any one that answers. Read per source through ``panel()``,
        the same sources :meth:`spend_disposition` asks."""
        panel = getattr(self._reader, "panel", None)
        readers = panel()[0] if callable(panel) else (self._reader,)
        results = await asyncio.gather(*(r.confirmations(funding_txid) for r in readers), return_exceptions=True)
        depths: list[int] = []
        for got in results:
            if isinstance(got, BaseException):
                logger.debug("funding-depth read failed for %s on one source: %r", funding_txid, got)
                continue
            if isinstance(got, int) and not isinstance(got, bool) and got >= 0:
                depths.append(got)
        return Confirmations(max(depths)) if depths else None

    async def funding_confirmations(self, funding_txid: str) -> Confirmations | None:
        """Funding-tx depth via the SAME quorum reader (the depth a quorum vouches for). Returns ``None`` if the read
        fails (down/unknown) so decide() fails closed (no autonomous refund) instead of guessing — a
        genuine 0 (unconfirmed) is returned as 0 and the maturity gate keeps watching."""
        try:
            return Confirmations(int(await self._reader.confirmations(funding_txid)))
        except Exception:
            logger.debug("funding-depth read failed for %s", funding_txid, exc_info=True)
            return None


async def mempool_space_outspend(
    session, base_url: str, funding_txid: str, vout: int, *, timeout_s: float = 15.0
) -> tuple[bool, str | None]:
    """Query an Esplora/mempool.space ``/api/tx/{txid}/outspend/{vout}`` → ``(spent, spending_txid)``.

    ``session`` is an aiohttp ``ClientSession``. Returns the spending txid only when the outpoint is
    spent and the server reports a 64-char txid. An explicit per-REQUEST ``timeout_s`` (red-team LOW)
    bounds a slow source: without it the call inherits aiohttp's 300s session default, so one slow
    Esplora can outlast the dead-man's-switch window and trip a false "tower DOWN" page.

    :func:`mempool_space_outspend_status` is the same read plus whether the spend is CONFIRMED.
    """
    spent, spender, _confirmed = await mempool_space_outspend_status(
        session, base_url, funding_txid, vout, timeout_s=timeout_s
    )
    return spent, spender


async def mempool_space_outspend_status(
    session, base_url: str, funding_txid: str, vout: int, *, timeout_s: float = 15.0
) -> tuple[bool, str | None, bool]:
    """:func:`mempool_space_outspend` plus ``confirmed``: ``(spent, spending_txid, confirmed)``.

    ``confirmed`` is True only when the server says so (``status.confirmed`` is JSON ``true``); a
    mempool spend, or an answer without that field, is ``False``. A spend that is still in the
    mempool can be replaced — a BTC HTLC refund by a claim, since the claim branch has no timelock
    — so a reader that treats it as final tells the operator to stop watching too early.
    """
    url = f"{base_url.rstrip('/')}/api/tx/{funding_txid}/outspend/{vout}"
    async with session.get(url, timeout=aiohttp_timeout(timeout_s)) as resp:
        resp.raise_for_status()
        data = await resp.json()
    # `spent` MUST be a real JSON boolean. This was `bool(data.get("spent"))`, the same defect
    # as the fixed `bool(spend.get("spent", True))` in network/bitcoin.py but pointing the other
    # way: `{"spent": null}`, `{}`, `{"spent": 0}` — what a broken or hostile Esplora-shaped
    # server emits for "no data" — all read as NOT SPENT, and a NOT-SPENT answer is a
    # *successful* read, so it never reaches `claim_status`'s all-sources-failed fail-closed
    # branch. That silently suppresses PAGE_CLAIM, which this module's own docstring names as
    # the forbidden failure for an alert-only tower. Raising instead makes the source drop out,
    # and a tower blind across every source then pages.
    if not isinstance(data, dict) or not isinstance(data.get("spent"), bool):
        raise NetworkError(f"outspend response for {funding_txid}:{vout} has no boolean 'spent'; fail-closed")
    spent = data["spent"]
    spender = data.get("txid") if spent else None
    # Charset-check, not just length: `spender` is interpolated unquoted into the
    # `/api/tx/{txid}/hex` path by `mempool_space_tx_hex`, so a 64-character value containing
    # `/`, `?` or `#` is a path-injection primitive.
    if not (isinstance(spender, str) and len(spender) == 64 and _is_hex64(spender)):
        spender = None
    else:
        spender = spender.lower()  # compared with txids computed here, which are lower case
    status = data.get("status") if spent else None
    confirmed = isinstance(status, dict) and status.get("confirmed") is True
    return spent, spender, confirmed


async def mempool_space_tx_hex(session, base_url: str, txid: str, *, timeout_s: float = 15.0) -> bytes | None:
    """Fetch a tx's RAW bytes via Esplora/mempool.space ``/api/tx/{txid}/hex`` → ``bytes`` (or ``None``
    if not yet retrievable / unparseable). The ClaimExecutor uses this to get the maker's claim-tx bytes
    so it can scrape ``p`` — it ALWAYS re-derives the txid locally and matches it before trusting the
    bytes, so a single source is safe (a wrong-tx server is caught by the hash check, not trusted).

    A 404 (not yet indexed/mined) returns ``None`` (the executor pages FAILED, never broadcasts off
    missing bytes). The explicit per-request ``timeout_s`` bounds a slow source (same dead-man's-switch
    reasoning as :func:`mempool_space_outspend`)."""
    url = f"{base_url.rstrip('/')}/api/tx/{txid}/hex"
    async with session.get(url, timeout=aiohttp_timeout(timeout_s)) as resp:
        if getattr(resp, "status", 200) == 404:
            return None
        resp.raise_for_status()
        text = (await resp.text()).strip()
    try:
        return bytes.fromhex(text)
    except ValueError:
        return None


class MempoolClaimBytesSource:
    """A ``ClaimBytesSource`` (``gravity.watch.claim_executor.ClaimBytesSource``) over an Esplora/
    mempool.space ``/api/tx/{txid}/hex`` endpoint. Single-source is safe: the ClaimExecutor re-derives
    the txid from the returned bytes and matches it before scraping, so this can only fail to serve
    (→ a FAILED page), never substitute a different tx."""

    def __init__(self, session, base_url: str, *, timeout_s: float = 15.0) -> None:
        if not isinstance(base_url, str) or not base_url:
            raise ValidationError("MempoolClaimBytesSource base_url must be a non-empty str")
        self._session = session
        self._base_url = base_url
        self._timeout_s = timeout_s

    async def claim_tx_bytes(self, claim_txid: str) -> bytes | None:
        return await mempool_space_tx_hex(self._session, self._base_url, claim_txid, timeout_s=self._timeout_s)


class LoggingAlertChannel:
    """An ``AlertChannel`` that logs each page at a severity-mapped level. Always
    available; the dead-man's-switch monitor can tail this log."""

    _LEVELS = {Severity.INFO: logging.INFO, Severity.WARN: logging.WARNING, Severity.CRITICAL: logging.ERROR}

    def __init__(self, logger_: logging.Logger | None = None) -> None:
        self._log = logger_ or logging.getLogger("pyrxd.watchtower.alerts")

    async def send(self, page: Page) -> None:
        self._log.log(self._LEVELS.get(page.severity, logging.INFO), "WATCHTOWER %s", page.message)


class CallbackAlertChannel:
    """An ``AlertChannel`` delegating to an injected ``async (Page) -> None`` — where the
    shell plugs an authenticated webhook / push. A send failure propagates so the
    :class:`~pyrxd.gravity.watch.alerts.DedupAlerter` retries it next tick."""

    def __init__(self, send_fn: Callable[[Page], Awaitable[None]]) -> None:
        if not callable(send_fn):
            raise ValidationError("CallbackAlertChannel requires a callable send_fn")
        self._fn = send_fn

    async def send(self, page: Page) -> None:
        await self._fn(page)


class WebhookAlertChannel:
    """POSTs each page as JSON to a webhook (ntfy / Pushover / Slack / custom).

    Authenticity / tamper-evidence: an optional ``auth_header`` (e.g. a bearer token)
    and/or an HMAC-SHA256 signature over the exact body bytes (``hmac_secret``), sent as
    ``X-Watchtower-Signature: sha256=<hex>`` so the receiver can verify the page came
    from the tower and was not altered. A non-2xx response raises (the
    :class:`~pyrxd.gravity.watch.alerts.DedupAlerter` then retries next tick — dedup
    advances only on a successful send). ``session`` is an injected aiohttp ClientSession.
    """

    def __init__(
        self,
        url: str,
        *,
        session,
        auth_header: dict[str, str] | None = None,
        hmac_secret: bytes | str | None = None,
        timeout_s: float = 10.0,
    ) -> None:
        if not isinstance(url, str) or not url:
            raise ValidationError("WebhookAlertChannel requires a non-empty url")
        self._url = url
        self._session = session
        self._headers = dict(auth_header or {})
        self._secret = hmac_secret.encode() if isinstance(hmac_secret, str) else hmac_secret
        self._timeout_s = timeout_s

    async def send(self, page: Page) -> None:
        body = json.dumps(page_to_dict(page), separators=(",", ":")).encode()
        headers = {"Content-Type": "application/json", **self._headers}
        if self._secret:
            sig = hmac.new(self._secret, body, hashlib.sha256).hexdigest()
            headers["X-Watchtower-Signature"] = f"sha256={sig}"
        timeout = aiohttp_timeout(self._timeout_s)
        async with self._session.post(self._url, data=body, headers=headers, timeout=timeout) as resp:
            resp.raise_for_status()


def aiohttp_timeout(seconds: float):
    """A ClientTimeout if aiohttp is importable, else the bare number (so the channel is
    importable/testable without aiohttp installed; the real session interprets either)."""
    try:
        import aiohttp

        return aiohttp.ClientTimeout(total=seconds)
    except Exception:  # pragma: no cover - aiohttp is a dep in practice
        return seconds


class CompositeAlertChannel:
    """Fan a page out to several channels (e.g. log + webhook). Sends to ALL, then raises
    the first error if any failed — so a webhook outage still logs locally, and the
    DedupAlerter retries (re-sending to all; a duplicate log line is the only cost)."""

    def __init__(self, *channels) -> None:
        if not channels:
            raise ValidationError("CompositeAlertChannel requires at least one channel")
        self._channels = channels

    async def send(self, page: Page) -> None:
        first_error: Exception | None = None
        for ch in self._channels:
            try:
                await ch.send(page)
            except Exception as exc:
                logger.warning("alert channel %s failed: %r", type(ch).__name__, exc)
                if first_error is None:
                    first_error = exc
        if first_error is not None:
            raise first_error
