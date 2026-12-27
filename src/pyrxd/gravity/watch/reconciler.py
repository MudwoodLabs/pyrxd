"""Watchtower reconciler — the loop body (v1 alert-only, BTC).

One :meth:`Reconciler.tick` pass: list the in-flight swaps from a read-only store,
observe each (quorum-agreed chain reads), run the pure :func:`decide`, and route any
actionable :class:`Decision` to the alerter. v1 **broadcasts nothing** — the alerter
pages the operator, who runs the named one-shot coordinator step.

Design (mirrors the brainstorm/plan):
* The ports (:class:`RecordStore`, :class:`Observer`, :class:`Alerter`) are injected
  Protocols, so the brain is unit-testable with fakes and the daemon shell wires the
  real transports. The shell — not this module — owns the sleep/poll loop (so the
  brain never sleeps and stays deterministic).
* **Per-swap-id single-flight:** ``_inflight`` prevents two overlapping ticks from
  reconciling the same swap concurrently. This is the only concurrency primitive the
  tower needs in v1 (it holds no coordinator instance and broadcasts nothing).
* **Fail-closed + crash-safe:** an observe/decide error never crashes the loop — it
  becomes a ``PAGE_SQUEEZED`` "investigate" page, so a broken swap surfaces loudly
  rather than going silent. Restart re-reads the store (no load-bearing in-memory
  state; dedup lives in the alerter).
"""

from __future__ import annotations

import dataclasses
import logging
import math
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from pyrxd.gravity.swap_coordinator import MarginPolicy
from pyrxd.gravity.swap_state import SwapRecord
from pyrxd.gravity.watch.decide import (
    SITUATION_ARMED_BTC_REFUND,
    SITUATION_CLAIM_RACE,
    SITUATION_UNRECORDED_FUND_PREFIX,
    Decision,
    Intent,
    LegacyCheck,
    Observations,
    _required_btc_depth_blocks,
    decide,
    decide_legacy,
)
from pyrxd.gravity.watch.executor import ExecOutcome, ExecReason, Executor, NullExecutor, take_exec_reason
from pyrxd.security.errors import TransportError, ValidationError

logger = logging.getLogger(__name__)

__all__ = ["Alerter", "Observer", "ReconcileResult", "Reconciler", "RecordStore"]

# swap_id used for tower-level pages not tied to one swap (store unreadable, etc.).
_STORE = "<records-store>"

# Intents that the alerter is told about: the actionable pages + the terminal RETIRE
# (so it can emit an INFO "done" and clear its dedup state). WATCH/NOOP are silent.
_ROUTED_INTENTS = frozenset(
    {
        Intent.PAGE_CLAIM,
        Intent.PAGE_REFUND,
        Intent.PAGE_SQUEEZED,
        Intent.PAGE_RESUME_FUND,
        Intent.RECONCILE,
        Intent.RETIRE,
    }
)


@runtime_checkable
class RecordStore(Protocol):
    """View of the operator's in-flight swaps. It never writes a record.

    A store MAY also expose ``legacy`` (``(swap_id, record)`` for the legacy terminal records to read
    this tick) and ``mark_legacy_checked(swap_id, verdict, *, rxd_height, evidence)``, the D9 net (#850
    PR 9b): :class:`~pyrxd.gravity.watch.adapters.JsonDirRecordStore` does. A store without them has
    no legacy net. ``legacy_from(swap_id)``, also optional, is called before ``list_active`` when the
    last tick was cut short: ``legacy`` should then start with that record."""

    async def list_active(self) -> list[tuple[str, SwapRecord]]:
        """Return ``(swap_id, record)`` for every non-terminal swap to watch."""
        ...


@runtime_checkable
class Observer(Protocol):
    """Builds quorum-agreed chain :class:`Observations` for one swap (the quorum layer)."""

    async def observe(self, swap_id: str, record: SwapRecord) -> Observations: ...


@runtime_checkable
class Alerter(Protocol):
    """Receives an actionable :class:`Decision` and pages the operator (the alert layer)."""

    async def handle(self, swap_id: str, decision: Decision) -> None: ...


@dataclass(frozen=True)
class ReconcileResult:
    """The outcome for one swap, this tick (for observability + tests).

    ``alert_delivered`` is ``None`` when no page was routed (WATCH/NOOP), ``True`` when the
    alerter delivered it, ``False`` when delivery FAILED (red-team MEDIUM: a swallowed delivery
    failure must be visible to the heartbeat, not look healthy)."""

    swap_id: str
    decision: Decision
    error: str | None = None
    alert_delivered: bool | None = None
    # The autonomous-execution outcome (v2). ``None`` = nothing attempted (no executor / not a refund);
    # otherwise BROADCAST / DECLINED / FAILED — surfaced so the heartbeat counts BROADCAST/FAILED and a
    # swallowed broadcast failure cannot look healthy (same discipline as ``alert_delivered``).
    executed: ExecOutcome | None = None
    #: A legacy terminal record read by the D9 net (#850 PR 9b): never executed, only paged.
    legacy: bool = False


#: ``Decision.situation`` of the reconciler's own CRITICAL pages (second Mythos pass, H1): an ACK of a
#: "tower blind" page must not silence the claim race that follows on the same swap, nor the reverse.
SITUATION_STORE_UNREADABLE = "store_unreadable"
SITUATION_RECORD_UNREADABLE = "record_unreadable"
SITUATION_RECONCILE_ERROR = "reconcile_error"
#: A legacy record whose D9 read has stayed unresolved for longer than the bound (#921).
SITUATION_LEGACY_UNRESOLVED = "legacy_unresolved"

#: How long a legacy record's D9 read may stay unresolved (a failed read, or a retried WATCH that is
#: not quiet by design) before it pages "investigate" (#921), unless the policy's honest waits need
#: longer (:func:`legacy_unresolved_bound_s`). Chosen, not measured: it must outlast the honest waits
#: behind a retried WATCH, and stay well inside the time a refund that never landed can wait for an
#: operator.
DEFAULT_LEGACY_UNRESOLVED_PAGE_AFTER_S = 6 * 3600.0


def legacy_honest_wait_s(policy: MarginPolicy) -> float:
    """The longest honest wait behind a retried legacy WATCH under ``policy``: ETH finality, or our
    BTC refund's burial at the policy's reorg depth (the depth the tower's observer is given)."""
    btc = float(int(_required_btc_depth_blocks(policy))) * float(policy.block_interval_s)
    return max(btc, float(policy.eth_finalization_window_s or 0))


def legacy_unresolved_bound_s(policy: MarginPolicy) -> float:
    """The default bound: :data:`DEFAULT_LEGACY_UNRESOLVED_PAGE_AFTER_S`, or twice the policy's honest
    wait when that is longer."""
    return max(DEFAULT_LEGACY_UNRESOLVED_PAGE_AFTER_S, 2 * legacy_honest_wait_s(policy))


def reconcile_error_repage_s(policy: MarginPolicy, safety_window_blocks: int) -> float:
    """How long an ACK of one reconcile error holds before the same fault pages again: the safety
    window in seconds (at least one Radiant block), at the policy's fast block interval when it has
    one, so blocks arriving fast do not outrun it. While observe/decide fails, every other page for
    the swap is pre-empted, so a blind tower must not stay quiet for longer than the margin it keeps
    before a deadline (re-review of the 0.27 fixes, F-1 and its review)."""
    interval = float(policy.rxd_block_interval_s)
    if policy.rxd_block_interval_fast_s is not None:
        interval = min(interval, float(policy.rxd_block_interval_fast_s))
    return float(max(1, safety_window_blocks)) * interval


def _legacy_evidence(record: SwapRecord, obs: Observations) -> dict[str, Any]:
    """What a D9 marker records its verdict rests on: the counter leg's disposition read (#850 PR 9b
    for BTC, PR 10 for ETH)."""
    if record.terms.counter_chain == "eth":
        return {
            "eth_disposition": obs.eth_disposition.value if obs.eth_disposition else None,
            "eth_disposition_tx": obs.eth_disposition_tx,
            "eth_single_source": obs.eth_single_source,
            "reason": obs.eth_disposition_reason,
        }
    return {
        "btc_disposition": obs.btc_disposition.value if obs.btc_disposition else None,
        "btc_refund_txid": obs.btc_refund_txid,
        "reason": obs.btc_disposition_reason,
    }


def _executor_outcome_note(outcome: ExecOutcome | None) -> str:
    """What this tick's executor did with an armed refund page, appended to the page (#850 PR 9b,
    Mythos F2). ``None`` means no executor acted (the alert-only default)."""
    if outcome is ExecOutcome.BROADCAST:
        return " This tick the tower broadcast the pre-signed refund."
    if outcome is ExecOutcome.FAILED:
        return " This tick the tower's refund broadcast FAILED: refund the BTC yourself (taker_refund_btc)."
    return (
        " This tick the tower did NOT broadcast a refund (no executor, dormant, or one of its gates refused): "
        "refund the BTC yourself (taker_refund_btc)."
    )


#: The most characters of an executor's reason a page carries (#935). The reason can hold a node's
#: rejection text, already sanitized and clipped by the ElectrumX client; this bounds every other kind.
#: Long enough for the longest reason the executor writes itself plus a node's clipped reason.
_MAX_PAGE_REASON_CHARS = 600

#: A URL in a reason: an HTTP client's error can name the endpoint it called, path and query included,
#: and an endpoint's key often rides in either (Mythos combo 2.2). The page keeps scheme and host only.
_URL_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)(?:[^/\s@]*@)?([^/\s?#]+)[^\s]*")


def _page_text(reason: str) -> str:
    """*reason* as one line of a page: non-printables as spaces, runs of whitespace as one, ``|`` (the
    page's field separator, so a reason cannot fake an ``ack:`` field) as ``/``, each URL cut to its
    scheme and host, clipped."""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in reason).replace("|", "/")
    cleaned = _URL_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}/...", cleaned)
    out = " ".join(cleaned.split())
    if len(out) > _MAX_PAGE_REASON_CHARS:
        out = out[:_MAX_PAGE_REASON_CHARS] + "..."
    return out


def _claim_outcome_note(outcome: ExecOutcome | None, reason: str | None, kind: str | None = None) -> str:
    """What this tick's executor did with an armed claim page, and why, appended to the page (#935).
    ``None`` means no executor acted (the alert-only default).

    The reason can quote one endpoint's answer, so no wording here tells the operator to stand down on
    what it says: every outcome but a broadcast says to check the chain and claim by hand, and the
    reason is labelled as the tower's report, which may quote a server."""
    detail = f" (tower's report, may quote a server: {_page_text(reason)})" if reason else ""
    if outcome is ExecOutcome.BROADCAST:
        return f" This tick the tower broadcast the covenant claim{detail}; check that it confirms before the deadline."
    if outcome is ExecOutcome.FAILED and kind == "fee_pool_exhausted":
        return (
            f" This tick the tower's covenant claim FAILED{detail}. No new claim can be built until the fee source "
            "can fund an input. pyrxd-watchtower reads its named fee outputs once: name new ones "
            "(--claim-fee-outpoint) or raise --claim-fee-cap-photons, then restart the tower (a fee source you wired yourself: whatever funds "
            "it). Claim the asset yourself if it has not landed well before the deadline."
        )
    if outcome is ExecOutcome.FAILED:
        return (
            f" This tick the tower's covenant claim FAILED{detail}; it tries again next tick. Claim the asset "
            "yourself if it has not landed well before the deadline."
        )
    if outcome is ExecOutcome.DECLINED:
        return (
            f" This tick the tower's covenant claim was DECLINED{detail}. Check on chain that the asset is "
            "claimed, and claim it yourself if not, before the deadline."
        )
    return " This tick the tower did NOT attempt a claim (no executor acted): claim the asset yourself."


class Reconciler:
    """Reconciler. Inject the store/observer/alerter ports. Its only state across ticks is when each
    legacy record's D9 read became unresolved (#921), when each swap's observe/decide began failing
    (F-1), when each armed claim outcome first appeared (#988) and where the last tick was cut short
    (:meth:`_in_turn`), kept in memory: a restart starts them over."""

    def __init__(
        self,
        *,
        store: RecordStore,
        observer: Observer,
        alerter: Alerter,
        policy: MarginPolicy,
        safety_window_blocks: int,
        executor: Executor | None = None,
        legacy_unresolved_page_after_s: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(policy, MarginPolicy):
            raise ValidationError("Reconciler requires a MarginPolicy")
        if (
            not isinstance(safety_window_blocks, int)
            or isinstance(safety_window_blocks, bool)
            or safety_window_blocks < 0
        ):
            raise ValidationError("Reconciler requires a non-negative safety_window_blocks")
        self._store = store
        self._observer = observer
        self._alerter = alerter
        # Default = NullExecutor → no autonomy, alert-only wiring byte-identical (broadcasts nothing).
        self._executor: Executor = executor if executor is not None else NullExecutor()
        self._policy = policy
        self._safety = safety_window_blocks
        self._inflight: set[str] = set()
        if legacy_unresolved_page_after_s is None:
            legacy_unresolved_page_after_s = legacy_unresolved_bound_s(policy)
        if (
            not isinstance(legacy_unresolved_page_after_s, (int, float))
            or isinstance(legacy_unresolved_page_after_s, bool)
            or not math.isfinite(legacy_unresolved_page_after_s)
            or legacy_unresolved_page_after_s <= 0
        ):
            raise ValidationError("Reconciler requires a positive, finite legacy_unresolved_page_after_s")
        honest = legacy_honest_wait_s(policy)
        if legacy_unresolved_page_after_s <= honest:
            raise ValidationError(
                f"legacy_unresolved_page_after_s ({legacy_unresolved_page_after_s:g} s) must exceed the policy's "
                f"longest honest wait ({honest:g} s: ETH finality, or the BTC reorg depth times the block "
                "interval); raise --legacy-unresolved-page-after-s"
            )
        self._legacy_page_after_s = float(legacy_unresolved_page_after_s)
        self._clock = clock
        # swap_id -> clock reading when its legacy read became unresolved (#921).
        self._legacy_unresolved_since: dict[str, float] = {}
        # Legacy records this reconciler sent (or tried to send) the unresolved page for: a record
        # marked checked is never read again, so that page is ACKed here when it is (review MED-1).
        self._legacy_paged: set[str] = set()
        # swap_id -> clock reading when its observe/decide began failing (re-review of the 0.27 fixes, F-1).
        self._error_since: dict[str, float] = {}
        self._error_repage_s = reconcile_error_repage_s(policy, safety_window_blocks)
        # swap_id -> {armed-claim situation: clock reading when it first appeared} (#988). Never dropped
        # while the process runs, so no tick in between (quiet, an error, another page, or a store that
        # leaves the swap out) restarts a count. One float per outcome a swap has had. Not pruned when a
        # swap retires either, on purpose: a store that drops a swap for a tick looks the same from here,
        # and pruning on that would hand an earlier ACK its key back. It grows by one small dict per swap
        # the process has watched, and a tower restart clears it.
        self._claim_since: dict[str, dict[str, float]] = {}
        # The order the next tick reads in, while a tick is running or after one was cut short: swap ids,
        # and None for the legacy records. Empty after a tick that finished.
        self._resume: list[str | None] = []
        # The legacy record to go on with after a tick was cut short, None when the store may choose.
        self._legacy_resume: str | None = None

    @property
    def alerter(self) -> Alerter:
        """The injected alerter — exposed so the shell can wire its operator-ACK inbox + the
        un-ACK'd CRITICAL count into the heartbeat (a :class:`DedupAlerter` provides both)."""
        return self._alerter

    async def tick(self) -> list[ReconcileResult]:
        """Reconcile every in-flight swap once. NEVER raises (red-team LOW: a directory-level store
        I/O fault — missing/typo'd/unmounted dir, EACCES/ESTALE/EIO, or every record unreadable —
        must become a PAGE, not crash the daemon and stop the heartbeat).

        Live swaps are read in store order, then the legacy records. After a tick that was cancelled
        part way, the next one goes on from there (:meth:`_in_turn`)."""
        if self._legacy_resume is not None:
            legacy_from = getattr(self._store, "legacy_from", None)
            if callable(legacy_from):
                legacy_from(self._legacy_resume)
        try:
            active = await self._store.list_active()
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            logger.exception("watchtower records store unreadable")
            decision = Decision(
                Intent.PAGE_SQUEEZED,
                reason=f"records store unreadable — the tower may be watching NOTHING (investigate): {err}",
                recommended_action="check the records dir exists/is mounted/readable; manually watch in-flight swaps",
                situation=SITUATION_STORE_UNREADABLE,
            )
            delivered = await self._safe_handle(_STORE, decision)
            return [ReconcileResult(_STORE, decision, error=err, alert_delivered=delivered)]
        self._safe_resolve(_STORE)  # the store read: its unreadable page, if any, starts to close
        results: list[ReconcileResult] = []
        # Each record the store could not read pages BY NAME (#850 PR 3). The store skips it so one
        # bad file cannot blind the tower to the rest, but a skipped record is a swap nobody is
        # watching: before this it paged only if EVERY record failed. A store without the attribute
        # (any other RecordStore) reports none.
        for swap_id, why in list(getattr(self._store, "unreadable", ()) or ()):
            decision = Decision(
                Intent.PAGE_SQUEEZED,
                reason=f"swap record {swap_id} is NOT being watched: {why}",
                recommended_action="read the record with a pyrxd that can, and watch this swap manually until then",
                situation=SITUATION_RECORD_UNREADABLE,
            )
            delivered = await self._safe_handle(swap_id, decision)
            results.append(ReconcileResult(swap_id, decision, error=why, alert_delivered=delivered))
        legacy = list(getattr(self._store, "legacy", ()) or ())
        self._legacy_resume = legacy[0][0] if legacy else None
        records = dict(active)
        order = self._in_turn([*records, *([None] if legacy else [])])
        for i, turn in enumerate(order):
            # Set before the read, since a cancelled tick runs nothing after it.
            self._resume = order[i:] + order[:i] if i else order[1:] + order[:1]
            if turn is not None:
                results.append(await self._reconcile_one(turn, records[turn]))
            else:
                results.append(await self._legacy_turn(legacy, 0, first=i == 0))
        self._resume = []  # every live swap has had its turn
        for i in range(1, len(legacy)):
            results.append(await self._legacy_turn(legacy, i))
        self._legacy_resume = None
        return results

    def _in_turn(self, turns: list[str | None]) -> list[str | None]:
        """*turns* (the live swaps in store order, then None for the legacy records), starting where
        the last tick was cut short.

        A tick that finished leaves nothing behind, so the order is the store's. After one that was
        cancelled, the next starts with the swap it was cancelled in, or with the one after it when
        that swap was the first of its tick and so had the whole budget. So a swap that always overruns
        does not hold up the others, and one that fits the budget alone is not cut every time because
        of what is read before it. Swaps that are gone are passed over; new ones have their place in
        store order. The legacy records count as one turn, which reads one of them: the rest are read
        after the last live swap."""
        for turn in self._resume:
            if turn in turns:
                at = turns.index(turn)
                return turns[at:] + turns[:at]
        return turns

    async def _legacy_turn(
        self, legacy: list[tuple[str, SwapRecord]], i: int, *, first: bool = False
    ) -> ReconcileResult:
        """Check the *i*-th legacy record of this tick, and note where a later tick goes on: with this
        one if it is cut short, or with the next once it is done, or if it is the *first* read of the tick."""
        after = legacy[i + 1][0] if i + 1 < len(legacy) else None
        self._legacy_resume = after if first else legacy[i][0]
        result = await self._check_legacy(*legacy[i])
        self._legacy_resume = after
        return result

    async def _check_legacy(self, swap_id: str, record: SwapRecord) -> ReconcileResult:
        """The D9 net for one legacy terminal record (#850 PR 9b, design §5.2). One observation, the
        pure :func:`decide_legacy`, a page when it names one, and the marker only on a conclusive
        verdict. Never the executor: nothing here is autonomous.

        A read that fails (including on a tower with no source for the leg), or a retried WATCH that is
        not quiet by design (``UNKNOWN``, ``settled_unfinal``, a refund not yet buried, ...), writes
        nothing and is read again on a later
        tick. One endpoint can hold the read there for good (a stale finalized block, a receipt the
        others disagree with), so once a record has been unresolved for longer than
        ``legacy_unresolved_page_after_s`` it pages "investigate" on every read until it resolves
        (#921). Any page or conclusive verdict ends the unresolved run; a quiet-by-design WATCH leaves
        it as it is, so a liar that alternates with one cannot restart the bound."""
        try:
            obs = await self._observer.observe(swap_id, record)
            check: LegacyCheck = decide_legacy(
                record=record, observations=obs, policy=self._policy, safety_window_blocks=self._safety
            )
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            logger.warning("legacy check of swap %s failed; read again later: %s", swap_id, err)
            decision = Decision(Intent.WATCH, reason=f"legacy check failed: {err}")
            return await self._legacy_unresolved(swap_id, decision, f"the read failed: {err}", error=err)
        decision = check.decision
        if decision.intent not in _ROUTED_INTENTS and not check.conclusive:
            if not check.quiet_by_design:
                return await self._legacy_unresolved(swap_id, decision, decision.reason)
            self._safe_resolve(swap_id)
            return ReconcileResult(swap_id, decision, legacy=True)
        self._legacy_unresolved_since.pop(swap_id, None)
        delivered: bool | None = None
        if decision.intent in _ROUTED_INTENTS:
            delivered = await self._safe_handle(swap_id, decision)
        else:
            self._safe_resolve(swap_id)
        if check.conclusive or (check.conclusive_once_delivered and delivered):
            mark = getattr(self._store, "mark_legacy_checked", None)
            if callable(mark):
                try:
                    mark(
                        swap_id,
                        check.verdict,
                        rxd_height=int(obs.now_rxd_height),
                        evidence=_legacy_evidence(record, obs),
                    )
                except Exception:
                    logger.exception("could not write the legacy-checked marker for %s; read again later", swap_id)
                else:
                    self._close_legacy_unresolved_page(swap_id, check.verdict)
        return ReconcileResult(swap_id, decision, alert_delivered=delivered, legacy=True)

    def _close_legacy_unresolved_page(self, swap_id: str, verdict: str) -> None:
        """The record is marked checked and is never read again, so nothing would close its open
        "investigate" page: it would count toward escalation for good. ACK that one situation, and
        log why (review MED-1). Any other page on the swap is left as it is."""
        if swap_id not in self._legacy_paged:
            return
        self._legacy_paged.discard(swap_id)
        ack = getattr(self._alerter, "ack", None)
        if not callable(ack):
            return
        try:
            ack(swap_id, f"{Intent.PAGE_SQUEEZED.value}:{SITUATION_LEGACY_UNRESOLVED}")
        except Exception:
            logger.exception("could not close the legacy_unresolved page of %s", swap_id)
            return
        logger.info("legacy swap %s resolved (%s): its legacy_unresolved page is closed", swap_id, verdict)

    async def _legacy_unresolved(
        self, swap_id: str, quiet: Decision, last: str, *, error: str | None = None
    ) -> ReconcileResult:
        """One unresolved legacy read (#921): quiet until the record has been unresolved for longer
        than the bound, then the "investigate" page, on every such read, so the alerter keeps it open
        (and its ACK, if any) while the read stays unresolved."""
        now = self._clock()
        since = self._legacy_unresolved_since.setdefault(swap_id, now)
        if now - since < self._legacy_page_after_s:
            self._safe_resolve(swap_id)
            return ReconcileResult(swap_id, quiet, error=error, legacy=True)
        decision = Decision(
            Intent.PAGE_SQUEEZED,
            reason=(
                f"legacy swap {swap_id}: the D9 check has not reached a verdict for {int(now - since)} s; it may "
                f"be that one endpoint holds it there. Last read: {last}"
            ),
            recommended_action=(
                "investigate — compare the endpoints' answers for this counter leg (finalized block, deploy "
                "receipt, spender, depth) and check by hand whether the recorded refund landed; if it did not, "
                "refund it, and if a claim opened H, p is public: claim the covenant before t_rxd"
            ),
            situation=SITUATION_LEGACY_UNRESOLVED,
        )
        self._legacy_paged.add(swap_id)
        delivered = await self._safe_handle(swap_id, decision)
        return ReconcileResult(swap_id, decision, error=error, alert_delivered=delivered, legacy=True)

    def _error_situation(self, swap_id: str, exc: Exception) -> str:
        """The situation of a reconcile-error page: the error's class and how many bounds it has lasted.

        While observe/decide fails, every other page for the swap is pre-empted, so an ACK of the error
        page used to silence the swap for as long as the fault lasted: a refund that became due or
        runnable meanwhile paged nothing (re-review of the 0.27 fixes, F-1). A new error class, or each
        further :func:`reconcile_error_repage_s` of the same fault, is a new situation, so an ACK holds
        for one class and at most one safety window. A :class:`TransportError` counts as ``NetworkError``."""
        now = self._clock()
        since = self._error_since.setdefault(swap_id, now)
        period = int((now - since) // self._error_repage_s)
        # A transport failure was a plain NetworkError before TransportError existed. Keeping that key
        # keeps one ACK covering both when a source alternates between them.
        name = "NetworkError" if isinstance(exc, TransportError) else type(exc).__name__
        return f"{SITUATION_RECONCILE_ERROR}:{name}:{period}"

    def _claim_situation(self, swap_id: str, situation: str) -> str:
        """The armed claim page's situation, with how many :func:`reconcile_error_repage_s` bounds it has
        lasted once it has lasted one (#988).

        The executor's outcome and kind are its whole situation, so one outcome that never changes kept
        one ACK key: an ACK of "claim already broadcast (not checked since)" for a claim the server
        dropped silenced the swap until ``PAGE_SQUEEZED``, 122 blocks later on regtest. Each further bound
        of the same outcome is a new situation, so an ACK holds for at most one safety window, as for a
        reconcile error (F-1). The first bound keeps the bare key, so a page's ACK key is unchanged until
        then. Each outcome keeps its own count from when it first appeared, so a quiet tick, an error,
        another page or another outcome in between does not restart it, nor does a store that leaves
        the swap out for a tick (a count that restarted would hand the earlier ACK back its key)."""
        now = self._clock()
        since = self._claim_since.setdefault(swap_id, {}).setdefault(situation, now)
        period = int((now - since) // self._error_repage_s)
        return situation if period == 0 else f"{situation}:{period}"

    async def _reconcile_one(self, swap_id: str, record: SwapRecord) -> ReconcileResult:
        if swap_id in self._inflight:
            # Another (overlapping) tick is already on this swap — skip, don't double-act.
            return ReconcileResult(
                swap_id, Decision(Intent.WATCH, reason="single-flight: reconcile already in progress")
            )
        self._inflight.add(swap_id)
        try:
            try:
                obs = await self._observer.observe(swap_id, record)
                decision = decide(
                    record=record,
                    observations=obs,
                    policy=self._policy,
                    safety_window_blocks=self._safety,
                )
                self._error_since.pop(swap_id, None)
            except Exception as exc:  # observe/decide failure must not crash the loop
                err = f"{type(exc).__name__}: {exc}"
                logger.exception("reconcile failed for swap %s", swap_id)
                decision = Decision(
                    Intent.PAGE_SQUEEZED,
                    reason=f"reconcile error, fail-closed (investigate manually): {err}",
                    recommended_action="investigate",
                    situation=self._error_situation(swap_id, exc),
                )
                delivered = await self._safe_handle(swap_id, decision)
                return ReconcileResult(swap_id, decision, error=err, alert_delivered=delivered)
            if decision.intent in _ROUTED_INTENTS:
                # Autonomy (v2) runs FIRST but is ADDITIVE — the alerter ALWAYS still fires, so a
                # dormant/declined/failed broadcast never silences the operator.
                executed, exec_reason = await self._safe_execute(swap_id, record, decision)
                if decision.autonomous_asset_claim:
                    # The same for the armed claim (#935): the page says what the claim executor did and
                    # why (a consensus refusal carries the node's reason, an exhausted fee pool its cap),
                    # and the situation names the outcome, so a change of outcome is a new page.
                    decision = dataclasses.replace(
                        decision,
                        reason=decision.reason
                        + _claim_outcome_note(
                            executed,
                            exec_reason.text if exec_reason else None,
                            exec_reason.kind if exec_reason else None,
                        ),
                        # The kind is the executor's own word for the reason, never a server's, so an ACK
                        # of one kind of outcome does not hide another (Mythos combo 2.1, 4.3).
                        situation=self._claim_situation(
                            swap_id,
                            f"{decision.situation or SITUATION_CLAIM_RACE}:"
                            f"{executed.value if executed is not None else 'none'}"
                            + (f":{exec_reason.kind}" if exec_reason is not None and executed is not None else ""),
                        ),
                    )
                elif decision.autonomous_btc_refund:
                    # decide() cannot know whether this tower broadcasts; the page says what it did
                    # (#850 PR 9b, Mythos F2), so an alert-only or dormant tower never claims a broadcast.
                    # The situation names the outcome too, so a FAILED broadcast after a BROADCAST is a new
                    # page, not a deduped repeat of the first (second Mythos pass, M3).
                    decision = dataclasses.replace(
                        decision,
                        reason=decision.reason + _executor_outcome_note(executed),
                        situation=f"{SITUATION_ARMED_BTC_REFUND}:{executed.value if executed is not None else 'none'}",
                    )
                elif (decision.situation or "").startswith(SITUATION_UNRECORDED_FUND_PREFIX + SITUATION_CLAIM_RACE):
                    # An unrecorded fund's claim page, assessable or not (its form starts with
                    # claim_race), keeps one situation for as long as one source names the spender, so an
                    # ACK of it would hold until t_rxd and past it, over the refund pages it pre-empts.
                    # Each further bound is a new situation, as for an armed claim (final re-review of
                    # #1058, 1; re-review of that round, 1).
                    decision = dataclasses.replace(
                        decision, situation=self._claim_situation(swap_id, decision.situation or "")
                    )
                delivered = await self._safe_handle(swap_id, decision)
                return ReconcileResult(swap_id, decision, alert_delivered=delivered, executed=executed)
            logger.debug("swap %s: %s (%s)", swap_id, decision.intent.value, decision.reason)
            self._safe_resolve(swap_id)
            return ReconcileResult(swap_id, decision)
        finally:
            self._inflight.discard(swap_id)

    async def _safe_execute(
        self, swap_id: str, record: SwapRecord, decision: Decision
    ) -> tuple[ExecOutcome | None, ExecReason | None]:
        """Run the autonomous executor for an autonomy-eligible decision. A broadcast failure must NOT
        crash the loop and must NOT silence the operator — it is recorded as ``FAILED`` and the alerter
        still pages. ``PAGE_REFUND`` (keyless refund) and ``PAGE_CLAIM`` (the asset claim) are
        autonomy-eligible; every other routed intent is observed-only. Each executor self-gates on its
        own typed discriminator, so a wired RefundExecutor/ClaimExecutor only acts on its own intent.
        With the default :class:`NullExecutor` this is always a no-op (returns ``None``).

        Also returns the executor's reason for the outcome, when it reports one (#935). When it raised,
        the reason names only the exception's class: its message goes to the log, not to the page."""
        if decision.intent not in (Intent.PAGE_REFUND, Intent.PAGE_CLAIM):
            return None, None
        try:
            outcome = await self._executor.execute(swap_id, record, decision)
        except Exception as exc:
            logger.exception("autonomous executor FAILED for swap %s — alerter will still page", swap_id)
            take_exec_reason(self._executor, swap_id)  # drop anything a child left; it is not this tick's
            return ExecOutcome.FAILED, ExecReason(
                kind="executor_raised", text=f"the executor raised {type(exc).__name__}; see the tower log"
            )
        return outcome, take_exec_reason(self._executor, swap_id)

    def _safe_resolve(self, swap_id: str) -> None:
        """Tell an alerter that can hear it that the swap's decision is quiet this tick (WATCH or NOOP
        from ``decide``), so a page it sent earlier moves toward closing (third Mythos pass, F3).
        Optional: a minimal alerter has no ``resolve``."""
        resolve = getattr(self._alerter, "resolve", None)
        if not callable(resolve):
            return
        try:
            resolve(swap_id)
        except Exception:
            logger.exception("alerter.resolve FAILED for swap %s", swap_id)

    async def _safe_handle(self, swap_id: str, decision: Decision) -> bool:
        """Route to the alerter; an alert-channel failure must not crash the loop. Returns True iff
        the page was delivered — a FALSE is surfaced on the ReconcileResult (red-team MEDIUM) so the
        heartbeat counts DELIVERED pages, not merely DECIDED ones, and a persistently-failing channel
        cannot look healthy while dropping CRITICAL pages."""
        try:
            await self._alerter.handle(swap_id, decision)
            return True
        except Exception:
            logger.exception(
                "alerter.handle FAILED to DELIVER page for swap %s (intent=%s)", swap_id, decision.intent.value
            )
            return False
