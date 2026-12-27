"""Watchtower — hot-fee-key, dormant-by-construction autonomous asset-CLAIM executor.

The load-bearing half of the R1 residual: when the maker reveals ``p`` (by claiming the BTC leg) and the
taker is offline/pinned, this executor scrapes ``p`` and fires the **reorg-gated Radiant covenant claim**
before the maker's ``t_rxd`` CSV refund opens — so the taker is not left having paid BTC with the asset
refunded back to the maker.

Unlike the keyless v2 refund, the Radiant covenant claim is **not** pre-signable (the fee input and the
covenant outpoint don't exist until the maker locks, and ``p`` is unknown until the maker reveals), so this
path needs a **hot fee key** (via ``radiant_leg.fee_source``). What bounds the blast radius is the covenant
itself: it pins ``output[0]`` to ``hash256(taker_holder)`` in consensus (compiled artifact ASM), so **no key
here can redirect the asset** — a stolen fee key can spend the whole fee wallet and nothing else, which
also stops claims, so the operator keeps that wallet separate and small.

Safety properties (mirroring the v2 refund discipline + the divergent-review hardening):

* **Dormant-by-construction + armed-by-exception.** ``resolve_leg is None`` (or it returns ``None`` for a
  swap) == dormant → declines + pages, broadcasts nothing; a live leg requires a swap whose covenant sidecar
  the operator wrote. Since 0.9.0 the leg's ``require_audit_cleared`` is advisory (no longer makes a network
  dormant), so on a value-bearing network the affirmative control is ``enable_autonomous_mainnet_custody``
  (default off) — un-armed → declines.
* **Per-swap leg resolution.** The record carries only the covenant outpoint + SPK-hash, not the pkhs to
  rebuild the covenant script; the injected ``resolve_leg(swap_id, record)`` builds the per-swap leg from a
  stored sidecar (so the watchtower can claim DIFFERENT swap counterparties, not one fixed pair).
* **Typed discriminator + BTC-only.** Gates on ``Decision.autonomous_asset_claim`` (set by ``decide()``
  only on a BTC↔RXD SAFE claim race), never the display string; re-asserts ``counter_chain == "btc"``.
* **Value-vs-reorg economic cap (HIGH-1).** Radiant is cheap to reorg, so an autonomous claim whose value
  exceeds the cost of reorging the burial is reversible. Mirrors the coordinator's ``max_protected_value``
  guard PER SWAP: an ``rxd`` swap is bounded by ``radiant_amount`` vs the ceiling; an ``ft``/``nft`` swap
  (whose ``radiant_amount`` is carrier dust, not market value) is **declined** unless the operator accepts
  unbounded reorg risk (dust). Skipped only on audit-cleared (regtest/dust) networks.
* **Fresh re-assess before broadcast.** A tick-open SAFE verdict is stale on a cheap-reorg chain. The
  executor re-reads the covenant + the BTC-claim depth and re-runs ``assess_claim_finality`` immediately
  before firing; it broadcasts only on a FRESH SAFE.
* **low_corroboration hard-stop.** A single-source RXD read never auto-broadcasts unless the operator
  opted into single-source (dust); the claim has NO consensus backstop (unlike the BIP68 refund).
* **Idempotent.** A spent covenant (the asset already claimed, by anyone — the keyless claim is
  third-party-broadcastable) is a clean DECLINED no-op, not a FAILED page.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import logging
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from pyrxd.btc_wallet.htlc_leg import AUDIT_CLEARED_NETWORKS
from pyrxd.btc_wallet.taproot import TimeUnit, btc_input_outpoints_from_raw, btc_txid_from_raw, scrape_secret
from pyrxd.gravity.finality import CounterClaimFinality
from pyrxd.gravity.swap_coordinator import ClaimFinality, MarginPolicy, assess_claim_finality, max_protected_value
from pyrxd.gravity.swap_state import SwapRecord
from pyrxd.gravity.watch.decide import Decision, Intent, _value_at_risk_photons
from pyrxd.gravity.watch.executor import ExecOutcome, ExecReason
from pyrxd.security.errors import (
    BroadcastEchoMismatch,
    FeePoolExhaustedError,
    InsufficientFundsError,
    NetworkError,
    PolicyRejection,
    ValidationError,
)

logger = logging.getLogger(__name__)

__all__ = [
    "MAINNET_DUST_CEILING_PHOTONS",
    "SECOND_OPINION_RESEND_TICKS",
    "ClaimBytesSource",
    "ClaimExecutor",
    "CovenantClaimContext",
    "load_claim_context",
    "make_radiant_claim_leg",
    "sidecar_leg_resolver",
]

# DEFAULT autonomous-claim ceiling (RXD photons). As-is posture (0.9.0+): this is a *default the operator
# can raise* via ``claim_dust_ceiling`` — explicit per-value consent (you state the magnitude), not a hard
# block. What it is NOT is waivable by the *blunt* ``accept_unbounded_reorg_risk`` flag (review MEDIUM): that
# flag waives only the RELATIVE value-vs-reorg-cost ceiling and deliberately cannot cross whatever absolute
# ceiling is configured, so a single boolean can never arm an arbitrary-value claim.
#
# The default is 10_000 photons. It was described here as "the photon analogue of the refund path's
# MAINNET_DUST_CEILING_SATS" — it is not an analogue, it is a numeric copy of a BITCOIN figure, and
# photons and satoshis are not comparable units. The honest description of what 10_000 photons is:
# it is BELOW THE FEE OF THE CLAIM ITSELF. Radiant's effective relay floor is 10_000 photons per byte
# (``RADIANT_CORE_2_MIN_RELAY_TX_FEE_PER_KB``, Radiant-Core ``src/policy/policy.h:49`` @ v3.1.2), so a
# ~266-byte RXD claim must pay ~2,660,000 photons — 266x this ceiling. An operator who leaves the
# default therefore has autonomous RXD claiming effectively DISABLED, not "dust-only".
#
# That is deliberate and it fails closed, so the number is kept: arming autonomy for real value is a
# security decision that belongs to the operator (and to the external audit), not to a default. But
# do not read "10_000" as a market-value judgement — it is not one, and the previous comment implied
# it was. Raise ``claim_dust_ceiling`` explicitly, with the magnitude you mean, to arm the executor.
MAINNET_DUST_CEILING_PHOTONS = 10_000

#: Turns of its swap (ticks that reach it) a held claim is re-sent as the same bytes before the next
#: rebuild: a claim that only one server's word says it holds (#937, or an uncorroborated acceptance),
#: or one the broadcast client answered with another txid (#789). With one turn a tick at the
#: watchtower's documented 30 s poll that is about 5 minutes, one Radiant block (PROJECTED from the
#: 300 s block target, not measured against a live tower). Near the end of the claim window a held
#: claim is also rebuilt once per new block (``ClaimExecutor._near_deadline``).
SECOND_OPINION_RESEND_TICKS = 10

#: For a covenant not shown unspent (``UnlistedOutpoint``): the claims built and not taken by the broadcast client,
#: whatever the reason (a refusal, a transport failure, another txid, a TLS pin mismatch, a
#: cancelled tick, or only a second-opinion server taking it), after which a new fee input is taken
#: for it only near the deadline: once per new block, or after ``second_opinion_resend_ticks`` turns
#: of its swap re-sending since the last build. Every other turn re-sends the bytes already built. When two
#: or more servers answer without the output and fewer than two list it, no new fee input is taken
#: past this count, near the deadline or not. The count ends when the broadcast client takes (or
#: already has) a claim, or when a listing shows the output from enough operators. An attempt that
#: builds no claim is not counted. Two, because the first claim may have gone untaken because of
#: its fee input.
UNLISTED_UNTAKEN_LIMIT = 2

# Test/regtest networks (no real value) == the audit-cleared set. Aliased so the executor's value-bearing
# seam is named for its own intent, not the (now-advisory) audit gate (security panel #244): editing the
# audit set must be a conscious change to executor arming, not an incidental one.
TEST_NETWORKS = AUDIT_CLEARED_NETWORKS


@dataclass(frozen=True)
class CovenantClaimContext:
    """Per-swap params the watchtower needs to BUILD the covenant claim — the operator's Radiant
    taker + maker pubkey-hashes — which the :class:`SwapRecord` does NOT carry (it has only the covenant
    outpoint + SPK-hash, and the maker pkh differs per counterparty). The operator writes
    ``<swap_id>.claim.json`` beside the records at swap setup, mirroring the pre-signed refund blob.

    Carries NO private key and NO preimage — only the two 20-byte pkhs + the swap_id, all of which are
    public. The leg built from these still validates ``hash256(holder) == terms.{taker,maker}_dest_hash``
    (radiant_leg fail-closed), so a wrong context cannot spend — it just fails the build."""

    swap_id: str
    taker_pkh: bytes
    maker_pkh: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.swap_id, str) or not self.swap_id:
            raise ValidationError("CovenantClaimContext.swap_id must be a non-empty str")
        for label, pkh in (("taker_pkh", self.taker_pkh), ("maker_pkh", self.maker_pkh)):
            if not isinstance(pkh, (bytes, bytearray)) or len(pkh) != 20:
                raise ValidationError(f"CovenantClaimContext.{label} must be 20 bytes (a Radiant pkh)")
            object.__setattr__(self, label, bytes(pkh))

    def to_dict(self) -> dict:
        return {
            "version": 1,
            "swap_id": self.swap_id,
            "taker_pkh": self.taker_pkh.hex(),
            "maker_pkh": self.maker_pkh.hex(),
        }

    @classmethod
    def from_dict(cls, d: dict) -> CovenantClaimContext:
        try:
            return cls(
                swap_id=str(d["swap_id"]),
                taker_pkh=bytes.fromhex(d["taker_pkh"]),
                maker_pkh=bytes.fromhex(d["maker_pkh"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValidationError(f"CovenantClaimContext.from_dict: {exc}") from exc


def load_claim_context(blobs_dir: str | Path, swap_id: str) -> CovenantClaimContext | None:
    """Load ``<swap_id>.claim.json`` beside the records (mirrors ``load_presigned_refund``), or ``None``
    if absent → the executor declines for that swap. A misfiled context (its ``swap_id`` != the filename)
    is rejected fail-closed."""
    path = Path(blobs_dir) / f"{swap_id}.claim.json"
    if not path.is_file():
        return None
    ctx = CovenantClaimContext.from_dict(json.loads(path.read_text()))
    if ctx.swap_id != swap_id:
        raise ValidationError(f"claim context {path} is for swap {ctx.swap_id!r}, not {swap_id!r} (misfiled)")
    return ctx


def make_radiant_claim_leg(
    context: CovenantClaimContext,
    *,
    chain_io,
    fee_source,
    network: str,
    audit_cleared: bool = False,
    second_opinion: tuple = (),
    corroborate_acceptance: bool = False,
):
    """Build the per-swap ``RadiantCovenantLeg`` from a covenant sidecar + the operator's SHARED
    ``chain_io`` (a ``RadiantChainIO``) and ``fee_source``.

    Posture (0.9.0+): the leg's ``require_audit_cleared`` is now *advisory* (the library-wide gates
    were demoted to no-ops to match the Radiant "does what you tell it" stance), so it no longer raises
    on a value-bearing network — it does NOT make a non-cleared network dormant. The affirmative control
    for this hot-key, unattended path is :class:`ClaimExecutor`'s ``enable_autonomous_mainnet_custody``.

    .. warning::
       The arming gate + value cap live on :class:`ClaimExecutor`, not on the leg. **Any UNATTENDED
       consumer of this leg MUST route its broadcasts through a :class:`ClaimExecutor`** — calling
       ``leg.claim_asset(...)`` directly from a custom watch loop bypasses both the arming gate and the
       value cap (security panel #244). Attended/operator-invoked callers (the ``SwapCoordinator`` taker
       methods) are out of scope — those are a human deciding, not unattended automation.

    ``fee_source`` SHOULD be a :class:`~pyrxd.gravity.capped_fee_source.CappedFeeWalletSource` so a
    compromised/buggy hot fee key is bounded to a small pool rather than an arbitrary wallet — this is
    *recommended, not enforced* (the same posture: the library hands you the safe tool, it doesn't refuse
    your fee source). Imported lazily to keep the watch package free of a hard ``gravity.radiant_leg``
    dependency until autonomy is actually armed.

    ``second_opinion`` (#937; default empty: off) are broadcast clients, one per operator, that the
    claim's broadcast asks when the first endpoint rejects it, so a refusal from one lagging,
    stricter or lying server does not hold the claim back while another operator would relay it and
    the maker's refund timelock runs. A claim only a second-opinion client took is not marked seen
    (:class:`~pyrxd.gravity.radiant_leg.SecondOpinionTxid`), so a lying second opinion cannot
    disarm it either: the claim is retried until it is spent. The leg gets its
    own chain IO (:meth:`~pyrxd.gravity.radiant_leg.RadiantChainIO.with_second_opinion`); the shared
    ``chain_io`` is unchanged, so attended broadcasts through it still take the first rejection as
    final. For a client over pyrxd's shipped mainnet endpoints, pass its ``per_source_clients()``.

    ``corroborate_acceptance`` (default False) also sends a claim the first endpoint took, or says it
    already has, to the ``second_opinion`` clients, and marks it seen only when one of them takes it
    too, so one endpoint that says it accepted and drops the claim cannot end the retries. It also
    sends the claim to them when the first endpoint gives no usable reply (unreachable or timed out),
    so one endpoint that is down does not hold the claim back. It needs a
    non-empty ``second_opinion`` and a ``chain_io`` client run by one operator
    (:meth:`~pyrxd.gravity.radiant_leg.RadiantChainIO.with_second_opinion`)."""
    from pyrxd.gravity.radiant_leg import RadiantCovenantLeg

    if second_opinion or corroborate_acceptance is not False:
        chain_io = chain_io.with_second_opinion(second_opinion, corroborate_acceptance=corroborate_acceptance)
    return RadiantCovenantLeg(
        network=network,
        taker_pkh=context.taker_pkh,
        maker_pkh=context.maker_pkh,
        chain_io=chain_io,
        fee_source=fee_source,
        audit_cleared=audit_cleared,
    )


def sidecar_leg_resolver(
    blobs_dir: str | Path,
    *,
    chain_io,
    fee_source,
    network: str,
    audit_cleared: bool = False,
    second_opinion: tuple = (),
    corroborate_acceptance: bool = False,
):
    """An async ``resolve_leg(swap_id, record)`` for the :class:`ClaimExecutor` that loads the per-swap
    covenant sidecar and builds the leg with the SHARED chain_io + fee_source. Returns ``None`` for a swap
    with no sidecar (→ the executor declines, dormant for that swap). This is the wiring the shell uses to
    arm the claim executor; until a sidecar exists for a swap, that swap stays alert-only.
    ``second_opinion`` and ``corroborate_acceptance`` are forwarded to :func:`make_radiant_claim_leg`."""
    if second_opinion or corroborate_acceptance is not False:
        # Refuse a bad set at wiring time, not on the first claim tick.
        chain_io.with_second_opinion(second_opinion, corroborate_acceptance=corroborate_acceptance)

    async def _resolve(swap_id: str, record: SwapRecord):
        ctx = load_claim_context(blobs_dir, swap_id)
        if ctx is None:
            return None
        return make_radiant_claim_leg(
            ctx,
            chain_io=chain_io,
            fee_source=fee_source,
            network=network,
            audit_cleared=audit_cleared,
            second_opinion=second_opinion,
            corroborate_acceptance=corroborate_acceptance,
        )

    return _resolve


@runtime_checkable
class ClaimBytesSource(Protocol):
    """Fetches the maker's raw BTC claim-tx bytes by txid, so the executor can scrape ``p``.

    The §4.1 observation gap: the watchtower's ``BtcClaimSource`` carries the claim *txid* + depth but not
    the raw bytes. This source returns the full serialized tx (``None`` if not yet retrievable); the
    executor re-derives the txid locally and matches it before trusting the bytes.
    """

    async def claim_tx_bytes(self, claim_txid: str) -> bytes | None:  # pragma: no cover - Protocol
        ...


@runtime_checkable
class ClaimStatusSource(Protocol):
    """Fresh BTC claim status + depth (the watchtower's ``BtcClaimSource``).

    A source that also has ``spend_disposition(locator, *, hashlock, burial_blocks)`` (optional, as
    in ``ChainObserver``) gives the executor its claim candidates, beside ``claim_status``'s."""

    async def claim_status(self, funding_txid: str, funding_vout: int):  # pragma: no cover - Protocol
        ...

    async def confirmations(self, claim_txid: str) -> int:  # pragma: no cover - Protocol
        ...


class ClaimExecutor:
    """Autonomous Radiant asset-claim executor. Hot fee key, dormant-by-construction,
    explicitly-armed-for-mainnet, value-capped, fresh-re-assessed. Implements the ``Executor`` Protocol;
    safe to call for any decision.

    It cannot redirect the asset (the claim is keyless — output[0] is pinned to the taker holder PKH and
    the watchtower holds no value key; it only scrapes the maker's already-public preimage and pays the
    fee). On a value-bearing network it stays DECLINED unless ``enable_autonomous_mainnet_custody=True``
    (the affirmative arming opt-in). The autonomous RXD claim size is bounded by ``claim_dust_ceiling``
    (a default the operator raises with explicit per-value consent), and the recommended ``fee_source`` is
    a capped pool so a hot-key compromise is bounded to fees, never the asset."""

    def __init__(
        self,
        *,
        resolve_leg,
        claim_status_source: ClaimStatusSource | None,
        claim_bytes_source: ClaimBytesSource | None,
        policy: MarginPolicy,
        network: str,
        reorg_cost_per_block: int | None = None,
        reorg_safety_factor: float = 2.0,
        accept_unbounded_reorg_risk: bool = False,
        accept_single_source: bool = False,
        enable_autonomous_mainnet_custody: bool = False,
        seen_store=None,
        rxd_depth_corroborator=None,
        claim_dust_ceiling: int = MAINNET_DUST_CEILING_PHOTONS,
        second_opinion_resend_ticks: int = SECOND_OPINION_RESEND_TICKS,
    ) -> None:
        if not isinstance(policy, MarginPolicy):
            raise ValidationError("ClaimExecutor requires a MarginPolicy")
        if not isinstance(network, str) or not network:
            raise ValidationError("network must be a non-empty str")
        if reorg_cost_per_block is not None and (
            not isinstance(reorg_cost_per_block, int)
            or isinstance(reorg_cost_per_block, bool)
            or reorg_cost_per_block <= 0
        ):
            raise ValidationError("reorg_cost_per_block must be a positive int or None")
        if (
            not isinstance(reorg_safety_factor, (int, float))
            or isinstance(reorg_safety_factor, bool)
            or not math.isfinite(reorg_safety_factor)
            or reorg_safety_factor < 1.0
        ):
            # Reject NaN/inf at construction (security review LOW): NaN < 1.0 is False, so without
            # the isfinite guard a NaN factor would pass here and only fail-closed later inside
            # max_protected_value, crashing the tick instead of a clean decline.
            raise ValidationError("reorg_safety_factor must be a finite float >= 1.0")
        if not isinstance(claim_dust_ceiling, int) or isinstance(claim_dust_ceiling, bool) or claim_dust_ceiling <= 0:
            raise ValidationError("claim_dust_ceiling must be a positive int ('no cap' can never mean unlimited)")
        if (
            not isinstance(second_opinion_resend_ticks, int)
            or isinstance(second_opinion_resend_ticks, bool)
            or second_opinion_resend_ticks <= 0
        ):
            raise ValidationError("second_opinion_resend_ticks must be a positive int")
        # The sole affirmative arming gate: reject a non-bool so a truthy string (``bool("false")`` is True)
        # from a config/env/YAML layer can never silently arm unattended mainnet custody (security panel #244).
        if not isinstance(enable_autonomous_mainnet_custody, bool):
            raise ValidationError(
                "enable_autonomous_mainnet_custody must be a bool (no truthy coercion for the arming latch)"
            )
        # PER-SWAP leg resolution: the watchtower watches MANY swaps and the record carries only the
        # covenant outpoint + SPK-hash, NOT the pkhs needed to rebuild the covenant script to spend it
        # (the maker pkh differs per counterparty). So the caller injects an async
        # ``resolve_leg(swap_id, record) -> RadiantCovenantLeg | None`` that builds the per-swap leg from
        # a stored covenant sidecar keyed by swap_id (the record has no swap_id field), which the operator
        # wrote at swap setup, mirroring the pre-signed refund blob. ``resolve_leg is None``
        # (or returning ``None`` for a swap) == DORMANT for that swap → declines, broadcasts nothing.
        # Scraping p is keyless (a pure witness scan), so the executor needs no keyed BTC leg.
        self._resolve_leg = resolve_leg
        self._status = claim_status_source
        self._bytes = claim_bytes_source
        self._policy = policy
        self._network = network
        self._reorg_cost_per_block = reorg_cost_per_block
        self._reorg_safety_factor = float(reorg_safety_factor)
        self._accept_unbounded = bool(accept_unbounded_reorg_risk)
        self._accept_single_source = bool(accept_single_source)
        # The affirmative arming latch for the unattended hot-key path (rationale in the class docstring +
        # docs/solutions/design-decisions/autonomous-claim-executor-as-is-posture.md). Default False →
        # value-bearing networks DECLINE until armed.
        self._mainnet_custody_armed = enable_autonomous_mainnet_custody
        # Startup visibility (the latch is in-memory only, so a config-drifted restart silently disarms):
        # make the value-bearing arming posture loud at construction for the operator + post-incident forensics.
        if self._value_bearing:
            if self._mainnet_custody_armed:
                logger.warning(
                    "ClaimExecutor ARMED for autonomous mainnet custody on %r (claim ceiling=%d photons)",
                    network,
                    claim_dust_ceiling,
                )
            else:
                logger.warning(
                    "ClaimExecutor on value-bearing network %r is NOT armed (alert-only; "
                    "set enable_autonomous_mainnet_custody=True to enable autonomous claims)",
                    network,
                )
        # FIRE-ONCE guard (review HIGH): the covenant reads "unspent" via the mempool-blind scantxoutset
        # between our broadcast and its confirmation, so without this the per-tick re-assess re-reaches the
        # broadcast step and re-carves a fresh real-value fee tx EVERY tick. An OPTIONAL duck-typed SeenStore
        # (sync has_seen/mark_seen keyed by the covenant outpoint string) records a broadcast so the next tick
        # is an idempotent no-op. Mark-AFTER-success, so a transient broadcast failure still retries and a
        # crash between broadcast and mark costs at most ONE re-carve (not per-tick). None → no guard (back-compat).
        self._seen = seen_store
        # MAX-depth RXD quorum corroborator (review HIGH): step 7 reads covenant depth from a SINGLE node;
        # a lagging node UNDER-reports confs → larger blocks_left → false-SAFE → premature claim into a closing
        # window. An OPTIONAL ``async covenant_confirmations(outpoint) -> int | None`` (the
        # MultiSourceRxdChainSource shape, which already returns the conservative MAX depth) lets us take the
        # DEEPER of single-node and quorum; a None/raise (below quorum) fails CLOSED. None → single-source posture.
        self._rxd_depth_corroborator = rxd_depth_corroborator
        self._claim_dust_ceiling = int(claim_dust_ceiling)
        # A held claim (one only one server's word says it holds, #937, or one answered with another txid,
        # #789), by covenant outpoint: its exact bytes and the ticks left to re-send them before the next
        # rebuild. In memory only: a restart forgets it and
        # rebuilds (see _resend_held for what that costs), which never disarms the claim.
        self._resend_ticks = int(second_opinion_resend_ticks)
        self._held: dict[str, tuple[bytes, int]] = {}
        # The covenant depths, the shallower and the deeper of the single node's and the quorum's reads,
        # at which each outpoint's claim was last built: near the deadline a held claim is rebuilt
        # at most once per new block, by both depths (_near_deadline). And the outpoints already
        # logged as near it.
        # Like the reconciler's per-swap counts, these maps are not pruned when a swap retires: a claim
        # held for an outpoint must survive a tick where the store leaves its swap out. Each grows by
        # one small entry per covenant this process has claimed, and a tower restart clears them.
        self._built_at: dict[str, tuple[int, int]] = {}
        self._near_logged: set[str] = set()
        # By covenant outpoint, while it is not shown unspent: how many claims were built that the
        # broadcast client has not taken, and the last one's bytes (UNLISTED_UNTAKEN_LIMIT). And the
        # ticks that only re-sent since the last build. In memory only, like the holds.
        self._untaken: dict[str, tuple[int, bytes]] = {}
        self._ticks_since_build: dict[str, int] = {}
        # Why this tick's execute() ended as it did, by swap id, for the claim page (#935). Set by
        # execute(), taken (and so cleared) by the reconciler right after; see take_reason.
        self._reasons: dict[str, ExecReason] = {}

    @property
    def _value_bearing(self) -> bool:
        # A network is value-bearing iff it is NOT a test/regtest network. We reuse the
        # AUDIT_CLEARED_NETWORKS set (test chains) as TEST_NETWORKS via the module alias so the
        # executor's intent is named at its own seam — editing the audit set must be a conscious
        # change to executor arming, not an incidental one (security panel #244).
        return self._network not in TEST_NETWORKS

    async def execute(self, swap_id: str, record: SwapRecord, decision: Decision) -> ExecOutcome | None:
        # Cleared first, so a tick that raises out of _run never leaves the last tick's reason to be
        # read as this one's.
        self._reasons.pop(swap_id, None)
        outcome, reason = await self._run(swap_id, record, decision)
        if outcome is not None and reason is not None:
            self._reasons[swap_id] = ExecReason(kind=getattr(reason, "kind", "other"), text=str(reason))
        if outcome is ExecOutcome.BROADCAST:
            logger.warning("AUTONOMOUS ASSET CLAIM BROADCAST for swap %s on %s", swap_id, self._network)
        elif outcome is ExecOutcome.DECLINED and reason is not None:
            logger.info("autonomous claim DECLINED for %s: %s", swap_id, reason)
        elif outcome is ExecOutcome.FAILED and reason is not None:
            logger.error("autonomous claim FAILED for %s: %s", swap_id, reason)
        return outcome

    def take_reason(self, swap_id: str) -> ExecReason | None:
        """The reason the last :meth:`execute` for *swap_id* gave for its outcome, once: a second call
        returns ``None``. The reconciler puts it on the claim page (#935), so an operator can tell a
        broadcast from a retry, a consensus refusal (with the node's reason) or an exhausted fee pool
        without reading the log, and keys the page's situation on its kind. ``None`` when that execute
        raised or did nothing."""
        return self._reasons.pop(swap_id, None)

    async def _run(self, swap_id: str, record: SwapRecord, decision: Decision) -> tuple[ExecOutcome | None, str | None]:
        # 1. TYPED discriminator — never the display string (closes the ETH false-arm).
        if not decision.autonomous_asset_claim:
            return None, None
        if decision.intent is not Intent.PAGE_CLAIM:  # invariant from Decision.__post_init__; re-assert
            return ExecOutcome.DECLINED, f"autonomous_asset_claim on a non-PAGE_CLAIM intent {decision.intent.value}"
        if record.terms.counter_chain != "btc":  # defense-in-depth (decide() only arms BTC)
            return ExecOutcome.DECLINED, f"autonomous claim is BTC-only, not {record.terms.counter_chain!r}"
        # 2. Dormancy — no claim sources wired → structurally cannot fire.
        if self._resolve_leg is None or self._status is None or self._bytes is None:
            return ExecOutcome.DECLINED, _why(
                "dormant", f"DORMANT: network {self._network!r} not armed (broadcasts nothing)"
            )
        # 2b. AS-IS POSTURE arming gate — unattended mainnet money-movement requires the explicit
        #     affirmative opt-in (the "tell it" that 0.9.0's now-advisory require_audit_cleared no longer
        #     demands). A wired-but-un-armed executor on a value-bearing network broadcasts nothing.
        if self._value_bearing and not self._mainnet_custody_armed:
            return ExecOutcome.DECLINED, (
                f"autonomous mainnet custody not armed on {self._network!r} "
                "(set enable_autonomous_mainnet_custody=True to arm this hot-key, unattended path)"
            )
        # Resolve the PER-SWAP leg from its covenant sidecar (None → no sidecar for this swap → dormant).
        try:
            leg = await self._resolve_leg(swap_id, record)
        except Exception as exc:
            return ExecOutcome.FAILED, f"leg resolution failed: {type(exc).__name__}: {exc}"
        if leg is None:
            return ExecOutcome.DECLINED, "no covenant claim context for this swap (dormant)"
        # Network-consistency: the arming gate (2b) and value cap key on the EXECUTOR's network, but the leg
        # broadcasts on ITS network (set independently in sidecar_leg_resolver). A mismatch (e.g. executor
        # tagged a test net while the leg points chain_io at mainnet) would skip both guards on real value.
        # Fail closed on divergence (security panel #244).
        leg_net = getattr(leg, "network", None)
        if leg_net is not None and leg_net != self._network:
            return ExecOutcome.DECLINED, (
                f"executor network {self._network!r} != resolved leg network {leg_net!r} "
                "(refusing — arming/value gates key on the executor network; a mismatch could skip them)"
            )
        # 3. low_corroboration hard-stop — the claim has NO consensus backstop, so a single-source RXD
        #    read must not auto-broadcast unless the operator explicitly accepted single-source (dust).
        if decision.low_corroboration and not self._accept_single_source:
            return ExecOutcome.DECLINED, "low_corroboration (single-source) read — refusing to auto-claim"
        # 4. Value-vs-reorg economic cap (HIGH-1), per swap — skipped on audit-cleared (regtest/dust) nets.
        cap_decline = self._check_value_cap(record)
        if cap_decline is not None:
            return ExecOutcome.DECLINED, cap_decline

        locator = record.counterchain_locator
        if locator is None:
            return ExecOutcome.DECLINED, "no BTC locator on the record"

        # ONE CONVERSION, the gate's — see the same note in `swap_coordinator`. `normalize_to`
        # FLOORS, which under-counts a reserve and would declare the maker's BTC claim final a
        # block early on the AUTONOMOUS path, where nothing human re-checks it.
        from ..swap_coordinator import _reserve_to_blocks

        required_depth = _reserve_to_blocks(self._policy.btc_claim_reorg_depth, self._policy.block_interval_s)

        # 5-6. FRESH BTC claim candidates. Each one passes _claim_tx_refusal on its own, and one that
        # fails is skipped: no single server's answer names the claim. Every candidate that passes
        # carries the same p (it hashes to H); they differ only in depth, read at step 7.
        p: bytes | None = None
        claim_txids: list[str] = []
        for candidate in await self._disposition_claims(record, locator, required_depth):
            if candidate.txid in claim_txids:
                continue
            refused = self._claim_tx_refusal(candidate.txid, candidate.raw, locator, record.terms.hashlock)
            if refused is None:
                p = scrape_secret(candidate.raw, record.terms.hashlock)
                claim_txids.append(candidate.txid)
            else:
                logger.warning(
                    "autonomous claim swap %s: claim candidate %s skipped: %s", swap_id, candidate.txid, refused[1]
                )
        # The claim_status nominee, with bytes from the claim-bytes source. Its refusal is the answer
        # only when no candidate above passed.
        refusal: tuple[ExecOutcome, str] = ExecOutcome.FAILED, "no claim candidate passed"
        try:
            status = await self._status.claim_status(locator.funding_outpoint.txid, locator.funding_outpoint.vout)
        except Exception as exc:
            refusal = ExecOutcome.FAILED, f"claim_status read failed: {type(exc).__name__}: {exc}"
        else:
            if not getattr(status, "claimed", False) or getattr(status, "claim_txid", None) is None:
                refusal = ExecOutcome.DECLINED, "no maker BTC claim observed on a fresh read (stale tick-open verdict)"
            elif status.claim_txid not in claim_txids:
                try:
                    raw = await self._bytes.claim_tx_bytes(status.claim_txid)
                except Exception as exc:
                    refusal = ExecOutcome.FAILED, f"claim_tx_bytes fetch failed: {type(exc).__name__}: {exc}"
                else:
                    refused = self._claim_tx_refusal(status.claim_txid, raw, locator, record.terms.hashlock)
                    if refused is None:
                        p = scrape_secret(raw, record.terms.hashlock)
                        claim_txids.append(status.claim_txid)
                    else:
                        refusal = refused
        if p is None:
            return refusal

        # 7. FRESH covenant read (idempotency + asset-lock height) and FRESH finality re-assess.
        try:
            spk = await leg.expected_covenant_scriptpubkey(record.terms)
            # PIN, like the coordinator's spend path. Without this the executor re-discovers by
            # SPK scan, so a second payment to the covenant address makes the scan ambiguous, the
            # refusal is classified below as a transient read fault, and this retries every tick
            # until t_rxd expires while looking healthy — verbatim the behaviour the pin exists to
            # stop. The pin was added to `_resolve_covenant` and this second reader was missed.
            outpoint, _value, funded_h = await leg.chain_io.find_covenant_utxo(
                spk,
                expected_value=record.terms.radiant_amount,
                pin_outpoint=record.radiant_covenant_outpoint,
            )
        except NetworkError as exc:
            # The covenant UTXO is gone → already claimed (by us on a prior tick, the taker, or any
            # third party — the keyless claim is broadcastable by anyone). Benign, idempotent no-op.
            if _is_missing_utxo(exc):
                return ExecOutcome.DECLINED, _why(
                    "covenant_spent", "covenant reads as already spent (asset claimed?) — no-op"
                )
            return ExecOutcome.FAILED, f"covenant read failed (transient): {exc}"
        except ValidationError as exc:
            return ExecOutcome.DECLINED, f"covenant could not be built/located: {exc}"
        from pyrxd.gravity.radiant_leg import UnlistedOutpoint

        unlisted = isinstance(outpoint, UnlistedOutpoint)
        unchecked = outpoint.note if unlisted else ""
        if not unlisted:
            self._end_untaken(outpoint)
        # MEMPOOL-AWARE idempotency (review HIGH, the stronger guard alongside the SeenStore below):
        # find_covenant_utxo's scan is mempool-BLIND (scantxoutset), so a covenant we — or anyone — already
        # broadcast a claim for still reads "unspent" until that claim confirms. A mempool-aware re-check
        # (gettxout include_mempool) treats a covenant spent IN THE MEMPOOL as already claimed: it kills the
        # per-tick re-carve drain with NO durable cross-restart state AND no eviction blind spot (a covenant
        # that becomes truly unspent again — e.g. a reorg-evicted claim — correctly re-fires). None / absent →
        # the client cannot answer → fall through to the SeenStore guard. No client shipped in pyrxd answers
        # (``ElectrumXClient`` has no ``txout_unspent_incl_mempool``), so with those this check abstains.
        mempool_check = getattr(leg.chain_io, "covenant_unspent_incl_mempool", None)
        if callable(mempool_check):
            try:
                mempool_unspent = await mempool_check(outpoint)
            except NetworkError as exc:
                return ExecOutcome.FAILED, f"mempool-aware covenant re-check failed (transient): {exc}"
            if mempool_unspent is False:
                return ExecOutcome.DECLINED, _why(
                    "claim_in_mempool",
                    "covenant claim already in the mempool (awaiting confirmation) — idempotent no-op",
                )
        # FIRE-ONCE (review HIGH): if we already broadcast a claim for THIS covenant outpoint on a prior tick,
        # the covenant still reads unspent (scantxoutset is mempool-blind) — return an idempotent no-op instead
        # of re-carving a fresh real-value fee tx every tick. Namespaced key so it can't collide with other
        # seen-keys. Marked AFTER a successful broadcast (below), so a broadcast failure still retries.
        # Its own kind (#988): a server that dropped the claim and echoed its txid leaves it seen and
        # never confirmed, so an ACK of this page must not be the generic "other" key that covers the
        # later pages too. Nothing re-asks whether the claim exists; the reconciler re-pages it each
        # safety window instead.
        if self._seen is not None:
            seen_key = f"claim:{outpoint}".encode()
            if await _maybe_await(self._seen.has_seen, seen_key):
                return ExecOutcome.DECLINED, _why(
                    "awaiting_confirmation",
                    "claim already broadcast for this covenant: it was accepted earlier and has not been checked "
                    "since — idempotent no-op",
                )
        try:
            single_node_confs = await leg.chain_io.confirmations(outpoint.split(":")[0])
            btc_confs = await self._deepest_claim_depth(claim_txids)
        except Exception as exc:
            return ExecOutcome.FAILED, f"fresh depth read failed: {type(exc).__name__}: {exc}"
        cov_confs = single_node_confs
        low_confs = single_node_confs  # the SHALLOWER read: only it may let a held claim be rebuilt
        # MAX-depth RXD quorum (review HIGH): a single lagging node can UNDER-report cov_confs → larger
        # blocks_left → false-SAFE. When a corroborator is wired, take the DEEPER of the single node and the
        # quorum (the quorum already returns the conservative MAX across sources); below-quorum/unresolvable
        # → None or raise → FAIL CLOSED. When None (the --accept-single-source dust posture), behaviour is
        # unchanged.
        if self._rxd_depth_corroborator is not None:
            try:
                corro = await self._rxd_depth_corroborator.covenant_confirmations(outpoint)
            except Exception as exc:
                return (
                    ExecOutcome.DECLINED,
                    f"RXD depth not corroborated by quorum — refusing to auto-claim ({type(exc).__name__})",
                )
            if corro is None:
                return ExecOutcome.DECLINED, "RXD depth not corroborated by quorum — refusing to auto-claim"
            cov_confs = max(single_node_confs, corro)  # the DEEPER read; a lagging single node can't false-SAFE
            low_confs = min(single_node_confs, corro)
        now_rxd = funded_h + max(cov_confs, 1) - 1
        verdict = CounterClaimFinality.from_btc_depth(btc_confs, required_depth)
        try:
            finality = assess_claim_finality(
                counter_claim_finality=verdict,
                now_rxd_height=now_rxd,
                asset_locked_at_height=funded_h,
                t_rxd=record.terms.t_rxd,
                policy=self._policy,
                # Pass the SAME per-record value-at-risk decide() uses (radiant_amount for rxd, None
                # for ft/nft). Without it the fresh re-assess fell back to policy.value_at_risk_photons
                # — None in the recommended value-scaled config — so the value-scaled gate returned
                # SQUEEZED for EVERY swap and the executor silently never fired (autonomous claim
                # degraded to alert-only). FT/NFT still fail closed (None → SQUEEZED), as intended.
                value_at_risk_photons=_value_at_risk_photons(record.terms),
            )
        except ValidationError as exc:
            return ExecOutcome.DECLINED, f"fresh finality un-assessable, fail-closed: {exc}"
        if finality is not ClaimFinality.SAFE:
            return ExecOutcome.DECLINED, f"fresh re-assess is {finality.value} (window not safe to claim now)"

        # 8. Broadcast the covenant claim (reuses the mainnet-proven leg path; logs txid+value, never p).
        # A held claim is re-sent, not rebuilt. Near the deadline it is rebuilt once per new block
        # (Mythos combo 3.2 and the Mythos pass on #986): see _near_deadline.
        near = self._near_deadline(swap_id, outpoint, record, verdict, now_rxd, funded_h, leg)
        # Depths, not heights: when the listing fails, funded_h is derived from a server's tip.
        low_depth, deep_depth = max(low_confs, 1), max(cov_confs, 1)
        held = self._held.get(outpoint)
        built = self._built_at.get(outpoint)
        new_block = built is None or (low_depth > built[0] and deep_depth > built[1])
        # At the limit (UNLISTED_UNTAKEN_LIMIT) a new fee input is taken only near the deadline, on a
        # new block or after enough re-sending ticks (a depth source that stands still or once
        # reported too deep gives no new block); otherwise the bytes already built are re-sent.
        if self._at_untaken_limit(outpoint):
            ticks = self._ticks_since_build.get(outpoint, 0)
            stop = unlisted and outpoint.no_new_input
            if stop or not (near and (new_block or ticks >= self._resend_ticks)):
                self._ticks_since_build[outpoint] = ticks + 1
                sent, kind, said = await self._send_unlisted(swap_id, outpoint, leg)
                if sent is not ExecOutcome.BROADCAST:
                    said += unchecked
                return sent, _why(kind, said)
        # A hold whose re-sends ran out (0 left) keeps its bytes but is due a rebuild.
        elif held is not None and held[1] > 0 and (not near or not new_block):
            sent, why = await self._resend_held(swap_id, outpoint, held, leg)
            if unlisted:
                why = _why(why.kind, why + unchecked)
            return sent, why
        from pyrxd.gravity.radiant_leg import RadiantEchoMismatch, _Uncorroborated

        # Kept until a rebuild is sent: when the pool cannot fund one, these bytes are re-sent instead.
        prior = held
        # Never lowered: a source that reports a shallower depth at a rebuild must not reset the
        # per-block gate and climb through the last horizon again (re-review of the #986 fix round).
        was = self._built_at.get(outpoint, (low_depth, deep_depth))
        self._built_at[outpoint] = (max(was[0], low_depth), max(was[1], deep_depth))
        try:
            try:
                txid = await leg.claim_asset(record, bytes(p))
            except BaseException as exc:
                # The leg sets ``unlisted_claim`` on whatever the broadcast raised: the claim's
                # bytes, or None when its listing showed the covenant unspent for the build.
                # Without it, no claim was built.
                if hasattr(exc, "unlisted_claim"):
                    if exc.unlisted_claim is None:
                        self._end_untaken(outpoint)
                    else:
                        self._count_untaken(outpoint, exc.unlisted_claim)
                        unchecked = getattr(exc, "unlisted_note", unchecked)
                raise
        except asyncio.CancelledError as exc:
            # The tick was cancelled during the broadcast client's send (corroborate_acceptance), or while
            # the second opinions were asked after it answered with another txid, took the claim or gave
            # no usable reply (RadiantChainIO.broadcast chains the mismatch, or _Uncorroborated, as the cause):
            # the bytes may have gone out, so they are held, not lost (Mythos pass on #986, F3.1).
            if isinstance(exc.__cause__, (RadiantEchoMismatch, _Uncorroborated)):
                self._hold(outpoint, exc.__cause__.raw)
            raise
        except InsufficientFundsError as exc:
            # PRE-BROADCAST fee gate (gap-closure A1): the dispensed fee input is below the
            # node's relay floor, so the leg refused to broadcast. Nothing went on-chain and no
            # fee was burned.
            #
            # Deliberately NOT marked seen. The first cut of this handler did mark it, on the
            # reasoning that "the same fee source will keep handing out the same too-small
            # UTXOs" — which is FALSE for the source actually used here: CappedFeeWalletSource
            # is dispense-once ("the returned UTXO is never returned again"), so the next tick
            # dispenses a DIFFERENT, possibly larger input. A pool ordered small-first would
            # have had its claim permanently disarmed by the first small dispense while
            # covering inputs remained — turning a recoverable tick into a lost asset. The same
            # applied to a one-tick transient (e.g. a briefly-inflated confirmations read).
            #
            # The cost of retrying is bounded: the pool is capped and dispense-once, so the
            # cursor advances at most once per tick and cannot be walked past its own cap. That
            # is a far cheaper failure than disarming a claim the pool could still fund.
            # Page with the exact shortfall so the operator can fund a larger input.
            logger.error(
                "autonomous claim swap %s: fee input CANNOT COVER the deadline-aware relay "
                "requirement (%s) — nothing broadcast; operator must fund a larger fee input "
                "before the maker's CSV refund opens",
                swap_id,
                exc,
            )
            return ExecOutcome.DECLINED, _why(
                "fee_below_floor",
                f"fee input below the deadline-aware relay requirement: {exc}"
                + await self._resend_prior(swap_id, outpoint, prior, leg)
                + unchecked,
            )
        except FeePoolExhaustedError as exc:
            # The capped, dispense-once pool has nothing left under its cap (#936): every earlier
            # refusal spent an input, by design. Nothing was built or broadcast. Not marked seen, like
            # every other refusal, so a fee source that can fund an input again is used on the next tick
            # (a CappedFeeWalletSource never can: it takes a new source). FAILED, as it was when this
            # escaped to the reconciler, so the heartbeat goes to ERROR, and its own kind, so an ACK of
            # an earlier consensus refusal does not hide it (Mythos combo 2.1). The page names the
            # pool's state so the operator knows the fix is to fund it before the maker's refund opens.
            pool = _fee_pool_state(getattr(leg, "fee_source", None))
            logger.error(
                "autonomous claim swap %s: the fee pool is EXHAUSTED (%s; %s) — nothing broadcast; operator "
                "must give the tower a funded fee source (pyrxd-watchtower: name new fee outputs or raise "
                "the cap, then restart), or claim by hand, before the maker's CSV refund opens",
                swap_id,
                exc,
                pool,
            )
            return ExecOutcome.FAILED, _why(
                "fee_pool_exhausted",
                f"fee pool exhausted or at its cap, nothing broadcast ({pool}): {exc}"
                + await self._resend_prior(swap_id, outpoint, prior, leg)
                + unchecked,
            )
        except PolicyRejection as exc:
            # PolicyRejection subclasses NetworkError, so this clause must precede the NetworkError
            # one below. Never marked seen, whatever the reason: a node's verdict can come from one
            # endpoint (failover never asks a second after a rejection; a leg built with
            # `second_opinion` asks one per operator first, #937), from one node's policy,
            # or from this tick's fee input (an immature coinbase, an operator-typed value the
            # signature commits to), and nothing clears a seen mark (Mythos pass on #934 and its
            # re-review). The next tick rebuilds with a new fee input, bounded by the capped,
            # dispense-once pool, the same trade the InsufficientFundsError arm makes. A claim built
            # while the covenant's listing failed is bounded further: see UNLISTED_UNTAKEN_LIMIT.
            if not _is_consensus_rejection(exc):
                # A conflict, a missing input, a fee, policy or unrecognised answer: a plain retry.
                return ExecOutcome.FAILED, _why("broadcast_refused", f"claim broadcast failed: {exc}{unchecked}")
            # A consensus verdict: still retried. DECLINED and an ERROR log with the node's reason, every
            # tick, so the operator can see the claim itself may be unusable before the deadline. The
            # claim page (PAGE_CLAIM) fires either way and carries this outcome and reason (#935).
            logger.error(
                "autonomous claim swap %s: node rejected the covenant claim on a consensus rule (%s) — "
                "retrying; operator must check the claim before the deadline",
                swap_id,
                exc,
            )
            return ExecOutcome.DECLINED, _why(
                "consensus_rejection", f"node rejected the claim on a consensus rule (retrying): {exc}{unchecked}"
            )
        except BroadcastEchoMismatch as exc:
            if not isinstance(exc, RadiantEchoMismatch):
                # Only a custom chain IO raises a bare one, without the bytes it sent: nothing to
                # re-send, so the next tick rebuilds, as it did for every mismatch before #789.
                then = self._after_mismatch(outpoint, False, near and not self._at_untaken_limit(outpoint))
                return ExecOutcome.FAILED, _why(
                    "echo_mismatch", f"claim broadcast echo mismatch; {then}: {exc}{unchecked}"
                )
            # The broadcast client answered with another txid (#789). The claim may have relayed, so
            # it is not rebuilt: its exact bytes are held and re-sent on later ticks (see
            # _resend_held), as for a claim only a second opinion took. A rebuild would dispense a new
            # fee input every tick and, if the claim did relay, conflict with it every time. Not
            # marked seen: the client that answered is the one whose reply was wrong, and the claim may
            # have been dropped. The hold is in memory only; a restart rebuilds, which cannot pay
            # twice (the covenant is spent once, to a fixed destination).
            then = self._after_mismatch(outpoint, self._hold(outpoint, exc.raw), near)
            logger.error(
                "autonomous claim swap %s: the broadcast server answered txid %r for claim %s; not marked seen; %s",
                swap_id,
                exc.echoed,
                exc.local_txid,
                then,
            )
            return ExecOutcome.FAILED, _why("echo_mismatch", f"claim broadcast echo mismatch; {then}: {exc}{unchecked}")
        except NetworkError as exc:
            if _is_missing_utxo(exc):  # raced to spent between the check and the build → benign
                return ExecOutcome.DECLINED, _why("covenant_spent", "covenant spent during claim (raced?) — no-op")
            return ExecOutcome.FAILED, _why("broadcast_failed", f"claim broadcast failed: {exc}{unchecked}")
        # Mark the covenant outpoint seen ONLY AFTER a successful broadcast (fire-once; see step 7) — so a
        # transient failure above still retries, and a crash here costs at most ONE re-carve, not per-tick.
        # Not on a SecondOpinionTxid: only one server's word says the claim is held (the broadcast
        # client refused it and a second opinion took it, #937, or the broadcast client took it and no
        # second opinion did, or it gave no usable reply and a second opinion took it). That server may be lying, so its word alone must not end the retries.
        # Instead the exact bytes are held and re-sent on later ticks (see _resend_held), which spends no new fee input.
        from pyrxd.gravity.radiant_leg import SecondOpinionTxid

        unchecked_sent = ""
        if isinstance(txid, SecondOpinionTxid):
            # The build's own listing state, when the leg says it. A txid without it leaves the
            # count to this tick's covenant read.
            if not hasattr(txid, "unlisted_claim"):
                if unlisted:
                    self._count_untaken(outpoint, txid.raw)
            elif txid.unlisted_claim is None:
                self._end_untaken(outpoint)
            else:
                self._count_untaken(outpoint, txid.unlisted_claim)
                unchecked_sent = getattr(txid, "unlisted_note", unchecked)
            kept = self._hold(outpoint, txid.raw)
            logger.warning(
                "autonomous claim swap %s: only one server's word says it holds claim %s; not marked seen, %s",
                swap_id,
                txid,
                f"its bytes are re-sent for up to {self._resend_ticks} ticks"
                if kept
                else "an earlier claim stays held",
            )
        else:
            # The broadcast client took this claim: a claim held from an earlier build is done with.
            self._held.pop(outpoint, None)
            self._end_untaken(outpoint)
            if self._seen is not None:
                await _maybe_await(self._seen.mark_seen, f"claim:{outpoint}".encode())
        logger.warning(
            "autonomous claim swap %s: covenant claim broadcast txid=%s value=%d (asset → taker holder)",
            swap_id,
            txid,
            record.terms.radiant_amount,
        )
        return ExecOutcome.BROADCAST, _why("broadcast", f"covenant claim broadcast, txid {txid}{unchecked_sent}")

    async def _disposition_claims(self, record: SwapRecord, locator: Any, burial_blocks: int) -> tuple[Any, ...]:
        """The claim-leaf spends a status source with ``spend_disposition`` saw, verified ones first;
        empty when it has none or the read raises (the ``claim_status`` nominee is still tried)."""
        read = getattr(self._status, "spend_disposition", None)
        if not callable(read):
            return ()
        try:
            disposition = await read(locator, hashlock=record.terms.hashlock, burial_blocks=burial_blocks)
            return tuple(sorted(disposition.claims_seen, key=lambda c: not c.verified))
        except Exception as exc:
            logger.warning("autonomous claim: spend_disposition read failed: %s: %s", type(exc).__name__, exc)
            return ()

    @staticmethod
    def _claim_tx_refusal(claim_txid: str, raw: Any, locator: Any, hashlock: bytes) -> tuple[ExecOutcome, str] | None:
        """Why *raw* is not accepted as this swap's claim *claim_txid*, or None when it is.

        The text is logged and paged, so ``p`` is never returned from here: the caller scrapes it."""
        if not raw:
            return ExecOutcome.FAILED, f"claim tx bytes for {claim_txid} not retrievable"
        try:
            if btc_txid_from_raw(raw) != claim_txid:
                return ExecOutcome.FAILED, "fetched claim bytes do not hash to the reported claim_txid"
            # Provenance: the claim tx MUST spend OUR funding outpoint (cross-swap-replay defence).
            if locator.funding_outpoint.prevout_bytes() not in btc_input_outpoints_from_raw(raw):
                return ExecOutcome.DECLINED, "claim tx does not spend this swap's funding outpoint"
        except ValidationError as exc:
            return ExecOutcome.FAILED, f"could not parse the fetched claim tx: {exc}"
        # Scrape p (by sha256(p)==H over the witness pushes, never by offset) and RE-verify it.
        # Keyless — a pure witness scan; the watchtower holds no BTC key.
        try:
            p = scrape_secret(raw, hashlock)
        except (ValidationError, ValueError) as exc:
            return ExecOutcome.DECLINED, f"could not scrape p from the claim tx: {exc}"
        if hashlib.sha256(bytes(p)).digest() != hashlock:
            return ExecOutcome.DECLINED, "scraped preimage does not hash to H; refusing to claim"
        return None

    async def _deepest_claim_depth(self, claim_txids: list[str]) -> int:
        """The greatest depth among *claim_txids*, so a shallow candidate does not hold back a buried
        one. They are read side by side. A candidate whose depth read raises is left out; when every
        read raises, the last error is raised."""
        results = await asyncio.gather(*(self._status.confirmations(c) for c in claim_txids), return_exceptions=True)
        depths = [r for r in results if not isinstance(r, BaseException)]
        failures = [r for r in results if isinstance(r, BaseException)]
        if not depths and failures:
            raise failures[-1]
        return max(depths)

    async def _resend_held(
        self, swap_id: str, outpoint: str, held: tuple[bytes, int], leg
    ) -> tuple[ExecOutcome | None, str | None]:
        """Re-send the exact bytes of a claim only one server's word says it holds (#937, or an
        uncorroborated acceptance), or one the
        broadcast client answered with another txid (#789), instead of rebuilding it on a new fee input.
        A mismatch on the re-send spends one re-send, like a transport failure.

        Rebuilding every tick would dispense a fee input from the SHARED capped pool per tick until the
        claim is mined, though every rebuild conflicts with the relayed claim and is refused: an honest
        second opinion could drain the pool other swaps' claims are funded from. Re-sending spends
        nothing new. The bytes are re-sent through the same chain IO, so the broadcast client is asked
        first: if it now takes them (with ``corroborate_acceptance``, and a second opinion takes them
        too), the claim is marked seen. While only one server's word says it holds them,
        they are re-sent for ``second_opinion_resend_ticks`` turns of the swap; then each turn rebuilds on a new fee
        input (the bytes are kept until a rebuild is sent, and re-sent when the pool cannot fund one), so a lying second opinion (one that keeps nothing) delays a claim by
        at most that many turns per rebuild, and the broadcast client sees a fresh claim each time. A
        round in which no client takes them ends the hold at once when the broadcast client refuses
        them and no second opinion has taken them when the chain IO's ``second_opinion_timeout_s``
        runs out (a server that timed out may still have relayed them). A second opinion's refusal
        or failure counts as not taking them, with one exception: a TLS pin mismatch on its
        broadcast that arrives in time is raised (see ``RadiantChainIO._ask_second_opinion``), and
        then, as when the broadcast client fails in transport and no second opinion takes them, the
        re-send only spends one turn. Every other outcome of a re-send, an
        unexpected exception or a cancelled tick included, spends one of those ticks.

        What the hold does NOT remove: once it ends while the claim is still unmined and the broadcast
        client still refuses, each later rebuild conflicts with the relayed claim on the second opinion,
        is refused by every client, and dispenses one fee input per tick until the claim is mined or the
        capped pool runs out. A refused claim paid the same per-tick cost before #937 (the
        PolicyRejection arm in ``_run``); the hold only spends nothing for its first
        ``second_opinion_resend_ticks`` turns."""
        from pyrxd.gravity.radiant_leg import SecondOpinionTxid, _AlreadyKnown

        raw, left = held
        try:
            txid = await leg.chain_io.broadcast(raw)
        except _AlreadyKnown:
            txid = None  # the broadcast client itself holds the claim
        except PolicyRejection as exc:
            self._held.pop(outpoint, None)
            return ExecOutcome.FAILED, _why(
                "held_claim", f"held claim refused by every server; rebuilding next tick: {exc}"
            )
        except NetworkError as exc:
            self._count_down(outpoint, raw, left)
            return ExecOutcome.FAILED, _why("held_claim", f"held claim re-send failed (transient): {exc}")
        except BroadcastEchoMismatch as exc:
            # The broadcast client again answered with another txid (#789), as a RadiantEchoMismatch or,
            # from a custom chain IO, a bare one: it neither took the bytes nor refused them in a way we
            # can believe, so this spends one re-send, like a transport failure, and the hold still ends
            # after its last one.
            self._count_down(outpoint, raw, left)
            return ExecOutcome.FAILED, _why(
                "held_claim", f"held claim re-send echo mismatch ({max(left - 1, 0)} re-sends left): {exc}"
            )
        except BaseException:
            # Anything else (a custom client's own exception, or the reconciler's tick watchdog
            # cancelling this tick) still spends a re-send, so the hold always ends and the claim is
            # rebuilt; without this one recurring error kept it held until a restart (Mythos #947 F4).
            self._count_down(outpoint, raw, left)
            raise
        if isinstance(txid, SecondOpinionTxid):
            self._count_down(outpoint, raw, left)
            return (
                ExecOutcome.DECLINED,
                _why(
                    "held_claim",
                    f"claim {txid} held on one server's word only; re-sent the same bytes ({max(left - 1, 0)} re-sends left)",
                ),
            )
        self._held.pop(outpoint, None)
        self._end_untaken(outpoint)
        if self._seen is not None:
            await _maybe_await(self._seen.mark_seen, f"claim:{outpoint}".encode())
        logger.warning(
            "autonomous claim swap %s: the broadcast client now holds the held claim (%s); marked seen",
            swap_id,
            txid or "already known",
        )
        return ExecOutcome.DECLINED, _why(
            "held_claim", "held claim now taken by the broadcast client — awaiting confirmation"
        )

    def _at_untaken_limit(self, outpoint: str) -> bool:
        """Whether :data:`UNLISTED_UNTAKEN_LIMIT` claims built for *outpoint*, while it was not
        shown unspent, have not been taken by the broadcast client."""
        return self._untaken.get(outpoint, (0,))[0] >= UNLISTED_UNTAKEN_LIMIT

    def _count_untaken(self, outpoint: str, raw: bytes) -> None:
        """Count a claim built, while the covenant was not shown unspent, that the broadcast client
        did not take."""
        self._untaken[outpoint] = (self._untaken.get(outpoint, (0,))[0] + 1, raw)
        self._ticks_since_build.pop(outpoint, None)

    def _end_untaken(self, outpoint: str) -> None:
        self._untaken.pop(outpoint, None)
        self._ticks_since_build.pop(outpoint, None)

    def _hold(self, outpoint: str, raw: bytes) -> bool:
        """Hold *raw* for re-sending. While claims are being counted for *outpoint*
        (:data:`UNLISTED_UNTAKEN_LIMIT`), bytes already held are not replaced by other bytes.
        Returns whether *raw* is now held."""
        held = self._held.get(outpoint)
        if outpoint in self._untaken and held is not None and held[0] != raw:
            return False
        self._held[outpoint] = (raw, self._resend_ticks)
        return True

    def _after_mismatch(self, outpoint: str, kept: bool, near: bool) -> str:
        """What the next tick does after a claim the broadcast client answered with another txid,
        for the page text. *kept* says whether that claim's bytes are the ones now held; *near*,
        whether a new block brings a rebuild."""
        held = self._held.get(outpoint)
        limit = self._at_untaken_limit(outpoint)
        if limit and getattr(outpoint, "no_new_input", False):
            near = False  # no new claim is built for it, near the deadline or not
        earlier = "" if kept or held is None else "the earlier claim stays held"
        if earlier and limit:
            what = f"{earlier}; it and this one are re-sent"
        elif earlier and held is not None and held[1] > 0:
            what = f"{earlier} and is re-sent"
        elif kept or limit:
            what = "re-sending the same bytes"
        else:
            return f"{earlier}; rebuilding next tick" if earlier else "rebuilding next tick"
        return f"{what} until the next block, then rebuilding" if near else f"{what} next tick"

    async def _send_unlisted(self, swap_id: str, outpoint: str, leg: Any) -> tuple[ExecOutcome, str, str]:
        """Re-send the held claim, then the last one built if it differs, for a covenant not shown
        unspent. Takes no fee input. Stops only when the broadcast client takes one; one that
        only a second-opinion server takes is held and the next is still sent. Returns the outcome,
        the reason's kind and its text; the kind is ``broadcast_failed`` when a send failed with
        anything but a refusal or another txid, a TLS pin mismatch included."""
        from pyrxd.gravity.radiant_leg import SecondOpinionTxid, _AlreadyKnown

        held = self._held.get(outpoint)
        last = self._untaken[outpoint][1]
        claims = [("held claim", held[0])] if held is not None else []
        if held is None or held[0] != last:
            claims.append(("last built claim", last))
        results: list[str] = []
        second = failed = False
        for what, raw in claims:
            try:
                txid = await leg.chain_io.broadcast(raw)
            except _AlreadyKnown:
                txid = None
            except (NetworkError, BroadcastEchoMismatch) as exc:
                failed = failed or (isinstance(exc, NetworkError) and not isinstance(exc, PolicyRejection))
                results.append(f"the {what}: {exc}")
                continue
            if isinstance(txid, SecondOpinionTxid):
                second = True
                self._hold(outpoint, txid.raw)
                results.append(f"the {what}: {txid} held only by a second-opinion server")
                logger.warning("autonomous claim swap %s: %s", swap_id, results[-1])
                continue
            self._held.pop(outpoint, None)
            self._end_untaken(outpoint)
            if self._seen is not None:
                await _maybe_await(self._seen.mark_seen, f"claim:{outpoint}".encode())
            said = (
                f"covenant claim re-sent and accepted, txid {txid}"
                if txid is not None
                else "covenant claim re-sent; the broadcast server already has it"
            )
            logger.warning("autonomous claim swap %s: %s (the %s)", swap_id, said, what)
            return ExecOutcome.BROADCAST, "broadcast", said
        sent = " and ".join(f"the {what}" for what, _raw in claims)
        verb = "was" if len(claims) == 1 else "were"
        said = (
            f"{sent} {verb} re-sent with no new fee input and not taken by the broadcast client: {'; '.join(results)}"
        )
        if failed:
            return ExecOutcome.FAILED, "broadcast_failed", said
        if second:
            return ExecOutcome.DECLINED, "held_claim", said
        return ExecOutcome.FAILED, "unlisted_claim_not_taken", said

    async def _resend_prior(self, swap_id: str, outpoint: str, prior: tuple[bytes, int] | None, leg: Any) -> str:
        """Re-send the held claim *prior* when the pool could not fund its rebuild, and say so for the
        reason text; ``""`` when there is nothing to re-send. While claims are being counted for
        *outpoint* (:data:`UNLISTED_UNTAKEN_LIMIT`), the last one built is re-sent too. Without this,
        near the deadline a pool that cannot fund a rebuild left nothing on the network at all (Mythos pass on #986, F2.1)."""
        if outpoint in self._untaken:
            _outcome, _kind, said = await self._send_unlisted(swap_id, outpoint, leg)
            return f"; earlier claim bytes were re-sent instead ({said})"
        if prior is None:
            return ""
        _outcome, said = await self._resend_held(swap_id, outpoint, prior, leg)
        return f"; the held claim was re-sent instead ({said})"

    def _near_deadline(
        self,
        swap_id: str,
        outpoint: str,
        record: SwapRecord,
        verdict: CounterClaimFinality,
        now_rxd: int,
        funded_h: int,
        leg: Any,
    ) -> bool:
        """Whether the claim window for *outpoint* is about to close: the executor's own finality
        re-assess, run ``urgency_horizon_blocks`` (the leg's fee policy's) blocks ahead, does not read
        SAFE, or cannot be assessed (Mythos combo 3.2, reworked after the Mythos pass on #986).

        Near the deadline a held claim is rebuilt once per new block, and re-sent in between. The
        hold alone costs too much there: a broadcast client that drops the held bytes and answers each
        re-send with a wrong txid keeps the claim off the network for the whole hold, which does not
        shrink as the window closes, and once the fresh re-assess stops reading SAFE only a person can
        claim. A rebuild every tick costs too much as well: each one dispenses an input from the
        shared capped pool, so a broadcast client that lies for a few ticks drained it to its cap and
        nothing was sent (F2.1). So, in ``_run``:

        * The held bytes are rebuilt only when the covenant's depth has passed the depth the claim
          was last built at, by BOTH the shallower and the deeper of the single node's and the quorum's
          reads, so neither a source that over-reports depth (F2.2) nor a primary that under-reports
          and then climbs (re-review of this fix) can force a rebuild per tick; or when the hold's
          re-sends run out, as anywhere in the window. Otherwise they are re-sent. Without a quorum both
          depths are the single node's, and the gate's depths are never lowered: one that climbs a
          block per tick walks the window into SQUEEZED within the horizon, where the executor
          declines, and cannot drop back to start again.
        * The held bytes are kept until a rebuild is sent. When the pool refuses the rebuild
          (``InsufficientFundsError``, ``FeePoolExhaustedError``) they are re-sent in the same tick.

        That bounds the cost near the deadline at about one input per block (one per
        ``second_opinion_resend_ticks`` turns of the swap when blocks are slower than that). A rebuild takes a new
        fee input; at the default fee policy it pays no urgency premium, since the premium starts
        inside the horizon where :meth:`MarginPolicy.estimated` already reads SQUEEZED.

        The same test lets an outpoint at :data:`UNLISTED_UNTAKEN_LIMIT` take a new fee input: once
        per new block, or after ``second_opinion_resend_ticks`` turns of the swap re-sending since the last
        claim built.

        With :meth:`MarginPolicy.estimated` (6-block burial) and the default 6-block horizon, this
        reads True from 12 blocks left down to 7 (6 declines), and False at 13, as
        ``tests/test_claim_hold_mythos_combo_lows.py`` pins. A wider horizon only makes this read True
        earlier; the per-block bound still holds, and the first time is logged. The re-assess counts
        from ``now_rxd``, built from the DEEPER depth, so a lagging source cannot keep this False.
        The executor acts only on ticks: one that comes after the window closed declines, held or not."""
        horizon = _urgency_horizon_blocks(leg)
        try:
            ahead = assess_claim_finality(
                counter_claim_finality=verdict,
                now_rxd_height=now_rxd + horizon,
                asset_locked_at_height=funded_h,
                t_rxd=record.terms.t_rxd,
                policy=self._policy,
                value_at_risk_photons=_value_at_risk_photons(record.terms),
            )
        except ValidationError:
            ahead = None
        if ahead is ClaimFinality.SAFE:
            return False
        if outpoint not in self._near_logged:
            self._near_logged.add(outpoint)
            logger.warning(
                "autonomous claim swap %s: the claim window reads %s %d block(s) from now (the fee policy's "
                "urgency horizon); a held claim is now rebuilt once per new block and re-sent in between",
                swap_id,
                ahead.value if ahead is not None else "un-assessable",
                horizon,
            )
        return True

    def _count_down(self, outpoint: str, raw: bytes, left: int) -> None:
        """Spend one re-send of a held claim. The last one makes the next tick rebuild, but the bytes
        are kept (0 re-sends left) until a rebuild is sent, so a pool that cannot fund the rebuild
        still has them to re-send (re-review of the fix for the Mythos pass on #986)."""
        self._held[outpoint] = (raw, max(left - 1, 0))

    def _check_value_cap(self, record: SwapRecord) -> str | None:
        """Return a decline reason if the swap's value exceeds the reorg-protected ceiling, else None.

        Mirrors ``swap_coordinator``'s ``max_protected_value`` guard, per swap. Skipped on audit-cleared
        (regtest/dust) networks and when the operator accepts unbounded reorg risk (a dust opt-in)."""
        # ABSOLUTE ceiling: an RXD autonomous claim above ``claim_dust_ceiling`` is declined. The ceiling is
        # a *default the operator raises with explicit per-value consent* (you state the magnitude) — it is
        # enforced FIRST, before the unbounded short-circuit, so the blunt accept_unbounded_reorg_risk flag
        # can never cross it. ft/nft radiant_amount is carrier dust, not market value, so the cap below handles it.
        if (
            self._value_bearing
            and record.terms.asset_variant == "rxd"
            and record.terms.radiant_amount > self._claim_dust_ceiling
        ):
            return (
                f"radiant_amount {record.terms.radiant_amount} exceeds the configured claim ceiling "
                f"{self._claim_dust_ceiling} photons — raise claim_dust_ceiling to authorize a larger "
                "autonomous claim (explicit per-value consent; the blunt accept_unbounded_reorg_risk flag "
                "deliberately cannot cross this ceiling)"
            )
        if not self._value_bearing:
            return None
        variant = record.terms.asset_variant
        # accept_unbounded_reorg_risk is a DUST opt-in: it waives the RELATIVE reorg-cost ceiling ONLY for
        # genuinely dust value, NEVER for a raised claim_dust_ceiling (security panel #244 — else "raise the
        # ceiling for a large claim" + a stale dust-run flag would strip reorg-cost bounding entirely). For
        # RXD that means value <= the 10k default; above-dust RXD ALWAYS falls through to the relative ceiling.
        # For ft/nft (carrier dust, market value unbounded-from-record) it stays the conscious "this token's
        # value is mine to risk" posture.
        if self._accept_unbounded:
            if variant != "rxd":
                return None
            if record.terms.radiant_amount <= MAINNET_DUST_CEILING_PHOTONS:
                return None
            # else: above-dust RXD — do NOT waive; fall through to the relative ceiling below.
        elif variant != "rxd":
            # radiant_amount is a token quantity / NFT carrier dust here, not a market value — the
            # watchtower cannot bound it from the record. Fail closed (an ft/nft autonomous claim needs
            # accept_unbounded_reorg_risk, i.e. a conscious dust posture).
            return f"value-bearing {variant} autonomous claim has no in-record value bound; refusing (set accept_unbounded_reorg_risk for dust)"
        if self._reorg_cost_per_block is None:
            return "no reorg_cost_per_block configured; cannot bound the value-vs-reorg risk (refusing)"
        # RADIANT's interval for a RADIANT reserve (#579). This read
        # `policy.block_interval_s` — Bitcoin's — and fed the result to
        # `max_protected_value`, so a seconds-tagged burial would have halved the
        # value ceiling this gate exists to enforce.
        # floor-is-deliberate: the direction REVERSES here. Everywhere else a reserve is a
        # depth REQUIREMENT and flooring under-counts it. Here burial feeds
        # `max_protected_value` = burial x cost / factor, so a LARGER burial permits MORE
        # value — ceiling would raise the ceiling this gate exists to hold down. Flooring is
        # the conservative direction, and `_reserve_to_blocks` would be wrong at this site.
        burial_blocks = self._policy.rxd_claim_burial.normalize_to(
            TimeUnit.BLOCKS, block_interval_s=self._policy.rxd_block_interval_s
        ).value
        ceiling = max_protected_value(
            rxd_claim_burial_blocks=burial_blocks,
            reorg_cost_per_block=self._reorg_cost_per_block,
            safety_factor=self._reorg_safety_factor,
        )
        if record.terms.radiant_amount > ceiling:
            return (
                f"radiant_amount {record.terms.radiant_amount} exceeds the reorg-protected ceiling {ceiling} "
                f"(burial {burial_blocks} blk × cost {self._reorg_cost_per_block} / factor {self._reorg_safety_factor})"
            )
        return None


class _Why(str):
    """A reason string that also carries its :class:`ExecReason` kind, chosen here, never by a server."""

    kind: str


def _urgency_horizon_blocks(leg: Any) -> int:
    """The leg's fee policy's ``urgency_horizon_blocks``, or the default policy's when the leg has none
    (a custom leg): how far ahead :meth:`ClaimExecutor._near_deadline` looks."""
    from pyrxd.gravity.fee_policy import DEFAULT_RADIANT_DEADLINE_FEE_POLICY

    horizon = getattr(getattr(leg, "fee_policy", None), "urgency_horizon_blocks", None)
    if isinstance(horizon, int) and not isinstance(horizon, bool) and horizon >= 1:
        return horizon
    return DEFAULT_RADIANT_DEADLINE_FEE_POLICY.urgency_horizon_blocks


def _why(kind: str, text: str) -> str:
    """*text* tagged with *kind*, for :meth:`ClaimExecutor.take_reason`. An untagged reason is "other"."""
    out = _Why(text)
    out.kind = kind
    return out


def _fee_pool_state(fee_source: Any) -> str:
    """The cap, spent and remaining photons of a capped fee source, for an exhausted-pool page (#936).
    A source that does not report them (any ``FeeUtxoSource`` will do for the leg) says so."""
    try:
        cap = int(fee_source.total_cap_photons)
        spent = int(fee_source.dispensed_photons)
        remaining = int(fee_source.remaining_photons)
    except Exception:
        return "the fee source does not report its cap"
    return f"cap {cap} photons, dispensed {spent}, remaining {remaining}"


async def _maybe_await(fn, *args):
    """Call ``fn(*args)`` and await the result if it is awaitable. The in-process ``SeenStore`` exposes
    SYNC ``has_seen``/``mark_seen`` (no await), but a durable/async store may return a coroutine — support
    both shapes so either drops in unchanged."""
    result = fn(*args)
    if inspect.isawaitable(result):
        return await result
    return result


#: Reject reasons that describe the mempool or the UTXO set at this moment, not the claim. A
#: conflicting spend can be evicted (a rebuilt claim conflicts with our own relayed one, see
#: tests/test_claim_executor_echo_mismatch.py), a missing input can arrive, a non-final tx
#: becomes final, and an over-long chain shortens as its ancestors confirm. A covenant that is really
#: spent is caught by the next tick's spentness check. Radiant-Core's sendrawtransaction answers -26
#: "txn-mempool-conflict" and -25 "Missing inputs" (src/node/transaction.cpp, src/validation.cpp,
#: read 2026-10-31); the other spellings are other nodes' names for the same states.
_TRANSIENT_REJECTION_MARKERS: tuple[str, ...] = (
    "txn-mempool-conflict",
    "missing inputs",
    "missing-inputs",
    "inputs-missingorspent",
    "non-final",
    "nonfinal",
    "non-bip68-final",
    "too-long-mempool-chain",
)

#: Policy reasons: one node's local rules, not consensus. Another node, or the same one after a
#: policy change or an upgrade, may relay the claim (Mythos pass on #934, P1-F1). "non-mandatory-script-verify-flag" is listed
#: because it contains the consensus marker below; "nonstandard" covers
#: "bad-txns-nonstandard-inputs", which carries the consensus prefix.
_POLICY_REJECTION_MARKERS: tuple[str, ...] = (
    "non-mandatory-script-verify-flag",
    "nonstandard",
    "scriptsig-",
    "scriptpubkey",
    "dust",
)

#: Reject reasons that name a CONSENSUS rule, paged as a possibly unusable claim. Policy reasons
#: (above) and fee answers are absent: the claim has no change, so its whole fee input is the fee
#: (htlc_spend.py, build_htlc_claim_tx), and the next tick's input gives a different fee rate.
_CONSENSUS_REJECTION_MARKERS: tuple[str, ...] = (
    "mandatory-script-verify-flag",
    "bad-txns-",
)


def _is_consensus_rejection(exc: PolicyRejection) -> bool:
    """True only if a node rejection names a consensus rule and no passing state or policy word.

    It decides only how the rejection is paged; every rejection is retried (see the executor).
    """
    text = f"{exc.reason or ''} {exc}".lower()
    if any(marker in text for marker in (*_TRANSIENT_REJECTION_MARKERS, *_POLICY_REJECTION_MARKERS)):
        return False
    return any(marker in text for marker in _CONSENSUS_REJECTION_MARKERS)


def _is_missing_utxo(exc: Exception) -> bool:
    """True ONLY if a NetworkError signals an ABSENT covenant UTXO (the SPK has no live UTXO = spent/
    settled or not-yet-funded), vs a transient read fault OR a fail-closed anomaly (a value mismatch, which
    must NOT read as benign settlement; several matches are selected, never raised). Matches the exact 'no
    UTXO found' message radiant_leg raises at find_covenant_utxo (radiant_leg.py:878), not the mismatch."""
    return "no utxo found" in str(exc).lower()
