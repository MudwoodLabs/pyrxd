"""Concrete Radiant covenant leg for the Gravity Taproot-HTLC atomic swap.

This is the production ``radiant_leg`` the
:class:`pyrxd.gravity.swap_coordinator.SwapCoordinator` drives (the coordinator
tests use a duck-typed fake; this is the real object). It composes:

* :mod:`pyrxd.gravity.htlc_covenant` — the funded covenant SPK builders;
* :mod:`pyrxd.gravity.htlc_spend` — the claim (preimage) / refund (CSV) TX builders;
* a :class:`RadiantChainIO` over :class:`pyrxd.network.electrumx.ElectrumXClient`
  for broadcast + confirmation polling + reading the funded covenant value;
* a :class:`SeenStore` (in-memory) for H-freshness.

Plus a :class:`RxinDexerRefAdapter` that resolves a genesis ref to a
:class:`pyrxd.gravity.ref_authenticity.ResolvedRef` via the RXinDexer
``glyph.get_token`` RPC, so the coordinator's pre-lock REF-authenticity gate has a
real backend.

Design notes (T7 plan D5/D6, reviewed)
--------------------------------------
* ``RadiantChainIO`` is a thin helper (broadcast + wait_confirmations + read UTXO),
  NOT unified with :class:`pyrxd.gravity.trade.GravityTrade` — that drives the
  *different* SPV-oracle finalize swap.
* The leg holds the party's own Radiant pkhs (taker + maker) so it can build the
  covenant and the spend holder outputs. ``expected_covenant_scriptpubkey`` builds
  the covenant from the negotiated terms and **asserts the resulting
  ``hash256(holder)`` binds equal the terms' ``taker_dest_hash``/``maker_dest_hash``**
  — fail-closed if the leg's configured pkhs don't produce the covenant the terms
  committed to (a wrong-key/wrong-party guard).
* ``carrier_value`` (the funded covenant output value) is read from the on-chain
  UTXO, never self-reported.
* **AUDIT GATE (non-blocking since 0.9.0):** the constructor still calls
  :func:`pyrxd.btc_wallet.htlc_leg.require_audit_cleared`, but that function has been
  a no-op since 0.9.0, when the maintainer chose to match Radiant's own posture rather
  than hard-block mainnet use. The leg constructs on ANY network, with or without
  ``audit_cleared``. The stack is unaudited; what still keys on the network tag is the
  coordinator's value-bearing setup checks (see ``_leg_is_value_bearing``).
* ``SeenStore`` is an in-memory ``set`` for this milestone (a SQLite durable store
  is deferred to the audit-gated track; a blocking ``sqlite3`` call would stall the
  async loop). The duck-typed ``has_seen``/``mark_seen`` shape lets a durable store
  drop in later.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import re
from collections.abc import Iterator
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from pyrxd.btc_wallet.htlc_leg import require_audit_cleared
from pyrxd.btc_wallet.taproot import TimeUnit
from pyrxd.glyph.types import GlyphRef
from pyrxd.gravity.covenant_selection import (
    confirmation_depth,
    earliest_confirmed_key,
    read_output_from_transaction,
)
from pyrxd.gravity.fee_policy import (
    DEFAULT_RADIANT_DEADLINE_FEE_POLICY,
    DeadlineFeePolicy,
    assert_fee_covers,
)
from pyrxd.gravity.funding_spv import (
    MIN_REPORTING_OPERATORS,
    UNIDENTIFIED_SOURCE_PREFIX,
    MakerFundingEvidence,
    counted_operators,
)
from pyrxd.gravity.htlc_covenant import (
    HtlcCovenant,
    build_htlc_covenant_ft,
    build_htlc_covenant_nft,
    build_htlc_covenant_rxd,
)
from pyrxd.gravity.htlc_spend import (
    _CLAIM_SELECTOR,
    _REFUND_SELECTOR,
    FeeInput,
    build_htlc_claim_tx,
    build_htlc_refund_tx,
)
from pyrxd.gravity.ref_authenticity import ResolvedRef
from pyrxd.gravity.swap_state import NegotiatedTerms, SwapRecord
from pyrxd.hash import hash256
from pyrxd.network._guards import finite_int
from pyrxd.network.failover import _is_already_have
from pyrxd.network.quorum_depth import depth_vouched_by_quorum
from pyrxd.network.source_identity import (
    SourceKey,
    require_distinct_sources,
    require_one_key_per_host,
    source_key_of,
)
from pyrxd.security.errors import (
    BroadcastEchoMismatch,
    InsufficientFundsError,
    NetworkError,
    PolicyRejection,
    TlsPinMismatchError,
    ValidationError,
)
from pyrxd.security.types import Hex20, Txid
from pyrxd.security.units import ChainHeight, Confirmations, PhotonValue

_LOG = logging.getLogger(__name__)

__all__ = [
    "CovenantSpend",
    "CovenantSpendAnswer",
    "CovenantSpendKind",
    "FeeUtxoSource",
    "RadiantBroadcaster",
    "RadiantChainIO",
    "RadiantCovenantLeg",
    "RadiantEchoMismatch",
    "RxinDexerRefAdapter",
    "SecondOpinionTxid",
    "SeenStore",
    "blocks_to_claim_deadline",
]

logger = logging.getLogger(__name__)


def blocks_to_claim_deadline(t_rxd_blocks: int, confirmations: int) -> int:
    """Radiant blocks left in which ONLY the taker's claim can be mined.

    The covenant's refund branch is a BIP68 relative lock of ``t_rxd`` blocks, valid once the
    covenant is ``t_rxd`` confirmations deep (the maturity :meth:`RadiantCovenantLeg.refund_asset`
    checks). So ``t_rxd - confirmations`` more blocks can be mined before the maker's refund
    can be too; at 0 the refund is valid now. Clamped at 0: a deadline already passed is 0,
    never negative.

    ONE definition on purpose. :meth:`RadiantCovenantLeg.claim_asset` sizes the claim fee
    against it and ``pyrxd swap status`` prints it; the status screen used to compute its own
    ``funding_height + t_rxd - tip``, which is this figure plus one — a block of margin the
    taker did not have.
    """
    return max(0, t_rxd_blocks - confirmations)


# --------------------------------------------------------------------------- SeenStore


class SeenStore:
    """In-memory H-freshness store (the coordinator's ``reserve``/``has_seen``).

    Records every hashlock H the coordinator has committed to funding, so a reused
    H is rejected for BOTH reasons: economic (free-option replay) and cross-swap
    preimage replay. ``reserve(H)`` is the authoritative atomic test-and-set the
    coordinator calls PRE-broadcast; ``has_seen`` is a read-only advisory probe
    (the pre-lock gate's cheap early-reject), never the binding decision.

    NON-DURABLE (``durable = False``): a plain ``set``, so freshness does NOT
    survive a restart or a second process. That is acceptable only for a
    single-process, single-shot run that mints a fresh H per swap (the dust
    runbook); the coordinator's construct-time guard refuses this store on a
    value-bearing network unless the operator passes
    ``CoordinatorConfig(accept_nondurable_seen=True)``. A durable replacement
    (SQLite ``INSERT OR IGNORE`` keyed on H, declaring ``durable = True``) is
    deferred to the external-audit track; it MUST stay non-blocking
    (``asyncio.to_thread`` behind an async ``reserve``) and fsync the reservation
    BEFORE the BTC broadcast. The method shape is duck-compatible so that durable
    store drops in unchanged.
    """

    durable = False

    def __init__(self) -> None:
        self._seen: set[bytes] = set()

    def reserve(self, hashlock: bytes) -> bool:
        """Atomically record H if unseen; True if freshly reserved, else False.

        Atomic on the single-threaded event loop precisely because there is no
        ``await`` between the membership test and the add.
        """
        h = bytes(hashlock)
        if h in self._seen:
            return False
        self._seen.add(h)
        return True

    def has_seen(self, hashlock: bytes) -> bool:
        return bytes(hashlock) in self._seen

    def mark_seen(self, hashlock: bytes) -> None:
        # Retained as an unused primitive for the roundtrip test + back-compat; the
        # coordinator's authoritative consume is reserve() (atomic, pre-broadcast).
        self._seen.add(bytes(hashlock))


# --------------------------------------------------------------------------- chain IO


@runtime_checkable
class RadiantBroadcaster(Protocol):
    """Submit a raw Radiant tx; idempotent on an already-known tx."""

    async def broadcast(self, raw_tx: bytes) -> str:  # pragma: no cover - Protocol
        ...


#: How long :meth:`RadiantChainIO.depth_reports` waits for any one depth source before dropping
#: it. The sources are asked concurrently, so this bounds the whole call, not each source in turn.
DEPTH_SOURCE_TIMEOUT_S = 20.0

#: How long :meth:`RadiantChainIO.broadcast` waits for its second-opinion clients after a node
#: rejection (#937). They are asked at once, so this bounds the whole round (for clients that honour
#: cancellation), not each client; when
#: it runs out the round ends as if none had taken the transaction. Without it a hanging client held
#: the round for its own timeouts (30 s per request for an ``ElectrumXClient``), and the reconciler
#: cancels a tick that outruns its budget (``tick_timeout_s``; ``pyrxd gravity watch`` defaults it
#: to max(4 x poll interval, 30 s), at least 300 s with the claim armed) mid-broadcast. A tick that re-sends or builds several claims can
#: spend this once per claim, so a ``tick_timeout_s`` set by hand should leave room for that.
SECOND_OPINION_TIMEOUT_S = 10.0

#: How many headers, ending at its own tip, :meth:`RadiantChainIO.depth_reports` asks each source for
#: — about half a day of Radiant blocks at the nominal 300 s — so the taker gate's maximum header
#: work reflects the chain's recent difficulty as every operator sees it, not only the headers the
#: proof's server chose to serve.
TIP_HEADERS_FOR_WORK = 144


def _names_txid(reported: Any, requested: str) -> bool:
    """Whether a verbose reply's own ``txid`` field names *requested*: both exactly 64 hex characters,
    equal ignoring case."""
    if not isinstance(reported, str) or not isinstance(requested, str):
        return False
    if len(reported) != 64 or len(requested) != 64:
        return False
    hexdigits = set("0123456789abcdefABCDEF")
    if not (set(reported) <= hexdigits and set(requested) <= hexdigits):
        return False
    return reported.lower() == requested.lower()


@dataclass(frozen=True)
class DepthReports:
    """What the configured sources said about one funding's depth, by operator group — nothing proved.

    ``reported``: each source's larger of its verbose ``confirmations`` for the funding and its
    ``tip - height + 1`` (what may RAISE the gate's elapsed-depth upper bound). ``funding_tx``: the
    confirmations each source reported for the funding TRANSACTION ITSELF, from its verbose reply for
    that txid — the only reports the gate counts toward its two-operator rule above dust. A source
    whose verbose read failed (a txid it does not know, an error, a timeout) and that answered only
    its tip height appears in ``reported`` and not in ``funding_tx``.
    """

    reported: tuple[tuple[str, int], ...]
    funding_tx: tuple[tuple[str, int], ...]
    #: ``((source, start_height, headers, reported_tip), ...)``: the :data:`TIP_HEADERS_FOR_WORK` headers
    #: each source served ending at the tip height it reported, as served — for the gate's maximum
    #: header work, which they can only raise (:func:`pyrxd.gravity.funding_spv.verify_maker_funding`
    #: checks each header's own proof-of-work, their linkage, that the last is at ``reported_tip``, and
    #: that the run links to a header the gate verified). A source that did not serve them is absent.
    tip_headers: tuple[tuple[str, int, tuple[bytes, ...], int], ...] = ()


#: An outpoint's vout: ASCII decimal digits only, at most ten (a vout is a uint32).
_VOUT_RE = re.compile(r"[0-9]{1,10}")


def _split_outpoint(outpoint: object) -> tuple[str, int]:
    """``"<txid>:<vout>"`` -> ``(txid, vout)``, or ``ValidationError``.

    ``str.isdigit`` is the wrong test for a vout: it is true for ``"²"`` (which ``int`` then
    refuses with a bare ``ValueError``) and for Arabic-Indic or full-width digits (which ``int``
    silently converts, so ``"txid:١"`` became vout 1). Only ``0-9`` is a vout digit.
    """
    txid, sep, vout = str(outpoint).partition(":")
    if not sep or not _VOUT_RE.fullmatch(vout) or int(vout) > 0xFFFFFFFF:
        raise ValidationError(f"bad covenant outpoint {outpoint!r}")
    return txid, int(vout)


class RadiantEchoMismatch(BroadcastEchoMismatch):
    """The broadcast client's reply named a txid other than the one hashed from the bytes sent (#789).

    :meth:`RadiantChainIO.broadcast` raises it in place of the client's
    :class:`~pyrxd.security.errors.BroadcastEchoMismatch`, which it used to wrap as a
    ``NetworkError``. The bytes may well have relayed, so a caller that rebuilds on it builds a new
    transaction on a new fee input. :attr:`raw` is the exact bytes sent, so a caller can re-send them
    instead (:class:`ClaimExecutor <pyrxd.gravity.watch.claim_executor.ClaimExecutor>` does).
    :attr:`local_txid` is hashed here from :attr:`raw`, never taken from the client's exception.
    """

    def __init__(self, raw: bytes, echoed: object) -> None:
        super().__init__(str(Txid(hash256(raw)[::-1].hex())), echoed)
        self.raw = bytes(raw)


class _Uncorroborated(Exception):
    """The ``__cause__`` of a cancellation that arrived during the first send
    (``corroborate_acceptance``) or while a second operator was asked about a transaction the client
    took, already had or gave no usable reply about. It may have gone out; :attr:`raw` is its bytes."""

    def __init__(self, raw: bytes) -> None:
        super().__init__("no second operator has taken the transaction yet")
        self.raw = bytes(raw)


class SecondOpinionTxid(str):
    """A txid :meth:`RadiantChainIO.broadcast` returns when only ONE client's word says the
    transaction is held: the broadcast client rejected it and a second-opinion client took it (#937),
    or, with ``corroborate_acceptance``, the broadcast client took it and no second-opinion client did,
    or the broadcast client gave no usable reply and a second-opinion client took it.

    It is a ``str`` like any other txid, so callers need not change. The difference matters to a
    caller that stops retrying on success: the one client that took it may be lying (a reply equal
    to the txid, and an "already have" with the bytes served back, cost a liar nothing, since it was
    just handed the bytes), so its answer alone must not end the retries. :class:`ClaimExecutor
    <pyrxd.gravity.watch.claim_executor.ClaimExecutor>` does not mark the claim seen on one; it
    re-sends :attr:`raw`, the exact bytes that client took, on later ticks instead of rebuilding.
    """

    raw: bytes
    #: Set by :meth:`RadiantCovenantLeg.claim_asset` only, as on the exceptions it raises: the claim's
    #: bytes if it was built while the covenant's listing failed, else None.
    unlisted_claim: bytes | None
    #: With it: the :class:`UnlistedOutpoint` note of that build.
    unlisted_note: str

    def __new__(cls, txid: str, raw: bytes) -> SecondOpinionTxid:
        self = super().__new__(cls, txid)
        self.raw = bytes(raw)
        return self


def _checked_second_opinion(client: Any, second_opinion: tuple[Any, ...]) -> tuple[Any, ...]:
    """*second_opinion* as a tuple, refused unless every client can broadcast and read a transaction
    back, says which operator runs it, and is run by an operator no other entry (nor ``client``, when
    ``client`` names one) is run by. See :meth:`RadiantChainIO.with_second_opinion`."""
    if not isinstance(second_opinion, tuple):
        raise ValidationError("RadiantChainIO second_opinion must be a tuple of clients")
    for index, other in enumerate(second_opinion):
        for m in ("broadcast", "get_transaction"):
            if not callable(getattr(other, m, None)):
                raise ValidationError(f"RadiantChainIO second_opinion #{index} must provide {m}()")
    keys = require_distinct_sources(second_opinion, what="RadiantChainIO second_opinion")
    primary = getattr(client, "source_key", None)
    if isinstance(primary, SourceKey):
        if primary in keys:
            raise ValidationError(
                f"RadiantChainIO second_opinion #{keys.index(primary)} is run by the same operator as the "
                "broadcast client; asking that operator again is not a second opinion"
            )
        # Value equality alone misses a declared key on the broadcast client's own host (Mythos #947
        # F1): one host is one operator, whatever its key says. The same funnel every quorum crosses.
        require_one_key_per_host((primary, *keys), what="RadiantChainIO second_opinion with the broadcast client")
    return second_opinion


class UnlistedOutpoint(str):
    """A covenant outpoint that was not shown to be unspent
    (:meth:`RadiantChainIO.find_covenant_utxo`): its listing failed, or too few operators list it.

    ``listed`` is how many operators list it, ``without`` how many answered without it and
    ``failed`` how many could not list, each 0 when the client does not say."""

    listed: int
    without: int
    failed: int

    def __new__(cls, outpoint: str, *, listed: int = 0, without: int = 0, failed: int = 0) -> UnlistedOutpoint:
        self = super().__new__(cls, outpoint)
        self.listed = listed
        self.without = without
        self.failed = failed
        return self

    @property
    def no_new_input(self) -> bool:
        """Whether two or more operators answered without it and fewer than two list it."""
        return self.without >= 2 and self.listed < 2

    @property
    def note(self) -> str:
        """What a page or log adds: why the output was not shown unspent. No server text."""
        if self.listed and self.without:
            why = f"listed by one server only while {self.without} other(s) answer without it"
        elif self.listed:
            why = f"one server lists it and {self.failed} could not list"
        elif self.without:
            why = f"a listing failed and {self.without} server(s) answer without it"
        else:
            why = "its listing failed"
        return f"; the covenant was not shown unspent ({why}) and may already be spent: check it on chain"


class RadiantChainIO:
    """Thin chain helper over an ``ElectrumXClient``-like object.

    Provides exactly what the leg needs: broadcast, confirmation depth, and the
    on-chain value of a covenant output. NOT unified with ``GravityTrade`` (that
    drives the SPV-oracle finalize swap, a different protocol).

    The injected ``client`` must expose ``broadcast(raw)->txid``,
    ``get_transaction_verbose(txid)->dict`` (with ``confirmations``), and
    ``get_utxos(script_hash)->list`` (records with ``tx_hash``/``tx_pos``/``value``).

    ``proof_client``, when given, answers the four reads the swap taker gate PROVES a covenant
    funding from (:meth:`funding_evidence`); by default ``client`` does. Any server will do for
    those: the proof rests on the checkpoints pyrxd ships, not on who served it — so a transport
    that cannot serve them (the operator scripts' node-over-ssh shim) pairs with an ElectrumX client.

    ``depth_sources`` are further Radiant readers (each with ``get_transaction_verbose`` and/or
    ``get_tip_height``) whose REPORTED depth of the funding the gate's elapsed-depth upper bound may
    be raised by, beside ``client``'s and ``proof_client``'s. A report never lowers the bound, so a
    source reporting less costs nothing; each is grouped by its ``source_key`` (its operator). Above
    dust on a value-bearing network the gate requires reports from at least two distinct operators
    (:data:`pyrxd.gravity.funding_spv.MIN_REPORTING_OPERATORS`): :meth:`configured_depth_operators`
    says which this configuration asks. A client over the URLs of several operators — an
    ``ElectrumXClient`` given pyrxd's shipped mainnet endpoints, which races them — is asked once
    PER OPERATOR (``ElectrumXClient.per_source_clients``), since one reply from it cannot say which
    operator sent it. The sources are asked CONCURRENTLY, each under ``depth_timeout_s`` (default
    :data:`DEPTH_SOURCE_TIMEOUT_S`): a source that does not answer in time is dropped, as one that
    fails is, and costs the call one timeout, not one per unresponsive source.

    ``second_opinion`` (default empty: off) are broadcast clients, one per operator, that
    :meth:`broadcast` asks when ``client`` answers with a node rejection (#937), or with a reply that
    names another txid (Mythos combo 3.3: the bytes may not have relayed). Without them one
    endpoint's verdict is the only verdict, so a lagging, stricter or lying server refuses a
    transaction alone. With them every second-opinion client is asked at once, and the rejection is
    raised when none has taken the transaction: each answered without taking it, or
    ``second_opinion_timeout_s`` (default :data:`SECOND_OPINION_TIMEOUT_S`) ran out first. A TLS pin
    mismatch from one is raised instead when no other takes it. The first one that takes it (its reply checked against the
    txid hashed from the bytes sent) makes the broadcast a success, returned as a
    :class:`SecondOpinionTxid` because that one client's word is all there is.

    ``corroborate_acceptance`` (default False; needs a non-empty ``second_opinion`` and a ``client``
    that says which one operator runs it) does the same for a transaction ``client`` itself takes, or
    says it already has: the same bytes go to the second opinions. When one takes them the txid is
    returned as a plain ``str``; when none does (a TLS pin mismatch included, which is logged) it is a
    :class:`SecondOpinionTxid`. It also asks them when ``client`` gives no usable reply (unreachable,
    timed out, a TLS pin mismatch): a taker makes a :class:`SecondOpinionTxid`, and with none the
    ``NetworkError`` is raised. Only the autonomous claim leg
    turns this on (:func:`pyrxd.gravity.watch.claim_executor.make_radiant_claim_leg`); see
    :meth:`with_second_opinion` for the rules on which clients qualify.

    What :meth:`broadcast` raises: a node rejection as itself (:class:`PolicyRejection`); a reply
    naming another txid as :class:`RadiantEchoMismatch`, which carries the bytes sent (#789); any
    other failure of ``client`` as ``NetworkError``. A second-opinion round is asked after a node
    rejection and after a mismatch (and, with ``corroborate_acceptance``, after any other failure); the
    mismatch is raised when no second opinion takes the bytes.
    """

    def __init__(
        self,
        client: Any,
        *,
        proof_client: Any = None,
        depth_sources: tuple[Any, ...] = (),
        depth_timeout_s: float = DEPTH_SOURCE_TIMEOUT_S,
        second_opinion: tuple[Any, ...] = (),
        second_opinion_timeout_s: float = SECOND_OPINION_TIMEOUT_S,
        corroborate_acceptance: bool = False,
    ) -> None:
        for m in ("broadcast", "get_transaction_verbose", "get_utxos"):
            if not hasattr(client, m):
                raise ValidationError(f"RadiantChainIO client must provide {m}()")
        second_opinion = _checked_second_opinion(client, second_opinion)
        if not isinstance(corroborate_acceptance, bool):
            raise ValidationError("RadiantChainIO corroborate_acceptance must be a bool")
        if corroborate_acceptance and not second_opinion:
            raise ValidationError("RadiantChainIO corroborate_acceptance needs a non-empty second_opinion")
        # A client over several operators cannot be left out of its own second opinions, so the one
        # that accepted could corroborate itself.
        if corroborate_acceptance and not isinstance(getattr(client, "source_key", None), SourceKey):
            raise ValidationError(
                "RadiantChainIO corroborate_acceptance needs a broadcast client run by one operator "
                "(a source_key), so that a second opinion is a different operator"
            )
        if (
            not isinstance(depth_timeout_s, (int, float))
            or isinstance(depth_timeout_s, bool)
            or not math.isfinite(depth_timeout_s)
            or depth_timeout_s <= 0
        ):
            raise ValidationError("RadiantChainIO depth_timeout_s must be a finite number > 0")
        if (
            not isinstance(second_opinion_timeout_s, (int, float))
            or isinstance(second_opinion_timeout_s, bool)
            or not math.isfinite(second_opinion_timeout_s)
            or second_opinion_timeout_s <= 0
        ):
            raise ValidationError("RadiantChainIO second_opinion_timeout_s must be a finite number > 0")
        self._client = client
        self._proof_client = client if proof_client is None else proof_client
        self._depth_sources = tuple(depth_sources)
        self._depth_timeout_s = float(depth_timeout_s)
        self._second_opinion = second_opinion
        self._second_opinion_timeout_s = float(second_opinion_timeout_s)
        self._corroborate_acceptance = corroborate_acceptance

    def with_second_opinion(
        self, second_opinion: tuple[Any, ...], *, corroborate_acceptance: bool = False
    ) -> RadiantChainIO:
        """A NEW chain IO over the same clients whose :meth:`broadcast` asks *second_opinion* after a
        node rejection (#937) or a reply naming another txid. This one is unchanged, so a chain IO shared with attended callers keeps
        today's behaviour.

        Each client must provide ``broadcast`` and ``get_transaction`` and say which operator runs it
        (``source_key``, as an ``ElectrumXClient`` over one operator's URLs does), and no two may be
        the same operator (:func:`pyrxd.network.source_identity.require_distinct_sources`). When
        ``client`` says which operator runs it (one ``source_key``), a client run by that operator, or
        on that operator's host under another key, is refused: asking that operator again is not a
        second opinion. A ``client`` over several operators' URLs has no single ``source_key``, so
        this check cannot run and the caller must leave out the operator that answered: its
        ``per_source_clients()`` gives one client per operator, the one that refused among them. The
        round keeps this chain IO's ``second_opinion_timeout_s``. Empty turns it off.

        ``corroborate_acceptance`` also asks them about a transaction ``client`` takes, or gives no
        usable reply about (see the class docstring). It is refused with an empty *second_opinion*, or
        when ``client`` has no single ``source_key``.
        """
        return RadiantChainIO(
            self._client,
            proof_client=self._proof_client,
            depth_sources=self._depth_sources,
            depth_timeout_s=self._depth_timeout_s,
            second_opinion=second_opinion,
            second_opinion_timeout_s=self._second_opinion_timeout_s,
            corroborate_acceptance=corroborate_acceptance,
        )

    @property
    def second_opinion(self) -> tuple[Any, ...]:
        """The clients :meth:`broadcast` asks for a second opinion; empty when off."""
        return self._second_opinion

    async def broadcast(self, raw_tx: bytes) -> str:
        if not isinstance(raw_tx, (bytes, bytearray)) or len(raw_tx) == 0:
            raise ValidationError("raw_tx must be non-empty bytes")
        rejection: PolicyRejection | None = None
        mismatch: RadiantEchoMismatch | None = None
        word: str | None = None  # set when ``client`` holds it and that is still to be corroborated
        unanswered: NetworkError | None = None  # ``client`` gave no usable reply; second opinions to ask
        try:
            reply = str(await self._client.broadcast(bytes(raw_tx)))
            if not self._corroborate_acceptance:
                return reply
            local = str(Txid(hash256(bytes(raw_tx))[::-1].hex()))
            if reply != local:  # a custom client that does not check its own echo
                raise BroadcastEchoMismatch(local, reply)
            word = "accepted"
        except asyncio.CancelledError as cancelled:
            if not self._corroborate_acceptance:
                raise
            # ``client`` may have had the bytes: a caller can hold them, as for a cancel in the rounds below.
            raise cancelled from _Uncorroborated(bytes(raw_tx))
        except BroadcastEchoMismatch as exc:
            # Raised as a mismatch, not a NetworkError (#789): the bytes went out and may have
            # relayed, so the caller must not read this as "the server could not be reached".
            mismatch = RadiantEchoMismatch(bytes(raw_tx), exc.echoed)
            mismatch.__cause__ = exc
            if not self._second_opinion:
                raise mismatch from exc
        except Exception as exc:
            msg = str(exc).lower()
            if "already" in msg and ("known" in msg or "mempool" in msg or "chain" in msg):
                # Idempotent: the node already has it. Re-derive nothing; the caller
                # tracks the txid from the builder. Surface a sentinel for the leg.
                if not self._corroborate_acceptance:
                    raise _AlreadyKnown() from exc
                word = "already has"
            elif not isinstance(exc, PolicyRejection):
                failed = NetworkError(f"radiant broadcast failed: {exc}")
                if not self._corroborate_acceptance:
                    raise failed from exc
                failed.__cause__ = exc
                unanswered = failed
            elif not self._second_opinion:
                # The node's verdict, raised as itself: ClaimExecutor tells a consensus rejection
                # from any other only by this type and its reason, and retries both (#934).
                raise
            else:
                rejection = exc
        if word is not None:
            return await self._corroborate(bytes(raw_tx), word)
        if unanswered is not None:
            return await self._ask_after_no_reply(bytes(raw_tx), unanswered)
        if mismatch is not None:
            # The broadcast client answered with another txid. The same bytes go to the second
            # opinions too (Mythos combo 3.3): if that client dropped them, an honest operator still
            # relays them. A taker comes back as a SecondOpinionTxid, which the claim executor holds
            # and re-sends exactly as it holds a mismatch; no taker raises the mismatch. A TLS pin
            # failure in the round is logged by the round and the mismatch is raised in its place:
            # the bytes went out, so the caller must not read it as a transport failure and rebuild.
            # A cancellation in the round carries the mismatch as its cause, so a caller that holds
            # mismatched bytes still can (Mythos pass on #986, F3.1).
            try:
                taken = await self._ask_second_opinion(
                    bytes(raw_tx), verb="mis-echoed", detail=f"answered txid {mismatch.echoed!r}"
                )
            except TlsPinMismatchError:
                taken = None
            except asyncio.CancelledError as cancelled:
                raise cancelled from mismatch
            if taken is None:
                raise mismatch
            return taken
        # Asked outside the except block, so nothing is chained onto the rejection raised below.
        if rejection is None:  # pragma: no cover - every path above returns or raises
            raise NetworkError("radiant broadcast: the client neither answered nor failed")
        txid = await self._ask_second_opinion(bytes(raw_tx), verb="rejected", detail=rejection.reason or str(rejection))
        if txid is None:
            raise rejection
        return txid

    async def _corroborate(self, raw: bytes, word: str) -> str:
        """The txid of *raw*, which ``client`` took or says it already has (*word*, for the log):
        a plain ``str`` when a second-opinion client takes the same bytes, else a
        :class:`SecondOpinionTxid`."""
        expected = str(Txid(hash256(raw)[::-1].hex()))
        try:
            taken = await self._ask_second_opinion(
                raw, verb=word, detail="a second operator is asked to hold it too", level=logging.INFO
            )
        except TlsPinMismatchError:
            taken = None  # logged by the round; the bytes are out, so this is not a failed broadcast
        except asyncio.CancelledError as cancelled:
            raise cancelled from _Uncorroborated(raw)
        if taken is None:
            _LOG.warning("broadcast: no second operator took tx %s; only the first endpoint's word holds it", expected)
            return SecondOpinionTxid(expected, raw)
        return str(taken)

    async def _ask_after_no_reply(self, raw: bytes, failed: NetworkError) -> str:
        """*raw* sent to the second opinions after ``client`` failed with *failed* and no verdict: a
        :class:`SecondOpinionTxid` when one takes it, else *failed* is raised."""
        cause = failed.__cause__
        try:
            taken = await self._ask_second_opinion(
                raw, verb="gave no usable reply for", detail=f"{type(cause).__name__}: {cause}"
            )
        except TlsPinMismatchError:
            taken = None  # logged by the round; ``client``'s own failure is the one raised
        except asyncio.CancelledError as cancelled:
            # ``client`` may have had the bytes, and a second opinion may hold them by now.
            raise cancelled from _Uncorroborated(raw)
        if taken is None:
            raise failed
        return taken

    async def _ask_second_opinion(
        self, raw: bytes, *, verb: str, detail: str, level: int = logging.WARNING
    ) -> str | None:
        """The txid of *raw* if a second-opinion client takes it, else None. It is asked after
        ``client`` rejected it, answered with another txid or gave no usable reply, or to corroborate
        ``client`` taking it (*verb* and *detail* say which, for the log; *level* is that log line's).

        Every client is asked AT ONCE, and the first that takes the transaction ends the round; the
        others are then cancelled. Asked one after another, a client that hangs would spend the round's
        budget before the next operator was asked, so any one second-opinion server could switch the
        check off (re-review of the Mythos #947 fix round). A client "takes" the transaction when its
        reply names the txid hashed from *raw* (never the reply as such), or when it says it already
        has the transaction AND serves the same bytes back on a read (the rule
        :meth:`pyrxd.network.failover.FailoverElectrumXClient.broadcast` keeps, audit B6). Neither
        check proves anything against a liar, which was just handed the bytes; they catch a confused
        or broken server. That is why the txid comes back as a :class:`SecondOpinionTxid`. A
        rejection, a wrong echo or any other failure of one client (a custom client's unexpected
        exception included) means that client did not take it.

        A :class:`TlsPinMismatchError` from a client's broadcast that arrives before the round ends is
        logged as an error and, when no other client takes the transaction, raised in place of None.
        When another client takes it first, the round succeeds and the asks still open are cancelled:
        a pin mismatch that had not arrived yet (an ``ElectrumXClient`` checks its pin while it
        connects) is then never seen, and the success log names those operators as cancelled with
        their outcome unknown. A pin mismatch on the "already have" read-back counts only as
        "did not take it". A client that fails over internally (``SameSourceFailover``) raises a pin
        mismatch as an answer rather than passing over it (#1014).

        The round runs under ``second_opinion_timeout_s``. When it runs out, the clients still asking
        are cancelled and the round ends with None, as if none took the transaction. The bound holds
        for clients that honour cancellation; the round waits for each cancelled ask to finish. A cancelled
        client may already have received the bytes and relayed them; the caller is told only that
        no client took them in time.
        """
        expected = str(Txid(hash256(raw)[::-1].hex()))
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._second_opinion_timeout_s
        asks = {
            asyncio.ensure_future(self._second_opinion_takes(c, str(source_key_of(c)), expected, raw)): str(
                source_key_of(c)
            )
            for c in self._second_opinion
        }
        pin_error: TlsPinMismatchError | None = None
        pending = set(asks)
        try:
            while pending:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                done, pending = await asyncio.wait(pending, timeout=remaining, return_when=asyncio.FIRST_COMPLETED)
                # Errors first, so a pin mismatch that finished with a taker is still logged.
                finished = [ask for ask in done if not ask.cancelled()]
                for ask in finished:
                    error = ask.exception()
                    if isinstance(error, TlsPinMismatchError):
                        _LOG.error(
                            "broadcast: second opinion from %s failed its TLS pin for tx %s: %s",
                            asks[ask],
                            expected,
                            error,
                        )
                        pin_error = pin_error or error
                    elif error is not None:
                        raise error
                for ask in finished:
                    if ask.exception() is None and ask.result():
                        _LOG.log(
                            level,
                            "broadcast: the first endpoint %s tx %s (%s) and %s took it; asks still "
                            "open (cancelled, their outcome unknown): %s",
                            verb,
                            expected,
                            detail,
                            asks[ask],
                            ", ".join(sorted(asks[a] for a in pending)) or "none",
                        )
                        return SecondOpinionTxid(expected, raw)
            if pending:
                _LOG.warning(
                    "broadcast: second opinions from %s did not answer for tx %s within the round's %.1f s budget",
                    ", ".join(sorted(asks[a] for a in pending)),
                    expected,
                    self._second_opinion_timeout_s,
                )
        finally:
            for ask in asks:
                ask.cancel()
            if asks:
                await asyncio.wait(asks)
        if pin_error is not None:
            raise pin_error
        return None

    async def _second_opinion_takes(self, client: Any, label: str, expected: str, raw: bytes) -> bool:
        """True only if *client* takes *raw*: its reply is *expected*, or it already has the
        transaction and serves *raw* back. See :meth:`_ask_second_opinion`."""
        try:
            got = await client.broadcast(raw)
        except TlsPinMismatchError:
            raise
        except PolicyRejection as exc:
            if _is_already_have(exc) and await self._holds_tx(client, expected, raw):
                return True
            _LOG.warning("broadcast: second opinion from %s rejected tx %s: %s", label, expected, exc.reason or exc)
            return False
        except Exception as exc:  # NetworkError, BroadcastEchoMismatch, or a custom client's own error
            _LOG.warning("broadcast: second opinion from %s failed for tx %s: %r", label, expected, exc)
            return False
        if str(got) != expected:
            _LOG.warning(
                "broadcast: second opinion from %s answered txid %r for tx %s; not believed",
                label,
                got,
                expected,
            )
            return False
        return True

    @staticmethod
    async def _holds_tx(client: Any, txid: str, raw: bytes) -> bool:
        """True only if *client* serves exactly *raw* for *txid*; any failure to serve them is False."""
        try:
            served = await client.get_transaction(Txid(txid))
        except Exception:
            return False
        return isinstance(served, (bytes, bytearray)) and bytes(served) == raw

    async def confirmations(self, txid: str) -> Confirmations:
        # A DEPTH, tagged as one. `Confirmations` and `ChainHeight` are both ints and both
        # non-negative, and 0 means "unmined" under both readings — which is exactly why the
        # shim's conflation survived review. They order OPPOSITELY, so the checker now keeps
        # this return value out of every slot that wants a height.
        return Confirmations(await confirmation_depth(self._client, txid))

    async def covenant_outpoint_unspent(self, spk: bytes, outpoint: str) -> bool:
        """Whether ``outpoint`` is in the live UTXO set of ``spk``. An answer, not a guess: an empty
        set is ``False``, and a read that fails RAISES, so "spent" and "could not ask" never look
        alike (#850 PR 5a: a recorded covenant refund that a node has forgotten read as "server
        down" and blocked every retry)."""
        import hashlib

        register = getattr(self._client, "register_spk", None)
        if callable(register):
            register(bytes(spk))
        utxos = await self._client.get_utxos(hashlib.sha256(bytes(spk)).digest()[::-1])
        return any(f"{u.tx_hash}:{u.tx_pos}".lower() == outpoint.lower() for u in utxos)

    async def find_covenant_utxo(
        self, spk: bytes, *, expected_value: PhotonValue | None = None, pin_outpoint: str | None = None
    ) -> tuple[str, PhotonValue, ChainHeight]:
        """Locate the funded covenant UTXO for ``spk`` -> ``(outpoint, value, height)``.

        Scans the UTXO set of the covenant scriptPubKey (ElectrumX script-hash =
        ``sha256(spk)`` reversed). The HONEST funding is one output, but the SPK is a pure
        function of PUBLIC negotiated terms, so anyone can pay it and the scan can return
        several — see the ``len(utxos) > 1`` branch below, which SELECTS the earliest-confirmed
        match rather than refusing (refusing on ambiguity is a denial anyone can trigger). If
        ``expected_value`` is given, a match must equal it (a wrong value is a mis-funded
        covenant -> fail-closed); ``pin_outpoint``, once known, selects instead of
        re-discovering. The returned value is the ON-CHAIN value, never a self-report.

        THIS SAID "the covenant funds exactly one output, so there is one matching UTXO", one
        screen above the address-poisoning branch that exists because that is not true.

        UNITS. ``expected_value`` is a :data:`~pyrxd.security.units.PhotonValue` because it
        is matched against the UTXO's NATIVE carrier value. It is NOT a Glyph FT token
        count: a token covenant enforces ``refValueSum(ref) == amount`` and its carrier can
        be dust of any size, so an FT amount passed here is a units error (#505). The third
        element is a :data:`~pyrxd.security.units.ChainHeight` — the height the covenant was
        MINED at, never a confirmation depth; the two sort in opposite directions and the
        earliest-confirmed rule below inverts under the wrong one.

        WHEN THE LISTING FAILS (``NetworkError``; a TLS pin mismatch is raised as it is) and
        ``pin_outpoint`` is given, the pinned transaction is read instead: its bytes must hash to
        the pinned txid, the pinned output must pay ``spk`` and, when ``expected_value`` is given,
        carry it. That read does NOT show the output is UNSPENT: a spent output is returned too,
        and the node refuses a transaction that spends it again. The height is derived as
        ``tip - confirmations + 1`` (0 when unconfirmed), with the tip read first, so a block mined
        between the two reads makes it lower, never higher. A client without ``get_transaction``
        and ``get_tip_height``, or a read that fails, raises the listing's error. A listing that
        ANSWERS without the pin is refused. The outpoint returned from that read is an
        :class:`UnlistedOutpoint`.

        A CLIENT OVER SEVERAL OPERATORS may return a listing that says how many of them failed
        (``failed``), how many there are (``clients``), and per entry how many list it
        (``listed_by``) and answered without it (``answered_without``). Then a pin that no matching
        entry carries, with at least one operator failed, is read from its transaction as above; and
        a pin listed by fewer than ``min(2, clients)`` operators is an :class:`UnlistedOutpoint`.
        """
        import hashlib

        if pin_outpoint is not None:
            pin_outpoint = pin_outpoint.lower()  # a txid reads the same in either case
        # A script-hash-keyed client (e.g. SshTrRadiantClient via scantxoutset) can only
        # resolve a script_hash back to its SPK from a registry; an UNregistered covenant
        # SPK scans EMPTY and is misread as "not funded / already spent". A fresh per-swap
        # claim leg (sidecar_leg_resolver) never pre-registers, so register the SPK we are
        # about to scan here — idempotent, and a no-op for clients without register_spk.
        register = getattr(self._client, "register_spk", None)
        if callable(register):
            register(bytes(spk))
        script_hash = hashlib.sha256(bytes(spk)).digest()[::-1]
        try:
            utxos = await self._client.get_utxos(script_hash)
        except TlsPinMismatchError:
            raise
        except NetworkError as exc:
            if pin_outpoint is None:
                raise
            return await self._read_pinned_output(
                bytes(spk), pin_outpoint, expected_value, exc, without=getattr(exc, "answered_empty", 0)
            )
        listing: Any = utxos
        failed = getattr(listing, "failed", None)
        if (
            failed
            and pin_outpoint is not None
            and not any(
                f"{u.tx_hash}:{u.tx_pos}".lower() == pin_outpoint
                and (expected_value is None or int(u.value) == int(expected_value))
                for u in listing
            )
        ):
            # The others' entries do not show the pin, and a failed operator's might: not absence.
            missing = NetworkError(
                f"{failed} of {listing.clients} operators failed to list and the recorded outpoint is not "
                "in what the others listed"
            )
            without = listing.clients - failed
            return await self._read_pinned_output(bytes(spk), pin_outpoint, expected_value, missing, without=without)
        if not utxos:
            raise NetworkError("no UTXO found for the covenant scriptPubKey (not yet funded / wrong SPK)")
        if expected_value is not None:
            utxos = [u for u in utxos if int(u.value) == int(expected_value)]
            if not utxos:
                raise NetworkError("no covenant UTXO matches the expected carrier value; fail-closed")
        if pin_outpoint is not None:
            # PIN, do not re-discover. The covenant scriptPubKey is a pure function of PUBLIC
            # negotiated terms, so anyone can pay it — and a second payment of the same value makes
            # this scan ambiguous. Refusing on ambiguity then denies the spend, which turns a
            # payment anyone can make into a permanent block on the taker's claim while the maker
            # waits out the CSV and refunds. Once the funded outpoint is known there is nothing to
            # discover: select it and ignore the noise. The value filter above still applies to it,
            # so a record pointing at a wrong-value output is still refused.
            picked = [u for u in utxos if f"{u.tx_hash}:{u.tx_pos}".lower() == pin_outpoint]
            if not picked:
                raise NetworkError(
                    f"the recorded covenant outpoint {pin_outpoint} is not in this scriptPubKey's "
                    "live UTXO set — it has been spent, reorged out, or the record is wrong; "
                    "fail-closed"
                )
            utxos = picked
        if len(utxos) > 1:
            # SELECT, do not refuse. Refusing here was still the attack: the pin's only WRITER
            # comes through this discovery path, so poisoning the address BEFORE the outpoint is
            # recorded stopped the pin from ever being written — and every later spend then ran
            # unpinned, back to the original brick. A refusal that can be triggered by anyone
            # paying a public address is a denial, not a defence.
            #
            # Deterministic rule: the EARLIEST-confirmed match. The honest funding necessarily
            # precedes any poison (the address is only interesting once it is funded), and both
            # parties derive the same answer from the same chain, which a "deepest" or "first
            # returned" rule would not guarantee across differing UTXO orderings. Height 0 means
            # unconfirmed, which sorts last — a mempool output must never displace a mined one.
            #
            # "Earliest" is only earliest because u.height is a BLOCK HEIGHT. Ascending order on a
            # CONFIRMATION COUNT is newest-first, so a producer that stores confs in the field turns
            # this exact line into a poison-selector — the mainnet ssh-tr shim did, and every
            # real-value run inherited the inversion. The producer contract (height, 0=unconfirmed)
            # is enforced per producer by tests/test_utxo_record_units.py.
            utxos = sorted(utxos, key=lambda u: earliest_confirmed_key(int(u.height), u.tx_hash, u.tx_pos))
            _LOG.warning(
                "covenant scriptPubKey has %d matching UTXOs; selecting the earliest-confirmed "
                "(%s:%d at height %s). Extra payments to a covenant address are anyone's to make "
                "and must not block the spend.",
                len(utxos),
                utxos[0].tx_hash,
                utxos[0].tx_pos,
                utxos[0].height,
            )
        u = utxos[0]
        outpoint = f"{u.tx_hash}:{u.tx_pos}".lower()
        if failed is not None and pin_outpoint is not None:
            listed = listing.listed_by(outpoint, int(u.value))
            if listed < min(2, listing.clients):
                without = listing.answered_without(outpoint, int(u.value))
                outpoint = UnlistedOutpoint(
                    outpoint, listed=listed, without=without, failed=listing.clients - listed - without
                )
        return outpoint, PhotonValue(int(u.value)), ChainHeight(int(u.height))

    async def _read_pinned_output(
        self,
        spk: bytes,
        pin_outpoint: str,
        expected_value: PhotonValue | None,
        listing_error: NetworkError,
        *,
        without: int,
    ) -> tuple[str, PhotonValue, ChainHeight]:
        """:meth:`find_covenant_utxo`'s answer from the pinned transaction, after its listing failed."""
        txid, vout = _split_outpoint(pin_outpoint)
        value, height, _tip = await read_output_from_transaction(
            self._client,
            txid,
            vout,
            spk,
            listing_error=listing_error,
            what=f"the covenant listing failed and the recorded covenant outpoint {pin_outpoint}",
            depth=self.confirmations,
        )
        if expected_value is not None and value != int(expected_value):
            raise NetworkError("no covenant UTXO matches the expected carrier value; fail-closed")
        _LOG.warning(
            "covenant listing failed (%s); read the recorded outpoint %s from its transaction instead. "
            "This does not show the output is unspent.",
            listing_error,
            pin_outpoint,
        )
        return UnlistedOutpoint(pin_outpoint, without=without), PhotonValue(value), ChainHeight(height)

    async def funding_evidence(
        self, outpoint: str, height: int, *, header_ranges: tuple[tuple[int, int], ...]
    ) -> MakerFundingEvidence:
        """Fetch what the swap taker gate needs to PROVE a covenant funding: nothing here is judged.

        The funding transaction's raw bytes, its merkle branch in block *height*, that block's
        coinbase branch (which pins the tree's depth), the header ranges the coordinator planned
        (:func:`pyrxd.gravity.funding_spv.funding_header_ranges`), and the depth each configured
        source reports (:meth:`depth_reports`). :func:`pyrxd.gravity.funding_spv.verify_maker_funding`
        decides what they prove; a reply this cannot fetch raises ``NetworkError``, and the gate
        refuses on it.

        Header ranges are fetched in ascending order and fetching stops at the first SHORT reply: a
        server answers fewer headers past its tip, so everything above that is beyond its chain.
        """
        client = self._proof_client
        needed = (
            "get_transaction",
            "get_transaction_merkle_branch",
            "get_transaction_id_from_pos",
            "get_block_headers",
        )
        missing = [m for m in needed if not callable(getattr(client, m, None))]
        if missing:
            raise NetworkError(
                f"this Radiant client cannot serve the proof of the maker's funding (it has no {', '.join(missing)}); "
                "the taker gate refuses without it — use an ElectrumX client"
            )
        txid, vout = _split_outpoint(outpoint)
        try:
            raw = bytes(await client.get_transaction(txid))
            merkle = await client.get_transaction_merkle_branch(txid, height)
            coinbase = await client.get_transaction_id_from_pos(height, 0)
            headers: dict[int, bytes] = {}
            for start, count in sorted(header_ranges):
                got = list(await client.get_block_headers(start, count))
                for i, header in enumerate(got):
                    headers.setdefault(start + i, bytes(header))
                if len(got) < count:
                    break
        except NetworkError:
            raise
        except Exception as exc:
            raise NetworkError(
                f"could not fetch the proof of the maker's funding: {type(exc).__name__}: {exc}"
            ) from exc
        reports = await self.depth_reports(txid, int(height))
        return MakerFundingEvidence(
            txid=txid.lower(),
            vout=vout,
            height=int(height),
            raw_tx=raw,
            merkle=merkle,
            coinbase_merkle=coinbase,
            headers=headers,
            reported_depths=reports.reported,
            funding_tx_depths=reports.funding_tx,
            operator_tip_headers=reports.tip_headers,
            configured_operators=self.configured_depth_operators(),
        )

    def _distinct_sources(self) -> list[Any]:
        seen: list[Any] = []
        for src in (self._client, self._proof_client, *self._depth_sources):
            if not any(src is s for s in seen):
                seen.append(src)
        return seen

    @staticmethod
    def _unidentified_label(index: int, src: Any) -> str:
        return f"{UNIDENTIFIED_SOURCE_PREFIX} #{index} ({type(src).__name__})"

    @classmethod
    def _operator_label(cls, index: int, src: Any) -> str:
        """*src*'s operator group, through the ONE funnel every quorum counts by
        (:func:`pyrxd.network.source_identity.source_key_of`): a :class:`SourceKey` derived from its
        URL. Anything else — no key, or a hand-chosen plain string, which would let one server
        wrapped twice as ``"a"`` and ``"b"`` count as two operators — is an unidentified source:
        its report can still raise the bound, and it never counts as an operator."""
        try:
            return str(source_key_of(src))
        except ValidationError:
            return cls._unidentified_label(index, src)

    @staticmethod
    def _splits(src: Any) -> bool:
        """A client over several operators' URLs that can be asked once per operator."""
        keys = getattr(src, "source_keys", None)
        return (
            getattr(src, "source_key", None) is None
            and isinstance(keys, tuple)
            and len(keys) > 1
            and callable(getattr(src, "per_source_clients", None))
        )

    def configured_depth_operators(self) -> tuple[str, ...]:
        """The operator groups this configuration asks for a funding's depth — ``client``,
        ``proof_client`` and every ``depth_sources`` reader — derived from each one's ``source_key``
        (every group of a client over several operators' URLs), each once. A source that cannot say
        which operator runs it appears as ``"unidentified source #i (<type>)"``, which
        :func:`pyrxd.gravity.funding_spv.counted_operators` does not count. Nothing is connected."""
        out: list[str] = []
        for index, src in enumerate(self._distinct_sources()):
            if self._splits(src):
                out.extend(
                    str(k) if isinstance(k, SourceKey) else self._unidentified_label(index, src)
                    for k in src.source_keys
                )
                continue
            out.append(self._operator_label(index, src))
        return tuple(dict.fromkeys(out))

    async def reported_depths(self, txid: str, height: int) -> tuple[tuple[str, int], ...]:
        """``((operator, depth), ...)``: :attr:`DepthReports.reported` of :meth:`depth_reports` — the
        depth each configured source reports for *txid* (mined at *height*), the larger of its
        verbose ``confirmations`` and its ``tip - height + 1``."""
        return (await self.depth_reports(txid, height)).reported

    async def depth_reports(self, txid: str, height: int) -> DepthReports:
        """What each configured source REPORTS about the depth of *txid* (mined at *height*) —
        ``client``, ``proof_client`` and every ``depth_sources`` reader, each once, and a client over
        several operators' URLs once per operator (on clients made for this call and closed before it
        returns).

        A source's ``reported`` depth is the larger of its verbose ``confirmations`` and its
        ``tip - height + 1``, whichever it answers; its ``funding_tx`` entry is the verbose
        ``confirmations`` alone, present only when it answered the verbose read for THIS txid with a
        positive count and a reply whose own ``txid`` names it. A source that answers neither is left out of both. Each is labelled by its
        ``source_key`` (its operator group, :func:`pyrxd.network.source_identity.source_key`), or
        ``"unidentified source #i (<type>)"`` for a client that cannot say — never merged with another.
        ``reported`` RAISES the gate's elapsed upper bound; above dust the gate counts the operators in
        ``funding_tx`` only. The proof does not depend on either.

        Each source is also asked for the :data:`TIP_HEADERS_FOR_WORK` headers ending at the tip it
        reported (``tip_headers``, with that tip), one header-range read, for the gate's maximum header
        work — which they can only RAISE: a source that serves none, or headers that do not count (see
        :func:`pyrxd.gravity.funding_spv._tip_run_max_work`), leaves the gate on the headers of the
        proof alone, and the gate says so.

        The sources are asked CONCURRENTLY, each under ``depth_timeout_s`` for its depth reads and again
        for its header read; one that times out or fails is left out exactly as one that answers
        neither. So an unresponsive operator costs the call at most two timeouts, not two per source
        in turn.
        """
        asked: list[tuple[int, Any]] = []
        made: list[Any] = []
        for index, src in enumerate(self._distinct_sources()):
            if self._splits(src):
                parts = tuple(src.per_source_clients())
                made.extend(parts)
                asked.extend((index, part) for part in parts)
            else:
                asked.append((index, src))
        try:
            answers = await self._ask_depths(asked, txid, height)
        finally:
            for part in made:
                with contextlib.suppress(Exception):
                    await part.close()
        reported: list[tuple[str, int]] = []
        funding_tx: list[tuple[str, int]] = []
        tip_headers: list[tuple[str, int, tuple[bytes, ...], int]] = []
        for label, confs, tip, served in answers:
            tip_depth = tip - height + 1 if tip is not None and tip >= height else None
            found = [d for d in (confs, tip_depth) if d is not None]
            if found:
                reported.append((label, max(found)))
            if confs is not None:
                funding_tx.append((label, confs))
            if served is not None and tip is not None:
                tip_headers.append((label, served[0], served[1], tip))
        return DepthReports(reported=tuple(reported), funding_tx=tuple(funding_tx), tip_headers=tuple(tip_headers))

    async def funding_tx_depths(self, txid: str) -> tuple[tuple[str, int], ...]:
        """``((operator, confirmations), ...)``: the verbose ``confirmations`` each configured source
        (``client``, ``proof_client`` and every ``depth_sources`` reader, a client over several
        operators' URLs once per operator) reports for *txid*, as :attr:`DepthReports.funding_tx` does,
        without the tip and header reads, a 0 kept. A source that fails, times out or names another
        transaction is left out. Nothing is proved; callers take the lowest where one over-reporting
        source must not move a decision (0.27 release review, B-1; a 0 counts, F-4 of its re-review)."""
        asked: list[tuple[int, Any]] = []
        made: list[Any] = []
        for index, src in enumerate(self._distinct_sources()):
            if self._splits(src):
                parts = tuple(src.per_source_clients())
                made.extend(parts)
                asked.extend((index, part) for part in parts)
            else:
                asked.append((index, src))

        async def one(index: int, src: Any) -> tuple[str, int] | None:
            try:
                confs, _tip = await asyncio.wait_for(
                    self._ask_one(index, src, txid, 0, with_tip=False, zero_counts=True), self._depth_timeout_s
                )
            except asyncio.TimeoutError:
                logger.debug("depth source %d did not answer within %.1f s", index, self._depth_timeout_s)
                return None
            return None if confs is None else (self._operator_label(index, src), confs)

        try:
            answers = await asyncio.gather(*(one(index, src) for index, src in asked))
        finally:
            for part in made:
                with contextlib.suppress(Exception):
                    await part.close()
        return tuple(a for a in answers if a is not None)

    async def _ask_depths(
        self, asked: list[tuple[int, Any]], txid: str, height: int
    ) -> tuple[tuple[str, int | None, int | None, tuple[int, tuple[bytes, ...]] | None], ...]:
        async def one(
            index: int, src: Any
        ) -> tuple[str, int | None, int | None, tuple[int, tuple[bytes, ...]] | None] | None:
            try:
                confs, tip = await asyncio.wait_for(self._ask_one(index, src, txid, height), self._depth_timeout_s)
            except asyncio.TimeoutError:
                logger.debug("depth source %d did not answer within %.1f s", index, self._depth_timeout_s)
                return None
            served = None
            if tip is not None:
                # After the depth reads, on the same connection (see `_ask_one`); its own timeout, so a
                # slow header read never costs the depth answers already in hand.
                try:
                    served = await asyncio.wait_for(self._ask_tip_headers(index, src, tip), self._depth_timeout_s)
                except asyncio.TimeoutError:
                    logger.debug("depth source %d served no tip headers within %.1f s", index, self._depth_timeout_s)
            if confs is None and tip is None:
                return None
            return (self._operator_label(index, src), confs, tip, served)

        # Concurrently: one unresponsive operator costs one timeout, not one per source in turn.
        # `gather` keeps the order they were asked in.
        answers = await asyncio.gather(*(one(index, src) for index, src in asked))
        return tuple(a for a in answers if a is not None)

    @staticmethod
    async def _ask_tip_headers(index: int, src: Any, tip: int) -> tuple[int, tuple[bytes, ...]] | None:
        """``(start, headers)``: the :data:`TIP_HEADERS_FOR_WORK` headers ending at *tip*, as *src*
        serves them, or ``None`` when it cannot (no ``get_block_headers``, a failed read, nothing
        served). Nothing here is checked: the gate verifies each header and their linkage."""
        fetch = getattr(src, "get_block_headers", None)
        if not callable(fetch) or tip < 0:
            return None
        start = max(0, tip - TIP_HEADERS_FOR_WORK + 1)
        try:
            got = tuple(bytes(h) for h in await fetch(start, tip - start + 1))
        except Exception:
            logger.debug("depth source %d served no tip headers", index, exc_info=True)
            return None
        return (start, got) if got else None

    @staticmethod
    async def _ask_one(
        index: int, src: Any, txid: str, height: int, *, with_tip: bool = True, zero_counts: bool = False
    ) -> tuple[int | None, int | None]:
        """``(confirmations, tip)`` one source reports: its verbose ``confirmations`` for *txid*
        (``None`` unless it answered a positive count, or 0 with ``zero_counts``) and its tip (``None``
        unless it answered one at or above *height*, and never read without ``with_tip``); a read that
        fails is ``None``.

        The two reads are asked ONE AFTER THE OTHER. Only different sources run concurrently: two
        concurrent first calls on one fresh ``ElectrumXClient`` would each open a connection, and
        the reply to the one whose socket lost the race would never be read."""

        async def confirmations() -> int | None:
            verbose = getattr(src, "get_transaction_verbose", None)
            if not callable(verbose):
                return None
            try:
                info = await verbose(txid)
                # The reply must NAME the transaction asked about: a report of some other transaction's
                # confirmations is not a report of this one (every shipped mainnet operator's reply carries
                # a `txid` equal to the one requested, measured 2026-10-01). Hex, compared ignoring case.
                if not isinstance(info, dict) or not _names_txid(info.get("txid"), txid):
                    return None
                confs = finite_int(info.get("confirmations", 0) or 0)
                return confs if confs > 0 or (zero_counts and confs == 0) else None
            except Exception:
                logger.debug("depth source %d gave no confirmations", index, exc_info=True)
                return None

        async def from_tip() -> int | None:
            tip = getattr(src, "get_tip_height", None)
            if not callable(tip):
                return None
            try:
                t = finite_int(await tip())
                return t if t >= height else None
            except Exception:
                logger.debug("depth source %d gave no tip height", index, exc_info=True)
                return None

        return await confirmations(), (await from_tip() if with_tip else None)

    async def covenant_unspent_incl_mempool(self, outpoint: str) -> bool | None:
        """Mempool-AWARE liveness of a covenant outpoint — the complement to
        ``find_covenant_utxo``'s mempool-BLIND scantxoutset scan.

        ``True`` = unspent considering the mempool; ``False`` = spent (confirmed OR by a
        PENDING mempool tx); ``None`` = the client cannot answer (the caller keeps its own
        idempotency guard). With a client that answers, the autonomous claim executor treats a
        covenant already spent IN THE MEMPOOL as claimed, which stops the per-tick re-carve
        without a durable cross-restart store.

        It delegates to an optional client method, ``txout_unspent_incl_mempool(txid, vout)``.
        No client shipped in pyrxd implements it (``ElectrumXClient`` does not), so with those
        clients this returns ``None`` and the caller's other guards (the SeenStore, the
        mempool-blind covenant scan) are all there is.
        """
        fn = getattr(self._client, "txout_unspent_incl_mempool", None)
        if not callable(fn):
            return None
        txid, vout = _split_outpoint(outpoint)
        return bool(await fn(txid, vout))

    async def covenant_spend_answers(
        self, spk: bytes, outpoint: str, *, known_spender: str | None = None
    ) -> tuple[tuple[CovenantSpendAnswer, ...], tuple[str, ...]]:
        """What each configured source says spent the covenant ``outpoint`` (#850 PR 11), and the
        sources that could not say.

        Every source with the reads this needs is asked ON ITS OWN (``client``, ``proof_client`` and
        each ``depth_sources`` reader, a client over several operators' URLs once per operator, as
        :meth:`depth_reports` does): its history of the covenant scriptPubKey, then each transaction
        in it, parsed from bytes that hash to the txid asked for, for an input that spends
        ``outpoint``. So no source picks the transaction another one is asked about. A source that
        finds no spender must also hold ``outpoint`` in its UTXO set, or it has answered nothing.
        Returns ``(answers, failed)``: ``failed`` names each source that errored, timed out or could
        not account for the outpoint. Nothing here is judged; see
        :meth:`RadiantCovenantLeg.covenant_spend`.

        Anyone can pay the covenant's public script, so a history longer than
        :data:`MAX_COVENANT_HISTORY` is not fetched. A source in that case still answers, as
        ``unread`` (dissent, not absence: a source that trims its history must not decide alone
        while the honest ones fall silent), unless *known_spender* (the record's own refund, a txid
        no source nominated) is in its history: then only that transaction is checked, and if it
        spends the outpoint no other transaction can."""
        asked: list[tuple[int, Any]] = []
        made: list[Any] = []
        for index, src in enumerate(self._distinct_sources()):
            if not all(callable(getattr(src, m, None)) for m in _SPEND_READS):
                continue
            if self._splits(src):
                parts = tuple(src.per_source_clients())
                made.extend(parts)
                asked.extend((index, part) for part in parts)
            else:
                asked.append((index, src))

        async def one(index: int, src: Any) -> CovenantSpendAnswer | str:
            label = self._operator_label(index, src)
            try:
                return await asyncio.wait_for(
                    self._spender_from_one(label, src, bytes(spk), outpoint, known_spender),
                    self._depth_timeout_s,
                )
            except Exception as exc:  # a timeout, an error or an answer that does not add up
                logger.debug("covenant spend source %s gave no answer: %s", label, exc)
                return label

        try:
            results = await asyncio.gather(*(one(index, src) for index, src in asked))
        finally:
            for part in made:
                with contextlib.suppress(Exception):
                    await part.close()
        answers = tuple(r for r in results if isinstance(r, CovenantSpendAnswer))
        failed = tuple(r for r in results if isinstance(r, str))
        return answers, failed

    @staticmethod
    async def _spender_from_one(
        label: str, src: Any, spk: bytes, outpoint: str, known_spender: str | None = None
    ) -> CovenantSpendAnswer:
        """One source's answer for :meth:`covenant_spend_answers`, or an exception."""
        import hashlib

        from pyrxd.hash import hash256
        from pyrxd.transaction.transaction import Transaction

        funding_txid, vout = _split_outpoint(outpoint)
        funding_txid = funding_txid.lower()
        register = getattr(src, "register_spk", None)
        if callable(register):
            register(spk)
        script_hash = hashlib.sha256(spk).digest()[::-1]
        history = [str(h["tx_hash"]).lower() for h in await src.get_history(script_hash)]
        if funding_txid not in history:
            raise NetworkError("the covenant's funding transaction is not in this source's history of its script")
        candidates = [t for t in dict.fromkeys(history) if t != funding_txid]
        unread: str | None = None
        if len(candidates) > MAX_COVENANT_HISTORY:
            # Anyone can pay a covenant's public script; past this many the read does not fetch them.
            # It checks the record's own refund if the source lists it, and otherwise answers unread.
            unread = (
                f"its history of the covenant script holds {len(candidates)} other transactions, more than the "
                f"{MAX_COVENANT_HISTORY} read"
            )
            if not known_spender or known_spender.lower() not in candidates:
                return CovenantSpendAnswer(source=label, spender_txid=None, raw_tx=None, depth=0, unread=unread)
            candidates = [known_spender.lower()]

        async def spends(txid: str) -> bytes | None:
            raw = bytes(await src.get_transaction(txid))
            if hash256(raw)[::-1].hex() != txid:
                raise NetworkError(f"the source served bytes for {txid} that do not hash to it")
            tx = Transaction.from_hex(raw)
            if tx is None:
                raise NetworkError(f"the source served bytes for {txid} that do not parse")
            hit = any(str(i.source_txid).lower() == funding_txid and i.source_output_index == vout for i in tx.inputs)
            return raw if hit else None

        spenders: list[tuple[str, bytes]] = []
        known = known_spender.lower() if known_spender else None
        if known is not None and known in candidates:
            # The record's own refund first: if it spends the outpoint here, no other transaction in
            # this source's view can, so the rest of the history need not be fetched (review A-2).
            raw = await spends(known)
            candidates = [] if raw is not None else [t for t in candidates if t != known]
            if raw is not None:
                spenders.append((known, raw))
        if candidates:
            raws = await asyncio.gather(*(spends(t) for t in candidates))
            spenders.extend((t, r) for t, r in zip(candidates, raws) if r is not None)
        if len(spenders) > 1:
            raise NetworkError(f"two transactions in this source's history spend {outpoint}")
        if not spenders and unread is not None:
            # The record's refund does not spend the outpoint here, and the rest was not read.
            return CovenantSpendAnswer(source=label, spender_txid=None, raw_tx=None, depth=0, unread=unread)
        if not spenders:
            utxos = await src.get_utxos(script_hash)
            if any(f"{str(u.tx_hash).lower()}:{u.tx_pos}" == f"{funding_txid}:{vout}" for u in utxos):
                return CovenantSpendAnswer(source=label, spender_txid=None, raw_tx=None, depth=0)
            raise NetworkError(f"{outpoint} is not in this source's UTXO set, and it names no spender")
        txid, raw = spenders[0]
        info = await src.get_transaction_verbose(txid)
        if not isinstance(info, dict) or not _names_txid(info.get("txid"), txid):
            raise NetworkError(f"the source's verbose reply does not name {txid}")
        depth = finite_int(info.get("confirmations", 0) or 0)
        return CovenantSpendAnswer(source=label, spender_txid=txid, raw_tx=raw, depth=max(0, depth))


#: The reads :meth:`RadiantChainIO.covenant_spend_answers` needs of a source.
_SPEND_READS = ("get_history", "get_transaction", "get_transaction_verbose", "get_utxos")

#: How many other transactions in a covenant script's history the spend read fetches before it gives
#: up (CHOSEN: an honest covenant has one, its spender; the rest are payments anyone can make).
MAX_COVENANT_HISTORY = 64


@dataclass(frozen=True)
class CovenantSpendAnswer:
    """One source's answer about a covenant outpoint (:meth:`RadiantChainIO.covenant_spend_answers`):
    the transaction that spends it and that transaction's verified bytes, or ``None`` with the
    outpoint still in the source's UTXO set. ``depth`` is the confirmations the source reports for the
    spender (0 in its mempool). ``unread`` says why a source could not read its history."""

    source: str
    spender_txid: str | None
    raw_tx: bytes | None
    depth: int
    #: Why this source's history was not read (too long to fetch); such an answer decides nothing
    #: and blocks every other answer from deciding.
    unread: str | None = None


class CovenantSpendKind(Enum):
    """What spent a swap's Radiant covenant (#850 PR 11), by the leaf the spend took."""

    #: Every answering source holds the outpoint unspent.
    UNSPENT = "unspent"
    #: The CSV refund leaf: no preimage, the single output pays the maker's holder script.
    REFUNDED = "refunded"
    #: The claim leaf: the scriptSig opens ``H``, the single output pays the taker's holder script.
    CLAIMED = "claimed"
    #: No source answered, the sources disagree, or the spender is neither leaf.
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class CovenantSpend:
    """:meth:`RadiantCovenantLeg.covenant_spend`'s answer. Read only; the coordinator decides.

    ``depth`` is the depth a quorum of identified operators vouch for
    (:func:`pyrxd.network.quorum_depth.depth_vouched_by_quorum` at
    the larger of :data:`~pyrxd.gravity.funding_spv.MIN_REPORTING_OPERATORS` and ``n // 2 + 1`` of the ``n``
    identified operators asked, one depth per operator, the least it reports), so operators that
    over-report, through however many hosts, cannot bury the spend unless they are a majority of those
    asked, and, among three or more operators, one that under-reports cannot hold it down; with one
    operator asked it is the least any source reports, and with two or more asked but fewer than that
    majority answering the spend is never ``buried``. ``disputed`` is a spend not buried at that depth
    that some source reports buried, the reports differing by more than the burial or too few operators
    answering: the caller must not wait that out in silence. ``operators`` counts the distinct identified operators among the answering sources
    (:func:`pyrxd.gravity.funding_spv.counted_operators`); ``failed`` names the sources that gave no
    answer."""

    kind: CovenantSpendKind
    reason: str
    txid: str | None = None
    depth: int | None = None
    buried: bool = False
    sources: tuple[str, ...] = ()
    operators: int = 0
    failed: tuple[str, ...] = ()
    disputed: bool = False


def _covenant_leaf(cov: HtlcCovenant, raw: bytes, outpoint: str) -> tuple[CovenantSpendKind, str]:
    """Which leaf of *cov* the transaction *raw* spends *outpoint* by, from its own bytes."""
    import hashlib

    from pyrxd.transaction.transaction import Transaction

    tx = Transaction.from_hex(raw)
    funding_txid, vout = _split_outpoint(outpoint)
    if tx is None or not tx.outputs:
        return CovenantSpendKind.UNKNOWN, "its bytes do not parse"
    spending = [
        i for i in tx.inputs if str(i.source_txid).lower() == funding_txid.lower() and i.source_output_index == vout
    ]
    if len(spending) != 1:
        return CovenantSpendKind.UNKNOWN, "it does not spend the covenant exactly once"
    script_sig = spending[0].unlocking_script.serialize() if spending[0].unlocking_script else b""
    out0 = tx.outputs[0].locking_script.serialize()
    if script_sig == _REFUND_SCRIPT_SIG and out0 == cov.maker_holder_script:
        return CovenantSpendKind.REFUNDED, "the CSV refund leaf, paying the maker"
    if (
        len(script_sig) == 34
        and script_sig[0] == 0x20
        and script_sig[-1:] == _CLAIM_SELECTOR_BYTE
        and hashlib.sha256(script_sig[1:33]).digest() == cov.hashlock
        and out0 == cov.taker_holder_script
    ):
        return CovenantSpendKind.CLAIMED, "the claim leaf, opening H and paying the taker"
    return CovenantSpendKind.UNKNOWN, "a spend that matches neither leaf of the covenant the terms build"


#: The refund leaf's whole scriptSig (``build_htlc_refund_tx``: its selector alone), and the claim
#: leaf's selector, last after the 32-byte preimage push (``build_htlc_claim_tx``). The builders' own.
_REFUND_SCRIPT_SIG = _REFUND_SELECTOR
_CLAIM_SELECTOR_BYTE = _CLAIM_SELECTOR


class _AlreadyKnown(Exception):
    """Internal sentinel: a broadcast hit an already-known tx (idempotent success)."""


# --------------------------------------------------------------------------- ref adapter


class RxinDexerRefAdapter:
    """Resolve a genesis ref to a :class:`ResolvedRef` via RXinDexer ``glyph.get_token``.

    Implements the ``RefAuthenticityIndexer`` protocol the pre-lock gate awaits.
    Maps the indexer's token dict to the inspectable fields the gate binds:

    * **genesis_outpoint** — from the token's ``ref_outpoint`` (``txid:vout``),
      re-encoded to the 36-byte wire ref so it compares equal to the advertised
      ``genesis_ref``. (``glyph.get_token`` only returns genuinely-minted Glyph
      tokens, so a resolvable token IS a ``gly`` reveal — see ``has_gly_marker``.)
    * **has_gly_marker** — ``True`` whenever the indexer returned a token dict for
      the ref (the indexer only indexes real ``gly`` envelopes). A bare wallet-UTXO
      singleton (the R1 forgery) resolves to ``None`` and the gate fails closed.
    * **payload_hash** — from ``payload_hash`` (bytes), or ``b""`` if absent.
    * **confirmations** — read separately from the genesis tx via ``chain_io``
      (``glyph.get_token`` does not carry confs).

    NOTE (T7 plan D3): a single indexer is a SPOF, and decoding a token dict is NOT
    SPV authenticity (no Merkle/header binding). For the regtest milestone the local
    node is ground truth; SPV-bound / multi-source cross-checking is the audit-gated
    track. This adapter is the single-indexer regtest backend.
    """

    def __init__(self, indexer: Any, chain_io: RadiantChainIO) -> None:
        if not hasattr(indexer, "glyph_get_token"):
            raise ValidationError("indexer must provide glyph_get_token()")
        if not isinstance(chain_io, RadiantChainIO):
            raise ValidationError("chain_io must be a RadiantChainIO")
        self._indexer = indexer
        self._chain_io = chain_io

    async def resolve_ref(self, genesis_ref: bytes) -> ResolvedRef | None:
        ref = GlyphRef.from_bytes(bytes(genesis_ref))  # raises on malformed -> gate fail-closed
        token = await self._indexer.glyph_get_token(f"{ref.txid}:{ref.vout}")
        if token is None:
            return None  # unknown token -> the gate fails closed (R1 forgery)
        if not isinstance(token, dict):
            raise NetworkError(f"glyph_get_token returned {type(token).__name__}, expected dict|None")

        resolved_outpoint = self._genesis_outpoint(token, ref)
        payload_hash = self._payload_hash(token)
        confs = await self._chain_io.confirmations(ref.txid)
        return ResolvedRef(
            genesis_outpoint=resolved_outpoint,
            has_gly_marker=True,  # glyph.get_token only resolves real gly reveals
            payload_hash=payload_hash,
            confirmations=confs,
        )

    @staticmethod
    def _genesis_outpoint(token: dict[str, Any], queried: GlyphRef) -> bytes:
        """Re-encode the token's reported genesis outpoint to the 36-byte wire ref.

        RXinDexer's ``glyph.get_token`` reports the genesis outpoint under
        ``glyph_id`` (``txid:vout``), alongside ``txid``+``vout`` and an
        ``is_reveal`` flag (verified against a live regtest RXinDexer 2026-06-01:
        a genuine reveal resolves with ``glyph_id == queried`` and
        ``is_reveal=True``; the commit outpoint and bare wallet UTXOs resolve to
        ``None``). We also accept the legacy ``ref_outpoint`` / ``ref_txid`` +
        ``ref_vout`` field names as fallbacks for other indexer builds.

        The token must be a genesis REVEAL for the outpoint to be a genesis: a
        transfer UTXO would report the genesis under ``glyph_id`` but is itself a
        different outpoint than ``queried``, so the gate's
        ``genesis_outpoint == advertised_ref`` binding would (correctly) reject it.
        If the indexer reports no resolvable outpoint, we return a value that will
        NOT equal the advertised ref, so the binding fails closed.
        """
        # RXinDexer native: glyph_id == "txid:vout" of the genesis reveal.
        glyph_id = token.get("glyph_id")
        if isinstance(glyph_id, str) and glyph_id.count(":") == 1:
            gid_txid, vout_s = glyph_id.split(":")
            try:
                return GlyphRef(txid=Txid(gid_txid.lower()), vout=int(vout_s)).to_bytes()
            except (ValidationError, ValueError):
                return b"\x00" * 36
        # RXinDexer native: separate txid + vout fields.
        txid = token.get("txid")
        vout = token.get("vout")
        if isinstance(txid, str) and isinstance(vout, int) and not isinstance(vout, bool):
            try:
                return GlyphRef(txid=Txid(txid.lower()), vout=vout).to_bytes()
            except (ValidationError, ValueError):
                return b"\x00" * 36
        # Legacy/alternate indexer field names.
        outpoint = token.get("ref_outpoint")
        if isinstance(outpoint, str) and outpoint.count(":") == 1:
            op_txid, vout_s = outpoint.split(":")
            try:
                return GlyphRef(txid=Txid(op_txid.lower()), vout=int(vout_s)).to_bytes()
            except (ValidationError, ValueError):
                return b"\x00" * 36
        rtxid = token.get("ref_txid")
        rvout = token.get("ref_vout")
        if isinstance(rtxid, str) and isinstance(rvout, int) and not isinstance(rvout, bool):
            try:
                return GlyphRef(txid=Txid(rtxid.lower()), vout=rvout).to_bytes()
            except (ValidationError, ValueError):
                return b"\x00" * 36
        # No outpoint reported -> cannot confirm it equals the advertised ref.
        return b"\x00" * 36

    @staticmethod
    def _payload_hash(token: dict[str, Any]) -> bytes:
        ph = token.get("payload_hash")
        if isinstance(ph, str):
            try:
                return bytes.fromhex(ph)
            except ValueError:
                return b""
        if isinstance(ph, (bytes, bytearray)):
            return bytes(ph)
        return b""


# --------------------------------------------------------------------------- fee source


@runtime_checkable
class FeeUtxoSource(Protocol):
    """Supplies a plain-RXD fee UTXO (+ its WIF) for a covenant spend."""

    def next_fee_input(self) -> FeeInput:  # pragma: no cover - Protocol
        ...


# --------------------------------------------------------------------------- the leg


class RadiantCovenantLeg:
    """The concrete Radiant ``radiant_leg`` (HTLC covenant claim/refund).

    Parameters
    ----------
    network:
        Radiant network tag. The coordinator reads it to decide whether the swap is
        value-bearing; the leg itself constructs on any tag.
    taker_pkh / maker_pkh:
        The taker (claim) and maker (refund) Radiant holder pubkey-hashes. The
        covenant binds ``hash256(holder(pkh))``; these must reproduce the terms'
        ``taker_dest_hash``/``maker_dest_hash`` (asserted in
        :meth:`expected_covenant_scriptpubkey`).
    chain_io:
        A :class:`RadiantChainIO` (broadcast + confirmations + UTXO value).
    fee_source:
        A :class:`FeeUtxoSource` supplying the fee input for each spend.
    min_confirmations:
        Confirmations required before the funded covenant value is trusted.
    audit_cleared:
        Accepted for backward compatibility and has no effect: it feeds
        :func:`pyrxd.btc_wallet.htlc_leg.require_audit_cleared`, a no-op since 0.9.0.
    fee_policy:
        The :class:`~pyrxd.gravity.fee_policy.DeadlineFeePolicy` the pre-broadcast
        affordability gate enforces. Defaults to the reference node's advertised
        0.10 RXD/kB effective relay rate; pass an explicit policy when the node this
        leg broadcasts to advertises a different ``effective_minrelaytxfee``.
    """

    def __init__(
        self,
        *,
        network: str,
        taker_pkh: bytes,
        maker_pkh: bytes,
        chain_io: RadiantChainIO,
        fee_source: FeeUtxoSource,
        min_confirmations: int = 1,
        audit_cleared: bool = False,
        fee_policy: DeadlineFeePolicy | None = None,
    ) -> None:
        require_audit_cleared(network, audit_cleared=audit_cleared)
        if not isinstance(chain_io, RadiantChainIO):
            raise ValidationError("chain_io must be a RadiantChainIO")
        if not isinstance(fee_source, FeeUtxoSource):
            raise ValidationError("fee_source must implement next_fee_input()")
        if not isinstance(min_confirmations, int) or isinstance(min_confirmations, bool) or min_confirmations < 0:
            raise ValidationError("min_confirmations must be a non-negative int")
        if fee_policy is not None and not isinstance(fee_policy, DeadlineFeePolicy):
            raise ValidationError("fee_policy must be a DeadlineFeePolicy or None")
        self.fee_policy = fee_policy or DEFAULT_RADIANT_DEADLINE_FEE_POLICY
        self.network = network
        self.taker_pkh = bytes(Hex20(taker_pkh))
        self.maker_pkh = bytes(Hex20(maker_pkh))
        self.chain_io = chain_io
        self.fee_source = fee_source
        self.min_confirmations = min_confirmations

    # -- covenant construction (binds the leg's pkhs to the terms) ----------
    def _build_covenant(self, terms: NegotiatedTerms) -> HtlcCovenant:
        if not isinstance(terms, NegotiatedTerms):
            raise ValidationError("terms must be a NegotiatedTerms")
        # F-002 (belt-and-suspenders; NegotiatedTerms already enforces this): the
        # covenant CSV operand is a BIP68 BLOCK count with no SECONDS path on this
        # leg, so terms.t_rxd.value is used raw as refund_csv. Refuse a non-BLOCKS
        # t_rxd fail-closed rather than silently coercing it.
        if terms.t_rxd.unit is not TimeUnit.BLOCKS:
            raise ValidationError("Radiant leg requires a BLOCKS t_rxd (no SECONDS CSV encoding); fail-closed")
        variant = terms.asset_variant
        if variant == "rxd":
            cov = build_htlc_covenant_rxd(
                amount=terms.radiant_amount,
                taker_pkh=self.taker_pkh,
                maker_pkh=self.maker_pkh,
                hashlock=terms.hashlock,
                refund_csv=terms.t_rxd.value,
            )
        else:
            ref = GlyphRef.from_bytes(terms.genesis_ref)
            if variant == "ft":
                cov = build_htlc_covenant_ft(
                    genesis_txid=ref.txid,
                    genesis_vout=ref.vout,
                    amount=terms.radiant_amount,
                    taker_pkh=self.taker_pkh,
                    maker_pkh=self.maker_pkh,
                    hashlock=terms.hashlock,
                    refund_csv=terms.t_rxd.value,
                )
            elif variant == "nft":
                cov = build_htlc_covenant_nft(
                    genesis_txid=ref.txid,
                    genesis_vout=ref.vout,
                    nft_carrier_value=terms.radiant_amount,
                    taker_pkh=self.taker_pkh,
                    maker_pkh=self.maker_pkh,
                    hashlock=terms.hashlock,
                    refund_csv=terms.t_rxd.value,
                )
            else:  # pragma: no cover - NegotiatedTerms already constrains the variant
                raise ValidationError(f"unsupported asset_variant {variant!r}")

        # Bind the leg's configured pkhs to what the terms committed: the covenant's
        # hash256(holder) MUST equal the negotiated dest hashes, else the leg is
        # configured for the wrong party/keys — fail closed before any spend.
        if cov.expected_taker_hash != terms.taker_dest_hash:
            raise ValidationError("covenant taker hash != terms.taker_dest_hash (wrong taker pkh?); fail-closed")
        if cov.expected_maker_hash != terms.maker_dest_hash:
            raise ValidationError("covenant maker hash != terms.maker_dest_hash (wrong maker pkh?); fail-closed")
        return cov

    async def expected_covenant_scriptpubkey(self, terms: NegotiatedTerms) -> bytes:
        """The covenant SPK the on-chain lock must equal (built from the terms)."""
        return self._build_covenant(terms).funded_spk

    async def covenant_outpoint(self, terms: NegotiatedTerms) -> str:
        """Locate the funded covenant UTXO ``txid:vout`` by scanning its SPK's UTXO set.

        The maker locks the asset into the covenant SPK (a pure function of the
        terms); the leg finds that single funded UTXO on-chain via ElectrumX. The
        carrier value is bound to ``terms.radiant_amount`` so a mis-funded covenant
        fails closed.
        """
        cov = self._build_covenant(terms)
        outpoint, _value, _height = await self.chain_io.find_covenant_utxo(
            cov.funded_spk,
            # Well-typed and correct for every variant. On Radiant an FT's quantity IS its
            # output's photon value (1 photon = 1 token unit), so matching `radiant_amount`
            # against the UTXO's native value is right for rxd, nft AND ft. #505 asserted
            # otherwise; see security/units.py for why that was wrong and how the type model
            # briefly manufactured evidence for it.
            expected_value=terms.radiant_amount,
        )
        return outpoint

    async def verify_maker_asset_funded(
        self, terms: NegotiatedTerms, *, min_confirmations: int | None = None
    ) -> tuple[str, int, int]:
        """A SERVER-REPORTED pre-check and locator of the maker's covenant funding — NOT the taker gate.

        Returns ``(outpoint, value_photons, confirmations)`` as ONE server reports them
        (``listunspent`` and verbose ``confirmations``: no merkle proof, no header), and RAISES on
        anything short of the checks below. A server that invents the covenant satisfies it, so
        passing it proves nothing a lying server cannot fake. The taker gate is
        :meth:`pyrxd.gravity.swap_coordinator.SwapCoordinator.taker_verify_asset_funding`, which
        PROVES the funding from :meth:`maker_funding_evidence` with
        :func:`pyrxd.gravity.funding_spv.verify_maker_funding` and no longer calls this. Its
        production caller is the coordinator's ``_covenant_elapsed_blocks``, the post-confirm
        ordering recheck's read of the covenant's depth — a measurement there, not a gate.

        The rule it was written for: ``docs/htlc-handshake-wire-format.md`` HZ-1 — *"a taker MUST NOT
        fund the counter leg until it has confirmed the maker's asset lock on chain, at the agreed
        scriptPubKey, for the agreed value, at a depth the taker chose."* Nothing else in the
        handshake gives the taker that. The BTC claim leaf is ``<H> … <makerClaimPk> OP_CHECKSIG``
        with no precondition that the asset was ever locked, and the maker holds both ``p`` and the
        claim key from the moment it publishes the envelope. So a maker that locks NOTHING and
        simply waits can sweep the taker's HTLC the instant it appears: the taker's loss is the
        full ``btc_sats``, and the FSM's nominal "taker locks first" ordering is bookkeeping, not
        a safety guarantee.

        What is checked, all fail-closed:

        1. the covenant scriptPubKey is **re-derived here from the taker's own ``terms``**
           (:meth:`_build_covenant` — amount, H, ``t_rxd`` CSV, both dest hashes, the asset REF),
           never taken from anything the maker advertises;
        2. that exact SPK holds a funded UTXO, and its ON-CHAIN value equals
           ``terms.radiant_amount`` — an unfunded SPK and a mis-valued one raise; SEVERAL matches do
           not (the earliest-confirmed is selected: :meth:`RadiantChainIO.find_covenant_utxo`);
        3. the funding is buried ``min_confirmations`` deep. "Funded" alone is NOT enough:
           ElectrumX ``listunspent`` includes MEMPOOL outputs, so a maker can fund with a
           replaceable transaction, wait for the taker's lock, then double-spend the funding away
           — it still claims the counter leg with ``p`` while the vanished covenant leaves the
           taker nothing to claim. ``None`` uses this leg's configured ``min_confirmations``; the
           coordinator passes the policy's RXD burial depth for a real-value swap.
        """
        cov = self._build_covenant(terms)
        required = self.min_confirmations if min_confirmations is None else int(min_confirmations)
        if not isinstance(required, int) or isinstance(required, bool) or required < 0:
            raise ValidationError("min_confirmations must be a non-negative int or None")
        outpoint, value, _height = await self.chain_io.find_covenant_utxo(
            cov.funded_spk,
            # Well-typed and correct for every variant. On Radiant an FT's quantity IS its
            # output's photon value (1 photon = 1 token unit), so matching `radiant_amount`
            # against the UTXO's native value is right for rxd, nft AND ft. #505 asserted
            # otherwise; see security/units.py for why that was wrong and how the type model
            # briefly manufactured evidence for it.
            expected_value=terms.radiant_amount,
        )
        confs = await self.chain_io.confirmations(outpoint.split(":")[0])
        if not isinstance(confs, int) or isinstance(confs, bool) or confs < 0:
            raise NetworkError("confirmations reader returned a non-negative-int depth; fail-closed")
        if confs < required:
            raise NetworkError(
                f"the maker's Radiant covenant funding {outpoint} has {confs} confirmation(s) < the required "
                f"{required}: a shallow/mempool funding is reorgable and can be double-spent away after the "
                "counter leg is locked. Wait for it to bury, then retry."
            )
        return outpoint, int(value), confs

    async def maker_funding_evidence(
        self,
        terms: NegotiatedTerms,
        *,
        header_ranges: Any,
        min_confirmations: int | None = None,
    ) -> MakerFundingEvidence:
        """TAKER-side: fetch the evidence the coordinator PROVES the maker's covenant funding from.

        The swap taker gate (``SwapCoordinator.taker_verify_asset_funding``) calls this and runs
        :func:`pyrxd.gravity.funding_spv.verify_maker_funding` on what it returns; nothing is
        judged here. The covenant scriptPubKey is re-derived from the taker's own ``terms``, and
        its ``listunspent`` entry is used only to LOCATE the outpoint and the height the server
        names for it — the script and value the coordinator accepts are read from the funding
        transaction's own raw bytes, and the height is proved or refused. The same read is what
        still stands behind "the output is unspent", which SPV cannot show.

        *header_ranges* is a callable ``height -> ((start, count), ...)``: the coordinator decides
        what to fetch once the height is known. *min_confirmations*, when given, is the depth the
        coordinator already knows it will require; a server that itself reports less is refused
        here before thousands of headers are fetched. That refusal is the only use of the reported
        depth on this path: a server over-reporting it gains nothing, because the proof decides.
        """
        cov = self._build_covenant(terms)
        outpoint, _listed_value, height = await self.chain_io.find_covenant_utxo(
            cov.funded_spk, expected_value=terms.radiant_amount
        )
        if int(height) <= 0:
            raise NetworkError(
                f"the maker's covenant funding {outpoint} is not yet mined (the server lists it unconfirmed); "
                "wait for it to confirm, then retry"
            )
        if min_confirmations is not None:
            reported = await self.chain_io.confirmations(outpoint.split(":")[0])
            if reported < int(min_confirmations):
                raise NetworkError(
                    f"the maker's Radiant covenant funding {outpoint} has {reported} confirmation(s) by the server's "
                    f"own count, below the {int(min_confirmations)} this swap requires before it is even proved. "
                    "Wait for it to bury, then retry."
                )
        return await self.chain_io.funding_evidence(outpoint, int(height), header_ranges=header_ranges(int(height)))

    def configured_depth_operators(self) -> tuple[str, ...]:
        """The operator groups this leg asks for the maker's funding depth
        (:meth:`RadiantChainIO.configured_depth_operators`): what the coordinator checks, before
        anyone locks, against the taker gate's two-operator rule above dust."""
        return self.chain_io.configured_depth_operators()

    # -- spends -------------------------------------------------------------
    async def _resolve_covenant(self, record: SwapRecord) -> tuple[HtlcCovenant, str, int, int]:
        """Build the covenant, locate its funded UTXO, conf-gate it, return value + depth.

        Reads the on-chain value (never a self-report) and rejects a covenant
        shallower than ``min_confirmations`` so a reorg cannot un-fund it mid-spend.
        The confirmation depth is returned alongside because the claim path needs it
        to compute blocks-to-deadline (the covenant's CSV refund branch opens at
        ``confirmations >= refund_csv``) — re-reading it would be a second network
        round-trip for a number we already have.
        """
        cov = self._build_covenant(record.terms)
        # Pin to the outpoint recorded when the covenant was revalidated. Re-deriving it by scan
        # would let anyone brick this spend by paying the covenant SPK a second time.
        outpoint, value, _height = await self.chain_io.find_covenant_utxo(
            cov.funded_spk,
            # Well-typed and correct for every variant — an FT amount IS a photon value on
            # Radiant. See security/units.py; #505 asserted the opposite and was wrong.
            expected_value=record.terms.radiant_amount,
            pin_outpoint=record.radiant_covenant_outpoint,
        )
        txid = outpoint.split(":")[0]
        confs = await self.chain_io.confirmations(txid)
        if confs < self.min_confirmations:
            raise NetworkError(
                f"covenant has {confs} confirmations < required {self.min_confirmations}; not yet spendable"
            )
        if (
            value <= 0
        ):  # pragma: no cover - defense-in-depth; find_covenant_utxo already pins value>0 via expected_value
            raise NetworkError("covenant output value is non-positive; fail-closed")
        return cov, outpoint, value, confs

    @contextlib.contextmanager
    def _unspent_on_failure(self, fee: FeeInput) -> Iterator[None]:
        """Report a dispensed fee input back to the source when the spend never gets built.

        The fee input must be dispensed BEFORE the transaction can be built (its value and
        script are inputs to the build), and the build can refuse: ``build_htlc_*_tx`` and
        :meth:`_assert_affordable` both raise :class:`InsufficientFundsError` when the
        dispensed input cannot clear the node's relay floor. Nothing reaches a node on that
        path and no fee is paid — but the source had already committed the input and charged
        its cumulative cap, so a run of refusals ate the operator's budget and left a funded
        pool that could no longer dispense the one input large enough to work (audit B3).

        Everything inside this block is strictly pre-broadcast, so a raise here provably means
        the input was never spent. The broadcast itself is deliberately OUTSIDE the block: once
        bytes are handed to a node the input may well be spent, and crediting it back then
        would under-count real spend against the cap.

        The report is duck-typed and optional — a plain ``FeeUtxoSource`` (only
        ``next_fee_input``) keeps working unchanged, it just does not get the credit.
        """
        try:
            yield
        except BaseException:
            release = getattr(self.fee_source, "release_unspent", None)
            if callable(release):
                try:
                    release(fee)
                except Exception:
                    logger.warning(
                        "could not return the unspent fee input %s:%s to the pool after a refused build",
                        fee.txid,
                        fee.vout,
                    )
            raise

    def _assert_affordable(self, tx: Any, fee: FeeInput, *, blocks_to_deadline: int | None, kind: str) -> None:
        """PRE-BROADCAST affordability gate (gap-closure A1) — refuse, and PAGE, rather
        than emit a time-critical spend that cannot be repaired.

        Radiant has no RBF and no CPFP (see :mod:`pyrxd.gravity.fee_policy`), so a
        transaction broadcast below the effective relay floor is not merely slow — it is
        unfixable, and it squats on its own inputs until mempool expiry (8h). If the
        deadline falls inside that window the asset is simply lost to the counterparty's
        refund. Failing loudly here is strictly better than that outcome.

        Sized against ``len(tx.serialize())`` — the exact wire bytes, not an estimate.
        The whole fee input is the miner fee (single-output covenant, no change).
        """
        try:
            target = assert_fee_covers(
                fee_value=fee.value,
                size_bytes=len(tx.serialize()),
                policy=self.fee_policy,
                blocks_to_deadline=blocks_to_deadline,
                what=f"HTLC covenant {kind} (pre-broadcast gate)",
            )
            # Above the node's floor but below the urgency TARGET: broadcast anyway (the
            # node accepts it, and refusing would hand the asset to the counterparty's
            # refund) but page — the operator should fund a larger pool before the next
            # deadline-critical spend.
            if fee.value < target:
                logger.warning(
                    "Radiant covenant %s on %s clears the relay floor but is below the "
                    "urgency target (%d < %d photons, blocks_to_deadline=%s) — broadcasting, "
                    "but inclusion may be slow; fund a larger fee input",
                    kind,
                    self.network,
                    fee.value,
                    target,
                    blocks_to_deadline,
                )
        except InsufficientFundsError as exc:
            # PAGE: an operator has to fund a larger fee input before this spend can go
            # out, and on the claim path the clock to the counterparty's refund is running.
            logger.error(
                "REFUSING to broadcast the Radiant covenant %s on %s: %s (blocks_to_deadline=%s)",
                kind,
                self.network,
                exc,
                blocks_to_deadline,
            )
            raise

    async def claim_asset(self, record: SwapRecord, preimage: bytes) -> str:
        """Build + broadcast the TAKER's claim spend (reveals ``p``). Returns the txid.

        Fee-sized against the DEADLINE: the maker's CSV refund branch opens once the
        covenant is ``t_rxd`` confirmations deep, so ``t_rxd - confirmations`` is the
        number of Radiant blocks in which this claim must be *mined*, not merely
        broadcast. The pre-broadcast gate refuses (and pages) if the dispensed fee input
        cannot meet that requirement — there is no post-broadcast remedy on Radiant.

        Whatever the broadcast raises, a cancellation included, carries ``unlisted_claim``: the
        claim's bytes if it was built while the covenant was not shown unspent
        (:class:`UnlistedOutpoint`), else None; then also ``unlisted_note``, that outpoint's note. A
        :class:`SecondOpinionTxid` it returns carries the same.
        """
        if not isinstance(record, SwapRecord):
            raise ValidationError("record must be a SwapRecord")
        cov, outpoint, carrier, confs = await self._resolve_covenant(record)
        # The covenant CSV is a BIP68 BLOCK count (_build_covenant refuses any other
        # unit), so this subtraction is in Radiant blocks. Clamped at 0: a deadline
        # already passed takes the maximum urgency premium, never a negative one.
        blocks_to_deadline = blocks_to_claim_deadline(record.terms.t_rxd.value, confs)
        fee = self.fee_source.next_fee_input()
        with self._unspent_on_failure(fee):
            tx = build_htlc_claim_tx(
                covenant=cov,
                covenant_outpoint=outpoint,
                carrier_value=carrier,
                preimage=bytes(preimage),
                fee=fee,
                fee_policy=self.fee_policy,
            )
            self._assert_affordable(tx, fee, blocks_to_deadline=blocks_to_deadline, kind="claim")
        unlisted_claim = tx.serialize() if isinstance(outpoint, UnlistedOutpoint) else None
        try:
            txid = await self._broadcast(tx)
        except BaseException as exc:
            exc.unlisted_claim = unlisted_claim  # type: ignore[attr-defined]
            if isinstance(outpoint, UnlistedOutpoint):
                exc.unlisted_note = outpoint.note  # type: ignore[attr-defined]
            raise
        if isinstance(txid, SecondOpinionTxid):
            txid.unlisted_claim = unlisted_claim
            if isinstance(outpoint, UnlistedOutpoint):
                txid.unlisted_note = outpoint.note
        return txid

    async def rebroadcast_claim_if_evicted(self, record: SwapRecord, preimage: bytes) -> str | None:
        """Re-broadcast the taker's claim if it has fallen out of the mempool. Returns the new txid,
        or None when nothing needed doing.

        WHY THIS EXISTS. A non-BIP68-final refund is rejected from the mempool
        (Radiant Core ``validation.cpp:724-728``), so the maker CANNOT pre-broadcast and a claim
        already sitting in the mempool at CSV maturity wins the race. The whole safety of the claim
        window therefore rests on the claim STAYING there — and Radiant has no RBF and no CPFP, so
        a claim that is evicted cannot be bumped back in. Mempool expiry is about eight hours.

        The coordinator broadcast the claim and advanced straight to a completed state, so an
        eviction was invisible: the maker's refund became valid at maturity, confirmed, and took
        both legs while the swap's own record said it had finished.

        Single-shot on purpose — no loop, no clock. The caller drives it on whatever tick it
        already has, which keeps this testable and keeps clock ownership where the rest of the
        module puts it.

        Returns None when the covenant is already spent (our claim is in the mempool or mined —
        nothing to do) and when the source ABSTAINS, because an unknown answer must not be treated
        as "evicted" and turned into a duplicate broadcast.
        """
        _cov, outpoint, _carrier, _confs = await self._resolve_covenant(record)
        unspent = await self.chain_io.covenant_unspent_incl_mempool(outpoint)
        if unspent is None:
            _LOG.warning(
                "could not determine whether the covenant %s is still unspent; NOT re-broadcasting "
                "(an unknown answer is not an eviction, and a duplicate broadcast is its own risk)",
                outpoint,
            )
            return None
        if not unspent:
            return None  # spent or in the mempool — the claim is alive
        _LOG.warning(
            "covenant %s is unspent again: the claim has been evicted or reorged out. Re-broadcasting "
            "— with no RBF and no CPFP this is the ONLY way back into the mempool, and the maker's "
            "refund becomes valid at CSV maturity.",
            outpoint,
        )
        return await self.claim_asset(record, preimage)

    async def refund_asset(self, record: SwapRecord) -> str:
        """Build + broadcast the MAKER's CSV refund spend. Returns the txid.

        P3 maturity self-check: the covenant's CSV refund leaf is only spendable once the covenant UTXO
        is buried ``t_rxd`` deep (the BIP68 relative-block timelock the covenant was built with:
        ``refund_csv=t_rxd.value``, mature at ``confirmations >= t_rxd.value``). Refuse a non-final
        refund HERE rather than emit a tx a node rejects — under a deadline-pinning mempool "rely on
        node rejection" is fragile — with an exact "needs N confirmations, has M" message a block-based
        poller retries on. This guards EVERY ``refund_asset`` caller (``mutual_refund``,
        ``maybe_refund_asset_on_maker_stall``) at the leg, complementing the coordinator-side height
        check in ``maybe_refund_asset_on_maker_stall``. (The CLAIM branch has no CSV, so ``claim_asset``
        is intentionally NOT gated this way.)
        """
        if not isinstance(record, SwapRecord):
            raise ValidationError("record must be a SwapRecord")
        cov, outpoint, carrier, _confs = await self._resolve_covenant(record)
        required_csv = record.terms.t_rxd.value
        confs = await self.chain_io.confirmations(outpoint.split(":")[0])
        if confs < required_csv:
            raise NetworkError(
                f"covenant CSV refund is not yet mature: needs {required_csv} confirmations, has {confs} "
                f"({required_csv - confs} block(s) to go) — refusing to broadcast a non-final refund "
                "(P3 maturity self-check); poll and retry at maturity rather than relying on node rejection."
            )
        fee = self.fee_source.next_fee_input()
        with self._unspent_on_failure(fee):
            tx = build_htlc_refund_tx(
                covenant=cov,
                covenant_outpoint=outpoint,
                carrier_value=carrier,
                fee=fee,
                fee_policy=self.fee_policy,
            )
            # blocks_to_deadline=None (the plain relay floor, no urgency premium): unlike the
            # claim, the CSV refund has no closing window. It only becomes broadcastable AT
            # maturity and stays valid indefinitely thereafter. The competing claim branch needs
            # p. That is NOT guaranteed secret here: once the counter leg has been claimed, p is
            # public and the claim branch pays the taker (the F-A race, #850). So the coordinator
            # does not send this refund from a taker's process on an ETH swap (BTC: #850 PR 9a),
            # nor while a claim of the counter leg is seen before t_rxd (D14); a premium would
            # only help this refund beat that claim. The floor itself still binds.
            self._assert_affordable(tx, fee, blocks_to_deadline=None, kind="refund")
        return await self._broadcast(tx)

    async def covenant_spend(self, record: SwapRecord, *, burial_blocks: int) -> CovenantSpend:
        """What spent this swap's covenant, read from every configured source (#850 PR 11).

        The covenant is the one the terms build, at the outpoint the record pins (the outpoint
        :meth:`refund_asset` spends). Each source names the spender from its own history
        (:meth:`RadiantChainIO.covenant_spend_answers`); they must all name the same one, or all hold
        the outpoint unspent, or the answer is ``UNKNOWN``. The spender is classified from its own
        bytes by the leaf it took, never by its txid: the refund leaf's scriptSig is the selector
        ``OP_1`` alone and its single output pays the maker's holder script; the claim leaf's opens
        ``H`` and pays the taker's. Consensus binds each leaf to its output, so a spend that matches
        neither is ``UNKNOWN``. ``buried`` is the depth a majority of the operators asked vouches for at or above *burial_blocks*
        (:class:`CovenantSpend`).
        A source whose history of the covenant script is too long to read
        (:data:`MAX_COVENANT_HISTORY`) makes the answer ``UNKNOWN`` too; the record's own refund
        (``asset_refund_txid``) is still checked at such a source. Never raises for a chain that
        cannot be read: that is ``UNKNOWN`` with the reason."""
        if not isinstance(record, SwapRecord):
            raise ValidationError("record must be a SwapRecord")
        if not isinstance(burial_blocks, int) or isinstance(burial_blocks, bool) or burial_blocks < 1:
            raise ValidationError("burial_blocks must be an int >= 1")
        outpoint = record.radiant_covenant_outpoint
        if outpoint is None:
            return CovenantSpend(CovenantSpendKind.UNKNOWN, "the record pins no covenant outpoint")
        cov = self._build_covenant(record.terms)
        try:
            answers, failed = await self.chain_io.covenant_spend_answers(
                cov.funded_spk, outpoint, known_spender=record.asset_refund_txid
            )
        except Exception as exc:
            return CovenantSpend(CovenantSpendKind.UNKNOWN, f"the covenant could not be read: {exc}")
        if not answers:
            why = f" ({', '.join(failed)} failed)" if failed else " (no source can read a script's history)"
            return CovenantSpend(CovenantSpendKind.UNKNOWN, f"no source answered{why}", failed=failed)
        sources = tuple(a.source for a in answers)
        operators = len(counted_operators(sources))
        unread = [a for a in answers if a.unread is not None]
        if unread:
            said = "; ".join(f"{a.source}: {a.unread}" for a in unread)
            return CovenantSpend(
                CovenantSpendKind.UNKNOWN,
                f"what spent {outpoint} cannot be read from every answering source ({said}); anyone can pay the "
                "covenant's script, so such a source counts against a decision, not as absent",
                sources=sources,
                operators=operators,
                failed=failed,
            )
        named = {a.spender_txid for a in answers}
        if len(named) > 1:
            said = "; ".join(f"{a.source}: {a.spender_txid or 'unspent'}" for a in answers)
            return CovenantSpend(
                CovenantSpendKind.UNKNOWN,
                f"the sources disagree about what spent {outpoint} ({said})",
                sources=sources,
                operators=operators,
                failed=failed,
            )
        txid = named.pop()
        if txid is None:
            return CovenantSpend(
                CovenantSpendKind.UNSPENT,
                f"{outpoint} is unspent at every answering source",
                sources=sources,
                operators=operators,
                failed=failed,
            )
        kind, why = _covenant_leaf(cov, bytes(answers[0].raw_tx or b""), outpoint)
        # One depth per identified operator (the least it reports through any of its hosts); only
        # those vouch, so one operator with two hosts, or unidentified sources, cannot bury a spend.
        # With fewer operators than the quorum the depth is the least any source reports.
        counted = set(counted_operators(sources))
        per_operator: dict[str, int] = {}
        for a in answers:
            if a.source in counted:
                per_operator[a.source] = min(a.depth, per_operator.get(a.source, a.depth))
        # The depth must be vouched for by MIN_REPORTING_OPERATORS AND a majority of the operators asked
        # (answering or failed), as MultiSourceBtcFundingReader.confirmations requires (release review
        # B-1 residual): with the two alone, two colluding operators of five buried a mempool refund
        # three honest ones saw at depth 0. With three operators asked the two rules agree.
        asked = len(counted_operators((*sources, *failed)))
        need = max(MIN_REPORTING_OPERATORS, asked // 2 + 1)
        short = False
        if len(per_operator) >= need:
            depth = depth_vouched_by_quorum(list(per_operator.values()), need)
            said = f"at depth {depth} (vouched by {need} of {asked} operators)"
        elif asked >= MIN_REPORTING_OPERATORS:
            # Two or more operators asked, too few of them answering for a majority: those that answer
            # cannot bury it alone, one included (re-review F1), and the wait is reported
            # (``disputed``) rather than held in silence.
            short = True
            depth = min(a.depth for a in answers)
            said = (
                f"at depth {depth} (least reported; only {len(per_operator)} of {asked} operators answered, "
                f"and a burial needs {need})"
            )
        else:
            # One operator asked (or none identified): the least any source reports. Whether that may
            # end a record is the coordinator's rule (fewer than MIN_REPORTING_OPERATORS, design D4).
            depth = min(a.depth for a in answers)
            said = f"at depth {depth} (least reported)"
        known = kind is not CovenantSpendKind.UNKNOWN
        buried = known and depth >= burial_blocks and not short
        deepest = max(a.depth for a in answers)
        disputed = known and not buried and deepest >= burial_blocks and (short or deepest - depth > burial_blocks)
        if len({a.depth for a in answers}) > 1:
            said += " of " + ", ".join(f"{a.source}: {a.depth}" for a in answers)
        return CovenantSpend(
            kind,
            f"{outpoint} is spent by {txid}: {why}, {said}",
            txid=txid,
            depth=depth,
            buried=buried,
            sources=sources,
            operators=operators,
            failed=failed,
            disputed=disputed,
        )

    async def _broadcast(self, tx: Any) -> str:
        raw = tx.serialize()
        try:
            return await self.chain_io.broadcast(raw)
        except _AlreadyKnown:
            # Idempotent: the node already has this exact tx -> its txid is authoritative.
            return str(tx.txid())
