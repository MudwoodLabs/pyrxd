"""Arm the autonomous claim for the watchtower, and hold it back where it must not act.

:class:`ArmedClaimExecutor` is what the tower runs when ``--arm-claim`` is given. It builds the
:class:`~pyrxd.gravity.watch.claim_executor.ClaimExecutor` once (:func:`build_claim_executor`): a
start on which a server or the named fee outputs are not usable leaves the tower running and paging, and the
next due claim tries again.

It claims plain RXD on a BTC swap, for a record that is not the maker's and that pins its covenant
outpoint. Every other due claim is declined with a reason the page carries.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any

from pyrxd.constants import GENESIS_BLOCK_HASHES, genesis_hash_for
from pyrxd.gravity.swap_coordinator import _UNVERIFIABLE_COVENANT_PIN, MarginPolicy
from pyrxd.gravity.swap_state import RecordRole, SwapRecord, is_terminal
from pyrxd.gravity.watch.adapters import LEGACY_CHECKS_PER_TICK, LEGACY_MARKER_SUFFIX, is_legacy_candidate
from pyrxd.gravity.watch.claim_client import ClaimRxdClient
from pyrxd.gravity.watch.claim_executor import ClaimExecutor, sidecar_leg_resolver
from pyrxd.gravity.watch.claim_fee_pool import load_claim_fee_pool
from pyrxd.gravity.watch.decide import Decision
from pyrxd.gravity.watch.executor import ExecOutcome, ExecReason, take_exec_reason
from pyrxd.network.electrumx import verified_broadcast_txid
from pyrxd.security.errors import NetworkError, TransportError, ValidationError

__all__ = [
    "ARM_TIMEOUT_S",
    "CLAIM_CLIENT_TIMEOUT_S",
    "CLAIM_TICK_DEFAULT_S",
    "CLAIM_TICK_WORST_CASE_S",
    "ENDED_RECORD_WORST_CASE_S",
    "ArmedClaimExecutor",
    "BoundedElectrumXClient",
    "ChainProvenClient",
    "TickBudgetWarning",
    "WrongChainError",
    "build_claim_executor",
    "warn_missing_contexts",
]

logger = logging.getLogger(__name__)

#: How long one arming attempt (the chain proof and the fee pool load) may take.
ARM_TIMEOUT_S = 45.0
#: The limit on each ElectrumX call and Esplora request of the tower when the claim is armed.
CLAIM_CLIENT_TIMEOUT_S = 10.0
#: How long one chain proof waits for one server.
_PROOF_TIMEOUT_S = 10.0
#: An armed claim tick over ONE swap with one server slow or hanging on every call: sixteen waits of
#: :data:`CLAIM_CLIENT_TIMEOUT_S`. The longest such tick measured with fakes is fifteen (no server
#: lists the covenant and the first ElectrumX server takes just under the limit over each call), so
#: one wait is margin; with the covenant listed it is ten. With two and three swaps all due it
#: measured fifteen per swap. It does not cover two servers slow at once, or an arming attempt made
#: inside the same tick.
CLAIM_TICK_WORST_CASE_S = 16 * CLAIM_CLIENT_TIMEOUT_S
#: The least default tick budget of an armed tower (``--tick-timeout-s`` not given).
CLAIM_TICK_DEFAULT_S = 160.0
#: What one ended record adds to that tick: three waits, measured with the first ElectrumX server
#: slow. A tick reads at most :data:`~pyrxd.gravity.watch.adapters.LEGACY_CHECKS_PER_TICK` of them.
ENDED_RECORD_WORST_CASE_S = 3 * CLAIM_CLIENT_TIMEOUT_S


class WrongChainError(ValidationError):
    """A server is not on the chain the tower declares."""


class BoundedElectrumXClient:
    """*client* with one limit of *timeout_s* on each call, connecting included.

    Past it the call raises ``TransportError``, as the client's own timeout does. The client's own
    ``timeout`` applies separately to connecting, sending and waiting for the reply.
    """

    def __init__(self, client: Any, timeout_s: float) -> None:
        self._client = client
        self._timeout_s = timeout_s

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._client, name)
        if not inspect.iscoroutinefunction(value):
            return value

        async def bounded(*args: Any, **kwargs: Any) -> Any:
            try:
                async with asyncio.timeout(self._timeout_s):
                    return await value(*args, **kwargs)
            except TimeoutError:
                raise TransportError("ElectrumX request timed out") from None

        return bounded


class ChainProvenClient:
    """An ElectrumX-like client that proves its chain before its first use.

    A client that has not proved it raises ``NetworkError``, so it counts as a server that did not
    answer. ``network`` without a genesis constant refuses only a server on mainnet's chain.
    """

    def __init__(self, client: Any, network: str) -> None:
        self._client = client
        self._network = network
        self._proven = False
        self.source_key = client.source_key

    async def prove(self) -> None:
        if self._proven:
            return
        expected = genesis_hash_for(self._network)
        mainnet = GENESIS_BLOCK_HASHES["mainnet"]
        try:
            await asyncio.wait_for(self._client.assert_chain(expected or mainnet), _PROOF_TIMEOUT_S)
        except TimeoutError:
            raise NetworkError("the chain proof timed out") from None
        except ValidationError as exc:
            if expected is not None:
                raise WrongChainError(str(exc)) from exc
        else:
            if expected is None:
                raise WrongChainError(f"a server for {self._network!r} is on mainnet's chain")
        self._proven = True

    async def _ready(self) -> Any:
        try:
            await self.prove()
        except WrongChainError:
            raise NetworkError("the server is not on the declared chain; it is not used") from None
        return self._client

    async def broadcast(self, raw_tx: bytes) -> str:
        client = await self._ready()
        return str(verified_broadcast_txid(raw_tx, await client.broadcast(raw_tx)))

    async def get_transaction(self, txid: Any) -> Any:
        return await (await self._ready()).get_transaction(txid)

    async def get_utxos(self, script_hash: Any) -> Any:
        return await (await self._ready()).get_utxos(script_hash)

    async def get_transaction_verbose(self, txid: Any) -> Any:
        return await (await self._ready()).get_transaction_verbose(txid)

    async def get_tip_height(self) -> Any:
        return await (await self._ready()).get_tip_height()


async def build_claim_executor(
    *,
    wif: str,
    clients: Sequence[Any],
    network: str,
    fee_outpoints: Sequence[str],
    fee_cap_photons: int,
    fee_max_input_photons: int,
    context_dir: str | Path,
    claim_status_source: Any,
    claim_bytes_source: Any,
    policy: MarginPolicy,
    max_claim_photons: int | None,
    accept_single_source: bool,
    rxd_depth_corroborator: Any,
) -> ClaimExecutor:
    """The armed :class:`ClaimExecutor` over one ElectrumX client per operator.

    Raises:
        WrongChainError: every server that was asked is on another chain.
        NetworkError: no server proved its chain, or none served a named fee transaction.
        ValidationError: no named fee output is usable.
    """
    proven = [ChainProvenClient(c, network) for c in clients]
    results = await asyncio.gather(*(p.prove() for p in proven), return_exceptions=True)
    wrong = [r for r in results if isinstance(r, WrongChainError)]
    if wrong and len(wrong) == len(results):
        raise wrong[0]
    if all(isinstance(r, BaseException) for r in results):
        raise NetworkError(
            f"no ElectrumX server proved it is on {network!r} ({', '.join(type(r).__name__ for r in results)})"
        )
    for refused in wrong:
        logger.critical("autonomous claim: an ElectrumX server is on the wrong chain and is not used: %s", refused)
    client = ClaimRxdClient(proven)
    pool = await load_claim_fee_pool(
        wif=wif,
        clients=proven,
        outpoints=fee_outpoints,
        total_cap_photons=fee_cap_photons,
        max_input_photons=fee_max_input_photons,
    )
    from pyrxd.gravity.radiant_leg import RadiantChainIO, SeenStore

    ceiling = {} if max_claim_photons is None else {"claim_dust_ceiling": max_claim_photons}
    return ClaimExecutor(
        resolve_leg=sidecar_leg_resolver(
            context_dir,
            chain_io=RadiantChainIO(client),
            fee_source=pool,
            network=network,
            second_opinion=client.others,
            corroborate_acceptance=bool(client.others),
        ),
        claim_status_source=claim_status_source,
        claim_bytes_source=claim_bytes_source,
        policy=policy,
        network=network,
        enable_autonomous_mainnet_custody=True,
        accept_unbounded_reorg_risk=False,
        accept_single_source=accept_single_source,
        reorg_cost_per_block=policy.rxd_reorg_cost_per_block,
        seen_store=SeenStore(),
        rxd_depth_corroborator=rxd_depth_corroborator,
        **ceiling,
    )


class ArmedClaimExecutor:
    """An ``Executor`` that arms the claim once and declines what the tower must not claim.

    Only a decision with ``autonomous_asset_claim`` set is acted on. ``arm`` is tried by
    :meth:`try_arm` at startup and, while it has not succeeded, once per tick in which a claim is
    due (:meth:`new_tick`). Once it succeeds, the executor it built is kept for the life of the
    process, so the fee pool and its cap are not rebuilt.
    """

    def __init__(self, arm: Callable[[], Awaitable[ClaimExecutor]], *, arm_timeout_s: float = ARM_TIMEOUT_S) -> None:
        self._arm = arm
        self._arm_timeout_s = arm_timeout_s
        self._inner: ClaimExecutor | None = None
        self._why = "not tried yet"
        self._tried = False
        self._reasons: dict[str, ExecReason] = {}

    @property
    def armed(self) -> bool:
        return self._inner is not None

    def new_tick(self) -> None:
        self._tried = False

    async def try_arm(self, *, startup: bool = False) -> bool:
        """Arm if not armed; ``True`` when armed. At *startup* a wrong-chain configuration raises."""
        if self._inner is not None:
            return True
        try:
            self._inner = await asyncio.wait_for(self._arm(), self._arm_timeout_s)
        except TimeoutError:
            self._why = f"arming did not finish within {self._arm_timeout_s:g} s"
        except WrongChainError as exc:
            if startup:
                raise
            self._why = str(exc)
        except Exception as exc:
            self._why = f"{type(exc).__name__}: {exc}"
        else:
            logger.warning("autonomous claim is armed")
            return True
        logger.critical("autonomous claim NOT ARMED: %s", self._why)
        return False

    async def execute(self, swap_id: str, record: SwapRecord, decision: Decision) -> ExecOutcome | None:
        self._reasons.pop(swap_id, None)
        if not decision.autonomous_asset_claim:
            return None
        refused = self._refusal(record)
        if refused is None and self._inner is None and not self._tried:
            self._tried = True
            await self.try_arm()
        inner = self._inner
        if refused is not None or inner is None:
            if refused is None:
                refused = ExecReason(kind="not_armed", text=f"the autonomous claim is not armed: {self._why}")
            self._reasons[swap_id] = refused
            logger.info("autonomous claim DECLINED for %s: %s", swap_id, refused.text)
            return ExecOutcome.DECLINED
        outcome = await inner.execute(swap_id, record, decision)
        reason = take_exec_reason(inner, swap_id)
        if reason is not None:
            self._reasons[swap_id] = reason
        return outcome

    def take_reason(self, swap_id: str) -> ExecReason | None:
        return self._reasons.pop(swap_id, None)

    @staticmethod
    def _refusal(record: SwapRecord) -> ExecReason | None:
        terms = record.terms
        if record.role is RecordRole.MAKER:
            return ExecReason(kind="not_the_takers", text="this is the maker's record")
        if terms.counter_chain != "btc" or terms.asset_variant != "rxd":
            return ExecReason(
                kind="not_claimed_automatically",
                text=f"the tower claims plain RXD on BTC swaps only, not {terms.asset_variant!r} on "
                f"{terms.counter_chain!r}",
            )
        if record.radiant_covenant_outpoint in (None, _UNVERIFIABLE_COVENANT_PIN):
            # Without the pin the covenant is chosen from what the servers list, so one server that
            # invents an earlier output would win that choice on every tick.
            return ExecReason(kind="covenant_unpinned", text="the record pins no covenant outpoint")
        return None


_SIDECARS = (".refund.json", ".claim.json", LEGACY_MARKER_SUFFIX)


def _tick_reads(records_dir: str | Path) -> tuple[int, int]:
    """``(active swaps, ended records a tick reads)`` among the readable record files.

    An ended record is read while it is a legacy candidate with no marker beside it, at most
    :data:`~pyrxd.gravity.watch.adapters.LEGACY_CHECKS_PER_TICK` of them in one tick.
    """
    active = ended = 0
    for path in Path(records_dir).glob("*.json"):
        if path.name.endswith(_SIDECARS):
            continue
        try:
            record = SwapRecord.from_dict(json.loads(path.read_text()))
            if not is_terminal(record.state):
                active += 1
            elif is_legacy_candidate(record) and not path.with_name(path.stem + LEGACY_MARKER_SUFFIX).exists():
                ended += 1
        except Exception:
            logger.debug("tick budget: a record was not counted", exc_info=True)
    return active, min(ended, LEGACY_CHECKS_PER_TICK)


class TickBudgetWarning:
    """Warns when the tick budget is below :data:`CLAIM_TICK_WORST_CASE_S` for each active swap (at
    least one) plus :data:`ENDED_RECORD_WORST_CASE_S` for each ended record a tick reads, once for
    each change of those numbers."""

    def __init__(self, records_dir: str | Path, budget_s: float) -> None:
        self._records_dir = records_dir
        self._budget_s = budget_s
        self._counted: tuple[int, int] | None = None

    def check(self) -> None:
        """Count the records again. Never raises."""
        try:
            active, ended = _tick_reads(self._records_dir)
        except Exception:
            logger.exception("tick budget: could not list the records")
            return
        swaps = max(1, active)
        if (swaps, ended) == self._counted:
            return
        self._counted = (swaps, ended)
        needed = swaps * CLAIM_TICK_WORST_CASE_S + ended * ENDED_RECORD_WORST_CASE_S
        if self._budget_s < needed:
            logger.warning(
                "tick budget %.0f s is below the %.0f s an armed claim tick can take with %d active swap(s) "
                "all due, %d ended record(s) still read and one server slow; raise --tick-timeout-s",
                self._budget_s,
                needed,
                swaps,
                ended,
            )


def warn_missing_contexts(records_dir: str | Path, context_dir: str | Path, warned: set[str]) -> None:
    """One WARNING per record file with no ``<swap_id>.claim.json``, once per swap id. Never raises.

    It lists names only, so a finished swap's record is named too.
    """
    try:
        for path in sorted(Path(records_dir).glob("*.json")):
            swap_id = path.stem
            if path.name.endswith(_SIDECARS) or swap_id in warned:
                continue
            if (Path(context_dir) / f"{swap_id}.claim.json").is_file():
                continue
            warned.add(swap_id)
            logger.warning(
                "autonomous claim: swap %s has no %s.claim.json, so it will not be claimed automatically "
                "(write it with pyrxd-claim-context)",
                swap_id,
                swap_id,
            )
    except Exception:
        logger.exception("autonomous claim: could not list the records for missing claim contexts")
