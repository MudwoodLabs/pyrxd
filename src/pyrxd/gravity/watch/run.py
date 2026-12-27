#!/usr/bin/env python3
"""HTLC swap watchtower — operational entrypoint.

Wires the real transports to the watchtower brain and runs the poll loop. When a time-critical
action is due it PAGES the operator (logs at the mapped severity; the dead-man's-switch heartbeat
logs each tick) with the one-shot coordinator step + deadline.

By default it **broadcasts nothing** and the operator runs that step. Two opt-ins broadcast, and
either or both may be on:

* ``--refund-spk`` — broadcast a BTC refund the operator signed beforehand (dormant on a
  value-bearing network without ``--audit-cleared``).
* ``--arm-claim`` — claim the Radiant covenant of a BTC swap with a hot fee key, for plain RXD only
  (:mod:`pyrxd.gravity.watch.claim_arming`). Off by default; the swap stack has had no external audit.

Backends:
* records   — a directory of ``SwapRecord`` JSON files (what the coordinator persists).
* RXD       — an ElectrumX URL (``--rxd-electrumx-url``). For an ssh-tr radiant-cli
              backend, pass any client exposing ``get_tip_height()`` +
              ``get_transaction_verbose(txid)`` via :func:`build_reconciler`.
* BTC depth — ``MultiSourceBtcFundingReader`` (2-of-3 Esplora, the depth a quorum vouches for).
* BTC claim — mempool.space ``/outspend`` (detect the maker's claim of the HTLC outpoint).
* ETH       — optional ``--eth-rpc-url`` (+ ``--eth-chain-id``), repeatable: keyless, read-only RPCs to
              watch RXD<->ETH swaps (detect the maker's ``Claimed`` event, finalized-checkpoint verdict,
              and the contract's disposition from the coordinator's shared reader, #850 PR 10).

Example (console script, installed with the package):
    pyrxd-watchtower \
        --records-dir ~/.pyrxd/watchtower/swaps \
        --rxd-electrumx-url wss://electrumx2.radiant4people.com:50022 \
        --poll-interval-s 30

Also runnable in-tree as ``python scripts/watchtower_run.py`` (a thin back-compat shim
over this module) or as ``python -m pyrxd.gravity.watch.run``.

This is operational glue; the tested logic lives in ``pyrxd.gravity.watch`` (88 unit
tests). Verify it end-to-end against your own endpoints before relying on it.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import functools
import logging
import math
import signal
import sys
import time
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any

import aiohttp

from pyrxd.btc_wallet.htlc_leg import AUDIT_CLEARED_NETWORKS
from pyrxd.btc_wallet.taproot import Timelock, TimeUnit
from pyrxd.constants import Network

# The EVM chain registry, not web3: `pyrxd.eth_wallet.chains` imports only dataclasses and the
# error type, so this stays importable without the optional `eth` extra (the web3-backed `EthRpc`
# is still imported lazily, inside `_build_eth_source`).
from pyrxd.eth_wallet.chains import evm_chain_by_id
from pyrxd.gravity.reorg_cost import ReorgCostMeasurement, measure_rxd_reorg_cost
from pyrxd.gravity.swap_coordinator import ESTIMATED_RXD_CLAIM_INCLUSION_BLOCKS, MarginPolicy
from pyrxd.gravity.watch import (
    AckingAlerter,
    AlertChannel,
    ChainObserver,
    CompositeAlertChannel,
    CompositeExecutor,
    DedupAlerter,
    ElectrumRxdChainSource,
    EthChainSource,
    Executor,
    FileAckInbox,
    FileHeartbeat,
    JsonDirRecordStore,
    LoggingAlertChannel,
    MultiSourceRxdChainSource,
    OutspendBtcClaimSource,
    Reconciler,
    RefundExecutor,
    RpcEthChainSource,
    RxdChainSource,
    WebhookAlertChannel,
    combine_heartbeats,
    default_heartbeat,
    make_refund_broadcaster,
    mempool_space_outspend,
    run_loop,
)
from pyrxd.gravity.watch.adapters import MempoolClaimBytesSource
from pyrxd.gravity.watch.claim_arming import (
    ARM_TIMEOUT_S,
    CLAIM_CLIENT_TIMEOUT_S,
    CLAIM_TICK_DEFAULT_S,
    ArmedClaimExecutor,
    TickBudgetWarning,
    build_claim_executor,
    warn_missing_contexts,
)
from pyrxd.gravity.watch.claim_fee_pool import MAX_FEE_OUTPOINTS, parse_fee_outpoints
from pyrxd.gravity.watch.cli_secrets import read_secret_file
from pyrxd.gravity.watch.cli_secrets import resolve_secret as _resolve_secret
from pyrxd.gravity.watch.decide import _required_btc_depth_blocks
from pyrxd.gravity.watch.preflight import preflight_timing
from pyrxd.gravity.watch.reconciler import DEFAULT_LEGACY_UNRESOLVED_PAGE_AFTER_S
from pyrxd.gravity.watch.source_allowance import (
    SOURCE_ALLOWANCE_SHARE,
    BoundedBroadcaster,
    BoundedSource,
    SourceAllowances,
)
from pyrxd.gravity.watch.unrecorded_fund import DEFAULT_UNRECORDED_FUND_GRACE_BLOCKS
from pyrxd.keys import PrivateKey
from pyrxd.network.bitcoin import MempoolSpaceBroadcaster, MultiSourceBtcFundingReader
from pyrxd.network.electrumx import ElectrumXClient
from pyrxd.network.redaction import redacted_url
from pyrxd.network.registry import _is_loopback_url, default_endpoints
from pyrxd.network.source_identity import describe_source, group_by_source, source_key
from pyrxd.security.errors import RxdSdkError, TransportError, ValidationError

logger = logging.getLogger("pyrxd.watchtower")


def _on_allowance(target: Any, allowances: SourceAllowances | None, kind: str, key: Any) -> Any:
    """*target*, spending the allowance of its source when the tower keeps allowances (it is armed)."""
    return target if allowances is None else BoundedSource(target, allowances.for_source(kind, key))


def _build_btc_claim_source(
    http_session: aiohttp.ClientSession,
    mempool_base_urls: Sequence[str],
    btc_funding_reader: MultiSourceBtcFundingReader,
    timeout_s: float | None = None,
    allowances: SourceAllowances | None = None,
) -> OutspendBtcClaimSource:
    """The BTC claim source the observer and the autonomous claim both read."""

    # Multi-source claim DETECTION (red-team MEDIUM): one /outspend fn per configured Esplora so a
    # single lagging/lying source cannot suppress the PAGE_CLAIM (detection fails toward paging).
    def _make_outspend(base_url: str) -> Callable[[str, int], Awaitable[tuple[bool, str | None]]]:
        async def _outspend(funding_txid: str, vout: int) -> tuple[bool, str | None]:
            timeout = {} if timeout_s is None else {"timeout_s": timeout_s}
            return await mempool_space_outspend(http_session, base_url, funding_txid, vout, **timeout)

        return _outspend

    outspend_fns = [_on_allowance(_make_outspend(u), allowances, "Esplora", source_key(u)) for u in mempool_base_urls]
    return OutspendBtcClaimSource(outspend_fns=outspend_fns, funding_reader=btc_funding_reader)


class _ClaimBytesFromAny:
    """The claim transaction's bytes from the first Esplora that has them."""

    def __init__(
        self,
        http_session: aiohttp.ClientSession,
        base_urls: Sequence[str],
        allowances: SourceAllowances | None = None,
    ) -> None:
        self._sources = [
            _on_allowance(
                MempoolClaimBytesSource(http_session, u, timeout_s=CLAIM_CLIENT_TIMEOUT_S),
                allowances,
                "Esplora",
                source_key(u),
            )
            for u in base_urls
        ]

    async def claim_tx_bytes(self, claim_txid: str) -> bytes | None:
        for source in self._sources:
            try:
                raw = await source.claim_tx_bytes(claim_txid)
            except Exception as exc:
                logger.warning("claim bytes read failed on one Esplora: %s", type(exc).__name__)
                continue
            if raw:
                return raw
        return None


def build_reconciler(
    *,
    records_dir: str | Path,
    rxd_source: RxdChainSource,
    rxd_corroborated: bool,
    btc_funding_reader: MultiSourceBtcFundingReader,
    http_session: aiohttp.ClientSession,
    mempool_base_urls: Sequence[str],
    policy: MarginPolicy,
    safety_window_blocks: int,
    alert_channel: AlertChannel,
    eth_source: EthChainSource | None = None,
    executor: Executor | None = None,
    legacy_unresolved_page_after_s: float | None = None,
    btc_network: str = "bc",
    unrecorded_fund_grace_blocks: int = DEFAULT_UNRECORDED_FUND_GRACE_BLOCKS,
    btc_timeout_s: float | None = None,
    allowances: SourceAllowances | None = None,
) -> Reconciler:
    """Compose the real ports into a Reconciler (pure wiring — no network at call time).

    ``rxd_source`` is a ready :class:`RxdChainSource` (a single :class:`ElectrumRxdChainSource`, or a
    fail-closed :class:`MultiSourceRxdChainSource` quorum); ``rxd_corroborated`` is ``True`` only when a
    real >= quorum multi-source read backs it (clears the single-source ``low_corroboration`` flag).
    ``eth_source`` (an :class:`RpcEthChainSource`, optional) adds the ETH counter-leg watch path so a
    records dir holding RXD↔ETH swaps is observed too (``None`` → ETH swaps fail closed, paging).
    ``executor`` (an :class:`RefundExecutor`, optional) adds the v2 autonomous-refund path; ``None`` →
    a no-op ``NullExecutor`` → ALERT-ONLY, byte-identical to v1. ``btc_network`` labels the HTLC
    locator the tower builds for a BTC fund a record never took, and ``unrecorded_fund_grace_blocks`` is
    how deep (on the deepest source) such a fund must be before it pages as interrupted (#842)."""
    store = JsonDirRecordStore(records_dir)
    btc_source = _build_btc_claim_source(http_session, mempool_base_urls, btc_funding_reader, btc_timeout_s, allowances)
    # RXD corroboration is ``rxd_corroborated`` (True only behind a real >= quorum MultiSourceRxdChainSource).
    # A single ETH RPC, if any, is single-source → its pages stay low-corroboration (#850 PR 10: the
    # disposition read marks them, and a repeated --eth-rpc-url builds a MultiSourceEthRpc).
    observer = ChainObserver(
        btc=btc_source,
        eth=eth_source,
        rxd=rxd_source,
        rxd_corroborated=rxd_corroborated,
        # The depth our refund must be buried before it counts (#850 PR 9b): the policy's BTC reorg
        # depth, the same number the claim gate requires of the maker's claim.
        btc_burial_blocks=int(_required_btc_depth_blocks(policy)),
        btc_network=btc_network,
        unrecorded_fund_grace_blocks=unrecorded_fund_grace_blocks,
    )
    alerter = DedupAlerter(channel=alert_channel)
    return Reconciler(
        store=store,
        observer=observer,
        alerter=alerter,
        policy=policy,
        safety_window_blocks=safety_window_blocks,
        executor=executor,
        legacy_unresolved_page_after_s=legacy_unresolved_page_after_s,
    )


# mempool.space POST bases per network (the value-moving edge for an armed dust run). regtest/custom
# nodes pass --btc-broadcast-url. Constructed ONLY inside the cleared branch (no eager live wire).
_MEMPOOL_BASE = {
    "bc": "https://mempool.space/api",
    "signet": "https://mempool.space/signet/api",
    "tb": "https://mempool.space/testnet/api",
}


def _build_executor(
    args: argparse.Namespace, stack: contextlib.AsyncExitStack, allowances: SourceAllowances | None = None
) -> Executor | None:
    """The optional v2 autonomous-refund executor. Returns ``None`` (→ ALERT-ONLY) unless ``--refund-spk``
    is given. DORMANT-by-construction on a value-bearing network without ``--audit-cleared``: the broadcast
    sink is built ONLY in the cleared branch, and :func:`make_refund_broadcaster` returns ``None`` otherwise,
    so the executor declines + pages (broadcasts nothing)."""
    if not args.refund_spk:
        return None
    try:
        refund_spk = bytes.fromhex(args.refund_spk.removeprefix("0x"))
    except ValueError as exc:
        raise ValidationError("--refund-spk must be hex (the operator's pinned refund scriptPubKey)") from exc
    cleared = args.network in AUDIT_CLEARED_NETWORKS or args.audit_cleared
    sink = None
    if cleared:  # construct the live wire ONLY when this network is (or is opted-in as) cleared
        base = args.btc_broadcast_url or _MEMPOOL_BASE.get(args.network)
        if not base:
            raise ValidationError(f"--btc-broadcast-url is required to arm autonomy on network {args.network!r}")
        sink = MempoolSpaceBroadcaster(base_url=base)
        stack.push_async_callback(sink.close)  # close the lazily-opened aiohttp session on exit
        if allowances is not None:
            sink = BoundedBroadcaster(sink, allowances.for_source("Esplora", source_key(base)))
    broadcaster = make_refund_broadcaster(args.network, audit_cleared=args.audit_cleared, broadcaster=sink)
    executor = RefundExecutor(
        broadcaster=broadcaster,
        blobs_dir=args.refund_blobs_dir or args.records_dir,
        network=args.network,
        cap_sats=args.autonomous_refund_cap_sats,
        refund_spk=refund_spk,
        # Its OWN flag. --accept-single-source only lets the tower START below --rxd-quorum; folding
        # this into it meant an operator who followed the startup refusal's suggestion had also, without
        # choosing it, armed autonomous refunds on uncorroborated reads.
        accept_single_source=args.auto_refund_on_single_source,
    )
    if broadcaster is not None:
        logger.warning(
            "AUTONOMOUS REFUND ARMED on %s (cap=%d sats, dust-capped%s) — will BROADCAST operator-pre-signed "
            "refunds; external audit is the gate before any non-dust use",
            args.network,
            args.autonomous_refund_cap_sats,
            ", on single-source reads too (--auto-refund-on-single-source)"
            if args.auto_refund_on_single_source
            else "",
        )
    else:
        logger.info("autonomous refund DORMANT on %s (not audit-cleared) — it broadcasts nothing", args.network)
    return executor


def _build_funding_reader(
    network: str, esploras: list[str], quorum: int, timeout_s: float | None = None
) -> MultiSourceBtcFundingReader:
    """The BTC funding-depth + claim-depth reader, NETWORK-AWARE. Mainnet uses the three default 2-of-3
    Esplora endpoints. Any other network (signet/testnet) builds from the configured --mempool-base-url /
    --esplora-url, which MUST be that network's Esplora (e.g. ``https://mempool.space/signet``): the
    funding-reader API base is that base + ``/api`` (the outspend path appends ``/api/tx/...`` to the bare
    base). A single-source network clamps the quorum to the source count (signet is typically 1-of-1).
    A wrong/mainnet base on a signet run reads the wrong chain → the funding is never found → the maturity
    gate stays WATCH (fail-closed, never a wrongful broadcast)."""
    if network == "bc":
        # Mainnet: the three default endpoints, three registered domains (2-of-3). from_endpoints fails
        # closed if they ever resolve to < quorum distinct sources — no silent single-source above-dust arming.
        return MultiSourceBtcFundingReader.default_mainnet(quorum=quorum, timeout_s=timeout_s)
    # Non-mainnet (signet/testnet) is a NO-REAL-VALUE test network and is typically 1-of-1, so it
    # explicitly accepts insufficient source diversity (allow_insufficient_diversity) and clamps the
    # effective quorum to the distinct-source count with a loud warning — the mainnet fail-closed above is
    # the one that guards real value.
    api_urls = [u.rstrip("/") + "/api" for u in esploras]
    return MultiSourceBtcFundingReader.from_endpoints(
        api_urls, quorum=quorum, dust_cap_sats=10_000, allow_insufficient_diversity=True, timeout_s=timeout_s
    )


#: Default public Radiant ElectrumX endpoints: ``pyrxd.network.registry.DEFAULT_ENDPOINTS["mainnet"]``
#: itself (derived, so the two lists cannot drift), whose note records the operators, the source
#: of that statement, and the liveness probe. Two operators, three servers: the two radiant4people
#: servers are ONE source (one client that fails over between them). Used when --rxd-electrumx-url
#: is not given on an electrumx run, so the recommended 2-of-2 (or 2-of-3 with --rxd-include-node)
#: corroboration is turnkey — mirrors the BTC reader's DEFAULT_MAINNET_ENDPOINTS. Pass
#: --rxd-electrumx-url explicitly to override.
DEFAULT_RXD_ELECTRUMX = default_endpoints("mainnet")


def _rxd_urls(args: argparse.Namespace) -> list[str]:
    """The ElectrumX URLs a run uses: the ones given, else the defaults unless it is node-only."""
    urls = list(args.rxd_electrumx_url or [])
    if not urls and args.rxd_backend != "ssh-tr":
        urls = list(DEFAULT_RXD_ELECTRUMX)
    return urls


async def _build_rxd_source(
    args: argparse.Namespace,
    stack: contextlib.AsyncExitStack,
    electrumx_clients: list | None = None,
    allowances: SourceAllowances | None = None,
) -> tuple[RxdChainSource, bool]:
    """Assemble the RXD chain source(s); return ``(source, corroborated)``.

    Each ElectrumX client opened here is also appended to ``electrumx_clients`` when one is given,
    so the autonomous claim uses the same connections.

    Composes (optionally) the operator's own ssh-tr node + any number of public ElectrumX endpoints,
    ONE SOURCE PER OPERATOR GROUP — by registered domain, or an operator pyrxd ships knowledge of
    (:func:`pyrxd.network.source_identity.source_key`; the watchtower takes no operator declaration,
    and a config file's does not reach it): several URLs of one operator become one
    client that races them (failover), never several sources. The grouping is not proof of
    independence (the operator limit in :mod:`pyrxd.network.source_identity`).
    With >= ``--rxd-quorum`` (default 2) sources they are wrapped in a fail-closed
    :class:`MultiSourceRxdChainSource` and ``corroborated=True`` (clears the single-source
    ``low_corroboration`` flag — the recurring v2 blocker); a single source stays ``corroborated=False``
    (the v1 alert-only posture). ssh-tr is read-only (no broadcast surface); ElectrumX websockets are
    context-managed so the stack closes them on exit. With ``--arm-claim``, a server that cannot be
    connected at start is kept as a source, with a WARNING; without it, the start fails. Note:
    corroboration clears the low-corroboration gate but does NOT lift the executor's dust cap or the
    mainnet ``audit_cleared`` gate.

    FEWER SOURCES THAN ``--rxd-quorum`` REFUSES TO START, whatever the shortfall. It used to depend on
    the count: one effective source silently ran single-source while two against a quorum of three
    refused, so the operator who asked for the most corroboration with the least to give it was the
    one told nothing. ``--accept-single-source`` is the way through: the tower then starts on what it
    has, with a WARNING naming those sources, and a quorum clamped to their count (one source stays
    low-corroboration). It does not arm the refund executor on single-source reads; that is
    ``--auto-refund-on-single-source`` (:func:`_build_executor`).
    """
    sources: list[RxdChainSource] = []
    #: What each entry of ``sources`` is, for the quorum messages below.
    labels: list[str] = []
    # The operator's own node (its own host) — included on --rxd-backend ssh-tr OR --rxd-include-node.
    if args.rxd_backend == "ssh-tr" or args.rxd_include_node:
        from pyrxd.gravity.watch.sshtr import SshTrRxdReader  # deferred: only needed for this backend

        # Required, not defaulted: see the --ssh-host/--ssh-container declarations. Fail loudly
        # here rather than let SshTrRxdReader raise on a None it can't explain in context.
        missing = [
            flag for flag, val in (("--ssh-host", args.ssh_host), ("--ssh-container", args.ssh_container)) if not val
        ]
        if missing:
            raise ValidationError(
                f"{' and '.join(missing)} required with "
                f"{'--rxd-backend ssh-tr' if args.rxd_backend == 'ssh-tr' else '--rxd-include-node'}"
            )
        node: Any = SshTrRxdReader(ssh_host=args.ssh_host, container=args.ssh_container)
        sources.append(ElectrumRxdChainSource(_on_allowance(node, allowances, "own node over ssh", node.source_key)))
        labels.append("your own node over ssh")
    # Public ElectrumX endpoints (repeatable). Default to the verified set unless this is a node-only run.
    urls = _rxd_urls(args)
    # What the URLs ARE, for the messages below: the flags the operator gave, or pyrxd's defaults.
    # A warning about "--rxd-electrumx-url values" on a run that passed none sent the reader to a
    # flag they never used.
    url_origin = "--rxd-electrumx-url values"
    using_defaults = False
    if urls and not args.rxd_electrumx_url:
        url_origin = "default RXD ElectrumX endpoints (no --rxd-electrumx-url given)"
        using_defaults = True
    # ONE SOURCE PER OPERATOR GROUP, by the one identity every quorum uses. `wss://h`, `wss://h:443`,
    # `wss://h/x` and `wss://h.` are one server, and `wss://x.d.example` and `wss://y.d.example` one
    # registered domain; counted apart, one party's "not locked" became a CORROBORATED absence that
    # permits an autonomous refund. A group's URLs go to ONE client, which races them — failover,
    # counted once.
    groups = group_by_source(u.strip() for u in urls)
    # An armed claim reads and sends inside one tick, so one server that hangs must cost less there.
    timeout = {"timeout": CLAIM_CLIENT_TIMEOUT_S} if args.arm_claim else {}
    for key, group_urls in groups:
        client = ElectrumXClient(group_urls, allow_insecure=args.allow_insecure, **timeout)
        try:
            client = await stack.enter_async_context(client)
        except TransportError:
            # An armed tower starts without this server: the client connects again on each call.
            # A TLS pin mismatch is not a TransportError, so it still stops the start.
            if not args.arm_claim:
                raise
            stack.push_async_exit(client)
            logger.warning(
                "RXD source %s could not be connected at start; it is kept and tried again on each call",
                describe_source(key),
            )
        if args.arm_claim:
            allowance = None if allowances is None else allowances.for_source("ElectrumX", key)
            client = BoundedSource(client, allowance, CLAIM_CLIENT_TIMEOUT_S)
        if electrumx_clients is not None:
            electrumx_clients.append(client)
        sources.append(ElectrumRxdChainSource(client))
        labels.append(describe_source(key))
    # Say so when the list the operator wrote is not the quorum they meant: several URLs of one
    # operator collapse to one source, and if that leaves one source, corroboration is OFF. The
    # shipped defaults collapse BY DESIGN (radiant4people's second server is its failover, and a
    # second operator is still there), so for them this is INFO: a WARNING on every default run is
    # one the operator learns to ignore, and then it says nothing when their own list collapses.
    for key, group_urls in groups:
        if len(group_urls) > 1:
            logger.log(
                logging.INFO if using_defaults else logging.WARNING,
                "RXD sources: %d %s are ONE source (%s): %s. Sources are counted by operator (one "
                "pyrxd ships knowledge of, else the registered domain; every loopback spelling is this "
                "machine), so they are one failover source, not %d sources",
                len(group_urls),
                url_origin,
                describe_source(key),
                ", ".join(redacted_url(u) for u in group_urls),
                len(group_urls),
            )
    if not sources:
        raise ValidationError(
            "no RXD source configured — pass --rxd-electrumx-url (repeatable) and/or --rxd-include-node "
            "(or --rxd-backend ssh-tr)"
        )
    if len(sources) < args.rxd_quorum:
        named = "; ".join(labels)
        if not args.accept_single_source:
            raise ValidationError(
                f"--rxd-quorum {args.rxd_quorum} but only {len(sources)} RXD source(s) of distinct operators "
                f"wired ({named}); sources are counted by operator, so several URLs of one count once. Add a "
                "--rxd-electrumx-url of a different operator or --rxd-include-node, lower --rxd-quorum, or pass "
                "--accept-single-source to run on fewer sources than the quorum"
            )
        logger.warning(
            "RXD quorum NOT MET: --rxd-quorum %d but only %d RXD source(s) of distinct operators wired (%s). "
            "Starting anyway because --accept-single-source was given%s",
            args.rxd_quorum,
            len(sources),
            named,
            " — every RXD read is SINGLE-SOURCE (low-corroboration)"
            if len(sources) == 1
            else f" — the quorum is {len(sources)}-of-{len(sources)}",
        )
    if len(sources) == 1:
        if len(urls) > 1:
            logger.warning(
                "RXD corroboration is OFF: the %d %s are all one source (one registered domain, one "
                "operator pyrxd ships knowledge of, or this machine's loopback), so the watchtower runs SINGLE-SOURCE (every RXD read "
                "is low-corroboration). Add a --rxd-electrumx-url of a different operator to corroborate; "
                "the watchtower takes no operator declaration, so that means a different registered domain.",
                len(urls),
                url_origin,
            )
        return sources[0], False  # single source → low-corroboration (v1 posture)
    # Clamped only on the accepted path above: otherwise len(sources) >= the requested quorum.
    quorum = min(args.rxd_quorum, len(sources))
    # corroborated only when the quorum is a real majority-style check (>= 2); quorum=1 trusts any one.
    return MultiSourceRxdChainSource(sources, quorum=quorum), quorum >= 2


async def _build_eth_source(args: argparse.Namespace, stack: contextlib.AsyncExitStack) -> RpcEthChainSource | None:
    """Optional ETH counter-leg source (alert-only v3): a keyless, read-only ``RpcEthChainSource``
    over ``EthRpc``, or over a ``MultiSourceEthRpc`` when ``--eth-rpc-url`` is given more than once
    (distinct operators, refused otherwise; #850 PR 10). Returns ``None`` when ``--eth-rpc-url`` is
    unset (a BTC-only tower). Fails closed on a wrong network (``assert_chain``) so the tower never
    watches the wrong chain, and registers the RPC's ``close()`` on the exit stack. No key, no
    broadcast — read-only observation only.

    With one endpoint every disposition read is single-source: it can page, but it never stops a
    page, never marks a legacy record checked, and every ETH page is low-corroboration."""
    urls = _eth_rpc_urls(args)
    if not urls:
        return None
    if not args.eth_chain_id:
        raise ValidationError("--eth-chain-id is required with --eth-rpc-url")
    from pyrxd.eth_wallet.multi_rpc import MultiSourceEthRpc
    from pyrxd.eth_wallet.rpc import EthRpc

    endpoints = [EthRpc(url, expected_chain_id=args.eth_chain_id) for url in urls]
    for endpoint in endpoints:
        stack.push_async_callback(endpoint.close)
    rpc: EthRpc | MultiSourceEthRpc = endpoints[0] if len(endpoints) == 1 else MultiSourceEthRpc(endpoints)
    await rpc.assert_chain()  # fail closed if an endpoint is not the negotiated chain
    logger.info(
        "ETH counter-leg watch ENABLED: rpc=%s chain_id=%d (read-only, no key, %s)",
        ", ".join(redacted_url(u) for u in urls),
        args.eth_chain_id,
        "single-source → low-corroboration" if len(endpoints) == 1 else f"{len(endpoints)} endpoints",
    )
    return RpcEthChainSource(rpc)


def _eth_rpc_urls(args: argparse.Namespace) -> list[str]:
    """The ``--eth-rpc-url`` values, in order, blanks dropped (the flag repeats)."""
    raw = args.eth_rpc_url
    if raw is None:
        return []
    values = [raw] if isinstance(raw, str) else list(raw)
    return [u for u in values if u]


def _reorg_cost_from_args(args: argparse.Namespace) -> ReorgCostMeasurement | None:
    """Build a provenanced reorg cost from the measurement flags, or None if they were not used.

    Preferred over the bare ``--rxd-reorg-cost-per-block``: the burial depth DIVIDES by this
    number, so one carried over from a period of higher hashrate under-buries silently. Radiant's
    hashrate fell ~5x between two measurements with nothing to signal it (#533). A measurement
    carries the hashrate and price it assumed plus a timestamp, so the coordinator can refuse it
    once it is past ``--reorg-cost-max-age-s``.

    ``time.time()`` is read HERE, at the CLI edge, and never inside the coordinator or the policy —
    both of which take clocks as parameters by house rule.
    """
    if args.rxd_difficulty is None:
        return None
    missing = [
        name
        for name, value in (
            ("--rxd-usd-per-hash", args.rxd_usd_per_hash),
            ("--rxd-price-usd", args.rxd_price_usd),
        )
        if value is None
    ]
    if missing:
        raise ValidationError(
            f"--rxd-difficulty needs {' and '.join(missing)} to convert work into photons; "
            "supplying it alone would size the burial off an incomplete model"
        )
    return measure_rxd_reorg_cost(
        difficulty=args.rxd_difficulty,
        block_interval_s=args.rxd_block_interval_s,
        usd_per_hash=args.rxd_usd_per_hash,
        rxd_price_usd=args.rxd_price_usd,
        measured_at_unix_s=int(time.time()),
        max_age_s=args.reorg_cost_max_age_s,
    )


#: The CLI flags whose value reaches the :class:`MarginPolicy` ONLY through ``--measured``.
#:
#: A tuple of names near the top of a file is exactly the shape that goes stale, so this one does
#: not get to be the authority on itself: ``tests/test_watchtower_cli_margin_policy_knobs.py``
#: re-derives it from the AST of ``_policy_from_args`` (the ``args.X`` reads inside the
#: ``if args.measured:`` branch and the helper it calls, minus the ones the estimated branch reads
#: too) and asserts equality BOTH ways — a knob added to the measured branch and not listed here
#: fails, and a name listed here that the measured branch stopped reading fails too.
_MEASURED_ONLY_POLICY_FLAGS: tuple[str, ...] = (
    "btc_reorg_depth",
    "burial_safety_factor",
    "margin_blocks",
    "reorg_cost_max_age_s",
    "rxd_block_interval_fast_s",
    "rxd_block_interval_s",
    "rxd_claim_burial",
    "rxd_claim_inclusion",
    "rxd_difficulty",
    "rxd_price_usd",
    "rxd_reorg_cost_per_block",
    "rxd_usd_per_hash",
)


#: Measured-only flags that ALSO have a live consumer outside the policy, so supplying one without
#: ``--measured`` still does something and must not be refused.
#:
#: Derived-checked, not trusted: ``tests/test_watchtower_cli_margin_policy_knobs.py`` asserts every
#: name here really is read outside ``_policy_from_args`` and its helpers, and that no measured-only
#: flag with such a read is missing — an entry that stops being true is a refusal quietly turned off,
#: and a missing one is honest work refused.
_ALSO_USED_OUTSIDE_THE_POLICY: tuple[str, ...] = ("rxd_block_interval_s",)


#: Namespace attribute carrying the measured-only dests the operator actually TYPED, stashed by
#: :func:`_parse_args`. See :func:`_supplied_policy_flags` for why a value comparison is not enough.
_SUPPLIED_ATTR = "_supplied_policy_flags"

#: Identity sentinel: argparse applies an action's default only when the dest is MISSING from the
#: namespace, so a dest still holding this after a parse was not on the command line.
_UNSET = object()
#: The ``append`` flags among those whose presence is checked.
_REPEATABLE_FLAGS = frozenset({"claim_fee_outpoint"})


def _supplied_policy_flags(argv: Sequence[str] | None) -> frozenset[str]:
    """The measured-only dests PRESENT on ``argv`` — presence, not "differs from the default".

    The refusal below used ``getattr(args, dest) != parser.get_default(dest)``, which cannot tell
    ``--margin-blocks 72`` (the parser's own default) from never passing the flag. So the original
    defect — the value goes nowhere, silently — survived for exactly one spelling per flag, and it
    was not a harmless spelling: the parser defaults and the ESTIMATED policy's values differ for
    two of them (``--margin-blocks`` 72 vs 36 blk, ``--rxd-claim-burial`` 2 vs 6 blk), so an
    operator who typed either number was running the other one.

    Seeds ONLY the measured-only dests, all of which are plain ``store`` actions. Seeding every
    dest would break ``action="append"`` flags (``_AppendAction`` copies the existing value and
    appends to it — on a sentinel that is an ``AttributeError``);
    ``test_presence_is_detected_for_every_measured_only_flag`` iterates the tuple, so a flag of
    another action type added to it fails loudly rather than quietly mis-reporting presence.
    """
    return _supplied_flags(argv, _MEASURED_ONLY_POLICY_FLAGS)


def _supplied_flags(argv: Sequence[str] | None, dests: Sequence[str]) -> frozenset[str]:
    """Which of *dests* are present on ``argv``: ``store``, ``store_true`` or ``append`` flags."""
    # argparse appends to what the namespace already holds, so a repeatable flag starts from None.
    absent = {dest: None if dest in _REPEATABLE_FLAGS else _UNSET for dest in dests}
    parsed = _build_parser().parse_args(argv, namespace=argparse.Namespace(**absent))
    return frozenset(dest for dest in dests if getattr(parsed, dest) is not absent[dest])


#: The flags that configure the autonomous claim; each is refused without ``--arm-claim``.
_CLAIM_FLAGS: tuple[str, ...] = (
    "acknowledge_unaudited_swap_stack",
    "rxd_network",
    "claim_max_photons",
    "claim_fee_wif_file",
    "claim_fee_outpoint",
    "claim_fee_cap_photons",
    "claim_fee_max_input_photons",
    "claim_context_dir",
)
_SUPPLIED_CLAIM_ATTR = "_supplied_claim_flags"


def _esplora_urls(args: argparse.Namespace) -> list[str]:
    """The Esplora URLs a run uses, exact repeats dropped and order kept."""
    esploras = [args.mempool_base_url, *(args.esplora_url or [])]
    # blockstream.info is a MAINNET endpoint — only auto-add it on mainnet (a signet/testnet run must
    # point --mempool-base-url at that network's Esplora, e.g. https://mempool.space/signet).
    if args.network == "bc" and len(esploras) == 1 and "blockstream.info" not in args.mempool_base_url:
        esploras.append("https://blockstream.info")
    return list(dict.fromkeys(esploras))


def _is_remote_plaintext(url: str, scheme: str) -> bool:
    url = url.strip()
    return url.lower().startswith(scheme) and not _is_loopback_url(url)


def _check_claim_args(args: argparse.Namespace, policy: MarginPolicy) -> str | None:
    """Refuse a bad autonomous-claim configuration before any network I/O; return the fee wallet WIF
    (``None`` when the claim is not armed).

    The value-bearing rules key on ``--rxd-network`` (where the asset is), not on ``--network``
    (Bitcoin's), and ``--accept-single-source`` / ``--auto-refund-on-single-source`` relax none of them.
    """
    if not args.arm_claim:
        typed = sorted(getattr(args, _SUPPLIED_CLAIM_ATTR, ()))
        if typed:
            flags = ", ".join(f"--{d.replace('_', '-')}" for d in typed)
            raise ValidationError(f"{flags} only apply with --arm-claim; add --arm-claim or drop them")
        return None
    if not args.acknowledge_unaudited_swap_stack:
        raise ValidationError(
            "--arm-claim needs --acknowledge-unaudited-swap-stack: the swap stack has had no external audit"
        )
    for flag, value in (
        ("--claim-fee-wif-file", args.claim_fee_wif_file),
        ("--claim-fee-outpoint", args.claim_fee_outpoint),
        ("--claim-fee-cap-photons", args.claim_fee_cap_photons),
    ):
        if value is None:
            raise ValidationError(f"--arm-claim needs {flag}")
    for flag, number in (
        ("--claim-fee-cap-photons", args.claim_fee_cap_photons),
        ("--claim-fee-max-input-photons", args.claim_fee_max_input_photons),
        ("--claim-max-photons", args.claim_max_photons),
    ):
        if number is not None and number <= 0:
            raise ValidationError(f"{flag} must be a positive number of photons")
    parse_fee_outpoints(args.claim_fee_outpoint)
    urls = _rxd_urls(args)
    if not urls:
        raise ValidationError("--arm-claim needs --rxd-electrumx-url: the operator's own node cannot broadcast")
    network = args.rxd_network
    if network not in AUDIT_CLEARED_NETWORKS:  # the test ClaimExecutor itself applies
        on = f"--arm-claim on --rxd-network {network}"
        if args.claim_max_photons is None:
            raise ValidationError(f"{on} needs --claim-max-photons (there is no default)")
        if network == "mainnet" and args.network != "bc":
            raise ValidationError(f"{on} needs --network bc, not {args.network!r}")
        if not args.measured:
            raise ValidationError(f"{on} needs --measured")
        if policy.rxd_reorg_cost_per_block is None:
            raise ValidationError(
                f"{on} needs a reorg cost: --rxd-difficulty (with --rxd-usd-per-hash and --rxd-price-usd) "
                "or --rxd-reorg-cost-per-block"
            )
        for flag, quorum in (("--quorum", args.quorum), ("--rxd-quorum", args.rxd_quorum)):
            if quorum < 2:
                raise ValidationError(f"{on} needs {flag} 2 or more")
        if len(group_by_source(u.strip() for u in urls)) < 2:
            raise ValidationError(
                f"{on} needs ElectrumX servers of two operators: add an --rxd-electrumx-url of another one "
                "(the node over ssh cannot broadcast, so it does not count)"
            )
        # With one source the BTC funding quorum is clamped to 1 (see _build_funding_reader).
        if len(group_by_source(u.strip() for u in _esplora_urls(args))) < 2:
            raise ValidationError(f"{on} needs Esplora servers of two operators: add an --esplora-url of another one")
        # --allow-insecure does not lift this: whoever sits on the path of a plaintext connection can
        # answer as that operator.
        if any(_is_remote_plaintext(u, "ws://") for u in urls):
            raise ValidationError(f"{on} refuses a ws:// server that is not on this machine: use wss://")
        if any(_is_remote_plaintext(u, "http://") for u in _esplora_urls(args)):
            raise ValidationError(f"{on} refuses an http:// Esplora that is not on this machine: use https://")
    wif = read_secret_file(args.claim_fee_wif_file, label="--claim-fee-wif-file").strip()
    try:
        key_network = PrivateKey(wif).network
    except Exception:
        # No cause and no context: neither may carry the key into a traceback.
        raise ValidationError("--claim-fee-wif-file does not hold a valid WIF") from None
    if network == "mainnet" and key_network is not Network.MAINNET:
        raise ValidationError("--claim-fee-wif-file holds a testnet WIF; --rxd-network mainnet needs a mainnet one")
    return wif


def _eth_finalization_window_s_from_args(args: argparse.Namespace) -> int | None:
    """The finalized-checkpoint (ETH) counter leg's finalization window, in seconds, or ``None``.

    ``None`` for a BTC-only tower — the reorg gate then uses ``btc_claim_reorg_depth`` and nothing
    changes. For an ETH tower it must be set, or ``assess_claim_finality`` raises on every
    depth-less verdict and ``_decide_eth`` pages ``PAGE_SQUEEZED`` "verify finality manually" once
    per tick until the maker's ETH claim finalizes.

    Provenance order: the operator's explicit ``--eth-finalization-window-s``, else the vetted
    per-chain value for ``--eth-chain-id``. An UNKNOWN chain id returns ``None`` rather than a
    fallback guess: too small a window under-reserves, and the gate then says WAIT where it should
    SQUEEZE — so fail closed (today's behaviour) and name the flag that fixes it.
    """
    if args.eth_finalization_window_s is not None:
        return int(args.eth_finalization_window_s)
    if not _eth_rpc_urls(args) or args.eth_chain_id is None:
        # No ETH leg, or no chain id yet — `_build_eth_source` is the one that refuses the
        # second case, with the message that names --eth-chain-id.
        return None
    try:
        return evm_chain_by_id(args.eth_chain_id).finalization_window_s
    except ValidationError:
        logger.error(
            "chain id %s has no vetted finalization window, so the ETH finality gate cannot be "
            "assessed: every finalized-checkpoint verdict will page SQUEEZED 'verify finality "
            "manually'. Pass --eth-finalization-window-s with a sourced figure for this chain.",
            args.eth_chain_id,
        )
        return None


def _policy_from_args(args: argparse.Namespace) -> MarginPolicy:
    # Computed OUTSIDE the branch on purpose: an alert-only (estimated) tower watches ETH swaps
    # too, so this is not a measured-only flag and must not be refused as one.
    eth_window = _eth_finalization_window_s_from_args(args)
    if args.measured:
        # Fail closed (mirrors the coordinator's setup gate): a measured tower signals real-value
        # intent, so it must either value-scale (set the per-block reorg cost; the per-record value
        # comes from each swap's terms in decide()) or consciously accept a flat burial for dust.
        measurement = _reorg_cost_from_args(args)
        if measurement is None and args.rxd_reorg_cost_per_block is None and not args.accept_flat_burial:
            raise ValidationError(
                "a --measured watchtower must set --rxd-difficulty (with --rxd-usd-per-hash and "
                "--rxd-price-usd, so the figure carries its provenance and can go stale), or the raw "
                "--rxd-reorg-cost-per-block, or --accept-flat-burial (dust); refusing to silently "
                "flat-assess value-bearing swaps"
            )
        return MarginPolicy.measured(
            reorg_cost=measurement,
            margin=Timelock(args.margin_blocks, TimeUnit.BLOCKS),
            block_interval_s=args.block_interval_s,
            btc_claim_reorg_depth=Timelock(args.btc_reorg_depth, TimeUnit.BLOCKS),
            rxd_claim_burial=Timelock(args.rxd_claim_burial, TimeUnit.BLOCKS),
            # #580: this was omitted, so `--measured` — real-value mode — ran on the ESTIMATED
            # default of 2 with no way to change it. `_claim_floor_blocks` reserves it before a
            # claim can bury, so an operator whose claims routinely take 5 blocks to be mined was
            # certified SAFE at a height where the claim could not be MINED in time, let alone
            # buried. The policy field's own comment already made this argument one layer in
            # ("a knob only settable through the raw dataclass is not a knob"); it applies to the
            # entry point too. `test_watchtower_cli_forwards_every_margin_policy_knob` derives the
            # forwarded set from `MarginPolicy.measured`'s signature so the next field added
            # cannot be silently unreachable here.
            rxd_claim_inclusion=(
                Timelock(args.rxd_claim_inclusion, TimeUnit.BLOCKS)
                if args.rxd_claim_inclusion is not None
                else None  # -> measured() keeps the shipped estimate; the startup report says so
            ),
            rxd_block_interval_s=args.rxd_block_interval_s,
            rxd_block_interval_fast_s=args.rxd_block_interval_fast_s,
            rxd_reorg_cost_per_block=args.rxd_reorg_cost_per_block,
            # Same omission, same shape: the value-scaled burial multiplies the value at risk by
            # this factor, and 1.0 is break-even (an attack costs exactly what it wins). An
            # operator who wants margin above break-even had no way to ask for it.
            burial_safety_factor=args.burial_safety_factor,
            accept_flat_burial=args.accept_flat_burial,
            eth_finalization_window_s=eth_window,
        )
    # Estimated policy is acceptable for alert-only v1 (no value moves); the operator
    # verifies each page. Use --measured with real block data before any autonomy (v2).
    #
    # REFUSE A POLICY FLAG THIS BRANCH CANNOT CARRY, rather than dropping it in silence.
    # `MarginPolicy.estimated()` takes `block_interval_s`, `accept_flat_burial` and the ETH
    # finalization window — the first two because it IS the shipped estimate, the third because it
    # is not an estimate at all but a per-chain fact the finality gate RAISES without, and an
    # alert-only tower watches ETH swaps like any other — so every other policy flag above reached
    # the policy only through `MarginPolicy.measured`. Without `--measured` they went nowhere, and
    # the startup report then printed "measured, --rxd-claim-inclusion" for a value the flag never
    # set: `--rxd-claim-inclusion 5 --burial-safety-factor 3` logged `rxd_claim_inclusion=2 blk
    # (measured, --rxd-claim-inclusion) ... burial_safety_factor=1.00`. That report is the one
    # surface #580 added so an operator could confirm the flag TOOK, and it asserted the opposite
    # of the truth.
    #
    # Refusing rather than forwarding, for two reasons. The gap is not two flags — TWELVE were
    # dropped here, including `--margin-blocks`, `--btc-reorg-depth` and `--rxd-reorg-cost-per-block`
    # — so forwarding fixes the instances and leaves the class. And an "estimated" policy carrying
    # measured knobs is a third thing with no name, which the report would then have to describe.
    #
    # BEHAVIOUR CHANGE, deliberate: `pyrxd-watchtower --rxd-claim-inclusion 5` (no `--measured`)
    # used to start with the value ignored and now exits at startup.
    #
    # AND IT IS WIDER THAN #636 SAID. That comment read "It refuses no honest run — nothing that
    # ran correctly before is rejected", which was true only because the presence test was broken:
    # a measured-only flag passed at the parser's OWN default slipped through and kept running. It
    # no longer does, so `--btc-reorg-depth 6`, `--burial-safety-factor 1.0`, `--margin-blocks 72`,
    # `--rxd-claim-burial 2` and `--reorg-cost-max-age-s 86400` without `--measured` now exit 1
    # where they used to start. Two of those were the harmful spelling (the policy held 36 and 6,
    # not the 72 and 2 the operator typed); the rest are flags that genuinely do nothing on this
    # branch. Refusing them is the same call #636 made, applied to the whole set instead of to the
    # values that happened to differ — it moves no funds (the tower is alert-only and keyless) and
    # the remedy is in the message. `--rxd-block-interval-s` stays exempt below: it has a live
    # consumer outside the policy.
    #
    # PRESENCE, NOT "DIFFERS FROM THE DEFAULT". The value comparison alone left the original defect
    # alive for exactly one spelling per flag: `--margin-blocks 72` and `--rxd-claim-burial 2` are
    # the parser's own defaults, so they read as "nobody passed anything" and were accepted and
    # dropped — while `MarginPolicy.estimated()` holds 36 and 6, so those two operators were
    # running the number they did not type. `_parse_args` records what was actually on the command
    # line; the `!=` is OR'd in rather than replaced so a hand-built `Namespace` (an embedder, not
    # a shipped path — every caller in this tree goes through `_parse_args`) keeps today's
    # behaviour instead of silently detecting nothing.
    given_dests = getattr(args, _SUPPLIED_ATTR, frozenset())
    parser_defaults = _build_parser()
    supplied = [
        d for d in _MEASURED_ONLY_POLICY_FLAGS if d in given_dests or getattr(args, d) != parser_defaults.get_default(d)
    ]

    # A flag with a LIVE consumer outside the policy is not dropped, so refusing it is a guard
    # refusing valid work — the refusal added here in #636 was over-broad by exactly one flag.
    # `--rxd-block-interval-s` also feeds `preflight_timing` (`_amain`), which uses it to warn that
    # a slow tick can page AFTER the safety window it protects. Exiting 1 on it pushes an operator
    # toward the 300 s default, which silences that warning — the opposite of what the refusal is
    # for. It warns instead, so the operator learns the policy did not take it and still gets the
    # preflight check.
    for dest in sorted(set(supplied) & set(_ALSO_USED_OUTSIDE_THE_POLICY)):
        logger.warning(
            "--%s did not reach the MarginPolicy (that needs --measured); it still applies to the "
            "timing preflight. The reserve report below describes the shipped ESTIMATE.",
            dest.replace("_", "-"),
        )
    given = [f"--{d.replace('_', '-')}" for d in supplied if d not in _ALSO_USED_OUTSIDE_THE_POLICY]
    if given:
        raise ValidationError(
            f"{', '.join(given)} only reach the MarginPolicy through --measured; without it they are "
            "dropped and the policy is the shipped ESTIMATE whatever you passed — which, for some of "
            "these flags, is not even the value this parser reports as their default. Add --measured "
            "(and its required measurements), or drop these flags to run the shipped ESTIMATE knowingly."
        )
    return MarginPolicy.estimated(
        block_interval_s=args.block_interval_s,
        accept_flat_burial=args.accept_flat_burial,
        eth_finalization_window_s=eth_window,
    )


def _report_claim_reserves(policy: MarginPolicy, *, requested_inclusion_blocks: int | None) -> None:
    """Print, once at startup, the reserve terms every SAFE claim verdict is computed from.

    THE HALF OF #580 THAT REACHES A HUMAN. A flag whose effect nobody can see is half a knob:
    before this the operator could neither confirm ``--rxd-claim-inclusion`` took nor tell that
    a real-value tower was running on the SHIPPED ESTIMATE — the reserve simply never appeared
    on any surface. It goes to the tower's own log, which is the one an operator already reads
    (and the only channel that exists before the first page).

    Uses the GATE'S OWN conversions rather than re-deriving the arithmetic here. Re-deriving is
    what #607 found: two roundings of one quantity that disagreed by a block on the autonomous
    claim path. A report that computes its own version of the number can tell the operator
    something the gate does not believe.
    """
    # Private helpers on purpose — importing them is what makes this report the gate's number
    # rather than a second opinion about it.
    from pyrxd.gravity.swap_coordinator import _claim_floor_blocks, _radiant_reserve_blocks

    burial = _radiant_reserve_blocks(policy, policy.rxd_claim_burial)
    inclusion = _radiant_reserve_blocks(policy, policy.rxd_claim_inclusion)
    # THE LABEL IS CHECKED AGAINST THE POLICY BEFORE IT IS PRINTED.
    #
    # Provenance genuinely lives in the ARGV — `--rxd-claim-inclusion 2` from someone who counted
    # blocks is not the same fact as never passing the flag, and the policy cannot tell them apart
    # — so this still takes the operator's request as its input. What it must not do is take the
    # argv's WORD for it: "(measured, --rxd-claim-inclusion)" used to be derived from the flag
    # being present, on a line printing a number the flag had not set, so the one surface built to
    # confirm the flag took was also the surface that could certify a flag that had been dropped.
    #
    # Deriving the label from the policy alone would lose the distinction; comparing the two keeps
    # it and makes the sentence unable to disagree with the number beside it. Fail-closed at
    # startup, before a swap is watched: refusing to run beats running while asserting the
    # opposite of the truth. Unreachable while `_policy_from_args` is correct — which is the point
    # of a check, and it would have caught the defect that motivated it.
    inclusion_measured = requested_inclusion_blocks is not None
    if requested_inclusion_blocks is not None and inclusion != requested_inclusion_blocks:
        raise ValidationError(
            f"--rxd-claim-inclusion {requested_inclusion_blocks} did not reach the policy, which holds "
            f"{inclusion} block(s). Refusing to start: the next line would have labelled that number "
            "'measured, --rxd-claim-inclusion'."
        )
    logger.info(
        "claim-race reserves (%s policy): rxd_claim_burial=%d blk + rxd_claim_inclusion=%d blk (%s) "
        "=> flat floor %d RXD block(s) of headroom before the maker's t_rxd refund opens for a SAFE "
        "verdict (value-scaling raises it per swap); burial_safety_factor=%.2f%s",
        "MEASURED" if policy.is_measured else "estimated",
        burial,
        inclusion,
        "measured, --rxd-claim-inclusion" if inclusion_measured else "SHIPPED ESTIMATE — not measured",
        _claim_floor_blocks(policy, burial=burial, counter_reserve=0),
        policy.burial_safety_factor,
        "" if policy.rxd_reorg_cost_per_block is not None else " (inert — no reorg cost set)",
    )
    # A WARNING, not a refusal. 2 is a defensible estimate and refusing every existing --measured
    # invocation over it would be a guard refusing honest work; but a real-value tower silently
    # inheriting an estimate for the one term its operator CAN measure is what #580 is about.
    if policy.require_measured and not inclusion_measured:
        logger.warning(
            "--measured watchtower is using the SHIPPED ESTIMATE for rxd_claim_inclusion (%d blocks). "
            "It is the one reserve here you can measure on your own node: count blocks from broadcast "
            "to inclusion for correctly-fee'd Radiant spends, take the WORST, and pass "
            "--rxd-claim-inclusion. Radiant has neither RBF nor CPFP, so a claim that misses cannot be "
            "accelerated, and an under-set reserve certifies SAFE at a height where the claim cannot be "
            "mined in time, let alone buried.",
            ESTIMATED_RXD_CLAIM_INCLUSION_BLOCKS,
        )
    # THE ETH LEG'S RESERVE REACHES THE SAME HUMAN, and by the same rule: a knob whose effect is
    # invisible is half a knob. `_dividing_interval_s` is the gate's own conversion, imported
    # rather than re-derived, so this line cannot quote a block count the gate disagrees with.
    if policy.eth_finalization_window_s is not None:
        from pyrxd.gravity.swap_coordinator import _dividing_interval_s

        logger.info(
            "ETH counter-leg finality reserve: eth_finalization_window_s=%d s / %.0f s fast-tail "
            "interval => %d RXD block(s) reserved in the WAIT branch before the taker may claim.",
            policy.eth_finalization_window_s,
            _dividing_interval_s(policy),
            math.ceil(policy.eth_finalization_window_s / _dividing_interval_s(policy)),
        )


def _build_parser() -> argparse.ArgumentParser:
    """The tower's argument parser.

    Split out of ``_parse_args`` so ``_policy_from_args`` can ask it what each flag's DEFAULT is,
    and therefore tell "the operator passed this" from "nobody passed anything" without a second
    copy of the defaults to keep in sync.
    """
    p = argparse.ArgumentParser(
        description="HTLC swap watchtower: pages, and broadcasts only with --refund-spk or --arm-claim"
    )
    p.add_argument("--records-dir", required=True, help="dir of SwapRecord JSON files to watch")
    p.add_argument(
        "--rxd-backend", choices=("electrumx", "ssh-tr"), default="electrumx", help="primary RXD chain source"
    )
    p.add_argument(
        "--rxd-electrumx-url",
        action="append",
        help="RXD ElectrumX ws/wss URL (REPEATABLE for a multi-source quorum); defaults to the verified "
        "public endpoints on an electrumx run when none given",
    )
    p.add_argument(
        "--rxd-include-node",
        action="store_true",
        help="ALSO include the operator's own ssh-tr node as an RXD source on its own host (combine with "
        "--rxd-electrumx-url for 2-of-3); it counts as one more source beside the public ElectrumX (unless its "
        "host is one of theirs: sources are counted by registered domain, or an operator pyrxd ships)",
    )
    p.add_argument(
        "--rxd-quorum",
        type=int,
        default=2,
        help="RXD source quorum (>=2 enables corroboration: clears low_corroboration when >= this many "
        "sources of distinct operators are wired). Fewer sources than this REFUSES TO START unless "
        "--accept-single-source is given. Sources are counted by registered "
        "domain, or by an operator pyrxd ships knowledge of: several URLs of one count once. There is no "
        "operator declaration here",
    )
    # No defaults: this ships in the public wheel. The previous host and container defaults
    # were one operator's private infrastructure, and a user who passed only
    # --rxd-include-node would silently ssh to that host alias — handing whoever answers that
    # name the txid set of their in-flight swaps.
    p.add_argument("--ssh-host", help="ssh host for --rxd-backend ssh-tr / --rxd-include-node (required for those)")
    p.add_argument("--ssh-container", help="radiant docker container for ssh-tr (required for those)")
    p.add_argument("--mempool-base-url", default="https://mempool.space", help="primary Esplora/mempool.space base URL")
    p.add_argument(
        "--esplora-url",
        action="append",
        help="additional Esplora base URL, on another host, for claim-detection corroboration (repeatable); "
        "defaults to adding blockstream.info when none given (red-team: multi-source detection)",
    )
    p.add_argument(
        "--tick-timeout-s",
        type=float,
        default=None,
        help="per-tick watchdog budget; a tick exceeding it is cut short and writes no heartbeat, so a "
        "persistently slow source shows up as staleness (defaults to 4x poll interval, at least 30 s, or "
        f"{CLAIM_TICK_DEFAULT_S:g} s with --arm-claim). Keep it plus "
        "--poll-interval-s under --deadman-max-silence-s, or one slow tick false-pages the tower DOWN",
    )
    p.add_argument("--poll-interval-s", type=float, default=30.0)
    p.add_argument(
        "--deadman-max-silence-s",
        type=float,
        default=180.0,
        help="the dead-man's-switch --max-silence-s you run pyrxd-watchtower-deadman with; used only for a "
        "boot-time timing cross-check (the watchdog is a separate process). Set to match it.",
    )
    p.add_argument("--safety-window-blocks", type=int, default=6)
    p.add_argument(
        "--legacy-unresolved-page-after-s",
        type=float,
        default=None,
        help="page 'investigate' once a legacy (pre-0.27) record's check has stayed unresolved this long "
        "(a failed read, or a retry that one endpoint can hold). Default: "
        f"{DEFAULT_LEGACY_UNRESOLVED_PAGE_AFTER_S:g} s, or twice the policy's longest honest wait (ETH "
        "finality, BTC reorg depth x block interval) when that is longer; a value at or below that wait "
        "is refused",
    )
    p.add_argument("--quorum", type=int, default=2, help="BTC funding-reader quorum (of 3 Esplora sources)")
    p.add_argument("--block-interval-s", type=float, default=600.0)
    p.add_argument("--rxd-block-interval-s", type=float, default=300.0)
    # The FAST-TAIL (p10) Radiant interval. Required by --measured, and there was no way to
    # supply it: `MarginPolicy.measured()` silently substituted the NOMINAL value, so
    # `--measured` ran real-value mode with a 300s tail. At the repo's own measured p10 of
    # 36s that under-reserves the ETH finality window 7x (3 blocks where 22 are needed).
    # Reserves DIVIDE by this, so a stale-HIGH value under-counts. Measure it per run:
    # Radiant mainnet p10 was 43s on 2026-06-02 and 36s on 2026-08-26.
    p.add_argument(
        "--rxd-block-interval-fast-s",
        type=float,
        default=None,
        help="(required with --measured) the MEASURED p10 Radiant inter-block time, in "
        "seconds. Pass --rxd-block-interval-s's value to accept nominal reserves knowingly.",
    )
    p.add_argument("--btc-reorg-depth", type=int, default=6)
    p.add_argument("--rxd-claim-burial", type=int, default=2)
    # HOW MANY BLOCKS A CORRECTLY-FEE'D CLAIM MAY WAIT TO BE MINED (#511, wired to the CLI by #580).
    # Reserved by `_claim_floor_blocks` BEFORE burial starts counting, so it is subtracted from the
    # headroom the SAFE verdict needs. Under-setting it certifies SAFE at a height where the claim
    # cannot be mined in time; over-setting it only makes the tower page a squeeze sooner.
    #
    # MEASURE IT on your own node — it is the one term here an operator can. Watch a handful of
    # correctly-fee'd Radiant spends and count blocks from broadcast to inclusion; take the WORST,
    # not the median. Radiant has neither RBF nor CPFP, so a claim that misses cannot be
    # accelerated. The default is the shipped ESTIMATE, not a measurement.
    #
    # Left at None rather than defaulted to the estimate, so "the operator measured it" and "the
    # shipped estimate was used" stay distinguishable — `--rxd-claim-inclusion 2` from someone who
    # actually counted blocks is not the same fact as never passing the flag, and the startup
    # report says which one this run is.
    p.add_argument(
        "--rxd-claim-inclusion",
        type=int,
        default=None,
        help="blocks reserved for YOUR Radiant claim to be MINED before its burial starts counting "
        f"(default {ESTIMATED_RXD_CLAIM_INCLUSION_BLOCKS}, the shipped ESTIMATE — measure the worst "
        "broadcast-to-inclusion gap on your own node for a real-value run)",
    )
    p.add_argument("--margin-blocks", type=int, default=72)
    p.add_argument(
        "--burial-safety-factor",
        type=float,
        default=1.0,
        help="value-scaled burial margin: require cost-to-reorg >= factor x value at risk "
        "(default 1.0 = break-even, i.e. an attack costs exactly what it wins; raise for margin). "
        "Only bites with --rxd-difficulty/--rxd-reorg-cost-per-block set.",
    )
    # Value-scaled burial (audit follow-up): the tower must value-scale RXD claims the same way
    # the coordinator does, or it pages SAFE where the coordinator would SQUEEZE. The per-record
    # value comes from each swap's terms; the per-block reorg cost is this chain-wide flag.
    p.add_argument(
        "--rxd-reorg-cost-per-block",
        type=int,
        default=None,
        help="MEASURED marginal cost to reorg one Radiant block, in photons (enables value-scaled burial)",
    )
    p.add_argument(
        "--rxd-difficulty",
        type=float,
        default=None,
        help="Radiant network difficulty (radiant-cli getblockchaininfo). With --rxd-usd-per-hash "
        "and --rxd-price-usd this derives the per-block reorg cost AND stamps its provenance, so a "
        "stale figure fails closed instead of silently under-burying. Preferred over the raw flag.",
    )
    p.add_argument("--rxd-usd-per-hash", type=float, default=None, help="amortised USD cost of one SHA512/256 hash")
    p.add_argument("--rxd-price-usd", type=float, default=None, help="RXD price in USD, for converting work to photons")
    p.add_argument(
        "--reorg-cost-max-age-s",
        type=int,
        default=86_400,
        help="how long a reorg-cost measurement stays usable before the coordinator refuses it (default 1 day)",
    )
    p.add_argument(
        "--accept-flat-burial",
        action="store_true",
        help="dust opt-out: accept a flat (non-value-scaled) burial (value below the reorg cost)",
    )
    p.add_argument("--measured", action="store_true", help="use a measured MarginPolicy (recommended)")
    p.add_argument("--once", action="store_true", help="run a single tick and exit")
    p.add_argument("--allow-insecure", action="store_true", help="allow non-TLS ElectrumX")
    # #1 notification channel (in addition to the always-on log)
    p.add_argument("--webhook-url", help="POST pages to this webhook (ntfy/Pushover/Slack/custom)")
    p.add_argument(
        "--webhook-auth-header",
        help="DEPRECATED (process-table/shell-history exposure) optional 'Header: value' sent with the "
        "webhook; prefer --webhook-auth-header-file or PYRXD_WATCHTOWER_WEBHOOK_AUTH_HEADER",
    )
    p.add_argument(
        "--webhook-auth-header-file",
        help="read the 'Header: value' auth header from this (0600) file instead of the command line",
    )
    p.add_argument(
        "--webhook-secret",
        help="DEPRECATED (process-table/shell-history exposure) optional HMAC-SHA256 secret -> "
        "X-Watchtower-Signature header; prefer --webhook-secret-file or PYRXD_WATCHTOWER_WEBHOOK_SECRET",
    )
    p.add_argument(
        "--webhook-secret-file",
        help="read the HMAC-SHA256 secret from this (0600) file instead of the command line",
    )
    # #2 dead-man's switch: write a liveness file each tick (watched by pyrxd-watchtower-deadman)
    p.add_argument("--heartbeat-file", help="write a liveness heartbeat here each tick")
    # Operator -> watchtower ACK transport. Without this the un-ACK'd CRITICAL count can never
    # fall once a CRITICAL situation is paged, so an escalation monitor reading the heartbeat
    # would latch on forever. See FileAckInbox in gravity/watch/alerts.py.
    p.add_argument(
        "--ack-inbox",
        help="operator ACK inbox: append the CRITICAL page's ack: line, the swap_id and its situation "
        "key (e.g. `echo '<swap_id> <key>' >> FILE`); a bare swap_id works only when that swap has "
        "one open, un-ACKed CRITICAL situation. Drained once per tick; suppresses re-paging for that "
        "exact situation and drops it from the heartbeat's unacked_critical count. MUST be a "
        "0600 regular file you own (create it with `install -m 600 /dev/null FILE`) — anyone "
        "who can write it can silence a claim-race page.",
    )
    # ETH counter-leg (alert-only v3): watch RXD↔ETH swaps too. Read-only, no key, never touches p.
    p.add_argument(
        "--eth-rpc-url",
        action="append",
        help="Ethereum RPC URL to watch RXD<->ETH swaps (read-only; enables the ETH counter-leg source). "
        "Repeat it for endpoints of distinct operators: the counter-leg disposition is then read from all of "
        "them, and only an answer they agree on stops a page or marks a legacy record checked. With one, ETH "
        "pages are low-corroboration. Requires --eth-chain-id.",
    )
    p.add_argument(
        "--eth-chain-id",
        type=int,
        help="expected EIP-155 chain id for --eth-rpc-url (e.g. 1 mainnet, 11155111 Sepolia); "
        "the tower fails closed if the endpoint reports a different chain",
    )
    # THE ETH LEG'S FINALITY RESERVE. Left unset and un-settable, `assess_claim_finality` RAISES on
    # every depth-less (finalized-checkpoint) verdict, which `_decide_eth` turns into PAGE_SQUEEZED
    # "verify finality manually" — every tick, for the whole window between the maker's ETH claim
    # and its finalized checkpoint, on a perfectly healthy swap.
    #
    # Defaults to the registry value for --eth-chain-id (see `_eth_finalization_window_s_from_args`)
    # rather than to a number typed here: the window is a per-chain FACT with provenance (768s L1,
    # 900s OP-stack, 1200s Arbitrum, 6000s Linea), and one default would be wrong for all but one
    # chain. Reserves DIVIDE by the interval and are COMPARED against this, so a too-SMALL window
    # under-reserves and lets the gate say WAIT with too little margin — hence no fallback guess for
    # an unknown chain: it stays None (fail-closed, as today) and the operator is told to pass this.
    p.add_argument(
        "--eth-finalization-window-s",
        type=int,
        default=None,
        help="seconds the ETH counter leg's `finalized` tag lags the tip, reserved by the reorg "
        "gate (default: the vetted per-chain value for --eth-chain-id). Override only with a "
        "figure you can source; a smaller one collapses the finalization reserve.",
    )
    # v2 AUTONOMOUS refund (opt-in; DORMANT on a value-bearing network without --audit-cleared). Without
    # --refund-spk the tower is ALERT-ONLY (broadcasts nothing), byte-identical to v1.
    p.add_argument(
        "--unrecorded-fund-grace-blocks",
        type=int,
        default=DEFAULT_UNRECORDED_FUND_GRACE_BLOCKS,
        help=(
            "a BTC fund a swap record never took as its lock pages as interrupted once some source sees it "
            f"this many blocks deep (default {DEFAULT_UNRECORDED_FUND_GRACE_BLOCKS}). Keep it above the fund "
            "runner's min_confirmations: a runner still polling records the lock within a poll of that depth"
        ),
    )
    p.add_argument(
        "--network",
        default="bc",
        help="BTC network the tower acts on (bc/signet/tb/bcrt); autonomy is DORMANT on a value-bearing network without --audit-cleared",
    )
    p.add_argument(
        "--refund-spk",
        help="hex scriptPubKey of YOUR refund address — REQUIRED to arm autonomous refunds; every pre-signed "
        "refund's output must pay exactly this (a tampered on-disk blob paying elsewhere is refused)",
    )
    p.add_argument(
        "--audit-cleared",
        action="store_true",
        help="explicit opt-in to arm autonomy on a value-bearing network (a deliberate, dust-capped run; an "
        "external audit is the gate for any non-dust use)",
    )
    p.add_argument(
        "--autonomous-refund-cap-sats",
        type=int,
        default=10_000,
        help="max per-swap sats to auto-refund (hard-bound to the dust ceiling on a value-bearing network)",
    )
    p.add_argument(
        "--refund-blobs-dir", help="dir of <swap_id>.refund.json pre-signed refund blobs (default: --records-dir)"
    )
    p.add_argument("--btc-broadcast-url", help="mempool.space-style POST base for the armed broadcast (regtest/custom)")
    p.add_argument(
        "--accept-single-source",
        action="store_true",
        help="start with fewer RXD sources of distinct operators than --rxd-quorum (a WARNING names them) "
        "instead of refusing. It does NOT let the autonomous refund broadcast on a single-source read: that "
        "is --auto-refund-on-single-source",
    )
    p.add_argument(
        "--auto-refund-on-single-source",
        action="store_true",
        help="permit the autonomous refund (--refund-spk) to broadcast on a single-source (low-corroboration) "
        "RXD read, or a single-source BTC spender read (--quorum 1, or one Esplora). Off by default: a single "
        "source's 'not locked' or 'unspent' then pages instead of broadcasting. Separate from "
        "--accept-single-source, which only lets the tower start",
    )
    claim = p.add_argument_group(
        "autonomous claim (off by default)",
        "Claim the Radiant covenant of a BTC swap with a hot fee key. Plain RXD only.",
    )
    claim.add_argument("--arm-claim", action="store_true", help="broadcast the covenant claim when it is due")
    claim.add_argument(
        "--acknowledge-unaudited-swap-stack",
        action="store_true",
        help="required with --arm-claim: the swap stack has had no external audit",
    )
    claim.add_argument(
        "--rxd-network",
        choices=("mainnet", "testnet", "regtest"),
        default="mainnet",
        help="the Radiant network the claim is made on (--network is Bitcoin's)",
    )
    claim.add_argument(
        "--claim-max-photons",
        type=int,
        help="largest swap amount claimed automatically (required on mainnet and testnet; no default)",
    )
    claim.add_argument("--claim-fee-wif-file", help="0600 file holding the WIF of a wallet used only for claim fees")
    claim.add_argument(
        "--claim-fee-outpoint",
        action="append",
        metavar="TXID:VOUT",
        help=f"an output of the fee wallet to pay claim fees with (repeat, 1 to {MAX_FEE_OUTPOINTS}); no other "
        "output of the wallet is used",
    )
    claim.add_argument(
        "--claim-fee-cap-photons", type=int, help="most photons of fee inputs this process hands out in total"
    )
    claim.add_argument(
        "--claim-fee-max-input-photons",
        type=int,
        default=50_000_000,
        help="largest named fee output used (a claim pays its whole fee input to the miner)",
    )
    claim.add_argument("--claim-context-dir", help="dir of <swap_id>.claim.json files (default: --records-dir)")
    return p


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse, and record WHICH measured-only flags were actually typed.

    The presence set has to be taken here because it is the only place with the argv: a parsed
    ``Namespace`` cannot tell "the operator passed the default" from "the operator passed
    nothing", and that difference is a whole class of silently-dropped flags (see
    :func:`_supplied_policy_flags`). Every caller of ``_policy_from_args`` in this tree reaches it
    through here, so the refusal downstream sees a real presence set on every shipped path.
    """
    args = _build_parser().parse_args(argv)
    setattr(args, _SUPPLIED_ATTR, _supplied_policy_flags(argv))
    setattr(args, _SUPPLIED_CLAIM_ATTR, _supplied_flags(argv, _CLAIM_FLAGS))
    return args


def apply_acks(alerter: AckingAlerter, lines: list[str]) -> None:
    """Apply drained ACK-inbox lines, ``<swap_id>`` or ``<swap_id> <situation key>`` (third Mythos
    pass, F2)."""
    for line in lines:
        swap_id, _, key = line.partition(" ")
        if not alerter.ack(swap_id, key or None):
            # ACKs are inert for an unknown/uncritical swap, and a bare id is refused when the swap
            # has more than one open, un-ACKed CRITICAL situation (DedupAlerter.ack records nothing), but say
            # so: it is an operator typo, an ambiguous ACK on a time-critical page, or someone probing
            # the inbox to silence one.
            logger.warning(
                "ACK %r ignored — no CRITICAL situation it names unambiguously; "
                "write the page's ack: line (swap id and situation key)",
                line,
            )


def _require_acking_alerter(alerter: object, ack_inbox: str) -> AckingAlerter:
    """Fail loudly at startup when ``--ack-inbox`` is configured against an alerter that
    cannot consume ACKs.

    PROBE, don't assume — the same discipline the heartbeat already applies to
    ``unacked_critical_count``. ``ack`` is a :class:`DedupAlerter` capability, not part of
    the reconciler's ``Alerter`` port, so an alerter without it used to raise
    ``AttributeError`` inside the per-tick hook. ``run_loop`` guards that hook (a hook
    fault must not stop the reconcile loop), so the tower kept running and merely logged
    — but ``FileAckInbox.drain`` had *already* renamed the inbox aside and deleted it, so
    every acknowledgement the operator sent was consumed and destroyed, every tick, while
    the un-ACK'd CRITICAL count stayed latched. Refusing to start is the honest answer:
    an operator who configured an ACK transport must not be handed a dead one.
    """
    if not isinstance(alerter, AckingAlerter):
        raise ValidationError(
            f"--ack-inbox {ack_inbox} needs an alerter exposing ack(swap_id) (DedupAlerter does); "
            f"{type(alerter).__name__} does not — refusing to start with a dead ACK path"
        )
    return alerter


def _build_alert_channel(args: argparse.Namespace, session: aiohttp.ClientSession) -> AlertChannel:
    """Always log; additionally POST to an authenticated webhook if configured."""
    channels: list[AlertChannel] = [LoggingAlertChannel()]
    if args.webhook_url:
        auth = None
        auth_header = _resolve_secret(
            args.webhook_auth_header,
            args.webhook_auth_header_file,
            "PYRXD_WATCHTOWER_WEBHOOK_AUTH_HEADER",
            flag="--webhook-auth-header",
        )
        if auth_header:
            key, _, val = auth_header.partition(":")
            auth = {key.strip(): val.strip()}
        secret = _resolve_secret(
            args.webhook_secret,
            args.webhook_secret_file,
            "PYRXD_WATCHTOWER_WEBHOOK_SECRET",
            flag="--webhook-secret",
        )
        channels.append(WebhookAlertChannel(args.webhook_url, session=session, auth_header=auth, hmac_secret=secret))
    return channels[0] if len(channels) == 1 else CompositeAlertChannel(*channels)


async def _amain(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    args = _parse_args(argv)
    policy = _policy_from_args(args)
    _report_claim_reserves(policy, requested_inclusion_blocks=args.rxd_claim_inclusion)
    claim_wif = _check_claim_args(args, policy)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):  # Windows / restricted envs
            loop.add_signal_handler(sig, stop.set)

    # Esplora set for multi-source claim DETECTION (exact repeats dropped, order preserved). Default a
    # free second source so corroboration is ON out of the box (red-team MEDIUM). Detection is
    # any-of, so a repeated host costs nothing there; the funding QUORUM built from this list counts
    # by source (`MultiSourceBtcFundingReader.from_endpoints` -> `source_key`), not by this dedupe.
    esploras = _esplora_urls(args)

    # Anti-silent-failure defaults (red-team MEDIUM): without a webhook AND a heartbeat file, paging
    # is log-only and the cross-process dead-man's-switch is DISABLED. Warn loudly at startup.
    if not args.webhook_url and not args.heartbeat_file:
        logger.critical(
            "WATCHTOWER RUNNING DEGRADED: no --webhook-url (paging is LOG-ONLY) and no --heartbeat-file "
            "(the dead-man's-switch is DISABLED — a crash/wedge will NOT be detected). Configure at least "
            "one before relying on this tower."
        )

    # Boot-time timing-safety preflight (config-only, no chain reads). Fail fast on a footgun config
    # rather than false-paging (or paging too late) in production — see docs/runbooks/watchtower-operations.md.
    least_tick_s = CLAIM_TICK_DEFAULT_S if args.arm_claim else 30.0
    effective_tick_timeout = (
        args.tick_timeout_s if args.tick_timeout_s is not None else max(4.0 * args.poll_interval_s, least_tick_s)
    )
    timing_problems = preflight_timing(
        poll_interval_s=args.poll_interval_s,
        tick_timeout_s=effective_tick_timeout,
        safety_window_blocks=args.safety_window_blocks,
        rxd_block_interval_s=args.rxd_block_interval_s,
        deadman_max_silence_s=args.deadman_max_silence_s,
    )
    for problem in timing_problems:
        (logger.error if problem.severity == "error" else logger.warning)("timing preflight: %s", problem.message)
    if any(p.severity == "error" for p in timing_problems):
        logger.error("refusing to start on a timing-unsafe config (fix the errors above)")
        return 2

    # An armed claim reads and sends inside one tick, so one source that hangs must cost less there.
    btc_timeout_s = CLAIM_CLIENT_TIMEOUT_S if args.arm_claim else None
    reader = _build_funding_reader(args.network, esploras, args.quorum, timeout_s=btc_timeout_s)
    # A limit on each call does not limit a tick: a source far slower than the others is also cut for
    # the rest of the tick once it has used its share of the budget.
    allowances = None
    if args.arm_claim:
        allowances = SourceAllowances(SOURCE_ALLOWANCE_SHARE * effective_tick_timeout)
        reader = reader.wrapped(lambda r: _on_allowance(r, allowances, "Esplora", r.source_key))
    async with contextlib.AsyncExitStack() as stack:
        http_session = await stack.enter_async_context(aiohttp.ClientSession())
        electrumx_clients: list = []
        rxd_source, rxd_corroborated = await _build_rxd_source(args, stack, electrumx_clients, allowances)
        # Before the refund's own Esplora, which a tick asks only to send a refund, can join a group.
        never_cut = () if allowances is None else allowances.groups_never_cut()
        eth_source = await _build_eth_source(args, stack)
        refunder = _build_executor(args, stack, allowances)  # None unless --refund-spk
        claimer: ArmedClaimExecutor | None = None
        budget_warning: TickBudgetWarning | None = None
        tick_budget = effective_tick_timeout
        if claim_wif is not None:
            arm = functools.partial(
                build_claim_executor,
                wif=claim_wif,
                clients=electrumx_clients,
                network=args.rxd_network,
                fee_outpoints=args.claim_fee_outpoint,
                fee_cap_photons=args.claim_fee_cap_photons,
                fee_max_input_photons=args.claim_fee_max_input_photons,
                context_dir=args.claim_context_dir or args.records_dir,
                claim_status_source=_build_btc_claim_source(http_session, esploras, reader, btc_timeout_s, allowances),
                claim_bytes_source=_ClaimBytesFromAny(http_session, esploras, allowances),
                policy=policy,
                max_claim_photons=args.claim_max_photons,
                accept_single_source=args.accept_single_source and args.rxd_network in AUDIT_CLEARED_NETWORKS,
                rxd_depth_corroborator=rxd_source if isinstance(rxd_source, MultiSourceRxdChainSource) else None,
            )
            claimer = ArmedClaimExecutor(arm, arm_timeout_s=min(ARM_TIMEOUT_S, 0.75 * tick_budget))
            budget_warning = TickBudgetWarning(args.records_dir, tick_budget, never_cut)
            budget_warning.check()
            await claimer.try_arm(startup=True)
        executor: Executor | None = refunder
        if claimer is not None:
            executor = claimer if refunder is None else CompositeExecutor(refunder, claimer)
        reconciler = build_reconciler(
            records_dir=args.records_dir,
            rxd_source=rxd_source,
            rxd_corroborated=rxd_corroborated,
            btc_funding_reader=reader,
            http_session=http_session,
            mempool_base_urls=esploras,
            policy=policy,
            safety_window_blocks=args.safety_window_blocks,
            alert_channel=_build_alert_channel(args, http_session),
            eth_source=eth_source,
            executor=executor,
            legacy_unresolved_page_after_s=args.legacy_unresolved_page_after_s,
            btc_network=args.network,
            unrecorded_fund_grace_blocks=args.unrecorded_fund_grace_blocks,
            btc_timeout_s=btc_timeout_s,
            allowances=allowances,
        )
        # Wire the un-ACK'd CRITICAL count into the heartbeat. Without this the emitted beat
        # carries no `unacked_critical` key at all, so an external escalation monitor has
        # nothing to read and cannot distinguish "no outstanding pages" from "not wired".
        # Reconciler.alerter exists precisely for this (see its docstring).
        alerter = reconciler.alerter
        unacked = getattr(alerter, "unacked_critical_count", None)
        # The LOG heartbeat needs the same count: `default_heartbeat` raises its tick line to ERROR
        # when un-ACK'd CRITICALs are outstanding, and without the source wired it defaulted to the
        # "not wired" -1 forever — so that escalation never fired and the log line reported -1 while
        # the FILE heartbeat carried the real count.
        heartbeat = default_heartbeat(logger, unacked_critical=unacked)
        if args.heartbeat_file:
            # The opened counter lets the escalation monitor see a CRITICAL that opens while an older,
            # already escalated one is still un-ACKed (the count alone never returns to zero then).
            opened = getattr(alerter, "critical_opened_count", None)
            heartbeat = combine_heartbeats(
                heartbeat,
                FileHeartbeat(args.heartbeat_file, unacked_critical=unacked, critical_opened=opened),
            )
        # Drain the operator ACK inbox once per tick, before the reconciler decides. An ACK is
        # never double-consumed (FileAckInbox.drain renames the inbox aside atomically); one written
        # in the instant around the rename can be dropped, and its page keeps firing (see drain).
        tick_hooks: list[Callable[[], None]] = []
        if args.ack_inbox:
            acking_alerter = _require_acking_alerter(alerter, args.ack_inbox)
            ack_inbox = FileAckInbox(args.ack_inbox)

            def _drain_acks() -> None:
                apply_acks(acking_alerter, ack_inbox.drain())

            tick_hooks.append(_drain_acks)
        if claimer is not None:
            warned: set[str] = set()

            def _claim_tick() -> None:
                claimer.new_tick()
                if budget_warning is not None:
                    budget_warning.check()
                warn_missing_contexts(args.records_dir, args.claim_context_dir or args.records_dir, warned)

            tick_hooks.append(_claim_tick)
            if allowances is not None:
                tick_hooks.insert(0, allowances.new_tick)  # first: a later hook that raises must not stop it
        on_tick_start: Callable[[], None] | None = None
        if tick_hooks:

            def on_tick_start() -> None:
                for hook in tick_hooks:
                    hook()

        rxd_desc = (
            ", ".join(redacted_url(u) for u in (args.rxd_electrumx_url or []))
            if args.rxd_backend == "electrumx"
            else f"ssh-tr:{args.ssh_host}/{args.ssh_container}"
        )
        acts: list[str] = []
        if refunder is not None:
            acts.append("autonomous refund configured (armed or dormant per the status line above)")
        if claimer is not None:
            acts.append(
                f"autonomous claim armed on {args.rxd_network}"
                if claimer.armed
                else f"autonomous claim requested on {args.rxd_network}, NOT ARMED yet (tried again when due)"
            )
        mode = "; ".join(acts) if acts else "ALERT-ONLY (broadcasts nothing)"
        logger.info(
            "watchtower started: records=%s rxd=%s mempool=%s poll=%.0fs network=%s — %s",
            args.records_dir,
            rxd_desc,
            redacted_url(args.mempool_base_url),
            args.poll_interval_s,
            args.network,
            mode,
        )
        ticks = await run_loop(
            reconciler,
            interval_s=args.poll_interval_s,
            stop=stop,
            on_heartbeat=heartbeat,
            on_tick_start=on_tick_start,
            max_iterations=1 if args.once else None,
            tick_timeout_s=tick_budget,
        )
    with contextlib.suppress(Exception):
        await reader.close()
    logger.info("watchtower stopped after %d tick(s)", ticks)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Console-script shell. Returns the process exit code (0 ok, 1 config error, 2 unsafe timing).

    The tower's config checks live in package code, so they raise typed
    :class:`~pyrxd.security.errors.RxdSdkError`\\ s — an application that imports and calls
    ``_build_rxd_source``/``_build_executor`` must be able to CATCH a bad config, not have its
    process killed by a bare ``SystemExit``. This is the one place that becomes an exit code,
    and it is the same code (1, message on stderr) the ``SystemExit`` produced.
    """
    try:
        return asyncio.run(_amain(argv))
    except RxdSdkError as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
