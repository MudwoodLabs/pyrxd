"""HTLC swap watchtower: pages by default, with opt-in executors.

The brain of the watchtower: a persistent reconciliation loop that watches the
chain for in-flight swaps and, when a time-critical action becomes due, **pages
the operator** with the exact action + deadline. By default it holds no key and broadcasts
nothing; ``--refund-spk`` and ``--arm-claim`` each add an executor that does (see
``docs/plans/2026-06-03-feat-htlc-swap-watchtower-plan.md`` and ``README.md``).

Layering: this subpackage is the "brain" + thin transports/loop helper. It imports
downward only (``gravity`` → ``btc_wallet``/``network``), never the reverse. The
operational entrypoints are :mod:`pyrxd.gravity.watch.run` (the tower, console script
``pyrxd-watchtower``), :mod:`pyrxd.gravity.watch.deadman` (the independent
dead-man's-switch monitor — "is the tower alive?" — console script
``pyrxd-watchtower-deadman``), and :mod:`pyrxd.gravity.watch.escalation` (the
second-channel escalation monitor — "is the OPERATOR alive?" — console script
``pyrxd-watchtower-escalate``). All three are deliberately
NOT part of the ``pyrxd`` CLI itself: the tower's v2 refund path is a real (dust-capped,
audit-gated) broadcaster, and the shipped ``pyrxd`` command has zero broadcast surface
for the cross-chain stack by design (see ``src/pyrxd/cli/swap_cmds.py``). The old
``scripts/watchtower_run.py`` / ``scripts/watchtower_deadman.py`` paths still work as
thin back-compat shims.

The decision core (:func:`decide`) CONSUMES the audited gate functions
``assess_claim_finality`` and ``taker_refund_window_open`` from
``swap_coordinator`` — it never re-derives finality. That is the audit-relevant
invariant: the watchtower is a driver, not a second finality brain.
"""

from __future__ import annotations

from pyrxd.gravity.watch.adapters import (
    CallbackAlertChannel,
    CompositeAlertChannel,
    ElectrumRxdChainSource,
    JsonDirRecordStore,
    LoggingAlertChannel,
    MempoolClaimBytesSource,
    MultiSourceRxdChainSource,
    OutspendBtcClaimSource,
    WebhookAlertChannel,
    mempool_space_outspend,
    mempool_space_tx_hex,
    page_to_dict,
)
from pyrxd.gravity.watch.alerts import (
    AckingAlerter,
    AlertChannel,
    DedupAlerter,
    FileAckInbox,
    Page,
    Severity,
)
from pyrxd.gravity.watch.claim_executor import (
    ClaimBytesSource,
    ClaimExecutor,
    CovenantClaimContext,
    load_claim_context,
)
from pyrxd.gravity.watch.daemon import combine_heartbeats, default_heartbeat, run_loop
from pyrxd.gravity.watch.decide import (
    Decision,
    Intent,
    LegacyCheck,
    Observations,
    decide,
    decide_legacy,
)
from pyrxd.gravity.watch.escalation import (
    BeatReading,
    EscalationMonitor,
    EscalationState,
    EscalationVerdict,
    read_beat,
    run_escalation_monitor,
)
from pyrxd.gravity.watch.eth_adapters import RpcEthChainSource
from pyrxd.gravity.watch.executor import (
    CompositeExecutor,
    ExecOutcome,
    Executor,
    NullExecutor,
    PresignedRefund,
    RefundExecutor,
    load_presigned_refund,
    make_refund_broadcaster,
)
from pyrxd.gravity.watch.heartbeat import (
    HEARTBEAT_SCHEMA_VERSION,
    DeadMansSwitch,
    DeadManVerdict,
    FileHeartbeat,
    heartbeat_age_s,
    run_monitor,
)
from pyrxd.gravity.watch.quorum import (
    BtcClaimSource,
    BtcClaimStatus,
    ChainObserver,
    EthChainSource,
    EthClaimStatus,
    RxdChainSource,
)
from pyrxd.gravity.watch.reconciler import (
    Alerter,
    Observer,
    Reconciler,
    ReconcileResult,
    RecordStore,
)

__all__ = [
    "HEARTBEAT_SCHEMA_VERSION",
    "AckingAlerter",
    "AlertChannel",
    "Alerter",
    "BeatReading",
    "BtcClaimSource",
    "BtcClaimStatus",
    "CallbackAlertChannel",
    "ChainObserver",
    "ClaimBytesSource",
    "ClaimExecutor",
    "CompositeAlertChannel",
    "CompositeExecutor",
    "CovenantClaimContext",
    "DeadManVerdict",
    "DeadMansSwitch",
    "Decision",
    "DedupAlerter",
    "ElectrumRxdChainSource",
    "EscalationMonitor",
    "EscalationState",
    "EscalationVerdict",
    "EthChainSource",
    "EthClaimStatus",
    "ExecOutcome",
    "Executor",
    "FileAckInbox",
    "FileHeartbeat",
    "Intent",
    "JsonDirRecordStore",
    "LegacyCheck",
    "LoggingAlertChannel",
    "MempoolClaimBytesSource",
    "MultiSourceRxdChainSource",
    "NullExecutor",
    "Observations",
    "Observer",
    "OutspendBtcClaimSource",
    "Page",
    "PresignedRefund",
    "ReconcileResult",
    "Reconciler",
    "RecordStore",
    "RefundExecutor",
    "RpcEthChainSource",
    "RxdChainSource",
    "Severity",
    "WebhookAlertChannel",
    "combine_heartbeats",
    "decide",
    "decide_legacy",
    "default_heartbeat",
    "heartbeat_age_s",
    "load_claim_context",
    "load_presigned_refund",
    "make_refund_broadcaster",
    "mempool_space_outspend",
    "mempool_space_tx_hex",
    "page_to_dict",
    "read_beat",
    "run_escalation_monitor",
    "run_loop",
    "run_monitor",
]
