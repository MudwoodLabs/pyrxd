# `pyrxd.gravity.watch` — HTLC swap watchtower

The **brain** of the watchtower. A persistent reconciliation loop watches the chain
(BTC **and** ETH counter-legs) for in-flight swaps and, when a time-critical action is
due, **pages the operator** with the exact one-shot step + deadline. By default the tower
holds no key, never touches the preimage `p` and broadcasts nothing. Two
autonomous actions are off unless turned on: the **keyless BTC refund** (`--refund-spk`,
v2 below) and the **covenant claim** (`--arm-claim`, which holds a hot fee key and takes `p`
from the maker's BTC claim to build the claim).
Everything else is alert-only. It is a driver, not a second finality brain.

Plan: `docs/plans/2026-06-03-feat-htlc-swap-watchtower-plan.md` ·
Phase-0 verification: `docs/brainstorms/gravity-ref-spike/WATCHTOWER_PHASE0_VERIFICATION_2026-06-03.md`

## Layering

```
RecordStore ─┐                                    ┌─ AlertChannel (authenticated; shell)
             ▼                                    ▼
        Reconciler.tick()  →  decide()  →  DedupAlerter.handle() → Page
             ▲                  ▲
   ChainObserver.observe() ─────┘   (consumes assess_claim_finality +
   (BtcClaimSource + RxdChainSource) taker_refund_window_open — never re-derives)
```

- **`decide.py`** — pure `decide(record, observations, policy, safety_window_blocks) → Decision`.
- **`reconciler.py`** — the loop body: list active swaps → observe → decide → route pages. Per-swap-id single-flight; per-swap fail-closed (a failure becomes `PAGE_SQUEEZED`, the loop never crashes). The **daemon shell owns the sleep/poll loop**, so the brain never sleeps.
- **`quorum.py`** — `ChainObserver` builds `Observations`. BTC depth is quorum-agreed (shell backs `BtcClaimSource.confirmations` with `MultiSourceBtcFundingReader`); RXD depth is now quorum-agreed too (shell backs it with `MultiSourceRxdChainSource` over ≥2 Radiant readers of distinct operators — by registered domain, or an operator pyrxd ships knowledge of; the watchtower takes no operator declaration — wired by default; several URLs of one operator count once). A corroborated RXD read clears `low_corroboration`; a single-source fallback stays flagged (a false RXD read → a false *page*, never a false broadcast). A single-source BTC spender read (`--quorum 1`, or one Esplora) sets it too, and its "refund buried" is read as still pending (#850 PR 9b).
- **`alerts.py`** — `DedupAlerter` maps a `Decision` → severity + `Page`, deduped by swap and situation (the intent and the decision's `situation` tag, which every page that can be CRITICAL and every refund page carries; a situation stays open until it has been absent for `situation_hold_ticks` ticks, keeps the highest severity it paged at while open, a WARN/INFO pages once while open, and an ACK names its situation on the page's `ack:` line and ends when that situation closes); dedup advances only after a successful send (transient channel failures retry). Time-critical CRITICAL pages (`PAGE_CLAIM`/`PAGE_SQUEEZED`) **re-page** on a tick-count backoff (`repage_critical_every_ticks`, default every tick) until the situation resolves, so a single missed page on a claim/squeeze race cannot silently lose funds; WARN/INFO page once per situation.
- **`heartbeat.py`** — `FileHeartbeat` (the tower's cross-process beat, now versioned by `schema_version`) + `DeadMansSwitch` (**is the tower alive?**).
- **`escalation.py`** — `EscalationMonitor` (**is the OPERATOR alive?**): reads the beat's `unacked_critical` and, when it persists past a time threshold measured in the tower's own clock, pages a *distinct* channel. Fail-closed: an absent count refuses startup, the `-1` sentinel escalates immediately, a stale beat defers to the dead-man's-switch.

## Intent truth table (`decide`)

| Situation (observed) | Intent | Operator action |
|---|---|---|
| terminal `record.state` | `RETIRE` | stop watching |
| `counter_chain == "eth"` | (routed to `_decide_eth`) | alert-only ETH claim-race / refund pages |
| maker claimed + gate **SAFE** | `PAGE_CLAIM` | `taker_scrape_and_claim_asset` before deadline |
| maker claimed + gate **WAIT** | `WATCH` | none (awaiting reorg-safe burial) |
| maker claimed + gate **SQUEEZED** | `PAGE_SQUEEZED` | decide: `taker_claim_asset_from_vulnerable` vs accept loss |
| maker claimed + un-assessable (missing depth / `now<lock`) | `PAGE_SQUEEZED` | verify finality manually (fail-closed) |
| `ASSET_VULNERABLE` | `PAGE_SQUEEZED` | winner-take-all decision |
| `PARAMS_MISMATCH` | `PAGE_REFUND` | `taker_refund_btc` |
| `BOTH_LOCKED` + refund due | `PAGE_REFUND` | `mutual_refund` (broadcast once both timeouts elapse) |
| `MAKER_STALLS` (unreachable post-fix) | `PAGE_SQUEEZED` | investigate — no clean step (FSM finding #2) |
| `BOTH_LOCKED` (not yet due) / `NEGOTIATED` / `BTC_LOCKED` | `WATCH` | none |

**Chain truth dominates a lagging record:** if the maker's claim is observed on-chain,
the claim race is assessed even if `record.state` is still `BOTH_LOCKED`.

## Composition (the shell wires the real ports)

```python
reconciler = Reconciler(
    store=record_store,  # RecordStore: the operator's in-flight swaps
    observer=ChainObserver(btc=btc_src, rxd=rxd_src, rxd_corroborated=True),  # True with a ≥2-source RXD quorum
    alerter=DedupAlerter(channel=alert_channel),
    policy=margin_policy,  # gravity.swap_coordinator.MarginPolicy
    safety_window_blocks=6,
)
while True:  # ← the shell's loop, not the brain's
    await reconciler.tick()
    await asyncio.sleep(poll_interval_s)
```

## Status & scope (as of pyrxd 0.7.0)

**Shipped** — all behind the external-audit gate for non-dust value:

- **v1 — alert-only, BTC.** This package's core: watch + page, no broadcast, no keys, no `p`. Authenticated `WebhookAlertChannel` (HMAC) + a cross-process dead-man's-switch (`FileHeartbeat` + `DeadMansSwitch`, via `pyrxd-watchtower-deadman`) + a cross-process second-channel escalation monitor (`EscalationMonitor`, via `pyrxd-watchtower-escalate`). Entrypoints: `pyrxd-watchtower`, `pyrxd-watchtower-deadman`, `pyrxd-watchtower-escalate` (the `scripts/watchtower_*.py` paths remain as back-compat shims).
- **alert-only v3 — ETH counter-leg watching.** Keyless, read-only `RpcEthChainSource` (`eth_adapters.py`) + `ChainObserver` routing by `counter_chain`; `decide()` mirrors the BTC branches, consuming the audited finality gate via a depth-less verdict. Still no broadcast / no keys.
- **v2 — autonomous BTC refund (DORMANT-by-construction, dust-capped).** Keyless (re-sends operator-pre-signed bytes; the key signs once at setup via `scripts/presign_refund.py`), refund-only, capped to the dust ceiling, and a structural no-op on a value-bearing network without an explicit `--audit-cleared` opt-in. That dormancy comes from `run.py`, which builds the broadcast sink only on a test network or with `--audit-cleared`; `make_refund_broadcaster` does not gate (the `require_audit_cleared` it calls has been a no-op since 0.9.0), so a library caller who injects a live broadcaster gets a live executor. Operator harness `scripts/watchtower_dust_run.py` won't emit a funding address unless the refund reconstructs from on-disk state; proven on a mainnet dust run.

**Remaining (the todo):**

- **Hard gate:** an external security audit **and** a genuine *two-party adversarial* run — every run so far is single-operator (a plumbing proof, not adversarial safety). Blocks all non-dust value.
- **RXD multi-source quorum — DONE (#187):** `MultiSourceRxdChainSource` composes ≥2 Radiant readers of distinct operators, by registered domain or an operator pyrxd ships knowledge of (one operator, one vote: a repeated one is refused; MAX-aggregated covenant depth, reachability-gated absence, fail-closed below quorum), wired by default in `watchtower_run.py` (2-of-2 public ElectrumX) so a default tower run is `rxd_corroborated`. What remains is operational (choose endpoints whose operators are genuinely independent — see the operator limit in `pyrxd.network.source_identity`) and that broadening autonomy *beyond dust* is still audit-gated. `MultiSourceEthRpc` is the still-open ETH analogue (single-source detection can *delay*, never lose, a page).
- **Broaden autonomous actions** (each audit-gated; each needs the live capped-fee-key custody seam `RadiantLeg.fee_source`): RXD-covenant refund (not pre-signable), `mutual_refund` (two broadcasts), the autonomous **claim** (`taker_scrape_and_claim_asset` — scrape `p`, fire a reorg-gated Glyph claim before `t_rxd`; highest value, biggest lift), and ETH-leg autonomy (verify the real `EthHtlc.sol` `refund()` guard first). The ETH disposition reader drops an endpoint that fails or nominates more than `MAX_NOMINATIONS_PER_ENDPOINT` transactions, while its `single_source` flag reports the configured panel: an ETH executor must count the endpoints that actually answered before it broadcasts.
  - **Autonomous claim — wired behind `--arm-claim`, off by default** (`claim_arming.py`, `claim_executor.py`). It claims the covenant of a BTC swap for plain RXD only, with a hot fee key drawn from a capped pool of the outputs of a dedicated wallet that the operator names with `--claim-fee-outpoint` (`claim_fee_pool.py`), reading through one ElectrumX client per operator (`claim_client.py`). `decide()` arms it via the typed `Decision.autonomous_asset_claim` (BTC SAFE branch ONLY, never ETH), and the executor re-reads the covenant and the claim depth and re-runs `assess_claim_finality` before broadcasting. FT, NFT and ETH swaps still page a person. How to arm it, what each flag bounds and what one server can do are in [`docs/runbooks/watchtower-operations.md`](../../../../docs/runbooks/watchtower-operations.md#arming-the-autonomous-claim). It has had no external audit and has not been shown to work on mainnet; treat it as UNVERIFIED in any run report.
- **ETH polish:** wire `FinalityStallTracker` into the live tower (point-in-time finality only today; an across-time stall still SQUEEZES via the RXD deadline math).
- **Second-channel escalation — DONE.** Time-critical CRITICAL pages re-page on a backoff and can be quieted by the operator-ACK inbox (`FileAckInbox` → `run_loop(on_tick_start=…)` → `DedupAlerter.ack`); the un-ACK'd CRITICAL count rides on the heartbeat (`unacked_critical`); and `escalation.py` (`EscalationMonitor`, console script `pyrxd-watchtower-escalate`) is the **automatic** consumer that used to be the open piece — a separately-supervised third process that pages a **different** channel when the count persists. Threshold is measured in the *tower's* clock (beat `ts` deltas, not monitor ticks); state (`first_unacked_ts`) is persisted 0600 beside the heartbeat so a restart loop cannot rewind it; a missing count key or the `-1` sentinel is read as **blind**, never as zero (refuse-to-start / escalate-immediately respectively); a stale beat does NOT double-page the dead-man's-switch's alarm (one edge-triggered WARN instead); and it refuses to start if its webhook equals the tower's. Heartbeat payloads now carry `schema_version` and the monitor refuses one it does not know. What is still operational, not code: actually running the escalation channel on an independent transport.
- **Residuals:** below-quorum-inside-window can co-fire claim+refund into a hold-that-loses (accepted residual: hold + CRITICAL operator fallback); dedup/`SeenStore` durability across restarts.

Plans: `docs/plans/2026-06-03-feat-htlc-swap-watchtower-plan.md` (v1) + `docs/plans/2026-06-05-feat-watchtower-v2-refund-autonomy-plan.md` (v2) — honor the divergent-panel corrections noted there.
