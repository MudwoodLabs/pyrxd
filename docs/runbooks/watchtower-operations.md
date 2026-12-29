# Watchtower operations runbook

How to **run** the Gravity HTLC swap watchtower safely — start, restart, upgrade, rotate keys, and
take a maintenance window — without defeating its own safety design. For *vulnerability* handling see
[`incident-response.md`](incident-response.md); this page is day-to-day operation.

> **Posture.** By default the watchtower is **alert-only and keyless** — it broadcasts nothing and
> pages the operator with the exact one-shot coordinator step + deadline. Two autonomous paths are off
> unless you turn them on: the pre-signed BTC refund (`--refund-spk`) and the Radiant covenant claim
> (`--arm-claim`, see [Arming the autonomous claim](#arming-the-autonomous-claim)). See [the as-is posture decision](../solutions/design-decisions/autonomous-claim-executor-as-is-posture.md).

## The three-process model (read this first)

The watchtower is **three independent processes** that talk only through files:

| Process | Console script | Role |
|---|---|---|
| Tower | `pyrxd-watchtower` | Polls the chains each `--poll-interval-s`, decides per swap, **pages** on a due action, drains the operator `--ack-inbox`, and **writes the heartbeat file** every tick. |
| Dead-man's-switch | `pyrxd-watchtower-deadman` | Watches that heartbeat file; if it goes stale past `--max-silence-s`, **pages that the tower itself is down**. Answers *is the tower alive?* |
| Escalation monitor | `pyrxd-watchtower-escalate` | Reads the heartbeat's `unacked_critical`; if a CRITICAL page stays unacknowledged past `--escalate-after-s`, **pages a different channel**. Answers *is the operator alive?* |

```
tower ──writes──▶ heartbeat.json ──▶ dead-man's-switch  ──▶ channel A (tower down)
                        │
                        └──────────▶ escalation monitor ──▶ channel B (nobody is answering)
   operator ──appends──▶ ack-inbox ──▶ tower  (clears unacked_critical)
```

(The old `python scripts/watchtower_run.py` / `scripts/watchtower_deadman.py` paths still work as
thin shims over the same code.)

**Footgun #1 — supervise all three, independently.** The dead-man's-switch exists to catch a *crashed
or hung tower*; the escalation monitor exists to catch a *page nobody is reading*. If you run only the
tower, a crash is silent. If a single supervisor unit restarts them together, a supervisor failure
takes down the watchdogs too. Run them as **three separate** supervised units (three systemd services,
three containers, etc.) so any one can outlive the others. Use `Restart=on-failure`: both monitors
exit non-zero on a misconfiguration you must see, and are the backstops that must come back.

**Footgun #4 — three channels, or the escalation is theatre.** The escalation monitor **refuses to
start** if its `--webhook-url` equals the tower's (pass the tower's URL as `--primary-webhook-url` so
it can check; `--allow-same-channel` overrides for smoke tests). It warns if the two merely share a
host. If the reason the operator is missing the page is a muted app or a dead receiver, escalating
into the same app or receiver changes nothing.

## Prerequisites

- A `--records-dir` of `SwapRecord` JSON files (what the coordinator persists per swap).
- RXD sources of at least `--rxd-quorum` (default 2) distinct operators: the shipped defaults (two
  operators) when no `--rxd-electrumx-url` is given, or your own list (`--rxd-electrumx-url wss://…`,
  repeatable), optionally plus your own node's radiant-cli over ssh (`--rxd-include-node`, or
  `--rxd-backend ssh-tr` for the node alone; `--ssh-host <your node host> --ssh-container <your node
  container>`, both required). Sources are counted by operator, so several URLs of one operator count
  once. With `--rxd-quorum` equal to the number of sources, one source that does not answer stops the
  refund and pages. **Fewer sources than the quorum refuses to start**; `--accept-single-source` starts anyway
  with a WARNING naming the sources, and `--rxd-quorum 1` asks for single-source operation outright.
  Neither lets the autonomous refund broadcast on a single-source read: that takes its own flag,
  `--auto-refund-on-single-source`.
- BTC depth + claim detection: defaults to mempool.space / Esplora (`--mempool-base-url`, `--quorum`).
- Optional ETH watching: `--eth-rpc-url` (+ `--eth-chain-id`). Give `--eth-rpc-url` more than once,
  for endpoints of distinct operators, and the tower reads the counter-leg contract's disposition
  from all of them (the coordinator's reader). With one endpoint every ETH page is marked low
  corroboration, and that endpoint's word never stops a page or marks a legacy record checked: a
  refund it alone reads as final leaves the refund page up. The finality gate also needs the
  chain's **finalization window** — how far the `finalized` tag lags the tip — which the tower takes
  from its own vetted registry for the given chain id (768 s Ethereum/Sepolia, 900 s Base/Optimism,
  1200 s Arbitrum, 6000 s Linea). On a chain id the registry does not know, it logs an `ERROR` and
  leaves the gate un-assessable, which pages `SQUEEZED` "verify finality manually" *every tick*
  (situation `claim_race_unassessable`, so an ACK of it does not silence the winner-take-all page) —
  pass `--eth-finalization-window-s` with a sourced figure for that chain. Do not shrink it to
  quieten a page: the reserve is compared against the room left before the maker's refund opens, so
  a smaller window makes the gate say WAIT with less margin than the chain actually needs.
- For the v2 *autonomous refund*: a `<swap_id>.refund.json` sidecar per swap (see Key rotation below).
  From 0.27 the tower arms an autonomous refund or claim only for a record that names the taker (or
  the single operator) as its writer, `"role": "taker"` or `"none"`. A record written before 0.27
  has no role and is paged but never acted on; it gains one the next time a 0.27 coordinator saves
  it. While the maker's covenant is known (observed, or pinned on the record), the BTC refund is
  autonomous only when the tower classifies the HTLC's spender and that read holds the funding
  outpoint unspent at its quorum (#850 PR 9b). The tower reads each spender by the leaf it spends,
  so its own pre-signed refund (or yours) is read back as a refund, not as the maker's claim, and a
  claim that replaces it pages the claim race. A read below quorum, or a refund of yours already
  seen, arms nothing. A read from one source (`--quorum 1`, or a network with one Esplora, as the
  shipped non-mainnet setup is) marks the page low-corroboration, so the executor sends nothing
  unless `--auto-refund-on-single-source` is set, and one source's "buried" is read as still
  pending: such a tower never sends the `RECONCILE` page, and near t_rxd it pages the refund as
  unburied. The autonomous claim declines on the same low-corroboration mark, so on such a network
  it does not claim the covenant either, unless you give `--accept-single-source` (refused on
  mainnet and testnet, where `--arm-claim` needs two sources of each kind). Run the coordinator step yourself once the refund is buried. The page says whether this tick's executor broadcast the refund: an
  alert-only or dormant tower says it did not, and the refund is then yours to send. A refund page
  for an unspent HTLC is CRITICAL, re-paged until you ACK it, once t_rxd is within
  `--safety-window-blocks` or past it (also from PARAMS_MISMATCH; from BOTH_LOCKED only once t_rxd
  has matured, since `mutual_refund` runs only after both timeouts). So is the page when the
  funding depth cannot be read (or `t_btc` is not in blocks) with t_rxd that near: the tower cannot
  tell whether your refund leaf has matured, so read the depth elsewhere. The shipped
  `pyrxd-watchtower` classifies; a third-party claim source without `spend_disposition` keeps the
  earlier rule (paged, never sent).
- **After a refund.** While a refund of ours is unburied the tower watches silently (the maker can
  still claim; a claim pages) until t_rxd is within `--safety-window-blocks`: from then on it pages
  CRITICAL, because once t_rxd matures the maker can refund the covenant and still claim the BTC by
  replacing an unconfirmed refund. The pre-signed blob's fee is fixed. To bump it, run
  `taker_refund_btc` (`mutual_refund` from BOTH_LOCKED) and keep it running: it reads the tower's
  refund as its own, but replaces it only once that one process has seen it in the mempool for
  `REFUND_REPLACE_AFTER_S` (600 s); the two-host runner's `--phase refund` polls for you. An ACK of
  that page covers only it: a claim that replaces your refund pages again. Once the
  refund is buried at the policy's BTC reorg depth the tower sends an INFO `RECONCILE` page naming
  `reconcile_counter_leg` (`mutual_refund` from BOTH_LOCKED). The coordinator buries at its own
  depth, so if that step still reads the refund as pending, run it again later.
- **A claim on record.** If the record names a claim that opens H (`counter_claim_tx`), `p` is
  public: the tower pages the covenant claim whatever the outpoint shows now, and arms nothing.
- **Legacy records (the D9 net).** pyrxd before 0.27 ended a BTC refund's record on its broadcast.
  The tower reads up to 5 such terminal records per tick (ABORTED or MUTUAL_REFUND, BTC, funded,
  no `counter_disposition`, not a maker's), once each:
  - spent by the maker's claim: a CRITICAL page to claim the covenant before t_rxd (`pyrxd swap
    recover-preimage`, then `pyrxd swap build-claim`), not a refund;
  - unspent: a page to refund by address (`pyrxd swap build-refund`), CRITICAL near or past t_rxd
    or when the record pins no covenant, WARN otherwise. This one is read again every turn until the
    refund is buried, because an unspent HTLC stays yours to lose;
  - a spender only a discovery source names, beside your buried refund: a CRITICAL "investigate"
    page, never marked;
  - refunded and buried: nothing is paged.
  A record that pins no covenant (every record written before 0.27) gives the tower no t_rxd, so
  its claim page repeats until you ACK it, and it is never marked.
  On a conclusive verdict (refunded, or a claim page delivered after t_rxd) the tower writes
  `<swap_id>.legacy-checked.json` beside the record (mode 600, atomic). It never writes a record.
  Delete the marker to have the record read again.
  A legacy record (BTC or ETH) whose read fails or retries without a verdict (`UNKNOWN`, a
  refund not yet buried or not yet final) for longer than `--legacy-unresolved-page-after-s` pages
  CRITICAL "investigate" (`legacy_unresolved`) on every read until it resolves (#921). One endpoint
  can hold such a read for good, for example by reporting an old finalized block. Compare the
  endpoints' answers and check the counter leg by hand. The default is 6 hours (chosen, not
  measured), or twice the policy's longest honest wait (ETH finality, or the BTC reorg depth times
  the block interval) when that is longer; a value at or below that wait is refused at start. Every
  failed read counts, including on a tower with no ETH source for an ETH record. Three retries do
  not count. Two follow from the tower's configuration: every read resting on one source (one endpoint,
  or a BTC `--quorum` of 1), and a source that cannot classify the leg. The third is an
  empty token contract a push may still reach, which no endpoint can hold while value is at stake
  (every endpoint must read it empty at its tip). When the record is later marked checked, the tower ACKs
  its own `legacy_unresolved` page, so it leaves the escalation count. The clock is kept in memory,
  so restarting the tower starts it over.
- **ETH counter legs (#850 PR 10).** On a read of more than one endpoint: your refund verified at
  the finalized block sends an INFO `RECONCILE` page naming `reconcile_counter_leg` (`mutual_refund`
  from BOTH_LOCKED); a `Claimed` log that opens H beside it, or a claim on record, pages the covenant
  claim instead (`p` is public). A contract settled at the finalized block that the reader cannot
  explain pages CRITICAL "investigate". An empty token contract past its timeout pages
  `close_push_nonce` (a push may still land) or `taker_refund_btc` (none can), the gated abandon from
  BOTH_LOCKED, and from PARAMS_MISMATCH the covenant refund then the abandon. A claim after a params
  mismatch (one the reader saw or answered CLAIMED, or one on record) pages the covenant refund then
  `abandon_counter_leg`; a log only the scan counts is named on the refund page instead. A record still at BTC_LOCKED when the
  maker's claim is final is told to run `reconcile_counter_leg`, then `taker_scrape_and_claim_asset`
  (a maker's record: `reconcile_counter_leg` alone, which only records the claim, so the record stays
  at BTC_LOCKED and the page repeats until ACKed). The claim scan
  asks every endpoint; a log it counts as a claim that the reader does not count as one, or that no
  endpoint agrees is our claim when the reader cannot read the contract (and that no claim on record
  explains), pages CRITICAL "investigate" (a maker's record is told to refund its
  covenant if no log opens H). Once ACKed, that page stays quiet while the log is served, so watch
  the counter leg's timeout yourself. A claim kept on the record (`counter_claim_tx`) that no read
  shows this turn pages the covenant claim, on every turn until your refund is final; its text also
  says to refund the ETH leg once its timeout passes, but once ACKed the refund coming due does not
  page again, so watch that timeout yourself. One endpoint can add a page (an "investigate" page, or a
  fail-closed claim race when it withholds a claim's receipt or serves a log on a transaction no
  endpoint holds), and it cannot mark a legacy record. With more endpoints than the quorum (three
  at the default 2-of-3) it cannot delay a claim page by lagging: the tower reads the finalized block
  a quorum of endpoints stand at or above, so only a quorum that lags holds a final claim at "not yet
  final" (until the claim race squeezes), and its stall check reads the head the same way. With two endpoints the quorum is both, so one
  lagging endpoint still delays it. The pages that rest on the reader alone (a taker's final-refund
  INFO, a maker's WARN after the taker's refund, a legacy record's marking) still read the lowest
  finalized block, so one lagging endpoint can still delay those; none of them carries value at
  stake. The coordinator's own gate still reads the lowest finalized
  block, so after a claim page it can refuse the claim step until the lagging endpoint catches up;
  run the step again then, and check that endpoint if it does not catch up before t_rxd. A primary endpoint that
  fails every scan pages a reconcile error, but a claim another endpoint serves still pages the claim
  race, even after that reconcile error was ACKed. With no claim served, the reconcile error stands
  in for every other page for the swap, so an ACK of it holds for one error class and at most one
  safety window (`--safety-window-blocks` times `--rxd-block-interval-s`); then it pages CRITICAL again. Fix or replace the endpoint
  rather than re-ACKing it. A claim's finality counts only
  for a transaction whose receipt, logs included, every endpoint returns alike and which carries this
  contract's `Claimed` event that opens H. An endpoint whose log scan names more than eight
  transactions (an honest contract emits one `Claimed` or `Refunded` log at most) is read as a
  failed scan and none of its logs are checked, so it cannot multiply the tower's reads; the other
  endpoints' logs are all checked, and with none left the answer is unknown. An endpoint that
  returns a malformed receipt for a claim fails that read, so the claim race pages fail-closed
  rather than a reconcile error.
  Legacy ETH records (terminal, funded, no `counter_disposition`, not a maker's) are read like the BTC
  ones: an unsettled contract pages "call `refund()` on the contract" (after the timeout anyone may
  call it on a native ETH contract, and only the refundee or the deploying key on an ERC-20 one; it
  pays the refundee) and is read again every turn; a claim, or one on record, pages the
  covenant claim; a refund, or an empty contract no signed push can still fill, agrees and is marked.
  An empty contract a push may still fill is read again every turn.
- **Roles change the pages.** A taker's refund is paged once the counter leg's deadline passes,
  whether or not the maker's covenant is on chain. A maker's record is paged to refund its covenant
  at t_rxd, never to run the taker's `taker_refund_btc` or `mutual_refund`.

## Arming the autonomous claim

Off by default. With `--arm-claim`, when the maker claims the BTC of a swap and the finality gate
reads SAFE, the tower takes the preimage from that claim and broadcasts the Radiant covenant claim
with a hot fee key. The swap stack has had **no external audit**, and this path has not been shown
to work on mainnet. Read the rest of this section before turning it on.

**What it covers.** Plain RXD on BTC swaps, for a record whose `role` is `taker` or `none` and that
records the covenant outpoint. Every other swap still pages a person, FT, NFT and ETH swaps
included. A token swap's `<swap_id>.claim.json` can be written, and
`pyrxd-claim-context` says that the tower will not use it.

**How to arm it, step by step.**

1. **Make a fee wallet used for nothing else.** Put its WIF in a file only you can read
   (`install -m 600 /dev/null fee.wif`, then write the key into it). Send it a few plain RXD
   outputs, each between the claim's relay floor (about 2,670,000 photons for a compressed key)
   and `--claim-fee-max-input-photons` (default 50,000,000). A claim has no change output, so its
   whole fee input goes to the miner: prefer outputs near the floor. Wait for them to confirm.

   Then note each output as `TXID:VOUT`: the txid of the transaction that funded the wallet, and
   the index of the output in it. Your sending wallet shows the txid, and
   `getrawtransaction <txid> true` on a node lists each output with its index (`vout[].n`). The
   tower uses only the outputs you name with `--claim-fee-outpoint`, from 1 to 64 of them. Anything
   else sent to the wallet is never spent by the tower.
2. **Write each swap's claim context** beside its record:
   `pyrxd-claim-context --record <swap_id>.json --taker <your address> --maker <their address>`.
   The armed tower logs one warning for each record file that has none.
3. **Start the tower with the claim flags**, for example on mainnet:

   ```bash
   pyrxd-watchtower --records-dir ~/.pyrxd/watchtower/swaps \
       --measured --rxd-block-interval-fast-s 36 \
       --rxd-difficulty <d> --rxd-usd-per-hash <u> --rxd-price-usd <p> \
       --arm-claim --acknowledge-unaudited-swap-stack \
       --claim-max-photons <largest swap you will let it claim> \
       --claim-fee-wif-file ~/.pyrxd/watchtower/fee.wif --claim-fee-cap-photons <cap> \
       --claim-fee-outpoint <txid>:0 --claim-fee-outpoint <txid>:1
   ```

   Measure the block interval and reorg cost yourself; the figures above are placeholders or
   examples. The startup line says `autonomous claim armed on mainnet`, or `NOT ARMED yet`.

**What each flag bounds.**

| Flag | Bounds |
|---|---|
| `--claim-max-photons` | The largest swap amount claimed. Required on mainnet and testnet; no default and no built-in upper limit. The reorg-cost ceiling below applies as well. |
| `--rxd-difficulty` / `--rxd-reorg-cost-per-block` | A swap is declined when its amount exceeds what the claim burial protects at this reorg cost (safety factor 2). |
| `--claim-fee-cap-photons` | The fee inputs one run of the process hands out, in total. A restart starts the count again, and it does not limit what a stolen key can spend. |
| `--claim-fee-outpoint` | The fee inputs: no other output of the wallet is used. |
| `--claim-fee-max-input-photons` | The largest single output used as a fee input. |
| `--rxd-network` | The Radiant chain the claim is made on. `--network` is Bitcoin's and does not decide this. A server that does not report this chain's genesis block is not used for the claim; the tower's own depth reads still ask it, so remove it. |

On mainnet the tower also requires `--network bc`, `--measured` with a reorg cost, `--quorum` and
`--rxd-quorum` of 2 or more, ElectrumX servers of two operators (the node reached over ssh
cannot broadcast and does not count), Esplora servers of two operators, and no `ws://` ElectrumX URL
or `http://` Esplora URL except one on this machine (`localhost`, `127.0.0.0/8` or `::1`), even with
`--allow-insecure`.
Testnet has the same rules except `--network bc`.
`--accept-single-source` and `--auto-refund-on-single-source` relax none of them.

**Startup and failure.** A bad configuration refuses to start, including servers that all report
another chain and a `--claim-fee-outpoint` that is malformed or given twice. Servers that do not
answer, or no usable named output, do **not** stop the tower: it logs
`autonomous claim NOT ARMED: <reason>`, keeps paging, and tries again in a tick where a claim is
due; the claim page carries the reason.

At arming, each named output is checked against the transaction that created it: it must pay the fee
wallet's P2PKH script, not come from a coinbase (the tower does not track maturity), be within the
size band, and that transaction must be at most 100,000 bytes (a much larger one, from about 500,000
bytes, can also stop the others being read, so do not name its outputs). Each one that fails is named
in a warning with its reason. If at least one passes, the tower arms with those that pass. Once armed it
stays armed for the life of the process, so **naming a new output needs a restart**, as does one that
no server served at arming, and raising the cap. An exhausted pool's page says to restart.

The wallet's UTXO listing only orders the named outputs: those that two operators list as confirmed
are used first, the others after them with a warning that they may be spent or unconfirmed, smallest
first in each group. The check of the creating transaction does not show that an output is still
unspent. **At the next restart, remove outputs the tower has spent from the command line.** A spent
one that gets used costs one refused claim attempt and its value against the cap in that run. When
fewer than two operators list the good outputs while the tower arms (one is down or hides them, or the
wallet's listing is too long to read), spent outputs can come first.

**Close the record of every settled swap, at the latest before you start or restart the tower.** First
check on chain that the claim of the *covenant*, the one that pays you, is mined and buried (the
maker's claim of the BTC is not enough), and that no runner is still working on that swap. Then set
`"state"` in its `<swap_id>.json` to `completed`, or move that file out of the records directory. The
tower then does not read the swap: it takes no fee input for it, and it no longer pages about it.
`secret_revealed` is not enough: the tower still reads that record as open. ACK the swap's open page as
well: closing the record does not ACK it. The tower reads the directory again on every tick, so this
needs no restart. Do it soon for a swap you claimed yourself, and for one the tower claimed: a tower
that is restarted by a crash forgets which claims it sent.

**Then name and let the cap cover three outputs for each live swap, plus every named output that may
already be spent. That number holds with three or more Radiant operators that answer, not with two.**
For example, two live swaps need six unspent outputs under the cap. One server that refuses claims and
keeps listing a covenant after it is spent can make a live swap use three (counting the claim that is
mined), and a settled one whose record is still open two.

**When fewer than two operators answer without a spent covenant, there is no safe number.** That is so
when fewer than two answer with a listing that does not have it and fewer than two still list it: with
two operators of which one still lists it, or when no listing of it can be read. The tower then cannot
tell that the covenant is spent. Unless this run has marked the swap's claim as accepted, it takes two
inputs, then, in the last six blocks in which it may still claim (at the default fee policy), one for
each new block and one more for about every ten turns that a block lasts, and none after that. That is
eight with one tick in each block (measured with fakes); at the default 30 s poll a 300 s block is
already about ten turns, so expect more. This applies to a settled swap whose record is open, and to a
live swap whose claim was mined but which one of two operators still lists. Those inputs come out of
the same cap, so another live swap can be left without one, and is then paged. A third operator that
answers removes the first case; closing the records of settled swaps removes the rest of the cost for
them.

| Swap | Inputs used beside that server when it is the first one named |
|---|---|
| Settled, record still open | 2 |
| Live, claim mined within 10 turns of the swap, deadline not near | 3 |
| Live, near the deadline, claim mined in the next block | 3 |
| Live, near the deadline, claim not mined for 2, 3, 4 blocks | 4, 5, 6 (at most 7 in the runs made) |

Measured with fakes and three operators; with the same server named second or third, a live swap used
one. With three inputs for each, 1, 2 and 3 live swaps falling due one after another were all
claimed, wherever that server was named. To cover a claim that stays unmined near the deadline, add
one output for each block it may wait.

After a claim is mined the record still reads as open, so the tower keeps paging that the covenant is
spent. An ACK holds that page for at most the safety window (`--safety-window-blocks` times
`--rxd-block-interval-fast-s`; 216 s for 6 blocks of 36 s), then it pages again, until you update the
record as above.

**What one server can and cannot do.**

- It cannot redirect the asset, and it cannot make the tower claim when no BTC claim of the HTLC
  carries the preimage.
- With three or more Radiant operators, one that hides, invents, under-reports, refuses, drops or
  hangs does not stop the claim (with the fee cap sized as above and the tick budget given below). **With exactly two (the shipped default), one that gives no answer
  stops it**, because the tower's RXD quorum is two: the swap pages a reconcile error. Add a third
  operator, or your own node with `--rxd-include-node`, to have one to spare.
- An ElectrumX server that cannot be connected when an armed tower starts does not stop the start: a
  warning names its operator and the tower tries it again on each call.
- One that over-reports the covenant's depth makes the window read as closing, so the tower pages
  instead of claiming.
- A listing cannot add a fee input or remove one you named; it can change their order. So a server
  that lists a spent named output and hides an unspent one can cost a refused claim attempt first
  (with two operators). If that server also accepts the refused claim and drops it, the next one
  waits while those bytes are held and re-sent (ten turns of that swap by default). This needs the tick budget
  given below: a budget that runs out during every send does stop the claim.
- One lying Esplora of three did not cause or stop a claim in the cases tested with fakes, provided the
  swap fits the tick budget: it hides the spend, names a transaction that does not exist or is
  unrelated, over-reports a depth, or names a second claim. It can cause a CRITICAL page on every tick:
  "reconcile error" when it names a transaction no other source knows, and that the claim cannot be
  assessed when it names a mined one that does not spend the HTLC.

**When the covenant is not shown unspent.** That is when fewer than two operators list the recorded
outpoint: no listing shows it and at least one listing fails (the tower then reads it from its
transaction), or only one server lists it. The tower can still claim, but it cannot tell whether the
output is already spent. Once it has built two claims that the first server has not taken, it takes a
new fee input only near the deadline (once per new block, or after ten turns of that swap re-sending) and
otherwise re-sends the claims it has. When two or more servers answer without the output, it takes
no further fee input for it, near the deadline or not; the claims it has are still re-sent. The page
says which case it is and to check the covenant on chain.

What this still costs: a settled swap (record still open) whose covenant one server still lists can
use **two fee inputs**, when two other operators answer without it; a swap the tower claimed during
the run can use three, counting the input of the real claim. When fewer than two operators answer
without the covenant (two operators of which one still lists it, or listings that cannot be read), a
settled swap this run has not marked as claimed can use a fee input per block near the deadline, up
to the cap. The figures for this case were measured with fakes and three operators.

**Known limit: two servers wrong at once.** If two operators both answer without a covenant that is
still unspent, then after two claims the first server has not taken the tower takes no new fee input
for it.

**A claim that was accepted and then lost.** Once every check says a claim was accepted, the running
tower marks it and does not send it again, even if it later leaves every mempool. The page then says
the claim "was accepted earlier and has not been checked since". **Check on chain** that the claim is
mined or still in a mempool. If it is not and the covenant is still unspent, **restart the tower**:
it forgets the mark and sends a claim again.

**Tick budget.** An armed tower gives each ElectrumX call (connecting included) and each Esplora
request 10 s. Swaps are read one after another, and a tick over `--tick-timeout-s` is cut short. The
armed default is 4 x `--poll-interval-s` or 300 s, whichever is greater. It is meant to hold **one** due
swap with one source at fault, not all of them. The tower warns at start below 170 s.

| One due swap, no server lists the covenant | Time (measured with fakes) |
|---|---|
| Every source answers in 0.5 s, 2 s, 5 s, 8 s | 17 s, 66 s, 165 s, 264 s |
| First ElectrumX server takes 9.99 s a request, the others 0.5 s | 149 s |
| First Esplora takes 9.99 s a request, the others 0.5 s (also when it names a second BTC claim) | 168 s |

The times are the same with two and three sources of each kind. How long real servers take has not been
measured.

**With several swaps and one slow source a tick can still be cut short.** Then:

- there is no heartbeat for that tick, and the dead-man's-switch may page;
- the swaps take turns: the next tick starts with the swap that was cut, or with the one after it if
  that one had the whole budget. A swap that fits the budget alone is finished within (swaps + 1)
  ticks of falling due, or (swaps + 2) when ended records wait for their check: it can fall due just
  after its own read has started. At the defaults a tick and its pause are up to 330 s, so with two
  swaps that is up to 990 s, or 1320 s. A swap whose claim window has less than that left when it
  becomes claimable can be too late for the tower, and is paged instead;
- a swap that does not fit the budget alone is cut every time, and may get neither a claim nor a page.

**To avoid cut ticks with one slow source**, set `--tick-timeout-s` to 170 s for each live swap plus
33 s for each ended record an older pyrxd left that still waits for its one-time check (at most 5
count). This does not cover several slow sources: with every source at 8 s a request one swap took
264 s (table above). A longer budget
also makes the dead-man's-switch slower to notice a tower that is down.

**Heartbeat age.** Two beats can be a tick budget plus a poll interval apart: 330 s at the armed
defaults. For an armed tower run the dead-man's-switch and the escalation monitor with
`--max-silence-s 360` instead of the 180 used in the commands below, and give the tower
`--deadman-max-silence-s 360`. With another `--tick-timeout-s`, keep all three above it plus the poll
interval. Otherwise the tower warns at start, and one slow tick can page it down.

**With `--refund-spk` as well.** The two act on different swaps and different decisions: the refund
sends your pre-signed BTC refund, the claim sends the Radiant covenant claim. Each keeps its own
gates and caps.

## Running

```bash
# 1) the tower (writes a heartbeat each tick, drains operator ACKs)
install -m 600 /dev/null /run/wt/acks
pyrxd-watchtower \
    --records-dir ~/.pyrxd/watchtower/swaps \
    --rxd-electrumx-url wss://electrumx2.radiant4people.com:50022 \
    --rxd-electrumx-url wss://electrumx.radiantcore.org \
    --poll-interval-s 30 \
    --heartbeat-file /run/wt/hb.json \
    --ack-inbox /run/wt/acks \
    --webhook-url https://primary.pager/endpoint

# 2) the dead-man's-switch (separate unit; pages if the heartbeat goes stale)
pyrxd-watchtower-deadman \
    --heartbeat-file /run/wt/hb.json \
    --max-silence-s 180 --check-interval-s 60 \
    --webhook-url https://deadman.pager/endpoint

# 3) the escalation monitor (separate unit; pages a DIFFERENT channel when a CRITICAL
#    page goes unacknowledged for 15 minutes)
pyrxd-watchtower-escalate \
    --heartbeat-file /run/wt/hb.json \
    --escalate-after-s 900 --max-silence-s 180 --check-interval-s 60 \
    --primary-webhook-url https://primary.pager/endpoint \
    --webhook-url https://escalation.channel/endpoint
```

Acknowledging a CRITICAL page is a one-liner — it is what stops the re-paging *and* the escalation.
An ACK covers the situation it was paged for. Every page that can be CRITICAL is its own situation
(the claim race, the pending refund, a reconcile error, an unreadable record, each urgent refund page,
and the others), so an ACK of one never silences another. Each CRITICAL page ends with an `ack:` line
naming the swap and the situation; append that line to the inbox:

An armed claim race (one the tower may claim autonomously) names what the claim executor did in its
situation: `claim_race:<outcome>:<kind>`, for example `claim_race:declined:consensus_rejection` or
`claim_race:failed:fee_pool_exhausted`, and `claim_race:none` when no executor is wired. The kind is
the executor's own label for the reason, never a server's, so an ACK covers one outcome of one kind:
an exhausted fee pool after an ACKed consensus refusal pages again. The reason text on the page is
the tower's report and can quote a server, so check the chain before acting on it. Since #976 an ACK
written for the bare `claim_race` situation matches no armed claim page.

An ACK of an armed claim page holds for at most one safety window (#988). Once one outcome has lasted
a window (the safety window in blocks, at the shorter of the policy's block intervals), its situation gains a
count, `claim_race:declined:awaiting_confirmation:1`, then `claim_race:declined:awaiting_confirmation:2`
and so on, and pages again. Each outcome counts from the first tick it appeared on for that swap, and a
tower restart starts the counts over (ACKs are not kept across a restart either, so it pages again). `claim_race:declined:awaiting_confirmation` means the tower already broadcast a
claim for this covenant; it has not checked it since. A server can accept the claim, answer with its
txid and drop it, and the tower does not re-send a claim it marked as broadcast, so check that the
claim txid is known to a node you trust.

```bash
(umask 077; echo "<swap_id> <situation key>" >> /run/wt/acks)   # copy it from the page's "ack:" line
```

The tower reads the inbox only if it is owner-only (mode 600), and after each read it puts an empty
mode-600 inbox back, so a plain `echo ... >>` appends to that file. The `umask 077` covers the
instant between the read and the re-create: an append that lands there creates the file under your
umask, the tower refuses it and logs an error, and every ACK appended to it before the next read is
dropped; write them again. A CRITICAL page whose send failed counts toward escalation; the tower's
log prints the line that ACKs it, and only that keyed line does (a bare swap id never ACKs a page
that did not reach you).

A bare swap id also works, but only when that swap has exactly one open, un-ACKed CRITICAL page that
reached you as CRITICAL, and no ACK yet. Otherwise the tower cannot tell which page you meant, so it logs the ACK as ignored and keeps paging.

Prefer the keyed line: a bare id appended after its page closed lands on whatever page is open then.

A swap is named by its record's file name. A name the inbox cannot carry (a space, `+`, non-ASCII,
more than 128 characters) appears on the `ack:` line as `id-<hash>`; copy the line as printed.

A page stays open until it has been absent for 10 of that swap's ticks in a row
(`DEFAULT_SITUATION_HOLD_TICKS`, chosen, not measured); it is closed when the next tick starts, so the
same danger on the 11th tick pages again. Another page or a quiet tick both count as absent. Ticks are counted per swap: an active swap gets one each poll, about 5
minutes at the default 30 s poll; a legacy record, which the tower does not visit every poll, holds
its pages longer. A swap the tower stops visiting without retiring it (its record removed, or marked
legacy) keeps its open pages until you ACK them or restart the tower. A CRITICAL page that failed to
send counts toward escalation from its first attempt, and goes out as soon as the channel is back. While it is open, a CRITICAL page counts toward escalation until you ACK it, your ACK
holds (a one- or two-tick read failure in between neither ends it nor resets escalation), and a WARN
or INFO page is not sent again. Once it closes, its ACK ends and an ACK written after that records
nothing, so the same danger coming back later pages again. A CRITICAL page that comes back within the
window after you ACKed it stays quiet: it is treated as the danger you acknowledged. A situation that
paged CRITICAL stays CRITICAL, re-paged, until you ACK it, even on a tick that reads it less urgent.
On an armed refund page the situation includes what the executor did, so a re-broadcast that FAILED
after one that went out pages once more.

## Timing relationships that must hold

These are configuration invariants, not suggestions. The `swap status`/preflight check enforces the
first two at startup; honor the third when sizing swaps.

1. **`--poll-interval-s` < `--max-silence-s`.** The tower refreshes the heartbeat once per poll; if the
   poll interval is at or beyond the dead-man's-switch window, the heartbeat is stale by the time the
   watchdog looks and it **false-pages CRITICAL every cycle** — alert fatigue that hides a real outage.
   Keep a wide margin (e.g. poll 30s, max-silence 180s; 360s for an armed claim).
2. **A tick must fit inside the safety window.** `tick_timeout_s` (defaults to `4 × poll-interval-s`,
   and to at least 300 s with `--arm-claim`; see "Tick budget") must be well under `--safety-window-blocks × --rxd-block-interval-s`; otherwise a single slow tick
   can page *after* the window it was meant to protect.
3. **`--max-silence-s` < the tightest in-flight `(deadline − safety_window)`.** A tower that is silent
   for longer than a swap's remaining slack is, for that swap, indistinguishable from down — size your
   swaps' `t_rxd` (and the safety window) so the watchdog can catch a stall in time.
4. **`--escalate-after-s` well under the tightest in-flight `(deadline − safety_window)`.** The
   escalation is only useful if it leaves time to *act*. Escalating at minute 14 of a 15-minute claim
   race is a notification, not a save. Budget it as `remaining_slack − (time to reach a human) −
   (time to run the one-shot step)`.
5. **Run the escalation monitor with the SAME `--max-silence-s` as the dead-man's-switch.** That is the
   boundary at which the escalation monitor stops trusting the count and defers the alarm to the
   dead-man's-switch. A shorter value makes it go blind while the watchdog still says "alive"; a longer
   one makes it act on a count from a tower that is already being reported down.

## Claim-race reserves — what `--measured` expects you to measure

A `SAFE` claim verdict means *"there is still room to get our claim mined AND buried before the
maker's `t_rxd` CSV refund opens"*. The room it needs is the sum of three reserves, and the tower
prints them, with their total, once at startup:

```
claim-race reserves (MEASURED policy): rxd_claim_burial=2 blk + rxd_claim_inclusion=2 blk
(SHIPPED ESTIMATE — not measured) => flat floor 4 RXD block(s) of headroom before the maker's
t_rxd refund opens for a SAFE verdict (value-scaling raises it per swap); burial_safety_factor=1.00
```

**Read that line on every start.** `(SHIPPED ESTIMATE — not measured)` means the tower is
real-value mode running on a shipped guess for the one reserve you can measure yourself; it also
emits a `WARNING` saying so.

| Flag | What it reserves | How to get the number |
|---|---|---|
| `--rxd-claim-inclusion` | Blocks your claim may wait to be **mined**, before burial starts counting. Default **2, an estimate.** | Broadcast a handful of correctly-fee'd Radiant spends and count blocks from broadcast to inclusion. **Take the worst, not the median** — Radiant has neither RBF nor CPFP (see *Fee sizing* below), so a claim that misses cannot be accelerated. |
| `--rxd-claim-burial` | Blocks the claim must then be buried to be reorg-safe. | Your own reorg tolerance; the value-scaled burial raises it per swap when a reorg cost is set. |
| `--btc-reorg-depth` | Depth the **maker's** counter-leg claim must reach before you rely on the revealed `p`. | Bitcoin-side; 6 is the conventional figure. |
| `--burial-safety-factor` | Multiplier on the value at risk for the value-scaled burial. **1.0 = break-even** — an attack costs exactly what it wins. | Raise it for margin. Inert unless `--rxd-difficulty` / `--rxd-reorg-cost-per-block` is set. |

**Every flag in that table needs `--measured`, and the tower now exits 1 if you pass one without
it.** Those flags reach the `MarginPolicy` only through `MarginPolicy.measured()`; on the estimated
(alert-only default) policy they were silently dropped, and the reserve line above then described a
policy you had not asked for. The tower refuses at startup instead. This bites *even when the value
you typed is the flag's own printed default* — `--margin-blocks 72` and `--rxd-claim-burial 2` are
the two where that mattered, because the estimated policy holds 36 and 6 blocks, not 72 and 2. Add
`--measured` (with its required measurements) or drop the flag. The one exception is
`--rxd-block-interval-s`, which also feeds the boot-time timing preflight: it warns rather than
refusing.

**Under-setting `--rxd-claim-inclusion` is the dangerous direction.** On a congested mempool where
claims routinely take five blocks to be mined, a tower reserving two will page `PAGE_CLAIM` at a
height where the claim cannot be mined in time, let alone buried — and you act on it. Over-setting
it only makes the tower page a squeeze decision sooner, which costs nothing but attention.

## Restart & graceful upgrade

**Footgun #2 — a restart longer than `--max-silence-s` false-pages CRITICAL.** A naive
`systemctl restart` that takes >180s (slow image pull, dependency reinstall) trips the dead-man's-switch
as if the tower crashed.

Drain procedure:

1. Decide whether to **pause the watchdog** for the maintenance window (`systemctl stop wt-deadman`) or
   to **accept the page** and annotate it. For a quick restart, accept the page.
2. Restart the tower; confirm it logged a fresh tick and the heartbeat file's mtime advanced.
3. Re-start the watchdog (if paused). Never leave it paused — that is the one window where a real crash
   is silent.
4. For an **upgrade**, prepare the new version out-of-band (build the image / install deps first) so the
   swap of the running process is sub-`max-silence-s`. Restart the **tower first**, then the escalation
   monitor: the monitor refuses to start against a heartbeat whose `schema_version` it does not know,
   and against one written by a tower that is not publishing `unacked_critical` at all.

A restart of the **escalation monitor** is cheap and loses nothing: `first_unacked_ts` and the
one-shot blind-WARN edge are both on disk, so it neither rewinds the countdown nor re-pages. It does
**refuse to start** if the heartbeat file is missing entirely (a typo'd path must not read as "quiet"),
which under `Restart=on-failure` shows up as a visible restart loop with the reason on stderr.

## Maintenance window

To pause safely: stop the **tower**, leave the **watchdog running but muted** for the announced window
(or stop it and set a calendar reminder to re-enable). Document the window. Resume by starting the tower
first, confirming a fresh heartbeat, then un-muting the watchdog. The swaps don't pause — if one's
`deadline − safety_window` falls inside your window, do not take the window; act on that swap first.

## Key & sidecar rotation

**Footgun #3 — rotating a key silently bricks pre-signed artifacts.**

- **BTC pre-signed refund (v2).** `scripts/presign_refund.py` signs the refund **once per swap**, while
  you are online, into a `<swap_id>.refund.json` sidecar; the signing key never reaches the tower. The
  tower **refuses to broadcast a blob whose output is not the `--refund-spk` you pass it.** So if you
  rotate the refund key or change the payout SPK, every existing sidecar is now **mismatched and inert**
  — re-run `presign_refund.py` for each in-flight swap with the new key/SPK, and pass the matching
  `--refund-spk` to the tower. The sidecar carries **no key and no preimage**, but it is custody-
  sensitive (a signed tx that pays you) — protect it and your key file at rest.
- **Autonomous claim hot fee key.** With `--arm-claim` the tower pays claim fees from the key in
  `--claim-fee-wif-file`. The asset cannot be redirected by it (the claim's output is fixed to the
  taker), but the key can spend everything in its wallet, so keep only fee money there. To rotate
  or refill, change the wallet by hand and restart the tower with the new `--claim-fee-outpoint`
  values; see
  [Arming the autonomous claim](#arming-the-autonomous-claim).

## Fee sizing — the 8-hour irreversibility window

**Footgun #5 — an under-fee'd time-critical spend cannot be fixed. By any means.**

**Radiant supports neither RBF nor CPFP.** This is not a pyrxd limitation; it is the chain
(verified against `Radiant-Core` @ `afdf57b1` and the live mainnet node, 2026-08-09):

- **No RBF.** Any mempool conflict is rejected outright (`txn-mempool-conflict`,
  `src/validation.cpp:667`/`:866`). There is **no `bumpfee` RPC**. Radiant ships DSProof —
  it treats a conflict as *fraud to broadcast*, the opposite of replacement.
- **No CPFP.** The miner selects on each transaction's **own** fee over its **own** size
  (`GetModifiedFeeRate()`, `src/miner.cpp:404`). Paying a high-fee child does **not** lift a
  low-fee parent into a block. `getmempoolancestors`/`getmempooldescendants` existing makes
  it *look* supported. It is not.
- **The window.** `DEFAULT_MEMPOOL_EXPIRY` is **8 hours** (`src/validation.h:82`). An
  under-fee'd transaction squats on its own inputs for up to 8 hours before you can even
  rebuild. **If the deadline lands inside that window, the asset is gone.**

Therefore: **do not attempt a fee bump.** There is no procedure to run. The only control is
pre-sizing, and pyrxd now enforces it before broadcast.

**What the tower does.** Every Radiant covenant claim/refund is checked against
`ceil(size × effective_minrelaytxfee / 1000)` for the transaction's **real** serialized size.
On the claim path a deadline-scaled premium (blocks left before the maker's `t_rxd` CSV refund
opens) is computed on top of that. Only the first of those two numbers is a gate.

> **The urgency premium is a funding TARGET, not a relay requirement.**
> The **relay floor** — `ceil(size × effective_minrelaytxfee / 1000)` — is what the node
> actually demands, and a spend below it is refused, because the node would reject it anyway
> and with no RBF/CPFP it could not be repaired. The **urgency premium** (up to 3× the floor
> as the deadline closes) is headroom for prompt inclusion, and it is *advisory*. If you fund
> at the bare floor, the spend still **broadcasts**; you get a `WARNING` and possibly a slow
> inclusion — never a refusal. Refusing there would be strictly worse than broadcasting: the
> node accepts the transaction, refusing does not lower the fee paid (the covenant enforces a
> single output, so the whole fee input is the miner fee either way), and on the claim path
> the maker's CSV refund would then take the asset. Because the premium *rises* as the
> deadline closes, gating on it would refuse hardest exactly when claiming matters most.

A fee that clears the floor but not the target logs and keeps going:

```
WARNING Radiant covenant claim on mainnet clears the relay floor but is below the urgency
target (3000000 < 7093334 photons, blocks_to_deadline=1) — broadcasting, but inclusion may
be slow; fund a larger fee input
```

A fee **below the floor** is refused, not broadcast, and pages:

```
autonomous claim DECLINED for <swap>: fee input below the deadline-aware relay requirement:
HTLC covenant claim (pre-broadcast gate): fee of N photons is below the required M photons
(short by M-N) for a S-byte transaction at 10000000 photons/kB x2.33 urgency (2 block(s) to deadline)
```

`M` there is the **relay floor** — the number you must clear to get the spend relayed at all,
not the urgency target quoted in the same line.

**Operator response to that page — you have blocks, not hours:**

1. **Fund a larger fee UTXO** into the capped fee pool. The message states the exact shortfall;
   round up generously — a few hundredths of an RXD is not worth a lost swap leg.
2. **No restart is needed.** A fee shortfall is deliberately *not* marked seen, so the claim
   stays armed and the next tick retries with whatever the pool dispenses then. That matters
   because `CappedFeeWalletSource` is dispense-once and dispenses in pool order: the input that
   fell short is gone, and the next tick draws a *different*, possibly larger one. (Marking a
   shortfall seen would permanently disarm a claim your pool could still fund — e.g. a pool
   ordered small-first.) Retry cost is bounded: the pool is capped and dispense-once, so its
   cursor advances at most one input per tick and cannot run past its own cap.
3. If there is not time for that, **run the one-shot claim yourself** from a node with a funded
   fee UTXO. Do not wait for the next tick.

**Sizing the pool up front.** At the reference node's `effective_minrelaytxfee` of 0.10 RXD/kB,
a covenant spend is a few hundred bytes, so a claim costs roughly **0.03 RXD** at the relay
floor and up to **~0.08 RXD** at the maximum urgency target (3×). Size to the *target*, not the
floor: the floor is only the point below which the tower stops, whereas the target is what buys
you prompt inclusion when a deadline is close. Stock each pool UTXO at **0.1–0.2 RXD** and keep
several — the fee source is availability-critical: an empty pool is a missed deadline, and the
covenant's single-output rule means the *entire* fee input is consumed as the miner fee (there
is no change output to recover the remainder).

**Check the rate, don't assume it.** `effective_minrelaytxfee` is node policy and can change,
and it is **10× the nominal `minrelaytxfee`** on the reference node:

```bash
radiant-cli getmempoolinfo | grep -E 'minrelaytxfee'
# "minrelaytxfee": 0.01000000,  "effective_minrelaytxfee": 0.10000000
```

If your node reports something else, pass it explicitly rather than relying on the default —
`RadiantCovenantLeg(..., fee_policy=DeadlineFeePolicy(relay_fee_per_kb=photons_per_kb_from_rxd_per_kb(rate)))`.

That reading crosses a trust boundary, so `DeadlineFeePolicy` bounds it: a rate below the
chain's own relay floor (`protocol_floor_per_kb`, 1,000,000 photons/kB on Radiant) is
**refused at construction**. A lying or misconfigured endpoint reporting 0.00000001 RXD/kB
would otherwise give you a "floor" of ~1 photon/kB and an unfixable spend. On regtest or a
chain you control, opt out explicitly with `allow_below_protocol_floor=True`. Units are
per-chain — a BTC-side policy passes Bitcoin's floor in **sats**/kB, not Radiant's photons.

**BTC side.** The pre-signed refund blob's fee is fixed at presign time and the tower holds no
key to rebuild it, so the executor declines a blob whose fee is not viable. Re-run
`scripts/presign_refund.py` with a sane `--fee-sats` rather than trying to bump it in flight.
(BTC, unlike Radiant, does have RBF and CPFP — but not for a blob you cannot re-sign.)

## Health & alerts

- The tower logs each tick at the mapped severity; the heartbeat file's mtime is the liveness signal.
- The dead-man's-switch posts to `--webhook-url` (optionally HMAC-signed via `--webhook-secret`).
- A `PAGE_SQUEEZED` / decision-required page means a swap is in a winner-take-all state — act on the
  printed step immediately; do not wait for the next tick.
- **Run the `action:` line exactly as printed, in order, and nothing else.** The coordinator's claim
  methods are strictly state-gated, so the tower names the step(s) valid for *that record's current
  state* — which is not always one step:

  | What the page prints | Why |
  |---|---|
  | `taker_scrape_and_claim_asset` | The usual case: the record is at `secret_revealed`. |
  | `taker_observed_reveal, then taker_scrape_and_claim_asset` | The record is still at `both_locked` — the chain shows the reveal before the record caught up. The first step is the taker-side transition that makes the second one legal; it re-verifies the reveal and claims nothing. |
  | `taker_claim_asset_from_vulnerable` | The record is already at `asset_vulnerable` (an earlier tick squeezed). `taker_scrape_and_claim_asset` is *refused* from there. |
  | `… then taker_claim_asset_from_vulnerable (winner-take-all) vs accept loss` | The gate squeezed. Run the earlier step(s) first; they are what move the record to `asset_vulnerable`. |
  | `investigate — no coordinator claim step is valid from <state>` | Exactly what it says. No step will run; the page tells you which step needs which state. Do not guess one. |

  Substituting a step you remember from a previous incident costs a `ValidationError` and the
  minutes it takes to read it — under a running timelock, with `p` already public.
- **A page whose action starts with `resume_interrupted_fund` is about a BTC fund the record never
  took (#842).** The taker's fund writes its signed transaction to the record before it broadcasts,
  and replaces it with the lock once the fund confirms. If the runner stopped in between, the record
  is still `negotiated` while the BTC may be on chain. The tower watches that HTLC as a lock:

  | What it pages | When | What to do |
  |---|---|---|
  | nothing | no spender, and no source sees the fund `--unrecorded-fund-grace-blocks` deep (default 3), or `t_btc` deep if that is sooner | Nothing. A runner still polling records the lock itself. |
  | `PAGE_RESUME_FUND` (WARN, once) | some source sees the fund at the grace depth, and nothing else is due | Check whether the fund runner is still running. If it has stopped, run `resume_interrupted_fund`; leave a runner that is still polling alone. |
  | a claim or refund page whose action starts with `resume_interrupted_fund, then …` | a spender is seen, or the refund falls due, by the same rules as a recorded lock | Run the steps in order: the later steps need the lock on the record. If the resume says the fund is not confirmed yet, run it again after one confirmation. |

  These pages are never autonomous, however the tower is armed: the lock is not on the record, and
  a pre-signed refund cannot be built without it. After the resume the record's own pages take over,
  under new situation keys, so an ACK given before the resume does not silence them.

  Set `--unrecorded-fund-grace-blocks` above the fund runner's `min_confirmations` (both shipped
  runners use 1). Engaging these rules reads the deepest depth any one source reports, so only every
  source lagging can hold a page down, and one lying source can raise one. Near t_rxd that page is a
  CRITICAL refund page saying the refund's maturity could not be read; check the fund's depth on
  sources you trust before acting.

  **An unrecorded fund pages when it would be too late to refund (#982).** That covers a fund still
  unconfirmed, one no source has seen, and one confirmed at any depth. "No source has seen it" does
  not mean no BTC moved: the signed bytes may sit in a mempool no source reads, or be re-sent by anyone who saw them, and bytes that confirm near or after
  t_rxd let the maker refund the covenant and still claim the BTC. The tower pages `PAGE_SQUEEZED`
  (CRITICAL) once a fund confirming now could no longer have its
  refund mature and buried before t_rxd, less the safety window: `t_btc` less the fund's depth where a
  quorum of BTC sources sees it confirmed (never below zero), plus the BTC reorg depth, converted to
  RXD blocks at the tower's block intervals. The rule has no margin, so a fund a runner admitted can still page: the
  longer it stays unconfirmed, the closer t_rxd comes, and how long that takes depends on the runner's
  margin and on whether the tower runs the runner's block intervals and reorg depth. The page replaces
  the WATCH or resume WARN of the recorded-lock rules, and, while nothing spends the HTLC and no
  quorum of BTC sources sees the fund engaged, any of their pages. Any other page of theirs stands (a
  claim race, a refund), and a refund page that falls due while it is too late is marked urgent, so it
  pages CRITICAL. The covenant's age comes from a quorum and a majority of the RXD sources, so one
  source over-reporting its depth cannot raise the page, one BTC source over-reporting the fund's
  depth cannot take it away, and one source naming a spender cannot take away the double-spend
  advice: where the recorded-lock rules page that spend (as a claim, say), and no quorum sees the fund
  confirmed, their page leads with a check-then-double-spend step (if trusted sources show neither the
  spender nor the fund confirmed, double-spend as below) and takes the situation of their page plus
  `.too_late`, so an ACK given while there was time left does not hold it back. The page has four
  situations, one per advice, so an ACK of one does not hold back another (except as noted below). One limit: an ACKed
  `..._spent`, `..._confirmed_spent` or claim page stays silent when a different spender (the maker's
  real claim, after a false one or after our own refund) takes the first one's place, because the
  situation is the same. The next page may be the `PAGE_SQUEEZED` claim race only a few blocks before
  `t_rxd`, so do not ACK a page whose spender you could not confirm; check the HTLC's outspend on
  sources you trust instead. When it pages:
  - `unrecorded_fund_too_late`: if the fund is unconfirmed or was never sent, double-spend its funding input to your own wallet
    and do not run `resume_interrupted_fund`, which re-sends the bytes whenever its margin gate
    passes. Once that double-spend is buried, end the record with `abandon_unfunded` (#983): it
    accepts a record holding the funding bytes when a quorum of the BTC leg's sources shows one
    funding input spent, at least 6 and at least `btc_claim_reorg_depth` deep, by a transaction that
    does not pay the HTLC, and no source reports the funding mined, names it as a spender, or holds
    that input unspent. Until then it refuses (a `NetworkError` when the reads that failed might still
    complete the proof: retry; it can also say so when they could not), and the page repeats. A
    Bitcoin Core reader searches at most 2,016 blocks for a mined spender, from the block that created
    the input to its tip, so on a funding input created longer ago than that it fails, and where its
    answer is needed for the quorum the retry never clears: prove the conflict on Esplora sources
    instead. Ending the record is final: a reorg deeper than the burial that undoes the double-spend
    lets the funding confirm after all, and then BTC sits in the HTLC under an `aborted` record that
    the tower no longer watches (seen on regtest, `TestUnrecordedBtcFundRegtest`). The burial depth is
    the only guard, so raise `btc_claim_reorg_depth` for the value at risk;
  - if a source reports the fund mined but no quorum depth was read, the page says so: check its
    depth on sources you trust before choosing between the two steps here. This variant shares the
    `unrecorded_fund_too_late` situation, so an ACK of either covers the other;
  - `unrecorded_fund_too_late_confirmed`: a quorum sees the fund confirmed. Run `resume_interrupted_fund` to record the
    lock (a confirmed fund is recorded, not re-sent), then `taker_refund_btc` once `t_btc` has passed.
    The maker can claim first;
  - `unrecorded_fund_too_late_spent`: a source names a spender of the HTLC and no quorum sees the fund
    confirmed. That is one source's word: check the spender and the fund on sources you trust. If they
    show the spender, or the fund confirmed, do not double-spend: run `resume_interrupted_fund` to record the lock and follow the
    recorded swap's pages (claim the asset with `p` if the maker revealed it, or refund once `t_btc`
    has passed). If they show neither, double-spend as for `unrecorded_fund_too_late`;
  - `unrecorded_fund_too_late_confirmed_spent`: a quorum sees the fund confirmed and a source names a
    spender. Run `resume_interrupted_fund` and follow the recorded swap's pages, as above.

  A tick whose BTC depth reads fail for a confirmed fund pages under `unrecorded_fund_too_late` (or
  `unrecorded_fund_too_late_spent` with a spender named), so an ACK of the confirmed page does not
  cover it. Its text says no quorum depth was read when some source reports the fund mined. When every
  depth read failed it reads like the unconfirmed page ("no source reports it", "no quorum of BTC
  sources sees it confirmed"), with nothing saying the reads failed: if you know the fund confirmed,
  check it before double-spending (a double-spend of a confirmed fund's input cannot confirm, so it
  only costs time). In the same way, a claim page with the `.too_late`
  step and the plain claim page alternate when the RXD covenant-depth read or the BTC depth read fails
  on some ticks: each change of situation pages again, and a tick whose covenant-depth read failed
  pages without the check-then-double-spend step (follow the last page that carried it). A claim page
  also switches to its unassessable form, and back, on ticks where the claim's depth read fails. This
  is accepted noise: the alternative is a failed read that silences the page.

  A spender that one source serves and no quorum of sources knows (its depth cannot be read) pages
  as an unassessable claim race, not as a reconcile error. Once it is too late and no quorum sees the
  fund confirmed, the page carries the check-then-double-spend step and the too-late deadline; before
  that it does not. An ACK of an unrecorded fund's claim page, assessable or not, holds for at most
  one safety window (counted from when the page first appeared), then it pages again, so a source
  that keeps naming a spender keeps the swap paging CRITICAL; those pages carry the claim advice, not
  the refund advice they displace.

  Limits: the page needs the default multi-source RXD reader (`MultiSourceRxdChainSource`). A
  tower started with one RXD URL (the CLI then uses that source alone), and a tick whose quorum depth
  read fails, page nothing here; a `MultiSourceRxdChainSource` built over one source with quorum 1
  lets that one source decide the page (a failure must not
  page a healthy fund every tick). With two RXD sources, one that lags or does not see the covenant
  holds the page off too; three distinct operators tolerate one. On those, check by hand any `negotiated` record that holds
  funding bytes and whose covenant is ageing. Before engagement the outspend sources are
  still read every tick, and when every one of them fails the tick is a reconcile error, which pages
  CRITICAL as it does for a recorded lock (public Esplora servers answer an unknown txid's outspend
  with `{"spent":false}`, not an error, so this needs the sources themselves to fail).
  `abandon_unfunded` cannot see BTC sent to the HTLC by a transaction with other inputs: check the
  HTLC address before running it if anything else may have funded it.
- The heartbeat JSON carries `schema_version` (currently `1`). The escalation monitor refuses a version
  it does not know, so **upgrade the tower before the monitor**, not the other way round.
- **What the escalation channel sends, and what each one means:**

  | Page | Meaning | What to do |
  |---|---|---|
  | `CRITICAL … UNACKNOWLEDGED for Ns` | The tower is alive and paging; nobody has ACK'd. | Check the primary channel, act on the swap, append the page's `ack:` line (`(umask 077; echo "<swap_id> <situation key>" >> $ACK_INBOX)`). |
  | `CRITICAL (blind) …` | The heartbeat carries no usable count (`-1` sentinel, missing key, or an unknown `schema_version`). | Fix the tower's wiring. Until then the escalation path is **not** protecting you — watch in-flight swaps by hand. |
  | `WARN … monitor is BLIND` | The heartbeat is stale/absent/future-dated. Sent **once** per episode. | Nothing new: the dead-man's-switch owns this alarm. The WARN doubles as proof this channel still works. |
  | `INFO escalation cleared` | `unacked_critical` is back to zero. | Nothing to ACK; the page does not mean anyone acknowledged the CRITICAL. If you did not act on it, check the tower's pages and the swap. |

- **A silent escalation channel is not proof it works.** It is silent whenever the operator is
  keeping up. Smoke-test it deliberately: point a throwaway run at it with
  `--escalate-after-s 0 --allow-same-channel` against a heartbeat you hand-write with
  `unacked_critical` set, or simply stop the tower and wait for the one-shot blind WARN.

## Escalation-monitor state file

The monitor persists `{first_unacked_ts, last_escalated_ts, fired}` to `--state-file` (default:
the heartbeat path + `.escalation-state.json`), created `0600`.

- **Why on disk:** if the countdown lived in memory, a crash-restart loop would restart it on every
  restart and escalation would never fire — precisely when the host is sick and you want it most.
- **It is a control file.** Anyone who can write it can defer an escalation, so the monitor ignores it
  (and starts fresh, logging an ERROR) if it is not a `0600` regular file you own. A corrupt file is
  also treated as fresh rather than fatal: refusing to start would turn cosmetic damage into *no
  escalation at all*.
- **Deleting it** costs at most one `--escalate-after-s` window of deferral. That is the safe way to
  reset a stuck `fired` after an incident.
- Back it up with the rest of the tower's operator state (see
  [`operator-state-backup-recovery.md`](operator-state-backup-recovery.md)) — it is small and
  regenerable, but restoring it preserves an in-flight countdown.

## See also

- [`incident-response.md`](incident-response.md) — vulnerability triage → fix → disclosure.
- [The autonomous-claim as-is posture](../solutions/design-decisions/autonomous-claim-executor-as-is-posture.md).
- `pyrxd swap status --swap-file PATH --check-chain` — read-only situational check for one swap.
