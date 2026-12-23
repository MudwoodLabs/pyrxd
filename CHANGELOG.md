# Changelog

All notable changes to pyrxd are documented here. Format based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.30.0] — 2026-12-23

### Changed (breaking)

- **Signing agent: `--auto-confirm-under` is a budget for the whole unlock, and unprompted change
  must land next to change approved at the prompt.** It bounded each spend alone, so a program
  running as you could make any number of small spends without a prompt, and a spend under it showed no
  prompt, so nobody checked where its change went: it could be parked at a far-off index of the
  wallet that a balance scan does not reach. Now the costs (payees plus fee) of every spend let
  through unprompted are summed against the threshold for the unlock window, and a spend skips the
  prompt only when each change output is at most one index past the highest change index approved
  at the prompt on that wallet chain (unprompted spends do not move it), so the first spend with
  change is always asked, and so is about every second one after it. Spends approved at the prompt
  do not use up the budget. `ExternalOutput` gains `wallet_path`, set on verified change.
- **A spend's burial depth needs a majority of the sources asked, on the BTC counter-leg disposition
  read and the Radiant covenant-spend read too.** `read_btc_counter_disposition` took the depth (and
  the block placing it) from the bare `quorum`, and `RadiantCovenantLeg.covenant_spend` from two
  operators, whatever the panel size: on five sources, two colluding ones that reported a shallow
  refund 100 deep made it terminal against three honest ones. Both now need `max(quorum, n // 2 + 1)`
  of the `n` sources (operators, on Radiant) asked, as `MultiSourceBtcFundingReader.confirmations`
  already did. On the shipped three-source, quorum-2 panel nothing changes. With fewer than that
  many answering, a BTC spend has no depth (`confirmations` is `None`). A Radiant one, when two or more
  operators were asked, is then not `buried`, and reads `disputed` only if a source that did answer
  reports it at the burial depth or deeper; below that it is an ordinary wait.

### Changed

- **Radiant checkpoints refreshed to block 491,904 (0.29.0 shipped 485,856) (#1034, #1049).**
  `pyrxd verify` and the verification pages link at most 4,032 headers past the newest shipped
  checkpoint, so 0.29.0 could prove a mark's block only up to block 489,888. This release reaches
  block 495,936. The swap taker gate's reach moves from block 506,016 to 512,064. Each refresh was
  written only after every configured source agreed on every entry.

### Fixed

- **BTC refund: one source's word that it is mined no longer stops the fee bump.** With no vouched
  depth, the coordinator took the deepest single answer as "mined" and waited at the first fee, logged
  at INFO only. The majority rule above made that reachable on a panel of four or more sources with two
  answering, where 0.29.0 bumped; with one source answering, 0.29.0 waited too. Now only a vouched
  depth above zero (`BtcSpender.confirmations`) stops the bump. While there is none, each pass logs a
  warning with how many sources answered. If the refund is in fact mined, the bump is tried and refused
  by the node for its spent input, and that error is raised. If the bump would pass the fee cap,
  `taker_refund_btc` raises `CounterLegRefundNeedsOperator`; when sources say a refund with no
  vouched depth is mined, the message gives the refund txid to check before bumping: for one source,
  which source and how deep; for several, how many of how many, their depths, and how many are needed
  to vouch. In the disposition read (`read_btc_counter_disposition`), a source's depth for a spender
  that is negative, not an int, or above `BlockHeight.MAX` (10,000,000) is treated as no answer from
  that source. The disposition's reason also says how many sources
  answered instead of "None of 3"; `BtcSpender` gains `depth_answers`, `depth_asked`, `depth_needed`,
  `depths_said` and `depth_said()`.
- **Signing agent: `TtyConfirmer(auto_confirm_under=...)` refuses anything but a non-negative int** with
  a `ValueError`. A NaN budget was never exceeded, so every spend without change was signed without a
  prompt. The CLI option was already an integer, so only library callers could pass a NaN; a negative
  value on the command line is now refused while the arguments are parsed, before any prompt. A test
  now also drives the real signer and confirmer together with change at non-zero indices.
- **Checkpoint refresh script: a server is skipped only if it could not be connected to and another
  server of its operator answers.** Losing every server of an operator now ends the run, with or without a
  node, and so does a wrong, malformed, error or missing first answer, which was reported as
  "unreachable" and skipped. The script's usage text and the text of the generated
  `radiant_checkpoints.py` say so; no checkpoint changed.

## [0.29.0] — 2026-12-03

Many breaking-class fixes, most of them in the signing agent, the network sources and input
parsing (see Changed (breaking)): read that section before upgrading code that uses the signing
agent, `get_balance`, `AgentClient.lock()` or the BTC funding readers. New: `pyrxd swap
build-eth-refund`, and `pyrxd glyph list` asks a second operator.

### Changed (breaking)

- **Signing agent: `--auto-confirm-under` bounds what leaves the wallet, payees plus fee.** It
  compared only the total paid to external payees, so a request paying 600 photons out and the rest
  of its inputs as fee skipped the prompt under a 1,000-photon threshold. The bound is per spend,
  not a running total, and the docs now say so. A spend auto-confirmed this way shows no prompt, so
  nobody checks where its change goes either.
- **Signing agent: the approve prompt shows each payee as an address, and each change output with
  its address and wallet path.** A payee was shown as 40 hex characters, which nobody can compare
  with the address they typed, and change only as a total, so change moved to a deep wallet index
  looked the same. Addresses are shown on the network the agent was unlocked for (`pyrxd --network
  testnet agent unlock`; regtest uses testnet's prefix). `SpendSummary` gains `change_outputs`;
  `AgentSigner` and `AgentDaemon` take a keyword `network` (default mainnet).
- **Signing agent: signs only a final transaction (nLockTime 0, every input sequence
  0xffffffff).** The prompt does not show either field, so a request carrying them was approved
  unseen. `WatchOnlyTxBuilder` sets both explicitly.
- **`pyrxd wallet send` through the agent prints the exact prompt lines to expect, and refuses to
  broadcast a signed transaction other than the one it built.** Something listening on the agent's
  socket could rewrite the payee on the way to the agent; the CLI then broadcast whatever came back
  and printed "Sent ... to" the address typed. The reply must now match the built transaction in
  everything but the signatures.
- **Watch-only discovery reads each UTXO's value from its source transaction and refuses a
  disputed one.** `collect_watch_only_utxos` used the indexer's value, so an under-report was sized
  into the change and went to the fee while the CLI showed the smaller fee. It now raises
  `NetworkError` when the indexer's value, output index or locking script disagrees with the
  hash-bound source bytes.
- **`pyrxd agent unlock`: Ctrl-Z locks the agent, and `--idle-timeout nan` or `inf` is refused.** A
  suspended agent could not auto-lock; a non-finite idle window never fired. The docs no longer
  suggest running the agent with `&` (it stops at the mnemonic prompt); run it in a terminal of
  its own. An agent that ends up in the background waits for `fg` instead of being stopped by the
  kernel at its first prompt.
- **`check_tx_hash` and the HTLC covenant outpoint parser refuse signs, underscores, whitespace and non-ASCII digits.** The hash
  check used `int(x, 16)`, which takes a sign, a second `0x`, underscores, whitespace and Unicode
  digits; the outpoint's `vout` used `int()`, which reads `"1_0"` as 10. Both now take canonical
  hex, or ASCII decimal digits only (`vout` up to 4294967295; leading zeros are still accepted,
  as the other outpoint parsers accept them).

- **`AgentClient.lock()` returns `bool` and can raise.** It returned `None` and swallowed every
  "unavailable" error. It now returns `True` once the agent confirms the lock and `False` when no
  agent is reachable, raises `SignerBusyError` when the agent is running but does not answer (the
  lock is not confirmed), and raises `SignerError` when the agent refuses. Code that relied on it
  never raising must catch these.
- **`ElectrumXClient.get_balance` (and `FailoverElectrumXClient.get_balance`) return
  `tuple[Photons, int]`, not `tuple[Photons, Photons]`; the unconfirmed value may be negative.**
  The Electrum protocol's `unconfirmed` is the mempool delta, negative while an unmined
  transaction spends confirmed coins. It was read as a non-negative amount, so every such wallet
  got "Malformed balance response" and the failover client discarded a healthy endpoint for it.
  The value is bounded so that `confirmed + unconfirmed` lies in `[0, MAX_MONEY]`. Code that
  treated the second value as a non-negative `Photons` must allow a negative `int`.
- **`MultiSourceBtcFundingReader` fails closed in two cases it used to accept.**
  `read_output_amount_sats` and `read_confirmed_unspent_output` now raise `NetworkError`:
  - when the sources disagree and no single answer is backed by the quorum and by more sources
    than any other answer. A tie used to go to the first reader in the list, so a first source
    that reported a below-dust value against another source's above-dust one won with one vote
    (a below-dust value needs no quorum), and the confirmation read that followed ran in
    single-source dust mode. A single answer at or below the dust cap, with no source
    disagreeing, is still accepted;
  - when an answer that needs the quorum is not also backed by a majority of the CONFIGURED
    sources. Failed sources were dropped before the vote, so with five sources at quorum 2, two
    colluding sources outvoted one honest source once the other two were unreachable, or won
    alone with three unreachable. `MultiSourceBtcDataSource` already applied this rule. The
    default 2-of-3 with one source down still passes. In effect a `quorum` below a majority of the
    configured readers (`len(readers) // 2 + 1`) no longer lowers the bar for an above-dust or
    disputed answer: for example `quorum=1` of two readers with one down now raises. This rule
    covers the amount and the output read. The confirmation depth (`confirmations()`) follows the
    same rule: it is the depth that `max(quorum, len(readers) // 2 + 1)` answering sources reach,
    and an above-dust read with fewer answers raises. With the quorum alone, two colluding sources
    of five set the depth against three honest ones that answered. The BTC counter-leg
    disposition reader (`read_btc_counter_disposition`) still takes the spender's depth from the
    bare quorum; that is a known residual, not changed here.
  - when the output read is at or below the dust cap and another source answered that the output
    is spent or unconfirmed. That answer was counted as silence, so one source's "unspent" was
    accepted against every other source's "already spent". `BitcoinCoreFundingReader` now raises
    `OutputStateAnswer` (a `NetworkError` subclass) when `gettxout` returns null, so a Core node's
    "spent" counts too.
- **`RxinDexerClient`: `IndexerStats.from_response` raises `RxinDexerError`, not `TypeError` or
  `ValueError`, and `wave_get_subdomains` refuses any entry that is not a string.** A stats field
  that is present must be a non-negative whole number (`null`, `"x"`, `1.9` and `true` used to
  raise a bare error or read as 1). Pinned RXinDexer's `wave.get_subdomains` answers with
  prefix-tree branches (`{"char", "ref"}`), which do not name the subdomains, and each was
  returned as the printed dict. That shape now raises `RxinDexerError`, so
  `wave_get_subdomains` returns nothing usable from a real upstream RXinDexer; it returns names
  only from an indexer that answers with name strings.
- **`wait_for_confirmation` refuses `max_iterations=0` and a boolean `max_iterations`.** The bound
  is tested after each poll, so `0` still polled once, and `True` passed as 1. Both now raise
  `ValidationError`; the bound must be an int of at least 1, or `None`.
- **`BitcoinCoreRpcSource` raises `NetworkError` for a reply that is not a JSON-RPC envelope,
  where it raised `AttributeError` or `KeyError`.** A reply of `[]` or `null` raised
  `AttributeError` and `{}` raised `KeyError`, past every caller that contains a bad source with
  `except NetworkError`. A reply must now be an object carrying `result` or `error`.
- **`ChainTracker` refuses a single header source, and checks each header's proof of work.** It
  compared the Merkle root in an 80-byte header from one server, so that server could write any
  root into a header and every `MerklePath.verify` passed. `ChainTracker(source)` now requires a
  `MultiSourceBtcDataSource` over at least two sources, whose majority rule makes distinct
  operators agree on the header bytes; any other source raises `ValidationError` unless
  `allow_single_source=True` is passed. Every header must also be 80 bytes with valid proof of
  work against its own `nBits` under Bitcoin's compact-target rule, so regtest and signet headers
  still verify (`ValidationError` / `SpvVerificationError`); that is not a difficulty check.
  `MerklePath.verify` with a `ChainTracker` can now raise these as well as return `False`. `MultiSourceBtcDataSource.source_count` is new.
- **A same-source failover no longer passes over a server's answer.** `SameSourceFailover` tried
  the next URL on any `NetworkError`, including a TLS pin mismatch, a server inconsistency, too few
  confirmations, a fee or policy refusal and "method not found", so a URL that failed its pin check
  was skipped and the next URL's answer returned. Those errors, and every other public
  `NetworkError` subclass in `pyrxd.security.errors`, are now raised from the URL that gave them.
  A plain `NetworkError`, `OSError` or `TimeoutError` still fails over. `MempoolSpaceFundingReader`
  now raises the new `OutputStateAnswer` (a `NetworkError`) for "already spent", "unconfirmed or
  unknown" and an unusable spender record, so for those three answers a lagging mirror of one
  operator can no longer turn that operator's answer into a friendlier one. Other reads still raise
  a plain `NetworkError` for some answers (for example, a spender whose bytes cannot be fetched or
  do not spend the outpoint), and those still fail over.
- **`NetworkProfile` refuses one endpoint listed twice with different settings.** De-duplication
  kept the first spelling, so a server listed once unpinned and once with `spki_pins` silently
  ended up unpinned. Duplicates whose SPKI pins or declared operator differ now raise
  `ValidationError`; identical duplicates still fold into one.
- **`pyrxd.swap.rswp.net_position` keys an NFT position `nft:<txid>:<vout>`.** It keyed every
  token position `ft:<txid>:<vout>`, labelling an NFT as fungible. A lookup by the old `ft:` key for
  an NFT now misses; use `nft:`. FT and RXD keys are unchanged, and the keys are only returned,
  never persisted.
- **`SpvProofBuilder.build` raises `SpvVerificationError` for a malformed raw transaction or
  txid, as its docstring says.** A non-hex `raw_tx_hex` raised `ValueError`, and one that
  `strip_witness` could not parse raised `ValidationError`; a non-hex `txid_be` raised `ValueError`.
  All three now raise `SpvVerificationError`. Code that caught `ValueError` or `ValidationError`
  around `build` for these must catch `SpvVerificationError`.
- **`verify_tx_in_block` raises `ValidationError` for a malformed txid.** A non-hex 64-character
  txid raised `ValueError`; a hex txid of the wrong length, or one containing whitespace, raised
  `SpvVerificationError` ("does not match txid"). All now raise `ValidationError`, before any
  hashing. `compute_root` already raised `ValidationError` for a non-hex or wrong-length txid; a
  64-character txid containing whitespace, which it used to hash as the shorter value
  `bytes.fromhex` reads from it, now raises `ValidationError` too.
- **`strip_witness` raises `ValidationError` for a segwit transaction with bytes after its
  locktime.** It returned the stripped transaction without them, so a padded transaction got the
  genuine one's txid. A legacy transaction is still returned unparsed, so its padding stays in the
  bytes that are hashed.
- **The sighash preimage raises `ValidationError` for an output script with a truncated push**
  (a push whose size operand or data runs past the end of the script). A script ending in a bare
  `OP_PUSHDATA1` raised `IndexError`; every other such script was hashed without error. Radiant
  Core's `GetPushRefs` fails on such a script and the node throws instead of hashing it, so there
  is no consensus value to sign. `Transaction.preimage`, `tx_preimage` and `tx_preimages` raise it
  whenever they walk that output. The preimage of every well-formed script is unchanged.
- **`RadiantChainIO.broadcast` raises a broadcast echo mismatch as itself, not as `NetworkError`
  (#789).** When the broadcast client's reply names a txid other than the one hashed from the
  bytes sent, it raises the new `pyrxd.gravity.radiant_leg.RadiantEchoMismatch`, a
  `BroadcastEchoMismatch` that carries those bytes (`raw`). `RadiantCovenantLeg.claim_asset` and
  `refund_asset` raise it through. Code that caught `NetworkError` around these calls to retry no
  longer catches a mismatch: the transaction may have relayed, so check `local_txid` before
  building a new one.
- **An armed claim page says what the autonomous claim executor did, and why, and its ACK key names
  that** (#935). The `PAGE_CLAIM` page now ends with the executor's outcome (broadcast with its txid,
  declined, failed, or no executor) and its reason, including the node's sanitized rejection reason
  for a consensus refusal; URLs in a reason are cut to scheme and host. Its situation tag, and so the
  `ack:` key, is `claim_race:<outcome>:<kind>` (`claim_race:none` with no executor), where the kind
  is the executor's own label for the reason: an ACK written for the bare `claim_race` situation no
  longer matches an armed claim page, and a new outcome or kind pages again. The heartbeat line gains
  `exec_declined=` (it stays INFO; `exec_failed` still raises it to ERROR).
  `ClaimExecutor.take_reason`, `pyrxd.gravity.watch.executor.ExecReason` and `take_exec_reason`
  carry the reason to the reconciler.
- **An ACK of an armed claim page holds for at most one safety window** (#988). Once an outcome has
  lasted one window, the `claim_race:<outcome>:<kind>` situation gains a count (for example `claim_race:declined:awaiting_confirmation:1`), so
  the page comes back after an ACK. Before this, a claim a server dropped after echoing its txid was
  declined every tick as already broadcast, and one ACK of that page silenced the swap until
  `PAGE_SQUEEZED`. That decline now has kind `awaiting_confirmation`, and the mempool-aware decline
  has kind `claim_in_mempool`; both were `other`.
- **An exhausted capped fee pool is named on the claim page** (#936). `ClaimExecutor` catches
  `FeePoolExhaustedError` and returns `FAILED` (kind `fee_pool_exhausted`) with the pool's cap,
  dispensed and remaining photons, instead of letting it escape as a generic `FAILED`. The claim is
  not marked seen, so a funded pool claims on the next tick.
- **`HdWallet` refuses an account outside `[0, 2**31)`, and `HdWallet.load` refuses a file that
  records one.** Old: `account=-1` was accepted and formatted as the step `/-1'`, which BIP32
  parsing turned into the UNhardened index `2**31 - 1`, so the wallet derived at
  `m/44'/<coin>'/2147483647/...`, keys no other wallet reproduces (any `-2**31 <= account < 0`
  derived at index `2**31 + account`; other out-of-range values raised on every derivation). The
  CLI already refused a negative `--account`, so only the Python API could save such a file. New:
  the constructor, `from_mnemonic` and `load` raise `ValidationError`. For a saved negative
  account, `load`'s message names the file's account and the exact path its keys were at; recover
  them with `pyrxd.hd.bip32.ckd(master_xprv_from_seed(seed_from_mnemonic(mnemonic)),
  "m/44'/<coin>'/<2**31 + account>/<change>/<index>")` and sweep them to a valid wallet.
- **`bip32_derive_xkeys_from_xkey` derives below a relative base path, and refuses a path with no
  root.** Old: `path="./0'"` was replaced by `.`, so keys came from `xkey/<change>/i` instead of
  `xkey/0'/<change>/i`, and a path without an `m` or `.` root was silently dropped the same way.
  New: every level is kept, and an unrooted path raises `ValidationError`. A bare `m`, `m/` (the
  default) or `.` still derives from the key itself.
- **`verify_signed_text` returns `True` for a valid testnet signature.** Old: the address was
  rebuilt with the mainnet prefix whatever the address said, so a testnet key's own `sign_text`
  output returned `False`. New: the network comes from the address; an address that does not
  decode, or names no known network, returns `False` without raising.
- **`RxdWallet.send_max` sweeps confirmed UTXOs only, as documented, and refuses when none is
  confirmed.** Old: mempool UTXOs (height 0) were swept too. New: they are left in place, and
  with no confirmed UTXO it raises `ValidationError` and broadcasts nothing.
- **`PrivateKey.decrypt` raises `ValidationError` for malformed magic bytes and a malformed
  ephemeral public key.** Old: non-UTF-8 magic raised `UnicodeDecodeError` and a bad ephemeral key
  raised coincurve's `ValueError`. `ValidationError` is not a `ValueError` subclass, so a caller
  catching `ValueError` around `decrypt` must catch `ValidationError` too.
- **`Hex32.from_hex` and `Hex20.from_hex` refuse whitespace,** as their docstring said. Old:
  `bytes.fromhex` skipped spaces and newlines, so `"ab cd..."` was accepted.
- **`redact`, and so every SDK exception argument, redacts more.** A `bytearray` or `memoryview`
  over 8 bytes (old: printed verbatim) and a string of `0x` plus more than 8 hex digits (old:
  printed verbatim, as the prefix failed the all-hex test) become `<redacted:Nb>` and
  `<redacted>`. So a lone `0x` ETH address or tx hash passed as a whole exception argument is now
  redacted, as an unprefixed one already was; `0x` plus at most 8 hex digits is kept.
- **The signing agent no longer loses a signed transaction when the person takes more than
  2 seconds to confirm.** `AgentClient.sign` kept the connect timeout for the reply wait. The reply
  wait for a sign is now unbounded; status, xpub and lock queries stay bounded, and a timeout or
  reset after connecting is a typed `SignerUnavailableError` (or `SignerBusyError`), so
  `AgentClient.is_live` no longer raises. Code that caught `OSError` or `TimeoutError` around
  `AgentClient` calls must catch these (both are `SignerError`s).
- **Three BTC funding reads raise `ValidationError` for a non-integral or boolean output index.**
  `MempoolSpaceFundingReader.read_confirmed_unspent_output`,
  `BitcoinCoreFundingReader.read_confirmed_unspent_output` and
  `BitcoinCoreFundingReader.outpoint_spender` coerced the index with `int()`, so `1.9` and `True`
  named output 1. They now raise `ValidationError` before any request, as the module's other
  reads do.
- **The signing agent's confirmation prompt declines a spend nobody answers.** `TtyConfirmer`
  waited on its terminal with no limit, which held the daemon's serial loop and kept the seed
  unlocked past the idle window while a same-user request waited. It now declines after
  `timeout_s` (new keyword, default 300 seconds; `pyrxd agent unlock` passes its `--idle-timeout`),
  and refuses a non-finite, non-positive or boolean `timeout_s` with `ValueError`.
  The answer is read from the descriptor up to the deadline, so text then Ctrl-D, a terminal left
  in raw mode (Enter sends a carriage return) or another reader of the same terminal no longer
  holds the prompt past it.
- **The signing agent's confirmation prompt asks for a code, not `y`.** Each prompt shows a fresh
  4-character code (for example `K7MQ`, case-insensitive); typing it and pressing Enter approves,
  and anything else declines, `y` included. Once the prompt could time out, a late `y` meant for a
  declined prompt could approve the next spend: input left in the terminal, or still in flight
  over ssh or held by Ctrl-S when the next prompt appeared. Input typed before the prompt is
  written is also discarded, but only the code closes the in-flight case.
  The code does not authenticate the person: a program running as the same user that can reach the
  agent's terminal (for example through tmux) can still read it and approve; the signing-agent
  how-to now says so.
- **Ten hex validators refuse whitespace.** They checked a string's length and then that
  `bytes.fromhex` accepted it, but `fromhex` skips whitespace, so a 64-character string holding
  spaces passed and named a shorter value. `BtcOutpoint`, `FeeInput`, the covenant outpoint of
  `pyrxd.gravity.htlc_spend`, the funding txid of `pyrxd.gravity.transactions`, an ETH HTLC
  locator's `hashlock`, `NetworkProfile.genesis_hash`, `pyrxd.security.json_guards.hex_str`, a
  Merkle sibling in `pyrxd.spv.merkle.build_branch`, `pyrxd.glyph.timelock.parse_cek_hash` and the
  ETH key read by `pyrxd swap build-eth-refund` now raise as for any other non-hex value
  (`parse_cek_hash` raises `ValueError`, as for its other refusals). `pyrxd.security.types.is_strict_hex` is new and exported.

### Changed

- **Radiant checkpoints refreshed to block 485,856 (0.28.0 shipped 477,792) (#974, #997, #1001,
  #1011).** `pyrxd verify` and the verification pages link at most 4,032 headers past the newest
  shipped checkpoint, so 0.28.0 could prove a mark's block only up to block 481,824. This release
  reaches block 489,888 (for the CLI, the mark's block plus `--min-confirmations` minus 1 must be
  at most that, unless `pyrxd headers sync` has cached newer headers). The swap taker gate's reach
  moves from block 497,952 to 506,016. Each refresh was written only after every configured source
  agreed on every entry.
- **`pyrxd glyph list` asks a second operator whether each token output is unspent (#788).**
  With two operators configured (the shipped mainnet default), each lists the wallet's token
  outputs itself, under script hashes derived from the wallet's keys, and each list is compared,
  in both directions, with the one the inventory was read from. So a server that re-lists an
  output the wallet has spent, or leaves out one it holds, is caught whichever server it is,
  including a third that served the inventory. A disagreement exits 2 (the human output shows the
  list with a `DISPUTED` line per outpoint, at most 20; JSON and quiet print no rows, and the
  error names the first outpoints). When one operator cannot be read, the list is still held to
  the other. An operator whose TLS pin fails, or that is on another chain, refuses the list
  (exit 2). Agreement of both sets each JSON row's `spent_status_source` to `"two-operators"`;
  otherwise it stays `"server"` and the human note says why. Two operators that agree can still
  both be wrong: this is a cross-check, not a proof. Only the addresses the gap-limit scan finds
  are checked: a server that hides a whole address from that scan is not caught.

### Added

- **`AgentClient.state()` and `SignerBusyError`.** `state()` reports `live`, `busy` or `absent`.
  `busy` is an agent whose socket has a listener that does not answer in time (or, on Linux, whose
  queue is full; macOS refuses that connection like a dead listener, so it reads `absent`), which is what a running agent looks like while it waits for a person to confirm another
  spend. `pyrxd agent status` reports the state, and its JSON gains a `state` field.

- **`pyrxd swap build-eth-refund`: sign the taker's refund of an ETH or ERC-20 counter leg, and
  print it (#818).** For a swap whose resume was refused, there was no command for the ETH leg's
  refund. This one reads the contract from the swap record beside the recovery file, checks that
  the code on chain is exactly the runtime the record's terms imply and that it is not settled,
  then builds the refund through the leg's own `refund()` (maturity, the ERC-20 refundee/deployer
  rule, the empty-contract refusal, the gas ceiling, fee affordability and the preflight all
  apply) and prints the signed transaction. It never broadcasts. On a value-bearing chain it
  needs two `--eth-rpc-url` endpoints from distinct operators, or `--single-endpoint`. Every
  endpoint must read the key's nonce as free at the signed nonce; the max fee (set by the first
  endpoint) must be no lower than the lowest base fee the others report and no higher than twice
  the highest max fee they suggest; and the record's refundee and timeout must match the recovery
  file. `swap status` now names it as the next action for an ETH counter leg.
- `EthHtlcContractLeg.check_refund_target(locator)`: the identity half of `verify_funded` (chain
  id, exact runtime, getters) plus the settled flag, without the recipient and balance checks a
  refund should not be refused on.
- An `EthRpc` transport error now carries the HTTP status (`status`) even when its chain is cut to
  keep a keyed URL out, so the swap CLI prints `HTTP 401` / `HTTP 429` for it.
- `GlyphScanner.scan_address_held` returns each token with the outpoint it was found at, and the
  server's whole listing. `pyrxd.glyph.spentness.cross_check_unspent` asks two clients for their
  unspent token listings for a set of owners, and `judge_listing` compares a listing with them.
  `CliContext.make_operator_pair` builds two clients pinned to two operators.

### Fixed

- **The tower escalates a new page after a restart even when the counts repeat.** After a restart
  the un-ACKed count and the opened counter start again, so a new CRITICAL whose first beat
  repeated the escalated pair (a resolved page replaced by a new one) was never escalated. The
  heartbeat gains the additive key `boot`, a random token per tower process, and the escalation
  monitor treats a change of it as a new episode.
- **The escalation monitor's recovery page no longer says every page was acknowledged.** The count
  also returns to 0 when the situation closes or the tower restarts with nothing live.
- **The signing agent's idle clock.** A sign request the signer refuses (well-formed fields, a
  garbage transaction) no longer counts as activity; an approved spend counts from its approval, and
  a declined or unanswered one from when it arrived, so a prompt nobody answers cannot hold the seed
  for a further idle window.
- **`pyrxd --network regtest wallet send` and `agent unlock` no longer raise `ValueError`.**
- **The signing agent's confirmation prompt is shown.** `TtyConfirmer` opened `/dev/tty` for
  reading and writing in one buffered handle, which Python refuses on a terminal (it cannot seek),
  so every prompt failed before it was shown and the spend was declined. It now opens one handle
  to read and one to write. The failure was closed: no spend was signed without a prompt.
- **A refused request no longer postpones the signing agent's idle auto-lock.** Every request
  counted as activity before it was checked, including a frame with no op, an unknown op and a
  sign request that does not parse. Only a status, xpub or parsable sign request counts now. This
  is hygiene, not a defence: a same-user process can still keep the agent unlocked by sending a
  status request inside each idle window.
- **The tower escalates a new page after it restarts.** The un-ACKed page escalation re-armed only
  when the count of critical pages opened since the process started differed from the count it
  last escalated. That count restarts from zero with the tower, so when it climbed back to exactly
  the escalated value as a new page opened, the new page was not escalated. It now also re-arms
  when the number of un-ACKed pages rises above the number it escalated, and a state file from
  before these fields takes its first beat as the baseline.
- **Glyph NFT transfers sign the amounts the chain holds.** `find_nft_utxo` and
  `find_plain_rxd_utxo` returned the indexer's value for each input, and the transaction was signed
  over it (Radiant's sighash commits to each input's amount), so an indexer that misreported a
  value produced a transfer the node rejects, or a fee other than the one shown. Both now read the
  value from the fetched source transaction, and the fee input is checked against it.
- **`pyrxd glyph list`'s two-operator check asks each operator for at most 8 listings at once**
  (`pyrxd.glyph.spentness.MAX_CONCURRENT_LISTINGS`), and keeps only each listing's outpoints. It
  asked for every listing together, so a hostile server answering each at the client's size cap
  could exhaust memory.
- **A maker covenant refund answered with another txid is recorded.** `maker_refund_covenant`
  raised the mismatch without recording the refund it sent, unlike the stall and mutual refunds;
  it now records `asset_refund_txid` and persists the record before raising.
- **`HdWallet.save` removes its temp file when interrupted, and flushes the directory.** Only an
  `Exception` cleaned up, so a Ctrl-C between writing and renaming left a temp file holding the
  wallet's ciphertext beside it. The directory is now also flushed after the rename (best effort,
  as some filesystems cannot), so the new file's name survives a crash.
- **One malformed request no longer stops the signing agent.** Bad hex in `unsigned_tx_hex` or
  `source_tx_hex`, `Infinity` in a numeric field, a deeply nested JSON body and an over-long
  integer literal each raised an error the daemon did not catch, which ended `serve_forever` and
  locked the agent. Each is now a refusal, and any other unexpected error in one connection is
  answered with its type name only.
- **The signing agent's idle auto-lock fires under steady traffic.** It was checked only when
  `accept()` timed out, so connections arriving more often than the poll interval (including ones
  that never count as activity) kept the seed unlocked. It is now checked on every pass, and the
  request read is a deadline for the whole frame, so a same-user client sending one byte at a time
  cannot hold the loop while its request is read. The confirmation prompt that follows is bounded
  separately (see `TtyConfirmer` under Changed (breaking)).
- **`pyrxd agent lock` and `pyrxd wallet send` no longer treat a busy agent as absent.** `agent
  lock` said "nothing to lock" while the agent still held the seed; it now fails with a busy
  error. `wallet send` refuses to fall back to typing the mnemonic while the agent is busy.
- **`mine()` refuses a `nonce_max` past the nonce width.** Above `2**(8*nonce_width)` the workers
  died with `OverflowError` partway through the sweep.
- **`SatoshisPerKilobyte.compute_fee` no longer rounds an exact fee up by one photon.** It
  computed `ceil((size / 1000) * rate)` in floating point, so 280 bytes at 25 photons/kB came to
  8 rather than 7. It now rounds up in exact arithmetic. The same float error made
  `pyrxd.glyph.fees` report some sizes one byte too large. Over sizes 1 to 100,000 bytes at
  integer rates 1, 10, 25, 100, 1,000, 10,000 and 100,000 per kB, 15,189 fees drop by one photon
  and none rise (every caller in pyrxd passes an integer rate). A float rate is read by its
  decimal value, so 0.1 per kB is exactly 1/10.

- **`wait_for_confirmation` reads a fractional confirmation depth as zero.** A server's
  `{"confirmations": 1.5}` was floored to 1 and satisfied a threshold of 1, though
  `_confirmations_of` documents that such a value never counts. A whole-number float such as
  `2.0` still counts.
- **`FailoverElectrumXClient` discards only the client a failing call used.** When another call
  had already replaced an endpoint's client (for example while a chain check on the old one was
  still in flight), the old client's failure discarded the endpoint and so closed the
  replacement under the call that built it. A read or broadcast now discards the endpoint's
  client only if it is still the one that failed.
- **`SameSourceFailover.close` closes every member when one fails to close.** It stopped at the
  first member whose `close` raised, leaving the remaining members' sessions open. It now closes
  them all and then raises the first failure.
- **`FailoverElectrumXClient` never runs a call on a client it closed during that client's chain
  check.** The check is awaited outside the creation lock; when another call's transport fault
  discarded and closed the endpoint's client in that window, the waiting call still ran on the
  closed client. It now takes the endpoint's current client, chain-checked as usual, and treats
  three discards in a row as a failure of that endpoint.
- **The Esplora sources return a mempool transaction from `get_raw_tx(min_confirmations=0)`.**
  `MempoolSpaceSource` and `BlockstreamSource` raised "0 confirmations, required 0" for it, where
  `BitcoinCoreRpcSource` returns it, so `GravityTrade.wait_confirmations`' visibility probe read a
  mempool transaction as not found. Any depth of 1 or more still refuses an unconfirmed
  transaction, and the wait's depth probe still never reports one as confirmed.
- **`MempoolSpaceSource.get_merkle_proof` asks the JSON proof endpoint.** It requested
  `/tx/{txid}/merkleblock-proof`, which the Esplora API documents as a hex-encoded merkleblock in
  plain text, and parsed the answer as the JSON proof, so it could not succeed. It now requests
  `/tx/{txid}/merkle-proof`, as `BlockstreamSource` does. Settled from the Esplora API
  documentation; not yet checked against the live service.
- **An ElectrumX frame nested past the recursion limit fails the calls in flight at once.** Such
  a frame, well inside the size cap, raised `RecursionError` in the reader task, which no handler
  named: the task died and every pending call on the connection waited out its full timeout. The
  reader now fails the pending calls with `NetworkError` and drops the connection, as it does for
  an oversized frame.
- **`Script.from_asm` reads back the ref opcodes `to_asm` writes.** `OP_PUSHINPUTREF <ref>` and
  the other four ref opcodes were read as an opcode followed by a separate 36-byte push, which gave
  different bytes or raised `ScriptMalformedError`. An operand that is not exactly 36 bytes of
  lowercase hex now raises `ScriptMalformedError`.
- **`Script.from_asm("")` returns the empty script**, which is what `to_asm` writes for it, not
  `OP_0`. Any other input is split on single spaces as before, so the empty token `to_asm` writes
  for a non-minimal empty push still reads back as a push.
- **`glyph transfer-nft`, `transfer-ft`, `airdrop-ft` and `swap take` of an FT demand find the
  wallet's tokens.** They chose the token from `HdWallet.collect_spendable`, which reads each
  address's P2PKH script hash only, and a Radiant ElectrumX lists a token output under the token
  script's hash with its refs zeroed (measured on both public mainnet servers, 2026-09-29, #782).
  So against a real server each of them reported a token that `glyph list` had just shown as not
  held by the wallet. `GlyphClient.transfer_nft`, `transfer_ft` and `airdrop_ft` and the
  `pyrxd.glyph.transfer` builders had the same defect. `collect_spendable` takes a new
  `include_tokens=True`, which also reads every used address's owned token hashes (the ones
  `glyph list` reads), and these spends pass it. Fee inputs are still taken only from outputs
  whose on-chain script is a bare P2PKH, so a token output in the same list is never spent as fee.
  The default collection is unchanged.
- **The watchtower's escalation monitor escalates a CRITICAL page that opens while an earlier,
  already escalated one is still un-ACKed.** The un-ACKed count never returned to zero, so the
  newer page was never escalated. The tower's heartbeat gains the additive key `critical_opened`
  (`DedupAlerter.critical_opened_count()`), and the monitor escalates again once a page that opened
  after the last escalation has been un-ACKed for `--escalate-after-s`. Against a tower without the
  key, it watches the un-ACKed count rise instead.
- **The dead-man's-switch pages on a heartbeat whose `ts` is `NaN` or infinite** instead of reading
  the tower as alive. A non-finite `--max-silence-s`, or a non-finite escalation threshold, is
  refused.
- **The watchtower's timing preflight warns when `--tick-timeout-s` plus `--poll-interval-s` reaches
  `--deadman-max-silence-s`**, where one slow tick inside its budget false-pages the tower down (at
  the default budget, a poll interval of 36 s or more), and refuses non-finite timing values.
- **`pyrxd swap build-claim` picks the fee input for the deadline it reports when the covenant's
  depth is unresolved.** When two chain reads disagreed on the depth, the spend was measured at
  maximum urgency but the fee input was chosen for the full CSV window, so the command could pick
  a smaller input and report it below the target while a larger one that cleared it went unused.
- **An upper-case txid in `--fee-utxo`, `--covenant-outpoint` or the recovery file's outpoints
  now names the output.** The cold recovery commands compared it against the server's lower-case
  txids and reported the right output as not found.
- **A non-hex `--taker-pkh` / `--maker-pkh` (or `*_rxd_pkh` in the recovery file) is reported as
  bad input (exit 1)** instead of "unexpected failure" (exit 4).
- **`pyrxd wallet send` through the signing agent now scans the wallet the way every other wallet
  command does.** Its watch-only scan (`collect_watch_only_utxos`) was a separate copy of the HD
  gap-limit scan and had missed two later fixes. It counted an address that had only received a
  Glyph token as unused (#787), so 20 such addresses in a row ended the scan and the plain RXD
  past them was left out, and a token-only change address could be handed out again as change.
  It also had no depth cap (#772), so a server reporting history at every address kept it
  deriving forever. It now uses the same used-address rule and the same cap, which moved into
  `pyrxd.hd.wallet.refuse_unbounded_scan`.

- **The autonomous claim re-sends the same bytes after a broadcast echo mismatch instead of
  rebuilding (#789).** `ClaimExecutor` used to read a mismatch as a network failure and rebuild
  the claim on a new fee input every tick; if the claim had relayed, each rebuild conflicted with
  it and was refused, so every tick dispensed another input from the shared capped pool. It now
  holds the claim's bytes and re-sends them for `second_opinion_resend_ticks` ticks (the hold the
  second-opinion path already uses), marks the claim seen once the broadcast client takes them or
  says it already has them, and rebuilds only when the hold runs out or a server refuses them. The
  claim is never marked seen on the mismatch itself. The hold is in memory, so a restart rebuilds,
  as before.
- **A held autonomous claim is rebuilt once per block as its window closes.** A server that drops
  the held bytes and answers every re-send with another txid could keep the claim off the network
  for the whole hold. Once `ClaimExecutor`'s finality re-assess, run the leg fee policy's
  `urgency_horizon_blocks` ahead, no longer reads SAFE (the last 6 blocks it claims in, with
  `MarginPolicy.estimated()` and the default fee policy), a held claim is rebuilt on a new fee input
  when the covenant's shallower depth reaches a new block, and re-sent in between. The held bytes are
  kept until a rebuild is sent, and re-sent when the fee pool cannot fund one. At the default fee
  policy a rebuild there pays no urgency premium. A tick cancelled while the second opinions are
  asked after a mismatch keeps the hold.
- **A broadcast echo mismatch is offered to the second-opinion servers.** With
  `RadiantChainIO.with_second_opinion` (the autonomous claim's `second_opinion`), bytes the broadcast
  client answered with another txid now go to the second-opinion clients too, as a rejection's do;
  one that takes them returns a `SecondOpinionTxid`, and otherwise the mismatch is raised.
- **A coordinator claim or maker-stall refund answered with another txid can be retried.** A retry
  used to rebuild into the covenant the first send had spent and fail "no UTXO found" every time.
  `SwapCoordinator` now keeps a mismatched taker claim's txid (in memory) and checks it before
  sending again; the maker-stall refund records a mismatched refund as `asset_refund_txid`, as the
  mutual refund already did. Either counts as landed only when every configured source reads the
  covenant spent by that leaf, one confirmation deep (`RadiantCovenantLeg.covenant_spend`), with two
  operators on a network that carries value; the txid is kept until a later send returns. A spend
  by the other leaf raises `ValidationError` naming it. A leg whose sources cannot read a script's
  history falls back to the chain IO's own reads, as before.
- **The watchtower watches a BTC fund the record never took as its lock (#842).** A taker's fund
  writes its signed transaction to the record before the broadcast; a fund interrupted before the
  lock was recorded left a `negotiated` record the tower read as "no action due", so a maker claim
  with `p` on that HTLC went unobserved. The tower now watches output 0 of the record's own bytes
  (refused unless it pays the terms' HTLC the negotiated amount) under the BTC_LOCKED rules, once a
  spender is seen or some source reports the fund at least `min(G, t_btc)` deep. Each page's action
  starts with `resume_interrupted_fund`, none is autonomous, and their situation keys differ from the
  recorded swap's. A fund some source sees `G` deep with nothing else due pages the new
  `PAGE_RESUME_FUND` (WARN, once). `G` is the new `pyrxd-watchtower --unrecorded-fund-grace-blocks`
  (default 3; `ChainObserver(unrecorded_fund_grace_blocks=...)`, with `btc_network=` for the locator
  it builds). `OutspendBtcClaimSource.deepest_funding_confirmations` reads the deepest depth any one
  source reports. `htlc_for_terms` and `recorded_htlc_funding_tx` in `pyrxd.btc_wallet.htlc_leg`
  hold the HTLC rebuild and the output-0 check the leg's resume already used. Known gap: a fund
  that has not engaged (unconfirmed, seen by no source, or confirmed but not yet `min(G, t_btc)` deep)
  is not paged, even near or past t_rxd; the runbook says what to check by hand.
- **`Xprv.from_seed` accepts any seed BIP32 allows, 16 to 64 bytes.** It refused every seed that
  was not 64 bytes, so BIP32 test vector 1 could not be loaded.
- **`step_to_index` accepts `0xFFFFFFFF`,** the hardened index `2147483647'`.
- **`HdWallet.save` writes the whole file before replacing the old one.** It ignored the count
  `os.write` returned, so a short write (a disk filling partway) replaced the wallet file with a
  truncated one. A write that makes no progress raises and leaves the old file in place.
- **`PrivateKey.sign(..., k=...)` reduces `r` mod n.** An unreduced `x(R)` in `[n, p)` gave a
  signature no verifier accepts; the chance per nonce is about 2^-128.
- **`bytes_to_bits(b"")` returns `""`,** not `"0"`, and `bits_to_bytes("")` returns `b""`.
- **`decode_payload` drops a malformed `creator`, `royalty`, `policy` or `rights` block instead of
  raising.** These four blocks caught a narrower tuple than the decoder's other optional fields, so
  a royalty whose `splits` is not a list (`"splits": 5`) raised `TypeError` out of the decoder and
  the whole token failed to decode. They now catch the same refusals as `crypto` and `timelock`.
- **`GlyphRef.from_contract_hex` refuses whitespace in the vout half.** It parsed the vout with
  `bytes.fromhex`, which skips whitespace, so `"<txid> 000004 "` was read as vout 4. The whole
  72-char id is now matched as lowercase hex; uppercase is refused in the vout half as it already
  was in the txid half (`Txid` is lowercase only).
- **`is_commit_script`, `is_commit_nft_script` and `is_commit_ft_script` refuse hex containing
  whitespace.** They decoded the input with `bytes.fromhex`, which skips whitespace, so a commit
  script's hex with spaces or a trailing newline was reported as a commit script.
- **`select_ft_inputs` reads an FT holding's amount from the chain, and counts each outpoint
  once.** The amount came from the ElectrumX index's `UtxoRecord.value` instead of the fetched
  output, so a stale or lying index could raise the reported balance and the input amount of the
  transfer. An outpoint the index listed twice was also counted twice and could be selected twice,
  building a double-spend instead of raising `InsufficientFundsError`.
- **`GlyphBuilder.prepare_wave_reveal(..., allow_unregistrable_wave=True)` takes the bare name.**
  Recovering a commit made by pyrxd 0.24.0 or earlier refused `"alice"` for a payload carrying
  `attrs.name = "alice.rxd"`, though the method documents the two as the same name. A bare name
  is now also matched as `<name>.rxd`.

## [0.28.0] — 2026-11-07

Header verification is stricter (see Changed (breaking)): read that entry before upgrading code that
verifies HashMarks or caches headers. New: `pyrxd new`, `pyrxd.testing`, an opt-in second opinion
for the autonomous claim, and the Radiant Playground docs page.

### Added

- **`pyrxd new NAME`: a starter project with a Glyph mint and a test on a local regtest chain.**
  It writes `pyproject.toml` (depending on the generating pyrxd's minor series),
  `src/<package>/mint.py`, `tests/test_mint.py`, a GitHub Actions workflow and a README, and
  refuses names that would shadow `pyrxd`, the tests directory or a standard-library module, and
  directories that are not empty. `pyrxd.starter.render_project` returns the same files as text,
  with `overrides` for a caller's own code, so the template can be produced without the CLI.
- **`pyrxd.testing`: public helpers and opt-in pytest fixtures for testing against a real
  regtest node** (`pytest_plugins = ["pyrxd.testing.pytest_plugin"]`). `regtest_node` starts a
  fresh node per session in its own `pyrxd-test-<random>` container and refuses one that does not
  enforce mainnet's relay floor; `regtest_wallet` is a pyrxd-generated key funded from the node's
  faucet, found through `scantxoutset`, that the node's own wallet cannot spend; `regtest_client`
  mines a block after each broadcast. Missing docker or a missing image fails the test with the
  fix rather than skipping it.
- `RegtestNode(container=...)` names a node other than the CLI's `pyrxd-devnet`. The name is
  checked against docker's container-name rule.
- **The autonomous claim can ask a second operator before it takes a node rejection as final
  (#937).** `RadiantChainIO` takes an opt-in `second_opinion`: broadcast clients, one per operator,
  no two run by the same operator, and, when the broadcast client names its operator (one
  `source_key`), none run by that operator or on its host. After a node rejection all are asked at
  once, within `second_opinion_timeout_s` (default 10 s), and the first that takes the same bytes
  (its reply checked against the txid hashed from them) makes the broadcast a success; otherwise
  the first rejection is raised, as before.
  `make_radiant_claim_leg` and `sidecar_leg_resolver` take `second_opinion` and give the claim leg
  its own chain IO (`RadiantChainIO.with_second_opinion`), so a chain IO shared with attended
  callers keeps taking the first rejection as final. A claim only a second-opinion client took
  comes back as a `SecondOpinionTxid` and is not marked seen, so one lying server cannot disarm
  it. `ClaimExecutor` re-sends those exact bytes (first endpoint first) for
  `second_opinion_resend_ticks` ticks (default 10) without a new fee input, then rebuilds. A
  re-send ends the hold at once when the first endpoint refuses it and no second opinion takes it
  in time (any of their failures, apart from a pin mismatch on a broadcast that arrives in time,
  counts as not taking it). It spends one tick instead when the first endpoint fails in transport
  or that pin mismatch is raised. A
  rebuild every server refuses still dispenses a fee input per tick until the claim is mined or the
  capped pool runs out, the per-tick cost a refused claim already had. Off by default.

- **Radiant Playground, a docs page for learning pyrxd in the browser.** `playground/` on the docs
  site runs pyrxd under Pyodide against a sandbox chain that lives in the tab: six lessons (make a
  wallet, send RXD, mint a Glyph NFT, send it, deploy and send an FT, try to copy an NFT), each with
  an edit that breaks it on purpose, plus a scratch page. The sandbox checks parsing, values, the
  relay fee floor, P2PKH, NFT and FT signatures, commit reveals, ref rules and FT conservation; it
  does not run Radiant's script interpreter, and says so on the page. Keys come from a pure-Python
  secp256k1 written for the page (it is not constant-time and holds only throwaway keys), checked
  against coincurve in the tests. Nothing in the library changes. "Export as project" downloads
  a zip of the project `pyrxd new` makes, with the visitor's code added under `playground/`.
  The sandbox's ref, FT, delegate and key rules were then put to a regtest node (new operator-run
  `tests/test_playground_node_verdicts_regtest_e2e.py`). Where the two differed, the sandbox now
  follows the node: an FT-shaped output with no FT input or deploy behind it is accepted with a
  warning, and a delegate commit's reveal is refused unless it burns the delegate ref in exactly
  one burn output. An output script Radiant cannot split into state and code (two
  OP_STATESEPARATORs, or one after OP_RETURN) is refused at parse.

### Changed (breaking)

- **Headers above a checkpoint must carry the difficulty Radiant requires.** `pyrxd verify`, the
  verification pages and `pyrxd headers sync` now check every header above the newest shipped
  checkpoint (or cached anchor) against Radiant's difficulty rule: its nBits must be exactly the
  value Radiant Core's ASERT computes from the header below it (new `pyrxd.spv.asert`, a bit-exact
  port of `src/pow.cpp` at Radiant-Core v3.1.2, now vendored in `tests/vendor/radiant_core`). A
  header that breaks it is `CONTRADICTED` at any depth, and is never cached; `verify_header_chain`
  refuses a stored cache holding one. Before, a header only had to meet the target its own nBits
  stated and the work floor, so a server forging a confirmation on top of a real header could
  state a target 16 times easier than Radiant's; now that header costs what Radiant charges for
  the block. Results gain a `difficulty` step, between `linkage` and `proof_of_work`, and
  work-level claims say the rule held. `verify_mark_block` takes `difficulty_rule=True`; the swap
  taker gate passes `False` for now, so its behaviour and pricing are unchanged until that money
  path has its own review. The rule is modelled for mainnet from block 410,000 only (the newest
  shipped checkpoint, where the walk starts, is above it); other networks get no rule. It is
  Radiant's rule as of v3.1.2: if Radiant changes its difficulty rule, honest headers above the
  change are reported `CONTRADICTED` and `headers sync` refuses them until a pyrxd release ships
  the new rule. The rule raises the cost of the first forged header only; the ones after it can
  still sit at the floor, as before. Parity: Radiant Core's constants are read
  from the vendored sources, the arithmetic matches all 4,000 of Bitcoin Cash Node's aserti3-2d
  vectors kept in `tests/vendor/bchn_aserti3_2d`, and a replay over mainnet blocks 410,000 to
  478,483 (2026-11-03, both shipped operators, outside the suite) matched all 68,484. The caps and
  the floor are unchanged, so this release still needs a newer checkpoint to verify past them.

## [0.27.1] — 2026-11-03

A checkpoint-only release. Upgrade to keep verifying new HashMarks.

### Changed

- **Radiant checkpoints refreshed to block 477,792 (0.27.0 shipped 475,776) (#943).** `pyrxd verify`
  and the verification pages link at most 4,032 headers past the newest shipped checkpoint, so
  0.27.0 could prove a mark's block only up to block 479,808. 0.27.1 reaches block 481,824 (for the
  CLI, the mark's block plus `--min-confirmations` minus 1 must be at most that, unless `pyrxd
  headers sync` has cached newer headers). The swap taker gate's reach moves from block 495,936 to
  497,952. All three default ElectrumX servers and the maintainer's Radiant Core node agreed on all
  238 entries at tip 478,246 on 2026-11-02, and on every header of the last interval (475,776 to
  477,792).

## [0.27.0] — 2026-10-31

### Added

- **`pyrxd.btc_wallet.disposition.read_btc_counter_disposition`: what the chain says about a BTC
  counter-leg HTLC's funding outpoint, read from every source rather than from what we broadcast
  (#850 PR 9a, part 1).** It reports `UNSPENT`, `REFUND_PENDING`, `REFUNDED`, `CLAIM_SEEN`,
  `CLAIMED` or `UNKNOWN` with a reason, and every spender any source named. Nothing in the
  coordinator calls it yet; `BitcoinTaprootLeg.counter_disposition` wraps it for the leg's own
  funding reader.
  - Any one source naming a spender nominates it. Its bytes must hash to the txid it is filed under
    and spend this outpoint, its witness must spend one of the HTLC's two leaves, and its BIP340
    signature must verify for that leaf's key over the bytes served; otherwise that source counts
    as failed. The txid binds only the witness-stripped bytes, so without the signature check one
    source could serve a buried claim's txid with a refund witness. A 65-byte signature must carry
    a hash type BIP341 defines. A claim whose signature cannot be checked (more than one input
    without `ANYONECANPAY`) or does not verify is kept as liveness, because it carries `p`, and is
    never terminal. "Unspent" needs the quorum saying so.
  - A spender is classified by the leaf its witness spends, never by txid: the claim leaf with a
    push that opens the hashlock is a claim, and the refund leaf is a refund (so the watchtower's
    pre-signed refund is recognised as ours). One txid served with a refund and a claim whose
    signatures both verify is `UNKNOWN`. A verified refund beside claim witnesses that do not
    verify stays a refund, so once `p` is public no source can hold our refund off by writing a
    claim witness over its txid; those claims are still reported. Every claim seen is reported on
    every answer, `UNKNOWN` included.
  - A spender is terminal (`REFUNDED` or `CLAIMED`) only when it is buried the given depth at the
    quorum minimum and the sources that place it in a block agree on that block. Below that a
    claim is `CLAIM_SEEN` and a refund `REFUND_PENDING`. Two different spenders both buried is
    `UNKNOWN`.
  - New reads: `outpoint_spender` and `tx_block` on `MempoolSpaceFundingReader` and
    `BitcoinCoreFundingReader` (the Core one delegates to
    `BitcoinCoreRpcSource.get_outpoint_spender`), and `MultiSourceBtcFundingReader.panel()`.
  - With one source, every answer is marked `single_source`.

- **`pyrxd.eth_wallet.disposition.read_counter_disposition`: what the chain says about an ETH
  counter-leg HTLC, read from the chain rather than from what we broadcast (#850 PR 4).** It
  reports `OPEN`, `TIP_EXPIRED`, `F_EXPIRED`, `SETTLED_UNFINAL`, `REFUNDED`, `CLAIMED` or
  `UNKNOWN` with a reason, plus every `Claimed` log that opens the hashlock as liveness. Nothing
  calls it yet; the coordinator starts using it in a later PR.
  - Terminal answers rest on the contract's `settled` slot and the block timestamp read at the
    quorum-MIN finalized block, whose hash every endpoint must agree on, and on a refund or claim
    receipt that every endpoint agrees on, at or below that block, in a canonical block, carrying
    the event from this contract. A settlement at a finalized block before the timeout is a claim
    whether or not any endpoint returns its log.
  - Contradictions are `UNKNOWN`: a verified refund and a verified claim together, a verified
    refund beside a settlement before the timeout, or a verified receipt beside an unsettled
    contract. So is any failed, below-quorum or disagreeing read the answer depends on, and a log
    scan that no endpoint answered.
  - New reads: `get_logs_union` on `EthRpc` and `MultiSourceEthRpc` asks every endpoint, chunks
    the range and halves it on a range-limit refusal, and records a 429 or timeout as a failure,
    never as "no logs". `get_logs` is unchanged. `EthRpc` also gains `block_hash_and_timestamp`
    and `get_storage_at`.
  - With one endpoint, every answer is marked `single_source`.

- **`pyrxd headers sync` and `pyrxd headers status`: a local cache of verified block headers, so
  `pyrxd verify` keeps verifying new marks between releases (#826, phase 1).** `pyrxd verify`
  links a mark's block at most 4,032 headers past its anchor, and until now that anchor was the
  newest checkpoint the release ships, so a release stopped verifying new marks about two weeks
  after it. `pyrxd headers sync` caches headers from that checkpoint toward the tip in
  `~/.pyrxd/headers/<network>.bin`.
  - A header is cached only when every operator that answered, and at least two different
    operators, served it byte for byte alike (two servers of one operator count once). It must
    also be at least 288 blocks below the lowest tip they reported, link hash by hash back to the
    shipped checkpoint, and meet its own proof-of-work and the floor.
  - A refusal (too few operators, a disagreement, a broken link, a failed proof-of-work) writes
    nothing and exits 2. A header below the floor STOPS the sync (exit 6, a new code): a plain sync
    writes the headers below it. The reason says what gets past that header, computed from the cache the
    sync leaves: a plain re-run, `pyrxd headers sync --reset`, or only a newer pyrxd release. A
    local cache that cannot be written exits 1. `--json` prints the status.
  - `--reset` rebuilds the cache from the shipped checkpoint. It replaces the old cache only when
    the rebuild finishes without a stop and either disagrees with the old cache or reaches at least
    its top. A rebuild that stops is written only when it reaches past the old cache's top, whether
    it agrees with it or not. Otherwise the old cache is kept unchanged. A rebuild holds every header
    to the shipped checkpoint's floor alone, as a first sync with no cache does.
  - `pyrxd verify` links from the newest cached header at or below the range it needs, with the
    same 4,032 cap. So does `pyrxd verify --wave-name`, through the same lookup. Its claim names
    the anchor it used: a shipped checkpoint, or a cached header and the shipped checkpoint the
    cache is linked to. Three new JSON fields: `cached_anchor_height`, `cached_anchor_hash` and
    `cache_disagreement`.
  - No floor is ever below 1/16 of the newest shipped checkpoint's work. While verifying, the
    floor is the greater of that checkpoint's work and the cached anchor's, divided by 16. While
    syncing, it is the greater of the checkpoint's work and the median work of the newest 2,016
    headers already cached, divided by 16, fixed for the whole sync.
  - A measurement script, `scripts/measure_header_floor_margins.py`, reports how close honest
    headers came to each rule.
  - A server whose header differs from the cached one is reported NOT VERIFIED, never CONTRADICTED,
    because the cache may be on a branch Radiant abandoned. `pyrxd verify` then falls back to the
    shipped checkpoint when the block is within its reach, keeping the floor the cached header set.
  - For a block at or below the newest shipped checkpoint, the depth above that checkpoint is
    counted from the cache alone and the server is not asked about it, so a cache on an abandoned
    branch is not detected there. The block's height still rests on the shipped checkpoint.
  - The store is re-verified on every read, written atomically under an advisory lock (POSIX
    only: on Windows no lock is taken, so two syncs at once can race), and append-only. A missing, damaged or non-verifying store is treated as empty, and one left
    behind by an upgrade is reported as stale. With no usable cache, `pyrxd verify` behaves
    exactly as before.
  - The browser pages do not use a cache yet.
- **`BitcoinCoreRpcSource.get_outpoint_spender(txid, vout)`: the transaction spending a BTC
  outpoint, as one Bitcoin Core node sees it (#850 PR 1c).** It returns `None` while the node holds
  the outpoint unspent. Otherwise it looks in the mempool (`gettxspendingprevout`, Core 24+) and
  then in the blocks from the funding transaction's block to the tip, at most `max_scan_blocks`
  of them (2016 by default). Reading the funding block needs `-txindex`; a node older than Core 24
  cannot see a mempool spender and says so. Each spender's bytes are re-hashed against its txid (which does not cover the
  witness) and must spend the outpoint. It trusts the one node it asks. Anything it cannot tell (an unknown or unconfirmed funding transaction with no mempool
  spender, a longer span, a spender not found) raises `NetworkError`; it never answers "unspent"
  by default.

### Changed (breaking)

- **`Erc20Htlc.refund()` is callable by the refundee or the deployer only (#850 PR C).** The
  contract gains a `deployer` immutable (`msg.sender` of the constructor) and a `NotRefunder` error;
  `refund()` checks, in order, `AlreadySettled`, `NotYetExpired`, `NotRefunder`, `NothingToRefund`.
  It still pays the refundee. Before, anyone could refund a matured contract: a third party could
  refund one holding a first small part of the push, setting `settled`, and the rest of the push,
  arriving later, could then be moved by nobody. `tests/fixtures/Erc20Htlc.json` is rebuilt, so a
  contract deployed from an earlier artifact is not one these runners accept, and an older pyrxd
  verifying a new contract fails closed. `EthHtlc` is unchanged, and so refundable by anyone.
  - `Erc20HtlcLocator` gains `deployer` (wire key `deployer`, omitted when absent). The taker's leg
    writes its own key. The maker derives it from the chain
    (`Erc20HtlcLeg.derive_deployer`): the contract's `deployer()` is accepted only when CREATE from
    that account at one of its nonces is the contract's address. A locator without it (a record
    written before this change) fails the runtime compare closed.
  - `Erc20HtlcLeg.refund` refuses, before signing, a key that is neither the refundee nor the
    locator's deployer. `refund_revert_reason` names `NotRefunder`.
  - Refunding an ERC-20 contract by address now needs the refundee's key or the deploying key; the
    watchtower's legacy page and the two-host runner's interrupted-fund message say so.

- **A multi-source BTC depth is now the depth a quorum of sources vouches for, not the minimum.**
  `MultiSourceBtcFundingReader.confirmations` and the counter-leg disposition reader
  (`read_btc_counter_disposition`) take the deepest depth that at least `quorum` of the answering
  sources report (`pyrxd.network.quorum_depth.depth_vouched_by_quorum`). Under the minimum, one
  source that under-reported held every depth down: a buried maker claim read as shallow, so the
  claim gate (the coordinator's and the watchtower's) waited until the `t_rxd` window closed and then
  named the winner-take-all path. One source that over-reports still cannot raise the depth when the
  quorum is 2 or more: another answering source must report that depth too. With exactly `quorum`
  answers, a quorum of 1, or fewer answers than the quorum (a below-dust read), the result is the
  minimum, as before. The same rule now decides when the coordinator bumps a pending BTC refund (it
  bumps once fewer than a quorum of sources hold it mined), and when a refund or claim is buried.

- **ElectrumX: a reject code or reason on a read no longer ends failover.** A reason containing a
  reject marker ("dust", "non-final", "bad-txns-" and the rest) or a code -25/-26/-27 made any RPC
  error a `PolicyRejection`, including one answering a header or balance read, so one hostile
  primary could end every read. These are now verdicts only when they answer a broadcast
  (`ElectrumXClient.broadcast` or `FailoverElectrumXClient.broadcast`); on a read they are a
  `NetworkError`, and the failover layer asks the next endpoint without dropping the server (a
  non-idempotent `call_extension` raises it instead, also keeping the server).
  What to catch now: on a read (`get_balance`, a header or merkle request, any method but a
  broadcast) catch `NetworkError`, which is never a `PolicyRejection` there; `PolicyRejection`
  comes only from `ElectrumXClient.broadcast` and `FailoverElectrumXClient.broadcast`. Code that
  caught `PolicyRejection` around a read no longer sees it. The code-1 change under Fixed works
  the same way.

### Changed

- **The newest Radiant checkpoint is now block 475,776 (0.26.1 shipped 469,728) (#896, #908).**
  `src/pyrxd/spv/radiant_checkpoints.py` is regenerated by `scripts/refresh_radiant_checkpoints.py`;
  on 2026-10-26 three ElectrumX servers and a Radiant Core node run by the maintainer agreed on every
  entry. `pyrxd verify` and the verification pages link a mark's block at most 4,032 headers past
  the newest checkpoint, or past the newest header `pyrxd headers sync` has cached. A scheduled
  `Checkpoint freshness` workflow now fails when fewer than 864 blocks remain before that horizon,
  and opens an issue when it does (#896).

- **Runtime dependency floors: `aiohttp>=3.14.5` and `pycryptodomex>=3.24.1,<4.0.0` (#930).** Dev-only
  floors (`ruff`, `msgpack`, `gitpython`) and the CI actions were also bumped; none of those ships in
  the package.

- **A maker's swap record ends on its own covenant refund (#850 PR 11) [Changed (breaking)].** New
  `SwapCoordinator.maker_refund_covenant()` is the `MAKER`'s exit from `NEGOTIATED` (the taker never
  funded), `BTC_LOCKED` and `PARAMS_MISMATCH` (the maker's own revalidation failed; until now that
  record's only exits were the taker's). It reads what spent the covenant first: a refund buried at
  the burial the maker's funding needed takes the record to `ABORTED` on the new event
  `MAKER_COVENANT_REFUND_OBSERVED`, with the new `abort_reason` `covenant_refunded` and the refund in
  `asset_refund_txid`, and sends nothing. Otherwise it pins the covenant outpoint (persisted first)
  and sends the covenant's CSV refund, recording its txid; the record stays where it is until a later
  call reads the refund buried. A covenant claimed by the taker raises and changes nothing; a record
  that holds a counter-leg claim is refused, since the refund would then take both legs. New
  `reconcile_covenant()` only reads, and also ends a maker's `BOTH_LOCKED` record at `MUTUAL_REFUND`
  on a refund made elsewhere (refused while the record holds a counter-leg claim). Both steps refuse a
  `TAKER` or single-operator coordinator.
  - The read is new `RadiantCovenantLeg.covenant_spend(record, *, burial_blocks)` over new
    `RadiantChainIO.covenant_spend_answers`. Every configured source with `get_history`,
    `get_transaction`, `get_transaction_verbose` and `get_utxos` (`client`, `proof_client`,
    `depth_sources`, a multi-operator client once per operator) names the spender of the pinned outpoint
    from its own history, by bytes that hash to the txid, or holds the outpoint in its UTXO set. They
    must all agree, or the answer is `UNKNOWN`. The spender is classified by the leaf it took, from
    its bytes. Its depth is the one two identified operators vouch for (one depth per operator, the
    least it reports; the least any source reports when fewer than two operators answer), so one
    operator, through however many hosts, cannot bury it, and among three operators one cannot hold
    it down. A refund some source reports buried, with the reports differing by more than the burial,
    raises, naming each source's depth. On a Radiant
    network that carries value, fewer than two identified operators change nothing. Anyone can pay
    the covenant's script, so each source reads the record's own refund (`asset_refund_txid`) first
    and stops there when it spends the covenant; otherwise it fetches the other transactions in its
    history at once. A source whose history holds more than 64 other transactions does not fetch
    them and answers "unread", which makes the read `UNKNOWN` rather than leaving the other sources
    to decide. The refund is sent either way.
  - An `UNKNOWN` read does not stop the refund: the leg's own checks (the outpoint live at the
    primary source, the CSV mature) decide, and a refund of a spent covenant fails at the node.
  - The two-host runners' maker `--phase abort` now drives `maker_refund_covenant`: run it again once
    the refund is buried to close the record. It also accepts a `PARAMS_MISMATCH` record, which holds
    the taker's locator, including one whose revalidation could not recompute the covenant (its
    `<unverifiable>` placeholder is re-pinned to the covenant the terms build). Records written by an
    earlier `--phase abort` pinned no covenant outpoint, so a covenant they refunded cannot be read
    from the record.
  - `SWAP_RECORD_SCHEMA_VERSION` is 11. A pyrxd from before this change refuses a record with
    `abort_reason` `covenant_refunded`.
  - Not in this change: a single operator's `MUTUAL_REFUND` still follows the covenant refund's
    broadcast, not its burial, and a maker's record after the reveal (`SECRET_REVEALED`) has no exit
    yet. `reconcile_covenant` reads the counter leg's claim from the record only, so a maker whose
    claim of the counter leg was sent but never recorded can see `MUTUAL_REFUND` on a record that
    holds both legs (a label; nothing is sent).

- **The watchtower reads an ETH counter leg's disposition with the coordinator's reader, pages the
  rest of the design §5.1 table, and checks legacy ETH records once (#850 PR 10) [Changed (breaking)].**
  - `RpcEthChainSource.counter_disposition` runs `read_counter_disposition` over the source's RPC,
    with the arguments the coordinator builds for the same record (new
    `pyrxd.gravity.eth_counter_disposition.eth_counter_disposition_kwargs`, now also used by
    `SwapCoordinator`). The source holds no key, so a token record that does not name its push key
    can read `EXPIRED_EMPTY_OPEN` but not `EXPIRED_EMPTY_CLOSED`. `ChainObserver` reads it for every
    funded ETH swap when the source has it. `Observations` gains `eth_disposition`,
    `eth_disposition_reason`, `eth_disposition_tx`, `eth_claim_seen`, `eth_single_source`,
    `eth_settled_at_finalized` and `eth_nonce_at_finalized`.
  - `RpcEthChainSource.claim_status`, the detection scan, now scans every endpoint of a
    `MultiSourceEthRpc` (before, the primary alone, through `get_logs`), and a claim any endpoint
    serves is the answer; another endpoint's failure drops it from the scan (the primary's, since
    the 0.27 release review, only when another endpoint serves a claim). The scan stays the claim trigger, and the read only adds to it: a `Claimed` log that opens
    H the read collected, or a `CLAIMED` answer, is a claim even when the scan missed it. On a taker's or
    no-role record at `BTC_LOCKED` or `BOTH_LOCKED`, a claim the record kept (`counter_claim_tx`) that
    this tick's reads do not show pages the covenant claim, its text also naming the refund (D14, as
    on the BTC branch), even when one endpoint makes the read return `UNKNOWN` before it looks at any claim. A `CLAIMED` answer from more than one endpoint is
    taken as `FINAL`. With no claim verified, every claim an endpoint served (the most-nominated
    first, at most 8) and the scan's are checked, not the first log the scan met: a candidate counts
    only when every endpoint returns the same receipt, logs included, carrying this contract's
    `Claimed` event that opens H; then `FINAL` if any reads final. A log on a transaction no endpoint
    holds, or a failed read, makes finality un-assessable (a fail-closed page). Before, a primary
    serving a fake `Claimed` log held a final claim at "not yet final" and the tower watched until
    the window squeezed (Mythos F1; on `main` the scan read the primary alone). A claim race whose gate waits,
    beside a contract the reader finds settled at the finalized block, pages the reader's
    contradiction instead of watching (on a taker's or no-role record; a maker's still watches). A claim whose finality read fails because the endpoints
    disagree is paged as a claim race with finality un-assessable, where it raised a reconcile error
    before. A log the scan
    counts as a claim beside a reader answer that found no claim opening H (`OPEN`, `TIP_EXPIRED`, `F_EXPIRED`, `EXPIRED_EMPTY_*`),
    or beside an `UNKNOWN` read where no candidate is a claim the endpoints agree on, pages
    `PAGE_SQUEEZED` "investigate" at `BTC_LOCKED` or `BOTH_LOCKED` (on a taker's or no-role record
    that holds a claim, the D14 page), not a claim race whose steps the coordinator refuses on an
    `UNKNOWN` read (Mythos pass 2, N-A); at `PARAMS_MISMATCH` the same hit gives the refund page,
    whose text says p may be public when the read failed. An un-assessable claim race (BTC or ETH) now carries its
    own `situation`, `claim_race_unassessable`, so its ACK no longer silences the winner-take-all
    page the race later squeezes into (N-B; an existing ACK of the shared key pages once more).
  - `--eth-rpc-url` on `pyrxd-watchtower` may be repeated: two or more endpoints (distinct operators)
    build a `MultiSourceEthRpc`. With one endpoint every read is single-source: it may page, never
    stops a page, never marks a legacy record, and every ETH page is now marked `low_corroboration`
    (before, only a single-source RXD read set it, although the flag's help said ETH pages were).
  - New ETH pages, each with its own `situation`: our refund verified at the finalized block →
    `Intent.RECONCILE` naming `reconcile_counter_leg` (`mutual_refund` from `BOTH_LOCKED`); beside it,
    a claim that opens H or one on record → the covenant claim (D14), a log the scan counts as a claim
    and the reader does not → `PAGE_SQUEEZED` "investigate", a maker's record → refund its covenant.
    Settled at the finalized block with nothing that explains it → `PAGE_SQUEEZED` "investigate". An
    empty token contract → `close_push_nonce` (`EXPIRED_EMPTY_OPEN`) or `taker_refund_btc`
    (`EXPIRED_EMPTY_CLOSED`) from `BTC_LOCKED`, the gated abandon from `BOTH_LOCKED`, and the covenant
    refund then the gated abandon from `PARAMS_MISMATCH`, only on a read of more than one endpoint. A
    claim after a params mismatch → `PAGE_SQUEEZED` naming the covenant refund and
    `abandon_counter_leg` (design §3.2), where it named "investigate" before; a log only the scan
    counts, beside a clean reader answer, is named on the refund page instead (Mythos F2: the abandon
    needs a `CLAIMED` answer, so one endpoint's odd log replaced the due refund with a step the
    coordinator refuses). `SETTLED_UNFINAL` and an
    `UNKNOWN` from a failed read change no page.
  - `_CLAIM_PATH[BTC_LOCKED]`: a claim race on a record still at `BTC_LOCKED` (BTC or ETH) names
    `reconcile_counter_leg, then taker_scrape_and_claim_asset` instead of "investigate". On a maker's
    record it names `reconcile_counter_leg` alone, which only records the claim there.
  - The D9 net for ETH (design §5.2 item 3): `is_legacy_candidate` also lists a terminal ETH record
    with an ETH locator and no `counter_disposition`, and no longer lists a record ended by
    `abandon_unfunded`. An unsettled contract pages "call `refund()` on the contract" and is never
    marked; a claim, or a claim on record, pages the covenant claim (marked once delivered after
    t_rxd); a refund, or an empty contract no signed push can still fill (`EXPIRED_EMPTY_CLOSED`), on
    a read of more than one endpoint agrees and is marked. An empty contract a push may still fill
    (`EXPIRED_EMPTY_OPEN`) is read again, so a push that lands pages the refund.
  - Not built from the §5.1 table: the page for a pending refund older than a threshold (the record
    keeps no send time) and `PAYOUT_REVERTS` (the coordinator's reading of its own refund, not of the
    contract).

- **The watchtower tells a taker's BTC refund from the maker's claim, re-arms the pre-signed refund
  on that read, and checks legacy BTC records once (#850 PR 9b) [Changed (breaking)].**
  - `OutspendBtcClaimSource.spend_disposition` runs the shared BTC disposition reader (PR 9a) over
    the funding reader's sources and quorum, and `ChainObserver` reads it for every funded BTC swap
    (new `btc_burial_blocks`, required with a classifying source; the shipped tower passes the
    policy's `btc_claim_reorg_depth` in blocks). A spend leaves the claim trigger only when that read
    classifies its txid as a refund-leaf spend whose signature verifies, so the operator's refund
    and the tower's pre-signed one both read as ours. Any claim the read sees is the trigger even
    when the outspend discovery missed it, and a spend the read cannot account for stays a claim.
    A claim source without `spend_disposition` keeps the earlier rule. `Observations` gains
    `btc_spend_classified`, `btc_disposition`, `btc_refund_txid`, `btc_disposition_reason` and
    `btc_spenders_named`.
  - The pre-signed refund is autonomous again while the maker's covenant is observed (PR 1b turned
    it off), on a classified read that holds the outpoint unspent at its quorum, for a taker's or
    single operator's record. A read below quorum, or one that names a spender, arms nothing, also
    at `PARAMS_MISMATCH` and for a never-locked covenant when the source classifies. The page says
    the blob's fee is fixed and names `taker_refund_btc` for a bump.
  - Our refund unburied: `WATCH` (the reason names the txid), and `PAGE_SQUEEZED` naming
    `taker_refund_btc` (`mutual_refund` from `BOTH_LOCKED`) once t_rxd is within the safety window:
    past t_rxd the maker can refund the covenant and still claim the BTC by replacing an
    unconfirmed refund. Buried at the burial depth: new `Intent.RECONCILE` (INFO, routed) naming
    `reconcile_counter_leg`, or `mutual_refund` from `BOTH_LOCKED`. A claim that opens H on record
    (`counter_claim_tx`), or a claim witness served beside our buried refund, is a covenant-claim
    page whatever the outpoint shows now, and arms nothing (D14). A maker's record is paged to
    refund its covenant. Sources that contradict each other on the spender page `PAGE_SQUEEZED`
    "investigate". Before, the tower paged our own refund as the maker's claim.
  - The D9 net for BTC (design §5.2): `JsonDirRecordStore.legacy` lists at most
    `LEGACY_CHECKS_PER_TICK` (5, chosen, not measured) terminal records per tick, in turn, that are
    ABORTED or MUTUAL_REFUND, BTC, funded, without `counter_disposition`, not a maker's and not an
    operator's abandon, and that have no `<swap_id>.legacy-checked.json` marker. The reconciler reads
    each once through `decide_legacy` (never an executor): a claim pages the covenant claim (`pyrxd
    swap build-claim`), an unspent HTLC pages a refund by address (`pyrxd swap build-refund`), a
    buried refund agrees. The tower writes the marker (mode 600, atomic, carrying the verdict and the
    RXD height) on agreement, or once the claim page is delivered after t_rxd. An unspent HTLC is
    never marked, which departs from design §5.2 item 4 on purpose (noted there). The store never
    writes a record.
  - Fixes from the Mythos review of the PR (F1 to F6). `Decision` gains `situation` and `urgent`.
    `DedupAlerter` dedups and ACKs by intent and situation, so an ACK of the pending-refund page, the
    contradicting-sources page or the discovery-disagreement page no longer silences the claim race
    (all are `PAGE_SQUEEZED`). After two more Mythos passes and an Opus re-review, every
    `PAGE_SQUEEZED`, `PAGE_CLAIM` and `PAGE_REFUND` page carries a situation (claim race, reconcile
    error, unreadable record, each refund page and the others). In `DedupAlerter` a situation stays
    open until it has been absent for `situation_hold_ticks` ticks in a row (new; default
    `DEFAULT_SITUATION_HOLD_TICKS` = 10, chosen, not measured), counting quiet ticks the reconciler
    reports through `DedupAlerter.resolve`. While open, a WARN or INFO pages once, a CRITICAL counts
    toward escalation until ACKed, and an ACK holds, so a one-tick read failure neither ends it nor
    resets escalation; once closed, the ACK ends and a late ACK records nothing. A page records
    nothing until it is sent. Each CRITICAL page prints an `ack:` line; the ACK inbox takes
    `<swap_id> <situation key>` (`run.apply_acks`), and a bare swap id ACKs only when the swap has
    one open, un-ACKed CRITICAL page and no ACK yet. A CRITICAL page that failed to send counts
    toward escalation until it goes out. The store-unreadable page closes once the store reads again.
    A situation keeps the highest severity it paged at: one
    `urgent` tick keeps it CRITICAL, re-paged, until it is ACKed. The
    armed refund page no longer says the tower broadcasts: the reconciler appends what this tick's
    executor did. A refund page for an unspent HTLC near or past t_rxd is `urgent` (CRITICAL,
    re-paged) at `BTC_LOCKED`, `PARAMS_MISMATCH` and `BOTH_LOCKED`, and on a legacy record also when
    it pins no covenant; `decide_legacy` takes `safety_window_blocks`. A spender only discovery names,
    beside our buried refund, pages "investigate" rather than a served claim witness, and a legacy
    record with one is never marked (`Observations.btc_claim_witness_seen`). The page names the
    buried refund, not the smallest txid seen. A single-source BTC read (`btc_single_source`, quorum
    1, or one Esplora) marks the decision low-corroboration, and its "buried" decides nothing: it is
    read as still pending, sets no claim aside as lost, ends no maker's or legacy record.

- **On a BTC swap, `taker_refund_btc`, `mutual_refund` and `reconcile_counter_leg` follow the chain,
  not our own refund's broadcast (#850 PR 9a, part 2) [Changed (breaking)].** With a
  `BitcoinTaprootLeg` (which reads its disposition since part 1), each reads the HTLC funding
  outpoint first with `read_btc_counter_disposition`, at the policy's `btc_claim_reorg_depth` when
  measured, else the leg's `min_confirmations`. The record moves only when a refund or a verified
  claim is buried. Call the step again to follow it; the two-host runner polls for you.
  - Our refund is written to the record between signing and broadcasting (new
    `SwapRecord.counter_refund_raw`, hex; `SWAP_RECORD_SCHEMA_VERSION` 10). If that write fails,
    nothing is sent. A refund that was dropped is re-sent with the same bytes.
  - A refund that any answering source still holds unmined (the quorum's minimum depth is 0) after
    `REFUND_REPLACE_AFTER_S` (600 s, chosen, not measured), even one only a single mempool holds, is replaced by BIP125 at twice its fee, or its
    fee plus 1 sat/vB of the larger of the two transactions if that is more
    (`BitcoinTaprootLeg.refund_bump_fee`; the doubling is chosen, not measured). A recorded refund
    that the node has refused for its fee for as long is replaced the same way, priced over the
    refused one: on reads that show the HTLC unspent, and for a bump refused while the original is
    still pending. A bump the node took is re-sent unchanged while the sources still show the
    original: what the sources show never raises the fee. Any other broadcast failure, a transport
    outage included, re-sends the same bytes (or the same bump over the original) and never raises
    the fee. A record with no covenant
    pinned (`--phase abort`) that has seen a claim stays held after the refund is buried; the runner
    now says so instead of asking for another run.
  - New `FeeRejected` (a `NetworkError`, not a `PolicyRejection`): `MempoolSpaceBroadcaster` and
    `BitcoinCoreBroadcaster` raise it when the node's error names a fee refusal
    (`pyrxd.network.bitcoin.BTC_FEE_REJECTION_MARKERS`); every other failure is unchanged. A bump that
    would pay more than a tenth of the locked amount, or leave less than the dust limit, is not sent:
    `CounterLegRefundNeedsOperator` with `cause` `"fee_cap"`. The watchtower's pre-signed refund is
    followed and bumped the same way, because classification is by leaf.
  - A claim seen, buried or not, verified or not, is recorded as `counter_claim_tx` (its txid) and
    nothing is sent. Buried and verified, a taker's or single operator's record goes to
    `SECRET_REVEALED` from `BTC_LOCKED` or `BOTH_LOCKED`. A buried refund goes to `ABORTED`
    (`abort_reason` `counter_leg_refunded`) or, from `BOTH_LOCKED`, a taker's to `MUTUAL_REFUND`,
    held while a recorded claim and an immature `t_rxd` say `p` may be public (D14), as on ETH.
  - Contradicting sources (`UNKNOWN` with a spender named) raise `CounterLegDispositionUnknown` and
    send nothing. A terminal answer from one source, or from a reader whose quorum is one, counts
    only on `bcrt` and `tb` (`CounterLegSingleSourceAnswer` elsewhere).
  - `mutual_refund` (F-A on BTC): a `TAKER` never sends the covenant refund, on a leg that reads its
    disposition or not; on one that does not, it refunds the BTC HTLC and stays `BOTH_LOCKED`. A
    single operator's covenant refund is sent only once the BTC refund is buried. A `MAKER`'s is
    unchanged. `taker_refund_btc` on a leg that reads its disposition refuses a `MAKER`.
  - `counter_claim_tx` and `counter_disposition` are allowed on a BTC record, in BTC's shapes (64
    lower-case hex, no `0x`); a record of one chain refuses the other chain's shape.
  - `BitcoinTaprootLeg.refund` is now `sign_refund` then `broadcast_refund`, both public; new
    `taproot.btc_vsize_from_raw`.
  - `scripts/btc_swap_two_host.py`: the taker's `--phase abort` and `--phase refund` follow our
    refund until it is buried (`--abort-poll-timeout-s`, default 7200; 0 for one pass), replacing
    the PR 1c pre-check. A claim seen ends the phase naming `--phase claim` with the claim's bytes.
    `--phase refund` no longer sends the covenant refund, needs no `--fee-*`, and no longer waits
    for the covenant's `t_rxd`.
  - Interim until #850 PR 9b (above, which fixes it): the watchtower read any spend of the BTC HTLC
    as a claim, so a taker's own refund on a `BOTH_LOCKED` record was paged as one.
  - Do not drive one record from mixed versions: an older `taker_refund_btc` on a record with a
    pending v10 refund sends another and advances on its broadcast.

- **On an ETH swap, `taker_refund_btc` no longer moves the record on our own refund's broadcast
  (#850 PR 5b) [Changed (breaking)].** The record stays `BTC_LOCKED` (or `PARAMS_MISMATCH`) until
  the chain shows the counter-leg contract refunded at the finalized block, and only then goes to
  `ABORTED`. Call `taker_refund_btc` again to follow it. This entry left a BTC counter leg going to
  `ABORTED` on broadcast; #850 PR 9a (above) makes it follow the chain too.
  - Our refund's hash and nonce are written to the record between signing and broadcasting, as
    `counter_refund_tx_hash` and `counter_refund_nonce`. If that write fails, nothing is sent.
  - A retry reads what happened to the recorded refund before it sends anything. A refund that
    was dropped, or whose nonce another transaction used, is sent again. A refund still pending after `REFUND_REPLACE_AFTER_S` (600 s, chosen, not measured) is
    replaced at the same nonce, with both fee fields raised from the pending transaction's own. A
    refund that ran out of gas is sent once more, and only when the current estimate is above the
    limit it was signed with. The record keeps the earlier refunds signed at the same nonce
    (`counter_refund_replaced_tx_hashes`, at most 16), because a replacement can lose to the one it
    replaced or never reach the node. Any of them mined is what happened, and the next replacement
    is priced over whichever one the node still holds. When a transaction is pending at the nonce
    and it is none of these, it may be another transaction from the same key. It is never replaced:
    `CounterLegRefundNeedsOperator` is raised after the wait, and the flag below does not override
    it.
  - A mined refund that reverted is not sent again. The new `CounterLegPayoutReverts` is raised
    when a refund now would revert `TransferFailed` or `SendFailed`, meaning the payout itself
    fails. The new `CounterLegRefundNeedsOperator` is raised for any other revert, and for an
    out-of-gas refund the estimate does not exceed. After checking,
    `taker_refund_btc(resend_reverted_refund=True)` sends one more refund. That flag does not
    override `CounterLegPayoutReverts`. Both errors are `ValidationError`s.
  - A terminal answer read from one endpoint on a chain that carries value now raises the new
    `CounterLegSingleSourceAnswer` (a `NetworkError`) from `taker_refund_btc` and from
    `reconcile_counter_leg`, and sends nothing. Retrying the same configuration never gets past it.
  - The expiry anchor. The first quorum read that finds the contract unsettled at a finalized
    block that is at or past the timeout records that block as `counter_expiry_anchor`. After that
    block no claim can succeed, so once the contract is settled at a later finalized block, the
    anchor proves it was refunded, with or without a refund transaction or log to verify. Its hash
    is rechecked canonical at each use. An anchor that no longer checks out is not used. A read
    from one endpoint on a chain that carries value records no anchor.
    `read_counter_disposition` takes the new `expiry_anchor=` argument and returns
    `CounterDisposition.expiry_anchor` on an `F_EXPIRED` answer.
  - `EthHtlcContractLeg.refund` (and the token and gravity legs that forward it): `on_signed` is
    now awaited with `(tx_hash, nonce)`, not just the hash. The new `replace=RefundReplacement(...)`
    signs at a given nonce with raised fees. New read-only methods: `refund_progress(tx_hash,
    nonce, earlier=())`, which returns a `RefundProgress` (`pending`, `dropped`, `nonce_taken`, `mined`,
    `out_of_gas`, `reverted` or `nonce_gap`), `refund_estimate` and `refund_revert_reason`.
    `nonce_gap` means the key's latest nonce is below the refund's: an earlier transaction of the
    key is missing, so nothing is re-sent and `CounterLegRefundNeedsOperator` is raised with
    `cause="other_tx"`. Every refund recorded at the nonce, not only the newest, is nominated to the
    disposition reader, so an earlier one that mined proves the refund by its hash.
  - `scripts/eth_swap_two_host.py --role taker --phase abort` now polls until the record is
    terminal. The new `--abort-poll-timeout-s` sets how long (7200 s by default; 0 means one
    pass). A run that times out leaves the record as it is, and running the phase again follows
    the recorded refund. The pre-check that refuses a settled or claimed HTLC runs only before our
    refund is recorded, because after that a contract settled at the tip is most likely our own
    refund. (`--phase refund` follows a refund `--phase abort` recorded; see PR 6 below.)
- **On an ETH swap, `mutual_refund` reads the counter leg from the chain and no longer moves the
  record on our own refund's broadcast (#850 PR 6) [Changed (breaking)].** It reads the contract's
  disposition at the finalized block before it sends anything, sends or follows our refund by the
  same rules as `taker_refund_btc` (PR 5b), and the record stays `BOTH_LOCKED` until the chain
  shows the contract refunded. Call `mutual_refund` again to follow it. A BTC counter leg is
  unchanged.
  - `MUTUAL_REFUND` now means different things by role. For a `TAKER` it means our counter leg
    is refunded at the finalized block; the covenant is the maker's, and nothing is sent on
    Radiant. Before, a taker's record stayed `BOTH_LOCKED` for good. For a single operator (no
    role) the covenant refund is sent only once the counter leg reads `REFUNDED`, so the first
    call returns `BOTH_LOCKED` after sending our ETH refund, and a later call sends the covenant
    refund and goes to `MUTUAL_REFUND`.
    `reconcile_counter_leg` takes a taker's `BOTH_LOCKED` record to `MUTUAL_REFUND` on the same
    evidence; a single operator's records the evidence and stays.
  - While a `Claimed` log that opens the hashlock is recorded, `MUTUAL_REFUND` waits until the
    covenant's `t_rxd` has matured (D14), for a taker and for a single operator. A single
    operator's covenant refund is not sent in that time either.
  - A counter leg proven `CLAIMED` goes to `SECRET_REVEALED`, as in `taker_refund_btc`, and nothing
    is refunded. A single-endpoint terminal answer on a chain that carries value raises
    `CounterLegSingleSourceAnswer`.
  - A `MAKER`-role `mutual_refund` on an ETH counter leg now raises `ValidationError` before it
    reads anything: the maker's leg is the covenant (`maybe_refund_asset_on_maker_stall`).
  - A contract with nothing to refund raises `NothingToRefund`, naming the gated abandon
    (`abandon_counter_leg`, below).
  - When the refund fails and the chain could not say what happened to the contract (`UNKNOWN`),
    `mutual_refund` and `taker_refund_btc` raise the new `CounterLegDispositionUnknown` (a
    `NetworkError`, with `.reason`), which says the refund was not sent and is not a refund. This
    replaces #851's single-endpoint explanation. The same error is raised when our recorded refund
    mined and reverted because the contract was already settled, and the chain reads it settled at
    the finalized block without saying how; before, that refund was followed with no end. A new
    `CounterDisposition.settled_at_finalized` marks that kind of `UNKNOWN`, so one failed read is
    not mistaken for it. `CounterLegClaimedByCounterparty` and
    `CounterLegSettledUnverified` are no longer raised; they still import.
  - `scripts/eth_swap_two_host.py --role taker --phase refund` polls until the record is
    `mutual_refund`, as `--phase abort` does, with the same `--abort-poll-timeout-s` and
    `--resend-reverted-refund`. It follows a refund recorded by `--phase abort` instead of
    refusing. Its first read is the disposition reader: a proven claim refuses and names `--phase
    claim`, and an unverified `Claimed` log is printed as a warning. `--phase claim` finds the
    maker's claim tx from the record, then from the reader, instead of one endpoint's logs.
  - `scripts/eth_swap_grief_run.py` calls `mutual_refund` until the record is terminal, for up to
    the new `--refund-poll-timeout-s` (3600 s by default).
  - `SWAP_RECORD_SCHEMA_VERSION` is 5. A record carrying any of the new fields writes 5. Do not
    drive one record with mixed pyrxd versions. A pyrxd from before this change refuses a v5
    record, but a 0.26.x pyrxd ignores unknown keys. On a record with a pending refund, a 0.26.x
    `taker_refund_btc` would send again, go to `ABORTED`, and drop the recorded hash.
- **A taker can end a swap it never funded (#850 PR 8) [Changed (breaking)].** New
  `SwapCoordinator.abandon_unfunded(*, confirm_btc_htlc_empty=False)` takes a taker's or single
  operator's `NEGOTIATED` record to `ABORTED` on the existing `TAKER_NEVER_FUNDS` edge, with the new `abort_reason`
  `taker_never_funds`. It broadcasts nothing, and the hashlock stays reserved, so the same `H` is
  never funded again. It refuses, and records nothing, while the record holds anything that may hold
  value: a BTC funding transaction (`pending_btc_funding_tx`, written before its broadcast), a native
  ETH contract (`pending_counter_contract` with no token), or a token contract that a push was
  signed for (`pending_push_nonce`), whose balance is not 0 at the finalized block and at the tip
  at every endpoint, or that any endpoint reads as settled at either block (new
  `pyrxd.eth_wallet.disposition.read_unfunded_token_balance` and `EthLeg.unfunded_token_balance`),
  or whose pushing key (this leg's key, when it created the contract) is not known or not idle at
  every endpoint, since a push no record names may be in flight (a deploy that cannot be read leaves
  the key unknown). A balance or nonce read that fails
  or disagrees raises `NetworkError`, as does a balance read from one
  endpoint on a chain that carries value. It also refuses, first, when the persist hook's record of
  this swap on disk is past `NEGOTIATED` or holds a counter-leg locator, pending contract, BTC
  funding transaction or token push that the coordinator's record does not (the same guard the fund
  uses, which now also compares the push nonce and hash). It holds `CoordinatorConfig.fund_lock`,
  when one is set, from that read to its write; only the ETH fund takes that lock, so it does not
  exclude a BTC fund running at the same time in another process. A `MAKER`-role coordinator is
  refused: the maker's `NEGOTIATED` exit is `maker_refund_covenant` (#850 PR 11). A BTC record that may have been written by
  0.26.x or earlier is refused unless the caller passes `confirm_btc_htlc_empty=True` after checking
  the HTLC address: one that was read without a `role`, one whose record on disk names no `role` or
  was once read without one, or any BTC record when there is no persist hook that reads the record
  back. Those versions recorded no funding transaction before its broadcast (#841), so such a record
  reads as never funded even if a fund was broadcast, and this step cannot scan the HTLC address. A
  record read without a role keeps the new `read_without_role` once a 0.27 coordinator stamps its
  role, and `JsonFileRecordSink` sets it on a write that adds a role over a record on disk without
  one. It is written only with a role, so a record without one keeps its old wire form.
  `SWAP_RECORD_SCHEMA_VERSION` is 9; a record carrying `taker_never_funds` or a role writes 9, which
  a pyrxd from 0.27 development before this change refuses. A 0.26.x pyrxd ignores unknown keys and reads the record as `ABORTED` without saying why.
- **An operator can end an ETH swap record on a counter-leg case that has no automatic end, after
  the chain is read and only on the case it shows (#850 PR 7b) [Changed (breaking)].**
  - New `SwapCoordinator.abandon_counter_leg(*, confirm_contract, reason_code, note)`, from
    `BTC_LOCKED`, `BOTH_LOCKED` or `PARAMS_MISMATCH` (a `MAKER`-role coordinator only from
    `PARAMS_MISMATCH`). It broadcasts nothing. It reads the ETH counter leg's disposition, and moves
    the record to `ABORTED` (new event `OPERATOR_ABANDONED`; new edge `BOTH_LOCKED → ABORTED`, so
    16 edges) only when the read is one of the new `AbandonCase` values and is the one the operator
    named: `EXPIRED_EMPTY` (an empty expired token contract with no automatic end from this
    state), `PAYOUT_REVERTS` (unsettled and expired at the finalized block, and a refund would
    revert `TransferFailed` or `SendFailed`), `CLAIMED_AFTER_MISMATCH` (claimed, at
    `PARAMS_MISMATCH`), `SETTLED_UNVERIFIABLE` (settled at the finalized block, which is at or
    past the timeout, every endpoint's log scan answered, every nominated transaction checked, no
    endpoint contradicting, and no
    `Claimed` log that opens the hashlock, seen or on the record) and `SINGLE_SOURCE_REFUND` (a refund
    seen by one endpoint on a chain that carries value). Every other case read from one endpoint on a
    chain that carries value raises `NetworkError` (D4). Any other read raises the new `AbandonNotAccepted`
    (`pyrxd.security.errors`), which names the read and, where there is one, the step that ends it
    (`next_step`: `taker_refund_btc`, `mutual_refund` or `reconcile_counter_leg`). A claim seen from
    `BTC_LOCKED` or `BOTH_LOCKED` is refused. An unknown read raises `NetworkError`.
  - `confirm_contract` must be the HTLC's address. The note (not blank; at most 2,000 characters
    of printable text, newlines and tabs allowed) is written to a file beside the record
    (`JsonFileRecordSink.write_abort_note`, at `<record>.abort-note`) with the read it rests on and
    every `Claimed` log the read saw; the record keeps only its SHA-256. A persist hook without
    `write_abort_note` is refused, as is a record on disk at another state or holding a claim this
    record lacks. The record changes only once the persist succeeds, and keeps the first `Claimed`
    log the read saw as `counter_claim_tx`.
  - A `Claimed` transaction the record kept (`counter_claim_tx`) is now nominated to the reader by
    its hash (new `recorded_claim_hashes` on `read_counter_disposition` and
    `EthLeg.counter_disposition`), so it is verified by its receipt when its log is no longer
    served.
  - The record keeps the case (`abandon_case`), the note's hash (`abort_note_sha256`) and the read
    (`counter_disposition`, whose kind may now also be `expired_empty_open`, `f_expired` or
    `unknown`); `abort_reason` is the new `operator_abandoned`. The HTLC's address stays on the
    record, so a refund by address remains possible.
  - `SWAP_RECORD_SCHEMA_VERSION` is 7. A record carrying an abandon writes 7, which a pyrxd from
    0.27 development before this change refuses. A 0.26.x pyrxd ignores unknown keys and reads such a
    record as `ABORTED` without saying why. Do not drive one record with
    mixed pyrxd versions.
  - The ETH two-host runner has a taker `--phase abandon` (`--confirm-contract`, `--abandon-case`,
    `--abandon-note`) on this host's persisted record. It is refused where `p` may be public
    (`SECRET_REVEALED`, `ASSET_VULNERABLE`, `COMPLETED`). There is no maker phase yet: the maker's
    runner record holds no deploy transaction, so its contract reads `UNKNOWN`.
- **An empty, expired ERC-20 counter-leg contract can now end the swap, once no token push can
  still land in it (#850 PR 7a) [Changed (breaking)].** A contract whose token push failed or was
  never sent has nothing to refund, but a push the funding key signed could still arrive later.
  - The disposition reader takes the token, the funding key, the highest push nonce and whether
    the record has one (`read_counter_disposition(..., token_address=, funding_account=,
    push_nonce_bound=, nonce_less=)`). An
    expired, unsettled contract whose token balance is 0 at the finalized block and at the tip
    (every endpoint answering, none seeing tokens) is `EXPIRED_EMPTY_OPEN`. It is
    `EXPIRED_EMPTY_CLOSED`, a terminal answer, when the funding key's transaction count at the
    finalized block, agreed by every endpoint, is past the push nonce. With no push nonce recorded,
    our own close is the bound, and closed also needs the key's pending count, latest count and
    count at the finalized block to be one number at every endpoint (design §2.7). That check does
    not see a push submitted privately, held only in another node's pool, queued above a nonce gap
    (a geth node's pending count stops at the first gap), or at an endpoint that answers "pending"
    with its latest count. A balance that
    cannot be read at every endpoint leaves the answer `F_EXPIRED`; a count that cannot be read, or
    a record with no push nonce and no final close, leaves it `EXPIRED_EMPTY_OPEN`. New
    `CounterDisposition.nonce_at_finalized` and `funding_key_idle`, and
    `EthRpc.erc20_balance_of(token, owner, block)`.
  - `taker_refund_btc` and `reconcile_counter_leg` take a taker's or single operator's
    `BTC_LOCKED` record to `ABORTED` on `EXPIRED_EMPTY_CLOSED` (new event
    `COUNTER_LEG_EXPIRED_EMPTY`, on the existing `BTC_LOCKED → ABORTED` pair; `abort_reason`
    `expired_empty`; `counter_disposition.kind` `expired_empty_closed`). Nothing is sent. A recorded
    `Claimed` log that opens the hashlock holds it until `t_rxd` matures, as for an observed refund
    (D14). At `PARAMS_MISMATCH` there is no edge: the evidence is recorded and a `ValidationError`
    names the gated abandon (`abandon_counter_leg`, below). A maker's record records it and stays.
  - On `EXPIRED_EMPTY_OPEN`, `taker_refund_btc` raises `NothingToRefund` naming the new
    `close_push_nonce`, and the record does not change.
  - New `SwapCoordinator.close_push_nonce()` (BTC_LOCKED, token leg, not for a maker): when the
    contract reads `EXPIRED_EMPTY_OPEN`, it sends a 0-value transfer from the funding key to itself
    at that key's nonce at the finalized block (`EthLeg.close_push_nonce`,
    `EthHtlcContractLeg.close_nonce`), recorded as `push_close_tx_hash` / `push_close_nonce`
    before the broadcast. Once it is final, the contract reads closed and `taker_refund_btc` ends
    the record. A recorded close is followed, not re-sent, unless it was dropped. It refuses when
    the push nonce is above the count at the finalized block, when the record has no push nonce and
    the key is not idle at every endpoint, and when this leg's key is not the push's key. Not yet
    from `NEGOTIATED` (#850 PR 8).
  - The record names the key that signs the token push (`push_signer`), written with a push nonce
    this process chose, before the push. The count read for `EXPIRED_EMPTY_CLOSED` is that key's. A
    resume of such a record with another key, or with a leg that does not say its key, is refused
    before anything is sent. A record without `push_signer` (written before this change, and still
    without one after a resume) is read with this leg's key only when the deploy transaction proves
    this key created the contract (its CREATE address at the deploy's nonce); otherwise no count is
    read and the contract stays `EXPIRED_EMPTY_OPEN`. A fund resumed from such a record with a push
    nonce is refused unless the same check holds. That check does not prove this key signed the
    push: a 0.26.x resume that already pushed with another key leaves a record it can read wrongly.
  - `mutual_refund` reads an empty expired contract before sending anything and raises
    `NothingToRefund` naming the gated abandon, as the leg's refusal did before.
  - `SWAP_RECORD_SCHEMA_VERSION` is 6. A record carrying a push close, a push signer, an
    `expired_empty` abort reason or an `expired_empty_closed` disposition writes 6, which a pyrxd
    from 0.27 development before this change refuses. A 0.26.x pyrxd ignores unknown keys and reads
    the record without them. Do not drive one record with mixed pyrxd versions.
- **On an ETH swap, the coordinator now acts on what the chain shows about the counter leg, not
  only on what it broadcast (#850 PR 5a) [Changed (breaking)].** The disposition is read with
  `pyrxd.eth_wallet.disposition` at the quorum-minimum finalized block.
  - `taker_refund_btc` reads it first. A claim proven on chain (a verified claim transaction, or
    the contract settled at a finalized block before the timeout) moves the record to
    `SECRET_REVEALED` (a new edge from `BTC_LOCKED`; `p` is public, claim the covenant). A refund
    verified on chain, whoever sent it, moves it to `ABORTED` with `abort_reason:
    counter_leg_refunded`. In both cases nothing is sent. Settled at the tip but not yet final:
    nothing is sent and the record waits. Otherwise the refund is sent as before and the record
    still goes to `ABORTED` on our broadcast (that changes in PR 5b). A `MAKER`-role coordinator
    is refused.
  - New `SwapCoordinator.reconcile_counter_leg()`: the same read and the same edges, with no
    broadcast. An unreadable, below-quorum or contradictory chain changes no state and raises
    `NetworkError` (a seen claim is still recorded); so does a terminal answer from one endpoint
    on a chain that carries value, with its own message. From `PARAMS_MISMATCH` a verified claim has deliberately no edge: the evidence
    is recorded and it raises. A maker's record records the evidence and stays. Nothing in pyrxd
    calls it yet; the runners and the watchtower use it in later #850 PRs.
  - A `Claimed` log that opens the hashlock but does not verify is recorded as
    `counter_claim_tx`. While one is recorded and the covenant's `t_rxd` has not matured, a
    refunded counter leg does not take the record terminal, and neither does our own refund: the
    covenant claim comes first. An unreadable covenant depth holds too. The covenant's age is read
    from its pinned funding transaction, so the hold lifts once `t_rxd` matures even after the
    covenant is spent.
  - A terminal answer read from a single endpoint changes nothing on a chain that carries value.
    It does on a known testnet or anvil, and is recorded as single-source.
  - `mutual_refund` on its attempt-both path (role `none` or `maker`): a retry after one leg had
    refunded never completed, because re-sending that leg failed and any failure kept the record
    at `BOTH_LOCKED`. Now an ETH counter leg verified refunded at the finalized block is not sent
    again, and the covenant refund is recorded as `asset_refund_txid` when its broadcast returns
    and not sent again on a retry once it has a confirmation. A recorded refund that is not
    confirmed is judged by the covenant itself: still unspent means it never landed, and it is sent
    again (a node that has forgotten the refund answers like an outage, so its own depth cannot
    decide). The covenant refund also waits while the counter leg may have been claimed: settled at
    the tip but not yet final, or a `Claimed` log on record before t_rxd. A verified claim stops `mutual_refund` before the covenant is refunded: a
    single operator's record moves to `SECRET_REVEALED`, and a maker's raises, because the
    covenant is then the taker's to claim. A BTC counter leg is still re-sent on a retry (#850
    PR 9), and so is an ETH counter leg read refunded from one endpoint on a chain that carries
    value.
  - New record fields `counter_claim_tx`, `counter_disposition`, `abort_reason` and
    `asset_refund_txid`;
    `SWAP_RECORD_SCHEMA_VERSION` is 4. A record carrying any post-v2 field, `role` included, now
    writes 4, so a pyrxd that reads only up to 3 refuses it. The FSM has 15 edges.
- **`mutual_refund` names a counter-leg refusal a retry cannot pass.** On the attempt-both path
  (role `none` or `maker`), a `RefundFeeUnaffordable`, `RefundGasAboveCeiling` or `NothingToRefund`
  from the counter leg is still reported inside the retryable "mutual refund incomplete"
  `NetworkError`, because the other leg's failure may be transient. The message now says a retry
  will not complete that leg until the operator acts, and the refusal is chained as the cause.
- **ETH and token counter-leg refunds are signed with up to 150,000 gas, up from 100,000, after an
  `eth_estimateGas` check (#850 PR 4a).** An estimate above 150,000 raises the new
  `RefundGasAboveCeiling` before anything is signed.
  - A node requires the sender to hold `limit x maxFeePerGas` up front, though only the gas
    used is spent. A sender who cannot hold that for 150,000 is signed at the most it can
    hold, never below the estimate. A sender who cannot hold even the estimate gets the new
    `RefundFeeUnaffordable`, which names the shortfall, instead of a broadcast error retried
    forever.
  - The preflight `eth_call` now keeps the `gas` field, so it runs at the limit the refund is
    signed with rather than the node's own cap.
  - Measured gas used: about 51k for an ETH refund on anvil, and 85.7k to 86.3k for a token
    refund on mainnet forks (from the design). A USDC fork run of the new fork test passed
    locally. No workflow runs that test.
  - `refund(..., on_signed=...)` on `EthHtlcContractLeg`, `Erc20HtlcLeg` and the gravity
    `EthLeg` awaits a hook with the tx hash after signing and before broadcast, as `fund`
    already does. Nothing passes it yet.
  - `pyrxd.eth_wallet.htlc_leg.refund_ran_out_of_gas(receipt, gas_limit=...)` tells a refund
    that ran out of gas from one the contract reverted. Out of gas means status 0 with at least
    63/64 of the limit used, which also covers a starved payout call. Nothing calls it yet.
  - `EthRpc.estimate_gas` and `MultiSourceEthRpc.estimate_gas` (the MIN across the quorum).
- **The watchtower reads the record's role, and an observed covenant no longer silences a due refund
  (#850 PR 1b) [Changed (breaking)].**
  - A taker's (or single operator's) `BTC_LOCKED` record is paged `taker_refund_btc` once the counter
    leg's deadline passes (BTC: funding buried `>= t_btc`; ETH: past `eth_timeout_unix_s`), whether or
    not the maker's covenant is observed. Before, an observed covenant made the tower WATCH for good,
    and the maker locks first, so a maker who locked and never claimed left the taker unpaged (#850
    item 6).
  - The BTC refund is not autonomous while the covenant is known to exist, observed this tick or
    pinned on the record: the maker can still claim (the claim leaf has no timelock) until the refund
    confirms. The page says to refund and watch. A pinned covenant whose depth read fails no longer
    reads as "maker never locked".
  - A maker's record (`role: maker`) at `BTC_LOCKED`, `BOTH_LOCKED` or `PARAMS_MISMATCH` is paged to
    refund its covenant at t_rxd (the page's deadline is when that refund opens), instead of the
    taker's `taker_refund_btc` or `mutual_refund`.
  - Autonomy (the pre-signed BTC refund and the autonomous covenant claim) is armed only for a record
    whose `role` is `taker` or `none`. A record written before 0.27 has no role, so the tower pages it
    but does not act on it until a 0.27 coordinator saves it again.
  - A taker's fund now pins the covenant outpoint it was verified against on the record
    (`radiant_covenant_outpoint`), so the claim and the tower's depth read follow that outpoint
    (#850 design §2.9, deferred from PR 3 to land with these pages). The tower therefore reads the
    covenant's depth for a taker's `BTC_LOCKED` record every tick: a maker's BTC claim on such a
    record is now assessed (a claim page) instead of "finality un-assessable", and an RXD source set
    below quorum pages "reconcile error" for it. The pin is written to the record before the
    counter leg's value moves: with the BTC funding bytes; with the native ETH deploy; and for a
    token, with the deploy and again with the push nonce and push hash. A crash after the broadcast
    cannot lose it. A record written mid-fund by an older version is re-proved on resume, with the
    caller's clock; if that re-proof fails, the lock is still recorded, unpinned. The tower does not
    read the covenant of a NEGOTIATED record (pinned by a crashed fund), so it pages nothing for one.
    The ETH pages read the pin too.
  - `scripts/watchtower_dust_run.py` writes its record with `role: taker`.
- **The BTC two-host runner's taker `--phase refund` and `--phase abort` refuse when the BTC HTLC
  is already spent (#850 PR 1c).** Before anything is sent they read the HTLC's funding outpoint.
  If the maker has claimed it (the spender's witness opens this swap's hashlock), the refusal says
  `p` is public, names `--phase claim` and the t_rxd window, and prints the claim's raw hex for
  `maker_claim.json`: a refund could at best race the claim, and `--phase refund` would also have
  pushed the covenant refund to the maker. Any other spender is reported as most likely the taker's
  own refund, and the taker is told nothing more is owed only once it is 6 blocks deep; until then
  the refusal says a claim could still replace it and to re-run before t_rxd. An unreadable outpoint
  refuses too.
  The coordinator is unchanged, so a claim that lands after this check is still not caught
  (#850 PR 9a).

- **The swap record names the side that wrote it, keeps the token push after the fund, and is
  versioned on read (#850 PR 3) [Changed (breaking)].**
  - `SwapRecord.role` (`RecordRole`: `maker`, `taker` or `none` for one operator driving both legs)
    is stamped by the coordinator from `CoordinatorConfig.role` and persisted. A coordinator whose
    configured role differs from the record's refuses it (at construction and in
    `resume_interrupted_fund`), `JsonFileRecordSink` refuses a write naming another role and keeps
    the persisted role on a write naming none, and the two-host runners refuse a phase run as the
    other side. A record from before this release has no role, and is stamped with the role of the
    first coordinator that loads it.
  - The token push's nonce and transaction hash are now kept when the funded locator is attached,
    and written whenever set rather than only beside a pending deploy. The hash now reaches the
    record in production: `EthLeg.fund` passes the token leg's `on_push_hash`, which it did not, so
    `pending_push_tx_hash` was never written outside tests. `CounterChainLeg.fund` gains
    `push_tx_hash` and `on_push_hash`; the coordinator passes them only to a leg whose `fund` accepts
    them, so a custom leg written against the old signature still funds.
  - **A token-fund resume can now replace its own stuck push.** With the hash on the record, a
    resume that finds its push still pending at the pinned nonce reads it back and sends a
    fee-bumped replacement at that nonce (`Erc20HtlcLeg`'s replace-own-push path), where before it
    refused with "still in flight". This is the first time that path runs in production. When the
    recorded hash cannot be read back (a replacement whose broadcast failed while the original is
    still pending, or another transaction in the slot) it refuses, naming the hash and the nonce,
    and sends nothing.
  - `SWAP_RECORD_SCHEMA_VERSION` is 3. A record carrying `role`, or a push without a pending deploy,
    writes it, a BTC record included; a record with neither serialises exactly as before.
    `SwapRecord.from_dict` now reads the version and refuses one above its own with
    `RecordFromNewerPyrxd`, instead of reading the record and dropping the fields it does not know.
  - The watchtower pages each record it cannot read, by swap id, with the reason (a record from a
    newer pyrxd says so). Before, an unreadable record was logged and skipped, and paged only when
    every record failed.
  - **Do not drive one record from mixed versions.** A 0.26 reader ignores `role` and the kept push
    fields, and re-persisting the record drops them. Upgrade the runners and the watchtower together.
- `pyrxd glyph list` now says that a listed token output being unspent is the ElectrumX server's
  word, not verified (refs #788). Each token's owner and amount are checked against its own
  transaction, but nothing checks that the output has not been spent since, so a server can
  re-list an output the wallet already spent. The human output prints a note under the table.
  Each `--json` row gains `"spent_status_source": "server"`; no existing field changed. `--quiet`
  output is unchanged. An independent spentness check is still to come.
- `pyrxd verify`'s human report wraps a VERIFIED claim to at most 20 lines (was 14), never breaking
  inside "proof-of-work", so the longer claim from a cached anchor is printed whole.
- **The ETH counter-leg contracts are now built in this repo, and the canonical build is
  optimized [Changed (breaking)].** The Solidity source of `EthHtlc` and `Erc20Htlc` moved into `contracts/` from the
  private repo where it was written, unchanged except one comment in `EthHtlc.sol` that cited a
  file only that repo has. `scripts/build_counter_leg_artifacts.py`
  builds `tests/fixtures/EthHtlc.json` and `tests/fixtures/Erc20Htlc.json` from it with solc
  0.8.24 (the official static binary, pinned by sha256): optimizer on with 200 runs, evmVersion
  cancun, and no metadata hash, so the bytes reproduce on any linux-amd64 machine. A new
  `counter-leg-artifacts` workflow rebuilds both on every pull request and push to main and fails
  on any difference. `EthHtlc` was previously built with the optimizer off, which looks
  accidental: its runtime is now 1,215 bytes (was 2,087). `Erc20Htlc` was already optimized: its
  runtime differs only in the trailing CBOR metadata, which no longer carries an IPFS hash, so its
  creation code differs too. In the artifact, the `immutableReferences` ids were renumbered and
  the ABI entries are in solc's order rather than forge's (same entries); the revision below also
  moves the immutables' offsets in both artifacts. **Contracts deployed from the previous artifacts are refused by
  this repo's swap runners and tests**, which verify a deployed contract byte for byte against
  these artifacts. The wheel ships no ETH artifact, so an application that injects its own is
  unaffected.
- **The ETH counter-leg contracts were revised before the external audit, so the audited bytecode
  is final [Changed (breaking)].** Both artifacts change again (EthHtlc 1,215 runtime / 1,548 creation bytes; Erc20Htlc
  1,856 / 2,298), and contracts deployed from the earlier artifacts are refused by this repo's swap
  runners and tests, as above. The behaviour changes:
  - **A refund of an `Erc20Htlc` that holds no tokens now reverts `NothingToRefund`, and leaves the
    contract unsettled.** Before, `refund()` after the timeout on a deployed but never-funded
    contract succeeded: it set `settled`, refunded nothing, and any tokens sent to the contract
    afterwards could be moved by neither `claim` nor `refund`. Now tokens that arrive later can
    still be refunded, unless someone settles the contract first by calling `refund()` while it
    holds a non-zero balance. `refund()` can be called by anyone, so a third party can still do
    this for the cost of one token base unit plus gas, where before it cost only gas. Nothing can be
    stolen this way: a refund always pays the refundee. `claim()` needs no change: it already
    refuses a balance below the negotiated amount, which is never zero.
  - **`Erc20HtlcLeg.refund` raises the new `NothingToRefund` error** (a `ValidationError`, in
    `pyrxd.security.errors`) before signing anything when the contract has timed out, is not
    settled and holds no tokens. "Holds no tokens" needs every configured RPC endpoint to answer 0:
    one that does not answer makes the balance unknown and raises a retryable `NetworkError`. A
    not-yet-mature refund and a refund of a settled contract behave as before.
  - **Interim behaviour of the swap coordinator, until #850.** The coordinator is unchanged, but it
    now meets the refusal above. On an ERC-20 swap whose contract is past its timeout, unsettled and
    empty, `SwapCoordinator.taker_refund_btc` raises `NothingToRefund` and leaves the swap where it
    was. Before this release the same call succeeded and settled the empty contract.
    `SwapCoordinator.mutual_refund` refunds the Radiant leg and raises `NetworkError("mutual refund
    incomplete — counter leg: nothing to refund …")`, leaving the swap at `BOTH_LOCKED`; a retry
    gives the same answer about the empty contract. Neither records a refund that did not happen,
    and the watchtower keeps paging for the refund. Within pyrxd an empty contract at that point is
    reachable after a resumed token fund was refused (its token push may never have landed), not
    after a fund that completed: a completed fund reads the full balance back before it records the
    contract. How the coordinator should end such a swap, and decide refund completion from the
    chain rather than from its own broadcast, is #850.
  - **`EthHtlc`'s constructor reverts `ZeroAddress` on a zero claimant or refundee**, the error and
    check `Erc20Htlc` already had.
  - **Both contracts check claim errors in one order: `AlreadySettled`, then `Expired`, then
    `BadPreimage`** (then `Underfunded` in `Erc20Htlc`). `EthHtlc` used to check the preimage
    first, so a claim after the timeout with a wrong preimage reverted `BadPreimage` there and
    `Expired` in `Erc20Htlc`; it now reverts `Expired` in both. Nothing in pyrxd matched on these
    names.
  - `Erc20Htlc.sol` pins `pragma solidity 0.8.24` (was `^0.8.20`), the compiler the build uses.
  - Measured on Anvil: deploy gas rises from 318,414 to 319,422 (`EthHtlc`) and from 450,657 to
    458,657 (`Erc20Htlc`); an `Erc20Htlc` refund rises by 34 gas; claims are unchanged.

### Deprecated

- **`CounterLegClaimedByCounterparty` and `CounterLegSettledUnverified` (`pyrxd.security.errors`)
  are no longer raised (#850 PR 6).** A claim is now `SECRET_REVEALED` on the record, and an
  unexplained failed refund raises `CounterLegDispositionUnknown`. Both classes still import, so
  code that catches them keeps working.

- **`wave_identity.names_resolving_now` in `glyph inspect --verify-wave --json` and `pyrxd verify
  --verify-wave --json`.** Use `names_held_now`, which carries the same list under an accurate name
  (#729, below). The old field is kept, with the same value, for one minor release.

### Fixed

- **ElectrumX: a code-1 error on a read is a fault, not a transaction rejection.** ElectrumX answers
  a malformed or out-of-range read (a header past its tip, a merkle request for a transaction not in
  the block) with code 1, its BAD_REQUEST; recorded from all three shipped servers. `_rpc_error`
  treated every code 1 as `PolicyRejection`, which `FailoverElectrumXClient` never retries, so a
  server that had not reached a height ended the read instead of the next server being asked, and
  the message said "node rejected the transaction". Code 1 is now a verdict only when it answers
  `ElectrumXClient.broadcast`; on any other method it raises a `NetworkError` that is not a
  `PolicyRejection`.
- **ETH: a JSON-RPC error sent with HTTP 400 keeps its reason.** drpc and Blast refuse a wide
  `eth_getLogs` with HTTP 400 and the reason in the body (recorded 2026-10-30). web3 raised on the
  status before reading the body, so the log scan's range-limit rule never saw the reason, never
  halved its window, and those endpoints failed every scan (safe, since a failed scan is never "no
  logs", but they never answered). `EthRpc` now reads a 400 body of at most 64 KiB and, when it is
  one well-formed JSON-RPC error, raises it with the server's reason, scrubbed of URL secrets like
  any response. Every other status, 429 included, fails on its status as before. The range-limit
  halving in the counter-leg log read (`union_logs`) now halves the refused span, down to 1,000
  blocks (`LOG_MIN_CHUNK_BLOCKS`, chosen); an endpoint that refuses a span of 1,000 or fewer fails
  its scan at once, rather than being asked for the range a few blocks at a time. Blast's recorded
  10-block limit is below the floor, so Blast endpoints still fail that read; drpc (10,000-block
  limit) now answers it. The watchtower's claim scan asks for its whole range in one request and is
  unchanged.
- **ElectrumX failover: a code-1 read moves on without dropping the server.** Like a -32601 answer,
  it asks the next endpoint without closing the refusing one (which failed its other in-flight
  calls) and without promoting past it. A code 1 raised from a custom client's broadcast is now read
  as the node's verdict, so the transaction is not sent on to the next endpoint. When every
  endpoint fails a read, the message now says how many of them refused it, so an all-refused read
  no longer reads like all servers down.
- **Autonomous claim: a node rejection reaches the claim executor, and no rejection disarms the
  claim.** `RadiantChainIO.broadcast` wrapped every client error, `PolicyRejection` included, in a
  plain `NetworkError`, so `ClaimExecutor` never saw the node's verdict and paged every refusal as
  "claim broadcast failed". It now raises `PolicyRejection` as itself (an "already known" answer is
  still the idempotent success). The executor never marks the claim seen on a rejection, because
  nothing clears that mark and any reason can come from one endpoint, one node's policy or this
  tick's fee input. A consensus rejection (`mandatory-script-verify-flag-failed`, `bad-txns-`) is
  returned as DECLINED and logged at ERROR with the node's reason, and retried on a new fee input,
  bounded by the capped, dispense-once fee pool. The claim page fires as before and does not yet
  carry the executor's outcome or the node's reason. Every other answer (a mempool conflict, missing inputs, non-final, an
  over-long chain, a fee or policy answer, or an unrecognised reason) is a plain retry. The
  executor's old permanent-rejection arm, which marked the claim seen, was never reachable through
  `RadiantChainIO` and is gone.
- **ElectrumX: a broadcast rejection keeps the node's reason.** ElectrumX answers a failed broadcast
  with code 1 and "the transaction was rejected by network rules.", with the node's reason on a
  later line and the raw transaction after it (Radiant-Core's ElectrumX and RXinDexer). The
  server-message sanitizer kept the first line only, so every rejection through ElectrumX read the
  same and `PolicyRejection.reason` never named the rule. After that first line it now also keeps
  the next non-empty line, unless it is the bracketed raw transaction, under the same character,
  redaction and length rules.

- **Watchtower (ETH): one endpoint can no longer lower or silence a page by failing, lagging or
  forking.** Found by the 0.27 release review and reproduced on the fake chains with the fault at
  each endpoint index.
  - A claim any endpoint's scan serves now wins over the primary's failure. Before, a primary that
    failed every scan (one rate-limited public RPC) made every page for the swap one
    `reconcile_error`; once that page was ACKed, a final claim the other endpoints served paged
    nothing. With no claim served, the primary's failure, or any endpoint's
    `DeployNotCreationError`, still raises and pages. That reconcile error still pre-empts every
    other page for the swap, so its situation now carries the error's class and how many safety
    windows (`--safety-window-blocks` times the Radiant block interval) the fault has lasted: an ACK
    holds for one class and at most one window, then the page is CRITICAL again. Before, an ACKed reconcile error kept a refund
    that came due or runnable meanwhile quiet for as long as the fault lasted (re-review, F-1).
  - The tower judges a claim's finality, and feeds its stall tracker, with the `finalized` block
    (and, for the tracker, the head) a quorum of endpoints stand at or above, not the lowest any
    endpoint reports. One endpoint whose `finalized` lagged (even with an honest head) held a final
    claim at "not yet final" until the claim race squeezed, and reset the stall tracker whenever its
    own value moved; one endpoint answering a frozen head kept the tracker from declaring a stall.
    This holds with more endpoints than the quorum (three at the default 2-of-3); with two, the
    quorum is both and nothing changes. The coordinator's reader and gate still read the lowest.
  - At `PARAMS_MISMATCH`, a refund page set aside for a scan hit the reader could not read (one
    forked endpoint) is CRITICAL (`urgent`), as the honest tower's "claimed after a params mismatch"
    page is, for taker and maker records. Before, it was one WARN. A clean read beside one
    endpoint's odd log keeps the WARN.
  - An ETH HTLC's refund pages again when it becomes runnable: `BOTH_LOCKED` once the ETH timeout
    has passed (`both_locked_refund_runnable`, not urgent), and a legacy record past its timeout
    (the new `legacy_eth_refund_runnable`). Before, the page sent while the timeout was ahead was
    the only one.
- **Swap coordinator: one source can no longer pick the claim on record or lift the D14 hold.**
  Found by the 0.27 release review.
  - The claim kept as `counter_claim_tx` (ETH and BTC) is a verified claim first, then the one the
    most sources nominated, then by hash. Before, the first by hash was kept, so once p was public
    one source's claim on a transaction no other holds could be the claim on record, nominated back
    on every later read. The ETH reader now counts every endpoint that served any variant of a
    transaction's log among its nominations. This holds from three sources up: with two, one source
    that withholds the real claim's log and receipt and serves another ties it, neither verifies, and
    the tie falls to the hash, and the coordinator logs that tie (re-review, F-3). The recorded claim
    is replaced only when the read becomes `CLAIMED` with its transaction, which that liar prevents by
    withholding the receipt. With one of three sources down the claims can tie the same way.
  - The covenant age that lifts the D14 hold (a refunded counter leg held open while a claim on
    record makes p public) is the lowest depth any configured Radiant operator reports for the
    covenant's funding transaction (`RadiantChainIO.funding_tx_depths`), the primary's included.
    Before, one over-reporting server could end the record while the covenant was still claimable.
    A source that does not answer is left out; one that under-reports keeps the hold, and the
    coordinator logs which. A source that reports the funding transaction unconfirmed (0) is an
    answer, not a silence, so it keeps the hold too (re-review, F-4). The operators asked are the
    client, the proof client and any `depth_sources`, a multi-operator client once per operator. The
    mainnet runners that pass `mainnet_proof_client()` (pyrxd's default endpoints) ask more than one.
- **Watchtower: a legacy record's D9 check that one endpoint holds without a verdict now pages
  (#921).** Before, a failed or retried read of a pre-0.27 terminal record was silent on every tick.
  One endpoint could keep it there for good: an old finalized block (the reader takes the lowest)
  holds a final ETH refund at `settled_unfinal`, a deploy receipt the other endpoints disagree with
  holds it at `UNKNOWN`, and one BTC source naming another block holds a buried refund at
  `refund_pending`. A record unresolved for longer than the new `--legacy-unresolved-page-after-s`
  (`Reconciler(legacy_unresolved_page_after_s=...)`) pages CRITICAL "investigate"
  (`legacy_unresolved`) on every read until it resolves. The default is 6 hours, or twice the
  policy's longest honest wait (ETH finality, or BTC reorg depth times block interval) when that is
  longer; a bound at or below that wait is refused. Every failed read counts. Retries the tower's
  configuration explains (every read rests on one source: one endpoint, or a BTC quorum of one; or a
  source that cannot read the leg) and an empty token contract (every endpoint must read it empty at its tip, so no
  endpoint can hold it while value is at stake) are marked `LegacyCheck.quiet_by_design` and never
  page. A record marked checked after
  its page has that page ACKed by the tower, so it leaves the escalation count. The clock is in
  memory, so a restart starts it over.
- **The ETH counter-leg reader and the watchtower's claim scan check that the recorded deploy
  transaction created the contract.** Both start their log scan at the deploy transaction's block,
  so a later transaction named as the deploy would start it past a claim; the tower's scan then read
  a claimed contract as unclaimed. Each now derives the CREATE address from that transaction's sender
  and nonce (`keccak(rlp([from, nonce]))`, not the receipt's `contractAddress`) and refuses a
  transaction that is not this contract's creation: `read_counter_disposition` answers `UNKNOWN`,
  and `claim_status` raises `DeployNotCreationError`, which pages. The tower counts that refusal from
  any endpoint, not only the primary, unless some endpoint serves a claim; so one lying endpoint can
  turn the swap's own page into an "investigate" page, never into silence. Since #917 the hash kept
  on a record is our own deploy, so this guards a record written another way.

- **An ETH counter-leg record keeps its deploy transaction through `post_asset_lock_revalidate`.**
  The lock-time re-verify replaced the record's locator with one rebuilt from config, whose
  `deploy_tx_hash` is the all-zero placeholder. The counter-leg disposition reader starts its log
  scan at the deploy transaction's block, so on every taker or single-operator ETH record that
  reached BOTH_LOCKED it answered `UNKNOWN`, and `mutual_refund` sent our refund but never moved the
  record to MUTUAL_REFUND (nor sent a single operator's covenant refund). The nightly ETH e2e had
  failed on this since #850 PR 6. The watchtower's ETH claim scan reads the same field; on such a
  record it failed closed (an "investigate" page each tick) rather than scanning. Only a taker's
  or single operator's own deploy is kept; a maker's record still carries the placeholder, since a
  deploy hash there is the taker's word. Records already written at BOTH_LOCKED still carry the
  placeholder.

- **One RXD source pushing the covenant's lock height below 0 no longer quiets the near-`t_rxd` page
  (Mythos B-1).** The tower derives the lock height as `tip - depth + 1` from the lowest tip and the
  deepest covenant depth its RXD sources report, and dropped a height below 0 as unread. One source
  got there by over-reporting the depth or under-reporting its tip, and at `BOTH_LOCKED` the unread
  branch watches on the counter-leg clock, so where honest sources paged `both_locked_refund_due` the
  tower stayed silent until the BTC refund matured or the ETH timeout passed. Such a height now reads
  as locked at height 0, with the tip shifted up so the `depth` blocks between them stand: the same
  reading an in-range depth that deep already gave.

- **One ETH endpoint can no longer multiply the counter-leg reader's reads, or turn a malformed
  receipt into a generic reconcile error.**
  - `read_counter_disposition` verified every transaction any endpoint's log scan nominated, each by
    a receipt and a canonical-hash read on every endpoint, with no cap. One endpoint serving N ghost
    `Refunded` logs (no preimage needed) cost about 3N reads per endpoint, per swap, per tick, in
    the watchtower and the coordinator alike. An endpoint that nominates more than
    `MAX_NOMINATIONS_PER_ENDPOINT` (8) distinct transactions is now a failed scan (`logs_failed`)
    and none of its nominations are used. Every other endpoint's are verified, so it can neither
    hide a real claim or refund nor choose what is read; with no endpoint left the answer is
    `UNKNOWN`, never "no logs". An honest `EthHtlc` or `Erc20Htlc` emits at most one `Claimed` or
    `Refunded` log.
  - `RpcEthChainSource.claim_receipt_opens_h` let one endpoint's malformed receipt field escape as an
    untyped `ValueError`, so the watchtower's observe raised and paged a reconcile error instead of
    the claim race. That endpoint's answer is now a `NetworkError`, and the claim race pages
    fail-closed. `_int_or_none` and `_receipt_facts` (`pyrxd.eth_wallet.htlc_leg`) raise
    `NetworkError` on a malformed field, as `_b` already did, and `claim_finality_verdict` does the
    same for a malformed receipt from a sole endpoint.
- **The watchtower no longer lets one BTC source, or an unreadable covenant, lower a page.**
  - One source still serving a refund of ours that a quorum of sources reads as unspent (a refund
    that was dropped, replaced, or never relayed) made the read `REFUND_PENDING`. The tower then
    watched that refund, armed no pre-signed refund, and paged only near `t_rxd`, naming a refund
    that was on no chain. The read now reports `refund_outvoted`, and the tower (the legacy net
    too) treats it as unspent: it pages the refund and may arm the pre-signed one. Re-sending our
    own refund costs nothing. At `BOTH_LOCKED` with `t_rxd` known to be near, where nothing
    arms, the CRITICAL pending-refund page stays.
  - A `BOTH_LOCKED` BTC swap whose covenant lock height the RXD sources could not read got `WATCH`
    on every tick, past `t_rxd` too. The tower now reads the BTC funding depth there and uses it
    as the clock, as it does at `BTC_LOCKED`: it watches while the BTC refund leaf has not matured
    (the swap's timelock gate opens the BTC refund first, by a nominal wall-clock margin), and otherwise pages (urgent for the taker, `both_locked_lock_height_unread`; the
    maker gets its covenant-refund page). A record with no covenant pinned still watches.
  - The same held on an ETH counter leg. A `BOTH_LOCKED` ETH swap whose covenant lock height could
    not be read now uses the ETH HTLC's absolute deadline (`eth_timeout_unix_s`) as the clock, as
    at `BTC_LOCKED`: it watches before the deadline (the swap's timelock gate opens the covenant
    refund after it, plus a margin) and pages `mutual_refund` from it, or when the clock cannot be
    read (`both_locked_lock_height_unread`, not urgent: past the deadline the contract refuses a
    claim). The maker gets its covenant-refund page; a record with no covenant pinned still watches.
  - The claim page no longer waits on one source under-reporting a claim's depth (see "Changed
    (breaking)").

- **An ACK written as the watchtower runbook said was dropped (whole-component Mythos pass of the
  watchtower, F1).** `FileAckInbox.drain` renames the inbox away to read it, so the operator's next
  `echo ... >> $ACKS` created the file under their umask (0644 or 0664 by default) and the owner-only
  gate refused it: the page kept firing and escalation followed. The drain now puts an empty 0600
  inbox back at once (never through a link), and creates a missing one. An append in the instant
  between the rename and the re-create still lands under the writer's umask and is refused, so the
  runbook's ACK command is now `(umask 077; echo ... >> $ACKS)`. The gate itself is unchanged.
- **`DedupAlerter`: an ACK of a page that did not go out (F2, F6).** An ACK written while the page
  channel was down never took the swap off `unacked_critical_count`, so the second channel fired on
  an acknowledged page; and a CRITICAL whose first send failed counted toward escalation but could
  not be ACKed by either form. An undelivered CRITICAL is now an open situation: its own key ACKs
  it (the tower logs the line to append when the send fails; a bare swap id does not, so one re-run
  from shell history cannot switch off escalation for a page nobody saw), and an ACKed one does not
  count. The escalation page now says how to ACK.
- **`EscalationMonitor`: one blind heartbeat used up the episode's escalation (F3).** A `-1` or
  missing count escalated at once and set the same edge real escalations use, so with the default
  `re_escalate_every_s=0` an un-ACKed CRITICAL after it never escalated. The blind page now has its
  own persisted edge (`blind_fired`, read as false from an older state file); blindness still starts
  the escalation clock. A state file an earlier version wrote during a blind episode still holds
  `fired`, so that episode does not escalate again until the count returns to 0.
- **A page for a record whose file name the ACK inbox cannot carry could never be ACKed (F5).** The
  records store names a swap by its file stem and accepts any name; a stem with a space, `+`,
  non-ASCII or more than 128 characters was printed on the `ack:` line and the inbox dropped the line
  as malformed. Such a page now prints `ack: id-<hash> <key>` (`alerts.ack_id`), which
  `DedupAlerter.ack` resolves to the swap.
- **`scripts/watchtower_dust_run.py plan` printed a command the tower refused (F4).** It now adds
  `--accept-flat-burial` (a dust run) and a placeholder for the measured fast-tail RXD block
  interval, which a `--measured` tower requires.
- **`BitcoinCoreRpcSource.get_tx_block_height` failed for every mined transaction on a real
  Bitcoin Core node.** It read a `blockheight` key that Core's `getrawtransaction` does not send,
  so it raised "unconfirmed" whenever the transaction was mined. It now reads the transaction's
  `blockhash` and takes the height from that block's header. Its unit fixtures had included the key;
  they now use Core's real shape, and a regtest test asks a real Core 24 node. Its shipped caller
  is the deprecated SPV trade path (`pyrxd.gravity.trade`), when no height is passed in.
- **`pyrxd verify <txid>:<n>` follow-ups (#778).**
  - `--json` now says whether its record count is final: `verdict_record` gains `unread_vouts`
    (outputs the classifier could not read) and `records_in_tx_is_final`. `records_in_tx` counts
    only the records that could be read, so it read as final for a bare txid even when an output
    might have been one more; the human report already said so in words.
  - Under `--quiet`, the sentences about the output you named no longer say "the verdict below" or
    "listed below": only the HOLDS / DOES-NOT-HOLD token follows, so they now point at stdout or
    say to run without `--quiet`.
  - The refusal for an output the transaction does not have quotes the reference as typed, not
    its canonical form; `named_by` in `--json` gains `typed`. (The other half of the issue,
    `<txid>:1_0` echoing as `:10`, could not happen any more: the outpoint parser accepts only
    ASCII digits.)
- **`--verify-wave` said "names resolving to that key"; the lookup returns names the key holds
  (#729).** RXinDexer's `wave.reverse_lookup` reads its owner index, so a hit is a name whose
  claim singleton the signer's address holds. Where that name points is a separate target its
  holder sets, and it can be any address, so "resolving to" claimed something the lookup never
  checked. The output now reads "WAVE names held by that key RIGHT NOW", the JSON gains
  `names_held_now`, and the caveat says the names come from the owner index and their targets are
  not checked. The `pyrxd verify --verify-wave` help text and the library docstrings say the same.
- **Validators no longer accept a value with a trailing newline (#769).** Patterns anchored with
  `$` also match just before a final `\n`, so `"<txid>\n"` validated as a `Txid` and reached
  network calls, and the same held for Bitcoin addresses, derivation-path steps and legacy
  address decoding. Every constant regex in `src/` is now anchored at `\Z`, and a test fails if a
  `$`-anchored one is added. The two patterns that detect secrets (error-message redaction and the
  recovery-file private-key screen) now strip surrounding whitespace before matching, so the
  stricter anchor does not narrow what they catch.

- **A malformed endpoint URL in the config file is a config error, not an "unexpected failure"
  (#775).** A plain-string `electrumx_servers` entry is parsed when a command first builds its
  network client, not when the config loads, and a malformed one (`wss://`, `https://…`) reached
  the bug path: exit 4 and "re-run with --debug". It now exits 1 with `error: invalid
  configuration` and names the config file to correct, as a refusal at load already did.
- **The wallet's gap-limit scan sees an address that has only received a Glyph token (#787).**
  It read each address's P2PKH script hash only, and a Radiant ElectrumX lists a token output
  under the token script's hash with its refs zeroed, so a token-only address looked unused.
  `pyrxd address` could hand it out again, a change output could land on it, and `glyph list`
  did not read it. When an address's P2PKH hash has no history, the scan now also reads its
  token script hashes, one per owned token shape, and stops at the first with history. An
  address with P2PKH history costs no extra reads; an empty one costs one per shape (five
  today), so the 20-address gap that ends each chain's scan costs 100 more reads per chain. The
  100,000-address bound from #772 still counts addresses, so one scan's reads stay bounded.

- **The wallet's gap-limit scan has an upper bound (#772).** A server that reports history for
  every address never lets the 20-unused gap close, and the scan that runs before every spend,
  `address`, `balance` and `glyph list` kept deriving without end. It now derives at most 100,000
  addresses per chain in one scan and then refuses with a network error (exit 2) that names the
  server by host and says to use a different endpoint. It refuses rather than truncating, so a
  wallet that really is that deep is never shown with addresses missing.
- **Concurrent first calls on a fresh `ElectrumXClient` opened two sockets, and one call timed
  out.** `_ensure_connected` checked `_ws is None` and then awaited the connect with no lock, so two
  calls started together (an `asyncio.gather` on a new client, or after a lost connection) each
  opened a socket and the second overwrote the first. The reader could stay blocked on the
  discarded socket, so one call's reply was never read and it waited out its full timeout (30 s by
  default). The connect and reader start now run under a per-client `asyncio.Lock`, so concurrent
  callers share one socket; a failed connect releases the lock and the next call retries. The CLI
  issues its reads sequentially and was not affected; library callers that gather reads were.
  `FailoverElectrumXClient` also runs its one-time chain check once per endpoint on a race:
  concurrent first calls await the same check, a refused or failed check is not remembered (the
  next call checks again), and cancelling one caller does not cancel the check for the others
  (#732).
- **`ElectrumXClient.close()` never closed its WebSocket (#731).** The reader task's `finally`
  clears the client's socket, and `close()` read the socket only after awaiting the cancelled
  reader, so it always found none and skipped the close. Every `close()`, `async with` exit and
  failover discard of a connected client left its socket open, which mattered for long-running
  processes. `close()` now takes the socket before cancelling the reader.
- **`scripts/eth_swap_run.py`: a refusal of the terms after the mint was a raw traceback (#838).**
  The runner checks the swap's terms before minting and again after, on the real asset, and the
  clock moves between the two (a fresh mint waits for its confirmations). A deadline that passed
  the first check could fail the second, and that refusal surfaced as a `ValidationError`
  traceback after a mainnet mint. It is now a refusal like the first one: it says nothing is
  locked and, after a fresh NFT/FT mint, names the reveal txid and the `--nft-reuse-reveal-txid` /
  `--ft-reuse-reveal-txid` flags so the rerun reuses the asset instead of minting another. The
  test that searches for the shortest default deadline now freezes the clock, so it no longer
  flakes at the boundary (#844).

- **`scripts/swap_run_verify.py` could not recognise a real ETH claim or refund.** Its
  `Claimed(bytes32)` and `Refunded()` topic0 values were `hashlib.sha3_256` of the event
  signatures (NIST SHA3-256) rather than Ethereum Keccak-256, so they matched no log the
  contracts can emit. An honest claim and an honest refund both scored ANOMALOUS ("our contract
  emitted neither Claimed nor Refunded"), the `eth_getLogs` discovery of an uncited spend never
  found one (the leg stayed PENDING), and a receipt carrying the bogus topic was scored as a
  claim. The values had been wrong since the script was added (#273); its `--self-check` built
  its receipts from the same constants, so it passed regardless. The topics are now computed
  from the signatures in a new web3-free `pyrxd.eth_wallet.events`, which the watchtower
  (`eth_adapters`), `swap_recovery` and the script all import, and new tests check them against
  the ABI and the `PUSH32` operands of both shipped runtimes. The self-check's calldata selectors
  had the same mistake and now use `claim(bytes32)`/`refund()`'s real selectors. The script is
  not part of the wheel. Found by an independent defensive review (Claude Mythos).
- **A taker's `mutual_refund` on an ETH counter leg no longer sends the maker's covenant refund
  (#850).** `SwapCoordinator.mutual_refund` refunded the counter leg and then always refunded the
  RXD covenant, even when the counter refund failed. The covenant's CSV refund needs no key and
  pays the maker, so a taker that ran `mutual_refund` after the maker had already claimed the ETH
  HTLC (revealing `p`) sent the covenant back to the maker and could no longer claim it with `p`.
  On a `SwapRole.TAKER` coordinator with an ETH or ERC-20 counter leg, `mutual_refund` now
  refunds the counter leg only, leaves the covenant for the maker to refund, and leaves the
  record at `BOTH_LOCKED`, from where `taker_observed_reveal` can still follow a maker claim.
  Maker-role and role-less coordinators are unchanged. When that refund fails, the coordinator
  reads the contract: `CounterLegClaimedByCounterparty` for a maker claim it has verified (it
  names the claim tx and the claim step); `CounterLegSettledUnverified` when the contract is
  settled but no claim verifies, which it does not read as "refunded" because the logs come from
  one endpoint that may be incomplete, and which tells the operator to check the contract's events
  elsewhere before `t_rxd`; otherwise the original error. Before, every case surfaced as the same
  preflight revert. `scripts/eth_swap_two_host.py --role taker --phase refund` now refunds only
  the ETH HTLC, cannot spend the covenant, and no longer needs `--fee-*`; `--phase claim` finds
  the maker's claim in the contract's logs when `maker_claim.json` is absent. The watchtower's
  ETH refund page says the situation does not clear after the taker's refund has run.
  This entry left the BTC counter leg with the same race (its claim leaf has no timelock, so a
  maker can claim while the taker's refund is unconfirmed). #850 PR 9a (above) makes the BTC
  refund follow the chain; the watchtower telling the taker's own refund from a maker claim
  follows in #850 PR 9b. Found in review of #850.
- **The swap runners no longer overwrite the persisted swap record on every recovery phase (#850,
  PR R).** In `scripts/eth_swap_two_host.py`, and in `scripts/btc_swap_two_host.py` once it began
  keeping a record earlier in this release (see the BTC fund entry below), every phase after
  the taker's fund (claim, lock-claim, abort, refund) rebuilt a fresh record from the exchange
  files, and the coordinator then persisted it over `<--local-out>.swaprec.json`. Fields an earlier
  phase had saved were dropped. Examples are the covenant outpoint and SPK that the maker's
  lock-claim pins, which its later `--phase refund` then did not use, and the taker gate's
  `single_operator_override` statement. Any other field the coordinator writes, such as the pending
  deploy and push handles, was exposed to the same overwrite. Those phases now load the persisted
  record and merge the rebuild into it. So do the maker's `--phase abort`, which hands its record to
  the Radiant leg, and `scripts/dust_swap_resume.py`. The taker's fund still starts a fresh record.
  The merge rule:
  - a field the record holds is kept, and the rebuild only fills fields the record lacks;
  - the terms, the hashlock, the counter-leg locator and the covenant outpoint and SPK must agree
    when both sides hold them. A pending counter contract or BTC funding transaction on the record
    must be the one the rebuilt locator describes. A disagreement refuses, and nothing is sent;
  - a locator filled into a record that held only the pending handles goes through
    `SwapRecord.with_counter_lock`, which clears those handles and `fund_refusal` as the
    coordinator does;
  - the FSM state is still the one each phase builds for its coordinator step, so a retry can
    rewind (a claim retry from `SECRET_REVEALED`, a lock-claim retry). The persisted state is
    checked at the top of each phase, before any chain read, maturity or timeout check, against a
    phase × state table that covers every runner phase and every
    `SwapState`. On both two-host runners, taker `--phase abort` and `--phase refund` refuse on
    `SECRET_REVEALED`, `ASSET_VULNERABLE` or `COMPLETED`, naming `--phase claim` and the `t_rxd`
    deadline. Before this, a BTC taker `--phase refund` on such a record sent both refunds,
    including the covenant refund that pays the maker. Maker `--phase refund` refuses on the same
    three states, and maker `--phase abort` on `SECRET_REVEALED`, `ASSET_VULNERABLE` or
    `COMPLETED`: in each, p is public. Terminal states are not refused for being terminal: they are
    written at broadcast, so re-sending a dropped transaction must stay possible.

  With no record on disk (a first run) the rebuild is used as before. `scripts/eth_swap_run.py`
  already loaded the record whole under `--resume`. The four single-process runners
  (`eth_swap_run`, `eth_swap_grief_run`, `dust_swap_run`, `dust_swap_resume`) now pass their
  coordinator role explicitly, as the single-operator role (`None`, unchanged in effect). A test
  requires a `role=` on every `CoordinatorConfig` a script builds.
- **`scripts/eth_swap_two_host.py --role taker --phase refund` and `--phase abort` refuse up front
  when the ETH HTLC is already settled or a claim on it is found in its logs (#850, PR R).** Both
  send the same counter-leg refund. A failed `--phase abort` refund is now explained the same way
  as a failed `--phase refund`; before, it surfaced as a bare preflight error. The check sends nothing, says
  which, and names the next step: `--phase claim` for a claim, or checking the contract's events
  on another endpoint for a settled contract with no claim found. It never reports the contract as
  refunded: both reads come from the one `--eth-rpc-url`. An unreadable settled flag refuses too.
  Unreadable logs on a contract that is not settled do not, since a landed claim would have settled
  it. The coordinator's failure-time explanation from #851 still covers a claim that lands between
  this check and the refund.
- **The ETH maker's `--phase refund` and lock-claim retry were refused on honest swaps (a
  regression in the record merge above).** The maker's leg re-derives the counter-leg locator
  without the deploy transaction (it carries `UNKNOWN_DEPLOY_TX_HASH`, a new constant in
  `pyrxd.eth_wallet.locator`), while later phases rebuild it from taker_funding.json with the real
  hash, and the merge compared the whole locator. The merge now compares the locator without the
  deploy hash (it binds nothing), and the maker phases read the taker's locator with the
  placeholder, so a maker's record never holds the taker's deploy hash: the watchtower's claim scan
  starts at that transaction's block, and a later one named there could hide a real claim. A scan
  from the placeholder fails closed. The BTC locator was checked the same way and is not affected.
- **The same two maker phases were refused when an ETH address was typed in lowercase (a second
  regression in the record merge).** The maker's leg records `--eth-maker-addr` and the taker's
  refund address exactly as typed, while taker_funding.json carries them EIP-55 checksum-cased, and
  the merge compared the strings exactly. The merge now ignores the case of `0x` hex strings in the
  values it compares (only `0x` hex: a base58 BTC address in another case is a different address).
  A different address still refuses. The test scenarios used digit-only addresses, whose checksum
  form is their lowercase form. Found by an independent defensive review (Claude Mythos).
- **`scripts/dust_swap_resume.py` merged the persisted record but never wrote to it.** Its
  coordinator had no `persist=`, so the reveal and the claims a resume drives never reached
  `<--keys-out>.swaprec.json`, and `pyrxd swap status`, the watchtower and a second resume read a
  record still at `btc_locked`. It now writes back to the record it merged, as `dust_swap_run.py`
  does. Found by an independent defensive review (Claude Mythos).
- **A BTC fund whose amount readback failed after its broadcast left real BTC locked and untracked
  (#841).** `BitcoinTaprootLeg.fund` broadcast the funding transaction and then read its amount back.
  If that read failed, the record stayed `negotiated` with no locator and the hashlock reserved, and
  every in-band path refused. Now:
  - the signed funding transaction is written to the record (new `SwapRecord` field
    `pending_btc_funding_tx`) before it is broadcast, and cleared once the HTLC is recorded as
    locked;
  - `taker_funds_btc` and `resume_interrupted_fund` resume such a record: an output already
    confirmed is recorded without re-running the gate; otherwise the gate runs again and only the
    same signed bytes are re-sent. The record's terms are used, and a different hashlock refuses;
  - `BitcoinTaprootLeg.fund(terms, *, on_built=None, resume_tx_hex=None)` gains the two keyword
    arguments that carry this, and the leg gains `read_confirmed_funding` and `htlc_address`;
  - **`taker_funds_btc` now raises `ValidationError` for a value-bearing BTC fund on a coordinator
    built without `persist=`**, since the record is the only pointer back to BTC whose readback
    failed. A library caller funding BTC on a value-bearing network must now pass a sink, such as
    `gravity.record_sink.JsonFileRecordSink`;
  - `scripts/dust_swap_run.py` and `scripts/btc_swap_two_host.py` now keep a swap record
    (`<--keys-out>.swaprec.json` and `<--local-out>.swaprec.json`); the two-host taker's
    `--phase fund` resumes from it, and `scripts/dust_swap_resume.py --btc-htlc-funding-txid` is now
    optional, read from that record when omitted.
- **A re-run of the taker's `--phase fund` could overwrite the record of an earlier fund.** The ETH
  runner built its coordinator on a fresh record. With the seen-store holding the hashlock the
  coordinator's reuse check refused first; with a seen-store that had lost it, the coordinator
  wrote over the record of the earlier fund and funded a second counter leg under the same
  hashlock (the BTC runner reached the same path after a completed fund). `taker_funds_btc` now
  refuses, before its gate, when its persist hook holds this swap's counter leg in a record it was
  not built from, and both runners read the record first: past `negotiated`, unreadable or another
  swap's refuses, and on ETH so does an interrupted deploy, which that runner does not resume; that
  refusal gives the contract's deadline and how anyone can call its `refund()` after it.
- **The maker's `--phase abort` could refund the covenant after the maker had claimed the counter
  leg.** It allowed a record at `secret_revealed` or `completed`, and its only other check was
  whether taker_funding.json existed. Those states now refuse, as does any record holding a
  counter-leg locator; the confirmation prompt no longer claims the taker never funded.
- **A stopped lock-claim retry could erase the record that the maker's claim was sent.** The retry
  rebuilds `btc_locked` and its first step persisted it, so a later `--phase refund` sent the asset
  refund as well. `JsonFileRecordSink` now never writes a state before `secret_revealed` over one at
  or after it (`REVEALED_STATES` in `pyrxd.gravity.swap_state`, derived from the transition table);
  the other fields are written and the in-memory rewind each retry needs is unchanged.
- **A swap record nested past the JSON decoder's recursion limit, or holding bytes that are not
  UTF-8, raised a traceback** instead of the "could not be read" refusal. `JsonFileRecordSink.load`
  now raises `ValidationError` for both.
- **Header cache: a store with deeply nested metadata crashed `pyrxd verify` and `pyrxd headers
  status`/`sync`, and `sync --reset` could not replace it.** It is now read as a damaged store. A save
  also removes temporary files a killed save left behind. When operators serve different headers
  and a strict majority of those that answered agree, `pyrxd headers sync` names the others (a
  disagreeing operator is still never outvoted; with no strict majority it lists what each
  served). When some operators' tip, at least 6 blocks below the next-lowest, held the sync back
  and they are a strict minority of the operators that answered, it names them (new exit status 7; a
  smaller lag is named with exit 0); otherwise it lists the differing tips with exit 0 and names no
  one, since a tip height is unauthenticated. The floor divisor has one source,
  `mark_block.FLOOR_WORK_DIVISOR`.
- `pyrxd.cli.swap_recovery` uses `pyrxd.eth_wallet.events` for Keccak-256 and the `refund()`
  selector instead of its own copies (the selector value is unchanged). An ETH contract whose
  runtime length differs from the expected one now says the counterparty may run a different pyrxd
  release, since the canonical contract build changed after 0.26.1, and `swap_run_verify` says the
  same of a run deployed by 0.26.1 or earlier.

## [0.26.1] — 2026-10-07

A checkpoint-only release. Upgrade to keep verifying new HashMarks.

### Changed

- **Radiant checkpoints refreshed to block 469,728.** `pyrxd verify` and the verification pages
  link at most 4,032 headers past the newest shipped checkpoint, so 0.26.0 could prove a mark's
  block only up to block 471,744. 0.26.1 reaches block 473,760 (for the CLI, the mark's block
  plus `--min-confirmations` minus 1 must be at most that). The swap taker gate's reach moves
  from block 487,872 to 489,888. All three default ElectrumX servers and the maintainer's Radiant
  Core node agreed on all 234 entries at tip 470,597, and on every header of the last interval.

### Fixed

- A verify test assumed the shipped table ended below its fixture block, so the refresh broke it.
  It now checks that none of its 17 headers is a shipped checkpoint, which holds whatever the
  table ships.

### Correction

- 0.26.0's notes said the RXD↔USDC/USDT end-to-end suite "passes again and runs nightly" (#824).
  It runs nightly, but the scheduled run has failed every night since 0.26.0: the fork's token
  balance seed leaves 0, before any swap runs (#835). The suite passed locally for #824. It has
  not yet passed in scheduled CI.

## [0.26.0] — 2026-10-02

This summary points into the entries below it, which are kept as they were written, PR by PR.

**Security.** Upgrade before running an ETH or ERC-20 swap.

- **HIGH: the ETH/ERC-20 HTLC counterparty runtime check could be passed by a modified contract
  (#798; advisory GHSA-44pc-4fv5-39hv). Affects 0.6.0 through 0.25.1.** A maker verifying a
  taker-deployed ETH or ERC-20 HTLC compared its runtime with a value-masked compare, so a taker
  could deploy a contract whose getters named the maker while `claim()` paid another address, and
  take both legs. The check now places every negotiated immutable at every offset it occupies and
  requires exact byte equality. A per-PR test now runs the real `verify_funded` against forged
  copies (#821).
- **Status, recovery and redaction fixes (#815, #820, #821, #823).** `swap status` and
  `swap recover-preimage` no longer report a BTC refund in the mempool, one RPC's report of an ETH
  refund, or an empty ETH log read as a finished or still-locked leg, and no longer tell a taker to
  keep waiting while the ETH preimage is already in the contract's logs. `status`, `build-claim`
  and `build-refund` identify the RXD covenant by its funding outpoint. `verify_funded` refuses an
  ETH contract that is already settled, and an ETH leg refuses to sign for a chain other than the
  one its rpc is pinned to. Keyed endpoint URLs no longer reach error text, `--debug` tracebacks,
  watchtower pages or logs, with two exceptions noted in the entries below: web3's own DEBUG-level
  request log, and a key carried as a short letters-only path segment that a server echoes back.

**Swaps: the taker proves the maker's Radiant funding before locking (#809, #817, #822).**
`SwapCoordinator` no longer takes one server's word that the maker's covenant exists. It checks
the funding transaction's merkle branch and links its header to a checkpoint pyrxd ships, at a
depth sized from the value at stake. On mainnet, above 1,000 RXD by default, it needs two operators
to report the funding's depth. It also refuses at construction, before anyone locks, a swap whose
terms its gate would refuse on an honest chain; the checks at lock time still decide. The mainnet runner scripts construct at their defaults and build the
coordinator before anything is minted or broadcast.

**HashMarks: verification proves the mark's block (#802, #804, #807).** `pyrxd verify` and the
`/verify/` and `/inspect/` pages check the transaction's merkle branch against the header served
for its height, and link that header hash by hash to a shipped checkpoint. Past the newest
checkpoint (467,712 in this release) they link at most 4,032 headers. `pyrxd verify` reports a
mark beyond that as `CONFIRMED`, with the reason, and the pages show it as the server's word.
Newer checkpoints come with newer pyrxd releases; the pages, which deploy from `main`, pick them
up when the table there is refreshed.

**Testing: the RXD↔USDC/USDT lifecycle end-to-end suite passes again and runs nightly (#824).**

**Behaviour changes.** Each of these can change what a script, config or integration sees. The
entry named in brackets has the detail.

- `pyrxd-watchtower` refuses to start with fewer RXD sources of distinct operators than
  `--rxd-quorum`, and exits 1. `--accept-single-source` starts it anyway, but no longer arms the
  autonomous refund on single-source reads; that needs the new `--auto-refund-on-single-source`
  [Changed].
- Sources are counted by registered domain, or by an operator pyrxd knows, not by host (an
  operator declared in config also counts for HashMark form 2). Every loopback spelling is one
  source. Quorums refuse two sources of one operator with
  `ValidationError`, and input that names no host is refused. `endpoint_host` and
  `count_distinct_hosts` are removed [Changed (breaking)].
- `MultiSourceEthRpc`, `MultiSourceBtcDataSource`, `MultiSourceBtcFundingReader` and
  `MultiSourceRxdChainSource` refuse a client object that carries no `source_key`
  (`pyrxd.network.source_identity.source_key_of`); custom clients must set one [Changed (breaking)].
- The swap taker gate refuses a Radiant leg tagged `tb`, `signet`, `rltc` or `tltc`: pyrxd has no
  Radiant chain parameters to prove funding there. Use a regtest (`bcrt`) or mainnet leg. Any
  other non-empty tag is treated as mainnet [Changed].
- An injected ETH/ERC-20 HTLC artifact must carry `immutableReferences` and `immutable_names`, or
  the leg is refused at construction [Changed (breaking)].
- The mainnet swap runner scripts take `--rxd-ssh-host` and `--rxd-container` with no default,
  and need `--rxd-block-interval-fast-s`; an NFT or FT swap needs `--value-at-risk-photons`
  [Changed; Fixed, "The mainnet swap runners"].
- `SwapCoordinator` refuses to construct a negotiated value-bearing swap without
  `MarginPolicy.rxd_block_interval_fast_s`; in any role but `MAKER`, without a value at stake; and
  for an ETH or ERC-20 counter leg, without `now_unix_s`. A Radiant leg must serve
  `maker_funding_evidence`. The third value `taker_verify_asset_funding` returns is now the
  elapsed-depth upper bound [Changed; Fixed, "The mainnet swap runners"].
- `swap status` has new situations `COVENANT_UNIDENTIFIED`, `COUNTER_LEG_REFUND_UNCONFIRMED`,
  `BOTH_SPENT_OUTCOME_UNKNOWN`, `MAKER_REFUNDED_AND_CLAIMED` and `TAKER_CLAIMED_AND_REFUNDED`. The
  ETH counter leg has no `LOCKED` or `SPENT_NO_PREIMAGE` state; it reports `UNKNOWN` and
  `REFUND_REPORTED_UNCONFIRMED` instead. `--json` gains `chain.covenant_spend`, and
  `chain.blocks_to_refund` is now `t_rxd - depth` [Fixed].
- `swap recover-preimage` exits 2 for an inconclusive read: an empty ETH log set, or one RPC's
  report of a refund. It, `build-claim` and `build-refund` exit 2, not 4, for an aiohttp error, a
  timeout or a reply that is not JSON [Security; Fixed].
- `pyrxd verify` reports `checks.block.state` as `VERIFIED`, not `CONFIRMED`, when the mark's block
  verifies, and exits 2 when the server's own proof contradicts the height it reported.
  `mark_anchor` gains `blockhash`, `verified_confirmations` and `block_verification` [Changed].
- Endpoint labels in `--json` output are `scheme://host:port`: `verify --wave-name`'s source
  fields and `setup --json`'s `electrumx_url` [Security].
- An empty entry in an `electrumx_servers` list is a config error, and a refused configuration
  exits 1 as `error: invalid configuration`, not 4 [Changed; Fixed].
- Constructing `GravityTrade` emits a `DeprecationWarning` [Deprecated].
- `scripts/swap_run_verify.py` exits 3 with `INVALID: <reason>` on a malformed manifest [Changed].

### Security

- **ETH/ERC-20 HTLC: the counterparty runtime check is now slot-exact, closing a fund-theft path
  proven on a local Anvil chain. Affects v0.6.0 through v0.25.1; upgrade before running an ETH or
  ERC-20 swap.** The affected surface is a MAKER verifying a counterparty-deployed ETH or ERC-20
  HTLC (`EthHtlcContractLeg.verify_funded`, and `Erc20HtlcLeg.verify_funded`, which inherits it,
  since that leg shipped in v0.21.0). The masked compare arrived with #155, was first released in
  v0.6.0, and is in every release through v0.25.1. It compared the deployed runtime to the
  committed artifact with a *value-masked* compare that wildcarded every committed-zero byte — a
  superset of the immutable slots. Solidity splices each `immutable` into 2–3 SEPARATE runtime
  offsets; a getter reads one copy while `claim()`/`refund()` read another. So a hostile TAKER
  (who deploys the ETH side first) could deploy a runtime whose `claimant` getter-copy held the
  negotiated maker (passing every `verify_funded` getter bind) while the `claim()`-copy held an
  attacker address. `verify_funded` passed, the maker revealed the preimage, and `claim(p)` sent
  the entire funded balance to the attacker — who then also held `p` to take the RXD leg. The prior
  docstring's "Not exploitable in the current self-deploy wiring" was wrong for the taker-deploys
  role. The fix (`_expected_runtime`) rebuilds the expected runtime by substituting each negotiated
  immutable into EVERY `immutableReferences` offset and requires EXACT byte equality — no byte is
  wildcarded, so a forged immutable copy or any modified logic byte is rejected. The token leg
  extends it to its `token`/`amount` immutables.
- **The slot-exact runtime fix above now has a per-PR regression test.** Until now only the
  nightly Anvil job could catch a revert of it: with the compare deleted, the default suite stayed
  green (19103 passed, measured by the 2026-09-30 review panel). The offline tests that described
  themselves as its regression compared two byte strings they had built themselves, and their
  docstrings now say so. `tests/test_eth_verify_funded_real_runtime.py` runs the real
  `verify_funded`, for both legs, over the committed artifacts' runtimes. It forges every copy of
  every immutable in turn, plus a logic byte, and nothing on the leg is stubbed.
- **ETH/ERC-20 HTLC: a counterparty contract that is already SETTLED is refused.** The exact
  runtime compare covers the contract's code, not its storage, so `verify_funded` accepted a
  contract with the exact code and full balance whose `settled` flag (storage slot 0) was already
  set. Such a contract cannot pay out: `claim()` and `refund()` both revert `AlreadySettled`.
  `verify_funded` now reads slot `SETTLED_SLOT` at the same pinned block as its other reads and
  refuses a non-zero word. `claim` re-reads it at the tip before building the transaction and
  raises `PreRevealExpired` if it is set (a `PreRevealAbort`, so the preimage is kept, but not
  retryable: the flag is never cleared), so nothing is sent, on the private path too. The slot is
  derived per PR from the vendored runtimes' bytecode, and the nightly Anvil job checks it by
  execution.
- **A keyed `--eth-rpc-url` no longer leaks into error text, watchtower pages or logs.**
  aiohttp's error for a 429 or 5xx quotes the full request URL, so a key in the URL path
  (`https://host/v3/<KEY>`) went through `EthRpc`'s `NetworkError` into the watchtower's
  CRITICAL page, its webhook and its `logger.exception` traceback. #819 redacted the watchtower's
  startup line and `MultiSourceEthRpc`'s quorum errors, but not this path. The fix:
  - `EthRpc` now uses a provider that redacts transport failures. An exception whose chain quotes
    a secret is replaced by a redacted `NetworkError` with the chain cut; other exceptions are
    re-raised unchanged.
  - The same provider redacts what a server wrote into a response before web3 sees it, so an
    endpoint that echoes the request path in an error body, a protocol member or a malformed
    response does not put the key into `Web3RPCError` or `BadResponseFormat`. An honest response
    is returned byte-identical: in a well-formed single response (exactly one of `result` and
    `error`), `result` is never rewritten, nor are `jsonrpc`, `id` and an error's `code` when they
    have the shape an honest server sends (`"2.0"`; an int or a digit string; an int), nor any key;
    other string values are scrubbed. Any other shape is scrubbed in full, since web3 rejects it
    anyway. (An earlier cut on this branch rewrote protocol members and keys unconditionally, and
    an ordinary query such as `?v=2` or `?x=message` then broke every honest response; a test now
    holds each such URL shape to a plain provider's results.) Known limitations, both cosmetic and
    fail-safe: the redactor treats each query value as a secret token, so with a short one
    (`?v=2`) a matching token in an error's free text is also replaced; and with `?k=0x`, a bare
    revert's `0x` data is replaced, so it surfaces as a different contract error (still a
    contract error, never a transport one).
  - Both apply to every request the provider sends, including contract reads that go through
    `rpc.w3` directly.
  - Every `EthRpc` error is built through one redacting helper.

  The provider's own log lines are redacted too. These include the INFO-level "Successfully
  disconnected from: <url>" written on `close()`. Not covered: web3's HTTP session manager logs the
  URI at DEBUG level, and the watchtower runs at INFO.
- **`--debug` tracebacks no longer print an endpoint's credentials.** `CliError.show` printed
  the wrapped library exception's traceback as written, and aiohttp's quotes the request URL — so
  `pyrxd --debug swap recover-preimage --eth-rpc-url <keyed>` printed the key on a 401 whose
  response repeats the path, or after a redirect. Every command's `--debug` traceback now goes
  through the whole-token redactor, with the URLs on the command line, in `PYRXD_*` variables and
  in the config file loaded by that invocation (replaced, not accumulated, on each `cli()` call).
- **An ETH leg refuses to sign for a chain other than the one its rpc is pinned to.**
  `assert_chain` checks the endpoint against the rpc's own `expected_chain_id`, but nothing checked
  the leg's `chain_id` against that id, so a leg and an rpc built with different ids could sign for
  one chain and send to another. `_sign_tx`, which every
  leg transaction is signed in, now refuses that pairing before signing. `EthRpc` and
  `MultiSourceEthRpc` expose `expected_chain_id`, and a `MultiSourceEthRpc` whose sources are
  pinned to different chains is refused at construction. The shipped scripts always passed the
  same id to both, so only direct library callers were exposed.
- **`swap status` and `swap recover-preimage` printed the operator's keyed endpoint URL.** An HTTP
  error (401, 429, 5xx) from `--eth-rpc-url` or `--btc-api-url` was rendered with `{exc}`, and
  aiohttp's `ClientResponseError` quotes the full URL, so an API key in its path or query appeared
  in `status`'s counter-leg row, in `status --json`, and in `recover-preimage`'s error. There it was
  worse: `ClientResponseError` is not an `OSError`, so it escaped as "unexpected failure", exit 4,
  with the URL as the printed cause. Present since the counter-leg read was added in 0.14.0. A
  transport exception from a counter-leg read is now rendered by `describe_network_error`: the
  exception type, its HTTP status, and the endpoint's host, never the URL; a library exception's
  own text is dropped. pyrxd's own error text (which can wrap an RPC error body echoing the key)
  is printed through `redact_endpoint_secrets`, which removes the credential-bearing parts of each
  endpoint URL the command used (the rule, and its limit, are in the next entry). `recover-preimage`, `build-claim` and `build-refund` now map an
  aiohttp error, a timeout, or a 200 whose body is not JSON to a clean exit 2 instead of
  "unexpected failure", exit 4. The ElectrumX error paths in `swap status --check-chain`,
  `build-claim`, `build-refund` and the reserve/post/take/cancel/refund orderbook commands scrub
  every configured ElectrumX URL; `swap orders`, which reads through `--node-rpc`, scrubs that URL.
- **Endpoint credentials were printed outside the swap commands too.** The ElectrumX failover client
  logged `<call> failed on <URL>` to stderr for every failed read, with the URL's user name,
  password, path and query; more than twenty other places — mostly `fix: check that <URL> is
  reachable` hints in the glyph, wallet, query, hashmark and setup commands — and the TLS-pin
  errors did the same; and the `swap orders` node-RPC transport wrapped failures as the aiohttp
  exception's repr, which quotes the full request URL (a redirect loop printed the API key), and
  passed a node error body that echoed the request path through verbatim. Every one of those now
  names the endpoint as `scheme://host:port` (`pyrxd.network.redaction.redacted_url`), and the
  node-RPC transport scrubs a node's error text of its URL. So do the config-file errors for an
  endpoint declared with a bad or a second operator, `Endpoint`'s "insecure endpoint" and
  missing-scheme refusals (the latter printed the text before the first `:`, which for a URL
  missing its scheme is the user name), and the watchtower's startup and source-grouping log lines
  (`--rxd-electrumx-url`, `--mempool-base-url`, `--eth-rpc-url`); the "names no host" refusal,
  which has no host to name, prints the URL with its credential parts removed. `setup --json`
  reports `electrumx_url` as `scheme://host:port`.

  `verify --wave-name` and `glyph inspect --wave-name` labelled every source in the name-at-mark
  verdict by its full endpoint URL, so `--json` printed the URL's credentials in `binding_source`,
  `anchor_source`, `chain.discovery_source` and `tip_source`, `heights.by_source[].source` and
  `heights.agreed_by`, the anchor's `source` and `block_verification.source`, and every reason
  that quotes them; plain `verify` did the same in its anchor, and its "`<endpoint>` answered, but
  …" hint. These are now `scheme://host:port` too. The labels stay full URLs inside the verdict,
  where the source-identity rules compare them, and are redacted where they become output
  (`pyrxd.network.redaction.redact_endpoints_in`), so those `--json` values change shape (a
  trailing `/` or a path is no longer part of them).

  `redact_endpoint_secrets`, for text pyrxd did not write, matched exact strings of six or more
  characters, so it missed a short password, a key a server re-encoded (`~` as `%7E`) or
  upper-cased, and a fragment. It now derives each URL's user name, password, query values and
  fragment (always removed, at any length) and the path segments that look like a credential (16
  or more characters, 8 or more mixing letters and digits, or anything but a trivially common
  token after a `/key/`, `/token/` or `/v3/`-style marker), and matches them case-insensitively,
  percent-encoded, and as whole tokens only, so a value that merely occurs inside a txid, a
  hostname or a word, and a plain path word such as `testnet` or a block height, is left alone.
  The limit that follows from that: a key carried as a short, letters-only path segment that does
  not follow such a marker is treated as a word, and is not removed from text a server echoes
  back. `redacted_url`, used wherever pyrxd itself names an endpoint, never prints the path. The
  exit-4 "unexpected failure" path scrubs every URL on the command line.
- **The swap taker no longer locks its counter leg on one server's word that the maker's covenant
  exists.** `SwapCoordinator.taker_verify_asset_funding` read the covenant's script, value and depth
  from a single ElectrumX `listunspent` and verbose `confirmations`, with no merkle proof and no
  header: a server that invented the covenant got the real coordinator to lock the taker's BTC
  against an output on no chain. It now PROVES the funding (`pyrxd.gravity.funding_spv`), on every
  path that calls a counter leg's `fund` — `pre_btc_lock_check` step 5 and the re-run inside
  `taker_funds_btc`, on the BTC and the ETH/ERC-20 branch, and `resume_interrupted_fund` through
  `taker_funds_btc`. Anything short of a verified inclusion at the required depth refuses the lock.
  What is now enforced:
  - the covenant script and value are read from the funding transaction's own raw bytes, which
    must hash to its txid — no longer from `listunspent`;
  - the transaction's merkle branch must lead to the header served for its height, at the depth
    the block's coinbase branch pins, and that header must link hash by hash to a checkpoint pyrxd
    ships, through headers that each meet their own proof-of-work target and 1/16 of the newest
    checkpoint's work (`verify_mark_block`, the verifier `pyrxd verify` runs);
  - on mainnet the proved depth must reach `k = max(6, burial, ceil(2 × value ÷ C))`. `C` is the
    photon cost of one forged confirmation: the block subsidy at the funding height (Radiant
    Core's `GetBlockSubsidy` and `nSubsidyHalvingInterval`, vendored and re-derived by a test) ×
    the floor work ÷ the most work of any header checked, in the last checkpoint interval, or in
    the 144 headers each configured source serves ending at the tip height it reports (one
    header-range read per operator, concurrent). A run counts only when each header meets its own
    proof-of-work target and links to the one before, its last header is at that reported tip, and it
    links to a header the gate verified, so it is on the proof's chain: real historical headers,
    free to replay and far harder than recent ones on mainnet, are ignored. Those tip headers can
    only raise `C`'s denominator: a source that serves none, easier ones, or ones that do not count
    leaves `C` where the proof's own headers put it, and the result's `bound_note` says which sources
    raised it, which did not, and which were ignored and why.
    `burial` is the swap's existing reorg burial, value-scaled; the value is the swap's own
    assessment (`value_at_risk_photons`, `radiant_amount` for an RXD swap, the stablecoin floor).
    With no value to size `k` from, the lock is refused. Regtest runs the same proof against its
    genesis, with no value term. A refusal names `k`, the value, `C` and what was proved;
  - the chain is chosen from BOTH legs: a Radiant leg tagged for a test network (or untagged)
    beside a counter leg that moves real value is refused, never proved against regtest. A BTC leg
    moves value by its tag; an EVM leg by the chain id it signs for (`EthLeg.chain_id`, new), unless
    that is a known testnet or a local development chain (31337);
  - a swap whose `t_rxd` cannot hold the bound the gate will judge is refused BEFORE ANYONE
    LOCKS: when its `SwapCoordinator` is built for a NEGOTIATED record, and again at
    `pre_btc_lock_check` step 3b, before the chain is read. `funding_spv.early_elapsed_blocks_upper`
    models step 6's bound to be at least what step 6 computes on an honest chain: `C` at its lowest
    (`funding_spv.forged_confirmation_cost_floor_photons`: the shipped last interval's hardest
    header times `early_work_margin`, and the lowest subsidy the walk cap allows), the largest `k`
    and value term that follow, blocks at the nominal spacing, and the newest header up to
    `early_slack_s` old. What it does not cover is stated on that function (a header served above
    the newest checkpoint harder than the margin allows, which a test pins); steps 6 and 7 on the
    proved bound stay authoritative;
  - the gate links at most 20,160 headers above the newest checkpoint (the pages and
    `pyrxd verify` keep 4,032); past that it refuses and says to upgrade pyrxd or use your own node;
  - steps 6 and 7 (the `t_rxd` floor and the timelock ordering) now use an UPPER bound on the
    blocks since funding: `max(proved, (R - H + 1) + blocks_upper(E), reported)`. `R` is the
    reference header, `max(1, value term)` deep below the newest header served, so changing any
    header of its window costs as much as the value term of `k` already demands of the depth (on
    regtest it is the newest header). `E = now - MTP(R)`, the median time past at `R` — the median
    of the 11 header timestamps ending there, as Radiant Core computes it (`chain.h`, now vendored
    at the pinned tag and re-read by a test) — over headers the gate has verified. `blocks_upper(E)`
    is a statistical upper bound: the smallest `n` with `P(Poisson(λ·E) > n) <= ε`, at `λ` =
    `surge_factor` over the nominal 300 s spacing and a confidence `ε = clamp(1 RXD ÷ value, 1e-12,
    1e-3)` scaled by the value (`funding_spv.poisson_upper_quantile`, never below the exact
    quantile). `reported` is the largest depth any configured source reports, grouped by operator
    (`RadiantChainIO(..., depth_sources=...)`); it can only raise the bound. The result says which
    term set it. A mainnet swap therefore needs `now_unix_s` on this path too;
    `scripts/dust_swap_run.py` passes it. On mainnet a local clock behind the chain's median time is
    refused with "the local clock appears to be behind the chain", rather than counted as no elapsed
    time: `now` more than 300 s (`LOCAL_CLOCK_BEHIND_MEDIAN_TOLERANCE_S`, one nominal spacing) before
    the median time past of the newest verified headers. Within that tolerance a `now` before
    `MTP(R)` gives `E = 0` and `bound_note` says so. The `now` the gate
    judges is taken AFTER its reads:
    `now_unix_s` advanced by the monotonic time elapsed since it was sampled (from the entry of
    `taker_funds_btc`, `pre_btc_lock_check` or `taker_verify_asset_funding`, or the new
    `now_sampled_monotonic`), rounded up, so a slow read makes `E` larger, never smaller. The
    lock-time re-run inside `taker_funds_btc` is judged by steps 6 and 7 on ITS OWN bound, at a
    `now` taken after its reads, and refuses the lock when they fail: the re-run reads the chain
    later than the gate, so its bound can be larger;
  - above dust, two independent operators must report the funding transaction's depth (a
    server's word, not a proof): on a value-bearing network, when the value at stake exceeds
    `ElapsedBoundPolicy.dust_threshold_photons` (1,000 RXD by default), the gate refuses the lock
    unless at least two operator groups (`source_key`; the user's own node is its own group) report
    confirmations for the funding transaction itself — their verbose reply for its txid, which must
    name that txid in its own `txid` field — and the refusal names how many answered and which. An operator that answers only its tip height (its
    verbose read of the txid failed, as it does for a transaction the server does not know) is not
    counted; its `tip - H + 1` can still raise the elapsed-depth bound, and the refusal and the
    result's `bound_note` say it gave only a tip height (`RadiantChainIO.depth_reports`,
    `MakerFundingEvidence.funding_tx_depths`, both new). A source that cannot say which operator
    runs it is not counted. The coordinator refuses at construction, before anyone locks, a Radiant leg
    configured to ask fewer than two operators for such a swap, naming them. At or below dust one
    operator suffices and the result says so. pyrxd's shipped mainnet endpoints are two operators;
    the node-over-ssh scripts ask the node and those endpoints.
    `ElapsedBoundPolicy.accept_single_operator_up_to_photons` (default `None`) is an explicit user
    override of that threshold, in photons; every script that builds a mainnet coordinator sets it
    with `--accept-single-operator-up-to RXD`, and nothing sets it from the environment. It may
    raise or lower the threshold and has no cap. When it raises it, the gate logs a WARNING naming
    the value; whenever it is set, the gate's result (`single_operator_override`, `bound_note`) and
    the durable swap record (`SwapRecord.single_operator_override`, written only when set) say
    "single-operator depth accepted up to X RXD by user override (default Y RXD)". The two-operator
    refusals, at construction and at step 5, name the override and what it gives up: the funding's
    depth then rests on that one operator's report.

  What remains the server's word: that the covenant output is still UNSPENT (SPV cannot show a
  non-spend; the `listunspent` read that locates it is kept for that). The elapsed-depth bound is a
  statistical upper bound, at the confidence and block rate above, not a proof. Neither the
  most-work chain nor each header's nBits is checked; the checkpoint table is only as good as its
  sources. `GravityTrade` is not gated.
- **Every source count keys on ONE host identity, so one server can no longer corroborate
  itself.** Each quorum had its own idea of "a different source", and the cheap ones counted
  spellings. The watchtower's RXD quorum folded only case and a trailing slash, so `wss://h`,
  `wss://h:443`, `wss://h/x` and `wss://h.` were four sources: one server behind two URLs gave
  `corroborated=True`, and its "not locked" answer became a corroborated absence that can permit
  an autonomous refund. `MultiSourceEthRpc([r, r])` was accepted as a 2-of-2 quorum, and
  `scripts/eth_swap_run.py` counted one URL typed three times as the "THREE" endpoints a
  real-value token leg requires. The Esplora host helper (`endpoint_host`) only lower-cased, so
  `mempool.space` and `mempool.space.`, or `127.0.0.1` and `2130706433`, were two hosts.
  `MultiSourceBtcDataSource` checked no host at all, and `MultiSourceBtcFundingReader` checked
  host diversity only in `from_endpoints`, then built one voting reader per URL, so
  `[h/a, h/b, g]` at quorum 2 let host `h` agree with itself. HashMark §7.6 form 2's public
  `judge_name_at_mark` and `walk_mutable_chain` compared raw labels, so only the CLI, which picked
  a second host itself, was protected. Every one of these now counts through
  `pyrxd.network.source_identity.source_key`, the canonical host (`Endpoint.source` already used
  that logic), and the judge and the walker compare by host inside themselves. An unbracketed IPv6
  literal, as an ssh destination is written (`--ssh-host 2001:db8::1`), is read as that address:
  parsed as a URL it was host `2001`, i.e. `0.0.7.209`, so the node over ssh and
  `wss://[2001:db8::1]:50022` on the same machine were two sources, and any two bare IPv6 hosts
  were one. Several URLs on one host remain a failover list for ONE source: the watchtower hands
  them to one `ElectrumXClient`, which races them, and logs a warning that they are one source
  (and that corroboration is off, when that leaves one); `MultiSourceBtcFundingReader.from_endpoints`
  wraps them in one failover reader (`SameSourceFailover`; see below).

### Changed (breaking)

- **Sources are counted by OPERATOR, as declared, or by registered domain — not by host.** The key
  every quorum counts through (`pyrxd.network.source_identity.source_key`) is now an operator
  group: an operator declared for that URL (`operator = "…"`, below — it reaches HashMark form 2
  only), else an operator pyrxd ships
  knowledge of (`pyrxd.network.registry.KNOWN_OPERATORS`: radiant4people.com, radiantcore.org and
  bladenet.online, three different operators per the Radiant maintainer's statement of
  2026-09-29), else the host's REGISTERED DOMAIN (eTLD+1, by the Public Suffix List, vendored at
  `src/pyrxd/network/data/` and sha256-pinned), else, for an IP address, that address. So
  `x.example.com` and `y.example.com` are ONE source while `a.co.uk` and `b.co.uk` stay two. Every
  loopback spelling (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`) is ONE source, `localhost`:
  `ws://localhost:50022` and `ws://127.0.0.1:50022` gave the watchtower `corroborated=True` from
  one local node. This
  is breaking for any list whose endpoints share a registered domain: the watchtower's RXD quorum,
  the BTC Esplora quorums, the ETH RPC quorum, `scripts/eth_swap_run.py`'s endpoint gate,
  `scripts/swap_run_verify.py`'s cross-check and HashMark §7.6 form 2 now count them once, and the
  quorums that refused one host twice now refuse one operator twice (`ValidationError` "the same
  source"). The watchtower still accepts such URLs as one failover source and warns that
  corroboration is off when that leaves one. For its own defaults, whose two radiant4people
  servers are one failover source by design beside radiantcore, the grouping is logged at INFO,
  so the WARNING fires only for a list the operator supplied. `SameHostFailover` (unreleased) is renamed
  `SameSourceFailover`, and its members may be several hosts of one operator.
- **Input that names no host is refused.** `source_key` raised nothing for `[bad`, `wss://[::1`,
  `[::1]x` or `wss://` and made each its own key, so a typo counted as a source. They now raise
  `ValidationError`, and so does `Endpoint(...)` at construction; so does brackets around anything
  that is not an IPv6 address. No shipped default is affected.
- **Quorums refuse two sources on one host, and every source must name its host.**
  `MultiSourceRxdChainSource`, `MultiSourceBtcDataSource`, `MultiSourceBtcFundingReader` and
  `MultiSourceEthRpc` raise `ValidationError` when two sources share a host, and when a source
  carries no `source_key` built by `pyrxd.network.source_identity.source_key`. Every shipped
  reader derives one from its own URL: `EthRpc`, `ElectrumXClient` (when all its URLs are one
  host), `ElectrumRxdChainSource`, `SshTrRxdReader`, `MempoolSpaceSource`, `BlockstreamSource`,
  `BitcoinCoreRpcSource`, `MempoolSpaceFundingReader`, and `BitcoinCoreFundingReader` when its
  `rpc` is a bound method of a client that has one. A custom source sets
  `source_key = source_key(<its URL>)`. `pyrxd.network.bitcoin.endpoint_host` and
  `count_distinct_hosts` are removed: they were the Esplora quorum's second identity, and nothing
  shipped calls them now. Use `source_key` and `group_by_source` from
  `pyrxd.network.source_identity`, which refuse a blank URL rather than counting it as a host.
  `scripts/eth_swap_run.py` refuses an `--eth-rpc-url` list that names one host twice, and its
  three-endpoint gate counts distinct hosts.
- **The injected ETH/ERC-20 HTLC artifact must now carry `immutableReferences` and
  `immutable_names`, and a leg built from one that does not is refused at CONSTRUCTION.** The exact
  compare cannot be built without them. Checking only inside `verify_funded` let a leg deploy and
  fund its own contract first (native `fund` sends the value with the deploy), leaving the ETH
  locked until the refund timeout. An empty map, an unnamed reference id, a name for an id the
  build does not have, or a slot outside the runtime is refused the same way. A plain Foundry
  build output does not qualify; `load_artifact`'s docstring says how to produce one that does.
  Regression cover: an Anvil forged-copy test for each of `EthHtlc` and the real `Erc20Htlc` (the
  latter forging every copy of every immutable in turn), an Anvil test that checks each
  `immutable_names` entry by executing its getter, a default-suite test that derives the same map
  from the bytecode without reading it, and construction-refusal tests with their honest paths.

### Added

- **`pyrxd.glyph.mark_block.verify_mark_block`, which checks the block a HashMark is in.**
  `pyrxd verify` calls it, and so do the `/verify/` and `/inspect/` pages (see Changed below). The verifier checks that
  the transaction's merkle branch leads to the merkle root of the header served for its height,
  and that the branch is as deep as the block's tree, which the coinbase's own branch (checked
  against the same root) states. Radiant allows 64-byte transactions, so without that pin a
  branch one level too deep could prove a transaction the block does not contain. It then links
  that header, hash by hash (Radiant's double SHA-512/256), to a checkpoint that pyrxd ships.
  - **At or below the newest checkpoint**, the header must link to the next checkpoint above
    it. The height then rests on that checkpoint, not on the server.
  - **Above the newest checkpoint**, it links through at most 4,032 headers. Each must meet the
    target its own nBits states and carry at least 1/16 of the checkpoint's work. It does not
    check that these headers are on the most-work chain, or that each nBits is what Radiant's
    difficulty rules require. A lying server can reuse the real headers below the claimed
    height and mine only the headers checked from that height up, so what this level costs a
    liar is set by `min_confirmations` and the floor, not by the distance from the checkpoint.
  - It returns `VERIFIED`, `NOT VERIFIED` or `CONTRADICTED`, each with a reason. It never raises
    on server data.

  The checkpoints are in `pyrxd.spv.radiant_checkpoints`: one every 2016 blocks from genesis,
  generated by `scripts/refresh_radiant_checkpoints.py`. Three public ElectrumX servers of two
  operators (`electrumx.radiant4people.com`, `electrumx2.radiant4people.com` and
  `electrumx.radiantcore.org`) served every checkpoint header, and they agreed on all 233 (blocks
  0 to 467,712). The maintainer's Radiant Core node was a fourth required source (`getblockhash`,
  read-only, 2026-09-30) and agreed on all 233 too; the script refuses to write if any source
  disagrees. The Radiant header proof-of-work check is
  in `pyrxd.spv.radiant`, beside the Bitcoin one, which is unchanged.
  `ElectrumXClient.get_transaction_merkle_branch` returns a transaction's validated merkle branch.
- **A scheduled `Checkpoint freshness` workflow** (daily, 06:41 UTC; read-only, no secrets) reads
  the mainnet tip from pyrxd's shipped public ElectrumX servers and fails when fewer than 864
  blocks (three days) remain before the 4,032-header horizon past the newest shipped checkpoint,
  beyond which `pyrxd verify` and the pages stop verifying new marks. The check is
  `scripts/check_checkpoint_freshness.py`; its failure message names the refresh command,
  `scripts/refresh_radiant_checkpoints.py --write --node-cli …`. A run where no server answered
  also fails, as a broken check. The release runbook now refreshes the checkpoints with the
  maintainer's node right before each release. The refresh's default `--min-depth` drops from 1,000
  to 288 (one day; Radiant Core's default `-maxreorgdepth` is 69), and it refuses one above 865, so a
  refresh always turns the job green for at least a day: the newest checkpoint then sits 288 to 2,303 blocks below the
  tip, against the job's red line at 3,168.
- **`ElectrumXClient.get_block_headers(start, count)` and
  `ElectrumXClient.get_transaction_id_from_pos(height, pos)`**, also forwarded by
  `FailoverElectrumXClient`. The first returns up to 2016 consecutive 80-byte headers
  (`blockchain.block.headers`) and refuses a reply whose echoed count is larger than asked or
  whose hex is not exactly that many headers; fewer headers than asked (a range past the
  server's tip) is returned as it is. The second returns a txid and its merkle branch
  (`blockchain.transaction.id_from_pos`, with the branch), shape-checked. Neither checks what the
  data says; `verify_mark_block` does.
- **Declare who runs an ElectrumX server: `operator = "…"`.** An entry of `electrumx_servers` (or
  `electrumx`), top-level or under `[networks.<name>]`, may be `{ url = "wss://...", operator =
  "acme" }`. The declaration overrides the registered-domain grouping for THAT endpoint
  (`Endpoint.source`) and for HashMark §7.6 form 2's judge and walker, which the CLI hands the
  config's declarations explicitly (`Config.declared_operators()`); so two domains declared as one
  operator count once and two hosts of one domain declared as two operators count twice. Nothing
  else sees it: there is no process-wide registry, so the watchtower, BTC and ETH quorums, another
  profile, and a later load without the declaration all group by domain. Library callers pass
  declarations the same way, as `operators=` to `NetworkProfile.build`, `judge_name_at_mark`,
  `walk_mutable_chain` and `source_keys`. Refused when the list is read — at `load()` for the
  top-level list, and when `for_network()` selects a `[networks.<name>]` list: an id that is not
  1-64 lower-case letters, digits, `.` or `-`; unknown keys in the table; one host counted as two
  sources (two operators on its URLs, or an operator on one and not another); a declared host next
  to an UNDECLARED host of the same registered domain (or shipped operator, IP address or loopback)
  — a declaration may merge sources, and may split a group only when every host of it in the list
  is declared; and a declaration that contradicts a shipped operator. A profile, form 2's judge
  and walker, and a quorum of client objects refuse the two set-level cases too
  (`require_one_key_per_host`), so a library caller handing them such a map directly is refused
  rather than counted. pyrxd believes the declaration; it is only as good as
  what is written. Documented in `pyrxd.cli.config` and `docs/how-to/troubleshoot-common-errors.md`
  (7c).
- **`wss://electrumx2.radiant4people.com:50022/` is a shipped mainnet default, for failover.** It is
  radiant4people's second server, so it is ONE source with `electrumx.radiant4people.com` and never
  a second vote; it comes last so form 2's endpoint pair reaches radiantcore first. Each shipped
  endpoint now carries its operator (`registry.SHIPPED_ENDPOINTS`; `DEFAULT_ENDPOINTS` is derived
  from it, and the watchtower's `DEFAULT_RXD_ELECTRUMX` is `DEFAULT_ENDPOINTS["mainnet"]`). Probed
  2026-09-29 from one vantage point: radiantcore and both radiant4people servers served the mainnet
  genesis at tip 468,606. Photonic's other three mainnet servers (bladenet: `radiant2`, `radiantus`
  and `radiant4.bladenet.online:50022`, Radiant-Core/Photonic-Wallet @ `becf41a`) are not shipped:
  none answered that day (timeouts, no route, and a failed TLS handshake on radiant2 :443).

### Changed

- **`pyrxd-watchtower` refuses to start with fewer RXD sources than `--rxd-quorum`, whatever the
  shortfall.** One effective source (one `--rxd-electrumx-url`, several URLs of one operator, or
  `--rxd-backend ssh-tr` alone) against the default `--rxd-quorum 2` used to start silently
  single-source, while two sources against `--rxd-quorum 3` refused. Now both refuse, naming the
  sources found. `--accept-single-source` starts anyway with a WARNING naming them, the quorum
  clamped to their count (two operators stay a corroborated 2-of-2); `--rxd-quorum 1` asks for
  single-source operation outright. The shipped defaults (two operators) start as before. **A
  watchtower started with a single RXD source and no flag now exits 1**; the runbook example, which
  used one URL, names two operators.
- **`pyrxd-watchtower --accept-single-source` no longer arms the autonomous refund on single-source
  reads; that is the new `--auto-refund-on-single-source`.** The flag that gets a tower past the
  below-quorum startup refusal was also handed to the refund executor, where it lifted the
  low-corroboration hard-stop, so following the refusal's suggestion armed autonomous refunds on
  one source's word. **An operator who relied on `--accept-single-source` for single-source
  autonomous refunds must add `--auto-refund-on-single-source`**; without it such a read pages
  instead of broadcasting. `scripts/watchtower_dust_run.py plan` prints both flags.
- **An empty or whitespace-only entry in an `electrumx_servers` list is a config error:**
  `empty endpoint in electrumx_servers at index N`, for a URL string or a `{ url = ... }` table, at
  load or when a `[networks.<name>]` list is selected. `electrumx_servers = [""]` used to resolve to
  the shipped default servers without a word, and `"  "` was kept as an endpoint. An empty list is
  still "not configured".
- **`scripts/swap_run_verify.py` exits 3 with `INVALID: <reason>` on a malformed manifest** (a bad
  field, an endpoint with no parseable host, a verifier endpoint a party also used, a manifest that
  is not a JSON object) instead of a traceback and exit 1. 3 is the code it already used for parties
  disagreeing on a cited txid; the exit codes are now in its docstring.
- **Mutation CI: the taker gate (`gravity/funding_spv`) is its own group, `fundingspv`, sharded in
  two, with its own test list.** It had joined `radiantleg`, and its test file had joined all four
  `covenants` lists, putting `radiantleg` at an ESTIMATED 317-379 minutes against the 330-minute job
  timeout. `radiantleg` (now `gravity/radiant_leg` alone) is sharded in two and keeps the gate's test
  file, which killed radiant_leg mutants nothing else in its list killed (4 of a 30-mutant sample);
  `covenants`, `htlccovenant` and `rswpcovenant` drop it: it runs no function of soulbound_covenant or
  swap/rswp/covenant and only import-time lines of gravity/covenant, and every htlc_covenant mutant it
  killed in a 40-mutant sample the rest of the list killed too. `coordinator` adds the gate's test
  file, last in its list: it killed swap_coordinator mutants nothing else in the list killed (1 of
  a 30-mutant sample of the gate's functions, 2 of 30 across the module). That makes `coordinator`
  an ESTIMATED ~237 minutes, so it is sharded in two, with a 60 s per-mutant timeout. Per-job
  minutes for the new sharded groups are ESTIMATED from local samples, not measured on the runner.
- **`verify_mark_block` and `plan_block_verification` take `max_headers_from_checkpoint`
  (default 4,032, unchanged) and `verify_mark_block` takes `pow_limit`** (default `None`,
  unchanged); `radiant_header_target`, `radiant_header_work` and `verify_radiant_header_pow` take
  `pow_limit` too. With a limit, nBits is decoded by Radiant Core's own compact rule and refused
  above it, which regtest's `0x207fffff` needs. The pages and `pyrxd verify` pass neither.
- **A Radiant leg must now serve `maker_funding_evidence`** for the taker gate (see Security);
  `RadiantCovenantLeg` does, through `RadiantChainIO.funding_evidence`, which needs a client with
  `get_transaction`, `get_transaction_merkle_branch`, `get_transaction_id_from_pos` and
  `get_block_headers`. `RadiantChainIO(client, proof_client=...)` fetches those from a second
  client; the node-over-ssh operator scripts pass pyrxd's shipped mainnet ElectrumX endpoints
  (`scripts/radiant_mainnet_chainio.py:mainnet_proof_client`). The third value
  `taker_verify_asset_funding` returns is now that elapsed-depth upper bound; what was proved is on
  `SwapCoordinator.last_maker_funding`.
- **A value-bearing swap needs `MarginPolicy.rxd_block_interval_fast_s`** (the measured p10
  Radiant inter-block interval) before anyone locks: `SwapCoordinator` refuses to CONSTRUCT a
  negotiated swap on a value-bearing Radiant network without it (every role), and
  `pre_btc_lock_check` step 3b refuses a policy that lost it. Time spans are converted into Radiant
  blocks by dividing by it, and without it that falls back to the nominal interval. Where it is read
  differs by corridor: for an ETH/ERC-20 counter leg, at fund time (the finalization reserve and the
  projection of where the maker's Radiant refund opens) and at claim time; for BTC, only at claim
  time (`assess_claim_finality`'s counter-leg reserve), since the BTC fund-time ordering check
  projects the refund at the nominal interval. The taker gate's own elapsed-depth bound does not
  read it (see Security). A coordinator that runs the taker gate
  (any role but `SwapRole.MAKER`) is also refused without a value at stake to size the required
  depth from. Every script that builds a coordinator on the mainnet node client takes
  `--rxd-block-interval-fast-s`, refuses at startup without it, and passes it into its policy:
  `scripts/dust_swap_run.py` and `scripts/dust_swap_resume.py` (their measured policy already
  required it), and `scripts/eth_swap_run.py --stage sepolia-dust` and
  `scripts/eth_swap_grief_run.py`, whose estimated policies did not carry it.
  `eth_swap_grief_run.py`'s default `--t-rxd-blocks 3` cannot hold the depth the gate requires and
  is refused at construction.
- **`CoordinatorConfig.funding_bound`** (`pyrxd.gravity.funding_spv.ElapsedBoundPolicy`) carries the
  taker gate's elapsed-depth bound policy: `surge_factor` 3.0 (the maintainer's decision; a backtest
  over every mainnet header from height 14,088, after the chain's launch, found the bound short of
  no block count at 3.0, and short near height 98,705 at 2.0), `loss_budget_photons` 1 RXD with
  `epsilon` clamped to 1e-12..1e-3, `dust_threshold_photons` 1,000 RXD (above it, two distinct
  operators must report the funding's depth; see Security), `accept_single_operator_up_to_photons`
  `None` (the user override of that threshold; see Security), and, for the negotiation-time check
  only, `early_slack_s` 3600 and `early_work_margin` 2.0. The maintainer signed off on 2026-09-30 on
  `surge_factor`, `loss_budget_photons` with its `epsilon` clamp, `early_slack_s`,
  `dust_threshold_photons` and the `accept_single_operator_up_to_photons` override;
  `early_work_margin` was not on that list.
- **The operator scripts no longer default to any one operator's node.**
  `scripts/radiant_mainnet_chainio.py:SshTrRadiantClient` and `scripts/_glyph_ref_http.py:SshTrHttpRefAdapter`
  take `ssh_host` (and the shim `container`) with no default, charset-checked as the watchtower's
  reader checks them. `dust_swap_run.py` (broadcast stages), `dust_swap_resume.py`,
  `eth_swap_run.py --stage sepolia-dust` (whose `--rxd-ssh-host` had a default) and
  `eth_swap_grief_run.py` take `--rxd-ssh-host` and `--rxd-container` and refuse at startup
  without them, naming the missing flag; `dmint_v2_mainnet_run.py` takes both as required flags.
- **`ElectrumXClient.source_keys`** lists every operator group among a client's URLs, and
  **`ElectrumXClient.per_source_clients()`** returns one new client per group. A client over
  several operators' URLs races them, so one reply from it cannot say which operator sent it;
  `RadiantChainIO` asks such a client once per operator for a funding's depth, on clients it closes
  afterwards. It asks its depth sources concurrently, each under `depth_timeout_s` (new, default
  20 s); a source that does not answer in time is dropped as a failing one is, so an unresponsive
  operator costs the call one timeout rather than one per source in turn. **`RadiantChainIO.configured_depth_operators()`** (and
  `RadiantCovenantLeg.configured_depth_operators()`) names the operator groups a configuration asks,
  derived from each source's `source_key`. The mainnet node client in
  `scripts/radiant_mainnet_chainio.py` now carries a `source_key` (its ssh destination), so the
  user's own node counts as its own operator.
- **`src/pyrxd/spv/radiant_checkpoints.py` ships the last checkpoint interval's work**:
  `LAST_INTERVAL_MAX_WORK` (and its height, `LAST_INTERVAL_MAX_WORK_HEIGHT`) and
  `NEWEST_CHECKPOINT_WORK`. `scripts/refresh_radiant_checkpoints.py` fetches every header of that
  interval from every source (the servers, and the node with `--node-cli`), refuses unless they are
  byte-identical and link between the two checkpoints, and records the numbers; `--check`
  re-verifies them. Regenerated 2026-09-30 with the maintainer's node: 465,696..467,712, the hardest
  header at 465,703 (3.02 times the newest checkpoint's work). Re-confirmed for this release on
  2026-10-02 (`--check`, then `--write`, at tip 469,235) by the same three servers and the node:
  every checkpoint and both work figures are unchanged, and only the provenance (date, tip and
  `--min-depth`) was rewritten.
- **`pyrxd verify` now verifies the mark's block, on by default.** It fetches the transaction's
  merkle branch, the block's coinbase branch and the header ranges `verify_mark_block` asks for,
  from one configured endpoint, and checks them with the raw transaction it already fetched.
  - When the block verifies, `checks.block.state` is **`VERIFIED`** (it was `CONFIRMED`), the
    reason names the checkpoint, and the human report prints the verifier's claim in place of
    the endpoint's-word caveat. **A JSON consumer comparing `checks.block.state == "CONFIRMED"`
    will now see `VERIFIED` for those marks.** Both states hold the verdict.
  - Under `VERIFIED` the depth is the one pyrxd proved, printed as "at least N confirmation(s)
    verified", with the endpoint's figure beside it, labelled, only when the two differ. The
    floor you set is judged against the proved depth, not the endpoint's number: a mark the
    endpoint reports below the floor, but proved at or past it, is `VERIFIED`, and its depth no
    longer fails the verdict (it was `PROVISIONAL`, exit 5). That holds for the `name` check
    too: with `--wave-name`, form 2's depth test reads the same proved depth, so the exit is 0
    unless another check fails.
  - When it does not verify (no checkpoints for the network, as on testnet and regtest; a block
    too far past the newest checkpoint; a server without the merkle method; a fetch that failed
    or came back malformed), the state stays `CONFIRMED` (or `PROVISIONAL`, below the floor),
    the height and depth are still the endpoint's word, and the reason says why verification
    did not complete. The verdict and exit code are unchanged. If the merkle branch was checked
    and passed but the height still did not verify, the caveat says so instead of "pyrxd checks
    no proof-of-work or merkle inclusion".
  - When the server's own proof contradicts the height it reported (a branch that does not lead
    to the header, a header that does not link), `pyrxd verify` exits 2, as it does when the
    height cannot be bound to a header, with the reason. It does not call the mark invalid. A
    block hash the endpoint named that is not the header its proof serves at that height is not,
    by itself, a contradiction: a chain reorganisation between the two replies produces one
    honestly. The header served is checked on its own; if it verifies, the result is `VERIFIED`
    for the block proved, with a note that the endpoint had named another.
  - `mark_anchor` in `--json` gains `blockhash` (the block the endpoint named, once the height
    is bound to its header; under `VERIFIED`, the block proved), `verified_confirmations` (the
    depth proved, under `VERIFIED`; otherwise null — `confirmations` stays the endpoint's
    figure) and `block_verification` (every field of the outcome, including `named_blockhash`,
    plus `source`, the endpoint asked for the proof). `header_bound` keeps its meaning — the
    endpoint's height was checked against the endpoint's own header — and that header is the
    block the endpoint named: `block_verification.named_blockhash` when it is set (the block
    proved is a different one, which is then `blockhash`), otherwise `blockhash`.
    `height_is_verified` is true only for a VERIFIED block. With `--wave-name`, `records[i].name_at_mark.anchor` is the same anchor,
    with the same verification: the block is verified once, in the name lookup, before the name
    judgement reads its depth, so a mark proved at or past the floor is not judged "too shallow"
    for the name on the endpoint's lower figure, and the name's detail says whose depth it used
    when the two differ. The name's chain-step heights are still the two endpoints' word.
    `glyph inspect --wave-name` carries the same three keys, with `verified_confirmations` and
    `block_verification` null: it does not verify, and its caveats are unchanged.
  - A mark whose block, plus the confirmations asked for, reaches more than 4,032 blocks past
    this pyrxd's newest checkpoint cannot be verified by it and reports `CONFIRMED` with that
    reason; newer checkpoints come with newer releases.
- **The `/verify/` and `/inspect/` pages verify the mark's block too** (#799, phase 3). The block
  is drawn first, as the server's word with its caveat; the page then fetches the merkle branch,
  the coinbase branch and the header ranges that `glue.verify_mark_block` asks for, and verifies
  them with the transaction it already fetched and hash-checked. The fetch order, the decision
  and every sentence come from the same Python the CLI uses
  (`pyrxd.glyph.mark_block.verify_with_fetched`, and the reply readers now in
  `pyrxd.spv.radiant`), so for the same server answers the page and `pyrxd verify
  --min-confirmations N`, where N is the depth the page aims for, give the same state, claim,
  reason and proved depth — except where the page's requiring only one confirmation matters. A
  header between the mark's block and N deep that was not served (the server's chain is
  shorter), that carries less work than the floor, or that does not link to the header below it
  when the two came in separate requests ends the page's proved depth below it, still
  `VERIFIED`, while the CLI at N is `NOT VERIFIED` (`CONTRADICTED` for the unlinked pair). And
  where N deep would reach past the 4,032 blocks this pyrxd links from its newest checkpoint,
  the page proves as far as it may and the CLI says it needs a newer pyrxd.
  - A malformed reply is refused by the same Python reader on both, with the same reason. The
    page's JavaScript judges no reply's shape: it drops the fields nothing reads, empties
    nesting deeper than any reader looks (so a reply nested thousands deep is still refused by
    Python, in its words), and caps each reply's size. A reply over that cap, and a fetch that fails in transport (a timeout, or an
    error frame from the server), are the reasons each surface words for itself.
  - VERIFIED shows the verifier's claim in place of the endpoint's-word caveat, the proved depth,
    and the server's confirmation count beside it, labelled as the server's. The pages REQUIRE one
    confirmation and try to prove up to six, or the server's count if that is fewer: above the
    newest checkpoint a server whose tip is short still verifies, to the depth it can prove; at or
    below a checkpoint, the proved depth runs to the newest checkpoint.
  - `pyrxd.glyph.mark_block` takes a `target_confirmations`, separate from the required
    `min_confirmations`: headers up to the target are fetched and checked. Past the required
    depth a header decides by cause: one served that fails its own proof-of-work, or that does
    not link to the header below it within one reply, is `CONTRADICTED`, as it would be within
    the required depth; one not served, below the floor, or unlinked across two separate
    requests ends the proved depth below it, and the outcome's new `short_of_target` says which.
    `pyrxd verify` passes none, so its required floor is still exactly `--min-confirmations`.
  - A block that does not verify stays on screen as the server's word, with "Not verified here:"
    and the reason. A proof that contradicts the height shows no block number, with the reason.
  - The page's anchor JSON now carries `block_verification`, `verified_confirmations` and, when
    VERIFIED, the verifier's claim as `caveat`. The pages link at most 4,032 headers past the
    newest checkpoint, as the CLI does.
- **With `--wave-name`, the form-2 caveat no longer says the mark's height is unverified when
  the block line says it is VERIFIED** (#806). When the mark's block verified, its sentence about
  the mark's height says the height was verified by pyrxd; its sentences about the name's
  chain-step heights still say they are the endpoints' word. When the block did not verify but
  its merkle branch was checked and passed (headers served short, say), the caveat's sentence
  about the mark's block is the block line's own inclusion-only caveat, and "nothing checks
  proof-of-work or merkle inclusion" is said of the chain steps alone. A form-2 verdict that
  degrades now carries the same caveat the block line does (the claim, or the inclusion-only
  caveat) in its `name_at_mark.caveat`. `glyph inspect --wave-name` does not verify the block, so its caveat is
  unchanged.
- **"Distinct operators (as declared, or by registered domain)".** The prose that #801 changed to
  "distinct host" now says what is counted, and the operator limit in
  `pyrxd.network.source_identity` states both halves once: one party can register several domains,
  and a declared operator is only as good as the declaration. `verify --wave-name`'s ESTABLISHED
  explanation, `--help` and the form-2 caveat say it rests on two distinct operators as declared or
  by registered domain, which is not proof that different parties run them. The same module
  documents one known IDNA deviation: Python's codec (IDNA2003) makes `faß.de` and `fass.de` one
  key while yarl/aiohttp (IDNA2008) treat them as two hosts — rare, and it can only lower a count.
  A comment that read `203.113.7` as `203.0.113.7` now says `inet_aton` reads it as `203.113.0.7`.
- **"Distinct host", never "independent operator".** A URL can show that two servers are on
  different hosts, and nothing about who runs them. Docstrings, CLI help and the threat model now
  say "distinct host", and that limit is stated once, in the `pyrxd.network.source_identity`
  module docstring ("the operator limit"), which the other places point to. The
  `registry.py` note on the two shipped ElectrumX servers no longer says "distinct operators": on
  2026-09-29 they resolved to different IP addresses under different DNS providers, which is
  separate infrastructure and not proof of separate operators. `verify --wave-name` keeps the
  verdict name ESTABLISHED, and its explanation, `--help` and the form-2 caveat now say that it
  rests on two distinct hosts and that one party running both would defeat it.
  `docs/threat-model.md` no longer says form 2 is the only place the default pair is counted as
  two sources (the watchtower's RXD quorum counts it too), and no longer says multi-source
  ElectrumX is unimplemented.

### Deprecated

- **`GravityTrade` (the SPV-oracle swap) now warns loudly that it is UNGATED.** Constructing it
  emits a `DeprecationWarning` and logs a WARNING: nothing verifies the maker's covenant exists on
  chain before the taker pays BTC, and one lying server can get the taker to pay in full for a
  covenant that does not exist. Use the HTLC
  swap (`SwapCoordinator`) instead; see
  `docs/solutions/design-decisions/spv-swap-deprecated-primitive-retained.md`.

### Fixed

- **`swap status`, `build-claim` and `build-refund` identify the RXD covenant by its funding
  outpoint, not by "any output at the covenant script" (#816).** The covenant script is a pure
  function of the swap's public terms, so other outputs can sit at it. `swap status --check-chain`
  read any unspent output there as a live covenant, and reported the sum of their values and the
  lowest of their heights as the covenant's; a spent covenant with another output at its script
  therefore read as live. `build-claim` and `build-refund` refused outright when the script held a
  second output, with no way to name the right one. The covenant is now the outpoint the recovery file pins
  (`rxd_covenant_outpoint`, which `dust_swap_run.py`, `dust_swap_resume.py`, `eth_swap_run.py` and
  `eth_swap_grief_run.py` now write once the coordinator pins it) or `--covenant-outpoint
  TXID:VOUT` (new on `status`, `build-claim` and `build-refund`); without either it is the
  earliest-confirmed payment to the script, of the recorded amount where one is known, in the
  ordering `RadiantChainIO.find_covenant_utxo` uses (now shared through
  `pyrxd.gravity.covenant_selection.earliest_confirmed_key`). The read also looks through the
  script's history, so a covenant that was already spent is found even when a later payment of
  another value is live — when the file records the amount (`rxd_covenant_amount`, or for ft
  `asset_ft_amount`, which on Radiant is the funded output's value too); with no amount recorded,
  that case reads `COVENANT_UNIDENTIFIED`. Other outputs at the script are counted (`ignored_outputs`) and do not
  change the verdict, the value or the height. Where naming an output would be a guess — the
  earliest candidate is spent while a later candidate is live, no live output carries the recorded
  amount, the history cannot be read, or a pin is not found while something else is live —
  `status` reports `COVENANT_UNIDENTIFIED` and the builders refuse, both listing the candidates and
  naming `--covenant-outpoint`. Without a pin or a recorded amount, a LIVE payment confirmed BEFORE
  the funding is still taken for the covenant; the pin is the remedy. The automated leg is
  unchanged: it selects among live outputs of the agreed value (or its pin), each spendable under
  the same covenant terms.
- **`swap status` no longer reads a BTC refund in the mempool as a finished leg.** The counter-leg
  read ignored Esplora's `status.confirmed`, so a refund still in the mempool gave `SETTLED` or
  `TAKER_CLAIMED_AND_REFUNDED` and "there is nothing left to claim or refund" — while the HTLC's
  claim branch, which has no timelock, could still replace that refund. An unconfirmed refund (or
  an answer that does not say) is now `REFUND_REPORTED_UNCONFIRMED`, as an ETH refund from one RPC
  already was, and the new situation `COUNTER_LEG_REFUND_UNCONFIRMED` tells the maker to claim
  with `p` (after a taker claim) or the taker to watch its refund until it confirms.
  `pyrxd.gravity.watch.adapters.mempool_space_outspend_status` is the outspend read with the
  confirmation flag; `mempool_space_outspend` is unchanged.
- **`swap status` no longer says outright that nothing is left to claim or refund.** Every "both
  legs spent" verdict rests on one ElectrumX server and one counter-chain server, and now says so
  and asks for a second, independent source; `BOTH_SPENT_OUTCOME_UNKNOWN` tells a taker holding `p`
  to read the covenant on another ElectrumX server and claim it if it is still unspent there, and
  `NOT_FUNDED` notes it is one server's answer. A covenant refund reported at a height below the
  funding height plus `t_rxd`, which the CSV makes impossible, is now `UNKNOWN` instead of
  `MAKER_REFUND`.
- **`swap recover-preimage` no longer says "keep watching" for an outpoint a refund already spent.**
  It said "no preimage has been revealed yet" for every spend without `p`; it now says the
  outpoint was spent without revealing a preimage, and notes when that spend is unconfirmed
  (`SpentWithoutPreimage`, a `PreimageNotRevealed`).
- **A taker coordinator refuses, when it is built, a swap its own gate could no longer link.** The
  taker gate links the maker's funding at most 20,160 blocks past pyrxd's newest shipped checkpoint
  and refused anything later at `pre_btc_lock_check` step 5, after the maker had locked; nothing
  before that modelled it, so every value-bearing swap made with an old enough pyrxd would lock the
  maker's asset until `t_rxd`. The construction-time check now projects where a funding agreed now
  reaches the depth the gate requires, from the newest checkpoint's timestamp and the clock (the
  system clock when the coordinator is built without one), with blocks counted 1.1 times faster
  than the nominal 300 s (`CHECKPOINT_HORIZON_RATE_FACTOR`, a policy value the maintainer signed off on 2026-10-01; the fastest
  20,160-block stretch since height 300,000 ran 1.032 times nominal),
  and refuses past the horizon with "Upgrade pyrxd (newer checkpoints)". The checkpoint table now
  ships the newest checkpoint's raw header (`NEWEST_CHECKPOINT_HEADER`; a test re-hashes it to the
  checkpoint), which `scripts/refresh_radiant_checkpoints.py` writes and `--check` compares. Step 5's
  refusal no longer offers "or verify against your own node", which nothing in the gate supports.
- **The taker gate's refusal no longer calls a source's REPORTED depth the covenant's depth.** A depth
  report from any one configured source, counted as an operator or not, can raise the gate's
  elapsed-depth bound far enough that steps 6 and 7 refuse after the maker has locked. That stays:
  capping a report would let the bound under-count. But the refusal said "the maker's covenant is
  already N deep" and suggested funding sooner, where N was one source's word and the proof showed
  far less. When a report above both the proved depth and the time term sets the bound, steps 6
  and 7 now say it is not a proved depth, name the source and its figure, and give what was proved.
- **A refused resume of an interrupted ETH or ERC-20 fund leaves a record the watchtower tracks.**
  `SwapCoordinator.resume_interrupted_fund` re-runs the whole taker gate, and a refusal left the
  record NEGOTIATED with only the pending contract handle, which the watchtower read as nothing
  locked, while a native-ETH contract had already taken its value in the deploy. On a DEFINITIVE
  refusal (`DefinitiveFundRefusal`), one that rests only on the agreed terms, local state, the
  clock, or a depth the gate PROVED — the clock and the proved depth only grow, and neither loosens
  these checks — where the deployed contract may
  hold value (a native leg, or a token leg whose push nonce was recorded), the record now moves to
  `btc_locked` with that contract's locator, rebuilt from the swap's own terms, and a new
  `SwapRecord.fund_refusal` field says why; nothing more is sent. It is saved through the persist
  hook or else the sink the resume read it from, and the message says when it could not be saved.
  The watchtower then pages a refund at the ETH deadline even when the maker's covenant is on chain,
  and the claim race if the maker claims with `p`. A token contract whose push was never sent stays
  NEGOTIATED (resumable), with the reason recorded. A refusal a retry may pass changes nothing and
  says the resume can be retried: a chain read, a proof or a store that failed (the checkpoint
  horizon included: the height it is judged at is first the server's report); steps 6 and 7 when
  the elapsed bound was set by one source's REPORT or by the TIME term (a stale proof header) and
  the proved depth alone passes; and a configuration a retry can change. A completed fund clears an
  earlier `fund_refusal`.
- **An IPv6 zone id no longer makes one server count as several sources.** `canonical_host` kept
  the zone on every IPv6 literal, so `[fd00::c444]`, `[fd00::c444%251]` and `[fd00::c444%252]`,
  one server (the kernel ignores the zone for an address that is not link-local), were three keys
  and could form a 2-of-3 quorum; and `[::ffff:127.0.0.1%251]` escaped the `localhost` group and
  corroborated a local ElectrumX with itself. The zone is now kept only on link-local and multicast
  addresses, where it selects the interface, and an IPv4-mapped address folds to its IPv4 form
  whatever zone it carries.
- **`--debug` no longer prints a credential from an ElectrumX URL that websockets refuses.** A URL
  such as `wss://<key>@host/` passes pyrxd's checks; websockets refuses it with an `InvalidURI`
  that quotes the whole URI, and `--debug` printed that chained cause. The ElectrumX client now
  removes the URL's credential-bearing parts from a connect error where it is raised, and does not
  chain the original.
- **The taker gate counts operators through the same funnel as every other quorum.** A depth
  source's label came from any truthy `source_key`, so one server wrapped in two readers labelled
  `"a"` and `"b"` met the two-operator rule above dust. Labels now go through
  `source_key_of`: a key that is not a `SourceKey` (derived from the source's URL) makes the source
  unidentified, whose report can still raise the bound but never counts as an operator.
- **A configuration the loader refuses is a user error, not a bug.** An invalid or contradicting
  operator declaration (or any other refused config value) went to the "unexpected failure" path:
  exit 4, and a fix telling the user to re-run with `--debug`. It is now `error: invalid
  configuration`, exit 1, with the refusal as the cause (URLs by scheme, host and port only) and a
  fix naming the config file; under `--json` it is the same error block on stderr with nothing on
  stdout, as for every user error.
- **`/verify/` no longer says blocks it never linked were "verified here".** At the checkpoint level
  the proved depth runs to the newest shipped checkpoint, while the page links headers only up to
  the first checkpoint above the block. When that is below the newest, the page now says which
  checkpoint it linked to and that the blocks after it rest on pyrxd's checkpoint table.
- **`verify_radiant_header_pow`'s docstring gives the right figure for `hash == target`**: 2**-256 per
  evaluation, about 2**-201 for a header meeting today's target; 2**-55 is the chance of meeting it.
- **Outpoint vouts are parsed as ASCII `0-9`.** The Radiant leg's covenant outpoint parsing used
  `str.isdigit()`, which accepts `"²"` (then a bare `ValueError`) and Arabic-Indic or full-width
  digits (silently converted to a vout); it now raises `ValidationError` before any read. The same
  fix in `swap_run_verify.py`, the `swap` recovery and order-book CLI outpoint parsers (which also
  took `" 1"`, `"+1"` and `"1_0"`), the dust harness's photon amount and the leak scanner's IPv4
  octets. `BtcOutpoint` refuses a vout above 32 bits. The maker's BTC gate
  (`BitcoinTaprootLeg.verify_counterparty_funded`, the counterparty's `"<txid>:<vout>"`) was missed
  by that sweep and now takes the same ASCII-only rule.
- **`MultiSourceEthRpc`'s below-quorum errors no longer quote an endpoint's API key**: the joined
  endpoint errors go through `network.redaction`, keeping host and port.
- **`scripts/eth_swap_run.py`: a resume refused on its `t_rxd` no longer tells the operator to
  "restore" a re-measured block interval or finalization window.** For those inputs it says the swap
  was negotiated under the recorded value, that changing it changes the agreed terms, and that the
  options are to resume with that value as the agreed term or to let the swap time out and refund.
- **`docs/htlc-handshake-wire-format.md` and `docs/security-audit-scope.md` cite the lines they
  name on current `main`.** #815 and #817 had moved most of the handshake spec's `terms` and
  finality-table citations onto unrelated code. HZ-1's opening described the lock order that the
  code comments it cited no longer state; it now matches them. The spec's `terms` table gains the
  `token_address` key it omitted. `tests/test_doc_citations_resolve.py` now reads every range of
  a multi-range citation, checks a keyed table row's citations against the row's name, and refuses
  a bare `:N` that names no file.
- **The mainnet swap runners construct at their defaults, and build their coordinator before
  anything is minted or broadcast.** Measured on `scripts/dust_swap_run.py`, `eth_swap_run.py` and
  `eth_swap_grief_run.py` driven up to their first chain action:
  - `derive_counter_timelock` reserved a flat 12 Radiant blocks for the blocks that elapse before
    the taker locks, while the coordinator's negotiation-time check models the taker gate's bound at
    about 80 at dust value, so no `--t-rxd-blocks` passed `dust_swap_run.py --stage dust` (80 to
    1000 swept) and `eth_swap_run.py` refused below about 114. The mainnet runners now reserve the
    gate's own model (`_dust_swap_shared.gate_elapsed_reserve_blocks`, built on the new
    `swap_coordinator.taker_gate_early_bound`, which the coordinator's check calls too).
    `dust_swap_run.py` defaults to 120 (smallest that constructed in the probe: 87, with a one-block
    measured BTC margin it is 84). The refusal no longer prints a negative block count ("the -60
    blocks of it left"); it says how many blocks short `t_rxd` is.
  - The negotiation-time check ran the timelock ordering for a BTC counter leg only. An ETH or
    ERC-20 swap whose `t_rxd` could not outlast its deadline constructed, the maker locked, and the
    taker's `pre_btc_lock_check` step 3 then refused: `eth_swap_run.py --stage sepolia-dust` at its
    defaults (`t_rxd` 160 against a 24 h deadline) projected the refund 5,760 s out, and
    `eth_swap_grief_run.py` (`t_rxd` 120) failed step 7 at the modelled bound of 80. The check now
    runs step 3 and step 7 on the modelled bound for every counter leg, refusing what they would
    refuse on an honest chain before anyone locks. An ETH or ERC-20 deadline is absolute, so
    `SwapCoordinator` takes `now_unix_s` (new) and refuses such a NEGOTIATED value-bearing swap
    without it. At construction the deadline's claim floor is also judged when the taker's gate can
    first accept the funding on that chain: the blocks the funding still lacks of `k`, timed at the
    upper `ε` quantile of the time that many blocks take at the nominal spacing (new
    `funding_spv.erlang_upper_quantile_s`; `ε` as for the elapsed bound, from the swap's value), plus
    the bound's slack — 4,937 + 3,600 = 8,537 s at dust (`k` 6, `ε` 1e-3), where `k` nominal spacings
    (5,400 s) is only the mean, which an honest chain exceeds about half the time. All `k` blocks
    before the maker funds; fewer, or none, when the caller passes the depth it observed
    (`SwapCoordinator(maker_funding_confirmations=...)`, new; `eth_swap_run.py --resume` reads it off
    the node); nothing for a record carrying a pending counter-leg deploy (a resumed fund), which was
    refused at construction while `pre_btc_lock_check` accepted it. The ETH runners now derive `t_rxd`
    when `--t-rxd-blocks` is omitted: the deadline's own floor plus the gate's modelled bound
    (`eth_swap_run.py`, both stages, at a 36 s fast tail: 577 at the new 4 h default deadline of
    `--stage sepolia-dust` with a throwaway EVM leg, where the 24 h default gave 2,577 — about 9 days
    of the maker's RXD at 300 s; a real token leg and the dry run keep 24 h. The smallest deadline it
    accepts at the defaults is 9,702 s, so 2 h is refused; 4 h also leaves a fresh NFT/FT mint's two
    confirmations of room before the run's coordinator is built. `eth_swap_grief_run.py`: 408 at its
    new 3 h default deadline, which replaces 1,800 s; the smallest it accepts is 9,522 s). A resume reuses the recorded `t_rxd`, and the
    derivation's fallback is the smallest feasible value, not the BIP68 maximum. On a resume the
    `t_rxd` bounds' refusals no longer advise omitting `--t-rxd-blocks` or a "minimum" (omitting it
    reuses the recorded value, and any other builds a covenant that holds nothing): the recovery file
    records the inputs those bounds read (`negotiated_inputs`), and a resume that fails them names
    each changed flag against its recorded value and says to restore it.
  - NFT and FT swaps had no value at stake, so the coordinator refused them, and without
    `--*-reuse-reveal-txid` the fresh mainnet mint ran first. `--value-at-risk-photons` (new, on
    every script that builds a mainnet coordinator; `measure_margin_from_btc_block_times` takes
    `value_at_risk_photons`) supplies it, and every runner builds its coordinator, with every
    construction-time check, before the first mint, broadcast or funding prompt. A test drives each
    runner through its own entry point and asserts that order.
  - `dust_swap_run.py --stage dry-run` reported success on terms the broadcast stages refused, since
    it never built the coordinator. It now builds the same one on offline transports and reports its
    verdict; without `--rxd-block-interval-fast-s` it says that the broadcast stages need it. Its
    seen-store is in memory, so it creates and modifies no state file beyond the recovery file and
    report it always wrote.
  - `eth_swap_grief_run.py` raised `AttributeError` building its terms (`asset_variant`).
  - `eth_swap_two_host.py`'s taker phase called `taker_verify_asset_funding` without the wall clock
    and printed its third value as "buried N conf(s)". It passes `now_unix_s` now and prints the
    proved depth and the elapsed-blocks upper bound as what they are; a test derives every call into
    the taker gate under `scripts/` and requires the clock on each.
- **`ElectrumXClient.get_transaction_merkle` raised on real proofs.** It put every sibling hash
  into the first BUMP level, so every proof deeper than one level failed. This was measured on
  two HashMark transactions against both default servers ("Missing hash for index 3 at height
  0", "Duplicate offset: 1, at height: 0"). It now builds one level per tree depth. It also now
  refuses a `pos` of `2**depth` or more, since that points to no leaf of a tree that deep and
  stands in for a smaller position. A block holding a single transaction (empty branch, root
  equal to the txid, as in real mainnet block 1) raised too; `MerklePath.compute_root` now
  returns the txid for that one-leaf, offset-0 path. No pyrxd command called this method.
- **`swap status` and `swap recover-preimage` could tell a taker to keep waiting while the ETH
  preimage was already public.** When the RPC returned the contract's `Claimed(p)` log but
  `eth_getTransactionByHash` returned null for its transaction, `status` reported the ETH leg
  `LOCKED` ("no preimage has been revealed") and `recover-preimage` said "no preimage has been
  revealed yet", although `p` was in the log already fetched. A taker who kept watching could lose
  both legs when the covenant's CSV refund opened. Present since the ETH counter-leg read was added
  in 0.14.0. Both commands now go through one decision: `p` is taken from the contract's own logs
  (bound to the per-swap contract address, and only if `sha256(p)` equals the swap's hashlock),
  whether or not the transaction lookup succeeds. A `Claimed` event whose value does not hash to the
  hashlock is refused (`ERROR` in `status`, a provenance refusal in `recover-preimage`), never shown
  as the preimage. An empty log set is no longer `LOCKED`: an unclaimed contract emits no logs, but
  neither does a claimed one read through a pruned node or a log-range limit, so `status` now
  reports the ETH leg as the new state `UNKNOWN` and `recover-preimage` exits 2 as an inconclusive
  read. With a spent covenant, pruned logs used to produce `COUNTER_LEG_LOCKED` ("your ETH is still
  locked — refund it now"); they now produce `COVENANT_SPENT`. The ETH counter-leg no longer has a
  `LOCKED` state at all: a log can show that the contract was claimed or refunded, never that it
  was not. A refund read from one RPC is never definitive: it is the new state
  `REFUND_REPORTED_UNCONFIRMED`, and the ETH leg no longer produces `SPENT_NO_PREIMAGE` at all.
  One RPC's report of a refund — the `Refunded` log, and any transaction it returns, as
  `eth_getTransactionByHash` JSON or as raw bytes from `eth_getRawTransactionByHash` — is that
  server's word and cannot be proven by pyrxd: a server can sign a `refund()` call with any key,
  never broadcast it, and serve bytes whose keccak256 matches its fabricated log, so checking the
  signature would not change that. Read as a
  refund, it let one RPC turn a taker's covenant claim into `TAKER_CLAIMED_AND_REFUNDED`, telling
  a maker who could still claim the ETH that nothing was left to claim. `status` treats it like
  `UNKNOWN` (`COVENANT_SPENT`, with the advice to claim), and `recover-preimage` reports it as
  inconclusive (exit 2) with the advice to check a second, independent RPC; `--eth-rpc-url`
  takes one URL, so pyrxd cannot make that check itself. The raw bytes are still checked for
  consistency with the log (their keccak256 must be the log's transaction hash), and `Refunded`
  logs naming two different transactions, or a transaction signed for another chain than the
  RPC's, are `ERROR`. The reader of those bytes accepts canonical RLP only, as pyrlp's strict
  decoder does.
- **The ETH counter-leg read never checked which chain its RPC was on.** `eth_chainId` was on the
  read-only allowlist but never called, and the `eth_chain_id` a recovery file records was never
  compared, so an RPC for another network answered for the swap's contract address. `status` and
  `recover-preimage` now ask the RPC its chain before reading anything and refuse a mismatch
  (`ERROR` in `status`, naming both chain ids). A file that records no chain id is still read,
  and the output says the chain was not checked; a malformed `eth_chain_id` is refused.
- **`swap status` called a maker's refund plus the maker's counter-leg claim SETTLED.** The covenant
  read used only `get_utxos` / `get_history`, which cannot tell the taker's claim from the maker's
  CSV refund, so a maker who refunded the RXD covenant AND claimed the taker's BTC or ETH with `p`
  (the taker losing both legs) read `SETTLED … nothing left to claim or refund` above a counter-leg
  row saying the leg had been claimed. Present in every release with the counter-leg read (0.14.0
  on). `status --check-chain` now fetches the covenant's spending transaction, checks it hashes to
  the txid asked for, and reads which branch its covenant input took (the claim's `<p> OP_0` or the
  refund's `OP_1`, the shapes `build_htlc_claim_tx` and `build_htlc_refund_tx` produce). The new
  `chain.covenant_spend` field (`TAKER_CLAIM`, `MAKER_REFUND` or `UNKNOWN`, with the txid and a
  reason) is in `--json`, and a `spent by` line in human mode. `SETTLED` now means the swap
  completed (taker claim + counter-leg claimed) or was aborted with both sides refunded. The two
  outcomes where one side took both legs have their own situations, `MAKER_REFUNDED_AND_CLAIMED`
  and `TAKER_CLAIMED_AND_REFUNDED`, in every output mode. When the spending transaction cannot be
  read, the situation is `BOTH_SPENT_OUTCOME_UNKNOWN`, not `SETTLED`. With the counter-leg still
  locked or unchecked, the advice now names which side has to act when the spend is known.
- **`swap status --check-chain` read an unconfirmed covenant as REFUND_OPEN.** ElectrumX reports a
  height of 0 or -1 for an unconfirmed UTXO, and the funding height was taken by truthiness, so -1
  became a funding height: the depth came out as the tip plus two and the verdict as `REFUND_OPEN`
  ("claim IMMEDIATELY or the maker reclaims it") for a covenant not yet in any block. Present since
  0.10.0, when `swap status --check-chain` was added. Only a positive height is now a funding height; otherwise the depth is
  `null` and the situation is `LOCKED` with "heights unavailable". A funding height above the tip
  (a lagging endpoint) is likewise no longer turned into a depth.
- **`swap status` and `swap recover-preimage` no longer report a spent BTC HTLC as UNSPENT.** An
  Esplora answer of `{"spent": true}` with the spending txid missing or malformed was folded into
  the unspent case, so `status` printed "UNSPENT — the counterparty has not claimed" and
  `recover-preimage` said no preimage had been revealed, while the counterparty may already have
  claimed and published `p`. That answer is now its own state: `status` shows the counter-leg as
  `ERROR`, and `recover-preimage` exits 2 as an inconclusive read. The UNSPENT and LOCKED texts
  (BTC and ETH) now name the one server that gave the answer, by host only.
- **`swap status` no longer says "no further action" for a spent covenant unless the counter-leg
  is spent too.** A covenant is spent by the taker's claim and by the maker's CSV refund alike.
  After a refund the taker's BTC or ETH may still be locked, and the BTC claim branch has no
  timelock, so the maker can still sweep it. The screen could print `SETTLED … no further action`
  above a counter-leg row reading `LOCKED`. The situation is now `SETTLED` only when both legs are
  spent, `COUNTER_LEG_LOCKED` when the counter-leg is still locked, and `COVENANT_SPENT` when the
  counter-leg was not checked. `SETTLED` names the one server whose answer it rests on, as the
  `LOCKED` counter-leg text already did.
- **`swap status` no longer tells a taker to run a refund command it cannot run.** The advice
  named `scripts/*_swap_two_host.py --role taker --phase abort`, which needs that harness's
  `envelope.json`, `taker_funding.json` and its own secret file; `status` reads only the files
  `dust_swap_run.py`, `eth_swap_run.py` and `eth_swap_grief_run.py` write, and a pip install has
  no `scripts/` at all. It now says plainly that pyrxd has no command that refunds the counter-leg,
  names the harness that wrote the file, says when the leg's refund opens (`t_btc_blocks` after the
  BTC funding confirmed, or the ETH contract's timeout), and names what in the file the refund
  needs (`taker_btc_wif`, or the `eth_refund_to` refundee). A two-host `--local-out` file is refused
  with that harness's own recovery command and the files it needs.
- **`swap status` read an `eth_swap_grief_run.py` recovery file as a BTC swap.** That writer
  records no `eth_chain`, so the counter-leg read asked for a BTC funding outpoint. An
  `eth_timeout_unix_s` field now marks the file as ETH too.
- **The handshake spec said the Radiant leg fails closed on an ambiguous covenant UTXO set.** It
  selects the earliest-confirmed match instead, deliberately: a refusal could be triggered by any
  payment to the public covenant SPK and would block the taker's claim until the maker's refund
  opens. `docs/htlc-handshake-wire-format.md` and `verify_maker_asset_funded`'s docstring now
  describe the selection, and the spec's stale line citations into the three legs are repaired.
- **`swap status` counted one block too many before the maker's refund.** It printed
  `funding_height + t_rxd - tip`, one more than the `t_rxd - confirmations` that
  `RadiantCovenantLeg.claim_asset` sizes its fee against, and it reported `LOCKED` at the depth
  where the refund is already valid. Both now come from the leg's own
  `blocks_to_claim_deadline`, and `REFUND_OPEN` starts at the same depth where `refund_asset` and
  `swap build-refund` accept the refund. **The `--json` field `chain.blocks_to_refund` changed
  meaning with it:** it was `funding_height + t_rxd - tip` (one block optimistic: at 0 the refund
  had already been valid for a block) and is now `t_rxd - depth`, the blocks left before a CSV
  refund can be mined (a node accepts a CSV-`N` refund once the covenant is `N` confirmations deep,
  as the regtest test `TestColdRefundOnConsensus` walks block by block). A script that read the old
  value as "blocks until the refund opens" was one block late; with the new value, 0 means the
  refund is valid now. The field is now omitted, instead of raising, when the covenant's depth is
  not known.
- **Docstrings and docs no longer say `require_audit_cleared` blocks anything.** It has been a
  no-op since 0.9.0. The Radiant, BTC and ETH legs, both chain registries, the SPV sole-authority
  builder, the watchtower README, `docs/concepts/architecture.md`,
  `docs/how-to/build-a-cross-chain-swap.md` and `docs/red-team-checklist.md` said a value-bearing
  network needed an opt-in to construct. None does. The gate stays a no-op.
- **The RXD↔USDC/USDT lifecycle end-to-end suite passes again, and a nightly job runs it (#824).**
  `tests/test_xchain_erc20_usdc_lifecycle_e2e.py`, the only end-to-end run of the ERC-20 counter
  leg, is opt-in (`XCHAIN_ERC20_E2E`) and no CI job ran it. Its fixture still set
  `t_btc = t_rxd + 40`, the timelock order from before #482/#559, so `NegotiatedTerms` refused
  it; #824 measured it failing at v0.22.0, at v0.25.1 and on `main` before the fix. Each scenario now takes its
  policy, `t_rxd`, `t_btc` and deadline from `scripts/eth_swap_run.py`'s own real-value token
  stage, and has its own record path. The `nightly-cross-chain` job in
  `.github/workflows/integration.yml` runs it on anvil forks of Ethereum and Base, once per
  chain with no retry, against the first endpoint that `scripts/fork_rpc_probe.py` finds serving
  historical state. A skipped or empty run fails the job. Nothing in `src/` changed. A regtest
  Radiant chain skips the value-bearing parts of the taker gate, so the new offline test
  `test_the_erc20_lifecycle_e2e_terms_pass_the_mainnet_construction_checks` runs the suite's
  inputs through the mainnet construction checks.

## [0.25.1] — 2026-09-29

### Changed (breaking)

- **`balance`, `glyph list` and `utxos` exit 2 on a partial read, and print nothing in `--json`
  or `--quiet` (#779).** A scan that cannot read an address, or a read that fails for every used
  address, exits 2 and prints nothing. When some addresses answer and others fail, the command
  still exits 2. The human output shows what the others hold, with an `INCOMPLETE` line on stdout
  naming the unread addresses. JSON and `--quiet` output print nothing, since neither shape can
  say "incomplete". Before, `utxos` listed the partial view and exited 0, and `balance` and
  `glyph list` stopped at the first failed address. `utxos --addr A` is refused only when A's own
  read fails. In `glyph list`, a token output whose transaction cannot be fetched is a failed
  read of that address, and a listing the server's own transactions contradict exits 2 and lists
  nothing (#782; see Fixed).
- **`HdWallet.collect_spendable` is strict by default, and runs the gap-limit scan itself (#759,
  #768).** A failed per-address UTXO read now raises `NetworkError` instead of returning what the
  other addresses answered, because the spend paths turned a short result into "fund this wallet"
  or "no spendable UTXOs". A scan that cannot read an address also fails as a network error.
  `collect_spendable` now returns a `Spendable` list whose `unread` names the addresses it could
  not read.
  - **Strict** (any failed read is a network error): `pyrxd mark`; every `glyph` command that
    spends; `pyrxd swap reserve`, `post`, `take` and `refund`; `pyrxd wallet sweep` and
    `HdWallet.send_max`; and the SDK builders that fund from the wallet (`GlyphMinter` and
    `GlyphClient` mints, `build_ft_transfer`, `build_ft_airdrop`, `build_nft_transfer`,
    `build_timelock_reveal`, `build_hashmark_mark`).
  - **Partial view** (`strict=False`): `HdWallet.send`, `pyrxd wallet send` when it signs
    in-process, and `pyrxd swap cancel`. Each needs only enough, and a cancel races every holder
    of the signed advert. Each goes ahead when what it read is enough. When it is not and a read
    failed, it raises `NetworkError` naming the failed reads, never "fund the wallet" or
    "insufficient funds". The helper is `pyrxd.hd.wallet.raise_if_reads_failed`.
    `pyrxd wallet send` through the signing agent collects on its own, and any failed read fails
    it.
  - `pyrxd utxos` collects the partial view so it can name the addresses it could not read, then
    refuses to show it as complete (entry above).
- **`pyrxd address` now reads the chain, and can exit 2 (#781, #785).** With no `--index`, it runs
  the gap-limit scan before choosing an address. If the scan cannot read an address, `address`
  exits 2 and prints no address in any output mode. Before, it read nothing from the network.
  `--index N` still derives that index directly and reads nothing from the network. Why: see
  Fixed.
- **A broadcast echo mismatch raises `BroadcastEchoMismatch`, and stops `mint-nft`, `deploy-ft`
  and `deploy-dmint` (#780, #786).** The check now runs in `ElectrumXClient.broadcast` for every
  caller (see Fixed).
  - `FailoverElectrumXClient.broadcast` now raises `BroadcastEchoMismatch` on a mismatch instead
    of `NetworkError`. It is neither a `NetworkError` nor a `ValidationError`, so an
    `except NetworkError` handler does not catch it unless code in between wraps it.
    `BroadcastEchoMismatch` has moved to `pyrxd.security.errors`; `pyrxd.BroadcastEchoMismatch`
    and `pyrxd.glyph.client.BroadcastEchoMismatch` are the same class.
  - In the CLI a mismatch exits 1, prints the txid hashed from the sent bytes to check on an
    explorer, and says not to re-run blindly, because a re-run builds a new transaction.
    `wallet send` used to report it as "could not reach ElectrumX" (exit 2).
  - **Glyph commit steps:** a mismatched commit or reveal echo now stops `mint-nft`, `deploy-ft`
    and `deploy-dmint`, whatever the client; they no longer warn and continue on the local txid.
    `mint-nft` saves its pending record under the local txid before the commit broadcast, so its
    error names the `glyph resume-mint` command, and with `--json` it prints the
    `commit_broadcast_failed_may_have_relayed` recovery document on stdout, as it did when the
    failover client reported the mismatch as `NetworkError`. `deploy-ft` and `deploy-dmint` keep
    no record, so `resume-mint` cannot reveal their commit; their error names the SDK rebuild of
    the reveal with the local commit txid. For `deploy-dmint` that rebuild is printed as code with
    every deploy parameter the command used: the V1 or V2 params class, the contract numbers, the
    DAA settings in the SDK's form (`max_adjustment_log2`, schedule targets), and the `lastTime`
    the build stamped when `--last-time` was not given. The commit does not check any of them, so
    a reveal rebuilt with a different value would still spend it and deploy a different token. A
    regtest test (`tests/test_dmint_commit_echo_recovery_regtest_e2e.py`) runs the printed code
    after a mismatched commit echo and gets contract outputs byte-identical to the ones the
    command built.
  - `GlyphMinter` given a pyrxd client likewise raises at a mismatched commit or reveal echo,
    where it used to warn and carry on. Its pending record, saved under the local txid before the
    commit broadcast, is kept; the second copy under the echoed txid is no longer written.
  - **Gravity:** `RadiantChainIO.broadcast`, the Gravity legs' chain helper, wraps every client
    exception as `NetworkError`, this one included. So under a mismatch the autonomous
    `ClaimExecutor` records a transient failure and, on its next tick, builds a new claim with a
    new fee input, as it does after any failed broadcast. That cannot pay twice: the covenant
    output can be spent once and every claim pays the same fixed destination, so at most one
    claim confirms, and a claim's fee input is spent only if that claim confirms. A rebuilt claim
    that conflicts with one already in the mempool is refused by the node. Each retry does take a
    new input from the fee source until a claim confirms.
    `tests/test_claim_executor_echo_mismatch_rebuilds.py` runs this through a real leg and client.
    `SwapCoordinator.mutual_refund` likewise reports any leg failure, this one included, inside
    its own `NetworkError`; a retried Radiant refund spends the same covenant output, so it cannot
    pay twice either.
- **`GlyphScanner.scan_address` reads tokens at different script hashes, and checks what the
  server lists (#782, #784).** It now reads one hash per owned token shape
  (`owned_token_script_hashes`), where it read the address's P2PKH script hash (see Fixed). An
  FT's amount is now the value its transaction pays at that output, not the server's UTXO
  record. A listed UTXO that is a server inconsistency (a token owned by another key, an output
  not at the script hash it was listed under or that does not exist, or an outpoint listed twice)
  is left out with a warning by default; with `strict=True` it raises the new
  `ServerInconsistencyError`, a `NetworkError`. `scan_address` and `scan_script_hash` take
  `strict=` (#779): with `strict=True`, a UTXO whose transaction cannot be fetched raises
  `NetworkError` rather than being logged and left out, and a fetched transaction that does not
  parse raises instead of being dropped. The default is `strict=False`. `pyrxd glyph list` passes
  `strict=True`.
- **`pyrxd verify` accepts an output reference (`<txid>:<n>`) and a 72-character contract id
  (#745, #765).** 0.25.0 refused both with exit 1 ("that is not a transaction id"). When the
  transaction has the output named, either form now checks that transaction, with the same
  verdict its txid gets. An output the transaction does not have still exits 1, with no verdict
  in any mode: no report, no JSON document, no `HOLDS`. The `/verify/` page, which showed the
  transaction's verdict under such a pointer, now shows an input error with no verdict. What the
  command says about the named output is under Fixed.
- **`glyph inspect` classifies the 65-byte hash-lock commit (#751, #773).** A reveal spending it
  read `not-a-commit`. Its payload binding is now `bound-no-token` (or `mismatch` for another
  payload), and the script itself classifies as `commit-dat`. The `bound-no-token` reason and the
  `commit-dat` note are reworded (see Fixed).
- **Stricter input, and one exception type (#746, #754, #770).**
  - An outpoint's output index must be ASCII `0`-`9`. `glyph inspect` and the `/inspect/` and
    `/verify/` pages read `<txid>:1_0` as output 10 and accepted ` 1`, `+1` and non-ASCII digits,
    through Python's `int()`.
  - For form 2, an internationalised host and its punycode spelling now count as one source (and
    one endpoint), so one server behind both URLs cannot corroborate itself; the A-label is then
    canonicalised like any other host, so a trailing `。` or a full-width IP literal folds too.
  - `NetworkProfile` (and so `require_profile()` on a loaded config) raises `ValidationError` for
    a malformed IPv6 endpoint URL such as `wss://[::1`, not a raw `ValueError`. `ValidationError`
    is not a `ValueError`. The CLI still reports either as an unexpected failure (#775).

### Fixed

- **A wallet made with `pyrxd wallet new` could not spend, and showed a balance of 0 (#759,
  #768, #779).** `pyrxd mark`, the `glyph` spend commands, the `swap-book` commands, `utxos`,
  `balance` and `glyph list` read only addresses a gap-limit scan had marked used. Only `wallet
  send` and `balance --refresh` ran that scan, and nothing saved it, so a funded new wallet had
  nothing to spend or show: `pyrxd mark` told a wallet holding 100 RXD to "fund this wallet", and `balance`
  showed 0 for a wallet funded at its first receive address.
  - `HdWallet.collect_spendable` now runs the scan (`HdWallet.refresh`) on every call. Every
    in-process spend path in the CLI and the SDK reads the wallet's UTXOs through that one method,
    so each now sees the wallet's funds; `wallet send` through the signing agent already ran its
    own scan. So `pyrxd mark` works from a `wallet new` wallet.
  - `balance` and `glyph list` run the same scan on every call. It reads at least 20 addresses'
    history on each chain before the balance or token reads. `balance --refresh` is still
    accepted and changes nothing. There is no opt-out, because the old view read the network
    anyway, and it read only what something had marked used, which on a `wallet new` file is
    nothing.
  - The scan's result is not saved; the wallet file is unchanged, as it was under `--refresh`.
  - Error hints that said to run `pyrxd balance --refresh` first, which never helped because
    nothing saved the scan, now say what was scanned.
  - **`glyph resume-mint` can reveal a new wallet's commit.** `HdWallet.privkey_for_address`
    looked only at the addresses the wallet file records, and a `wallet new` file records none,
    so on regtest a new wallet's commit whose reveal was interrupted could not be resumed
    ("address … is not known to this wallet"). The lookup now also derives, locally and with no
    network, across the gap window on both chains; an address outside it is still refused.
    `pyrxd mark --signer-address` and `GlyphMinter`'s reveal use the same lookup.
  - **A scan no longer marks a known-used address unused** when a server reports no history for
    it. `collect_spendable` already read such an address on the call that scanned, but the scan
    cleared its flag, so a lagging server hid its funds from the next call on the same wallet.
- **`glyph list` found no tokens on a real server, because it queried the wrong script hash
  (#782, #784).** `GlyphScanner.scan_address` read the address's P2PKH script hash, and a Radiant
  ElectrumX lists a token output under its script with every ref zeroed, not there. Measured on
  both public mainnet servers: an NFT was listed under that hash and not under its owner's P2PKH
  hash. Measured on one mainnet address: 0 tokens before the fix, 246 after (178 NFT, 68 FT).
  The hashes are computed by the new `pyrxd.network.electrumx.script_hash_for_output`, which
  follows RXinDexer's ref-zeroing rule byte for byte. Still open: the gap-limit scan reads P2PKH
  history only, so an address holding a token and no plain output is not marked used and is not
  listed (#787).
- **`glyph list` trusted the server for a token's owner and an FT's amount (#782, #784).** It took
  a token's owner from its script without comparing it with the address, and an FT's amount from
  the server's UTXO record: a server listing another key's NFT under the address got it printed,
  and a 5,000-unit FT was shown as 999,999,999, both with exit 0. Both now come from the
  transaction the server serves, which is bound to its txid. A token owned by another key is a
  server inconsistency, and `glyph list` exits 2 naming it and lists nothing. An FT's amount is
  the value its transaction pays at that output; a server record that disagrees is logged.
- **`assert_eth_deadline_is_claimable` accepted a deadline one second too close, and left out the
  claim's inclusion time (#791).** The ETH HTLC's `claim` reverts once
  `block.timestamp >= timeout`, so a claim must be mined strictly before the deadline. The
  pre-funding check compared with a strict `<`, so it accepted a deadline exactly at its floor;
  with an all-zero `CrossClockMargin` that meant accepting a deadline equal to `now`, which the
  contract has already expired. That case is reachable only with margins below real-value
  minimums: real-value mode requires a stall tolerance of at least 3,600 s. The floor also left
  out `CLAIM_INCLUSION_BUDGET_S` (96 s), the head-room the maker's own claim guard in
  `eth_wallet/htlc_leg.py` requires before it will broadcast. So a deadline within 96 s above
  finality + stall + rounding was accepted for funding, and if the taker's funding took that
  whole finality-plus-stall budget to become final, the maker's leg then refused to claim it.
  That second defect is not limited by margin size. **Impact: liveness, not loss.** The claim
  guard refuses BEFORE it broadcasts the claim and raises `PreRevealExpired`, so the preimage is
  still secret and the coordinator does not zeroize it or advance the swap. Neither leg can be
  claimed without `p`, so both refund: the taker's ETH after `eth_timeout`, the maker's RXD after
  `t_rxd`. No principal was at risk; the cost was the swap failing, the funding and refund fees,
  and both parties' funds locked until those timeouts. The check now refuses
  `remaining <= finality + stall + rounding + 96`, and labels `remaining <= 0` as
  `ALREADY EXPIRED`. The budget is now defined once in `gravity/eth_rxd_timelock.py`, and
  `htlc_leg` re-exports it, so the two cannot drift apart.
- **`pyrxd address` handed out an address that had already been paid (#781, #785).** With no
  `--index`, it printed the first address the wallet file did not mark used. Only the gap-limit
  scan marks an address used, and no command saves a scan, so on a `pyrxd wallet new` file it
  printed index 0 every time, including after index 0 was paid. `--change` did the same on the
  change chain. It now runs `HdWallet.refresh` first, the scan `balance`, `glyph list` and the
  spend paths run, and prints the first address on the chain whose P2PKH script hash has no
  history. An address that was paid and then spent from has that history, so it counts as used
  though it holds nothing. The scan is not saved. **Not covered:** an address that has only ever
  received a Glyph token. RXinDexer lists a token output under its script hash with the refs
  zeroed, not under the owner's P2PKH hash, so the scan sees no history there and `address` can
  hand that address out again (#787).
- **Every broadcast through a pyrxd client now checks the server's txid echo (#780, #786).**
  `HdWallet.send`/`send_max` and `RxdWallet.send`/`send_max` returned the txid the server echoed
  from `blockchain.transaction.broadcast` without comparing it to the transaction they built, so
  a lying or broken server could make them report a txid for some other transaction. `RxdWallet`
  builds a plain `ElectrumXClient`, so it did this in normal use. `pyrxd wallet send`/`sweep`,
  the swap-book commands and `glyph claim-dmint` had the same code, but the CLI's
  `FailoverElectrumXClient` already compared the echo. `GlyphClient` already refused a
  mismatched echo (0.19.0). The check now lives in `ElectrumXClient.broadcast`, the only code in
  pyrxd that sends that RPC, as `pyrxd.network.electrumx.verified_broadcast_txid`. `GlyphClient`
  and `FailoverElectrumXClient` call the same check. On a mismatch it raises
  `BroadcastEchoMismatch` with the txid hashed from the sent bytes (`local_txid`) and the
  server's claim (`echoed`), and says the server may not have relayed the transaction. What
  callers see changed is under Changed (breaking).
  - **Not covered:** a client you inject that is not a pyrxd `ElectrumXClient`, into the Gravity
    legs or `GlyphMinter` (both accept any object with `broadcast`). `HdWallet.send`/`send_max`
    now check the echo themselves, so any client passed there is covered. Bitcoin broadcasters
    are out of scope: `BitcoinCoreBroadcaster` returns the node's reply unchecked.
  - `tests/test_broadcast_echo_is_checked_everywhere.py` finds every `.broadcast(` call site in
    `src/pyrxd` and fails on a new one that neither feeds its reply into the check nor is bound
    to a pyrxd client. Every binding of the receiver's name in that function must be a pyrxd
    client, and the check counts only when called by its bare name, which may only be bound to
    the real check or an import of it. It also refuses `.broadcast` taken without being called,
    `broadcast` fetched or set by a constant name (`getattr`, `inspect.getattr_static`,
    `setattr`, a `__dict__` subscript and similar), and the RPC name spelled outside
    `ElectrumXClient.broadcast`. It is a static scan of `src/pyrxd` only. Its known blind spots,
    each pinned by the test: an attribute looked up by a computed name (`getattr(c, name)`,
    `type(c).__dict__[name]`), an RPC name built at runtime, and code run from a string (`exec`,
    `eval`).
- **`pyrxd mark` escapes blank characters on the label confirmation line (#747, #771).** A word
  spelled in non-ASCII blanks after `invoice 42` showed as `invoice 42` plus white space, with
  no banner. Every Unicode Zs character but the ASCII space (NBSP, U+2002-200A, U+202F, U+205F,
  U+3000, ...) and a reviewed list of other characters that render as blank (U+2800 BRAILLE
  PATTERN BLANK, U+1D159, U+FFFC, U+13441 and U+13442) is now printed as `<U+XXXX>` and named in
  the banner. No Unicode property marks every character a font draws as blank, so that list
  cannot be complete; the `ascii:` line under the label still names every codepoint. The ASCII
  space is printed as typed, and the label is signed as typed either way.
- **`pyrxd verify` says what a named output is (#745, #765).** It refused `<txid>:<n>` and a
  contract id with "that is not a transaction id", about input that had one in it, and a fix hint
  that talked only about digests. It now says first what the named output is: the record the
  verdict is about, another record, not a record (and which output holds the record), or an
  output that could not be read, so whether it is a record is unknown. The same sentences are in
  `--json` under `named_by`, and on stderr under `--quiet`; `named_by.signature_line_vout` says
  which record the verdict's signature line is about. For an output the transaction does not
  have, the error says how many outputs the transaction has. A `<txid>:<n>` that does not parse
  is refused with its txid named. The `/verify/` page called a named output its classifier could
  not read "NOT a HashMark record", and now says that whether that output is a record is unknown.
  Where an output could not be read, neither surface says a transaction has "no HashMark record"
  or counts its records as final: both say what could be read and how many outputs could not.
- **`glyph inspect` reads the 65-byte hash-lock commit seen under mainnet DAT reveals (#751,
  #773).** `OP_HASH256 <h> OP_EQUALVERIFY "gly" OP_EQUALVERIFY` + P2PKH, with no `"dat"` push, is
  emitted by neither pyrxd nor Photonic; both DAT reveals sampled in the 0.25.0 review spent this
  form. Reading it as `not-a-commit` undersold a real commitment: the script forces the spender
  to push a payload whose hash256 is `h`, and checks no ref. It is now read from those semantics
  (see Changed (breaking)). Nothing in the script says DAT. It is filed with the DAT commits
  because it has the same obligation, and its `note` and binding reason say so. Only the exact
  bare 65-byte form is recognised.
- **`bound-no-token` no longer says the payload "describes no output" of a reveal that mints.** A
  commit that demands no token, the 70-byte DAT commit or the 65-byte form, does not prevent one
  either: its reveal can still create the commit's outpoint as a ref. The reason used to say "A
  DAT commit creates no token, so this payload describes no output of this transaction",
  whatever the outputs held. It now says the commit demands no token, and then either that no
  output carries its outpoint, which is the only case where it says the payload describes no
  output, or which outputs do. The CLI and the /inspect/ page print this reason. The `commit-dat`
  note now says "demands no token of its reveal, nor prevents one" instead of "creates no token".
- **The `--json` mark anchor gains a `header_bound` key (#754, #770)**, so a reader can tell
  whether the height was checked against the endpoint's block header without parsing the caveat.
- **The `JsonFilePendingStore` examples in the README and the `GlyphMinter` and `GlyphClient`
  docstrings expand `~` (#755, #770).** Run as written they created a directory literally named
  `~` under the current one; the constructor does not expand `~`, and its docstring now says so.
- **A pull request's docs build can no longer cancel a pending docs deploy from main (#749,
  #774).** `docs.yml` put every run in one repository-wide `pages` concurrency group, and GitHub
  cancels an older pending run in a group when another queues, so a PR build could leave the
  published docs and the `/inspect/` and `/verify/` pages stale. Only the deploy job is in
  `pages` now; each build has a group per ref.
- **Published docs that described code that has changed (#766, #773).** Found by a new check that
  a citation written next to a code name lands on that name (`tests/test_doc_citations_resolve.py`):
  - Glyph spec §16.4 said `COMMIT_SCRIPT_RE` accepts any byte at the commit script's ref-type
    position. That stopped being true in 0.25.0, which accepts only `OP_1` (FT) and `OP_2` (NFT)
    there. The section now says so.
  - The HTLC handshake wire format named the credential gate `pre_btc_lock_gate`, which is not a
    function in pyrxd, and cited lines inside an unrelated docstring. It now names the rule,
    `_credential_binding_failure`, and both places that run it: the taker's pre-fund gate
    `pre_btc_lock_check`, and the maker's path before `BOTH_LOCKED`. The same document cited the
    `require_measured` refusal and `measure_margin_from_btc_block_times` at lines that had moved,
    and now writes `NegotiatedTerms.to_dict` where a bare `to_dict` could equally have meant
    `SwapRecord`'s.
  - Doc citations into `glyph/script.py` and `glyph/_inspect_core.py` are re-pointed at the code
    they name, after the 65-byte DAT change moved it. Several in the Glyph protocol spec had
    already drifted before this change: the 63-byte NFT script, the FT script, the payload hash
    and the mutable NFT size.
  - The check also reads a bare `` `:N` `` citation against the file named before it on the same
    line, or earlier in the same paragraph (a table row does not inherit from the row above), and
    holds it to the same checks as any other. Those citations were invisible to it before. When
    this check was first written, with a symbol check of its own that the symbol rule replaces,
    the two found 13 drifted citations, including some in `docs/htlc-handshake-wire-format.md`,
    `docs/security-audit-scope.md` and a how-to. All 13 are re-cited. Other line citations in
    `docs/htlc-handshake-wire-format.md` name no file on their table row, or no symbol, so these
    checks cannot see them, and they were not re-derived here.

### Changed

- **The `/inspect/` and `/verify/` pages no longer load Pyodide's OpenSSL (#757, #764).** Since
  0.25.0 (#756) they loaded Pyodide's `hashlib` package, OpenSSL 1.1.1n (end-of-life), because
  Pyodide 0.26.4's built-in `hashlib` has no SHA-512/256, the Radiant block hash that binds a
  mark's height to its header. With it loaded, OpenSSL computed every hash on the page, the
  SHA-256 and RIPEMD-160 behind the signature verdict included, and it was about 3.7 MB of extra
  code checked only against a lockfile fetched from the same CDN. `pyrxd.hash.radiant_block_hash`
  now falls back to a pure-Python SHA-512/256 (FIPS 180-4: SHA-512 from the §5.3.6.2 initial
  value, truncated to 256 bits) when `hashlib.new("sha512_256")` raises; CPython keeps using
  `hashlib`. The fallback is tested against `hashlib` on the FIPS examples, every length from 0
  to 384 bytes, fixed 8 KiB and 1 MiB inputs, random inputs, and real mainnet headers whose block
  hashes come from the chain itself. If the fallback ever fails too, `radiant_block_hash` raises
  a `ValueError` that starts with the fallback's own error, so the pages, which show 80
  characters of it, say why the block hash cannot be computed here rather than blaming the
  server. Both pages now say in their footer, read from the running tab, which code computes the
  block hash, SHA-256 and RIPEMD-160, and whether Python's OpenSSL modules `_hashlib` and `_ssl`
  are importable (`hashing: block hash and RIPEMD-160 by pyrxd's pure Python, SHA-256 by
  CPython's _sha2; no _hashlib or _ssl module`). It does not detect other copies of OpenSSL, such
  as the one inside the `cryptography` package, and does not claim to. Static checks of the boot
  catch the known ways Pyodide's OpenSSL could be loaded.

### Deprecated

- **`--allow-overpay` has no effect on `pyrxd mark`, `pyrxd glyph transfer-nft` or
  `pyrxd glyph timelock-reveal`, and is deprecated on all three (#793, #795).** It could never
  change anything on them. None of the three has a `--fee-rate`: the rate comes from the config
  (`fee_rate`, `[networks.<net>] fee_rate` or `PYRXD_FEE_RATE`), which refuses any rate above the
  100,000 photons/byte overpay ceiling when it is loaded, before the command runs. The flag's only
  effect was to lift that same ceiling inside the builder, for a rate that could not reach it.
  The three commands still accept the flag, so scripts that pass it keep working. It is hidden
  from their `--help`, and passing it prints a one-line note on stderr saying it has no effect
  and why. Stdout is unchanged, so `--json` and `--quiet` output is byte-identical with and
  without it, and so is the transaction broadcast. All three share one implementation, so they
  behave identically. The SDK's `allow_overpay=` parameters (`build_hashmark_mark`,
  `build_nft_transfer`, `build_timelock_reveal` and the `GlyphClient` methods) are unchanged: a
  library caller passes its own rate, so there the parameter still decides. The flag on
  `wallet send`, `wallet sweep`, `swap build-claim` and `swap build-refund` is unchanged and still
  decides the outcome. On `glyph transfer-ft` and `glyph airdrop-ft` it is also unchanged. It
  cannot change the outcome there today, because the fee-funding rule requires a funding UTXO of
  at least twice the fee estimate, but it is kept as an escape hatch in case that rule is
  relaxed.

## [0.25.0] — 2026-09-26

### Changed (breaking)

- **CEK wraps from this release cannot be opened by pyrxd 0.24.0 or earlier, and the reverse needs
  a recipe.** Two wire-format changes land together, and either alone breaks old readers: the
  KEK is now derived under `glyph-kek-classical-v1` (was `glyph-kek-v1`), and a recipient wrap
  made by `build_timelock_mint` is bound to the UTF-8 text of `crypto.cek_hash` (was the raw
  32-byte digest). Both follow Photonic; see Fixed. Measured: of 10 recipient wraps minted by
  this release, pyrxd 0.24.0 opened 0 under the raw-digest AAD and 0 under the text AAD (it
  knows only the old KEK string).

  Who is affected:
  - a SENDER on this release cannot reach a recipient still running pyrxd 0.24.0 or earlier.
    The recipient has to upgrade.
  - READER code written against 0.24.0 that passes the raw digest
    (`compute_cek_hash(cek)` / `parse_cek_hash(cek_hash)`) as the AAD fails on every new mint.
    Pass `pyrxd.glyph.timelock.cek_wrap_aad(stub.crypto.cek_hash)` instead.

  Opening a wrap 0.24.0 made, on this release: pass the raw digest as the AAD with
  `allow_legacy_info=True` (the default):
  `pyrxd.crypto.kem.unwrap_cek_x25519_detailed(wrapped_cek, epk, sk, parse_cek_hash(stub.crypto.cek_hash))`.
  `legacy_info` comes back `True`, which marks the content for re-wrapping. Measured: 10 of 10
  v0.24.0 recipient wraps (0 B to 70,000 B payloads) open this way and decrypt; each is refused
  under the text AAD and under `allow_legacy_info=False`.

- **`GlyphInspector.parse_mint_scriptsig` no longer returns `version_hint`; it returns
  `nonce_width` (4 or 8).** The same key changes in `pyrxd glyph inspect --json` output for a
  dMint mint, and the human output and the `/inspect/` page no longer label a mint "v1" or "v2".
  The hint was read off the nonce width, which does not tell V1 from V2: of 473 mainnet mints of
  V1 contracts sampled (final mints and the mints before them, each spending a contract pyrxd
  parses as V1), 465 carry an 8-byte nonce, so the hint called almost all of them "v2". The contract script is what tells the versions apart
  (`DmintState.from_script`). Code that read `version_hint` should parse the spent contract
  instead, or read `nonce_width` for the width alone.

- **WAVE claims are now built only in the form the public indexer and Photonic register, and any
  other label is refused before the commit.** `build_wave_metadata`, `GlyphBuilder.prepare_commit`,
  `prepare_wave_reveal`, `prepare_reveal`, `prepare_mutable_reveal` and both envelope writers
  refuse a WAVE claim whose label is not 3–63 characters of lowercase `a`–`z`, `0`–`9` and `-`,
  whose label starts or ends with `-` or contains `--` without an `xn--` prefix, whose domain is
  not exactly `rxd`, or whose top-level name disagrees with the label. 0.24.0 accepted any
  printable text up to 255 characters. Some claims now refused would never register: RXinDexer's
  `validate_wave_name` refuses the label (0.24.0's `alice.rxd` in `attrs.name` is one), so the
  claim would confirm, spend its fee and never resolve. Others RXinDexer would register, and
  pyrxd refuses them anyway: a 1- or 2-character label, which the WAVE protocol
  (Radiant-Core/WAVE-Protocol `ANNOUNCEMENT.md`, "Register names 3-63 chars") and Photonic's
  register page and resolver refuse, and an uppercase label, which the indexer lower-cases and
  Photonic refuses. Uppercase is refused, not lower-cased. Write a
  non-ASCII name as `xn--` punycode (`café` is `xn--caf-dma`). The rule is
  `pyrxd.glyph.wave_rules`, and it reads the name and parent the way the indexer does
  (`attrs.name`, then `app.data.name`). A WAVE payload with only a top-level `name` is refused
  too: the indexer's live claim path skips it.

- **`build_wave_metadata` writes a different claim shape (see Fixed).** The qualified name is now
  at the top level and the bare label is in `attrs.name`, with `v: 2` and `type: "wave_name"`.
  Code that read `attrs.name` from pyrxd-built metadata and expected `alice.rxd` now gets
  `alice`. `GlyphBuilder.prepare_wave_reveal`'s parameters after `name` are keyword-only.

- **Registering a WAVE name now pays the protocol's registration fee by default.** The WAVE
  protocol charges a one-time, length-based fee (Radiant-Core/WAVE-Protocol `ANNOUNCEMENT.md`,
  "a one-time, length-based fee registers the name for two years"). The fee is 100 RXD for a
  3-character name, 50 for 4, 10 for 5 and 5 for 6 or more, and is paid to the protocol
  treasury `1GrwkQNJfjbEJjH25heszNZLpbZou8nfXG`. These are the tiers and the address Photonic's
  register page pays and RXinDexer's `wave_name_price` uses. RXinDexer checks the payment only
  on renewal, so a name registered without it still resolves for its term.
  - `pyrxd glyph mint-nft` with WAVE metadata pays it from a wallet input at reveal time (the
    commit's change output), so the fee leaves the wallet only in the reveal that registers the
    name. The confirmation shows the fee, the treasury, the input that pays it, and the total,
    and marks a treasury other than the published one. On testnet and regtest the command
    refuses unless given `--wave-treasury ADDRESS` or `--no-wave-registration-fee`.
  - `mint-nft` asks the indexer whether the name has a confirmed registration before the
    commit, before the reveal's confirmation prompt, and again just before the reveal is
    broadcast. It refuses a name that is registered. The indexer answers from mined blocks, so a
    rival claim that is not yet mined is not seen. It also refuses when the indexer cannot
    answer, unless `--allow-unverified-wave-name` is given. If the name is taken after the
    commit, the fee is not paid, and the command prints how to recover the commit without it.
  - `mint-nft` refuses to commit a claim for a name that already has an unrevealed commit
    recorded in this wallet's `pending-mints/` for the same network, and prints the command that
    reveals that commit. `--ignore-pending-mint` overrides it.
  - The SDK builders do not pay: they RETURN the fee output, as a required
    `registration_fee_output` on `RevealScripts`, `AuthorityGatedRevealScripts`,
    `MutableRevealScripts`, `ContainerRevealScripts` and `ContainerChildRevealScripts`, for
    the caller to add. `RevealParams` and the reveal builders gain `pay_registration_fee`
    (default `True`) and `registration_treasury`.
  - `build_reveal_scriptsig_suffix` and `build_mutable_scriptsig` refuse a payload that would
    register a name until `registration_fee=` says what the reveal pays: a
    `WaveRegistrationFee`, or `FEE_DECLINED`.
  - `measure_reveal_fee` raises for a reveal whose own envelope registers a name unless the fee
    is stated. Other reveals are unaffected.
  - For a WAVE payload, `estimate_reveal_fee` and `estimate_reveal_fee_for_metadata` size the fee
    input and output (182 bytes more). `RevealFeeEstimate` gains `registration_fee`,
    `registration_fee_value` and `required_funding_value`.
  - The FT deploy reveal and the dMint deploys refuse a WAVE claim, and `GlyphMinter` refuses a
    WAVE record.
  - Which payloads owe the fee is decided by RXinDexer's own name rule, so a label the indexer
    would register always pays, including one pyrxd's stricter build rule would refuse. A 1- or
    2-character label pays the 100 RXD tier. Only a claim the indexer refuses, such as the
    0.24.0 `alice.rxd` shape, owes nothing. `tests/test_wave_fee_matches_the_pinned_indexer.py`
    runs RXinDexer's own claim path, from its files vendored at the pinned commit `ca8a6a4e`,
    and holds pyrxd's fee decision, price and treasury to it.

- **`pyrxd glyph mint-nft` and `timelock-mint` now wait for the reveal to confirm before
  reporting success.** Before, they returned as soon as the reveal was broadcast. A reveal still
  unconfirmed at the timeout exits 2 with status `reveal_broadcast_not_confirmed` and names the
  reveal txid. Scripts that treated a broadcast as success will now see a slow block as an exit
  code of 2. The confirmation is the server's word, and success says so: "The server reports
  the reveal confirmed." replaces "NFT minted!" (for `timelock-mint`, "The server reports the
  timelocked NFT's reveal confirmed." replaces "Timelocked NFT minted."), followed by where the
  commit's record is kept and the `resume-mint` command that reveals the commit again through
  another server if a block explorer does not show the reveal. `--json` gains
  `reveal_confirmed`, `record`, `record_archive_error`, `recover_if_not_mined` and
  `recover_note`.

- **`pyrxd.glyph.judge_name_at_mark` needs `name=` and `height_reports=`; `step_heights=` is
  gone.** In 0.24.0 it took `step_heights=`, one mapping of block heights from one source. It
  now takes one `HeightReport` (new, exported from `pyrxd.glyph`) per endpoint, and refuses
  form 2 unless at least two distinct sources agree on the mark's height, which must also equal
  the anchor's, and on the height of every walked chain step. `name` is the name asked about,
  and form 2 is refused unless the glyph's own mint payload names that label (see the
  `glyph inspect --wave-name` entry under Added). A 0.24.0 call raises `TypeError`.

- **A walk of `ChainStep`s built as in 0.24.0 now always degrades form 2.** `ChainStep`,
  exported in 0.24.0, gains `envelope_cbor`, the committed envelope bytes, defaulting to `b""`.
  `judge_name_at_mark` reads the glyph's own name from the first step's `envelope_cbor`, so a
  walk whose steps lack it degrades to form 1 ("the walk carries no readable mint payload to
  take the glyph's own name from"). Nothing raises. Steps built by `walk_mutable_chain` carry
  the bytes.

- **`GlyphMinter` archives a finished mint's pending record instead of deleting it, so a
  `PendingStore` written for 0.24.0 keeps its records.** "Confirmed" is the server's word. A
  server that echoed a reveal it never relayed, and reported it confirmed, got the record
  deleted: the only copy of the payload the still-unspent commit can be spent with.
  Once a reveal is reported confirmed, `GlyphMinter` now calls the new `PendingStore.archive()`,
  never `delete()`. The base `archive()` leaves the record where it is, so a custom store's
  `list_pending()` goes on listing finished mints until it overrides `archive()`.
  `JsonFilePendingStore` moves the record to `done/` beside it. `GlyphMinter` also asks the new
  `PendingStore.archive_problem()` before broadcasting the commit and again before the reveal,
  and refuses on an answer. An archive that fails after the reveal is reported confirmed is a
  `UserWarning`, and the record stays where it was.

- **`verify_attestation` raises `ValidationError` for a `network_genesis` that is not 64
  lowercase hex.** In 0.24.0, `pyrxd.script.hashmark.verify_attestation` returned
  `INVALID_SIGNATURE` for a misspelled genesis (uppercase, or a network name), a verdict against
  the record for the caller's mistake. Any correctly spelled genesis is still accepted, whether
  or not pyrxd knows the chain.

- **A commit script whose ref-type operand is not `OP_1` or `OP_2` is no longer a commit.**
  `pyrxd.glyph.script.COMMIT_SCRIPT_RE` accepted any byte there, so `is_commit_script`,
  `extract_payload_hash_from_commit_script` and `extract_owner_pkh_from_commit_script` accepted,
  for example, an `OP_0` commit, which demands that the reveal create no ref for it and so mints
  nothing. They now return `False` or raise `ValidationError` for it. pyrxd's builders and
  Photonic's emit only `OP_1` (FT) and `OP_2` (NFT).

### Added

- **A native SHA256d grinder for dMint proof of work, shipped as C source:
  `pyrxd.contrib.miner.native`.** `python -m pyrxd.contrib.miner.native --out ./sha256d-grind`
  compiles `sha256d_grind.c` with the machine's C compiler, runs its SHA-256 self-test, and
  deletes the binary if that fails. The result speaks the external-miner protocol, so it works
  with `claim-dmint --miner-cmd` and `mine_solution_external`, which re-check every nonce it
  returns. It compresses the preimage's one SHA-256 block once per request, not once per attempt, and
  uses the x86 SHA extensions where the CPU has them. Measured on one 32-thread desktop, three
  runs each: 313–318 M hash/s on 32 threads against 25.3–25.7 M hash/s for the bundled Python
  miner on 32 workers. Nothing is added to `pip install pyrxd`'s dependencies, and the bundled
  Python miner is unchanged and still the default everywhere a miner is not named. The nightly
  dMint job now builds it and grinds with it (`DMINT_MINER_CMD`); the suites fall back to the
  bundled Python miner when that variable is unset. `scripts/bench_dmint_miners.py` measures
  both miners' rates on a machine.

- **`max_rows`, a keyword on `pyrxd.glyph.inspect.classify_raw_tx`** — for a caller that draws
  what it is given. `None`, the default, lists everything and adds no key, and is what
  `pyrxd glyph inspect` passes; /inspect/ passes 100. With a number set, the payload changes
  shape:
  - `outputs`, `glyph_envelopes`, the other payloads in `metadata_inputs`,
    `metadata.relationships` and `metadata.delegate_burns` hold at most that many entries, and
    the rest are counted under a `*_not_listed` key beside each;
  - an update envelope's `fields` hold only the ones /inspect/ draws, and the rest are counted
    under `fields_not_listed`;
  - a listed output's `input_refs` and `referenced_refs` are cut to 32 entries each, one entry
    per ref opcode, and the rest are counted under `input_refs_not_listed` and
    `referenced_refs_not_listed` (with `singletons` for the 0xd8 pushes left out);
  - when outputs were cut, `output_shape` says what every output is.

  A negative or non-integer `max_rows` raises `ValidationError`.

- **`GlyphMetadata.loc_vout`** — an INTEGER `loc` is kept instead of dropped with a warning.
  Photonic reads an integer `loc` as a pointer to one of the token's own refs, whose payload
  it merges into this one; pyrxd read `loc` only as text, so such a token decoded as though it
  had no `loc` at all. Read path only, and the merge is NOT implemented: `loc_vout` tells a
  caller the metadata is incomplete and where the rest is. `None` means no integer `loc` was
  present, not that a merge happened. An integer `loc` that is negative or above 2**32 − 1 is
  dropped with one warning that gives its bit width, not its value, so an integer too wide to
  print cannot break the log.
- **`pyrxd.glyph.timelock.cek_wrap_aad`** — the AAD a Glyph recipient wrap is bound to, for
  readers calling `unwrap_cek_x25519` themselves. Pass the on-chain string verbatim; it refuses
  `bytes`, because handing it the digest is the 0.24.0 mistake.

- **`pyrxd mark <file>`** — the write side reaches a chain. Hashes a file (streamed,
  sha256), signs a v2 HashMark record with the wallet's first receive key, funds it
  from plain RXD and broadcasts. `--dry-run` prints the record hex, its decoded
  fields and its byte size and sends nothing; `--label` is canonicalised per §5.4
  and, when the canonical spelling differs from what was typed, BOTH are shown in
  the confirmation summary under their own banner — the label is inside the signed
  statement, so a silently trimmed one would mean the string the operator believes
  they published is not the string anyone reads back. A label character that could be
  signed without being seen (a default-ignorable codepoint such as a variation selector
  or a TAG character) is printed as `<U+XXXX>`, except a joiner between two printed
  non-ASCII characters and a presentation selector after a symbol, where honest text puts
  them. A non-ASCII label gets a second line with its `ascii()` form, and a banner names
  each flagged codepoint and says how `pyrxd verify` and `glyph inspect` will print it.
  These characters are shown, not refused: §5.4 permits them, and honest text
  (Devanagari, joined emoji, flag emoji) uses some of them. The file path is printed
  sanitised. `--network` selects what is SIGNED, not merely where it is sent: the
  genesis hash is part of the statement and is not carried by the record, so an unknown
  network is refused rather than assumed. Top level rather than under `glyph`, because
  HashMark is a third-party format.

  New `pyrxd.hashmark_tx`: `plan_hashmark` / `plan_hashmark_for_file` / `MarkPlan` /
  `build_hashmark_mark` / `broadcast_hashmark_mark` / `hashmark_mark_funding_bar`.
  `build_hashmark_mark` takes a `MarkPlan`, never a `script: bytes`, following
  `build_timelock_reveal` — a bytes parameter would let a caller skip label
  canonicalisation and the signature check and still get signed bytes back.
  `MarkPlan` decodes and attests its own bytes in `__post_init__`, so an unchecked
  one cannot exist; `record` and `attestation` are derived, not constructor
  arguments. `MarkPlan` and `plan_hashmark` refuse a genesis that is not 64 lowercase
  hex, or is not mainnet's, testnet's or regtest's; `allow_unknown_genesis=True` relaxes
  only the second rule, and never accepts a known genesis in reversed byte order. The
  plan's own attestation check cannot catch a wrong genesis, because it verifies against
  the same string it signed. `build_hashmark_mark` refuses a plan for a chain other than
  the client's declared one, then asks the client's server which chain it is on
  (`assert_chain`) before any funding read, and refuses a client that cannot be asked.
  Funding uses `find_plain_rxd_utxo`, so a token-bearing UTXO is never spent to
  publish a mark. This also closes the encoder's reachability gap:
  `encode_hashmark` previously had no caller in shipped code outside
  `pyrxd.script`'s lazy-export map.

  Proved on a node: `tests/test_hashmark_regtest_e2e.py`, whose 19 `mark` cases ran against a
  throwaway `radiant-core:v3.1.1` container at MAINNET's relay floor when this landed (the
  suite now runs v3.1.2, and also holds `pyrxd verify`'s cases). Measured —
  an unlabelled record is 133 B and a label at the 88-byte cap gives exactly 223 B,
  both relayed and mined; a labelled mark transaction was 357 B paying 3,570,000
  photons at 10,000 photons/B; the funding bar for a 133-byte record is 3,000,000
  photons, bytes built at exactly that bar are accepted and one photon under is
  refused before anything is signed; an underpaid mark is refused with "min relay
  fee not met". The record is read back with `getrawtransaction` and decoded and
  attested from THOSE bytes, against the genesis hash read from the node.
  **The node enforces none of the format**: a one-bit-forged record was broadcast
  and mined, and only `verify_attestation` refuses it.

- **`pyrxd verify <txid>` — the read side of `pyrxd mark`: who signed a HashMark record, what
  digest it commits to, which block carries it, and whether a file matches it.** It fetches the
  transaction, decodes every HashMark output in it, and prints a verdict over four checks, each
  with a reason, then every record in full:
  - `signature`: `VERIFIED`, `DOES NOT VERIFY`, `RECORD DOES NOT DECODE`, `NOT CHECKED`, or
    `NO SIGNATURE` for a v1 record. Every outcome that involves a key names the chain it was
    (or would be) checked against. The genesis hash is part of the signed statement, so a
    genuine record made for testnet does not verify on mainnet, and `DOES NOT VERIFY` says to
    re-run with that `--network` if the record was made on another network.
  - `file`: `--file PATH` is hashed on this machine with the algorithm the record names, or
    `--digest HEX` is compared as given (one or the other): `MATCHES`, `DOES NOT MATCH`,
    `CANNOT COMPARE`, or `NOT CHECKED` when neither was given.
  - `name`: `--wave-name NAME` asks HashMark §7.6 form 2 — did NAME point at the signing key at
    the block that carried the mark? `ESTABLISHED`, `NOT THE SIGNER`, `NOT ESTABLISHED`, or
    `NOT CHECKED`. It needs two ElectrumX endpoints on different hosts that report the same
    block heights; the default mainnet configuration lists two. An empty or whitespace-only
    name, and a name whose domain is not exactly `rxd` (`alice.evil`, `sub.alice.rxd`,
    `alice.RXD`), are refused with exit 1 before anything is fetched.
  - `block`: `CONFIRMED`, `PROVISIONAL` (fewer confirmations than `--min-confirmations`) or
    `NO BLOCK` (still in the mempool). `--min-confirmations N` is required on every run and has
    no default; N counts confirmations, the block itself and N−1 built on top of it. The block
    is one endpoint's claim: the height printed is the one whose header, from that endpoint,
    hashes to the block hash the endpoint gives for the transaction, and the caveat printed
    with it says the header was checked only against the endpoint itself. If no header within
    two blocks of `tip - confirmations + 1` matches, the command exits 2 saying the server's
    index and node disagree, rather than print a block no header confirmed.

  `--verify-wave` adds the WAVE names that resolve to the signing key now, as context outside
  the verdict. No wallet is opened and nothing is broadcast.

  **The verdict is about one record.** It holds only when one HashMark record passes every check
  that was asked of it, no record anywhere in the transaction fails to decode or fails its
  signature check, and the block is at or past the floor. The summary's `record:` line names that
  record's vout. A v2 signature does not bind the transaction, so anyone can copy a genuine signed
  record into a transaction of their own; the summary therefore never combines one record's
  `VERIFIED` or `ESTABLISHED` with another record's `MATCHES`. The cost: when a transaction
  batches several parties' records, one broken or forged record fails the verdict for all of
  them. Each record's own checks stay in `--json`.

  `NOT CHECKED` and a v1 record's `NO SIGNATURE` do not fail the verdict, so it can hold with no
  verified signature; a script that needs one should read `checks.signature.state`.
  `NOT ESTABLISHED` and `CANNOT COMPARE` do fail it, because a question was asked and not
  answered.

  **New exit code 5: the verdict does not hold.** The full report is printed first. Bad input is
  still 1 and a network failure is 2. With the global `--quiet` it prints `HOLDS` or
  `DOES-NOT-HOLD`; `--json` carries `records` (each with its `vout` and its own `checks`), the
  summary `checks`, `verdict_record`, `verdict_holds` and `verdict_failed_checks`.

  The report says what a verified signature supports: the key had signed this digest by that
  block. It does not show that the key's holder put the record in this transaction, and it is not
  authorship, ownership, or a statement that the content is true. In CI,
  `tests/test_hashmark_regtest_e2e.py::TestAStrangerCanVerifyWithOneCommand` runs it against a
  Radiant Core v3.1.2 regtest node: a file marked with `pyrxd mark` verifies with exit 0, an
  edited file exits 5 with `DOES NOT MATCH`, and a mark still in the mempool exits 5 with
  `NO BLOCK`.

- **`pyrxd glyph inspect <txid> --fetch --wave-name NAME --min-confirmations N`: HashMark §7.6
  form 2 from the CLI.** For each HashMark record whose signature verified, it asks what NAME
  pointed at in the block that carries the mark, and whether that was the signing key's address.
  The judge, walker and anchor shipped in 0.24.0 with no CLI caller, because nothing produced the
  transactions a walk needs. New module `pyrxd.glyph.mutable_chain_discovery` produces them from
  the chain: `discover_mutable_chain` follows each mutable output's ElectrumX scripthash history
  to the transaction that spent it (at most `MAX_DISCOVERY_FETCHES` = 256 distinct transactions
  fetched, reported as `capped` when reached; `ChainDiscovery.candidates` lists only the
  transactions discovery fetched, so the cap bounds the whole walk), and `walk_discovered_chain`
  discovers on one endpoint, proves the tip unspent on another, hands both to
  `walk_mutable_chain`, which re-checks every link, and asks the tip endpoint separately where
  each walked step is (`DiscoveredWalk.tip_heights`, from `step_heights_from`). Every fetched
  transaction must hash to the txid asked for.

  What a form-2 answer says, and no more: "at the mark's block (N), NAME pointed at ADDRESS", then
  either "the signing key IS that address — that key had signed this by that block; not that its
  holder put it here, not authorship, not location" or "the signing key is NOT that address".
  Form 2 needs all of these, and each caveat is printed beside the answer:
  - every block height it compares — the mark's and each chain step's — reported identically by
    two endpoints on different hosts. The mark's height is also checked against each endpoint's
    own block header: the header at that height must hash to the block the endpoint says holds
    the mark. The step heights are not. Nothing checks proof-of-work or merkle inclusion, so two
    endpoints that report the same wrong heights still move the answer;
  - the glyph's own mint payload names the label asked about, read as RXinDexer reads it
    (`attrs.name`, else `app.data.name`, lower-cased, with the root as parent). Which
    registration of the name is in force is still the indexer's claim, so `binding_verified` is
    always `false`;
  - a `complete` walk, which means two endpoints agreed; two that both omit the latest update
    produce a complete walk over a stale record;
  - whether the name had expired by that block is unknown; every form-2 answer prints
    `expiry at that block: unknown …`.

  It degrades to form 1 with the reason printed: for a signature that did not verify (nothing is
  looked up), a pasted script (no block), a mark shallower than `--min-confirmations`, a name the
  indexer does not have, no endpoint running the indexer, an incomplete walk, a `target` that is
  not text, a height and binding from the same server, endpoints that disagree about any block
  height (naming which said what), an endpoint that could not report its heights, and a glyph
  whose own mint does not name the label. `--min-confirmations` has no default (N counts
  confirmations, the block itself and N−1 built on top of it), and `--wave-name` without it is
  refused. So is an empty `--wave-name`, or one whose domain is not exactly `rxd`, before
  anything is fetched. With one server (`--electrumx URL`, `PYRXD_ELECTRUMX`, or a config naming
  one), or two on the same host (`Endpoint.source`: the host lower-cased, without a trailing dot,
  IP literals in one spelling), it degrades with the same-source reason. A hostname and its IP
  address count as two sources; that cannot be seen from a URL. **This adds to `--json`
  output**, only when `--wave-name` is passed: a `name_at_mark` object on each HashMark record,
  whose `name` is the name asked about and whose `heights.by_source` lists each endpoint's
  reported heights.

  New in the SDK for this: `HeightReport`, `AnchorBindingError`, `BOUND_CAVEAT`,
  `MAX_INDEX_LAG_BLOCKS` and `MIN_CONFIRMATIONS_MEANING` (exported from `pyrxd.glyph`),
  `resolve_mark_anchor(fetch_header=...)`, `MarkAnchor.header_bound`,
  `WaveIdentityVerdict.height_sources` and `pyrxd.hash.radiant_block_hash`. With `fetch_header`,
  `resolve_mark_anchor` returns the height, searched up to `MAX_INDEX_LAG_BLOCKS` (2) either
  side of `tip - confirmations + 1`, whose header hashes to the endpoint's `blockhash`, and
  raises `AnchorBindingError` if none does. The formula alone can be one block low: a
  pre-release review measured both default mainnet servers one block low together in 7 of 470
  paired samples, and in one of 12 live `verify --wave-name` runs saw ESTABLISHED printed at
  block 460571 for a mark in block 460572. The CLI and the `/inspect/` and `/verify/` pages
  always pass `fetch_header`. `AnchorBindingError` says which case happened through its
  `served`, `unserved` and `disagrees` attributes: the endpoint's index and node are said to
  disagree only when every header in the window arrived and none matched; otherwise the error
  names the heights the endpoint did not serve.

- **`pyrxd glyph inspect` prints a line for a v1 HashMark record's missing signature, and
  `--json` carries the verdict words and the record's algorithm id.** A v1 record now prints
  `signature NO SIGNATURE — a v1 record carries no signer, so it says WHEN and never WHO`; before,
  it printed no signature line. **This changes human output** for v1 records. It also changes it
  for a v2 record whose signature does not verify or was not checked: the chain it was checked
  against (or would be) is printed, with a note that a record signed for another chain does not
  verify here and to re-run with that `--network`. In `--json`, and in
  what `pyrxd.glyph.inspect.inspect_script` / `classify_raw_tx` return, each HashMark record gains
  `algorithm_id` (present even when this build does not implement the algorithm, in which case
  `algorithm` is `null`) and `committed_signer_address` (the address form of the hash160 the
  record names — what the record claims, not a verified signer), and its `attestation` gains
  `status` (`VERIFIED`, `DOES NOT VERIFY`, `NOT CHECKED`, `NO SIGNATURE`) and `meaning`. No
  existing key changed.

- **`pyrxd.script.hashmark.set_recovery_backend`** (with `recovery_backend()` and
  `RecoveryUnavailable`) lets `verify_attestation` run where `coincurve` is not installed. A
  registered function replaces coincurve for the one curve operation it needs, public-key
  recovery, after pyrxd's own range and low-S checks. If it raises `RecoveryUnavailable` the
  outcome is `UNVERIFIABLE`; any other exception is `INVALID_SIGNATURE`. What it returns must be
  a SEC1 public key in the form asked for (33 bytes led by `02`/`03` when compressed, 65 led by
  `04` when not); anything else is `UNVERIFIABLE`, a broken verifier rather than a verdict on
  the record. Nothing in the package registers one, so the CLI and SDK still use coincurve;
  the browser pages register a vendored
  `@noble/secp256k1`. `tests/test_signature_backend_differential.py` runs both over a real mainnet
  mark, tampered copies of it and the eight cross-implementation vectors, and fails if the outcome
  or the recovered hash160 ever differ.

- **`attest_hashmark_limit`, a keyword on `pyrxd.glyph.inspect.classify_raw_tx`.** It checks the
  signatures of the first N HashMark records only; a later signed record is still decoded in
  full, with `attestation.outcome` `"not_checked_here"` (status `NOT CHECKED`). `None`, the
  default, checks every record, and is what `pyrxd glyph inspect` and `pyrxd verify` pass. A
  negative or non-integer value raises `ValidationError`. With or without a limit, a record
  byte-identical to one already checked in the same transaction gets a copy of that answer instead
  of a second curve recovery. Also new for the browser pages: `pyrxd.glyph.inspect.file_check_plan`,
  `pyrxd.glyph.inspect.judge_file_digest` and `pyrxd.glyph.mark_anchor_dict`, and
  `pyrxd.glyph.mark_anchor` now imports without `coincurve`, `aiohttp` or `websockets`.

- **A public `/verify/` page on the documentation site, for checking a HashMark without
  installing anything.** Paste a transaction id, an outpoint (`<txid>:N`) or a contract id, or
  open a `?input=` link. For an outpoint or contract id the page looks up the transaction and
  says, before any verdict, whether output N holds the record, is not a record (and which output
  holds one), or does not exist. The page answers who vouched for it, what was fingerprinted,
  when it was published, and whether a file you choose is the one that was marked; the file is
  hashed in the browser. It checks signatures in the browser with the same vendored curve as
  `/inspect/`, draws at most 50 marks per transaction, and prints the
  `pyrxd verify <txid> --min-confirmations N` command that checks every one. It states burial
  as confirmations, the block itself and N−1 built on top of it, and shows the mark's block only
  when the endpoint's own header at that height hashes to the block its node names: the CLI's
  check, run through the same Python. Nothing checks proof-of-work or merkle inclusion. To
  compute Radiant's block hash in the browser the page loads Pyodide's `hashlib` package
  (OpenSSL 1.1.1n), which then computes every hash on the page, including the signature
  check's; like the interpreter, it is checked only against the CDN's own lockfile. A signature that fails is reported as not verifying
  against that key on Radiant mainnet, with a note that a genuine record made for another
  Radiant network lands there too. Served from the documentation site; shipped in the sdist,
  not the wheel.

- **HashMark v2 encoder** (`pyrxd.script.encode_hashmark`) — pyrxd could verify
  HashMark records other people wrote and could not write one. Takes a digest, a
  signing key and an optional label; returns a 133-byte signed `OP_RETURN`
  scriptPubKey (223 with a label at the derived 88-byte cap). Minimal pushes,
  low-S enforced, a non-canonical label refused rather than silently trimmed,
  and the record verified through `verify_attestation` before it is returned. It refuses
  to sign for a `network_genesis` that is not 64 lowercase hex, or is not mainnet's,
  testnet's or regtest's (`allow_unknown_genesis=True` relaxes only the second rule).
  `canonicalize_label` and `max_label_bytes` are exported alongside it, with
  `decode_hashmark` and `verify_attestation`, so a consumer can encode and read
  back without reaching into the submodule.
  Written from `HASHMARK_PROTOCOL.md` alone, without reading the reference
  implementation's encoder, and checked against it: at the pinned upstream commit
  `866f2b9c`, its decoder accepted ten records ours produced, its
  `canonicalAttestationMessage` rebuilt our statement byte for byte, its verifier
  recovered every committed signer, and its encoder re-emitted all ten scripts
  byte for byte — §4.1's requirement that two independent encoders produce
  identical bytes. 127 assertions, 0 failures, plus five negative controls it
  refused. Eight of those records ship as
  `tests/fixtures/hashmark_cross_implementation_vectors.json`.

- **`RxinDexerClient` discovery wrappers** (`glyph_get_recent`,
  `glyph_get_tokens_by_type`) — global newest-first asset lists over the
  RXinDexer v4 discovery indexes (Glyph DB schema 4, live on
  `electrumx.radiantcore.org` since 2026-07-18). Cursor-paginated
  (`{"tokens", "next_cursor"}`); `order="recent"` on the by-type call is
  newest-deployed-first, default `"ref"` keeps the legacy order. Enables
  incremental watermark sync: page newest-first, stop when `deploy_height`
  drops below the last run's watermark. Each page is checked: any other shape, or the
  indexer's `{"error": ...}` answer, raises `RxinDexerError`.
  Cherry-picked from `Radiant-Core:pyrxd` `4e4e4bee` (theartofsatoshi, 2026-07-19); the
  RPC was re-confirmed live on `electrumx.radiantcore.org` on 2026-09-16.

- **`pyrxd.security.errors.RpcMethodNotFound`**, a `NetworkError` subclass raised when an
  ElectrumX server answers JSON-RPC `-32601` (it does not implement the method). Every existing
  `except NetworkError` still catches it. See Fixed for how the failover client uses it.

- **`pyrxd.glyph.wave_rules`**, the one rule for a WAVE claim that every path which writes one
  calls (see Changed (breaking)): `wave_label_problem`, `parse_wave_name`, `indexed_wave_name`
  and `refuse_unregistrable_wave_claim`. Also new: `build_wave_metadata(expires=...)`, and
  `allow_unregistrable_wave=`, keyword-only and False by default, on
  `GlyphBuilder.prepare_wave_reveal`, `prepare_mutable_reveal`, `RevealParams` and
  `build_reveal_scriptsig_suffix`. It exists only to reveal a commit pyrxd 0.24.0 or earlier
  already broadcast.

- **`pyrxd glyph resume-mint COMMIT_TXID`, and a saved record for every mint in flight.**
  `mint-nft` and `timelock-mint` write a pending record to `<wallet dir>/pending-mints/` (mode
  0600, no key material, naming the network) before the commit is broadcast. `resume-mint`
  reveals that commit later. It checks the record before building anything:
  - the record must belong to this wallet and this network, and be filed under the txid given;
  - the payload must re-derive the commit script;
  - the fee rate must be within the relay floor and 10x;
  - for a commit that registers a WAVE name, the fee choice must be stated on the command line
    (`--wave-registration-fee`, `--wave-treasury ADDRESS` or `--no-wave-registration-fee`),
    because a record is a file that can be changed after the mint. The record only cross-checks
    the choice: paying against a record that says the mint declined, or naming a treasury the
    record does not, is refused, and declining is always accepted. The command `mint-nft` prints
    states the choice;
  - once the commit confirms, the server must list the commit output at the value the record
    says. If it does not, nothing is revealed, and the error says the record or the server is
    wrong and keeps the recovery.

  A record is never deleted. Once its reveal is reported confirmed it is moved to
  `pending-mints/done/`, and `resume-mint` finds an archived record as well as a live one, so a
  server that reported a reveal it never relayed costs a second run against another server,
  not the record. A spend of the commit counts only if the spending input pushes the record's
  exact envelope. A `done/` that is a regular file or a symbolic link is refused before anything
  is broadcast, and on POSIX every archive operation acts on a descriptor opened with
  `O_NOFOLLOW`, never on the path. `JsonFilePendingStore` gains
  `archive`, `load_archived`, `restore`, `list_archived`, `archive_directory` and
  `archive_directory_problem`; `PendingStore` gains `archive` and `archive_problem` (see
  Changed (breaking)).

- **WAVE registration-fee API** in `pyrxd.glyph.wave_rules`: `wave_registration_price(name)`,
  `WAVE_TREASURY_ADDRESS`, `WaveRegistrationFee` (its value and script are derived, so it
  cannot be built wrong), `FEE_UNSTATED` and `FEE_DECLINED`. In `pyrxd.glyph.fees`:
  `required_funding_value` and `assert_reveal_balances`. `assert_reveal_balances` proves,
  before signing, that exactly one output pays the treasury at the tier value, that the
  commit input pays the carrier and the miner fee by itself, and that the miner fee is within
  10x of the relay floor. `PendingMint` gains `wave_fee` and `wave_treasury`, written at
  schema version 2 (`PENDING_MINT_SCHEMA_VERSION_WITH_WAVE_FEE`), and `network`, written at
  schema version 3 (`PENDING_MINT_SCHEMA_VERSION_WITH_NETWORK`), with or without a fee
  decision. A record's fee fields are the writer's word, kept for comparison; `resume-mint`
  never lets them decide what is paid.

### Fixed

- **Every adaptive dMint contract the library deployed was unmineable from birth.**
  `DmintV2DeployParams` had no `last_time` field, so both sites that convert it to
  `DmintDeployParams` fell through to the default `0`. The V2 state pushes `lastTime`
  as a fixed `04 <4B LE>`, so that deployed the state item `04 00000000` — and ASERT
  and LWMA open their retarget with `OP_TXLOCKTIME OP_2 OP_PICK OP_SUB`, which builds a
  `CScriptNum` with `fRequireMinimal`. `00000000` is not minimally encoded, and
  `SCRIPT_VERIFY_MINIMALDATA` is in radiant-core's `MANDATORY_SCRIPT_VERIFY_FLAGS`:
  consensus, not mempool policy. The first retarget aborted, and nothing can fix that
  once the reveal confirms.

  `DmintV2DeployParams.last_time` and `deploy-dmint --last-time` now exist; omitting
  them stamps the deploy time, which is what Photonic's own `dMintScript` call site
  passes (`Math.floor(Date.now() / 1000)`). A `last_time` whose four-byte
  little-endian form is not a minimal script number — or that has bit 31 set, which a
  script number reads as NEGATIVE — is REFUSED for the modes that read it on the first
  mint, at three points: on the params object the caller constructed,
  as the first act of `prepare_dmint_deploy` (before the CBOR is encoded or a commit
  script exists), and again in `build_reveal_outputs`, which a caller may reach in a
  later process. `pyrxd.glyph.require_mineable_last_time` is public so code building
  through `build_dmint_contract_script` directly can cross the same check —
  `scripts/dmint_v2_mainnet_run.py` now does. `DmintV2DeployResult` gained a required
  `last_time` field.

  The encoder itself still accepts any `lastTime`: it is pyrxd's byte-level mirror of
  Photonic `dMintScript`, and it has to stay able to reproduce the exact bytes of
  contracts other implementations have already deployed. The refusal therefore lives on
  the deploy paths, and `tests/test_reachability_shipped_callers.py` DERIVES the set of
  shipped callers of the encoder from the source and fails if any one of them does not
  cross the check — the guard question asked as "do all the ways cross it?", not "does
  it have a caller?".

  Proven on a node, with a control. `tests/test_dmint_v2_regtest_e2e.py::
  test_v2_adaptive_deploy_via_api_is_mineable_and_the_old_shape_is_not` deploys through
  `prepare_dmint_deploy` -> `build_reveal_outputs` with no `last_time` supplied, PoW-mines
  the first mint and watches a real `radiant-core:v3.1.2` regtest node accept it — for
  ASERT and for LWMA. The control is the same mode with the same retarget bytecode and
  `lastTime = 0`, fully mined: the node refuses it, `16: mandatory-script-verify-flag-failed
  (unknown error)`, in both modes. Without that refusal the acceptances would only show a
  covenant that accepts anything.

  Pre-existing. Upstream `dMintScript` declares the same `lastTime = 0` default, but its
  one deploy call site (`packages/lib/src/mint.ts` at `becf41a7`) passes
  `Math.floor(Date.now() / 1000)`, so Photonic never deploys that shape. pyrxd inherited
  the default and had no call site that could pass anything else.

- **`claim-dmint`'s default claim wrote a `lastTime` the contract's next retarget could not
  read, and the claim `deploy-dmint` prints was refused for every adaptive mode.**
  `--current-time` defaulted to `0`. And once deploy began stamping `lastTime = now`, the
  mint builder's refusal of any `current_time` earlier than `last_time` rejected the printed
  `claim with:` command (it has no `--current-time`) for ASERT, LWMA, EPOCH and SCHEDULE,
  with a reason ("the retarget would overflow") that did not describe those contracts.

  Now:
  - `claim-dmint --current-time` defaults to the wall-clock time when the claim is built.
  - `build_dmint_mint_tx`, which every mint path goes through (the CLI, the public API,
    the example and the mainnet harness), refuses before any grind:
    - a `current_time` below `2**23` for ASERT, LWMA and EPOCH
      (`DAA_MODES_READING_LAST_TIME`);
    - a contract whose stored `lastTime` this mint's retarget cannot read, or that pyrxd's
      retarget mirrors do not model, with the reason;
    - a `current_time` earlier than `last_time` on the 2026-06-16 pre-floor LWMA;
    - one recreated-target case pyrxd will not write;
    - any input the retarget mirror reports the contract's int64 arithmetic cannot evaluate
      (the legacy ASERT and legacy LWMA mirrors and the EPOCH mirror now check this, as the
      v2 mirror already did).
  - Other mints are built, and the contract's own retarget fragment, run under the
    int64/MINIMALDATA evaluator, reproduces the target the builder wrote — checked across
    target times up to the int64 limit, half-lives, targets and both directions.
  - New predicate `is_readable_last_time` (minimal AND bit 31 clear);
    `is_minimal_4byte_scriptnum` still answers the encoding question alone.
  - Deploy: an EPOCH contract with `target_time < 2**max_adjustment_log2` is refused by
    `DmintDeployParams`, `DmintV2DeployParams` and `deploy-dmint`, and a `last_time`
    outside `0..0xFFFFFFFF` is refused as a `ValidationError` in every mode (it used to
    escape as a raw `struct.error`).

  The regtest control that proves a `lastTime = 0` contract is refused by a real node now
  first asserts pyrxd refuses to build that mint, then patches the refusal out so the node
  remains the judge.

- **`claim-dmint` reported an unrecognised retarget formula as a funding shortfall.**
  `UnrecognizedDaaBytecodeError` is both a `DmintError` and a `ValidationError`, and
  `except` clauses are tried in source order, so the `except DmintError` arm caught it
  and told the user "funding can't cover the mint reward + fee — fund the reward address
  with more plain RXD, or lower --fee-rate". Wrong diagnosis and wrong remedy: no amount
  of funding makes an unknown formula mineable. The real reason survived only in
  `__cause__`. There is now an arm above it that names the bytecode. (Reordering the
  base classes would not have helped — the object is a `DmintError` either way.)

- **`claim-dmint` refused honest work after the half-life default moved.** The mint
  builder's `half_life` defaulted to `DEFAULT_ASERT_HALFLIFE`, which changed from 3600
  to 240 on 2026-09-16, so every claim against a contract deployed on the old default
  began failing unless the user restated a value pyrxd had *already read out of the
  contract's bytecode* two lines earlier. `build_dmint_mint_tx(half_life=...)` and
  `claim-dmint --half-life` now default to `None` and use the detected value; supplying
  one still byte-verifies it against the baked Part B and fails fast, naming the baked
  value, before the PoW grind.

- **Every V1 dMint contract pyrxd deployed at difficulty 256 or more can never be minted.**
  `build_dmint_v1_state_script` pushed the target as a fixed `08` + 8 bytes. The V1
  epilogue compares that item with the proof-of-work number as it was pushed
  (`… 81 76 00 a2 69 a2 69`; `OP_BIN2NUM` normalises the hash window, never the target), and
  Radiant reads the operand only if it is minimally encoded. Below 2**55 — difficulty 256 or
  more — an 8-byte push is not minimal, so every mint of such a contract aborts, whichever
  miner found the nonce. This dates from the V1 builder's first version (0.5.0, 2026-05-10).
  The target is now pushed with `pushMinimal`, as Photonic's V1-era `dMintScript` builds it
  (`packages/lib/src/script.ts` at `c8540a6`); a transcription of that builder agrees byte for
  byte at every push width, from `OP_1` to 8 bytes. At difficulty 255 or less the bytes are
  unchanged. A contract pyrxd already deployed with the non-minimal push can never be minted:
  the mint builder, `claim-dmint` and `dmint-estimate` now refuse it in those words, before any
  grind. The same check refuses a negative target.

  The V1 parser had the mirror defect: it accepted only the `08` push, so it could not read
  mainnet V1 contracts deployed at difficulty 256 or more with minimal 6- or 7-byte targets,
  and `claim-dmint` called them "not a dMint contract". Selected by their raw bytes, not by
  pyrxd's parser, mainnet data collected on 2026-09-22 and 2026-09-23 (a survey of contract
  scripts, and the contracts spent by 434 V1 final mints) holds 2,611 distinct V1 scripts.
  324 are at difficulty 256 or more, and 22 of the final mints, across 9 tokens, spent such a
  contract, so the covenant has accepted those targets. All 2,611 now parse, to the numbers a
  raw decode gives, and rebuild byte for byte through pyrxd's builder and the Photonic
  transcription. None carries a non-minimal target, so none carries the push pyrxd's builder
  wrote at difficulty 256 or more.

- **V1 deploys refused `max_height` and `reward` above 0xFFFFFF.** The "3-byte ceiling" came
  from the push widths on the first V1 contracts pyrxd decoded, not from any covenant rule:
  the V1 epilogue reads both as script numbers exactly as V2 does. It refused deploys Photonic
  builds — mainnet V1 contracts carry a max height of 300,000,000 and a reward of
  888,888,888. V1 now has V2's bounds for `reward` (≤ Radiant's money supply) and `difficulty`
  (≤ `MAX_SHA256D_TARGET`), from one function, and `deploy-dmint` names the flag. Its
  `max_height` bound is its own, 2**31 (`MAX_V1_MAX_HEIGHT`): a V1 contract stores its height
  in 4 bytes, and every mint but the last writes the next one with `NUM2BIN(height + 1, 4)`,
  which cannot encode 2**31, so with a larger `max_height` the contract stops at height
  2**31 − 1 with mints left. Mainnet has such contracts (`$BRO`, 696,969,000,000); pyrxd parses
  and mints them up to height 2**31 − 1, and the mint builder, `claim-dmint` and
  `dmint-estimate` refuse the mint from there, which pyrxd would otherwise have built with a
  height the covenant cannot write.

- **`claim-dmint` and `dmint-estimate` judged only a contract's target, and the V1 parser read
  two states wrongly.** A `maxHeight` or `reward` pushed non-minimally or wider than 8 bytes —
  both covenants read these as numbers on every mint — passed, so `claim-dmint` scanned the
  wallet before the mint builder refused the contract with a generic round-trip message; a
  target of 0 passed too, and `dmint-estimate` then raised from `estimate_attempts(0)`. Both are
  now refused with the reason, right after the contract is read. The V1 parser read a height
  field with bit 31 set unsigned, where the epilogue reads it signed (`0x80000000` is 0), and
  ignored bytes after the 145-byte epilogue, which pyrxd's recreated contract then lacked; it
  built the wrong mint for both, and now refuses to read either. On mainnet data collected on
  2026-09-22 and 2026-09-23 (57,068 distinct scripts, of which 2,650 parse as V1 and 53,501 as
  V2 contracts), none is newly refused.

- **A V2 contract's algorithm was read from a tag the covenant never reads.** The V2 state
  carries an `algoId`, but the hash the covenant runs is the opcode after Part A. The parser
  reported the tag, so a contract tagged SHA256D whose covenant runs `OP_BLAKE3` passed every
  SHA256d-only check and `build_dmint_mint_tx` built a mint for it. The parser now takes the
  algorithm from the opcode and refuses a script whose tag disagrees, naming both; the mint
  builder refuses a code section that does not open with that template. On a 2026-09-22
  survey of 53,501 mainnet V2 contract scripts, none is refused and every one parses to the
  same state as before.

- **Every V2 BLAKE3 or K12 dMint deploy was unmineable from birth.**
  `DmintDeployParams.initial_target` gave BLAKE3 and K12 `(2**256 - 1) // difficulty` — for
  any difficulty below 2**192 a number wider than 8 bytes. Part B2 reads the target as a
  script number, and Radiant's `CScriptNum` aborts on an operand wider than 8 bytes, so no
  mint of such a contract could ever be valid. The target is now `MAX_SHA256D_TARGET //
  difficulty` for every algorithm, as canonical Photonic's `dMintDiffToTarget` computes it
  (it takes no algorithm argument; Part B1 cuts the same 8-byte hash window whatever the
  hash opcode). `difficulty_to_target` / `target_to_difficulty` follow; their `algo`
  argument is kept but no longer changes the result. Measured against a transcription of
  Photonic's `dMintScript` over a parameter grid: 56 BLAKE3/K12 parameter sets diverged
  before and 0 after, 9,186 byte-identical sets stayed identical, and 8 BLAKE3/K12 EPOCH
  sets that pyrxd used to refuse now build identically too. Three BLAKE3/K12 V2 contracts on
  mainnet (DM03, RXD2026, VGM) now rebuild byte for byte from their declared difficulty;
  all three have been minted on chain. `MAX_V2_TARGET_256` is kept for imports but is
  no dMint bound.

  A contract pyrxd deployed with the old target can never be minted, by any miner. The
  mint builder, `claim-dmint` and `dmint-estimate` now say so in those words: the builder
  and `claim-dmint` refuse it before any grind, and `dmint-estimate` refuses to print an
  ETA for it (it used to print one, with a note that the target had been "clamped by the
  verifier"; the covenant does not clamp, it aborts).

- **`claim-dmint` ground SHA256d for BLAKE3 and K12 contracts.** pyrxd can deploy these
  but cannot mine them: the bundled parallel miner, `--miner-cmd in-process` and the
  external-miner protocol all grind and verify SHA256d, and the protocol's request carries
  no algorithm. `claim-dmint` never read the contract's algorithm, so a claim against a
  BLAKE3 or K12 contract (several are live on mainnet) ground SHA256d for the whole
  expected time and built a mint the node would reject. It now refuses such a contract
  right after reading it — before the wallet's UTXO scan, the funding scan and any grind —
  naming the algorithm, and passes the contract's algorithm to whichever grinder it runs, so
  each would refuse too. In the SDK, `mine_solution_dispatch(algo=...)` used to drop `algo`
  on the external-miner path; given `algo=` BLAKE3 or K12, both paths now raise
  `NotImplementedError`, as `mine_solution` already did, and `mine_solution_external` takes
  `algo=` and does the same before spawning anything. SHA256d claims, V1 and V2, are
  unchanged. **The SDK grinders compute SHA256d only.** `mine_solution`,
  `mine_solution_dispatch` and `mine_solution_external` default to `algo=SHA256D`, and
  `pyrxd.contrib.miner.parallel.mine` has no algorithm at all: a raw preimage does not say
  which hash its contract runs, so called without the contract's `algo` they grind SHA256d
  for any contract. A caller mining a BLAKE3 or K12 contract must not use them
  (`docs/concepts/parallel-mining.md`, "SHA256d only").

- **V2 deploy parameters had no upper bounds.** `max_height`, `reward`, `target_time`,
  `half_life`, `epoch_length`, SCHEDULE heights and `difficulty` were accepted at any size,
  so a deploy could bake a 9-byte number the covenant cannot read, a `target_time` large
  enough to overflow the ASERT/LWMA retarget's int64 multiply, a reward no transaction can
  pay, or a target of 0. `DmintDeployParams` and `DmintV2DeployParams` (and so
  `deploy-dmint --v2`, before it loads a wallet, naming the flag that was typed) now refuse:
  `max_height`, `half_life` (ASERT), `epoch_length` (EPOCH) and schedule heights above
  2**63 - 1; `reward` above Radiant's money supply; `difficulty` above `MAX_SHA256D_TARGET`;
  and `target_time` above 0xFFFFFFFF seconds in ASERT, LWMA and EPOCH, whose retarget
  compares it with the gap between two timestamps that are each below 2**31 in any mint the
  covenant accepts, so a larger one is a spacing no mint can meet. FIXED and SCHEDULE never read `target_time` as a number, so there it is
  held only to the encoder's 8 bytes. Every value on the mainnet V2 deploys surveyed (and
  every value Photonic's Mint form offers) is well inside every bound. Independently, the
  minimal-push encoder behind every dMint number now refuses anything wider than 8 bytes,
  whichever builder asks — in-range output is unchanged. `deploy-dmint --help` claimed
  `[1..0xFFFFFF]` for `--max-height` and `--reward`; it now gives the bounds above, which V1
  shares except that its `--max-height` stops at 2**31 (see the V1 entry). V1 `difficulty` is now capped at the parameter stage too; a
  target of 0 used to be refused only while the deploy was being built.

- **`claim-dmint` reported a V2 mining timeout as a funding shortfall.** A grind that hit
  `--timeout` (or ran out of attempts) raised `MaxAttemptsError`, a `DmintError`, which
  landed in the "funding can't cover the mint reward + fee — fund the reward address" arm.
  It now says `mining timed out after <N>s without finding a nonce` and how to allow longer
  (`--timeout`), or, when a count rather than the clock ran out, `mining stopped without
  finding a nonce`, with a remedy that changes the search: a different `--op-return` (the
  preimage binds the contract, the funding script and the OP_RETURN, so re-running with the
  same inputs repeats the same preimage), and, for `--miner-cmd in-process` only, a higher
  `--max-attempts`. A V1 claim that exhausts its rerolls said "raise --max-rerolls or
  --timeout"; its rerolls are deterministic (reroll i appends i to the OP_RETURN), so a rerun
  repeats every search first. It now names a different `--op-return`, names `--timeout` only
  if some grind was stopped by the clock, and `--max-attempts` only for the in-process miner.
  The `--op-return` help said "rerolled on nonce exhaustion", which only V1 does; it now says
  so. The funding message's remedy named `--fee-rate`, which `claim-dmint`
  does not have; it now gives the amount to fund (the reward + the fee + 546 photons in one
  UTXO), and says lowering the configured `fee_rate` helps only if it was raised above the
  relay floor, which is the default and the lowest the config accepts. `claim-dmint` also
  maps the mint builder's refusal of a token-bearing funding UTXO to its own headline
  instead of the funding one; that is defensive, since the funding scan already skips such
  UTXOs and no `claim-dmint` run is known to reach it.

- **pyrxd could not build the last mint of a dMint contract.** On the mint that takes a
  contract to `max_height`, the covenant's output-validation block (V2 Part C and the V1
  epilogue carry the same bytes here) does not rebuild the contract: it requires the output at the
  index the mint's scriptSig names (pyrxd always names 0) to be exactly `d8 <contractRef> 6a` —
  the contract singleton pushed into an `OP_RETURN` — and the token ref in the FT reward outputs
  only. `build_dmint_mint_tx` recreated the contract anyway
  on V2, a transaction the covenant rejects, and only after the proof-of-work grind; on V1 it
  asked the state builder for a contract at `height == max_height`, which refuses that as
  born-exhausted, so it built nothing. The final mint now puts the burn at output 0 (value 0;
  the contract's photon joins the change) and leaves the FT reward, the OP_RETURN and the
  change as on any other mint — the shape Glyph-miner builds. It is flagged
  `DmintMintResult.is_final_mint`, `DmintState.next_mint_is_final` says ahead of time, and the
  burn script is `build_dmint_contract_burn_script`. The checks that protect a RECREATED
  contract (its 1-photon value; on V2 a readable `lastTime` and a target above 1) are not
  applied to the final mint, which recreates none; everything the covenant still evaluates is.
  `pyrxd glyph claim-dmint` builds it through the same path, says in its pre-grind summary that
  the claim burns the contract, and reports `final_mint` in `--json`. Pointed at the burn a
  final mint leaves (`--contract <final-mint txid>:0`), `claim-dmint` and `dmint-estimate` now
  say it is a burned singleton rather than "not a dMint contract"; the contract outpoint that
  final mint spent still reads as a contract. `dmint-estimate` also says when the next claim is
  the final one. Proven on a Radiant Core v3.1.2 regtest node for V1, V2 FIXED, and V2 ASERT and
  LWMA contracts whose first mint is their last: the final mint is accepted and mined and the
  contract output is gone; the same final mint recreating the contract instead, with the same
  nonce, is rejected on the script. Five mainnet V1 final mints, rebuilt from the contracts they
  spent, match the chain byte for byte in every output but the change, which is the miner's own
  choice of address and fee.

- **The V1 mint builder trusted `contract_utxo.state` over the script it spends.** Nothing
  checked the state against `contract_utxo.script`, so a V1 script at height 0 of 2 paired with
  a state saying height 1 built the final mint's burn a mint early, which the covenant rejects
  after the proof-of-work grind. V2 already refused a state its script does not carry. The V1
  builder now parses the script and refuses a state that differs from it.

- **`pyrxd glyph inspect` described every extra payload of a multi-glyph reveal two contradictory
  ways (0.24.0).** Each payload after the headline one was listed under "Other glyphs minted in
  this transaction", as read, and also under "Glyph envelopes carrying no full payload" as a
  payload "the reveal reader did not return — the two readers disagree about these bytes". Both
  readers had read it. On the mainnet GLYPH deploy reveal `b965b32d…9dd6`, input 33 was described
  both ways in the terminal, in `--json` and on /inspect/. The `payload_unrendered` report skipped
  only the headline input; it now skips every input the reveal reader read. **This changes
  `--json` output:** `glyph_envelopes` no longer carries a `payload_unrendered` entry for a payload
  that is listed in `metadata_inputs`. The entry is still emitted, with the same words, for an
  input where the envelope classifier sees a full payload and the reveal reader returns nothing.

- **`pyrxd glyph inspect` counted an authority's permissions as if it had read them all
  (0.24.0).** The payload decoder reads no more than the first 64 entries of an `attrs` list, so
  an authority naming 200 permissions printed 32 of them and "... and 32 more not shown". It now
  prints "... and 32 more not shown, of the 64 read" and, only when 64 were read, that the
  decoder reads no more than that many, so the token may name more. The decoder also drops
  entries that are not text, and the payload does not say whether it did, so a list read short
  of 64 is called neither whole nor cut. **This changes human output** for an authority with more
  than 32 permissions read. `--json` is unchanged. /inspect/ says the same.

- **CEK wrapping could not interoperate with Photonic, and said it could (v0.6.0–0.24.0).**
  `wrap_cek_x25519` derived its KEK under `b"glyph-kek-v1"`. Photonic split that string into
  `glyph-kek-classical-v1` / `glyph-kek-hybrid-v1` on 2026-05-16 (`8e6bb6e`, under a commit
  titled "C4: Add transaction confirmation modal") as downgrade
  protection — binding the HKDF info to the mode so stripping the ML-KEM ciphertext cannot still
  decrypt. pyrxd's `kem.py` was first committed 2026-05-18, AFTER that split, so the two sides
  NEVER derived the same KEK on this path and could not exchange
  encrypted Glyph content, while `pyrxd/__init__.py` and the 0.22.0 entry below both stated
  byte-compatibility flatly. **The 0.22.0 claim is wrong as written and is corrected here rather
  than edited, since released sections are frozen:** the draft-irtf-cfrg-xchacha-03 Appendix
  A.3.1 vector it cites covers the raw AEAD only and never touched the KEM path, and the
  Photonic interop fixture that appeared to cover it was generated 2026-05-18 — two days AFTER
  the upstream change — recording `photonic_commit: "UNKNOWN"`.

  pyrxd now emits `glyph-kek-classical-v1`, the correct string for the X25519-only path it
  implements. `unwrap_cek_x25519` still reads the legacy spelling, so content pyrxd sealed in
  that window stays readable; `unwrap_cek_x25519_detailed` reports which derivation succeeded so
  a caller can re-wrap it, and `allow_legacy_info=False` refuses the fallback. The retry is not a
  downgrade hole: both values are fixed constants, the AEAD tag still has to verify, and neither
  is Photonic's hybrid string. The `UnwrappedCEK` it returns keeps `cek` out of `repr`.

- **Photonic still could not open a pyrxd recipient wrap after the KEK fix: the AAD was wrong
  too (0.24.0).** A wrap's AAD is its caller's choice, and `build_timelock_mint` — so
  `GlyphClient.mint_timelocked_nft` and `pyrxd glyph timelock-mint --recipient` — bound the raw
  32-byte `sha256(cek)`. Photonic's app binds the UTF-8 TEXT of the on-chain `crypto.cek_hash`
  (`"sha256:<hex>"`, 71 bytes) everywhere it wraps or opens a recipient slot
  (`packages/app/src/encryptionService.ts`,
  `packages/app/src/components/EncryptedContentUnlock.tsx`, at `becf41a7`), and
  has since before pyrxd's `kem.py` existed. No REP settles it — REP-3006 defines AAD only for
  the content AEAD, and REP-3008's wrap publishes its own `aad` field — so the wallet is the
  reference. Measured against Photonic's own `decryptContent`: 0 of 8 pyrxd mints opened
  before, 16 of 16 after, with Photonic → pyrxd 16 of 16 the other way. The mint now wraps
  under `pyrxd.glyph.timelock.cek_wrap_aad(cek_hash)`. The old comment cited "REP-3006 and
  Photonic's encryption.ts". It paraphrased Photonic's LIBRARY doc, which at `becf41a7` says
  "@param aad ... (REP-3006: use cek_hash bytes)". That phrase is ambiguous (the digest's bytes or
  the string's bytes) and its REP citation is unsupported: no REP mentions `cek_hash`. Photonic's
  APP resolves it as the UTF-8 string, and the ambiguity is the likely origin of pyrxd's
  raw-digest choice. Pinned by a vector generated through Photonic's APP service
  (`scripts/gen-photonic-vectors/gen-app-path-vector.ts`), which pyrxd's mint reproduces
  byte-for-byte from the same randomness. This is a wire-format change; see Changed (breaking).

  What this does NOT fix: Photonic's unlock SCREEN still cannot fetch pyrxd-minted ciphertext.
  Before it calls `decryptContent` it requires `main.b`, or both `crypto.locator` and
  `crypto.locator_nonce` (`EncryptedContentUnlock.tsx`, `assertStorageAvailable`), and pyrxd
  writes neither `main.b` nor `locator_nonce`. Per that source a pyrxd timelock mint stops at
  "Storage Locator Missing" there (read from the source, not rendered). The interop proved here
  is the `decryptContent` step, handed the ciphertext. The storage gap predates this release and
  is not addressed in it.

- **A Photonic-minted token with EMPTY encrypted content lost its `encrypted_main` on decode.**
  Photonic encodes zero bytes as zero chunks (`Math.ceil(0 / CHUNK_SIZE)`), so its app records
  `main: {size: 0, chunks: 0}`. `EncryptionMetadata.from_dict` refused any `chunks < 1`, and
  `decode_payload` drops a field that fails to parse, so such a token read as having no encrypted
  main at all. `{size: 0, chunks: 0}` is now accepted; zero chunks with nonzero size, and any
  negative count, are still refused. Measured against Photonic's app service: of 12 random 0-byte
  mints, pyrxd kept the field, unwrapped strictly and decrypted to empty 0 of 12 times before,
  12 of 12 after. Pinned by `app_encrypt_content_recipient_empty`, Photonic's real output.

- **`verify_burn` reported valid Photonic burns as "no burn proof output found".** The read cap
  on a burn proof's CBOR was 8,192 bytes; Photonic builds proofs up to 131,072
  (`MAX_CBOR_SIZE = 128 * 1024`, `burn.ts`), so any proof between the two parsed as absent. The
  cap is now 131,072 on both the write and read side, inclusive, as Photonic's writer is.
  `parse_burn_proof` also gained a PUSHDATA4 branch: above 65,535 bytes the encoder already
  emits PUSHDATA4, and without the branch pyrxd would have written proofs it could not read
  back. A push whose declared length runs past the end of the script is refused.

- **`pyrxd glyph inspect` showed a reveal's name, ticker and attributes without checking them
  against the commit they were revealed from.** A commit output carries `payload_hash`, the
  `sha256d` of the envelope CBOR it commits to. The headline payload was the first `gly` push in
  the first input that decodes, and nothing compared it with any hash or with the outputs, so the
  metadata on screen need not be what any commit committed to, nor describe any token the
  transaction created: given inputs `[decoy, real]`, the decoy's envelope was the one shown.
  Nothing is refused, because honest multi-input reveals must keep working. Instead:
  - **The headline is a payload that mints.** It is now the first payload whose input's outpoint
    the transaction's outputs push as a ref (`OP_PUSHINPUTREF` or `OP_PUSHINPUTREFSINGLETON`,
    found by walking the opcodes, not by a byte search); only if none mints is it the first
    payload, as before. `GlyphInspector.find_reveal_metadata` keeps its first-wins rule.
    `metadata.mints` and each `metadata_inputs` row's `mints` say whether the transaction
    creates a ref from that input's outpoint, `metadata.of_n_minted` counts those, and
    `metadata_inputs_not_listed` gains a `minting` count. When not every payload mints, the
    headings read "1 of N payloads here, M minting a token" and "Other payloads in this
    transaction (k), j minting a token", a payload that mints nothing is marked "mints no
    token", and a headline that mints nothing gets a `token:` line saying "this input mints no
    token here". **This changes human and `--json` output** for a transaction whose first
    payload mints nothing.
  - **`metadata.payload_binding`** (`{"state", "reason"}`) says what the attribution is worth:
    - `bound` — the attributed input spent an NFT or FT commit (the template whose
      `OP_REFTYPE_OUTPUT` operand is `OP_2` or `OP_1`, bare or behind a delegate prefix) whose
      `payload_hash` is the `sha256d` of exactly the envelope shown, AND the outputs carry that
      commit's outpoint as the ref type it demands, read as Radiant Core's `getRefTypeOutput`
      reads it. `first_ref_output` and `ref_output_count` say where. It says the payload is that
      token's, and nothing about other outputs or about who wrote either. It checks no
      signature and not the delegate burn a delegate-prefixed commit also demands, so it does
      not mean a node would accept the transaction.
    - `bound-no-token` — the same hash match against a DAT commit, which creates no token, so
      the payload describes no output of the transaction.
    - `mismatch` — the commit committed to a different payload.
    - `commit-unsatisfied` — the hash matches, but the outputs do not carry the commit's ref as
      it demands.
    - `not-a-commit` — the spent output is not a commit template pyrxd recognises. That is not
      evidence that nobody committed: mainnet has a 65-byte hash-lock commit with no `dat` push
      that neither pyrxd's nor Photonic's builder emits, and the DAT reveal spending it reads
      this.
    - `unchecked` — the spent output was not supplied (an offline `classify_raw_tx` call), or it
      was fetched and could not be used, in which case a `detail` key says why.

    A node rejects the spend in `mismatch` and `commit-unsatisfied`, so both are marked `***` in
    the terminal and drawn as a warning on /inspect/ (`PAYLOAD_BINDING_WARNING_STATES`). A
    pre-release review ran these cases against a regtest node: it rejected every
    `commit-unsatisfied` case and the `mismatch` case, and accepted the honest NFT and FT
    reveals, which read `bound`.
  - **`glyph inspect <txid> --fetch` and /inspect/ fetch the spent transaction of each minting
    payload's input**, at most 8 per transaction; the classification lists them as
    `binding_candidates`, and a reveal minting one glyph costs one extra
    `blockchain.transaction.get`. A `bound` payload then heads the card over one that merely
    mints. Every other minting payload's row gets `binding_state` (with `binding_detail` and
    `binding_warning`); one whose fetch failed or was past the limit reads `unchecked` with the
    reason, `metadata.bindings_past_cap` counts those past the limit, and a headline that is not
    `bound` while another minting payload went unchecked carries `payload_binding.unsettled`,
    saying it is not settled. A failed fetch leaves the rest of the report standing.

  `metadata.input_outpoint` names the outpoint the attributed input spent. **This adds to
  `--json` and human output:** the `metadata` keys above, and under "Reveal metadata" the lines
  `payload_binding=<state> — <reason>` (marked `***` on `mismatch` and `commit-unsatisfied`),
  `why: <detail>` when there is one, the `unsettled` line when there is one, and
  `spent outpoint: <txid:vout>`. New in the SDK:
  `classify_raw_tx(..., spent_scripts={input_index: locking_script})`, and in
  `pyrxd.glyph.inspect`: `spent_output_binding`, `spent_output_bindings`, `apply_bindings` and
  `classify_with_bindings`; and `GlyphInspector.extract_reveal_cbor`, which picks the push by the
  rule the metadata decoder uses, so the hash is over the envelope actually displayed.

- **One oversized or self-referencing value in a transaction's Glyph data could crash or stall
  `pyrxd glyph inspect` (0.24.0).** CPython refuses to turn an integer of more than 4,300 digits
  into text, and CBOR carries integers of any size, so a bignum in a burn proof's `amount`, a
  TIMELOCK's `crypto.timelock.unlock_at`, or any value in a mutable-glyph update envelope made
  `inspect <script>` and `inspect <txid> --fetch` exit with a traceback, in human and `--json`
  mode, however honest the rest of the transaction. Other chain CBOR cost far more than its size:
  a decimal fraction (CBOR tag 4), an integer `main.b` expanded into media, and CBOR value-sharing
  tags (28/29) nested so each level doubles the work. Now:
  - What `classify_raw_tx` and `inspect_script` return (and so `--json`, the terminal and
    /inspect/) is walked once on the way out, in bounded time. An integer wider than 1,024 bits
    becomes the string `"<oversized integer: N bits>"`, a container that contains itself
    `"<cycle: this value contains itself>"`, and anything nested deeper than 32 levels a string
    saying so. **This changes `--json` output** for those values only: a field that is normally a
    number can arrive as that string.
  - `decode_payload`, `decode_update_payload`, `parse_burn_proof` and `parse_reveal_proof_script`
    decode through the new `pyrxd.glyph.payload.loads_chain_cbor`, which refuses a value in which a
    non-empty container appears twice (every cycle included). pyrxd's writer never enables CBOR
    value sharing.
  - Integers read from chain CBOR go through the new `pyrxd.security.json_guards.cbor_int`
    instead of `int()`. It accepts an `int`, and also a whole float up to 2**53, because cbor-x
    (Photonic's encoder) writes every number of 2**32 or more as a float64. It refuses `bool`,
    strings, `Decimal`, `Fraction`, and fractional, non-finite or larger floats, each with its
    reason.
  - A burn proof's `amount` is kept only as a count in `0..2**63-1` (`MAX_BURN_AMOUNT`). Anything
    else is left out with its reason in the new `BurnProof.amount_withheld`, which `--json`
    carries as `burn.amount_withheld` and the terminal and /inspect/ print as "withheld —
    <reason>". `build_burn_proof_script` refuses the same amounts, and any amount that is not an
    `int`, so pyrxd cannot write a proof it will not read back.
  - `pyrxd.glyph.inspect.sanitize_display_string` returns a bounded string for any non-string
    argument (`None` stays `None`). It used to return the argument unchanged.

  Also fixed by the burn change: **a Photonic burn proof of 2**32 units or more read as naming no
  amount.** cbor-x writes such an amount as a float and the reader kept only integers, so
  `amount` was `None`. It is now read as the integer it is, up to 2**53 (checked against proofs
  encoded with cbor-x 1.6.0, `tests/fixtures/photonic_burn_proofs_cbor_x.json`).

  **Newly refused input.** These refusals apply to every caller of the decoders, not only to
  inspect. A payload whose `v` or `dmint` number is a string, a boolean or a fractional float
  (which `int()` used to coerce) now fails to decode; the same value in a royalty, timelock or
  encrypted-`main` field drops that field. A CBOR value with a repeated container now fails to
  decode. No mainnet payload corpus has been run against these refusals.

- **WAVE names built by `build_wave_metadata` from a qualified name were never registered by
  the public indexer (v0.6.0–0.24.0).** It wrote the string it was given into `attrs.name` and
  left the top-level `name` empty. Given a qualified name (`"alice.rxd"`, the form its docstring
  showed), RXinDexer's claim path validates `attrs.name` against `a-z 0-9 -`, refuses the `.`,
  and skips the claim without an error, so the reveal confirmed, its fee was spent, and the name
  never resolved. Given a bare label (`"alice"`), it wrote `attrs.name = "alice"`, which the
  indexer registers. Both are checked by running RXinDexer's own claim path, from its files
  vendored at `ca8a6a4e` (`electrumx/server/wave_index.py` among them, which pyrxd also
  drift-pins); no pyrxd-built claim has been checked against a live indexer. pyrxd now writes
  Photonic's field set
  (`createWaveNameMetadata`, Photonic-Wallet `packages/lib/src/wave.ts` at `becf41a7`). The bytes
  equal those of mainnet claim `f644794b…`, which the public indexer resolves. A regtest node
  confirms the new claim.

  Names already minted this way cannot be repaired by an update envelope, because the indexer
  applies updates only to names it registered. Registering the label again is a new, first-come
  claim. A commit made by 0.24.0 and not yet revealed can still be revealed with
  `allow_unregistrable_wave=True`, which recovers the commit's value. Whether that claim
  registers is the indexer's rule, not pyrxd's: the dotted `alice.rxd` shape does not; a bare
  label the indexer accepts and pyrxd now refuses (`ab`, `Alice`) does, and owes the
  registration fee, which the reveal builders return for it.
  `GlyphBuilder.prepare_wave_reveal`'s docstring gives the recipe for rebuilding the
  0.24.0 bytes, checked against every release from v0.6.0 to v0.24.0. A wrong rebuild is
  rejected by consensus and the commit stays unspent to retry; a regtest case proves both.

- **The WAVE builders would build a name that imitates another one (v0.2.0–0.24.0).**
  `casіno.rxd` has a Cyrillic `і`, and its TR39 skeleton equals `casino`'s. It passed both
  `build_wave_metadata` and `GlyphBuilder.prepare_wave_reveal`. The label rule above is ASCII
  only, so every non-ASCII look-alike is refused on every path that writes a claim, including
  U+212A KELVIN SIGN, which lower-cases to `k`. An ASCII look-alike such as `paypa1` is not
  refused.

- **`decode_payload` dropped a token `name` longer than 64 characters.** A WAVE name with a
  61–63 character label is 65–67 characters, so pyrxd could not read back names it now writes.
  The cap is 200, RXinDexer's token-name cap (`glyph_index.py:1465`).

- **`pyrxd glyph inspect --verify-wave` (0.23.0) never returned a name with the shipped
  configuration, and `WaveResolver.resolve` could not resolve a qualified name.** There were
  three causes.
  - RXinDexer's `wave.resolve` takes the bare label and refuses the `.` in `alice.rxd`.
  - `wave.reverse_lookup` takes an Electrum scripthash and answers with a list of objects. pyrxd
    sent the qualified name and a base58 address, and turned each answer into a string.
  - Of the two default mainnet servers, only the second runs the RXinDexer extension (measured
    2026-09-24). The first answers every indexer method with JSON-RPC `-32601`, and indexer
    calls were never retried on the next server.

  Now:
  - `WaveResolver.resolve` sends the label (lower-cased, domain dropped) and raises
    `WaveResolverError` on an `{"error": …}` answer.
  - `WaveRecord` gains `ref`, `status` and `reveal_txid`, and re-qualifies a bare label.
  - `RxinDexerClient.wave_reverse_lookup(address)` sends the scripthash of the address's P2PKH
    script and drops the entries the indexer marks expired.
  - A `-32601` answer surfaces as `RpcMethodNotFound`. For a read-only indexer call,
    `FailoverElectrumXClient` moves on to the next server without dropping or demoting the
    first. Every `RxinDexerClient` method is a read and is sent that way. Core ElectrumX calls,
    broadcast and the chain check keep their previous fault handling.

  Measured on mainnet on 2026-09-24 with the default configuration: `--verify-wave` went from
  "lookup failed (-32601)" to resolving 14 names. The 0.23.0 entry for `--verify-wave`
  describes a lookup that always failed with the defaults; it is corrected here rather than
  edited, since released sections are frozen.

- **`WaveResolver.check_available` and `RxinDexerClient.wave_check_available` reported every WAVE
  name as available, registered ones included (v0.6.0–0.24.0).** RXinDexer answers
  `wave.check_available` with a mapping that carries an `available` key; the client returned
  `bool(result)`, which is `True` for every mapping. `WaveResolver.check_available` also sent the
  qualified name (`alice.rxd`), which RXinDexer refuses because `.` is not a WAVE character. Now
  `WaveResolver.check_available("Alice.rxd")` sends the label, trimmed and lowercased (`alice`),
  and `RxinDexerClient.wave_check_available` returns the answer's `available` value, raising
  `RxinDexerError` for an `error` answer, for an answer that is not a mapping, and for one with no
  boolean `available` (`WaveResolver.check_available` wraps these in `WaveResolverError`).
  `RxinDexerClient.wave_check_available` expects the bare label: passed `alice.rxd`, it now raises
  where it used to return `True`. RXinDexer answers from the blocks it has indexed, not the
  mempool, so `True` means no confirmed registration: a rival claim that is not yet mined is not
  seen (read from RXinDexer's source at `ca8a6a4e`).

- **`mnemonic_from_entropy(b"")` and `mnemonic_from_entropy("")` returned a random mnemonic
  instead of an error (v0.2.0–0.24.0).** The function tested `if entropy:`, so empty entropy took
  the no-argument branch and generated fresh random entropy: a caller whose entropy source had
  returned nothing got valid-looking words and no error. Empty `bytes` and `str` now reach the
  length check and raise `ValidationError("invalid entropy bit length")`. Only `None`, the
  default, generates random entropy. `pyrxd wallet new` always passes 16 or 32 random bytes and
  was not affected.

- **The `/inspect/` page showed a HashMark v2 record's signer and said nothing about its
  signature (0.24.0).** pyrxd runs in the page under Pyodide without `coincurve`, so
  `verify_attestation` returned `UNVERIFIABLE` for every record, and the page had no branch for
  that outcome. `/inspect/` and `/verify/` now load a vendored `@noble/secp256k1` 3.2.0 (MIT)
  and register it with `set_recovery_backend`, so a v2 record reads `VERIFIED` or
  `DOES NOT VERIFY`. The curve library and its bridge are each downloaded once and checked
  against the SHA-256 digests in the site's manifest, and the page imports those checked bytes
  (from `blob:` URLs), never the files' own URLs. The manifest is served by the same deploy, so
  this does not hold against a compromised deploy of the documentation site. Only the
  public-key recovery runs in JavaScript; the signed statement, the hashing, the range and
  low-S checks and the comparison with the committed signer stay in pyrxd's Python. If the curve
  cannot load, records read `NOT CHECKED`, not `DOES NOT VERIFY`. Every signature outcome names
  the chain it was checked against, or assumed when no check ran. Served from the documentation
  site; not in the wheel.

- **`/inspect/` drew a fetch that finished after the reader had moved on (0.24.0).** A slow
  Fetch overwrote the result of a later Clear or of a newer input. The page now draws nothing
  from a fetch the reader has moved on from, and a superseded fetch makes no further requests.

- **`/inspect/`'s protocol banners described the output script from the payload's marker
  (0.24.0).** CONTAINER, ENCRYPTED, TIMELOCK, AUTHORITY and DAT payloads were said to sit on
  "an ordinary Glyph NFT" whatever the outputs held. Each banner's sentence about the outputs now
  comes from whether the input mints a token. The WAVE banner no longer says WAVE support in
  pyrxd is deferred; it says the page shows the claim as the payload states it and does not ask
  an indexer.

- **`verify_attestation` raised `TypeError` for a hand-built record with a field of the wrong
  type (0.24.0).** `algorithm_id=None`, for one, reached a format call. Such a record now gets
  `INVALID_SIGNATURE` with the reason, after the signature's own checks, and `algorithm_id=True`
  is refused rather than verified as algorithm 1.

- **After a mint's commit was broadcast, `mint-nft` could lose track of it (0.24.0 and
  earlier).** Declining the reveal prompt printed "aborted by user … re-run". A network failure
  on the reveal printed only "check that the server is reachable". A confirmation timeout said
  "Not confirmed: nothing is stranded — re-run the command", which is false when the commit
  confirms later. Ctrl-C left no record at all. Re-running minted a second commit, and the first
  one's value stayed locked in its hashlock output. Every exit after the commit now prints the
  commit, the value it holds, where its record is, and the `resume-mint` command that finishes
  it. It never says "re-run". `--json` also puts a recovery document on stdout. The printed
  command states the mint's fee choice, names a wallet under the home directory as `~/…`, repeats
  `--electrumx` when one was given on the command line (with any password in the URL replaced
  by `<password>`), and adds `--passphrase`, which prompts, when the wallet was opened with a
  BIP39 passphrase; the passphrase is never printed. A paying command for a treasury other than
  the published one is printed only from `mint-nft`'s own `--wave-treasury`; any other command
  shows `<ADDRESS>` there for the operator to type, so an edited record cannot supply a
  ready-to-run command that pays it.

### Changed

- **`pyrxd regtest` builds and runs Radiant Core v3.1.2, not v3.1.1.**
  `pyrxd.devnet.DEFAULT_RADIANT_VERSION` is now `"v3.1.2"`. `pyrxd regtest setup` builds
  `radiant-core:v3.1.2-amd64`, and `pyrxd regtest up` starts that image. An image built by an
  earlier pyrxd is not used: until `setup` is run again, `up` refuses with "regtest image
  'radiant-core:v3.1.2-amd64' is not present locally". So after upgrading, run
  `pyrxd regtest setup` and then `pyrxd regtest up --fresh` (which wipes the chain). Between the
  two Radiant Core releases, the sources pyrxd vendors as its consensus reference differ only in
  two `src/validation.h` defaults (`DEFAULT_MAX_REORG_DEPTH` 6 → 69,
  `DEFAULT_FINALIZE_HEADERS_PENALTY` 100 → 0); the script-interpreter sources are byte-identical.

- **`Endpoint.key` treats more spellings of one server as one endpoint.** It used to fold case
  and a trailing slash. It now also folds a written-out default port (`wss://h` and
  `wss://h:443`), a trailing dot on the host, and IP literals written in different forms, so a
  profile that listed one server under two such URLs keeps one endpoint. The new
  `Endpoint.source` (the canonical host alone) is what HashMark §7.6 form 2 counts as a source.

- **`JsonFilePendingStore` no longer changes the mode of a directory it reaches through a
  symbolic link.** It makes its own directory 0700 through a descriptor opened with
  `O_NOFOLLOW`; a store directory that is itself a link is used as it is, and its target's mode
  is left alone. Before, the target was made 0700.

- **The sdist carries verbatim RXinDexer files (MIT, with their licence) under
  `tests/vendor/rxindexer/`,** at commit `ca8a6a4e`, so the tests can run the indexer's own WAVE
  claim path. Nothing in the installed package imports them, and they are not in the wheel.

## [0.24.0] — 2026-09-14

### Security

- **`sign(k=...)` emitted DER a Radiant node cannot accept, and every release from 0.2.0 to
  0.23.0 shipped it.** `_sign_custom_k` carried a second, private copy of the DER encoder that
  wrote `r` and `s` as FIXED 32-byte integers with no `lstrip(b"\x00")`. DER forbids a leading
  zero byte that is not needed to keep the integer positive, so below 2**247 — about 1 in 512
  for `r`, 1 in 256 for `s` once low-s halves its range, roughly 1 signature in 171 — the
  encoding is non-minimal. Radiant applies `SCRIPT_VERIFY_STRICTENC`, mandatory under FORKID,
  so such a signature is not merely unusual: **it cannot confirm.**

  Measured against this project's own strict decoder, which documents itself as applying every
  rule Radiant applies when it validates a signature: **14 of 2,000** signatures over random `k`
  rejected before the fix, **0 of 2,000** after. Two independent re-measurements agree — 22 of
  4,000 → 0, and 12 of 2,000 → 0.

  The rate understates it, because the only production call site is `RPuzzle.unlock`
  (`script/type.py`) and **an R-puzzle pins `k`, so it pins `r`.** For the ~1/512 of puzzles
  whose `r` carries a redundant leading zero, EVERY unlock a released pyrxd builds is
  node-rejected: that puzzle is unspendable through this SDK and retrying cannot help, because
  nothing about the retry changes `r`. The `s` half varies with the transaction and is
  retryable; the `r` half is not. `RPuzzle` has no caller inside `src/`, so the exposure is SDK
  consumers driving it directly rather than anything the CLI does.

  **If you never call `sign(k=...)`, you were never affected.** That is worth stating plainly,
  because "every release from 0.2.0 to 0.23.0" reads like a fleet-wide problem and it is not.
  `Transaction.sign()` — which is what the CLI, the wallet, every glyph mint and commit/reveal,
  the swap legs and every `unlocking_script_template` go through — takes the other branch:
  coincurve/libsecp256k1 with RFC 6979 deterministic nonces, which produces minimal DER and
  normalises low-s itself. Exactly one line in `src/` passes a custom `k` (`script/type.py`, in
  `RPuzzle.unlock`), and nothing in `src/` calls `RPuzzle`. Upgrading is still worth doing; it
  is not an emergency unless you drive R-puzzles yourself.

  The fix DELETES the duplicate rather than patching it: `utils.serialize_ecdsa_der` already
  enforces low-s *and* minimal integer encoding, and was already imported in `keys.py` — two
  lines above a hand-rolled encoder that had been wrong since the first public release.

  **Correcting the record, which is the reason this entry is long.** The commit that removed it
  (57466cd, #669) states in its message: *"No live defect: the shipped implementation is
  correct."* That is false. The sentence was written before the defect was found, during the same
  review that found it; the correction was posted as a PR comment, and a PR comment does not reach
  a commit message. The message is now permanent in the git record and cannot be amended, so the
  correction lives here. Anyone reading 57466cd should read this entry instead.

- **A seven-reviewer panel over the Glyph write sides, and the fixes it forced.** As with the
  form-2 stack, NONE OF THIS REACHED A RELEASE — the write sides are unreleased. Recorded because
  the shape of the mistakes is reusable.

  The finding worth reading is about testing, not code. **The delegate commit prefix — the only
  consensus enforcement in the whole delegate scheme — had no byte-level test.** The single
  assertion anywhere was `len(...) == 56`, and `split_delegate_commit_prefix` validated a prefix by
  REBUILDING it with the same builder, which proves self-consistency, not correctness. Measured:
  changing the `OP_1` at offset 54 to `OP_2`, so the covenant demands TWO burn outputs, kept the
  length at 56 and **passed 12,490 tests** — while making every honest delegate mint node-rejected
  and stranding both the commit photons and the delegate token spent to create it. The other two
  scripts added by the same feature each had a regex pinning their bytes and the equivalent plants
  against them DO fail; the prefix was the one with no second spelling. It now has a
  hand-written byte literal, a per-opcode assertion naming which consensus rule each byte carries,
  and `DELEGATE_COMMIT_PREFIX_RE` that the splitter matches instead of rebuilding.

  - **`verify_burn` refused every burn proof Photonic Wallet has ever written.** pyrxd wrote
    `"<txid>:<vout>"`; Photonic writes `Outpoint.toString()` — txid hex then the vout as 8
    big-endian hex digits, no separator — on both sides, in `createBurnProof` and in `validateBurn`.
    Neither project emitted the other's form, so every real proof was rejected with a sentence that
    was itself false: "the burn proof names X, not Y", about a proof naming the same token. Both
    spellings are accepted now; a proof naming a DIFFERENT token is still refused in either.
  - **`verify_authority_gate` answered about whichever item the caller passed.** It took only
    (script, authority), so handing it item B's genesis output while asking about item A returned
    `ok=True` with basis GATE. No forgery — a substitution was enough, and the function could not
    notice although B's ref was in the bytes it was given. `item_ref` is now keyword-only and
    REQUIRED, so the unbound call is not expressible.
  - **`prepare_delegate_setup` stripped covenants from the parents it was re-creating.** It rebuilt
    each parent with `build_nft_locking_script(parent_owner_pkh, ref)` — the exact hazard
    `prepare_authority_gated_reveal` documents forty lines away and refuses, because rebuilding
    from a PKH strips whatever the parent carried. A container or author that is itself
    authority-gated, mutable, or soulbound came back as a plain 63-byte NFT (ref preserved,
    covenant gone) in the one transaction whose purpose is to leave the parents untouched before
    they return to cold storage. It now takes `parent_scripts` — the parents' own current scripts —
    and cross-checks each against its ref. That also makes the older hazard the removed
    `parent_owner_pkh` guarded against unrepresentable: a parent keeps paying whoever it paid.
  - **The CLI printed none of the caveats.** Five new row types had no branch in the human
    renderer, so `pyrxd glyph inspect` showed `type: op_return-burn` and nothing else — while the
    browser rendered the claims and the note in full. The sentences that exist to stop over-trust
    ("anyone can write one about any token"; "gated on this authority NOW — the holder can transfer
    to a plain NFT script and drop the gate") reached no terminal. The `note` is now printed
    generically for every row that carries one, so the next type added cannot repeat this.
  - **An expired authority was indistinguishable from a live one, on BOTH surfaces.**
    `metadata.authority` — issuer, scope, permissions, expiry, `expired`, and the `problems` list
    saying the expiry did not even parse — was computed by the classifier and rendered by nobody.
    Both renderers show it now, and `problems` goes through the sanitiser its siblings already
    crossed (measured: `repr()` escapes bidi overrides but NOT combining marks, 40 of which
    survived).
  - The three regtest suites proving these on a node were in **no CI workflow** — so "measured on a
    node" was true only of hand runs. They are in `integration.yml` and the `test-regtest` task now.

  **Scope, stated plainly rather than implied:** the four write sides are **builder-level**.
  `GlyphClient` and the CLI cannot mint a delegated, authority-gated, DAT or burn transaction, and
  the glossary said the opposite ("ships no `prepare_authority_*` builder — you cannot mint one
  with pyrxd today"). `tests/test_glyph_write_sides_are_builder_only.py` pins that scope in both
  directions, so if one gains a production caller the claim fails rather than rotting.

  Also corrected: the CHANGELOG listed `has_permission` as shipped when the spec deliberately
  records that pyrxd ships none, and "each mint burns one" was wrong in three places — the covenant
  requires exactly one burn output per REVEAL and does not count mints, so N commits can share one
  reveal and one burn marker. Anyone metering a delegated collection by counting them undercounts.


- **The HashMark §7.6 form-2 stack was re-attacked before it shipped, and the walker was reading
  the wrong bytes.** NONE OF THIS EVER REACHED A RELEASE — every defect below is in unreleased
  code from the same branch, found by a seven-reviewer panel across two model families and fixed
  here. It is recorded because the shape of the mistakes is reusable, not because a published
  version was affected.

  The keystone: a mutable output's script commits to `payload_hash`, and measured on every real
  mainnet step of two WAVE chains that is exactly `sha256d` of the step's envelope CBOR. The
  walker had been reading "the first `gly` push in any input" instead, which let the publisher
  choose the record — a decoy envelope in an earlier input replaced it wholesale, and a readable
  decoy in front of an unreadable envelope flipped `complete` False→True, defeating the degrade
  the module advertises. `walk_mutable_chain` now accepts only the envelope the covenant commits
  to.

  - **Two claimants for one outpoint now degrade instead of racing.** The spender was chosen with
    `sorted(pool)`, so one fabricated conflicting txid ground to sort first hijacked the chain —
    and the real confirmed update was then reported in `excluded`, i.e. the walk asserted the
    truth did not belong to the token. Nothing in the walk can tell a real spend from a forged
    one, so two claimants is an ambiguity it refuses to resolve.
  - **One source may no longer supply both the candidate set and the tip proof.** Omitting the
    later updates AND certifying the earlier tip takes two lies from one endpoint and produced
    `complete=True` over a stale record with an empty reason. Unattributed sources count as
    possibly-identical.
  - **Block heights are validated and required to be non-decreasing.** `(h or 0)` turned `False`
    into height 0 — before any mark — and a JSON string raised `TypeError` out of a function
    documented as always degrading. Heights along a spend-ordered chain cannot decrease, so a
    decrease now degrades; enforcing it also makes the in-range filter a genuine prefix, which is
    what `fold_chain(through_index=...)` folds. Previously a step the range calculation had
    EXCLUDED was folded in anyway and its target reported authoritatively.
  - **"The record is not known" is now one derived set, not three hand-kept tuples.** They had
    already drifted: `fold_chain` listed only `unreadable`, so an `unbound` step folded as a
    readable no-op; and a step whose output commits to a payload nobody revealed was in no list at
    all, folding as "unchanged" and reporting the previous target as current.
  - **Form 2 refuses an ambiguously encoded envelope.** `cbor2` silently discards trailing bytes
    and takes the LAST of a repeated key, so one committed blob had two readings — a
    cross-implementation split on exactly the question form 2 answers. This narrows the CLAIM, not
    the decoder: `decode_payload` is unchanged, because six real envelopes is not evidence enough
    to start refusing mints.
  - **A walk no longer costs `steps x candidates` round trips.** Measured on the three-step
    mainnet chain with a 1,000-txid discovery hint: 3,007 fetches before, 1,004 after. `max_steps`
    is validated too — a cap below 1 made the loop body unreachable, so the walk returned the mint
    as the tip with an empty reason.
  - **Publisher-chosen envelope text can no longer own the screen.** Values were truncated and
    KEYS were not, so a 100,000-character key rendered in full — a 200,004-character line,
    measured — and nothing capped how many entries an envelope may list. Both the CLI and the
    `docs/inspect_static` page now cap length and count, and state what was dropped. The page had
    never rendered the envelope block at all, so on the web a mutable glyph's UPDATE showed as an
    ordinary transfer and an unreadable envelope showed as nothing.
  - **There is now actually one push walker.** `_scriptsig_pushes` claimed in its own docstring
    that there was "one walker rather than two that can drift" while `_parse_reveal_scriptsig`
    kept a hand-rolled copy — and the two had drifted in both directions: the copy bailed at
    `OP_0` (which every real MUT unlock ends with) and clamped truncated pushes into
    plausible-looking short items.
  - `MAX_CHAIN_STEPS`, `RECORD_UNKNOWN_KINDS`, `EXPIRY_UNKNOWN` and `UNVERIFIED_CAVEAT` are
    exported from `pyrxd.glyph`. Comparing `verdict.expiry` previously meant importing a private
    module or retyping the string, which is how "unknown" quietly becomes "not expired".

  Each fix is pinned by a test that was verified two-sided — asserted to pass with the fix and to
  FAIL with the original defect planted back. The first harness written for this reported one
  false survival, so it was rebuilt to check both directions and purge bytecode between them.

### Changed (breaking)

- **`GlyphRef` now refuses a txid its own type refuses.** `GlyphRef.txid` is annotated `Txid` —
  which requires 64 LOWERCASE hex characters — but a dataclass does not enforce an annotation at
  runtime, so `GlyphRef(txid=<raw str>, ...)` stored whatever it was given and skipped
  `Txid.__new__` entirely. mypy reports 15 call sites doing exactly that, in modules that had
  never been inside the typecheck scope.

  The consequence was a silent identity fork, not a crash: an uppercase txid produced a ref whose
  `to_bytes()` is BYTE-IDENTICAL to the lowercase one while `==` and `hash()` differ. Set
  membership, dict keys and every `ref == other` check then saw two different tokens where
  consensus sees one — a membership test quietly returning `False`. A non-hex string was accepted
  too, and failed far away inside `to_bytes()` with a bare `ValueError` rather than a
  `ValidationError`, which matters because only `RxdSdkError` subclasses are mapped by the CLI.

  `__post_init__` now coerces through `Txid`, and `__reduce__` routes `pickle`/`copy`/`deepcopy`
  back through `__init__` — a frozen non-slots dataclass otherwise rebuilds via `__dict__.update`
  and skips validation, so a ref pickled by an older pyrxd resurrected with the fork intact.

  **UPGRADING.** The full test suite passes unchanged, because every value that reaches a
  `GlyphRef` inside pyrxd is already lowercase: the CLI parses txids through `Txid`, and
  `GlyphRef.from_bytes` builds from `.hex()`, which is lowercase by definition.

  That is NOT the same as saying the constructions are guarded. A dozen sites pass a raw `str`
  straight into `GlyphRef`, and those parameters are PUBLIC API. Derived from the source, not
  recalled — every public entry point that takes a `str` txid and builds a ref from it:

  | entry point | parameter |
  |---|---|
  | `GlyphBuilder.prepare_reveal` | `RevealParams.commit_txid` |
  | `GlyphBuilder.prepare_mutable_reveal` | `commit_txid` |
  | `GlyphBuilder.prepare_container_reveal` | `commit_txid` |
  | `GlyphBuilder.prepare_container_child_reveal` | `commit_txid` |
  | `GlyphBuilder.prepare_authority_gated_reveal` | `commit_txid` |
  | `build_reveal_outputs` (dMint V1 and V2) | `commit_txid` |
  | `build_htlc_covenant_ft` / `build_htlc_covenant_nft` | `genesis_txid` |

  If you hand one of those an uppercase or mixed-case txid — from an indexer response, a stored
  record, a block explorer, user input — the call now raises `ValidationError` where it previously
  succeeded and produced a ref that did not compare equal to itself.

  Lowercase at your boundary, or wrap in `Txid(...)` and handle the refusal where the data
  arrives rather than where it is used.

### Added

- **Every Glyph protocol marker that had a classifier label and no way to write one
  now has a write side** — `by` (via delegate refs), `AUTHORITY` (10), `BURN` (6) and
  `DAT` (3). The classifier was built from the full protocol table so every marker got
  a label; the build side was built consumer-by-consumer, so a marker only got a
  builder when someone asked. Nothing surfaces that asymmetry until you try to *write*
  one. Each write side is byte-matched to Photonic Wallet and proven against a Radiant
  Core v3.1.1 regtest node.

  - **Delegate refs** authorise a token's `in`/`by` claim without the minter holding
    the parent singletons. `GlyphMetadata.author_refs` previously had exactly one
    producer — the CBOR emit — so a `by` claim could be declared and never authorised,
    and `relationships.py` reported every one of them `UNBACKED`. The parents are spent
    **once** into a base output under `OP_REQUIREINPUTREF`; disposable delegate tokens
    point at that base. The covenant requires the reveal to carry EXACTLY ONE burn output naming
    the base — it does not count mints, and N commits spending N tokens can share a single
    reveal and a single burn output, so burn markers are not a per-mint tally.
    `GlyphBuilder.prepare_delegate_setup`,
    `CommitParams.delegate_ref`, `RevealScripts.delegate_burn_script`, and
    `delegate_burn_refs` / `resolve_delegated_refs` on the read side.
  - **`RelationshipVerdict.backing`** distinguishes `DIRECT` (the reveal spent the
    parent itself) from `DELEGATED` (one step removed) rather than flattening both to
    "backed". Canon (`canon.rxd.zone`), an independent verifier, draws the same
    distinction — read from its `/protocol` rules 2026-09-05.
  - ⚠️ **A delegate token is a bearer credential for the collection, not one mint.**
    Measured on a node: the commit transaction that spends a delegate token is under
    no covenant, so one token was spent into three. Whoever holds one can mint into
    the collection without limit until the base is retired. Keep them in the minting
    service; do not distribute them.
  - ⚠️ **Authority gating is not durable.** Measured: a holder can transfer a gated
    item to a plain NFT script — same ref, no gate, nobody's permission — and cannot
    transfer it while KEEPING the gate without the issuer. It IS a real supply cap
    (minting a second gated item from an existing one is refused), and it is a claim
    about an item's GENESIS, not a property of a live UTXO. `verify_authority_gate`
    takes the genesis output for that reason.
  - **Every verdict in the SDK has one shape: `ok` / `basis` / `reason`.**
    `RelationshipVerdict`, `AuthorityVerdict` and `BurnVerdict` previously answered
    "is this good, and why" three different ways, including a two-valued
    `RelationshipOutcome` enum that duplicated a boolean. That enum is gone, `valid`
    is now `ok`, and every verdict carries a `reason`. The inspect payload's
    relationship entries are correspondingly `{kind, ref, ok, basis, reason}`.
  - `verify_burn` **requires** `spent_output_scripts`. Absence from a transaction's
    outputs is a condition every unrelated transaction satisfies, so there is no
    useful verdict without them — and while the parameter was optional, omitting it
    returned `ok=False` for a genuine burn. Requiring it means that answer cannot
    arise: you either have the evidence or you cannot ask.
  - **AUTHORITY**: `build_authority_metadata`, `verify_authority_gate`,
    `verify_authority_claim`, and the 101-byte
    `build_authority_gated_nft_script` covenant with
    `GlyphBuilder.prepare_authority_gated_reveal`.
  - **BURN**: `build_burn_proof_script` / `parse_burn_proof` / `verify_burn`, and
    `GlyphBuilder.prepare_burn_proof`.
  - **DAT**: `build_dat_commit_locking_script` (70 bytes, no `OP_REFTYPE_OUTPUT` block —
    its reveal mints nothing), `build_dat_reveal_scriptsig_suffix`,
    `GlyphBuilder.prepare_dat_commit` / `.prepare_dat_reveal`.
  - The inspector emits `delegate-token`, `delegate-burn`, `authority-gated-nft`,
    `commit-dat` and `op_return-burn`, each carrying what it does **not** establish, and
    `glyph inspect --fetch` resolves a delegated claim rather than printing
    `CLAIMED ONLY — nothing authorised it` at an honest token.

- **Two verifiers deliberately refuse what the reference implementation accepts.**
  Photonic's `verifyAuthorityChain` matches a token's `by` field against a candidate
  authority's ref and reports success on a string match; `by` is operator CBOR, so a
  forger writes a real issuer's ref into their own token and passes. Photonic's
  `validateBurn` checks only that the ref is absent from the outputs — a condition
  every unrelated transaction on the chain satisfies. pyrxd's equivalents take the
  relationship verdicts, and the spent outputs, respectively. **Measured on a node: a
  transaction emitting a burn proof for a token it never held is relayed happily and
  the victim's token stays spendable.**

  What the authority gate does and does not bind was also measured, and it is not what
  the name suggests: minting a gated item without the authority is rejected, and so is
  minting a *second* gated item from an existing one (so it is a real supply cap) — but
  a holder **cannot** transfer a gated item while keeping the gate, and **can** strip
  the gate entirely by transferring to a plain NFT script, same ref, nobody's
  permission. "Authority-gated" is a claim about an item's genesis, not a durable
  property of a live UTXO.

- **Timelocked Glyph content can now be minted and revealed** (#556). The feature had
  ~700 lines and three test files and no way for a user to reach any of it; the
  maintainer's call was to wire it rather than delete it.

  - `pyrxd glyph timelock-mint` encrypts a file, mints an NFT committing to
    `sha256(key)`, and writes the key, the ciphertext and the envelope CBOR to paths you
    must name — **none of the three is on chain**, and a mint cannot be re-run, so all
    three outputs are required arguments and all three files are written before the mint
    is broadcast. The envelope is required because the commit output is a hashlock over
    those exact bytes and this CLI keeps no pending store: a commit that confirms while
    its reveal does not is recoverable only from the saved CBOR, which an envelope built
    with `--recipient` cannot reproduce (each wrap draws a fresh ephemeral key and nonce).
    `--recipient KID:HEX64` additionally wraps the key to an X25519 public key so that
    party can decrypt immediately, without waiting for the reveal.
  - `pyrxd glyph timelock-reveal` publishes the key. It fetches the token's mint
    envelope **from the chain** and refuses a key that is not the one committed to, and
    refuses a reveal before the unlock point unless `--allow-early` is passed.
    `--dry-run` runs every check, signs the transaction, prints the exact key that would
    become public, and broadcasts nothing. The confirmation prompt shows the chain reading
    the unlock check was decided by (`chain says:`, beside `opens at:`) — that number comes
    from the ElectrumX endpoint and **pyrxd does not verify it**, so it is on screen for an
    operator to disagree with.
  - `GlyphClient.mint_timelocked_nft`, `.build_timelock_reveal`, `.reveal_timelock` and
    `.plan_timelock_reveal` are the SDK equivalents. The clock for the unlock check comes
    from the chain — the tip height, or the tip block header's timestamp for a
    `mode="time"` lock — not from the local wall clock. It is the *endpoint's* report of
    that clock and is not authenticated; `TimelockRevealPlan.judged_at` carries the reading
    used. `mint_timelocked_nft` requires either `persist=<callable>` (handed the build
    before anything is broadcast) or a `cek` the caller already holds, so key custody
    precedes the commit rather than depending on the call returning.
  - New top-level exports: `build_timelock_mint`, `plan_timelock_reveal`,
    `parse_reveal_proof_script`, `validate_reveal_proof`, `TimelockParams`,
    `TimelockRecipient`, `TimelockMintBuild`, `TimelockRevealPlan`, `RevealProof`,
    `RevealValidation`, `CekCommitmentMismatch`, `TimelockNotExpired`.
    `create_reveal_proof` is deliberately **not** exported: it is never given the token,
    so it cannot check the key against the commitment or refuse an early reveal, and both
    of those mistakes are permanent. `plan_timelock_reveal` is the same capability with
    both checks inside it, and is the only supported way to obtain a publishable script.
  - `pyrxd.is_unlocked` / `pyrxd.get_unlock_remaining` now accept the metadata shape
    `decode_payload` returns, not only Photonic's stub. Asking them about a token read off
    the chain previously raised `AttributeError`.

### Fixed

- **A counterparty's malformed signature made pyrxd report an internal bug.** `PublicKey.verify`
  returned coincurve's result straight through, and coincurve's strict DER parser raises a bare
  `ValueError` for bytes it cannot parse. A bare `ValueError` is not an `RxdSdkError`, so it
  escaped `swap.partial._verify_owner_signature` — the maker-signature re-check every
  `accept_offer` and `take_rswp_order` crosses — whose CLI caller maps only `RxdSdkError`. It
  landed on `cli/main.py`'s catch-all and printed `error: unexpected failure (ValueError)` with
  exit 4: pyrxd blaming itself for hostile input it had in fact handled correctly. Unparseable
  DER is now a `False` verification result, and the swap path raises the `ValidationError` it
  was always supposed to.

  The catch is scoped to the DER parse alone, not wrapped around `key.verify`: that call raises
  the SAME exception type for a message hash of the wrong width, which is a caller mistake (a
  `hasher` that does not return 32 bytes) and must keep escaping. Swallowing it would turn a
  programming error into a silent `False` — the bug such an exception exists to surface.

- **`attrs` bounded its scalars at the top level only, so a list one step down evaded them.**
  `_decode_attr_value` checks an integer's bit length and a float's finiteness, and its own
  comments say why: CPython refuses `str()` on an integer over ~4,300 digits and `json.dumps`
  inherits that, while a bare `NaN` is not JSON any strict parser reads back. The list branch
  then kept any `int` or `float` unchecked. `{"a": [1 << 20000], "b": [float("nan")]}` — ordinary
  CBOR anyone can mint — decoded cleanly and handed an SDK consumer the exact exception the guard
  exists to prevent. The bound is now one function applied at both positions rather than two
  spellings, one of which was empty.

  No human-facing crash path in this repo (the inspect payload does not emit raw `attrs`), so the
  reach is library callers that JSON-encode `GlyphMetadata.attrs`. Real lists still decode with
  their types and ordering intact — Photonic's authority tokens carry `permissions: string[]`,
  and refusing those is the defect the list branch was added to fix.

- **The repo's own git tooling did not work from a git worktree** — the workflow it asks agents
  to use. Two instances of one blindness, both hit rather than reviewed: `scripts/git-hooks/
  pre-push` located the venv with `git rev-parse --show-toplevel`, which is the CURRENT worktree,
  and a linked worktree has no `.venv` (it lives in the main checkout), so every push from one
  aborted with a bare "task not found". And `scripts/install-git-hooks.sh` targeted
  `${REPO_ROOT}/.git/hooks`, but in a linked worktree `.git` is a FILE pointing at the real repo,
  so the installer refused with "are you inside the pyrxd git repo?" — from inside the repo.
  `--git-common-dir` answers both: it resolves to the one shared git directory from any worktree.

  Re-attacking the fix found a defect it would have added: the installer symlinks the SHARED hook
  to `${REPO_ROOT}/scripts/git-hooks/…`, so merely letting it succeed from a worktree would have
  pointed every checkout's hook into an ephemeral directory — dangling the moment that worktree
  was removed, silently disabling pre-push checks repo-wide. Both the source and the destination
  now derive from the main checkout, and it warns when run from a worktree.

  Also corrected: `install-git-hooks.sh` advertised that pre-push "runs the full local-CI matrix
  (`task ci`)". It runs `task ci-fast`, and the hook it installs explains at length why the full
  suite there is actively wrong — git opens the remote connection before the hook runs and GitHub
  drops an idle receive-pack after ~5 minutes, so a long hook makes the push die with SIGPIPE
  having transferred nothing. The installer was telling you your pushes were covered by a check
  that deliberately does not run.

- **The changelog claimed 0.23.0 shipped seven things it did not.** Entries kept landing under
  `## [0.23.0]` after v0.23.0 was tagged — the released section sits directly below
  `## [Unreleased]`, both carry a `### Fixed`, and in a diff appending to the wrong one looks
  exactly like appending to the right one. Seven reached it, from six PRs — #655, #656, #661,
  #662 (two), #665 and #666 — every one of them mine, each a public statement that a shipped
  release contained work that came after it. #665 moved four of the seven; this change moves the
  remaining three, keeping each in its original subsection (`### Changed` did not become
  `### Fixed`). `[0.23.0]` again matches the v0.23.0 tag exactly: 29 entries, none lost, none
  extra, compared section-to-section rather than against the whole tagged file.

  A guard stops it recurring: `tests/test_released_changelog_sections_are_frozen.py` digests
  every `## [x.y.z]` section against a committed manifest, so editing a released section fails
  the build and says to use `[Unreleased]` instead. It compares the FILE against a manifest
  rather than against `git show v<version>:CHANGELOG.md`, because CI checks out at depth 1 with
  no tags — a tag-based check would have skipped in CI and passed locally, which is worse than
  no check. It prevents recurrence and did not detect these seven; the manifest was generated
  after they were moved by hand.

- **A Glyph token anyone could mint crashed the inspect path.** `crypto.recipients`
  is operator-authored CBOR read off the chain, and every `from_dict` in
  `glyph/encrypted_content.py` was annotated `d: dict` without being handed one it
  could trust — `CryptoRecipient.from_dict` calls `d.get("mlkem_ct")` first, so a
  recipient that was a string, an int, a list or null raised **AttributeError**. That
  is not in `payload._DECODE_REFUSALS`, so it escaped the decoder's "log the malformed
  field and degrade" contract and came out of `GlyphInspector.extract_reveal_metadata`.
  Four shapes reached it.

  All five parsers now refuse a non-map with `ValidationError` — at the boundary, not
  at the four reachable sites. Widening the catch to swallow `AttributeError` was the
  alternative and is worse: it would also swallow a genuine typo in pyrxd's own parser,
  which is the bug such a catch exists to surface.

  **Neither fuzzer could have found this**, and that is the more useful half. Both feed
  the decoder random bytes — `tests/test_fuzz_parsers.py` uses `st.binary()` and the
  atheris harness mutates raw input — so reaching the field parsers requires
  synthesising a well-formed CBOR map carrying `p`, then `crypto`, then `recipients`,
  then a non-map inside it. Every defect behind a well-formed envelope was structurally
  unreachable, not merely unlikely. The new suite generates *structure*: valid
  envelopes with hostile values at the nested positions the decoder walks.

  A first draft of that generator made `crypto` and `recipients` optional and **passed
  against the planted defect** — 400 examples seldom produced the one crashing shape. A
  generator that reaches the interesting position only sometimes reports "no defect" for
  the wrong reason, and reads as thorough because it is random. The position is now
  guaranteed and the value randomised.

- **A WAVE name that had been repointed still inspected as its mint-time target.** A mutable
  Glyph is changed by publishing a second `gly` envelope carrying only the mutated fields — no
  `p`, no `name`, no `type`. `decode_payload` refuses that shape (`CBOR payload missing 'p'
  field`) and is right to; `p` is what identifies a glyph payload. Nothing else read it, so
  every update on the chain was invisible.

  Measured on mainnet — `custodian-gate-x7f3.rxd`, whose target moved from
  `1CPfirXZahPrTb93QouwBfKDoz1ykfcBb7` to `14XmXG3dSBWZUukGT3xzS9zxpiZ53vgx1i` at height
  458591. Three of that name's four transactions carry the `gly` marker; the inspect path
  rendered one, and the two that MOVED where the name points rendered blank.

  `decode_update_payload` reads the partial envelope, and
  `GlyphInspector.classify_glyph_scriptsig` returns a three-state answer: a full payload, an
  update, or **unreadable**. The third state is the point. `extract_reveal_metadata` returns
  `None` both for "no glyph here" and "a glyph I could not parse", and those are opposite facts
  — a reader that cannot see updates does not report an error, it reports "nothing changed",
  which is the more confident answer and the wrong one.

  Two supporting changes fall out. The push walker now has a **prefix** view alongside the
  strict one: a MUT-contract unlock ends in real opcodes (`OP_1 OP_1 OP_0 OP_0` on those
  transactions), so the pure-push walker reported `None` for the whole script and discarded the
  envelope it had already read. And an update's CBOR **keys** are publisher-chosen just like its
  values, so both are sanitised before display.

  Scoped deliberately: this reads an update. It does not fold a chain of them into the state at
  a past block — that merge rule belongs to the WAVE protocol, not to pyrxd's guess at it — and
  it makes no claim about who held a name when (#598).

- **HashMark §7.6 form 2: what a WAVE name pointed at AT THE BLOCK THAT CARRIED THE MARK.**
  `judge_name_at_mark` composes a chain walk with a block anchor and answers the question form 1
  refuses — verified on the real mainnet chain for `custodian-gate-x7f3.rxd`, which distinguishes
  the eras a present-tense lookup conflates: a mark at 458586 resolves to `1CPfirXZ…`, one at
  458595 to `14XmXG3d…`.

  The verdict is **structurally** narrow rather than narrow by docstring: `form` is an int so no
  caller can read a single flag optimistically, `expiry` is a string state so nothing can compare
  it to a clock, and `binding_verified` stays False until something checks the name→glyph binding
  on chain. It degrades to form 1 **with a reason** when the mark has no block, is too shallow,
  when the walk is incomplete, when a step cannot be placed against the mark — and when the height
  and the binding came from the **same source**, since one endpoint supplying both can choose the
  block and then choose what the name said at it.

  `resolve_mark_anchor` supplies the block, which nothing did before: `_classify_raw_tx` returns no
  height, blockhash or confirmations. It takes a **required** `min_confirmations` with no default,
  following the registry's own rule that depth is value-scaled per chain and that "'6 confirmations'
  folklore transfers across chains even less than it transfers across values".

  **The height is the endpoint's claim, not a proof**, and every anchor and verdict says so.
  `pyrxd.spv` is Bitcoin-only; there is no Radiant header, proof-of-work or merkle check. Fetching a
  merkle path would not help — with no work check, fabricating a header whose root commits to the
  transaction is free, so inclusion-without-work buys nothing against a hostile endpoint while
  looking exactly like security.

  Exported as consumer API. The CLI cannot drive form 2 yet: it needs a token's transaction list and
  `RxinDexerClient` has no history method, so wiring a caller that always degrades would be a
  wrapper around dead code.

- **A mutable glyph's history can now be walked, and the walk proves it reached the tip.**
  `pyrxd.glyph.walk_mutable_chain` follows a mutable glyph along its OWN spend chain — one
  mutable output at a time — and reports `complete` only when every link verified *and* the
  final output is proved unspent. Anything else returns the walked prefix with a reason.

  That distinction is the point: a truncated history is how a superseded value becomes
  authoritative. Stop one transaction early and a naive walker reports the previous target with
  no sign anything is missing, which is exactly what an index was observed doing to a live WAVE
  name.

  **The chain is the singleton, not an index's history list.** Measured on mainnet,
  `custodian-gate-x7f3.rxd`'s history contains a transaction that shares a block with a real
  update and is spent *from* by the next one — and never touches the token. It is reported as
  `excluded`, not folded and not allowed to order anything. Height cannot order a chain either:
  two of that name's transactions share height 458591, and another name has two update envelopes
  at one height.

  A step whose mutable output carries a **different ref** raises rather than degrades — following
  it would splice two tokens' histories together. Absence degrades; contradiction raises.

- **That fix only reached `--output json`.** #661 taught the classifier to read a glyph update
  and put it in `glyph_envelopes`, which was then read by **nothing** — three references
  repo-wide, all of them the write. So the default terminal output still rendered the mainnet
  update `315b4630…` as `type=unknown / type=mut / type=p2pkh`, with no mention of the change
  and no sight of the new target: the same blindness that PR's subject line is about, one layer
  up. `pyrxd glyph inspect` now names the update and its target, and says what it does **not**
  establish — that an envelope changes a *glyph's* fields, not which name resolves to it.

  An `unreadable` envelope is named just as loudly, because "I could not read this" and "there
  is nothing here" are opposite facts and the blind one reads as reassuring.

- **`WaveAttrs` silently dropped `attrs.expires`.** Measured, a real mainnet record round-tripped
  `[domain, expires, name, target, target_type]` back out as `[domain, name, target,
  target_type]`. It is now carried, refused rather than dropped when unusable (`True` included —
  `isinstance(True, int)` is True in Python, so a bool would have become a 1970 timestamp), and
  emitted only when set, so a mint that never asked for it publishes the same four keys as before.

  Carried is not consumed: Photonic's own source says the indexer is authoritative on renewals
  and `attrs.expires` is "display-level", so nothing may read it as an expiry. An AST scan pins
  that nothing does.

- **`pyrxd-watchtower` paged `PAGE_SQUEEZED` on every tick of a healthy ETH swap**, because
  `MarginPolicy.eth_finalization_window_s` was unreachable from the tower. The finality gate
  RAISES on a depth-less (finalized-checkpoint) verdict without it, `_decide_eth` catches
  that and pages "verify finality manually", and the tower had no flag to set it — so for the
  whole window between the maker's ETH claim and its finalized checkpoint (~13 min in the
  steady state, hours during a finality stall, which is exactly the case the stall budget
  exists for) the operator was paged once per tick and pushed to act by hand under time
  pressure on the one path where the correct behaviour is WAIT. The window is now taken from
  the vetted per-chain registry for `--eth-chain-id`, with `--eth-finalization-window-s` to
  override it, and it reaches BOTH policies — an alert-only tower watches ETH swaps too. An
  unvetted chain id logs an `ERROR` naming the flag and keeps the fail-closed `None` rather
  than guessing a window, since too small a reserve is the unsafe direction.

  The reachability guards written for exactly this class did not see it: both derived their
  universe of "policy knobs" from `MarginPolicy.measured`'s **signature**, and this field was
  not a parameter of that constructor. The guard now runs over
  `dataclasses.fields(MarginPolicy)` minus an exemption list checked against those same
  fields, and is tested against a field name it was not built from.

- **The TIMELOCK unlock gate failed OPEN on a lock with no protocol marker.**
  `plan_timelock_reveal` decided "is this timelocked" from `crypto.timelock` and "has it
  expired" from the `9` marker in `p`, by way of `is_unlocked` — which correctly answers
  "yes, readable" for anything unmarked, because that is a different question. An envelope
  carrying the spec while omitting the marker therefore passed the first check and skipped
  the second: a lock 99,000,000 blocks out returned `unlocked=True`, `remaining=0`,
  `early_override=False`, and the CLI's `*** EARLY REVEAL` banner is keyed on that last
  value, so the one visual warning was suppressed too. `decode_payload` builds exactly that
  object for any token whose CBOR carries `crypto.timelock` without `9` in `p`. The gate now
  judges the spec it is holding. It does not *refuse* the marker-less shape — a holder of a
  token another tool minted has honest work to do once its unlock point passes.
- **A malformed on-chain `cek_hash` was a traceback rather than a refusal.** The decoder
  stores third-party commitment strings raw, so `parse_cek_hash` could raise a bare
  `ValueError` from inside the reveal planner — not a type the CLI catches. It is now a
  `ValidationError` naming the unreadable commitment. Separately, a timelock whose `mode` is
  neither `block` nor `time` reported "no `current_time` was supplied" while the caller had
  supplied `current_block`; the refusal now names the mode. Neither change blocks
  `--allow-early`, and nothing was ever broadcast on these paths.
- **`attrs` values did not survive a round trip through the chain.** `_decode_attrs`
  coerced every value with `str()` and `GlyphMetadata.attrs` was typed `dict[str, str]`.
  Harmless while nothing wrote non-string attrs — but Photonic's authority tokens carry
  `revocable: boolean` and `permissions: string[]`, so reading a real one gave the
  string `"False"` (truthy: a **non-revocable authority read back as revocable**) and
  `"['mint']"` (parsed as empty: **every permission silently lost**). Scalars and lists
  of scalars are now preserved; anything nested is still flattened to `str`, since
  nothing in the protocol needs it. Spec §5's `attrs` row, which said "Free-form string
  attributes", was the claim the bug was built on and is corrected.
- **A DAT glyph minted by pyrxd was unreadable by pyrxd.** `_parse_reveal_scriptsig`
  took the push immediately after the `gly` marker, which for a DAT reveal is the `dat`
  marker rather than the payload — `decode_payload` raised and the caller got `None`.
  A DAT reveal has no token output, so the entire content was unreachable. Only the one
  known marker is skipped; skipping any short item would let a crafted scriptSig push
  filler ahead of a payload of its choosing.
- **A TIMELOCK mint could go on chain carrying no CEK commitment at all.**
  `GlyphMetadata.to_cbor_dict` emitted no `crypto` key under any circumstance, so metadata
  declaring `p = [NFT, ENCRYPTED, TIMELOCK]` produced a token that said it was sealed and
  held nothing a reveal could ever be checked against. The encoder now carries the block
  (`GlyphMetadata.crypto` / `.encrypted_main`), and `GlyphMinter` refuses a TIMELOCK mint
  whose metadata has no `crypto.timelock` rather than broadcasting one — a mint cannot be
  amended, and the failure was silent. The decoder stays permissive on third-party data.
- `EncryptedContentStub`'s docstring had, since #556 was filed, told callers to construct
  it via `pyrxd.glyph.timelock.build_timelock_mint` — a function that did not exist. It
  exists now, and enforces the two invariants the docstring claimed: `main.hash` is the
  SHA-256 of the plaintext (it is the AAD prefix every chunk is authenticated against) and
  `crypto.cek_hash` is the SHA-256 of the key that encrypted it.
- **The cross-chain margin gate priced the counter leg on the wrong grid, and the comment
  beside it certified that it did not.** `assert_timelock_margin` converted `t_btc` with
  `normalize_to(BLOCKS)`, quantising it onto `policy.block_interval_s`; BIP68 quantises a
  SECONDS relative timelock to **512-second** units. The two grids disagree in both
  directions — measured over every encodable value at 600 s/block, up to **592 s** of the
  taker's cross-chain margin handed to whoever authored the terms (at `t_btc = 20992 s`)
  and up to **504 s** of honest margin refused (at `t_btc = 17400 s`). It now reads the
  exact quantity through the new `Timelock.consensus_maturity_s`, derived from
  `to_nsequence()` so it cannot drift from the bytes the refund leaf pushes.

  The comment #624 added at that site had grouped `t_btc` with `t_rxd` as deadlines that
  "floor correctly", when `t_btc` sits on the same side of the inequality as `margin` —
  the term #624 had just fixed for exactly that reason — and the same premise was written
  into the guard test's docstring as the reason `t_btc` was safe to exclude from its
  derived field set. Both are corrected, the guard now scans `NegotiatedTerms`' timelocks
  as well as `MarginPolicy`'s and matches bare-name receivers (the defect site converted a
  parameter, which the attribute-only match could not see either), and every remaining
  floor states its own direction. **No behaviour change for a BLOCKS-tagged `t_btc`**,
  which is everything this tree constructs; the published conformance vector
  `margin-cross-unit-inversion` keeps its `reject` verdict and gains the corrected
  block-equivalent (72 → 71) plus a note stating the rule.
- **`MarginPolicy` accepted a NaN/inf `burial_safety_factor`, and the shipped
  `--burial-safety-factor` flag could set one.** `nan < 1.0` is False, so NaN passed the
  below-break-even bound *vacuously*; `argparse(type=float)` parses `nan` happily. The
  value then reached `Fraction(...)` in the reorg gate and surfaced as PAGE_SQUEEZED
  "verify finality manually" on every tick of every RXD swap — fail-closed (never a false
  SAFE), but a healthy swap paged as a squeeze is a guard refusing valid work. Every
  float knob on the policy is now required to be finite, over a field set **derived from
  the dataclass** rather than typed out beside the check.

### Changed

- **Creator signatures are now made over the canonical encoding, and signatures
  made by earlier versions do not verify.** Signing used `cbor2.dumps(d)` while
  `encode_payload` published `canonical=True`, so the bytes signed were not the
  bytes published: measured against the previous code, a single-field NFT verified
  after a round trip through the envelope and an NFT carrying a `description` did
  not. The two now use one encoder. This is a behavioural change to a published
  signature scheme and it was not previously recorded here. No conformance vector,
  pinned mainnet anchor or checked-in fixture in this repository carries a creator
  signature, and `verify_creator_signature` has no internal caller — it is exported
  API — so no signature this project can point at was invalidated, but a third
  party holding one produced by an earlier version must re-sign.

- **`pyrxd-watchtower` now refuses a policy flag it cannot honour instead of dropping it.**
  Without `--measured`, twelve flags — including `--rxd-claim-inclusion`,
  `--burial-safety-factor`, `--margin-blocks`, `--btc-reorg-depth` and
  `--rxd-reorg-cost-per-block` — reached no policy at all, because `MarginPolicy.estimated`
  takes only `block_interval_s` and `accept_flat_burial`. Worse, the startup reserve report
  #580 added *so an operator could confirm the flag took* derived its provenance label from
  the argv: `--rxd-claim-inclusion 5 --burial-safety-factor 3` logged
  `rxd_claim_inclusion=2 blk (measured, --rxd-claim-inclusion) ... burial_safety_factor=1.00`.
  Such an invocation now exits at startup naming the flags and the remedy, and the report
  additionally checks its own label against the policy before printing it. The default
  alert-only invocation and every existing `--measured` invocation are unchanged.

  **The refusal now tests PRESENCE, not "differs from the default".** It compared the parsed
  value against the parser's own default, so `--flag <that default>` was indistinguishable
  from never passing the flag and the original defect survived for exactly one spelling per
  flag — and not a harmless one: `--margin-blocks` defaults to 72 while the estimated policy
  holds 36 blocks, and `--rxd-claim-burial` to 2 while it holds 6, so those two operators
  were running the number they had not typed. `--btc-reorg-depth 6`,
  `--burial-safety-factor 1.0`, `--margin-blocks 72`, `--rxd-claim-burial 2` and
  `--reorg-cost-max-age-s 86400` without `--measured` therefore now exit 1 where they used to
  start. Neither parser default is changed: 2 is the deliberate dust-run value the swap
  runners and this runbook already use, and `policy.margin` is read by no watchtower code
  path at all (pinned by a test), so lowering 72 to 36 would move a fund-relevant field in
  the unsafe direction to fix nothing. `--rxd-block-interval-s` stays exempt — it feeds the
  timing preflight, so it warns rather than refusing.

## [0.23.0] — 2026-09-04

Most of this release came from one audit, of a defect class rather than a
component: **assertive text is a claim, and no test evaluates claims.** Tests pin
that a sentence is emitted, never that it is true — so prose drifts from the code
beside it in silence, and prose is what people act on. Chasing that turned up the
fund-safety defects below, which were sitting underneath sentences that read as
settled.

### Security

- **A reservation could be accepted, called GUARANTEED reclaimable, and never
  refunded.** `pyrxd swap reserve` prints "Reclaim at `--expiry` is GUARANTEED"
  on the consent screen. Its only amount guard refused below the 546-photon dust
  floor — but a refund is a one-in-one-out spend that pays its fee OUT OF the
  covenant value and must still leave a non-dust output, so it needs the relay
  floor for its own size PLUS dust, about 2,000,000 photons.

  Measured through the production builders: reservations of 546, 100,000,
  1,000,000 and 1,900,000 photons were all accepted and then produced **no refund
  at any fee**. `swap cancel` — documented as the only hard revocation there is —
  failed identically, so an unwanted advert could not be revoked either. Those
  funds were unreachable by any pyrxd path.

  The guard existed and measured the wrong quantity; its own comment named the
  right one. `minimum_reservable_photons` is exported so a caller sizing a
  reservation asks for the same number the guard uses.

- **The gate the ETH runner calls "THE safety gate" was exactly inverted.**
  `assert_t_rxd_fits_the_eth_deadline` named the sizer's output `largest` and
  refused `t_rxd > largest`, while #482 had already made the sizer a LOWER bound.
  Measured against the relation the protocol actually enforces, it **accepted
  every unsafe value and refused every safe one** above the minimum, while
  `scripts/eth_swap_two_host.py` printed `margin OK: (independent check passed)`.
  Its error text named the pre-#482 relation and told operators to *shorten*
  `t_rxd`, which is the exploitable direction.

  The too-short direction is backstopped downstream, so this was not by itself a
  clean theft path; the live harm was refusing honest configurations while
  printing "margin OK", and documenting the unsafe direction as safe. Now pinned
  as a differential against the enforcing gate rather than a restatement of the
  arithmetic — a formula-shaped test would have agreed with the inverted version.

- **A zero relative lock was reachable from a counterparty's envelope.**
  `refund_leaf_script`'s floor was `unit is BLOCKS and value < 1`, under a comment
  saying every caller got the floor by construction. BIP68 quantises time locks to
  512 s, so `Timelock(0..511, SECONDS)` all encode to the same no-op lock — and
  the unit tag comes off the WIRE: `NegotiatedTerms.from_dict` accepts
  `{"value": 0, "unit": "seconds"}`, `swap_state`'s own floor is scoped to BLOCKS
  the same way, and its ordering guard only fires when both units match. The
  result was a refund leaf spendable in its own funding block.

  The refusal now keys on the ENCODED magnitude, so it is unit-agnostic by
  construction. It refuses nothing honest: the only newly-rejected inputs are
  SECONDS 0..511, every one of which is already a zero lock.

- **A covenant whose owner can change was classified "transfer is impossible at
  consensus".** `OP_CODESCRIPTBYTECODE_*` compares only the bytes after
  `OP_STATESEPARATOR`, so a covenant that pins its code script while carrying a
  mutable state prefix can recur with a different owner — a transfer.
  `assert_soulbound_credential` gates on that verdict before a maker locks an
  asset against a credential. `soulbound_covenant.py` had said so all along
  ("code-script-only equality would let the state (owner) change between hops");
  the detector was written from the opcode markers and never encoded the caveat.

  The discriminator is the PAIR — code-script-only equality WITH a state prefix.
  With no separator the code script IS the whole script, so the deployed mainnet
  token and both pyrxd builders keep their classification; only the mutable-owner
  shape becomes `MUTABLE_STATE_COVENANT`.

- **The autonomous BTC refund's "dormant-by-construction" interlock did not
  exist.** `executor.py` listed three properties making it safe to land
  pre-audit; the first said `make_refund_broadcaster` calls a fail-closed
  `require_audit_cleared` so "no live broadcaster can exist" on mainnet without
  an opt-in. That function has had a body of `return None` since 0.9.0, when the
  audit gate was deliberately made advisory. Measured: it returns the live
  broadcaster.

  Not re-armed — that would undo a deliberate decision. The prose now says what
  actually bounds the value: the caller choosing not to construct a broadcaster,
  and the 10,000-sat dust ceiling, which is real and is now the ONLY structural
  bound rather than the second of two.

- **The claim-finality verdict and the gate's own reserve rounded apart.**
  `_required_btc_depth_blocks` floored where `assess_claim_finality` ceils, under
  a docstring saying they "cannot diverge". The mismatch guard covers only the
  WAIT path, so at the boundary the FINAL branch returned before it and armed
  `autonomous_asset_claim` one block shallower than policy. Both now use the
  gate's conversion; a measured no-op on every BLOCKS-tagged value, which is
  everything this repo constructs.

### Added

- **HashMark labels are checked against §5.4, and a signer cannot forge display
  lines.** A v2 record whose label contained a newline printed an
  attacker-chosen line inside the block the CLI had just marked "signature
  VERIFIED", in the exact form of the WAVE-identity attribution — so a reader
  attributed a file to a key holder who never signed for that name. A bidi
  override rendered `invoice<RLO>gpj.exe` as `invoiceexe.jpg`.

  Enforced at the decoder, so no caller can build such a record. The version
  split is the spec's and is load-bearing: a v2 label is inside the signed
  statement, so a non-canonical one is INVALID; a v1 label is unsigned and is
  WITHHELD with a reason, because invalidating it would discard timestamp
  evidence to fix a rendering problem. Canonicalisation runs one way only — a
  label read is never trimmed or normalised, because the string shown must be the
  string signed.

- **Token names are run through a TR39 confusables check that actually runs.**
  `looks_confusable_with_latin` was documented as live protection and had **no
  production caller** — a definition, a façade re-export and its tests. It is
  computed once in the classifier so both surfaces read one verdict, and the CLI
  prints it ABOVE the field it applies to. It reports MIMICRY, not foreignness:
  `USDС` with a Cyrillic С is flagged, `トークン` and `中文` are not.

- **The browser inspect page renders the verdicts it was already computing.**
  A forged HashMark v2 showed as an authoritative badge with no signer and no
  verdict; multi-glyph reveals presented one glyph's name as the transaction's;
  seven banners asserted outcomes the page never computed, including a burn
  banner claiming tokens were "removed from circulation" from an unenforced CBOR
  marker. The render harness could not exercise the transaction card at all, so
  every whole-transaction claim ran outside a browser for the first time.

### Fixed

- **A missing curve withheld nothing — it failed the whole decode.** HashMark
  records did not classify AT ALL in the browser: `verify_attestation` imports
  `coincurve`, which Pyodide does not install, and the row became `type=error`.
  §6 already said what should happen — decoding and attestation are separate
  steps — so the outcome is now `UNVERIFIABLE`, with digest, label and signer
  still reaching the reader. Reporting `INVALID_SIGNATURE` would have told a
  reader a genuine mark's claim fails on the strength of a missing dependency.

- **An honest token was reported as forged.** `verify_creator_signature`
  re-derived the signed bytes from the DECODED metadata, and decoding is
  deliberately lossy — Photonic mints `loc` as an INTEGER on mainnet. So the
  verifier compared against bytes the creator never signed. It now verifies
  against the original bytes, and says explicitly when a decode was lossy, so
  "valid" never quietly means "signed bytes you are not being shown".

- **pyrxd wrote `msg` outputs pyrxd could not read.** The OP_RETURN walker
  refused every opcode above `0x4B` under a comment claiming those were not data
  pushes — `OP_PUSHDATA1`/`2` are — putting a cliff at exactly 76 bytes, where
  every encoder here switches. Spec-legal signed HashMark records with a 76–88
  byte label were skipped as "not this protocol". Minimality is enforced for
  HashMark, which requires one serialization per record, and left lenient for
  `msg`, which has no canonical form to protect.

- **A dMint contract's cap was labelled the token's total supply**, while the
  browser computed `reward × max_height × N` for the same token — two surfaces
  differing by the parallel-contract count.

### Changed

- **Documentation that taught defects to third parties.** The BIP143 porting
  guide — written so others can implement Radiant's sighash in another language —
  told implementers to sort refs "ascending by their 36 bytes" (the code sorts by
  the reversed bytes; the lexicographic reading is the bug that made dMint signing
  fail ~50% of the time against a real node) and to scan only two of the five
  ref-operand opcodes (measured at ~80% of refs wrong). The two sort orders agree
  for single-ref outputs, so a porter's own vectors pass.

  The README claimed swaps were "proven end-to-end … against BTC, ETH, and EVM
  L2s (Base / Optimism / Arbitrum / Linea)" while `counter-chain-support.md` marks
  six of those rows **not run**; Optimism, Arbitrum and Linea have zero chain-id
  occurrences anywhere in `tests/`.

  Also corrected: nine how-to claims (two of which error when run, and an airdrop
  budget understated 14×), eight inspect-tool concept claims, five wallet-layer
  claims, four comments resting on a standardness rule Radiant does not execute,
  and a guide telling readers to hand-roll an adapter for a class that ships and
  is used by the real-value runners.

  **Glyph spec §10.2 told a second implementer to build a verifier that rejects
  valid pyrxd signatures.** It stated that the creator-signature encoder omits
  `canonical=True` and that an implementation "MUST reproduce the insertion order
  of pyrxd's `to_cbor_dict` … using a canonical encoder here produces a different
  message and the signature fails". Signing became canonical in the same cycle
  (below), so every clause was false, in the direction that breaks interoperation —
  the 0.22.0 shape, where a published artifact teaches a rule the code does not
  implement. The same claim was mirrored twice in `security-audit-scope.md`, once
  as an accepted residual asserting the encoding was a *permanent compatibility
  constraint*.

  It also survived a mechanical repair: a citation sweep re-pointed the sentence
  from `creator.py:43` to `creator.py:117` — onto `return cbor2.dumps(d,
  canonical=True)`, the line that refutes it. A citation checker asks whether a
  pointer lands on code, never whether the code says what the prose claims.

  §10.2 now gives the recipe that works, and
  `tests/test_spec_10_2_recipe_verifies_a_creator_signature.py` **executes** it
  rather than reading it: it verifies an honest token the way an outside
  implementation would, and asserts that the reconstruction the section forbids
  really does fail.

### Internal

- **`validation.h`, `consensus.h` and `uint256.h` are vendored.** 44% of pyrxd's
  112 citations into Radiant Core pointed at files no test could read — and that
  is exactly how the ref-backing defect above shipped. The two script budgets and
  the `uint288` comparator behind the sighash ref ordering are now checkable.

- **Guards that derive their own coverage.** A repeated failure this cycle was a
  check that was structural about the thing and hand-kept about the SET it ran
  over, so it passed vacuously over the case it was written for. Four were fixed
  that way: the vendored-source digest list, the reserve-interval scanner's field
  map, the browser render corpus, and `MarginPolicy`'s validated fields. New
  checks resolve "covered by <test>" references and citations into Radiant Core.

### Added

- **Container and creator claims are now VERIFIED, not just repeated (#591).** `in` and
  `by` are operator-supplied CBOR — anyone can write any collection's ref into their own
  token — and pyrxd decoded them and handed them on, so a wallet or marketplace reading
  `metadata.container_refs` would render "part of collection X" as though it were a fact.

  `pyrxd.glyph.relationships.verify_relationship_claims` checks each claim against what
  the transaction actually carries, and `inspect` now shows the claim **and** the verdict
  together — never the claim alone.

  The check is LOCAL, needing no parent lookup, because Radiant's induction rules enforce
  a subset rule — **for three of the five operand-carrying ref opcodes.**
  `ReferenceParser::validateTransactionReferenceOperations` passes only the push, require
  and singleton sets to the every-output-ref-must-appear-among-the-input-refs check.
  `OP_DISALLOWPUSHINPUTREF` reaches no out-parameter at all and
  `OP_DISALLOWPUSHINPUTREFSIBLING` is compared only against OTHER OUTPUTS, so either can
  name any ref without holding it. Counting those as backing would forge the verdict
  outright, so they are walked and discarded.

  That rule lives in `src/validation.h`, which was not among the vendored consensus
  sources when this was written — so no differential could check it, and an earlier
  revision of this entry claimed it had been "verified against upstream" when it could
  not have been. The file is vendored in this release and
  `consensus_oracle.input_backed_ref_opcodes()` now recovers the covered set from the C++
  rather than anyone re-typing it. The opcode handler alone still gives the opposite
  answer, saying outright that it performs no membership check.

  Delegated authorization is out of scope: pyrxd has no delegate concept, so a
  legitimately delegated claim reads as unbacked.
### Security

- **`pyrxd[eth]` now floors `urllib3>=2.7.0`.** pyrxd does not import urllib3; it arrives two levels
  down (`web3` -> `requests` -> `urllib3<3,>=1.26`), so installing the extra pulls it either way.
  Versions below 2.7.0 carry PYSEC-2026-141 (a proxied cross-origin redirect forwards sensitive
  headers) and PYSEC-2026-142 (a decompression bomb via Brotli streaming or `drain_conn`).

  **Hygiene, not a fix — neither is reachable through pyrxd's usage**, measured: brotli is not
  installed, `drain_conn` appears in 0 files of web3/requests, and web3 uses `stream=True` at 0
  sites. The header leak needs both a configured proxy and a hostile redirect from the RPC endpoint.
  The floor exists so a consumer's own `pip-audit` is not handed a finding by our extra, and should
  be removed once `requests` floors urllib3 itself.

### Fixed

- **Radiant-chain reserves were converted with the BITCOIN interval at seven sites (#579).**
  `rxd_claim_burial` and `rxd_claim_inclusion` count RADIANT blocks and were normalised
  with `policy.block_interval_s`; `policy.rxd_block_interval_s` was used for them nowhere.

  **Inert on every shipped path**, because each constructor tags those fields BLOCKS and
  the conversion is then the identity — the interval argument is never read. That is why
  it survived review, the type system (`security/units.py` has one `BlockSpan` for all
  chains) and an "auditor-grade" parity sweep: a wrong argument that is never used looks
  exactly like a right one.

  Both directions were reachable the moment a SECONDS value existed. Measured at 600/300:
  an 1800 s burial is 6 Radiant blocks and was read as **3**, half the intended depth; a
  900 s burial is 3 honest Radiant blocks and was **refused at construction** as
  "1 blk < safety floor 2". Unsafe one way, refusing valid work the other.

  One `_radiant_reserve_blocks` helper now makes the choice once, and
  `MarginPolicy.__post_init__` applies each field's own chain interval — Bitcoin's for
  `btc_claim_reorg_depth`, Radiant's for the rest.

- **The parity sweep reproduced the same conflation and could not have caught it (#581).**
  `test_assess_claim_finality_parity_sweep_byte_equivalent` bills its reference as deriving
  the answer "from the rule rather than from the code", and it normalised the Radiant
  reserves with the Bitcoin interval exactly as production did — so the two agreed by
  sharing a defect. Every swept policy was also BLOCKS-tagged, making all conversion
  arithmetic the identity, so no unit error of any size could have failed it. The reference
  now derives the interval and the rounding independently, and the sweep includes a
  SECONDS-tagged policy.

### Added

- **`pyrxd glyph inspect --verify-wave` names the signer.** For a VERIFIED v2
  signature, resolves the WAVE names that resolve to the signing key RIGHT NOW:
  hash160 -> address -> `wave.reverse_lookup`.
  `pyrxd.glyph.wave.wave_names_for_hash160` is the reusable half and is not
  HashMark-specific.

  **Present tense, and stated separately from the mark.** An earlier revision of this
  entry said a recipient could confirm a file "was recorded by the holder of
  `company.rxd`". That does not follow, and HashMark §7.6 now spells out why: a name
  resolves to whatever it points at NOW, and a mark was made at a past block. Once a name
  changes hands it is wrong both ways — a genuine mark by the previous holder starts
  failing, and whoever acquires a lapsed name can make NEW marks that truthfully verify
  as "signed by whoever owns company.rxd", which a reader hears as "the company made
  this". The signer ADDRESS now sits with the signature; the names sit below the mark's
  own statement, marked RIGHT NOW, saying they do not establish who held the name when
  the mark was made. Point-in-time resolution is issue #598.

  **Gated on verification.** An unverified or absent signature resolves nothing and
  says why — presenting a name for an unproven signer would dress a claim up as an
  identity, which is the failure the signature check exists to prevent.

- **HashMark v2 signatures are VERIFIED, not just reported.** `verify_attestation`
  rebuilds the canonical signed statement (fixed key order, label omitted when absent,
  raw UTF-8 rather than `\uXXXX` escapes), recovers the public key, and requires
  `hash160(recovered) == signer`. The commitment is what makes recovery non-circular:
  without a value fixed in advance, an attacker writes whatever hash their chosen
  signature recovers to. Low-S is mandatory and the header is range-checked (27..34).

  Attestation is kept SEPARATE from decoding, as the spec requires — an invalid
  signature means the bytes were fine and the claim does not hold, which is a different
  problem from a malformed record. v1 reports `not_attested` rather than a failure,
  because v1 never claimed to say who.

  The chain's genesis hash is part of the signed statement and is NOT carried by the
  record, so the same bytes do not verify on another chain. `inspect` assumes Radiant
  mainnet for a pasted script and says so.

- **`pyrxd inspect` decodes the Photonic `msg` data carrier.** `OP_RETURN PUSH3 "msg"
  <push> <message>` — the only OP_RETURN format with real volume on Radiant: measured
  across 20 consecutive mainnet blocks, **73 of 73** data outputs carried this marker and
  nothing else did. pyrxd already WROTE these and could not read one back, so the
  commonest data output on the chain rendered as opaque hex. Non-UTF-8 bytes are reported
  rather than refused — they are already on chain — and display sanitisation happens at
  the render boundary so the raw bytes stay recoverable for a caller verifying them.

### Fixed

- **Containers classified as `nft`/`mut` — the container branch was dead code (#578).**
  `GlyphProtocol.CONTAINER` (7) is the spec'd marker and no mainnet token uses it: all
  four containers on Radiant mainnet declare `type: "container"` on an ordinary NFT/MUT
  protocol set. Verified on chain — the "BTC" container (reveal `57c4d660…dfb1`) decodes
  to `p = (2,)` with `type = 'container'`. Three sites recognised only the protocol form:
  `GlyphMetadata.is_container`, the inspect classifier, and its deliberate mirror in
  `wave.py`. Both declarations now count at all three.

- **A multi-glyph reveal reported one glyph's metadata as the transaction's (#577).**
  `find_reveal_metadata` returns the FIRST input carrying a decodable `gly` payload,
  and that single payload was surfaced as the whole transaction's metadata. Multi-glyph
  reveals are real on mainnet — one observed reveal mints **35 refs from 36 inputs** —
  so thirty-four refs were shown another token's name, description and media.

  Additive, because `inspect --json` has consumers: `metadata` still carries the first
  payload and its `input_index`, and now also `of_n_payloads` when there is more than
  one. A new `metadata_inputs` lists every input that carries a payload. The CLI says
  "1 of N glyphs minted here" instead of a bare "Reveal metadata", and prints the
  others — a JSON key nobody renders does not reach the person reading a terminal.

- **pyrxd silently refused about a quarter of live mainnet glyph payloads (#576).**
  Two write-side limits fired on the READ path and each discarded the entire token:
  a 100,000-byte cap in `GlyphMedia.__post_init__`, and `_cbor_str` raising on a
  wrong-typed or over-long field. `GlyphInspector.extract_reveal_metadata` catches
  `Exception` and returns `None`, so a user saw `metadata: NONE` rather than a
  refusal they could act on.

  Measured against an independent verifier on live mainnet: **6 of 25 sampled `gly`
  payloads** were refused by pyrxd and decoded fine — four were webp images of
  153,650 / 178,608 / 236,726 bytes, and two were Photonic-minted relationship
  glyphs carrying `loc` as an **integer** where our spec says text.

  The media cap guarded nothing pyrxd writes: the decoder is the only code that
  constructs a `GlyphMedia`. It also contradicted `_MAX_CBOR_PAYLOAD_BYTES`, which
  had been deliberately raised to 256 KB to admit a real 65,569-byte payload — the
  inner cap made that headroom unreachable for any media-bearing token.

  Both security properties are unchanged and still asserted: nothing is coerced
  (`42` never becomes `"42"`), and nothing oversized reaches a caller. The DoS bound
  is the 256 KB payload cap, on the encode path where a policy limit belongs.

  `docs/reference/glyph-token-protocol-spec.md` §4.4–4.5 are corrected. An earlier
  revision said pyrxd "decodes media it would refuse to construct" — which was
  right — and it had been changed to match the code instead. The spec was made to
  follow the defect; it now leads again.

### Added

- **`pyrxd inspect` classifies HashMark records.** HashMark is a THIRD-PARTY
  `OP_RETURN` format on Radiant (MIT, spec at github.com/cdonnachie/hashmark.rxd)
  that records a file's digest so anyone can later prove the file existed no later
  than the confirming block. `pyrxd.script.hashmark.decode_hashmark` is an
  independent read-only implementation of that spec — pyrxd never writes one — and
  the inspector surfaces it additively: anything that is not a HashMark keeps
  classifying exactly as before. Decoding is kept separate from attestation, as the
  spec requires — see the verification entry above, added later in this same release.

### Fixed

- **`OpReturn.lock()` built `OP_FALSE OP_RETURN`, the form nothing on chain uses.**
  Core classifies a data carrier as `TX_NULL_DATA` only when `scriptPubKey[0]` is
  `OP_RETURN` (`src/script/standard.cpp`, `Solver()`); the prefixed form falls through to
  `TX_NONSTANDARD`. An earlier revision of this entry said Radiant therefore "does not
  relay" it — **that is wrong, and this release corrects the same false premise in four
  other places.** `validation.cpp` sets `fRequireStandard = false` and `IsStandardTx` has
  exactly one gated caller, so standardness never executes on a default node and a
  `TX_NONSTANDARD` output relays fine. The change stands on the measurement below, which
  is evidence about what people BUILD, not about what relays. Measured on mainnet across 20 consecutive blocks: **232** bare
  `OP_RETURN` data outputs and **zero** of the prefixed form. `OpReturn` is
  exported public API with no production caller, so nothing pyrxd broadcasts was
  affected — the exposure was to downstream users reaching for the helper. The
  prefixed form, which is the only one Core's `IsUnspendable()` recognises, is now
  an explicit `provably_unspendable=True` opt-in. Found by reading HashMark's spec,
  which documents the Core inconsistency behind it.

  The existing tests could not have caught this: they asserted `byte_length() > 2`
  and `b"pyrxd" in raw`, both true of either spelling.

### Internal

- **The Hypothesis corpus orphan check was unsound and no longer asserts.** It
  derived directory names from `function_digest(inner_test)`, reported all six
  committed directories as orphaned, and they were archived on that basis — then a
  fuzz failure re-created one, proving it was live. `hypothesis/core.py:1409`
  prefers an explicitly-set `_hypothesis_internal_database_key`, and at least one
  further key path remains unidentified. The directories are restored and the check
  now REPORTS unmatched directories as *unexplained* rather than failing on them.


## [0.22.0] — 2026-09-02

### Security

- **`pyrxd-watchtower --measured` ran real-value mode with a NOMINAL Radiant interval, and the
  guard forbidding exactly that could never fire.** `MarginPolicy.measured()` sets
  `require_measured=True` unconditionally and then filled `rxd_block_interval_fast_s` with
  `rxd_block_interval_s or 300.0`, so the `__post_init__` check ("real-value mode requires a
  MEASURED rxd_block_interval_fast_s") was unreachable through the constructor operators are told
  to use. The shipped watchtower had no flag to supply the value at all.

  Reproduced on the shipped entry point: `--measured` yielded `require_measured=True` with a 300 s
  fast tail, so the ETH finality reserve was `ceil(768/300) = 3` Radiant blocks where the repo's
  own measured p10 of 36 s needs **22** — a 7x under-reserve on the path the guard protects. An
  under-reserved floor returns WAIT where there is no room left to wait.

  `measured()` no longer substitutes; `--rxd-block-interval-fast-s` is now a watchtower flag, and
  `measure_margin_from_btc_block_times` threads and records it in its provenance. A caller who has
  not measured the p10 passes the nominal value **explicitly**, which the docstring already
  prescribed. The test asserting the substitution as a feature — "a guard that refuses valid work
  is a bug: `measured(...)` must still construct" — now asserts the refusal, paired with an
  honest-path test and a reachability test through the real CLI parser. The pre-existing guard test
  passed only because it built `MarginPolicy(...)` directly, bypassing the production constructor.

- **The pre-BTC-lock elapsed reserve was uncoupled from the depth the taker is made to wait.**
  `pre_btc_lock_check` step 5 refuses to fund until the covenant is `rxd_claim_burial` deep, and
  step 7 re-runs the margin gate with `elapsed_blocks=cov_confs` — so the elapsed depth is at least
  the burial. The reserve shipped as a flat 12, so any measured burial above that had the runner
  refuse its own derived terms with "insufficient margin in WALL CLOCK", a message about the
  *maker's* terms when the cause was the runner's constant. Measured at t_rxd=180, margin=2: burial
  12 passed, 13 and 20 were refused. `elapsed_reserve_blocks()` now derives it from the burial plus
  operational slack, wired into all four runners; nothing forbids a burial above 12, since the
  floor is 2 and a real-value operator measures it.

- **Four published, user-facing documents still taught the pre-#482 timelock direction**, and one
  of them taught the pre-HZ-1 lock order as well. `docs/how-to/build-a-cross-chain-swap.md`,
  `docs/tutorials/cross-chain-swap.md`, `docs/how-to/run-a-two-host-swap-dry-run.md` and
  `docs/security-audit-scope.md` all stated `t_counterchain > t_rxd + margin` — the layout in which
  the maker refunds its own leg while `p` is secret and still claims the counter leg, taking both.
  The how-to carried it as a **MUST** directive for implementers; the audit-scope row told an
  external auditor that the inverted rule was the invariant being enforced.

  #568 corrected the handshake spec and missed all four, because they spell the counter leg
  `t_counterchain` / `t_counter` and the sweep looked for `t_btc`. Same rule, different letter.

  Also corrected: the exported `MAKER_SECRET_TAKER_LOCKS_BTC_FIRST` invariant text and the
  `pre_btc_lock_check` docstring, which stated the relation in raw blocks and in the reversed
  direction respectively — the safety gate describing its own rule backwards; the `TimeUnit`
  docstring in `taproot.py`, which called `t_BTC - t_RXD >= margin` "the whole cross-chain safety
  invariant"; and the wire-format spec, which still flagged the units defect as OPEN after #567
  closed it and named the wrong conformance schema version.

  `tests/test_protocol_lock_ordering_docs_are_current.py` now scans `src/`, `scripts/`,
  `conformance/` and the published docs rather than `src/` alone, for the timelock direction as
  well as the lock order, in **both** variable namings and both hyphen spellings. Its non-vacuity
  cases are the ten sentences that actually shipped.

- **`eth_swap_two_host.py`'s self-check had no test**, which its BTC sibling's docstring recorded
  in writing. Its hardcoded `t_rxd_blocks` was not raised alongside the runner's argparse default,
  so the self-check raised `SystemExit` at startup and nothing noticed. Now covered by
  `tests/test_eth_two_host_self_check.py`.

- **The derived counter-leg timelock was refused by the gate it was derived from.**
  `derive_counter_timelock` solved the margin inequality to equality — the largest `t_btc` the
  gate accepts **at `elapsed_blocks=0`**. But `pre_btc_lock_check` calls
  `assert_timelock_margin(..., elapsed_blocks=cov_confs)`, the covenant's confirmation count, and
  the gate does `rxd_blocks -= elapsed_blocks` before judging. The taker refuses to fund BTC until
  the covenant has confirmed, so `cov_confs` is never 0 on a real run.

  Measured: the derived terms passed at `elapsed=0` and **at no other value**, for every `t_rxd`
  tried. The maker would lock the Radiant leg, the pre-BTC-lock gate would then refuse its own
  derived terms, and the swap would stall to the CSV refund with funds committed.

  The derivation now reserves `PRE_BTC_LOCK_ELAPSED_RESERVE_BLOCKS` (12 Radiant blocks, ~1 h
  nominal) so the produced `t_btc` survives `elapsed` anywhere in `[0, reserve]`, and
  `elapsed_reserve_blocks` is a **required** keyword — omitting it is a `TypeError`, not a silently
  unsafe default. A test asserts the reserve covers every runner's `--taker-min-rxd-confs` floor,
  derived from the runners rather than copied from them.

  Every unit test around this built terms by hand and called the gate with the default
  `elapsed_blocks=0`. The assertions were load-bearing and the fixture was internally consistent;
  the situation it set up simply could not occur in production.

- **`build_p2pkh_with_csv_script` accepted a relative time-lock of ZERO.** It refused the
  disable-bit spelling of a no-op lock with an explicit error, and accepted a zero unit count —
  the same no-op — emitting `OP_0 OP_CSV OP_DROP` for a caller that asked to be time-locked. The
  output is spendable in its own funding block. The floor now lives in the builder, and it MASKS
  rather than comparing: `build_csv_sequence(0, TIME_512_SECONDS)` is `0x400000`, non-zero and
  still a lock of zero, so a `< 1` guard would pass it. **Behaviour change to exported API** —
  a zero unit count now raises `ValidationError`. `pyrxd.inspect` still classifies such scripts,
  because they can exist on-chain regardless of what this library will build.

- **`scripts/btc_swap_two_host.py` shipped the PRE-#482 timelock ordering in its defaults**
  (`t_rxd=20 / t_btc=60`) and taught it in `--help` ("must exceed t_rxd + margin"). Three sibling
  runners moved to the shared wall-clock derivation (#567); this one was missed and kept `t_btc` as
  a flag. The safety gate refused those defaults, so the runner was unusable as shipped rather than
  unsafe — but the help text was advising operators toward the layout in which the maker takes both
  legs. `t_btc` is now DERIVED, and `--t-btc-blocks` is gone.

- **The HTLC timelock ordering was INVERTED, in shipped source and in the published conformance
  vectors (#482).** `t_rxd` must EXCEED `t_btc`, not the reverse. The maker holds the preimage `p`,
  LOCKS the Radiant leg and CLAIMS the counter leg, so the leg it locks carries the LONGER timeout
  (Herlihy, *Atomic Cross-Chain Swaps*, [arXiv:1801.09515](https://arxiv.org/abs/1801.09515) §1).
  Built the other way, a maker can let its own leg mature, refund it, and still claim the counter
  leg with `p` — taking both. The margin between the two deadlines was the attack window, not a
  safety buffer.

  **Five production runners built the exploitable ordering**: `dust_swap_run.py`,
  `eth_swap_run.py` and `eth_swap_two_host.py` each computed `t_btc = t_rxd + margin + 4`;
  `btc_swap_two_host.py`'s self-check used it; and `watchtower_dust_run.py` **enforced it at the
  command line**, refusing honest input with "(BTC is the longer leg)" in the message. An operator
  following that refusal built the vulnerable layout.

  **`conformance/htlc-handshake-vectors.json` taught it too, and that ships in the sdist.** The
  vectors ACCEPTED `t_btc 60 / t_rxd 20` and REJECTED `t_btc 20 / t_rxd 60` — the correct ordering,
  published under the name `margin-inverted-ordering`. Their `notes.timelock_ordering` stated the
  rule backwards in prose. A second implementation that got the direction RIGHT would have failed
  conformance and been told, with a spec and a green run behind it, to swap to the layout where the
  party holding `p` takes both legs. Every vector is REGENERATED from the builders, not hand-edited:
  the covenant SPK commits to `refund_csv = t_rxd` and the BTC taptree to `t_btc`, so both sets of
  bytes move with the correction.

  **If you have implemented against these vectors, re-derive your timelock ordering.** That is the
  part of this defect that propagates outside pyrxd.

  Also corrected: the docstrings that argued FOR the wrong direction, including one calling it
  "counterintuitive and load-bearing". Prose asserting an invariant becomes evidence for the next
  reader; wrong, it is manufactured corroboration.

- **The timelock margin was judged in RAW BLOCK COUNTS across two chains (#567).** `t_btc` counts
  BITCOIN blocks (~600 s); `t_rxd` counts RADIANT blocks (~300 s nominal, 222 s measured median).
  `assert_timelock_margin` compared the two counts one-for-one, because `normalize_to(BLOCKS)` is
  the identity for a BLOCKS-tagged `Timelock` and `rxd_block_interval_s` never entered:

      t_btc=144 blk (24.0 h)   t_rxd=180 blk (15.0 h)   raw gap 36   ->   ACCEPTED

  The Radiant refund opens NINE HOURS BEFORE the counter-leg deadline — the maker refunds the leg it
  locked while `p` is secret, then claims the counter leg with `p`. Both legs.

  **THE CONFLATION IS PRE-EXISTING AND WAS FAIL-SAFE.** Under the old `t_btc > t_rxd` rule, requiring
  more Bitcoin blocks than Radiant blocks meant Bitcoin wall-clock exceeded Radiant's by more than
  2x — the bug made the check STRICTER than the protocol needed. Inverting the direction turned it
  fail-open. The units were only ever safe BECAUSE the direction was wrong, which is why neither the
  inversion nor the reviews after it noticed. **The 0.21.0 timelock inversion did not fix the
  BTC<->RXD corridor; this does.**

  **THE SHIPPED DUST DEFAULTS WERE EXPLOITABLE WITH NO ATTACK.** `--t-rxd-blocks 20` at a typical
  measured margin of 3 gives `t_btc=13`: the maker's refund opens 40 minutes before the taker's at
  the MEAN block rate, while the raw-count check reported a 4-block SURPLUS. A maker who simply
  waits takes both legs.

- **The elapsed-depth correction was ETH-only, leaving the BTC corridor on the negotiated window
  (#482 follow-up).** `t_rxd` is a relative CSV from covenant MINING and the maker chooses when to
  lock and when to present, so the gap is maker-controlled. Demonstrated at t_rxd=80/t_btc=40/
  margin=36: a covenant 44 blocks deep left an effective gap of -4 and the gate ACCEPTED it.

- **`t_btc` could underflow to zero.** `t_btc = t_rxd - margin - 4` became a subtraction when the
  relation inverted; the old `+ margin + 4` could not underflow. `Timelock(0)` constructs and
  `refund_leaf_script` emits `OP_0 OP_CSV OP_DROP` — a counter leg refundable in its own funding
  block. Reachable on the dust defaults at a measured margin of 16. Now unrepresentable.

- **`MarginPolicy.rxd_claim_inclusion` escaped validation** — a fail-OPEN omission. `Timelock(0)`
  was accepted and silently restored the pre-#511 floor the field exists to raise.

- **`assess_claim_finality` certified a claim SAFE that could not bury in time (#511).** It
  compared `blocks_left >= burial` — the condition for a claim that is ALREADY CONFIRMED. A claim
  being decided on has not been broadcast, so it cannot be mined at the current height and its
  burial can only start at the next one. Measured at `burial=6, t_rxd=72`: `blocks_left == 6`
  returned SAFE, and a claim mined in the very next block reaches burial depth exactly AT the
  refund height, where the maker's refund is simultaneously valid.

  The fund-time gate already reserved that block ("one block for the claim itself to be mined") and
  the claim-time gate did not, so a swap could be funded against the stricter floor and then
  certified SAFE by the looser one. Both now derive the floor from one function. New
  `MarginPolicy.rxd_claim_inclusion` (default 2 blocks — an ESTIMATE, settable via
  `MarginPolicy.measured()`; measure it for a real-value run).

  NOTE: the issue's own body describes a mempool-race attack that does **not** work — Radiant Core
  `validation.cpp:718-728` admits a BIP68-locked transaction only if it "can be mined in the next
  block", so the maker cannot pre-broadcast and a claim already in the mempool wins. The real
  exposure is an UNCONFIRMED claim sitting through maturity, where eviction (~8h expiry, no RBF, no
  CPFP) hands the maker its refund.

### Added

- **The timelocked-content READ side is reachable (#556)** — `is_unlocked`, `get_unlock_remaining`,
  `verify_cek_reveal` and `TimelockSpec` are exported, and `glyph inspect` now reports WHEN a token
  opens. The helpers had no caller because they had no POSSIBLE caller: `decode_payload` never read
  `crypto.timelock` from the CBOR, so pyrxd would classify a token as TIMELOCK and then discard the
  only field saying when it unlocks. `GlyphMetadata.timelock` carries it now. The MINT and REVEAL
  builders stay unwired — they publish a CEK on-chain and have never had a production caller.

- **The content-encryption primitives are exported from the top level (#556)** — `encrypt_chunked`,
  `decrypt_chunked`, `wrap_cek_x25519`, `unwrap_cek_x25519`, `x25519_public_key`, and the
  `ChunkedCiphertext` / `EncryptedChunk` / `WrappedCEK` types. They are byte-compatible with
  Photonic Wallet's `packages/lib/src/encryption.ts` and verified against the
  draft-irtf-cfrg-xchacha-03 Appendix A.3.1 vector, so encrypting Glyph content in pyrxd and
  decrypting it in Photonic (or the reverse) works across implementations. Nothing in `src/`
  imported them before — they were reachable only from tests. The exported set is the closure
  needed to actually use them; exporting the functions without the types and `x25519_public_key`
  would have left the entry point unreachable in practice.

### Fixed

- **Nine places in shipped source described the lock order that HZ-1 (#392) inverted.** The maker
  locks the Radiant asset FIRST — `taker_funds_btc` refuses until `pre_btc_lock_check` step 5 has
  read the covenant off the Radiant chain — but the prose still said taker-locks-first, including
  the module-level role invariant and one docstring that contradicted itself two paragraphs apart.
  A reviewer read it and filed a MEDIUM (#486) against a gate placement the protocol had already
  moved: `verify_counterparty_funded` runs from `post_asset_lock_revalidate`, which requires
  `BTC_LOCKED`, so it guards the *reveal*, not the lock. The stale wording had also been **pinned by
  a passing test**, which turned red when the constant was corrected and named no reason — so the
  natural response to that red was to revert the fix. No logic changed; the exported
  `MAKER_SECRET_TAKER_LOCKS_BTC_FIRST` string has new **text** (its name is unchanged, and nothing
  parses its value). `tests/test_protocol_lock_ordering_docs_are_current.py` scans for the old
  phrasings.


### Upgrade notes

- **`NegotiatedTerms` now REFUSES the old ordering at construction.** If you build terms directly,
  swap the pair: `t_rxd` must strictly exceed `t_btc`. Code that passed `t_btc=144, t_rxd=72` now
  raises `ValidationError` naming `MAKER_SECRET_TAKER_LOCKS_BTC_FIRST`. This is the point — the old
  pair is the layout in which the party holding `p` can take both legs.

- **`watchtower_dust_run.py`'s `--t-btc` / `--t-rxd` semantics inverted**, and so did its defaults
  (`--t-btc 1`, `--t-rxd 2`). It previously refused `--t-rxd >= --t-btc` with "(BTC is the longer
  leg)"; it now refuses `--t-btc >= --t-rxd`.

- **`eth_swap_run.py`'s deadline advice changed direction.** A deadline too FAR is now what cannot
  be satisfied — past roughly 23 days no 16-bit relative CSV reaches it — and the refusal names a
  MAXIMUM `--eth-timeout-s`. It previously named a minimum and told operators to ask for more time,
  which is now the cause rather than the fix. `_assert_t_rxd_opens_before_the_eth_deadline` is
  `_assert_t_rxd_outlasts_the_eth_deadline`, refusing "too SHORT" where it refused "too LONG".

- **THE TIMELOCK MARGIN IS NOW JUDGED IN WALL CLOCK (#567), and honest swaps need a LONGER
  `t_rxd`.** The requirement is `t_rxd * rxd_interval >= t_btc * btc_interval + margin *
  btc_interval`. At 600 s vs 300 s that means roughly `t_rxd >= 2 * t_btc + 2 * margin` — a 24 h
  Bitcoin leg with a 6 h margin now needs 360 Radiant blocks (30 h), where 180 was accepted before.
  **Every previously-accepted configuration in this repo was inverted in wall-clock**, so re-derive
  your parameters rather than adjusting them.

- **The conformance vectors are at schema `radiant-htlc-handshake/3`.** `/1` published the ordering
  INVERTED; `/2` fixed the direction and left the units conflated, so its only ACCEPT vector was
  STILL unsafe. Each margin vector now carries `rxd_block_interval_s`, because the verdict depends
  on it. A consumer pinned to an older schema cannot tell these apart from the version alone.

- **The SAFE/SQUEEZED boundary moved by two blocks** (#511). Swaps that previously reported SAFE
  within two blocks of the floor now report SQUEEZED, which routes to `ASSET_VULNERABLE` — an
  explicit operator decision, not a forfeit. Being conservative here is cheap; the old boundary
  certified claims that could not bury before the maker's refund opened.

### Internal

- **A live mutant and three vacuous assertions closed.** `test_a_budget_of_exactly_zero_is_refused`
  used a bare `pytest.raises` with no `match=`, so mutating `budget_s <= 0` to `< 0` left 262 tests
  passing while the class docstring named that mutant as killed. A parametrized interval test was
  satisfied by uniform REFUSAL — the exact failure its own docstring warned about. An honest-path
  test never asserted `gate.ok`. And `test_margin_verdicts` built its policy without the Radiant
  interval, passing by coincidence off a default that matched.

- **Five public documents were still teaching the exploitable timelock rule**, including
  `docs/htlc-handshake-wire-format.md`, whose "What breaks if it is inverted" section described the
  CORRECT layout as the breakage.

- **Every GitHub Actions reference is pinned to a full commit SHA**, and a test keeps it that way.
  Three floating refs remained in `mutation.yml` — a movable tag means whoever controls it controls
  what runs in CI with the repository checked out. The check is a test rather than a script because
  this repo has twice shipped a checker nothing invoked.

## [0.21.0] — 2026-08-29

### Added

- **Unit conflations are now type errors, not review catches** — new `pyrxd.security.units`.
  Two confirmed defects in this codebase were the same shape: two quantities that are both
  non-negative `int`, semantically incompatible, meeting in a field or parameter that could hold
  either. A block height vs a confirmation count — the mainnet shim stored a depth in
  `UtxoRecord.height`, inverting `find_covenant_utxo`'s earliest-confirmed anti-poisoning rule into
  a poison-*selecting* one — and seconds vs blocks in the timelock arithmetic. `ChainHeight`, `Confirmations`, `PhotonValue`, `TokenUnits`,
  `BlockSpan` and `Seconds` are `typing.NewType` tags — zero runtime cost, no validation, no
  behaviour change — applied to the producers and the gates: `UtxoRecord`, `RadiantChainIO`'s
  covenant lookup and depth read, `NegotiatedTerms.radiant_amount`, the watchtower's `Observations`
  (which holds heights and depths side by side), the quorum layer's depth→height conversion, and
  the dust runner's reorg-gate anchor. They complement rather than replace `pyrxd.security.types`:
  those classes answer "is this number plausible?" at a trust boundary, these answer "is it the
  right kind?". `tests/security/test_unit_types_reject_conflations.py` runs mypy over fixtures
  reproducing each real defect and proves the checker rejects it — and that the corrected form
  still passes.

  **Read this before adding a unit tag.** A third pair — photon value vs Glyph FT token count
  (#505) — was tagged here too, as *incompatible* types, and it was wrong: on Radiant an FT's
  quantity **is** its output's photon value (1 photon = 1 token unit, enforced by
  `OP_REFVALUESUM_OUTPUTS` summing `nValue`). mypy then produced real-looking `arg-type` errors on
  **correct** code, and those errors were read as confirming the defect. `TokenUnits` is now
  `NewType("TokenUnits", PhotonValue)` — a subtype, so the intent survives while an FT amount flows
  into a photon slot, because it is one. A wrong invariant does not fail loudly; it gets enforced.
  Verify a distinction against the layer that enforces it before encoding it.
- **`task typecheck` actually gates now.** Its declared three-path scope reported **295 errors
  across 40 transitively-imported modules** (measured by running the pre-fix command against the
  pre-fix tree), so `task ci` had been failing at that step rather than checking anything. `follow_imports = "silent"` confines errors to the files named, `mypy_path = "src"`
  pins resolution to this checkout, and the scope is widened to the modules where a number's unit
  decides whether funds move — including the two `scripts/` files the height/confs bug lived in.

- **The token leg no longer refuses EIP-7702 delegated accounts** (#478). `verify_funded` rejects
  any claimant/refundee with contract code, because a native ETH send *executes* the recipient's
  code and a recipient that reverts on receive would lock the funds. An **EIP-7702 delegated EOA**
  carries 23 bytes of code (`0xef0100` + delegate) and is an ordinary EOA the user holds the key
  to — both anvil dev addresses carry one on mainnet today, so this is a live population. The
  restriction is meaningless for the token leg, whose payout calls the **token** contract and never
  the recipient, so it now opts out; the native default is unchanged. The native refusal message
  also names EIP-7702 when that is what it found, instead of claiming "not an EOA" about an address
  that is one.
- **A transient RPC failure no longer destroys the preimage and strands a swap** (#479).
  `maker_claims_btc` zeroized `p` in a `finally`, on **every** exit — including failures where
  nothing had been broadcast, such as the chain-id assertion or a fee read. That destroyed the only
  copy of a still-secret preimage and left both parties waiting out their timelocks, over a blip a
  retry would have survived. Pre-existing on the native leg; the ERC-20 leg's extra pre-reveal
  reads made it far likelier to fire. The legs now mark the submit boundary with a new
  `PreRevealAbort` — a promise about *where* a failure happened, not why — and the coordinator
  zeroizes on everything else, since past that boundary `p` may already be public and a genuine
  freeze refusal means the swap cannot complete anyway.
- **The USDC corridor is documented as issuer-trusted, not trustless**
  (`docs/solutions/design-decisions/usdc-corridor-is-issuer-trusted-not-trustless.md`). RXD/Glyph ↔
  USDC uses the same HTLC protocol as RXD ↔ ETH but **not the same guarantee**: native ETH is held
  by the EVM, USDC by a contract whose issuer can freeze addresses. Measured on a mainnet fork
  against the real contract — freezing the **HTLC itself** makes `claim` *and* `refund` revert
  **permanently**, with no timeout to rescue the funds. Mitigations are per-swap contracts (a
  freeze loses one swap, not all), a pre-reveal blacklist gate inside `claim`, and a deliberately
  short funded window. None is a fix; the residual is accepted and must travel with any
  user-facing description of the corridor, alongside the existing "swaps are unaudited" line.
- **ERC-20 / USDC durable-record support** — `Erc20HtlcLocator` and `NegotiatedTerms.token_address`.
  An older binary cannot misread a token record: the locator serialises under its own
  `"eth-erc20"` chain tag, and a reader that predates the tag lands in `from_dict`'s existing
  fail-closed branch and **refuses**. That dispatch is the entire backward-compatibility defence —
  `schema_version` is written but **never read back**, so bumping it would have protected nothing
  while changing the bytes under existing swaps.
  The tag is read **off the locator** (`CHAIN_TAG`) rather than chosen by an isinstance branch.
  That matters: `Erc20HtlcLocator` subclasses `EthHtlcLocator`, so a branch would have written
  `chain: "eth"` for a token swap and an older reader would have taken its 6-decimal amount for
  wei — a 10^12 error arriving through the mechanism meant to prevent it.
  **`swap_coordinator.py` is unchanged** — zero lines. Six of its seven `EthHtlcLocator`
  isinstance sites are settlement and finality paths that genuinely apply to a token swap, so
  subclassing lets them stand; each of those decisions is pinned by a test rather than left to
  look like an oversight.
- **ERC-20 / USDC counter-leg groundwork** (`pyrxd.eth_wallet.tokens`, `.erc20`, `.erc20_leg`).
  Not yet reachable from the coordinator — the terms, locator and durable-record wiring is a
  separate change, deliberately, because it touches the mainnet-proven swap path.
  - `Erc20HtlcLeg` is a **subclass** of `EthHtlcContractLeg`, not a fork and not an edit: **zero
    lines change in the native leg**. Only `fund` and `verify_funded` are overridden; `claim`,
    `refund`, `fetch_claim_artifacts`, `assert_claim_provenance`, `is_final` and
    `claim_finality_verdict` are inherited unchanged, which works because `Erc20Htlc.sol` was
    given the same `claim(bytes32)`/`refund()` signatures and the same **un-indexed**
    `Claimed(bytes32)` event. Secret recovery therefore needs no token-specific code at all.
  - Funding is a **push, not a pull**: deploy, then a plain `transfer`. A payable constructor
    cannot pull a token, so no allowance is ever created — removing the approve race, the
    dangling allowance and the reset-to-zero dance in one go. "Deployed" no longer implies
    "funded", which costs nothing: the coordinator already documents that an HTLC address commits
    to immutables, not to the funded balance.
  - Token addresses are **pinned per chain id** from the issuer's own list and never resolved by
    symbol. Bridged `USDC.e` on Arbitrum and Optimism, Arbitrum's omnichain `USDT0`, and BNB Smart
    Chain's Binance-Peg `USDC` are refused **by address**, each named for what it is, because they
    share a symbol with a different asset carrying different liquidity. The BSC one is also 18
    decimals where Circle's USDC is 6 everywhere, so resolving it by symbol would be a
    wrong-issuer error and a 10^12 scale error at once.
  - Decimals are pinned **and** verified against the live contract at swap start; a 6-vs-18
    disagreement is a factor of 10^12 in every amount.
  - `assert_not_frozen_before_reveal` is the pre-reveal blacklist gate. It checks the **HTLC
    contract address** and the **claimant** — the two addresses a `claim` actually touches.
    Including the contract matters because, measured against the real USDC contract on a mainnet
    fork, freezing the contract strands the funds permanently: `claim` reverts *and* `refund`
    reverts, with no timeout to rescue them. The **refundee is deliberately excluded** — a claim
    never touches it, so refusing there would block honest work and hand the counterparty a free
    unilateral veto. It narrows the window rather than closing it; check-then-reveal is itself a
    race.
  - `assert_not_frozen_before_funding` is the pre-**fund** gate, and it is where the refundee is
    checked. `refund()` pays the refundee, so funding a leg whose refundee is already frozen buys
    a position with no exit: if the counterparty never claims, the tokens stay in the contract for
    good. That case was previously checked in **no** code path, while the docs described a
    pre-fund gate that had never been written. It runs from `Erc20HtlcLeg.fund` twice — before the
    deploy spends gas, and again **inside** the branch that moves tokens, where the contract
    address is known and its freeze is the unrecoverable one — and only when something is actually
    about to be sent, so a resume whose push already landed can still recover its locator. A token
    pinned `has_blacklist=False` costs no RPC call at all.

### Fixed

- **The native ETH leg no longer trusts a deploy receipt for the address holding the swap's
  value** — the same defect as the token leg's, fixed there only where it had been demonstrated,
  and this is the leg that has carried real value. `deploy` took the HTLC contract's address from
  `receipt["contractAddress"]`, and `wait_receipt` is primary-endpoint-only by design, so **one
  RPC endpoint chose where the entire counter leg went**. Every downstream check still passed,
  because the ETH really was at the address it named — verifying the code there does not help
  either, since an attacker deploys the same bytecode and holds the claim key. A CREATE address is
  `keccak(rlp([sender, nonce]))[12:]` and both inputs are the deployer's own, so it is derivable
  with no second endpoint and no trust: `create_address()` now derives it, cross-checks the
  reported value, and refuses on any disagreement. **This defect is present in v0.20.0 and
  earlier.** Reaching it requires the primary endpoint to be malicious or compromised, which is
  also the threat model a multi-source quorum layer exists to address.

- **`pip install 'pyrxd[eth]'` now works.** It never did: five runtime errors instructed users to
  "install the eth extra" (`eth_wallet/rpc.py`, `htlc_leg.py`, `keys.py`, `private_submit.py` ×2)
  while `pyproject.toml` had **no `[project.optional-dependencies]` section at all**. The command
  warned *"does not provide the extra 'eth'"*, installed nothing, and the subsequent import failed
  telling the user to do the thing that had just silently no-opped — so a library consumer had no
  supported way to install the ETH stack, `web3` being declared only in the `test`
  dependency-group. The messages now name the working command.
- **`eth-keys` and `eth-account` are declared rather than inherited.** Both are imported directly
  by `eth_wallet`, and measured against a clean resolution of web3 7.16.0: web3 declares
  `eth-account>=0.13.6` but **not** `eth-keys`, which arrives via eth-account. `from eth_keys
  import` therefore rested on two levels of transitive luck with no version constraint anywhere.
- **The aiohttp error no longer points at the extra.** aiohttp is a required *runtime* dependency,
  so the extra could never have supplied it and following that advice left the user where they
  started; it now says to reinstall the package.

**Note for consumers**: installing the extra pulls `eth-account` 0.14.0, which calls
`sys.setrecursionlimit(100_000)` **at import time** (0.13.7 did not). That is a process-global
side effect of a third-party import, not something pyrxd does — but it is worth knowing if your
application relies on the default limit, and it is why a pyrxd test that assumed the ambient limit
now pins its own.

Adding the extra introduces **no new package to any environment** — all three already resolved as
part of the `test` group. It declares what was already true and makes it reachable. The base wheel
stays dep-light: verified that a bare install has no web3, still imports, and fails the ETH paths
with the corrected message. See #476.

### Added

- **`GlyphClient` covers the two-phase FT deploy**: `commit_ft` and `reveal_ft`. Only the
  one-shot `deploy_ft` existed, so a caller who committed an FT had to reach past the
  facade into `.minter` to finish — and the commit output is a hashlock with **no
  owner-only spend path**, making the phase a caller most needs to resume the one not
  exposed. `reveal_ft` defaults `allow_below_relay_floor` to `None`, not `False`, for the
  reason documented on `reveal_nft`: `False` reads to the minter as a deliberate override,
  so a sub-floor client would commit and then be refused its own reveal.
  `commit_ft` ships with it rather than after it — half a pair is the asymmetry the facade
  exists to remove.
- **`GlyphClient.airdrop_ft` / `build_ft_airdrop`, and `pyrxd.glyph.transfer.build_ft_airdrop`.**
  The airdrop orchestration lived only in the CLI, so a library caller had to reimplement
  it. `build_ft_transfer` is now a single-recipient delegation to it — the same
  relationship `FtUtxoSet.build_transfer_tx` has to `build_airdrop_tx` one layer down —
  so the enumerate-once discipline, the signing-key check and the post-build fee assertion
  exist once rather than twice. Like its transfer siblings, `airdrop_ft` derives the txid
  from the bytes it signed and raises `BroadcastEchoMismatch` on a mismatch.
- **`BroadcastEchoMismatch` is importable from `pyrxd`**, and `AirdropReceipt`,
  `TransferReceipt`, `FtAirdropBuild`, `FtTransferBuild` and `NftTransferBuild` from
  `pyrxd.glyph`. The 0.19.0 notes tell callers to catch `BroadcastEchoMismatch` on every
  fund-moving path while it was reachable only as `pyrxd.glyph.client.BroadcastEchoMismatch`.

### Upgrade notes

- **The CLI now refuses a fee rate above the overpay ceiling**, matching the SDK. It
  previously accepted any rate at or above the relay floor, documented as "overpaying is
  the operator's prerogative" — while `GlyphMinter`/`GlyphClient` have refused above
  `MAX_FEE_OVERPAY_MULTIPLE x floor` (100,000 photons/byte) since 0.19.0. That made the
  CLI the **looser** guard over the population likelier to make a unit slip: a human
  pasting a per-**kB** figure from a fee table into a per-**BYTE** flag. Measured before
  this: `validated_fee_rate(10_000_000)` was accepted, and 10,000,000 is exactly
  `RADIANT_EFFECTIVE_MIN_RELAY_PHOTONS_PER_KB` — a 1000x overpay, unrecoverable on a
  chain with no RBF and no CPFP. `wallet sweep` is the sharpest case: no change output,
  so the whole difference leaves with the miner.
  `--allow-overpay` on `wallet send` / `wallet sweep` is the deliberate way through. It
  is **not** reachable from a config file or `PYRXD_FEE_RATE`, on purpose: a rate that
  persists across every future command is not where a situational decision belongs.

### Added

- `allow_below_relay_floor` now reaches the **transfer** paths, not just mints —
  `FtUtxoSet.build_transfer_tx` / `build_airdrop_tx`, `build_ft_transfer`,
  `build_nft_transfer`, and the three params dataclasses, with `GlyphClient` forwarding
  its constructor flag. `relay_floor_photons_per_byte()` is a fixed **mainnet** constant,
  so on a regtest node — whose floor really is a tenth of it — a mint at a sub-floor rate
  succeeded while a transfer at the same rate on the same chain was refused with no way
  through. That was the guard rejecting work valid on the caller's own chain.

### Fixed

- `validated_fee_rate`'s source-naming block (which file, which `[networks.<net>]` table,
  or `PYRXD_FEE_RATE`) was computed **inside** the sub-floor branch, so it was unavailable
  to any other check. Hoisted, so the new ceiling error points at the value's origin the
  same way the floor error does.

### Internal

- Both fee bounds are independent by construction and by test: `allow_below_relay_floor`
  never widens the ceiling and `allow_overpay` never lowers the floor. A single flag
  covering both would hand back the 1000x overpay the ceiling exists to refuse, and the
  two ends differ in kind — above the ceiling the money is already gone when the build
  returns, below the floor nothing is spent but the transaction cannot relay and, on
  Radiant, cannot be bumped.

## [0.20.0] — 2026-08-22

### Upgrade notes

- **`wait_for_confirmation` now refuses non-finite and unbounded-zero arguments.** A
  `timeout_s` or `interval_s` of `nan`/`inf` used to be accepted — `nan <= 0` and `inf <= 0`
  are both False — and each made the wait unbounded in a different way: a `nan` deadline is
  never reached, and `asyncio.sleep(nan)` never returns. `interval_s=0` is still allowed,
  because a test injecting a fake `sleep` legitimately wants no delay, but now only
  together with `max_iterations`: unbounded, it polls the node **644,164 times a second**
  for the whole timeout.
- **`GlyphMinter` and `GlyphClient` bound their wait parameters at construction**:
  `poll_interval_s` must be finite and `>= 0.001s`, `confirmation_timeout_s` finite and
  `<= 1 year`, `min_confirmations` an `int >= 1`. Values outside those ranges previously
  constructed and failed later — or, in the case of a sub-millisecond interval, did not
  fail at all and simply busy-looped. Both classes now refuse by their own name rather
  than deferring to an error that named `GlyphMinter` for a parameter spelled on
  `GlyphClient`.

### Added

- `poll_interval_s` on `GlyphMinter` and `GlyphClient` — seconds between confirmation
  polls, forwarded to **both** of a reveal's waits (the commit wait and the reveal wait).
  The default is unchanged at 10s. Until this was exposed, `confirmation_timeout_s` could
  not take effect below 10s at all: the wait sleeps a full interval before re-checking the
  deadline, so a 0.001s timeout still cost 10 seconds.
- `pyrxd glyph mint-nft`, `deploy-ft` and `deploy-dmint` poll every **0.25s on regtest**
  and 10s elsewhere. A regtest node mines on demand, usually in the same script that is
  waiting, so a 10s poll meant sleeping ten seconds after the block already existed.

### Fixed

- **Confirmation waits no longer overshoot their own deadline.** The poll happens before
  the sleep, so an unclamped `sleep(interval_s)` ran the wait to the next interval boundary
  rather than to `timeout_s` — measured at `timeout_s=0.2, interval_s=3.0`, the timeout
  fired after **3.00s**, a 15x overshoot, and a milliseconds/seconds slip would turn that
  into hours. Fixed in `network/confirm.py` and in **`btc_wallet/htlc_leg.py`**, whose
  funding wait had the identical shape; on an HTLC leg that deadline is when the caller
  stops waiting for funding and starts deciding about the refund path.
- **`BitcoinTaprootLeg` refuses non-finite `fund_confirm_poll_s`/`fund_confirm_timeout_s`.**
  `nan` passed every existing check, and once the deadline clamp landed it collapsed the
  sleep to `sleep(0.0)` — roughly **590,000 reads per second** against the funding reader,
  with the deadline never firing.
- `ft_funding`'s fee estimate — the number deciding which plain-RXD UTXO can pay an FT
  transfer's fee, passed to `find_plain_rxd_utxo`, which skips anything below it — had no
  test at all. The first `mint` mutation sweep found 104 surviving mutants across its two
  lines, including one that deletes the 2x headroom its docstring promises. No defect
  shipped; nothing would have noticed if one had.

### Performance

- The offline test suite runs **147.8s, down from 175s** (measured, same machine). Three
  tests each cost 10.01s waiting out a poll interval they had no way to shorten.

### Internal

- Two new mutation-testing groups, `mint` (`glyph/mint`, `glyph/transfer`, `glyph/client`)
  and `glyphscript` (`glyph/script`, `glyph/payload`), with survivor worklists published
  under `docs/reference/mutation-survivors/`. Effective kill rates against killable
  mutants: script 92%, client 86%, mint 82%, transfer 76%, payload 75%.

## [0.19.0] — 2026-08-19

### Upgrade notes

- **Three refusals changed exception type from `ValueError` to `ValidationError`.** This
  affects only callers tracking `main`: all three functions were added after the 0.18.0 tag,
  so nothing released has ever raised `ValueError` from them.
  `ValidationError` does **not** subclass `ValueError`, so `except ValueError` around these
  no longer catches them: `build_nft_transfer`'s rate gate and its signed-size check, and
  `GlyphMinter.reveal_*`'s signed-size check. The first two were already documented as
  raising `ValidationError` — the docstring was right and the code was wrong. The third was
  undocumented and was the only refusal on the reveal path that was not a `ValidationError`,
  which made it the one hole a caller with `except ValidationError` fell through, on the
  funding failure most likely to actually occur.
- **A fee rate above the overpay ceiling is now refused at reveal whatever its provenance.**
  Previously the ceiling was waived whenever the reveal was not given an explicit
  `fee_rate=` — which is the only path `mint_nft` and `deploy_ft` take. Because
  `PendingMint.from_dict` restores the stored rate checking only that it is a positive int,
  a record written by a pyrxd predating the ceiling could carry a per-kB figure in a
  per-byte field. Measured on such a record, funded to match: the reveal paid 2,600,000,000
  photons (26 RXD) on a 260-byte transaction with no refusal and no warning. Nothing
  downstream caught it, because `assert_pays_for_its_size` returns as soon as the fee covers
  the size — it is a floor check that an overpay passes trivially. `allow_overpay=True`
  remains the deliberate way through, and a refusal always keeps the record.
- **`GlyphMinter` and `GlyphClient` judge `fee_rate` at construction.** An over-ceiling rate
  is refused there, before a commit exists to be stranded by one. Constructing sub-floor now
  needs `allow_below_relay_floor=True` — a regtest node's floor really is a tenth of
  mainnet's — and that opt-in reaches the reveal, so a minter built for such a chain can
  finish what it starts. An explicit `allow_below_relay_floor=False` at a reveal call site
  overrides the constructor; passing nothing inherits it. For `GlyphClient` the floor is
  judged at construction only when a `store` is given, since only then can it mint; a
  transfer-only client leaves the floor to its build paths.

### Added

- **The txid of a broadcast is derived from the bytes we signed, not taken from the
  server's reply.** `broadcast` returns whatever the node says and the reply is only
  format-checked, so a lying or buggy ElectrumX could drop a transaction and echo any
  well-formed txid — including a real, already-confirmed one — leaving the caller polling a
  txid unrelated to their tokens, seeing "confirmed", and believing a transfer happened that
  did not. Now: FT transfers, NFT transfers and FT airdrops raise `BroadcastEchoMismatch`
  (which carries `local_txid`, and is deliberately **not** a `ValidationError` — those are
  raised before anything is sent, and a caller retrying on one would re-broadcast a transfer
  that already moved tokens). The CLI's mint reveal raises too. The SDK's `GlyphMinter`
  reveal instead warns and then **waits on the locally derived txid**, so a server that
  echoes some other confirmed txid cannot satisfy the confirmation gate or get the pending
  record deleted — the protection is the wait, not a refusal. A mint **commit** warns and
  continues for a different reason: the reveal still needs the derived txid to build against — and `deploy-dmint` builds its `contracts` outpoints and
  `premine_outpoint` from the reveal txid, which is what miners then grind against.
- `glyph transfer-nft --allow-overpay` and `glyph airdrop-ft --allow-overpay`, matching
  `transfer-ft`.

- `GlyphClient` — one object for minting and moving Glyph tokens, exported from the top
  level (`from pyrxd import GlyphClient`). Composes the existing `GlyphMinter` (unchanged)
  with a new library-level transfer path. The `PendingStore` is optional: minting requires
  one, transfers do not, and calling a mint method without one raises with the fix.
- `pyrxd.glyph.transfer` — the FT transfer path, lifted out of the CLI where it was only
  reachable as private helpers. `examples/ft_transfer_demo.py` needed 399 hand-rolled lines
  because the working implementation was not importable.
- **NFT transfers are importable too.** `GlyphClient.transfer_nft` / `.build_nft_transfer`,
  returning `NftTransferReceipt`, over `pyrxd.glyph.transfer.build_nft_transfer`. The
  singleton keeps its own value and the fee comes from a separate plain-RXD input, which is
  what makes it usable at all: `GlyphBuilder.build_nft_transfer_tx` spends the NFT alone and
  takes the fee out of its value, so at Radiant's relay floor it refuses any carrier holding
  less than ~2,330,546 photons — measured, i.e. every ordinary dust-carrying NFT. That
  builder is unchanged and still correct for a carrier that can pay its own way.
  `NftTransferReceipt` is deliberately separate from `TransferReceipt`: an NFT has no unit
  count, and an FT output's value **is** its quantity, so one type reporting both invites
  exactly the confusion that makes FT value handling hazardous.
- `glyph transfer-ft --allow-overpay` — the escape hatch for the two fee bounds on that
  path (the rate ceiling, and the fee-vs-signed-bytes check). Neither should refuse an
  ordinary transfer, but Radiant has neither RBF nor CPFP, so a bound with no reachable
  override can cost the funds it was protecting.
- `docs/runbooks/cutting-a-release.md` — end-to-end release procedure.
- `docs/solutions/performance-issues/` — new category, opened with the write-up of why the
  3.10 and 3.11 CI jobs ran 5x longer than 3.12.

### Changed

- The `pre-push` hook now runs `task ci-fast` — lint, format-check, typecheck and the
  private-link guard, ~4.5 s — instead of the full `task ci`, which measured ~395 s
  at the time (~320 s now, after the test-suite fix below).
  Beyond the time saved, the long hook was actively breaking pushes: git opens the
  connection to the remote before running the hook, GitHub closes an idle
  `git-receive-pack` session after ~5 minutes, and git then dies with exit 141
  (SIGPIPE) having transferred nothing and printed no error. Run `task ci` yourself
  before opening a PR; GitHub Actions still gates every PR. The hook also now locates
  `.venv/bin/task` itself rather than aborting when the venv is not activated.

### Performance

- The Python 3.10 and 3.11 CI jobs took **39.0 and 34.2 minutes against 3.12's 8.2**, on
  identical tests. The whole gap was `ast.get_source_segment`, called per AST node by the
  consensus-constant guards to tell `0xd2` from `210`: it re-splits the entire file on every
  call, and Python 3.12 added a `maxlines` bound that 3.10 and 3.11 do not have. `ast.parse`
  and `ast.walk` measure identical across all three, so it was never the interpreter. Sources
  are now split once and cached, the parse and the file reads are memoised, and the matrix
  runs **8.3 / 7.8 / 6.7 minutes** — finishing together instead of 3.12 waiting half an hour.
  Equivalence with the stdlib is pinned by 14 tests covering CRLF, lone CR, form feed,
  vertical tab and multi-byte offsets, because a faster answer that differs would silently
  turn a real consensus-constant violation into a pass. Test-only; no shipped code changed.

### Fixed

- **`glyph deploy-ft --treasury` was not pinned to the active network** — the one
  destination in the CLI that was not. `address_to_public_key_hash` decodes a testnet
  address into a perfectly valid-looking 20-byte PKH, so a pasted testnet treasury would
  have built, confirmed, and locked the **entire premined supply** to a script no mainnet
  key can spend, with no refund path and no RBF. `transfer-ft`, `transfer-nft` and every
  airdrop recipient are pinned (`transfer-nft` only as of this same cycle — see below);
  this path carries more value than any of them and was missed because nobody compared them
  side by side.
- **Every network-pinned CLI command crashed on `--network regtest`** with an unhandled
  `ValueError` rather than running: `Network` has only `mainnet` and `testnet`, while
  `--network` also accepts `regtest`. That took out `transfer-nft`, `airdrop-ft` and
  `deploy-ft` on the one network the `pyrxd regtest` developer onramp is built around.
  Regtest addresses carry testnet's version byte, so they are pinned against that.
- **`GlyphClient.reveal_nft` could not reveal a commit it had just made** on a sub-floor
  chain. It defaulted `allow_below_relay_floor` to `False` and forwarded it, and the minter
  reads an explicit `False` as "re-assert the floor" — so a client constructed with
  `allow_below_relay_floor=True` committed and was then refused its own reveal, stranding a
  hashlock that has no owner-only spend path. `GlyphMinter` was unaffected.
- **`glyph transfer-nft` did not pin its recipient to the active network** — the FT path
  did. (The CLI's fee rate itself was never ungated: `validated_fee_rate` has refused a
  sub-floor rate for every command since 0.18.0. The missing floor gate was in the SDK's
  `build_nft_transfer`, which the CLI reaches but library callers could also call directly.)
- `glyph airdrop-ft` reported the server's echoed txid as success rather than raising on a
  mismatch, and enumerated the wallet twice — once to select token inputs and again to find
  the fee UTXO — leaving a window in which the two phases could disagree about what the
  wallet holds. Both now match `transfer-ft`.
- FT input selection is address-aware: among the wallet addresses that can cover the
  amount it now picks the one needing the fewest inputs, breaking ties on the smaller
  total. A transfer still requires a **single** address to cover the amount — every input
  of an FT transfer is signed with one key — and says so, naming the largest single-address
  holding and the wallet total, rather than reporting a bare shortfall.
- The CLI could crash between a commit broadcast and the line that prints its txid:
  `Transaction.from_hex` returns `None` rather than raising, and that `None` reached
  `.txid()`. The commit was on chain and its id was never shown. It now fails with the
  echoed value and points at the SDK reveal-rebuild path, which is a recovery that exists —
  the CLI has no pending-mint store to resume from.
- A pending-mint record is deleted only after the reveal is confirmed, not merely broadcast.

- FT transfers built through the SDK are now checked against paying grossly more than their
  own size demands, measured on the **signed** bytes rather than on the rate (which
  `assert_fee_rate_clears_relay_floor` already bounds at both ends). `allow_overpay=True`,
  or `--allow-overpay` on the CLI, is the deliberate way through.

  **This entry previously described a mechanism that does not exist**, and the guard it
  described could not accept a transfer. It claimed `Transaction.fee()` leaves an
  "unbounded" remainder to the miner; that branch is `if change <= change_count` with
  `change` already net of the fee, so it can drop at most one photon per change output. And
  the stated tolerance — a dust threshold, 546 photons — is 0.055 bytes at Radiant's floor
  rate, while every builder deliberately overshoots by `SIG_SIZE_SLACK_BYTES` per input so a
  long signature cannot leave a transaction underpaid. Measured over 300 real
  single-recipient transfers, that overshoot ran 4-9 bytes and **300 of 300 were refused**.
  The tolerance now allows the builders' own slack; 300 of 300 pass, while +13 bytes, +1 RXD
  and the +23.3 RXD case are all still refused. None of this reached a release — the whole
  cycle happened under this same `[Unreleased]` heading.

## [0.18.0] — 2026-08-13

### Upgrade notes

- **Multi-source BTC reads now need a majority of the CONFIGURED sources, not of the
  ones that answered.** A two-source `MultiSourceBtcDataSource` with one endpoint down
  now fails closed where `quorum=1` previously returned the survivor's word. Counting
  only responders let a minority win by making the others unreachable. If you genuinely
  want to trust one source, configure ONE source — the majority is then that source and
  the read succeeds. Three sources tolerate one outage.
- **A recovery file that contains a private key is refused unless it is `0600`**, and
  "contains a key" is now decided by decoding the VALUES (WIF, xprv, BIP-39), not by
  matching field names. A file holding only public locators and pkhs is still readable at
  `0644`, which is the two-host workflow `--taker-pkh` / `--maker-pkh` exist for.
- **A fee rate above `MAX_FEE_OVERPAY_MULTIPLE × relay_floor_photons_per_byte()`
  (100_000 photons/byte) is refused.** Deliberate high-urgency rates pass
  `allow_overpay=True`, which every builder behind the shared gate now accepts.
- **`wait_confirmations(..., min_confirmations=N)` requires `N >= 1`.** `0` previously
  returned `confirmed=True` at zero depth, and a negative value was echoed back.
- **`pyrxd swap status` reports `has_keys` from the same predicate the read gate uses.**
  It may now say `True` for a document it previously called keyless — the two disagreed.


### Security

- **A minority of BTC sources could win a quorum read by making the honest ones
  unreachable.** `MultiSourceBtcDataSource` is exported public API — the class an
  embedder builds to check BTC facts against several endpoints during an atomic
  swap — and seven fund-critical reads route through `_require_quorum`: block
  hash, header, header chain, **raw transaction**, tx height, output script type
  and **merkle proof**.

  The previous release changed the rule to "the largest group of at least
  `quorum` sources wins", counted over the sources that RESPONDED. That fixed a
  real refusal bug (a colluding pair could veto three honest sources) and
  introduced a worse one, because an attacker never has to out-argue an endpoint
  it can simply make unreachable — public endpoints rate-limit, and a partition
  is indistinguishable from an outage. Measured against the previous source:
  **three lying sources of seven, at the default `quorum=2`, had their forged
  value returned once two honest endpoints were down.** The same shape also made
  two liars beat five honest sources whenever the honest ones *refused* a read,
  since a refusal raises and was counted as absence rather than dissent — that
  half was pre-existing, not new.

  Silence is no longer corroboration: the winning group must outvote every
  source that did not back it, the ones that answered nothing included.

  `get_tip_height` got the matching correction, and one more. Its majority was
  over responders too, and because the configured `quorum` also floored the
  index, **raising `quorum` made the tip MORE deflatable, not less**: at five
  sources with `quorum=5` the answer was the minimum, so a single source
  reporting 0 returned 0 — the exact `min()` failure that method was written to
  avoid, reappearing in the configuration an operator would pick for *more*
  assurance. The majority is now over the configured sources; `quorum` stays as
  the availability gate and no longer decides the value.

  Unavoidable and now documented: at two sources a majority is both of them, so
  the answer is the lower and one stuck source stalls the wait. Two endpoints
  cannot tell a liar from a laggard; three is the smallest configuration that
  can.

  Every honest case still works — an honest majority outvoting liars, a majority
  answering while the rest are down, and the one-block propagation skew whose
  refusal started this whole thread. `tests/network/test_quorum_counts_silence_as_disagreement.py`
  pins both directions: 5 of its 12 tests go red against the previous source and
  7 are honest-path controls that pass either way.
- **The recovery-file key gate now judges VALUES, not field names.** The mode
  refusal added above asked "does this document contain a private key?" by matching
  eight substrings against field *names*, and a name list only recognises the names
  somebody thought of. Measured against the pre-fix walker with a real 52-character
  WIF from `PrivateKey(os.urandom(32)).wif()`, every one of `{"key": …}`,
  `{"signing_key": …}`, `{"priv": …}`, `{"taker": …}`, `{"parties": [wif, wif]}` (a
  bare list, no field name at all) and `{"recovery_phrase": "<12 BIP-39 words>"}`
  was judged keyless and read at mode 0644 with the key in it. `key_hex` was a
  marker while a bare `key` was not — which is the shape of the problem, not an
  entry to add.

  Every string in the document is now DECODED: a WIF (base58check checksum plus a
  known WIF version byte, via `decode_wif`), a BIP-32 extended *private* key (78
  payload bytes with `0x00` at index 45, the byte an xpub uses for its SEC prefix),
  or a BIP-39 phrase (`security.errors._looks_like_mnemonic`, so the gate and the
  redactor agree on what a seed phrase is). None of those depends on the field
  name; the eight name markers are kept only as a fast path.

  One value shape stays name-scoped, deliberately: a bare 64-hex string is a raw
  32-byte secret and a 32-byte hash written identically. It is treated as key
  material *unless* it sits under a recognised public field
  (`hashlock`/`preimage`/`xonly`/`pubkey`/`txid`/`tx_hash`/`outpoint`/`block_hash`/
  `merkle`/`spk`/`script`), so an unknown field holding 64 hex characters fails
  CLOSED. That allowlist is load-bearing rather than cosmetic: `hashlock_H` is 64
  hex and is required in every recovery file, so a blanket "64 hex means key" rule
  would have made every recovery file keyful and broken the 0644 public-locator
  workflow that `--taker-pkh` / `--maker-pkh` exist for. Both directions are pinned
  — nine refusal cases and eight accept cases, in
  `tests/cli/test_swap_recovery.py`.

- **A swap recovery file's private keys are now read under the same gate its fee
  key already got.** `pyrxd swap build-claim` / `build-refund` / `status` take two
  files. `--fee-wif-file` holds ONE key, for fees, and has always gone through
  `read_secret_file`: symlink refused, `fstat` on the read fd, owner-only mode,
  ownership, bounded size. The recovery file — which in a single-operator harness
  run carries `taker_rxd_wif` **and** `maker_rxd_wif`, i.e. both counterparties'
  spending authority — was read with a bare `json.loads(path.read_text())`: no mode
  check, no ownership check, no symlink refusal, no size bound.

  The care in that module had all gone into never letting a WIF into an *error
  message* (`_pkh_from_wif` is meticulous about it, and rightly). Nothing looked at
  the file those keys sit in at rest. The writer
  (`scripts/_dust_swap_shared.atomic_write_mode_600`) creates it `O_EXCL` at 0600
  and always has; the gap was every way a correct file stops being one — `cp`,
  `rsync -p` from a looser source, an unzip, a restore from backup, an editor that
  writes-new-then-renames at umask.

  `pyrxd.cli.swap_recovery.load_recovery_json` now backs all three readers
  (`parse_recovery_extras`, `covenant_pkhs`, `swap_cmds.parse_recovery_file`). The
  mode requirement is **conditional on content**: a file is refused for being
  group/world-readable only if it actually contains a private key, because the
  two-host harnesses persist only public locators and pkhs and demanding 0600 of a
  public document would reject the workflow `--taker-pkh` / `--maker-pkh` exist for.
  Reading first and judging after is not a check-then-use race — the mode is
  `fstat`-ed from the descriptor the bytes came from.

- **The wallet seed file's permission check no longer has a TOCTOU.**
  `HdWallet._load_existing` refused a group/world-readable wallet file by calling
  `path.stat()`, then read it eleven lines later with `path.read_bytes()` — a
  check-then-use pair on a *path*, which says nothing about the file that actually
  gets read. The two calls were separated by `seed_from_mnemonic`, i.e. 2048 rounds
  of PBKDF2-HMAC-SHA512 chosen to be slow, making that the widest race window in the
  wallet path. Anyone able to replace the path during it had the mode gate report on
  a file that was never opened.

  Mode and bytes now come from one descriptor (`_read_wallet_file`: `fstat` on the
  read fd, `S_ISREG`, `O_NONBLOCK` so a FIFO is rejected instead of hanging the
  process, bounded read). Symlinked wallet paths keep working — a wallet on an
  encrypted or removable mount is a legitimate setup — and the gate now correctly
  judges the symlink's *target*, which is the file whose permissions matter.

- **`redact()` no longer exempts a mnemonic that is not written in lowercase.**
  `RxdSdkError.__init__` runs every positional argument through `redact`, so it is
  what stands between an embedder's `raise ValidationError(mnemonic)` and a seed
  phrase in a stack trace. Its BIP-39 branch required every token to carry no
  uppercase. Steel backup plates (Cryptosteel, Billfodl, every stamped-tile product)
  are UPPERCASE-only, and phone keyboards and spreadsheets autocapitalise the first
  word — so an UPPERCASE, Title Case, or first-word-capitalised phrase passed
  through **verbatim**. The disclosure is total rather than partial: wordlists are
  lowercase, so lowercasing a leaked phrase reproduces the mnemonic exactly.

  This is the second assumption in that one predicate; the first — `t.isascii()`,
  which exempted every non-Latin wordlist the SDK ships — was fixed earlier. A
  case-insensitive check against the shipped BIP-39 vocabularies is now tried when
  the lowercase-shape branch declines. It is a *vocabulary* test rather than a
  second shape test on purpose: simply dropping the case condition would redact
  ordinary prose, since `"Could not connect to the remote peer at this time"` is
  eight alphabetic tokens and `redact` runs over the arguments of every exception
  this SDK raises.

### Changed

- **`scripts/mutation_test.sh` gained a `keys` group.** Mutation testing covered
  `spv/`, `script/`, `transaction/` and `glyph/dmint/` — the consensus-critical
  arithmetic — and none of the code standing between key material or operator input
  and a sink. The new group mutates `security/errors.py`, `security/secrets.py`,
  `base58.py`, `hd/bip32.py`, `hd/descriptor.py` and
  `gravity/watch/cli_secrets.py`. These are cheap-to-test pure predicates, which is
  exactly the shape where line coverage is least informative: `pyrxd.security` sits
  at 100% line and branch coverage, and that number cannot distinguish a guard whose
  removal a test would notice from one whose removal nothing would.

- **The shared fee-rate gate now judges a rate from BOTH ends.**
  `assert_fee_rate_clears_relay_floor` — the one check every builder runs on a
  caller-supplied `fee_rate` — refused a rate below Radiant's relay floor and
  accepted *anything* above it. A fee is `size × fee_rate`, so a rate `k` times
  the floor pays `k` times the requirement, and the builders behind this gate
  spend the difference irreversibly: an NFT transfer and a sweep have **no change
  output at all**, so the whole overpay leaves with the miner. Measured on
  `build_nft_transfer_tx` before the bound existed: `fee_rate=10_000_000` —
  which is literally `RADIANT_EFFECTIVE_MIN_RELAY_PHOTONS_PER_KB`, the
  per-**kB** constant `pyrxd.fee_sizing` exports one import away from the
  per-**byte** one — burned **2.31-2.33 billion photons (23.1-23.3 RXD)** off a
  228-230 byte transfer, silently, with the build reporting success. Ranges, not
  single figures, because the fee tracks the DER signature length (228 B ↔ 70,
  229 ↔ 71, 230 ↔ 72, one-to-one); re-measured over 400 builds.

  The overpay *multiple* depends on which ratio is meant, so both are given
  rather than one presented as the number. Against the caller's own rate the
  slip is **exactly 1000x** by construction (`10_000_000 / 10_000`). Against the
  relay fee the *final* transaction actually owed it reaches about **1009x**,
  because the fee was sized from the trial signing pass and the final signature
  can be a byte or two shorter. An earlier revision of this entry said the 1009x
  figure "did not reproduce" — it does, under the second ratio; what did not
  reproduce was 1009x as a single universal value.

  The ceiling is `MAX_FEE_OVERPAY_MULTIPLE × relay_floor_photons_per_byte()` =
  100_000 photons/byte. That constant is reused rather than a new number
  invented, because `fee / requirement` and `fee_rate / floor` are the *same
  ratio*. The highest deliberate rate anywhere in `src/` or `tests/` is 90_000
  (9x), measured over every `fee_rate=` literal, so the bound has room; it is a
  multiple, so it tracks the floor if the floor moves. `allow_overpay=True`
  mirrors the existing `allow_below_relay_floor` hatch, and each skips only its
  own bound. Stated rather than left to be discovered: one extra zero on a rate
  that is already the floor lands on **exactly** 100_000, which is permitted —
  the bound catches the 100x and 1000x slips, not every fat finger.
  `RxdWallet`, `HdWallet`, the FT airdrop/transfer builders,
  `build_nft_transfer_tx` and the watch-only builder all inherit it from the one
  gate.

- **No builder rejected a repeated outpoint; three now do.** An outpoint is
  unique on chain, so the same `(txid, vout)` twice is always a caller mistake —
  and nothing downstream noticed. Measured before the checks: an `FtUtxoSet`
  holding one UTXO twice reported **double** the real balance from `total()` and
  let `select()` hand the same outpoint back twice; `FtUtxoSet.build_airdrop_tx`
  with one funding UTXO passed twice signed a transaction carrying a duplicate
  input — rejected by every node as `bad-txns-inputs-duplicate` — and reported a
  fee **4x** the real one, because `funding_total` and the final
  `assert_pays_for_its_size` are handed the same double-counted number.
  `FtUtxoSet.__init__` now refuses a repeated token outpoint,
  `build_airdrop_tx` refuses a repeated funding outpoint and refuses an outpoint
  listed as both token and funding (the seam neither list can see on its own).
  All three key on `(txid, vout)` and not on `txid`: one transaction paying a
  holder at several output indexes is ordinary and still builds.

- **`AirdropFunding.value` is validated at construction**, the way
  `FtUtxo.value` already was. It is summed into the RXD budget the fee comes out
  of and was the only unchecked number there; a wrong one surfaced late and
  unhelpfully — measured as `'float' object has no attribute 'to_bytes'` from
  the middle of output serialisation, `OverflowError` for a negative, and for
  `True` a nonsense "budget 1 photons" in the insufficient-funding message. The
  floor is 1 photon, not 546: Radiant's real output rule is `nValue <= 0`.

- **The soulbound classification is split into two tiers so the weaker one is
  never sold as the stronger.** `classify_soulbound` matches on semantic
  markers, which is right for its own job but too loose to drive a label:
  measured against every locking-script builder in `src/`, a **dMint V1
  contract, a dMint V2 contract, and a mutable-NFT script all return
  `SOULBOUND_COVENANT`** — they bind a singleton ref and self-replicate, which
  is every marker it looks for. So `inspect` reports `soulbound-covenant` only
  on an **exact** round-trip against pyrxd's builder (parameters recovered,
  builder re-run, bytes compared), and `self-replicating-covenant` when only
  the markers are present, with a note saying plainly that container and vault
  covenants self-replicate too. The dMint and `mut` parsers run *before* both,
  and `tests/test_inspect_script_shapes.py` pins that ordering — move the
  fallback above them and a token contract starts reading as a credential.

- **`soulbound_detect._opcodes` no longer carries its own script walk.** It was
  a fifth hand-written transcription of "how many bytes does this opcode
  consume"; it is now a one-line projection over
  `glyph.script.iter_script_ops_strict`, which is a filter over
  `script/consensus.py`'s `get_script_op` — the `GetScriptOp` transcription
  that was already the canonical answer. `glyph.script.iter_input_refs` was
  collapsed onto the same primitive, removing a second copy. Behaviour change:
  the helper now raises `TruncatedScriptError` on a script that does not
  decode where it used to return a silent prefix. `classify_soulbound` already
  returned `UNKNOWN` for those scripts via its `count_input_refs` pre-check, so
  its verdicts are unchanged — but both paths now fail closed, and
  `tests/test_ref_walker_differential.py` records the divergence from
  `GetScriptOp` as *removed* rather than as documented leniency.

### Added

- **Mutation testing now covers the value-moving modules, not just the
  consensus-critical ones.** `task mutate` measured `spv/`, `script/`,
  `transaction/` and `glyph/dmint/` — the byte-exact arithmetic — and nothing
  that decides *how much* value moves or *to whom*. Seven new groups close that:
  `fee` (`fee_sizing.py`), `wallet` (`wallet.py`), `hdwallet` (`hd/wallet.py`),
  `glyph` (`glyph/ft.py` + `glyph/builder.py`), `swap` (`gravity/htlc_spend.py`
  + `swap/rswp/orders.py`), `coordinator` (`gravity/swap_coordinator.py`) and
  `network` (`network/`). `task mutate consensus` and `task mutate value` run
  the old and new sets; existing groups keep their file lists, test commands
  and timeouts verbatim so their published baselines stay comparable.

  First full baseline: **8 171 mutants, 5 049 killed, 3 122 survived — 61%
  killed**, 5 h 36 m of compute (1 h 44 m wall clock with one runner per group).
  Per-module rates range from `fee_sizing.py` at 89% down to `glyph/builder.py`
  at 24%, whose offline coverage is 66% because its remaining paths belong to
  the regtest suites. Measured baselines and the equivalent-mutant classes that
  explain the raw scores are in
  [`docs/how-to/mutation-testing.md`](docs/how-to/mutation-testing.md); all
  3 122 survivors are listed with file:line in
  [`docs/reference/mutation-survivors/`](docs/reference/mutation-survivors/),
  with the 1 045 annotation-equivalent ones marked so triage can skip them.

- **`.github/workflows/mutation.yml`** — a weekly scheduled lane, one parallel
  job per group, uploading the survivor list and session databases as
  artifacts. Deliberately not per-push: the measured cost is 5 h 36 m of compute,
  16-104 minutes per group. One job per group because cosmic-ray edits
  `src/pyrxd` in place, so groups cannot share a checkout — separate runners also
  turn 5 h 36 m of compute into 1 h 44 m of wall clock. Report-only, with no
  kill-rate threshold, because a third of the survivors are equivalent mutants
  that cannot be killed.

- **`scripts/mutation_survivors.py`** — renders a cosmic-ray session database as
  a triage table: file, line, enclosing definition, operator and the exact source
  change. `cr-report` prints job ids and operator names with no location, which
  is enough to count survivors and useless for fixing them.

- **`pyrxd glyph inspect` now names four script shapes it previously called
  `unknown`.** `inspect` is the only tool that names Radiant script shapes —
  Radiant Core's own `Solver` recognises five Bitcoin-era templates and calls
  every Glyph output `TX_NONSTANDARD` (verified against v3.1.2: zero hits for
  `pushinputref` / `0xd0` / `0xd8` in `src/script/standard.cpp`), so there is no
  upstream classifier to defer to. Newly classified:

  - `type=soulbound-covenant` for both soulbound covenant variants (73 B
    fixed-index, 78 B composable), reporting the bound ref, the immutable
    owner pkh, which variant, and the self-replication / burn-branch flags.
    The detection logic (`glyph.soulbound_detect.classify_soulbound`) already
    existed and was simply never wired in.
  - `type=p2pkh-cltv` and `type=p2pkh-csv` for the BIP-65 / BIP-112 time-lock
    scripts — **these are the HTLC refund legs**, so the person inspecting one
    is usually the person who cannot spend it yet. The decoded locktime is
    reported in the unit it is denominated in: an absolute block height or
    Unix time for CLTV (`LOCKTIME_THRESHOLD` decides which), a relative block
    or 512-second count for CSV.
  - `type=p2sh`, the one shape Radiant Core *does* recognise
    (`TX_SCRIPTHASH`). The Gravity SPV maker covenant funds one.

  A CSV script with bit 31 (`SEQUENCE_LOCKTIME_DISABLE_FLAG`) set is reported
  as `relative_lock_disabled: true` and rendered with the disable notice
  *above* the decoded delay: consensus ignores the lock entirely, so the
  output is spendable immediately, and printing the delay first is how a
  reader walks away with the opposite of the truth. `build_p2pkh_with_csv_script`
  refuses to emit that shape, but one can exist on-chain.

- **`type=unknown` now reports whether the script is token-bearing.** An
  unnamed script still gets `token_bearing` plus an `input_refs[]` list from
  the shared opcode-aware walk. This is the one fact worth having about a
  shape no classifier claims: spending a ref-carrying UTXO as plain funding
  destroys the token it carries. A script that does not decode reports
  `token_bearing: null` — unknown, not `false`, because a walk that could not
  finish never proved a ref was absent. This makes the HTLC covenants and the
  partial dMint state/code scripts informative without claiming a shape for
  them.

- `parse_p2pkh_timelock_script` (`pyrxd.script.timelock`) and
  `parse_soulbound_nft_covenant` (`pyrxd.glyph.soulbound_covenant`) — exact
  inverses living next to the builders they invert. Neither raises, so both
  are safe over arbitrary chain bytes.

  All `--json` additions are additive; no existing key changed name or meaning.

### Fixed

- **`wait_confirmations`' per-call depth override was unbounded.** `TradeConfig`
  has refused `min_btc_confirmations < 1` since it was written; the
  `min_confirmations=` argument to `GravityTrade.wait_confirmations` went straight
  through to the source. Measured against a source holding the transaction in the
  mempool only (any positive depth raises): `min_confirmations=0` returned
  `confirmed=True, confirmations=0` on the first poll, and `-5` returned
  `confirmations=-5`. Both are a "confirmed" verdict for a transaction with no
  depth at all, returned to the caller about to release the other leg of a swap.
  The override is now bounded the same way the config field is, before any source
  read; `min_confirmations=None` still means "use the config", and `1` still works.

- **The recovery-file walk raised `RecursionError` on an ordinary file.** The
  content-conditional key check walked the parsed JSON recursively. A ~1 KB file of
  ~600 nested lists — well inside the 64 KB read bound — raised an uncaught
  `RecursionError` that the CLI rendered as "unexpected failure (RecursionError)",
  while `json.loads` parsed the same bytes without complaint. The walk is now
  iterative, so there is no depth limit to exceed. The same defect one layer up is
  closed too: `json.loads` itself raises `RecursionError` at roughly 16 000 nesting
  levels (32 KB of `[`, half the size bound — measured on CPython 3.12), and that is
  now a typed `ValidationError` naming the file. Both fail closed either way; this
  is availability and diagnosis, not a key exposure.

- **`swap status` and the recovery gate could disagree about the same file.**
  `swap_cmds._SECRET_KEY_MARKERS` was a second, shorter marker list scanned over the
  top-level keys only. Measured: a document carrying `{"mnemonic": …}` was reported
  `has_keys=False` at 0600 and refused as "contains a private key" at 0644 — two
  answers to one question, from the tool an operator consults precisely because they
  are unsure what their file holds. `has_keys` is now the gate's own predicate. The
  `"preimage"` marker it dropped is not a lost signal: `has_preimage` reports it
  separately (widened from an exact `preimage_p_hex` match to the same substring the
  old list used) and the printed `holds_secrets` is still
  `has_preimage or has_keys`.

- **The one runnable remedy was truncated out of the permissions error.** The mode
  refusal is rendered by `swap_recovery_cmds._load` through `sanitize_terminal`,
  which truncates from the right. `_tighten_hint` opened by explaining that
  `chmod 600` could not succeed (read-only media, a root-written bind mount) and
  named the workable `install -m 600 …` only afterwards. Measured with a `/tmp`
  path: a 446-character message rendered at the then-current `max_len=200` cut the
  usable suggestion, at index 238, off entirely — so the operator saw only the
  remedy that cannot work. `_tighten_hint` now leads with the runnable command, and
  the render limit is 400. The pre-existing test asserted on `str(exc.value)` — the
  message the library builds, not the one the CLI prints — which is why it passed
  throughout; the new tests assert on `res.output`.

- **`GlyphBuilder.build_ft_transfer_tx` / `build_ft_airdrop_tx` could not reach the
  fee-overpay override.** `FtUtxoSet.build_transfer_tx` / `build_airdrop_tx` take
  `allow_overpay`, the deliberate opt-out from the `MAX_FEE_OVERPAY_MULTIPLE`
  ceiling; `FtTransferParams` / `FtAirdropParams` had no such field and the
  delegators did not forward one. Measured: `fee_rate=100_001` (the smallest rate the
  ceiling refuses) raised through the builder with no argument that could change the
  outcome, while the identical build via
  `FtUtxoSet.build_transfer_tx(..., allow_overpay=True)` succeeded. A ceiling with no
  reachable override is a guard that refuses valid work, and Radiant has neither RBF
  nor CPFP to repair a late refusal. Both dataclasses gained the field, defaulting to
  `False`, and both delegators forward it.

- **`assert_fee_rate_clears_relay_floor`'s docstring claimed an override that does
  not exist.** It asserted that both opt-outs were reachable from every public
  builder behind the gate and listed the FT builders among them. Re-derived from the
  signatures: `allow_below_relay_floor` is reachable from **no** glyph builder —
  `FtUtxoSet.build_transfer_tx` / `build_airdrop_tx` and the `GlyphBuilder` params
  dataclasses take only `allow_overpay` — so an FT transfer at a regtest rate of
  `1_000` raises with no opt-out. The claim is corrected rather than the override
  added: above the ceiling the overpay is already spent and the build-time refusal is
  the only place the loss can be prevented, whereas below the floor nothing is spent
  and the override would let a builder emit a transaction that cannot relay and, on
  Radiant, cannot be bumped. The docstring now states which builder exposes which,
  and `tests/test_swap_and_nft_fee_floors.py` re-derives it from the signatures.

- **A comment misdescribed how the confirmation depth is quorum-checked.**
  `GravityTrade.wait_confirmations` said the source applies "its own (quorum-checked)
  view of the tip". On the `MultiSourceBtcDataSource` path `get_raw_tx` forwards
  `min_confirmations` to every leaf, each leaf applies the depth check against its
  own un-quorumed tip, and `_require_quorum` then agrees on the hash256 of the raw
  bytes returned by the leaves that did not raise; `get_tip_height` — the call that
  does have a majority rule — is never consulted by `get_raw_tx`. The behaviour is at
  least as strict as the comment claimed, but it is not the same statement. Comment
  corrected; no behaviour change.

- **A dead tip-height read could abort the BTC confirmation wait.**
  `GravityTrade.wait_confirmations` — the poll a taker sits in while its BTC
  payment buries — opened every attempt with `await self._btc.get_tip_height()`,
  discarded the result, and did it **outside** the `try` guarding the very next
  line. So a source that could not answer that one call raised straight out of
  the wait, while the identical failure one line later was caught and retried.
  Measured against the pre-fix source: a source with a failing tip read but
  working tx reads ends the wait with `NetworkError: tip unavailable` instead of
  returning the confirmation it could have proved.

  Aborting there is not a safe default. The caller is racing a timelock on a
  chain with neither RBF nor CPFP, so an abort mid-race costs the funds the poll
  was watching over — the same "a guard that refuses valid work is its own
  fund-safety bug" shape as the source-quorum fixes above, except this one was
  not even a guard. The call was vestigial: the comment beneath it described
  computing depth as `tip - block_height`, which the code does not do. It
  re-requests the tx at `min_confirmations` and lets the source apply its own
  view of the tip, in one read rather than two. Call and stale comment both
  removed. (This entry originally said "quorum-checked view of the tip",
  repeating the source comment corrected under *Fixed* below — on the
  `MultiSourceBtcDataSource` path the depth is judged per leaf against that
  leaf's own un-quorumed tip.)

  Why it survived is the more useful half, and the first version of this entry
  got it wrong. It claimed `wait_confirmations` "had no test at all" — it had
  **six**, in `tests/test_gravity_trade.py::TestWaitConfirmations`, covering
  first-poll success, success after N polls, both timeout paths, an invalid
  txid and an explicit `min_confirmations`. All six were green, and none of
  them could ever have failed on this defect: they share
  `mock_btc_source()`, an `AsyncMock(spec=BtcDataSource)` whose
  `get_tip_height` is hardwired to return `BlockHeight(900_000)` and therefore
  **cannot raise**. The one input that discriminates — a source whose tip read
  fails while its tx reads succeed — was not constructible from that fixture,
  so the call could be moved, discarded, or left outside the `try` with the
  suite staying green either way. A mock that never fails cannot test a failure
  path; this is the same shape as a regtest node at a tenth of mainnet's fee
  floor being unable to observe a fee defect.

  `tests/gravity/test_trade_wait_confirmations.py` adds a stub whose tip read
  *can* fail, and covers both sides: the wait survives a source that cannot
  report a tip, and still refuses to report a depth it was never told about.
  The two tests naming the defect were confirmed red against the pre-fix
  source; the four controls pass both before and after, which is what a control
  is for.

- **The duplicate-outpoint guards in the FT builders were bypassable by letter
  case.** All three — `FtUtxoSet.__init__`, the airdrop's funding-list check and
  the cross-seam check — keyed on `(u.txid, u.vout)` with `txid` an unnormalised
  `str`. A txid is a 32-byte hash *rendered* as hex, and hex has no case: the
  wire form is `bytes.fromhex(txid)[::-1]`, byte-identical for `"ab…"` and
  `"AB…"`. So a caller who mixed cases — one txid from an API that upper-cases,
  one from a local read — walked through all three. Measured: one 1,000-photon
  outpoint listed twice, the second time upper-cased, was accepted and
  `total()` reported **2,000**, with the builder still willing to sign a
  duplicate input that no node accepts. `FtUtxo` and `AirdropFunding` now
  canonicalise the case at construction, and the guards compare through a shared
  `outpoint_key` so a future comparison cannot re-open it. Case-folding is a
  canonicalisation, not a validation — it refuses nothing that worked before.

- **The fee-overpay ceiling had no reachable override.** `allow_overpay` existed
  on `assert_fee_rate_clears_relay_floor` and was passed by **none** of its six
  call sites, so no public signature exposed it and 100,000 photons/byte was an
  absolute wall — `RxdWallet(pk, url, fee_rate=150_000)` was refused with
  nowhere to go. It is now plumbed the way `allow_below_relay_floor` already is:
  `RxdWallet.__init__`, `HdWallet.build_send_tx` / `build_send_max_tx` / `send` /
  `send_max`, `WatchOnlyTxBuilder.build_send`, `FtUtxoSet.build_transfer_tx` /
  `build_airdrop_tx`, and a new `TransferParams.allow_overpay`. The ceiling still
  refuses the measured overpay by default. `DeadlineFeePolicy.max_urgency_multiplier`
  is deliberately left uncapped, and both docstrings now say why: it scales a fee
  already bound below, naming it IS the statement of intent, and
  `fee_overpay_ceiling` takes `max(floor, target)` precisely so a raised urgency
  target raises the overpay ceiling rather than reading as a mistake.

  The ceiling's own error message also stopped contradicting itself: `fee_rate //
  floor` truncated, so `100_001` reported *"is 10x … above the 10x ceiling"* at
  exactly the boundary a caller is most likely standing on. It now renders one
  decimal.

- **The recovery-file and wallet-file permission gates gave opposite answers.**
  Both hold spending authority; `cli/swap_recovery.py` refused a symlink and any
  file owned by another uid, while `hd/wallet.py` deliberately exempted both. The
  refusal is a realistic mid-incident lockout — the harnesses run their nodes in
  Docker, so a recovery JSON written by a root process onto a bind mount was
  refused outright with no override. Reconciled by the property that governs each
  check rather than by making the two files identical (a wallet file is
  AES-256-GCM sealed, so a substituted one fails the tag; a recovery JSON is
  plaintext): a symlink is now allowed, because every verdict comes from `fstat`
  on the opened fd and therefore describes the target; a **root**-owned file is
  accepted, because root can substitute the interpreter and the contents anyway;
  a file owned by any other unprivileged uid is still refused, because a peer user
  would be choosing what the claim is built from. A keyful file at 0444 on
  read-only media is no longer told to `chmod 600`, which cannot succeed there —
  the message now offers `install -m 600` to a path the operator owns.

- **The recovery-file key gate only inspected top-level keys.**
  `_carries_private_key` walked one level, so `{"parties": {"taker_rxd_wif": …}}`
  at mode 0644 was accepted as a public file; and its marker list omitted
  `mnemonic`, `seed` and `xprv` — a recovery file carrying a mnemonic carries every
  key the wallet will ever derive. It now walks dicts and lists to any depth and
  matches all three. Truthiness is still required, so the empty `taker_rxd_wif`
  a two-host harness writes for the role it does not hold is still not a key.

- **The BTC tip-height quorum refused ordinary block propagation.** Tip height
  is the one value in `BtcDataSource` that honest sources on the same chain
  legitimately disagree about — a block takes time to reach every endpoint — yet
  it was read through `_require_quorum`, which demands an EXACT match. Measured:
  `quorum=1` with `[900000, 900001]`, and `quorum=2` with
  `[900000, 900000, 900001, 900001]`, both raised `NetworkError: Sources
  disagree`. The caller is `gravity.trade`'s BTC confirmation-wait loop on a
  chain with neither RBF nor CPFP, so a one-block skew aborted an HTLC
  confirmation wait — a guard refusing valid work, during a timelock race, over
  the funds it was protecting. `get_tip_height` no longer demands an exact
  match: heights are monotone (reporting `H` asserts "the chain reached at least
  `H`"), so it returns the largest height a strict **majority** of the
  responding sources corroborate, floored at `quorum`. A lying minority still
  cannot inflate the tip (an inflated tip overstates confirmation depth) — and,
  unlike a plain `min()`, still cannot deflate it either, so one stuck source
  reporting height 0 can no longer stall every wait behind it.

- **`_require_quorum` never implemented a majority, and its fix handed a
  colluding pair a veto.** It originally returned the FIRST group to reach the
  quorum in source order, so two colluding sources placed early beat three
  honest ones. Closing that by refusing whenever more than one group reached the
  quorum swapped a wrong answer for no answer: measured, three honest sources at
  height 100 against two colluding at 999 raised `NetworkError` at `quorum=2`
  **regardless of order** — still a minority deciding the outcome, and
  availability is an attack surface. The largest qualifying group now wins.
  An exact tie still fails closed, deliberately: a lying source chooses what it
  reports, so any tie-break on the value itself is grindable, and the refusal
  depends only on the multiset of answers, never on source order.

- **`NetworkProfile` refused a local indexer beside a public endpoint.** The
  uniformity rule that stops failover silently downgrading `wss://` to plaintext
  (or dropping an SPKI pin) counted `ws://127.0.0.1` as the downgrade, so
  `["ws://127.0.0.1:50001", "wss://public:50022"]` was rejected even with
  `allow_insecure=True` — the ordinary developer and operator layout. Loopback
  endpoints are now exempt from both halves of the rule, and are the only
  exemption: a loopback session never leaves the host, so there is no link to
  eavesdrop and no remote identity for TLS or a pin to authenticate (the same
  judgement `Endpoint` already encodes by calling `spki_pins` on a plaintext URL
  "meaningless"). The check fails closed — `127.0.0.1.evil.com`,
  `localhost.evil.com`, `0.0.0.0`, `127.1` and LAN addresses keep the rule, and
  a *remote* plaintext or unpinned endpoint is still refused.

- **The watchtower never told an ETH↔RXD taker that its counter-leg refund was
  due.** `decide()`'s BTC arm has a `BTC_LOCKED` branch — maker never locked the
  asset, so page `PAGE_REFUND` once the taker's BTC funding buries past `t_btc`
  — and `_decide_eth` had no such branch at all. Since `taker_funds_btc` is the
  funding step for **both** counter-chains and advances to `BTC_LOCKED`, an ETH
  swap whose maker locks nothing sits in exactly that state with the taker's ETH
  HTLC funded. It fell through to the catch-all `Intent.WATCH`, which the
  reconciler does not route to any handler: no page, no webhook, no heartbeat
  count — silence, every tick, for the whole life of the swap, while
  `taker_refund_btc` (valid from `BTC_LOCKED`) sat unrecommended.

  Fixed by giving the ETH arm the branch its BTC twin always had. ETH maturity is
  the **absolute** `eth_timeout_unix_s` contract immutable rather than a
  confirmation depth, so `Observations` gained an optional `now_unix_s` — the ETH
  analogue of `btc_funding_confirmations` — populated by `ChainObserver` from an
  injectable clock (defaulting to `time.time`, read only on the ETH path).
  Fail-closed in the *same direction* as the BTC arm, which watches rather than
  pages on an unread funding depth: an absent clock, terms without a deadline, or
  an on-chain asset lock observed despite the stale record all yield `WATCH`, so
  an alert-only tower cannot be made to cry wolf on every healthy pre-lock tick.
  `autonomous_btc_refund` stays `False` — that discriminator arms the BTC keyless
  pre-signed refund and has no ETH counterpart, so this remains alert-only.

  Found by asking one structural question of the whole surface — *is there a check
  present in one arm and absent in its twin?* — rather than by testing behaviour.
- **The browser inspect tool told readers the opposite of the truth about a
  disabled relative lock.** For a CSV script carrying bit 31
  (`SEQUENCE_LOCKTIME_DISABLE_FLAG`) consensus ignores the relative lock
  entirely, so the output is spendable immediately. The CLI has always printed
  `*** RELATIVE LOCK DISABLED — SPENDABLE IMMEDIATELY ***` *before* the decoded
  delay; `docs/inspect_static/inspect/inspect.js` never read
  `relative_lock_disabled` at all and instead appended *"The spending input's
  nSequence must carry at least this delay."* These shapes are HTLC refund
  legs, so the browser was telling a user they had N blocks of protection that
  nothing enforces. The warning is now rendered on both surfaces, above the
  delay, in the CLI's wording, with the delay relabelled `(ignored)` and the
  contradicting structural-match footnote suppressed.

- **The fetched-transaction rows in the browser tool dropped every field added
  since they were written.** `renderOutputRow` — the path most people reach the
  tool through — read none of `token_bearing`, `input_refs`, `note`,
  `child_ref_outpoint`, `script_hash`, `locktime_*`, `variant`,
  `transferability`, `spendable` or `bound_ref_outpoint`, although a row is the
  same dict a pasted script produces. A token-bearing `unknown` output rendered
  as a badge and a sats figure with no burn warning; a dead `container-legacy`
  output rendered without `child_ref` or `UNSPENDABLE`; a `p2sh` output showed
  no script hash; a time-lock showed no lock. All are rendered now, with the
  CLI's wording.

- **`inspect` reported a script as token-bearing when it only *names* a ref.**
  `_ref_summary` counted the whole ref-operand family
  `{0xd0, 0xd1, 0xd2, 0xd3, 0xd8}` as evidence the output holds a token. Only
  `0xd0` `OP_PUSHINPUTREF` and `0xd8` `OP_PUSHINPUTREFSINGLETON` do:
  `CScript::GetPushRefs` files those into `foundPushRefs` and files
  `OP_REQUIREINPUTREF` / the two `DISALLOW*` opcodes into the *required* and
  *disallowed-sibling* sets instead (verified against
  `tests/vendor/radiant_core/script.cpp:586-607`, v3.1.2). `pyrxd.constants`
  already drew the distinction — `PUSH_REF_OPCODES` documents that
  `0xd1/0xd2/0xd3` "must be WALKED but not COLLECTED" — and the code took the
  walk set. A credential-gate covenant (`OP_REQUIREINPUTREF <ref>`, the idiom
  in `glyph/soulbound_covenant.py`) therefore came back *"token-bearing: YES —
  Do NOT spend this as plain funding"* while holding nothing, which is how a
  reader learns to ignore the warning that is real. The walk still covers all
  five opcodes — dropping one desynchronises the program counter — but the
  verdict now counts `PUSH_REF_OPCODES` only, and the gate/disallow refs are
  reported separately under a new `referenced_refs[]` key as named-not-carried.
  `dmint.chain.is_token_bearing_script` deliberately keeps counting the whole
  family: it decides whether a UTXO may be spent as a *fee input*, where
  over-refusing is free and under-refusing burns a token.

- **`p2pkh-cltv` reported the encoded value as a spendable height; it is one
  block short.** The value a CLTV script pushes is a floor on the *spending
  transaction's* `nLockTime`, and `IsFinalTx` is `lockTime < lockTimeLimit`
  against the height/time of the block *containing* the spend (verified in
  Radiant-Core `src/consensus/tx_verify.cpp` at commit `45e0aa4`, the tag the
  vendored consensus corpus pins; `tx_verify.cpp` itself is not part of that
  corpus, and `ContextualCheckTransactionForCurrentBlock` in
  `tests/vendor/radiant_core/validation.cpp:3969-3975` documents the
  containing-block convention). So `spendable at: block height >= H` was wrong
  by one in the direction that makes a refund leg look available before it is.
  A new `locktime_earliest` field (`= locktime_units + 1`) carries the first
  block that can hold the spend, derived once in Python so the CLI, `--json`
  and the browser cannot disagree about a consensus rule.

- **Wall-clock CLTV scripts were unreachable from both the CLI and the
  browser.** A CLTV deadline in `[LOCKTIME_THRESHOLD, 2**31)` — every Unix
  deadline from 1985 to 2038 — encodes as a minimal 4-byte push, making the
  script exactly 32 bytes, which is 64 hex, which `_classify_input` claimed as
  a txid before any classifier ran. So `pyrxd glyph inspect
  0400b955…88ac` answered *"this looks like a txid (64 hex chars)"* for the
  precise shape the new time-lock classifier exists to explain, and `--fetch`
  would have sent script bytes to an ElectrumX server as a transaction id. A
  64-hex string that parses as an **exact** CLTV/CSV P2PKH template is now read
  as a script. The preference runs the production template parser, not a
  heuristic: 7 bytes at fixed offsets plus push minimality, so a real txid
  colliding is ~2^-56 (measured: 0 misroutes in 20,000 random draws). Nothing
  wider is preferred — `op_return` matches on its first byte alone and would
  have misrouted 1 txid in 256. One Python-side change; the CLI and the browser
  both pick it up because both dispatch through `classify_input`.

- **`type=self-replicating-covenant` no longer emits `transferability`.** The
  two-tier split exists to withhold the soulbound verdict from a marker-only
  match, and `transferability: "soulbound_covenant"` handed that exact verdict
  to the only reader — a machine consumer — that never sees the `note` holding
  the caveat. The key is now absent on that tier; `has_self_replication` and
  `has_burn_branch` carry the markers it *is* entitled to. The exact-match
  `soulbound-covenant` tier is unchanged.

- **`scripts/mutation_test.sh` no longer leaves mutated sources in the tree when
  it is killed.** bash skips an `EXIT` trap when killed by an untrapped signal,
  so a run stopped mid-sweep left `src/pyrxd/…` mutated — indistinguishable from
  a hand edit. `INT`/`TERM`/`HUP` are now trapped and restore before re-raising.
  The script also refuses to start when a target source is dirty (cleanup is
  `git checkout --`, which would discard the work) and refuses to mutate when the
  group's clean suite is not green — cosmic-ray reads a non-zero exit as *mutant
  killed*, so a red test list scores **100% killed on every module**.

- **The `wallet` mutation test list keeps `tests/cli/*` contiguous.** Splitting
  files from a sub-package across the pytest arg list makes pytest 9.1.1 drop
  that directory's `conftest.py` for the later ones; `tests/cli/`'s `runner`
  fixture went missing and 32 tests ERRORed. Reproducible outside the mutation
  harness, so it is a suite-wide ordering hazard for any explicit multi-file
  `pytest` invocation.

### Documentation

- **Three claims corrected where the code did not match the note.** Each was
  re-measured rather than reasoned about:
  - `redact`'s note said requiring real BIP-39 words "cannot match a sentence".
    It can: `"Client Must Supply Valid Input Before Program Can Process Order"`
    is ten words, every one on the English list, and IS redacted — as is any run
    of >= 8 lowercase alphabetic tokens, prose included. The over-matching is the
    intended direction of error (a false positive costs one `<redacted>`
    message; a false negative costs a seed phrase in a log) and is kept, but it
    is now stated, along with the residual gap the note implied away: an
    UPPERCASE phrase from a wordlist pyrxd does not SHIP passes both branches
    unredacted. All three behaviours are now pinned by tests.
  - `parse_recovery_file`'s docstring promised only `ValueError` after its read
    moved behind `load_recovery_json`, which raises `ValidationError`. Both
    in-repo callers already catch the wider type; the docstring was the wrong
    half.
  - The 23.2 RXD overpay measurement is a **range**, not a figure: the fee tracks
    the DER signature length one-to-one (228 B ↔ 70, 229 ↔ 71, 230 ↔ 72), so it
    is 2.31-2.33 billion photons on a 228-230 byte transfer, re-measured over
    400 builds. This entry previously said the quoted "1009x" did not
    reproduce, on a 40-build sample. That was wrong: 1009x reproduces against
    the relay fee the *final* transaction owed, because the fee is sized from
    the trial signing pass. Against the caller's own rate the multiple is
    exactly 1000x by construction. Both are now stated above, since "the
    overpay multiple" is ambiguous between them.

- `docs/concepts/glyph-inspect-tool.md` now states which of the two
  classifiers sees what. Script-level reads a locking script and reports
  `type`; envelope-level reads the reveal CBOR and reports
  `metadata.classification`. TIMELOCK and ENCRYPTED *tokens* are
  envelope-level only — their locking script is an ordinary singleton, so
  there is no script pattern to find, and people were hunting for one. The
  new `p2pkh-cltv` / `p2pkh-csv` types are genuinely script-level and are
  unrelated to the TIMELOCK protocol. A `policy.transferable: false` flag in
  the envelope is advisory; only the script-level `soulbound-covenant` type
  reflects a restriction consensus enforces.

### Tests

- **Fourteen fund-safety guards in the HTLC atomic-swap stack could be deleted with the
  suite staying green; `tests/test_swap_gate_binding.py` now pins each one.** The swap
  modules (`gravity/`, `swap/rswp/`, `btc_wallet/htlc_leg.py`) had never been
  mutation-tested — `task mutate` covers only `spv/`, `script/`, `transaction/` and
  `glyph/dmint/`. A hand-mutation sweep planted 104 defects across the surface and ran the
  1,606-test swap suite against each; 14 of them survived a check that a real caller
  depends on. Every new test names the mutant it kills, and each was proved by planting
  that defect and watching the suite go from green to red.

  The pattern behind the worst of them: several coordinator steps **broadcast before they
  advance the FSM**, so `advance()` is not a backstop — it raises only after the on-chain
  effect. On those paths the method's own `state is …` precondition is the only thing
  between a wrong-state call and an irreversible broadcast. In `maker_claims_btc` that
  broadcast publishes the preimage `p`: with the precondition removed, a maker at
  `BTC_LOCKED` — its own asset not yet locked, and therefore never through
  `post_asset_lock_revalidate`'s counter-funding and credential gates — reveals `p` and
  sweeps the taker's HTLC, a one-sided taker loss of the full `btc_sats`. Nothing tested
  it. The same shape held for `maybe_refund_asset_on_maker_stall` (broadcasts the covenant
  CSV refund first), `mutual_refund` and `taker_refund_btc`.

  The other survivors: the taker's asset-funding re-verification *after*
  `pre_btc_lock_check` returns (the existing TOCTOU test is satisfied by the gate call
  inside `taker_funds_btc`, so deleting the re-run left it green — the new test vanishes
  the covenant during the intent-persist await, which is the window the re-run actually
  owns); `taker_funds_btc`'s `NEGOTIATED` precondition, whose apparent backstop — the
  H reserve — is only as durable as the explicitly non-durable seen-store, so a restart
  re-funds; the lock-time re-verify's replacement of the recorded counter locator with the
  leg's own re-derivation; the `finalized`-checkpoint pin on a **measured** ETH policy (only
  the estimated `latest` half was covered); the claim-tx provenance bind in
  `taker_observed_reveal` and `taker_claim_asset_from_vulnerable` (the existing foreign-reveal
  test uses a different `H`, so the scrape fails before provenance is reached — the new tests
  use a genuine same-`H` claim from another outpoint, which only the outpoint bind can
  reject); the `sha256(p) == H` re-derivation over the leg's `scrape_secret` answer; and two
  `NegotiatedTerms` construction guards (BTC `value_amount` diverging from `btc_sats`, and a
  `credential_ref` that is neither empty nor a full 36-byte singleton ref).

  No assertion was weakened and no production behaviour changed — these are tests for
  checks that were already correct. Each guard group carries an honest-path control, so a
  guard that refused *valid* work would fail too.
- **Mutation testing reaches the transaction builders for the first time
  (`task mutate builders`).** `fee_sizing.py`, `glyph/ft.py`,
  `glyph/royalty.py`, `glyph/builder.py`, `wallet.py` and `hd/wallet.py` — 1,479
  statements of fee sizing and value arithmetic (5,517 lines; the count is by
  `ast` statement node, not by line) — had never been in a mutation scope, which
  is the surface every fee defect of the recent audit week lived on. The new group is registered in `scripts/mutation_test.sh` (its clean test
  list measures 9.3 s, and the cleanup trap now restores its files by name so a
  mutant cannot be left in the tree).

  The first pass was **hand-mutation, not cosmic-ray**: mutants chosen for
  consequence, planted one at a time. That is a deliberately partial method and
  `docs/how-to/mutation-testing.md` records it as one — it says nothing about
  the mutants nobody wrote. Every survivor below was confirmed against the
  **whole** offline suite, because the first sweep ran a targeted test list and
  produced three *false* survivors that a full-suite re-run disproved; that
  lesson is written up in the how-to alongside the numbers.

  The conservation and "1 photon = 1 unit" arithmetic came out **strong**:
  over-delivering an FT recipient by one unit is caught by 44 tests, burning one
  unit of FT change by 25, letting the token pay its own fee by 19, dropping the
  two-pass DER signature headroom by 57, and every royalty-arithmetic mutant
  dies, including removal of the `sale_price` cap (6 tests). The gaps clustered
  elsewhere — in the fail-closed backstops themselves, which every builder has
  and only some builders prove; in `fee_sizing`'s less-travelled helpers, where
  the existing tests happened to sit on inputs for which the mutation makes no
  numerical difference; and in branches nothing ever executed.

  Guards that were **correct but unverified** — each deletable or invertible
  with the whole offline suite staying green — now pinned in
  `tests/test_builder_mutation_hardening.py`:

  - `FtUtxoSet.build_airdrop_tx`'s and `HdWallet.build_send_max_tx`'s final
    "does this transaction pay for its own bytes" assertions. The differentials
    that exercise those exist, but were written for their siblings: the
    `RxdWallet` one is parametrized over `send` and `send_max`, the `HdWallet`
    one only ever called `build_send_tx`.
  - `build_nft_transfer_tx`'s uneconomic-output floor. Without it a carrier too
    small for its own fee yields a **negative** output value and is signed
    anyway — `assert_pays_for_its_size` is handed `nft_utxo_value -
    output_value`, which is the fee by construction and stays correct however
    absurd the output becomes.
  - `WITNESS_SCALE_FACTOR == 4`. Both existing `bitcoin_virtual_size` cases are
    algebraically invariant to it, so raising it to 5 — which *under*-states a
    BTC transaction's size and therefore its fee — survived everything offline.
  - `fee_never_below_relay_floor`'s `size × rate` arm and its rate validation:
    every prior test ran at or below the floor, where both arms of the `max`
    give the same number.
  - `radiant_relay_size`'s bytes-only gate and `fee_overpay_multiple`'s
    divide-by-zero clamp.
  - `royalty_payouts`'s `and royalty.bps > 0`, which is **not** a dead branch:
    delete it and `GlyphRoyalty(address=addr, bps=0, minimum=1000,
    splits=((addr, 0),))` — a legal, constructible shape that pays 1000 photons
    today — raises `ZeroDivisionError`. Re-verified 2026-08-12; note this is a
    **test** added for a guard that already shipped in #385, not a fix — no
    royalty code changed here, and none needed to. (An earlier draft of this
    entry wrote the shape without its required `address`, which raises
    `TypeError` rather than demonstrating anything.) Also its 20-byte pkh check;
    `address_to_public_key_hash` validates the base58check shape, not the
    payload length.
  - `FtUtxoSet.__init__`'s three constructor type checks, `build_transfer_tx`'s
    own `amount` check (deleting it changes the documented `ValueError` into a
    `ValidationError` one layer down), and the *value* of
    `MAX_AIRDROP_RECIPIENTS` — changing 1000 to 3 left the entire offline suite
    green, because the only test exercising the cap derives its list length from
    the symbol.

  One guard is **unreachable and now says so**: `build_airdrop_tx`'s
  `ft_change < 0` raise cannot fire through the public API, because `select()`
  refuses first. The test that named it never reached it — a tautological test,
  which is worse than none because it reports coverage that does not exist. What
  is pinned instead is the `select()` property that makes the guard unreachable.

  Every test in the new file was proved by planting its own mutant and watching
  it go red, and every one is paired with its inverse-bug half — the fee-rate
  ceiling itself must pass, two vouts of one transaction must still build, a
  `bytearray` must still be measured, an empty FT holding must still be a legal
  set — because a guard that refuses valid work is its own fund-safety defect.
- **`pyrxd.network` is now in mutation-testing scope, and the guards there are pinned by
  tests that die when they are removed.** `task mutate` covered `spv/`, `script/`,
  `transaction/` and `glyph/dmint/`; the modules that decide whether a lying server can
  move value had never been mutation-tested at all. `scripts/mutation_test.sh network`
  now mutates `_guards`, `confirm`, `tls_pin`, `registry`, `failover`, `electrumx` and
  `bitcoin` (2,631 mutants) against a targeted test list.

  A hand-mutation sweep of **113 load-bearing guards** across the whole boundary —
  `network/`, `swap/rswp/node_rpc.py`, `swap/rswp/rxindexer_source.py`,
  `gravity/watch/adapters.py` — neutered each one in turn (`if False:`, an inverted
  comparison, a widened match) and ran the suite. **Twelve survived; eleven were real.**
  The sharpest was `_verify_raw_matches_txid`, the audit-F-004 binding that makes a source
  prove the bytes it returned really are the transaction that was asked for — and the
  interesting part is *where* it was unpinned. The function itself was well tested: setting
  its comparison to `if False:` is killed by the pre-existing
  `tests/test_btc_txid_from_raw.py::test_verify_raw_matches_txid_binds_returned_bytes_f004`.
  Its **wiring** was not. Deleting the call outright at the Bitcoin Core call site
  (`bitcoin.py:730`) left all **8,777** offline tests green — a guard can be thoroughly
  tested in isolation and still be absent from a path that needs it, and only a mutation
  that removes the *call* can see that. Also unpinned:

  - ElectrumX's 80-byte block-header length check, and the 10 MB frame cap on both
    branches of the reader loop;
  - the reader loop's integer-id check (which also turned out to have the `"id": true`
    hole above);
  - `normalize_pin`'s `validate=True` — without it a mistyped pin silently decodes to a
    well-formed pin for a key nobody holds;
  - the empty-scriptPubKey / negative-value refusal in `read_confirmed_unspent_output`;
  - `MultiSourceRxdChainSource.corroborated`, the property the `ChainObserver` reads to
    justify `rxd_corroborated=True`, which could be made to return `True` over a single
    source with nothing objecting;
  - `RxindexerOrderbookSource.is_unspent`'s `(tx_hash, tx_pos)` match — relaxing it to
    "is anything live on this script?" passed, so a maker who spent the offered output and
    re-funded the same address would still have shown as fillable — and its `limit` clamp;
  - `NodeRpcSource`'s non-string `getrawtransaction` guard (a raw `TypeError` from
    `bytes.fromhex(None)` escapes every `except NetworkError` above it) and its HTTP-status
    check (a 5xx body carrying a `result` and no `error` was read as an answer).

  A full cosmic-ray sweep of `_guards.py` (85 mutants) scored 70 killed / 15 survived;
  all 15 triaged as benign — 12 mutate the `int | None` *annotation*, which
  `from __future__ import annotations` never evaluates, and the other 3 are unreachable
  from any call site (`len(value) % 2` with `nbytes` always 32, `!=` → `is not` on
  CPython-interned small ints).

  `tests/security/test_untrusted_server_invariants.py` (67 tests) is the sibling of
  `test_hostile_server_responses.py`: that file sweeps the *shape* of a field, this one
  asks whether a well-formed response is an answer to the question that was actually
  asked. Every refusal is paired with an honest response that must still be accepted — a
  guard that refuses a legitimate server answer costs funds too, and during a timelock
  race it costs them faster. The one remaining survivor is a confirmed equivalent mutant:
  removing `finite_int`'s `math.isfinite` check changes which `ValueError` is raised, not
  whether one is (`float("inf").is_integer()` is `False`, so the next branch still
  refuses).
- **A drift guard now executes `docs/inspect_static/inspect/inspect.js`.**
  Nothing ran that file outside a browser, so both renderer findings above
  accumulated silently and an earlier `payload.note` gating bug was the same
  shape. `tests/web/inspect_render_harness.mjs` loads it **verbatim** in a Node
  `vm` against a stub DOM, and `tests/web/test_inspect_js_render_drift.py`
  drives 23 shapes — each built by its own production builder, then put through
  the real `_classify_raw_tx` transaction path — through `renderScriptCard` and
  `renderOutputRow` and asserts that **every key the Python emits appears in the
  rendered text**. Deliberate omissions are named with a reason in two tables
  (`form`, `hex`, `length`); anything else is a test failure. Proved by planting
  each finding back: deleting the disable warning reddens 6 tests, dropping
  `script_hash` / `note` / the token-bearing block from `renderOutputRow` reddens
  14, and adding a brand-new field to the Python that the JS has never heard of
  reddens 2. Requires `node`; without it the guard **fails** rather than skips
  unless `PYRXD_SKIP_JS_RENDER_GUARD=1` is set explicitly.

- **`ref_walk_strides` now counts the NAMED operand width, not just the literal.**
  The comment above `_REF_WALKERS` justified dropping `glyph/soulbound_detect.py`
  from the registry by saying `test_walker_registry_is_complete` would put it
  straight back if it hand-rolled a walk again. Measured false: the
  pre-consolidation walker advanced by `1 + REF_OPERAND_WIDTH`, and the detector
  only looked for bare `36` / `37`, so it returned **no offenders at all** —
  copying the old file back passed all 46 walker/respell tests. The detector now
  also flags a cursor advanced by `REF_OPERAND_WIDTH` in a file that names a ref
  opcode byte, which makes the claim true (sweeping `src/` flags exactly one
  file, `glyph/script.py`, which is registered). The comment is corrected to name
  the test that actually has teeth here —
  `test_soulbound_opcodes_refuses_a_truncated_ref`, which fails 5 ways on the old
  file — so the reasoning is kept and accurate rather than deleted.

- **A time-lock parser test could not fail.** `test_parser_returns_none_on_junk_and_never_raises`
  asserted `result is None or result.kind in ("cltv", "csv")`; `kind` is only ever
  assigned those two strings, so a parser that fabricated a time-lock for *every*
  input including `b""` still passed. Split into per-input `is None` assertions
  and, for the random-bytes half, a property that a fabricator fails: anything
  the parser claims must be readable back out of the bytes at the offsets the
  template pins. Verified by planting exactly that fabricating parser — 7 tests
  go red.

- `tests/web/test_inspect_imports_pyodide_clean.py` now restores `sys.modules`
  after each test. It evicts every `pyrxd.*` entry to measure a cold import
  graph, and the eviction leaked: a module holding a pre-clear
  `ValidationError` no longer catches the post-clear one raised through a lazy
  import, so `_inspect_script` **raised** instead of classifying. Alphabetical
  collection hid it (`tests/web` sorts last), which is a property of the
  directory name; running `pytest tests/web tests/test_inspect_script_shapes.py`
  by hand reddened 47 unrelated tests.

- **The relay-floor boundary searches in `test_remaining_builder_floors_regtest_e2e.py`
  failed ~14% of the time for reasons that had nothing to do with the code under test.**
  Landing exactly on the floor is a search, not a solve: the fee is part of the signed
  output value, so changing it re-signs the input, which can change the DER signature
  length (69/70/71 bytes), which changes the size the floor is derived from. The old
  search took one probe and then demanded that the at-floor build *and* the
  one-photon-under build both come out the probe's size — three independent DER draws
  that had to agree, retried ten or twelve times with completely fresh state. Measured
  over 3,000 offline trials of each shipped search (the searches never consult the node,
  so the rate is a property of the search alone): **2.9%** non-convergence on the RSWP
  cancel, **6.3%** on the gravity claim, **5.6%** on the gravity cancel — **14.1% per run
  of the file**. Reproduced on a live regtest node at the mainnet floor:
  **5 failures in 40 consecutive runs (12.5%)**, spread across all three cases.

  Fixed with the size-neutral redraw this repo had already used twice — nLockTime in
  `test_wallet_send_regtest_e2e._fee_at_exactly`, a refund PKH in
  `test_fee_floor_boundary_regtest_e2e._PKH_REDRAWS` — plus iterating the fee↔size fixed
  point instead of trusting a single probe, which removes one of the three draws. The
  RSWP cancel redraws its **refund PKH** and the gravity cancel its **payout address**
  (20 and 25 bytes at every value, and neither builder pins them), so both now fund/deploy
  once and redraw for free. The gravity claim pins everything a free redraw could move —
  its one output is the P2SH of the claimed redeem script committed in the offer, its
  signer is the taker key the covenant checks — so its draw is a fresh deployed offer, but
  one per draw instead of one per build: **2.8 deployments per run, down from 9.4**. The
  gravity forfeit carries no signature at all (`OP_1 <claimed redeem>`), so its size never
  moves with the fee and it settles on the first draw every time.

  **No assertion was weakened.** The node is still asked to accept a fee exactly at its
  own advertised floor and to reject one photon under, with the reason quoted verbatim;
  the pair is now built from the *same* draw, so "one photon under" is a statement about
  that transaction rather than about a differently sized sibling, and the builder's own
  refusal at `floor - 1` is asserted inside the search. Measured after: **0/3,000
  non-convergent on all four cases**, mean 2.7 draws, worst 21 against a budget of 40, and
  **40/40 consecutive green live runs** against the same 35/40 before. The file also got
  ~3.7x faster on a node (17.4 s → 4.7 s), because a draw is now one chain round trip
  rather than one per build.

  The same shape in `test_swap_and_nft_fee_floors._boundary` (four offline cases) measured
  0.07% per case, 0.27% per run of that file; it gets the same fixed-point iteration and
  now measures 0/3,000 on each.

  **Then the integration lane failed the pull request that fixed all of that.**
  `regtest (core, per-push)` refused it on
  `test_fee_floor_boundary_regtest_e2e::test_build_advert_tx_boundary_is_the_nodes_own_floor`
  with *"no build landed exactly on its own relay floor in 12 draws"*. That is the lane
  doing exactly what it was added for one release ago: the first thing it did with a
  green-looking flake fix was refuse it. It is also the argument for having built it.
  Re-measuring properly then turned up one more of the same shape, in another file the
  same lane runs on every push.

  Re-measured over **30,000** offline trials of each remaining shipped search — imported
  rather than re-implemented, at the mainnet relay floor:

  | search | before | after |
  | --- | --- | --- |
  | `test_fee_floor_boundary_regtest_e2e` — v2 `prepare_offered_utxo` | **1.127%** (338/30,000) | 0/30,000 |
  | `test_fee_floor_boundary_regtest_e2e` — v2 `build_advert_tx` | **1.067%** (320/30,000) | 0/30,000 |
  | `test_fee_floor_boundary_regtest_e2e` — v3 covenant cancel / refund | 0/30,000 (already fixed) | 0/30,000 |
  | `test_gravity_maker_offer_regtest_e2e` — maker offer | **0.348%** (174/50,000) | 0/30,000 |

  Live, on a regtest node at `-minrelaytxfee=0.10` — mainnet's floor, asserted back from
  the node: **156 consecutive green runs** of `test_fee_floor_boundary_regtest_e2e.py` and
  **152** of `test_gravity_maker_offer_regtest_e2e.py`, no failures. Against the measured
  pre-fix rates those would have caught the defect with probability 96.8% and 41%; the
  statistical weight is in the 30,000-trial offline measurement, and the live runs are
  there to show that model is faithful to the code that actually runs.

  Both cases got the redraw that was free all along, and neither needed a new mechanism:

  - **v2 `prepare_offered_utxo` / `build_advert_tx`** redraw `change_pkh` (and
    `owner_pkh`) — a P2PKH output script is 25 bytes at every PKH. They drew a fresh
    *funding UTXO* per attempt instead, a broadcast and a block each, up to twelve of
    them, which bought the same redraw at a chain operation's price. Now one UTXO for the
    whole search: over 30,000 trials a second was never needed. Both callers in that file
    now share one search (`_boundary_is_the_nodes_floor`), so the RSWP cases inherit the
    covenant cases' already-hardened budget by construction rather than by copy.
  - **The maker offer** redraws the whole offer. `_offer` already re-rolled a 20-byte BTC
    receive hash and a 32-byte chain anchor per call, and the offer transaction commits to
    all of it through a 23-byte P2SH — so that redraw cost nothing and the search was
    paying for it in blocks anyway: **21.95 chain operations per run on average, worst 64,
    now exactly 1.**

  Again no assertion was weakened, and one got **stronger**: the maker-offer case's "at
  least one of twelve rebuilds is refused" was a hedge against each rebuild drawing a
  fresh funding UTXO and legitimately coming out smaller. With the offer and the funding
  UTXO pinned and signing being RFC 6979, the rebuild reproduces the transaction byte for
  byte, so that hedge is now a single deterministic `pytest.raises`. The property it was
  protecting — that nothing the guard *returns* at that fee underpays — is kept as its own
  check, now at no chain cost.

  The comments justifying the four-step fixed-point cap were also measured rather than
  reasoned, and they were loose in both directions. The size does not take "two adjacent
  values": it takes three or four (advert, over 20,000 builds: 424 B 0.01%, 425 B 0.45%,
  426 B 49.33%, 427 B 50.22%). And the loop is not a coin flip per step — within one draw
  the state is fixed and signing is RFC 6979, so `floor -> size` is a *deterministic* map.
  Over 20,000 draws of each search, every draw that settles settles at step 1 (~50%) or
  step 2 (~12%), never later; the rest end at the builder's own refusal because the
  re-sign grew the transaction past the bid. Four steps is twice the depth ever observed,
  which is now what the comment says.

- **`test_remaining_builder_relay_fee_floors::TestTheBoundaryIsExact` was re-measured and
  deliberately left alone — this time with the numbers to justify it.** It was cleared
  above at 0/400 trials, which cannot resolve a rate low enough to survive 400 trials and
  still fire in CI, and which did not cover `build_advert_tx` at all (that builder lives in
  a different file). Re-measured per builder: `claim`, `cancel`, `finalize` and `forfeit`
  **0/30,000** each; `rswp-cancel-rxd` **1/90,000**; `rswp-cancel-ft` **3/90,000** —
  **0.004% per run of the file**, about one run in 23,000.

  The residual is a mechanism rather than noise, and it was traced rather than assumed.
  The DER length gives these builders three to five size classes, wildly unequal: over
  20,000 builds `rswp-cancel-ft`, which carries two signatures, comes out 420 B 0.005%,
  421 B 0.420%, 422 B 25.59%, 423 B 48.94%, 424 B 25.05%. The first half settles wherever
  two consecutive draws agree, so it lands on a class with probability proportional to
  that class's *square* — which still leaves 421 B reachable. When it lands there, the
  second half's 60 fresh keys are hunting a size that occurs 0.42% of the time and time
  out with probability 0.996^60 = 0.78. That predicts one failure in ~27,000; the observed
  rate is one in 30,000, and in the instrumented run **both failures had settled on
  exactly the 421-byte class**. It stays as it is because its two halves get 60
  independent tries each — which is precisely what the flaking searches lacked.

- **The family's last unmeasured search — the cold-recovery fee boundary — was measured,
  and deliberately left alone.**
  `test_cold_recovery_regtest_e2e::test_the_builders_relay_floor_is_the_nodes_relay_floor`
  carried an ESTIMATED ~0.05%-per-run give-up probability, arrived at structurally by
  reading its twelve rounds as twelve single attempts. Measured over **30,000 offline
  trials of the shipped case** — imported and driven rather than re-implemented; the
  search needs a funded UTXO, but its *convergence* does not — it gave up **0 times**,
  with its 60,000 searches settling in a mean of **2.03 draws** and a worst of **19**.
  Live: **40 consecutive green runs** of the file on a regtest node at
  `-minrelaytxfee=0.10`, mainnet's floor, asserted back from the node — which reported
  the same two size classes the offline model did.

  The estimate was ~1,900x too pessimistic, and the reason is that the budget is **23
  attempts, not 12**: round one tries the probe's size, and every round after it retries
  *every* size observed so far, so per-round survival is a product rather than one coin
  flip. The cold claim also carries exactly **one** signature — the covenant unlock is
  `<preimage> OP_0`, no sig — so its size is a near-fair coin rather than a lopsided
  five-class spread: over 181,696 builds, 266 B 49.73%, 267 B 49.89%, 265 B 0.38%,
  264 B 0.003%. One draw settles 49.30% of the time (60,000 of 121,696 attempts), which
  puts per-round survival at 0.2519 and the give-up probability at **~1.3e-7 per search,
  ~2.6e-7 per run** — ~150x below the 0.004%-per-run residual left alone just above, and
  ~40,000x below the ~1% rates that were fixed. The measurement and its mechanism now sit
  in the search's docstring, where the estimate used to be; **no code changed, and no
  assertion moved.** There is no sibling search in that file — the case calls this one
  search twice, at the floor and one photon under, and both are inside the 30,000 trials.

## [0.17.0] — 2026-08-11

A security release, and the one where the tests got audited as hard as the code.

**Upgrade if you use `glyph transfer-nft`, the RSWP orderbook, or credential-gated swaps.**
Three of the fixes here are fund-safety: a CLI command that signed and broadcast transactions
below Radiant's relay floor, two exported RSWP builders that took a fee entirely on trust, and
a soulbound-credential gate an adversary could route around without ever calling it. Radiant
has neither RBF nor CPFP, so a sub-floor transaction cannot be repaired — it holds its inputs
until the 8-hour mempool expiry.

The credential gate is the **third** instance of one pattern: a safety check placed where the
honest caller passes through rather than where the state actually advances. The first two were
the maker-side and taker-side counterparty-funding checks. All three now sit beside each other
as preconditions for the state transition they protect.

**The uncomfortable half of this release is about verification, not code.** A 97-agent
adversarial audit — every finding re-run under three independent lenses — returned no
fund-safety blocker, and its largest cluster was guards that shipped *correct* with nothing
able to detect their removal. With six of them disabled simultaneously, the suite returned
`8456 passed, 0 failures`, byte-identical to baseline. Sixteen golden-vector tests had skipped
on every clean checkout since they were written, because their fixtures are gitignored — and
correctly so, since they carry live mainnet keys. A sanitized fixture and a CI guard that fails
on an undeclared skip close that; every new test here was proved by planting the defect and
watching it go red.

Consensus parity is now mechanical rather than diligent. Rules pyrxd re-implements are pinned
to vendored, digest-checked Radiant Core sources that are **parsed** rather than transcribed,
eight primitives implemented between two and nineteen times were single-sourced, and an AST
sweep of 11,303 numeric literals found the four rules still hand-written. Where a value is the
same by coincidence rather than by rule, it is left alone and pinned as must-not-flag.

### Upgrade notes

- **Fee floors are enforced at both ends.** Builders that previously accepted any fee now
  refuse one below the relay floor, and warn above 10x the requirement. Legitimate sub-floor
  cases (a lower-floor node, a trial sizing pass) take an explicit opt-out.
- **`pyrxd regtest` now starts its node at mainnet's relay floor** (`-minrelaytxfee=0.10`)
  rather than the regtest default of a tenth of it. A local chain that accepts what mainnet
  refuses is worse than no local chain.
- **Parsers reject input Radiant's consensus code rejects** — non-canonical CompactSize, an
  over-declared push, a truncated input script. If you were relying on lenient parsing of
  malformed bytes, that is now an explicit opt-in.
- Several `# Keep in sync with` comments are gone, replaced by the derivation they described.

### Security

- **Six reads from a server we do not control were not bound to the request that asked
  for them.** A lying endpoint's cheapest move is not to fabricate a field — it is to
  return a completely truthful answer to a *different* question. No type check, range
  check or fail-closed `except` tuple rejects a well-formed document; only a binding
  does. Each of these now refuses a mismatched echo, and refuses a *missing* one just as
  hard ("I cannot check" is not "it passed"):

  - `ElectrumXClient.get_transaction_verbose` had no binding of any kind, and it is the
    read every confirmation gate in the SDK sits on — `wait_for_confirmation`,
    `RadiantCovenantLeg.confirmations`, the watchtower's `ElectrumRxdChainSource`. A
    server could answer with a different, deeply-buried transaction's body and satisfy
    the depth threshold without inventing a single value. Its raw sibling
    `get_transaction` has recomputed `hash256(raw)` since the Glyph-scanner fix; the
    verbose form now binds the `txid` the node echoes.
  - `MempoolSpaceBroadcaster.broadcast` returned the endpoint's *echoed* txid on HTTP
    200. The txid is a pure function of the bytes posted, so it is now derived locally
    before the request and the echo must match it. `BitcoinTaprootLeg.claim()` and
    `.refund()` return this value to their caller unbound — an endpoint answering 200
    with someone else's id, or never relaying at all, had the operator record and watch
    a transaction that does not exist while believing the leg was broadcast. (`fund()`
    survived only because it re-binds against the builder's txid one layer up.)
  - `BitcoinCoreFundingReader._verbose_tx` fed both the confirmation depth **and** the
    funded amount from an unbound `getrawtransaction` object, and
    `BitcoinCoreRpcSource.get_tx_block_height` picked the header an SPV proof is verified
    against from another unbound one. The sibling `get_tx_output_script_type` has bound
    the same echo since audit B7.
  - `_esplora_merkle_proof` ignored the `block_height` Esplora echoes, so the server chose
    which block it proved inclusion in. The ElectrumX sibling
    (`get_transaction_merkle`) has always bound it.

- **The audit-B7 output-index fix reached three of five call sites.** `data["vout"][-1]`
  silently WRAPS to the last output, and both `read_output_amount_sats` implementations
  (Esplora and Bitcoin Core) still took the caller's `vout` raw — the read a maker's
  counter-funding gate uses to decide whether the BTC it is about to lock against is
  really at the outpoint it was told about. Both now go through `_output_index`.

- **`MultiSourceBtcDataSource` resolved its quorum by list position, not by agreement.**
  `_require_quorum` returned the first group *in insertion order* that reached the quorum,
  and insertion order is source order — so with five sources at `quorum=2`, two colluding
  sources at the head of the list decided the answer while three honest sources disagreed
  in silence. Every value read through it (block hash, header, header chain, raw
  transaction, tx height, output script type, Merkle proof) is deterministic, so two
  different values both reaching the quorum means at least one source is lying or forked;
  that now fails closed and says so, rather than picking one. `quorum` was also completely
  unvalidated here while both sibling quorum readers refuse `quorum < 1` — a `0` made
  `len(group) >= self._quorum` vacuous, switching corroboration off by typo.

- **A `NetworkProfile` could mix security postures, and failover would quietly take the
  weaker one.** `FailoverElectrumXClient` moves to the next endpoint on one transport
  error; nothing compared what that move costs. A profile of
  `[wss:// + SPKI pins, wss:// unpinned]` therefore ran **unpinned** the first time the
  pinned primary hiccupped, and one mixing `wss://` with `ws://` ran **plaintext** — no
  error, no warning, and the operator still believing the control they configured was in
  force, which is worse than never configuring it. A mixed profile is now refused at
  construction, where a malformed pin is already refused. Uniformly-pinned,
  uniformly-unpinned, uniformly-plaintext and single-endpoint profiles are unaffected;
  one pin list may still hold several servers' pins, which is how a failover set is
  pinned and how a key rotation stays deployable.

- **A JSON-RPC message carrying `"id": true` was dispatched to pending request 1.**
  `isinstance(True, int)` is `True` and `hash(True) == hash(1)`, so the reader loop's id
  check passed it through and `_pending.pop(True)` popped the future for request id 1 —
  the first RPC of every connection, which is the genesis read `assert_chain` is built
  on. Same bool exclusion `_guards.finite_int` makes, for the same reason.

- **`glyph transfer-nft` signed and broadcast transactions below Radiant's relay floor.**
  Its fee-funding bar was the flat literal `needed=100_000`, which never multiplied by
  `ctx.fee_rate` — so it could not cover a ~377-byte transfer at *any* rate at or above the
  floor, and raising the rate widened the gap. When the funding fell short,
  `Transaction.fee()` silently **dropped the change output** rather than failing
  (`if change <= change_count: ... return`), converting the shortfall into "the whole UTXO
  is the fee", and the command signed and broadcast the result. Measured at the CLI default
  of 10,000 photons/byte: funding of 100,000 / 1,000,000 / 3,000,000 photons all produced
  ~376-byte transactions paying exactly that, against floors of 3,760,000-3,780,000, and
  **40/40 fresh-key builds at 1,000,000 went out under the floor**. It was the one
  fund-moving builder in the tree that did not end in a relay-floor assertion on its final
  signed bytes; every sibling funding bar in the same module was already size- and
  rate-aware.

  The bar is now `required_fee(modelled_size, ctx.fee_rate)` sized from the transaction's
  real shape (and from the **no-change** shape deliberately — that is the smallest
  transaction this command can produce, so sizing against the two-output one would refuse
  funding that in fact relays), and the build ends in `assert_pays_for_its_size` on the
  signed bytes. Node-proved at `-minrelaytxfee=0.10` — **the mainnet floor, not a default
  regtest node's tenth of it**: at the bar (3,780,000 photons) the node accepts the CLI's
  own broadcast bytes; one photon under, the command refuses before signing; with the old
  flat bar restored the node answers `66: min relay fee not met`. The confirmation block now
  shows the fee and says when there will be no change, and a `PolicyRejection` on this path
  is no longer relabelled "could not reach ElectrumX" — it subclasses `NetworkError`, so a
  node *verdict* was sending operators to debug connectivity.

- **Two exported RSWP v2 builders returned signed sub-floor transactions with no fee gate.**
  `prepare_offered_utxo` and `build_advert_tx` (both re-exported from `pyrxd.swap.rswp`)
  validated `fee >= 0` and nothing else. Called with `fee=1` they each returned a fully
  signed transaction and a txid — 225 B against a 2,250,000-photon floor, 427 B against
  4,270,000 — while their v2 sibling `build_cancel_tx` and their direct v3 analog
  `prepare_covenant_offer` refused. Nothing downstream could catch it: there is no
  relay-floor check on any broadcast path in `pyrxd.network`. Both now go through one
  `_assert_relayable` in `orders.py` (which `build_cancel_tx` was rewired to use as well, so
  the v2 side has one implementation rather than one per call site), sized from the signed
  bytes against `GetTotalSize()`. `fee_policy` keeps the CLI's deliberately sub-floor sizing
  passes working — `swap post` now passes `_SIZING_TRIAL_POLICY` on trial builds exactly as
  the cancel paths already did — and that opt-out is asserted, because a gate that refused
  `swap post` would be its own fund-safety bug. Node-proved at the mainnet floor: one photon
  under each builder's own signed size is `66: min relay fee not met`, exactly at it is
  accepted.

- **The HTLC covenant spend builders bounded only the LOW end of the fee input.**
  `_check_carrier`'s comment promised a guard against "a mistakenly-huge UTXO or a sub-dust
  one" and only the sub-dust half existed — `cli/swap_recovery.py` had to name this function
  by name when it added the missing half for the cold path (audit B4, where an operator
  pointing the toolkit at an ordinary funded key burned 500 RXD). The covenant enforces
  exactly one output, so there is no change and the **whole fee input is paid to the miner**:
  reproduced on the builder itself, a 500 RXD fee input on a real 266-byte RXD claim paid
  **18,796x** the 2,660,000-photon floor with no exception, no warning and no log line.

  It now WARNS above `MAX_FEE_OVERPAY_MULTIPLE` (10x) and never raises. That asymmetry is the
  design, not an omission: node-proved at the mainnet floor, the node **accepts** the
  overpaying claim, so a builder that refused it would be refusing a spend consensus would
  have taken — and on the claim path that hands the asset to the counterparty's CSV refund,
  which `docs/threat-model.md` S21 prices as strictly worse than an overpaid fee. A
  legitimate deadline-racing spend can also carry more than 10x on purpose;
  `tests/test_htlc_spend_fee_floor.py` already routes ~19x through this exact path. The cold
  CLI still refuses, because an operator is present and `--allow-overpay` is one flag away.
  `MAX_FEE_OVERPAY_MULTIPLE` / `fee_overpay_ceiling` / `fee_overpay_multiple` moved from
  `cli/swap_recovery.py` to `pyrxd.fee_sizing` (re-exported, so that module's surface is
  unchanged): a rule only the CLI could reach was a rule the builders could not, and
  `gravity.htlc_spend` cannot import a `pyrxd.cli` module. One ceiling, two responses.
- **The soulbound-credential gate ran only inside the taker's own pre-fund method — the third
  instance of one defect class.** A swap that sets `NegotiatedTerms.credential_ref` requires the
  payout recipient to hold a genuine consensus-soulbound credential. The only enforcement lived
  in `pre_btc_lock_check`, called from exactly one place: `taker_funds_btc`. That is the TAKER's
  method, and the party the gate protects is the MAKER — `credential_binding` names the
  asset-locker as the one who runs it. An uncredentialed taker therefore declines to call the
  method holding the check and funds the freely-derivable HTLC address directly; the honest
  maker, **with a correct `credential_resolver` wired**, then walked `BTC_LOCKED` →
  `BOTH_LOCKED` → `maker_claims_btc` and revealed `p` with the resolver call count still at
  **zero** (reproduced, then re-run against the fix).

  This is the same shape as the maker-side and taker-side counter-funding gaps (HZ-1, HZ-3),
  which each lived only inside the *other* party's method, and it is fixed the same way: the
  rule is now one private coroutine (`_credential_binding_failure`) with two entry points — the
  taker's pre-fund gate, which reports it, and `_assert_credential_binding_verified`, a
  precondition for `BOTH_LOCKED` alongside the two counter-funding assertions, which raises. A
  gated swap cannot reach the state that enables the `p` reveal unverified. Refusing there leaves
  the maker at `BTC_LOCKED` with its CSV asset refund still open, so the fail-closed direction
  costs a swap, never an asset. **No behaviour change for any swap without `credential_ref`**,
  which is every swap this repo's CLI, scripts and examples can construct.

  The audit's separate suggestion — warn when a MAKER-role coordinator is handed a resolver it
  will never call — is moot: the maker now calls it.

- **A pre-reveal content-encryption key was printed verbatim by a default dataclass `repr`.**
  `TimelockMintResult.cek_for_caller_to_store` is the 32-byte CEK that decrypts a TIMELOCK
  payload *before* its unlock height; the chain carries only `sha256(cek)`. Every stringification
  disclosed it — `print`, f-string, `%s`, `%r`, `logging`, and any exception carrying the result
  object — and the printed form is valid Python for the key, so a log line was a working
  decryption key, verifiable against the on-chain commitment. Now `field(repr=False)`, matching
  `FeeInput.wif` and `HdWallet._seed`. The value is unchanged and still reachable through the
  field; only its rendering changed.

  A dataclass `repr` is the leak sink nobody reviews, because nobody writes it. All 21
  secret-named dataclass fields in `src/` were triaged: this was the only pre-reveal secret
  carried as raw bytes behind a generated `repr` (the rest are wrapped types with safe reprs,
  public commitments, wrapped keys, PoW preimages, or already `repr=False`).

- **`pyrxd agent unlock` hardened the process after the mnemonic and seed were already
  resident.** `harden_process()` ran only inside `AgentDaemon.serve_forever` — the last step of
  the command — so the mnemonic was typed, the passphrase prompted and the seed derived in a
  process that was still swappable and dumpable. Measured on the real path: **23.9 ms** with an
  automated prompt, however long a human takes to type with a real one, and unbounded under
  `--passphrase`. The call now runs before the prompt.

  Stated honestly, because the ptrace framing does not survive scrutiny: the gain is
  **`mlockall`**, since swap persists across a reboot in a way a sub-second memory window does
  not, plus `RLIMIT_CORE = 0` covering a crash during the prompt or the scrypt decrypt (a
  conditional gain — many distros already ship a 0 soft limit). `PR_SET_DUMPABLE 0` closes only
  the attacker who arrives *after* unlock; it does not revoke an already-open `/proc/<pid>/mem`
  descriptor, and moving the call earlier does not change that. `docs/threat-model.md` and
  `agent/hygiene.py` previously overstated the control's scope and now say what it covers.

  Moving the call in front of the unlock made `harden_process`'s "never raises" docstring
  load-bearing — an exception there would now deny a user their own wallet on a host that merely
  lacks `CAP_IPC_LOCK`. The contract is now enforced rather than asserted, with a test per
  measure.

- **Four more CompactSize readers accepted non-canonical encodings; the audit that fixed
  the other three could not find them, because nothing in the tree could enumerate them.**
  PR #413 fixed `utils.py` to match `spv/proof.py` and `spv/witness.py`. There were not three
  copies — there were **seven**, and four of them lived in `btc_wallet/taproot.py`:
  `_iter_witness_stack` (feeds `scrape_secret`, the cross-chain preimage reveal),
  `btc_txid_from_raw`, and the byte-identical twins behind `btc_spend_fields_from_raw` and
  `btc_input_outpoints_from_raw`. All four accepted overlong length prefixes.

  `btc_txid_from_raw` is the sharpest: on mainnet there is no node to
  `decoderawtransaction` against, so the reorg gate derives the txid from the exact bytes
  `p` was scraped from. Consensus refuses a non-minimal CompactSize at deserialization, so
  the function was handing the gate the id of a transaction that cannot exist on any chain
  — while its own docstring promised to fail closed "on ANY structural problem". The
  `btc_spend_fields_from_raw` pair is what the v2 autonomous-refund executor binds a
  pre-signed refund blob against; a parser that disagrees with consensus about where a field
  ends performs its binding check on the wrong bytes.

  All six now call one codec, new module `pyrxd.compactsize`. `read_compact_size` owns the
  rule (reject non-minimal, reject truncated); each call site keeps only its own error
  policy — `SpvVerificationError` in `spv/proof.py`, end-of-input `None` in `Reader`,
  never-raise in the witness walker. `encode_compact_size` replaces four hand-written
  writers (`utils.unsigned_to_varint`, `gravity/transactions._varint`,
  `btc_wallet/payment._encode_varint`, `btc_wallet/taproot._compact_size`), so the SDK can no
  longer emit a length prefix it would itself refuse to read.

  `tests/test_btc_txid_from_raw.py::test_multibyte_compactsize_input_count_parses` asserted
  the *old* lenient behaviour — it required `fd 01 00` to parse. That expectation is now
  inverted and the original intent (exercise the multi-byte path) is covered by a count of
  300, which genuinely needs the three-byte form.

- **`hash160` bypassed its own OpenSSL-3 fallback in three modules, including P2SH address
  derivation on the Gravity claim path.** `pyrxd.hash` selects between
  `hashlib.new("ripemd160")` and a pure-Python RIPEMD160 at import time, because OpenSSL 3
  moved RIPEMD160 to the legacy provider and the `hashlib` call **raises `ValueError`** on
  Ubuntu 24.04, Debian 12, the python.org macOS builds, and Pyodide. `gravity/codehash.py`,
  `btc_wallet/keys.py` and `gravity/transactions.py` each called `hashlib.new` directly and
  so had no fallback at all. `gravity/codehash.hash160` derives the P2SH scriptPubKey the
  claim path pays to, making this a hard failure rather than a degraded mode on every
  affected platform. Not reproducible on a box where OpenSSL still exposes RIPEMD160, which
  is why it survived; `tests/test_hash_single_source.py` simulates the refusing environment.
- **Four parsers accepted input Radiant's consensus code rejects.** Each takes
  attacker-controlled bytes — an advert's source transaction, an ElectrumX response, a
  watchtower blob, a presigned recovery file — and each was more permissive than the node,
  which is not a convenience: it reports "valid" for bytes that can never confirm, and
  re-serializes them to *different* bytes, so a txid taken over the parse names a
  transaction the input bytes do not encode.

  - **`Script._build_chunks` clamped a truncated push and was blind to ref operands.** Where
    Radiant's `GetScriptOp` (`script.cpp:662-731`) returns **false**, pyrxd read "as many
    bytes as are left" and appended a chunk, so `Script(b"\x05\xaa\xbb")` — a push declaring
    5 bytes with 2 present — parsed cleanly and `is_push_only()` returned `True`, while
    `CScript::IsPushOnly` (`script.cpp:537-553`) returns `False` the moment `GetOp` fails.
    `SCRIPT_VERIFY_SIGPUSHONLY` is applied to every connected block
    (`validation.cpp::GetNextBlockScriptFlags`), so that answer called a scriptSig valid that
    no block can contain. The walk was also ref-blind: `d0 <36-byte ref> ac` produced **7**
    chunks instead of 2, reading the ref's own bytes as opcodes — the fourth instance of the
    class that produced three bugs in two days. `_build_chunks` now mirrors `GetScriptOp`
    exactly, using the shared `REF_OPERAND_OPCODES` / `REF_OPERAND_WIDTH`, and **refuses a
    malformed script by default**. The one caller that legitimately needs leniency —
    transaction deserialization, because a scriptPubKey is only executed when the output is
    *spent*, so an unwalkable one is valid in a block — opts in explicitly with
    `Script(..., allow_malformed=True)`, which stops the walk where `GetOp` does and records
    the offset in `Script.truncated_at` instead of inventing a chunk. `is_push_only()` fails
    closed on it and `to_asm()` appends `[error]`, as `ScriptToAsmStr` does
    (`core_write.cpp:117-120`).
  - **`Script.from_chunks` rewrote non-minimal pushes.** It ran every chunk through
    `encode_pushdata`, which normalises, so `from_chunks(Script(x).chunks)` was not the
    identity: `4c 02 aa bb` came back as `02 aa bb`. `find_and_delete` is built on it, so a
    call that deleted nothing could still change a script's bytes — and its hash. Chunks now
    re-emit their own declared encoding.
  - **`TransactionInput.from_hex` failed open where `TransactionOutput.from_hex` fails
    closed.** Same file, same wire format, opposite behaviour on a script-length varint that
    over-claims. Inside a transaction such a varint does not run off the end — it eats the
    fields that follow and every later boundary slides: a 63-byte blob parsed "successfully"
    into a transaction with one input, **zero** outputs and 8 bytes left unread, which
    re-serialized to 56 different bytes. The input parser now refuses the over-claim exactly
    as the output parser does; `Transaction.from_hex` additionally requires a whole-buffer
    parse to end at EOF (a `Reader` argument still streams, for `from_beef`).
  - **`Reader`'s fixed-width reads zero-extended a short read.** `int.from_bytes` turned two
    remaining bytes of a four-byte field into a plausible number rather than an error, so
    version, vout, sequence, locktime and satoshis could each decode from a truncated
    transaction. `read_exact` now backs all of them and returns `None` unless the full field
    is present.
  - **`deserialize_ecdsa_der` checked only the length arithmetic.** Encoding was enforced on
    the way out and not on the way in, so a negative `r`/`s`, a non-minimally-encoded one, a
    body over 72 bytes, or a **high-S** signature all decoded happily. `SCRIPT_VERIFY_LOW_S`
    and `SCRIPT_VERIFY_STRICTENC` are both applied to every connected block
    (`GetNextBlockScriptFlags`), and `VerifyScript` ORs `STRICTENC` in whenever
    `SIGHASH_FORKID` is set, so these are consensus rules on this chain, not policy —
    `fRequireStandard` is hardcoded `false` (`validation.cpp:271`), which makes the
    policy/consensus distinction load-bearing. All of `IsValidDERSignatureEncoding`'s rules
    plus `CheckLowS` are now applied on decode. `require_low_s=False` is the explicit
    opt-out for inspecting a foreign or pre-BIP146 signature; the encoding rules are never
    relaxed.

- **BIP68 sequence-lock constants were defined in two modules and hand-typed in a third
  place.** `script/timelock.py` and `btc_wallet/taproot.py` each carried a private copy of
  `1 << 31` / `1 << 22` / `0xFFFF`, `gravity/eth_rxd_timelock.py` a fourth spelling of the
  mask, and `tests/test_htlc_spend_productized.py` cited `interpreter.cpp` **in a comment**
  while asserting a hand-typed `1 << 22` — a transcription cannot detect the constant it
  transcribed moving. All five now come from `pyrxd.constants`
  (`SEQUENCE_FINAL`, `SEQUENCE_LOCKTIME_DISABLE_FLAG`, `SEQUENCE_LOCKTIME_TYPE_FLAG`,
  `SEQUENCE_LOCKTIME_MASK`, `SEQUENCE_LOCKTIME_GRANULARITY`, plus `BIP68_MIN_TX_VERSION`),
  derived from Radiant's `CTxIn` and pinned to the vendored header the way the ref-opcode
  constants are. This governs HTLC refund maturity, and Radiant has neither RBF nor CPFP: a
  refund that misjudges maturity by one block cannot be repaired.

- **`gravity/codehash.hash160` bypassed the OpenSSL-3 fallback `pyrxd.hash` exists to
  provide**, as did `gravity/transactions.py`, `btc_wallet/keys.py` and three examples.
  `hashlib.new("ripemd160", ...)` raises wherever OpenSSL 3 leaves RIPEMD160 in the unloaded
  legacy provider — Ubuntu 24.04, Debian 12, the python.org macOS installer, Pyodide/WASM —
  so Gravity's `expectedClaimedCodeHash` could not be computed at all there. **Not
  reproducible on the machine this was found on** (its OpenSSL still exposes RIPEMD160), so
  it is a portability defect rather than a live bug; `pyrxd.hash`'s own fallback was checked
  first and is correct (published RIPEMD-160 vectors, `tests/test_ripemd160_fallback.py`).
  All call sites now route through it.

  Consensus ground truth for all of the above is derived by parsing pinned Radiant Core
  sources rather than transcribing them. The vendored set grows from `script.h`/`script.cpp`
  to also cover `primitives/transaction.h`, `script/interpreter.cpp`,
  `script/sigencoding.cpp`, `script/script_flags.h`, `policy/policy.h` and `validation.cpp`;
  `tests/consensus_oracle.py` gains extractors for the sequence constants, `CheckSequence`'s
  semantics, the DER size bounds and encoding gates, and the consensus-vs-policy flag split.
  New differential: `tests/test_consensus_parser_strictness.py`.

- **`WatchOnlyTxBuilder.build_send` could return a send 10,000x below the relay floor.**
  Its only fee check was `fee_rate > 0`, while the method it documents itself as mirroring —
  `HdWallet.build_send_tx` — has been guarded since #407. Being key-free does not soften the
  consequence: the unsigned transaction it returns is signed by the agent and broadcast, and
  Radiant has neither RBF nor CPFP, so a sub-floor result cannot be replaced or bumped and
  holds its inputs until mempool expiry, 8 hours later. The fee here is *estimated* from a
  standard signed-P2PKH size rather than measured, which makes the rate the only thing that
  can be judged at all. Now gated by `assert_fee_rate_clears_relay_floor` with the same
  greppable `allow_below_relay_floor` opt-out every other builder carries. Found by
  re-measuring a stale audit inventory (below), not by the original sweep, which missed it.

### Changed

- **The offer sighash pin existed in three places and the test that named `0xC2` exercised
  the copy that was not load-bearing.** `swap/partial.py`, `swap/rswp/orders.py` and
  `swap/rswp/covenant.py` each spelled the rule; `test_sighash_flag_0xc2_rejected` goes
  through `rswp_order_to_swap_offer`, so it hit the `orders.py` copy. The `partial.py`
  copy — the one guarding the direct `accept_offer` and `verify_offer_signature` entry
  points — had its raise branch execute **zero times** across the whole suite and could be
  deleted with everything green.

  All three now delegate to one implementation, `swap.partial.require_offer_sighash`, so
  the rule cannot be removed from one path while a test on another keeps reporting green.
  Fixing only the test would have left the same trap for the next reader; this is the
  repo's signature defect class (compare the *Security* entry above, where four hunters
  independently found four separate instances of one rule spelled twice). Error messages
  gain a caller-supplied prefix and are otherwise unchanged in substance.
- **Swept the tree for numeric literals that should have been derived, and found four rules
  still written out by hand.** Every previous instance of this class was found incidentally,
  while chasing something else; this was a deliberate AST inventory of all 11,303 numeric
  literals in `src/`, `scripts/` and `examples/` — 7,994 after excluding `0`/`1`/`-1`, small
  loop bounds and array indices, and **1,854 once the generated Unicode confusables table is
  set aside**, holding 125 distinct values that appear in two or more files. That was the
  population actually classified. **No behaviour changed** — every consolidation below is
  value-identical today, verified site
  by site — so what these buy is that the *next* change to one of these rules moves all of its
  users, instead of the subset that happened to import it.

  - **Radiant's per-byte relay floor, spelled out at seven sites.** `relay_floor_photons_per_byte()`
    has been the owner since `fee_sizing` was introduced, and `glyph.builder`, `glyph.ft` and
    `wallet` all bind to it — but `cli.config` (`_DEFAULTS` and the `Config` field), `cli.context`,
    `glyph.dmint.miner.build_dmint_mint_tx` and three examples each kept a literal `10_000`. The
    sharpest of these is `cli/config.py`, where `validated_fee_rate` **rejects** any rate below the
    floor and reads that floor from `fee_sizing`, ~270 lines from the default it validates: the
    value and the rule that judges it were derived independently and agreed by coincidence. A
    floor increase would make `load()` raise on a machine with no config file at all. The
    `CliContext` field is the opposite and worse: nothing validates it, so a stale literal there
    fails *open* into sub-floor transactions, and Radiant has neither RBF nor CPFP — they cannot
    be bumped and hold their inputs until mempool expiry. The floor is not hypothetical: Radiant
    ships both `LEGACY_MIN_RELAY_TX_FEE_PER_KB` and `RADIANT_CORE_2_MIN_RELAY_TX_FEE_PER_KB`, and
    `GetEffectiveMinRelayFee` already stepped between them once, by 10x.
  - **The non-final `nSequence` (`0xFFFFFFFE`), spelled out three times** — the RSWP refund, the
    Gravity `forfeit()` CLTV input, and the HTLC refund's fee input. Now
    `constants.SEQUENCE_LOCKTIME_ENABLED`, derived as `SEQUENCE_FINAL - 1` rather than typed, so
    the two cannot be one apart by accident. All three sites were checked to mean the same thing
    (the maximal `nSequence` that is still non-final, so `nLockTime`/BIP68 are evaluated at all);
    the one-character slip to `0xFFFFFFFF` is silent at build time and leaves the refund branch
    unsatisfiable at spend time.
  - **Bitcoin's `MAX_MONEY`, retyped in `btc_wallet/validate.py`** as a bare
    `2_100_000_000_000_000` while `security.types.BTC_MAX_SATS` derives it as `21_000_000 *
    100_000_000`. Not a drift risk — a supply cap does not move — but a *chain* risk, and this
    repo has already paid it: Bitcoin's cap applied to Radiant amounts made one legitimate UTXO
    above 21,000,000 RXD take every sibling UTXO on its address down with it. An anonymous
    literal is the copy that gets pasted onto the wrong chain, because nothing about it says
    which chain it came from.
  - **The 2-epoch ETH finality floor, declared twice** — `eth_wallet.chains._FLOOR_S` and
    `swap_coordinator._MIN_ETH_FINALIZATION_WINDOW_S` — joined by a `# Keep in sync with …`
    comment, which is this failure mode written into the source: it names the obligation and
    supplies nothing that can discharge it. Both gate the same rule at different boundaries, so
    raising one for a real consensus change and missing the other leaves a cross-chain swap
    claiming against a finalization reserve the chain no longer honours. Now one
    `ETH_FINALIZATION_WINDOW_FLOOR_S`, derived as `2 * 32 * 12`.

  Deliberately **not** consolidated, and now commented where a reader would reasonably suspect
  duplication: the several coincidental matches. `_BPS_DENOMINATOR`/`_BPS` (10,000 basis points
  = 100%) and `MAINNET_DUST_CEILING_PHOTONS` are the same integer as the relay floor for
  unrelated reasons; `PHOTONS_PER_RXD` and `_SATS_PER_BTC` are both 100,000,000 on two different
  chains; `EvmChain(finalization_window_s=768)` in the registry is Ethereum L1's actual window
  (data) rather than the floor (the rule), and coupling them would tie "what this chain does" to
  "what we refuse to go below". Each is asserted *unflagged* by the new guards, so the
  non-consolidation is recorded as a test rather than as a hope.

- **`HdWallet` treated a failed per-address chain read as "this address holds nothing".**
  `collect_spendable`, `get_utxos` and `get_balance` each gathered per-address reads with
  `return_exceptions=True` and then filtered by `isinstance(result, list | tuple)`, silently
  reading an error as an empty answer. The sibling `_scan_chain` refuses to do exactly this, in
  as many words — *"A failed lookup cannot be safely interpreted as 'unused'"* — so it was one
  rule spelled two ways, and the half without the comment was the half that swallowed it. The
  reachable case is a partial fault, not a dead connection: `electrumx.py` raises "Malformed UTXO
  entry in server response" from `listunspent` content validation alone, so `get_history` keeps
  answering and `refresh()`'s own fail-closed gate sees a clean scan.

  The dividing line is what the caller *claims*. Raising everywhere would have been its own
  fund-safety bug — refusing an ordinary spend because one address was unreadable is a
  fail-closed refusal to move funds, worse than a partial view whenever a deadline is running.
  So the three readers now log the incompleteness (the module previously had no logging at all)
  and take `strict=True` to refuse it; `send_max` and `pyrxd wallet sweep` pass `strict` because
  "sweep everything" is a completeness claim and
  `docs/how-to/recover-funds-across-wallet-paths.md` promises exactly that word. `send` is
  deliberately not strict. Previously, a sweep across three addresses with one unreadable
  broadcast a transaction spending two of them, returned a txid, and left the third behind
  unswept and unmentioned.

- **A second `500_000_000` literal survived the `LOCKTIME_THRESHOLD` centralisation**, spelled
  `LOCKTIME_HEIGHT_THRESHOLD` in `swap/rswp/covenant.py` — two independent literals, not an
  alias (`LOCKTIME_THRESHOLD is LOCKTIME_HEIGHT_THRESHOLD` was `False`). Only the canonical copy
  is pinned to the vendored Radiant Core `script.h:90`; the second was pinned to nothing, so
  drifting it *downward* was caught by boundary vectors while drifting it *upward* passed the
  entire offline suite. Now a re-binding, which inherits the pin.

  The guard is extended so a third copy fails CI, and extended in the direction that actually
  catches this one: adding the name to `_GUARDED_NAMES` would not have helped, because that check
  builds its pattern *from* the name and the copy was spelled differently — so the next copy
  picks a third spelling. The new detector matches on the **value**, derived from
  `pyrxd.constants` rather than retyped, and flags a guarded consensus number written as a
  decimal literal anywhere in `src/` — including inline in a comparison, with no name at all.
  Proved by planting a third copy under a third name (`_CLTV_HEIGHT_CEILING`) in a real module:
  the value guard fired, all twelve name checks passed. Hex spellings are excluded so the Unicode
  codepoint `0x0222` is not read as a dust threshold, and `btc_wallet/payment.py`'s Bitcoin
  `DUST_LIMIT = 546` is a recorded exemption — the same number expressing a different chain's
  rule, which the file already says in five lines of comment.

  Separately, `TestSingleDefinition` now scans `tests/` as well as `src/`. It was src-only, which
  left the fixtures free to re-type the numbers the shipped code is forbidden to re-type, and a
  test asserting against its own copy of a constant passes whatever the real one says.

- **Single-sourced eight primitives that were implemented between two and nineteen times
  each.** Implementations and call sites are counted separately below because they are
  different problems: many call sites through ONE implementation is normal, two
  implementations is the bug. Call-site counts are `git grep` over `src/**/*.py` and are
  unchanged by this work; implementation counts are hand-verified `def` sites plus inline
  spellings.

  | primitive | implementations before | after | call sites | home |
  |---|---|---|---|---|
  | CompactSize read | 7 | 1 | 55 | `pyrxd.compactsize.read_compact_size` |
  | CompactSize write | 5 | 1 | 58 | `pyrxd.compactsize.encode_compact_size` |
  | double SHA-256 | 19 (8 named defs + 11 inline) | 1 (+3 exempt) | 76 | `pyrxd.hash.hash256` |
  | `hash160` | 4 | 1 | (in the 76) | `pyrxd.hash.hash160` |
  | CScriptNum encode | 5 | 1 | 21 | `pyrxd.utils.encode_script_num` |
  | CScriptNum decode | 2 | 1 | (in the 21) | `pyrxd.utils.decode_script_num` |
  | length-prefixed data push | 5 | 1 | 110 | `pyrxd.utils.encode_data_push` |
  | base58 codec | 3 | 1 | 30 | `pyrxd.base58` |

  Every replaced implementation is preserved **verbatim** in
  `tests/test_script_encoder_consolidation.py` as a frozen oracle, and the consolidated
  encoders are asserted byte-identical to their predecessors across the input range. The
  risk in this kind of change is never that the shared version is wrong — it is that it is
  *subtly different* and the difference is then applied silently at every call site at once,
  so a self-consistency test cannot see it.

  Deliberately **not** merged, with the reason recorded in the code at each site:

  - the three dMint proof-of-work grind loops (`contrib/miner/parallel.py`,
    `glyph/dmint/estimate.py`, `glyph/dmint/miner.py`) keep their inline
    `sha256(sha256(...))` with `sha256` rebound to a local. `estimate.py` *measures*
    hashes/sec, so a per-hash Python call would skew every ETA and difficulty quantile it
    reports;
  - `btc_wallet/taproot._push_data` stays separate from the Radiant push encoders — it
    builds for a chain where `MAX_SCRIPT_ELEMENT_SIZE` is 520, not 32,000,000;
  - `swap/rswp/wire._scriptnum_push` shares the *number* encoding but keeps its own *push
    policy*: the RSWP frame is read positionally by Photonic and the node, so folding 1..16
    into `OP_1`..`OP_16` would change a wire format the network already accepts. That split
    is why `encode_script_num` (number) and `encode_int` (minimal push) are separate;
  - `glyph/script._MUTABLE_NFT_REF_OFFSET` stays the literal `36`. It equals
    `REF_OPERAND_WIDTH` by coincidence — it is a byte *position*, and the two move for
    unrelated reasons.

- **Two annotations in `pyrxd.base58` / `pyrxd.hash` fixed** — `from_base58check`'s return
  was written `-> (bytes, bytes)` (a tuple *expression*, not a type) and RIPEMD160's
  chaining value was a bare `tuple`. Both were pre-existing and invisible: CI's mypy scope
  is `src/pyrxd/security/`, and nothing under it reached these modules until the WIF decoder
  was consolidated onto the shared base58 codec. Consolidating pulled them into the strict
  scope, which is a side benefit worth naming — a second implementation is also a second
  thing the type checker never sees.

- **Wired four pinned consensus constants to real consumers.** `REF_OPERAND_WIDTH` was
  parsed from Radiant Core by #408 and read by exactly one module, while all six ref walkers
  hand-spelled `36`/`37`; mutating it to 35 killed 2 tests and no differential. All six now
  import it — **the same mutation now kills 570 tests**. New `pyrxd.script.consensus` is a
  faithful transcription of `GetScriptOp` and `CScript::HasValidOps`
  (`script.cpp:662-744`) and is the first consumer of `MAX_OPCODE` and
  `MAX_SCRIPT_ELEMENT_SIZE`. `LOCKTIME_THRESHOLD` now comes from `pyrxd.constants` instead of
  being spelled again in `script/timelock.py`.

  `has_valid_ops` has real callers, not just tests: the two build-time covenant guards,
  `gravity/htlc_covenant._assert_minimal_pushes` and
  `glyph/soulbound_covenant._assert_no_nonminimal_push`. Both already re-checked the fully
  assembled scriptPubKey fail-closed before an asset is locked into it, and both **accepted
  a byte above `MAX_OPCODE` and a truncated ref operand** (measured — the unknown opcode fell
  through their `i += 1` default). It also has to run *first*: on a script that does not
  decode into instructions, the minimality walk's offsets are reading arbitrary bytes.

  Note for anyone wiring these further: **Radiant's `MAX_SCRIPT_ELEMENT_SIZE` is 32,000,000,
  not 520.** Bitcoin's 520 survives upstream only as `MAX_SCRIPT_ELEMENT_SIZE_LEGACY`. A
  push-encoder "hardened" to the number everyone remembers would reject scripts the chain
  accepts. Both are now pinned, both oracle-checked, and `MAX_SCRIPT_SIZE`,
  `MAX_OPS_PER_SCRIPT` and `MAX_STACK_SIZE` join them —
  `test_consensus_opcode_parity.py::test_no_pinned_limit_is_unchecked` fails if a constant is
  pinned without being compared against the vendored C++.

  `MAX_OPS_PER_SCRIPT` and `MAX_STACK_SIZE` are recorded as having **no consumer**, in the
  code, because pyrxd builds and parses scripts and never executes them. They are pinned so
  the value is already derived from source when an evaluator lands — not wired into a
  plausible-looking check, since a constant with a fake consumer pins nothing while reading
  as though it does.
- **Bitcoin's rules were being asserted as Radiant's, in code and in comments; the false
  ones are corrected against Radiant Core `v3.1.2`.** One had already produced a real
  lockout (the 546-photon check that refused every RSWP v3 FT take whose change fell in
  1–545 units). The rules, re-verified at source rather than from pyrxd's own docs:
  `GetDustThreshold` returns **1 satoshi** and `IsDust` is `nValue <= 0`
  (`src/policy/policy.cpp:19-25`); `fRequireStandard` is hardcoded **`false`**
  (`src/validation.cpp:271`, re-set unconditionally at `src/init.cpp:1995`), so
  standardness is **never consulted** — the only reason a 75-byte FT script relays at all,
  since `Solver` classifies it `TX_NONSTANDARD`; the relay floor is 10,000 photons/byte
  charged against `GetTotalSize()` (`src/policy/policy.h:49`, `src/validation.cpp:779`);
  the target block time is **300 s** (`nPowTargetSpacing`, `src/chainparams.cpp:117`).

  - **The dMint miner's OP_RETURN cap is 255 bytes, not 80.** `glyph/dmint/miner.py`
    refused any `op_return_msg` over 80 bytes as a "standardness limit" — a Bitcoin number,
    on a chain that never runs `IsStandardTx`, and not even Bitcoin's cap as Radiant would
    apply it (`nMaxDatacarrierBytes` defaults to `DEFAULT_DATACARRIER_BYTES` = 1024, and
    Radiant's `MAX_OP_RETURN_RELAY` is 223). The genuine bound is pyrxd's own encoder: it
    emits `OP_PUSHDATA1`, whose length field is one byte. Both V1 and V2 mint paths, and
    the `glyph deploy-dmint --op-return` CLI guard, now cap at
    `pyrxd.constants.MAX_OP_RETURN_MSG_BYTES` = 255 and say why. **Behaviour change**: an
    81–255-byte message now builds instead of raising.

  - **546 has one definition and an honest label.** It was spelled out about ten times
    across twelve modules, at least one still describing it as node-enforced.
    `pyrxd.constants.DUST_THRESHOLD_PHOTONS` is now the single source; `wallet.DUST_THRESHOLD`,
    `glyph.ft.DUST_LIMIT` (`FT_DUST_LIMIT`), `glyph.mint.NFT_CARRIER_VALUE`,
    `gravity.htlc_spend.DUST_FLOOR_PHOTONS`, both `_DUST_PHOTONS` in the swap stack and
    `CommitParams.dust_limit` all alias it. `btc_wallet.payment.DUST_LIMIT` is deliberately
    **not** aliased — that 546 is Bitcoin's real rule on the BTC leg. The guards are kept
    where they serve a user (a sub-546 FT *supply* is usually a decimals mistake; sub-546
    change is uneconomic), but every message now says "pyrxd send-policy floor … Radiant's
    floor is 1 photon" instead of naming a "dust limit" no node applies. A test fails if a
    bare operational `546` reappears outside those two modules.

  - **`Transaction.fee()` defaulted to 5 photons/kB — 2,000,000x under the relay floor.**
    Measured on a two-output P2PKH spend: the default model paid **2 photons** where
    `AcceptToMemoryPool` requires **2,260,000**. No internal caller used it, but it is
    public API and Radiant has neither RBF nor CPFP to repair the result.
    `TRANSACTION_FEE_RATE` now defaults to 10,000,000 photons/kB, the floor itself, and a
    test pins it to `fee_sizing.RADIANT_EFFECTIVE_MIN_RELAY_PHOTONS_PER_KB` so the two
    cannot drift. **Behaviour change**; override with `RXD_PY_SDK_TRANSACTION_FEE_RATE`.

  - **The BIP32 hardened-derivation error steered users to Bitcoin's coin type.** Its
    worked example was `m/44'/0'/0'`; Radiant's SLIP-0044 coin type is **512**, which is
    what `BIP44_DERIVATION_PATH` already used. Following the example derived a different
    wallet from the one pyrxd's own default produces.

  - **`num_contracts <= 250` is a pyrxd ergonomics ceiling, not "the standardness ceiling
    for reveal size".** Kept at 250 (it bounds reveal size and therefore fee); relabelled.

  - **The watchtower's autonomous-claim ceiling is not "the photon analogue" of the BTC
    refund path's 10,000-sat one.** It is a numeric copy across incomparable units:
    10,000 photons is *below the relay fee of the claim transaction itself* (~2,660,000
    photons for a ~266-byte claim), so an un-tuned executor claims nothing rather than
    "staying dust-only". The number is kept — it fails closed, and arming autonomy for real
    value is the operator's decision — but the comment no longer implies it is a
    market-value judgement.

- **Radiant Core line citations are anchored to the tag this repo pins.** They were a mix
  of unanchored numbers and numbers at `main@afdf57b1`, which left four several lines off
  at `v3.1.2` — the tag in `tests/vendor/radiant_core/MANIFEST.json`: `init.cpp:1965`→`1995`,
  `feerate.cpp:51`→`95`, `miner.cpp:380`→`404`, `validation.cpp:856`→`866` (plus
  `validation.cpp:770`→`774` and `:778`→`779`, and `chainparams.cpp`'s genesis asserts in
  `network/registry.py`). **Every underlying fact held at both revisions — only the line
  numbers moved.** `tests/vendor/radiant_core/README.md` now states that the pin is the
  anchor for citations repo-wide, and a test fails if a stale number reappears.
- **`pyrxd regtest` now starts its node at Radiant mainnet's relay floor.**
  `-minrelaytxfee=0.10` and `-fallbackfee=0.10`, instead of leaving `radiantd -regtest`
  at its default `0.01` — a tenth of what mainnet enforces. Every pyrxd builder sizes
  fees at 0.10 RXD/kB, so a devnet at 0.01 accepts a transaction one or two bytes short
  of its own rate and cannot tell a developer that what they just built would be refused
  on mainnet. A local chain that says yes to what mainnet says no to is worse than no
  local chain. `-fallbackfee` moves with it because the node's own wallet uses it when it
  has no fee estimates — which on a fresh regtest chain is always — and `pyrxd regtest
  fund` goes through `sendtoaddress`; left at `0.001` the wallet would build transactions
  below the floor it is enforcing. Verified end to end: `regtest up` → the Tier-1
  quickstart mints and confirms a Glyph → `regtest fund` → `regtest info` → `regtest
  down`.

### Tests

- **Sixteen golden-vector tests had skipped on every clean checkout since they were
  written — including CI — and one of the clusters was the only cover for a fail-closed
  broadcast guard.** They read
  `docs/brainstorms/gravity-ref-spike/.live_swap_{nft,ft}.json`, which `.gitignore:208`
  excludes and must keep excluding: it holds six live mainnet WIFs and an HTLC preimage.
  So CI was green on tests that had never run anywhere but one developer's machine, and
  `pyproject.toml` ships `tests` in the sdist, handing downstream packagers the same
  silent skip.

  The consequence was measured, not assumed. Widening `MempoolSpaceBroadcaster`'s
  idempotency match (`network/bitcoin.py`) from its explicit phrase list to a bare
  `"already"` — so that *"inputs already spent by another transaction"*, meaning a
  counterparty front-ran the HTLC output, reads as a **successful** broadcast and returns
  a locally-derived txid for a transaction that never entered a mempool — passed the
  entire 8456-test clean suite with zero failures.

  Fixed by committing a **sanitized** vector, `tests/fixtures/mainnet_btc_segwit_tx.json`:
  one real Bitcoin mainnet segwit transaction and its canonical txid, public on-chain data,
  built by copying exactly two whitelisted fields. It uses the swap's **funding**
  transaction rather than its claim, because an HTLC claim reveals the preimage in its
  witness. The eight mempool-adapter tests now load it directly — a missing file is a hard
  error, not a skip — and the widened-match mutation now fails
  `test_broadcast_already_spent_conflict_is_fail_closed`.

- **A CI guard that fails the build on an undeclared skip** (`tests/conftest.py` +
  `tests/expected_skips.py`). A skip reports as green, so a test that quietly stops running
  is indistinguishable from one that passes — the same reporting blind spot as the `"_int_"`
  collection hook that silently deselected 55 offline unit tests. Deliberate skips still
  pass: each is declared with a reason, and entries may be scoped by node id so an
  allowlisted reason arising in a *new* test is still reported. Proven by running the guard
  against the pre-fix tree, where it names all eight silent skips and exits non-zero while
  pytest itself reports "44 passed, 8 skipped".

- **Tests for six guards that were present and correct in shipped code with nothing able to
  detect their removal.** All six were confirmed by planting the defect first: with every
  one of them disabled simultaneously, the suite returned 8456 passed / 0 failures,
  identical to the untouched baseline. Each is now killed by a named test.
  - `accept_offer`'s advertised-vs-signed receive-terms reconciliation. A maker who signs
    a 9,000-photon demand while advertising 600 has a perfectly valid signature, so this
    comparison is the only thing binding advertised price to signed price on the direct
    `pyrxd.swap.accept_offer` path third-party integrators drive over their own transport.
  - The offer sighash pin against 0xC2 (`NONE|ANYONECANPAY|FORKID` verifies both before and
    after completion while committing to no outputs). See *Changed* below — the rule was
    spelled three times and the test that named 0xC2 exercised the copy that was not
    load-bearing.
  - The maker pubkey → prevout-PKH binding. An impostor's signature *validates*; only this
    binding distinguishes an owner from a stranger.
  - The agent signer's over-spend guard — the sole conservation check on the signing path.
    Reachable from a value-inflating ElectrumX server, not just local malware. The test also
    asserts the operator is never asked to confirm a money-creating spend.
  - The claim executor's network-consistency guard, which was **structurally unreachable**:
    the test double defined no `network` attribute, so `getattr(leg, "network", None)` was
    `None` in all 38 leg resolutions and the comparison never evaluated. The double now
    carries a network matching its executor.
  - The BIP39 wordlist, whose only integrity check was `len(words) != 2048`. Corrupting
    `english.txt[1000]` `laptop`→`lapt0p` left the suite green. Both shipped wordlists now
    have a content digest pinned over *normalized parsed words* (immune to the CRLF/LF
    checkout difference), plus the English list's structural invariants.

- **Split a test whose `match=` alternation could not tell which of two gates fired.**
  `test_tampered_receive_output_breaks_maker_signature` matched
  `"signature does not validate|receive terms do not match"` and was named for the wrong
  one — the receive-terms gate runs first, so the signature gate it claimed to test was
  never reached. It is now two tests, each asserting a single gate with no alternation.
- **Closed the duplicate-constant guard's remaining blind spot: it never looked outside
  `src/`.** The value-based scan in `test_no_duplicate_consensus_constants.py` started at
  `src` and stopped there — not by argument, just by where it was first written — so five
  hand-written `546`s sat in shipped examples and mainnet run scripts the entire time it was
  passing green. `examples/` is the code readers copy, which makes a stale literal there
  strictly worse than one in `src/`. The scan now covers `src`, `scripts` and `examples`;
  `tests/` stays excluded on the existing measured grounds (19 legitimate `500_000_000`
  photon amounts, plus boundary vectors like `2_100_000_000_000_001`), and remains covered by
  the name-based check instead — the two guards keep different blind spots on purpose.

- **Four new detectors for rules that are DERIVED somewhere and were retyped anyway**, each
  narrow by construction: a blanket ban on the underlying number would be unsatisfiable and
  allow-listed away within a release, so each keys on the value *and* the role the site puts
  it in. `respelled_relay_floor` fires only where the number is playing the part of a fee rate
  (a binding, parameter default or dict entry whose name says `fee_rate`);
  `restated_eth_finalization_floor` only on floor-shaped names, covering both spellings the
  real duplicate used — a guard keyed on only `_FLOOR_S` would have missed
  `_MIN_ETH_FINALIZATION_WINDOW_S`, the same mistake `_GUARDED_NAMES` made with
  `LOCKTIME_HEIGHT_THRESHOLD`. Plus `respelled_non_final_sequence` and
  `respelled_money_supply_cap`, and `SEQUENCE_LOCKTIME_ENABLED` added to `_GUARDED_NAMES`.

  **Every one was proved by planting the duplicate back into the real tree and watching the
  guard go red** — not only against throwaway source strings — because this repo has shipped a
  guard that could not catch the bug it was written for. `respelled_relay_floor` did not need a
  planted proof to earn its place: on first run it found two more live copies
  (`FEE_RATE_PH_PER_BYTE` in two examples) that the manual sweep had missed. The ETH floor
  additionally carries an identity check (`is`, not `==`) that catches a third spelling the
  name-based detector cannot see — `2 * 32 * 12` is a `BinOp`, not a literal — and the premise
  that makes it non-vacuous, that a separately compiled `768` is a distinct object, is itself
  asserted rather than assumed. 20 new planted-duplicate proofs and 14 legitimate-shape cases
  pinning the coincidental matches as *not* flagged.

  The detectors were additionally swept against their own edge cases — `**`-unpacked dicts
  (whose keys are `None`), position-only and keyword-only defaults, attribute targets,
  lambdas, augmented and chained assignment, annotation-without-value — plus every `.py` in
  the tree, because a guard that *raises* on valid source is worse than one that misses: it
  takes the suite down and gets deleted. That sweep found the one spelling that slipped past,
  the walrus (`if (fee_rate := 10_000) > 0:`), which binds the rule exactly as an assignment
  does. Now covered, with its own planted proof.

- **Extended `test_no_duplicate_consensus_constants.py` to the primitives consolidated
  above, and proved every new detector by planting the duplicate it exists to catch.** The
  previous version of this guard could not catch the very bug it was written for while
  certifying a clean tree, so a detector that has not been *shown* to fire is treated as not
  working. Five new detectors — hand-spelled ref-operand widths, `sha256(sha256(...))` in
  any spelling, `hash256`/`hash160` re-definitions, the CompactSize prefix dispatch, and the
  base58 alphabet — each with planted proofs drawn from the copies that actually existed
  here (12 in total), plus 11 legitimate-shape cases asserting they do not false-positive.
  `test_every_new_detector_has_at_least_one_planted_proof` fails if a sixth detector is
  added without one.

  Two of the detectors found real duplicates the manual sweep had missed while being
  written: two further CompactSize readers in `btc_wallet/taproot.py` (bringing that
  module's total to four), and a third base58 encoder in `btc_wallet/keys.py`.

  Exceptions are narrow and reasoned rather than blanket file allowlists: a `#
  not-a-ref-width:` comment exempts one line (used once, for a byte offset that happens to
  equal 36), and `_PRIMITIVE_EXEMPTIONS` records the PoW grind loops with the reason.
  `test_every_exemption_names_a_file_that_exists` stops an exemption outliving its file, and
  `test_the_owning_module_still_implements_it` stops a detector going vacuous if the
  canonical implementation is renamed.

- **`test_script_consensus.py`** — `get_script_op` / `has_valid_ops` against the vendored
  Radiant Core source, including a differential requiring the production Glyph walker
  (`glyph.script.iter_input_refs`) and the transcribed consensus walk to agree on a corpus
  that includes a ref operand carrying `76a914…` (opcode-shaped) bytes and an operand-less
  `0xd4` adjacent to a real ref.

- **`test_compactsize.py`** feeds one hostile encoding to every CompactSize reader in the SDK
  and requires a single verdict, so a seventh reader is a one-line addition to that list —
  or a failure.

- **`test_ref_walker_differential.py`'s reference model grew a `HasValidOps` clause**, derived
  from the oracle rather than from `pyrxd.constants`, so it stays a differential rather than
  a restatement of the code it checks. Without it the model reported the guards' new
  strictness as a disagreement.
- **`tests/test_false_consensus_premises.py` pins every corrected premise above.** Each
  behaviour change was confirmed failing beforehand against the unmodified tree: the dMint
  miner refused an 81-, 200- and 255-byte `op_return_msg` on both the V1 and V2 paths;
  `PoolTooSmallError` read "below 546 dust limit"; `Transaction.fee()`'s default model paid
  2 photons against a 2,260,000-photon requirement; the BIP32 error printed `m/44'/0'/0'`.
  Alongside the behavioural cases the file carries three drift guards that read the tree
  itself — no operational `546` outside the two modules allowed to define one, no
  "standardness limit is 80" string, and no citation pointing at a line number stale for the
  pinned Radiant Core tag.
- **The node-backed lane now runs. It used to be two files out of thirty.** CI's
  `-m integration` step ran exactly `test_htlc_regtest_e2e.py` and
  `test_soulbound_covenant_regtest.py`; the other ~28 integration modules — wallet sends,
  FT transfer and airdrop, MUT/WAVE, containers, the Gravity maker offer, cold recovery,
  RSWP v2/v3, dMint, the builder fee floors, the BTC↔RXD and ETH↔RXD legs — were one-shot
  manual and rotted accordingly:
  `test_airdrop_with_an_advisory_royalty_output_is_accepted` sat broken on `main` from
  #393 until #404 found it, because nothing ran it.

  New workflow `.github/workflows/integration.yml`, split by cost rather than by
  importance:

  - `regtest-core` — per push/PR, path-filtered so a docs-only change starts no nodes.
    The Tier-1 quickstart (moved verbatim from `ci.yml`'s `quickstart` job) plus eleven
    Radiant covenant/builder suites. **Measured 119 s of pytest** across those eleven,
    each standing up its own container.
    Measured **on the runner**: **78 passed, 2 skipped in 135 s** of pytest, **3 m 31 s**
    for the whole job including the docker build, `poetry install` and the quickstart.
    (The 2 skips are the BTC half of `test_remaining_builder_floors_regtest_e2e`, which
    runs in `nightly-btc-family` where a bitcoind exists.)
  - Nightly (and `workflow_dispatch`), as parallel jobs so the wall-clock is the slowest
    job and not their sum: RSWP (**42 s**, 11 cases), dMint's proof-of-work suites
    (V1 **80-219 s**, V2 + premine **396 s**, on a 32-core box — the covenant's ~2⁻³³
    per-nonce gate is baked into the contract, not a knob, so this is the one lane a
    4-vCPU runner is materially slower at, and its `timeout-minutes` is wide to match),
    the SPV covenant differential matrix (**9 s** for 22 cases) with its PoW pre-grind
    (cached between runs), bitcoind (**14 s**) + litecoind (**7 s**), and the cross-chain
    legs (BTC↔RXD **65 s**, ETH↔RXD **58 s**).
  - `vendor-freshness` — `scripts/refresh_radiant_core_vendor.py --check`, which had no
    scheduled owner at all despite the vendor README naming one.

  `ci.yml` keeps only the fast offline gate. Neither new job is a required check;
  `test (3.12)` and `lint` still are.

- **The shared regtest node now runs at MAINNET's relay floor, and says so.**
  `_RegtestNode` starts `radiantd` with `-minrelaytxfee=0.10` by default and asserts
  `getmempoolinfo`'s `effective_minrelaytxfee` reports it back before the fixture yields.
  A default `radiantd -regtest` advertises **0.01 RXD/kB, a tenth of mainnet**, while
  every pyrxd builder sizes fees at the mainnet floor — so on a default node a
  transaction one or two bytes short of its own rate is accepted anyway and the node
  cannot contradict the builder. That is precisely how `build_nft_transfer_tx` shipped
  under-fee'ing ~25% of NFT transfers through four releases with green regtest suites.
  Every Radiant suite sharing the fixture is now judged at the rate it ships with.

  What that surfaced, all of it in hand-rolled test constants rather than in shipped
  code: `_pay_to_spk`'s plumbing fee (1 000 000 photons against a 2 260 000 requirement
  on its own 226-byte transaction — it funds 14 suites, so every one of them failed in
  setup) now sizes itself from the node's advertised rate and re-measures the signed
  transaction; the dMint commit/reveal values were too small to pay a mainnet-floor fee
  out of and were rescaled; the Gravity maker-offer `_FEE` was below the floor for its
  own ~190-byte offer; and the two FT "inflating output" negative controls computed a
  negative change output. No production builder needed a change — they already default
  to 0.10.

  Three suites deliberately stay at the legacy 0.01 floor — `test_rswp_regtest_e2e.py`,
  `test_xchain_swap_regtest_e2e.py` and `test_xchain_eth_swap_regtest_e2e.py` — because
  what they prove is orderbook, covenant and cross-chain-sequencing *semantics*, and
  their carriers are sized around their own fee constants (one case asserts a remainder
  on chain against `8_000_000 - _FEE`). Each now passes `-minrelaytxfee=0.01`
  **explicitly** and asserts `getmempoolinfo` reports it back, so the rate their fees
  assume can no longer silently desync from the rate the node enforces. Every Radiant
  node the test tree starts therefore declares its floor and verifies it; none inherits
  one. The fee floors of those same builders are proven at the mainnet floor in
  `test_fee_floor_boundary_regtest_e2e.py` and
  `test_remaining_builder_floors_regtest_e2e.py`.

- **The first thing the lane caught: a 2.1%-per-run flake in
  `test_fee_floor_boundary_regtest_e2e.py`.** `_covenant_boundary` searches for a build
  that lands exactly on its own relay floor, and gave up after 12 tries with "no build
  landed exactly on its own relay floor". It failed on this lane's very first CI run —
  broken since #414 added it, invisible because the suite had never run in CI.

  Measured offline over 400 draws: a single draw settles **31.5%** of the time (40%
  oscillate on the fee↔size fixed point — the fee is part of the signed output value, so
  changing it re-signs the input and can move the DER length between 71 and 72 bytes;
  29% land the one-photon-under build on a different size). 12 tries therefore fail
  `0.685**12` = **1.1% per test, 2.1% per run of the file**. Each try also rebuilt the
  whole covenant — two chain operations — so the expensive part was the part that did
  not help.

  Fixed the way #413 fixed `_fee_at_exactly`: find a **size-neutral** redraw of the DER
  length. A refund PKH is 20 bytes at every value, so it cannot change the transaction's
  size, but it does change the sighash. The covenant is now drawn once and up to 40 fresh
  refund PKHs are tried against it, at zero chain cost. Re-measured over 300 covenants:
  **0 failures, median 2 redraws, worst case 20.**

- **`build_finalize_tx`'s fee guard is now proved at a node, with a real SPV proof
  (S-4).** It was offline-covered only, for a structural reason: the spend has to satisfy
  the MakerClaimed covenant's committed `btcChainAnchor`, and a faked proof is refused at
  the script level — a verdict that says nothing about the fee. A genuine proof *is*
  constructible on regtest, and `test_spv_covenant_differential_regtest.py` already
  grinds one that S-1 shows the deployed covenant accepts, so the new case reuses it:
  exactly at the node's advertised floor the builder returns the transaction and the node
  accepts it; one photon under, the builder raises `InsufficientFundsError` and the
  transaction forced past the guard is refused by the node for `66: min relay fee not
  met`. Measured: **11 950 bytes, floor 119 500 000 photons.** This is by far the largest
  transaction the module builds — the 12 header slots, the 20-level branch, the whole BTC
  payment tx and the unrolled covenant redeem script all go into one scriptSig — so its
  floor is an order of magnitude above a claim's, and with neither RBF nor CPFP an
  under-fee'd finalize cannot be bumped while the Taker's BTC is already spent. The
  suite's own `_FEE_SATS` was 30 000 000, sized for a node relaying at a tenth of the
  rate: a quarter of what the transaction actually needs.

- **`tests/test_wallet_send_regtest_e2e.py`'s fee boundary control, confirmed on a node.**
  #413 made `_fee_at_exactly` deterministic offline (nLockTime redraws the DER length
  instead of hoping the size fixed point converges) and flagged that a regtest run was
  still owed. Run: the whole module 17 passed, and the boundary control on its own
  **20 times out of 20 on fresh keys**, with both DER outcomes represented (191 bytes 5
  times, 192 bytes 15) — so the node saw both branches of the oscillation that used to
  make this control fail ~44% of the time. The node's verdict each time:
  `66: min relay fee not met` at one photon under, accepted at the floor. And now at the
  mainnet rate rather than a tenth of it, since the node moved. Its `_relay_floor` also
  stopped reading `getnetworkinfo`'s `relayfee` and reads `getmempoolinfo`'s
  `effective_minrelaytxfee`, the field `AcceptToMemoryPool` actually applies; the two
  agree on this node, which is exactly why the wrong one could sit there unnoticed.

- **The vendored Radiant-Core consensus sources have a staleness owner.**
  `tests/vendor/radiant_core/` is sha256-pinned and `refresh_radiant_core_vendor.py
  --check` worked, but nothing anywhere ran it — the vendor README referred to a
  scheduled job that did not exist. It is now the `vendor-freshness` job (nightly +
  `workflow_dispatch`) and `task check-vendor` by hand; deliberately not a pytest test,
  because it needs github.com and a test that skips or reddens when GitHub is
  unreachable is worse than none.

  `--check` also gained a second comparison. The manifest pins the tag the *source* came
  from (`v3.1.2`) while `pyrxd.devnet.DEFAULT_RADIANT_VERSION` pins the release the
  regtest image's *binary* is built from (`v3.1.1`), and the digest proves only that the
  vendored bytes are self-consistent — not that they describe the interpreter the lane
  runs. Measured: `script.h` (`3de78962…`) and `script.cpp` (`759ab524…`) are
  byte-identical at both tags, so today's gap is immaterial and the opcode/ref oracle
  does describe the node under test. `--check` now verifies that rather than assuming it,
  and fails if a future image bump lands on a release whose consensus sources differ.

- **`tests/test_regtest_relay_floor_declarations.py` — the docs and the code disagreed about
  which suites run below the relay floor, and the code was right.** It parses every module in
  `tests/` and resolves both spellings of a declared floor (the `-minrelaytxfee={CONST}`
  f-string and the `min_relay_rxd_per_kb=` keyword on the shared fixture, following the
  constant across modules — the ETH suite imports its floor from the BTC one), then asserts
  the set running below mainnet's 0.10 RXD/kB is exactly the three that are meant to. It also
  asserts CONTRIBUTING.md names all three. Confirmed to fail on the pre-fix text: 3 of its 5
  cases go red, including the one pinning the specific wrong sentence.

### Fixed

- **`examples/gravity_swap_demo.py` could not run at all.** `GravityOffer` gained a required
  `expected_code_hash_hex` field and the example was never updated, so it died at
  construction — `TypeError: missing 1 required positional argument` — a shipped example that
  raises on the front door. It now derives the value with the same helper the production
  builder uses (`gravity.codehash.compute_p2sh_code_hash`) rather than hand-typing a hash that
  must match the claimed redeem script. Verified end to end: the default `DRY_RUN=1` path now
  runs to completion (exit 0), building the claim and BTC payment transactions offline and
  stopping with an explicit message at the two steps that genuinely need live BTC block data.
  The other twelve examples were checked at import and, for the four the README labels "no
  network", run to completion; the mainnet-default ones stop on a clear "set `<WIF>`" message
  before opening any connection.

### Documented

- ~~**`rswp.build_advert_tx` and `prepare_offered_utxo` have no relay-floor guard on purpose,
  and now say so.**~~ **Reversed in the same Unreleased cycle — both are now gated** (see
  Security, above). The note argued that "an advert that does not relay is an order that never
  appears", failing loudly at broadcast. The severity ordering it drew against `build_cancel_tx`
  still holds; the conclusion did not. The failure is only loud if a node is reached, and both
  functions return a **signed transaction and a txid** to public SDK surface with no
  relay-floor check anywhere in `pyrxd.network`. The residual the note itself recorded — the
  caller's own funding UTXO held until mempool expiry on a node relaying below the reference
  floor — is the cost, and it does not need an asset at risk to be worth one `if`.
- **`credential_ref` was advertised as a "consensus-anchored" gate; it is not.**
  `docs/concepts/covenant-building-blocks.md` claimed composing the soulbound-credential block
  into a swap gives it a consensus-anchored "only credentialed counterparties" gate, directly
  contradicting this changelog's own earlier correction and the wire-format doc. The
  *credential* is consensus-enforced — that is what makes the owner immutable — but the *gate*
  is not: `credential_ref` never enters the HTLC covenant bytecode (a conformance vector asserts
  its absence), so nothing on-chain refuses a claim by an uncredentialed party. What enforces it
  is both coordinators declining to proceed, which is now what the page says.

- **`verify_credential_binding` said "Call this BEFORE locking the asset" and had zero callers.**
  It compares a credential owner against a raw 20-byte pkh, while a swap pins a 32-byte
  `holder_hash(owner, variant, genesis_ref)` — so it is not, and was never, the swap gate its
  docstring advertised. A maker-shaped API with no callers is what let the asymmetry above hide
  in plain sight. Kept (it is a valid non-swap helper) with the false direction removed and a
  pointer to the coordinator's single spelling of the swap rule.

- **`rswp.build_advert_tx` and `prepare_offered_utxo` have no relay-floor guard on purpose,
  and now say so.** They were skipped by the sweep that guarded `build_cancel_tx`, and the
  gap read as an oversight. It is not, and the asymmetry is the point: an advert that does not
  relay is *an order that never appears*, failing loudly at broadcast with nothing reported as
  having succeeded — whereas an unrelayable cancel hands the caller a txid and tells them the
  order is revoked while every copy of the signed advertisement stays fillable. Neither
  builder can put an asset at risk (the advert spends plain RXD only, never the offered UTXO;
  `prepare_offered_utxo` is a self-send). The residual is recorded too: on a node relaying
  below the reference floor, the caller's own funding UTXO can be held until mempool expiry.

- **`MAX_OPS_PER_SCRIPT` / `MAX_STACK_SIZE` were already recorded as deliberately unconsumed**
  — verified, not changed. `constants.py` carries a "NO CONSUMER IN PYRXD, DELIBERATELY" note
  and `script/consensus.py` repeats it. No edit was needed.

- **CONTRIBUTING.md said one regtest suite lowers the relay floor; three do.** It named
  `test_rswp_regtest_e2e.py` as "the one place that does" while `test_xchain_swap_regtest_e2e.py`
  and `test_xchain_eth_swap_regtest_e2e.py` also pass `-minrelaytxfee=0.01`. Determined from
  the test sources, not from the CHANGELOG. It also described the mechanism as the shared
  fixture's `min_relay_rxd_per_kb`, which is only how one of the three does it — the other two
  pass the flag to their own containers. Now pinned by a test.

- **`test_xchain_eth_glyph_real_rxindexer_e2e.py` is operator-run, by decision.** It is the
  only integration module in no CI job. Standing it up would mean building an external
  project (RXinDexer) from an unpinned branch on every run — this repo neither builds nor
  pins that image — and a job that *skips* when the stack is absent is the silently-green
  failure mode the integration lane exists to remove. CONTRIBUTING.md now says what it
  uniquely proves (a real mint indexed by a real indexer, and `RxinDexerRefAdapter` against
  RXinDexer's real field names — the seam a `FakeIndexer` once hid a live bug behind), gives
  the exact command, and names the trigger to run it: any change to the REF gate, the adapter,
  `network/rxindexer.py`, or the Glyph mint path.

- **Four PRs' entries were filed under a release that predates them.** #416, #417, #418 and
  #419 all merged after the `v0.16.0` tag, but the conflict resolutions that followed the
  release cut merged their prose into the renamed `[0.16.0]` section, leaving `[Unreleased]`
  empty. The published CHANGELOG therefore credited 0.16.0 with work it did not contain.
  Attributed from `git log -p v0.16.0..HEAD -- CHANGELOG.md` against the `git show
  v0.16.0:CHANGELOG.md` snapshot rather than by reading the prose: the delta is exactly three
  inserted blocks (462 lines, now moved here) plus four in-place corrections to shipped
  0.16.0 text — corrected Radiant Core line citations and a case-count clarification. Those
  four stay in `[0.16.0]`: they fix erroneous statements *about* work that genuinely shipped
  there, and a changelog that knowingly states a wrong line number is worse than one that
  differs from the published artifact. The section is otherwise byte-identical to the tag.
  The hand-written GitHub Release notes for v0.16.0 are a separate artifact and were not
  touched.

## [0.16.0] — 2026-08-11

A security release. Most of it was found by asking a different question.

Nine transaction builders had never been put in front of a node — every test that covered them
was offline. Putting them there found defects in five, including two that had shipped for
several releases: **`glyph transfer-ft` could send the sender's entire balance**, and **every
MUT and WAVE reveal was rejected by consensus**, so no WAVE name could ever be registered.
Fixing the second exposed a defect in the core signing path — the BIP143 `hashOutputHashes`
walker desynchronised on `OP_REQUIREINPUTREF`, producing an invalid signature on *every* input
of a transaction paying to such a script.

**Fees are the other half.** Radiant has neither RBF nor CPFP, so a transaction built below
the relay floor cannot be repaired — it holds its inputs until the 8-hour mempool expiry. Ten
builders accepted a fee on trust, and four more sized their fee from a *trial* signature and
never re-measured the final one, so roughly a quarter of plain sends and NFT transfers were
built below the floor. `pyrxd.fee_sizing` is now the single answer to "what fee must this
transaction pay", and every builder binds to it.

Hostile server responses now fail closed. Several guards read a field through Python
truthiness, so a present-but-falsy value inverted their meaning: the watchtower could read an
already-claimed HTLC as unclaimed and silently suppress its page, and a forged confirmation
depth passed the gate before SPV finalize.

**The most uncomfortable findings were about the tests, not the code.** A differential test
whose purpose was catching sighash bugs carried the same wrong opcode set as the bug it
guarded, and certified it as correct. A `conftest` marker silently excluded 26 of 55 security
tests from every CI run, via a substring that never once matched what it was written for. Six
guards could not detect the defect they existed to prevent. Those are fixed, and each fix was
proved by planting the defect and watching the test go red.

Consensus rules pyrxd re-implements are now pinned to Radiant Core source that is vendored,
digest-checked, and *parsed* rather than transcribed — the ref-opcode family, the operand
widths, and the script walkers.

### Upgrade notes

- **Fee floors are enforced, not advisory.** Builders that previously accepted any `fee` /
  `fee_rate` now refuse one below Radiant's relay floor. If you were passing a low fee, you
  were building transactions the network would not relay; they now raise instead. Legitimate
  sub-floor cases (a lower-floor node, a trial sizing pass) take an explicit opt-out.
- **`DeadlineFeePolicy.protocol_floor_per_kb` now defaults to the effective relay rate**
  (10,000,000/kB), not the legacy 1,000,000. Pass `allow_below_protocol_floor=True` if you
  genuinely target a lower-floor node.
- **`GlyphBuilder.build_nft_transfer_tx` and the RSWP v3 covenant builders validate their fee
  rate up front**, so a bad rate fails at the call rather than on broadcast.
- A malformed WIF, xprv or signature no longer appears in an exception message. If you were
  parsing error text to recover the offending value, it is gone deliberately.

### Security

- **`Reader.read_var_int_num` accepted non-canonical CompactSize, under `Transaction`
  deserialization.** `spv/proof.py` and `spv/witness.py` have rejected overlong encodings
  since audit F-15, citing that Bitcoin rejects them at deserialization; this third copy —
  the one every hostile-bytes transaction parse goes through — did not. A transaction a node
  refuses therefore parsed cleanly here, and the round trip was not a round trip: an 87-byte
  blob whose input count was written `fd 01 00` came back from
  `Transaction.from_hex(blob).serialize()` as 85 *different* bytes, with `txid()` reporting
  the id of a transaction those bytes do not hash to. Anything binding a txid to bytes it was
  handed was comparing against a value the bytes cannot produce. Truncation was silently
  accepted too — `int.from_bytes` zero-extended a short read, so `fd 01` decoded as 1. Both
  now raise `ValidationError`, matching the SPV readers exactly; end-of-input still returns
  `None`, the contract `Transaction.from_reader` and `from_beef` test with.
  `gravity/swap_order.parse_price_terms` maps the new refusal back to its documented "not
  clean MultiTxOutV1" `None`, preserving `parse_price_terms_lenient`'s never-raises contract
  (caught by the existing parser fuzz test).

- **`GlyphBuilder.build_nft_transfer_tx` under-fee'd roughly a quarter of NFT transfers,
  below the mainnet relay floor.** It sized the fee from the **trial** signing pass
  (`fee = size * fee_rate`, `glyph/builder.py`), with no per-input signature headroom, no
  re-measurement of the final transaction, and no floor check on `fee_rate` — byte for byte
  the defect already fixed in `wallet.py` / `hd/wallet.py`. The two passes sign different
  messages, so their DER signatures differ in length (69/70/71 bytes); whenever the final one
  came out longer, the transaction paid for fewer bytes than it contained. Measured over
  **3000 builds on fresh keys at the default rate: 746 (24.9%) short by 1-2 bytes; 0/3000
  after the fix.** Signing is deterministic (RFC 6979), so an affected transfer is short on
  *every* retry — it is a property of that NFT and that recipient, not a flake. The default
  rate *is* the mainnet floor, and Radiant has neither RBF nor CPFP, so such a transfer
  cannot be bumped and holds the NFT's own UTXO until mempool expiry, 8 hours later.

  Proven on a regtest node started at `-minrelaytxfee=0.10` — **the mainnet floor**, which is
  also the rate the builder defaults to. Before the fix, 2 of 12 real singleton transfers were
  refused there with `66: min relay fee not met`; with the headroom removed, 7 of 30. The
  existing NFT regtest coverage could not see this because a default regtest node advertises
  a tenth of the built rate, where a 1-2 byte shortfall is structurally invisible; and
  `tests/test_glyph_transfer.py` built one transaction from one hard-coded key, which lands
  safe permanently. The fee now uses `fee_sizing.trial_size_with_slack` +
  `required_fee`, the final signed transaction is re-measured with
  `assert_pays_for_its_size`, and `fee_rate` is refused below the relay floor. New
  corpus in `tests/test_swap_and_nft_fee_floors.py` (many fresh keys, plus a differential
  that removes the headroom and requires the builds to start failing) and
  `tests/test_fee_floor_boundary_regtest_e2e.py` (the node, at the mainnet floor).

- **The RSWP v3 covenant builders and `swap.partial.accept_offer` took `fee` on trust.**
  `prepare_covenant_offer`, `take_covenant_order`, `build_covenant_refund_tx`,
  `build_covenant_cancel_tx` and `accept_offer` validated only `fee >= 0` while being
  exported public API; the only thing between an SDK consumer and an unrelayable transaction
  was the CLI's own `_assert_relayable`, which a library caller never runs.
  `examples/rswp_orderbook_demo.py` passed `fee=300` for a ~457-byte transaction whose floor
  is 4,570,000 photons. Each now runs the same post-signing `assert_fee_covers` gate that
  #411 put on the v2 sibling `rswp.build_cancel_tx`, for the same reason and higher stakes:
  **cancel is the only hard revocation**, so an unrelayable one leaves the reservation
  takeable at the advertised price while the caller has been handed a txid and told it was
  revoked. The size is measured **after** `_append_selector`, because the branch selector is
  scriptSig data and Radiant charges its floor against `GetTotalSize()`. All five (and
  `take_rswp_order`) accept `fee_policy=` for a node that relays lower; the CLI passes its
  existing `_SIZING_TRIAL_POLICY` on the deliberately sub-floor sizing passes. Boundary
  proven at a node for cancel and refund: one photon under → `66: min relay fee not met`,
  exactly at the floor → accepted.

- **`DeadlineFeePolicy.protocol_floor_per_kb` defaulted to the LEGACY relay rate**
  (`RADIANT_MIN_RELAY_PHOTONS_PER_KB`, 1_000_000) rather than the effective one
  (10_000_000) that `AcceptToMemoryPool` enforces, making the guard 10x too low to catch
  anything real: `DeadlineFeePolicy(relay_fee_per_kb=1_000_000)` was accepted with no opt-out
  and computed `min_relay_fee(226) == 226_000` against a mainnet requirement of 2_260_000.
  The trap was well built — `getmempoolinfo` reports **both** `minrelaytxfee` (0.01) and
  `effective_minrelaytxfee` (0.10), so an operator wiring up the obvious field name landed
  exactly on the accepted-but-10x-under value. The bound is now the effective rate;
  `allow_below_protocol_floor=True` remains for regtest and chains that genuinely relay
  lower, and the four fixtures that were encoding the legacy rate now say so explicitly.

- **`fee_sizing.required_fee`'s docstring claimed a guarantee the code does not provide.**
  It said "Binds BOTH floors"; its `max(size * rate, protocol_floor)` cannot bind at the
  current constants, because the floor is exactly `size * 10_000` and the branch is only
  reached when `rate >= 10_000` — verified as **0 differences from `size * rate` over 200,000
  random (size, rate) pairs**, and over an exhaustive sweep near the floor. `RxdWallet` and
  `HdWallet` relied on it while validating `fee_rate` only as `> 0`, so
  `RxdWallet(pk, url, fee_rate=1)` passed every guard on the send path and returned a
  transaction paying 1/10_000 of the mainnet floor — correctly, at the rate it was asked for.
  The docstring now states what the function actually binds and names the hole; both wallets
  gate the RATE at their entry point through the new shared
  `fee_sizing.assert_fee_rate_clears_relay_floor` (which `glyph.ft._check_fee_rate` and the
  NFT transfer builder also use, so there is one implementation), with an explicit
  `allow_below_relay_floor=` opt-out for regtest. `glyph/builder.py`'s hardcoded
  `MIN_FEE_RATE = 10_000` literal is now derived from the same constant.

- **The watchtower's claim detection read `spent` through Python truthiness, so an
  already-claimed BTC HTLC could read as unclaimed.** `mempool_space_outspend` used
  `bool(data.get("spent"))` — the same defect as the fixed `bool(spend.get("spent", True))`
  one layer down in `network/bitcoin.py`, pointing the other way. `{"spent": null}` (what a
  broken or hostile Esplora-shaped server emits for "no data"), `{}`, `{"spent": 0}` and
  `{"spent": ""}` all read as NOT SPENT. The multi-source fan-out could not rescue it: a
  not-spent answer is a **successful** read, not an exception, so it never reached
  `OutspendBtcClaimSource.claim_status`'s "every source failed" fail-closed branch. The
  consequence is that the maker's on-chain claim goes undetected and `PAGE_CLAIM` is
  silently suppressed — which that module's own docstring names as the forbidden failure for
  an alert-only tower — and `swap_recovery`'s `read_btc_counter_leg` reports `state=LOCKED`,
  "the counterparty has not claimed", to an operator mid-incident. `spent` must now be a real
  JSON boolean; a source that cannot supply one fails and drops out of the fan-out, so a
  tower blind across every source pages instead of reporting "not claimed". The spender txid
  is now charset-checked as well as length-checked, because it is interpolated unquoted into
  `/api/tx/{txid}/hex`.

- **`BitcoinCoreRpcSource.get_raw_tx` accepted a forged confirmation depth.** `confs <
  min_confirmations` ran on a completely unvalidated field: `{"confirmations": Infinity}`
  compared `False` and the transaction passed the depth gate outright, and
  `{"confirmations": null}` or `"12"` raised a bare `TypeError` from the comparison. This is
  the confirmation gate `gravity/trade.py` uses before SPV finalize.

- **`NodeRpcSource.is_unspent` read a bare `{}` as LIVE.** It was `isinstance(out, dict)`;
  a real `gettxout` result always describes the output it claims exists, so a non-empty
  `scriptPubKey.hex` and a `value` are now required — matching
  `BitcoinCoreFundingReader.read_confirmed_unspent_output`, which has always required both.
  This is the RSWP orderbook's `fillable` gate.

- **`OverflowError` was absent from every fail-closed `except` tuple in the network layer.**
  `json.loads` accepts the non-standard `Infinity` / `-Infinity` / `NaN` literals, and
  `int(float("inf"))` raises `OverflowError`, which is not a `NetworkError` — so a single
  hostile or broken response escaped as a bare traceback *past* the `except NetworkError`
  that exists to contain it, on Esplora `block_height` / merkle `pos` / address-UTXO amounts,
  ElectrumX balances / UTXOs / history / tip height / merkle, the Bitcoin Core funding
  reader's depth, and the Radiant covenant leg's own depth read. `_btc_to_sats` was worse
  still: `Decimal("twelve")` raises `decimal.InvalidOperation`, an `ArithmeticError` that no
  caller catches, straight out of the maker's counter-funding gate.

  The guard that already existed for this (`network/bitcoin._finite_int`, applied at exactly
  three call sites) now lives in `pyrxd.network._guards` as `finite_int` / `nonneg_int` /
  `require_bool` / `hex_str` / `merkle_branch` and is applied across both modules, so there
  is one implementation rather than a second, subtly different copy — the shape that let two
  independent base58 decoders each grow the same key-echo bug. Refusals raise `ValueError`
  so every existing fail-closed tuple catches them unchanged. Alongside the non-finite guard
  these also refuse `bool` (`int(True) == 1`), non-integral floats (`int(1234.99)` silently
  truncates someone else's amount), stringly-typed numbers, and negative amounts, indices
  and depths.

- **Responses are now bound to the request they answer.** `get_tx_output_script_type` never
  called `_assert_tx_identity` — which exists in the same module and guards the funding
  reads — so a malicious or MITM'd source could answer `/tx/{txid}` with *another*
  transaction's outputs. `ElectrumXClient.get_transaction` never re-derived the txid from the
  bytes it was handed, and while `swap.resolve.fetch_transaction` and `failover._holds_tx`
  each did their own check, `glyph/scanner.py` did not — so a hostile server could choose the
  transaction whose Glyph metadata got parsed. `get_transaction_merkle` ignored the height it
  asked about, letting the server pick which block it proved inclusion in. A negative output
  index also silently *wrapped* (`vout[-1]` is the last output), reporting the script type of
  a different output than the one named.

- **`Xkey.__str__` serialised an xprv.** `Xprv` overrides it, but the base class is exported
  and constructible, so `str(Xkey(xprv))` printed all 111 characters — master private key and
  chain code, i.e. the whole wallet. The base class now redacts; `Xpub` opts back in, having
  already proved in `__init__` that its payload carries a SEC1 public-key prefix, and
  `serialize()` is the explicit way to get the string.

- **`deserialize_ecdsa_der` echoed the signature** (`ValueError(f"invalid DER encoded
  {signature.hex()}")`) on its catch-all branch. A signature is key material: `r` and `s`
  produced with a reused or leaked nonce `k` — what the R-puzzle path in
  `PrivateKey._sign_custom_k` yields — plus the message hash recover the private key. It was
  a bare `ValueError`, so `security.errors.redact` never ran on it and `cli/main.py`'s
  catch-all prints `cause: {exc}` to stderr. The branch is not reachable with a plain `bytes`
  argument, so this was latent; the function is exported public API with no in-`src` callers.
  `to_bytes(..., enc="hex")` likewise let CPython's `invalid literal for int() with base 16:
  'XY'` through, two characters of a possibly-private key.

- **`redact` never redacted a non-ASCII BIP-39 mnemonic.** Its heuristic required
  `t.isascii()`, which exempted every non-Latin wordlist the SDK ships and supports —
  `chinese_simplified` is a first-class `lang=` option of `mnemonic_from_entropy`. The
  case test is now "contains no uppercase", which keeps the BIP-39 lowercase convention for
  Latin wordlists while admitting caseless scripts. `redact`'s docstring now also states its
  real limitation: it matches a value as a **whole**, so `redact(f"bad wif {wif}")` does
  nothing, and per-token redaction is not the fix (most English words over 8 characters are
  valid base58, and it would swallow the public txids that `ConfirmationTimeoutError`
  deliberately keeps).

- **The remaining six builders now refuse a fee below the relay floor.** #407 guarded
  `build_maker_offer_tx` and `build_payment_tx` and flagged the rest; this closes them:
  `taproot.build_claim_tx` and `taproot.build_refund_tx` (Bitcoin),
  `rswp.orders.build_cancel_tx`, and `gravity.transactions`'s `build_claim_tx`,
  `build_cancel_tx`, `build_finalize_tx` and `build_forfeit_tx` (Radiant). Each accepted
  any non-negative fee and returned a fully-populated result — plausible `txid`, plausible
  accounting — for a transaction no node will relay.

  **The RSWP cancel is the fund-safety one.** On the v2 orderbook a cancel is the *only*
  hard revocation: the `0xC3` advertisement signature stays valid until the offered UTXO is
  spent. An unrelayable cancel cannot be replaced (no RBF) or bumped (no CPFP), so the
  order stays takeable at the original price while the CLI reports success and hands back a
  txid. That is a silent fund-safety failure, not a stuck transaction. `taproot`'s
  `build_refund_tx` is the next most consequential: it is routinely **pre-signed** and
  parked for a watchtower, so nothing re-checks it between signing and the moment it is
  needed.

  Every guard is the same shared `assert_fee_covers` call, on the same measured size, with
  the per-chain rule chosen explicitly — Radiant against `tx.GetTotalSize()`, Bitcoin
  against BIP141 `vsize`. The BTC guards pass `chain_has_fee_bumping=True`, so a Bitcoin
  caller is not told Radiant's "no RBF, no CPFP, stuck 8h" story about their own chain.
  Every builder takes an optional `fee_policy`.

  Sized against the **final signed** transaction. The Radiant builders sign ECDSA/DER
  (69-71 bytes, so their sizes move run to run); the taproot ones sign BIP340 Schnorr
  (a fixed 64 bytes, so they do not) — both are measured rather than assumed, and the
  test suite pins each expectation so neither can silently become the other.

  Node-proved at the boundary in both directions, against the floor each node advertises
  rather than an assumed one. Radiant Core v3.1.1 regtest advertised
  `effective_minrelaytxfee` = **1,000,000 photons/kB** (a tenth of the mainnet reference
  rate) and Bitcoin Core 24 regtest `relayfee` = **1,000 sats/kvB**:

  | builder | size | one unit under | at the floor |
  |---|---|---|---|
  | `rswp.build_cancel_tx` | 191 B | 190,999 ph → `66: min relay fee not met` | 191,000 ph → accepted |
  | `gravity.build_claim_tx` | 283 B | 282,999 ph → `66: min relay fee not met` | 283,000 ph → accepted |
  | `gravity.build_cancel_tx` | 286 B | 285,999 ph → `66: min relay fee not met` | 286,000 ph → accepted |
  | `gravity.build_forfeit_tx` | 10,219 B | 10,218,999 ph → `66: min relay fee not met` | 10,219,000 ph → accepted |
  | `taproot.build_claim_tx` | 143 vB (323 B total) | 142 sat → `min relay fee not met` | 143 sat → accepted |
  | `taproot.build_refund_tx` | 125 vB | 124 sat → `min relay fee not met` | 125 sat → accepted |

  `gravity.build_finalize_tx` is **not** node-proved: its spend needs a real SPV proof
  satisfying the MakerClaimed covenant's committed anchor, and a faked one produces a
  script-level rejection that says nothing about the fee. Its guard is the identical shared
  call on the identical measured input, covered offline. Stated rather than implied.

  **51 fixture fee sites and 44 funding values across 8 test files described transactions
  the chain would reject** — 1,000-photon fees against transactions whose floors run from
  1,880,000 to 11,500,000, up to ~10,200x under. That is why nothing offline caught this:
  the fixtures described chain states that cannot exist. All were raised to fees that
  actually clear the measured floor; no guard was weakened to accommodate one. Two
  `examples/` scripts were doing the same thing — `gravity_swap_demo.py` used a single
  `FEE_SATS` for both chains (now split per chain, as #407 did for `gravity_live_test.py`)
  and `rswp_orderbook_demo.py` cancelled an FT order at 400 photons against a 4,240,000
  floor.

  One legitimate caller genuinely conflicts with a hard guard and is handled rather than
  forced: the swap CLI's `_build_at_measured_fee` loop **deliberately** builds sub-floor
  trial transactions to measure a size it cannot model (an advert script's real length, an
  FT output's 84 bytes), then rebuilds at the real fee. Its seed for a modelled 1-in/1-out
  shape is 2,500,000 photons while a funded FT cancel measures ~424 bytes and needs
  4,240,000, so an unconditional guard would refuse the trial pass and break `swap cancel`
  for exactly the shape that needs the loop most. The loop now passes the existing
  `allow_below_protocol_floor` escape hatch for trial builds only, and the transaction it
  actually returns is still gated by `_assert_relayable`. The watchtower's
  "decline a blob whose fee is not viable" test needs the same hatch for the same reason —
  its floor guards blobs *other* software produced, so it cannot be made redundant by a
  builder-side check.

- **`build_maker_offer_tx` and `build_payment_tx` now refuse a fee below the relay floor.**
  Both accepted any non-negative `fee_sats` and returned a fully-populated result —
  plausible `txid`, plausible accounting — for a transaction no node will relay. The
  Radiant one is **fund safety**: Radiant has neither RBF (`validation.cpp:667`/`:866`
  reject a mempool conflict outright) nor CPFP (`miner.cpp:404` selects on the
  transaction's own `GetModifiedFeeRate()`), so an under-fee'd offer cannot be replaced or
  bumped and squats on the Maker's funding UTXO until `DEFAULT_MEMPOOL_EXPIRY` (8h). The
  Bitcoin one is recoverable via RBF/CPFP and is guarded so the builder fails closed rather
  than handing back bytes that cannot go on the wire.

  Both bind to the existing `pyrxd.gravity.fee_policy.assert_fee_covers` — the same check
  `htlc_spend` and the `RadiantCovenantLeg` pre-broadcast gate already use — rather than
  restating a rate or a rounding rule. **The floor is per-chain and stays per-chain.**
  Radiant charges `ceil(size x rate / 1000)` against `tx.GetTotalSize()` at an effective
  10,000 photons/byte; Bitcoin charges against BIP141 `vsize` at 1 sat/vB. Two named
  functions now hold that difference, `radiant_relay_size` and `bitcoin_virtual_size`, so a
  caller picks a chain instead of re-deriving a formula. Measured on the same P2WPKH
  payment: 222 total bytes vs 141 vbytes, so applying Radiant's rule to the BTC path would
  over-charge by 57%.

  Sized against the **final signed** transaction, never an estimate: coincurve DER
  signatures are 69-71 bytes, so the offer transaction is 188-190 bytes single-output and
  223-224 with change (measured over 400 builds of each shape), and a pre-signing estimate
  is wrong for some fraction of builds. This is the defect `wallet.py`'s send builders still
  carry, recorded under *Known issues* below.

  Node-proved at the boundary in both directions, against the floor each node advertises
  rather than an assumed one:

  - Radiant Core v3.1.1 regtest (`getmempoolinfo.effective_minrelaytxfee` = 1,000,000
    photons/kB, a tenth of the mainnet reference rate): a 189-byte offer at 188,999 photons
    → `66: min relay fee not met`; the same shape at 189,000 → accepted.
  - Bitcoin Core 24 regtest (`getnetworkinfo.relayfee` = 1,000 sats/kvB): a 141-vbyte
    payment at 140 sats → `min relay fee not met`; the same shape at 141 → accepted.

  Both builders take a new optional `fee_policy: DeadlineFeePolicy | None` — the rate is
  node policy, not a protocol constant, and a regtest node advertises less than mainnet.
  `assert_fee_covers` gains `chain_has_fee_bumping` (default `False`, so every existing
  caller's message is byte-identical) because its "no RBF, no CPFP, stuck for 8h"
  explanation is a fact about Radiant and would be a false statement about Bitcoin.

  **`fee_sats=10_000` appeared at 25 offline call sites**, every one of them building an
  offer transaction the chain would reject — roughly 190x under the floor — and asserting it
  was fine. That is why nothing offline caught this: the fixtures described a chain state
  that cannot exist. All 25 were raised to a fee that actually clears the floor for the
  transaction being built, rather than the guard being weakened to accommodate them.
Two consensus-level defects, both found by putting builders that had never seen a node to
a Radiant Core v3.1.1 regtest one.

### Changed

- **`radiant_relay_size` and `bitcoin_virtual_size` moved to `pyrxd.fee_sizing`**, which
  #405 established as the single home for fee-sizing rules (it exists at all to break the
  `pyrxd.gravity.__init__` → `pyrxd.hd.wallet` → `pyrxd.wallet` import cycle).
  `pyrxd.gravity.fee_policy` re-exports both — *the same function objects*, not copies — so
  its public surface is unchanged and there is still exactly one definition of each.
  `WITNESS_SCALE_FACTOR` moved with them.

  This is not tidying. The per-chain "which size is the floor charged against" rule was
  reachable from `btc_wallet` only through an inside-a-function import, and a rule you can
  only reach that way is a rule that invites a second copy — which is where this repo's
  worst bugs came from (four ref walkers split two-and-two on the correct opcode set; two
  base58 implementations both leaking key material).

  `btc_wallet/payment.py` now imports the sizing rule at **module level**; the cycle it was
  dodging is only *partly* gone, and the deferred import remains for the rest. Verified,
  not assumed: `assert_fee_covers` and `DEFAULT_BITCOIN_DEADLINE_FEE_POLICY` still live in
  `pyrxd.gravity.fee_policy`, and reaching that package at module scope from `btc_wallet`
  still raises `ImportError: cannot import name 'require_audit_cleared' from partially
  initialized module`, because `pyrxd.gravity.__init__` eagerly imports
  `pyrxd.btc_wallet.htlc_leg`. Moving the *policy* half as well would close it completely
  and is a separate change.

### Fixed

- **Bitcoin's supply cap was applied to Radiant photons, which blinded a whole address and
  then evicted every healthy endpoint.** `ElectrumXClient.get_utxos` bounded `listunspent`'s
  `value` with `Satoshis`, whose cap is 2,100,000,000,000,000 — *Bitcoin's* 21,000,000 BTC.
  Radiant's `MAX_MONEY` is 21,000,000,000 RXD = 2.1e18 photons, a thousand times higher, and
  this repo already stated that number in `glyph/builder.py` and `swap/rswp/orders.py`. So a
  single UTXO above 21,000,000 RXD — 0.1% of supply, and reachable by a whale, an exchange, a
  funded covenant, or a Glyph FT whose unit count *is* its photon value — was rejected as
  invalid. Because the bound was applied inside a **list comprehension**, that one entry
  aborted the whole list: every sibling UTXO on the address vanished and the address became
  unspendable, not merely under-reported. And because it surfaced as `NetworkError`,
  `FailoverElectrumXClient._run` read it as a transport fault and `_discard`ed the endpoint —
  so the SDK closed one healthy server after another and finished with "failed on all N
  endpoints" for returning the truth. Reached from `wallet.py`, `hd/wallet.py`,
  `glyph/scanner.py`, `hd/discovery.py`, `swap/rswp/tracker.py` and `cli/swap_recovery.py`.

  Both `get_utxos` and `get_balance` (whose cap was pre-existing, and whose value is a *sum*,
  so it crosses the line sooner) now use `Photons`, which is bounded by
  `RADIANT_MAX_PHOTONS`. `Satoshis` keeps its Bitcoin cap and its docstring now says so; the
  comment claiming "Radiant inherits Bitcoin's supply upper bound" is gone. The two
  `_MAX_PHOTONS` copies now derive from the one constant. The type-level guards that catch a
  hostile response — non-int, `bool`, non-finite, negative — are unchanged.

- **`GravityMakerSession.cancel_offer`'s documented default was guaranteed to fail.** It
  carried `fee_sats: int = 1000` while `gravity/transactions.py`'s relay-floor gate demands
  2,850,000 photons for the 285-byte transaction it builds, so the module's own documented
  flow, `cancel_offer(active)`, raised `InsufficientFundsError` on first use — taking away the
  Maker's only revocation path. The fixtures in `tests/test_gravity_maker.py` were updated to
  `3_500_000` when the gate landed; the production default was not, and nothing exercised it.

  `fee_sats` is now optional and, when omitted, sized from the assembled transaction's own
  measured bytes at the policy's relay floor. That is the only correct default: the cancel
  scriptSig carries the whole MakerOffer redeem script, so its size — and its floor — is a
  property of the offer, and no constant can track it. An explicitly-passed sub-floor fee is
  still refused. The sub-floor examples in `maker.py` and `trade.py`'s docstrings are
  corrected.

- **`fee_policy` was threaded into all five Gravity builders but not into the high-level
  API.** `GravityTrade.claim` / `.finalize` and `GravityMakerSession` had no way to pass it,
  so on regtest — which advertises a tenth of the mainnet relay floor — the orchestrators
  could not reach the escape hatch the builders already accepted. `TradeConfig.fee_policy`
  and `GravityMakerSession(fee_policy=...)` now exist, with per-call overrides on `claim`,
  `finalize` and `cancel_offer`.

- **A new constructor guard removed the operator's override during a CSV race.**
  `CovenantChainState.__post_init__` refuses `funding_height > tip_height` — correct for a
  single consistent view, but `read_covenant_chain_state` makes **two** round trips
  (`listunspent`, then `get_tip_height`) and failover picks an endpoint *per call*. A lagging
  second endpoint, or a reorg between the two reads, produces exactly that triple. At v0.15.0
  it yielded `confirmations == 0`, which `_assert_covenant_confirmed` refused but
  `--allow-unconfirmed` could override; the guard fires in the constructor, *before* any
  override can be consulted, on the cold-recovery path, on a chain with neither RBF nor CPFP.

  The reader now re-reads the tip (highest reading wins — a tip only moves forward) before
  drawing any conclusion, which resolves the transient case at the cost of one extra round
  trip *only* when the first two disagree. If they still disagree it records
  `depth_unresolved` — keeping both real numbers rather than inventing a third — and the
  builders treat it conservatively: `build_cold_claim` refuses unless `--allow-unconfirmed`
  and then takes `blocks_to_deadline = 0` (maximum urgency, never the optimistic direction a
  fabricated depth of 0 would produce), and `build_cold_refund` cannot use it to claim CSV
  maturity. The constructor stays strict for every other triple.

- **Coin selection stopped short of the fee it was about to be charged.** `wallet.py` and
  `hd/wallet.py` size the fee from `trial_size_with_slack` — the trial bytes plus
  `SIG_SIZE_SLACK_BYTES` (3) per input — but the greedy selection cushion still budgeted a
  bare 148 B/input + 80 B. Selection therefore stopped up to `3n - 2` bytes short and raised
  `Insufficient funds after fee` with UTXOs still unselected. At three inputs the gap is
  1..7 bytes whichever way the DER lengths fall, i.e. always short. Measured: a build that
  succeeded under the v0.15.0 arithmetic raised at HEAD with a spendable UTXO left over.

  The cushion now derives from `SIG_SIZE_SLACK_BYTES` so it cannot drift from the fee again,
  and both builders re-select rather than refuse: where the estimate and the measurement
  disagree they take one more UTXO and measure again, raising only when nothing is left. A
  build refused while the funds exist is the same class of bug as a build that cannot relay.

- **`take_covenant_order` refused any FT take leaving 1-545 units of change.** An RSWP v3
  covenant take whose FT funding exceeded the demand by less than 546 units raised
  `ValidationError` on the stated grounds that the change output "would be un-relayable".
  That premise is false twice over. Radiant has no dust threshold — `GetDustThreshold`
  returns 1 satoshi and `IsDust` is `nValue <= 0` (`Radiant-Core/src/policy/policy.cpp:19-25`)
  — and standardness is never consulted at all, since `fRequireStandard` is hardcoded
  `false` (`Radiant-Core/src/validation.cpp:271`, re-set unconditionally at
  `src/init.cpp:1995`), which is the only reason a 75-byte FT script relays in the first
  place: `Solver` classifies it `TX_NONSTANDARD`. A taker holding 80 units against a 50-unit
  demand could not fill a perfectly valid order, and the suggested workaround — "re-fund the
  exact demanded amount" — costs an extra transaction and an extra fee to split a UTXO for
  no reason. Every surplus above zero is now returned as FT change; the floor on that output
  is Radiant's real one of 1 photon, since an FT's units **are** its output's photons.

  The test suite pinned the wrong behaviour rather than catching it, in both directions:
  one test asserted the refusal was correct, and its sibling happy-path test funded
  600 against a demand of 50 so the change was 550 — the one side of the boundary where the
  false rule and the real rule agree. That is the same shape as the FT-transfer fund-loss
  bug, whose only regtest test spent the balance in full. The replacement is parametrised
  across 51/80/545/546/547 so it straddles the boundary.

- **`prepare_mutable_reveal` / `prepare_wave_reveal` emitted a reveal no node would accept.**
  Both output scripts carried the *same* 36-byte ref under `OP_PUSHINPUTREFSINGLETON`, and
  a transaction may not have two outputs claiming one singleton ref — `CScript::GetPushRefs`
  files a `0xd8` ref into `foundDisallowedSiblingRefs` as well as the push-ref set. Every MUT
  and WAVE reveal built as the docstring described was rejected with
  `bad-txns-inputs-outputs-invalid-transaction-reference-operations`, since 0.9.0. No MUT or
  WAVE token could be minted at all. Nothing was at risk of loss — the reveal never reached
  the chain and the commit output stayed spendable — but the two builders were unusable.

  The contract's own body settles what the right ref is: it recomputes the token ref as
  `mutable_ref.vout - 1` (`OP_DUP 20 OP_SPLIT OP_BIN2NUM OP_1SUB OP_4 OP_NUM2BIN OP_CAT`), so
  the pairing is chain arithmetic, not convention. `prepare_mutable_reveal` now gives the
  contract `commit_txid:(commit_vout + 1)` and returns it as `MutableRevealScripts.mutable_ref`.
  The reveal accordingly needs **two inputs** — the commit outpoint and a plain seed output one
  vout along, whose spend is what lets an output push the contract's ref. This matches Photonic
  Wallet (`packages/lib/src/mint.ts`). Node-proven end to end, including a `mod` mutation that
  installs a new payload hash: `tests/test_mut_wave_regtest_e2e.py`.

- **The BIP143 preimage's ref walker desynchronised on `OP_REQUIREINPUTREF`.**
  `hashOutputHashes` hashes each output's push-ref set, and `_get_push_refs` collected the
  right two opcodes (`0xd0`, `0xd8`) but walked only those two. `OP_REQUIREINPUTREF` (`0xd1`),
  `OP_DISALLOWPUSHINPUTREF` (`0xd2`) and `OP_DISALLOWPUSHINPUTREFSIBLING` (`0xd3`) carry a
  36-byte immediate operand as well (`GetScriptOp`); skipping one as a bare opcode resumed the
  walk inside the ref bytes and read them as opcodes. Measured over 2,000 random refs on a
  Photonic-shaped auth script, that produced the wrong ref set **1,606 times**, raised 20 times,
  and was accidentally right 374 times — so pyrxd could not reliably sign *any* transaction with
  an output carrying one of those three opcodes, and the node rejected it with
  `mandatory-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG
  operation)`. Nothing pyrxd itself builds emits them today, so no shipped path was affected;
  paying to a Photonic authority token, a delegate-burn output, or the auth-shaped token a MUT
  mutation requires was. The walker now consumes all five operands and collects two, from the
  single shared `pyrxd.constants.REF_OPERAND_OPCODES` that `pyrxd.glyph.script.REF_OPCODES` now
  aliases — one definition, two consumers.

### Added

- **Two table-driven suites for the blind spots the fixes above came out of** — tests that
  assert exception *types* and supply *well-formed* inputs cannot see either class.

  - `tests/security/test_hostile_server_responses.py` (459 collected cases) sweeps a named shape space
    — missing, present-but-falsy (`null` / `0` / `""` / `[]` / `{}`), wrong type, negative,
    non-integral, `Infinity` / `-Infinity` / `NaN`, absurd magnitude, and a response that
    does not correspond to the request — across every value-bearing field at every reachable
    boundary: Esplora HTTP (mempool.space, blockstream.info), Bitcoin Core JSON-RPC,
    ElectrumX WebSocket, the watchtower's outspend, the RSWP node source, and the Radiant
    covenant leg. One contract is asserted everywhere: *a value-bearing read either returns
    a correct, well-typed value or raises an `RxdSdkError`* — never a bare `OverflowError` /
    `TypeError` / `ValueError` / `ArithmeticError`, and never a value derived from a field it
    could not interpret. 227 cases failed before the fixes above.

    A "case" is one collected pytest item — 29 test functions expanded by
    `@pytest.mark.parametrize`. This entry previously gave the total as **442** and
    quoted the failure count as a fraction of it. 442 was never the collected count:
    `pytest --collect-only` reports **452** at the commit that added the suite (#410)
    and **459** as released in 0.16.0 (#413 added seven). The 227 figure was measured against
    the 452-case snapshot before the fixes; it has not been re-measured, and is left
    as the historical measurement it is rather than rescaled to a denominator it was
    never taken against.

  - `tests/security/test_secret_material_error_paths.py` (40 collected cases) extends
    `test_key_material_never_echoed.py`'s discipline from the base58/WIF path to every other
    entry point taking caller-supplied secret material — private keys, DER signatures,
    mnemonics in *every shipped wordlist language*, xprv/xpub/chain code, seeds,
    passphrases, AEAD and AES-CBC keys/IVs — checking every sink an operator can see: the
    message, `repr`, `args`, the whole `__cause__`/`__context__` chain, and the `str`/`repr`
    of anything holding the material. Keys are generated, never hand-written, and no
    assertion prints one, including on failure.

  - `tests/network/test_guards.py` covers the new `pyrxd.network._guards` primitives to 100%.

- **Live-node consensus proofs for four builders that had none.** Each was covered only by
  offline tests, which re-hash a builder's own output and agree with it — a closed loop that
  cannot answer whether a node accepts the bytes. All four are now exercised against real
  regtest consensus, asserting on confirmed on-chain state rather than on return values, and
  every case carries a negative control whose rejection reason is asserted by name.

  - `tests/test_cold_recovery_regtest_e2e.py` — `build_cold_claim` / `build_cold_refund`
    (the offline swap-recovery toolkit shipped in 0.14.0). The claim is **mined**, spends the
    covenant, and pays the pinned taker holder script; redirecting `output[0]` at an attacker
    and substituting a wrong preimage are both refused. The CSV refund's **same bytes** are
    walked across the timelock boundary one block at a time — refused at 1 and 2
    confirmations, accepted at 3 — then mined, with `version == 2` and the covenant input's
    `nSequence` carrying the lock. A genuinely 0-conf covenant (funding invalidated back into
    the mempool) is refused, which is the audit-B5 fix measured against real chain state.
  - `tests/test_gravity_maker_offer_regtest_e2e.py` — `build_maker_offer_tx`. The offer
    transaction confirms, the mined output is byte-equal to `P2SH(offer_redeem)`, and the
    offer is then **taken** on chain by `build_claim_tx`. Controls: raising the offer output
    by one photon after signing, and a stranger attempting the take.
  - `tests/test_btc_payment_regtest_e2e.py` — `build_payment_tx` on bitcoind regtest. Both
    input types (P2WPKH and P2SH-P2WPKH) and all four destination types confirm; change
    returns to the sender's own script; sub-dust change is really swept into the fee (one
    output on chain). Controls: a payment amount raised by one satoshi after signing, and a
    wrapped-segwit UTXO spent as native.

  The Radiant relay floor is measured at the boundary rather than assumed: a fee input worth
  exactly `ceil(size x rate / 1000)` photons is accepted and one photon less is rejected with
  `min relay fee not met`, confirming `DeadlineFeePolicy.min_relay_fee` reproduces the node's
  own arithmetic against `GetTotalSize`. Because the fee value is part of the sighash, the
  boundary value is searched for — a fixed-point iteration can two-cycle between adjacent DER
  signature lengths.

### Documented

- **`build_maker_offer_tx` and `build_payment_tx` enforced no relay-fee floor** — found by
  the live-node work above, recorded here as a finding and pinned by two tests that asserted
  the defective behaviour so it could not be lost. **Both are now fixed**; see *Security*
  above, which supersedes this entry. The two pinning cases were rewritten to assert the
  guard rather than deleted, and each carries a note that it previously described the defect.
Plain RXD sends — the most-used path in the SDK — had never been put to a node. Every test
covering `RxdWallet.build_send_tx` and `build_send_max_tx` asserted on the builder's own
return value, which is the one witness that cannot tell a working transaction from a
plausible-looking one. Handing them to a Radiant Core v3.1.1 regtest node found a defect in
both. It is fixed here.

### Fixed

- **All four send builders could emit a transaction below the relay floor** (fund-safety) —
  `RxdWallet.build_send_tx` / `build_send_max_tx` and `HdWallet`'s copies of both. The fee
  was sized from a *trial* signing pass and the final signed transaction was never
  re-measured. The final pass signs over different outputs, so it produces a different DER
  signature — 69, 70 or 71 bytes depending on how many leading zero bytes `r` and `s` carry
  (17 / 1,457 / 1,526 over 3,000 measured signatures) — and whenever the final signature was
  the longer one the transaction contained more bytes than its fee paid for.

  Signing is deterministic (RFC 6979), so this was **not** a flaky one-in-three: whether a
  transaction underpays is a fixed property of that transaction, and retrying the same send
  reproduces it exactly. Roughly a third of *distinct* sends fell on the wrong side.
  Measured over 2,000 builds per shape at the default rate: **25.4%** of one-input sends,
  31.8% at two inputs, 33.7% at three and **36.8%** at five; sweeps 26.2%–38.1%; the `HdWallet`
  builders 23.6%–33.2%. `DEFAULT_FEE_RATE` is 10,000 photons/byte, which is *exactly* Radiant's
  mainnet relay floor, so a one-byte shortfall is a mainnet rejection. Put to a Radiant Core
  v3.1.1 regtest node at its own advertised floor, **26.7%** of sends and **33.3%** of sweeps
  were refused with `66: min relay fee not met`. Radiant has neither RBF nor CPFP, so such a
  transaction cannot be repaired — it is abandoned, or it holds its inputs until mempool expiry
  (8 hours) on any node whose floor let it in. The sweeps were the worse case: no change output
  to absorb an adjustment, and the caller has been told this is their whole balance.

  The fee is now sized from the trial measurement **plus three bytes of headroom per input**
  (the most a DER signature can grow between passes), and the **final** signed transaction is
  re-measured and the build refused if it does not clear the rate it was built for. Failing
  closed is deliberate: returning a transaction the node will reject is worse than raising,
  because the rejection cannot be fee-bumped away. After the fix, 0 of 16,000 offline
  `RxdWallet` builds, 0 of 4,800 `HdWallet` builds and 0 of 120 node-judged builds underpaid.

  `build_send_max_tx` takes its headroom out of the single payout, up front, before signing —
  it has no change output, and "everything minus the fee" is the amount the caller asked for.
  It does not shave the payout *after* the fact: that would need a third signing pass whose
  signatures can again differ in length, and it would change an amount the caller has already
  been shown. The give-up is bounded at `3 × inputs × fee_rate` photons (0.0003 RXD per input
  at the default rate) and asserted as a bound in the tests. `build_send_tx` cannot make that
  trade at all — the recipient amount there is exact — so it adjusts change or raises.

### Changed

- **`pyrxd.fee_sizing` is now the single implementation of "what fee must this transaction
  pay".** The rule previously had three copies — `glyph/ft.py`, `cli/swap_book_cmds.py`, and
  (absent, which was the bug) `wallet.py` — with the per-input signature headroom written out
  as a literal `3` in two of them. Radiant's relay-floor constants moved there from
  `gravity/fee_policy.py`, which re-exports them, so its public surface is unchanged and
  there is exactly one definition; `DeadlineFeePolicy.min_relay_fee` and
  `wallet.DEFAULT_FEE_RATE` and `glyph.ft.MIN_FEE_RATE` are all derived from it rather than
  restating `10_000`. The constants had to move rather than be imported, because
  `pyrxd.gravity.__init__` reaches `pyrxd.hd.wallet`, which imports `pyrxd.wallet` — importing
  the other direction is a genuine cycle.

  The module distinguishes the two floors that were previously conflated: the caller's chosen
  `fee_rate`, always binding, and Radiant's protocol relay floor. A `fee_rate` *below* the
  protocol floor is read as a deliberate opt-out (a default regtest node relays at a tenth of
  mainnet's rate) rather than silently raised — otherwise no node-level test of this code
  could ever fail, since the node would have nothing left to reject.

### Tests

- **Verification-integrity sweep: six guards that could not detect the bug they exist to
  catch.** Every fix below is proved by mutation — the defect is planted, the new test is
  watched going red, and the mutation is reverted. A guard nothing proves is a guard a
  refactor silently deletes, and four of these were already in that state.

  - **Two hostile-server bindings in `network/electrumx.py` survived the entire suite.**
    Replacing the txid binding in `get_transaction` (`hash256(raw)[::-1] != txid`) or the
    height binding in `get_transaction_merkle` (`block_height != height`) with `if False:`
    left 7579 passed / 44 skipped. Every existing test handed back a value that already
    matched what it asked for, so neither binding was ever exercised. The first is what
    stops a server feeding `glyph/scanner.py` any transaction it likes; the second is what
    stops a server choosing which block it proves inclusion in. Added a substitution of a
    *different well-formed transaction*, and proofs for four other heights — 1 and 4
    failures respectively. Same shape in `network/_guards.py`: `hex_str`'s
    `len(value) != nbytes * 2` relaxed to `<` also survived, because only the under-length
    case was covered; the over-length and doubled-hash cases now fail it (3 failures).

  - **The duplication guard missed the bug it was built for.** `frozenset(range(0xD0, 0xD9))`
    — the *original* four-walkers defect — was not matched by its own banned-range pattern,
    nor were `op in range(0xD0, 0xD9)`, `0xD0 <= op < 0xD9` or `0xD0 <= op and op < 0xD9`.
    Separately, a new walker written `_MY_REF_OPS = (0xD0, 0xD8)` with `i += 36` passed all
    31 guard and parity tests: two opcodes sat under the "three or more" literal threshold
    and `+= 36` was not the `+= 37` the fingerprint knew. The re-spelling checks are now
    AST-based rather than regex-based — a comparison is a comparison however it is
    punctuated — with the constant's *source spelling* still required to be a `0xdN` byte so
    that Unicode codepoints (`0x00D0`) and decimal bounds (`210`) are not read as opcodes.
    Every detector is a pure function of source text, and a new
    `TestTheGuardCatchesTheBugsThatMotivatedIt` plants all ten historical spellings and
    requires the guard to fire, alongside a false-positive suite for the legitimate shapes.
    `glyph/dmint/chain.py`, which hand-spelled `0xd8`/`0xd0`/`36` in four places and was
    caught by nothing, now uses `OP_PUSHINPUTREF_BYTE` / `OP_PUSHINPUTREFSINGLETON_BYTE` /
    `REF_OPERAND_WIDTH` (new in `constants.py`, derived from the `OpCode` table).

  - **The only node-rejection control in the suite was ~44% flaky.** `_fee_at_exactly` in
    `test_wallet_send_regtest_e2e.py` iterated a size fixed point that, for about a quarter
    of keys, has no fixed point at all: the fee sets the output value, which sets the
    sighash, which sets the signature, whose DER length is 71 or 72 bytes, so assuming 191
    signs to 192 and assuming 192 signs to 191. Measured offline over 400 fresh keys: 98
    non-convergent (24.5%), 97 of them the 191/192 pair; called twice per run, ~44%. Without
    it, "every wallet send is accepted" is satisfied by a node that accepts everything.
    nLockTime is now ground instead — four bytes at every value so it cannot change the
    size, never enforced because every input is final, and a fresh sighash each time.
    Deterministic (RFC 6979), not a retry loop. Offline over 800 calls: zero give-ups.
    The fee is still exactly `fee_of_size(len(tx.serialize()))`; the assertion is unchanged.
    New `tests/test_wallet_send_fee_control_offline.py` proves this without a node, by
    selecting a case the old loop provably cannot settle. **A regtest run is still required
    to confirm the node's verdict on the resulting transactions.**

  - **A registered walker had zero coverage.** Mutating `i += 37` to `i += 1` in
    `glyph/soulbound_covenant.py` left 7596 passed / 44 skipped, while the walker registry
    gave it a green tick it had not earned. Both MINIMALDATA guards (`soulbound_covenant`
    and `gravity/htlc_covenant`, which was also uncovered) are now in the differential,
    against ref operands whose bytes spell a non-minimal push — 32 failures each. The plain
    adversarial refs cannot see this: 36 bytes of `0xd0` each advance a broken walk by one
    and land on the same offset.

  - **A secret-redaction test could never reach its branch, and the helper hid it.**
    `seed_from_mnemonic(swapped, lang=lang, validate=True)` named a keyword argument that
    does not exist, so CPython raised `TypeError` at argument binding;
    `assert_call_never_echoes` caught `BaseException`, found no mnemonic in it, and passed.
    The BIP-39 checksum-mismatch redaction path was untested in every shipped language —
    demonstrated by making that branch embed the whole mnemonic and watching the suite stay
    green at 39 passed. The helper now takes a required `expect=`, re-raising anything else
    and failing on a call that does not fail at all. Auditing the other 12 call sites with
    it found two more dead tests: `to_bytes(...!..., enc="hex")` never raised, because
    `to_bytes` strips non-alphanumerics and repaired the "mistyped" key; and
    `master_xprv_from_seed(seed.hex())` is a valid seed, not a bad one. Also fixed a
    ~6%-per-language flake the old helper had been concealing: a 12-word mnemonic has 4
    checksum bits, so swapping two words leaves the checksum accidentally valid about one
    time in sixteen (measured 6.65% en / 5.80% zh-cn over 2000 draws) — the fixture now
    confirms the mismatch instead of assuming it.

  - **55 offline unit tests had never run in CI.** `tests/conftest.py` auto-marked any test
    whose nodeid contained the substring `"_int_"` as `integration`, which the default
    `-m 'not integration'` then dropped: `test_finite_int_*`, `test_nonneg_int_*`,
    `test_encode_int_*`, `test_reader_var_int_*` and more — including most of
    `tests/network/test_guards.py`, the hostile-server coercions from the first item above.
    It never marked anything it was meant to (`_integration_` does not contain `_int_`), and
    every real integration module carries an explicit module-level marker, so the hook was
    pure harm. Removed. Deselected count 193 → 138.

- **Impossible-fixture sweep: three types now refuse to hold a state the chain cannot
  produce, instead of a builder refusing it later.** This repo's two worst shipped bugs both
  survived because the fixtures described chain states that cannot exist, so the tests
  passed against impossible inputs while the only realistic input went untested. The pattern
  is closed at the type, not at each caller — a guard someone can forget is weaker than a
  type that cannot express the bad state, and the FT fund-loss bug was already "fixed" once
  by a guard that tested only exact equality and left the loss reachable one photon either
  side.

  - **`FtUtxo` now validates on construction that `value == ft_amount`,** with
    `FtUtxo.from_output(...)` as the constructor that takes the number once. The two fields
    are one number: Radiant's FT conservation epilogue sums the *satoshi values* of the
    outputs carrying the token's code-script hash (`OP_CODESCRIPTHASHVALUESUM_UTXOS` /
    `_OUTPUTS` push `sumAmount / SATOSHI`, `Radiant-Core/src/script/interpreter.cpp:2196`
    and `:2215`), so an FT's quantity is its output value at the consensus layer. `FtUtxo`
    was the only class in the SDK carrying both a value field and an amount field (verified
    by an AST sweep of `src/pyrxd/`). The previous check lived inside `build_airdrop_tx` and
    covered only the UTXOs a build selected, so `FtUtxoSet.total()` (which sums `ft_amount`)
    and `FtUtxoSet.select()` (which ranks and covers by it) could report a wrong balance and
    pick the wrong inputs with nothing to stop them. The builder check is retained purely as
    a tripwire on the type-level guarantee being loosened, and is now exercised through a
    deliberate `object.__setattr__` bypass that says so.

  - **`CovenantChainState` now refuses a depth triple no chain could report.** `confirmations`
    is derived by subtraction in `read_covenant_chain_state`, so an ElectrumX server reporting
    a covenant UTXO at a height *above* the tip yielded a negative depth — and negative depth
    does not fail closed on the way out: `build_cold_claim` reports
    `max(0, refund_csv - confirmations)` blocks to the deadline, so a depth of `-4` against a
    20-block CSV read as **24 blocks of headroom**, more than the CSV total, with a lower
    urgency multiplier, to an operator racing that deadline on a chain with neither RBF nor
    CPFP. Unconfirmed is now exactly `funding_height is None` **and** `confirmations == 0`;
    confirmed requires `1 <= funding_height <= tip_height` and the matching depth. The 0-conf
    cold-recovery fixture had been passing `funding_height=100` with `tip_height=99` — a
    covenant mined one block above the chain tip while reporting zero confirmations.

  - **Two gravity forfeit tests asserted `b"\xfe\xff\xff\xff" in raw`** — a substring scan
    over a serialized transaction, which cannot tell `nSequence` from the same four bytes
    inside a pushed redeem script, an output value, or a signature. One of them carried a
    trailing comment promising a check for the forbidden `0xFFFFFFFF` that was never written.
    Both now parse the field. `SEQUENCE_FINAL` there would make the CLTV forfeit branch
    unspendable outright (`Radiant-Core/src/script/interpreter.cpp:2779`), which is the exact
    bypass CLTV exists to close. Likewise `test_htlc_spend_productized` asserted
    `sequence < 0xFFFFFFFF` as if it established "disable-flag clear": `0x80000000` is both
    less than `SEQUENCE_FINAL` and disabled, and the line above already pinned the value, so
    the check could not fail. It now tests bit 31 (disable) and bit 22 (block-vs-512-second
    units) directly.

- **The 546 "dust limit" is labelled as pyrxd policy everywhere it is stated as a chain rule.**
  Radiant has no dust threshold and does not consult standardness at all (see the
  `take_covenant_order` entry above). `pyrxd.glyph.ft.DUST_LIMIT` described itself as the
  "standard relay dust threshold" while being the value re-exported as `FT_DUST_LIMIT` into
  every FT builder's default parameters; `commit_ft` and `prepare_ft_deploy_reveal` justified
  their 546-unit supply guards with "non-standard" and "rejected by most mempool policies".
  The guards are kept — a whole FT supply below 546 units is almost always a decimals
  mistake — but they are now stated as pyrxd heuristics, and the boundary test that named a
  non-existent mempool failure mode says what it actually pins. The same false premise is
  what turned into the real functional lockout fixed above.
- **Consensus differential oracles — pyrxd's re-implementations of Radiant consensus rules
  are now pinned to the C++ that defines them, mechanically and offline.**

  Three ref-walking bugs reached `main` within a day of each other, all the same shape: four
  independent walkers each spelled the ref-operand rule by hand, two spelled it wrong, and
  nothing in the tree could say which two. Centralising the rule on
  `pyrxd.constants.REF_OPERAND_OPCODES` fixed the instances; these tests address the cause.

  **A fresh divergence was found in the process, in the test layer.**
  `tests/test_preimage_differential.py` — the FORKID differential whose whole purpose is to
  catch sighash bugs — carried the *same* defect as the production code it checks. Its
  "independent" reference walked only `0xd0`/`0xd8`, so when `_get_push_refs` had that bug
  the two agreed and the differential reported green. It stayed green after the production
  fix only because its Hypothesis generator emitted `0xd1`/`0xd2`/`0xd3` nowhere, so the now
  out-of-sync reference was never exercised. On a Photonic `nftAuthScript` shape
  (`OP_REQUIREINPUTREF <ref> … OP_PUSHINPUTREFSINGLETON <ref>`) the reference returned no
  refs where production correctly returned one; given a `0xd3` whose operand is 36 `0xd0`
  bytes it returned a fabricated ref and lost the real one — 2 of 4 probe cases diverged.
  The reference now derives its rules from the vendored C++ and the generator emits all five
  operand-carrying opcodes plus the operand-less `0xd4`–`0xd7`; the probe cases now agree
  0 of 4. *Independent of the implementation* and *correct* are different properties, and
  only the second one survives a shared misreading of the spec.

- **`tests/consensus_oracle.py` + `tests/vendor/radiant_core/`** — consensus facts are now
  parsed out of verbatim, sha256-pinned copies of Radiant Core `script.h` and `script.cpp`
  (`Radiant-Core/Radiant-Core` v3.1.2, commit `45e0aa40`), never hand-transcribed: the
  opcode table from `enum opcodetype`, `MAX_OPCODE` from `FIRST_UNDEFINED_OP_VALUE - 1`, the
  operand-carrying opcode set from the `GetScriptOp` branch that does `pc += 36`, and the
  push-ref subset from the `foundPushRefs.insert` calls in `GetPushRefs`. The two are
  cross-checked against each other because they come from different C++ functions. Every
  extractor raises rather than returning a partial set — an oracle that quietly yields
  `set()` makes every test built on it vacuous.

  Vendored rather than fetched at test time, deliberately: CI must not depend on
  github.com, and a network-dependent test that skips when offline reports green while
  checking nothing. `scripts/refresh_radiant_core_vendor.py --check` detects upstream drift
  on demand (it needs network, so it is a script and not a test); `--tag` moves the pin.

- **`tests/test_consensus_opcode_parity.py`** — 15 offline assertions, milliseconds, no skip
  path. It found four live parity gaps on first run: `OP_PUSH_TX_STATE` (`0xed`), `OP_BLAKE3`
  (`0xee`), `OP_K12` (`0xef`) and the aliases `OP_NOP2`/`OP_NOP3` were absent from
  `constants.OpCode`, all now added. `OP_BLAKE3`/`OP_K12` were already being emitted as raw
  bytes by `glyph/dmint/builders.py` with the names in a local comment — the same
  spell-it-locally pattern that produced the ref bugs. The five Bitcoin-legacy pseudo-words
  Radiant does not define (`OP_DATA`, `OP_SIG`, `OP_PUBKEYHASH`, `OP_PUBKEY`,
  `OP_INVALIDOPCODE`) are allow-listed, and the exemption is itself checked: each must sit
  above `MAX_OPCODE`, where Radiant can never accept it in a script.

- **`tests/test_ref_walker_differential.py`** — every pyrxd script walker compared against a
  `GetScriptOp` transcription driven by the parsed oracle, over each of the 256 byte values
  in varied positions plus Hypothesis-generated scripts. Covers the adversarial shapes that
  produced the shipped bugs: `0xd4`–`0xd7` immediately before a real pushref, operands and
  push payloads made entirely of ref-opcode bytes, and the Photonic `nftAuthScript` layout.
  Carries a negative control that re-creates the defective `0xd0 <= op <= 0xd8` walker and
  asserts the reference disagrees with it, so the suite cannot pass by checking nothing.
  Truncation behaviour is pinned in both directions: the consensus-visible walkers refuse a
  truncated ref operand, the two structural classifiers stop early, and that divergence from
  `GetScriptOp` is recorded rather than assumed away.

- **`tests/test_no_duplicate_consensus_constants.py`** — fails if a guarded consensus
  constant is defined anywhere but `pyrxd.constants`, if a literal collection of ref opcodes
  appears outside it, if the banned `0xd0 <= op <= 0xd8` range comparison appears anywhere in
  `src/` or `tests/`, or if a file advances a script pointer by 37 without being a registered
  ref walker that uses the shared constant. Verified against a planted probe: all four checks
  fire. `tests/test_glyph.py`'s hand-typed `_CONSENSUS_REF_OPERAND_OPCODES` — a fifth
  spelling of the rule, living in the test meant to catch the first four — now comes from the
  oracle.

- **`tests/test_wallet_send_regtest_e2e.py`** — live-regtest consensus coverage for
  `build_send_tx` and `build_send_max_tx`, the two builders that had no node-level proof
  anywhere in the suite. Every assertion reads a *confirmed* transaction or the node's own
  UTXO set (`scantxoutset`), never the builder's return value. 17 passed.

  Proven: an ordinary send with change lands the requested amount and returns the rest;
  **the change output is spendable** (re-spent by a second builder call and confirmed — the
  0.15.0 CONTAINER defect was an unspendable output that looked perfect from Python);
  greedy selection spends exactly the coins it selected and leaves the rest unspent;
  `send_max` empties the source script's UTXO set with nothing stranded; the fee reported by
  the builder equals the fee the chain took at one, two and three inputs; sub-546 change is
  burned to fee as a *pyrxd policy* choice, and a 1-photon output relays, confirming
  `DUST_THRESHOLD` is a send policy and not a chain rule.

  Each case carries a negative control quoting the node's reject reason: an output mutated
  after signing →
  `16: mandatory-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG operation)`;
  re-signed outputs exceeding inputs → `16: bad-txns-in-belowout`; a stranger's key over the
  wallet's coin →
  `16: mandatory-script-verify-flag-failed (Script failed an OP_EQUALVERIFY operation)`;
  and, for the fee, a hand-built transaction paying **one photon** under the floor →
  `66: min relay fee not met`, with the *same* transaction accepted at exactly the floor.
  Without that pair, "every wallet send is accepted" would be equally true of a node that
  rejects nothing.

  `test_every_send_pays_at_least_the_rate_it_was_built_for` was a `strict=True` xfail while
  the defect stood; it now passes against the node and the marker is gone, joined by a
  multi-input send/sweep regression at one and three inputs.

  Opt-in like the other e2e suites (`@pytest.mark.integration` + `RADIANT_REGTEST=1`), reusing
  the throwaway-container fixture from `test_htlc_regtest_e2e`. Regtest only; moves no real
  value.
- `tests/test_mut_wave_regtest_e2e.py` — live-regtest consensus proof for the MUT and WAVE
  reveals: the rejected pre-fix shape, the ref arithmetic read off a confirmed transaction,
  discovery through `find_glyphs`, an NFT output spent onward, a `mod` mutation with two
  negative controls on the covenant's binds, the signing regression above, and WAVE name
  recovery from the confirmed envelope.
- `tests/test_ft_transfer_regtest_e2e.py` — live-regtest consensus proof for
  `FtUtxoSet.build_transfer_tx`: a 250-unit transfer out of a 100,000,000-unit holding
  delivering exactly 250 (the shape of the old balance-draining sizing bug), unit conservation,
  the recipient spending onward, the whole-balance boundary, an inflating transfer rejected by
  consensus, and the no-RXD-funding refusal.

- **`tests/test_wallet_fee_sizing.py`** — the always-on half of the same proof: 69 offline
  tests, no docker. The invariant is asserted over 200 builds per cell across one/two/three/
  five inputs and four fee rates, each with a *different* recipient — because signing is
  deterministic, one hard-coded send would have passed forever while a third of real ones
  failed. Both `HdWallet` builders are held to the same corpus. Differential cases re-run the
  same builds with the signature headroom removed and require the builders to *refuse* — so
  the green cases cannot go quietly vacuous if a later change neuters the headroom, and the
  fail-closed guard is shown to be load-bearing on its own. Also pins the anti-drift bindings
  (`DEFAULT_FEE_RATE`, `glyph.ft.MIN_FEE_RATE` and `gravity.fee_policy`'s constants are all the
  same object as `pyrxd.fee_sizing`'s) and the bound on `build_send_max_tx`'s payout give-up.

## [0.15.0] — 2026-08-11

Collections work, and the feature that claimed to build them is gone.

`prepare_container_reveal(child_ref=...)` has shipped since 0.9.0. Put to a Radiant Core
v3.1.1 regtest node before building the routing it was missing, it turned out to have two
defects the Python side could not see:

- **The output could not be spent by anyone.** The ref push is never dropped, so the P2PKH
  tail's `OP_DUP OP_HASH160` operated on the ref instead of the pubkey. The failing item is
  pushed by the *locking* script, so no scriptSig can rescue it.
- **Creating one destroyed the child token, permanently.** `OP_PUSHINPUTREFSINGLETON` files
  its ref into `foundDisallowedSiblingRefs` as well as the push-ref set
  (`Radiant-Core/src/script/script.cpp:601-606`), so no other output of the same transaction
  may carry that ref. The only form the node accepts consumes the child without re-creating
  it.

Naming an FT instead fails the FT epilogue. So a **script-level link between a container and
a live token is impossible on Radiant** — not unimplemented, impossible — and anyone who
called that builder burned the token they were adding to a collection. The parameter now
raises, naming the reason and the replacement.

Collections instead use the model Photonic already uses: a container is an ordinary 63-byte
NFT, and membership lives in the child's envelope. That makes it classify, scan, and transfer
through code paths that already existed.

Also: the six cross-chain integration suites now fund the maker's covenant before the taker
locks, matching the taker-side gate added in 0.14.0 — all six run green against live regtest
nodes. `web3`, required by five of them and declared nowhere, is now a declared test
dependency. The external-audit scoping brief is current, and the threat model no longer
describes an advisory SPV control as if it enforced.

### Fixed

- **`web3` was required by five integration suites and declared nowhere**, so
  `tests/test_xchain_eth_*.py` ran only if a developer happened to have it installed and
  silently skipped otherwise. It is now declared in the `test` dependency group.

  Declaring it exposed a real conflict: every `web3` 7.x caps `websockets<16.0.0`, while
  pyrxd required `websockets>=16.1.1`. **The floor was not load-bearing.** 0.2.0 deliberately
  widened this same constraint to `>=15.0.1`, recording that pyrxd uses only the stable
  websockets API (`connect`/`send`/`recv`/`close`/`WebSocketException`) common to versions 13
  through 16, and that a narrow floor "locked out coexistence with libraries pinned to
  `websockets <=15.0.1`". A routine dependency-floor raise in #343 silently reverted that
  decision, and web3 became the library it locked out.

  The floor is restored to `>=15.0.1,<17.0.0`, now with the reason recorded in `pyproject.toml`
  so the next floor bump does not repeat it. This is not a security regression: both websockets
  advisories in OSV are fixed far below the floor (GHSA-6g87-ff9q-v847 in 5.0,
  GHSA-8ch4-58qp-g3mp in 9.1). Verified by installing pyrxd, `web3` 7.16.0 and
  `websockets` 15.0.1 into one environment — the combination resolves, all three import, and
  the network suite passes (235 tests).

### Removed

- **`GlyphBuilder.prepare_container_reveal(child_ref=...)` — breaking-class, fund-safety.**
  Passing `child_ref` now raises `ValidationError`. From 0.9.0 through 0.14.0 it prefixed the
  NFT body with `OP_PUSHINPUTREF <child_ref>` and produced a 100-byte output. That output was
  **permanently unspendable**: the ref push is never dropped, so the P2PKH tail ran
  `OP_DUP OP_HASH160` over the ref instead of the pubkey and `OP_EQUALVERIFY` failed for every
  possible scriptSig — the failing item comes from the *locking* script, so no unlock could
  change it. Worse, the only way to create one at all was to **consume the child NFT's
  singleton ref without re-creating it**: `OP_PUSHINPUTREFSINGLETON` registers its ref as a
  disallowed sibling, so the child cannot survive the transaction that names it, and a
  singleton consumed into a `0xd0` push never re-enters `inputSingletonRefSet` and can never
  be minted again. Building a "collection" this way silently destroyed the token being added
  to it and burned the carrier photons on the container.

  Both failures are proven against a Radiant Core v3.1.1 regtest node in
  `tests/test_container_regtest_e2e.py`, with the node's reject reasons recorded in
  §17.1 of the protocol specification. No mitigation is possible for an output already
  created this way — it cannot be spent. `is_legacy_container_script` /
  `parse_legacy_container_script` exist so such an output is *identified* rather than
  reported as `unknown`.

### Added

- **CONTAINER (collection) tokens work end to end.** A container is an ordinary NFT — the
  plain 63-byte singleton, container-ness carried by the `7` marker in the envelope — which
  is Photonic Wallet's model and what makes it routable by every existing code path: it is
  classified by `find_glyphs`, surfaced by `GlyphScanner`, and moved by `build_nft_transfer_tx`
  with no special case. `GlyphMinter.commit_nft` now accepts a CONTAINER instead of refusing
  it — it was listed as an unsupported reveal shape purely because of the removed child-ref
  prefix. (`pyrxd glyph mint-nft` builds through `GlyphBuilder` directly and never refused
  one; what changes there is that `glyph init-metadata --type container-nft` now writes
  Photonic's `type: "container"` rather than `"collection"`, which Photonic renders as a plain
  object.)
- **Collection membership in the envelope: `GlyphMetadata.container_refs` / `.author_refs`**,
  encoded as the Glyph `in` / `by` fields. Refs are 36-byte byte strings in the same wire form
  the locking script uses, which is what lets a reader check a claim; CBOR tag 64-wrapped
  entries are accepted on decode. This also closes a decode gap: `by` refs on real mainnet
  tokens were previously discarded.
- **`GlyphBuilder.prepare_container_child_reveal`** builds the reveal that mints a token into
  a collection — the child NFT plus a byte-identical re-creation of the container UTXO, so the
  container's ref appears among the reveal's output refs and the membership claim is
  checkable rather than merely asserted (the condition Photonic's indexer applies). It refuses
  an envelope whose `in` does not name the container.
- `GlyphNft.is_container` / `.container_refs` / `.author_refs`, and `GlyphMetadata.is_container`.
- `GlyphOutput.spendable` and `GlyphOutput.child_ref`; `_inspect_script` reports
  `type: "container-legacy"` with the reason it cannot be spent. `GlyphScanner` logs and skips
  such an output instead of returning it as a transferable token.
- Frozen golden vectors pinning the container locking script and the `in` envelope bytes, so
  the removed prefix cannot return unnoticed (`tests/test_golden_vectors.py`).

### Documentation

- **The threat model no longer claims the SPV sole-authority gate fails closed.**
  `require_spv_sole_authority_cleared` has returned unconditionally since 0.9.0 — a deliberate
  choice matching the project's posture that audit gates warn rather than hard-block. Three
  places still described it as enforcing, which is the more dangerous direction of drift for a
  document an external auditor reads: a covenant-less SPV use is restrained by documentation,
  not by code, and the caller carries that obligation. Gap #7 also predated
  `network/tls_pin.py`; TLS pinning now exists, opt-in and off by default, so the residual
  stands only for operators who have not configured pins.

### Fixed

- **The six `-m integration` cross-chain end-to-end suites now fund the maker's covenant before
  the taker locks, and pass.** 0.14.0 closed hazard **HZ-1** by making the taker verify the maker's
  Radiant covenant on chain before locking its counter leg, and recorded that these suites still
  used the pre-HZ-1 order and would have to be reordered — deferred at the time because they need
  live bitcoind/radiantd/anvil nodes and editing adversarial tests one cannot watch go red or green
  is its own failure mode. They have now been reordered *and run*.

  In every suite the maker's covenant is funded and mined first, so the taker's gate
  (`pre_btc_lock_check` step 5, re-run inside `taker_funds_btc`) runs against a genuinely funded,
  sufficiently-buried covenant instead of an empty scriptPubKey. This is the order
  `scripts/btc_swap_two_host.py` always used. The reorder is Radiant-height-neutral — neither the
  BTC nor the ETH counter leg mines Radiant blocks — so every CSV-maturity and window-closing
  computation in these tests is unchanged.

  Two adversarial scenarios changed shape, both toward a stronger assertion, neither weakened:

  - **S3 (hostile maker funds a decoy covenant)** now proves *two* independent layers: the pre-lock
    gate refuses to fund the ETH leg at all while only the decoy exists — so the taker locks nothing
    rather than locking and waiting out a timeout — and then, once the maker also funds the agreed
    covenant, `post_asset_lock_revalidate` still returns `PARAMS_MISMATCH` when the maker *reports*
    the decoy SPK.
  - **S6 (counterparty lies about having locked)** is now caught before the taker locks rather than
    after, so the lie costs the taker nothing at all. The later revalidate layer it used to exercise
    is still covered by S3 layer B and by `tests/test_swap_coordinator.py`.

  Every other scenario keeps its original premise: a maker that stalls, griefs, times a reveal
  against a closing window, or actively claims to publish `p` must still *lock its asset* — that was
  always true of a real attacker, and it is what makes those attacks griefs rather than outright
  theft.

- **Three pre-existing failures in those suites, unrelated to lock ordering**, surfaced once the
  suites could run far enough to reach them. All three predate this change and were invisible only
  because these suites sit outside default CI:

  - **A stale watchtower dedup assertion** in the BTC and ETH e2e suites required that a repeated
    `PAGE_CLAIM` *not* re-page. `DedupAlerter` has deliberately re-paged a CRITICAL situation on a
    tick-count backoff since #239 — so a single missed page cannot silently lose funds — and
    `tests/test_watch_alerts.py::test_critical_intent_repages_each_tick_by_default` asserts exactly
    that. The assertion was written in #168, before the behaviour existed; it now matches the
    contract.
  - **The real-RXinDexer Glyph suite never opted in to `accept_estimated_eth_margins`.** The
    MEDIUM-1 guard added in #192 refuses a value-bearing ETH counter leg under an estimated margin
    policy; the sibling ETH e2e was updated then, this suite was not, so it has failed at
    `SwapCoordinator` construction ever since — before reaching any swap step.
  - **`web3` is required by five of these suites but declared in no dependency group**, and the
    version that resolves (`web3` 7.16.0) caps `websockets<16.0.0` while pyrxd itself requires
    `websockets>=16.1.1`. The suites that only need anvil are unaffected, but the Glyph suite also
    drives pyrxd's ElectrumX client and fails to connect under the lower pin. Left undeclared here
    rather than papered over: the conflict is real and wants a dependency decision, not a test edit.
### Documentation

- **The external-audit scoping brief is brought current to 0.14.0**
  (`docs/security-audit-scope.md`). It had not been revised since 2026-06-20 (pre-0.10.0), so
  the residual register was missing threat-model **S21–S24** entirely and still described the
  threat model as "S1..S19 + R1". The revision reconciles the register against
  `docs/threat-model.md` (now S1..S24) and re-verifies every carried-forward claim against the
  code rather than against prior prose. Substantive corrections beyond the four new scenarios:

  - **Scope table updated for five releases of new attack surface**: both counterparty-funding
    gates in `SwapCoordinator`, `gravity/fee_policy.py`, the offline/cold recovery toolkit
    (`cli/swap_recovery.py`), the ElectrumX registry/failover/SPKI-pinning stack
    (`network/registry.py`, `failover.py`, `tls_pin.py`), `hd/descriptor.py`, the two-phase
    Glyph minter, FT airdrop + royalty, dMint deploy-with-premine, the RSWP orderbook, the
    handshake wire-format + Glyph protocol specs with their conformance vectors, and the
    watchtower entrypoints that now ship in the wheel.
  - **Stale register entries corrected against the code**: `KEY-COINTYPE-LOAD` (the load path
    now requires and pins the persisted coin type — was "open"), `GLYPH-DUAL-WALKER` (single
    consensus-correct `REF_OPCODES`, differential-locked — this was the live 0.14.0 panel
    finding), `GLYPH-PARSER-FUZZ` (atheris harnesses + a weekly lane exist — was "not yet
    fuzzed"), `NET-TLS-PINNING` (opt-in SPKI pinning shipped — TM gap #7 wording predates it),
    `WATCH-STALLTRACKER` (now wired per-swap in `watch/quorum.py`), `DMINT-V2-GOLDEN` (mainnet
    anchors now cover FT/NFT/commit/envelope/V1/V2-FIXED; LWMA deliberately unpinned), and
    `SPV-SOLE-AUTHORITY` (the sole-authority "gate" is an advisory no-op as of 0.9.0 — the
    covenant nBits pin is the defense; the threat model's "fails closed" wording is flagged as
    stale). The earlier "SBOM now ships" claim is corrected: generation silently failed from
    v0.9.0 through 0.11.1, and 0.11.2 was the first release to attach one.
  - **New sections an auditor needs**: what is and is not proven (the Radiant HTLC leg and
    dust-value cross-chain swaps are real; every run so far is single-operator — the two-party
    adversarial run has NOT happened); where internal review has actually found fund-safety
    bugs (the 0.14.0 eight-reviewer panel's four findings, all pre-existing, none in the
    release diff — diff review would not have found any of them); and the known-open items at
    0.14.0 (the six `-m integration` suites red pending the HZ-1 reordering, the unroutable
    CONTAINER-with-child-ref, the versionless handshake, lossy envelope decode, and the
    non-canonical creator-signature encoding) so the audit does not spend budget rediscovering
    them.

  `tests/test_residual_register_traceability.py` machine-checks that every code/test path the
  revised register cites exists.

- [Create a token collection](docs/how-to/create-a-token-collection.md) — new how-to.
- Glyph token protocol specification revised to revision 2: §7.5 rewritten (including *why*
  a script-level container→child link is impossible on Radiant), `in` / `by` documented in
  §4.3, §16.2 retired, and §17.1 added with the regtest reject reasons.

## [0.14.0] — 2026-08-10

Specifications, token issuance, and the security work that writing the specifications
caused.

The headline additions are ecosystem-facing: a **normative Glyph token protocol
specification**, a **cross-chain HTLC handshake wire format** with conformance vectors, and
**output-script descriptor export** for watch-only import. Alongside them, multi-recipient FT
airdrop, dMint deploy-with-premine, an offline swap-recovery toolkit, and an ElectrumX
registry with request-level failover and optional TLS pinning.

The larger part of this release is corrections, and most of them were found by writing the
specs and by an eight-reviewer pre-release audit rather than by ordinary review of the diff.
Several predate this release entirely:

- **`glyph transfer-ft` could send the wrong number of FT units** — up to the sender's whole
  balance. An FT output's value *is* its unit count, and the recipient output was sized from
  the inputs' RXD rather than from the requested amount. The first fix was a tripwire on one
  input shape and the loss was still reachable one photon either side of it; transfers are now
  sized from the amount by construction.
- **The ref-opcode walker diverged from Radiant consensus on `0xd4`–`0xd7`**, which carry no
  operand. It could report a phantom ref while the real one stayed invisible. Four walkers
  existed, split two-and-two on the correct opcode set; one of the wrong two backed a
  credential gate and could name an attacker as owner.
- **A malformed WIF was echoed back**, disclosing the key it failed to decode.
- **`pyrxd swap` fee'd every transaction at one-thousandth of the relay floor**, so RSWP
  orders could not relay — and a cancel that does not relay leaves the order takeable.

On the swap stack, both sides of the "did my counterparty actually fund their leg?" check now
live in the library rather than in an operator script: the maker's, and the taker's. Radiant
has neither RBF nor CPFP, so a transaction built below the relay floor cannot be repaired —
several fixes here exist because of that and not because of ordinary fee tuning.

The swap stack remains **experimental and UNAUDITED**. An external audit and a live two-party
adversarial run are still the hard gates before real value.

### Added

- **Cross-chain HTLC swap-handshake wire format — `docs/htlc-handshake-wire-format.md` plus
  `conformance/htlc-handshake-vectors.json`.** The swap *legs* were already specified by their
  chains; the negotiation that precedes them was not specified anywhere. It lived implicitly in
  `SwapCoordinator` and two operator harnesses, which meant a second implementation could
  reproduce every on-chain artifact and still be unable to complete a swap — it had no way to
  tell which fields cross the wire, which are local policy, which are consensus-binding, and
  which are decorative.

  The spec is derived from the implementation, not from a plan, and every normative statement is
  pinned to a `file:line` or a test. It covers the five artifacts that cross between the parties,
  the `NegotiatedTerms` JSON wire form field by field (including the omit-when-default rules a
  reader must apply, or it will reject every honest BTC handshake), the state transitions each
  message drives, and — the part that loses funds when it is wrong — the exact constraints on the
  hashlock, the per-leg timelock deltas, the destination bindings, and the funding and finality
  parameters. Two of those deserve naming here:

  - **The preimage is exactly 32 bytes**, and this is consensus-pinned on both legs
    (`OP_SIZE <0x20> OP_EQUALVERIFY` ahead of the hashlock check). The spec states the rule
    normatively and explains the vector it closes: a non-32-byte `p'` with `SHA256(p') = H`
    satisfies a naive hashlock check, so the maker's claim succeeds, but the 32-byte-only witness
    scrape silently finds nothing and the counterparty's asset strands until the CSV refund takes
    it. An implementer who treats the length as a convention walks straight into the bug this
    repo already fixed.
  - **The timelock direction is counterintuitive and load-bearing.** `t_btc − t_rxd >= margin`:
    the party who locks first holds the *longer* refund. Inverting it collapses the window in
    which the second claimer can act.

  A shipped conformance suite (51 checks) makes the spec executable rather than prose-only: five
  `terms` vectors across all three asset variants and both counter chains, three preimage-length
  vectors, and four margin verdicts, each republishing the two scriptPubKeys a counterparty
  independently re-derives. One vector pair is itself a finding — the `rxd`, `ft` and `nft`
  vectors derive the *identical* BTC funding address, because the taptree commits to nothing on
  the Radiant side. Verifying the counter leg tells you nothing about which asset you are buying.

  Writing the spec surfaced eight interop hazards, recorded in the document rather than smoothed
  over. The two with fund-loss consequence: the maker-side "did the taker fund the right HTLC for
  the right amount" check existed only in a script, not in the library, and `SwapCoordinator`
  explicitly declined to provide it for a BTC leg — an under-funded HTLC therefore paid the maker
  less than the agreed price, and the coordinator's own amount bind could not catch it because it
  runs on the honest taker's leg. (**HZ-3 is fixed in this same release** — see Security below;
  the hazard section now documents what the library enforces.) And the `schema` tag every envelope
  carries is written at four
  sites and read at none, while `NegotiatedTerms` has no version field and silently drops unknown
  keys — so there is no mechanism by which a receiver can detect that a sender meant something it
  does not understand. Safety consequently rests on the two re-derived scriptPubKey comparisons,
  not on the envelope; anything outside them is effectively unauthenticated.

  The document carries the swap stack's **UNAUDITED** status prominently and states that the
  stack defends safety, not liveness — capital-lockup griefing remains an accepted residual
  (threat model S22). A passing conformance run is a regression lock, not an assurance argument.
- **Output-script descriptor export — `wallet export-xpub --descriptor`, `HdWallet.descriptors()`,
  `pyrxd.hd.descriptor`.** A bare xpub leaves a watch-only consumer guessing two things: which
  script type to build, and which seed the key came from. A descriptor states both —
  `pkh([73c5da0a/44h/512h/0h]xpub6BmWw…/0/*)` — so the import is unambiguous.

  **Radiant Core rejects the checksummed form that Bitcoin Core requires.** The fork predates
  Bitcoin Core 0.18, so `src/script/descriptor.cpp` has no checksum machinery at all and the
  BIP380 `#xxxxxxxx` suffix reads as unparseable trailing input: `scantxoutset` answers
  `error code: -5, Invalid descriptor`. The default output therefore carries **no checksum**,
  which is what the only descriptor consumer in the Radiant ecosystem accepts. `--checksum`
  appends a real BIP380 checksum (the polymod, proven against the BIP's published
  `raw(deadbeef)#89f8spxm` vector) for Bitcoin-Core-lineage tools that demand one.

  Both chains are emitted, receive (`/0/*`) and change (`/1/*`). A watch-only import that takes
  only the receive descriptor does not report a smaller wallet — it reports a *wrong* balance
  that silently omits every change output, which after a few spends is most of the funds.

  The key-origin fingerprint is the **master** fingerprint, `hash160(master pubkey)[:4]`, exposed
  as `HdWallet.master_fingerprint()`. It is deliberately not `Xkey.fingerprint` on the account
  xpub, which is the BIP32 *parent* fingerprint (of `m/44'/<coin>'`, one level up) and differs for
  every account below depth 1. Using the parent there is the kind of bug that never surfaces in
  testing: the descriptor still derives every address correctly, so balances look right, and it
  only fails when a consumer tries to match the descriptor to a signing device.

  Hardened steps are written `h`, not `'`. Radiant Core accepts both (verified against a mainnet
  node), but a descriptor containing `'` cannot be pasted inside a shell's single quotes, and
  `radiant-cli` invocations are written exactly that way.

  Descriptor builders refuse any key that is not an xpub. This is not theoretical tidiness:
  `scantxoutset`'s own help documents the key as "an xpub/xprv", so the node would accept a
  descriptor carrying spending authority without complaint.

  The command's guidance was corrected while it was open: the previous "Safe to share with
  watch-only services" overstated the case. An xpub discloses every address the wallet will ever
  derive on both chains — a whole-history disclosure, permanent, and much larger than handing out
  one address. Both the `--help` text and the human-mode output now say so. See
  [Export a watch-only output-script descriptor](docs/how-to/export-a-watch-only-descriptor.md).

- **Multi-recipient FT airdrop — `glyph airdrop-ft`, `FtUtxoSet.build_airdrop_tx`,
  `GlyphBuilder.build_ft_airdrop_tx`.** One transaction paying N recipients, instead of N
  sequential transfers. The difference is not convenience: sequential transfers chain, each
  spending the previous one's change, so a failure partway leaves the set half-delivered with
  no way to tell which half from the token's ref alone. One transaction lands whole or not at
  all.

  Conservation goes through the existing path rather than around it — `select` for "do I hold
  enough", `FtUtxoSet.__init__` for the per-ref input check, and the same
  `ft_in - out == change` identity with `out = sum(amounts)`. No new code computes token
  amounts, so there is no new way to mint units.

  Two consequences of **1 photon = 1 FT unit** shape the builder, and getting the first one
  wrong in the first cut is what the regtest proof caught:

  - **A recipient's output value IS the units they receive**, so it is not a free parameter —
    it must equal the requested amount, not a dust constant.
  - **The fee therefore cannot come out of a token output**; doing so would silently burn
    units and short a recipient. It comes from plain-RXD `AirdropFunding` inputs, the same way
    `transfer-nft` already sources a separate input to move a dust-carrying singleton. Each
    funding UTXO carries its own key, so the RXD may live at a different wallet address from
    the token.

  The airdrop is correspondingly stricter than the single-recipient transfer about the inputs
  it will spend: it refuses an `FtUtxo` whose `value` and `ft_amount` disagree. On chain they
  are the same number, so a mismatch means the caller built the record from the wrong field —
  and it is not a modelling nuance here, it is a wrong transaction (`ft_amount > value`
  materialises more of the ref than the inputs carry and consensus rejects the broadcast;
  `ft_amount < value` routes the surplus photons to change or fee, burning units).
  `build_transfer_tx` still tolerates a mismatch because it does not size outputs from token
  amounts.

  Recipient outputs have a **1-photon** floor — the chain's actual rule
  (`GetDustThreshold` returns 1 unconditionally, `Radiant-Core/src/policy/policy.cpp:19-25`) —
  deliberately **not** 546, which would forbid airdropping 100 units of anything. `dust_limit`
  governs only the RXD change output's fold-to-fee threshold.

  The builder binds its fee floor to `gravity.fee_policy.RADIANT_EFFECTIVE_MIN_RELAY_PHOTONS_PER_KB`
  rather than restating it, and adds 2 bytes per input of sizing headroom before computing the
  fee: the trial and final passes sign different messages, so their DER signatures can differ
  in length and a fee sized purely off the trial can land *below* the rate it was built for.
  Radiant has neither RBF nor CPFP, so that transaction could not be repaired — it would hold
  its inputs until mempool expiry. The built transaction is re-checked against the rate before
  it is returned.

  **Proven on a node**, not just built: `tests/test_ft_airdrop_regtest_e2e.py` deploys a real
  FT and runs three recipients + change + ref-less P2PKH outputs past a live
  `radiant-core:v3.1.1` regtest node, confirms unit totals off the confirmed transaction, and
  carries a negative control — the same transaction with one recipient output inflated by a
  single unit is rejected with `mandatory-script-verify-flag-failed (Script failed an OP_VERIFY
  operation)`, which is the FT epilogue firing. A node that accepted everything could not have
  masqueraded as a pass.

- **Royalty payment — `pyrxd.glyph.royalty`, and `royalty=` on the FT airdrop builder.**
  `GlyphRoyalty` has been decoded from the Glyph envelope since 0.9.0 and never paid. It is
  paid now, and described accurately.

  **Royalties on Radiant are ADVISORY. They are not enforced by consensus.** This was
  established before any code was written, because getting it wrong would ship something that
  tells a creator they are being paid when nothing guarantees it. An FT lock's 12-byte epilogue
  enforces *ref conservation* — how many units may exist on the output side — and says nothing
  about where value goes; an NFT lock is a bare P2PKH behind a ref push. No covenant that ships
  in pyrxd references a royalty. Photonic Wallet reaches the same structural conclusion: in
  `royaltyCovenant.ts` the NFT at rest lives in the ordinary `nftScript`, enforcement exists
  only once a holder *voluntarily lists* it into a sale covenant, and that file's own "Honest
  scope" note records that it cannot stop a non-compliant seller or an out-of-band gift.
  Photonic's non-covenant `royalty.ts` layer is referenced only by its own unit tests. Full
  evidence in
  [`docs/solutions/design-decisions/royalties-are-advisory-not-consensus-enforced.md`](docs/solutions/design-decisions/royalties-are-advisory-not-consensus-enforced.md).

  So: `royalty_due = max(minimum, floor(sale_price * bps / 10_000))` — byte-for-byte Photonic's
  `calculateRoyalty`, so a pyrxd payment and a Photonic payment agree on the single-recipient
  path. Supplying a `royalty` to a builder **pays it by default**; `pay_royalty=False` is an
  explicit opt-out and the decision is recorded in the result either way. Payouts are plain
  25-byte P2PKH outputs, which carry no ref and therefore contribute to no conservation sum —
  the property that makes a royalty safe to bolt onto an FT transfer, now confirmed against a
  live node. Royalty addresses are finally *validated*: `GlyphRoyalty` only checks that the
  string is non-empty, so a typo used to survive minting and would have surfaced as a burned
  payment.

  Two deliberate deviations from Photonic on the `splits` path, both because its version can
  pay the creator less than the terms they recorded: `minimum` is honoured when splits are
  present (Photonic computes each split from `sale_price` directly and never consults it), and
  the residue — flooring loss plus any bps the splits do not cover — goes to the top-level
  `address` rather than being dropped. `sum(payouts) == royalty_due` exactly.

  Not built, deliberately: no `--sale-price` / `--royalty-address` CLI flags, because terms
  typed in by the person *paying* protect no creator — honouring a royalty from the CLI needs
  the creator's recorded terms, which means resolving a ref to its reveal transaction.

  And **no royalty on `build_nft_transfer_tx` or `FtUtxoSet.build_transfer_tx`**: neither has a
  plain-RXD input, so a royalty there could only be paid out of the token, burning units to pay
  a creator. The first cut of this work did exactly that on the FT transfer path — a pre-merge
  review measured a 5% royalty on a 1,000,000-photon sale costing the recipient **390,000
  units**. The parameter was removed rather than patched. A one-recipient `build_airdrop_tx`
  call is an ordinary transfer and can pay a royalty properly, because it is funded.

- **[`docs/concepts/glossary.md`](docs/concepts/glossary.md) — an A–Z glossary
  of Radiant and pyrxd vocabulary.** Deliberately excluded from the 0.12.0
  troubleshooting page as a separate item; this closes it. Roughly 50 terms
  across chain primitives (photon, ref/induction, `OP_PUSHINPUTREF` family,
  FORKID, `hashOutputHashes`, scripthash, dust floor, min-relay fee), Glyph
  (CBOR envelope, commit/reveal, the protocol-type enum, premine, carrier
  value), dMint (difficulty vs target, DAA modes, reroll), HTLC swaps
  (hashlock, `t_btc`/`t_rxd`/margin, the free option, griefing, RSWP, SPV,
  watchtower), and HD wallets (BIP32/39/44, `coin_type` 0/236/512, NFKD
  normalization, xprv/xpub, gap limit, WIF) — each grounded against the
  defining module or an existing doc rather than a general definition. Two
  entries record real shipped bugs this repo hit: the genesis-ref-vs-
  reveal-txid confusion (0.12.0) and the `MAX_SHA256D_TARGET / target`
  difficulty-multiplier-vs-expected-attempts trap (off by `2**33`).

- **dMint deploy-with-premine (V1 and V2) — `premine_amount` / `premine_pkh`, and
  `glyph deploy-dmint --premine`.** `GlyphBuilder.prepare_dmint_deploy` refused a premine at
  every entry point; that was the largest single deferral left in shipped code. A dMint deploy
  can now issue a fixed allocation alongside the mineable supply — a treasury, a fair-launch
  bootstrap, an airdrop float — in the same commit/reveal pair, instead of requiring a second,
  separate FT deploy under a different `tokenRef` that no miner's reward would ever be
  fungible with.

  The reveal gains exactly one output: the canonical 75-byte FT lock on `tokenRef`, byte-identical
  to the reward output a mint pays out (`build_dmint_v1_ft_output_script`), placed directly
  after the contract outputs. That position and shape are Photonic Wallet
  `createRevealOutputs` parity, and the shape is load-bearing: the premine pushes `tokenRef`
  with `OP_PUSHINPUTREF` (refType NORMAL), which is what the commit hashlock's
  `OP_REFTYPE_OUTPUT == OP_1` assert demands. Emitting it as a singleton would make the
  reveal unspendable. The contract carriers are untouched — still 1-photon singletons, which
  both covenants hardcode.

  **The premine is real photons the deployer funds**, not an accounting entry: 1 photon = 1 FT
  unit, so total issued supply becomes `reward × max_height × num_contracts + premine`. The CLI
  sizes the commit and the reveal fee for it, names it in the confirmation gate, and reports
  `premine`, `premine_outpoint`, `mineable_supply`, and `total_supply` in `--json`.
  `--premine-to` sends it elsewhere (default: the deploying wallet). If V2 metadata declares a
  `dmint.premine`, it must equal what the deploy emits — a token that mis-reports its own
  supply is refused rather than minted. The floor is 1 photon, not 546: Radiant-Core has no
  dust threshold at all (`GetDustThreshold` returns 1 satoshi, `IsDust` is `nValue <= 0` —
  `src/policy/policy.cpp:19-25`), which is also why every mainnet dMint contract sits at
  1 photon.

  Proven on a real `radiant-core` regtest node, not merely constructed
  (`tests/test_dmint_premine_regtest_e2e.py`, opt-in): for V1 **and** V2, the node accepts the
  premine reveal, the premined FT is spendable through the shipped
  `GlyphBuilder.build_ft_transfer_tx` path, and the contract still yields a PoW-mined claim
  afterwards — with a wrong-nonce negative control, so a node that accepted everything could
  not pass.

- **Offline / cold swap-recovery toolkit — `pyrxd swap recover-preimage`, `build-claim`,
  `build-refund`.** The human fallback for the page that the deadline-aware fee gate (below)
  now raises. Because Radiant has neither RBF nor CPFP, automation refuses to broadcast an
  unaffordable time-critical spend rather than emit one it can never repair; this is the
  other end of that page. An operator builds the covenant spend **cold**, reads every field,
  chooses the fee, and broadcasts it from their own node.

  **These commands are strictly read-only and never broadcast.** They print raw transaction
  hex — nothing more. That is the same posture `pyrxd swap status` already has, and it is
  what keeps the cold path outside the external swap audit gate. No broadcaster, coordinator,
  or key-holding leg is imported; a test asserts that at the source level, a second asserts no
  broadcast-shaped call exists on any path, and the chain fakes in the suite raise if their
  `broadcast` is ever reached.

  - **`swap recover-preimage`** scrapes the preimage `p` off the counter-chain (BTC witness or
    ETH calldata/log data) and re-verifies it. **Provenance is mandatory, including offline.**
    A scrape that accepts any 32-byte value hashing to `H` is a real vulnerability, not a
    convenience: two swaps can share a hashlock, so a transaction that merely *contains* a
    valid-looking `p` is not evidence that OUR counter-leg was claimed. Reusing the discipline
    proven in the watchtower's claim executor, the txid is re-derived from the fetched bytes
    and matched against the reported spender, the transaction must spend **our** funding
    outpoint (exact 36-byte wire prevout, never an offset), and only then is `p` scraped and
    independently re-verified. On Ethereum the equivalent bind is the per-swap-unique HTLC
    contract address: only calldata and logs bound to it are scanned. `--claim-tx-hex` /
    `--claim-tx-file` accept operator-supplied bytes for a fully offline run, and still
    require the funding outpoint.
  - **`p` is never read from the recovery file.** The harness JSON carries `preimage_p_hex`,
    but on a maker's host that copy may still be a **pre-reveal** secret — trusting it would
    manufacture a claim the operator is not yet entitled to make. Only the chain-scraped value
    is legitimate, and a chain-scraped `p` is already public, which is why printing *that* one
    is safe.
  - **`swap build-claim` / `swap build-refund`** rebuild the covenant from public parameters
    (fail-closed: the rebuilt scriptPubKey must equal the persisted one, so a wrong amount,
    pkh, or timelock cannot produce a spend of some other covenant) and print, beside the hex,
    the decoded output and who it pays, the fee, **the node's relay floor**, the
    **deadline-aware target** from `gravity.fee_policy`, and the CSV maturity state. The point
    is that a human sizes the fee deliberately. `build-refund` refuses an immature CSV by
    default; `--allow-immature` pre-builds it for broadcast at maturity.
  - **`swap status --check-chain` now also reads the counter-leg**, through that same
    provenance-checked path, so it can say the counterparty's claim has revealed `p` — the
    difference between "keep waiting" and "claim now", which the RXD covenant alone cannot
    show. It reports only that a preimage *is* recoverable; extracting it stays a separate,
    deliberate verb. With no locator or endpoint configured it reports `NOT_CHECKED` **with
    the reason** rather than failing, so a mid-incident operator still gets the covenant
    verdict.

- **ElectrumX server registry + request-level failover (`pyrxd.network.registry`,
  `pyrxd.network.failover`).** Until now there was exactly one hardcoded endpoint and racing
  happened only at *connect* time — once a socket was up, an endpoint that went away failed
  every wallet operation, and `ElectrumXClient._call`'s own docstring noted that "callers that
  want retry semantics should layer it above `_call`". Nothing did. `FailoverElectrumXClient`
  is that layer, strictly above the transport: it owns one client per endpoint and retries a
  failed call on the next one. Nothing was added to the reader loop, the id-correlation map,
  or `_call`.
  - **The shipped set is small and verified, not aspirational.** mainnet ships the two
    independent public servers (`electrumx.radiant4people.com:50022`,
    `electrumx.radiantcore.org`) that the watchtower already used, both re-confirmed live —
    same tip, both serving the mainnet genesis header. **testnet and regtest ship none**: no
    public Radiant testnet ElectrumX server was confirmed, and regtest is a local chain.
    Inventing a plausible host there would recreate the very bug fixed above.
  - **Node verdicts are never retried.** A `PolicyRejection` ("invalid", "underpriced",
    "dust") is an *answer*. Re-asking a different node is shopping for a server with laxer
    rules and it buries the reject reason.
  - **`call_extension` is not retried by default** — it reaches arbitrary indexer RPCs whose
    side effects this layer cannot know. Callers opt in per call with `idempotent=True`.
  - **`broadcast` IS retried, under stated conditions.** See *Upgrade notes* for the full
    argument; in short: the bytes are captured once so a retry can never be a *different*
    transaction, only transport failures trigger it, and a later endpoint answering
    "already known" is treated as success rather than a spurious failure for a transaction
    that is demonstrably on the network.
  - Configure with `electrumx_servers = [...]` (top level or per `[networks.<name>]`).
    Configuring a single endpoint keeps the previous single-server behaviour exactly.

- **Optional TLS SPKI pinning (`pyrxd.network.tls_pin`), off by default.** Ordinary TLS says
  "some CA vouches for this hostname", which a mis-issuing CA, a TLS-inspecting middlebox, or
  DNS hijack plus an ACME challenge all satisfy. Pinning the SHA-256 of the server's DER
  `SubjectPublicKeyInfo` closes that: a substituted server is refused before any RPC is sent.
  Format is the HPKP/`curl --pinnedpubkey` string (`sha256/<base64>`), so an operator can
  produce one with `openssl` (recipe in the module docstring). It is **opt-in** because a pin
  is a hard commitment to a key, and a routine operator key rotation would otherwise break
  every client at once and look exactly like an attack; a mismatch raises the new, distinct
  `TlsPinMismatchError` (a `NetworkError` subclass, so existing handlers still catch it) naming
  the observed pin so a rotation is a one-line config edit. A malformed pin is rejected at
  construction — a pin that silently fails to parse is a pin that silently does nothing.

- **External-miner progress frames (B3).** The dMint ETA work (#361) streamed live hashrate/ETA
  during a claim grind, but only for the bundled miner running in-process — a genuine external
  `--miner-cmd` binary got a static "no live progress" message, because the JSON-over-stdio
  protocol had no way to report progress. `mine_solution_external` now accepts a `progress=`
  callback: the miner MAY write zero or more optional lines to **stderr** while it searches
  (`{"progress": {"attempts": N, "elapsed_s": F}}`, one JSON object per line — see
  `docs/concepts/parallel-mining.md`). This needed no `protocol` version bump; it's purely
  additive on both sides — an old miner that has never heard of progress frames simply stays
  silent, and an old caller that never asks for progress is byte-for-byte unaffected (the
  no-progress path still uses the original single blocking `subprocess.run(...,
  stderr=subprocess.DEVNULL)` call, unchanged).

  Two things this had to get right, both load-bearing:

  - **The `stderr=DEVNULL` memory bound had to survive reading the stream instead of discarding
    it.** Opting into progress switches to a `Popen`-based reader
    (`_ExternalMinerProgressReader`) that retains only the single most-recently-parsed frame —
    a flood of a million lines costs CPU parsing JSON, never growing memory, because each new
    frame overwrites the last — and caps one unterminated "line" at 4096 bytes, dropping and
    resynchronizing at the next newline rather than accumulating an unbounded buffer against a
    miner that never emits `\n`.
  - **A progress frame can never be mistaken for a solution.** It lives on stderr, a stream the
    result parser never reads at all, and its parser (`_parse_external_progress_frame`) can only
    ever return an `(attempts, elapsed_s)` pair — there is no code path from a stderr line,
    however solution-shaped, to the nonce-verification logic.

  The bundled reference miner (`pyrxd.contrib.miner`) now emits these frames by default
  (`--quiet` suppresses them, same as the exhaustion message), demonstrating the extension
  end-to-end. Also confirmed while here: an external miner that exits immediately is reported
  as a failure (`ValidationError`), never as nonce-space exhaustion — the external-path
  equivalent of the parallel-miner immediate-death bug `_assert_workers_completed` guards
  against was already absent, and now has a regression test pinning it.

- **A normative specification of the Glyph token protocol —
  `docs/reference/glyph-token-protocol-spec.md`, in a new `Reference` section of the docs.**
  The protocol previously existed as code plus scattered prose; there was no single document a
  second implementation could build against. This one is precise enough to produce
  byte-identical envelopes, scripts, and refs: the CBOR envelope and its limits, the
  commit/reveal hashlock, ref derivation, every locking-script template with its opcode
  semantics spelled out, the validation rules in RFC 2119 terms, versioning, and a worked
  example anchored to the mainnet Glyph Protocol deploy (`a443d9df…878b` →
  `b965b32d…9dd6`) whose 65,569-byte CBOR body is already a checked-in fixture.

  It was derived from the source rather than from the existing docs, and that turned up four
  things worth knowing independently of the document:

  - **Canonical CBOR is a producer rule, not a validity rule.** pyrxd encodes with
    `canonical=True`, but the reference mainnet token does not: its map header is `b9 0006`
    where canonical form requires `a6`, and its keys are in insertion order. Re-encoding it
    canonically yields 65,565 bytes and a different payload hash. A verifier MUST therefore
    hash the bytes it received and MUST NOT reject a non-canonical envelope — decode-then-
    re-encode rejects the flagship mainnet token.
  - **FT conservation is `sum(in) >= sum(out)`, not `==`.** The epilogue opcode is `0xa2`
    (`OP_GREATERTHANOREQUAL`), so burning is permitted; the second check is that the number of
    outputs carrying the ref equals the number carrying the FT code-script hash. Several
    docstrings and one concept page said `==`; corrected below.
  - **The creator signature is computed over a non-canonical encoding** and covers pyrxd's
    decoded field set rather than the on-chain bytes, so adding an unknown top-level CBOR field
    does not invalidate it. Documented as a caveat, not changed — changing it would invalidate
    every existing signature.
  - **A CONTAINER built with a child ref is a 100-byte script no pyrxd classifier matches**;
    it reports as `unknown`, is skipped by `find_glyphs`, and cannot be transferred by
    `build_nft_transfer_tx`. Recorded in the spec's "underspecified" section.

  The spec also states plainly what is *not* enforceable: royalties, soulbound
  `policy.transferable`, container membership, `dmint.premine` consistency, and ref provenance
  are all advisory or off-chain concerns.

### Fixed

- **`pyrxd swap` fee'd every transaction at one-thousandth of Radiant's relay floor — the RSWP
  orderbook commands could not relay on mainnet.** Pre-existing, not a regression: the bug shipped
  with the orderbook CLI and every release since. `swap_book_cmds._estimate_fee` computed
  `(ctx.fee_rate * size + 999) // 1000`, treating `ctx.fee_rate` as photons per *kB*. It is photons
  per **byte** — `cli/config.py`'s `validated_fee_rate` enforces the relay floor in exactly those
  units, and every other call site in the tree agrees (`wallet.py` uses `size * fee_rate`,
  `glyph_cmds.py` converts *up* with `SatoshisPerKilobyte(fee_rate * 1000)`). Measured against the
  real `pyrxd.swap.rswp` builders at the default 10,000 photons/byte, comparing the fee the CLI paid
  to `ceil(size × effective_minrelaytxfee / 1000)` on the transaction's `GetTotalSize()`:

  ```
  command                        size   fee paid  required    verdict
  cancel v2 (RXD, self-funded)   192 B     6,000  1,920,000   320x short   WILL NOT RELAY
  post v2 (RXD give, RXD want)   426 B     4,500  4,260,000   947x short   WILL NOT RELAY
  post v2 (FT give, FT want)     512 B     4,500  5,120,000  1138x short   WILL NOT RELAY
  take v2 (FT demand, 2 fund)    740 B     8,300  7,400,000   892x short   WILL NOT RELAY
  ```

  Radiant has **neither RBF nor CPFP** (threat model S21; source lines cited in
  `gravity/fee_policy.py`), so such a transaction cannot be repaired by any means — it holds its
  inputs until the 8-hour mempool expiry. The fund-safety edge is `cancel`, which is the **only**
  hard revocation for a v2 order: a cancel that never relays leaves the order **still takeable at
  the original price** while the CLI prints a txid and reports success, so the maker stops watching
  an offer a counterparty can still accept.

  Two further defects surfaced while fixing the units, both of which would have re-created an
  under-fee by a different route once the ×1000 was corrected:

  - **The size model under-counted the transactions it was modelling.** `_TX_BASE_BYTES = 220` was
    smaller than the advert `OP_RETURN` alone (measured 226 B for an RXD/RXD order, 310 B for
    FT/FT, 314 B for a v3 covenant advert), and `_TX_PER_OUTPUT_BYTES = 40` could not cover a
    Glyph FT output (84 B). The modelled input/output counts were also fixed constants while
    `_MAX_FUNDING_INPUTS` is 8, so a wallet paying from 8 UTXOs built a 1,541-byte transaction
    against a 450-byte model — 3.4× under even with correct units.
  - **`_MIN_FEE_PHOTONS = 1_000` could never bind.** Three orders of magnitude below the floor for
    any real transaction, so it was not the safety net its placement in a `max()` implied.

  The fee is now sized from **the transaction's own serialized length**, not from a byte model:
  `_build_at_measured_fee` builds, measures `len(tx.serialize())` (plus 3 bytes per input of
  signature slack, the bound `glyph/ft.py` already measured for trial-vs-final DER length variance),
  and rebuilds if the seed was low. The size constants survive only to seed the first pass, which
  must pick funding before there is a transaction to measure; `_MIN_FEE_PHOTONS` is removed in
  favour of the size-derived floor. That floor is **bound to** `gravity.fee_policy`'s
  `DeadlineFeePolicy.min_relay_fee` rather than restated, so the swap CLI, the glyph builders and
  the HTLC stack cannot drift apart on what the node demands. A final `_assert_relayable` check
  refuses to hand back a sub-floor transaction rather than broadcasting one — including on the
  `--fee` path, which previously passed any operator-supplied number straight through. After the
  fix, every command clears the floor with 1.02×–1.43× headroom:

  ```
  command                        size   fee paid  floor      relays
  cancel v2 (RXD, self-funded)   192 B  2,500,000  1,920,000  yes (1.30x)
  cancel v2 (FT + fee funding)   422 B  4,290,000  4,220,000  yes (1.02x)
  post v2 (FT give, FT want)     511 B  6,580,000  5,110,000  yes (1.29x)
  take v2 (RXD demand, 1 fund)   407 B  5,800,000  4,070,000  yes (1.43x)
  ```

  Regression cover is `tests/cli/test_swap_fee_sizing.py` (29 tests), which asserts against the
  CLI's own surface — the fee printed in the confirmation summary versus the size of the bytes
  handed to `broadcast` — so the tests are expressible against the buggy code too. 28 of the 29
  fail on the pre-fix module. One existing fixture in `tests/cli/test_swap_covenant_cmds.py` was
  built on the buggy magnitude (a 1,000,000-photon offer commented "well above the estimated fee",
  which cannot in fact pay a ~1,920,000-photon cancel); it is re-funded rather than removed, with a
  note recording why the original number looked generous.

  **Operator note:** correct fees are ~1000× the previously-quoted ones, because the previous ones
  were wrong, not because anything got more expensive. At the relay floor a v2 order below roughly
  0.02 RXD can no longer pay for its own cancel from its own value and will draw a separate
  plain-RXD funding input; a wallet with no plain RXD will now be told so instead of building a
  transaction that could never confirm.

- **A refused (never-broadcast) covenant spend no longer charges the fee pool's cap**
  (`CappedFeeWalletSource.release_unspent`, `RadiantCovenantLeg._unspent_on_failure`). The fee input
  has to be dispensed *before* the transaction can be built — its value and script are inputs to the
  build — and the build refuses when that input cannot clear the node's deadline-aware relay floor.
  Nothing reached a node and no fee was paid, but the source had already committed the input and
  charged the cumulative cap. `watch/claim_executor.py` deliberately retries a `DECLINED` fee
  refusal on the next tick (correctly: the source is dispense-once, so the next dispense may be
  larger), so the refusals compounded. Measured on the pool shape an operator would actually
  configure — 7 × 500,000 + 1 × 20,000,000 photons, cap 20,000,000, floor ~2,670,000 for a 267-byte
  claim:

  ```
  FeePoolExhaustedError: capped fee cap reached: dispensing 20000000 photons would exceed
  total_cap_photons=20000000 (already dispensed 3500000). Fail-closed.
  ```

  Seven ticks broadcast nothing and burned 3,500,000 of the cap; the eighth could no longer reach
  the one input large enough to work. The covering UTXO was funded, unspent, and unreachable, and
  the asset ran out its deadline to the counterparty's CSV refund.

  The fix credits the cap back on any pre-broadcast failure, **without** rewinding the dispense-once
  cursor: no input can ever back two transactions, and a small head-of-line input cannot re-refuse
  forever while a covering input sits behind it. The broadcast itself is outside the guarded block —
  once bytes reach a node the input may well be spent, and crediting it then would under-count real
  spend against the cap. The report is duck-typed and optional, so a plain `FeeUtxoSource` keeps
  working. `docs/threat-model.md` **S21** claimed the executor "does not retry into a fee-pool
  drain"; that claim was wrong and has been corrected in place.
- **The cold recovery toolkit refuses an unbounded fee overpay** (`swap_recovery.select_fee_utxo`,
  `pyrxd swap build-claim` / `build-refund`). The covenant permits exactly one output, so there is no
  change and the **entire** fee input is paid to the miner. The selector picked the smallest UTXO at
  or above the target with no upper bound, so pointing the toolkit at an ordinary funded key holding
  a single 500 RXD UTXO burned **50,000,000,000 photons against a 2,660,000-photon target — 18,727×**
  — while the CLI printed that the fee "clears the deadline-aware TARGET". (`htlc_spend._check_carrier`
  claims to guard "a mistakenly-huge UTXO" but only ever checked the dust end.)

  A fee input above `10 ×` the requirement is now refused with an `OVERPAY` message naming the
  multiple and the ceiling; `--allow-overpay` burns it deliberately, and an explicitly named
  `--fee-utxo` is held to the same bar (naming a UTXO by hand is not consent to burn 500 RXD on a
  0.0266 RXD fee). The ceiling is a **multiple**, so a genuinely large requirement scales with it.
  `ColdSpend` gained `overpay_multiple` / `is_overpay`, and the human output now prints an OVERPAY
  verdict instead of a reassuring one.
- **`pyrxd swap build-claim` no longer builds against a 0-conf covenant.** ElectrumX `listunspent`
  returns mempool outputs, so `read_covenant_chain_state` resolved an unconfirmed covenant and the
  cold builders exited 0 against it. A spend of an unconfirmed parent dies with that parent, and
  with neither RBF nor CPFP its fee input then squats until the 8-hour mempool expiry — inside the
  `t_rxd` window the claim exists to beat. The automated path already enforced this
  (`radiant_leg._resolve_covenant`); the cold path now matches, with `--allow-unconfirmed` as the
  explicit override. `build-refund` is gated too: `--allow-immature` is about the CSV, not about the
  parent's existence on chain.
- **The external-miner stderr reader could grow without bound on a miner that never writes a
  newline.** `_ExternalMinerProgressReader` caps one physical line at `_PROGRESS_LINE_MAX_BYTES`
  (4 KiB) and its docstring promises that bound holds "however long the miner writes". The check
  was gated on `not skipping`, so the *first* overflow latched `skipping = True` and the cap was
  never evaluated again — the buffer then grew linearly with the stream until a newline arrived,
  which for a broken or hostile miner is never. Measured: **12,574,720 bytes** retained on
  12,582,912 bytes (12 MiB) of newline-free stderr.

  Latent until `0.13.0`, where the external path always ran `stderr=subprocess.DEVNULL`; the
  progress-frame extension now routes stderr through this reader (`miner.py:894-899`, reachable
  from `pyrxd glyph mine --miner-cmd`). The cap is now re-checked unconditionally, holding the
  buffer at `cap + one read chunk` for the whole of an unterminated line. Locked by
  `test_newline_free_flood_never_grows_the_buffer_past_the_cap`, with a companion test confirming
  the reader still resynchronizes at the first newline after a flood.

- **`glyph transfer-ft` could send the wrong number of FT units — up to the sender's entire
  balance.** Found while building the airdrop, in shipped code, not in the new work.

  `FtUtxoSet.build_transfer_tx` sizes the recipient's output as
  `rxd_in_total - fee - change_alloc`, not from `amount`. Under this module's original model —
  where `FtUtxo.value` and `FtUtxo.ft_amount` are documented as orthogonal — that is merely
  odd. On chain they are the same number: an FT's quantity **is** its output's `satoshis`
  (`docs/concepts/radiant-fts-are-on-chain.md`), which is exactly what the CLI constructs
  (`ft_amount = utxo.value`). Measured on a realistic holding — one 50,000,000-unit UTXO,
  `amount=250`, default fee rate:

  ```
  asked to send:                    250 units
  recipient output (units sent):    46,739,454
  change output (units kept):       546
  ```

  Not a rounding error — the sender's whole position, to a counterparty who asked for 250, with
  no error and no way back once confirmed. It stayed invisible because the offline test suite
  uses deliberately decoupled fixtures (`value=5_000_000, ft_amount=100`), and the one live
  regtest exercise of this path spent its balance **in full**, the single case where the two
  numbers agree.

  Three changes:
  - `glyph transfer-ft` now builds through `build_ft_airdrop_tx` with one recipient. That
    builder sizes each output from the units requested and pays the fee from a plain-RXD input,
    which is the only arrangement that can be correct. **The command now requires a little
    plain RXD**, exactly as `transfer-nft` already did — the token cannot pay its own fee
    without burning units.
  - `build_transfer_tx` **refuses** any input with `value == ft_amount` — i.e. what a real
    holding looks like — and names `build_airdrop_tx` in the error. It is kept for callers
    genuinely using the decoupled model, and should be folded into `build_airdrop_tx` and
    removed.
  - `tests/test_dmint_premine_regtest_e2e.py` moved to the airdrop path, so the live proof
    exercises the builder that is correct rather than the full-spend case that hid this.

- **That `value == ft_amount` tripwire was not a fix, and the fund loss was still reachable at
  ±1 photon.** A pre-release audit re-ran the original case against the guarded code:

  ```
  value == ft_amount      : refused (ValidationError)
  value == ft_amount + 1  : recipient = 46,749,455 units  (asked 250)   <- FUND LOSS
  value == ft_amount - 1  : recipient = 46,739,453 units  (asked 250)   <- FUND LOSS
  ```

  The guard fenced off one input shape and left `transfer_value = rxd_in_total - fee -
  change_alloc` exactly where it was. Enumerating the shapes someone thought of cannot make a
  wrong expression right, and the shape it did catch was the *only* one anybody had thought of.

  **`FtUtxoSet.build_transfer_tx` is now a single-recipient `build_airdrop_tx`** — one
  implementation, so the recipient output's value is `amount` by construction rather than by
  guard, for input shapes nobody predicted. It gains a `funding` parameter (as do
  `FtTransferParams` and `GlyphBuilder.build_ft_transfer_tx`); the `value != ft_amount` check
  that survives inside the airdrop builder is a fail-closed backstop against a caller who built
  `FtUtxo` from the wrong field, and correctness no longer rests on it.

  Pinned by a property/differential suite over a wide `(value, ft_amount, amount)` space
  (`tests/test_ft_transfer.py::TestRecipientAmountIsExact`, including a Hypothesis case over
  `ft_amount` up to 2**45 and every fee rate from the relay floor up): the recipient always
  receives exactly `amount`, `sum(ft_in) == sum(ft_out)`, and the delivered quantity is
  **byte-identical across a 45x range of funding sizes and fee rates** — the property the
  original bug violated. A further test asserts the transfer and a one-recipient airdrop
  serialise identically, so the two cannot drift apart again.

  **Breaking for library callers:** `build_transfer_tx` / `build_ft_transfer_tx` now raise
  without `funding` (previously they raised on every real FT holding anyway), reject a fee rate
  below Radiant's 10,000 photons/byte relay floor, and may emit a plain-RXD change output.

- **A `royalty` block in a metadata file was silently dropped.** `_read_metadata_file` never
  passed `royalty` to `GlyphMetadata`, so a creator could write a complete royalty block, mint,
  and end up with a token whose CBOR carried no royalty at all — with no warning, and nothing
  to notice afterwards except that no wallet ever showed one. Minting is one-way, so that was
  permanent for the token. It is parsed now, including `minimum`, `enforced` and `splits`, with
  every recipient address decoded before the mint rather than after. (This also means the
  manual `docs/red-team-checklist.md` step that asks an operator to confirm a royalty appears
  in the envelope can pass as written, which it could not before.)

  The CLI's pre-broadcast metadata summary now prints
  `(ADVISORY — recorded on chain, not enforced by consensus)` beneath any royalty, at the one
  moment a creator is still deciding.

  **Residual, found while fixing this and deliberately left in place:** the same loader still
  drops `creator`, `policy`, `rights` and `v`. `royalty` was fixed because B2 names it; the
  others are the same bug and need the same treatment. The most consequential is
  `policy.transferable: false` — a token a creator marked soulbound mints as freely
  transferable, silently. `docs/red-team-checklist.md` §5.1 now flags the `creator` step as a
  known-failing gap rather than leaving a red-teamer to conclude the summary is broken.

- **A `dmint` block in a metadata file was silently dropped too, which made the
  declared-vs-emitted supply guard unreachable from the only command that emits a premine.**
  `_assert_declared_premine_matches` exists to stop a token advertising a supply it does not
  mint. `_read_metadata_file` never set `dmint_params`, so every CLI `deploy-dmint` produced
  CBOR with no `dmint` object and the guard returned on its first line. Audit evidence: a
  metadata file declaring `"premine": 999999999` deployed against `--premine` unset was
  **accepted**.

  Worse, on the library path — where a caller *can* set `dmint_params` — only `premine` was
  reconciled. Supply is `reward * maxHeight * numContracts (+ premine)`, so checking one factor
  is not checking supply: metadata advertising `reward=10, maxHeight=10_000, numContracts=1`
  (100,000 total) deployed against the 3-byte ceilings genesises contracts minting
  **70,368,735,789,056,250** photons, a 7x10^11 divergence, with both premines 0 so the check
  passed.

  Two changes: `_read_metadata_file` parses an optional `dmint` block (CBOR field names;
  `algo` also accepts `"sha256d"`/`"blake3"`/`"k12"`), and the guard — now
  `_assert_declared_dmint_matches` — reconciles `premine`, `reward`, `maxHeight`,
  `numContracts`, `diff` and `algo`, reporting every mismatch in one exception rather than
  costing a re-broadcast commit per field. `daa` is deliberately not reconciled: V1 deploy
  params carry no DAA fields to compare against, and the mode changes how fast supply is
  issued, not how much. Declaring the block stays optional — a deploy that advertises nothing
  mis-advertises nothing.

- **`build_ft_airdrop_tx` appeared in no source document, and the one documented FT-transfer
  recipe always raised.** `examples/ft_transfer_demo.py` and the FT tutorial correctly set
  `ft_amount = u.value` — what a real on-chain FT looks like — and were therefore refused by the
  tripwire above on every input. The example now sources a plain-RXD funding UTXO (checking the
  on-chain script is a bare 25-byte P2PKH, so it can never spend a token to pay a fee) and reads
  the delivered quantity back off the built transaction before broadcasting rather than trusting
  that it equals `AMOUNT`. Verified by running it end to end against a stubbed node: 250 units
  requested, 250 delivered, 49,999,750 change, in a 507-byte 2-in/3-out transaction.
  `docs/how-to/transfer-a-glyph-token.md` gains a **From Python** section covering both builders.

- **A V1 dMint deploy could be refused because an integer in its payload happened to encode the
  bytes `61 76`.** The "V1 CBOR must not carry a `v` field" check searched the *serialised*
  payload for that pair — the CBOR encoding of the key `"v"` — which also matches the low two
  bytes of any integer whose value is `0x6176` (24,950), encoded `19 61 76`. A `reward: 24950`
  was enough. It asks the decoded map now. Found while adding the `dmint` block, which widened
  the surface.

- **`glyph deploy-dmint` under-sized the reveal fee, which could strand a confirmed commit.**
  The commit's vout 0 carries the only value the reveal ever gets, and it was sized from a flat
  `num_contracts × 260 + 400` byte estimate. Measured against the transaction the CLI actually
  builds, that estimate is short for **every V1 deploy with 2 or more contracts and for every
  V2 deploy** — it under-counts the per-contract ref-seed input and assumes a V1-sized 241-byte
  contract script when V2's is ~380. At `--num-contracts 50` the shortfall is ~6,600 bytes,
  i.e. the reveal is short by roughly 0.66 RXD of fee at the default rate. Because
  `Transaction.fee()` drops the change output rather than failing when the residual is too
  small, this surfaced as a silently over-paying reveal in the mild cases and an
  unbroadcastable one in the worst — after the commit was already confirmed and its value
  committed.

  The estimate is now computed from the real script bytes the builder produces (contract
  scripts, CBOR body length, premine and OP_RETURN outputs, worst-case push encodings), which
  is a tight upper bound — verified within 0.3–2% across V1/V2 × 1–50 contracts × premine
  on/off, with the change output now surviving in every case, so the surplus comes back to the
  deployer instead of going to the miner. A parametrised regression test asserts
  `estimate >= actual` over that same grid.

- **`--network` no longer selects a network while talking to a different chain
  (`Config.for_network`).** `for_network()` returned the **unchanged default endpoint**
  whenever the selected network had no `[networks.<name>]` block — and the default endpoint is
  mainnet's. On a stock config:

  ```
  --network regtest  -> network=regtest  electrumx=wss://electrumx.radiant4people.com:50022/   MAINNET
  --network testnet  -> network=testnet  electrumx=wss://electrumx.radiant4people.com:50022/   MAINNET
  ```

  A developer "testing on regtest" could broadcast a real transaction to mainnet while every
  status line said regtest. The fix has three parts:
  - **The top-level `electrumx` belongs to the top-level `network`, and nothing else.** It is
    no longer carried across a `--network` change. Resolution order is now: `--electrumx`
    flag → `[networks.N]` → the top-level endpoint *only when N is the config's own network* →
    pyrxd's shipped defaults for N.
  - **Fail closed when nothing resolves.** There is no guessing step. The resolved config
    carries a structured `EndpointGap` and every attempt to build a client raises it, naming
    the network, why the fallback was refused, the exact TOML table and key to add, the config
    file to add it to, and the one-off `--electrumx` escape. The failure is deferred to client
    construction (not config load) so offline commands — `wallet new`, the cold
    `swap build-refund`, `--help`, `setup` — still work on a machine with no endpoint for the
    selected network. Nothing that touches the network can proceed.
  - **The binding is verified, not merely declared.** New
    `ElectrumXClient.assert_chain(genesis_hash)` reads block 0 and compares the Radiant
    double-SHA-512/256 header hash against the expected genesis — mirroring
    `EthRpc.assert_chain`, which the ETH leg has had since it shipped. The failover client runs
    it once per endpoint before any read or broadcast, and a chain mismatch is **not** treated
    as a failover-able fault: it raises, because silently routing around a server that is on
    the wrong chain would hide both the misconfiguration and the attack. Genesis constants for
    all three networks were cross-checked against `Radiant-Core` @ `afdf57b1`
    `src/chainparams.cpp` **and** live nodes (mainnet against the reference node; testnet and
    regtest against a local `radiant-core:v3.1.1` container).

  `--network mainnet` is unchanged: same primary server, now with a second one behind it.

- **The swap harness recovery files now persist the locators the cold path needs.** All three
  gaps were verified against the writers: `scripts/dust_swap_run.py` printed the BTC HTLC
  funding outpoint but never wrote it; only `scripts/eth_swap_two_host.py` persisted the ETH
  contract address; and **no** writer persisted the covenant's `amount` parameter, which the
  covenant scriptPubKey is built from. The recovery file is written *before* funding so a
  crash cannot strand value, which is exactly why the post-funding locators were being lost —
  they existed only on the console. `scripts/_dust_swap_shared.py` gains
  `merge_into_mode_600()`, the atomic, still-owner-only update peer of the `O_EXCL`
  `atomic_write_mode_600()`, and the BTC/ETH runners use it to record
  `btc_funding_outpoint` / `eth_contract_address` / `rxd_covenant_amount`. The CLI reads them
  when present and accepts flags when they are not, so files written before this change
  still work.

### Security

- **The taker-side "did the maker actually lock the asset?" check now exists in the library**
  (`SwapCoordinator.taker_verify_asset_funding`, `RadiantCovenantLeg.verify_maker_asset_funded`).
  This closes hazard **HZ-1** of `docs/htlc-handshake-wire-format.md` — the mirror of HZ-3 above,
  and the cheaper attack, because the loss is the **whole** counter leg rather than a shortfall —
  and is recorded as threat-model **S24**.

  HZ-1 already stated the rule normatively: *"a taker MUST NOT fund the counter leg until it has
  confirmed the maker's asset lock on chain, at the agreed scriptPubKey, for the agreed value, at a
  depth the taker chose."* No library code enforced it. The check lived only in
  `scripts/btc_swap_two_host.py` and `scripts/eth_swap_two_host.py`, so any caller driving
  `SwapCoordinator` directly locked BTC (or ETH) against nothing. Driving the real coordinator
  against a chain where the covenant was never funded, on the pre-fix code:

  ```
  gate.ok=True | state=btc_locked | btc broadcasts=1 | radiant leg calls=[]
  ```

  `pre_btc_lock_check` returned `ok=True` and `taker_funds_btc` reached `BTC_LOCKED` having invoked
  **zero** methods on the Radiant leg — the library never read the Radiant chain. The maker holds
  both `p` and the BTC claim key from the moment it publishes the envelope, and the BTC claim leaf
  is `<H> OP_SHA256 OP_EQUALVERIFY <makerClaimPk> OP_CHECKSIG` with **no precondition that the asset
  was ever locked**, so a maker that locks nothing sweeps the taker's HTLC as soon as it appears.
  The taker's own refund does not open until `t_btc`. Loss: the full `btc_sats`.

  What the library now enforces, all fail-closed:

  - the covenant **scriptPubKey re-derived from the taker's own `terms`** (amount, `H`, the `t_rxd`
    CSV, both dest hashes, the asset REF) — never one the maker advertises — and a funded UTXO
    located at exactly that script;
  - the **on-chain value against `terms.radiant_amount` exactly**; an ambiguous UTXO set at that
    script refuses rather than picking one;
  - a **confirmation depth**. "Funded" alone is not enough: ElectrumX `listunspent` includes
    mempool outputs, so a maker can fund with a replaceable transaction, wait for the taker's lock,
    then double-spend the funding away — it still claims the counter leg with `p`, and the vanished
    covenant leaves the taker nothing to claim;
  - and the gate is **non-skippable**: it is step 5 of `pre_btc_lock_check`, and `taker_funds_btc`
    **re-runs** it immediately before the counter-leg broadcast, which is what closes the
    verify→lock TOCTOU. The re-run sits *before* the `SeenStore` reserve so the reserve keeps its
    "last step before the only broadcast" property and a refusal does not burn `H`.

  The depth pin reuses the existing policy knob: a real-value (`MarginPolicy.is_measured`) swap
  requires `rxd_claim_burial` confirmations on the covenant funding — the same depth the
  claim-finality gate requires of the taker's own Radiant claim — while an estimated/test policy
  defers to the leg's `min_confirmations` (the operator's `--taker-min-rxd-confs`). Same
  `is_measured` discipline as the ETH `finalized` pin and the maker-side BTC depth above.

  Both operator scripts now call the library version instead of carrying their own copy, so there is
  one implementation and no drift.

  **Breaking for direct `SwapCoordinator` callers, and for the `-m integration` suites.** A
  `radiant_leg` that does not implement `verify_maker_asset_funded` now fails the pre-lock gate
  closed (a leg that cannot be verified cannot be verified at all), and the maker's covenant must be
  funded and buried **before** `taker_funds_btc` is called. The six `-m integration` end-to-end
  suites still fund the covenant *after* that call — the pre-HZ-1 order the hazard names as unsafe —
  and must be reordered before they will pass. They are deselected from `task ci` and require live
  bitcoind/radiantd/anvil nodes, so that reordering is **not** included here and is a tracked
  follow-up rather than an unverified blind edit.
- **The ref-opcode walker diverged from Radiant consensus on `0xd4`–`0xd7`, and could report a
  phantom ref while dropping the real one.** `REF_OPCODES` was `frozenset(range(0xD0, 0xD9))` —
  the contiguous `0xd0`–`0xd8` range — and the walker advanced 37 bytes for every member.

  Radiant consensus consumes a 36-byte operand for exactly five opcodes: `OP_PUSHINPUTREF`
  `0xd0`, `OP_REQUIREINPUTREF` `0xd1`, `OP_DISALLOWPUSHINPUTREF` `0xd2`,
  `OP_DISALLOWPUSHINPUTREFSIBLING` `0xd3` and `OP_PUSHINPUTREFSINGLETON` `0xd8`
  (`GetScriptOp`, Radiant-Core `src/script/script.cpp:710-716`; `CScript::GetPushRefs`,
  `:586-590`). The four in between — `OP_REFHASHDATASUMMARY_UTXO`, `OP_REFHASHVALUESUM_UTXOS`,
  `OP_REFHASHDATASUMMARY_OUTPUT`, `OP_REFHASHVALUESUM_OUTPUTS` (`script.h:281-284`) — are
  operand-less stack operations that merely sit inside the same byte range.

  A `0xd4`–`0xd7` in opcode position therefore swallowed the following 36 bytes and desynchronized
  the walk. The failure mode is **layout-dependent**, which is what makes it dangerous: sometimes
  the walk resumes on a byte that is not a valid single-byte opcode and `TruncatedScriptError` is
  raised (fail-closed, merely wrong), and sometimes it resumes on one that is — `0x00` for any
  ref whose vout fits in one byte — and resynchronizes **silently**. Demonstrated on
  `[0xd4][0xd0][36-byte ref][P2PKH]`, where consensus sees one push-ref and the old walker
  reported a phantom ref shifted by one byte, with the real ref absent and no exception raised.

  This matters because `count_input_refs` / `is_token_bearing_script` classify **arbitrary chain
  scripts**, not just pyrxd's own: the dMint funding-UTXO guard (`glyph/dmint/chain.py`), the HTLC
  covenant phantom-ref guard (`gravity/htlc_covenant.py`) and the soulbound classifier
  (`glyph/soulbound_detect.py`) all build on them. A token-bearing UTXO misclassified as plain
  funding can be spent as a fee input, silently burning the token. pyrxd's own FT (75 B) and NFT
  (63 B) locking scripts contain no `0xd4`–`0xd7`, so simple pyrxd-generated tokens were never
  affected; the exposure is foreign covenants and any script using the REFHASH opcodes — which
  exist precisely for covenant use.

  A second walker had the same defect independently: `extract_owner_pkh`
  (`glyph/credential_binding.py`) hard-coded `0xD0 <= op <= 0xD8`. It backs the anti-rental
  credential gate, which compares the extracted owner against the swap's pinned payout. On a
  script where the consensus-correct walk finds two candidate pkhs and therefore refuses to name
  an owner (returns `None`, fail-closed), the old walk stepped clean over the first and
  confidently returned the second — a wrong owner presented as the right one. Both walkers now
  share the single `REF_OPCODES` constant, as do the two local copies in `htlc_covenant.py` and
  `soulbound_covenant.py` that already held the correct five-opcode set.

  Locked by `TestRefWalkerConsensusDifferential` (`tests/test_glyph.py`), which differentials the
  walker against a port of Radiant's `GetScriptOp` over every opcode `0xd0`–`0xd8` in varied
  positions plus a 3,000-script seeded sweep, and by three cases in `tests/test_credential_binding.py`.
  No conformance vector, golden fixture or existing test encoded the wrong behaviour: a sweep of
  1,285 hex blobs across `conformance/`, `tests/` and `src/pyrxd/` found zero whose ref-walk
  changes under the fix.

- **A token's royalty `minimum` was unbounded and paid by default, out of the funding inputs of
  whoever moved the token.** `GlyphRoyalty.minimum` only has to be `>= 0`; nothing at mint time
  and nothing on chain bounds it. `royalty_due` returned `max(minimum, pct)` with no ceiling, so
  a token declaring `minimum = 10**15` charged that against a plain transfer — a wallet that
  passed the royalty *because it was trying to be honest* paid it. Two bounds now:

  - **`royalty_due` is capped at `sale_price`.** A royalty larger than the consideration is not
    a royalty. `minimum` raises the payment toward the sale price and cannot raise it past.
    Behaviour change: a `minimum` with `sale_price = 0` now resolves to 0, which removes the
    flat-fee-on-a-gift reading the module used to document beside its own statement that "a gift
    has no price". That reading *was* the unbounded-spend path.
  - **`enforced` is honoured instead of ignored.** `pay_royalty` becomes three-way:
    `None` (the new default) pays iff `royalty.enforced`, `True` pays an advisory royalty
    anyway, `False` never pays. The flag is the creator's own statement about whether wallets
    should insist and it defaults to `False` everywhere a `GlyphRoyalty` is built; paying
    regardless spends the sender's photons on a payment the creator did not ask to be insisted
    on. Keeping the `True` override is what stops this collapsing into Photonic's behaviour,
    where "advisory" is implemented as "never paid".

  Royalties remain **advisory, not consensus-enforceable** — that is a documented design fact
  (`docs/solutions/design-decisions/royalties-are-advisory-not-consensus-enforced.md`) and
  nothing here changes it.

- **`glyph airdrop-ft` and `glyph transfer-ft` did not pin recipient addresses to the active
  network.** `address_to_public_key_hash` decodes any well-formed base58check P2PKH address and
  returns its hash160 whatever the version byte, so a testnet-prefixed address (`m…`/`n…`)
  pasted into a mainnet command produced a valid-looking PKH and an output locked to a script no
  mainnet key can spend. Tokens are not recoverable from that: no refund path, and no RBF to
  pull the transaction back. `wallet sweep` and `wallet send` have pinned the network for
  exactly this reason; both glyph paths now do the same. An airdrop file is where a stray line
  survives review, and it pays N recipients in one irreversible transaction.
- **A malformed WIF is no longer echoed back, disclosing the private key it failed to decode.**
  `pyrxd.base58.b58_decode` raised `ValueError(f"invalid base58 encoded {encoded}")`. `PrivateKey(wif)`
  reaches it through `decode_wif`, `swap recovery` reaches `PrivateKey(wif)` through `_pkh_from_wif`
  (both from an explicit `--wif` and from a `*_rxd_wif` field in a hand-edited recovery file), and
  the CLI error boundary prints `cause: {exc}` for anything that is not a `NetworkError`/`OSError`.

  So a WIF with **one** character outside the base58 alphabet — a line wrap, a stray space, an
  `O`/`I`/`l` typo — printed **51 of its 52 characters** to stderr, into terminal scrollback and
  into any pasted bug report. A few thousand checksum-verifiable candidates recover the key from
  that. Reproduced end to end; the regression suite
  (`tests/security/test_key_material_never_echoed.py`) measured 51/52 before the fix and 0/52 after.

  The fix is at the **source**, not at the call site, because the decoder cannot know what it was
  handed: by the time a string reaches `b58_decode` there is no type information left saying "this
  one is public". It now treats every input as secret and raises a new
  `pyrxd.security.errors.Base58Error` carrying a static message and `from None`, so the input cannot
  resurface through `__cause__` in a traceback either. Every other raise in the base58/keys/WIF path
  was audited for the same pattern and made static: the base58check **checksum mismatch** (which
  reported both the caller's trailing bytes and `hash256` over the decoded payload — for a mistyped
  WIF, that payload *is* the private key), `decode_address` (which echoed a WIF pasted into an
  address field verbatim), `decode_wif`'s unknown-version-byte branch, and the second, independent
  base58 implementation in `pyrxd.utils.from_base58`. The mistyped-xprv path through
  `Xkey.__init__` is closed by the same source fix.

  `Base58Error` subclasses **both** `ValidationError` and `ValueError`: `base58` raised a bare
  `ValueError` for the SDK's whole history and callers across the CLI, `hd`, and `gravity` still
  catch that, so the class widens rather than swaps.

- **A per-network `fee_rate` no longer bypasses the relay-floor guard.** `_validated_fee_rate` ran
  only in `load()`. `Config.for_network` applied `overrides.get("fee_rate")` from the
  `[networks.<net>]` table with no floor check at all — and `cli/main.py` routes **every**
  invocation through `for_network`. The guard added for the top-level key in `e0772e0` was therefore
  bypassable by moving the same value one table down: a top-level `fee_rate = 100` was correctly
  rejected, while

  ```toml
  network = "mainnet"
  [networks.mainnet]
  fee_rate = 100
  ```

  yielded `for_network("mainnet").fee_rate == 100` against a 10,000 photons/byte floor. Every
  mint/transfer/send then built ~100x under floor, and Radiant has **neither RBF nor CPFP**
  (threat-model S21), so those transactions cannot be bumped by any means and squat on their own
  inputs until mempool expiry (8h). The per-network value now goes through the same guard, the
  message names the `[networks.<net>]` table and the file rather than a top-level key that is not
  the one in force, and a non-integer value there is a typed `ValidationError` instead of a bare
  `int()` `ValueError` escaping the config boundary.

- **The network name is normalized and validated; an unknown one is refused.** `load()` took
  `PYRXD_NETWORK` / the config `network` key verbatim, with no `.lower()` and no membership test —
  the only check was a `strip()` truthiness test. `PYRXD_NETWORK=REGTEST` therefore produced a
  config whose network was the literal string `"REGTEST"`, and three things went wrong at once:
  the lowercase `[networks.regtest]` table never matched; `network == cfg.network` compared **equal**
  (both sides being the same env string), so the **top-level mainnet server list was inherited**; and
  `genesis_hash_for("REGTEST")` returned `None`, which made `FailoverElectrumXClient._client_for`
  skip `assert_chain` **entirely**.

  A run the operator believed was regtest talked to a mainnet server with the one check that would
  have caught it disabled. `--network REGTEST` was safe only by accident, because `click.Choice`
  lowercases it first. Names are now `strip().lower()`-normalized and checked against
  `KNOWN_NETWORKS` in both `load()` and `for_network()` (the latter because that is what the CLI
  always calls, and a library caller can build a `Config` without going through `load` at all), and
  `cli/main.py` reads the network back off the resolved config rather than reusing its raw input.

  Relatedly and independently: `FailoverElectrumXClient` now **fails closed** when
  `verify_chain=True` and the profile carries no genesis hash, instead of silently performing no
  chain check. A check that quietly turns itself off is worse than no check, because it is believed.
  Opting out requires the explicit `verify_chain=False`.

- **`_coerce_xpub` re-validates an `Xpub` instance instead of trusting its type.** The
  `Xpub`-instance branch returned `str(xpub)` with no re-validation while the string branch had an
  explicit raise. `Xkey.payload` is a plain mutable attribute and `Xkey.__str__` re-encodes it on
  every call, so an object that passed `Xpub.__init__` can afterwards be made to serialise an
  **xprv** (`xp = Xpub(str(acct)); xp.payload = master_xprv.payload`) — and the emitted descriptor
  would carry the wallet's spending key to wherever it was pasted. Not reachable from `src/` today;
  fixed anyway, because this is the boundary where a private key becomes a published string and the
  guard belongs there explicitly rather than resting on how every caller happens to construct its
  argument. The key body is now asserted to be a compressed public point (SEC1 prefix `0x02`/`0x03`),
  and the refusal message and its whole cause chain are checked to carry no part of the key.

- **`HdWallet.load_or_create(..., normalize=False)` refuses to create.** It silently **minted** a
  new wallet on the legacy unnormalized BIP39 seed when the path did not exist. That mode is a
  fund-recovery escape for pre-0.12.0 wallets with non-ASCII passphrases — there is nothing to
  recover at a path with no wallet on it, and the likeliest way to reach that branch is a typo in
  the path, which is exactly the failure `load_or_create` was split out of `load` to make visible.
  A wallet created that way derives from a seed no other BIP39 implementation reproduces. The load
  branch is unchanged.

- **`--fee-rate` is floor-checked, and its help text no longer says "per kB".** `wallet send` and
  `wallet sweep` validated only `> 0`, making the flag the one remaining path into a spend that
  could still set a rate the network will not relay (same no-RBF/no-CPFP consequence as above). The
  help said "photons per kB" while `hd/wallet.py` computes `fee = size * fee_rate` with size in
  **bytes** — understating the fee 1000x for anyone who read the help and did the arithmetic. Both
  now say "per BYTE" and both apply the relay floor, still before the mnemonic prompt.

- **`descriptor.verify_checksum` requires exactly one `#`.** `#` is a member of `INPUT_CHARSET`, so
  a doubly-checksummed string — `raw(deadbeef)#89f8spxm#4x0avkn4` — polymodded correctly and
  verified True, while Bitcoin Core's `descsum_check` rejects it and `descriptor_checksum` already
  refused to *create* one. Accepting what we will not emit, and what the consumer will not take, is
  the wrong half of that pair to be lenient in.

- **The maker-side "did the taker fund the right HTLC for the right amount?" check now exists in
  the library for a BTC counter leg** (`SwapCoordinator.maker_verify_counter_funding`,
  `BitcoinTaprootLeg.verify_counterparty_funded`). This closes hazard **HZ-3** of
  `docs/htlc-handshake-wire-format.md` — the BTC analogue of a gap fixed on the ETH side and
  labelled a red-team CRITICAL — and is recorded as threat-model **S23**.

  The swap runbook is taker-funds-the-counter-leg-first, maker-locks-the-asset-second, so the maker
  commits its own value against a leg the counterparty built. On BTC the coordinator previously
  **refused** to provide that check, on the stated grounds that "a BTC counter leg's funding target
  is pre-derivable and bound by the derive==promised gate". That reasoning was wrong twice over: the
  funding *address* is bound, but a P2TR scriptPubKey commits to the **taptree, not the output
  value**; and the amount bind that does exist lives inside `taker_funds_btc` — the *taker's own*
  method — which a hostile taker simply never calls, funding the freely-derivable HTLC address
  directly instead. A taker who funded the correct address short therefore passed every check in the
  handshake: the maker locked its asset, claimed the under-funded BTC (revealing `p`), and the taker
  claimed the full asset. The maker is paid less than the agreed price — a one-sided loss reachable
  in the intended two-party flow by anyone driving `SwapCoordinator` directly rather than the
  shipped operator script, which had its own copy of the check.

  What the library now enforces, all fail-closed:

  - the funding output's **scriptPubKey**, re-derived from the maker's own `terms` and compared
    against the real output read from the chain (never against the counterparty-supplied locator,
    every field of which is attacker-chosen — it can describe a correct HTLC tree while pointing the
    outpoint at a decoy the taker owns);
  - the **funded amount against `terms.value_amount` exactly**. Over-funding is rejected as well as
    under-funding, matching the existing taker-side bind: the claim leaf does not cap value, so an
    over-funded HTLC is a one-sided *taker* loss;
  - **confirmation depth**, and that the output is confirmed and unspent;
  - and the gate is **non-skippable**: `post_asset_lock_revalidate` refuses `BOTH_LOCKED` (the state
    that enables the `p` reveal) without a verified locator on the record, and **re-runs** the
    verification at asset-lock time, which is what closes the verify→lock TOCTOU — a reorg, or a
    taker who funds only after the maker looked, is caught there rather than after the asset moves.

  The depth pin reuses the existing policy knob rather than inventing a second notion of BTC
  finality: a real-value (`MarginPolicy.is_measured`) swap requires `btc_claim_reorg_depth`
  confirmations on the funding — PoW finality *is* a confirmation depth — while an estimated/test
  policy defers to the leg's `min_confirmations`. This mirrors the ETH gate's
  `block_identifier='finalized'` pin and the same `is_measured` discipline the N-floor and the
  cross-clock margin already use. **Operator note:** a mainnet run on a measured policy will now
  wait for that depth before the maker's asset lock is allowed to complete; the refusal is a
  retryable `InsufficientConfirmationsError` and leaves the record at `BTC_LOCKED`.

  `scripts/btc_swap_two_host.py` now calls the library version instead of carrying its own, so there
  is exactly one implementation. `MempoolSpaceFundingReader` and `MultiSourceBtcFundingReader` gained
  `read_confirmed_unspent_output` (Esplora status + tx + outspend, quorum'd in the multi-source case)
  so the check works where there is no local node; a reader that cannot answer it refuses the lock
  rather than proceeding.

  Adversarial coverage: `tests/test_btc_maker_counter_funding_adversarial.py` drives the real
  coordinator and the real `BitcoinTaprootLeg` against a hostile chain view — under-funded,
  over-funded, decoy scriptPubKey, insufficient depth, spent/unconfirmed, and verified-then-reorged.
  The under-funded case was confirmed to reach `BOTH_LOCKED` against a 70,000-sat HTLC on a
  100,000-sat swap before the fix.
- **A present-but-falsy `spent` no longer reads as UNSPENT** (`MempoolSpaceFundingReader.
  read_confirmed_unspent_output`). The guard was `bool(spend.get("spent", True))` with a comment
  claiming "missing/ambiguous -> treat as SPENT (fail-closed)", but the `True` default only covered
  a **missing** key: `{"spent": null}` — what an Esplora-shaped server emits for "no data" — and
  `{"spent": 0}` / `{"spent": ""}` / `{"spent": []}` all evaluated falsy and were read as unspent.
  `_MempoolHttpClient.outspend` only checked `"spent" in data`, so the null form passed the wire
  check too. Only the boolean `False` now means unspent; anything else refuses at both layers.

  This read backs the maker-side counter-funding gate added above, so a hostile or buggy source
  could present an already-swept HTLC output as live and the maker would lock its own asset against
  BTC that is already gone.
- **Fund-safety reads on the BTC path now survive a hostile server's non-finite numbers, and bind
  the transaction they were answered about.** `json.loads` accepts the non-standard `Infinity` /
  `NaN` literals, and `int(float('inf'))` raises `OverflowError` — which is not a `NetworkError` and
  was absent from the `(KeyError, IndexError, TypeError, ValueError)` fail-closed tuples, so a
  crafted response turned a value read into a bare traceback that escaped every `except
  NetworkError` on a value-moving path. (`network/confirm.py` already guarded this shape; the BTC
  reads did not.) Separately, `read_output_amount_sats` and `read_confirmed_unspent_output` never
  checked that `/tx/{txid}` echoed the txid they asked for, so a single malicious source could serve
  **another transaction's** favourable `(scriptPubKey, value)`. Both now refuse.
- **An "already known" broadcast rejection is honored only when a read-back confirms it**
  (`FailoverElectrumXClient.broadcast`). After a transport failure on one endpoint, a later endpoint
  answering RPC `-27` / `txn-already-known` was treated as success — so a hostile or broken
  secondary could make `broadcast` report a live transaction, and a live txid, for something no node
  ever accepted. The claim is now corroborated by asking that endpoint for the transaction and
  requiring the same bytes back; a node that cannot produce what it claims to hold is skipped like
  any other failure. Residual, stated plainly: an endpoint corroborates its own claim, so a fully
  hostile endpoint that both rejects with `-27` and echoes the bytes still passes — what this
  removes is the far cheaper failure of a `-27` backed by no transaction at all.
- **Deadline-aware fee sizing for time-critical HTLC spends.** The only fee guard on a
  Radiant covenant spend was a flat `if fee.value < 546: raise` — a Bitcoin dust floor. At
  the reference mainnet node's advertised `effective_minrelaytxfee` (0.10 RXD/kB) a covenant
  spend of a few hundred bytes needs on the order of **2,600,000 photons**, about **4,900×**
  that floor. Because the covenant enforces a single output there is no change, so the entire
  fee input is the miner fee — an under-sized fee UTXO produced a transaction no node would
  relay.

  This matters far more on Radiant than the same bug would on Bitcoin. **Radiant supports
  neither RBF nor CPFP** (verified against `Radiant-Core` @ `afdf57b1` and the live mainnet
  node): mempool conflicts are rejected outright (`txn-mempool-conflict`, no `bumpfee` RPC),
  and the miner selects on each transaction's *own* fee over its *own* size
  (`GetModifiedFeeRate()`), so a high-fee child cannot lift a low-fee parent. An under-fee'd
  time-critical claim or refund therefore **cannot be repaired by any means** — it squats on
  its own inputs until mempool expiry (`DEFAULT_MEMPOOL_EXPIRY` = **8 hours**). If the swap
  deadline falls inside that window, the asset is lost to the counterparty's refund. Fee
  pre-sizing is the only available control. (Conversely: BIP125 mempool *pinning* does not
  apply to Radiant, because nothing is replaceable.)

  New in this release:

  - **`pyrxd.gravity.fee_policy`** — a pure, injectable `DeadlineFeePolicy`.
    `min_relay_fee(size)` is the derivation `ceil(size × rate / 1000)`;
    `urgency_multiplier(blocks_to_deadline)` is a linear ramp above it inside a 6-block
    horizon (a documented **policy choice**, not a measured inclusion model — no Radiant
    fee/confirmation curve has been measured). The rate is a **parameter, not a constant**:
    `effective_minrelaytxfee` is node policy and moves, and
    `photons_per_kb_from_rxd_per_kb()` converts a `getmempoolinfo` reading directly.
  - **The relay floor is a gate; the urgency premium is only a TARGET.** `assert_fee_covers`
    raises **only** below `min_relay_fee(size)` — the node's real requirement — and otherwise
    *returns* the premium-inclusive `required_fee(...)` for the caller to log against and size
    its pool by. Gating on the premium would be a fund-loss bug, not a safety measure: the
    node would have accepted the transaction, refusing does not reduce the fee paid (the whole
    input is the miner fee on a single-output covenant), and on the claim path the
    counterparty's CSV refund then takes the asset. Because the premium *rises* as the
    deadline closes, a hard gate on it would refuse hardest exactly when claiming matters
    most — including `taker_claim_asset_from_vulnerable`, whose entire purpose is to race
    that deadline.
  - **`DeadlineFeePolicy` bounds its own injected rate.** In production the rate is read from
    a **node** (`getmempoolinfo`), so it crosses a trust boundary: a lying or misconfigured
    endpoint advertising, say, 0.00000001 RXD/kB would otherwise yield a "floor" of ~1
    photon/kB, thousands of times under the real requirement, and the resulting spend is
    unfixable for 8 hours. A rate below `protocol_floor_per_kb` is now refused at
    construction. That bound is **per-chain** (Radiant photons/kB vs Bitcoin sats/kB), and
    `allow_below_protocol_floor=True` is the explicit, greppable opt-out for regtest or a
    chain you control.
  - **`build_htlc_claim_tx` / `build_htlc_refund_tx`** now refuse to return a transaction
    below the relay floor, sized against `len(tx.serialize())` — the exact wire bytes,
    measured after signing, never an estimate. Both accept an optional `fee_policy`.
  - **`RadiantCovenantLeg`** computes the **deadline-aware** target immediately before
    broadcast. On the claim path blocks-to-deadline is `t_rxd − covenant confirmations` (the
    maker's CSV refund branch opens at that depth). Below the node's floor it refuses, logs at
    ERROR, and raises rather than emitting an unrepairable transaction. **Above the floor but
    below the urgency target it broadcasts and logs a WARNING** — inclusion may be slow, but a
    slow claim beats a claim that never goes out. Accepts an optional `fee_policy`.
  - **`watch/claim_executor.py`** maps a fee shortfall to `DECLINED` (which pages) with the
    exact shortfall, and **deliberately does not mark the swap seen**, so a later tick can
    still claim. `CappedFeeWalletSource` is dispense-once ("the returned UTXO is never
    returned again") and dispenses in pool order, so the next tick hands out a *different*,
    possibly larger input — a pool ordered small-first would otherwise have had its claim
    permanently disarmed by the first small dispense while covering inputs remained. Retry
    cost is bounded: the pool is capped and dispense-once, so its cursor advances at most one
    input per tick and cannot run past its own cap.
  - **`watch/executor.py`** (BTC pre-signed refund) declines a blob whose implied fee is not
    viable. Deliberately sized on a **lower bound** of the true vsize requirement, so it can
    never falsely refuse a refund the node would have accepted.
  - **No RBF or CPFP path was built, and none should be.** Both are absent from the chain;
    "just bump the fee" is Bitcoin semantics assumed onto a BCH-lineage chain. Recorded in
    `docs/threat-model.md` (**S21**) and `docs/runbooks/watchtower-operations.md`.

### Documentation

Three corrections from a pre-release audit, each verified against the code rather than restated.

- **`credential_ref` is off-chain policy, not a covenant binding** —
  `docs/htlc-handshake-wire-format.md` §4. The section claimed that because every negotiated
  Radiant parameter is substituted into the covenant bytecode, "this single byte-comparison
  revalidates all of them at once", and the `terms` table described `credential_ref` as a gate
  the taker must satisfy. `credential_ref` is the one exception, and a load-bearing one: no
  covenant builder takes a credential parameter (`gravity/htlc_covenant.py:391-419`), and the
  `btc-rxd-credential-gated` conformance vector's `covenant_scriptpubkey_hex` is **byte-identical**
  to plain `btc-rxd`. Enforcement is a pre-fund, off-chain check by whichever party runs it
  (`swap_coordinator.py:1241-1266`); nothing on chain stops an uncredentialed party who learns
  `p` and can produce the pinned holder script from claiming. §4 now carves the exception out
  explicitly, and the conformance suite **asserts** the SPK equality as the expected property
  (`test_credential_gating_does_not_change_the_covenant_spk`, plus a structural check that no
  builder has grown a credential parameter) instead of passing for the wrong reason — the gated
  vector previously re-derived correctly only because the builder was never told about the
  credential.

- **A measurably false claim about `decode_payload` removed** —
  `docs/reference/glyph-token-protocol-spec.md` §4.4. It stated the 100 KB `main.b` ceiling was
  enforced by the `GlyphMedia` constructor "but **not** by `decode_payload`… pyrxd decodes media
  it would refuse to construct". It does: `decode_payload` constructs a `GlyphMedia`
  (`glyph/payload.py:122`), so the cap in `glyph/types.py:116-117` fires. Measured — 100,000 bytes
  decodes, 100,001 raises `ValidationError`. The sentence is gone, the `main.b` case is added to
  §4.5's MUST-reject list, and both the boundary and a 150 KB body are now pinned by tests.

- **`genesis_ref` — what is actually enforced, and where** —
  `docs/htlc-handshake-wire-format.md`. The table said "Empty for `rxd`; 36 bytes for `ft`/`nft`"
  and cited `swap_state.py:339-341`, which only checks **non-emptiness**. The 36-byte length is
  caught later, fail-closed, at `htlc_covenant.py:194-195` — so a reader must not infer
  `len(genesis_ref) == 36` from `NegotiatedTerms` having accepted a document. And a non-empty
  `genesis_ref` on an `rxd` swap is accepted and silently ignored: it round-trips through the wire
  form and changes no derived value, so two `rxd` documents differing only there describe the same
  swap. A new sub-section states each case and where it is (or is not) checked, and three tests pin
  it. Documented rather than fixed — rejecting it would be a wire-format break.

- **The ref-opcode range corrected wherever it was stated as contiguous** —
  `docs/reference/glyph-token-protocol-spec.md` §2.2 (now carrying the full per-opcode table and
  the consensus citations), `docs/concepts/v1-mint-mechanics.md`, and the docstrings in
  `glyph/dmint/chain.py`. See the Security entry above.

### Upgrade notes

- **Operator-visible break: an unknown or mis-cased `network` name is now REFUSED at config
  load.** `PYRXD_NETWORK` and the config file's `network` key are `strip().lower()`-normalized
  and must be one of `mainnet` / `testnet` / `regtest`. `PYRXD_NETWORK=REGTEST` previously
  "worked" — by inheriting the top-level *mainnet* endpoint with the chain check silently
  disabled — and now resolves correctly to regtest; a typo such as `mainet` now fails with a
  message listing the known names instead of running against a chain it cannot verify.
  `PYRXD_NETWORK=` (empty) still means "unset" and falls through to the file/default.

- **Operator-visible break: a `[networks.<net>] fee_rate` below the relay floor is now REFUSED**,
  as a top-level `fee_rate` already was. If you carry a low per-network rate for a local regtest
  indexer, raise it to at least 10,000 photons/byte (the default) — a sub-floor transaction
  cannot be fee-bumped on Radiant and squats on its inputs until mempool expiry.

- **Operator-visible break: `wallet send --fee-rate` / `wallet sweep --fee-rate` now apply the
  same relay floor**, and their help text now correctly reads **photons per BYTE** (it said
  "per kB"; the code has always been per byte). The refusal happens before the mnemonic prompt.

- **Library break: `HdWallet.load_or_create(..., normalize=False)` on a path with no wallet file
  now raises `ValidationError` instead of creating one.** `normalize=False` is a recovery mode for
  pre-0.12.0 wallets; drop it to create a new wallet. The load branch is unchanged.

- **Library break: `FailoverElectrumXClient(profile)` with `verify_chain=True` (the default) now
  raises when `profile.genesis_hash is None`**, rather than skipping the chain check. Pass
  `verify_chain=False` to accept an unverified chain binding explicitly.

- **Library note: `pyrxd.base58` and `pyrxd.utils` decode failures now raise
  `pyrxd.security.errors.Base58Error`** with a static message that never contains the input.
  `Base58Error` subclasses both `ValidationError` and `ValueError`, so existing
  `except ValueError` and `except RxdSdkError` handlers keep working; only code matching on the
  *message text* needs updating.

- **Operator-visible break: `--network testnet` / `--network regtest` now REFUSE to run a
  network command unless you configure an endpoint for that network.** Previously they
  "worked" by using the mainnet server. Add to `~/.pyrxd/config.toml`:

  ```toml
  [networks.regtest]
  electrumx = "ws://127.0.0.1:50022/"
  allow_insecure = true          # required for plaintext ws://; regtest only
  ```

  or pass `--electrumx <url>` for a one-off run. The error message contains this snippet.
  `--network mainnet` needs no action.

- **`Config.electrumx` on a freshly `load()`-ed config is now `""` when nothing was
  configured, instead of the mainnet URL**, and `for_network()` takes a new keyword-only
  `electrumx_override`. Read endpoints from `Config.endpoints` (or `require_profile()`) after
  calling `for_network()`. Library users constructing `ElectrumXClient` directly are
  unaffected.

- **Broadcast retry semantics, stated explicitly.** `FailoverElectrumXClient.broadcast()`
  replays the *same serialised transaction* on the next endpoint after a **transport**
  failure. That is safe here for three reasons, and unsafe without them:
  1. The bytes are captured once, before the first attempt. The dangerous shape of this
     feature takes a *builder callback* and re-runs it — a rebuild can pick different UTXOs,
     a different fee, or a different signature, and broadcasting a different transaction that
     spends the same inputs is a double-spend attempt, not a retry. Radiant has **no RBF**
     (`src/validation.cpp:667` rejects any mempool conflict as `txn-mempool-conflict`), so a
     conflicting sibling cannot *replace* the original — but it can be the one that gets mined
     and strand the transaction the caller believes it sent. The signature is
     `broadcast(raw_tx: bytes)` precisely so the class cannot rebuild anything.
  2. The txid is a pure function of those bytes, so a retry cannot change the identity of what
     was sent, and a server returning a different txid is refused.
  3. Only transport failures trigger it. A node verdict is returned to the caller immediately.

  The failure this fixes is the **lost response** — the node accepted the transaction and the
  socket died before the reply. Retrying then is necessary, not merely safe: otherwise the
  caller reports failure for a live transaction. A later endpoint answering `txn-already-known`
  / `txn-already-in-mempool` / already-in-chain is therefore treated as success. On the *first*
  attempt that same rejection still raises unchanged — with no transport fault to explain it,
  "already known" is information worth surfacing.

- **Operator-visible break: a covenant claim/refund funded below the node's relay floor is now
  REFUSED at build time.** Previously it was built and broadcast, and then silently failed to
  confirm — which, given no RBF and no CPFP, was unrecoverable within the 8-hour mempool
  window. The refusal raises `InsufficientFundsError` (a `ValidationError` subclass, so
  existing `except ValidationError` handlers keep catching it) carrying
  `available` / `required` / `shortfall`, and the message names all three. `required` is the
  **relay floor**, not the urgency target — it is the number you must clear to get the spend
  relayed at all.
  **Action:** size fee UTXOs at **0.1–0.2 RXD** each rather than dust. If you target a node
  whose `effective_minrelaytxfee` differs from the 0.10 RXD/kB default, pass an explicit
  `fee_policy` instead of relying on the default.
- **Funding at the bare floor is not an error.** The urgency premium is a funding *target*.
  A spend that clears the floor but not the target still broadcasts; you get a WARNING and
  possibly a slower inclusion, never a refusal. Size the pool against
  `DeadlineFeePolicy.required_fee(size, blocks_to_deadline=0)` (3× the floor at defaults) if
  you want deadline-critical claims to carry headroom.
- The historical 546-photon dust floor is **retained** as a floor. It is now the cheap
  pre-check, not the requirement.
- **`DeadlineFeePolicy` now refuses a sub-floor `relay_fee_per_kb` at construction.** If you
  build a policy for a non-Radiant chain, pass that chain's own `protocol_floor_per_kb`
  (units are per-chain: photons/kB vs sats/kB) — `DEFAULT_BITCOIN_DEADLINE_FEE_POLICY`
  already does. For regtest or a chain you control, pass `allow_below_protocol_floor=True`.

## [0.13.0] — 2026-08-09

Feature release, and the follow-through on 0.12.0's security panel. Adds a **two-phase,
resumable Glyph mint** that makes the permanent-fund-loss window between commit and reveal
hard to fall into, and an **automatic second-channel escalation monitor** — the last open
piece of the watchtower's alerting chain. Alongside those, the remaining panel findings are
closed, including two the panel got subtly wrong (see `### Fixed`). No breaking-class
changes for an existing caller.

The cross-chain swap stack remains **unaudited** and the RSWP orderbook **experimental**.

### Upgrade notes

- **The watchtower heartbeat JSON gained `schema_version: 1`.** Additive, but a consumer
  asserting an exact key set will need updating. The escalation monitor refuses a payload
  shape it does not recognise, which is the point of the field.
- **`--ack-inbox` now refuses to start when the alerter cannot honour it.** Unreachable via
  the shipped `pyrxd-watchtower` (which always wires a `DedupAlerter`); it affects only
  programmatic callers assembling their own `Reconciler`. Previously that configuration
  silently destroyed every acknowledgement, so a refusal is strictly safer.
- **New console script `pyrxd-watchtower-escalate`** requires `--primary-webhook-url` (or an
  explicit `--allow-same-channel`) so that "escalate to a *distinct* channel" is enforced
  rather than assumed.

### Added

- **`pyrxd.glyph.mint` — a two-phase, resumable Glyph mint facade** (`GlyphMinter`).
  `commit_nft`/`reveal_nft` and `commit_ft`/`reveal_ft` are separable phases; `mint_nft`
  and `deploy_ft` compose each pair. The minter owns what every caller was
  re-implementing around `GlyphBuilder`: UTXO selection, sizing the commit so the reveal
  can pay its own fee, signing, the pre-broadcast fee guard, and confirmation polling.
  No new protocol code — the builders, `pyrxd.glyph.fees` and
  `pyrxd.network.wait_for_confirmation` already existed; this is the plumbing between
  them.
  - **Persistence is a required constructor argument, not an optional keyword.** The
    commit output is a hashlock (`OP_HASH256 <payload_hash> OP_EQUALVERIFY`) with no
    owner-only spend path, so losing the exact CBOR bytes between the commit and the
    reveal makes it **permanently unspendable**. An optional `persist=None` would default
    that fund-safety mechanism to OFF on the most discoverable method in the module.
    `JsonFilePendingStore` is the implementation; opting out means naming
    `UnsafeNullPendingStore`, which warns when constructed.
  - The `PendingMint` is written **before** the commit is broadcast — one `0600` file per
    record in a `0700` directory, `os.open`-created at mode (not `chmod`ed afterwards),
    `fsync`ed, `os.replace`d, then **read back and compared**. The read-back also runs in
    the minter, so it covers third-party stores whose `save` silently drops the record.
  - `PendingMint` carries `cbor_bytes` as **bytes** (hex only at the `to_dict` boundary),
    validates every field in `__post_init__`, and `from_dict` **rejects** an unrecognised
    `schema_version` rather than best-effort parsing a record that decides whether an
    output can be spent.
  - Before a reveal is built, the stored payload is re-hashed and the commit script
    rebuilt from it. A mismatch — tampered CBOR, a flipped NFT/FT flag, the wrong wallet —
    is refused instead of broadcast.
  - Protocol mixes whose reveal is a different shape (MUT, CONTAINER, WAVE, DMINT) are
    refused at commit time; committing to a reveal the facade cannot build would strand
    the output. Use `GlyphBuilder` directly for those.
  - Note on reproducibility: `encode_payload` is canonical CBOR, so identical metadata
    does re-encode to identical bytes. The bytes are stored because `GlyphMetadata`
    carries `created`/`commit_outpoint` and callers routinely stamp timestamps into
    `attrs`, so the metadata may not be reproducible in practice — not because the
    encoding is non-deterministic.
- **`pyrxd.glyph.mint.build_reveal_unlock_template`** — the Glyph reveal unlocking-script
  template, which existed in four copies (`pyrxd.cli.glyph_helpers` plus one in each of
  the three `examples/*.py` mint scripts). Each copy restated the estimated unlocking
  length that `pyrxd.glyph.fees` sizes the reveal fee from; a copy that drifted low would
  make the fee guard under-estimate and pass, stranding the commit.
- **`pyrxd.glyph.fees.commit_value_for_reveal`** (with `MIN_COMMIT_OVERHEAD` and
  `REVEAL_SIZE_SLACK_BYTES`) — promoted from a private helper in `pyrxd.cli.glyph_cmds`
  so the CLI and the new facade size commits from one function rather than two
  fund-safety constants free to drift apart.
- **`HdWallet.privkey_for_address`** — address → signing key via the recorded derivation
  path (one `ckd` chain, not a scan). The minter never persists key material, only the
  funding address, so the reveal has to re-derive the key that spends the commit.

- **Watchtower second-channel escalation monitor** (`pyrxd-watchtower-escalate`,
  `pyrxd.gravity.watch.escalation`). A third, separately-supervised process that reads the
  heartbeat's `unacked_critical` count and pages a **different** channel when a CRITICAL
  claim/squeeze page stays unacknowledged. The dead-man's-switch answers *is the tower alive?*;
  this answers *is the operator alive?* — the case the primary channel cannot report on itself
  (a muted app, a dead webhook receiver, a phone in a drawer). Previously the count was published
  but had no consumer: escalation was a manual, external step.
  - The threshold is measured in the **tower's** clock (deltas between beat `ts` values), not in
    monitor iterations — the monitor does not tick with the tower, so a tick-based threshold would
    fire at a wall-clock time that silently depended on the tower's poll interval.
  - `{first_unacked_ts, last_escalated_ts, fired}` is persisted `0600` beside the heartbeat
    (atomic tmp + `os.replace`), so a crash-restart loop cannot defer escalation indefinitely by
    rewinding an in-memory countdown.
  - Fail-closed reading of the count: an **absent** `unacked_critical` key refuses startup (it
    means the producer is not wired, which is not "zero"); the `-1` sentinel the tower writes when
    its count source raises **escalates immediately** (blind, not healthy); a **stale** beat does
    not escalate at all but emits one edge-triggered WARN, so the dead-man's-switch keeps sole
    ownership of the "tower is down" alarm and the escalation channel still proves it is alive.
  - Channel distinctness is **enforced**: the monitor refuses to start when its `--webhook-url`
    equals the tower's `--primary-webhook-url` (normalized compare) unless `--allow-same-channel`,
    and warns when the two merely share a host.
  - Recovery: an INFO page and a full state reset when the count returns to zero.
- **`schema_version` on the watchtower heartbeat JSON** (currently `1`). Purely additive —
  `heartbeat_age_s` and `DeadMansSwitch` read only `ts` — but it lets a consumer that interprets
  *more* than `ts` refuse a payload shape it does not know. The escalation monitor does exactly
  that. Upgrade the tower before the monitor.
- **`pyrxd.glyph.fees.measure_reveal_fee`** — measures a built reveal transaction
  instead of estimating one from shim scripts. Public because the independent
  pre-broadcast check is worth running from any commit/reveal flow, not just the CLI's.
- **`pyrxd.gravity.watch.AckingAlerter`** — a runtime-checkable protocol for an alerter
  that can consume operator acknowledgements. Deliberately separate from the
  reconciler's `Alerter` port, which does not need `ack` and should not require it of
  third-party alerters.

### Fixed

- **Flaky property test in `tests/test_eth_rxd_timelock.py`** (`test_converter_invariants_or_failclosed`,
  pre-existing and reproducible on released 0.12.0). The assertion `t.value * interval <= budget`
  failed by ~1e-11 s at `eth_timeout=54294, m4=4904, interval=1.1`. **The production function is
  unchanged** — `floor(budget / interval)` is the right, conservative choice. The failure is
  floating point on both sides of the comparison: the test recomputes the product as a double,
  *and* the production division itself rounds the true quotient (44899.999999999996) up to exactly
  44900.0, so `floor` returns one block above the exact floor. The combined overshoot is bounded
  by ~2 ULP of the budget (measured worst case: 1 ULP), against a real overshoot that would be at
  least one whole block — `interval` >= 1.0 s. The assertion now allows 8 ULP and explains why.

- **The watchtower's LOG heartbeat never saw the un-ACK'd CRITICAL count.** `run.py` wired
  `unacked_critical` into the *file* heartbeat but built `default_heartbeat` without it, so the
  log side fell back to its "not wired" `-1` forever: the tick line reported `unacked_critical=-1`
  next to a file heartbeat carrying the real count, and the ERROR-level escalation that fires on
  `unacked > 0` could never trigger (`-1` is not `> 0`).

The rest of this section is follow-ups to the eight-reviewer security panel run against
0.12.0. All MEDIUM; no fund-safety blocker among them. Each was re-verified against the
code before it was changed — one reviewer claim is corrected at the end rather than acted
on.

- **SDK exceptions are picklable again.** `ConfirmationTimeoutError` and its base
  `InsufficientConfirmationsError` take keyword-only arguments and derive `args` from
  them, so the `BaseException.__reduce__` default — which replays `args`
  *positionally* — raised `TypeError: __init__() takes 1 positional argument but 2 were
  given`. That broke `pickle`, `copy.copy`, and re-raising an SDK error across a
  `ProcessPoolExecutor` boundary, where the real failure was replaced by an opaque
  unpickling `TypeError`. `RxdSdkError.__reduce__` now rebuilds without replaying
  `args` through `__init__`, so **every** exception in the family round-trips —
  including any future keyword-only subclass. A parametrized test constructs every
  exported exception class by introspecting its signature and round-trips it, and fails
  loudly if a new constructor parameter appears that it does not know how to supply.
- **The reveal-fee guard is a real check, not a tautology.** `glyph mint-nft` and
  `glyph deploy-ft` sized the commit output from `estimate_reveal_fee` and then
  "verified" that same estimate with `check_reveal_funding` — but the commit value is
  `carrier + max(floor, estimate.fee + slack)`, so the check could never fail. It read
  as a fund-safety backstop and backed up nothing. Both commands now build the reveal
  transaction *before* broadcasting the commit (against a placeholder commit txid; a
  txid is 32 bytes whatever its value, so the size is identical) and measure the real
  thing with the new `pyrxd.glyph.fees.measure_reveal_fee`. The guard now fires if the
  estimator's shim — its prefix constant, locking-script sizes, or assumed output set —
  ever stops describing the transaction the CLI actually builds, which is the drift that
  would strand a commit output. The estimator itself was independently swept for
  under-estimates and found sound; this is about the *second* check being real.
- **`REVEAL_SIG_PREFIX_BYTES` has one definition.** `pyrxd.glyph.fees` defined `107` and
  `pyrxd.cli.glyph_helpers` hard-coded the same literal, with the fee module's comment
  naming the CLI-private helper as the source of truth — the wrong direction. Drift
  would have made the fee guard under-estimate *and* pass. The CLI now imports the
  constant.
- **The confirmation-timeout hint named a flag that does not exist.** It told the user
  to "re-run with `COMMIT_TXID=<txid>` to resume reveal". No such option or environment
  variable exists in the CLI — that spelling comes from the standalone `examples/*.py`
  demo scripts, which carry their own hard-coded metadata and cannot resume a CLI mint.
  Because the commit script has no owner-only spend path, a confirmation timeout can
  strand real value, so this sent a user with money at stake to a nonexistent recovery.
  The hint (and the matching section of the troubleshooting how-to) now describes the
  recovery that works: rebuild the reveal via `GlyphBuilder.prepare_reveal` from the
  same unmodified metadata file and the same wallet. Tests assert the hint names no
  undeclared flag and that the described procedure reconstructs a reveal satisfying the
  commit script's payload-hash covenant.
- **A hostile ElectrumX message no longer stalls the client's event loop.**
  `_sanitize_server_message` ran `splitlines()`, a per-character printability scan and a
  per-token `redact()` over the *entire* message before clipping the result to 200
  characters. Frames are capped at 10 MB and this runs on the receive-loop coroutine, so
  a large message blocked every other request in flight — measured **201 ms** on a 10 MB
  single-line message and 281 ms on 10 MB of short tokens, repeatable on every RPC
  error. The message is now clipped to 8 KiB *before* any of that work: the same two
  cases measure **0.2 ms** (~1000x). Sanitization semantics are unchanged — a
  parametrized test compares the output against the previous implementation verbatim for
  realistic messages, and a fragment left at the clip boundary is dropped rather than
  allowed to escape redaction.
- **The watchtower refuses `--ack-inbox` it cannot honour.** `Reconciler.alerter` is
  typed as the `Alerter` port, which declares `handle` and nothing else; `ack` belongs to
  `DedupAlerter`. The per-tick hook called `alerter.ack(...)` unconditionally, so with
  any other alerter it raised `AttributeError` inside a hook `run_loop` deliberately
  guards — the tower logged and kept running while `FileAckInbox.drain` had already
  claimed and deleted the inbox, destroying every acknowledgement in it, every tick. The
  shell now probes for the capability at startup (the same discipline already applied to
  `unacked_critical_count`) and refuses to start with a dead ACK path. Not reachable
  through the shipped `pyrxd-watchtower` entrypoint, which always wires a `DedupAlerter`;
  it bit programmatic callers assembling their own `Reconciler`.
- **`pyrxd.gravity.watch.run` passes `mypy --strict`** (14 errors → 0): missing
  annotations throughout, a `channels` list inferred as `list[LoggingAlertChannel]` that
  a `WebhookAlertChannel` could not join, and a `set.add()` return value used as a value
  in a dedup comprehension. CI's mypy scope is unchanged (`src/pyrxd/security/`) — this
  is a correctness cleanup, not a scope expansion.

## [0.12.0] — 2026-08-09

Correctness and hardening release. It fixes **four defects that could cost users funds or
strand assets**, closes a verified-exploitable local command-execution path in the watchtower,
and makes the watchtower installable for the first time. The cross-chain swap stack remains
**unaudited** and the RSWP orderbook **experimental** — an external audit and a genuine
two-party adversarial run are still the gates before real, adversarial value.

### ⚠ Breaking-class changes (read before upgrading)

Per [the versioning policy](docs/versioning-and-deprecation-policy.md), a `0.N → 0.N+1` minor may
carry breaking-class changes and must name them. These are they:

1. **BIP39 seeds change for non-ASCII passphrases.** Seeds are now NFKD-normalized, as BIP39
   requires. If you created a wallet with a passphrase containing non-ASCII characters, its
   derived addresses change and the wallet file no longer decrypts under the default path.
   **Your funds are reachable**: pass `normalize=False` to `HdWallet.load` / `from_mnemonic` /
   `discover` to derive the old seed and sweep to a conformant wallet. See
   [the recovery how-to](docs/how-to/recover-funds-across-wallet-paths.md). Inert for ASCII
   passphrases and for no passphrase, which is the overwhelmingly common case.
2. **`glyph mint-nft` and `glyph deploy-ft` report a different `ref`.** They now return the
   **commit** outpoint — the token's actual on-chain identity — instead of the reveal txid. Any
   ref you recorded from an earlier run is wrong and should be re-read from the chain. The tokens
   themselves were always correctly formed; only the reported identifier was wrong.
3. **The watchtower refuses configurations it previously accepted.** Secret and ACK-inbox files
   must be mode 0600 and owned by the running user; a symlinked secret file, a configured-but-empty
   secret, and an unauthenticated ACK inbox are all now refused. `--ssh-host` / `--ssh-container`
   no longer default to one operator's private infrastructure and are required when the ssh
   backend is selected. Existing deployments may need to `chmod 600` their files and add two flags.

### Added

- **`pyrxd.network.wait_for_confirmation`** — a public, testable confirmation poller
  with both time seams injected (`sleep` **and** `clock`, plus `max_iterations`),
  matching the pattern in `gravity.watch.daemon.run_loop` / `heartbeat.run_monitor`.
  It replaces the CLI's private `_wait_for_tx`, whose deadline came from
  `asyncio.get_event_loop().time()` — injecting a fake `sleep` did not advance that
  clock, so the timeout branch was unreachable in a test. It raises the typed
  `ConfirmationTimeoutError` rather than the CLI's click-based
  `NetworkBoundaryError`; `_wait_for_tx` is now just the click translation layer.

- **`pyrxd.network.electrumx.script_hash_for_script`** — derive an ElectrumX script
  hash from raw locking-script bytes. ElectrumX indexes *every* output, not just
  address-shaped ones, so this is what you need to ask for the history of a
  non-P2PKH script (the Glyph scanner uses it to find the reveal that spent a commit
  output). `script_hash_for_address` is now a thin wrapper over it.

- **`pyrxd.glyph.fees`** — reveal-size and reveal-fee estimation from the encoded CBOR
  payload (`estimate_reveal_fee`, `estimate_reveal_fee_for_metadata`,
  `check_reveal_funding`). The estimate runs the real `SatoshisPerKilobyte.compute_fee`
  over shim records rather than re-deriving the size arithmetic, so it cannot drift
  from the transaction the CLI then builds.

- **New typed errors** in `pyrxd.security.errors`: `InsufficientFundsError`
  (subclasses `ValidationError`, so every existing `except ValidationError` around the
  SDK's ~16 `"Insufficient funds…"` sites still catches it) and
  `ConfirmationTimeoutError` (subclasses `InsufficientConfirmationsError`, so a
  timeout stays distinguishable from a broken transport). `InsufficientConfirmationsError`,
  `PolicyRejection` and `FeePoolExhaustedError` were missing from the module's `__all__`
  and/or from `pyrxd.security`'s re-exports; all are exported now.
- **The HTLC watchtower's operational entrypoints are now pip-installable console
  scripts**: `pyrxd-watchtower`, `pyrxd-watchtower-deadman`, and `pyrxd-presign-refund`.
  Previously these lived under `scripts/`, which never ships in the wheel/sdist, so
  `pip install pyrxd` alone could not run them — a `[project.scripts]` entry point must
  resolve to importable package code. `watchtower_run.py`, `watchtower_deadman.py`,
  `watchtower_sshtr.py`, and `presign_refund.py` moved to `pyrxd.gravity.watch.{run,
  deadman, sshtr, presign}`; the old `scripts/` paths still work as thin back-compat
  shims (`python scripts/watchtower_run.py ...`, etc.). These are deliberately **separate
  console scripts, not `pyrxd` subcommands**: the tower's v2 refund path is a real
  (dust-capped, audit-gated) broadcaster, and the shipped `pyrxd` CLI has zero broadcast
  surface for the cross-chain stack by design.

### Security

- **The ssh-tr RXD reader's `ssh_host`/`container` constructor defaults are removed.**
  `SshTrRxdReader` shipped with `ssh_host="tr"` / `container="radiant-mainnet"` — one
  operator's private infrastructure hostname baked in as a default. Now that this reader
  ships in the public wheel (see Added, above), both are required keyword arguments with
  no default. The CLI's `--ssh-host` / `--ssh-container` flags are unaffected.
- **The watchtower dead-man's-switch's `--webhook-secret` is no longer inline-flag-only.**
  It previously accepted the HMAC secret only as a command-line argument, which is
  world-readable via `/proc/<pid>/cmdline` (`ps`) to any local user and captured in shell
  history. It now shares the tower's existing flag → 0600-file → env-var resolution
  (`--webhook-secret-file` / `PYRXD_WATCHTOWER_DEADMAN_WEBHOOK_SECRET`, and the same for
  `--webhook-auth-header` / `--webhook-auth-header-file`); the inline flag still works but
  logs a warning. The shared resolver also now verifies a secret file is mode `0600`
  before reading it (POSIX only), refusing a group/world-readable file rather than
  silently trusting it.

- **An empty webhook secret silently disabled HMAC signing.** `resolve_secret` returned
  `read_text().strip() or None`, and `WebhookAlertChannel` signs only `if self._secret`
  — so a truncated secret file, `--webhook-secret ""`, or
  `PYRXD_WATCHTOWER_WEBHOOK_SECRET=""` made the tower POST every page **unsigned**, with
  no warning. A *missing* secret file failed closed; an *empty* one failed open. A
  configured-but-empty secret (from any of the three sources) now raises. Leaving the
  secret entirely unconfigured still means "no HMAC" and is unchanged.

  **Operator impact:** a tower that was running with an emptied secret file or an empty
  env var now refuses to start instead of paging unsigned. Write a real secret, or drop
  the flag/env var.

- **The secret-file mode check followed symlinks and had a stat/read TOCTOU.** It called
  `Path.stat()` (which resolves symlinks), never checked `st_uid`, and then read the file
  through a *second*, unchecked lookup — so a 0600 symlink could point at a file the
  operator does not control, and the bytes read were not necessarily the bytes that
  passed the check. Credential files are now opened once with `O_NOFOLLOW | O_NONBLOCK`
  and validated by `fstat` **on that same descriptor**: regular file, mode `0600`, owned
  by the running uid, and read under a 64 KiB cap. A symlinked, foreign-owned, FIFO, or
  oversized secret file is refused. The gate stays POSIX-only — Windows/non-POSIX keeps
  the bounded read with no mode/owner enforcement rather than failing spuriously.

  **Operator impact:** a secret file reached through a symlink, or owned by a different
  user (e.g. root-owned, read by a non-root tower), now fails to start. Point the flag at
  the real file and `chown` it to the tower's user.

- **The pre-signed refund key file had no mode check at all.** `pyrxd-presign-refund
  --refund-key-file` read a 32-byte **private key** with no permission gate, while the
  same tower refused a group-readable *webhook secret*. It now goes through the same
  owner-only, no-symlink gate. **Operator impact:** a key file that is not `0600` (or is
  owned by another user) is now refused — `chmod 600` it.

- **The pre-signed refund sidecar was written non-atomically at the process umask.**
  `presign_refund` did `dest.write_text(...)` followed by `os.chmod(dest, 0o600)`, so this
  custody-sensitive artifact (a signed transaction paying the operator) existed
  world-readable at the ambient umask — typically `0644` — for the window in between, and
  a crash mid-write left a **truncated blob at the armed path** for the watchtower to
  load. It now uses the house convention (`mkstemp` + `fchmod(0o600)` + `fsync` +
  `os.replace`, as in `HdWallet.save`): the mode is set on the descriptor before any bytes
  exist, and the destination is only ever the complete file or the previous one.

- **The operator ACK inbox was an unauthenticated silencing channel.** Every line of
  `--ack-inbox` became a `DedupAlerter.ack(swap_id)`, which suppresses CRITICAL claim/squeeze
  **re-pages** and zeroes `unacked_critical` — the count an external monitor escalates on —
  and the file was read with no mode check, no owner check, no id validation, and an
  unbounded `read_text()`. Any local user who could write that path could quiet the tower
  during a claim race. `FileAckInbox.drain` now requires a `0600` regular file owned by the
  running uid (opened `O_NOFOLLOW | O_NONBLOCK`, validated by `fstat` on the same fd),
  caps the read at 64 KiB truncated to whole lines, drops ids that are not filename-shaped,
  and decodes with `errors="replace"` so one corrupt byte cannot destroy every pending ACK
  via the drain's `unlink`. A refused inbox fails closed **toward paging**: the claimed ids
  are dropped, an ERROR names the required `chmod`, and the CRITICAL pages keep firing.

  **Operator impact:** create the inbox owner-only —
  `install -m 600 /dev/null "$WATCHTOWER_ACKS"`. An inbox left at the default `0644` from
  `touch`/`echo >` is now refused and its ACKs are dropped (the tower keeps paging; it
  never goes quiet as a result of the refusal).

- **The watchtower entrypoints no longer raise bare `SystemExit` from library code.**
  `run.py`, `deadman.py`, `presign.py`, and `cli_secrets.py` moved out of `scripts/` and
  into the shipped package, where `raise SystemExit(...)` kills the process of any
  application that imports and calls them (`_build_rxd_source`, `_build_executor`,
  `_policy_from_args`, `resolve_secret`, `presign_refund`, ...). They now raise the typed
  `ValidationError`, and each module's `main()` is the single place that translates it to
  an exit code. **The observable CLI behavior is unchanged**: the same message on stderr
  and the same exit code 1; argparse's own usage errors still exit 2, and the timing
  preflight still exits 2.

### Fixed

- **A Glyph mint could strand the commit output on-chain when the metadata was large.**
  The reveal's scriptSig carries the entire CBOR payload, so the reveal's size — and
  its fee — scale with metadata size, and that fee is paid entirely out of the commit
  output. Both mint paths hard-coded a flat 5,000,000-photon commit value, which at the
  10,000 photons/**byte** minimum fee rate covers only about **230 bytes of CBOR**.
  Past that the reveal could not pay its own fee — and this was discovered only when
  the node rejected the reveal, *after* the commit was already broadcast, leaving its
  value in an output whose sole spending path could no longer be funded.
  `glyph mint-nft` and `glyph deploy-ft` now size the commit from the real reveal
  estimate and assert `commit_value >= carrier + reveal_fee` **before** broadcasting
  the commit, raising `InsufficientFundsError` (surfaced as a CLI `UserError`) that
  names the shortfall. The historical 5,000,000-photon overhead is kept as a floor, so
  small-metadata mints are unchanged.

- **Every ElectrumX RPC error was reported as a generic `NetworkError` with the
  server's message discarded**, which made `mandatory-script-verify-flag-failed`, dust
  and min-relay-fee rejections indistinguishable from a dropped socket — the masking
  that hid a dMint covenant-rejection bug for weeks. Node rejections now raise the
  typed `PolicyRejection` carrying a **sanitized** reason (first line only,
  non-printables stripped, long tokens run through `redact` — an ElectrumX reject
  reason has historically included the whole raw transaction hex — then clipped).
  Transport and protocol errors keep the original static description. `PolicyRejection`
  now also inherits from `NetworkError` alongside `CovenantError` so the ~30 existing
  `except NetworkError` handlers wrapping broadcasts do not silently stop catching
  rejections now that the class is actually raised.

- **`glyph mint-nft` and `glyph deploy-ft` reported the wrong genesis ref.** Both
  printed `<reveal_txid>:0`, but a Glyph token's permanent identity is its
  **commit** outpoint — that is what `prepare_reveal` embeds into the reveal's
  locking script, and what `extract_ref_from_{nft,ft}_script` reads back. Since
  `transfer-nft` / `transfer-ft` locate a token by the *extracted* ref, the
  identifier these commands printed could never be resolved by the commands meant
  to consume it. The ref is now the commit outpoint, matching the builders, the
  scanner, and `docs/tutorials/quickstart.md`.

  **Impact:** any ref recorded from a previous `mint-nft` / `deploy-ft` run is
  wrong and should be re-read from the chain — the token itself is unaffected and
  was always correctly formed on-chain; only the reported identifier was wrong.
  The commands' `commit_txid` / `reveal_txid` fields were, and remain, correct.

- **`GlyphScanner` returned `metadata=None` for every glyph on real chain data.**
  The scanner looked for the `gly` CBOR envelope in `inputs[0]` of the transaction
  named by `ref.txid` — but `ref` is the token's genesis outpoint, which is the
  **commit** outpoint (`prepare_reveal` embeds it into the reveal's locking script;
  `extract_ref_from_{nft,ft}_script` reads it back). A commit transaction's inputs
  are plain P2PKH funding spends and carry no envelope; the envelope is in the
  scriptSig of the input that *spends* `ref.txid:ref.vout`, i.e. in the **reveal**.
  Token discovery worked, so this failed silently: `pyrxd glyph list` showed every
  name as blank, and any `metadata.protocol` filter matched nothing. The bug dates
  to the scanner's introduction in 0.2.0 and was masked by test fixtures that put
  the envelope in `ref.txid` itself — a shape that cannot occur on chain.

  The scanner now resolves the reveal properly: if the UTXO's own source transaction
  spends the ref outpoint it *is* the reveal (freshly minted glyphs cost no extra
  round trip); otherwise the commit output's script hash is looked up via
  `blockchain.scripthash.get_history` and the transaction spending the ref is
  selected from it (ElectrumX has no "what spent this outpoint" RPC). Candidate
  fetches are capped so a padded history cannot cost unbounded round trips, and
  metadata is now resolved once per distinct `ref` rather than once per UTXO, so an
  FT split across many UTXOs no longer pays N lookups. `metadata` is still `None`
  when the reveal genuinely cannot be reached — a metadata miss never drops the
  token itself from the scan.

- **BIP39 seeds were derived without NFKD normalization** (`hd/bip39.py`). BIP39
  requires the mnemonic sentence and the passphrase to be NFKD-normalized before
  they enter PBKDF2. pyrxd hashed both raw, so two spellings a user cannot tell
  apart — `café` with a precomposed `U+00E9`, versus `e` + combining `U+0301` —
  derived **different seeds, and therefore entirely different wallets**. A wallet
  created this way is not reproducible by any conformant BIP39 implementation, so
  the funds in it could not be recovered in another wallet.

  **Who is affected:** only users who set a BIP39 passphrase containing non-ASCII
  characters not already in NFKD form. The fix is byte-for-byte inert for every
  ASCII passphrase (and for no passphrase at all), and both shipped wordlists
  (English, Chinese Simplified) are NFKD-stable, so the mnemonic side never
  diverged. Every existing derivation golden in the test suite is unchanged.

  **If you are affected:** pass `normalize=False` to `seed_from_mnemonic()`,
  `HdWallet.from_mnemonic()`, or `bip32_derive_xprv_from_mnemonic()` to reproduce
  the old seed and move the funds to a wallet derived the conformant way. That
  flag exists solely as a recovery path — it produces a wallet no other
  implementation can reproduce, and should not be used for new wallets.

- **The `normalize=False` fund-recovery escape was unreachable from the wallet
  persistence layer and the BIP44 helpers.** The BIP39 seed doubles as the wallet
  file's AES-GCM encryption key, so a wallet file saved by pre-0.11.3 pyrxd with a
  non-ASCII passphrase can only be decrypted by reproducing the old, unnormalized
  seed — but `HdWallet.load` / `load_or_create` had no way to request it and
  failed closed with a message pointing at the wrong causes ("wrong mnemonic,
  wrong passphrase, or ciphertext tampered"). Likewise `bip44_derive_xprv[s]_from_mnemonic`
  (and the deprecated `derive_xprv[s]_from_mnemonic` aliases) did not forward the
  flag, leaving the *default* derivation family with no route to the recovery
  mode, and `hd.discover` could only scan the conformant seed's paths. All of
  these now accept a keyword-only `normalize: bool = True`; the default behavior
  is byte-for-byte unchanged. The decrypt-failure message now names the legacy
  mode as a possibility — only when the supplied passphrase is actually changed
  by NFKD, so ASCII-passphrase users never see the noise — but the control flow
  stays fail-closed: pyrxd never silently retries with the other seed, so the
  legacy mode remains explicit opt-in. The recovery recipe (both symptoms and
  the sweep-off-the-legacy-seed procedure) is documented in
  `docs/how-to/recover-funds-across-wallet-paths.md`.

### Changed

- **The sdist is now a complete, auditable source release, and `check-manifest`
  actually guards it.** `check-manifest` has been a `test`-group dependency
  since early on, but had no `[tool.check-manifest]` config and no CI job
  invoking it, so it guarded nothing — running it found 511 git-tracked files
  missing from the sdist, including `CHANGELOG.md`, `SECURITY.md`,
  `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SUPPORT.md`, every `ci/*-pin.txt`
  hash-pin, and the entire `tests/`/`docs/`/`scripts/`/`examples/` trees. Added
  sdist-only `[tool.poetry] include` entries (via `format = ["sdist"]`, so the
  installed *wheel* is unchanged) for those plus `conformance/`, `docker/`, and
  `guides/`. Deliberately left out — and documented why in
  `[tool.check-manifest] ignore` — `.vscode/`, `.claude/`,
  `.pre-commit-config.yaml`, `.gitleaks.toml`, `.secrets.baseline` (editor/dev
  tooling, not source), and `docs/brainstorms/`, `docs/plans/`,
  `docs/_static/announce/` (working drafts and social-media collateral not
  curated for a release). `check-manifest` now runs in CI (`ci.yml`'s `test`
  job, once per push/PR rather than once per Python version) and in `task ci`.
### Added

- **dMint hash-rate benchmark + time-to-mint estimator.** New
  `pyrxd glyph dmint-estimate` and a matching SDK surface in
  `pyrxd.glyph.dmint` (`benchmark_sha256d`, `estimate_attempts`,
  `attempts_for_quantile`, `project_mint_eta`, `live_stats`). It answers
  "how long will this contract take me to mint?" and replaces the hardcoded
  "~1-2M h/s" guess that had been copied across `miner.py`,
  `contrib/miner/parallel.py`, and two concept docs.

  The three kinds of number are kept apart in the API, in the human output,
  and as separate top-level keys in `--json`:

  - **MEASURED** — the single-core SHA256d rate, benchmarked on the same
    `sha256(sha256(preimage + nonce))` chain the workers run (a test
    byte-matches the benchmark's first digest so a refactor cannot silently
    benchmark something else). During a grind, the *observed* aggregate rate.
  - **EXACT** — `p = target / 2**96` and `E[attempts] = 2**96 / target`,
    derived from the verifier predicate: `digest[:4] == 0` plus
    `int(digest[4:12]) < target` is exactly "the digest's top 96 bits are
    below the target", because the target is always under `2**64`. Plus
    p50/p90/p99 attempt counts.
  - **PROJECTED** — every ETA, and the `single-core × workers` aggregate
    rate they divide by. Cross-core scaling is *not* measured and real
    machines fall short of linear, so the projection reads high.

  Reported as a mean plus quantiles, never a countdown: mining is geometric
  and therefore memoryless, so hashes already spent do not shorten what
  remains. For the same reason V1's OP_RETURN rerolls do not perturb the
  estimate — chopping an i.i.d. hash stream into 2^32-nonce pieces leaves
  the total-attempts distribution unchanged.

  Note for anyone who has used `MAX_SHA256D_TARGET / target` as an expected
  attempt count: that is the *difficulty multiplier*
  (`target_to_difficulty`), low by a factor of ~`2**33`. At difficulty 1 it
  claims one expected attempt where the true mean is ~8.59 billion. The
  cross-check is pyrxd's own long-standing "~39% chance of a hit per V1
  sweep at difficulty 1" — which follows from the correct `p` and is now a
  unit test. The worked example in `mine_solution`'s docstring, which
  claimed a shifted target made the loop finish in milliseconds, made the
  same error and has been corrected: no target finishes fast, because the
  four-zero-byte prefix floors the mean at `2**33` attempts.

- **Live hash rate + ETA while `pyrxd glyph claim-dmint` mines.** Both
  in-process miners now take an optional `progress` callback
  (`callback(attempts, elapsed_s)`): `pyrxd.glyph.dmint.mine_solution` (and
  `mine_solution_dispatch` on its in-process branch) and
  `pyrxd.contrib.miner.parallel.mine`. The CLI renders it to **stderr** so
  stdout stays clean for `--json`; `--no-progress` silences it. In the
  parallel miner the workers publish their attempt counts at the *existing*
  65536-attempt poll checkpoint, and the parent's poll-join stays inside
  `_ensure_workers_terminated`, so the orphan-prevention guarantees are
  unchanged — including for a callback that raises, which is the supported
  way to impose a deadline. The regression suite for the original
  orphaned-worker leak passes unmodified, with a new case covering a SIGTERM
  that arrives while the parent is inside the progress-poll wait.

  **External `--miner-cmd` miners report no live progress.** The
  JSON-over-stdio wire protocol carries no progress frames and is
  deliberately not extended here (it would affect every third-party miner);
  the CLI says so and points at `dmint-estimate`. Tracked as a follow-up.

### Changed

- **`pyrxd glyph claim-dmint`'s default miner now runs in this process.**
  `--miner-cmd` unset previously spawned the bundled parallel miner as a
  subprocess (`python -m pyrxd.contrib.miner`); it now calls the same miner
  in-process. Same workers, same hashing, same full nonce-space sweep — the
  reason for that default was nonce-space coverage, which is unchanged — but
  the parent can now read the shared attempts counter and stream live
  progress. Workers are still `spawn`ed (not forked), so no wallet key
  material reaches them. Subprocess isolation remains available:
  `--miner-cmd "python -m pyrxd.contrib.miner"`.

  Two related adjustments: `--timeout` now caps a grind on *every* miner
  rather than only the external subprocess (same per-grind, reroll-on-expiry
  semantics as before), and `--workers N` sets the pool size.

- **`pyrxd.contrib.miner.parallel.mine` now raises instead of reporting a
  completed sweep when a worker dies.** A worker that exited abnormally never
  searched its slice, so `MineExhausted` was a lie — and an expensive one,
  since callers answer exhaustion by rerolling and grinding again. The
  failure this catches in practice: calling `mine()` from a `__main__`
  without an `if __name__ == "__main__":` guard, where the `spawn` start
  method makes every worker re-import it, re-enter `mine()`, and die in
  milliseconds. The CLI surfaces it with a fix hint.
### Documentation

- **New how-to: `docs/how-to/troubleshoot-common-errors.md`.** An "I got
  error X — what now?" index mapping concrete error strings and symptoms
  (a zero balance after wallet restore, `no single UTXO is large enough to
  fund the mint`, a reveal too large to fund its own fee, a stuck
  `claim-dmint`, a rejected broadcast, ElectrumX connection failures, the
  dMint v2 flag gate, and an FT/NFT silently counted as plain RXD) to their
  cause and a one-line fix, each cited to the file and line that raises it.

- **The sdist no longer packages gitignored build artifacts**, and `check-manifest` moved out
  of the local `task ci` chain into CI only. Poetry's `include` globs match the *filesystem*,
  not git, so `{ path = "docs/inspect_static" }` swept in the gitignored Pyodide wheels and any
  local `__pycache__` — un-reviewed binaries in a source release. A top-level `exclude` does not
  undo an explicit `include`, so the include is now narrowed to the tracked source extensions.
  For the same filesystem-vs-git reason, `check-manifest` fails on any working tree holding
  ordinary untracked scratch, which made `task ci` red during normal work; it now runs against
  CI's clean checkout where the check is unambiguous. Note a local `python -m build` on a dirty
  tree can still sweep untracked files into an sdist — releases are built by `publish.yml` from
  a clean checkout, so published artifacts are unaffected.

## [0.11.2] — 2026-08-07

Maintenance release. No functional, API, wire-format, or covenant-bytecode changes —
the shipped code is identical to 0.11.1 apart from one type-annotation reordering.
What changed is packaging metadata, dependency floors, and release tooling. The
cross-chain swap stack remains **unaudited** and the RSWP orderbook **experimental**.

### Changed

- **Runtime dependency floors raised** (visible in the wheel's `Requires-Dist`):
  `cryptography>=50.0.0` (was `>=49.0.0`, closing GHSA-g6cj-pr64-35w5),
  `aiohttp>=3.14.3` (was `>=3.14.1`), and `websockets>=16.1.1` (was `>=16.0`).
  Remaining constraints are unchanged — they are the literal PEP 508 expansion of the
  Poetry carets they replaced (#313, #327, #333, #339, #340, #341).
- **Runtime dependencies moved to PEP 621 `[project].dependencies`**, and dev/test/docs
  moved to PEP 735 `[dependency-groups]`. The built metadata and the
  `poetry install` set are unchanged; this only removes the last of the legacy
  `[tool.poetry.*]` dependency tables (#343, #344).
- **`[build-system].requires` raised to `poetry-core>=2.0.0`.** Building an sdist with a
  1.x poetry-core would silently produce a wheel with **no** `Requires-Dist`, since 1.x
  ignores `[project]` (#343).

### Fixed

- **CycloneDX SBOM generation has been silently failing on every release since the PEP 621
  migration** — no release back through v0.9.0 has an SBOM asset. `cyclonedx-py poetry`
  reads project metadata only from the legacy `[tool.poetry]` table with no PEP 621
  fallback, so it raised `KeyError: 'name'` on every run, masked by the step's
  `continue-on-error`. The publish workflow now uses `cyclonedx-py environment` against a
  fresh venv holding only the just-built wheel, with root-component metadata read from a
  `[tool.poetry]`-stripped copy of `pyproject.toml`. **0.11.2 is the first release to
  actually ship an SBOM** (#320).
- **The weekly atheris fuzz lane was broken** — the install step didn't work on Python
  3.12 and the SPV harness had bit-rotted against the current API. Both are repaired, so
  the scheduled lane runs again (#338).
- `EthRpc.get_logs`' `topics` annotation reordered to `list[str | list[str] | None] | None`
  for `ruff`/`mypy` union-ordering consistency. Type-checking only — no runtime behavior
  change (#342).

## [0.11.1] — 2026-07-14

Patch release. Fixes broken links on the PyPI project page.

### Fixed

- **README links 404 on PyPI.** All repo-relative Markdown links (`docs/...md`,
  `LICENSE`, `SECURITY.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `NOTICE`, `examples/...`)
  resolved fine on GitHub (which rewrites relative links against the repo) but 404'd on
  PyPI, which renders the README standalone against `pypi.org`. Every relative link is
  now an absolute URL — doc pages point at the published Sphinx site
  (`mudwoodlabs.github.io/pyrxd`), everything else points at the GitHub blob/tree view
  on `main`.

## [0.11.0] — 2026-07-11

Feature + swap-safety-hardening release. The headline is the **RSWP on-chain
orderbook** (the write side): an experimental swap-order subpackage and CLI for
posting/taking/cancelling/refunding orders through an on-chain covenant. Alongside it,
a full cycle of cross-chain HTLC swap-safety work — coordinator/leg refund-maturity
pre-checks, and extensive adversarial hardening of the two-party-adversarial-run tooling
(a chain-re-derivation verifier + two-host harnesses that live under `scripts/` and are
**not** part of the shipped wheel). Every addition is additive or opt-in; no breaking
API, wire-format, or covenant-bytecode changes. **The cross-chain swap stack remains
unaudited, and the RSWP orderbook is experimental — verify both yourself before moving
real value.**

### Added

- **RSWP on-chain orderbook (v3 covenant, experimental)** — the new `pyrxd.swap.rswp`
  subpackage: on-chain `reserve` / `post` / `take` / `cancel` / `refund` covenant flows
  (RXD, red-teamed), a maker offer lifecycle + fill-detection tracker, a pure
  market-maker quoting toolkit, and an (experimental) RXinDexer orderbook source adapter.
  Same-chain swaps gained FT-demand fills with per-ref conservation and NFT-singleton
  support (#276, #278, #279, #281, #282, #283, #284, #285).
- **`pyrxd swap orders | reserve | post | take | cancel | refund`** — CLI for the RSWP
  orderbook, sharing the existing `swap` command group (#277, #282).
- RSWP wire-format fuzz coverage, plus broader mutation / differential / conformance test
  hardening and a scheduled (weekly) fuzz CI lane (#275, #280).

### Changed

- **HTLC swap coordinator/leg safety.** A first-class `taker_observed_reveal` transition
  verifies an on-chain secret reveal (`sha256(p) == H` + per-swap provenance) before the
  FSM advances, removing a harness resume seam (#294). A role guard blocks a taker from
  calling the maker-side, self-stranding `maybe_refund_asset_on_maker_stall` (#292). BIP68
  CSV refund-maturity pre-checks were pushed into the RXD covenant, BTC, and ETH legs so a
  non-final refund is refused rather than left to node rejection under deadline pressure
  (#295, #296, #297, #301). "Not-yet-mature" now raises `NetworkError` (a transient,
  retryable condition) consistently across the coordinator and all legs (#301, #306, #308).
- `BitcoinCoreRpcSource` parses node BTC amounts with `parse_float=Decimal`, keeping the
  amount exact all the way into sat conversion (#308).
- **dMint V2 promoted from "Experimental" to "Working on mainnet today"** (closes #219). The
  implementation, a real mainnet deploy + PoW mint, and an on-chain adaptive-difficulty retarget
  were all proven and merged; the label now matches V1 — the same evidence class (node-consensus-
  validated + mainnet-proven), under the same blanket "unaudited primitives" caveat. The stale
  `allow_v2_deploy` opt-in note is dropped (that gate was removed in 0.9.0). *The cross-chain **swap**
  stack stays Experimental/unaudited — a different bar, gated on an external audit, not this cleanup.*

### Fixed

- RSWP audit follow-ups: a fill-tracker forgery gate, an order-book DoS bound, query/
  response correspondence, decoder parity with the encoder, and CLI take-consent (#289).

### Security

- The two-party-adversarial-run tooling (a chain-re-derivation verifier + two-host
  harnesses — **dev tooling under `scripts/`, not shipped in the wheel**) went through
  several adversarial red-team rounds. They found and fixed a CRITICAL asset-leg
  false-PASS (a decoy spend that paid the right party but never consumed the covenant
  outpoint, #288) and a series of subsequent false-PASS / counter-leg-binding gaps —
  confirmation-depth and independent spender-discovery gates, counter-leg value and
  recipient binding, ETH cross-source quorum, an ETH contract-code (creation-bytecode)
  pin, and a distinct `PASS_UNVERIFIED` verdict so an unverified pass can't be read as a
  clean one (#273, #300, #302, #303, #304, #305, #308). A taker RXD-funding depth gate
  refuses to lock the counter asset against an unconfirmed/reorgable covenant funding
  (#306).
- **A pre-release security panel over the RSWP orderbook found and fixed two HIGH
  fund-safety bugs** in the (experimental) order-construction layer before release (#310):
  `accept_offer` did not bound a `SIGHASH_SINGLE|ANYONECANPAY` offer's output count (a
  hand-delivered offer with an injected extra output could make a taker overpay), and a
  covenant order with an NFT demand silently degraded to a dust `P2PKH` (selling the
  reserved RXD for dust). Also: DoS bounds on the browse / tracker / covenant-parse paths,
  strict rejection of truncated pushes (an advert book-visibility divergence), and CLI
  hardening (terminal-escape sanitization, malformed-row resilience). The consensus-level
  covenant and the shipped HTLC coordinator/legs were reviewed **clean**.
- The two HIGH RSWP bugs above were found and fixed **pre-release**; no fund-loss issue
  survives this cycle. The cross-chain swap stack **remains unaudited** and the RSWP
  orderbook is **experimental** — verify both yourself before moving real value.

## [0.10.0] — 2026-06-26

Feature + audit-readiness release (vs 0.9.0's posture-only one). New read-only tooling
(swap-status CLI, RSWP order decoder), watchtower hardening, language-agnostic
cross-implementation conformance vectors, and a mutation-testing harness. Every addition
is additive or opt-in (default off); no breaking API changes. **The cross-chain swap
stack remains unaudited — verify it yourself before moving real value.**

### Added

- **`pyrxd swap status`** — read-only CLI to inspect a swap recovery file's on-chain
  covenant state (`NOT_FOUND` / `SETTLED` / `LOCKED` / `REFUND_OPEN`), with an optional
  `--check-chain`; never leaks secrets (#246).
- **RSWP on-chain swap-order decoder** — `pyrxd.gravity.swap_order.decode_rswp_order`
  decodes the v2 RSWP `OP_RETURN` wire format including Photonic `MultiTxOutV1`
  `price_terms`; the source-confirmed wire-format spec is now tracked (#265).
- **Cross-impl conformance vectors** — `conformance/dmint-v2-contract-vectors.json`,
  language-agnostic V2 dMint contract vectors across all five DAA modes (one
  mainnet-anchored), with a CI round-trip that keeps them honest (#264).
- **Watchtower endpoint-diversity guard** — `MultiSourceBtcFundingReader.from_endpoints`
  requires at least `quorum` *distinct hosts* and **fails closed** on insufficient
  diversity (with an explicit `allow_insufficient_diversity` opt-in for no-value test
  networks), so same-host endpoints can't masquerade as a real quorum (#260, #270).
- **Watchtower boot-time timing-safety preflight** — refuses to start on poll /
  dead-man's-switch / tick interval misconfigurations (#249).
- **Watchtower heartbeat leading indicators** — `squeezed`, `errored`, and
  `min_deadline_rxd_height` so a monitor sees trouble building before liveness is lost (#261).
- **Autonomous claim executor arming gate** — `enable_autonomous_mainnet_custody`
  (default off), with the as-is posture documented (#244).
- **Mutation-testing harness** — `task mutate` (cosmic-ray) measures mutant-kill coverage
  over the SPV verification core (run on demand, not wired into CI; fails on a broken run,
  with an opt-in `MUTATION_MIN_KILL_PCT` kill-threshold gate), plus SPV input-validation
  hardening **tests** that kill the surviving mutants it surfaced — closing test-coverage
  gaps, with no SPV source change required (#268, #270).
- dMint subpackage API reference (#243); operator backup/DR and watchtower operations
  runbooks (#247, #262); mutation-testing how-to (#268); a versioning & deprecation
  policy (#263).
- Audit-readiness tests: persistent Hypothesis counterexample corpus (#252), dMint V2
  mainnet golden vector (#251), residual-register traceability check (#259).

### Changed

- `MultiSourceBtcFundingReader.default_mainnet` now routes through the diversity-aware
  `from_endpoints` (no behavior change for the default three-distinct-host quorum) (#260).
- Restored the Python 3.10 / 3.11 / 3.12 CI test matrix (#248).

### Fixed

- Corrected a stale doc claim that RXinDexer mis-decodes RSWP `price_terms` — that was
  fixed upstream on 2026-06-01 (`Radiant-Core/RXinDexer`) (#266).
- Signing-agent how-to bare-path fix (#245); newcomer documentation gaps and stale
  indexes / source links (#242).

### Security

- Eight-reviewer security-panel hardening of the autonomous executor: a strict `bool`
  arming check (closing a fail-open), and the value cap reframed to waive dust only (#244).
- Internal pre-release red-team hardening (#270). No fund-loss issue was found; these harden
  paths that are not yet wired: the autonomous claim executor's fresh pre-broadcast re-assess
  now passes the per-record value-at-risk (so a value-scaled policy no longer silently
  declines every claim; ft/nft still fail closed); `pyrxd swap status` sanitizes
  terminal-control bytes from recovery-file fields; the watchtower webhook secret / auth
  header can be supplied via file or env var (off the process table); and the RSWP
  price-terms parser bounds the script length (no `OverflowError` escapes the decoder).
- Pinned the patched `msgpack >= 1.2.1` dev dependency (transitive via
  `pip-audit` → `cachecontrol`), resolving GHSA-6v7p-g79w-8964 — dev-scope, not shipped (#271).

## [0.9.0] — 2026-06-18

Posture + documentation release. pyrxd's maturity framing is now consistent
with the rest of the Radiant ecosystem: it is **open-source software provided
as-is, without warranty** (Apache 2.0), like Radiant Core itself — rather than singling
itself out as uniquely pre-audit. No new features; no breaking API changes.

### Changed

- **Audit gates are now advisory, not blocking.** The code-enforced gates that
  previously raised on value-bearing networks no longer hard-block mainnet /
  real-value use — pyrxd does what you tell it, consistent with running a Radiant
  node. `require_audit_cleared` and `require_spv_sole_authority_cleared` are
  retained as no-ops for backward compatibility (callers passing `audit_cleared=`
  are unaffected), and dMint V2 deploy no longer requires the `allow_v2_deploy`
  opt-in. **The cross-chain swap stack remains unaudited — verify it yourself
  before moving real value.**
- **Maturity language aligned to the standard open-source posture** across the
  README and docs (the Apache-2.0 "as-is, no warranty" disclaimer is the operative one).

### Documentation

- Tutorials refreshed and verified end-to-end on regtest. Fixes: a wallet-load
  crash in "your first Radiant transaction" (`str` → `Path`); the `GlyphMedia`
  import path; the FT **token ref is the commit outpoint** (not the reveal txid);
  the bundled parallel miner ships and is the default for `claim-dmint` (was
  documented as "bring your own"); stale `0.5.0` version pins → `0.8.0`; and the
  new `pyrxd wallet send` CLI is surfaced. The "inspect a transaction" supply
  math and output-badge counts corrected.

## [0.8.0] — 2026-06-18

Feature release on top of 0.7.0 — 56 commits. The headline is **full,
mainnet-proven dMint V2** (PoW distributed mint with adaptive difficulty).
Alongside, the **experimental, pre-audit** cross-chain swap + watchtower stack
advances (an autonomous asset-claim executor, more counter-chains, a CLI
signing agent) and a **CRITICAL** HTLC preimage fix lands.

No breaking changes to the stable public API — everything is additive and
existing import paths + CLI commands are unchanged. The cross-chain swap +
watchtower stack and dMint V2 **real-value** use remain **pre-external-audit**
and gated; this code is not for production until externally audited.

### Added

- **dMint V2 (PoW distributed mint) — full support, mainnet-proven.**
  `pyrxd glyph deploy-dmint --v2` + `claim-dmint` deploy and PoW-mine V2
  contracts with all five difficulty-adjustment modes
  (FIXED, ASERT, LWMA, EPOCH, SCHEDULE), byte-matched to canonical Photonic
  `dMintScript`. A first V2 deploy + PoW mint and an adaptive-difficulty
  retarget were confirmed on Radiant mainnet. V2 deploy is gated behind an
  explicit opt-in (pre-external-audit). (#206, #228, #232–#238)
- **Autonomous asset-claim executor** for the swap watchtower —
  dormant-by-construction, capped, value-vs-reorg-gated; arms a keyed RXD
  covenant claim only on an audit-cleared network. (#239)
- **More counter-chains:** Base and Litecoin, plus the
  Optimism / Arbitrum / Linea EVM registry. (#198, #200, #216)
- **CLI signing agent** (sign-on-behalf) with transient account-key
  derivation (no long-lived key residency). (#190, #191, #201)
- **RXD multi-source quorum** for the watchtower, clearing the single-source
  `low_corroboration` blocker. (#187)
- **Consensus-enforced soulbound covenants** + credential-bound swap gating.
  (#186)
- **High-level partial-transaction swap API** for same-chain trades. (#177)
- **`CappedFeeWalletSource`** — a structural spend ceiling for autonomous RXD
  fees. (#211)
- Tier-1 developer on-ramp: SDK swap primitive, regtest tooling, quickstart,
  a flagship RXD↔ETH cross-chain-swap tutorial, and expanded API reference.
  (#177, #185, #195, #196, #214, #215, #220, #226, #227)

### Fixed

- **HTLC preimage-length theft (CRITICAL).** The BTC claim leaf and all three
  Gravity HTLC covenants now consensus-pin the revealed preimage to exactly
  32 bytes (`OP_SIZE`); without it a non-32-byte `p'` could defeat the keyless
  secret-scrape and let a maker keep both legs. (#239)
- **dMint EPOCH/LWMA int64-overflow.** Found via differential testing (the
  on-chain retarget could exceed int64 and brick the contract), fixed upstream
  in canonical Photonic, and re-enabled here byte-matched to the merged fix.
  (#234, #238)
- dMint V1 + FIXED V2 validated on real Radiant consensus
  (`radiant-core` v3.1.1). (#195, #228)
- Cross-chain swap hardening across several audit rounds — value-scaled claim
  burial (fail-closed, dust opt-out), reorg-value guard, maker-stall →
  `mutual_refund` routing, durable seen-store default. (#189, #192, #193,
  #194, #210)
- CLI: a malformed path option now returns a clean usage error. (#188)

## [0.7.0] — 2026-06-07

Feature release on top of 0.6.x — 15 commits. The user-facing headline is a
**`wallet sweep`** command and **`setup --coin-type`**. Alongside, the
**experimental, pre-audit** cross-chain swap + watchtower stack advances:
ETH counter-leg watching (alert-only), FT/NFT↔ETH swap coverage, and a
**dormant, capped, keyless autonomous BTC refund** with a Go-gated dust-run
harness — see the dedicated section below; this code is still **not** for
production use until externally audited.

No breaking changes — everything is additive; existing public import paths
and CLI commands are unchanged.

### Added

- `pyrxd wallet sweep` — move the full balance from any single derived path
  to a destination address, for consolidating funds a recovery scan turned
  up on a non-default derivation (#161).
- `pyrxd setup --coin-type` — choose the HD derivation coin type at wallet
  init (e.g. `0` for Photonic/Chainbow compatibility) instead of the
  default; and `pyrxd inspect` now classifies rarer Glyph types (#174).

### Changed

- Internal: split the monolithic `glyph_cmds.py` (extracted `inspect` and
  shared helpers, de-duplicated `_load_wallet`). Public CLI unchanged (#167).

### Fixed

- `wallet sweep` now reports a clear, actionable error when the balance is
  dust (below the fee) instead of failing opaquely (#163).

### Tests

- Added a fuzz suite over the user-facing CLI surface, hardening argument
  parsing and command dispatch against malformed input (#175).

### Experimental — pre-audit, NOT for production

These components ship for testing and integration only. The cross-chain
atomic-swap and watchtower code has **not** cleared an external security
audit. Do not use it to move real value beyond throwaway amounts.

- **Watchtower — ETH counter-leg watching (alert-only v3)** — the watchtower
  now also watches RXD/Glyph↔ETH swaps via a production keyless
  `RpcEthChainSource` over a read-only ETH RPC, with a regtest end-to-end
  harness. It holds no keys and broadcasts nothing (#168, #170).
- **ETH↔RXD swap coverage** — FT (fungible-token)↔ETH and Glyph(NFT)↔ETH
  atomic-swap harnesses, with a mainnet REST REF-authenticity gate (#166,
  #169).
- **Watchtower v2 — dormant, capped, keyless autonomous BTC refund** — the
  first autonomous watchtower action: it broadcasts an operator-pre-signed
  BTC CSV refund when one is due and the operator is offline. Keyless (the
  daemon never holds a key — it re-sends pre-signed bytes), refund-only, and
  **dormant-by-construction** on a value-bearing network (no autonomy without
  an explicit, dust-capped opt-in). Adds a signet/testnet-capable runner and
  a Go-gated dust-run harness whose `setup` refuses to emit a funding address
  unless the refund provably reconstructs from on-disk state. Exercised on
  regtest and a mainnet dust run (#171, #172, #173).

### Docs

- Stuck-RXD recovery guide: pipx/venv install guidance (#162), an
  Electron-Wallet move option (#164), and a note that `recover --scan` takes
  a couple of minutes rather than hanging (#165).

## [0.6.1] — 2026-06-04

Patch release. Fixes the package version reported by the CLI and the
`pyrxd.__version__` attribute.

### Fixed

- `pyrxd --version` and `pyrxd.__version__` now report the actual installed
  version. `__version__` was a hardcoded string in `pyrxd/__init__.py` that
  was separate from `pyproject.toml`; it went stale and the 0.6.0 wheel
  shipped reporting `0.5.1`. `__version__` is now derived from the installed
  package metadata (`importlib.metadata.version`), so it tracks
  `pyproject.toml` automatically and cannot drift again.

## [0.6.0] — 2026-06-04

First release since 0.5.1 — 108 commits. The headline is **multi-path HD
wallet recovery**; alongside it ship WAVE + RXinDexer support, a
Photonic-compatible TIMELOCK protocol, a dmint subpackage refactor, and
broad SPV/parser hardening. This release also includes **experimental,
pre-audit cross-chain HTLC atomic-swap engines** (BTC↔RXD, ETH↔RXD) and a
swap watchtower — see the dedicated section below; these are not for
production use until externally audited.

No breaking changes to the stable public API: everything is additive, and
the dmint subpackage split preserved existing `pyrxd.glyph` /
`pyrxd.glyph.dmint` import paths.

### Added

#### HD wallet — multi-path recovery / account discovery

- `pyrxd wallet recover --scan` — read a BIP39 mnemonic and scan every
  `coin_type × account` pair across both BIP44 chains, reporting which
  derived addresses actually hold on-chain history and balance. Solves the
  "balance shows on the explorer but my wallet says empty" problem that
  arises because different wallets derive different addresses from the same
  seed — coin type `0` (legacy / Photonic ≤ v2 / Chainbow), `512`
  (SLIP-0044), `236` (older pyrxd). Read-only by design: it never signs or
  broadcasts; the mnemonic is prompted with hidden input and is never
  echoed, stored, or transmitted — only derived addresses (as scripthashes)
  reach the network. `--coin-types` and `--accounts` widen or narrow the
  search; `--json` for machine output.
- `pyrxd.hd.discovery` — public `discover()`, `DiscoveryReport`,
  `DiscoveryHit`, and `coin_type_label`, with `DEFAULT_COIN_TYPES =
  (0, 512, 236)` and `DEFAULT_ACCOUNTS = (0, 1, 2)` as the single source of
  truth for the default search space.

#### Glyph — WAVE + RXinDexer client

- `pyrxd.glyph.wave` — Photonic-compatible WAVE CBOR encoding plus
  `RxinDexerClient` for indexer-backed queries (#102).

#### Glyph — Photonic-compatible TIMELOCK protocol (REP-3009)

- TIMELOCK token-protocol support (`pyrxd.glyph.timelock`,
  `timelock_reveal_tx`) compatible with Photonic's REP-3009 (#106).

#### Glyph — mainnet golden vectors

- Wire-format builders pinned to real on-chain bytes: CBOR payload (#125),
  commit-script FT + NFT (#126), NFT locking script (#127).

### Changed

- `pyrxd.glyph.dmint` is now a four-submodule subpackage, split from the
  former monolithic `dmint.py` (#109). Public import paths are unchanged.
- Glyph parsing: extracted a shared input-ref opcode walker and added
  `PolicyRejection` (#107); de-duplicated `hashOutputHashes` and hardened
  output parsing (#124).

### Fixed

- Miner: parallel-miner workers are now terminated on every exit path,
  fixing orphaned multiprocessing workers left behind on early exit (#116).

### Security

- SPV primitives: red-team hardening plus swap-coordinator / data-source
  follow-ups (#138); secure-by-default and further hardening covering
  findings F-02/F-09/F-12/F-16/F-17/F-26 (#142); live-regtest consensus
  validation of deployed covenant semantics across the V/NB/M/S matrix
  (#143).
- Fixed a transitive `idna` DoS via a batched dependency update (#144).
- Defense-in-depth secret scanning (trufflehog, #118) and tightened CI
  token scopes + CodeQL security-extended (#157).

### Performance

- ~52× faster SPV-related tests by pre-mining synthetic-block PoW headers
  (#108); halved the CI test job via header-grind memoization and
  dependency caching (#140).

### Experimental — pre-audit, NOT for production

These components ship for testing and integration only. The cross-chain
atomic-swap and watchtower code has **not** cleared an external security
audit. Do not use it to move real value beyond throwaway amounts.

- **Gravity BTC↔RXD HTLC atomic-swap engine** — async coordinator, BTC and
  Radiant legs, a five-binding REF gate, and a reorg-finality gate;
  exercised on regtest and a dust mainnet run (#137).
- **ETH↔RXD HTLC atomic swap** — ETH leg and coordinator integration;
  red-team-fixed but pre-audit (#155).
- **HTLC swap watchtower v1** — alert-only, BTC-first; holds no keys and
  never broadcasts (#156).

### Dependencies & tooling

- Batched Dependabot updates across the cycle (#144, #146, #150, #153, and
  others); dev tooling moved to mypy `^2.1.0` (#150) and sphinx `^8`
  (#115). Added a manual Combine-PRs workflow (#154). Python support is
  unchanged: `>=3.10,<4.0`.

### Docs

- New tutorials (your first transaction #87, mint from a V1 dMint contract
  #85, inspect a transaction in the browser #82), how-to guides (broadcast
  a transaction #83, scan an address for Glyphs #84, BIP143 sighash quirks
  #86, verify an SPV proof #88, SPV verification pitfalls #139), and
  concept explainers (Glyph structures #121, V1 dMint mechanics #77,
  external miner protocol #78).

## [0.5.1] — 2026-05-13

Audit follow-ups + new SDK primitives. No breaking changes; everything
new is additive. Closes the four golden-vector recommendations from
the 0.5.0 pattern-recognition audit and ships the time-lock builders
+ parallel miner that were deferred at 0.5.0 cut.

### Added

#### Time-lock script primitives

- `pyrxd.script.timelock` — new module with canonical Bitcoin/Radiant
  time-lock locking scripts:
  - `build_p2pkh_with_cltv_script(pkh, locktime)` — P2PKH gated by
    absolute time-lock (BIP-65 `OP_CHECKLOCKTIMEVERIFY`).
  - `build_p2pkh_with_csv_script(pkh, sequence)` — P2PKH gated by
    relative time-lock (BIP-112 `OP_CHECKSEQUENCEVERIFY`).
  - `build_csv_sequence(units, kind)` — encodes a (blocks |
    512-second intervals) pair into the BIP-112 stack/`nSequence`
    integer form.
  - `CsvKind.BLOCKS` / `CsvKind.TIME_512_SECONDS` — kind enum.
  - `LOCKTIME_THRESHOLD = 500_000_000` — height-vs-Unix-time boundary.
- Validation rejects out-of-range locktime/sequence, the BIP-112
  disable bit (would silently make the lock a no-op), and wrong-size
  PKH. 20 tests cover minimal-int push behaviour, sign-pad edge cases,
  bit-22 encoding, and the cross-invariant that CLTV and CSV shapes
  differ only at the verify opcode.
- **Scope: locking scripts only.** Threading `nLockTime` /
  `nSequence` through transaction construction (and the unlocking
  `ScriptTemplate` that consumes signatures) is deferred until a
  concrete pyrxd consumer needs it.

#### Unified miner entrypoint

- `mine_solution_dispatch(preimage, target, *, miner_argv=None, ...)`
  — single entrypoint that routes to in-process `mine_solution`
  when `miner_argv is None`, otherwise to `mine_solution_external`
  for a subprocess miner. Callers no longer have to branch on miner
  availability themselves. Exported from `pyrxd.glyph`.

#### Parallel pure-Python miner

- `pyrxd.contrib.miner` — multi-process parallel miner that scales
  the existing pure-Python mining loop across CPU cores using the
  JSON-over-stdio external-miner protocol. No compiled extensions;
  useful when a faster C/Rust miner isn't available.

#### Mainnet golden-vector test infrastructure

- Four new test classes pin every wire-format builder against real
  on-chain bytes — the strongest interop assertion an SDK can carry:
  - `TestFtLockingScriptMainnetGolden` (`tests/test_dmint_module.py`)
    — 75-byte FT script vs RBG transfer `ac7f1f70…0ae4`.
  - `TestNftLockingScriptMainnetGolden` (`tests/test_glyph.py`)
    — 63-byte NFT singleton vs Glyph NFT `27390efa…be7e`.
  - `TestCommitLockingScriptMainnetGolden`
    (`tests/test_glyph_dmint.py`) — 75-byte commit script, both FT
    and NFT branches, vs the GLYPH deploy `a443d9df…878b`.
  - `TestCborPayloadMainnetGolden` (`tests/test_glyph.py`) — full
    65,569-byte CBOR reveal payload incl. embedded PNG, vs GLYPH
    reveal `b965b32d…9dd6` (fixture:
    `tests/fixtures/glyph_reveal_cbor.bin`). Pins
    `sha256d(payload) == commit_hash` linkage, decoder shape, and
    `OP_PUSHDATA4` framing for payloads >65,535 bytes.

#### V2 quarantine markers

- `V2UnvalidatedWarning` — new `UserWarning` subclass; emitted by
  every V2 dMint entry point. Silenceable with
  `warnings.simplefilter("ignore", V2UnvalidatedWarning)`; escalable
  to error with `warnings.simplefilter("error",
  V2UnvalidatedWarning)` in CI. No V2 dMint contract has been
  deployed to Radiant mainnet as of 0.5.1; the V2 code paths are
  byte-equivalent-by-construction to V1 where they share bytecode
  but have never been exercised against live consensus.
- `build_dmint_v2_mint_preimage(...)` — V2 PoW preimage helper that
  mirrors the V1 helper. Carries `V2UnvalidatedWarning`.

#### Documentation

- Migration guide: `docs/how-to/migrate-0.4-to-0.5.md`.
- New tutorials: mint a Glyph NFT, mint a Glyph FT, mint from a V1
  dMint contract on Radiant mainnet, inspect any Radiant transaction
  in the browser, your first Radiant transaction.
- New how-tos: scan an address for Glyphs, broadcast a Radiant
  transaction, handle Radiant's BIP143 sighash quirks, verify an SPV
  proof.
- New concepts pages: V1 dMint mint mechanics, V1 dMint deploy,
  external miner protocol (JSON-over-stdio subprocess contract),
  Glyph inspect tool (structural match, not semantic correctness).
- Design decision:
  `docs/solutions/design-decisions/wave-protocol-deferred-until-consumer.md`
  — WAVE name-claim protocol deferred until a concrete pyrxd
  consumer needs it.

### Changed

- CI: cancel in-flight runs on push to the same branch / PR. Roughly
  halves per-PR Actions minute spend.
- CI: hash-pin `poetry==2.3.4` and `ruff==0.15.12` via
  `pip-compile --generate-hashes` lock files under `ci/`. Each
  workflow that previously ran `pip install poetry==2.3.4` now runs
  `pip install -r ci/poetry-pin.txt --require-hashes`. Closes 3 of
  the 5 open OpenSSF Scorecard / CodeQL `PinnedDependenciesID`
  alerts (the remaining 2 are on the docs build's editable
  `pip install -e .`, which physically cannot be hash-pinned).
  See `ci/README.md` for the bump workflow.

### Fixed

- CodeQL note-severity alerts cleared: replaced the bare `import`
  availability probe in `docs/inspect_static/inspect/glue.py` with
  `importlib.util.find_spec` (closes `py/unused-import`); switched
  internal re-exports in `src/pyrxd/glyph/builder.py` and
  `src/pyrxd/cli/glyph_cmds.py` to PEP 484 explicit `X as X` form
  (CodeQL doesn't honour `# noqa: F401` on those — the explicit
  re-export form does close the alert); added unreachable
  `raise AssertionError("unreachable: pytest.skip raises")` after
  `pytest.skip` in `tests/test_ripemd160_fallback.py` (closes
  `py/mixed-returns`).

### Security

- The 0.5.0 pre-release multi-reviewer audit's deferred items
  (V2 quarantine, mainnet golden vectors for FT/NFT/commit/CBOR,
  CodeQL note cleanup) are closed by this release. No new formal
  audit was run for 0.5.1; changes are additive on top of audited
  0.5.0 code and each touches a single area (script primitives,
  test fixtures, CI config) with high in-PR review coverage.

## [0.5.0] — 2026-05-11

### Added

#### dMint V1 deploy (M2)

- `prepare_dmint_deploy_v1` — full V1 dMint deploy support. Builds the
  commit + reveal scripts for the mainnet-canonical "one reveal,
  many parallel contract UTXOs" shape that every live dMint token
  (RBG, snk, etc.) uses. Pinned against Photonic-Wallet's reference
  layout (`docs/dmint-research-photonic-deploy.md` §2/§3).
- `DmintV1DeployParams` / `DmintV1DeployResult` / `DmintV1ContractInitialState`
  — typed inputs/outputs for the V1 deploy flow.
- `find_dmint_contract_utxos` — chain helper that walks ElectrumX to
  enumerate the N unspent contract UTXOs from a V1 deploy reveal txid.
- `examples/dmint_v1_deploy_demo.py` — end-to-end runnable V1 deploy
  demo with resume support, commit/reveal atomic signing, and
  param-drift defense on the resume file.
- Live-validation: deploy reveal at
  `8eeb333943771991c2752abc78038365ecd76b1a24426f7a3212eea71b6a6564`
  (2026-05-11) produced 4 unspent contracts and was classified
  correctly by the inspect tool.

#### dMint V1 mint scriptSig — golden-vector pinning

- `PowPreimageResult` dataclass — frozen record of
  `(preimage, input_hash, output_hash)` returned by
  `build_pow_preimage`. Forces miners + scriptSig assembly to feed
  from a single byte source, structurally preventing the recurring
  builder-vs-covenant divergence pattern.
- `TestCovenantShape` regression suite — pins the V1 mint scriptSig
  convention against the mainnet snk token mint
  `146a4d688ba3fc1ea9588e406cc6104be2c9321738ea093d6db8e1b83581af3c`
  AND pyrxd's own first successful mint
  `c9fdcd3488f3e396bec3ce0b766bb8070963e7e75bb513b8820b6663e469e530`.
  Two independent mainnet golden vectors.
- `TestFtLockingScriptBuilderCrossEquality` — byte-equality test
  between the two FT-output builders in `pyrxd.glyph.script` and
  `pyrxd.glyph.dmint` (red-team finding R2 from the 0.5.0 pre-release
  audit).

#### CBOR reveal scriptSig

- `build_reveal_scriptsig_suffix` now supports `OP_PUSHDATA4` for
  payloads above 65,535 bytes (up to a 256 KB hard cap). The mainnet
  GLYPH reveal at `b965b32d…9dd6` used 65,569 bytes via PUSHDATA4 —
  pyrxd would have refused to build that shape under the previous
  PUSHDATA2-only cap. Red-team finding R3.

#### Inspect tool

- V1 mint scriptSig parsing — decode + display the 4 canonical
  pushes (nonce, inputHash, outputHash, OP_0). V1 vs V2 distinguished
  by nonce width (4 vs 8 bytes).
- V1 deploy commit/reveal shape detection in the browser inspector.

#### Public-API exports (`pyrxd.glyph`)

- `PowPreimageResult`, `build_dmint_v1_mint_preimage`,
  `build_dmint_v1_ft_output_script` now exported from `pyrxd.glyph`
  for direct import and type annotation.

### Changed (breaking)

- **`build_pow_preimage(...)`** now returns
  `PowPreimageResult(preimage, input_hash, output_hash)` instead of
  the raw 64-byte preimage. Migration:
  ```python
  # before (0.4.0):
  preimage = build_pow_preimage(txid_le, ref, in_script, out_script)
  # after (0.5.0):
  result = build_pow_preimage(txid_le, ref, in_script, out_script)
  preimage = result.preimage  # if you only need the bytes
  ```
- **`build_mint_scriptsig(nonce, preimage, *, nonce_width)`** is now
  `build_mint_scriptsig(nonce, input_hash, output_hash, *, nonce_width)`.
  The two 32-byte hashes MUST come from the same `build_pow_preimage`
  call that produced the mined preimage. Splitting the sources caused
  the M1 covenant-rejection incident — see
  `docs/solutions/logic-errors/dmint-v1-mint-scriptsig-divergence.md`.
- **`build_dmint_v1_mint_preimage(...)`** now returns
  `PowPreimageResult` instead of bytes. Callers feed `.preimage` to
  the miner and `.input_hash`/`.output_hash` to `build_mint_scriptsig`.
- No backward-compatible shim — the old signature could silently
  produce on-chain-rejected transactions, so a hard break with loud
  `TypeError` / `ValidationError` is safer than a deprecation path.

### Fixed

- **CRITICAL (latent): V2 mint reward output was emitting a 25-byte
  plain P2PKH; the V2 covenant requires a 75-byte FT-wrapped reward.**
  Every V2 mint would have been rejected by the network with
  `mandatory-script-verify-flag-failed` once a V2 contract existed on
  chain. No V2 contracts exist yet, so the bug was caught pre-mainnet
  during the 0.5.0 red-team audit (finding R1). V2 reward now uses
  the same `build_dmint_v1_ft_output_script` as V1 — the
  FT-conservation fingerprint `dec0e9aa76e378e4a269e69d` is shared
  via `_PART_C` between V1 and V2.
- **CRITICAL (M1 follow-up): V1 mint scriptSig pushed the wrong
  values.** The original M1 (shipped in 0.4.0 via PR #65) had
  `build_mint_scriptsig` pushing the PoW preimage halves into the
  scriptSig instead of the raw `SHA256d(funding_script)` and
  `SHA256d(OP_RETURN_script)` the covenant expects. Every successful
  mine was rejected by the on-chain covenant; M1 had never
  successfully spent a contract. Fix verified on Radiant mainnet at
  txid `c9fdcd3488f3e396bec3ce0b766bb8070963e7e75bb513b8820b6663e469e530`.
  See `docs/solutions/logic-errors/dmint-v1-mint-scriptsig-divergence.md`.

### Security

- The 0.5.0 pre-release audit was run by 8 independent specialised
  reviewers (security, red-team chain-conformance, data-integrity,
  Python code-quality, simplicity, architecture, performance,
  pattern-recognition). Two CRITICAL findings (R1 + the M1 scriptSig
  bug) and two HIGH findings (R2 cross-builder drift risk, R3
  PUSHDATA4 capability gap) were addressed pre-tag. Medium/low
  findings tracked for 0.5.1.

### Migration notes

Public API consumers must update three call sites:
1. `build_pow_preimage(...)` — use `.preimage` attribute on the
   returned `PowPreimageResult` if you only need the 64 bytes.
2. `build_mint_scriptsig(nonce, preimage, ...)` →
   `build_mint_scriptsig(nonce, result.input_hash, result.output_hash, ...)`.
3. `build_dmint_v1_mint_preimage(...)` — same `.preimage` pattern.

The library raises loud `TypeError` / `ValidationError` immediately
on old-style calls — there is no silent-failure migration path.


## [0.4.0] — 2026-05-07

### Added

#### Glyph inspect — CLI

- `pyrxd glyph inspect` — offline classifier for any Glyph input
  (script hex, txid, outpoint, contract id). Always emits a
  "structural pattern match" qualifier so users understand the tool
  classifies on-chain shapes, not protocol-level semantic
  correctness.
- `pyrxd glyph inspect --fetch` — txid lookup via the configured
  ElectrumX server; full transaction structure with per-output
  classification.
- V1 dMint contract parsing — the actual mainnet format observed
  during RBG live testing. V2 also supported for future-compat.
- Locked against a real RBG transfer fixture so the classifier is
  pinned to mainnet behaviour, not synthetic vectors.

#### Glyph inspect — browser-hosted (GitHub Pages)

- New static tool at `docs/inspect_static/inspect/` (live at the
  Pages site under `/inspect/`). Loads pyrxd via Pyodide and runs
  the inspect classifier entirely in-browser — no server, no key
  material, no transaction broadcast.
- Inputs: raw script hex, txid (auto-fetches via ElectrumX
  WebSocket), outpoint, contract id.
- Tx-shape banner explaining what kind of transaction the user is
  looking at: FT deploy, NFT deploy, dMint contract deploy, dMint
  claim (with height / max_height), Glyph burn, mutable contract
  update. Plain RXD sends and ordinary transfers render with no
  banner.
- Per-output structural-match qualifier on every classified script
  type (ft, nft, mut, dmint, commit-ft, commit-nft, op_return)
  spelling out exactly what the pattern match does **not**
  verify — never claims semantic correctness.
- OP_RETURN data carriers classified explicitly with `data_hex`
  split out from the leading opcode.

#### Glyph protocol

- `GlyphRef.from_contract_hex` — parse explorer-style contract ids
  in the standard hex form.
- `is_dmint_script` / `extract_*_from_dmint_script` — first-class
  dMint contract recognition alongside the existing FT/NFT/MUT
  helpers.
- TR39 confusables / homoglyph detector
  (`pyrxd.glyph.confusables`) — flags Latin-spoofed token names and
  symbols against the Unicode TR39 confusables data. Skeleton +
  `is_latin_lookalike` helpers for inspecting hostile glyph
  metadata.

#### Hash

- Pure-Python RIPEMD160 fallback. OpenSSL 3 distros (and Pyodide)
  ship without a built-in RIPEMD160 provider; the fallback keeps
  pyrxd working out of the box on those environments. Selected at
  import time; OpenSSL is preferred when available.

### Security

- All browser-hosted inspect install artifacts (Pyodide loader,
  pyrxd wheel, micropip wheels, vendored cbor2 wheel) verified by
  SHA-256 before `micropip.install`. Loader uses Subresource
  Integrity. Mismatch aborts install loudly rather than falling
  through.
- Vendored `cbor2==5.4.6` wheel served same-origin. cbor2 6.x
  ships C-only; pinning to the last pure-Python release closes a
  Pyodide install path that depended on PyPI staying reachable
  and unchanged.
- `micropip.install(..., deps=False)` for pyrxd to avoid
  transitive metadata fetches during browser bootstrap.
- `pyrxd/__init__.py`, `pyrxd/glyph/__init__.py`, and
  `pyrxd/curve.py` rewritten to use lazy PEP 562 `__getattr__`
  re-exports. Importing `pyrxd.glyph.inspect` no longer drags in
  `coincurve`, `aiohttp`, or `websockets` — both a Pyodide
  enabler and a startup-cost win for narrow callers.
- Manifest filename validated as a bare basename (rejects path
  traversal, dot-only names, and URL-encoded separators) before
  use. CSP no longer allows PyPI as a script source. CLI outpoint
  rendering sanitized against terminal control-character
  injection. Manifest emit hardened against shell heredoc
  injection.
- CBOR `mime_type` field capped at 256 chars at parse time —
  bounds an otherwise-unbounded user-controlled string before it
  reaches metadata renderers.

### Fixed

- `pyrxd glyph inspect transfer-ft` previously passed bytes where
  hex string was expected; corrected.
- Python 3.10 compatibility for the CLI: `tomli` fallback for
  `tomllib` (3.11+).
- `_select_ripemd160` exception handling widened so OpenSSL
  variants raising `ValueError` (not just the documented
  `UnsupportedDigestmodError`) fall through to the pure-Python
  implementation cleanly.

### Documentation

- `docs/solutions/runtime-errors/dmint-v1-classifier-gap.md`
  written from the live RBG test that surfaced the V1/V2 split.
- `docs/research/glyphs-on-radiant.md` — explains why Radiant FTs
  are on-chain (not just metadata), with fuzzing strategy.

### Tooling

- Poetry version pinned in CI workflows.
- OSSF Scorecard residual-risk decisions documented.
- PyPI publishing automated via Trusted Publishing (no long-lived
  tokens).

## [0.3.0] — 2026-05-04

### Breaking changes

- **Default BIP44 coin type is now 512 (Radiant per SLIP-0044), not 236
  (Bitcoin SV).** Wallets created with 0.2.0 derive at
  `m/44'/236'/0'/...`; the same mnemonic in 0.3.0 derives at
  `m/44'/512'/0'/...` and produces different addresses. To recover funds
  from a 0.2.0 install, set
  `RXD_PY_SDK_BIP44_DERIVATION_PATH="m/44'/236'/0'"`, or pass
  `coin_type=236` to `HdWallet` (see new per-instance kwarg below). See
  `docs/research/wallet-derivation-paths.md` for the full migration
  story.

### Added

#### CLI

- New `pyrxd` console script (`pip install pyrxd` registers it on PATH).
- `pyrxd wallet new | load | info | export-xpub` — create, validate, and
  inspect HD wallets; account-level xpub export for watch-only use.
- `pyrxd address` / `pyrxd balance` / `pyrxd utxos` — bare query
  commands for address derivation, balance, and UTXO listing.
- `pyrxd glyph` subcommand group — Glyph protocol operations.
- `pyrxd setup` — onboarding walkthrough; probes node + ElectrumX
  reachability and wallet presence, writes default config.
- Global flags: `--network`, `--electrumx`, `--wallet`, `--config`,
  `--json`, `--quiet`, `--no-color`, `--yes`, `--debug`.
- Typed CLI errors (`UserError`, `NetworkBoundaryError`,
  `WalletDecryptError`) with stable exit codes and a static decrypt
  message that never echoes user input.

#### HD wallet

- `HdWallet(coin_type=...)` per-instance kwarg overrides the default
  derivation path without touching env state.
- `HdWallet.send` / `HdWallet.send_max` — key-aware UTXO collection and
  signed-transaction construction.
- Load-time path validation against the wallet record's stored
  derivation path.

> ⚠️ **Downgrade hazard introduced here.** Once 0.3.0 writes a wallet
> file with a `coin_type` annotation, downgrading to a pre-0.3.0 version
> and re-saving the wallet corrupts the stored `coin_type` while leaving
> derived keys unchanged. A subsequent upgrade will fail `load()` validation.
> Funds are recoverable from the mnemonic but require manual re-creation
> of the wallet file. **Pin all machines to the same pyrxd version.**
> See the README "Upgrading" section for details.

#### Documentation

- `docs/research/wallet-derivation-paths.md` — public research doc on
  the five-way derivation path fragmentation across the Radiant wallet
  ecosystem with verified source links.
- `docs/solutions/` convention established for searchable
  problem/solution documentation.
- README user-risk disclaimer above Status section.
- Documentation moved from Read the Docs to GitHub Pages
  (https://mudwoodlabs.github.io/pyrxd/).

### Fixed

- `HdWallet` previously ignored the
  `RXD_PY_SDK_BIP44_DERIVATION_PATH` env override. Now respected.
- Cyclic imports between `cli.main` and the four CLI subcommand modules
  resolved by registering subcommands explicitly via
  `cli.add_command()`.
- `pyrxd glyph` broadcast summary now surfaces metadata fields.
- BIP39 empty-passphrase defaults annotated to silence false-positive
  bandit findings.

### Security

- All 16 GitHub Actions pinned to commit SHAs (no floating tags).
- Explicit minimum `permissions` declared in CI and lint workflows.
- OSSF Scorecard and OSV Scanner workflows added.
- CodeQL static analysis workflow added.
- Threat model + red-team checklist documented.
- `--json` mnemonic exposure warning documented.
- bandit added to `task lint` so security findings fail locally before
  CI.

### Tooling

- `task ci` aggregate task + versioned pre-push git hook
  (`scripts/git-hooks/pre-push`) + installer for local CI parity.
- `scripts/check-no-private-links.py` — link checker that prevents
  tracked docs from referencing gitignored design docs.
- ruff replaces flake8 + black for lint and format.
- Dependabot version updates landed: `actions/checkout` → 6.0.2,
  `actions/deploy-pages` → 5.0.0, `actions/upload-pages-artifact` →
  5.0.0, `github/codeql-action` → 4.35.3, `click` → ^8.3, `bandit` →
  ^1.9.4, `pre-commit` → 4.6.0, `myst-parser` constraint refresh.
- `websockets` constraint widened to `>=15.0.1, <17.0.0` (was
  `^16.0.0`). pyrxd uses only stable websockets API
  (`connect`/`send`/`recv`/`close`/`WebSocketException`) common to
  versions 13 through 16, so the upper-bound floor was unnecessarily
  strict and locked out coexistence with libraries pinned to
  `websockets <=15.0.1` (e.g., `solana-py 0.36.x`).

## [0.2.0] — 2026-04-29

Initial public release.

### Features

#### Core

- Typed primitives at all SDK boundaries: `Hex32`, `Hex20`, `Txid`,
  `Satoshis`, `SecretBytes`, `RawTx`. Strings and untyped bytes are
  rejected at the constructor.
- `pyrxd.curve` — secp256k1 with `coincurve`, RFC 6979 deterministic
  signing, low-s normalization, DER encoding.
- `pyrxd.security` — typed errors, RNG, secret-bytes (libsodium-backed
  `SecretBytes` for memory hygiene).
- `pyrxd.crypto` — symmetric primitives.

#### Keys and HD wallets

- `PrivateKey` / `PublicKey` with WIF encoding/decoding and address
  derivation (P2PKH mainnet).
- BIP32 extended keys (`Xprv` / `Xpub`) with hardened/non-hardened
  derivation.
- BIP39 mnemonic generation and seed derivation.
- BIP44 derivation paths (`m/44'/236'/0'/...` for Radiant).
- `HdWallet` with persistent encrypted save/load (AES-CBC keyed by
  hash of the BIP39 seed) and BIP44 gap-limit address scanning.

#### Transactions and scripts

- `Transaction` / `TransactionInput` / `TransactionOutput` — Radiant tx
  construction, serialization, and txid computation.
- BIP143-style sighash with Radiant's additional `hashOutputHashes`
  field; literal-zero zero-refs in the refsHash component.
- `P2PKH` script template + `unlock(private_key)` for standard signing.
- Script primitives in `pyrxd.script` for custom locking/unlocking
  patterns.
- `SatoshisPerKilobyte` fee model.

#### Glyph protocol

- `GlyphBuilder` with `prepare_commit`, `prepare_reveal`,
  `prepare_ft_deploy_reveal`, `prepare_dmint_deploy`,
  `prepare_mutable_reveal`, `prepare_container_reveal`,
  `prepare_wave_reveal`.
- `GlyphMetadata` with V1 and V2 sub-objects (creator, royalty, policy,
  rights, image+image_ipfs+image_sha256). Canonical CBOR encoding.
- `GlyphInspector` — parse Glyph tokens from a transaction's outputs.
- `GlyphScanner` — query an address's UTXOs and return Glyph tokens
  with metadata.
- `FtUtxoSet` + `build_transfer_tx` — conservation-enforcing FT
  transfers; refuses to build a tx that would create or destroy
  fungible units.
- `DmintState.from_script` — parse a live dMint contract UTXO into a
  typed state object.
- `verify_sha256d_solution` — off-chain PoW verifier matching on-chain
  semantics.

#### Network

- `ElectrumXClient` — async WebSocket client for ElectrumX servers.
  Multi-URL failover, transparent reconnect, per-request id
  correlation.
- `get_balance`, `get_utxos`, `get_history`, `get_transaction`,
  `broadcast`, `get_merkle_proof`.
- `script_hash_for_address` — derive the ElectrumX script hash from a
  Radiant address.
- `BtcDataSource` — Bitcoin chain reader for cross-chain Gravity
  flows.

#### Gravity (cross-chain BTC↔RXD atomic swaps)

- `GravityMakerSession` — maker side of a sentinel-artifact-shaped
  atomic swap.
- Covenant artifacts in `pyrxd.gravity.artifacts` (sentinel and
  legacy variants).
- SPV-anchored claim and forfeit flows.

**Status:** mainnet-proven for the sentinel-artifact path. Other
covenant variants in this module are experimental.

#### SPV

- Block-header verification, merkle-proof verification, partial-merkle
  parsing.
- Header chain tip tracking.

#### Examples

- `examples/glyph_mint_demo.py` — end-to-end Glyph NFT mint.
- `examples/ft_deploy_premine.py` — FT deploy with full premine to
  one address.
- `examples/gravity_*.py` — Gravity Protocol cross-chain demos.

### Quality

- 2,000+ tests across unit, property-based (hypothesis), and
  integration suites.
- CBOR cross-decoder tests against an independent reference decoder
  (RXinDexer).
- Frozen golden vectors for CBOR encoding determinism and ECDSA
  RFC 6979 signing.
- `mypy --strict` clean on `src/`.
- `ruff` clean on the codebase.

### Documentation

- `docs/dmint-followup.md` — premine vs PoW dMint scope.
- `docs/dmint-research-photonic.md` — Photonic Wallet TS reverse
  engineering.
- `docs/dmint-research-mainnet.md` — decoded live mainnet dMint
  contracts.

### Known limitations

- **dMint PoW-based distributed FT mint not implemented.** Premine-at-deploy works via `prepare_ft_deploy_reveal`. PoW commit/reveal + ASERT/LWMA difficulty adjustment is documented as future work in `docs/dmint-followup.md`. Premine-only consumers do not need it.
- **Gravity covenant variants beyond sentinel-artifact** are
  experimental and have not been audited.
- **No third-party security audit yet.** Use at your own risk in
  production.

[0.3.0]: https://github.com/MudwoodLabs/pyrxd/releases/tag/v0.3.0
[0.2.0]: https://github.com/MudwoodLabs/pyrxd/releases/tag/v0.2.0
