# Cross-chain HTLC swap-handshake wire format

**Date:** 2026-08-10. **Status:** derived from the pyrxd implementation (not from a plan or a
prior doc); every normative statement below is pinned to a `file:line` or a test. Describes the
BTC↔RXD and ETH↔RXD atomic-swap negotiation as it is actually implemented.

> ## ⚠️ The stack this specifies is UNAUDITED
>
> pyrxd's cross-chain swap stack has **not had an external security audit**. It has been proven
> end-to-end on regtest and exercised with real value on mainnet, and it has survived several
> internal red-team passes — none of which is an audit. Writing this format down makes a second
> implementation *possible*; it does not make either implementation *safe*.
>
> This document is normative about **what the bytes are** and **what a receiver must check**. It
> is not an assurance argument. Where the code is weaker than a reader would assume, that is
> recorded here plainly rather than smoothed over — see the **Interop hazards** section,
> which is the most important section in this file.
>
> The stack defends **safety, not liveness**. See **Known residuals**.

## Why this exists

The swap *legs* are specified by their chains: a BIP341 Taproot HTLC on Bitcoin, a Solidity HTLC
on Ethereum, a Radiant covenant on RXD. The **negotiation that precedes them** was not specified
anywhere — it lived implicitly in `SwapCoordinator` plus a pair of operator harnesses. A second
implementation could reproduce the on-chain artifacts and still be unable to complete a swap with
pyrxd, because it could not tell which fields cross the wire, which are local policy, which are
binding, and which are decorative.

This document is the missing half. Its sibling
[`swap-order-wire-format.md`](swap-order-wire-format.md) covers the **on-chain RSWP orderbook
advertisement** — a different, unrelated format for a different, unrelated protocol (same-chain
`SIGHASH_SINGLE|ANYONECANPAY` offers). If you are looking for `OP_RETURN "RSWP"`, you want that
file. Nothing here appears on chain in an `OP_RETURN`; the handshake is an off-chain exchange of
JSON documents whose only on-chain shadow is the two scriptPubKeys both parties independently
re-derive from it.

## Source authority

| Concern | Authoritative source |
|---|---|
| The negotiated-terms object and its JSON wire form | `src/pyrxd/gravity/swap_state.py:527-763` (`NegotiatedTerms`) |
| The state machine every message drives | `src/pyrxd/gravity/swap_state.py:97-488` (13 states, 16 edges, `advance`) |
| The durable per-swap record and its schema version | `src/pyrxd/gravity/swap_state.py:772-1366` (`SwapRecord`), `src/pyrxd/gravity/swap_state.py:62` (`SWAP_RECORD_SCHEMA_VERSION`) |
| Role invariant + timelock-margin rule | `src/pyrxd/gravity/swap_coordinator.py:174-194` (`MAKER_SECRET_TAKER_LOCKS_BTC_FIRST`), `src/pyrxd/gravity/swap_coordinator.py:864-1026` (`assert_timelock_margin`) |
| Pre-fund validation gate (what a taker checks before locking) | `src/pyrxd/gravity/swap_coordinator.py:2013-2195` (`pre_btc_lock_check`) |
| Post-asset-lock revalidation (what a taker checks after the maker locks) | `src/pyrxd/gravity/swap_coordinator.py:3489-3556` (`post_asset_lock_revalidate`) |
| Preimage-length pin, BTC leg | `src/pyrxd/btc_wallet/taproot.py:335-357` (`claim_leaf_script`) |
| Preimage-length pin, Radiant leg | `src/pyrxd/gravity/artifacts/GravityHtlcCovenantRxd.artifact.json` (`OP_SWAP OP_SIZE 20 OP_EQUALVERIFY OP_SHA256 …`), and `src/pyrxd/gravity/htlc_spend.py:332-333` (`len(preimage) != 32` ⇒ raise, in `build_htlc_claim_tx`) |
| Radiant covenant parameter binding | `src/pyrxd/gravity/htlc_covenant.py:202-222` (`holder_hash`), `src/pyrxd/gravity/htlc_covenant.py:404-419` (`_validate_common`), `src/pyrxd/gravity/htlc_covenant.py:429-566` (the three `build_htlc_covenant_*` builders) |
| BTC counter-leg funding derivation | `src/pyrxd/btc_wallet/htlc_leg.py:446-466` (`BitcoinTaprootLeg._htlc`, `derive_funding_scriptpubkey` and `promised_funding_scriptpubkey`) |
| ETH counter-leg binding | `src/pyrxd/gravity/eth_leg.py:121-213` (`EthLeg.fund`), `src/pyrxd/gravity/eth_leg.py:276-346` (`EthLeg.verify_counterparty_funded`), `src/pyrxd/eth_wallet/locator.py:126-227` (`EthHtlcLocator`) |
| Counter-leg locators (durable, JSON) | `src/pyrxd/btc_wallet/taproot.py:615-690` (`BtcHtlcLocator`), `src/pyrxd/eth_wallet/locator.py:126-227` (`EthHtlcLocator`) |
| The two shipped reference harnesses (the *de facto* handshake) | `scripts/btc_swap_two_host.py:42-50` (the exchanged files), `scripts/btc_swap_two_host.py:574-949` (the five phases, `taker_phase_intro` through `maker_phase_lock_claim`), `scripts/eth_swap_two_host.py:504-948` (the same five) |
| Conformance vectors | `conformance/htlc-handshake-vectors.json`, guarded by `tests/test_htlc_handshake_conformance_vectors.py` |

## Roles, and the one invariant everything rests on

`swap_coordinator.py:174-194` names the invariant `MAKER_SECRET_TAKER_LOCKS_BTC_FIRST`:

- The **maker** holds the Radiant asset and wants the counter-chain value (BTC/ETH). The maker
  generates the secret `p`, publishes `H = SHA256(p)`, locks the asset, and **claims the counter
  leg first** — which is what reveals `p`.
- The **taker** holds the counter-chain value and wants the asset. The taker funds the counter-leg
  HTLC, then **claims the asset second** by scraping `p` off the maker's counter-chain claim.

Only the maker ever holds `p`. It is generated as 32 CSPRNG bytes
(`swap_coordinator.py:1041`, in `generate_secret`), wrapped in `SecretBytes`, and is **absent by construction** from every
serialisable type — `NegotiatedTerms`, `SwapRecord`, and both locators have no field for it
(`swap_state.py:16-19`). The taker recovers `p` from the chain, never from a message.

## The handshake

Five artifacts cross between the two parties. Four are JSON documents; the fifth is an on-chain
transaction both sides observe. This is the entire cross-party surface — the harness docstring
states it as such (`scripts/btc_swap_two_host.py:42-50`).

| # | Message | Direction | Drives |
|---|---|---|---|
| 1 | `taker_intro` | taker → maker | (pre-FSM) |
| 2 | `envelope` | maker → taker | establishes `NEGOTIATED` |
| — | *maker funds the Radiant covenant on chain* | maker → chain | see **HZ-1** |
| 3 | `taker_funding` | taker → maker | `NEGOTIATED → BTC_LOCKED` |
| 4 | *maker locks/confirms the asset; taker revalidates* | — | `BTC_LOCKED → BOTH_LOCKED` or `→ PARAMS_MISMATCH` |
| 5 | `maker_claim` | maker → taker | `BOTH_LOCKED → SECRET_REVEALED` |

Message ordering is strict: a receiver MUST NOT accept message *n+1* before message *n*, and the
coordinator enforces this by refusing every step that is not valid from the current state
(`swap_coordinator.py:2970, 3514, 3829, 4147, 4216` — the state checks opening `taker_funds_btc`,
`post_asset_lock_revalidate`, `maker_claims_btc`, `taker_observed_reveal` and
`taker_scrape_and_claim_asset`).

### Envelope framing

Every message is a JSON object carrying a `schema` string:

```json
{ "schema": "btc_rxd_two_host_envelope_v1", "…": "…" }
```

| Value | Meaning |
|---|---|
| `btc_rxd_two_host_envelope_v1` | BTC counter leg (`scripts/btc_swap_two_host.py:857`) |
| `eth_rxd_two_host_envelope_v1` | ETH counter leg (`scripts/eth_swap_two_host.py:858`) |

**A conforming implementation MUST read `schema` and MUST refuse an unrecognised value**, exactly
as `gravity/watch/escalation.py:235-239` does for the watchtower heartbeat's `schema_version`
("Refusing to guess at the meaning of the escalation count"). Be aware that **the shipped harnesses do not do this** — see
**HZ-2**. The requirement is stated normatively here
because the alternative is a silent misparse of a future format.

`schema` is currently present only on `envelope`. Messages 1, 3 and 5 are bare objects. A
conforming implementation SHOULD tag all four with the same value and MUST tolerate its absence on
messages 1, 3 and 5 for compatibility with the shipped harnesses.

### 1. `taker_intro` (taker → maker)

The taker's public key material, so the maker can build the covenant and the taptree.

| Key | Type | Req. | Meaning |
|---|---|---|---|
| `taker_pkh_hex` | 40-hex | yes | Taker's Radiant pubkey-hash (20 bytes). Becomes `taker_dest_hash` via `holder_hash`. |
| `taker_btc_refund_xonly_hex` | 64-hex | BTC only | Taker's x-only key for the BTC refund leaf. |
| `eth_taker_refund_addr` | `0x`+40-hex | ETH only | Taker's address; becomes the contract's immutable `refundee`. |

Source: `scripts/btc_swap_two_host.py:593-597`, `scripts/eth_swap_two_host.py:525-533`. The ETH harness
also writes `eth_maker_claim_addr` (`scripts/eth_swap_two_host.py:531`) into `taker_intro`; the maker
ignores it and puts its own `--eth-maker-addr` in the envelope.

### 2. `envelope` (maker → taker)

The core message. Carries `H` — never `p`.

| Key | Type | Req. | Binding? | Meaning |
|---|---|---|---|---|
| `schema` | string | yes | — | See framing above. |
| `terms` | object | yes | **yes** | The `NegotiatedTerms` wire form. Full table in **The `terms` object**. |
| `maker_pkh_hex` | 40-hex | yes | **yes** | Maker's Radiant pubkey-hash. Bound *transitively*: `hash256(holder(maker_pkh))` must equal `terms.maker_dest_hash`, which is baked into the covenant bytecode. |
| `covenant_spk_hex` | hex | yes | **yes** | The Radiant covenant scriptPubKey the maker will fund. The taker MUST re-derive it and compare. |
| `btc_maker_payout_spk_hex` | hex | BTC only | **no** | Where the maker sends its claimed BTC. **Advisory** — see **HZ-6**. |
| `eth_maker_claim_addr` | `0x`+40-hex | ETH only | **yes** | Becomes the contract's immutable `claimant`. Binding. |
| `eth_taker_refund_addr` | `0x`+40-hex | ETH only | **yes** | Echoed from `taker_intro`; becomes the immutable `refundee`. |
| `eth_chain_id` | int | ETH only | **not validated** | EIP-155 chain id. See **HZ-5**. |
| `btc_network` / `rxd_network` | string | yes | **not validated** | Network tags. See **HZ-5**. |

Source: `scripts/btc_swap_two_host.py:853-865`, `scripts/eth_swap_two_host.py:857-866`. The ETH envelope
carries `rxd_network` and `eth_chain_id` but no `btc_network`.

The maker MUST NOT place a private key, WIF, seed, or the preimage in this document. The harnesses
enforce this with a recursive key-name and WIF-shape scan before every write
(`scripts/btc_swap_two_host.py:143-185`: `_SECRET_FORBIDDEN_KEYS`, `_looks_like_wif`,
`_assert_public_only`); a conforming implementation SHOULD do the same, because
the failure mode is unrecoverable and silent.

### 3. `taker_funding` (taker → maker)

The funded counter-leg locator — everything needed to later claim or refund the output. Losing it
strands the funds (`taproot.py:616-620`, the `BtcHtlcLocator` docstring), so it is durable state, not a transient message.

| Key | Type | Counter leg |
|---|---|---|
| `btc_locator` | object | BTC — a serialised `BtcHtlcLocator` |
| `eth_locator` | object | ETH — a serialised `EthHtlcLocator` |

`BtcHtlcLocator` (`taproot.py:623-629`): `funding_outpoint{txid,vout}`, `claim_script`,
`refund_script`, `leaf_version`, `control_block_claim`, `control_block_refund`, `internal_key`,
`amount_sats`, `network`.

`EthHtlcLocator` (`eth_wallet/locator.py:169-176`): `chain_id`, `contract_address`,
`deploy_tx_hash`, `hashlock`, `claimant`, `refundee`, `timeout`, `amount_wei`. Note the ETH
locator's `hashlock` is `0x`-prefixed (66 chars) while every hex field in `terms` is bare — a
serialiser that normalises one to the other will produce a rejected document
(`eth_wallet/locator.py:186-187`).

**A receiving maker MUST NOT trust any field of this document.** The taker controls every byte of
it and can, for example, describe a correct HTLC tree while pointing `funding_outpoint` at an
unrelated output it owns, or self-report an `amount_sats` the chain does not carry. The only safe
use is as a *pointer*: read the real output at that outpoint from a node and compare it against a
locally re-derived expectation. In this library that is
`SwapCoordinator.maker_verify_counter_funding`, which reads only the outpoint out of this document;
see **HZ-3** for what it binds and why the derivable funding *address* does not bind the *value*.

### 4. Asset lock and revalidation

Not a message: the maker funds the covenant on chain and the taker observes it. The taker MUST call
the equivalent of `post_asset_lock_revalidate` (`swap_coordinator.py:3489-3556`), which recomputes the
expected covenant scriptPubKey from `terms` and compares it byte-for-byte against the observed one
(`:3518-3534`). Match ⇒ `BOTH_LOCKED`. Mismatch, **or an inability to recompute it**, ⇒
`PARAMS_MISMATCH` and the taker refunds the counter leg (`:3519-3527` — the unrecomputable case is
treated as a mismatch, which is the fail-closed direction).

Every negotiated Radiant parameter that is substituted into the covenant bytecode — `hashlock`,
`t_rxd`, `asset_variant`, `genesis_ref`, `radiant_amount`, `taker_dest_hash`, `maker_dest_hash` — is
revalidated by this single byte-comparison, because changing any of them changes the SPK.

**`credential_ref` is the exception, and it is a load-bearing one.** It is **not** substituted into
the covenant; no covenant builder takes a credential parameter
(`src/pyrxd/gravity/htlc_covenant.py:429-566`, the three builders). A credential-gated swap and an ungated one with
otherwise identical terms produce a **byte-identical** covenant scriptPubKey — the published
`btc-rxd-credential-gated` and `btc-rxd` vectors in `conformance/htlc-handshake-vectors.json`
demonstrate exactly that, and `test_credential_gating_does_not_change_the_covenant_spk` asserts it.

The credential gate is therefore **off-chain policy, enforced by the party that chooses to run
it** — the credential rule, `_credential_binding_failure` (`swap_coordinator.py:3558-3598`),
resolves the credential, checks it is genuinely consensus-soulbound, and requires its owner to be
the swap's pinned payout (`taker_dest_hash`). The taker's pre-fund gate, `pre_btc_lock_check`
(`swap_coordinator.py:2013-2195`), runs it before funding, and the maker's path runs it again
before `BOTH_LOCKED`, the precondition for revealing `p`. (Earlier revisions of this document
called the gate `pre_btc_lock_gate`; no function has that name.) It is fail-closed when a
`credential_ref` is present (an unwired resolver, an unresolvable ref, or an owner mismatch all
abort), but it is an **off-chain check, not a spending condition**: nothing on chain stops an
uncredentialed party who learns `p` and can produce the pinned holder script from claiming. An
implementer who treats the SPK byte-compare as binding the gate has no gate at all.

### 5. `maker_claim` (maker → taker)

The maker's counter-chain claim, which reveals `p` on chain.

| Key | Type | Counter leg |
|---|---|---|
| `btc_claim_tx_hex` | hex | BTC — the raw claim transaction |
| `eth_claim_tx_hash` | `0x`-hex | ETH — the claim transaction hash |

Source: `scripts/btc_swap_two_host.py:946`, `scripts/eth_swap_two_host.py:945`.

This message is a **convenience pointer, not a channel**. `p` is public on chain the moment the
claim confirms; the taker can and should find it by watching the counter chain. A conforming taker
MUST verify, before acting on it (`swap_coordinator.py:4236-4241`):

1. `SHA256(scraped p) == terms.hashlock` — scraping is by hash over all candidate pushes, **never
   by byte offset** (`counter_chain_leg.py:45-48`);
2. **provenance** — BTC: the transaction spends *this swap's* funding outpoint
   (`swap_coordinator.py:4115-4137`); ETH: the transaction targets *this swap's* contract instance
   and emits `Claimed(p)` from it (`eth_leg.py:502-508`). Without this, a claim transaction from a
   different swap that happens to share `H` would be accepted.

## The `terms` object

The canonical wire form of `NegotiatedTerms`, produced by `NegotiatedTerms.to_dict`
(`swap_state.py:711-742`) and consumed by `NegotiatedTerms.from_dict` (`:744-763`). All hex is bare lowercase with no `0x` prefix.

| Key | Type | Req. | Constraint | Source |
|---|---|---|---|---|
| `hashlock` | 64-hex | **yes** | Exactly 32 bytes. `H = SHA256(p)`, **single** SHA256. | `swap_state.py:549`; `_b32` (`swap_state.py:1421-1427`) |
| `btc_sats` | int | **yes** | `> 0`. The counter-leg amount for a BTC swap. Vestigial but still required on an ETH swap. | `swap_state.py:550, 593-594` |
| `radiant_amount` | int | **yes** | `> 0`. Photons (`rxd`), token units (`ft`), or carrier sats (`nft`). | `swap_state.py:557, 595-596` |
| `t_btc` | `{value:int, unit:"blocks"\|"seconds"}` | **yes** | Counter-leg relative refund timelock. **Advisory on an ETH swap** — see **HZ-4**. | `swap_state.py:558, 638-639` |
| `t_rxd` | `{value:int, unit:"blocks"}` | **yes** | Radiant relative refund timelock. **MUST be `blocks`** — the covenant CSV has no seconds encoding. Covenant additionally requires `1 ≤ value ≤ 0xFFFF`. | `swap_state.py:559, 647-651`; `_validate_common` (`htlc_covenant.py:404-419`) |
| `asset_variant` | `"rxd"\|"ft"\|"nft"` | **yes** | Selects the covenant template. | `swap_state.py:560, 652-653` |
| `genesis_ref` | hex | **yes** | Reversed txid ‖ vout LE32. Produce **36 bytes** for `ft`/`nft` and **empty** for `rxd` — but see the enforcement note below; only part of that is checked at construction. | `swap_state.py:563, 654-656`; `htlc_covenant.py:216-217` |
| `taker_dest_hash` | 64-hex | **yes** | 32 bytes = `hash256(taker holder script)` — **double** SHA256 of the *script*, not of the pkh. | `swap_state.py:564, 657`; `holder_hash` (`htlc_covenant.py:202-222`) |
| `maker_dest_hash` | 64-hex | **yes** | 32 bytes = `hash256(maker holder script)`. | `swap_state.py:565, 658` |
| `btc_claim_pubkey_xonly` | 64-hex | **yes** | 32 bytes. Maker's key on the claim leaf. **MUST be 32 zero bytes on an ETH swap.** | `swap_state.py:567, 662-676` |
| `btc_refund_pubkey_xonly` | 64-hex | **yes** | 32 bytes. Taker's key on the refund leaf. Same zero rule for ETH. | `swap_state.py:568, 662-676` |
| `counter_chain` | `"btc"\|"eth"` | optional | **Default `"btc"`** when absent. | `swap_state.py:571, 758` |
| `value_amount` | int | conditional | Counter-leg amount in the counter chain's own unit. **Omitted on a BTC swap**, where it must equal `btc_sats`; **MUST be present and > 0 on an ETH swap** (wei, or the token's base units — the sats sentinel deliberately does not cross the unit boundary). | `swap_state.py:572, 603-619, 734-735` |
| `eth_timeout_unix_s` | int | conditional | **Required on an ETH swap**, **forbidden on a BTC swap**. Absolute unix deadline; the contract immutable `timeout`. This is the *real* ETH counter-leg deadline. | `swap_state.py:583, 633-637` |
| `token_address` | `0x`+40-hex | conditional | The ERC-20 contract the counter leg is denominated in, lowercased; absent for a native-currency leg. **ETH counter chain only.** | `swap_state.py:578, 620-629` |
| `credential_ref` | hex | optional | Empty or **exactly 36 bytes**. **Off-chain** soulbound-credential gate, checked by `_credential_binding_failure` before funding (the taker) and before `BOTH_LOCKED` (the maker). It does **not** enter the covenant bytecode and is **not** covered by the §4 SPK byte-compare. | `swap_state.py:589, 659-661`; `_credential_binding_failure` (`swap_coordinator.py:3558-3598`) |

### `genesis_ref` — what is actually enforced, and where

The row above states the producer rule. The checks a *consumer* can rely on are narrower, and the
difference matters to anyone porting the validation:

| Case | Checked by | Behaviour |
|---|---|---|
| `ft`/`nft` with an **empty** `genesis_ref` | `NegotiatedTerms.__post_init__` (`swap_state.py:655-656`) | `ValidationError` at construction. This is a **non-emptiness** check only — it does not look at the length. |
| `ft`/`nft` with a **non-empty, non-36-byte** `genesis_ref` | `holder_hash` (`htlc_covenant.py:216-217`) | Constructs fine; raises `ValidationError` later, at covenant/holder-hash derivation. Fail-closed, but **deferred** — a conforming reader must not assume `len(genesis_ref) == 36` merely because `NegotiatedTerms` accepted the document. |
| `rxd` with a **non-empty** `genesis_ref` | nothing | **Accepted and silently ignored.** The `rxd` branch of `holder_hash` (`htlc_covenant.py:214-215`) returns before the length check, and the RXD covenant template carries no ref. The field round-trips through `to_dict` unchanged, so two `rxd` documents differing only in `genesis_ref` describe the same swap and derive the same covenant SPK. |

An implementation that wants the strict rule stated in the row must check it itself; pyrxd does not
reject an `rxd` swap that carries one.

### Omission and default rules — normative

`to_dict` emits the last five keys **only when they differ from the BTC defaults**
(`swap_state.py:726-741`), so an all-BTC document is byte-identical to the pre-ETH schema. The one
refinement: `value_amount` is emitted on every non-BTC swap, even when it happens to equal
`btc_sats`. A
conforming reader **MUST** apply these defaults for absent keys:

| Absent key | Default |
|---|---|
| `counter_chain` | `"btc"` |
| `value_amount` | `btc_sats` |
| `eth_timeout_unix_s` | `null` |
| `token_address` | empty (a native-currency leg) |
| `credential_ref` | empty |

An implementation that requires all keys to be present will reject every honest BTC handshake.
Locked by `test_optional_keys_are_omitted_exactly_when_default`.

### Worked example

A minimal BTC↔RXD `terms` object, from `conformance/htlc-handshake-vectors.json` (`btc-rxd`):

```json
{
  "hashlock": "c8cfe67f2d85148469f2998b7259d7cf356463c18a649c693e75f775a5259ddb",
  "btc_sats": 100000,
  "radiant_amount": 100000,
  "t_btc": { "value": 20, "unit": "blocks" },
  "t_rxd": { "value": 120, "unit": "blocks" },
  "asset_variant": "rxd",
  "genesis_ref": "",
  "taker_dest_hash": "…",
  "maker_dest_hash": "…",
  "btc_claim_pubkey_xonly": "3333…33",
  "btc_refund_pubkey_xonly": "4444…44"
}
```

## Safety-critical parameters

### Hashlock — SHA256, and the preimage is exactly 32 bytes

`H = SHA256(p)`, single SHA256, 32 bytes (`swap_coordinator.py:1042`). Note that this is a
*different* hash from the dest hashes in the same object, which are `hash256` (double SHA256) —
mixing them produces an unspendable covenant.

**`p` MUST be exactly 32 bytes. This is not a convention; it is consensus-pinned on both legs.**

- BTC claim leaf: `OP_SIZE <0x20> OP_EQUALVERIFY OP_SHA256 <H> OP_EQUALVERIFY <claimPk> OP_CHECKSIG`
  (`taproot.py:335-357`). The leading three opcodes are the pin; the leaf hex begins `82 0120 88`.
- Radiant covenant claim branch: `OP_SWAP OP_SIZE 20 OP_EQUALVERIFY OP_SHA256 <hashlock>
  OP_EQUALVERIFY`, compiled into all three covenant artifacts.
- Builder-side, fail-closed before broadcast: `htlc_spend.py:332-333` (`len(preimage) != 32` ⇒
  raise) and `taproot.py:1061`.

**Why the length rule is load-bearing.** A red-team pass found a preimage-length asset-theft vector
that this pin closes, and the fix comment states it directly (`taproot.py:339-344`): without the
`OP_SIZE` prefix, a malicious maker could reveal a non-32-byte `p'` with `SHA256(p') = H`. That `p'`
satisfies the hashlock, so the maker's claim succeeds — but the counterparty's witness scrape only
considers 32-byte candidates, so it silently finds nothing, never learns `p'`, and its covenant
strands until the maker's CSV refund takes it. The counterparty loses the asset having paid the
counter leg.

**A conforming implementation MUST**: pin the length in the script it builds (not only in the
builder), reject a non-32-byte `p` before broadcast, and — on the scraping side — reject rather
than accept a candidate of any other length. Silently skipping a wrong-length candidate is what
turns this into a loss. Push `0x20` *minimally* (`0120`): MINIMALDATA is a consensus rule on both
chains, and on the Radiant side a non-minimal push permanently bricks the covenant on **both**
branches — finding F-001, now guarded fail-closed at build time for values in `1..16`
(`htlc_covenant.py:290-371`, guard 3; the same reasoning on the BTC leaf at `taproot.py:339-344`).

The preimage MUST be fresh per swap and MUST come from a CSPRNG (`swap_coordinator.py:1041`). `H`
reuse is separately rejected: the coordinator atomically reserves `H` in a seen-store immediately
**before** the funding broadcast, and a second funder of the same `H` is refused with nothing
broadcast (`swap_coordinator.py:3127-3131`).

### Timelock deltas — the maker's own leg must outlast the one it claims

```
t_rxd · i_rxd  ≥  t_btc · i_btc  +  margin · i_btc
```

where `i_rxd` and `i_btc` are the two chains' block intervals in seconds. **The relation is in WALL
CLOCK, not in raw block counts** — `t_btc` counts Bitcoin blocks (~600 s) and `t_rxd` counts Radiant
blocks (~300 s), so a Radiant block buys roughly half of what a Bitcoin block does. At the nominal
600/300 the relation reduces to `t_rxd ≥ 2·t_btc + 2·margin`.

Enforced by `assert_timelock_margin` (`pyrxd/gravity/swap_coordinator.py`), in two steps: a strict
ordering check (`t_rxd` must exceed `t_btc`) and then the margin, both after converting to seconds.

The gate also subtracts the Radiant blocks already elapsed when it is called
(`elapsed_blocks=cov_confs` from `pre_btc_lock_check`), because the maker's leg starts ticking at
its funding confirmation. A conforming implementation deriving `t_btc` from `t_rxd` MUST reserve
headroom for that elapsed depth, or the terms it derives will be refused by this same check once the
covenant confirms.

**The invariant in words.** The maker holds the preimage `p`. It **LOCKS** the Radiant leg and
**CLAIMS** the counter leg, so the leg it locks carries the **LONGER** refund window and the leg it
claims the **SHORTER** one — Herlihy, *Atomic Cross-Chain Swaps*
([arXiv:1801.09515](https://arxiv.org/abs/1801.09515) §1), where timeouts decrease along the
propagation path and consecutive ones differ by at least ∆.

**What breaks if it is inverted.** If `t_rxd ≤ t_btc`, the maker's own leg refunds while the counter
leg is still claimable. The maker waits out its own CSV, refunds the Radiant asset while `p` is
still secret, and *then* claims the counter leg with `p` — taking both legs, deterministically, with
no recourse for the taker. The margin is not a safety buffer in that arrangement; it is the width of
the attack window.

> **⚠ THIS SECTION PUBLISHED THE OPPOSITE RULE UNTIL #482**, and said so with confidence: it gave
> `t_btc − t_rxd ≥ margin`, called the direction "counterintuitive", and titled the paragraph above
> "What breaks if it is inverted" while describing the **correct** layout as the breakage. The
> conformance vectors matched it — they accepted `t_btc=60/t_rxd=20` and rejected
> `t_btc=20/t_rxd=60`. An implementation built to this document and checked against those vectors
> was assembled into the layout in which the party holding `p` takes both legs.
>
> **If you implemented against any published pyrxd handshake material before 2026-09-01, re-derive
> your timelock ordering.** The vectors are corrected and their schema is bumped to
> `radiant-htlc-handshake/3` so the files can be told apart by version.

**⚠ THIS RELATION WAS PUBLISHED IN RAW BLOCKS UNTIL #567**, comparing `t_btc` and `t_rxd`
one-for-one although they count different chains' blocks. `t_rxd=180` "exceeds" `t_btc=144` by 36
raw blocks while being 15 h against 24 h in wall clock — the Radiant refund opening *nine hours
before* the counter-leg deadline. Under the pre-#482 direction that conflation was fail-safe; after
the inversion it was fail-open. Fixed in #567 and restated above in seconds. **If you implemented
the block-denominated form, re-derive against the wall-clock relation.**

**Margin floor.** There is no protocol-mandated minimum. `margin` is **each party's own policy**,
not a negotiated field — the taker checks the maker's `terms` against the *taker's* margin and
refuses on failure (`scripts/btc_swap_two_host.py:616-619`). The shipped default is
`ESTIMATED_DEFAULT_MARGIN_BLOCKS = 36` (`swap_coordinator.py:217`), which is **labelled ESTIMATED
and is test-only**: a policy constructed with `require_measured=True` refuses to use it
(`:524-528`). A real-value swap MUST supply a margin measured from real block data
(`measure_margin_from_btc_block_times`, `:707-812`).

**Two traps.**

1. `NegotiatedTerms.__post_init__` compares `t_btc` and `t_rxd` only when they share a unit
   (`swap_state.py:705-709`). A `seconds`-tagged `t_btc` shorter than a `blocks` `t_rxd` **constructs
   without error**. Only the normalising `assert_timelock_margin` catches it. A conforming
   implementation MUST run the normalising check; the construction guard is defence in depth, not
   the safety check. Verified by `test_cross_unit_inversion_passes_construction_but_fails_the_margin_check`.
2. `t_rxd` MUST be `blocks`. A `seconds` value would be used raw as the covenant CSV operand and
   desynchronise the on-chain refund window from every off-chain gate; it is rejected at
   construction (`swap_state.py:647-651`).

### Leg addresses

There is no "address" field in `terms`. Destinations are bound in three different ways, and the
differences matter:

| Destination | How it is carried | Binding? |
|---|---|---|
| Radiant claim (pays the taker) | `terms.taker_dest_hash` = `hash256(taker holder script)` | **Consensus-bound** in the covenant; the claim's `output[0]` script must hash to it. |
| Radiant refund (pays the maker) | `terms.maker_dest_hash` | **Consensus-bound**, same mechanism. |
| BTC claim (pays the maker) | `envelope.btc_maker_payout_spk_hex` | **Not bound** — see **HZ-6**. |
| BTC refund (pays the taker) | not on the wire at all | Taker-local. Safe: it is the taker's own money returning. |
| ETH claim / refund | `envelope.eth_maker_claim_addr` / `eth_taker_refund_addr` | **Contract immutables**; verified on chain by the maker before it reveals `p` (`eth_leg.py:276-346` (`verify_counterparty_funded`)). |

The pkhs themselves are **not** in `terms` — only `hash256(holder(pkh))` is. The raw pkhs travel
separately, in `taker_intro.taker_pkh_hex` and `envelope.maker_pkh_hex`, so each side can rebuild
the covenant; they are bound only transitively, by recomputing
`holder_hash(pkh, variant=…, genesis_ref=…)` and comparing it to the dest hash baked into the
covenant bytecode (`holder_hash`, `htlc_covenant.py:202-222`; the same mechanism proves a credential's owner is the
payout recipient at `swap_coordinator.py:3588-3592`). A pkh that does not reproduce the dest hash
is rejected fail-closed when the leg builds the covenant (`radiant_leg.py:1538-1541`).
Holder-script layouts, from `htlc_covenant.py:190-199`:

| variant | holder script | bytes |
|---|---|---|
| `rxd` | `76a914 <pkh:20> 88ac` | 25 |
| `ft` | `76a914 <pkh:20> 88ac bd d0 <ref:36> dec0e9aa76e378e4a269e69d` | 75 |
| `nft` | `d8 <ref:36> 75 76a914 <pkh:20> 88ac` | 63 |

### Funding parameters

**The counter-leg amount is bound to the negotiated price after the lock, not before.** A P2TR
scriptPubKey commits to the taptree, not to the output value; an ETH contract address commits to
its immutables, not to its balance. So the funding-target check cannot catch a wrong amount, and a
separate check does: `funded != terms.value_amount ⇒ raise`
(`swap_coordinator.py:3341-3346`). Both under- and over-funding are rejected; over-funding is a
one-sided taker loss because the claim leaf does not cap value.

**The asset-leg amount is bound differently per variant** — and the three are not equivalent:

| variant | covenant pin on `output[0]` | Semantics |
|---|---|---|
| `rxd` | `OP_0 OP_OUTPUTVALUE <amount> OP_GREATERTHANOREQUAL OP_VERIFY` | **≥**, not equality |
| `nft` | `OP_0 OP_OUTPUTVALUE <nftCarrierValue> OP_NUMEQUALVERIFY` | exact carrier value |
| `ft` | `OP_REFVALUESUM_OUTPUTS <amount> OP_NUMEQUALVERIFY` | exact **token** sum; **no photon value is pinned at all** |

All three additionally pin `OP_TXOUTPUTCOUNT OP_1` (exactly one output) and the destination hash.
The leg re-reads the on-chain value rather than trusting a self-report, filtering the covenant UTXO
set on the expected value and failing closed when nothing matches (`radiant_leg.py:703-706`). When
**several** outputs match it does **not** refuse: it selects the earliest-confirmed one (unconfirmed
sorts last; ties break on txid, then index), and once the funded outpoint is recorded, the claim
pins to it instead of scanning again (`radiant_leg.py:707-752`). Refusing was the weakness this
replaced. The covenant SPK is a pure function of public terms, so a second payment to it can come
from anyone who can build one, and a refusal would let that payment block the taker's claim until
the maker's CSV refund opens. That is a one-sided taker loss. Selecting is safe because every
candidate is the identical covenant script at the exact agreed value. For `rxd` a second match is
real RXD that the same claim and refund rules govern. For `ft` and `nft` the script's ref push has
to trace to an input that carries the ref, so only a holder of the asset can create one, and an
`nft` singleton cannot sit in two outputs at once.

### Finality and confirmation-depth parameters

**None of these cross the wire.** Every depth, reorg, and confirmation parameter is per-party local
policy on `MarginPolicy` / `CoordinatorConfig`. Two conforming implementations can hold completely
different finality policies and still interoperate — each simply refuses at different moments. See
**HZ-7**.

The values a second implementation should know about:

| Parameter | Default | Nature | Source |
|---|---|---|---|
| `btc_claim_reorg_depth` | 6 blocks | **ESTIMATED**, test-only | `swap_coordinator.py:351-353` |
| `rxd_claim_burial` | 6 blocks | **ESTIMATED**, test-only | `swap_coordinator.py:354-356` |
| **reorg-depth hard floor** | **2 blocks** | **not a knob** — rejected below this | `swap_coordinator.py:255, 507-523` |
| **ETH finalization window floor** | **768 s** (2 post-Merge epochs) | **not a knob** | `swap_coordinator.py:280, 552-557` |
| `min_ref_confirmations` | 6 | policy | `swap_coordinator.py:1606` |
| `min_credential_confirmations` | 6 | policy | `swap_coordinator.py:1633` |
| `RadiantCovenantLeg.min_confirmations` | **1** | policy — see **HZ-8** | `radiant_leg.py:1471` |
| `maker_stall_safety_window_blocks` (`N`) | 6 | policy | `swap_coordinator.py:1602` |

The gate that consumes them, `assess_claim_finality` (`swap_coordinator.py:1349-1504`), returns
`SAFE` / `WAIT` / `SQUEEZED` and **never claims silently off a shallow reveal**. On a value-bearing
Radiant swap the coordinator additionally refuses to construct unless the burial is *value-scaled*
— `ceil(value × factor / reorg_cost_per_block)` — or the operator explicitly opts into a flat
burial for a dust run (`:1812-1827`). Both inputs are operator-supplied; there is no price or
hashrate feed in the stack.

### Fee policy

**No fee parameter crosses the wire.** `NegotiatedTerms` has no fee field, and `DeadlineFeePolicy`
has no `to_dict`/`from_dict` — it is only ever constructor-injected (`fee_policy.py:157-311`;
`radiant_leg.py:1473`; `htlc_spend.py:315, 373`). Fees are node policy, not protocol.

This is worth stating explicitly because on Radiant it is unusually consequential: the chain
supports **neither RBF nor CPFP**, so an under-fee'd time-critical spend is not slow, it is
unrepairable for up to the 8-hour mempool expiry. Pre-sizing is the only control. See threat-model
[S21](threat-model.md).

## Interop hazards (read this before implementing)

These are the places where the protocol is underspecified, or where the code is weaker than its
own docstrings suggest. Each was found by reading the implementation against the spec being
written, not from a prior document. They are ordered by consequence.

### HZ-1: The FSM's first edge is not the lock order

The FSM's first transition is the taker's — `NEGOTIATED → BTC_LOCKED` on the `TAKER_FUNDS_BTC` event,
at `swap_state.py:365` — and the invariant's name, `MAKER_SECRET_TAKER_LOCKS_BTC_FIRST`, predates
HZ-1 and reads the same way. Neither is the order value reaches the chains. The protocol is
**maker-locks-first**, and the code now says so where those names live: the comment on that edge
(`swap_state.py:355-364`) and the invariant's own text (`swap_coordinator.py:178-181`, with the note
on its name at `:191-193`). The shipped BTC runbook follows it: the maker funds the Radiant covenant
right after publishing the envelope (`scripts/btc_swap_two_host.py:867`), and the taker verifies
that funding is on chain **and buried** before locking any BTC (`:656-668`). An earlier revision of
both the comment and the invariant described the opposite order; that disagreement is what this
hazard was first written about.

The harness states its own reason (`scripts/btc_swap_two_host.py:656-660`): *"a hostile maker who never locks RXD can wait for
our BTC HTLC and claim it with p → one-sided taker loss."* That is a correct reading of the scripts
— the BTC claim leaf is `<H> … <makerClaimPk> OP_CHECKSIG` with no precondition that the asset was
ever locked, and the maker holds both `p` and the claim key from the moment the envelope is
published. Consensus permits the claim, and on a BTC swap the FSM has no edge for it (from
`BTC_LOCKED` the BTC exits are `BOTH_LOCKED`, `ABORTED`, `PARAMS_MISMATCH` — `swap_state.py:373-377`;
the `SECRET_REVEALED` edge added in #850 PR 5a is taken only on an ETH counter-leg claim observed at a
finalized block), and
`maker_claims_btc` refuses it only for an *honest* maker driving its own coordinator
(`swap_coordinator.py:3843-3844`). A hostile maker does not use a coordinator.

**Normative:** a taker MUST NOT fund the counter leg until it has confirmed the maker's asset lock
on chain, at the agreed scriptPubKey, for the agreed value, at a depth the taker chose. The FSM's
nominal ordering is a bookkeeping order, not a safety guarantee. Do not read "taker locks first" as
permission to lock first.

**What the library enforces (added after this hazard was written).** The rule above was normative
and *unimplemented*: the check lived only in the two operator scripts, so a caller driving
`SwapCoordinator` directly got `pre_btc_lock_check(...) -> ok=True` and `taker_funds_btc(...) ->
BTC_LOCKED` having invoked **zero** methods on the Radiant leg. It is now step 5 of the gate:

- **`RadiantCovenantLeg.maker_funding_evidence(...)`** re-derives the covenant scriptPubKey from the
  **taker's own `terms`** (never anything the maker advertises), locates its funded UTXO with
  `listunspent`, and fetches the funding transaction's raw bytes, its merkle and coinbase branches
  and block headers. The coordinator then **proves** it with
  `pyrxd.gravity.funding_spv.verify_maker_funding`: the script and the **value — bound to
  `terms.radiant_amount` exactly — are read from the transaction's own bytes**, its inclusion is
  checked against a header linked to a checkpoint pyrxd ships (through proof-of-work-checked headers
  above the newest one), and the depth must reach
  `k = max(6, burial, ceil(2 × value ÷ C))` on mainnet, `C` being the photon cost of one forged
  confirmation. "Funded" alone is not enough — ElectrumX `listunspent` includes mempool outputs, so
  a maker can fund with a replaceable transaction, wait for the lock, then double-spend the funding
  away. That the output is still unspent remains the server's word: SPV cannot show a non-spend.
- **`SwapCoordinator.taker_verify_asset_funding`** is the entry point, run inside
  `pre_btc_lock_check` and **re-run inside `taker_funds_btc`** immediately before the counter-leg
  broadcast — that re-run is what closes the verify→lock TOCTOU. It sits *before* the `SeenStore`
  reserve, so the reserve keeps its "last step before the only broadcast" property (TOCTOU-1) and a
  refusal does not burn `H`.
- **Depth pin from existing policy:** a real-value (`MarginPolicy.is_measured`) swap requires
  `rxd_claim_burial` confirmations — the same depth the claim-finality gate requires of the taker's
  own Radiant claim. An estimated/test policy defers to the leg's `min_confirmations`.
- **Fail-closed everywhere:** an unfunded SPK, a mis-valued covenant UTXO, a shallow funding, an
  unreachable node, and a `radiant_leg` that does not implement the read all refuse. Several
  matching UTXOs are **not** a refusal: the earliest-confirmed is selected (see the value-pin
  section above for why refusing there is the attack).

Both operator scripts now call the library rather than their own copy, so there is one
implementation. Threat model: [S24](threat-model.md). Tests:
`tests/test_taker_asset_funding_gate_adversarial.py`.

The FSM ordering is left as-is deliberately: it records *transitions*, and the safety requirement is
a precondition on the taker's transition, not a different edge. **Note for anyone driving the
coordinator:** the maker's covenant must be funded and buried before `taker_funds_btc` is called.

The six `-m integration` end-to-end suites have been reordered to that rule and now run green
against live regtest nodes (`tests/test_xchain_swap_regtest_e2e.py`,
`tests/test_xchain_eth_swap_regtest_e2e.py`, `tests/test_xchain_eth_adversarial_e2e.py`,
`tests/test_xchain_eth_active_adversary_e2e.py`, `tests/test_xchain_eth_tierb_isolated_e2e.py`,
`tests/test_xchain_eth_glyph_real_rxindexer_e2e.py`). Two adversarial scenarios moved to a stronger
assertion in the process — a maker that funds only a decoy covenant, and one that merely *claims* to
have locked, are both now refused **before** the taker locks anything, so neither costs the taker a
timeout wait — and the later `post_asset_lock_revalidate` layer is still exercised where the maker
funds the agreed covenant but misreports its scriptPubKey. See the CHANGELOG entry.

### HZ-2: The version tag is written but never read

The two envelope schema strings appear at exactly four sites, all of them **writes**
(`scripts/btc_swap_two_host.py:857, 1559`; `scripts/eth_swap_two_host.py:858, 1836` — the second of
each pair is the offline self-check fixture). No code path reads or validates the field: the taker
phases go straight to `env["terms"]`. Worse, `NegotiatedTerms` itself has **no version field at
all** — the only `SWAP_RECORD_SCHEMA_VERSION` (`swap_state.py:62`) versions the *durable
record*. It is emitted when the counter leg is ETH or the record carries a field added after v2,
such as the record's role (written at `:1222-1240`), and since 0.27 the record's own reader refuses a
version above its own (`:1305`). That protects the durable record only, not these messages.

Compounding it: `NegotiatedTerms.from_dict` reads named keys and **silently ignores anything else**
(`swap_state.py:744-763`; verified by `test_from_dict_silently_ignores_unknown_keys`). Combined with
the optional-key omission rules, a receiver cannot distinguish "the sender omitted this because it
holds the default" from "the sender is a newer version and meant something I cannot see."

**Consequence:** there is no mechanism by which a receiver can detect that a sender meant something
it does not understand. Every safety property therefore rests on the fields that are
**independently re-derived and byte-compared** — the BTC funding scriptPubKey and the Radiant
covenant scriptPubKey — and not on the envelope. Anything not covered by one of those two
comparisons is, in effect, unauthenticated.

**Normative:** validate `schema` and fail closed on an unknown value. If you extend `terms`, put
the new field inside one of the two re-derived commitments, or it is not binding.

### HZ-3: The maker-side BTC funding check — CLOSED in the library

> **Status: fixed.** This section previously documented an open hole. It now documents what the
> library enforces; the historical framing is kept because the *reasoning* that produced the hole is
> the part worth not repeating.

**What the hole was.** `SwapCoordinator.maker_verify_counter_funding` used to **refuse a BTC counter
leg outright**, on the stated grounds that "a BTC counter leg's funding target is a pure function of
terms, so the coordinator's `derive==promised` pre-fund gate + the funding reader already bind it."
That reasoning does not hold, for two reasons:

- the `derive==promised` gate runs on the **taker's** side, inside the taker's own funding step, so a
  hostile taker simply does not run it; and
- it is a tautology anyway — see **HZ-4b**.

The only BTC maker-side binding was `_maker_verify_btc_funding`, in a **script**
(`scripts/btc_swap_two_host.py`). So an implementation built against `pyrxd.gravity.SwapCoordinator`
alone had **no maker-side check that the taker funded the right HTLC with the right amount** on a
BTC swap. Two outcomes, both real:

- *Wrong/absent HTLC* → the maker locks the asset, cannot claim the BTC (its signature does not
  satisfy a taptree it did not expect), never reveals `p`; both sides refund at their timelocks.
  Capital lockup, no theft — the griefing residual, from the maker's side.
- *Correct HTLC, under-funded* → the maker locks the asset, claims the under-funded BTC (revealing
  `p`), and the taker claims the asset. **The maker is paid less than the agreed price.** A real,
  bounded, one-sided maker loss — and the coordinator's own amount bind does not catch it, because
  that check runs inside `taker_funds_btc`, i.e. on the honest taker's own leg. A P2TR scriptPubKey
  commits to the taptree, **not to the output value**, so every SPK-derivation check in the
  handshake passes on an HTLC funded short.

**What the library now enforces.** The check moved out of the script and into the library, with one
implementation:

- `BitcoinTaprootLeg.verify_counterparty_funded(funding_ref, terms, *, min_confirmations=None)` reads
  the output at the counterparty's advertised outpoint **authoritatively from the chain** (a
  confirmed, unspent output — a spent/unconfirmed/unknown one raises) and asserts, all fail-closed:
  its **scriptPubKey** equals the HTLC re-derived from the maker's own `terms`; its **value equals
  `terms.value_amount` exactly** (over-funding is rejected as well as under-funding, matching the
  taker-side bind — the claim leaf does not cap value, so an over-funded HTLC is a one-sided *taker*
  loss); and it is buried `min_confirmations` deep. The returned locator is rebuilt from the leg's
  own derivation, so nothing counterparty-supplied survives into the maker's claim.
- `SwapCoordinator.maker_verify_counter_funding` now **accepts a BTC counter leg** and dispatches to
  it. The one untrusted input the maker passes is the funding **outpoint** (a `BtcOutpoint`, a
  `BtcHtlcLocator` whose outpoint alone is read, or `"<txid>:<vout>"`).
- `SwapCoordinator.post_asset_lock_revalidate` makes it **non-skippable on both chains**: it requires
  a verified locator on the record and **re-runs** the verification at asset-lock time before it will
  advance to `BOTH_LOCKED` (the state that enables the `p` reveal). Re-running is what closes the
  verify→lock TOCTOU — a reorg, or a taker who funds only after the maker looked, is caught there.
- The depth pin reuses the policy's existing reorg knob rather than inventing a second notion of BTC
  finality: a real-value (`MarginPolicy.is_measured`) swap requires `btc_claim_reorg_depth`
  confirmations; an estimated/test policy defers to the leg's `min_confirmations`. This is the BTC
  analogue of the ETH gate's `block_identifier='finalized'` pin, and the same `is_measured`
  discipline the N-floor and the cross-clock margin already use. PoW finality *is* a depth (see
  `gravity/finality.py`).
- A funding reader that cannot report a confirmed output's scriptPubKey + value, a counter leg with
  no `verify_counterparty_funded`, a missing locator, and an unreachable node all **refuse the lock**.

Adversarial coverage: `tests/test_btc_maker_counter_funding_adversarial.py` (under-funded,
over-funded, decoy scriptPubKey, shallow, spent, verified-then-reorged, and the fail-closed plumbing).

**Normative (unchanged, and now what the library does):** before locking the asset on a BTC swap, a
maker MUST read the output at the taker's advertised outpoint from a node it trusts, and MUST assert
its scriptPubKey equals the locally re-derived HTLC scriptPubKey, its value equals
`terms.value_amount`, and it is unspent and buried to the maker's chosen depth. On any failure: do
not lock. A second implementer MUST NOT infer from "the BTC funding address is derivable from terms"
that the funding is therefore bound — the address is bound; the **value** is not.

### HZ-4: `t_btc` is required on an ETH swap and means nothing

On an ETH swap `t_btc` must still be supplied, must still be a `Timelock`, and `t_rxd` must
still exceed it (`swap_state.py:638-639, 705-709`) — but the real deadline is the absolute
`eth_timeout_unix_s`, and the ETH leg **explicitly ignores** the relative timelock the coordinator
passes to `refund` (`eth_leg.py:351-355`). The pre-fund ordering gate correctly routes ETH swaps to
a different, cross-clock check (`swap_coordinator.py:2128-2132`; `_assert_eth_timelock_ordering`,
`swap_coordinator.py:2861-2929`) rather than
`assert_timelock_margin`.

**Normative:** on an ETH swap, treat `t_btc` as a required placeholder with no on-chain meaning. Do
not derive a refund from it, and do not validate the ETH leg against it. Validate
`eth_timeout_unix_s`.

#### HZ-4b: The `derive==promised` gate is a tautology

Step 4 of the pre-fund gate compares `derive_funding_scriptpubkey(terms)` with
`promised_funding_scriptpubkey(terms)` (`swap_coordinator.py:2151-2152`), and the docstring calls
this "maker-**promised** params match the locally re-derived BTC funding SPK" (`:2032`). On both
shipped legs the two methods call the same function on the same input:

- BTC — `src/pyrxd/btc_wallet/htlc_leg.py:456` and `:466`, both return `self._htlc(terms).scriptpubkey`; the
  docstring at `:459-464` says so plainly ("there is no separate maker-side derivation").
- ETH — `eth_leg.py:93-107`, both return `self._commitment(terms)`, computed from the leg's *own*
  local `claim_to`/`refund_to`/`timeout`.

There is no independently-transmitted "promised scriptPubKey" anywhere in the handshake. The check
is a self-consistency assertion that would catch an internal derivation bug; it is **not** a
counterparty check. A second implementer who reads it as "the maker's claim is verified here" will
omit the checks that actually bind.

### HZ-5: Network identity is carried but never checked

`envelope` carries `btc_network`, `rxd_network` and (ETH) `eth_chain_id`
(`scripts/btc_swap_two_host.py:861-862`, `scripts/eth_swap_two_host.py:863-864`), but no reader
compares them to its own configuration — the taker phases read `maker_pkh_hex`,
`covenant_spk_hex` and the payout fields and nothing else. `terms` carries no network at all, and
`BtcHtlcLocator.network` defaults to `"bc"` (`taproot.py:629`).

This matters more than it looks, because **a P2TR scriptPubKey is network-independent**: the same
`terms` derive byte-identical funding output on mainnet, testnet and regtest — only the bech32 HRP
in the address differs. Two parties can therefore agree a complete, internally-consistent `terms`
object while operating on different networks. The failure is discovered only when one side cannot
find the other's funding, i.e. after at least one lock.

**Normative:** validate `btc_network` / `rxd_network` / `eth_chain_id` against local configuration
before acting on `terms`, and refuse on mismatch. Do not rely on the derived scriptPubKey to
distinguish networks; it cannot.

### HZ-6: The BTC payout SPK is advisory; the ETH one is binding

`envelope.btc_maker_payout_spk_hex` is **not committed to anywhere**. The BTC claim leaf is
`… <claimPk> OP_CHECKSIG` (`taproot.py:355-356`) — a bare signature check with no output
restriction, so the maker may send its claimed BTC anywhere. The field exists so each side can
construct its leg object; it is not a promise.

The ETH equivalents are the opposite: `claimant` and `refundee` are contract immutables, and the
maker verifies them on chain against its *own* expectation before it reveals `p`
(`eth_leg.py:276-346` (`verify_counterparty_funded`)).

**Normative:** do not treat `btc_maker_payout_spk_hex` as binding, and do not build a safety
argument on it.

### HZ-7: Finality policy is unnegotiated and unnegotiable

No confirmation depth, reorg depth, burial, or margin appears in any message. Each party applies
its own. This is a deliberate design choice — a counterparty-supplied safety parameter would be
worthless — but it has an interop consequence the handshake gives no way to express: two
conforming implementations can hold irreconcilable policies and discover it only as an unexplained
stall (one side waiting for depth the other considers unnecessary). There is no field in which to
say "I will require 6 confirmations", and no message with which to renegotiate.

**Normative:** publish your depth requirements out of band, and size `t_rxd`/`t_btc` for the
*counterparty's* worst plausible policy, not your own.

### HZ-8: The library default accepts a 1-confirmation covenant

`RadiantCovenantLeg(min_confirmations=1)` is the constructor default (`radiant_leg.py:1471`). The
harness threads an operator flag into it and defaults that to 1 as well, with the flag's own help
text warning that real value must set it deep (`scripts/btc_swap_two_host.py:1706-1713`). A
shallow or mempool-only covenant funding is replaceable/reorgable: a maker who double-spends it
after the taker has locked strands the taker's counter leg.

**Normative:** set a depth appropriate to the value at risk. Do not ship the default.

## The state machine

The FSM is the pure, exhaustively-tested core: 13 states, 16 edges, in `swap_state.py:97-426`.
`advance(state, event)` raises on any undefined `(state, event)` pair and on any transition out of
a terminal state — an undefined edge is a bug, never a no-op (`:473-488`).

| From | Event | To | Driven by |
|---|---|---|---|
| `NEGOTIATED` | `TAKER_FUNDS_BTC` | `BTC_LOCKED` | message 3 |
| `NEGOTIATED` | `TAKER_NEVER_FUNDS` | `ABORTED` *(terminal)* | `abandon_unfunded`: the taker ends a swap it never funded |
| `BTC_LOCKED` | `MAKER_LOCKS_ASSET` | `BOTH_LOCKED` | step 4, SPK match |
| `BTC_LOCKED` | `MAKER_LOCKS_WRONG_PARAMS` | `PARAMS_MISMATCH` | step 4, SPK mismatch |
| `BTC_LOCKED` | `MAKER_NEVER_LOCKS_BTC_TIMEOUT` | `ABORTED` *(terminal)* | `t_btc` elapsed |
| `PARAMS_MISMATCH` | `TAKER_REFUNDS_BTC` | `ABORTED` *(terminal)* | taker refund |
| `BOTH_LOCKED` | `MAKER_CLAIMS_BTC_REVEALS_P` | `SECRET_REVEALED` | message 5 |
| `BOTH_LOCKED` | `MAKER_STALL_DETECTED` | `MAKER_STALLS` | stall trigger |
| `BOTH_LOCKED` | `BOTH_TIMEOUTS_ELAPSE` | `MUTUAL_REFUND` *(terminal)* | the safe failure |
| `MAKER_STALLS` | `TAKER_REFUNDS_ASSET_PROACTIVELY` | `ASSET_REFUNDED_TAKER_ACTS` *(terminal)* | maker-only primitive |
| `SECRET_REVEALED` | `TAKER_SCRAPES_P_CLAIMS_ASSET` | `COMPLETED` *(terminal)* | reorg gate `SAFE` |
| `SECRET_REVEALED` | `TAKER_OFFLINE_OR_PINNED` | `ASSET_VULNERABLE` | reorg gate `SQUEEZED` |
| `ASSET_VULNERABLE` | `TAKER_SCRAPES_P_CLAIMS_ASSET` | `COMPLETED` *(terminal)* | deliberate winner-take-all |
| `ASSET_VULNERABLE` | `MAKER_REFUNDS_ASSET_CSV` | `ONE_SIDED_LOSS_TAKER` *(terminal)* | the R1 residual |
| `BTC_LOCKED` | `COUNTER_LEG_REFUNDED_OBSERVED` | `ABORTED` *(terminal)* | counter leg refunded: ETH verified at a finalized block, BTC buried |
| `PARAMS_MISMATCH` | `COUNTER_LEG_REFUNDED_OBSERVED` | `ABORTED` *(terminal)* | the same, after a params mismatch |
| `BTC_LOCKED` | `COUNTER_LEG_CLAIMED_OBSERVED` | `SECRET_REVEALED` | counter leg claimed: ETH verified at a finalized block, BTC verified and buried |
| `BOTH_LOCKED` | `COUNTER_LEG_CLAIMED_OBSERVED` | `SECRET_REVEALED` | the same, from `BOTH_LOCKED` |
| `BTC_LOCKED` | `COUNTER_LEG_EXPIRED_EMPTY` | `ABORTED` *(terminal)* | ETH token counter leg expired empty, and no push can still land |
| `BTC_LOCKED` | `OPERATOR_ABANDONED` | `ABORTED` *(terminal)* | `abandon_counter_leg`: an operator ends a case with no automatic end |
| `PARAMS_MISMATCH` | `OPERATOR_ABANDONED` | `ABORTED` *(terminal)* | the same, after a params mismatch |
| `BOTH_LOCKED` | `OPERATOR_ABANDONED` | `ABORTED` *(terminal)* | the same, from `BOTH_LOCKED` |
| `NEGOTIATED` | `MAKER_COVENANT_REFUND_OBSERVED` | `ABORTED` *(terminal)* | `maker_refund_covenant` / `reconcile_covenant`: a maker's covenant refund, buried |
| `BTC_LOCKED` | `MAKER_COVENANT_REFUND_OBSERVED` | `ABORTED` *(terminal)* | the same, from `BTC_LOCKED` |
| `PARAMS_MISMATCH` | `MAKER_COVENANT_REFUND_OBSERVED` | `ABORTED` *(terminal)* | the same, after a params mismatch |
| `BOTH_LOCKED` | `MAKER_COVENANT_REFUND_OBSERVED` | `MUTUAL_REFUND` *(terminal)* | `reconcile_covenant`: the same, from `BOTH_LOCKED` |

The four `COUNTER_LEG_*_OBSERVED` rows (#850, PR 5a) are taken on what the chain shows at the
quorum-minimum finalized block (`pyrxd.eth_wallet.disposition`), not on a broadcast of ours. Only
a taker's or a single operator's record takes them; a maker's records the evidence and stays. An
observed refund does not take a record terminal while a `Claimed` log that opens the hashlock is
recorded (`counter_claim_tx`) and the covenant's `t_rxd` has not matured: `p` is public, and the
covenant claim comes first. The record carries the evidence (`counter_disposition`) and, on an
observed refund, `abort_reason`.

A BTC counter leg is read the same way since #850 PR 9a (`pyrxd.btc_wallet.disposition`): the
spender of the HTLC's funding outpoint, named by any one source, classified by the leaf its witness
spends (never by txid), with its BIP340 signature verified for that leaf's key. It is terminal only
when buried at a vouched depth (the deepest that at least `max(quorum, n // 2 + 1)` of the `n`
sources asked report; with fewer answering there is none) of at least the policy's
`btc_claim_reorg_depth` when measured, else the leg's `min_confirmations`, in a block that at least
that many place it in and no source places elsewhere. Every claim seen,
verified or not, is recorded as `counter_claim_tx` (its txid) and holds an observed refund exactly
as on ETH. One source, or a reader whose quorum is one, decides only on `bcrt` and `tb`. The taker's own refund is recorded before it
is broadcast (`counter_refund_raw`), re-sent with the same bytes if it is dropped, and replaced by
BIP125 at a higher fee once `REFUND_REPLACE_AFTER_S` has passed since it was first seen pending, if
it then has no vouched depth above 0, or
once the node has refused it for its fee (`FeeRejected`) for as long; `taker_refund_btc`
no longer advances on its broadcast. A BTC leg written before 0.27 (no `counter_disposition`) keeps
the old behaviour.

`COUNTER_LEG_EXPIRED_EMPTY` (#850, PR 7a) is the same kind of edge, on the same `BTC_LOCKED` →
`ABORTED` pair, for a token counter leg that holds nothing to refund: the contract is unsettled and
expired at the finalized block, its token balance is 0 there and at the tip at every endpoint, and
the funding key's transaction count at the finalized block is past every token push it signed for
the swap (its recorded push nonce, or the nonce of a 0-value transfer to itself that
`close_push_nonce` sends to close it). Then no push can land, and nothing was ever there to refund.
`abort_reason` is `expired_empty`; the same `counter_claim_tx` hold applies. There is no such edge
from `PARAMS_MISMATCH`.

`OPERATOR_ABANDONED` (#850, PR 7b) is the gated explicit abandon, `abandon_counter_leg`. It
broadcasts nothing. The ETH counter leg is read first, and the record moves only when the read shows
a case with no step of its own, past the timeout at the finalized block or settled there, and only
when the operator named that case and the contract's address. The cases are an empty expired
contract that has no automatic end from the record's state (`expired_empty`), a refund that would revert
(`payout_reverts`), a claim after a params mismatch (`claimed_after_mismatch`), a settled contract
whose evidence cannot say how (`settled_unverifiable`: every gate read, every endpoint's log scan answered, no endpoint contradicting,
the finalized block at or past the timeout, and no `Claimed` log that opens the hashlock, seen or on the record), and a refund seen by one endpoint on a chain
that carries value (`single_source_refund`). Every other case read from one endpoint on a chain that
carries value is refused (D4). A claim on the record is nominated to the reader by its hash, so its
receipt verifies it when its log is no longer served. `abort_reason` is `operator_abandoned`, and the record
keeps the case (`abandon_case`), the read it rests on (`counter_disposition`) and the SHA-256 of the
operator's note (`abort_note_sha256`). The note itself is written beside the record, never into it.
A verified claim from `BTC_LOCKED` or `BOTH_LOCKED` is refused: `p` is public, and the covenant
claim comes first. On the other cases an unverified `Claimed` log does not hold the abandon (D14);
every one the read saw is kept in the note file, and the first on the record (`counter_claim_tx`). From `BOTH_LOCKED` the edge is taken only after the contract's timeout
has passed at the finalized block.

`TAKER_NEVER_FUNDS` (#850, PR 8) is driven by the taker's `abandon_unfunded`, from `NEGOTIATED` only.
It broadcasts nothing, and it refuses while the record holds anything that may hold value: a BTC
funding transaction (written before its broadcast), a native ETH contract, or a token contract that a
push was signed for, whose token balance is not 0 at the finalized block and at the tip at every
endpoint, or that any endpoint reads as settled at either block. It also refuses when the record of
this swap on disk is past `NEGOTIATED`, or holds a counter-leg locator, pending contract, BTC funding
transaction, push nonce or push hash that differs from the coordinator's record. `abort_reason` is
`taker_never_funds`. The hashlock stays reserved. A maker's record ends on its covenant refund instead
(`MAKER_COVENANT_REFUND_OBSERVED`, below). A BTC record
written by 0.26.x or earlier recorded no funding transaction before its broadcast (#841), so it reads
as never funded even if a fund was broadcast, and this step cannot scan the HTLC address. 0.27 writes
a `role` on every record a coordinator persists. A record read without one keeps `read_without_role`
after a 0.27 coordinator stamps its role, and the record sink sets it on a write that adds a role over
a record without one. A BTC record that was read without a role, whose record on disk names no role or
carries that mark, or that no persist hook can read back, is therefore refused unless the caller
passes `confirm_btc_htlc_empty=True` after checking that address.

`MAKER_COVENANT_REFUND_OBSERVED` (#850, PR 11) ends a `MAKER`'s record on what spent its own
covenant, from every state in which the maker has not revealed `p`. The spend is read from every
configured Radiant source on its own: each names the spender of the pinned covenant outpoint from its
history of the covenant script, by transaction bytes that hash to the txid, or holds the outpoint in
its UTXO set. They must all name the same spender, or the answer is unknown and nothing changes. The
spender is classified from its bytes by the leaf it took: the refund leaf's scriptSig is its selector
alone and its single output pays the maker's holder script; the claim leaf opens the hashlock and
pays the taker's. It is terminal only when the least depth any answering source reports is at least
the burial the maker's funding needed, and, on a Radiant network that carries value, when at least
two identified operators answered. `NEGOTIATED`, `BTC_LOCKED` and `PARAMS_MISMATCH` go to `ABORTED`
with `abort_reason` `covenant_refunded`; `BOTH_LOCKED` goes to `MUTUAL_REFUND` (for a `MAKER`: the
covenant is refunded; the counter leg is the taker's), except while the record holds a counter-leg
claim. Either way `asset_refund_txid` names the refund. `maker_refund_covenant` sends the CSV refund
from `NEGOTIATED`, `BTC_LOCKED` or `PARAMS_MISMATCH` when the read does not end the record, pinning the
covenant outpoint first; `reconcile_covenant` only reads, and also accepts `BOTH_LOCKED`, whose maker
refund is still `maybe_refund_asset_on_maker_stall`. A covenant claimed by the taker raises and moves
nothing. A maker's record after the reveal (`SECRET_REVEALED` and later) has no such exit: it would
need the maker's counter-leg claim read as buried too.

`BOTH_TIMEOUTS_ELAPSE` on an ETH counter leg (#850, PR 6) is also taken on the chain, not on a
broadcast: `mutual_refund` sends or follows the taker's ETH refund, and the record stays
`BOTH_LOCKED` until the HTLC reads `REFUNDED` at the finalized block. What `MUTUAL_REFUND` then
means depends on the role. For a `TAKER` it means the taker's counter leg is refunded; the covenant
is the maker's to refund, and the taker sends nothing on Radiant. For a single operator (no role)
the covenant refund is sent only after that, so the record is terminal once both refunds are sent.
Either way the `counter_claim_tx` hold above applies. A `MAKER`-role `mutual_refund` on an ETH
counter leg is refused. On a BTC counter leg that reads its disposition (#850 PR 9a) the same holds:
a `TAKER` record goes to `MUTUAL_REFUND` once its BTC refund is buried and never sends the covenant
refund, and a single operator's covenant refund is sent only after that. A `TAKER`'s
`mutual_refund` on a BTC leg that reads no disposition refunds the BTC HTLC only and stays
`BOTH_LOCKED`. A `MAKER`'s on BTC is unchanged.

Terminal states: `COMPLETED`, `MUTUAL_REFUND`, `ABORTED`, `ASSET_REFUNDED_TAKER_ACTS`,
`ONE_SIDED_LOSS_TAKER` (`swap_state.py:296-304`).

Notes a second implementation needs:

- The reorg gate's `WAIT` verdict is **not** a transition. The record stays `SECRET_REVEALED` and
  the caller retries; no state is stranded because the gate runs before any advance
  (`swap_coordinator.py:4262-4268`).
- `ASSET_REFUNDED_TAKER_ACTS` is reached by a **maker-only** primitive. The covenant's CSV refund
  pays the *maker* in both directions, so a taker that runs it gifts the asset back and destroys
  its only recourse; the coordinator forbids it for a `TAKER`-role instance
  (`swap_coordinator.py:4440-4445`). **The taker's stall recovery is `mutual_refund`.**
- Durable state MUST be persisted before an awaited broadcast and the post-broadcast write
  shielded from cancellation, or a retry double-funds (`swap_coordinator.py:3010-3013, 3356-3358`).

## Known residuals

This format does not close, and cannot close, the following. All are documented in
[`threat-model.md`](threat-model.md).

- **S22 — capital-lockup griefing. REAL and ACCEPTED.** A counterparty can repeatedly open swaps,
  let you lock capital, and simply never lock their own leg. You are made whole at your timelock;
  they spend nothing and never transact, so there is nothing to observe or slash. **pyrxd's swap
  stack defends SAFETY, not LIVENESS.** It will not let a counterparty take your funds; it will not
  stop one immobilising your capital for a timelock at near-zero cost. Do not read this document
  as promising griefing resistance. A bond was considered and deliberately not built — full
  reasoning and the revisit trigger in
  [`solutions/design-decisions/griefing-is-a-liveness-residual-not-a-bond.md`](solutions/design-decisions/griefing-is-a-liveness-residual-not-a-bond.md).
- **S20 — the HTLC free option. REAL and ACCEPTED.** If the taker is offline, pinned, or censored
  across the window from the maker's reveal to `t_rxd`, the maker CSV-refunds the asset and holds
  both legs. Bounded by the margin, the reorg gate, and the value-scaled burial; not eliminated. It
  is inherent to the reveal-on-the-long-leg shape, not a pyrxd defect.
- **S21 — under-fee'd time-critical spends are unrepairable.** Radiant has neither RBF nor CPFP, so
  a claim or refund below the effective relay floor cannot be bumped and squats on its own inputs
  for up to 8 hours. Fee pre-sizing is the only control, and it is local, not negotiated.
- **S10 — Gravity covenant bugs.** The threat model records this as the most concentrated risk in
  the codebase and an audit-recommended target.
- **No external audit.** The gate before relying on this for non-dust value is an external audit
  plus a genuine two-party adversarial run, not a passing conformance suite.

## Conformance vectors

`conformance/htlc-handshake-vectors.json` (`schema: "radiant-htlc-handshake/1"`), guarded by
`tests/test_htlc_handshake_conformance_vectors.py` — 51 checks over five `terms` vectors (rxd / ft
/ nft on BTC, rxd on ETH, and a credential-gated variant), three preimage-length vectors, and four
margin verdicts.

Each `terms` vector publishes the exact wire object plus the two artifacts a counterparty
independently re-derives from it: the BTC P2TR funding scriptPubKey (with its taptree leaf scripts
and address) and the Radiant covenant scriptPubKey. Build both from `terms` and byte-compare; that
is the whole interop test.

pyrxd is the reference **producer** here, so a green run is a regression lock, not independent
validation — and there is no mainnet-anchored vector yet (tracked follow-up). See
`conformance/README.md` for the suite conventions.

One published fact is worth reading before you build anything: the `btc-rxd`, `btc-ft` and
`btc-nft` vectors differ in `asset_variant`, `genesis_ref`, `radiant_amount` and both dest hashes,
and derive the **identical** BTC funding address. The BTC taptree commits to `H`, the two x-only
keys and `t_btc` — and to nothing at all on the Radiant side. Verifying the counter leg therefore
tells you nothing about which asset you are buying. Only the covenant scriptPubKey comparison does.
Locked by `test_btc_funding_spk_does_not_bind_the_asset_side`.

The preimage in the vectors is a fixed 32-byte ASCII string, deliberately not CSPRNG output, so
that no conformance file ever carries a value capable of opening a funded HTLC.
