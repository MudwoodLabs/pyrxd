#!/usr/bin/env python3
"""Two-HOST ETH↔RXD swap dry-run harness — the role-split sibling of ``eth_swap_run.py``.

Every swap run so far has been *single-process*: one program plays BOTH the maker and the
taker, holding all keys and the preimage ``p`` in one address space. That proves the plumbing
(the legs broadcast, the FSM advances) but NOT the one property an atomic swap exists for —
safety against a *hostile, untrusted counterparty*. This harness is the PREP for a genuine
two-party run: it splits the EXISTING flow across two operators on two hosts so that

* each operator holds ONLY its own keys (the maker: its RXD refund key + its ETH claim key +
  ``p``; the taker: its RXD claim key + its ETH funding key),
* the only thing that crosses between hosts is the **public negotiation envelope** (and a
  couple of public locators) — copied out-of-band as JSON files,
* the preimage ``p`` NEVER leaves the maker and is NEVER serialised into any exchanged file
  (only the hashlock ``H = SHA256(p)`` ever crosses), and
* the taker INDEPENDENTLY re-derives and verifies the timelock-margin safety invariant from
  the envelope alone and REFUSES to fund if it fails.

It drives the UNCHANGED production ``SwapCoordinator`` + ``EthLeg`` + ``RadiantCovenantLeg`` —
the object graph is byte-for-byte the one ``eth_swap_run.py`` and the regtest e2e build. The
ONLY change is that each process constructs only its own side and the envelope/locators cross
via files instead of shared Python memory. Nothing here is a new coordinator.

Honest scope — this is the PREP, not the run:
  * **Testnet / regtest ONLY.** RXD runs on a Radiant *regtest* node (``bcrt``); ETH runs on a
    local *anvil* or *Sepolia*. The audit gate (``require_audit_cleared`` /
    ``AUDIT_CLEARED_NETWORKS``) fails closed on any value-bearing network, exactly as the
    shipped legs do — there is no mainnet wiring and ``--audit-cleared`` is the only way to
    even name Sepolia (a pre-audit opt-in on a free testnet).
  * **The ``--self-check`` mode needs NO chain.** It exercises the security-critical seam — the
    maker writes the envelope, the taker reads it back and runs the independent margin check,
    and we assert ``p`` is absent from every serialised artifact — entirely offline. That is
    the part this PREP commit validates. The live two-host run (``--role maker|taker`` against
    real Sepolia + a regtest Radiant ElectrumX, with a funded fee UTXO per side) is the operator
    runbook in ``docs/how-to/run-a-two-host-swap-dry-run.md`` and is NOT exercised here.

Files exchanged out-of-band (the ENTIRE cross-host surface — all public, no secret):
  1. ``taker_intro.json``  (taker -> maker)  : the taker's public RXD pubkey-hash + ETH addresses.
  2. ``envelope.json``     (maker -> taker)  : ``NegotiatedTerms`` (H only) + the maker's public
                                               ETH/RXD payout config + the funded covenant SPK.
  3. ``taker_funding.json``(taker -> maker)  : the funded ETH HTLC locator (``EthHtlcLocator`` —
                                               carries H, never p).
  4. ``maker_claim.json``  (maker -> taker)  : the maker's ETH claim tx hash (after the maker
                                               claims ETH and reveals p ON-CHAIN — the taker
                                               scrapes p from the chain, never from this file).

Usage (see the how-to for the full runbook):
  # offline, no chain — the validatable self-check:
  python scripts/eth_swap_two_host.py --self-check

  # live two-host dry-run (each operator on their own host, exchanging the files above):
  # taker, step 1 — publish intro:
  python scripts/eth_swap_two_host.py --role taker --phase intro     --io ./swapdir ...
  # maker, step 1 — assemble + publish the envelope:
  python scripts/eth_swap_two_host.py --role maker --phase envelope  --io ./swapdir ...
  # taker, step 2 — verify margin, fund ETH, publish the funding locator:
  python scripts/eth_swap_two_host.py --role taker --phase fund       --io ./swapdir ...
  # maker, step 2 — verify the ETH HTLC, lock RXD, claim ETH (reveal p):
  python scripts/eth_swap_two_host.py --role maker --phase lock-claim --io ./swapdir ...
  # taker, step 3 — scrape p from the maker's ETH claim + claim the RXD covenant:
  python scripts/eth_swap_two_host.py --role taker --phase claim      --io ./swapdir ...

Recovery — when the swap does NOT complete (see the "Recovery phases" section below for the
coordinator entry point each one drives, and docs/how-to/run-a-two-host-swap-dry-run.md):
  # abort: recover ONLY the leg THIS operator locked, as soon as its own timelock matures:
  python scripts/eth_swap_two_host.py --role taker --phase abort      --io ./swapdir ...
  python scripts/eth_swap_two_host.py --role maker --phase abort      --io ./swapdir ...
  # refund: each side refunds its OWN leg once BOTH are locked (the taker: the ETH HTLC only, #850):
  python scripts/eth_swap_two_host.py --role taker --phase refund     --io ./swapdir ...
  python scripts/eth_swap_two_host.py --role maker --phase refund     --io ./swapdir ...
  # abandon: end the taker's record on a counter-leg case with no automatic end (#850 PR 7b):
  python scripts/eth_swap_two_host.py --role taker --phase abandon    --io ./swapdir \
      --confirm-contract 0x... --abandon-case payout_reverts --abandon-note "why" ...
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import hashlib
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _dust_swap_shared import (
    MAKER_ABORT_CONFIRM,
    CovenantOutpointRefused,
    add_eth_key_arguments,
    atomic_write_mode_600,
    confirm,
    derive_counter_timelock,
    drive_maker_abort,
    elapsed_reserve_blocks,
    maker_abort_named_covenant,
    maker_abort_rebuild_state,
    merge_with_persisted_record,
    persist_maker_abort_covenant,
    prior_fund_record,
    recovery_covenant_outpoint,
    refuse_by_persisted_state,
    refuse_maker_abort_with_a_counter_leg,
    resolve_asset_locked_at_height,
    resolve_eth_key_file,
    two_host_record_sink,
    unlisted_covenant_note,
    wait_for_covenant_via_leg,
    with_checked_covenant_outpoint,
)

from pyrxd.btc_wallet import taproot as bt
from pyrxd.btc_wallet.htlc_leg import AUDIT_CLEARED_NETWORKS
from pyrxd.eth_wallet.htlc_leg import EthHtlcContractLeg, load_artifact
from pyrxd.eth_wallet.locator import UNKNOWN_DEPLOY_TX_HASH, EthHtlcLocator
from pyrxd.eth_wallet.rpc import EthRpc
from pyrxd.gravity.eth_leg import EthLeg
from pyrxd.gravity.eth_rxd_timelock import CrossClockMargin, assert_t_rxd_fits_the_eth_deadline
from pyrxd.gravity.htlc_covenant import build_htlc_covenant_rxd
from pyrxd.gravity.radiant_leg import RadiantChainIO, RadiantCovenantLeg
from pyrxd.gravity.seen_store import DurableSeenStore
from pyrxd.gravity.swap_coordinator import (
    ESTIMATED_RXD_CLAIM_BURIAL_BLOCKS,
    CoordinatorConfig,
    MarginPolicy,
    SwapCoordinator,
    assert_timelock_margin,
)
from pyrxd.gravity.swap_state import AbandonCase, NegotiatedTerms, SwapRecord, SwapRole, SwapState
from pyrxd.keys import PrivateKey
from pyrxd.network.electrumx import ElectrumXClient
from pyrxd.security.errors import AbandonNotAccepted, NetworkError, ValidationError
from pyrxd.security.secrets import PrivateKeyMaterial, SecretBytes
from pyrxd.security.types import Hex20

_DEFAULT_ARTIFACT = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "EthHtlc.json"
_SEPOLIA_CHAIN_ID = 11155111

# The only ETH networks this PREP harness will name. ``anvil`` is a local devnet (free); ``sepolia``
# is a free testnet that needs the pre-audit opt-in (it is not in AUDIT_CLEARED_NETWORKS). Mainnet is
# deliberately absent — there is no value-bearing path here.
_ALLOWED_ETH_NETWORKS = frozenset({"anvil", "sepolia"})


# ---------------------------------------------------------------------------
# File exchange (the cross-host surface — all public, never the preimage p)
# ---------------------------------------------------------------------------
#
# Every writer asserts that no secret material is present before serialising, and every reader is
# read-only. These four files are the ENTIRE communication channel between the two hosts.

# Substring markers for secret-bearing key names (review MEDIUM). Uses "priv" (NOT "privkey") so
# private_key / priv_key / privatekey all match despite the separator, and "entropy"/"xprv"/"seed"/
# "mnemonic" cover raw entropy and BIP32/BIP39 material. KEEP IN SYNC with btc_swap_two_host.py and with
# swap_run_verify._SECRET_FORBIDDEN_KEYS (a parity test enforces it); "preimage" already covers
# preimage_p/preimage_p_hex, "priv"/"secret"/"wif" cover privkey/secret_key.
_SECRET_FORBIDDEN_KEYS = (
    "preimage",
    "p_hex",
    "wif",
    "secret",
    "priv",
    "signing_key",
    "eth_key",
    "seed",
    "mnemonic",
    "xprv",
    "xpriv",
    "entropy",
)


def _looks_like_wif(s: str) -> bool:
    """A base58 WIF-shaped VALUE (51-52 chars, 5/K/L lead) — catches a WIF stored under an innocuous key
    name (review LOW: the key-name markers alone miss that). Distinguishable from hex spk/pkh/txid values
    (which fill every public doc), so scanning values for this can't false-positive on them."""
    if not (51 <= len(s) <= 52) or s[0] not in "5KL":
        return False
    return all(c in "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz" for c in s)


def _assert_public_only(doc: dict, *, what: str) -> None:
    """Fail-closed: refuse to write a cross-host file that smuggles a secret.

    The whole point of the split is that ``p`` (and any private key) stays party-local. This is a
    belt-and-suspenders guard on the SERIALISER so a future edit cannot silently start leaking a
    secret into the out-of-band channel. Scans keys (private-material markers) recursively, and str
    VALUES for a WIF shape (a secret smuggled under a benign key name), case-insensitively.
    """

    def _walk(node: object, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                kl = str(k).lower()
                if any(bad in kl for bad in _SECRET_FORBIDDEN_KEYS):
                    raise SystemExit(f"REFUSING to write {what}: key {path}{k!r} looks like a secret ({kl})")
                _walk(v, f"{path}{k}.")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                _walk(v, f"{path}{i}.")
        elif isinstance(node, str) and _looks_like_wif(node):
            raise SystemExit(f"REFUSING to write {what}: value at {path} is WIF-shaped (a smuggled private key)")

    _walk(doc, "")


def _write_public(io_dir: Path, name: str, doc: dict) -> Path:
    _assert_public_only(doc, what=name)
    path = io_dir / name
    path.write_text(json.dumps(doc, indent=2))
    print(f"  wrote public exchange file -> {path}")
    return path


def _read_public(io_dir: Path, name: str) -> dict:
    path = io_dir / name
    if not path.exists():
        raise SystemExit(f"expected exchange file not found: {path} (has the counterparty published it yet?)")
    return json.loads(path.read_text())


# ---------------------------------------------------------------------------
# Shared builders (BOTH roles must agree on terms + the covenant from public inputs)
# ---------------------------------------------------------------------------


def _cross_clock_margin(args: argparse.Namespace) -> CrossClockMargin:
    return CrossClockMargin(
        eth_reorg_finality_s=args.eth_finalization_window_s,
        rxd_claim_burial_s=args.rxd_claim_burial_s,
        rxd_confirm_slack_s=args.rxd_confirm_slack_s,
        rounding_slack_s=args.rounding_slack_s,
        # The field its own docstring calls "the single most important safety addition", and this
        # harness had no flag for it at all — so it defaulted to 0 and the two-party run could not
        # be driven in the parameterisation the project calls mandatory. eth_swap_run.py has the
        # flag and REFUSES below 3600 for a real token leg; the two-host prep must be able to
        # rehearse with the same number, or it rehearses a swap nobody would run.
        eth_finality_stall_tolerance_s=args.eth_finality_stall_tolerance_s,
    )


#: Below this, an ETH finality stall outlives the taker's claim window. `eth_swap_run.py` REFUSES
#: under it in measured mode; this script only warns (see the flag's help for why).
_REAL_VALUE_STALL_TOLERANCE_FLOOR_S = 3600


def _margin_policy(args: argparse.Namespace) -> MarginPolicy:
    """The ESTIMATED margin policy (is_measured=False). A real-value run MUST use
    ``MarginPolicy.measured(...)``; this is a regtest/testnet PREP, so flat burial + estimated
    margins are the documented dust-grade hatch — the audit gate still blocks real value."""
    # SAY IT OUT LOUD. This script is what the two-party adversarial run drives, and its
    # stall-tolerance flag defaulted to 0 while its own help text credited a guard that lives in
    # another program. An unenforced floor that a reader believes is enforced is worse than no
    # floor: it stops them checking.
    # THE SAME REASONING AS THE STALL-TOLERANCE WARNING ABOVE, for the knob that scales every
    # reserve. `_dividing_interval_s` falls back to the NOMINAL interval when no fast tail is set,
    # so an omitted flag does not fail — it silently sizes every reserve against 300s instead of
    # the 36s p10, measured 8.3x looser. `eth_swap_run.py:206` REFUSES a real-value run without
    # this; refusing here would be wrong, because there is no mainnet path in this file at all.
    #
    # But this harness is what the two-party adversarial run drives, and that run is meant to be
    # EVIDENCE. Evidence that silently exercised a configuration production refuses is worth less
    # than the reader assumes, so the run states which regime it was in rather than leaving it to
    # be inferred from a flag nobody passed.
    if not args.rxd_block_interval_fast_s:
        print(
            f"  [WARN] no --rxd-block-interval-fast-s: reserves are sized against the NOMINAL "
            f"{args.rxd_block_interval_s}s Radiant interval, not a measured p10. At the shipped "
            "defaults that is 8.3x looser than production (300s vs 36s), so this run does NOT "
            "exercise the sizing discipline a real-value run must pass. Fine for a mechanism "
            "check; not evidence about timing.",
            file=sys.stderr,
        )
    else:
        print(
            f"  [ok]   fast tail {args.rxd_block_interval_fast_s}s (measured p10) — reserves "
            "sized as a real-value run would size them.",
            file=sys.stderr,
        )
    if args.eth_finality_stall_tolerance_s < _REAL_VALUE_STALL_TOLERANCE_FLOOR_S:
        print(
            f"  [WARN] --eth-finality-stall-tolerance-s is {args.eth_finality_stall_tolerance_s}s, "
            f"below the {_REAL_VALUE_STALL_TOLERANCE_FLOOR_S}s a REAL-VALUE run needs. Fine for "
            "regtest/anvil. NOT fine for anything carrying value: the taker waits for ETH finality "
            "before claiming RXD, and the May-2023 mainnet stall ran about an hour, so the RXD "
            "refund can open before the taker ever gets a stall-tolerant window.",
            file=sys.stderr,
        )
    return MarginPolicy(
        margin=bt.Timelock(args.margin_blocks, bt.TimeUnit.BLOCKS),
        block_interval_s=args.btc_block_interval_s,
        is_measured=False,
        rxd_block_interval_s=args.rxd_block_interval_s,
        rxd_block_interval_fast_s=args.rxd_block_interval_fast_s,
        eth_finalization_window_s=args.eth_finalization_window_s,
        cross_clock_margin=_cross_clock_margin(args),
        max_covenant_confirm_wait_s=args.max_covenant_confirm_wait_s,
        accept_flat_burial=True,
    )


def _terms_from_public(
    *,
    hashlock: bytes,
    rxd_photons: int,
    eth_amount_wei: int,
    t_rxd_blocks: int,
    margin_blocks: int,
    # The two chains' block intervals, needed because t_btc derives in WALL CLOCK (#567).
    # Defaulted so the self-check and any other in-module caller need not thread them.
    rxd_block_interval_s: float = 300.0,
    btc_block_interval_s: float = 600.0,
    eth_timeout_unix_s: int,
    taker_pkh: bytes,
    maker_pkh: bytes,
) -> tuple[NegotiatedTerms, object]:
    """Build the plain-RXD HTLC covenant + the chain-agnostic ``NegotiatedTerms`` from PUBLIC
    inputs only (both pkhs are public; H is public; ``p`` is not used here). Returns
    ``(terms, covenant)``. BOTH roles call this with the SAME public inputs and MUST get the
    identical covenant SPK + dest hashes — that mutual re-derivation is the trust anchor."""
    t_rxd = bt.Timelock(t_rxd_blocks, bt.TimeUnit.BLOCKS)
    # t_btc is decorative for an ETH swap (the real ETH deadline is eth_timeout_unix_s), but it must
    # stay BELOW t_rxd so the same-unit ordering guard in NegotiatedTerms passes; keep it well
    # clear. It was t_rxd + margin + 4 before #482 inverted the relation.
    # DERIVED IN WALL CLOCK by the one shared definition (#567). Three runners each computed
    # `t_rxd - margin - 4`, subtracting BITCOIN blocks from a RADIANT-block count as though the two
    # were the same unit — a negative real margin at every realistic parameter.
    t_btc = bt.Timelock(
        derive_counter_timelock(
            t_rxd_blocks=t_rxd_blocks,
            margin_blocks=margin_blocks,
            rxd_block_interval_s=rxd_block_interval_s,
            btc_block_interval_s=btc_block_interval_s,
            # COUPLED to the taker's required covenant depth; see elapsed_reserve_blocks().
            elapsed_reserve_blocks=elapsed_reserve_blocks(rxd_claim_burial_blocks=ESTIMATED_RXD_CLAIM_BURIAL_BLOCKS),
        ),
        bt.TimeUnit.BLOCKS,
    )
    cov = build_htlc_covenant_rxd(
        amount=rxd_photons,
        taker_pkh=bytes(Hex20(taker_pkh)),
        maker_pkh=bytes(Hex20(maker_pkh)),
        hashlock=hashlock,
        refund_csv=t_rxd.value,
    )
    terms = NegotiatedTerms(
        hashlock=hashlock,
        btc_sats=rxd_photons,
        radiant_amount=rxd_photons,
        t_btc=t_btc,
        t_rxd=t_rxd,
        asset_variant="rxd",
        genesis_ref=b"",
        taker_dest_hash=cov.expected_taker_hash,
        maker_dest_hash=cov.expected_maker_hash,
        btc_claim_pubkey_xonly=b"\x00" * 32,
        btc_refund_pubkey_xonly=b"\x00" * 32,
        counter_chain="eth",
        value_amount=eth_amount_wei,
        eth_timeout_unix_s=eth_timeout_unix_s,
    )
    return terms, cov


def _rederive_covenant(args: argparse.Namespace, *, terms: NegotiatedTerms, taker_pkh: bytes, maker_pkh: bytes):
    """The covenant a party re-derives from the terms it AGREED TO — the trust anchor, in one place.

    Every phase that touches the covenant (fund, claim, and both recovery phases) needs the same
    derivation from the same public inputs. It was written out inline at each site; three runners
    each writing out the counter-timelock derivation is how #567 shipped a negative real margin, so
    this one is a function rather than a shape to be copied a fourth time.
    """
    _terms, cov = _terms_from_public(
        hashlock=terms.hashlock,
        rxd_photons=terms.radiant_amount,
        eth_amount_wei=terms.value_amount,
        t_rxd_blocks=terms.t_rxd.value,
        margin_blocks=args.margin_blocks,
        eth_timeout_unix_s=int(terms.eth_timeout_unix_s),
        taker_pkh=taker_pkh,
        maker_pkh=maker_pkh,
    )
    return cov


def _eth_network_guard(network: str, *, audit_cleared: bool) -> None:
    """Pin the ETH network to a testnet this PREP harness is allowed to drive, fail-closed."""
    if network not in _ALLOWED_ETH_NETWORKS:
        raise SystemExit(
            f"ETH network {network!r} is not allowed by the two-host PREP harness "
            f"(testnet only: {sorted(_ALLOWED_ETH_NETWORKS)}). There is no mainnet path here."
        )
    if network == "sepolia" and not audit_cleared:
        raise SystemExit(
            "ETH network 'sepolia' is a free testnet but it is NOT in AUDIT_CLEARED_NETWORKS — pass "
            "--audit-cleared to consciously opt in to a PRE-AUDIT dry-run on it (the swap primitive "
            "has not been externally audited; never move real value)."
        )


def _eth_leg(args, *, claim_to: str, refund_to: str, eth_timeout: int):
    """Construct the REAL EthLeg (network-gated). claim_to = maker's address (receives ETH on
    claim); refund_to = taker's address (receives ETH on refund)."""
    network = "anvil" if args.eth_chain_id == 31337 else args.eth_network
    _eth_network_guard(network, audit_cleared=args.audit_cleared)
    rpc = EthRpc(args.eth_rpc_url, expected_chain_id=args.eth_chain_id)
    contract_leg = EthHtlcContractLeg(
        rpc=rpc,
        signing_key=PrivateKeyMaterial(bytes.fromhex(args.eth_key_hex)),
        chain_id=args.eth_chain_id,
        artifact=load_artifact(args.eth_artifact),
    )
    leg = EthLeg(
        contract_leg=contract_leg,
        network=network,
        claim_to=claim_to,
        refund_to=refund_to,
        eth_timeout_unix_s=eth_timeout,
        # Sepolia is gated above behind --audit-cleared; anvil/regtest pass the leg's own gate freely.
        audit_cleared=args.audit_cleared,
    )
    return rpc, leg


def _radiant_leg(args, *, taker_pkh: bytes, maker_pkh: bytes, fee_source):
    """Construct the REAL RadiantCovenantLeg over an ElectrumX client on a REGTEST node.

    The RXD network is pinned to a regtest HRP (``bcrt``) which is in AUDIT_CLEARED_NETWORKS, so the
    leg's audit gate passes without any opt-in — and a non-regtest RXD network fails closed."""
    if args.rxd_network not in AUDIT_CLEARED_NETWORKS:
        raise SystemExit(
            f"RXD network {args.rxd_network!r} is not a cleared test chain "
            f"({sorted(AUDIT_CLEARED_NETWORKS)}); this PREP harness is regtest/testnet only."
        )
    client = ElectrumXClient(urls=[args.rxd_electrumx_url], allow_insecure=args.rxd_electrumx_insecure)
    return RadiantCovenantLeg(
        network=args.rxd_network,
        taker_pkh=bytes(Hex20(taker_pkh)),
        maker_pkh=bytes(Hex20(maker_pkh)),
        chain_io=RadiantChainIO(client),
        fee_source=fee_source,
        # Thread the taker's covenant depth floor into the LEG too (review MEDIUM): --taker-min-rxd-confs
        # gated the pre-lock covenant lookup, but the leg's own spend-side reorg gate stayed hard-pinned at
        # 1, so a deep operator setting still resolved later spends at floor-1. Use the same floor here.
        min_confirmations=max(1, getattr(args, "taker_min_rxd_confs", 1)),
    )


class _OperatorFeeSource:
    """A ``FeeUtxoSource`` built from a single operator-supplied regtest fee UTXO.

    Each operator owns their OWN fee UTXO (the covenant output carries the asset and cannot also
    pay the fee). The taker supplies a fee UTXO for the RXD CLAIM; the maker supplies one for the
    RXD REFUND. This keeps the WIF party-local (it is NEVER serialised into an exchange file)."""

    def __init__(self, *, txid: str, vout: int, value: int, scriptpubkey_hex: str, wif: str) -> None:
        from pyrxd.gravity.htlc_spend import FeeInput

        self._fee = FeeInput(
            txid=txid,
            vout=vout,
            value=value,
            scriptpubkey=bytes.fromhex(scriptpubkey_hex),
            wif=wif,
        )

    def next_fee_input(self):
        return self._fee


def _require_fee_source(args, *, what: str):
    """The operator's own fee UTXO, REFUSED UP FRONT when absent rather than deep inside a spend.

    Every RXD covenant spend dispenses a fee input first (the covenant output carries the asset and
    cannot also pay its own fee), so a phase that will spend the covenant needs one before it starts.
    Without this the maker's recovery reached ``_NoFeeSource`` — a ``SystemExit`` raised from inside
    the transaction builder, after the leg had been constructed and the chain read, which reads like
    a crash rather than a missing flag.
    """
    fee = _fee_source_from_args(args)
    if fee is None:
        raise SystemExit(
            f"{what} spends the RXD covenant and needs THIS operator's own regtest fee UTXO: pass "
            "--fee-txid/--fee-vout/--fee-value/--fee-spk-hex/--fee-wif. (The covenant output carries "
            "the asset and cannot also pay the fee; the WIF stays party-local and is never serialised.)"
        )
    return fee


def _fee_source_from_args(args):
    """Build the operator's fee source from --fee-* flags, or None if not supplied (the broadcast
    steps then refuse with a per-step message). The fee WIF is party-local and never serialised."""
    if not (args.fee_txid and args.fee_wif and args.fee_spk_hex):
        return None
    return _OperatorFeeSource(
        txid=args.fee_txid,
        vout=args.fee_vout,
        value=args.fee_value,
        scriptpubkey_hex=args.fee_spk_hex,
        wif=args.fee_wif,
    )


# ---------------------------------------------------------------------------
# Role: TAKER
# ---------------------------------------------------------------------------


async def taker_phase_intro(args: argparse.Namespace) -> None:
    """TAKER step 1: generate the taker's OWN keys, publish only the PUBLIC half (pkh + ETH addrs).

    The taker's RXD private key + ETH key stay on the taker's host (persisted mode-600 locally,
    never exchanged). Only the public pubkey-hash + ETH addresses cross to the maker so the maker
    can bind the covenant's taker holder + the ETH HTLC's claim/refund addresses."""
    io_dir = _io_dir(args)
    taker_rxd = PrivateKey(os.urandom(32))
    taker_pkh = bytes(Hex20(taker_rxd.public_key().hash160()))
    # Persist the taker's PRIVATE state locally (mode 600), out of the exchange channel entirely.
    _persist_local_secret(
        args,
        {
            "role": "taker",
            "taker_rxd_wif": taker_rxd.wif(),
            "taker_pkh_hex": taker_pkh.hex(),
            "eth_key_hex": args.eth_key_hex,
            "eth_taker_refund_addr": args.eth_taker_addr,
            "note": "TAKER-LOCAL private state. Never copy to the other host. mode 600.",
        },
    )
    _write_public(
        io_dir,
        "taker_intro.json",
        {
            "taker_pkh_hex": taker_pkh.hex(),
            "eth_taker_refund_addr": args.eth_taker_addr,  # receives ETH on refund()
            "eth_maker_claim_addr": args.eth_maker_addr,  # the maker's address (taker proposes/echoes)
        },
    )
    print("  TAKER intro published. Hand taker_intro.json to the maker out-of-band.")


async def taker_phase_fund(args: argparse.Namespace) -> None:
    """TAKER step 2: read the maker's envelope, INDEPENDENTLY verify the timelock margin, re-derive
    the covenant from the envelope's public terms, then fund the ETH HTLC FIRST and publish the
    funding locator. The taker NEVER trusts the maker's covenant SPK blindly — it rebuilds it."""
    io_dir = _io_dir(args)
    local = _load_local_secret(args)
    env = _read_public(io_dir, "envelope.json")
    terms = NegotiatedTerms.from_dict(env["terms"])
    # Before anything else, as the BTC runner does: the record an earlier fund of this swap left.
    # Past NEGOTIATED refuses (already funded). An interrupted deploy refuses too: this runner holds
    # no fund lock (see `_coordinator`), so it does not resume one, and a fresh fund built over that
    # record used to overwrite the only reference to the deployed contract.
    prior = prior_fund_record(_record_sink(args.local_out, terms.hashlock), terms=terms)
    if prior is not None and prior.pending_counter_contract:
        raise SystemExit(
            f"REFUSING taker --phase fund: the swap record at {_record_sink(args.local_out, terms.hashlock).found_at} holds an "
            f"interrupted fund: contract {prior.pending_counter_contract} (deploy "
            f"{prior.pending_counter_deploy_tx}) was deployed for this swap and the fund did not complete. "
            "Nothing was sent. This two-host runner does not resume a fund (it holds no fund lock).\n"
            f"  The contract may hold value. Its deadline is unix {terms.eth_timeout_unix_s} "
            f"({time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(int(terms.eth_timeout_unix_s)))}); from then "
            + (
                # A token contract's refund() is callable by its refundee or deployer only (#850 PR C).
                "on its refundee (your refund address) or the key that sent its deploy (this runner's ETH key, if unchanged since) can "
                "call its refund(), which pays the contract's whole balance to the refundee, from a wallet "
                "holding either key or, for example:\n"
                if terms.token_address
                else "on ANY account can call its refund(), which pays the contract's whole balance to its refundee "
                "(your refund address), from any wallet or, for example:\n"
            )
            + f"    cast send {prior.pending_counter_contract} 'refund()' --rpc-url <your RPC> --interactive\n"
            "  A token contract whose push was never sent holds nothing, and its refund() reverts "
            "(NothingToRefund)."
        )

    # --- THE safety gate: check t_rxd against the COUNTER-CHAIN DEADLINE, from the envelope alone.
    #
    # This used to call `assert_timelock_margin(terms.t_btc, terms.t_rxd, policy)` — which cannot
    # fail here. On the ETH path `t_btc` is built as `t_rxd + margin_blocks + 4` (see
    # `_build_terms_and_covenant`, where the comment already calls it "decorative for ETH"), so the
    # difference it inspects is `margin_blocks + 4` by construction and the assertion passed for
    # every possible input. It was labelled the safety gate and validated nothing.
    #
    # The real question is whether `t_rxd` fits inside the window the ETH deadline actually allows,
    # which needs `eth_timeout_unix_s` — the quantity the old check never looked at.
    policy = _margin_policy(args)
    try:
        assert_t_rxd_fits_the_eth_deadline(
            t_rxd=terms.t_rxd,
            eth_timeout_unix_s=terms.eth_timeout_unix_s,
            expected_rxd_lock_time_unix_s=int(time.time()),
            margin=policy.cross_clock_margin,
            rxd_block_interval_s=policy.rxd_block_interval_s,
        )
    except Exception as exc:
        raise SystemExit(
            f"REFUSING to fund: independent timelock-margin check FAILED ({exc}). "
            "A hostile maker may have set a too-tight refund window; aborting before any value moves."
        ) from None
    print(f"  margin OK: t_rxd={terms.t_rxd.value} blk, margin={policy.margin.value} blk (independent check passed)")

    # Re-derive the covenant from the envelope's PUBLIC terms + both pkhs, and assert it matches the
    # SPK the maker advertised. A mismatch means the maker's advertised SPK does not follow from the
    # agreed terms — refuse.
    taker_pkh = bytes.fromhex(local["taker_pkh_hex"])
    maker_pkh = bytes.fromhex(env["maker_pkh_hex"])
    cov = _rederive_covenant(args, terms=terms, taker_pkh=taker_pkh, maker_pkh=maker_pkh)
    if cov.funded_spk.hex() != env["covenant_spk_hex"]:
        raise SystemExit(
            "REFUSING to fund: the maker's advertised covenant SPK does not match the SPK re-derived "
            "from the agreed public terms — the maker is committing to a covenant inconsistent with H/"
            "amounts/keys. Aborting."
        )
    print("  covenant SPK re-derived from public terms == the maker's advertised SPK (consistent).")

    # Build the taker's side of the coordinator: the REAL EthLeg + RadiantCovenantLeg. The taker
    # funds the ETH HTLC (claim_to = maker, refund_to = taker), exactly the production object graph.
    rpc, eth_leg = _eth_leg(
        args,
        claim_to=env["eth_maker_claim_addr"],
        refund_to=local["eth_taker_refund_addr"],
        eth_timeout=int(terms.eth_timeout_unix_s),
    )
    fee_source = _fee_source_from_args(args)
    if fee_source is None:
        raise SystemExit(
            "taker fund/claim needs a regtest fee UTXO: pass --fee-txid/--fee-vout/--fee-value/--fee-spk-hex/--fee-wif"
        )
    rxd_leg = _radiant_leg(args, taker_pkh=taker_pkh, maker_pkh=maker_pkh, fee_source=fee_source)
    coord = _coordinator(args, terms=terms, eth_leg=eth_leg, rxd_leg=rxd_leg, keys_out=args.local_out)

    try:
        # HARDENING (review F2 / hazard HZ-1): confirm the maker ACTUALLY funded the RXD covenant
        # on-chain — at the agreed amount, and BURIED — BEFORE we lock any ETH. Otherwise a hostile
        # maker who never locks RXD can wait for our ETH HTLC and claim it with p -> one-sided taker
        # loss. A 0-conf/mempool funding is equally unsafe: it can be double-spent away after we lock.
        #
        # The check itself is the LIBRARY's now (one implementation, no drift): the coordinator's
        # pre_btc_lock_check runs it and taker_funds_btc RE-RUNS it at lock time. The depth floor is
        # --taker-min-rxd-confs, threaded into the leg by _radiant_leg (a MEASURED margin policy pins
        # the higher rxd_claim_burial instead — coordinator._asset_funding_depth).
        confirm("verify the maker funded the RXD covenant on-chain before funding ETH", auto_yes=args.yes)
        try:
            # The wall clock: the gate's elapsed-depth bound counts the time since the reference header
            # (and on mainnet it refuses without it).
            fop, fval, elapsed_upper = await coord.taker_verify_asset_funding(terms, now_unix_s=int(time.time()))
        except (ValidationError, NetworkError) as exc:
            raise SystemExit(
                "REFUSING to fund ETH: the maker's RXD covenant is not verifiably locked at the agreed value "
                f"and depth — {exc}. A hostile maker may not have locked RXD; aborting before our ETH is at risk."
            ) from None
        # The third value is an UPPER bound on the blocks mined since the funding (what the timelock
        # checks subtract from t_rxd), not a proved burial depth: the proved depth is on
        # coord.last_maker_funding.
        proved = getattr(coord.last_maker_funding, "proved_depth", None)
        print(
            f"  -> RXD covenant proved funded on-chain at {fop} ({fval} photons): proved {proved} block(s) deep; "
            f"at most {elapsed_upper} block(s) elapsed since the funding (upper bound)"
        )

        confirm("taker_funds_btc: deploy+fund the ETH HTLC (taker pays gas; claim pays the maker)", auto_yes=args.yes)
        rec = await coord.taker_funds_btc(terms, now_unix_s=int(time.time()))
        if rec.state is not SwapState.BTC_LOCKED:
            raise SystemExit(f"taker_funds_btc landed in {rec.state.value}, expected btc_locked")
        loc: EthHtlcLocator = rec.counterchain_locator  # type: ignore[assignment]
        print(f"  -> {rec.state.value}; ETH HTLC at {loc.contract_address}")
        # Publish the funded locator (public: carries H, claimant/refundee addrs, amount — never p).
        _write_public(io_dir, "taker_funding.json", {"eth_locator": loc.to_dict()})
        print("  TAKER funding published. Hand taker_funding.json to the maker out-of-band.")
        # Stash the locator + the height the asset will be measured against, locally for the claim.
        _update_local_secret(args, {"eth_contract_address": loc.contract_address})
    finally:
        await rpc.close()


async def taker_phase_claim(args: argparse.Namespace) -> None:
    """TAKER step 3: the maker has claimed ETH on-chain (revealing p). Scrape p FROM THE CHAIN (via
    the maker's claim tx hash, exchanged in maker_claim.json — the hash is public; p is read off the
    chain, never from a file) and claim the RXD covenant before its refund window opens. If
    maker_claim.json is absent, the claim tx is found in this swap's HTLC contract logs instead."""
    io_dir = _io_dir(args)
    local = _load_local_secret(args)
    env = _read_public(io_dir, "envelope.json")
    terms = NegotiatedTerms.from_dict(env["terms"])
    _refuse_by_persisted_state(args, terms, phase="claim")  # before any chain read
    claim_path = io_dir / "maker_claim.json"
    # The maker publishes its claim tx hash here. When it has not (a maker that claimed and went
    # quiet), the claim is found on the chain below, from this swap's own contract logs, and then
    # verified like any reveal by taker_observed_reveal — the file is a convenience, not a trust input.
    eth_claim_tx = _read_public(io_dir, "maker_claim.json")["eth_claim_tx_hash"] if claim_path.exists() else None

    taker_pkh = bytes.fromhex(local["taker_pkh_hex"])
    maker_pkh = bytes.fromhex(env["maker_pkh_hex"])
    # Re-derive the covenant from the taker's OWN public terms — the same derivation the fund phase
    # checked the maker's advertised SPK against. The claim phase needs it to read the covenant's
    # true fund height off the chain, and re-deriving keeps that read bound to terms we agreed to
    # rather than to a hex string the envelope carries.
    cov = _rederive_covenant(args, terms=terms, taker_pkh=taker_pkh, maker_pkh=maker_pkh)
    rpc, eth_leg = _eth_leg(
        args,
        claim_to=env["eth_maker_claim_addr"],
        refund_to=local["eth_taker_refund_addr"],
        eth_timeout=int(terms.eth_timeout_unix_s),
    )
    fee_source = _fee_source_from_args(args)
    if fee_source is None:
        raise SystemExit("taker claim needs a regtest fee UTXO (see --fee-* flags)")
    rxd_leg = _radiant_leg(args, taker_pkh=taker_pkh, maker_pkh=maker_pkh, fee_source=fee_source)
    # Rebuild the coordinator with the funded counter-leg locator attached (resume at BOTH_LOCKED —
    # the resume seam mirrors dust_swap_resume.py). We advance to SECRET_REVEALED below via the
    # first-class taker_observed_reveal, which VERIFIES the maker's on-chain reveal before advancing.
    loc = EthHtlcLocator.from_dict(_read_public(io_dir, "taker_funding.json")["eth_locator"])
    record = SwapRecord(state=SwapState.BOTH_LOCKED, terms=terms).with_counter_lock(loc)
    try:
        record = await with_checked_covenant_outpoint(
            record, getattr(args, "covenant_outpoint", ""), rxd_leg=rxd_leg, covenant_spk=cov.funded_spk
        )
    except BaseException:
        await rpc.close()
        raise
    coord = _coordinator(
        args, terms=terms, eth_leg=eth_leg, rxd_leg=rxd_leg, keys_out=args.local_out, record=record, phase="claim"
    )

    try:
        if eth_claim_tx is None and coord.record.counter_claim_tx is not None:
            # A claim an earlier phase's chain read recorded (#850 PR 5a).
            eth_claim_tx = coord.record.counter_claim_tx
            print(f"  maker_claim.json absent; using the claim tx {eth_claim_tx} this host's record holds")
        if eth_claim_tx is None:
            eth_claim_tx, why = await _claim_tx_from_the_chain(eth_leg, loc)
            if eth_claim_tx is None:
                raise SystemExit(
                    f"no {claim_path} and no claim found in the logs of this swap's HTLC "
                    f"{loc.contract_address} through this RPC ({why}). That is NOT proof the maker has not "
                    "claimed: this RPC may not serve the contract's log history. Check its events on another RPC "
                    "or an explorer; if there is a Claimed event, write its tx hash into "
                    f'{claim_path} as {{"eth_claim_tx_hash": "0x…"}} and re-run this phase. It must run '
                    f"before the covenant's CSV refund to the maker opens, t_rxd = {terms.t_rxd.value} "
                    f"{terms.t_rxd.unit.value} after the covenant was mined."
                )
            print(f"  maker_claim.json absent; found claim tx {eth_claim_tx} on the HTLC contract's logs")
        # First-class observe-reveal (replaces the old fabricated-SECRET_REVEALED seam): verify the
        # maker's on-chain ETH claim genuinely reveals THIS swap's p — sha256(p)==H + the R6 provenance
        # gate, all read FROM CHAIN — and advance BOTH_LOCKED -> SECRET_REVEALED. A fabricated or
        # cross-swap "reveal" fails closed here rather than entering the claim flow.
        confirm("taker_observed_reveal: verify the maker's on-chain reveal before claiming", auto_yes=args.yes)
        await coord.taker_observed_reveal(eth_claim_tx)
        # The reorg gate's anchor, resolved ONCE before the loop. It used to be
        # `args.asset_locked_at_height`, declared `default=0` and validated nowhere: at anchor 0
        # the gate reads SQUEEZED at any realistic tip, so this harness — the two-party adversarial
        # run, the project's stated hard gate before real value — went straight to ASSET_VULNERABLE
        # and winner-take-all on the first assessment, never once exercising the finality wait.
        asset_locked_at = await resolve_asset_locked_at_height(
            rxd_leg,
            covenant_spk=cov.funded_spk,
            expected_photons=terms.radiant_amount,
            explicit=args.asset_locked_at_height,
            now_rxd_height=await _rxd_height(args),
            pin_outpoint=coord.record.radiant_covenant_outpoint,
        )
        deadline = time.monotonic() + args.resume_deadline_s
        print(
            f"  scraping p from the maker's ETH claim {eth_claim_tx} + reorg-gated RXD claim (deadline {args.resume_deadline_s:.0f}s)"
        )
        # taker_scrape_and_claim_asset dispatches to the ETH path: the coordinator fetches the claim
        # tx's calldata+logs through the leg, scrapes p by sha256==H, runs the provenance + reorg
        # gates, then fires the Radiant claim on SAFE. p is read OFF-CHAIN from the tx, never a file.
        while True:
            if time.monotonic() >= deadline:
                raise SystemExit(
                    f"deadline exceeded; operator must intervene (p is public on-chain). claim {eth_claim_tx}"
                )
            now_rxd = await _rxd_height(args)
            confirm("taker_scrape_and_claim_asset: claim the RXD covenant with the scraped p", auto_yes=args.yes)
            rec = await coord.taker_scrape_and_claim_asset(
                eth_claim_tx, now_rxd_height=now_rxd, asset_locked_at_height=asset_locked_at
            )
            if rec.state is SwapState.COMPLETED:
                print(f"  -> {rec.state.value} — RXD covenant claimed; cross-chain swap COMPLETE")
                break
            if rec.state is SwapState.SECRET_REVEALED:
                print("  reorg gate: WAIT (ETH claim not yet final); retrying...")
                await asyncio.sleep(args.poll_interval_s)
                continue
            if rec.state is SwapState.ASSET_VULNERABLE:
                print("  reorg gate SQUEEZED -> ASSET_VULNERABLE; attempting winner-take-all claim.")
                confirm(
                    "taker_claim_asset_from_vulnerable: best-effort claim (accepts residual reorg risk)",
                    auto_yes=args.yes,
                )
                rec = await coord.taker_claim_asset_from_vulnerable(eth_claim_tx)
                print(f"  -> {rec.state.value}")
                break
            raise SystemExit(f"unexpected state {rec.state.value}; operator must intervene")
    finally:
        await rpc.close()


async def _claim_tx_from_the_chain(eth_leg, loc: EthHtlcLocator) -> tuple[str | None, str]:
    """A claim of this swap's HTLC found by the coordinator's disposition reader (#850 PR 6; it was
    ``EthLeg.observed_claim_tx``, a single-endpoint scan). Returns ``(tx hash or None, why)``.

    A claim proven at the finalized block comes first, then a ``Claimed`` log that verifies, then
    one that opens H but does not verify (yet). It is only a NOMINATION either way:
    ``taker_observed_reveal`` verifies it from the chain before anything is claimed."""
    disposition = await eth_leg.counter_disposition(loc)
    evidence = disposition.evidence
    if disposition.kind.value == "claimed" and evidence is not None and evidence.tx_hash:
        return evidence.tx_hash, "a claim verified at the finalized block"
    seen = sorted(disposition.claims_seen, key=lambda c: not c.verified)
    if seen:
        return seen[0].tx_hash, "a Claimed log that opens H"
    return None, f"the chain read says {disposition.kind.value}: {disposition.reason}"


# ---------------------------------------------------------------------------
# Role: MAKER
# ---------------------------------------------------------------------------


async def maker_phase_envelope(args: argparse.Namespace) -> None:
    """MAKER step 1: generate (p, H), read the taker's intro, assemble the covenant + terms, and
    publish the PUBLIC envelope (H only). p is held in memory + persisted to the maker's LOCAL
    mode-600 file and is asserted ABSENT from the envelope."""
    io_dir = _io_dir(args)
    intro = _read_public(io_dir, "taker_intro.json")
    taker_pkh = bytes.fromhex(intro["taker_pkh_hex"])

    p_secret = SecretBytes(os.urandom(32))
    h = hashlib.sha256(p_secret.unsafe_raw_bytes()).digest()
    maker_rxd = PrivateKey(os.urandom(32))
    maker_pkh = bytes(Hex20(maker_rxd.public_key().hash160()))
    # The ETH refund deadline starts now; the whole window is available for the swap.
    eth_timeout = int(time.time()) + args.eth_timeout_s

    terms, cov = _terms_from_public(
        hashlock=h,
        rxd_photons=args.rxd_photons,
        eth_amount_wei=args.eth_amount_wei,
        t_rxd_blocks=args.t_rxd_blocks,
        margin_blocks=args.margin_blocks,
        eth_timeout_unix_s=eth_timeout,
        taker_pkh=taker_pkh,
        maker_pkh=maker_pkh,
    )
    _record_sink(args.local_out, h, new_swap=True)  # refuse a --local-out whose records lock-claim refuses
    # Persist the maker's PRIVATE state locally (mode 600) — incl. p. NEVER exchanged.
    _persist_local_secret(
        args,
        {
            "role": "maker",
            "hashlock_H_hex": h.hex(),
            "preimage_p_hex": p_secret.unsafe_raw_bytes().hex(),  # MAKER-LOCAL ONLY — never crosses hosts
            "maker_rxd_wif": maker_rxd.wif(),
            "maker_pkh_hex": maker_pkh.hex(),
            "taker_pkh_hex": taker_pkh.hex(),
            "eth_key_hex": args.eth_key_hex,
            "eth_maker_claim_addr": args.eth_maker_addr,
            "eth_taker_refund_addr": intro["eth_taker_refund_addr"],
            "eth_timeout_unix_s": eth_timeout,
            "covenant_spk_hex": cov.funded_spk.hex(),
            "note": "MAKER-LOCAL private state incl preimage p. Never copy to the other host. mode 600.",
        },
    )

    # The PUBLIC envelope: NegotiatedTerms (H only) + the maker's public payout config + the SPK the
    # taker must independently re-derive. _assert_public_only() rejects any secret key before write.
    envelope = {
        "schema": "eth_rxd_two_host_envelope_v1",
        "terms": terms.to_dict(),  # carries hashlock H; to_dict() never emits p (see swap_state.py)
        "maker_pkh_hex": maker_pkh.hex(),  # public — needed to re-derive the covenant
        "eth_maker_claim_addr": args.eth_maker_addr,  # receives ETH on claim()
        "eth_taker_refund_addr": intro["eth_taker_refund_addr"],  # receives ETH on refund()
        "eth_chain_id": args.eth_chain_id,
        "rxd_network": args.rxd_network,
        "covenant_spk_hex": cov.funded_spk.hex(),  # the maker will fund THIS; taker re-derives + checks
    }
    _write_public(io_dir, "envelope.json", envelope)
    print(f"\n  ENVELOPE published (H={h.hex()[:16]}…). p is held LOCALLY only; it is NOT in the envelope.")
    print(f"  Fund the RXD covenant SPK on regtest as the maker (>= 1 conf):\n    {cov.funded_spk.hex()}")
    print("  Hand envelope.json to the taker out-of-band, then run --phase lock-claim once the taker has funded ETH.")


async def maker_phase_lock_claim(args: argparse.Namespace) -> None:
    """MAKER step 2: verify the taker's ETH HTLC binds to terms, lock RXD (operator funds the SPK),
    re-validate, then CLAIM the ETH — revealing p on-chain. Publishes the claim tx hash."""
    io_dir = _io_dir(args)
    local = _load_local_secret(args)
    env = _read_public(io_dir, "envelope.json")
    terms = NegotiatedTerms.from_dict(env["terms"])
    _refuse_by_persisted_state(args, terms, phase="lock-claim")  # before any chain read
    funding = _read_public(io_dir, "taker_funding.json")
    eth_loc = _maker_view(EthHtlcLocator.from_dict(funding["eth_locator"]))

    p_secret = SecretBytes(bytes.fromhex(local["preimage_p_hex"]))
    if hashlib.sha256(p_secret.unsafe_raw_bytes()).digest() != terms.hashlock:
        raise SystemExit("local preimage p does not hash to the envelope's H — wrong local file?")
    maker_pkh = bytes.fromhex(local["maker_pkh_hex"])
    taker_pkh = bytes.fromhex(local["taker_pkh_hex"])
    # The covenant SPK is PUBLIC — source it from the public envelope, never from the secret-bearing
    # ``local`` dict (which also holds the preimage p). Reading public display values out of the
    # secret file is what makes a clear-text log of them taint-flagged (CodeQL py/clear-text-logging);
    # sourcing them from the public envelope keeps the secret file write-only for actual secrets.
    covenant_spk_hex = env["covenant_spk_hex"]

    rpc, raw_eth_leg = _eth_leg(
        args,
        claim_to=local["eth_maker_claim_addr"],
        refund_to=local["eth_taker_refund_addr"],
        eth_timeout=int(terms.eth_timeout_unix_s),
    )
    # Wrap so the coordinator's discarded claim() return (the tx hash the taker needs to scrape p)
    # is captured — same pattern as eth_swap_run.py's _CapturingEthLeg.
    eth_leg = _CapturingEthLeg(raw_eth_leg)
    fee_source = _fee_source_from_args(args)  # only needed if the maker must refund
    rxd_leg = _radiant_leg(args, taker_pkh=taker_pkh, maker_pkh=maker_pkh, fee_source=fee_source or _NoFeeSource())
    # The maker ENTERS the flow at the point the taker has already funded the counter leg: rebuild the
    # in-flight record at BTC_LOCKED with the taker's funded locator attached (the resume seam, exactly
    # as dust_swap_resume.py rebuilds an in-flight record). post_asset_lock_revalidate requires
    # BTC_LOCKED; the maker never ran taker_funds_btc (that happened in the TAKER's process).
    record = (
        SwapRecord(state=SwapState.NEGOTIATED, terms=terms).with_counter_lock(eth_loc).with_state(SwapState.BTC_LOCKED)
    )
    coord = _coordinator(
        args, terms=terms, eth_leg=eth_leg, rxd_leg=rxd_leg, keys_out=args.local_out, record=record, phase="lock-claim"
    )

    try:
        # 1. Verify the taker-deployed ETH HTLC binds to terms (claimant=maker, refundee=taker, H,
        #    timeout, funded) BEFORE locking RXD. Fail-closed if a hostile taker mis-deployed.
        confirm("maker_verify_counter_funding: verify the taker's on-chain ETH HTLC pays the maker", auto_yes=args.yes)
        rec = await coord.maker_verify_counter_funding(eth_loc.contract_address)
        print("  -> verified (claimant=maker, refundee=taker, H, timeout, funded)")

        # 2. Lock the RXD covenant: the operator funds the SPK out-of-band, then we re-validate.
        # Poll the chain instead of asking the operator to certify it. The prompt this replaces
        # auto-answered itself under --yes, so the run asserted a fact nobody had checked.
        await wait_for_covenant_via_leg(
            rxd_leg,
            covenant_spk=bytes.fromhex(covenant_spk_hex),
            expected_photons=terms.radiant_amount,
            poll_s=args.poll_interval_s,
        )
        rec = await coord.post_asset_lock_revalidate(bytes.fromhex(covenant_spk_hex), now_unix_s=int(time.time()))
        if rec.state is not SwapState.BOTH_LOCKED:
            raise SystemExit(f"covenant/timing mismatch -> {rec.state.value}; refund the ETH HTLC after its timeout")
        print(f"  -> {rec.state.value}")

        # 3. Claim the ETH, revealing p on-chain. The taker scrapes p from THIS tx.
        confirm("maker_claims_btc: broadcast the ETH claim (reveals p on-chain)", auto_yes=args.yes)
        rec = await coord.maker_claims_btc(p_secret)
        claim_tx = eth_leg.last_claim_tx
        if not claim_tx:
            raise SystemExit("did not capture the ETH claim tx hash; the taker needs it to scrape p")
        print(f"  -> {rec.state.value}; ETH claim tx {claim_tx}")
        _write_public(io_dir, "maker_claim.json", {"eth_claim_tx_hash": claim_tx})
        print("  Hand maker_claim.json to the taker out-of-band; the taker scrapes p from this tx on-chain.")
    finally:
        await rpc.close()


class _NoFeeSource:
    """A fee source that CANNOT dispense — every covenant spend fails loudly instead of happening.

    Used where a phase must provably not spend the covenant: the happy-path maker (which only needs
    a real fee source to REFUND) and the taker's ``--phase abort`` (which recovers the taker's OWN
    counter leg and must not touch the maker's asset). Every covenant spend dispenses a fee input
    before it can be built, so a leg holding this one is structurally incapable of broadcasting one.
    """

    def next_fee_input(self):
        raise SystemExit("this covenant spend needs a regtest RXD fee UTXO (pass --fee-* flags)")


class _CapturingEthLeg:
    """Captures the maker's claim tx hash (the coordinator discards claim()'s return). Mirrors the
    wrapper in eth_swap_run.py."""

    def __init__(self, inner: EthLeg) -> None:
        self._inner = inner
        self.last_claim_tx: str | None = None

    def __getattr__(self, name):
        return getattr(self._inner, name)

    async def claim(self, locator, preimage):
        self.last_claim_tx = await self._inner.claim(locator, preimage)
        return self.last_claim_tx


# ---------------------------------------------------------------------------
# Recovery phases — WHICH ONE, AND WHEN
# ---------------------------------------------------------------------------
#
# Two phases, one rule, the same sentence for both roles:
#
#   --phase abort    recover ONLY the leg THIS operator locked, unilaterally, as soon as that
#                    leg's own timelock matures. Nothing is expected of the counterparty.
#   --phase refund   each side's half of the mutual unwind, once BOTH legs are locked: each
#                    operator refunds the leg it locked (#850 — neither sends the other's refund).
#
# `abort` is the one a stalled operator reaches for FIRST: it needs nothing from the other chain.
# The ETH HTLC times out at `eth_timeout_unix_s` while the covenant's CSV matures at t_rxd, and
# t_rxd is deliberately the LATER of the two (#482), so the taker's leg is recoverable first.
#
# WHICH COORDINATOR ENTRY POINT EACH DRIVES, and why that one:
#
#   (taker, abort)   SwapCoordinator.taker_refund_btc()      BTC_LOCKED -> ABORTED
#                    The taker's OWN counter leg: the ETH HTLC's refund() pays the immutable
#                    refundee, which is the taker. The Radiant leg is built with _NoFeeSource, so
#                    this phase cannot broadcast a covenant spend at all.
#
#   (taker, refund)  SwapCoordinator.mutual_refund()         BOTH_LOCKED -> MUTUAL_REFUND
#                    The taker's ETH leg ONLY (#850). The covenant refund needs no maker key —
#                    build_htlc_refund_tx puts <OP_1> and nothing else in the covenant scriptSig —
#                    so the taker COULD send it, and this phase used to. It must not: if the maker
#                    claimed the ETH before its timeout, the taker can still claim the covenant
#                    with the revealed p, and a covenant refund sent from here pays the maker
#                    instead. A TAKER-role coordinator's mutual_refund refuses to send it on an ETH
#                    counter leg, and the Radiant leg here is built with _NoFeeSource as well. The
#                    record goes to MUTUAL_REFUND once the ETH HTLC reads refunded at the finalized
#                    block (#850 PR 6): for a taker that means "my leg is back; the covenant is the
#                    maker's". It does not say the covenant was refunded.
#
#   (maker, refund)  SwapCoordinator.maybe_refund_asset_on_maker_stall()
#                                                    BOTH_LOCKED -> ASSET_REFUNDED_TAKER_ACTS
#                    The maker's half of the SAME unwind. Asset-only BECAUSE the counter leg is the
#                    taker's to refund (the maker holds no counter-leg refund key), not because an
#                    asset-only refund is a general recovery. It is a TAKER-DESTROYING trap in the
#                    other direction: its CSV refund pays the MAKER, so a taker that ran it would
#                    gift the asset away and destroy its own only recourse while its counter leg
#                    stayed locked, after which the maker — still holding p — takes both (proven by
#                    tests/test_xchain_swap_regtest_e2e.py::TestMakerStallAssetOnlyRefundIsTakerLoss).
#                    The coordinator's P3 role guard REFUSES it for a TAKER-role coordinator, and
#                    this harness role-tags every coordinator it builds. No taker phase in this file
#                    reaches it; a test asserts that structurally over every taker_phase_* function.
#
#   (maker, abort)   RadiantCovenantLeg.refund_asset()       (no FSM advance — see below)
#                    THE ONE CASE WITH NO COORDINATOR ENTRY POINT. The maker funds the covenant
#                    right after publishing the envelope, so a taker who never funds leaves the
#                    maker holding a locked asset at NEGOTIATED — and BOTH coordinator asset refunds
#                    require BOTH_LOCKED (the FSM's NEGOTIATED --TAKER_NEVER_FUNDS--> ABORTED edge
#                    has no maker driver; the taker's is abandon_unfunded). So this calls the SAME leg primitive
#                    both coordinator refunds call, and does NOT fabricate a BOTH_LOCKED record for
#                    a counter leg that was never funded. The membership claim — exactly two
#                    coordinator methods refund the asset, and both require BOTH_LOCKED — is pinned
#                    by tests/test_two_host_recovery_phases.py, so it fails if the library grows one.


async def _covenant_state(
    rxd_leg, *, cov, expected_photons: int, pin_outpoint: str | None = None
) -> tuple[str, int, int]:
    """Read the covenant's live funding: ``(outpoint, on-chain photons, confirmations)``.

    RAISES on anything that is not a clean read. "Not funded" and "the Radiant node cannot answer"
    both arrive as ``NetworkError`` from ``find_covenant_utxo`` and are NOT distinguishable here, so
    this deliberately does not return a "not funded" sentinel a caller could mistake for a fact —
    each caller decides whether an unreadable covenant is fatal (a gate) or merely unknown (a
    disclosure).

    With ``pin_outpoint`` that output is selected, and is still found when the listing fails; the
    returned outpoint is then an ``UnlistedOutpoint``, not shown to be unspent.
    """
    outpoint, value, _height = await rxd_leg.chain_io.find_covenant_utxo(
        cov.funded_spk, expected_value=int(expected_photons), pin_outpoint=pin_outpoint
    )
    confs = int(await rxd_leg.chain_io.confirmations(outpoint.split(":")[0]))
    return outpoint, int(value), confs


async def taker_phase_abort(args: argparse.Namespace) -> None:
    """TAKER recovery — get the TAKER'S OWN ETH leg back and stop (``--phase abort``).

    Drives ``SwapCoordinator.taker_refund_btc()`` (BTC_LOCKED -> ABORTED). Use it the moment the
    ETH HTLC's timeout has passed: it needs nothing from the maker, and it needs no Radiant read,
    so it still works when the Radiant node is unreachable.

    It CANNOT touch the covenant — the Radiant leg is built with ``_NoFeeSource`` and every covenant
    spend dispenses a fee input first. The covenant's CSV refund pays the MAKER; leaving it alone is
    the unwind working as designed, not value the taker is giving up.

    The coordinator reads what the chain shows about the ETH HTLC before it sends anything (#850 PR
    5a): a claim proven there ends the phase pointing at ``--phase claim``, and a refund already
    final ends it ABORTED. Since #850 PR 6 that read is also what explains a refund that could not be
    sent; the single-endpoint pre-check and failure explanation this phase used to run are gone.
    """
    io_dir = _io_dir(args)
    local = _load_local_secret(args)
    env = _read_public(io_dir, "envelope.json")
    terms = NegotiatedTerms.from_dict(env["terms"])
    _refuse_by_persisted_state(args, terms, phase="abort")  # before any chain read
    loc = EthHtlcLocator.from_dict(_read_public(io_dir, "taker_funding.json")["eth_locator"])
    taker_pkh = bytes.fromhex(local["taker_pkh_hex"])
    maker_pkh = bytes.fromhex(env["maker_pkh_hex"])

    rpc, eth_leg = _eth_leg(
        args,
        claim_to=env["eth_maker_claim_addr"],
        refund_to=local["eth_taker_refund_addr"],
        eth_timeout=int(terms.eth_timeout_unix_s),
    )
    # DELIBERATELY NOT the operator's --fee-* source: this phase refunds the counter leg only, and a
    # leg that cannot dispense a fee input cannot broadcast a covenant spend by any route.
    rxd_leg = _radiant_leg(args, taker_pkh=taker_pkh, maker_pkh=maker_pkh, fee_source=_NoFeeSource())
    record = SwapRecord(state=SwapState.NEGOTIATED, terms=terms).with_counter_lock(loc).with_state(SwapState.BTC_LOCKED)
    coord = _coordinator(
        args, terms=terms, eth_leg=eth_leg, rxd_leg=rxd_leg, keys_out=args.local_out, record=record, phase="abort"
    )

    try:
        # A DISCLOSURE, never a gate: say what the maker's asset is doing so the operator is not
        # surprised later, but a Radiant node that cannot answer must not block the taker's own
        # recovery — which is exactly why nothing on this path depends on the read.
        cov = _rederive_covenant(args, terms=terms, taker_pkh=taker_pkh, maker_pkh=maker_pkh)
        try:
            pin = await recovery_covenant_outpoint(
                _record_sink(args.local_out, terms.hashlock),
                getattr(args, "covenant_outpoint", ""),
                rxd_leg=rxd_leg,
                covenant_spk=cov.funded_spk,
                expected_photons=terms.radiant_amount,
            )
            outpoint, value, confs = await _covenant_state(
                rxd_leg, cov=cov, expected_photons=terms.radiant_amount, pin_outpoint=pin
            )
            print(
                f"  maker's covenant: funded at {outpoint} ({value} photons, {confs} conf)"
                f"{unlisted_covenant_note(outpoint)} — it CSV-refunds "
                f"to the MAKER at {terms.t_rxd.value} confirmations. That is the maker's to take."
            )
        except CovenantOutpointRefused as exc:
            print(f"  maker's covenant: not read — {exc.why} Not needed for this refund.")
        except Exception as exc:  # unfunded, spent, or an unreachable Radiant node — all non-fatal here
            print(f"  maker's covenant: could not be read ({str(exc)[:120]}) — not needed for this refund.")

        if coord.record.counter_refund_tx_hash is None:
            confirm(
                "taker_refund_btc: refund the taker's ETH HTLC to the taker (the covenant is NOT touched)",
                auto_yes=args.yes,
            )
        else:
            print(f"  our ETH refund is already recorded ({coord.record.counter_refund_tx_hash}); following it.")
        step = _refund_step(args, coord, lambda resend: coord.taker_refund_btc(resend_reverted_refund=resend))
        rec = await _poll_taker_refund_to_terminal(args, coord, step, phase="abort")
        if rec.state is SwapState.SECRET_REVEALED:
            raise SystemExit(
                "the record is secret_revealed: the maker's CLAIM of the ETH HTLC verified at the finalized block, "
                "so p is public. Run --phase claim to claim the RXD covenant before its CSV refund to the maker opens."
            )
        evidence = rec.counter_disposition
        if evidence is None:
            # A leg that reads no disposition (one written before 0.27) still advances on broadcast.
            print(
                f"  -> {rec.state.value}; ETH refund sent to the taker (the record is written at broadcast, not "
                "confirmation). Check the refund on-chain; once it has landed nothing else is owed to you."
            )
        else:
            print(
                f"  -> {rec.state.value}; the ETH HTLC is REFUNDED at the finalized block (evidence: tx "
                f"{evidence.tx_hash or '(proven by the expiry anchor)'} at block {evidence.block_number}). "
                "Nothing else is owed to you on the ETH side."
            )
    finally:
        await rpc.close()


def _refund_step(args, coord, call):
    """One pass of a taker step that sends or follows our ETH refund. ``--resend-reverted-refund`` is
    ONE more refund, so it applies to the first pass only: on every pass it would re-send each time
    the new refund reverted too, for as long as the phase polls."""
    resend_once = [bool(getattr(args, "resend_reverted_refund", False))]

    async def step():
        signed_before = coord.record.counter_refund_tx_hash
        try:
            rec = await call(resend_once[0])
        except NetworkError:
            # A failed READ decided nothing, so the flag stays for the next pass. A failed
            # BROADCAST may still have delivered the refund the flag paid for: a refund was
            # signed (the recorded hash moved), so the flag is spent (review round 2 of 5b).
            if coord.record.counter_refund_tx_hash != signed_before:
                resend_once[0] = False
            raise
        except Exception:
            resend_once[0] = False
            raise
        resend_once[0] = False
        return rec

    return step


#: Per phase: the state the record waits in while our refund is followed, and the terminal it ends in.
_REFUND_PHASES = {
    "abort": (SwapState.BTC_LOCKED, SwapState.ABORTED, "taker_refund_btc"),
    "refund": (SwapState.BOTH_LOCKED, SwapState.MUTUAL_REFUND, "mutual_refund"),
}


def _next_after_refusal(exc, phase: str = "abort") -> str:
    """The NEXT line for a refusal the operator must act on, matched to what the flag can do
    (Mythos review of #894, F4): it sends one more refund only after one of ours MINED and failed."""
    from pyrxd.security.errors import CounterLegPayoutReverts

    if isinstance(exc, CounterLegPayoutReverts):
        return (
            f"the payout itself reverts; once it would not (the token or refundee accepts it), run --phase {phase} "
            "again with --resend-reverted-refund to send one more refund."
        )
    if getattr(exc, "cause", None) == "other_tx":
        return (
            "another transaction from this ETH key is in the way; deal with it from the wallet that sent it, "
            f"then run --phase {phase} again (--resend-reverted-refund does not apply here)."
        )
    return (
        f"after checking our refund, run --phase {phase} again with --resend-reverted-refund to send one more refund."
    )


async def _poll_taker_refund_to_terminal(args, coord, step, *, phase: str):
    """Drive ``step`` until the record is terminal (#850 PRs 5b and 6, design §4.4).

    ``phase`` is ``"abort"`` (``taker_refund_btc``: btc_locked until ABORTED) or ``"refund"``
    (``mutual_refund``: both_locked until MUTUAL_REFUND). The coordinator does not advance on its
    own broadcast: the record waits until the chain shows the contract refunded at the finalized
    block, so one call is not the end. Each pass reads the chain and sends, re-sends or replaces only
    by the coordinator's rules; nothing here decides. Bounded by ``--abort-poll-timeout-s`` (0: one
    pass); past it the record is left as it is, durable, and running the phase again picks up from it.
    """
    from pyrxd.security.errors import (
        CounterLegDispositionUnknown,
        CounterLegPayoutReverts,
        CounterLegRefundNeedsOperator,
        CounterLegSingleSourceAnswer,
        NothingToRefund,
    )

    waiting, terminal, _name = _REFUND_PHASES[phase]
    stays = f"the record stays {waiting.value}"
    claim_cmd = f"python scripts/eth_swap_two_host.py --role taker --phase claim --io {args.io} ..."
    announced_claim = False
    deadline = time.monotonic() + max(0.0, float(args.abort_poll_timeout_s))
    while True:
        try:
            rec = await step()
        except CounterLegSingleSourceAnswer as exc:
            # Configuration, not an outage: retrying the same endpoint never gets past it.
            raise SystemExit(
                f"{stays}: the ETH HTLC reads {exc.kind.upper()} at the finalized block, but "
                "from ONE endpoint, and on a chain that carries value one endpoint's word changes nothing. This "
                "runner reads one --eth-rpc-url and is testnet-only, where one endpoint may decide, so the chain "
                "id is not one pyrxd knows as a testnet: check --eth-chain-id, or drive the swap through the "
                "library with a MultiSourceEthRpc."
                + (
                    " If it was CLAIMED, p is public: run --phase claim to claim the RXD covenant before its "
                    "CSV refund to the maker opens."
                    if exc.kind == "claimed"
                    else ""
                )
            ) from None
        except CounterLegDispositionUnknown as exc:
            # #850 PR 6, replacing #851's single-endpoint explanation: the chain could not say what
            # happened to the HTLC, and the refund was not sent. NEVER "done".
            t_rxd = coord.record.terms.t_rxd
            raise SystemExit(
                f"{stays}: {exc}\n  NEXT: check the events of {coord.record.counterchain_locator.contract_address} on "
                "another RPC or an explorer. If there is a Claimed event, write its tx hash into "
                f'{args.io}/maker_claim.json as {{"eth_claim_tx_hash": "0x…"}} and run: {claim_cmd} --eth-rpc-url '
                f"<the endpoint that showed it> (before t_rxd = {t_rxd.value} {t_rxd.unit.value} after the covenant "
                f"was mined). If it shows only a refund to your address, run --phase {phase} again once the RPC "
                "serves it."
            ) from None
        except NetworkError as exc:
            # A failed or disagreeing read, or a broadcast that failed, while following our own refund:
            # the record is durable and the next pass reads what happened. Keep following until the deadline.
            if coord.record.counter_refund_tx_hash is None or time.monotonic() >= deadline:
                raise
            print(f"  a chain call failed while following our refund ({str(exc)[:160]}); retrying")
            await asyncio.sleep(float(args.poll_interval_s))
            continue
        except NothingToRefund as exc:
            raise SystemExit(f"{stays}: {exc}") from None
        except (CounterLegPayoutReverts, CounterLegRefundNeedsOperator) as exc:
            # Nothing was re-sent; the record is unchanged and durable. The operator decides.
            raise SystemExit(f"{stays}: {exc}\n  NEXT: {_next_after_refusal(exc, phase)}") from None
        except ValidationError as exc:
            if coord.record.counter_refund_tx_hash is None:
                # Nothing of ours is sent, so there is nothing to follow: the refusal is the answer (for
                # example a claim proven with no covenant pinned to claim). No traceback.
                raise SystemExit(
                    f"{stays}: {type(exc).__name__}: {exc}\n  NEXT: act on the message above; nothing was sent."
                ) from None
            # While following our recorded refund (for example AlreadySettled because it mined between
            # two reads, or a fee the sender cannot hold): the record is durable; say so, no traceback.
            raise SystemExit(
                f"{stays}: {type(exc).__name__}: {exc}\n  NEXT: act on the message above if "
                f"it names something to do, then run --phase {phase} again; it follows the recorded refund."
            ) from None
        if rec.state in (terminal, SwapState.SECRET_REVEALED):
            return rec
        if rec.state is waiting and getattr(coord.counter_leg, "counter_disposition", None) is None:
            # A leg that reads no disposition (one written before 0.27) has nothing to follow: its
            # refund was sent once, and another pass would send another.
            return rec
        if rec.state is not waiting:
            raise SystemExit(f"{_name} landed in {rec.state.value}, expected {waiting.value} or {terminal.value}")
        if rec.counter_claim_tx is not None and not announced_claim:
            # A Claimed log that opens H is on record (#850 PR 5a): p may be public, whatever our refund does.
            announced_claim = True
            print(
                f"  WARNING: a Claimed log on the ETH HTLC (tx {rec.counter_claim_tx}) opens H, so p may be public. "
                f"If that claim is on chain, run {claim_cmd} now, before the covenant's CSV refund to the maker opens."
            )
        if rec.counter_claim_tx is not None and rec.counter_disposition is not None:
            # #850 PR 5a/6 (D14): REFUNDED, but a Claimed(p) log is on record, so p may be public. The
            # record waits until the covenant's t_rxd matures: claim the covenant first.
            raise SystemExit(
                f"{stays}: the ETH HTLC is refunded, but a Claimed log on it (tx "
                f"{rec.counter_claim_tx}) opens H, so p may be public. If that claim is on chain, run --phase claim "
                "to claim the RXD covenant before its CSV refund to the maker opens. If it was dropped or reorged "
                "out, p is in that transaction's calldata wherever it was seen; recover it before t_rxd. Your "
                "ETH is already refunded. The record goes terminal once t_rxd has matured: run --phase "
                f"{phase} again then. If the maker has refunded the covenant by then and the phase cannot read "
                "it, the record staying put is harmless: nothing else is owed to you on the ETH side."
            )
        if time.monotonic() >= deadline:
            sent = rec.counter_refund_tx_hash
            raise SystemExit(
                f"{stays}: "
                + (
                    f"our ETH refund {sent} is sent but not yet REFUNDED at the finalized block. "
                    if sent
                    else "the ETH HTLC is settled at the chain tip but not yet final, and nothing was sent. "
                )
                + f"Run --phase {phase} again to keep following it (it reads the recorded refund before it sends "
                "anything)."
            )
        await asyncio.sleep(float(args.poll_interval_s))


async def _refuse_if_the_counter_leg_was_claimed(args, eth_leg, loc: EthHtlcLocator, terms) -> None:
    """``--phase refund``'s first read (#850 PR 6; replaces PR R's single-endpoint pre-check, which
    read ``EthLeg.is_settled`` and ``EthLeg.observed_claim_tx``).

    It is the coordinator's own disposition reader, run before the covenant read and the timeout
    check so that a claim never waits behind "nothing is recoverable yet". A claim proven at the
    finalized block (CLAIMED) refuses and names ``--phase claim``. A ``Claimed`` log that opens H
    but is not proven is printed and the phase goes on: the coordinator records it, still refunds
    an expired HTLC (no claim can succeed after the timeout), and holds the record open until
    ``t_rxd`` (D14). Every other answer is the coordinator's to act on. It never concludes
    "refunded"; a leg that reads no disposition skips it.
    """
    read = getattr(eth_leg, "counter_disposition", None)
    if read is None:
        return
    disposition = await read(loc)
    claim_cmd = f"python scripts/eth_swap_two_host.py --role taker --phase claim --io {args.io} ..."
    window = f"t_rxd = {terms.t_rxd.value} {terms.t_rxd.unit.value} after the covenant was mined"
    if disposition.kind.value == "claimed":
        tx = disposition.evidence.tx_hash if disposition.evidence is not None else None
        raise SystemExit(
            f"REFUSING to refund: the ETH HTLC {loc.contract_address} was CLAIMED"
            + (
                f" in tx {tx}, verified at the finalized block"
                if tx
                else ", proven by the contract settled at a finalized block before its timeout (no claim log "
                "was retrieved: find the claim tx on another RPC or an explorer)"
            )
            + f". p is public, and the RXD covenant is yours to claim before its CSV refund to the maker opens, "
            f"{window}. Nothing was sent.\n  NEXT: {claim_cmd}"
        )
    for seen in disposition.claims_seen:
        print(
            f"  WARNING: a Claimed log on the ETH HTLC (tx {seen.tx_hash}, {'verified' if seen.verified else 'not verified'}) "
            f"opens H, so p may be public. If that claim is on chain, run {claim_cmd} before {window}. This phase "
            "goes on: after the timeout no claim can succeed, so refunding the HTLC is still right."
        )


async def taker_phase_abandon(args: argparse.Namespace) -> None:
    """TAKER — end the record on a counter-leg case that has no automatic end (``--phase abandon``,
    #850 PR 7b, design §3.6).

    Drives ``SwapCoordinator.abandon_counter_leg`` on this host's persisted record (BTC_LOCKED,
    BOTH_LOCKED or PARAMS_MISMATCH), in the state it was persisted in. Nothing is broadcast. The coordinator reads the ETH HTLC first and accepts only a
    case past the timeout at the finalized block (or settled there) that has no step of its own, and
    only the case ``--abandon-case`` names; ``--confirm-contract`` must be the HTLC's address. The
    note goes to a file beside the record (``<record>.abort-note``); the record keeps its hash. The
    Radiant leg is built with ``_NoFeeSource``, so this phase cannot spend the covenant.

    It needs a record this host persisted: an abandon ends a record, so there must be one to end.
    """
    io_dir = _io_dir(args)
    local = _load_local_secret(args)
    env = _read_public(io_dir, "envelope.json")
    terms = NegotiatedTerms.from_dict(env["terms"])
    _refuse_by_persisted_state(args, terms, phase="abandon")  # before any chain read
    sink = _record_sink(args.local_out, terms.hashlock)
    persisted = sink.load_record()
    if persisted is None:
        raise SystemExit(f"REFUSING: there is no swap record at {sink.path} to abandon. Nothing was recorded.")
    if not args.abandon_case or not args.confirm_contract or not args.abandon_note:
        raise SystemExit(
            "--phase abandon needs --confirm-contract (the ETH HTLC's address), --abandon-case (one of "
            f"{', '.join(c.value for c in AbandonCase)}) and --abandon-note (why). Nothing was recorded."
        )
    case = AbandonCase(args.abandon_case)
    loc = EthHtlcLocator.from_dict(_read_public(io_dir, "taker_funding.json")["eth_locator"])
    taker_pkh = bytes.fromhex(local["taker_pkh_hex"])
    maker_pkh = bytes.fromhex(env["maker_pkh_hex"])
    rpc, eth_leg = _eth_leg(
        args,
        claim_to=env["eth_maker_claim_addr"],
        refund_to=local["eth_taker_refund_addr"],
        eth_timeout=int(terms.eth_timeout_unix_s),
    )
    rxd_leg = _radiant_leg(args, taker_pkh=taker_pkh, maker_pkh=maker_pkh, fee_source=_NoFeeSource())
    # The persisted state, not a fixed one: the merge keeps the rebuild's state, and §3.6 accepts
    # different cases from BTC_LOCKED, BOTH_LOCKED and PARAMS_MISMATCH (#850 PR 7b review).
    record = SwapRecord(state=SwapState.NEGOTIATED, terms=terms).with_counter_lock(loc).with_state(persisted.state)
    coord = _coordinator(
        args, terms=terms, eth_leg=eth_leg, rxd_leg=rxd_leg, keys_out=args.local_out, record=record, phase="abandon"
    )
    try:
        confirm(
            f"abandon_counter_leg: end this {coord.record.state.value} record ABORTED on {case.value} for "
            f"{loc.contract_address}. Nothing is sent; the record stops being followed",
            auto_yes=args.yes,
        )
        try:
            rec = await coord.abandon_counter_leg(
                confirm_contract=args.confirm_contract, reason_code=case, note=args.abandon_note
            )
        except AbandonNotAccepted as exc:
            nxt = f"\n  NEXT: {exc.next_step}" if exc.next_step else ""
            raise SystemExit(f"REFUSED: {exc}{nxt}") from None
        except (ValidationError, NetworkError) as exc:
            raise SystemExit(f"REFUSED: {exc}") from None
        print(
            f"  -> {rec.state.value} ({rec.abort_reason.value}, {rec.abandon_case.value}); the read at block "
            f"{rec.counter_disposition.block_number} is on the record, and the note is at {sink.abort_note_path} "
            f"(sha256 {rec.abort_note_sha256}). The HTLC's address stays on the record."
        )
    finally:
        await rpc.close()


async def taker_phase_refund(args: argparse.Namespace) -> None:
    """TAKER recovery — the taker's half of the mutual unwind (``--phase refund``).

    Drives ``SwapCoordinator.mutual_refund()`` on a TAKER-role coordinator, which on an ETH counter
    leg refunds the ETH HTLC to the TAKER and nothing else (#850). The RXD covenant's CSV refund pays
    the MAKER and is the maker's to send (its ``--phase refund``); this phase does not send it,
    because if the maker claimed the ETH HTLC before its timeout the taker can still claim the
    covenant with the revealed p (``--phase claim``), and a covenant refund sent from here would take
    that away. The Radiant leg is built with ``_NoFeeSource``, so this phase cannot broadcast a
    covenant spend by any route, and no ``--fee-*`` is needed.

    Since #850 PR 6 the coordinator records our refund before sending it and follows it, and the
    record goes to MUTUAL_REFUND once the chain shows the HTLC refunded at the finalized block. This
    phase polls for that like ``--phase abort`` (``--abort-poll-timeout-s``), and a refund recorded
    by either phase is followed rather than sent again.

    Before anything else it reads the HTLC's disposition and refuses when a claim is proven
    (``_refuse_if_the_counter_leg_was_claimed``). The covenant is read next so the record pins its
    outpoint: at ``--covenant-outpoint``, else at the outpoint in this host's record, which are still
    found when the listing fails; with neither, a failed listing ends the phase with nothing sent.
    The ETH timeout is checked before anything broadcasts. ``--phase abort`` does the same
    counter-leg refund without reading the covenant, for when the maker never locked it or the
    Radiant node cannot answer.
    """
    io_dir = _io_dir(args)
    local = _load_local_secret(args)
    env = _read_public(io_dir, "envelope.json")
    terms = NegotiatedTerms.from_dict(env["terms"])
    _refuse_by_persisted_state(args, terms, phase="refund")  # before any chain read
    loc = EthHtlcLocator.from_dict(_read_public(io_dir, "taker_funding.json")["eth_locator"])
    taker_pkh = bytes.fromhex(local["taker_pkh_hex"])
    maker_pkh = bytes.fromhex(env["maker_pkh_hex"])
    cov = _rederive_covenant(args, terms=terms, taker_pkh=taker_pkh, maker_pkh=maker_pkh)

    rpc, eth_leg = _eth_leg(
        args,
        claim_to=env["eth_maker_claim_addr"],
        refund_to=local["eth_taker_refund_addr"],
        eth_timeout=int(terms.eth_timeout_unix_s),
    )
    # DELIBERATELY NOT the operator's --fee-* source, as in --phase abort: a leg that cannot
    # dispense a fee input cannot broadcast a covenant spend by any route (#850).
    rxd_leg = _radiant_leg(args, taker_pkh=taker_pkh, maker_pkh=maker_pkh, fee_source=_NoFeeSource())

    try:
        # FIRST, before the covenant read and the timeout check: a claim changes what the taker
        # should do next, and must not wait behind a refusal that says "nothing is recoverable yet".
        await _refuse_if_the_counter_leg_was_claimed(args, eth_leg, loc, terms)
        pin = await recovery_covenant_outpoint(
            _record_sink(args.local_out, terms.hashlock),
            getattr(args, "covenant_outpoint", ""),
            rxd_leg=rxd_leg,
            covenant_spk=cov.funded_spk,
            expected_photons=terms.radiant_amount,
        )
        try:
            outpoint, value, confs = await _covenant_state(
                rxd_leg, cov=cov, expected_photons=terms.radiant_amount, pin_outpoint=pin
            )
        except Exception as exc:
            raise SystemExit(
                "REFUSING to build a BOTH_LOCKED record for a covenant that cannot be verified: it is "
                f"not readable at the agreed SPK/amount ({str(exc)[:160]}). Either the maker never funded "
                "it, it has been spent, or this Radiant node cannot answer right now — this phase cannot tell those apart and "
                "will not guess. Use --phase abort to recover YOUR OWN ETH leg; it needs no Radiant read."
            ) from None
        print(
            f"  maker's covenant: funded at {outpoint} ({value} photons), {confs} conf(s)"
            f"{unlisted_covenant_note(outpoint)} — it CSV-refunds "
            f"to the MAKER at {terms.t_rxd.value} confirmations. That is the maker's to send, not this phase's."
        )
        now_ts = int(await rpc.latest_block_timestamp_min())
        if now_ts < int(loc.timeout):
            raise SystemExit(
                f"the ETH HTLC has NOT timed out: it matures at unix {int(loc.timeout)}, the chain is at "
                f"{now_ts} ({int(loc.timeout) - now_ts}s to go). Nothing is recoverable on the ETH leg yet."
            )

        # Pin the outpoint we just verified. The covenant SPK is a pure function of public terms, so
        # anyone may pay it; pinning what we read is what stops a re-discovery choosing differently.
        record = (
            SwapRecord(state=SwapState.NEGOTIATED, terms=terms)
            .with_counter_lock(loc)
            .with_radiant_lock(str(outpoint), cov.funded_spk.hex())
            .with_state(SwapState.BOTH_LOCKED)
        )
        coord = _coordinator(
            args, terms=terms, eth_leg=eth_leg, rxd_leg=rxd_leg, keys_out=args.local_out, record=record, phase="refund"
        )
        if coord.record.counter_refund_tx_hash is None:
            confirm(
                "mutual_refund: refund the taker's ETH HTLC to the taker (the covenant is NOT touched)",
                auto_yes=args.yes,
            )
        else:
            print(f"  our ETH refund is already recorded ({coord.record.counter_refund_tx_hash}); following it.")
        step = _refund_step(args, coord, lambda resend: coord.mutual_refund(resend_reverted_refund=resend))
        rec = await _poll_taker_refund_to_terminal(args, coord, step, phase="refund")
        if rec.state is SwapState.SECRET_REVEALED:
            raise SystemExit(
                "the record is secret_revealed: the maker's CLAIM of the ETH HTLC verified at the finalized block, "
                "so p is public. Run --phase claim to claim the RXD covenant before its CSV refund to the maker opens."
            )
        evidence = rec.counter_disposition
        if evidence is None:
            # A leg that reads no disposition (one written before 0.27): the refund was sent and the
            # record stays both_locked, as #851 shipped it.
            print(
                "  -> ETH refund sent to the taker; the record stays both_locked because the covenant is "
                "still the maker's to refund. Check the refund on-chain; once it has landed the maker can no "
                "longer claim the ETH (the contract refuses a claim at or after its timeout)."
            )
        else:
            print(
                f"  -> {rec.state.value}; the ETH HTLC is REFUNDED at the finalized block (evidence: tx "
                f"{evidence.tx_hash or '(proven by the expiry anchor)'} at block {evidence.block_number}). Your "
                "half of the unwind is done; the covenant is the maker's to refund."
            )
    finally:
        await rpc.close()


async def maker_phase_refund(args: argparse.Namespace) -> None:
    """MAKER recovery — the maker's half of the mutual unwind (``--phase refund``).

    Drives ``SwapCoordinator.maybe_refund_asset_on_maker_stall()`` (BOTH_LOCKED -> MAKER_STALLS ->
    ASSET_REFUNDED_TAKER_ACTS). It refunds the ASSET ONLY because the counter leg is the taker's to
    refund — the maker holds no ETH refund path here — not because an asset-only refund is a general
    recovery; run by a TAKER it is a self-stranding trap, which is why the coordinator's P3 role
    guard refuses it for a TAKER-role coordinator.

    ``maker_has_claimed_btc`` is read from the exchange directory: once the maker has published its
    ETH claim it has already been paid, and refunding the asset as well would take BOTH legs. The
    coordinator's trigger then returns False and nothing is broadcast.
    """
    io_dir = _io_dir(args)
    local = _load_local_secret(args)
    env = _read_public(io_dir, "envelope.json")
    terms = NegotiatedTerms.from_dict(env["terms"])
    _refuse_by_persisted_state(args, terms, phase="refund")  # before any chain read
    if not (io_dir / "taker_funding.json").exists():
        raise SystemExit(
            "no taker_funding.json in the exchange directory: the taker never published a funded ETH "
            "HTLC, so there is no mutual unwind and no BOTH_LOCKED record to drive. Use --phase abort "
            "(the covenant CSV refund) to recover the asset you locked."
        )
    loc = _maker_view(EthHtlcLocator.from_dict(_read_public(io_dir, "taker_funding.json")["eth_locator"]))
    maker_pkh = bytes.fromhex(local["maker_pkh_hex"])
    taker_pkh = bytes.fromhex(local["taker_pkh_hex"])
    cov = _rederive_covenant(args, terms=terms, taker_pkh=taker_pkh, maker_pkh=maker_pkh)
    fee_source = _require_fee_source(args, what="the maker's asset refund (--phase refund)")
    # The maker has been paid once its ETH claim is published; the coordinator must not then refund
    # the asset as well. Read from the exchange file the maker itself writes in --phase lock-claim.
    maker_has_claimed = (io_dir / "maker_claim.json").exists()

    rpc, eth_leg = _eth_leg(
        args,
        claim_to=local["eth_maker_claim_addr"],
        refund_to=local["eth_taker_refund_addr"],
        eth_timeout=int(terms.eth_timeout_unix_s),
    )
    rxd_leg = _radiant_leg(args, taker_pkh=taker_pkh, maker_pkh=maker_pkh, fee_source=fee_source)

    try:
        now_rxd = await _rxd_height(args)
        record = (
            SwapRecord(state=SwapState.NEGOTIATED, terms=terms).with_counter_lock(loc).with_state(SwapState.BOTH_LOCKED)
        )
        record = await with_checked_covenant_outpoint(
            record, getattr(args, "covenant_outpoint", ""), rxd_leg=rxd_leg, covenant_spk=cov.funded_spk
        )
        coord = _coordinator(
            args, terms=terms, eth_leg=eth_leg, rxd_leg=rxd_leg, keys_out=args.local_out, record=record, phase="refund"
        )
        asset_locked_at = await resolve_asset_locked_at_height(
            rxd_leg,
            covenant_spk=cov.funded_spk,
            expected_photons=terms.radiant_amount,
            explicit=args.asset_locked_at_height,
            now_rxd_height=now_rxd,
            pin_outpoint=coord.record.radiant_covenant_outpoint,
        )
        if maker_has_claimed:
            print(
                "  maker_claim.json is present: the maker has already claimed the ETH, so the coordinator's "
                "trigger will decline. Refunding the asset as well would take BOTH legs (the FSM's "
                "ASSET_VULNERABLE -> ONE_SIDED_LOSS_TAKER edge), which no coordinator method drives and this "
                "harness does not either."
            )
        confirm(
            "maybe_refund_asset_on_maker_stall: CSV-refund the RXD covenant to the maker (asset only)",
            auto_yes=args.yes,
        )
        rec = await coord.maybe_refund_asset_on_maker_stall(
            now_block_height=int(now_rxd),
            asset_locked_at_height=int(asset_locked_at),
            maker_has_claimed_btc=maker_has_claimed,
        )
        if rec.state is SwapState.BOTH_LOCKED:
            raise SystemExit(
                "the coordinator declined to refund and NOTHING was broadcast: either the maker has already "
                f"claimed the counter leg, or the t_rxd - N stall window has not opened yet (tip {now_rxd}, "
                f"covenant locked at {asset_locked_at}, t_rxd {terms.t_rxd.value}). The record is unchanged."
            )
        if rec.state is not SwapState.ASSET_REFUNDED_TAKER_ACTS:
            raise SystemExit(f"maybe_refund_asset_on_maker_stall landed in {rec.state.value}")
        print(f"  -> {rec.state.value}; the covenant is refunded to the maker. The taker refunds its own ETH.")
    finally:
        await rpc.close()


async def maker_phase_abort(args: argparse.Namespace) -> None:
    """MAKER recovery — unlock the asset and walk, when the maker never revealed p (``--phase abort``).

    Drives ``SwapCoordinator.maker_refund_covenant()`` (#850 PR 11): it pins the covenant, sends its CSV
    refund and records the txid; once that refund reads buried, a later run ends the record at ABORTED
    (``covenant_refunded``). Two cases reach it. The taker never funded (NEGOTIATED): the maker funds
    the covenant right after publishing the envelope, so a taker that never funds leaves the maker
    with a locked asset. Or the maker's own revalidation failed (PARAMS_MISMATCH): it never reached
    BOTH_LOCKED, never revealed p, and ``--phase refund`` (BOTH_LOCKED only) cannot end that record.

    Otherwise it refuses once the taker HAS published a funded counter leg: that is the mutual unwind,
    and it belongs in ``--phase refund`` where the coordinator's trigger and role guard apply. It
    refuses as well when this host's record holds a counter-leg locator (the taker did fund, whatever
    the exchange directory holds now) or says this maker claimed the counter leg.

    ``--covenant-outpoint`` is read from the chain and recorded before the refund, so the refund does
    not need the covenant's listing (``maker_abort_named_covenant``).
    """
    io_dir = _io_dir(args)
    local = _load_local_secret(args)
    env = _read_public(io_dir, "envelope.json")
    terms = NegotiatedTerms.from_dict(env["terms"])
    _refuse_by_persisted_state(args, terms, phase="abort")  # before any chain read
    state = maker_abort_rebuild_state(_record_sink(args.local_out, terms.hashlock).load_record())
    if state is None:
        return
    record = _merged_record(args, SwapRecord(state=state, terms=terms), keys_out=args.local_out, phase="abort")
    mismatch = record.state is SwapState.PARAMS_MISMATCH
    if (io_dir / "taker_funding.json").exists() and not mismatch:
        raise SystemExit(
            "taker_funding.json is present: the taker DID fund a counter leg, so this is the mutual "
            "unwind, not an abort. Use --phase refund — it drives the coordinator's own maker-side "
            "primitive, with its stall trigger, its maturity pre-check and its P3 role guard."
        )
    maker_pkh = bytes.fromhex(local["maker_pkh_hex"])
    taker_pkh = bytes.fromhex(local["taker_pkh_hex"])
    cov = _rederive_covenant(args, terms=terms, taker_pkh=taker_pkh, maker_pkh=maker_pkh)
    if cov.funded_spk.hex() != env["covenant_spk_hex"]:
        raise SystemExit(
            "the covenant re-derived from the envelope's terms does not match the envelope's advertised "
            "SPK — refusing to spend a covenant these terms do not describe."
        )
    fee_source = _require_fee_source(args, what="the maker's asset abort (--phase abort)")
    rxd_leg = _radiant_leg(args, taker_pkh=taker_pkh, maker_pkh=maker_pkh, fee_source=fee_source)
    refuse_maker_abort_with_a_counter_leg(record, path=_record_sink(args.local_out, terms.hashlock).found_at)
    pinned = await maker_abort_named_covenant(
        record, getattr(args, "covenant_outpoint", ""), rxd_leg=rxd_leg, covenant_spk=cov.funded_spk
    )
    # The coordinator needs a counter leg; nothing here calls it.
    rpc, eth_leg = _eth_leg(
        args,
        claim_to=local["eth_maker_claim_addr"],
        refund_to=local["eth_taker_refund_addr"],
        eth_timeout=int(terms.eth_timeout_unix_s),
    )
    try:
        confirm(MAKER_ABORT_CONFIRM, auto_yes=args.yes)
        if pinned is not record:
            await persist_maker_abort_covenant(_record_sink(args.local_out, terms.hashlock), pinned)
        coord = _coordinator(
            args, terms=terms, eth_leg=eth_leg, rxd_leg=rxd_leg, keys_out=args.local_out, record=pinned, phase="abort"
        )
        # The leg's own P3 maturity self-check refuses before t_rxd with an exact "needs N, has M" a
        # block-based poller retries on, so there is nothing to pre-check here.
        await drive_maker_abort(coord)
    finally:
        await rpc.close()


# ---------------------------------------------------------------------------
# Coordinator + local-secret + chain helpers
# ---------------------------------------------------------------------------


def _coordinator(args, *, terms, eth_leg, rxd_leg, keys_out, record=None, phase=None):
    """Build the REAL SwapCoordinator — the SAME object graph as eth_swap_run.py / the e2e, only
    each process constructs its own side. Durable seen-store by default.

    A phase that passes the ``record`` it rebuilt from the exchange files gets that record MERGED
    with the one this host persisted (``merge_with_persisted_record``, #850 PR R): the persisted
    fields are kept, the rebuild only fills what the record lacks, and a disagreement on the swap
    or contract identity refuses. ``record=None`` (the taker's fund) starts a fresh NEGOTIATED
    record, once ``prior_fund_record`` has refused any record a fresh one would overwrite (the
    coordinator refuses that write as well).

    The coordinator is ROLE-tagged (security review): this is a genuine two-party deployment, so the
    P3 role guard must be armed — without it a taker who mistakenly runs the maker-only
    ``maybe_refund_asset_on_maker_stall`` self-strands (its CSV refund pays the maker). The BTC sibling
    already threads this; the ETH one previously left ``role`` unset (guard disabled)."""
    if record is None:
        record = SwapRecord(state=SwapState.NEGOTIATED, terms=terms)
    else:
        if phase is None:
            raise ValueError("_coordinator: a phase that passes a rebuilt record must name itself (phase=)")
        record = _merged_record(args, record, keys_out=keys_out, phase=phase)
    role = SwapRole.MAKER if args.role == "maker" else SwapRole.TAKER
    return SwapCoordinator(
        record=record,
        counter_leg=eth_leg,
        radiant_leg=rxd_leg,
        indexer=None,  # plain RXD has no genesis ref → no ref-authenticity indexer needed
        seen_store=DurableSeenStore(str(Path(keys_out).expanduser()) + ".seen.sqlite"),
        persist=_record_sink(keys_out, terms.hashlock),
        config=CoordinatorConfig(
            margin_policy=_margin_policy(args),
            accept_estimated_eth_margins=True,
            role=role,
            # NO fund_lock, deliberately. `FileFundLock` is `flock` — advisory and HOST-LOCAL —
            # and this runner exists to split a swap across two operators on two hosts. Two hosts
            # get two independent lock files, so it would provide zero exclusion in exactly the
            # deployment it appears to protect: a guard that is not one. Without it the coordinator
            # REFUSES to resume an interrupted fund here, which is the honest outcome — cross-host
            # resume is unshipped. Fresh funding is unaffected: its exclusion comes from the atomic
            # `reserve(H)`, which is durable and stronger. Same-host resume is refused too; that is
            # a deliberate over-restriction rather than a lock that lies about its scope.
        ),
        # The ETH deadline is absolute: on a value-bearing Radiant leg the coordinator judges its
        # ordering against t_rxd from the clock when it is built (inert on this regtest-pinned leg).
        now_unix_s=int(time.time()),
    )


def _record_sink(keys_out, hashlock: bytes, *, new_swap: bool = False):
    """This swap's record beside the run's local state, keyed by H (#504); see ``two_host_record_sink``."""
    return two_host_record_sink(keys_out, hashlock, new_swap=new_swap)


def _refuse_by_persisted_state(args, terms, *, phase: str) -> None:
    """``PHASE_STATE_RULES`` at the top of a phase, before any chain read, maturity or timeout check."""
    refuse_by_persisted_state(_record_sink(args.local_out, terms.hashlock), terms=terms, role=args.role, phase=phase)


def _merged_record(args, rebuilt: SwapRecord, *, keys_out, phase: str) -> SwapRecord:
    """The persisted record merged with what this phase rebuilt (see ``_coordinator``). ``phase``
    selects the row of ``PHASE_STATE_RULES`` the persisted state is checked against."""
    return merge_with_persisted_record(
        _record_sink(keys_out, rebuilt.terms.hashlock),
        rebuilt,
        source=f"what this phase rebuilt from the exchange files in {args.io}",
        role=args.role,
        phase=phase,
    )


def _maker_view(loc: EthHtlcLocator) -> EthHtlcLocator:
    """The taker's published locator as a MAKER records it: without the deploy transaction hash.

    The hash is the taker's word, and nothing in the contract binds it; ``claim_status`` would start
    its log scan at that transaction's block, so a later transaction named here could hide a real
    claim from the scan. The maker's own verification cannot know the deploy either
    (``EthLeg.expected_locator``), so the maker's record carries ``UNKNOWN_DEPLOY_TX_HASH``, which a
    log scan refuses (the transaction does not exist) rather than trusts."""
    return dataclasses.replace(loc, deploy_tx_hash=UNKNOWN_DEPLOY_TX_HASH)


def _io_dir(args) -> Path:
    d = Path(args.io).expanduser()
    d.mkdir(parents=True, exist_ok=True)
    return d


def _persist_local_secret(args, doc: dict) -> None:
    """Write the role's PRIVATE state mode-600 LOCALLY. This file holds the WIF (+ p for the maker)
    and MUST NEVER be copied to the other host — it is not part of the exchange channel."""
    path = Path(args.local_out).expanduser()
    if path.exists():
        raise SystemExit(f"local secret file already exists: {path} — move it or pass a fresh --local-out")
    doc = {"created_unix": int(time.time()), **doc}
    atomic_write_mode_600(path, json.dumps(doc, indent=2))
    print(f"  local private state -> {path} (mode 600; NEVER copy to the other host)")


def _load_local_secret(args) -> dict:
    path = Path(args.local_out).expanduser()
    if not path.exists():
        raise SystemExit(f"local secret file not found: {path} — run the role's intro/envelope phase first")
    return json.loads(path.read_text())


def _update_local_secret(args, extra: dict) -> None:
    path = Path(args.local_out).expanduser()
    doc = json.loads(path.read_text())
    doc.update(extra)
    path.write_text(json.dumps(doc, indent=2))


async def _rxd_height(args) -> int:
    client = ElectrumXClient(urls=[args.rxd_electrumx_url], allow_insecure=args.rxd_electrumx_insecure)
    try:
        return int(await client.get_tip_height())
    finally:
        await client.close()


# ---------------------------------------------------------------------------
# Self-check (NO chain) — the validatable deliverable of this PREP commit
# ---------------------------------------------------------------------------


def run_self_check() -> None:
    """Offline round-trip of the security-critical seam: the maker assembles + serialises the
    envelope; the taker reads it back, re-derives the covenant, and runs the INDEPENDENT margin
    check — and we ASSERT the preimage p never appears in any serialised artifact. No chain."""
    print("=== two-host swap PREP self-check (NO chain) ===")
    p_secret = SecretBytes(os.urandom(32))
    p_hex = p_secret.unsafe_raw_bytes().hex()
    h = hashlib.sha256(p_secret.unsafe_raw_bytes()).digest()

    taker_rxd = PrivateKey(os.urandom(32))
    maker_rxd = PrivateKey(os.urandom(32))
    taker_pkh = bytes(Hex20(taker_rxd.public_key().hash160()))
    maker_pkh = bytes(Hex20(maker_rxd.public_key().hash160()))
    eth_timeout = int(time.time()) + 86_400

    # --- MAKER side: assemble terms + covenant, serialise the envelope. ---
    terms, cov = _terms_from_public(
        hashlock=h,
        rxd_photons=1000,
        eth_amount_wei=10**14,
        # 120: the counter leg is DERIVED from this in wall clock with an elapsed
        # reserve, and 60 no longer yields a positive t_btc. The argparse default was
        # raised and this hardcoded twin was not — same file, one place and not the other.
        t_rxd_blocks=120,
        margin_blocks=36,
        eth_timeout_unix_s=eth_timeout,
        taker_pkh=taker_pkh,
        maker_pkh=maker_pkh,
    )
    envelope = {
        "schema": "eth_rxd_two_host_envelope_v1",
        "terms": terms.to_dict(),
        "maker_pkh_hex": maker_pkh.hex(),
        "eth_maker_claim_addr": "0x" + "11" * 20,
        "eth_taker_refund_addr": "0x" + "22" * 20,
        "eth_chain_id": _SEPOLIA_CHAIN_ID,
        "rxd_network": "bcrt",
        "covenant_spk_hex": cov.funded_spk.hex(),
    }
    # The serialiser guard must accept this (it is public) and the bytes must NOT contain p.
    _assert_public_only(envelope, what="envelope.json")
    envelope_json = json.dumps(envelope, indent=2)
    assert p_hex not in envelope_json, "FAIL: preimage p leaked into the envelope JSON"
    assert "preimage" not in envelope_json.lower(), "FAIL: 'preimage' appears in the envelope JSON"
    assert maker_rxd.wif() not in envelope_json, "FAIL: maker WIF leaked into the envelope"
    assert taker_rxd.wif() not in envelope_json, "FAIL: taker WIF leaked into the envelope"
    print("  [ok] envelope serialises H only — no p, no WIF (asserted by string scan + the key guard)")

    # The guard must REJECT a doc that tries to smuggle p.
    try:
        _assert_public_only({"terms": {"preimage_p_hex": p_hex}}, what="evil.json")
        raise AssertionError("FAIL: the public-only guard did not reject a smuggled preimage")
    except SystemExit:
        print("  [ok] the serialiser guard REJECTS a doc carrying a preimage/secret key")

    # --- TAKER side: read the envelope back, re-derive, run the independent margin check. ---
    env2 = json.loads(envelope_json)
    terms2 = NegotiatedTerms.from_dict(env2["terms"])
    assert terms2.hashlock == h, "FAIL: H did not round-trip"
    assert terms2.to_dict().get("hashlock") == h.hex()
    # Re-derive the covenant from public terms; it MUST equal the maker's advertised SPK.
    _t3, cov2 = _terms_from_public(
        hashlock=terms2.hashlock,
        rxd_photons=terms2.radiant_amount,
        eth_amount_wei=terms2.value_amount,
        t_rxd_blocks=terms2.t_rxd.value,
        margin_blocks=36,
        eth_timeout_unix_s=int(terms2.eth_timeout_unix_s),
        taker_pkh=taker_pkh,
        maker_pkh=maker_pkh,
    )
    assert cov2.funded_spk.hex() == env2["covenant_spk_hex"], "FAIL: taker re-derived a different covenant SPK"
    print("  [ok] taker re-derives the SAME covenant SPK from the envelope's public terms")

    # The independent margin check passes for honest terms (t_rxd 120 - t_btc 18 = 102 >= margin 36)...
    policy = MarginPolicy(
        margin=bt.Timelock(36, bt.TimeUnit.BLOCKS),
        block_interval_s=600.0,
        is_measured=False,
        rxd_block_interval_s=300.0,
        eth_finalization_window_s=768,
        cross_clock_margin=CrossClockMargin(
            eth_reorg_finality_s=768, rxd_claim_burial_s=1800, rxd_confirm_slack_s=600, rounding_slack_s=300
        ),
        max_covenant_confirm_wait_s=600,
        accept_flat_burial=True,
    )
    assert_timelock_margin(terms2.t_btc, terms2.t_rxd, policy)
    print("  [ok] taker's INDEPENDENT timelock-margin check passes for honest terms")

    # ...and REFUSES a hostile too-tight envelope (t_rxd - t_btc < margin).
    #
    # The pair is the other way round since #482. Written as t_btc=61/t_rxd=60 it no longer even
    # CONSTRUCTS — the ordering guard rejects it first — so `assert_timelock_margin` never runs and
    # this check would pass on an exception raised by the wrong thing entirely.
    hostile = NegotiatedTerms(
        hashlock=h,
        btc_sats=1000,
        radiant_amount=1000,
        t_btc=bt.Timelock(60, bt.TimeUnit.BLOCKS),
        t_rxd=bt.Timelock(61, bt.TimeUnit.BLOCKS),  # only 1 block over t_btc — far below margin 36
        asset_variant="rxd",
        genesis_ref=b"",
        taker_dest_hash=cov.expected_taker_hash,
        maker_dest_hash=cov.expected_maker_hash,
        btc_claim_pubkey_xonly=b"\x00" * 32,
        btc_refund_pubkey_xonly=b"\x00" * 32,
        counter_chain="eth",
        value_amount=10**14,
        eth_timeout_unix_s=eth_timeout,
    )
    try:
        assert_timelock_margin(hostile.t_btc, hostile.t_rxd, policy)
        raise AssertionError("FAIL: the margin check accepted a hostile too-tight envelope")
    except Exception as exc:
        if isinstance(exc, AssertionError):
            raise
        print("  [ok] taker REFUSES a hostile too-tight envelope (independent margin check rejects it)")

    print(
        "\n  SELF-CHECK PASSED: envelope carries H only; p never serialised; taker independently "
        "re-derives the covenant + verifies the margin and rejects a hostile envelope. NO chain touched."
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Two-host ETH↔RXD swap dry-run PREP harness (Sepolia/anvil ↔ RXD-regtest)")
    ap.add_argument(
        "--self-check", action="store_true", help="run the offline envelope round-trip self-check (NO chain) and exit"
    )
    ap.add_argument("--role", choices=["maker", "taker"])
    ap.add_argument(
        "--phase",
        # DERIVED from _DISPATCH, never hand-kept: a phase that is dispatchable but not in this
        # list is unreachable, and one in this list but not dispatchable is an error message
        # pretending to be a feature. Resolved at call time, so the order of definition is fine.
        choices=_all_phases(),
        help=(
            "taker: intro|fund|claim ; maker: envelope|lock-claim. RECOVERY, both roles: "
            "'abort' recovers ONLY the leg you locked, unilaterally, as soon as its own timelock "
            "matures (taker: SwapCoordinator.taker_refund_btc on the ETH HTLC; maker: the covenant "
            "CSV refund). 'refund' is each side's half of the mutual unwind once BOTH legs are locked "
            "(taker: SwapCoordinator.mutual_refund, the ETH HTLC only, #850; maker: "
            "SwapCoordinator.maybe_refund_asset_on_maker_stall, the asset half). 'abort' is "
            "available EARLIER than 'refund' and is what a stalled operator reaches for first. "
            "'abandon' (taker) ends the record on a counter-leg case with no automatic end "
            "(SwapCoordinator.abandon_counter_leg); it sends nothing."
        ),
    )
    ap.add_argument("--io", default="./swapdir", help="directory holding the out-of-band exchange files")
    ap.add_argument("--local-out", default="", help="this role's LOCAL mode-600 private-state file (never exchanged)")
    ap.add_argument("--yes", action="store_true", help="auto-confirm broadcasts (unattended only)")
    ap.add_argument(
        "--audit-cleared", action="store_true", help="pre-audit opt-in required only to name Sepolia (a free testnet)"
    )
    # ETH
    ap.add_argument("--eth-rpc-url", default="")
    add_eth_key_arguments(ap)
    ap.add_argument("--eth-chain-id", type=int, default=_SEPOLIA_CHAIN_ID)
    ap.add_argument(
        "--eth-network", default="sepolia", help="ETH network tag (anvil|sepolia); auto-anvil when chain-id 31337"
    )
    ap.add_argument("--eth-amount-wei", type=int, default=10**14)  # 0.0001 ETH dust
    ap.add_argument("--eth-maker-addr", default="", help="maker's ETH address (receives ETH on claim)")
    ap.add_argument("--eth-taker-addr", default="", help="taker's ETH address (receives ETH on refund)")
    ap.add_argument("--eth-artifact", default=str(_DEFAULT_ARTIFACT))
    ap.add_argument("--eth-timeout-s", type=int, default=86_400)
    # RXD (regtest only)
    ap.add_argument(
        "--rxd-network", default="bcrt", help="Radiant network HRP (regtest only: must be in AUDIT_CLEARED_NETWORKS)"
    )
    ap.add_argument("--rxd-electrumx-url", default="", help="regtest Radiant ElectrumX/Fulcrum ws/wss URL")
    ap.add_argument("--rxd-electrumx-insecure", action="store_true")
    ap.add_argument("--rxd-photons", type=int, default=100_000)
    # 120, not 60: the shared wall-clock derivation (#567) needs t_rxd * 300 s to cover the
    # 36-block margin * 600 s AND leave a counter leg, so the old 60 — valid under the
    # superseded `t_rxd - margin - 4` — now exits at startup. Changing the formula and
    # leaving the inputs that feed it is how the fix broke its own runner.
    ap.add_argument("--t-rxd-blocks", type=int, default=120)
    ap.add_argument(
        "--asset-locked-at-height",
        type=int,
        default=0,
        help="RXD height the covenant was funded at (the reorg gate's anchor). OMIT IT (0) and it is read off the chain from the covenant's own funding output — that is the honest value and the intended default. A pinned value is a rehearsal override; 0 no longer means 'height zero', which made the gate read SQUEEZED at any realistic tip.",
    )
    ap.add_argument(
        "--covenant-outpoint",
        default="",
        help="(claim, refund, abort) the covenant's funding outpoint TXID:VOUT, read from the chain before use. "
        "Without it the outpoint in this host's record is used, if it has one. A taker's abort only prints what "
        "it reads; a maker's abort records it and refunds at it.",
    )
    # the operator's OWN regtest fee UTXO (party-local; WIF never serialised into an exchange file)
    ap.add_argument("--fee-txid", default="")
    ap.add_argument("--fee-vout", type=int, default=0)
    ap.add_argument("--fee-value", type=int, default=0)
    ap.add_argument("--fee-spk-hex", default="")
    ap.add_argument("--fee-wif", default="")
    # margin / cross-clock
    ap.add_argument("--margin-blocks", type=int, default=36)
    ap.add_argument(
        "--taker-min-rxd-confs",
        type=int,
        default=1,
        help="(taker) min confirmations the maker's RXD covenant funding must have before we lock ETH "
        "(default 1 = MINED-only, fine for regtest). REAL VALUE must set this DEEP: a shallow/mempool RXD "
        "funding is reorgable/replaceable, and a maker who double-spends it after we lock strands our ETH.",
    )
    ap.add_argument("--btc-block-interval-s", type=float, default=600.0)
    ap.add_argument("--rxd-block-interval-s", type=float, default=300.0)
    ap.add_argument(
        "--rxd-block-interval-fast-s",
        type=float,
        default=None,
        help=(
            "The MEASURED p10 Radiant inter-block, in seconds. Every reserve DIVIDES by this, so "
            "leaving it unset sizes them against the NOMINAL interval instead — measured 8.3x "
            "looser at the shipped defaults (300s vs the 36s p10 of 2026-08-26). This harness "
            "cannot move real value, so it is not required; but a run that omits it exercises "
            "timing production would never accept, and says so at startup."
        ),
    )
    ap.add_argument("--eth-finalization-window-s", type=int, default=None)
    ap.add_argument(
        "--eth-finality-stall-tolerance-s",
        type=int,
        default=0,
        help="ADDITIONAL cross-clock budget for an ETH FINALITY STALL — the checkpoint freezing "
        "while blocks keep coming (Sepolia 2026-06-01 ~20 min; the May-2023 MAINNET incident ~1 h; "
        "an inactivity leak is unbounded). The taker waits for FINALITY before claiming RXD, so "
        "the RXD refund must not open until it has had a stall-tolerant window. 0 is the "
        "regtest/anvil default; a real-value parameterisation needs >= 3600. THIS SCRIPT DOES NOT "
        "ENFORCE THAT — it prints a loud warning below 3600 and continues, because regtest runs "
        "legitimately use 0 and refusing them would be a guard refusing valid work. The help text "
        "used to say '>= 3600, which is what eth_swap_run.py enforces', pointing at a DIFFERENT "
        "program's guard as though it protected this one; that guard is in eth_swap_run.py's "
        "MEASURED branch and this script never takes it.",
    )
    ap.add_argument("--rxd-claim-burial-s", type=int, default=1800)
    ap.add_argument("--rxd-confirm-slack-s", type=int, default=600)
    ap.add_argument("--rounding-slack-s", type=int, default=300)
    ap.add_argument("--max-covenant-confirm-wait-s", type=int, default=600)
    # ops
    ap.add_argument("--poll-interval-s", type=float, default=10.0)
    ap.add_argument(
        "--resend-reverted-refund",
        action="store_true",
        help="--phase abort / refund (taker): send one more ETH refund after our recorded one was mined and reverted "
        "(the phase stops and asks first; never while the payout itself reverts)",
    )
    ap.add_argument(
        "--abort-poll-timeout-s",
        type=float,
        default=7200.0,
        help="--phase abort / refund (taker): how long to follow our ETH refund until the HTLC reads REFUNDED at "
        "the finalized block (0: one pass). Re-running the phase resumes from the record.",
    )
    ap.add_argument("--resume-deadline-s", type=float, default=3600.0)
    ap.add_argument("--confirm-contract", default="", help="--phase abandon: the ETH HTLC's address, typed again")
    ap.add_argument(
        "--abandon-case",
        default="",
        choices=["", *(c.value for c in AbandonCase)],
        help="--phase abandon: the case the chain shows (design §3.6); a mismatch refuses",
    )
    ap.add_argument("--abandon-note", default="", help="--phase abandon: why (kept in a file beside the record)")
    args = ap.parse_args()
    resolve_eth_key_file(args)
    # Resolve the ETH finalization window from the chain registry when not pinned (vetted per-chain).
    if args.eth_finalization_window_s is None:
        from pyrxd.eth_wallet.chains import evm_chain_by_id
        from pyrxd.gravity.swap_coordinator import _MIN_ETH_FINALIZATION_WINDOW_S

        try:
            args.eth_finalization_window_s = evm_chain_by_id(args.eth_chain_id).finalization_window_s
        except ValidationError:
            args.eth_finalization_window_s = _MIN_ETH_FINALIZATION_WINDOW_S
    # Default the per-role local secret file next to the io dir if unset.
    if not args.local_out and args.role:
        args.local_out = str(Path(args.io).expanduser() / f".{args.role}_local_secret.json")
    return args


_DISPATCH = {
    ("taker", "intro"): taker_phase_intro,
    ("taker", "fund"): taker_phase_fund,
    ("taker", "claim"): taker_phase_claim,
    ("taker", "abort"): taker_phase_abort,
    ("taker", "refund"): taker_phase_refund,
    ("taker", "abandon"): taker_phase_abandon,
    ("maker", "envelope"): maker_phase_envelope,
    ("maker", "lock-claim"): maker_phase_lock_claim,
    ("maker", "abort"): maker_phase_abort,
    ("maker", "refund"): maker_phase_refund,
}


def _all_phases() -> list[str]:
    """Every phase name any role can be given — the argparse choices, derived from _DISPATCH."""
    return sorted({phase for _role, phase in _DISPATCH})


def _phases_for(role: str) -> str:
    """The phases valid for one role, for an error message that cannot go stale."""
    return "|".join(sorted(phase for (r, phase) in _DISPATCH if r == role)) or "(none)"


def main() -> None:
    args = _args()
    if args.self_check:
        run_self_check()
        return
    # A 0/negative floor would SILENTLY disable the taker depth gate (0 < 0 is false), defeating the fix
    # (review LOW). The gate exists precisely so a 0-conf covenant is refused — never accept below 1-conf.
    if args.taker_min_rxd_confs < 1:
        raise SystemExit("--taker-min-rxd-confs must be >= 1 (a 0/negative floor silently disables the depth gate)")
    # A NEGATIVE anchor is not a Radiant height and cannot be one. 0 is the documented "read it
    # off the chain" sentinel (see resolve_asset_locked_at_height); anything below that is a typo
    # that would otherwise reach the gate as an arithmetic input and be silently believed.
    if args.asset_locked_at_height < 0:
        raise SystemExit(
            f"--asset-locked-at-height {args.asset_locked_at_height} is negative; it is a Radiant "
            "block height. Omit it to read the covenant's true fund height off the chain."
        )
    if not args.role or not args.phase:
        raise SystemExit("specify --self-check, or both --role and --phase (see --help)")
    fn = _DISPATCH.get((args.role, args.phase))
    if fn is None:
        raise SystemExit(
            f"invalid (role, phase) = ({args.role}, {args.phase}); "
            f"taker: {_phases_for('taker')}, maker: {_phases_for('maker')}"
        )
    asyncio.run(fn(args))


if __name__ == "__main__":
    main()
