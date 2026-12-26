#!/usr/bin/env python3
"""Write ``<swap_id>.claim.json``, the covenant claim context the autonomous claim reads.

Run it once per swap, as the taker of a BTC swap. The file holds the two Radiant pubkey-hashes and
no key. Before writing, the covenant built from those hashes is checked against the record.

Example (console script, installed with the package)::

    pyrxd-claim-context \\
        --record ~/.pyrxd/watchtower/swaps/swap1.json \\
        --taker  <your Radiant address> \\
        --maker  <the maker's Radiant address>

``--taker`` and ``--maker`` each take a Radiant address or a 40-hex pubkey-hash.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pyrxd.btc_wallet.taproot import TimeUnit
from pyrxd.glyph.types import GlyphRef
from pyrxd.gravity.htlc_covenant import (
    HtlcCovenant,
    build_htlc_covenant_ft,
    build_htlc_covenant_nft,
    build_htlc_covenant_rxd,
)
from pyrxd.gravity.swap_state import NegotiatedTerms, RecordRole, SwapRecord
from pyrxd.gravity.watch.claim_executor import CovenantClaimContext
from pyrxd.gravity.watch.presign import _atomic_write_0600
from pyrxd.security.errors import RxdSdkError, ValidationError
from pyrxd.security.types import is_strict_hex
from pyrxd.utils import decode_address


def _build_covenant(terms: NegotiatedTerms, taker_pkh: bytes, maker_pkh: bytes) -> HtlcCovenant:
    """The covenant ``RadiantCovenantLeg`` would build for these terms and pubkey-hashes."""
    if terms.t_rxd.unit is not TimeUnit.BLOCKS:
        raise ValidationError("the covenant needs a t_rxd in BLOCKS")
    amount, hashlock, refund_csv = terms.radiant_amount, terms.hashlock, terms.t_rxd.value
    if terms.asset_variant == "rxd":
        return build_htlc_covenant_rxd(
            amount=amount, taker_pkh=taker_pkh, maker_pkh=maker_pkh, hashlock=hashlock, refund_csv=refund_csv
        )
    ref = GlyphRef.from_bytes(terms.genesis_ref)
    if terms.asset_variant == "ft":
        return build_htlc_covenant_ft(
            genesis_txid=ref.txid,
            genesis_vout=ref.vout,
            amount=amount,
            taker_pkh=taker_pkh,
            maker_pkh=maker_pkh,
            hashlock=hashlock,
            refund_csv=refund_csv,
        )
    if terms.asset_variant == "nft":
        return build_htlc_covenant_nft(
            genesis_txid=ref.txid,
            genesis_vout=ref.vout,
            nft_carrier_value=amount,
            taker_pkh=taker_pkh,
            maker_pkh=maker_pkh,
            hashlock=hashlock,
            refund_csv=refund_csv,
        )
    raise ValidationError(f"unsupported asset_variant {terms.asset_variant!r}")


def write_claim_context(
    *,
    record_path: str | Path,
    taker_pkh: bytes,
    maker_pkh: bytes,
    out_dir: str | Path | None = None,
) -> Path:
    """Check and write the claim context of the swap at ``record_path``. Returns the written path.

    Raises before writing for a maker-role record, a swap whose counter chain is not BTC, or a
    pubkey-hash whose covenant holder hash differs from the record's.
    """
    record_path = Path(record_path)
    swap_id = record_path.stem  # the JsonDirRecordStore keys swaps by the file stem
    try:
        record = SwapRecord.from_dict(json.loads(record_path.read_text()))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ValidationError(f"cannot read a swap record from {record_path}: {type(exc).__name__}") from exc
    if record.role is RecordRole.MAKER:
        raise ValidationError(f"{record_path} is a maker-role record; the autonomous claim is the taker's")
    terms = record.terms
    if terms.counter_chain != "btc":
        raise ValidationError(f"{record_path} is a {terms.counter_chain!r} swap; autonomous claims are for BTC swaps")
    context = CovenantClaimContext(swap_id=swap_id, taker_pkh=taker_pkh, maker_pkh=maker_pkh)
    covenant = _build_covenant(terms, context.taker_pkh, context.maker_pkh)
    wrong = []
    if covenant.expected_taker_hash != terms.taker_dest_hash:
        wrong.append("--taker does not match the record's taker_dest_hash")
    if covenant.expected_maker_hash != terms.maker_dest_hash:
        wrong.append("--maker does not match the record's maker_dest_hash")
    if wrong:
        swapped = (
            covenant.expected_taker_hash == terms.maker_dest_hash
            or covenant.expected_maker_hash == terms.taker_dest_hash
        )
        hint = " (--taker and --maker look swapped)" if swapped else ""
        raise ValidationError("; ".join(wrong) + hint)
    out = Path(out_dir) if out_dir is not None else record_path.parent
    dest = out / f"{swap_id}.claim.json"
    _atomic_write_0600(dest, json.dumps(context.to_dict()).encode())
    return dest


def _parse_pkh(text: str, *, flag: str) -> bytes:
    """A 20-byte pubkey-hash from a 40-hex string or a Radiant P2PKH address. The input is never
    echoed: a private key pasted here must not reach a log."""
    if len(text) == 40 and is_strict_hex(text):
        return bytes.fromhex(text)
    try:
        pkh, network = decode_address(text)
    except ValueError:
        network = None
    if network is None:
        raise ValidationError(f"{flag} must be a Radiant address or a 40-hex pubkey-hash")
    return pkh


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Write the autonomous-claim context of one swap")
    p.add_argument("--record", required=True, help="path to the SwapRecord JSON (its stem is the swap_id)")
    p.add_argument("--taker", required=True, help="YOUR Radiant address or 40-hex pubkey-hash")
    p.add_argument("--maker", required=True, help="the maker's Radiant address or 40-hex pubkey-hash")
    p.add_argument("--out-dir", help="where to write <swap_id>.claim.json (default: the record's dir)")
    args = p.parse_args(argv)
    try:
        dest = write_claim_context(
            record_path=args.record,
            taker_pkh=_parse_pkh(args.taker, flag="--taker"),
            maker_pkh=_parse_pkh(args.maker, flag="--maker"),
            out_dir=args.out_dir,
        )
    except (RxdSdkError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"wrote {dest}")
    variant = json.loads(Path(args.record).read_text())["terms"].get("asset_variant", "rxd")
    if variant != "rxd":
        print(f"note: the watchtower does not claim this {variant!r} asset automatically; it pages you to claim it")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
