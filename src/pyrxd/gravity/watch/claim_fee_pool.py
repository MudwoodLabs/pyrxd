"""Build the claim executor's capped fee pool from the UTXOs of a dedicated fee wallet.

A covenant spend has one output, so a fee input is paid to the miner in full. The pool therefore
takes only inputs whose value was read out of the transaction that created them, within a size band.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from collections.abc import Sequence
from typing import Any

from pyrxd.gravity.capped_fee_source import CappedFeeWalletSource
from pyrxd.gravity.fee_policy import DEFAULT_RADIANT_DEADLINE_FEE_POLICY
from pyrxd.gravity.htlc_spend import FeeInput
from pyrxd.hash import hash256
from pyrxd.keys import PrivateKey
from pyrxd.network.source_identity import require_distinct_sources
from pyrxd.security.errors import ValidationError
from pyrxd.security.types import Txid
from pyrxd.transaction.transaction import Transaction

__all__ = ["RXD_CLAIM_TX_BYTES", "default_min_input_photons", "load_claim_fee_pool"]

logger = logging.getLogger(__name__)

#: The largest serialized size of a native RXD covenant claim whose fee key is compressed. The DER
#: signature varies by a few bytes; tests/test_claim_fee_pool.py builds claims and compares.
RXD_CLAIM_TX_BYTES = 267

_COMPRESSED_PUBKEY_BYTES = 33
_READ_TIMEOUT_S = 15.0


def default_min_input_photons(pubkey_len: int = _COMPRESSED_PUBKEY_BYTES) -> int:
    """The relay floor of a native RXD claim signed by a fee key with a ``pubkey_len``-byte pubkey."""
    size = RXD_CLAIM_TX_BYTES + pubkey_len - _COMPRESSED_PUBKEY_BYTES
    return DEFAULT_RADIANT_DEADLINE_FEE_POLICY.min_relay_fee(size)


def _positive_int(value: object, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValidationError(f"{name} must be a positive int")
    return value


async def _list(client: Any, script_hash: bytes) -> list[Any] | None:
    try:
        return list(await asyncio.wait_for(client.get_utxos(script_hash), _READ_TIMEOUT_S))
    except Exception as exc:
        logger.warning("claim fee pool: operator %s failed to list UTXOs (%s)", client.source_key, type(exc).__name__)
        return None


async def _proven_output(clients: Sequence[Any], txid: str, vout: int, spk: bytes) -> tuple[int | None, str]:
    """``(value, "")`` read from the bytes of ``txid``, or ``(None, why not)``."""
    reason = "no operator served the raw transaction"
    for client in clients:
        try:
            raw = bytes(await asyncio.wait_for(client.get_transaction(Txid(txid)), _READ_TIMEOUT_S))
        except Exception as exc:
            logger.debug("claim fee pool: get_transaction %s failed (%s)", txid, type(exc).__name__)
            continue
        if hash256(raw)[::-1].hex() != txid:
            reason = "the raw transaction served does not hash to the txid"
            continue
        tx = Transaction.from_hex(raw)
        if tx is None:
            return None, "the raw transaction does not parse"
        if vout >= len(tx.outputs):
            return None, "the transaction has no such output"
        if tx.outputs[vout].locking_script.serialize() != spk:
            return None, "the output's script is not the fee wallet's P2PKH"
        return int(tx.outputs[vout].satoshis), ""
    return None, reason


async def load_claim_fee_pool(
    *,
    wif: str,
    clients: Sequence[Any],
    total_cap_photons: int,
    max_input_photons: int,
    min_input_photons: int | None = None,
) -> CappedFeeWalletSource:
    """A :class:`~pyrxd.gravity.capped_fee_source.CappedFeeWalletSource` over the fee wallet of ``wif``.

    ``clients`` are ElectrumX-like clients of distinct operators. An output is used only if at least
    ``min(2, len(clients))`` of them list it confirmed, and its raw transaction shows it pays the
    wallet's P2PKH script; its value comes from those bytes. With ONE client nothing corroborates
    that it is unspent.

    Inputs above ``max_input_photons`` or below ``min_input_photons`` are skipped with a warning. The
    default minimum is the relay floor of a native RXD claim; an FT or NFT claim is larger.
    Inputs are dispensed smallest first.

    Raises:
        ValidationError: for a bad argument, a bad WIF, or when nothing usable fits under the cap.
    """
    clients = tuple(clients)
    if not clients:
        raise ValidationError("load_claim_fee_pool needs at least one client")
    require_distinct_sources(clients, what="load_claim_fee_pool")
    _positive_int(total_cap_photons, "total_cap_photons")
    _positive_int(max_input_photons, "max_input_photons")
    if min_input_photons is not None:
        _positive_int(min_input_photons, "min_input_photons")
    try:
        if not isinstance(wif, str):
            raise ValidationError("not a str")
        pubkey = PrivateKey(wif).public_key()
    except Exception:
        # No cause and no context: neither may carry the key into a traceback.
        raise ValidationError("the claim fee wallet WIF is invalid") from None
    spk = b"\x76\xa9\x14" + bytes(pubkey.hash160()) + b"\x88\xac"
    if min_input_photons is None:
        min_input_photons = default_min_input_photons(len(pubkey.serialize()))
    script_hash = hashlib.sha256(spk).digest()[::-1]

    listings = await asyncio.gather(*(_list(c, script_hash) for c in clients))
    confirmed_by: dict[tuple[str, int], int] = {}
    listed_value: dict[tuple[str, int], int] = {}
    for records in listings:
        confirmed: set[tuple[str, int]] = set()
        for record in records or ():
            outpoint = (str(record.tx_hash).lower(), int(record.tx_pos))
            listed_value[outpoint] = max(listed_value.get(outpoint, 0), int(record.value))
            if int(record.height) > 0:
                confirmed.add(outpoint)
        for outpoint in confirmed:
            confirmed_by[outpoint] = confirmed_by.get(outpoint, 0) + 1

    quorum = min(2, len(clients))
    usable: list[tuple[int, str, int]] = []
    skipped: list[str] = []
    balance_of = dict(listed_value)

    def skip(txid: str, vout: int, reason: str) -> None:
        logger.warning("claim fee pool: not using %s:%d: %s", txid, vout, reason)
        skipped.append(f"{txid}:{vout} ({reason})")

    for txid, vout in sorted(listed_value):
        seen = confirmed_by.get((txid, vout), 0)
        if seen < quorum:
            skip(txid, vout, f"listed confirmed by {seen} operator(s), {quorum} required")
            continue
        value, why = await _proven_output(clients, txid, vout, spk)
        if value is None:
            skip(txid, vout, why)
            continue
        balance_of[(txid, vout)] = value
        if value > max_input_photons:
            skip(
                txid,
                vout,
                f"{value} photons is above max_input_photons={max_input_photons} and would all be paid as "
                "fee; split it into smaller outputs",
            )
        elif value < min_input_photons:
            skip(txid, vout, f"{value} photons is below min_input_photons={min_input_photons}")
        else:
            usable.append((value, txid, vout))

    balance = sum(balance_of.values())
    if balance > total_cap_photons:
        logger.warning(
            "claim fee pool: the wallet lists %d photons, more than the cap of %d. The cap limits this "
            "process only: a stolen key can spend the whole balance.",
            balance,
            total_cap_photons,
        )
    usable.sort()
    answered = sum(records is not None for records in listings)
    if not usable:
        raise ValidationError(
            f"no usable claim fee input: {answered} of {len(clients)} operators answered, "
            f"{len(listed_value)} output(s) listed, none usable"
            + (f": {'; '.join(skipped)}" if skipped else "")
            + f". Send confirmed outputs of {min_input_photons} to {max_input_photons} photons to the fee wallet."
        )
    if usable[0][0] > total_cap_photons:
        raise ValidationError(
            f"the smallest usable claim fee input is {usable[0][0]} photons, above "
            f"total_cap_photons={total_cap_photons}; raise the cap or send a smaller output to the fee wallet"
        )
    pool = [FeeInput(txid=txid, vout=vout, value=value, scriptpubkey=spk, wif=wif) for value, txid, vout in usable]
    source = CappedFeeWalletSource(pool, total_cap_photons=total_cap_photons, max_per_input_photons=max_input_photons)
    logger.info(
        "claim fee pool: %d input(s), %d photons, cap %d photons",
        len(pool),
        source.funded_photons,
        total_cap_photons,
    )
    return source
