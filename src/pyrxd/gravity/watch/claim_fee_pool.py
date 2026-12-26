"""Build the claim executor's capped fee pool from the UTXOs of a dedicated fee wallet.

A covenant spend has one output, so a fee input is paid to the miner in full. The pool therefore
takes only inputs whose value was read out of the transaction that created them, within a size band.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from collections.abc import Sequence
from itertools import zip_longest
from typing import Any

from pyrxd.gravity.capped_fee_source import CappedFeeWalletSource
from pyrxd.gravity.fee_policy import DEFAULT_RADIANT_DEADLINE_FEE_POLICY
from pyrxd.gravity.htlc_spend import FeeInput
from pyrxd.hash import hash256
from pyrxd.keys import PrivateKey
from pyrxd.network.source_identity import require_distinct_sources
from pyrxd.security.errors import NetworkError, ValidationError
from pyrxd.security.types import Txid
from pyrxd.transaction.transaction import Transaction

__all__ = ["RXD_CLAIM_TX_BYTES", "default_min_input_photons", "load_claim_fee_pool"]

logger = logging.getLogger(__name__)

#: The largest serialized size of a native RXD covenant claim whose fee key is compressed. The DER
#: signature varies by a few bytes; tests/test_claim_fee_pool.py builds claims and compares.
RXD_CLAIM_TX_BYTES = 267

#: At most this many outputs have their transaction fetched for one pool.
MAX_FETCHED_CANDIDATES = 64
_FETCH_CONCURRENCY = 8
#: At most this many skipped outputs are named in one message.
_NAMED_SKIPS = 5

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


async def _served(client: Any, txid: str) -> bytes | None:
    try:
        return bytes(await asyncio.wait_for(client.get_transaction(Txid(txid)), _READ_TIMEOUT_S))
    except Exception as exc:
        logger.debug("claim fee pool: get_transaction %s failed (%s)", txid, type(exc).__name__)
        return None


async def _proven_output(clients: Sequence[Any], txid: str, vout: int, spk: bytes) -> tuple[int | None, str]:
    """``(value, "")`` read from the bytes of ``txid``, or ``(None, why not)``.

    Every client is asked at once and the first bytes that hash to ``txid`` are used, so one client
    that hangs delays nothing another can serve.
    """
    reason = "no operator served the raw transaction"
    asked = [asyncio.ensure_future(_served(client, txid)) for client in clients]
    try:
        for next_answer in asyncio.as_completed(asked):
            raw = await next_answer
            if raw is None:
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
    finally:
        for task in asked:
            task.cancel()


def _dispense_order(ranked: list[tuple[int, str, int]], cap: int) -> list[tuple[int, str, int]]:
    """*ranked* with every input that would not fit under *cap* at its turn moved to the end, smallest first.

    The source dispenses in order and stops at the first input that does not fit, so without this a
    large input could block a smaller one behind it.
    """
    fits: list[tuple[int, str, int]] = []
    rest: list[tuple[int, str, int]] = []
    charged = 0
    for item in ranked:
        if charged + item[0] <= cap:
            fits.append(item)
            charged += item[0]
        else:
            rest.append(item)
    return fits + sorted(rest)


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
    one of them lists it confirmed and its raw transaction shows it pays the wallet's P2PKH script;
    its value comes from those bytes. With ONE client nothing corroborates that it is unspent.

    Outputs that no listing puts between ``min_input_photons`` and ``max_input_photons``, or that
    none lists confirmed, are left out before anything is fetched, with one warning for all of them.
    At most :data:`MAX_FETCHED_CANDIDATES` outputs are fetched: those two or more operators list
    confirmed first, then one from each operator in turn. The default minimum is the relay floor of a native RXD claim; an FT or NFT claim is larger.

    Outputs that two or more operators list confirmed are dispensed first, smallest first. With two
    or more clients, outputs that only ONE lists confirmed follow as a fallback, one from each
    operator in turn (client order, smallest first within an operator), and one WARNING says how
    many there are. An input that would not fit under the cap at its turn is moved to the end.

    One operator can still list outputs that do not exist or are already spent: the raw transaction
    does not show that an output was mined or is unspent. Each one dispensed costs a refused claim
    and its value against the cap. While another operator still has fallback outputs to give, at
    most every other fallback input comes from the one operator; after that, all of them can. Since
    it chooses the values, up to ``max_input_photons`` each, it can use more than half of the cap.

    Raises:
        NetworkError: when no operator answered the listing.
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
    answered = sum(records is not None for records in listings)
    if not answered:
        raise NetworkError(f"claim fee pool: none of {len(clients)} operators answered the UTXO listing")
    confirmed_by: dict[tuple[str, int], list[int]] = {}
    listed_value: dict[tuple[str, int], int] = {}
    in_band: dict[tuple[str, int], int] = {}  # the smallest listed value inside the size band
    for operator, records in enumerate(listings):
        confirmed: set[tuple[str, int]] = set()
        for record in records or ():
            outpoint = (str(record.tx_hash).lower(), int(record.tx_pos))
            said = int(record.value)
            listed_value[outpoint] = max(listed_value.get(outpoint, 0), said)
            if min_input_photons <= said <= max_input_photons:
                in_band[outpoint] = min(in_band.get(outpoint, said), said)
            if int(record.height) > 0:
                confirmed.add(outpoint)
        for outpoint in confirmed:
            confirmed_by.setdefault(outpoint, []).append(operator)

    quorum = min(2, len(clients))
    corroborated: list[tuple[int, str, int]] = []
    single: list[list[tuple[int, str, int]]] = [[] for _ in clients]  # by the one operator listing it
    skipped: list[str] = []
    balance_of = dict(listed_value)

    def skip(txid: str, vout: int, reason: str) -> None:
        if len(skipped) < _NAMED_SKIPS:
            logger.warning("claim fee pool: not using %s:%d: %s", txid, vout, reason)
        skipped.append(f"{txid}:{vout} ({reason})")

    # Sorted out from the listings alone, before anything is fetched.
    outside: list[tuple[str, int]] = []
    above = below = unconfirmed = 0
    agreed: list[tuple[int, str, int]] = []  # (listed value, txid, vout)
    lone: list[list[tuple[int, str, int]]] = [[] for _ in clients]
    for outpoint in sorted(listed_value):
        txid, vout = outpoint
        listers = confirmed_by.get(outpoint, [])
        if outpoint not in in_band:
            outside.append(outpoint)
            if listed_value[outpoint] > max_input_photons:
                above += 1
            else:
                below += 1
        elif not listers:
            outside.append(outpoint)
            unconfirmed += 1
        elif len(listers) >= quorum:
            agreed.append((in_band[outpoint], txid, vout))
        else:
            lone[listers[0]].append((in_band[outpoint], txid, vout))

    turns = zip_longest(*(sorted(own) for own in lone))
    candidates = sorted(agreed) + [item for turn in turns for item in turn if item is not None]
    unfetched = candidates[MAX_FETCHED_CANDIDATES:]
    candidates = candidates[:MAX_FETCHED_CANDIDATES]
    if outside:
        reasons = []
        if above:
            reasons.append(
                f"{above} above max_input_photons={max_input_photons}, which would all be paid as fee; "
                "split it into smaller outputs"
            )
        if below:
            reasons.append(f"{below} below min_input_photons={min_input_photons}")
        if unconfirmed:
            reasons.append(f"{unconfirmed} that no operator lists it confirmed")
        named = ", ".join(f"{txid}:{vout}" for txid, vout in outside[:_NAMED_SKIPS])
        if len(outside) > _NAMED_SKIPS:
            named += f" and {len(outside) - _NAMED_SKIPS} more"
        logger.warning("claim fee pool: not using %s: %s", named, "; ".join(reasons))
        skipped.append(f"{named} ({'; '.join(reasons)})")
    if unfetched:
        logger.warning(
            "claim fee pool: %d more output(s) listed than the %d that are fetched; the rest are left out",
            len(unfetched),
            MAX_FETCHED_CANDIDATES,
        )

    gate = asyncio.Semaphore(_FETCH_CONCURRENCY)

    async def prove(txid: str, vout: int) -> tuple[int | None, str]:
        async with gate:
            return await _proven_output(clients, txid, vout, spk)

    proofs = await asyncio.gather(*(prove(txid, vout) for _, txid, vout in candidates))
    for (_, txid, vout), (value, why) in zip(candidates, proofs, strict=True):
        listers = confirmed_by[(txid, vout)]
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
        elif len(listers) >= quorum:
            corroborated.append((value, txid, vout))
        else:
            single[listers[0]].append((value, txid, vout))

    balance = sum(balance_of.values())
    if balance > total_cap_photons:
        logger.warning(
            "claim fee pool: the wallet lists %d photons, more than the cap of %d. The cap limits this "
            "process only: a stolen key can spend the whole balance.",
            balance,
            total_cap_photons,
        )
    turns = zip_longest(*(sorted(own) for own in single))
    fallback = [item for turn in turns for item in turn if item is not None]
    usable = sorted(corroborated) + fallback
    if fallback:
        logger.warning(
            "claim fee pool: %d input(s) are listed confirmed by only one operator; they are dispensed as a fallback",
            len(fallback),
        )
    if not usable:
        raise ValidationError(
            f"no usable claim fee input: {answered} of {len(clients)} operators answered, "
            f"{len(listed_value)} output(s) listed, none usable"
            + (f": {'; '.join(skipped[:_NAMED_SKIPS])}" if skipped else "")
            + f". Send confirmed outputs of {min_input_photons} to {max_input_photons} photons to the fee wallet."
        )
    smallest = min(value for value, _, _ in usable)
    if smallest > total_cap_photons:
        raise ValidationError(
            f"the smallest usable claim fee input is {smallest} photons, above "
            f"total_cap_photons={total_cap_photons}; raise the cap or send a smaller output to the fee wallet"
        )
    pool = [
        FeeInput(txid=txid, vout=vout, value=value, scriptpubkey=spk, wif=wif)
        for value, txid, vout in _dispense_order(usable, total_cap_photons)
    ]
    source = CappedFeeWalletSource(pool, total_cap_photons=total_cap_photons, max_per_input_photons=max_input_photons)
    logger.info(
        "claim fee pool: %d input(s), %d photons, cap %d photons",
        len(pool),
        source.funded_photons,
        total_cap_photons,
    )
    return source
