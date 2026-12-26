"""Build the claim executor's capped fee pool from the fee outputs the operator names.

A covenant spend has one output, so a fee input is paid to the miner in full. The pool therefore
takes only the outpoints it is given, each checked against the bytes of the transaction that created
it, within a size band.

The fee wallet's UTXO listing only orders the pool: an output that two operators list confirmed (with
one client, its own listing) is dispensed before the others. It neither adds nor removes an input, and
it is asked for only once the transactions are read and one of the named outputs is usable.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from collections import Counter
from collections.abc import Sequence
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

__all__ = [
    "MAX_FEE_OUTPOINTS",
    "MAX_FEE_TX_BYTES",
    "RXD_CLAIM_TX_BYTES",
    "default_min_input_photons",
    "load_claim_fee_pool",
    "parse_fee_outpoints",
]

logger = logging.getLogger(__name__)

#: The largest serialized size of a native RXD covenant claim whose fee key is compressed. The DER
#: signature varies by a few bytes; tests/test_claim_fee_pool.py builds claims and compares.
RXD_CLAIM_TX_BYTES = 267

#: A raw transaction larger than this is not parsed, and its outputs are not used.
MAX_FEE_TX_BYTES = 100_000

#: The most outpoints a pool can be given.
MAX_FEE_OUTPOINTS = 64
#: How long the raw transactions have, all at once, and then the listings. What is proven by then is kept.
_LOAD_TIMEOUT_S = 10.0
_OUTPOINT = re.compile(r"([0-9a-fA-F]{64}):([0-9]{1,10})")
_COINBASE = "a coinbase output cannot be spent until it is mature, and this tool does not track that"

_TOO_LARGE = (
    f"the raw transaction is larger than {MAX_FEE_TX_BYTES} bytes; send the output again in a smaller transaction"
)

_COMPRESSED_PUBKEY_BYTES = 33


def default_min_input_photons(pubkey_len: int = _COMPRESSED_PUBKEY_BYTES) -> int:
    """The relay floor of a native RXD claim signed by a fee key with a ``pubkey_len``-byte pubkey."""
    size = RXD_CLAIM_TX_BYTES + pubkey_len - _COMPRESSED_PUBKEY_BYTES
    return DEFAULT_RADIANT_DEADLINE_FEE_POLICY.min_relay_fee(size)


def _positive_int(value: object, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValidationError(f"{name} must be a positive int")
    return value


def parse_fee_outpoints(values: Sequence[str]) -> list[tuple[str, int]]:
    """``TXID:VOUT`` strings as ``(txid in lower case, vout)``, from 1 to :data:`MAX_FEE_OUTPOINTS` of them.

    Raises:
        ValidationError: for anything else, or an outpoint given twice. The message does not repeat
            the value, which could be a key pasted by mistake.
    """
    if isinstance(values, str) or not 1 <= len(values) <= MAX_FEE_OUTPOINTS:
        raise ValidationError(f"give from 1 to {MAX_FEE_OUTPOINTS} claim fee outpoints")
    parsed: list[tuple[str, int]] = []
    for number, value in enumerate(values, 1):
        match = _OUTPOINT.fullmatch(value) if isinstance(value, str) else None
        if match is None or int(match[2]) > 0xFFFFFFFF:
            raise ValidationError(
                f"claim fee outpoint number {number} is not TXID:VOUT (64 hex characters, a colon, the output index)"
            )
        outpoint = (match[1].lower(), int(match[2]))
        if outpoint in parsed:
            raise ValidationError(f"claim fee outpoint number {number} is given twice")
        parsed.append(outpoint)
    return parsed


async def _listed_confirmed(
    client: Any, script_hash: bytes, named: frozenset[tuple[str, int]]
) -> set[tuple[str, int]] | None:
    """The *named* outpoints this operator lists as confirmed, or ``None`` if its listing failed."""
    try:
        records = await client.get_utxos(script_hash)
        confirmed = {(str(r.tx_hash).lower(), int(r.tx_pos)) for r in records if int(r.height) > 0}
    except Exception as exc:
        logger.warning("claim fee pool: operator %s failed to list UTXOs (%s)", client.source_key, type(exc).__name__)
        return None
    return confirmed & named


async def _served(client: Any, txid: str) -> bytes | None:
    try:
        return bytes(await client.get_transaction(Txid(txid)))
    except Exception as exc:
        logger.debug("claim fee pool: get_transaction %s failed (%s)", txid, type(exc).__name__)
        return None


def _is_coinbase(tx: Transaction) -> bool:
    spent = [(i.source_txid, i.source_output_index) for i in tx.inputs]
    return spent == [("00" * 32, 0xFFFFFFFF)]


#: One entry for each output of a transaction: its value if its script is the fee wallet's, else None.
_Outputs = tuple[int | None, ...]


async def _from_served(clients: Sequence[Any], txid: str, spk: bytes) -> tuple[_Outputs | str, bool]:
    """``(outputs or why not, whether that was read from bytes that hash to txid)``.

    Every client is asked at once and the first bytes that hash to ``txid`` settle it, so one client
    that hangs delays nothing another can serve. Above :data:`MAX_FEE_TX_BYTES` they are not parsed.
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
            if len(raw) > MAX_FEE_TX_BYTES:
                # Final: these are the transaction's bytes, so no other client has a smaller answer.
                return _TOO_LARGE, True
            tx = Transaction.from_hex(raw)
            if tx is None:
                return "the raw transaction does not parse", True
            if _is_coinbase(tx):
                return _COINBASE, True
            return tuple(int(o.satoshis) if o.locking_script.serialize() == spk else None for o in tx.outputs), True
        return reason, False
    finally:
        for task in asked:
            task.cancel()
        await asyncio.wait(asked)


async def _finish(tasks: Sequence[asyncio.Task[Any]]) -> None:
    """Wait for *tasks* for at most :data:`_LOAD_TIMEOUT_S`, then cancel those still running."""
    try:
        await asyncio.wait(tasks, timeout=_LOAD_TIMEOUT_S)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.wait(tasks)


def _confirmed_by_quorum(listings: Sequence[set[tuple[str, int]] | None], quorum: int) -> set[tuple[str, int]]:
    """The outpoints that at least *quorum* operators list as confirmed."""
    counts = Counter(outpoint for listed in listings for outpoint in listed or ())
    return {outpoint for outpoint, operators in counts.items() if operators >= quorum}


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
    outpoints: Sequence[str],
    total_cap_photons: int,
    max_input_photons: int,
    min_input_photons: int | None = None,
) -> CappedFeeWalletSource:
    """A :class:`~pyrxd.gravity.capped_fee_source.CappedFeeWalletSource` over the named fee outputs.

    ``clients`` are ElectrumX-like clients of distinct operators, and ``outpoints`` are ``TXID:VOUT``
    strings (:func:`parse_fee_outpoints`). A named output is used only if a raw transaction that
    hashes to its txid, of at most :data:`MAX_FEE_TX_BYTES` bytes, shows that it pays the P2PKH script
    of ``wif``, is not a coinbase and holds a value in the band. Every client is asked for each
    transaction, and the first bytes that hash to the txid are used. The default minimum is the relay
    floor of a native RXD claim; an FT or NFT claim is larger.

    Then every client is asked to list the wallet's UTXOs. Named outputs that two operators (the only
    one, with one client) list confirmed are dispensed first, the others after them, smallest first
    within each group; then an input that would not fit under the cap at its turn is moved to the end.
    The transactions have :data:`_LOAD_TIMEOUT_S`, and then the listings have as long again (a parse
    under way is finished first).

    The raw transaction does not show that an output is unspent. A spent named output that is
    dispensed costs a refused claim and its value against the cap. A named output that is not proven
    now is left out of this source for good.

    Raises:
        NetworkError: when no client served the raw transaction of any named output.
        ValidationError: for a bad argument, a bad WIF, or when no named output is usable under the cap.
    """
    clients = tuple(clients)
    if not clients:
        raise ValidationError("load_claim_fee_pool needs at least one client")
    require_distinct_sources(clients, what="load_claim_fee_pool")
    named = parse_fee_outpoints(outpoints)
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

    txids = dict.fromkeys(txid for txid, _ in named)  # each transaction is read once
    reads = {txid: asyncio.ensure_future(_from_served(clients, txid, spk)) for txid in txids}
    await _finish(list(reads.values()))

    late = (f"no operator served the raw transaction within {_LOAD_TIMEOUT_S:g} s", False)
    answers = {txid: late if task.cancelled() else task.result() for txid, task in reads.items()}
    usable: list[tuple[int, str, int]] = []
    failed: list[tuple[str, str, bool]] = []  # (outpoint, why, whether that was read from its bytes)
    balance = 0
    for txid, vout in named:
        outputs, from_the_txid = answers[txid]
        value = None
        if isinstance(outputs, str):
            why = outputs
        elif vout >= len(outputs):
            why = "the transaction has no such output"
        elif (value := outputs[vout]) is None:
            why = "the output's script is not the fee wallet's P2PKH"
        else:
            balance += value
            if value > max_input_photons:
                why = (
                    f"{value} photons is above max_input_photons={max_input_photons} and would all be paid as fee; "
                    "split it into smaller outputs"
                )
            elif value < min_input_photons:
                why = f"{value} photons is below min_input_photons={min_input_photons}"
            else:
                usable.append((value, txid, vout))
                continue
        failed.append((f"{txid}:{vout}", why, from_the_txid))

    for outpoint, why, from_the_txid in failed:
        later = "; restart the tower to try it again" if usable and not from_the_txid else ""
        logger.warning("claim fee pool: not using %s: %s%s", outpoint, why, later)
    reasons = "; ".join(f"{outpoint} ({why})" for outpoint, why, _ in failed)
    if not any(from_the_txid for _, from_the_txid in answers.values()):
        raise NetworkError(f"claim fee pool: no named output could be read: {reasons}")
    if balance > total_cap_photons:
        logger.warning(
            "claim fee pool: the named outputs hold %d photons, more than the cap of %d. The cap limits this "
            "process only: a stolen key can spend the whole balance.",
            balance,
            total_cap_photons,
        )
    if not usable:
        raise ValidationError(f"no usable claim fee input: {reasons}")
    smallest = min(value for value, _, _ in usable)
    if smallest > total_cap_photons:
        raise ValidationError(
            f"the smallest usable claim fee input is {smallest} photons, above "
            f"total_cap_photons={total_cap_photons}; raise the cap or name a smaller output"
        )
    # Only now, with something to order: a client's requests share one connection, and a listing too
    # large for it closes it, also when that listing arrives after this load gave up on it.
    listings = [asyncio.ensure_future(_listed_confirmed(c, script_hash, frozenset(named))) for c in clients]
    await _finish(listings)
    for client, task in zip(clients, listings):
        if task.cancelled():
            logger.warning("claim fee pool: operator %s did not list UTXOs in time", client.source_key)
    first = _confirmed_by_quorum([None if t.cancelled() else t.result() for t in listings], min(2, len(clients)))
    ranked = sorted(usable, key=lambda item: ((item[1], item[2]) not in first, item))
    unlisted = sum((txid, vout) not in first for _, txid, vout in usable)
    if unlisted:
        logger.warning(
            "claim fee pool: %d input(s) are not listed confirmed by %s, so they may be spent or unconfirmed; "
            "they are dispensed after the others",
            unlisted,
            "two operators" if len(clients) > 1 else "the server",
        )
    pool = [
        FeeInput(txid=txid, vout=vout, value=value, scriptpubkey=spk, wif=wif)
        for value, txid, vout in _dispense_order(ranked, total_cap_photons)
    ]
    source = CappedFeeWalletSource(pool, total_cap_photons=total_cap_photons, max_per_input_photons=max_input_photons)
    logger.info(
        "claim fee pool: %d input(s), %d photons, cap %d photons",
        len(pool),
        source.funded_photons,
        total_cap_photons,
    )
    return source
