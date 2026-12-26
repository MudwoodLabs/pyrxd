"""Build the claim executor's capped fee pool from the UTXOs of a dedicated fee wallet.

A covenant spend has one output, so a fee input is paid to the miner in full. The pool therefore
takes only inputs whose value was read out of the transaction that created them, within a size band.

An output is **vouched for** when two operators list it confirmed with the same value and that value
is in the band (with one client, its own listing is enough). Every other confirmed, in-band listing
is a **claim** of the operator that made it. The vouched outputs and each operator's claims are proven
as separate queues, so that what fails in one queue takes nothing from another.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from collections import Counter, deque
from collections.abc import Sequence
from dataclasses import dataclass, field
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

__all__ = ["MAX_FEE_TX_BYTES", "RXD_CLAIM_TX_BYTES", "default_min_input_photons", "load_claim_fee_pool"]

logger = logging.getLogger(__name__)

#: The largest serialized size of a native RXD covenant claim whose fee key is compressed. The DER
#: signature varies by a few bytes; tests/test_claim_fee_pool.py builds claims and compares.
RXD_CLAIM_TX_BYTES = 267

#: A raw transaction larger than this is not parsed, and its outputs are not used.
MAX_FEE_TX_BYTES = 100_000

#: Each queue stops once this many of its outputs are proven. An output that fails does not count.
MAX_FETCHED_CANDIDATES = 64
_FETCH_CONCURRENCY = 8
#: How long the queues have to be proven, all at once. What is proven by then is kept.
#: A parse under way when the time ends is finished first.
_PROVE_TIMEOUT_S = 10.0
#: At most this many skipped outputs are named in one message.
_NAMED_SKIPS = 5
_COINBASE = "a coinbase output cannot be spent until it is mature, and this tool does not track that"

_TOO_LARGE = (
    f"the raw transaction is larger than {MAX_FEE_TX_BYTES} bytes; send the output again in a smaller transaction"
)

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


_Outpoint = tuple[str, int]


@dataclass
class _Listed:
    """What the listings say, before anything is fetched."""

    #: The greatest value any operator gives the output.
    value: dict[_Outpoint, int] = field(default_factory=dict)
    #: The in-band values each operator lists the output confirmed at.
    in_band: dict[_Outpoint, dict[int, set[int]]] = field(default_factory=dict)
    #: The outputs some operator lists at an in-band value, confirmed or not.
    ever_in_band: set[_Outpoint] = field(default_factory=set)


def _read_listings(listings: Sequence[list[Any] | None], low: int, high: int) -> _Listed:
    listed = _Listed()
    for operator, records in enumerate(listings):
        for record in records or ():
            outpoint = (str(record.tx_hash).lower(), int(record.tx_pos))
            said = int(record.value)
            listed.value[outpoint] = max(listed.value.get(outpoint, 0), said)
            if not low <= said <= high:
                continue
            listed.ever_in_band.add(outpoint)
            if int(record.height) > 0:
                listed.in_band.setdefault(outpoint, {}).setdefault(operator, set()).add(said)
    return listed


def _vouched_value(by_operator: dict[int, set[int]], quorum: int) -> int | None:
    """The smallest value that at least *quorum* operators list the output at, if any."""
    counts = Counter(value for values in by_operator.values() for value in values)
    return min((value for value, operators in counts.items() if operators >= quorum), default=None)


@dataclass
class _Queue:
    """Outputs to prove with the bytes of *clients*, smallest listed value first."""

    clients: tuple[Any, ...]
    waiting: deque[tuple[int, str, int]] = field(default_factory=deque)
    asking: set[tuple[int, str, int]] = field(default_factory=set)
    #: ``(value in the bytes, value listed, outpoint)``
    proven: list[tuple[int, int, _Outpoint]] = field(default_factory=list)
    failed: list[tuple[_Outpoint, str]] = field(default_factory=list)
    #: One read for each txid, in flight or done. A read that got no matching bytes removes itself.
    reads: dict[str, asyncio.Task[_Outputs | str]] = field(default_factory=dict)


def _queues(listed: _Listed, clients: tuple[Any, ...]) -> tuple[_Queue, list[_Queue]]:
    """``(vouched, claims)``: the vouched outputs, and one queue of claims for each operator."""
    quorum = min(2, len(clients))
    vouched = _Queue(clients)
    claims = [_Queue((client,)) for client in clients]
    for outpoint, by_operator in listed.in_band.items():
        value = _vouched_value(by_operator, quorum)
        if value is not None:
            vouched.waiting.append((value, *outpoint))
            continue
        for operator, values in by_operator.items():
            claims[operator].waiting.append((min(values), *outpoint))
    for queue in (vouched, *claims):
        queue.waiting = deque(sorted(queue.waiting))
    return vouched, claims


async def _read(queue: _Queue, txid: str, spk: bytes) -> _Outputs | str:
    outputs, from_the_txid = await _from_served(queue.clients, txid, spk)
    if not from_the_txid:
        del queue.reads[txid]  # not remembered: a later output of this txid asks again
    return outputs


async def _proven_output(queue: _Queue, txid: str, vout: int, spk: bytes) -> tuple[int | None, str]:
    """``(value, "")`` read from the bytes of ``txid``, or ``(None, why not)``.

    The outputs of one txid in a queue share one read.
    """
    read = queue.reads.get(txid)
    if read is None:
        read = queue.reads[txid] = asyncio.ensure_future(_read(queue, txid, spk))
    # Shielded: cancelling one worker must not cancel the read the others wait for.
    outputs = await asyncio.shield(read)
    if isinstance(outputs, str):
        return None, outputs
    if vout >= len(outputs):
        return None, "the transaction has no such output"
    value = outputs[vout]
    if value is None:
        return None, "the output's script is not the fee wallet's P2PKH"
    return value, ""


async def _work(queue: _Queue, spk: bytes, low: int, high: int) -> None:
    while queue.waiting and len(queue.proven) < MAX_FETCHED_CANDIDATES:
        item = queue.waiting.popleft()
        said, txid, vout = item
        queue.asking.add(item)
        value, why = await _proven_output(queue, txid, vout, spk)
        queue.asking.discard(item)
        if value is None:
            queue.failed.append(((txid, vout), why))
        elif value > high:
            why = f"{value} photons is above max_input_photons={high} and would all be paid as fee"
            queue.failed.append(((txid, vout), f"{why}; split it into smaller outputs"))
        elif value < low:
            queue.failed.append(((txid, vout), f"{value} photons is below min_input_photons={low}"))
        else:
            queue.proven.append((value, said, (txid, vout)))
        # An answer already read returns without yielding. Yield, so the deadline and other queues run.
        await asyncio.sleep(0)


async def _prove(queues: Sequence[_Queue], spk: bytes, low: int, high: int) -> None:
    """Prove every queue at once, stopping after :data:`_PROVE_TIMEOUT_S`.

    The time is checked between steps of the event loop, so parsing already under way can overrun it.
    """
    busy = [queue for queue in queues if queue.waiting]
    if not busy:
        return
    # floor-is-deliberate: the queues together admit no more fetches than _FETCH_CONCURRENCY.
    width = max(1, _FETCH_CONCURRENCY // len(busy))
    tasks = [asyncio.ensure_future(_work(queue, spk, low, high)) for queue in busy for _ in range(width)]
    try:
        done, _ = await asyncio.wait(tasks, timeout=_PROVE_TIMEOUT_S)
    finally:
        running = [*tasks, *(read for queue in busy for read in queue.reads.values())]
        for task in running:
            task.cancel()
        await asyncio.wait(running)
    for task in done:
        task.result()
    for queue in busy:
        late = f"not proven within {_PROVE_TIMEOUT_S:g} s"
        queue.failed += [((txid, vout), late) for _, txid, vout in sorted(queue.asking)]


def _by_operator(claims: Sequence[_Queue]) -> list[list[tuple[int, str, int]]]:
    """Each operator's proven claims, an outpoint counted once.

    An outpoint several operators claim goes to one whose listed value is the value in the bytes.
    """
    owner: dict[_Outpoint, tuple[bool, int, int]] = {}  # (listed wrongly, operator, value)
    for operator, queue in enumerate(claims):
        for value, said, outpoint in queue.proven:
            claim = (value != said, operator, value)
            owner[outpoint] = min(owner.get(outpoint, claim), claim)
    single: list[list[tuple[int, str, int]]] = [[] for _ in claims]
    for (txid, vout), (_, operator, value) in owner.items():
        single[operator].append((value, txid, vout))
    return single


def _warn_outside(listed: _Listed, outside: list[_Outpoint], low: int, high: int) -> str | None:
    """One warning for the outputs that are in no queue; returns its text for the error message."""
    if not outside:
        return None
    never = [o for o in outside if o not in listed.ever_in_band]
    above = sum(listed.value[o] > high for o in never)
    below = len(never) - above
    unconfirmed = len(outside) - len(never)
    reasons = []
    if above:
        reasons.append(
            f"{above} above max_input_photons={high}, which would all be paid as fee; split it into smaller outputs"
        )
    if below:
        reasons.append(f"{below} below min_input_photons={low}")
    if unconfirmed:
        reasons.append(f"{unconfirmed} that no operator lists confirmed at a value in the band")
    named = ", ".join(f"{txid}:{vout}" for txid, vout in outside[:_NAMED_SKIPS])
    if len(outside) > _NAMED_SKIPS:
        named += f" and {len(outside) - _NAMED_SKIPS} more"
    logger.warning("claim fee pool: not using %s: %s", named, "; ".join(reasons))
    return f"{named} ({'; '.join(reasons)})"


def _warn_failed(queues: Sequence[_Queue], used: set[_Outpoint]) -> list[str]:
    """Warn about the outputs that failed their proof, and those never asked about."""
    failed = {outpoint: why for queue in queues for outpoint, why in queue.failed if outpoint not in used}
    skipped: list[str] = []
    coinbase = [f"{txid}:{vout}" for (txid, vout), why in failed.items() if why == _COINBASE]
    if coinbase:
        text = f"{len(coinbase)} coinbase output(s), {', '.join(coinbase[:_NAMED_SKIPS])}: {_COINBASE}"
        logger.warning("claim fee pool: not using %s", text)
        skipped.append(text)
    others = [(outpoint, why) for outpoint, why in failed.items() if why != _COINBASE]
    for (txid, vout), why in others[:_NAMED_SKIPS]:
        logger.warning("claim fee pool: not using %s:%d: %s", txid, vout, why)
    skipped += [f"{txid}:{vout} ({why})" for (txid, vout), why in others]
    unasked = {(txid, vout) for queue in queues for _, txid, vout in queue.waiting} - used - set(failed)
    if unasked:
        logger.warning(
            "claim fee pool: %d more listed output(s) were not asked about: a queue stops at %d proven outputs "
            "or after %g s",
            len(unasked),
            MAX_FETCHED_CANDIDATES,
            _PROVE_TIMEOUT_S,
        )
    return skipped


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


def _fallback_order(
    agreed: list[tuple[int, str, int]], single: list[list[tuple[int, str, int]]], cap: int
) -> list[tuple[int, str, int]]:
    """The inputs in the order to hand to :func:`_dispense_order`.

    *agreed* (vouched for) first, smallest first. The cap they leave is split equally between the operators
    that have inputs in *single*; the inputs within an operator's share follow, one from each operator
    in turn, and the inputs beyond a share come last, smallest first.
    """
    charged = 0
    for value, _, _ in sorted(agreed):
        if charged + value <= cap:
            charged += value
    owners = [sorted(own) for own in single if own]
    # floor-is-deliberate: the shares must not add up to more than the cap that is left.
    share = (cap - charged) // len(owners) if owners else 0
    within: list[list[tuple[int, str, int]]] = []
    beyond: list[tuple[int, str, int]] = []
    for own in owners:
        used = count = 0
        while count < len(own) and used + own[count][0] <= share:
            used += own[count][0]
            count += 1
        within.append(own[:count])
        beyond += own[count:]
    blocked = [own[0][0] for own in owners if own[0][0] > share]
    if blocked:
        logger.warning(
            "claim fee pool: an operator's share of the cap is %d photons, below its smallest fallback input "
            "(%d photons), so none of its inputs gets a turn before the others. Raise the cap so that it "
            "holds at least one input per operator.",
            share,
            max(blocked),
        )
    turns = zip_longest(*within)
    return sorted(agreed) + [item for turn in turns for item in turn if item is not None] + sorted(beyond)


async def load_claim_fee_pool(
    *,
    wif: str,
    clients: Sequence[Any],
    total_cap_photons: int,
    max_input_photons: int,
    min_input_photons: int | None = None,
) -> CappedFeeWalletSource:
    """A :class:`~pyrxd.gravity.capped_fee_source.CappedFeeWalletSource` over the fee wallet of ``wif``.

    ``clients`` are ElectrumX-like clients of distinct operators. An output is used only if a
    confirmed, in-band listing names it and its raw transaction, of at most :data:`MAX_FEE_TX_BYTES`
    bytes, shows that it pays the wallet's P2PKH script and is not a coinbase; its value comes from
    those bytes. With ONE client nothing corroborates that it is unspent. The default minimum is the
    relay floor of a native RXD claim; an FT or NFT claim is larger.

    An output is vouched for when two operators (the only one, with one client) list it confirmed with
    the same in-band value. Any other confirmed, in-band listing is that operator's claim, proven with
    that operator's bytes alone. The vouched outputs and each operator's claims are proven at once,
    smallest first, until :data:`_PROVE_TIMEOUT_S` has passed (a parse under way is finished first);
    each of those queues stops at :data:`MAX_FETCHED_CANDIDATES` proven outputs. A queue reads each
    transaction once, however many of its outputs are listed.

    Vouched outputs are dispensed first, smallest first. Claims follow as a fallback, and one WARNING
    says how many there are. The cap the vouched inputs leave is split equally between the operators
    that have a proven claim (an operator that is down has none). Within its share, each operator
    gives one input in turn (client order, smallest first). Inputs beyond a share come after all of
    those, smallest first. An input that would not fit under the cap at its turn is moved to the end.

    What remains:

    * One operator can claim outputs that do not exist or are already spent: the raw transaction does
      not show that an output was mined or is unspent. Each one dispensed costs a refused claim and
      its value against the cap. An operator whose share is smaller than one of its inputs gets no
      turn for it before the others, so another operator's inputs can use up the cap first: let the
      cap hold at least one input per operator. A WARNING says when a share is too small.
    * Anyone can send the wallet real outputs in the band. They are spendable fee inputs, and small
      ones sort first: :data:`MAX_FETCHED_CANDIDATES` of them leave larger outputs out of the pool.
      Where a claim needs more than such an input holds, the claim refuses one input per attempt.
    * Outputs that fail their proof are passed over only as far as the time limit reaches. A wallet
      sent outputs of more coinbase or unprovable transactions than can be read in that time can leave
      the pool without a good one.
    * The length of a listing is not limited here.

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
    listed = _read_listings(listings, min_input_photons, max_input_photons)
    vouched, claims = _queues(listed, clients)
    queues = (vouched, *claims)
    # Sorted out from the listings alone, before anything is fetched.
    outside = sorted(set(listed.value) - set(listed.in_band))
    outside_text = _warn_outside(listed, outside, min_input_photons, max_input_photons)
    await _prove(queues, spk, min_input_photons, max_input_photons)

    corroborated = sorted((value, *outpoint) for value, _, outpoint in vouched.proven)[:MAX_FETCHED_CANDIDATES]
    single = _by_operator(claims)
    proven = {outpoint: value for queue in queues for value, _, outpoint in queue.proven}
    skipped = [outside_text] if outside_text else []
    skipped += _warn_failed(queues, set(proven))
    balance_of = {**listed.value, **proven}

    balance = sum(balance_of.values())
    if balance > total_cap_photons:
        logger.warning(
            "claim fee pool: the wallet lists %d photons, more than the cap of %d. The cap limits this "
            "process only: a stolen key can spend the whole balance.",
            balance,
            total_cap_photons,
        )
    fallback = sum(len(own) for own in single)
    usable = _fallback_order(corroborated, single, total_cap_photons)
    if fallback:
        logger.warning(
            "claim fee pool: %d input(s) are listed confirmed, at that value, by only one operator; "
            "they are dispensed as a fallback",
            fallback,
        )
    if not usable:
        raise ValidationError(
            f"no usable claim fee input: {answered} of {len(clients)} operators answered, "
            f"{len(listed.value)} output(s) listed, none usable"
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
