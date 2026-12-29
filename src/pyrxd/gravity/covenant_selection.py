"""Which output paying a covenant scriptPubKey is THE covenant: what both readers share.

A covenant scriptPubKey is a pure function of a swap's PUBLIC terms, so anyone can pay it, and a
scan of that script can return several outputs. Both readers order candidates by
:func:`earliest_confirmed_key`:

* the automated leg (:meth:`pyrxd.gravity.radiant_leg.RadiantChainIO.find_covenant_utxo`) selects
  among listed (live) outputs of the agreed value (and selects the pinned outpoint once the record
  has one; when the listing fails it reads that outpoint, which may be spent). Any live output it
  can select is spendable under the same covenant terms, so selecting it never moves value the
  terms do not describe;
* the read-only CLI (``pyrxd swap status`` / ``build-claim`` / ``build-refund``, through
  :func:`pyrxd.cli.swap_recovery.locate_covenant_funding`) also sees SPENT outputs, because it
  states whether the swap's covenant is live. Where the earliest candidate is spent and a later one
  is live, that statement would be a guess, so it names neither and asks for the outpoint.

:func:`read_output_from_transaction` is the read both use for a NAMED output when a listing
failed.

It lives in its own module, which imports no leg and no broadcaster, because the CLI's
cold-recovery path must not import the leg module, which holds one.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Any

from pyrxd.hash import hash256
from pyrxd.network._guards import finite_int
from pyrxd.security.errors import NetworkError, TlsPinMismatchError
from pyrxd.security.types import Txid
from pyrxd.transaction.transaction import Transaction

__all__ = ["confirmation_depth", "earliest_confirmed_key", "read_output_from_transaction"]

_LOG = logging.getLogger(__name__)

#: Where an unconfirmed output sorts in :func:`earliest_confirmed_key`: after every mined one.
_UNCONFIRMED_SORTS_LAST = 1 << 62


def earliest_confirmed_key(height: int, txid: str, vout: int) -> tuple[int, str, int]:
    """Sort key for "which output paying the covenant script is the covenant": earliest-confirmed.

    The honest funding necessarily precedes any payment made because the script was funded.
    ``height`` is a BLOCK HEIGHT, never a confirmation count (the two sort in opposite directions):
    ``<= 0`` means unconfirmed, which sorts after every mined output, so a mempool output never
    displaces a mined one. Ties break on txid, then output index, so every reader derives the same
    answer whatever order a server lists outputs in.
    """
    return (height if height > 0 else _UNCONFIRMED_SORTS_LAST, txid, vout)


async def confirmation_depth(client: Any, txid: str) -> int:
    """The confirmation count the server reports for ``txid``; 0 when unconfirmed."""
    info = await client.get_transaction_verbose(txid)
    if not isinstance(info, dict):
        raise NetworkError("get_transaction_verbose did not return a dict")
    # A string "999999" would coerce to a depth and a JSON `Infinity` raises OverflowError, which
    # is not a NetworkError. A present-but-falsy value reads as depth 0, the fail-closed direction.
    raw = info.get("confirmations", 0) or 0
    try:
        depth = finite_int(raw)
    except ValueError as exc:
        raise NetworkError("node reported an unreadable confirmation depth; fail-closed") from exc
    return max(depth, 0)


async def read_output_from_transaction(
    client: Any,
    txid: str,
    vout: int,
    spk: bytes,
    *,
    listing_error: NetworkError,
    what: str,
    depth: Callable[[str], Awaitable[int]] | None = None,
) -> tuple[int, int, int]:
    """``(value, height, tip)`` of output ``txid:vout``, read from its transaction after a listing failed.

    The bytes must hash to ``txid`` and the output must pay ``spk``. This does NOT show the output
    is UNSPENT: a spent output is returned too. With ``depth`` (the txid's confirmation count) the
    height is ``tip - confirmations + 1`` (0 when unconfirmed), with the tip read first, so a block
    mined between the two reads makes it lower, never higher. Without ``depth`` the height and
    the tip are 0.

    A client without the reads, or a read that fails, raises ``listing_error``. A TLS pin mismatch
    is raised as it is. ``what`` names the output in a refusal.

    ``depth`` as :func:`confirmation_depth` reads the verbose transaction reply, which carries the
    whole transaction: a reply over the client's size limit fails this read too.
    """
    read_raw = getattr(client, "get_transaction", None)
    read_tip = getattr(client, "get_tip_height", None)
    if not callable(read_raw) or (depth is not None and not callable(read_tip)):
        raise listing_error
    try:
        raw = bytes(await read_raw(Txid(txid)))
        tip, confirmations = 0, 0
        if depth is not None and read_tip is not None:
            tip = finite_int(await read_tip())  # before the depth: see the docstring
            confirmations = await depth(txid)
    except TlsPinMismatchError:
        raise
    except (NetworkError, ValueError) as exc:
        _LOG.warning("could not read transaction %s either: %s", txid, exc)
        raise listing_error from exc
    if hash256(raw)[::-1].hex() != txid:
        raise NetworkError(f"{what} was served bytes that do not hash to its txid; fail-closed")
    tx = Transaction.from_hex(raw)
    if tx is None or vout >= len(tx.outputs):
        raise NetworkError(f"{what} is not an output of its transaction; fail-closed")
    output = tx.outputs[vout]
    if output.locking_script.serialize() != spk:
        raise NetworkError(f"{what} does not pay this scriptPubKey; fail-closed")
    height = tip - confirmations + 1 if confirmations > 0 else 0
    if confirmations > 0 and height <= 0:
        raise NetworkError(f"{what} is reported deeper than the chain; fail-closed")
    return int(output.satoshis), height, tip
