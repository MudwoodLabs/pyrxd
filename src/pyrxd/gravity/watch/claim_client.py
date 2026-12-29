"""One ``RadiantChainIO`` client over one ElectrumX-like client per operator, for the claim leg.

A chain IO reads through one client, so one server answering "no such UTXO" reads as "the covenant
is already claimed". :class:`ClaimRxdClient` asks every operator and merges the answers toward not
concluding that.
"""

from __future__ import annotations

import asyncio
import math
from collections.abc import Sequence
from dataclasses import replace
from typing import Any

from pyrxd.hash import hash256
from pyrxd.network._guards import finite_int
from pyrxd.network.electrumx import UtxoRecord, verified_broadcast_txid
from pyrxd.network.source_identity import require_distinct_sources
from pyrxd.security.errors import NetworkError, ValidationError
from pyrxd.security.types import BlockHeight
from pyrxd.security.units import ChainHeight

__all__ = ["READ_TIMEOUT_S", "ClaimRxdClient"]

#: How long one read waits for one operator's client.
READ_TIMEOUT_S = 15.0


class _Listing(list[UtxoRecord]):
    """A merged ``listunspent``: a list of records that also says how the operators answered."""

    def __init__(self, records: Sequence[UtxoRecord], *, views: Sequence[set[tuple[str, int]]], failed: int) -> None:
        super().__init__(records)
        #: Operators whose listing failed.
        self.failed = failed
        #: Operators asked.
        self.clients = len(views) + failed
        self._views = tuple(views)

    def listed_by(self, outpoint: str, value: int) -> int:
        """How many operators list ``outpoint`` (``txid:vout``) with ``value``."""
        return sum((outpoint.lower(), int(value)) in view for view in self._views)

    def answered_without(self, outpoint: str, value: int) -> int:
        """How many operators answered without listing ``outpoint`` with ``value``."""
        return len(self._views) - self.listed_by(outpoint, value)


class ClaimRxdClient:
    """The ``client`` of the claim leg's :class:`~pyrxd.gravity.radiant_leg.RadiantChainIO`.

    ``clients`` are ElectrumX-like clients of distinct operators (refused otherwise). Pass
    :attr:`others` to :meth:`~pyrxd.gravity.radiant_leg.RadiantChainIO.with_second_opinion`.

    * :meth:`broadcast` uses the first client only, under the same timeout as the reads: past it,
      a ``NetworkError`` is raised, so the chain IO asks the second opinions. Its other errors are
      unchanged, and a reply naming another txid raises ``BroadcastEchoMismatch``.
    * :meth:`get_transaction` asks every operator at once and returns the first bytes that hash to
      the txid. A failed read or any other answer is passed over.
    * :meth:`get_utxos` returns the union of every operator's list, txids in lower case, with how
      many operators failed, list each entry and answered without it. An empty union with a failed client raises
      instead of returning ``[]``; the error carries how many answered.
    * :meth:`get_transaction_verbose` returns the reply reporting the greatest depth.
    * :meth:`get_tip_height` returns the highest height any operator reports.

    What one bad operator can still do:

    * over-report depth, so the finality gate reads the claim window as closing and the tower pages
      instead of claiming;
    * list a spent (or never created) covenant output as unspent, so the tower builds a claim the
      honest operator refuses, which uses up inputs of the capped fee pool (limited for a recorded
      outpoint only one operator lists);
    * report a lower height for an extra output, which wins the earliest-confirmed choice when no
      covenant outpoint is recorded yet;
    * fail its reads, so that a covenant the others report spent is not concluded spent. The claim
      leg then reads the recorded outpoint from its transaction, which does not show it unspent.
    """

    def __init__(self, clients: Sequence[Any], *, read_timeout_s: float = READ_TIMEOUT_S) -> None:
        clients = tuple(clients)
        if not clients:
            raise ValidationError("ClaimRxdClient needs at least one client")
        if (
            not isinstance(read_timeout_s, (int, float))
            or isinstance(read_timeout_s, bool)
            or not math.isfinite(read_timeout_s)
            or read_timeout_s <= 0
        ):
            raise ValidationError("ClaimRxdClient read_timeout_s must be a finite number > 0")
        keys = require_distinct_sources(clients, what="ClaimRxdClient")
        self._clients = clients
        self._read_timeout_s = float(read_timeout_s)
        self.source_key = keys[0]
        #: Every client after the first.
        self.others: tuple[Any, ...] = clients[1:]

    async def broadcast(self, raw_tx: bytes) -> str:
        try:
            return verified_broadcast_txid(
                raw_tx, await asyncio.wait_for(self._clients[0].broadcast(raw_tx), self._read_timeout_s)
            )
        except TimeoutError:
            raise NetworkError(f"the broadcast client did not answer within {self._read_timeout_s:g} s") from None

    async def get_transaction(self, txid: Any) -> Any:
        """The first bytes any operator serves that hash to ``txid``.

        Every client is asked at once, so one that hangs delays nothing another can serve. No size
        limit is applied here: the recorded covenant output has no other transaction to be read from.
        """
        wanted = str(txid).lower()

        async def one(client: Any) -> tuple[Any, str]:
            try:
                raw = await asyncio.wait_for(client.get_transaction(txid), self._read_timeout_s)
                if hash256(raw)[::-1].hex() != wanted:
                    return None, "wrong bytes"
            except Exception as exc:
                return None, type(exc).__name__
            return raw, ""

        failures: list[str] = []
        asked = [asyncio.ensure_future(one(c)) for c in self._clients]
        try:
            for next_answer in asyncio.as_completed(asked):
                raw, failure = await next_answer
                if not failure:
                    return raw
                failures.append(failure)
        finally:
            for task in asked:
                task.cancel()
            await asyncio.wait(asked)
        raise NetworkError(
            f"no operator served the transaction: {len(failures)} of {len(self._clients)} failed "
            f"({', '.join(failures)})"
        )

    async def get_utxos(self, script_hash: Any) -> list[UtxoRecord]:
        answers, failures = await self._ask_all("get_utxos", script_hash)
        merged: dict[tuple[str, int, int], UtxoRecord] = {}
        for records in answers:
            for record in records:
                txid = str(record.tx_hash).lower()
                key = (txid, int(record.tx_pos), int(record.value))
                seen = merged.get(key)
                if seen is None:
                    merged[key] = replace(record, tx_hash=txid)
                    continue
                heights = [int(h) for h in (seen.height, record.height) if int(h) > 0]
                merged[key] = UtxoRecord(
                    tx_hash=seen.tx_hash,
                    tx_pos=seen.tx_pos,
                    value=seen.value,
                    height=ChainHeight(min(heights, default=0)),
                )
        if not merged and failures:
            # The text is fixed apart from exception type names: a caller reads the phrase for an
            # absent covenant out of this message, and a server's error text could carry it.
            error = NetworkError(
                f"{len(failures)} of {len(self._clients)} operators failed to list the UTXOs and the rest "
                f"listed none; absence is not established ({', '.join(failures)})"
            )
            error.answered_empty = len(answers)  # type: ignore[attr-defined]
            raise error
        views = [{(f"{r.tx_hash}:{r.tx_pos}".lower(), int(r.value)) for r in records} for records in answers]
        return _Listing(list(merged.values()), views=views, failed=len(failures))

    async def get_transaction_verbose(self, txid: Any) -> dict[str, Any]:
        answers, failures = await self._ask_all("get_transaction_verbose", txid)
        best: dict[str, Any] | None = None
        best_depth = 0
        for reply in answers:
            if not isinstance(reply, dict):
                continue
            try:
                depth = finite_int(reply.get("confirmations", 0) or 0)
            except ValueError:
                continue
            # The DEEPEST reply, as in MultiSourceRxdChainSource.covenant_confirmations: a depth
            # under-reported would let the claim gate read a closing window as safe.
            if best is None or depth > best_depth:
                best, best_depth = reply, depth
        if best is None:
            raise NetworkError(f"no operator gave a readable verbose transaction ({', '.join(failures)})")
        return best

    async def get_tip_height(self) -> BlockHeight:
        """The highest tip any operator reports; raises only when none gives a readable one.

        :meth:`~pyrxd.gravity.radiant_leg.RadiantChainIO.find_covenant_utxo` reads it when the
        covenant's listing fails, as ``height = tip - confirmations + 1``, and refuses a height
        below 1. The claim executor's finality gate and rebuild gate count depth from the
        confirmations, not from this height, so no tip makes the claim window look longer. A tip
        below the confirmations would refuse the read, so an operator behind the others, or one
        that reports too low, is outvoted by the highest. A failed or unreadable answer is left out.
        """
        answers, failures = await self._ask_all("get_tip_height")
        tips: list[BlockHeight] = []
        for reply in answers:
            try:
                tips.append(BlockHeight(finite_int(reply)))
            except (ValueError, ValidationError):
                failures.append("unreadable height")
        if not tips:
            raise NetworkError(f"no operator gave a readable tip height ({', '.join(failures)})")
        return max(tips)

    async def _ask_all(self, method: str, *args: Any) -> tuple[list[Any], list[str]]:
        """``(answers, failure type names)`` from every client at once, each under the timeout."""

        async def one(client: Any) -> Any:
            return await asyncio.wait_for(getattr(client, method)(*args), self._read_timeout_s)

        results = await asyncio.gather(*(one(c) for c in self._clients), return_exceptions=True)
        answers: list[Any] = []
        failures: list[str] = []
        for result in results:
            if isinstance(result, Exception):
                failures.append(type(result).__name__)
            elif isinstance(result, BaseException):
                raise result
            else:
                answers.append(result)
        return answers, failures
