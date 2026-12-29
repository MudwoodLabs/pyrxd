"""What the claim executor, the coordinator and the two-host runners do when a covenant's listing
fails. The leg and chain IO are the real ones; the chain behind them is a fake client."""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import dataclasses
import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any

import pytest

from pyrxd.gravity.capped_fee_source import CappedFeeWalletSource
from pyrxd.gravity.htlc_covenant import build_htlc_covenant_rxd
from pyrxd.gravity.htlc_spend import FeeInput
from pyrxd.gravity.radiant_leg import RadiantChainIO, RadiantCovenantLeg, SecondOpinionTxid, UnlistedOutpoint
from pyrxd.gravity.swap_coordinator import MarginPolicy, SwapCoordinator
from pyrxd.gravity.swap_state import SwapRecord, SwapState
from pyrxd.gravity.watch import ClaimExecutor, ExecOutcome
from pyrxd.gravity.watch import claim_executor as claim_executor_module
from pyrxd.gravity.watch.claim_executor import SECOND_OPINION_RESEND_TICKS
from pyrxd.hash import hash256
from pyrxd.keys import PrivateKey
from pyrxd.network.electrumx import ElectrumXClient
from pyrxd.network.source_identity import source_key
from pyrxd.security.errors import (
    BroadcastEchoMismatch,
    NetworkError,
    PolicyRejection,
    TlsPinMismatchError,
)
from pyrxd.transaction.transaction import Transaction
from tests import test_two_host_recovery_phases as two_host
from tests.test_covenant_lookup_large_listing import _funding
from tests.test_radiant_leg import _MAKER_PKH, _TAKER_PKH, _rxd_terms
from tests.test_watch_claim_executor import _build_real_claim, _claim_decision, _FakeBytesSource, _FakeStatusSource

# Stated here, not imported: a commit without the limit must fail these tests, not fail to load them.
UNLISTED_UNTAKEN_LIMIT = 2


def test_the_limit_in_the_code_is_the_one_these_tests_expect() -> None:
    assert claim_executor_module.UNLISTED_UNTAKEN_LIMIT == UNLISTED_UNTAKEN_LIMIT


_VALUE = 1_000
_TIP = 500


class _Chain:
    """A client over several covenants. Each can have a failing listing and history, or be spent."""

    def __init__(self) -> None:
        self.raw: dict[str, bytes] = {}
        self.outpoints: dict[bytes, str] = {}
        self.unlisted: set[bytes] = set()
        self.spent: set[str] = set()
        self.broadcasts: list[bytes] = []
        self.refuse_next = 0
        self.mis_echo_next = False
        self.listing_reads = 0
        self.fail_reads: set[int] = set()
        self.tip = _TIP
        self.confs = 1
        self.sticky = False  # bytes refused once stay refused
        self.refused: set[bytes] = set()
        self.known = False  # every broadcast answers "already known"

    def fund(self, spk: bytes, value: int) -> str:
        txid, raw = _funding(spk, value)
        self.raw[txid] = raw
        self.outpoints[hashlib.sha256(spk).digest()[::-1]] = f"{txid}:0"
        return f"{txid}:0"

    async def get_utxos(self, script_hash: bytes) -> list[Any]:
        self.listing_reads += 1
        script_hash = bytes(script_hash)
        if script_hash in self.unlisted or self.listing_reads in self.fail_reads:
            raise NetworkError("ElectrumX response exceeds maximum allowed size")
        txid, vout = self.outpoints[script_hash].split(":")
        if f"{txid}:{vout}" in self.spent:
            return []
        return [argparse.Namespace(tx_hash=txid, tx_pos=int(vout), value=_VALUE, height=_TIP)]

    async def get_transaction(self, txid: str) -> bytes:
        return self.raw[str(txid)]

    def age(self, blocks: int) -> None:
        """Set the chain *blocks* past the covenants' funding block."""
        self.tip, self.confs = _TIP + blocks, blocks + 1

    async def get_tip_height(self) -> int:
        return self.tip

    async def get_transaction_verbose(self, txid: str) -> dict:
        if str(txid) not in self.raw:
            raise NetworkError("No such mempool or blockchain transaction")
        return {"txid": str(txid), "confirmations": self.confs}

    async def broadcast(self, raw: bytes) -> str:
        self.broadcasts.append(bytes(raw))
        txid = hash256(raw)[::-1].hex()
        if self.mis_echo_next:
            self.mis_echo_next = False
            raise BroadcastEchoMismatch(txid, "ff" * 32)
        if self.known:
            raise NetworkError("transaction already in mempool")
        spent = Transaction.from_hex(raw).inputs[0]
        if f"{spent.source_txid}:{spent.source_output_index}" in self.spent or self.refuse_next or raw in self.refused:
            self.refuse_next = max(self.refuse_next - 1, 0)
            if self.sticky:
                self.refused.add(bytes(raw))
            raise PolicyRejection("node rejected the transaction: Missing inputs")
        return txid


class _HistoryChain(_Chain):
    """A ``_Chain`` that also serves a script's history, so the leg's ``covenant_spend`` asks it."""

    async def get_history(self, script_hash: bytes) -> list[dict]:
        if bytes(script_hash) in self.unlisted:
            raise NetworkError("history too large")
        return [{"tx_hash": self.outpoints[bytes(script_hash)].split(":")[0]}]


def _pool(count: int) -> CappedFeeWalletSource:
    inputs = []
    for _ in range(count):
        key = PrivateKey()
        script = b"\x76\xa9\x14" + key.public_key().hash160() + b"\x88\xac"
        inputs.append(FeeInput(txid=os.urandom(32).hex(), vout=0, value=10_000_000, scriptpubkey=script, wif=key.wif()))
    return CappedFeeWalletSource(inputs, total_cap_photons=10_000_000 * count)


# --------------------------------------------------------------------------- the claim executor


class _Swap:
    """One swap watched by its own executor over the shared chain and fee pool."""

    async def open(self, chain: _Chain, pool: CappedFeeWalletSource, **executor_kw: Any) -> _Swap:
        terms, _p, raw, claim_txid, locator, _leg = await _build_real_claim(radiant_amount=_VALUE)
        cov = build_htlc_covenant_rxd(
            amount=_VALUE,
            taker_pkh=_TAKER_PKH,
            maker_pkh=_MAKER_PKH,
            hashlock=terms.hashlock,
            refund_csv=terms.t_rxd.value,
        )
        terms = dataclasses.replace(
            terms, taker_dest_hash=cov.expected_taker_hash, maker_dest_hash=cov.expected_maker_hash
        )
        self.chain, self.pool, self.spk_hash = chain, pool, hashlib.sha256(cov.funded_spk).digest()[::-1]
        self.outpoint = chain.fund(cov.funded_spk, _VALUE)
        self.leg = RadiantCovenantLeg(
            network="bcrt",
            taker_pkh=_TAKER_PKH,
            maker_pkh=_MAKER_PKH,
            chain_io=RadiantChainIO(chain),
            fee_source=pool,
        )

        async def _resolve(swap_id, record):
            return self.leg

        self.executor = ClaimExecutor(
            resolve_leg=_resolve,
            claim_status_source=_FakeStatusSource(claim_txid=claim_txid),
            claim_bytes_source=_FakeBytesSource({claim_txid: raw}),
            policy=MarginPolicy.estimated(),
            network="bcrt",
            **executor_kw,
        )
        self.record = SwapRecord(
            state=SwapState.SECRET_REVEALED,
            terms=terms,
            counterchain_locator=locator,
            radiant_covenant_outpoint=self.outpoint,
        )
        return self

    def settle_unlisted(self) -> _Swap:
        self.chain.spent.add(self.outpoint)
        self.chain.unlisted.add(self.spk_hash)
        return self

    async def tick(self) -> tuple[ExecOutcome | None, str]:
        outcome = await self.executor.execute("s", self.record, _claim_decision())
        reason = self.executor.take_reason("s")
        return outcome, reason.text if reason is not None else ""

    def sent(self) -> list[bytes]:
        txid = self.outpoint.split(":")[0]
        return [r for r in self.chain.broadcasts if Transaction.from_hex(r).inputs[0].source_txid == txid]


@pytest.mark.parametrize("healthy_first", [True, False], ids=["healthy-first", "settled-first"])
async def test_a_settled_unlisted_covenant_leaves_the_pool_for_another_swap(healthy_first: bool) -> None:
    chain, pool = _Chain(), _pool(3)
    settled = (await _Swap().open(chain, pool)).settle_unlisted()
    healthy = await _Swap().open(chain, pool)
    if healthy_first:
        assert (await healthy.tick())[0] is ExecOutcome.BROADCAST
    said = [await settled.tick() for _ in range(5)]
    if not healthy_first:
        assert (await healthy.tick())[0] is ExecOutcome.BROADCAST
    sent = settled.sent()
    assert len(sent) == 5
    assert len(set(sent)) == 2 and set(sent[1:]) == {sent[1]}
    assert all(outcome is ExecOutcome.FAILED for outcome, _ in said)
    assert all("not shown unspent" in text and "may already be spent" in text for _, text in said)


async def test_a_listing_that_answers_clears_the_refusal_count() -> None:
    chain, pool = _Chain(), _pool(8)
    swap = await _Swap().open(chain, pool)
    chain.unlisted.add(swap.spk_hash)
    chain.refuse_next = 5
    for _ in range(3):
        await swap.tick()
    assert len(set(swap.sent())) == 2
    chain.unlisted.clear()
    await swap.tick()  # listed: a new fee input, as for any covenant
    await swap.tick()
    assert len(set(swap.sent())) == 4
    chain.unlisted.add(swap.spk_hash)
    chain.refuse_next = 5
    for _ in range(3):
        await swap.tick()
    assert len(set(swap.sent())) == 6  # two more, counted from zero


async def test_a_listed_covenant_takes_a_new_fee_input_after_every_refusal() -> None:
    chain, pool = _Chain(), _pool(4)
    swap = await _Swap().open(chain, pool)
    chain.refuse_next = 3
    for _ in range(3):
        _outcome, text = await swap.tick()
        assert "not shown unspent" not in text
    assert (await swap.tick())[0] is ExecOutcome.BROADCAST
    assert len(set(swap.sent())) == 4


async def test_a_second_fee_input_is_tried_after_one_refusal() -> None:
    chain, pool = _Chain(), _pool(5)
    swap = await _Swap().open(chain, pool)
    chain.unlisted.add(swap.spk_hash)
    chain.refuse_next = 1
    assert (await swap.tick())[0] is ExecOutcome.FAILED
    assert (await swap.tick())[0] is ExecOutcome.BROADCAST
    assert len(set(swap.sent())) == 2
    chain.refuse_next = 3
    for _ in range(3):  # a sent claim ends the run of refusals: two more inputs again
        await swap.tick()
    assert len(set(swap.sent())) == 4


async def test_re_sent_bytes_that_are_accepted_end_the_count() -> None:
    chain, pool = _Chain(), _pool(5)
    swap = await _Swap().open(chain, pool)
    chain.unlisted.add(swap.spk_hash)
    chain.refuse_next = 2
    await swap.tick()
    await swap.tick()
    assert (await swap.tick())[0] is ExecOutcome.BROADCAST
    sent = swap.sent()
    assert len(sent) == 3 and sent[1] == sent[2]
    await swap.tick()  # the count ended with the accepted re-send: a new fee input again
    assert len(set(swap.sent())) == 3


async def test_a_build_whose_listing_answers_clears_the_count() -> None:
    """One refusal with both reads failing, then one where only the executor's read fails."""
    chain, pool = _Chain(), _pool(5)
    swap = await _Swap().open(chain, pool)
    chain.refuse_next = 5
    chain.unlisted.add(swap.spk_hash)
    await swap.tick()
    chain.unlisted.clear()
    chain.fail_reads = {chain.listing_reads + 1}
    await swap.tick()
    chain.unlisted.add(swap.spk_hash)
    for _ in range(3):
        await swap.tick()
    assert len(set(swap.sent())) == 4


# --------------------------------------------------------------------------- past the refusal limit


async def _near_blocks(swap: _Swap) -> int:
    """A covenant age ten blocks short of the refund, inside the urgency horizon."""
    return swap.record.terms.t_rxd.value - 10


@pytest.mark.parametrize("near", [True, False], ids=["near-the-deadline", "far-from-it"])
async def test_past_the_limit_a_new_fee_input_is_taken_only_near_the_deadline(near: bool) -> None:
    chain, pool = _Chain(), _pool(6)
    swap = await _Swap().open(chain, pool)
    chain.unlisted.add(swap.spk_hash)
    age = await _near_blocks(swap) if near else 0
    chain.age(age)
    chain.sticky, chain.refuse_next = True, 2
    for _ in range(3):
        assert (await swap.tick())[0] is ExecOutcome.FAILED
    assert len(set(swap.sent())) == 2  # the third tick, in the same block, re-sent
    chain.age(age + 1)
    outcome, _text = await swap.tick()
    assert outcome is (ExecOutcome.BROADCAST if near else ExecOutcome.FAILED)
    assert len(set(swap.sent())) == (3 if near else 2)


async def test_a_spent_unlisted_covenant_takes_at_most_one_fee_input_per_block_near_the_deadline() -> None:
    chain, pool = _Chain(), _pool(40)
    swap = (await _Swap().open(chain, pool)).settle_unlisted()
    t_rxd = swap.record.terms.t_rxd.value
    for age in range(t_rxd - 16, t_rxd + 1):
        chain.age(age)
        for _ in range(4):
            await swap.tick()
    horizon_blocks = 6  # MarginPolicy.estimated(): 12 to 7 blocks left
    assert UNLISTED_UNTAKEN_LIMIT < len(set(swap.sent())) <= UNLISTED_UNTAKEN_LIMIT + horizon_blocks


async def _held_then_a_refusal(chain: _Chain, pool: CappedFeeWalletSource) -> tuple[_Swap, bytes]:
    """A claim held after a wrong echo, its one re-send used, then a rebuild refused."""
    swap = await _Swap().open(chain, pool, second_opinion_resend_ticks=1)
    chain.unlisted.add(swap.spk_hash)
    chain.mis_echo_next = True
    await swap.tick()
    chain.mis_echo_next = True
    await swap.tick()
    held = swap.sent()[0]
    chain.sticky, chain.refuse_next = True, 1
    await swap.tick()
    assert len(set(swap.sent())) == 2
    return swap, held


async def test_past_the_limit_the_held_claim_is_sent_first_and_alone_when_accepted() -> None:
    chain = _Chain()
    swap, held = await _held_then_a_refusal(chain, _pool(6))
    before = len(swap.sent())
    outcome, text = await swap.tick()
    assert outcome is ExecOutcome.BROADCAST and "accepted" in text
    assert swap.sent()[before:] == [held]


async def test_past_the_limit_the_held_claim_is_kept_until_something_is_accepted() -> None:
    chain = _Chain()
    swap, held = await _held_then_a_refusal(chain, _pool(6))
    chain.refused.add(held)
    before = len(swap.sent())
    outcome, text = await swap.tick()
    assert outcome is ExecOutcome.FAILED
    assert "the held claim and the last built claim were re-sent" in text
    assert swap.sent()[before:][0] == held and len(swap.sent()) == before + 2
    chain.refused.discard(held)
    assert (await swap.tick())[0] is ExecOutcome.BROADCAST
    assert swap.sent()[-1] == held


async def test_past_the_limit_the_last_built_claim_is_sent_when_the_held_one_is_refused() -> None:
    chain = _Chain()
    swap, held = await _held_then_a_refusal(chain, _pool(6))
    refused = swap.sent()[-1]
    chain.refused = {held}
    assert (await swap.tick())[0] is ExecOutcome.BROADCAST
    assert swap.sent()[-2:] == [held, refused]


async def test_a_pool_that_cannot_fund_a_rebuild_past_the_limit_re_sends_the_held_claim() -> None:
    chain = _Chain()
    swap, held = await _held_then_a_refusal(chain, _pool(2))
    chain.age(await _near_blocks(swap))
    outcome, text = await swap.tick()
    assert outcome is ExecOutcome.FAILED and "earlier claim bytes were re-sent instead" in text
    assert swap.sent()[-1] == held


async def test_a_re_send_the_server_already_has_is_said_in_words() -> None:
    chain = _Chain()
    swap = await _Swap().open(chain, _pool(5))
    chain.unlisted.add(swap.spk_hash)
    chain.refuse_next = 2
    await swap.tick()
    await swap.tick()
    chain.known = True
    outcome, text = await swap.tick()
    assert outcome is ExecOutcome.BROADCAST
    assert "already has it" in text and "None" not in text


class _Second:
    """A second operator's server. ``takes(claim, sends)`` says whether it takes the *claim*-th
    distinct claim it is sent (from 1), sent to it *sends* times so far (from 1)."""

    source_key = source_key("wss://second.example.org:50022")

    def __init__(self, takes: Any) -> None:
        self.takes = takes
        self.sent: list[bytes] = []

    async def broadcast(self, raw: bytes) -> str:
        self.sent.append(bytes(raw))
        claim = list(dict.fromkeys(self.sent)).index(bytes(raw)) + 1
        if not self.takes(claim, self.sent.count(bytes(raw))):
            raise PolicyRejection("node rejected the transaction: Missing inputs")
        return hash256(raw)[::-1].hex()

    async def get_transaction(self, txid: str) -> bytes:
        raise NetworkError("not found")


async def _refused_by_the_broadcast_client(chain: _Chain, second: _Second, **executor_kw: Any) -> _Swap:
    swap = await _Swap().open(chain, _pool(20), **executor_kw)
    swap.leg.chain_io = swap.leg.chain_io.with_second_opinion((second,))
    chain.unlisted.add(swap.spk_hash)
    chain.refuse_next = 1_000
    return swap


@pytest.mark.parametrize("near", [True, False], ids=["near-the-deadline", "far-from-it"])
async def test_a_re_send_only_a_second_operator_takes_keeps_the_refusal_count(near: bool) -> None:
    chain = _Chain()
    swap = await _refused_by_the_broadcast_client(chain, _Second(lambda _claim, sends: sends > 1))
    chain.age(await _near_blocks(swap) if near else 0)
    said = [await swap.tick() for _ in range(60)]
    distinct = len(set(swap.sent()))
    if near:  # one block: one more fee input after each full round of re-sends
        assert UNLISTED_UNTAKEN_LIMIT < distinct <= UNLISTED_UNTAKEN_LIMIT + 60 // SECOND_OPINION_RESEND_TICKS
    else:
        assert distinct == UNLISTED_UNTAKEN_LIMIT
    outcome, text = said[UNLISTED_UNTAKEN_LIMIT]
    assert outcome is ExecOutcome.DECLINED
    assert "held only by a second-opinion server" in text and "not shown unspent" in text


async def test_a_first_send_only_a_second_operator_takes_keeps_the_refusal_count() -> None:
    chain = _Chain()
    second = _Second(lambda claim, _sends: claim == 2)
    swap = await _refused_by_the_broadcast_client(chain, second, second_opinion_resend_ticks=1)
    for _ in range(12):
        await swap.tick()
    assert len(set(swap.sent())) == 2  # refused, then held by the second operator: two untaken


async def test_a_held_claim_the_broadcast_client_takes_ends_the_count() -> None:
    chain = _Chain()
    swap = await _refused_by_the_broadcast_client(chain, _Second(lambda claim, _sends: claim == 2))
    await swap.tick()
    await swap.tick()
    chain.refuse_next = 0
    assert "re-sent and accepted" in (await swap.tick())[1]
    chain.refuse_next = 1_000
    await swap.tick()
    await swap.tick()
    assert len(set(swap.sent())) == 4  # counted from zero: two more fee inputs


class _Quorum:
    """A depth quorum: each read takes the next of ``first``, then ``confs``."""

    def __init__(self, confs: int) -> None:
        self.confs = confs
        self.first: list[int] = []

    async def covenant_confirmations(self, outpoint: str) -> int:
        return self.first.pop(0) if self.first else self.confs


@pytest.mark.parametrize("probe", ["primary-depth-stands-still", "one-over-report"])
async def test_past_the_limit_a_fee_input_is_taken_without_a_new_block_near_the_deadline(probe: str) -> None:
    chain, quorum = _Chain(), _Quorum(0)
    swap = await _Swap().open(chain, _pool(6), rxd_depth_corroborator=quorum)
    chain.unlisted.add(swap.spk_hash)
    chain.sticky, chain.refuse_next = True, UNLISTED_UNTAKEN_LIMIT
    t_rxd = swap.record.terms.t_rxd.value
    start = t_rxd - 12  # inside the urgency horizon, which starts at t_rxd - 13
    chain.age(start)
    quorum.confs = start + 1
    if probe == "one-over-report":
        quorum.first = [start + 1, t_rxd - 7]
    outcomes = []
    for age in range(start, t_rxd - 6):  # t_rxd - 7 itself already reads squeezed
        if probe == "one-over-report":
            chain.age(age)
        quorum.confs = age + 1
        for _ in range(SECOND_OPINION_RESEND_TICKS):
            outcomes.append((await swap.tick())[0])
            if outcomes[-1] is ExecOutcome.BROADCAST:
                break
        if outcomes[-1] is ExecOutcome.BROADCAST:
            break
    assert outcomes[-1] is ExecOutcome.BROADCAST
    assert len(set(swap.sent())) == UNLISTED_UNTAKEN_LIMIT + 1


async def test_past_the_limit_a_claim_whose_send_failed_is_sent_again() -> None:
    chain = _Chain()
    swap = await _Swap().open(chain, _pool(8))
    chain.unlisted.add(swap.spk_hash)
    age = await _near_blocks(swap)
    chain.age(age)
    send, failing = chain.broadcast, [True]

    async def _broadcast(raw: bytes) -> str:
        if failing and failing.pop():
            chain.broadcasts.append(bytes(raw))
            raise TimeoutError("timed out")
        return await send(raw)

    chain.broadcast = _broadcast
    assert (await swap.tick())[0] is ExecOutcome.FAILED
    chain.sticky, chain.refuse_next = True, 1
    await swap.tick()
    await swap.tick()
    chain.age(age + 1)
    failing.append(True)
    assert (await swap.tick())[0] is ExecOutcome.FAILED
    good = swap.sent()[-1]
    assert (await swap.tick())[0] is ExecOutcome.BROADCAST
    assert swap.sent()[-1] == good
    assert len(set(swap.sent())) == 3


# --------------------------------------------------------------------------- what is counted


async def _tick_task(swap: _Swap, state: dict) -> tuple[ExecOutcome | None, str, str]:
    """One tick as its own task, so a fake server can cancel it: outcome, reason kind and text."""

    async def _run() -> tuple[ExecOutcome | None, str, str]:
        outcome = await swap.executor.execute("s", swap.record, _claim_decision())
        reason = swap.executor.take_reason("s")
        return (outcome, reason.kind, reason.text) if reason is not None else (outcome, "", "")

    state["task"] = asyncio.ensure_future(_run())
    try:
        return await state["task"]
    except asyncio.CancelledError:
        return None, "cancelled", ""


class _SecondServer(_Second):
    """A second operator's server that raises or cancels as *does* says."""

    def __init__(self, does: Any) -> None:
        self.does = does
        self.sent: list[bytes] = []

    async def broadcast(self, raw: bytes) -> str:
        self.sent.append(bytes(raw))
        await self.does(bytes(raw))
        return hash256(raw)[::-1].hex()


def _arrange(reason: str, swap: _Swap, state: dict) -> None:
    """Make every claim the broadcast client is sent go untaken in the way *reason* names."""
    chain, send = swap.chain, swap.chain.broadcast

    async def _raises(error: BaseException, raw: bytes) -> str:
        chain.broadcasts.append(bytes(raw))
        raise error

    def _primary(make: Any) -> None:
        async def _broadcast(raw: bytes) -> str:
            return await _raises(make(hash256(raw)[::-1].hex()), raw)

        chain.broadcast = _broadcast

    def _second(does: Any) -> None:
        swap.leg.chain_io = swap.leg.chain_io.with_second_opinion((_SecondServer(does),))

    async def _takes(raw: bytes) -> None:
        return None

    async def _takes_once(raw: bytes) -> None:
        if swap.leg.chain_io._second_opinion[0].sent.count(raw) > 1:
            raise PolicyRejection("node rejected the transaction: Missing inputs")

    async def _pin(raw: bytes) -> None:
        raise TlsPinMismatchError("TLS pin mismatch for second.example.org")

    async def _cancel(raw: bytes) -> None:
        state["task"].cancel()
        await asyncio.sleep(30)

    async def _cancelled(raw: bytes) -> str:
        chain.broadcasts.append(bytes(raw))
        state["task"].cancel()
        await asyncio.sleep(30)
        return await send(raw)

    if reason == "refused":
        return
    if reason == "transport-failure":
        _primary(lambda _txid: TimeoutError("timed out"))
    elif reason == "wrong-echo":
        _primary(lambda txid: BroadcastEchoMismatch(txid, "ff" * 32))
    elif reason == "pin-error-broadcast-client":
        _primary(lambda _txid: TlsPinMismatchError("TLS pin mismatch for the broadcast server"))
    elif reason == "pin-error-second-server":
        _second(_pin)
    elif reason == "second-server-only":
        _second(_takes)
    elif reason == "second-server-once":
        _second(_takes_once)
    elif reason == "cancelled":
        chain.broadcast = _cancelled
    elif reason == "wrong-echo-then-cancelled":
        _primary(lambda txid: BroadcastEchoMismatch(txid, "ff" * 32))
        _second(_cancel)
    else:
        assert reason == "wrong-echo-from-a-custom-chain-io"

        async def _bare(raw: bytes) -> str:
            return await _raises(BroadcastEchoMismatch(hash256(raw)[::-1].hex(), "ff" * 32), raw)

        swap.leg.chain_io.broadcast = _bare


_UNTAKEN = [
    "refused",
    "transport-failure",
    "wrong-echo",
    "wrong-echo-from-a-custom-chain-io",
    "pin-error-broadcast-client",
    "pin-error-second-server",
    "second-server-only",
    "second-server-once",
    "cancelled",
    "wrong-echo-then-cancelled",
]


@pytest.mark.parametrize("near", [True, False], ids=["near-the-deadline", "far-from-it"])
@pytest.mark.parametrize("reason", _UNTAKEN)
async def test_every_untaken_claim_is_counted(reason: str, near: bool) -> None:
    chain, state = _Chain(), {}
    swap = (await _Swap().open(chain, _pool(40))).settle_unlisted()
    chain.age(await _near_blocks(swap) if near else 0)
    _arrange(reason, swap, state)
    for _ in range(60):
        await _tick_task(swap, state)
    distinct = len(set(swap.sent()))
    if near:
        assert UNLISTED_UNTAKEN_LIMIT < distinct <= UNLISTED_UNTAKEN_LIMIT + 60 // SECOND_OPINION_RESEND_TICKS
    else:
        assert distinct == UNLISTED_UNTAKEN_LIMIT


@pytest.mark.parametrize("server", ["pin-error-broadcast-client", "pin-error-second-server"])
async def test_a_pin_error_is_reported_on_every_tick_that_meets_it(server: str) -> None:
    chain, state = _Chain(), {}
    swap = (await _Swap().open(chain, _pool(8))).settle_unlisted()
    _arrange(server, swap, state)
    for _ in range(8):
        outcome, kind, text = await _tick_task(swap, state)
        assert (outcome, kind) == (ExecOutcome.FAILED, "broadcast_failed")
        assert "TLS pin mismatch" in text


@pytest.mark.parametrize("bad", ["refused", "below-the-floor"])
async def test_near_the_deadline_the_good_fee_input_behind_bad_ones_is_reached(bad: str) -> None:
    chain = _Chain()
    good = _pool(6)
    inputs = list(good._CappedFeeWalletSource__pool)
    if bad == "below-the-floor":
        inputs[2:5] = [dataclasses.replace(i, value=1_000) for i in inputs[2:5]]
    pool = CappedFeeWalletSource(inputs, total_cap_photons=10_000_000 * 6)
    swap = await _Swap().open(chain, pool)
    chain.unlisted.add(swap.spk_hash)
    chain.age(await _near_blocks(swap))
    chain.sticky, chain.refuse_next = True, 2
    outcomes = []
    while len(outcomes) < 60 and ExecOutcome.BROADCAST not in outcomes:
        outcomes.append((await swap.tick())[0])
    assert outcomes[-1] is ExecOutcome.BROADCAST
    # two refused, the re-sends, then one tick per fee input: none of those builds a claim, so none
    # restarts the re-send count
    after = 1 if bad == "refused" else 4
    assert len(outcomes) == UNLISTED_UNTAKEN_LIMIT + SECOND_OPINION_RESEND_TICKS + after


async def test_a_refilled_pool_near_the_deadline_is_used_on_the_next_tick() -> None:
    chain = _Chain()
    swap = await _Swap().open(chain, _pool(2))
    chain.unlisted.add(swap.spk_hash)
    chain.age(await _near_blocks(swap))
    chain.sticky, chain.refuse_next = True, 2
    for _ in range(UNLISTED_UNTAKEN_LIMIT + SECOND_OPINION_RESEND_TICKS + 3):
        await swap.tick()
    swap.leg.fee_source = _pool(1)
    assert (await swap.tick())[0] is ExecOutcome.BROADCAST


async def test_held_bytes_and_the_last_built_ones_keep_reaching_the_broadcast_client() -> None:
    chain = _Chain()
    second = _Second(lambda _claim, _sends: True)
    swap = await _refused_by_the_broadcast_client(chain, second, second_opinion_resend_ticks=1)
    for _ in range(3):  # held by the second server, re-sent once, then a second claim
        await swap.tick()
    held, last = dict.fromkeys(swap.sent())
    for _ in range(3):
        before = len(swap.sent())
        outcome, text = await swap.tick()
        assert outcome is ExecOutcome.DECLINED and text.count("held only by a second-opinion server") == 2
        assert swap.sent()[before:] == [held, last]


async def test_an_exhausted_pool_re_sends_a_claim_whose_send_failed() -> None:
    chain, state = _Chain(), {}
    swap = await _Swap().open(chain, _pool(1))
    chain.unlisted.add(swap.spk_hash)
    _arrange("transport-failure", swap, state)
    await swap.tick()
    _outcome, text = await swap.tick()
    assert "earlier claim bytes were re-sent instead" in text
    assert len(swap.sent()) == 2 and swap.sent()[0] == swap.sent()[1]


async def test_a_custom_chain_io_mismatch_at_the_limit_does_not_promise_a_rebuild() -> None:
    chain, state = _Chain(), {}
    swap = (await _Swap().open(chain, _pool(3))).settle_unlisted()
    _arrange("wrong-echo-from-a-custom-chain-io", swap, state)
    texts = [(await swap.tick())[1] for _ in range(UNLISTED_UNTAKEN_LIMIT)]
    assert "rebuilding next tick" in texts[0]
    assert "re-sending the same bytes next tick" in texts[-1]


# --------------------------------------------------------------------------- the coordinator


def _coordinator(chain: _Chain, outpoint_of_spk: Any = None) -> tuple[SwapCoordinator, Any, bytes]:
    terms = _rxd_terms(amount=_VALUE)
    leg = RadiantCovenantLeg(
        network="bcrt",
        taker_pkh=_TAKER_PKH,
        maker_pkh=_MAKER_PKH,
        chain_io=RadiantChainIO(chain),
        fee_source=_pool(3),
    )
    cov = leg._build_covenant(terms)
    outpoint = chain.fund(cov.funded_spk, _VALUE)
    coord = SwapCoordinator.__new__(SwapCoordinator)
    coord.radiant_leg = leg
    coord.record = SwapRecord(
        state=SwapState.SECRET_REVEALED,
        terms=terms,
        radiant_covenant_outpoint=outpoint,
        radiant_covenant_spk_hex=cov.funded_spk.hex(),
    )
    return coord, leg, hashlib.sha256(cov.funded_spk).digest()[::-1]


_P = b"\xaa" * 32


async def _mis_echoed_claim(chain: _Chain) -> tuple[SwapCoordinator, Any]:
    coord, leg, spk_hash = _coordinator(chain)
    chain.mis_echo_next = True
    with pytest.raises(BroadcastEchoMismatch):
        await coord._claim_asset_once(_P)
    chain.unlisted.add(spk_hash)
    return coord, leg


@pytest.mark.parametrize("client", [_HistoryChain, _Chain], ids=["spend-read", "one-chain-io"])
async def test_an_unreadable_covenant_gets_the_same_claim_bytes_again(client: type[_Chain]) -> None:
    chain = client()
    coord, _leg = await _mis_echoed_claim(chain)
    await coord._claim_asset_once(_P)
    assert len(chain.broadcasts) == 2 and chain.broadcasts[0] == chain.broadcasts[1]
    assert coord._mismatched_claim_txid is None


@pytest.mark.parametrize("client", [_HistoryChain, _Chain], ids=["spend-read", "one-chain-io"])
async def test_a_refused_re_send_says_the_covenant_could_not_be_read(client: type[_Chain]) -> None:
    chain = client()
    coord, _leg = await _mis_echoed_claim(chain)
    chain.refuse_next = 1
    with pytest.raises(NetworkError, match="could not be read") as caught:
        await coord._claim_asset_once(_P)
    assert "no longer reads unspent" not in str(caught.value)
    assert len(chain.broadcasts) == 2 and coord._mismatched_claim_txid is not None


@pytest.mark.parametrize("client", [_HistoryChain, _Chain], ids=["spend-read", "one-chain-io"])
async def test_a_re_send_the_node_already_has_counts_as_sent(client: type[_Chain]) -> None:
    """The first claim relayed though its reply named another txid: the node says it has it."""
    chain = client()
    coord, _leg = await _mis_echoed_claim(chain)
    chain.known = True
    await coord._claim_asset_once(_P)
    assert len(chain.broadcasts) == 2 and chain.broadcasts[0] == chain.broadcasts[1]
    assert coord._mismatched_claim_txid is None


async def test_an_unreadable_covenant_with_no_held_bytes_sends_nothing() -> None:
    chain = _HistoryChain()
    coord, _leg = await _mis_echoed_claim(chain)
    coord._mismatched_claim_raw = None
    with pytest.raises(NetworkError, match="could not be read"):
        await coord._claim_asset_once(_P)
    assert len(chain.broadcasts) == 1


def _disagreeing(leg: Any, monkeypatch) -> None:
    from pyrxd.gravity.radiant_leg import CovenantSpend, CovenantSpendKind

    async def _disagree(record, *, burial_blocks):
        return CovenantSpend(CovenantSpendKind.UNKNOWN, "the sources disagree", sources=("a", "b"), operators=2)

    monkeypatch.setattr(leg, "covenant_spend", _disagree)


async def test_sources_that_answer_and_disagree_get_the_same_claim_bytes_again(monkeypatch) -> None:
    chain = _HistoryChain()
    coord, leg = await _mis_echoed_claim(chain)
    _disagreeing(leg, monkeypatch)
    await coord._claim_asset_once(_P)
    assert len(chain.broadcasts) == 2 and chain.broadcasts[0] == chain.broadcasts[1]
    assert coord._mismatched_claim_txid is None


async def test_a_refused_re_send_after_a_disagreement_names_it(monkeypatch, caplog) -> None:
    chain = _HistoryChain()
    coord, leg = await _mis_echoed_claim(chain)
    _disagreeing(leg, monkeypatch)
    chain.refuse_next = 1
    with pytest.raises(NetworkError, match="the sources disagree") as caught:
        await coord._claim_asset_once(_P)
    assert "Nothing was sent" not in str(caught.value) and "Nothing was sent" not in caplog.text
    assert coord._mismatched_claim_txid is not None


class _LongHistoryChain(_HistoryChain):
    """A script history with more transactions than the leg reads."""

    async def get_history(self, script_hash: bytes) -> list[dict]:
        own = self.outpoints[bytes(script_hash)].split(":")[0]
        return [{"tx_hash": own}] + [{"tx_hash": hashlib.sha256(bytes([i])).hexdigest()} for i in range(65)]


async def test_a_long_script_history_still_gets_the_same_claim_bytes_again() -> None:
    chain = _LongHistoryChain()
    coord, _leg, _spk_hash = _coordinator(chain)
    chain.mis_echo_next = True
    with pytest.raises(BroadcastEchoMismatch):
        await coord._claim_asset_once(_P)
    await coord._claim_asset_once(_P)
    assert len(chain.broadcasts) == 2 and chain.broadcasts[0] == chain.broadcasts[1]


@pytest.mark.parametrize("client", [_HistoryChain, _Chain], ids=["spend-read", "one-chain-io"])
async def test_a_recorded_refund_over_an_unreadable_covenant_names_the_way_out(client: type[_Chain]) -> None:
    chain = client()
    coord, _leg, spk_hash = _coordinator(chain)
    coord.record = dataclasses.replace(coord.record, state=SwapState.MAKER_STALLS, asset_refund_txid="ab" * 32)
    chain.unlisted.add(spk_hash)
    with pytest.raises(NetworkError, match="could not be read") as caught:
        await coord._refund_asset_on_stall_once()
    assert "swap build-refund --covenant-outpoint" in str(caught.value)
    assert "no longer reads unspent" not in str(caught.value)
    assert chain.broadcasts == []


# --------------------------------------------------------------------------- the client


async def test_the_library_is_given_the_reply_limit() -> None:
    from pyrxd.network import electrumx
    from tests.test_covenant_lookup_large_listing import _running

    async with _running() as state:
        client = ElectrumXClient([state.url], allow_insecure=True, timeout=20.0)
        try:
            await client.call_extension("test.ping")
            protocol = client._ws.protocol
            # websockets 15 names the attribute ``max_size``.
            name = "max_message_size" if hasattr(protocol, "max_message_size") else "max_size"
            assert getattr(protocol, name) == electrumx._MAX_RESPONSE_BYTES
        finally:
            await client.close()


# --------------------------------------------------------------------------- the two-host runners


class _Captured(Exception):
    pass


@pytest.mark.parametrize("source", ["record", "option"])
@pytest.mark.parametrize("phase", [("taker", "claim"), ("maker", "refund")], ids=["claim", "refund"])
@pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
async def test_the_runners_pass_the_covenant_outpoint_to_the_anchor_read(
    name: str, phase: tuple[str, str], source: str, tmp_path: Path, monkeypatch
) -> None:
    role, step = phase
    eth = name == "eth_swap_two_host"
    args, terms, io_dir, leg, _stop_at = two_host._phase_scenario(name, tmp_path, role=role, phase=step)
    if step == "refund":
        claim = io_dir / "maker_claim.json"
        claim.unlink(missing_ok=True)
    if source == "record":
        state = SwapState.BOTH_LOCKED
        await two_host._seed(args, two_host._seeded_record(terms, io_dir, eth=eth, state=state, maker=role == "maker"))
        expected = two_host._FAKE_COVENANT_OUTPOINT
    else:
        expected = "ee" * 32 + ":1"
        args.covenant_outpoint = expected
    mod = two_host._load(name)
    wire = two_host._wire_eth if eth else two_host._wire_btc
    wire(mod, monkeypatch, counter_leg=leg)
    two_host._wire_rxd_height(mod, monkeypatch, tip=1_120, locked_at=1_000)
    seen: list[str | None] = []

    async def _anchor(rxd_leg, **kw):
        seen.append(kw.get("pin_outpoint"))
        raise _Captured

    monkeypatch.setattr(mod, "resolve_asset_locked_at_height", _anchor)
    with pytest.raises(_Captured):
        await mod._DISPATCH[(role, step)](two_host._with_fee(argparse.Namespace(**vars(args))))
    assert seen == [expected]


def test_the_runners_parse_the_covenant_outpoint(monkeypatch) -> None:
    outpoint = "ee" * 32 + ":1"
    btc = two_host._load("btc_swap_two_host")
    assert btc._build_parser().parse_args(["--covenant-outpoint", outpoint]).covenant_outpoint == outpoint
    eth = two_host._load("eth_swap_two_host")
    monkeypatch.setattr("sys.argv", ["x", "--covenant-outpoint", outpoint])
    assert eth._args().covenant_outpoint == outpoint


async def test_the_anchor_read_pins_the_outpoint_and_survives_a_failed_listing() -> None:
    shared = two_host._shared()
    chain = _Chain()
    coord, leg, spk_hash = _coordinator(chain)
    chain.unlisted.add(spk_hash)
    kwargs = {
        "covenant_spk": bytes.fromhex(coord.record.radiant_covenant_spk_hex),
        "expected_photons": _VALUE,
        "explicit": 0,
        "now_rxd_height": _TIP,
    }
    with pytest.raises(NetworkError):
        await shared.resolve_asset_locked_at_height(leg, **kwargs)
    pin = coord.record.radiant_covenant_outpoint
    assert await shared.resolve_asset_locked_at_height(leg, pin_outpoint=pin, **kwargs) == _TIP


@pytest.mark.parametrize("anchor", [0, 1_000], ids=["anchor-read", "anchor-given"])
@pytest.mark.parametrize("phase", [("taker", "claim"), ("maker", "refund")], ids=["claim", "refund"])
@pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
async def test_a_covenant_outpoint_is_read_from_the_chain_before_anything_is_persisted(
    name: str, phase: tuple[str, str], anchor: int, tmp_path: Path, monkeypatch
) -> None:
    role, step = phase
    eth = name == "eth_swap_two_host"
    args, terms, io_dir, leg, stop_at = two_host._phase_scenario(name, tmp_path, role=role, phase=step)
    if step == "refund":
        (io_dir / "maker_claim.json").unlink(missing_ok=True)
    args.asset_locked_at_height = anchor
    spk = bytes.fromhex(json.loads((io_dir / "envelope.json").read_text())["covenant_spk_hex"])
    chain = _Chain()
    chain.raw, chain.outpoints = {}, {}
    txid, raw = _funding(spk, terms.radiant_amount)
    chain.raw[txid] = raw

    async def _listed(script_hash: bytes) -> list[Any]:
        return [argparse.Namespace(tx_hash=txid, tx_pos=0, value=terms.radiant_amount, height=_TIP)]

    chain.get_utxos = _listed
    real = RadiantChainIO(chain)

    async def _find(self, *a: Any, **k: Any):
        return await real.find_covenant_utxo(*a, **k)

    monkeypatch.setattr(two_host._FakeChainIO, "find_covenant_utxo", _find)

    async def _run() -> None:
        await two_host._run_phase(name, args, monkeypatch, role=role, phase=step, counter_leg=leg, stop_at=stop_at)

    async def _refused(value: str, match: str) -> None:
        args.covenant_outpoint = value
        with pytest.raises(SystemExit, match=match):
            await _run()

    path = two_host._record_path(args)
    wrong = "ee" * 32 + ":0"
    garbage = ["nonsense", "ab:0", f"{txid}:-1", f"{txid}:x", f"{txid}:4294967296", f"{txid}:0\n"]
    for value in garbage:
        await _refused(value, "--covenant-outpoint .* is not TXID:VOUT")
    await _refused(wrong, "--covenant-outpoint .* was not accepted")
    assert not path.exists()

    state = SwapState.BTC_LOCKED if step == "claim" else SwapState.BOTH_LOCKED
    seeded = two_host._seeded_record(terms, io_dir, eth=eth, state=state, maker=role == "maker")
    await two_host._seed(args, dataclasses.replace(seeded, radiant_covenant_outpoint=None))
    before = path.read_bytes()
    for value in ("nonsense", wrong):
        await _refused(value, "--covenant-outpoint")
        assert path.read_bytes() == before

    args.covenant_outpoint = f"{txid.upper()}:0"
    await _run()
    assert two_host._read_back(args).radiant_covenant_outpoint == f"{txid}:0"


# --------------------------------------------------------------------------- closing a connection


@contextlib.asynccontextmanager
async def _server_that_never_closes(first_reply_bytes: int):
    """A websocket server that answers ``pong``, and never answers a close. Its first connection
    answers the first request with a message of *first_reply_bytes* when that is not 0."""
    connections = 0
    writers: list[asyncio.StreamWriter] = []

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal connections
        connections += 1
        mine = connections
        writers.append(writer)
        head = await reader.readuntil(b"\r\n\r\n")
        key = re.search(rb"(?i)sec-websocket-key:\s*(\S+)", head).group(1)
        accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
        writer.write(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n"
        )
        with contextlib.suppress(asyncio.IncompleteReadError, ConnectionError):
            while True:
                first, second = await reader.readexactly(2)
                size = second & 0x7F
                if size == 126:
                    size = int.from_bytes(await reader.readexactly(2), "big")
                mask = await reader.readexactly(4)
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(await reader.readexactly(size)))
                if first & 0x0F != 1:  # not text: a close or a ping gets no answer
                    continue
                if mine == 1 and first_reply_bytes:
                    reply = b"a" * first_reply_bytes
                else:
                    reply = json.dumps({"id": json.loads(payload)["id"], "result": "pong"}).encode()
                length = bytes([len(reply)]) if len(reply) < 126 else b"\x7e" + len(reply).to_bytes(2, "big")
                writer.write(b"\x81" + length + reply)

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    try:
        yield f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    finally:
        for writer in writers:
            writer.close()
        server.close()
        await server.wait_closed()


async def test_an_oversized_reply_from_a_server_that_never_closes_fails_quickly(monkeypatch) -> None:
    from pyrxd.network import electrumx

    monkeypatch.setattr(electrumx, "_MAX_RESPONSE_BYTES", 1_000)
    async with _server_that_never_closes(2_000) as url:
        client = ElectrumXClient([url], allow_insecure=True, timeout=30.0)
        try:
            started = time.monotonic()
            with pytest.raises(NetworkError, match="exceeds maximum allowed size"):
                await client.call_extension("test.ping")
            assert time.monotonic() - started < 8
            assert await client.call_extension("test.ping") == "pong"
        finally:
            await client.close()


async def test_closing_does_not_wait_long_for_a_server_that_never_closes() -> None:
    async with _server_that_never_closes(0) as url:
        client = ElectrumXClient([url], allow_insecure=True, timeout=20.0)
        assert await client.call_extension("test.ping") == "pong"
        started = time.monotonic()
        await client.close()
        assert time.monotonic() - started < 6


# --------------------------------------------------------------------------- what the page says happens next


async def _held_from_a_listed_build(**executor_kw: Any) -> tuple[_Chain, _Swap]:
    chain = _Chain()
    swap = await _Swap().open(chain, _pool(8), **executor_kw)
    chain.mis_echo_next = True
    assert "re-sending the same bytes next tick" in (await swap.tick())[1]
    return chain, swap


@pytest.mark.parametrize("mismatch", ["with-the-bytes", "from-a-custom-chain-io"])
async def test_a_mismatch_beside_an_earlier_held_claim_says_the_earlier_one_is_re_sent(mismatch: str) -> None:
    chain, swap = await _held_from_a_listed_build()
    first = swap.sent()[0]
    chain.unlisted.add(swap.spk_hash)
    chain.age(await _near_blocks(swap))  # a new block near the deadline: a second claim is built
    send = swap.leg.chain_io.broadcast
    if mismatch == "with-the-bytes":
        chain.mis_echo_next = True
    else:

        async def _bare(raw: bytes) -> str:
            chain.broadcasts.append(bytes(raw))
            raise BroadcastEchoMismatch(hash256(raw)[::-1].hex(), "ff" * 32)

        swap.leg.chain_io.broadcast = _bare
    _outcome, text = await swap.tick()
    assert swap.sent()[-1] != first
    assert "the earlier claim stays held and is re-sent until the next block, then rebuilding" in text
    assert "the same bytes" not in text and "rebuilding next tick" not in text
    swap.leg.chain_io.broadcast = send
    before = len(swap.sent())
    await swap.tick()
    assert swap.sent()[before:] == [first]


async def test_a_mismatch_after_the_held_claim_ran_out_says_a_new_one_is_built() -> None:
    chain, swap = await _held_from_a_listed_build(second_opinion_resend_ticks=1)
    chain.mis_echo_next = True
    await swap.tick()  # the one re-send
    chain.unlisted.add(swap.spk_hash)
    chain.mis_echo_next = True
    _outcome, text = await swap.tick()
    assert "the earlier claim stays held; rebuilding next tick" in text
    assert "the same bytes" not in text
    await swap.tick()
    assert len(set(swap.sent())) == 3


async def test_a_mismatch_at_the_limit_beside_a_held_claim_says_both_are_re_sent() -> None:
    chain = _Chain()
    swap = await _Swap().open(chain, _pool(8), second_opinion_resend_ticks=1)
    chain.unlisted.add(swap.spk_hash)
    for _ in range(2):  # the first claim, then its one re-send
        chain.mis_echo_next = True
        await swap.tick()
    chain.mis_echo_next = True
    _outcome, text = await swap.tick()
    assert "the earlier claim stays held; it and this one are re-sent next tick" in text
    first, second = dict.fromkeys(swap.sent())
    before = len(swap.sent())
    chain.refuse_next = 2  # refused, so the re-send does not stop at the first
    await swap.tick()
    assert swap.sent()[before:] == [first, second]


@pytest.mark.parametrize("without", [1, 2])
async def test_a_mismatch_at_the_limit_promises_a_rebuild_only_where_one_can_follow(monkeypatch, without: int) -> None:
    """Near the deadline, with one or two servers answering without the output."""
    chain = _Chain()
    swap = await _Swap().open(chain, _pool(8), second_opinion_resend_ticks=1)
    real = swap.leg.chain_io.find_covenant_utxo

    async def find(*a: Any, **k: Any) -> Any:
        outpoint, value, height = await real(*a, **k)
        return UnlistedOutpoint(outpoint, without=without, failed=1), value, height

    monkeypatch.setattr(swap.leg.chain_io, "find_covenant_utxo", find)
    texts: list[str] = []
    for n in range(2):  # two claims, each built on a new block
        chain.age(await _near_blocks(swap) + n)
        chain.mis_echo_next = True
        texts.append((await swap.tick())[1])
    assert len(set(swap.sent())) == 2
    assert "until the next block, then rebuilding" in texts[0]
    assert ("then rebuilding" in texts[1]) == (without == 1), texts[1]
    chain.age(await _near_blocks(swap) + 2)
    await swap.tick()
    assert len(set(swap.sent())) == (3 if without == 1 else 2)


# --------------------------------------------------------------------------- the held re-send's page


@pytest.mark.parametrize("listed", [True, False], ids=["listed", "unlisted"])
@pytest.mark.parametrize(
    ("answer", "said"),
    [
        ("refused", "held claim refused by every server"),
        ("transport", "held claim re-send failed"),
        ("mismatch", "held claim re-send echo mismatch"),
        ("second-only", "held on one server's word only"),
        ("taken", "held claim now taken by the broadcast client"),
    ],
)
async def test_a_held_re_send_says_once_when_the_covenant_was_not_listed(answer: str, said: str, listed: bool) -> None:
    chain, swap = await _held_from_a_listed_build()
    if not listed:
        chain.unlisted.add(swap.spk_hash)
    if answer in ("refused", "second-only"):
        chain.refuse_next = 1
    if answer == "second-only":
        swap.leg.chain_io = swap.leg.chain_io.with_second_opinion((_Second(lambda _claim, _sends: True),))
    elif answer == "mismatch":
        chain.mis_echo_next = True
    elif answer == "transport":

        async def _timeout(raw: bytes) -> str:
            raise TimeoutError("timed out")

        chain.broadcast = _timeout
    _outcome, text = await swap.tick()
    assert said in text
    assert text.count("not shown unspent") == (0 if listed else 1)


async def test_a_held_claim_re_sent_for_an_exhausted_pool_says_it_once() -> None:
    chain = _Chain()
    swap = await _Swap().open(chain, _pool(1))
    chain.mis_echo_next = True
    await swap.tick()
    chain.unlisted.add(swap.spk_hash)
    chain.age(await _near_blocks(swap))
    chain.refuse_next = 1
    _outcome, text = await swap.tick()
    assert "the held claim was re-sent instead" in text
    assert text.count("not shown unspent") == 1


# --------------------------------------------------------------------------- the build's own listing state


async def _second_takes(chain: _Chain, takes: Any) -> _Swap:
    """The broadcast client refuses everything and ``takes`` says what the second operator takes.
    A held claim is re-sent once before the next build."""
    swap = await _Swap().open(chain, _pool(20), second_opinion_resend_ticks=1)
    swap.leg.chain_io = swap.leg.chain_io.with_second_opinion((_Second(takes),))
    chain.refuse_next = 1_000
    return swap


async def _claims_built_once_unlisted(swap: _Swap, ticks: int = 12) -> int:
    swap.chain.unlisted.add(swap.spk_hash)
    for _ in range(ticks):
        await swap.tick()
    return len(set(swap.sent()))


async def test_a_claim_built_unlisted_is_counted_though_the_tick_read_the_listing() -> None:
    chain = _Chain()
    swap = await _second_takes(chain, lambda _claim, _sends: True)
    chain.fail_reads = {chain.listing_reads + 2}  # the tick's read answers, the build's fails
    _outcome, text = await swap.tick()
    assert "not shown unspent" in text
    assert await _claims_built_once_unlisted(swap) == UNLISTED_UNTAKEN_LIMIT


async def test_a_claim_built_listed_is_not_counted_though_the_tick_read_failed() -> None:
    chain = _Chain()
    swap = await _second_takes(chain, lambda claim, _sends: claim >= 2)
    chain.unlisted.add(swap.spk_hash)
    await swap.tick()  # refused by both: one claim counted
    chain.unlisted.clear()
    chain.fail_reads = {chain.listing_reads + 1}  # the tick's read fails, the build's answers
    _outcome, text = await swap.tick()
    assert "held only" not in text and "not shown unspent" not in text
    assert await _claims_built_once_unlisted(swap) == 2 + UNLISTED_UNTAKEN_LIMIT


@pytest.mark.parametrize("unlisted", [True, False], ids=["both-unlisted", "both-listed"])
async def test_when_both_reads_agree_a_second_operator_claim_is_counted_only_if_unlisted(unlisted: bool) -> None:
    chain = _Chain()
    swap = await _second_takes(chain, lambda _claim, _sends: True)
    if unlisted:
        chain.unlisted.add(swap.spk_hash)
    said = [await swap.tick() for _ in range(12)]
    assert ("not shown unspent" in said[0][1]) is unlisted
    assert (len(set(swap.sent())) == UNLISTED_UNTAKEN_LIMIT) is unlisted


async def test_a_txid_without_the_build_state_is_counted_from_the_tick_read(monkeypatch) -> None:
    chain = _Chain()
    swap = await _second_takes(chain, lambda _claim, _sends: True)
    claim_asset = swap.leg.claim_asset

    async def _bare(record: Any, preimage: bytes) -> str:
        txid = await claim_asset(record, preimage)
        return SecondOpinionTxid(str(txid), txid.raw)

    monkeypatch.setattr(swap.leg, "claim_asset", _bare)
    chain.unlisted.add(swap.spk_hash)
    _outcome, text = await swap.tick()
    assert "not shown unspent" not in text
    assert await _claims_built_once_unlisted(swap) == UNLISTED_UNTAKEN_LIMIT


class _Seen:
    def __init__(self) -> None:
        self.keys: set[bytes] = set()

    def has_seen(self, key: bytes) -> bool:
        return key in self.keys

    def mark_seen(self, key: bytes) -> None:
        self.keys.add(key)


@pytest.mark.parametrize("path", ["unlisted", "held"])
async def test_an_accepted_re_send_is_marked_seen(path: str) -> None:
    chain, seen = _Chain(), _Seen()
    if path == "unlisted":
        swap = await _Swap().open(chain, _pool(5), seen_store=seen)
        chain.unlisted.add(swap.spk_hash)
        chain.refuse_next = 2
        await swap.tick()
        await swap.tick()
    else:
        swap = await _Swap().open(chain, _pool(5), seen_store=seen)
        swap.leg.chain_io = swap.leg.chain_io.with_second_opinion((_Second(lambda _claim, _sends: True),))
        chain.refuse_next = 1
        await swap.tick()
    assert seen.keys == set()
    assert (await swap.tick())[0] in (ExecOutcome.BROADCAST, ExecOutcome.DECLINED)
    sends = len(swap.sent())
    outcome, text = await swap.tick()
    assert outcome is ExecOutcome.DECLINED and "already broadcast" in text
    assert len(swap.sent()) == sends
