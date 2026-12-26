"""What the claim executor, the coordinator and the two-host runners do when a covenant's listing
fails. The leg and chain IO are the real ones; the chain behind them is a fake client."""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import os
from pathlib import Path
from typing import Any

import pytest

from pyrxd.gravity.capped_fee_source import CappedFeeWalletSource
from pyrxd.gravity.htlc_covenant import build_htlc_covenant_rxd
from pyrxd.gravity.htlc_spend import FeeInput
from pyrxd.gravity.radiant_leg import RadiantChainIO, RadiantCovenantLeg
from pyrxd.gravity.swap_coordinator import MarginPolicy, SwapCoordinator
from pyrxd.gravity.swap_state import SwapRecord, SwapState
from pyrxd.gravity.watch import ClaimExecutor, ExecOutcome
from pyrxd.hash import hash256
from pyrxd.keys import PrivateKey
from pyrxd.network.electrumx import ElectrumXClient
from pyrxd.security.errors import BroadcastEchoMismatch, NetworkError, PolicyRejection
from pyrxd.transaction.transaction import Transaction
from tests import test_two_host_recovery_phases as two_host
from tests.test_covenant_lookup_large_listing import _funding
from tests.test_radiant_leg import _MAKER_PKH, _TAKER_PKH, _rxd_terms
from tests.test_watch_claim_executor import _build_real_claim, _claim_decision, _FakeBytesSource, _FakeStatusSource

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

    async def get_tip_height(self) -> int:
        return _TIP

    async def get_transaction_verbose(self, txid: str) -> dict:
        if str(txid) not in self.raw:
            raise NetworkError("No such mempool or blockchain transaction")
        return {"txid": str(txid), "confirmations": 1}

    async def broadcast(self, raw: bytes) -> str:
        self.broadcasts.append(bytes(raw))
        txid = hash256(raw)[::-1].hex()
        if self.mis_echo_next:
            self.mis_echo_next = False
            raise BroadcastEchoMismatch(txid, "ff" * 32)
        spent = Transaction.from_hex(raw).inputs[0]
        if f"{spent.source_txid}:{spent.source_output_index}" in self.spent or self.refuse_next:
            self.refuse_next = max(self.refuse_next - 1, 0)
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

    async def open(self, chain: _Chain, pool: CappedFeeWalletSource) -> _Swap:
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


async def test_an_unreadable_covenant_with_no_held_bytes_sends_nothing() -> None:
    chain = _HistoryChain()
    coord, _leg = await _mis_echoed_claim(chain)
    coord._mismatched_claim_raw = None
    with pytest.raises(NetworkError, match="could not be read"):
        await coord._claim_asset_once(_P)
    assert len(chain.broadcasts) == 1


async def test_sources_that_answer_and_disagree_get_nothing_re_sent(monkeypatch) -> None:
    from pyrxd.gravity.radiant_leg import CovenantSpend, CovenantSpendKind

    chain = _HistoryChain()
    coord, leg = await _mis_echoed_claim(chain)

    async def _disagree(record, *, burial_blocks):
        return CovenantSpend(CovenantSpendKind.UNKNOWN, "the sources disagree", sources=("a", "b"), operators=2)

    monkeypatch.setattr(leg, "covenant_spend", _disagree)
    with pytest.raises(NetworkError, match="the sources disagree"):
        await coord._claim_asset_once(_P)
    assert len(chain.broadcasts) == 1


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
            assert client._ws.protocol.max_message_size == electrumx._MAX_RESPONSE_BYTES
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
