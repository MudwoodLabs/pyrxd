"""``--arm-claim``: the autonomous claim armed from the watchtower's own entry point.

Everything goes through ``_amain``. The fakes sit at the network clients: the ElectrumX client, the
BTC funding sources, the Esplora reads and the refund broadcaster. Keys are generated, the BTC claim
is a real signed transaction (``tests._fake_btc_chain``) and the Radiant claim is the real one the
leg builds.
"""

from __future__ import annotations

import asyncio
import gc
import hashlib
import json
import logging
import os
import socket
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import websockets

from pyrxd.btc_wallet import taproot as t
from pyrxd.constants import GENESIS_BLOCK_HASHES, Network
from pyrxd.gravity.htlc_covenant import (
    build_htlc_covenant_ft,
    build_htlc_covenant_nft,
    build_htlc_covenant_rxd,
)
from pyrxd.gravity.radiant_leg import RadiantChainIO
from pyrxd.gravity.swap_coordinator import MarginPolicy
from pyrxd.gravity.swap_state import NegotiatedTerms, RecordRole, SwapRecord, SwapState
from pyrxd.gravity.watch import CallbackAlertChannel, Decision, ExecOutcome, Intent, adapters, claim_arming
from pyrxd.gravity.watch import run as w
from pyrxd.gravity.watch.claim_context import write_claim_context
from pyrxd.gravity.watch.claim_fee_pool import MAX_FEE_TX_BYTES, load_claim_fee_pool
from pyrxd.gravity.watch.executor import PresignedRefund
from pyrxd.hash import hash256
from pyrxd.keys import PrivateKey
from pyrxd.network.bitcoin import MultiSourceBtcFundingReader
from pyrxd.network.electrumx import ElectrumXClient, UtxoRecord
from pyrxd.network.source_identity import describe_source, source_key
from pyrxd.script.script import Script
from pyrxd.security.errors import (
    NetworkError,
    PolicyRejection,
    TlsPinMismatchError,
    TransportError,
    ValidationError,
)
from pyrxd.transaction.transaction import Transaction
from pyrxd.transaction.transaction_input import TransactionInput
from pyrxd.transaction.transaction_output import TransactionOutput
from tests._fake_btc_chain import REFUND_SPK, FakeBtcChain, FakeBtcSource, _xonly

_OPERATORS = ("alpha", "beta", "gamma")
_ESPLORAS = ("https://esplora.one.example", "https://esplora.two.example", "https://esplora.three.example")
_AMOUNT = 4_000_000
_FEE_INPUT = 5_000_000
_TIP = 1_000
_REF = b"\xab" * 32 + b"\x00\x00\x00\x00"


def _funding(spk: bytes, value: int) -> tuple[str, bytes]:
    tx = Transaction(
        tx_inputs=[
            TransactionInput(source_txid=os.urandom(32).hex(), source_output_index=0, unlocking_script=Script(b""))
        ],
        tx_outputs=[TransactionOutput(Script(spk), value)],
    )
    raw = tx.serialize()
    return hash256(raw)[::-1].hex(), raw


def _sh(spk: bytes) -> bytes:
    return hashlib.sha256(spk).digest()[::-1]


class _Op:
    """One operator's server: what it says, and how it misbehaves."""

    def __init__(self, chain: _Radiant, name: str) -> None:
        self.chain = chain
        self.url = f"wss://electrum.{name}.example"
        self.lies: set[str] = set()
        self.genesis = GENESIS_BLOCK_HASHES["mainnet"]
        self.broadcasts: list[bytes] = []
        self.listings = 0
        self.depth_reads = 0
        #: What this server lists at the fee wallet, in place of the chain's outputs there.
        self.fee_view: list[UtxoRecord] | None = None
        #: Transactions only this server serves, and the txids it never answers for.
        self.own_raws: dict[str, bytes] = {}
        self.stalls: set[str] = set()
        #: Refuse a transaction that spends an output no transaction on the chain made.
        self.checks_inputs = False

    async def _connect(self, timeout: float) -> None:
        """What a connect attempt meets; the real client makes one on each call while it has none."""
        if "unreachable" in self.lies:
            raise TransportError("Failed to connect to any ElectrumX server")
        if "unanswering" in self.lies:
            await asyncio.sleep(timeout)
            raise TransportError("Failed to connect to any ElectrumX server")
        if "bad-pin" in self.lies:
            raise TlsPinMismatchError("SPKI pin mismatch")

    async def _enter(self, timeout: float) -> None:
        await self._connect(timeout)
        if "down" in self.lies:
            raise NetworkError("connection refused")
        if "hang" in self.lies:
            await asyncio.sleep(timeout)  # what the real client's request timeout does
            raise NetworkError("ElectrumX request timed out")


class _FakeElectrumX:
    def __init__(self, op: _Op, timeout: float) -> None:
        self.op = op
        self.timeout = timeout
        self.source_key = source_key(op.url)
        self.closed = False

    async def __aenter__(self) -> _FakeElectrumX:
        await self.op._connect(self.timeout)
        return self

    async def __aexit__(self, *_a: Any) -> None:
        await self.close()

    async def close(self) -> None:
        self.closed = True

    async def assert_chain(self, expected: str) -> str:
        await self.op._enter(self.timeout)
        if self.op.genesis != expected:
            raise ValidationError("ElectrumX endpoint is on the wrong chain")
        return expected

    async def get_tip_height(self) -> int:
        await self.op._enter(self.timeout)
        self.op.depth_reads += 1
        return 1 if "low-tip" in self.op.lies else _TIP

    async def get_transaction_verbose(self, txid: Any) -> dict:
        await self.op._enter(self.timeout)
        txid = str(txid)
        if "hide" in self.op.lies or txid not in self.op.chain.confs:
            raise NetworkError("unknown transaction")
        confs = self.op.chain.confs[txid]
        if "under-depth" in self.op.lies:
            confs = 1
        if "over-depth" in self.op.lies:
            confs = 100_000
        return {"confirmations": confs}

    async def get_utxos(self, script_hash: bytes) -> list[UtxoRecord]:
        await self.op._enter(self.timeout)
        if "stuck-listing" in self.op.lies:
            await asyncio.sleep(3600)  # past every timeout of its own
        self.op.listings += 1
        if bytes(script_hash) == self.op.chain.fee_script_hash:
            if "fee-listing-down" in self.op.lies:
                raise NetworkError("listing failed")
            if "fee-listing-hangs" in self.op.lies:
                await asyncio.sleep(3600)
        if "hide" in self.op.lies:
            return []
        listed = list(self.op.chain.utxos.get(bytes(script_hash), []))
        if self.op.fee_view is not None and bytes(script_hash) == self.op.chain.fee_script_hash:
            listed = list(self.op.fee_view)
        if "invent" in self.op.lies:
            # An earlier output of the same value, at the covenant or at the fee wallet.
            listed += [
                UtxoRecord(tx_hash=os.urandom(32).hex(), tx_pos=0, value=value, height=1)
                for value in sorted({int(u.value) for u in listed})
            ]
        return listed

    async def get_transaction(self, txid: Any) -> bytes:
        await self.op._enter(self.timeout)
        if str(txid) in self.op.stalls:
            await asyncio.sleep(self.timeout)
            raise NetworkError("ElectrumX request timed out")
        if str(txid) in self.op.own_raws:
            return self.op.own_raws[str(txid)]
        raw = self.op.chain.raws.get(str(txid))
        if "hide" in self.op.lies or raw is None:
            raise NetworkError("unknown transaction")
        return raw

    async def broadcast(self, raw: bytes) -> str:
        if "hang-broadcast" in self.op.lies:
            await asyncio.sleep(3600)
        await self.op._enter(self.timeout)
        txid = hash256(bytes(raw))[::-1].hex()
        if "refuse" in self.op.lies:
            raise PolicyRejection("refused", code=-26, reason="mempool min fee not met")
        if self.op.checks_inputs and any(
            i.source_txid not in self.op.chain.raws or (i.source_txid, i.source_output_index) in self.op.chain.spent
            for i in Transaction.from_hex(bytes(raw)).inputs
        ):
            raise PolicyRejection("refused", code=-25, reason="Missing inputs")
        self.op.broadcasts.append(bytes(raw))
        if "drop" not in self.op.lies:
            self.op.chain.mempool[txid] = bytes(raw)
            self.op.chain.raws[txid] = bytes(raw)
        return txid


class _Radiant:
    def __init__(self, operators: int = 2) -> None:
        self.utxos: dict[bytes, list[UtxoRecord]] = {}
        self.raws: dict[str, bytes] = {}
        self.confs: dict[str, int] = {}
        self.mempool: dict[str, bytes] = {}
        self.ops = [_Op(self, name) for name in _OPERATORS[:operators]]
        self.opened: list[_FakeElectrumX] = []
        self.fee_script_hash = b""
        #: URLs the real client is built for.
        self.real: set[str] = set()
        #: Outpoints a transaction outside this run already spent.
        self.spent: set[tuple[str, int]] = set()

    def fund(self, spk: bytes, value: int, confs: int = 10) -> str:
        txid, raw = _funding(spk, value)
        self.raws[txid] = raw
        self.confs[txid] = confs
        self.utxos.setdefault(_sh(spk), []).append(
            UtxoRecord(tx_hash=txid, tx_pos=0, value=value, height=_TIP - confs + 1)
        )
        return txid

    def client(self, urls: list[str], **kw: Any) -> Any:
        if urls[0] in self.real:
            return ElectrumXClient(urls, **kw)
        (op,) = [o for o in self.ops if o.url == urls[0]]
        client = _FakeElectrumX(op, kw.get("timeout", 30.0))
        self.opened.append(client)
        return client

    @property
    def sent(self) -> set[bytes]:
        return {raw for op in self.ops for raw in op.broadcasts}


class _Mux:
    """One BTC source over several fake chains, routed by the txid asked about."""

    def __init__(self, sources: list[FakeBtcSource]) -> None:
        self.sources = sources
        self.source_key = sources[0].source_key

    def _for(self, txid: str) -> FakeBtcSource:
        for source in self.sources:
            if txid == source.chain.funding_txid or txid in source.chain.raws:
                return source
        return self.sources[0]

    async def outpoint_spender(self, txid: str, vout: int) -> Any:
        return await self._for(txid).outpoint_spender(txid, vout)

    async def confirmations(self, txid: str) -> int:
        return await self._for(txid).confirmations(txid)

    async def tx_block(self, txid: str) -> Any:
        return await self._for(txid).tx_block(txid)


class _World:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, operators: int = 2) -> None:
        self.dir = tmp_path / "records"
        self.dir.mkdir()
        self.rxd = _Radiant(operators)
        self.chains: list[FakeBtcChain] = []
        self.pages: list[Any] = []
        self.refunds: list[bytes] = []
        self.fee_key = PrivateKey(os.urandom(32))
        self.fee_spk = b"\x76\xa9\x14" + self.fee_key.public_key().hash160() + b"\x88\xac"
        self.rxd.fee_script_hash = _sh(self.fee_spk)
        #: The outpoints ``argv`` names with ``--claim-fee-outpoint``.
        self.named: list[str] = []
        self.wif_file = tmp_path / "fee.wif"
        self.wif_file.write_text(self.fee_key.wif(network=Network.MAINNET))
        self.wif_file.chmod(0o600)
        #: Per Esplora index: how its outspend read and its funding source misbehave.
        self.esplora_lies: dict[int, str] = {}
        self.esplora_sources: list[list[FakeBtcSource]] = [[], [], []]
        self.covenants: dict[str, Any] = {}
        self.btc_timeouts: list[Any] = []
        self.hanging_esplora: int | None = None
        monkeypatch.setattr(w, "ElectrumXClient", self.rxd.client)
        monkeypatch.setattr(w, "_build_funding_reader", self._reader)
        monkeypatch.setattr(w, "mempool_space_outspend", self._outspend)
        monkeypatch.setattr(adapters, "mempool_space_tx_hex", self._tx_hex)
        monkeypatch.setattr(w, "_build_alert_channel", lambda args, session: CallbackAlertChannel(self._page))
        refunds = self.refunds

        class _Refunds:
            def __init__(self, **_kw: Any) -> None:
                pass

            async def broadcast(self, raw: bytes) -> str:
                refunds.append(bytes(raw))
                return t.btc_txid_from_raw(raw)

            async def close(self) -> None:
                return None

        monkeypatch.setattr(w, "MempoolSpaceBroadcaster", _Refunds)

    async def _page(self, page: Any) -> None:
        self.pages.append(page)

    def said(self, swap_id: str = "swap-1") -> str:
        return " ".join(p.message for p in self.pages if p.swap_id == swap_id)

    def fund_fee_wallet(self, value: int = _FEE_INPUT, *, name: bool = True) -> str:
        txid = self.rxd.fund(self.fee_spk, value)
        if name:
            self.named.append(f"{txid}:0")
        return txid

    def _reader(self, network: str, esploras: list[str], quorum: int, timeout_s: Any = None) -> Any:
        self.btc_timeouts.append(timeout_s)
        if not self.chains:
            # A run that gets this far with no swap set up should fail on what it did, not here.
            return MultiSourceBtcFundingReader([FakeBtcSource(FakeBtcChain()) for _ in range(3)], quorum=2)
        for url, sources in zip(_ESPLORAS, self.esplora_sources, strict=True):
            for source in sources:
                source.source_key = source_key(url)  # as the real reader over that URL has it
        readers = [_Mux(sources) for sources in self.esplora_sources]
        return MultiSourceBtcFundingReader(readers, quorum=min(quorum, 3))

    def _chain_of(self, txid: str) -> FakeBtcChain:
        return next(c for c in self.chains if txid == c.funding_txid or txid in c.raws)

    async def _outspend(
        self, session: Any, base_url: str, txid: str, vout: int, timeout_s: float = 15.0
    ) -> tuple[bool, str | None]:
        self.btc_timeouts.append(timeout_s)
        if self.hanging_esplora == _ESPLORAS.index(base_url):
            await asyncio.sleep(timeout_s)
            raise NetworkError("timed out")
        lie = self.esplora_lies.get(_ESPLORAS.index(base_url))
        if lie == "down":
            raise NetworkError("connection refused")
        if lie == "bogus":
            return True, "ee" * 32
        spender = self._chain_of(txid).confirmed_spender()
        return (False, None) if lie == "hide" or spender is None else (True, spender)

    async def _tx_hex(self, session: Any, base_url: str, txid: str, **_kw: Any) -> bytes | None:
        if self.esplora_lies.get(_ESPLORAS.index(base_url)) is not None:
            return None
        return self._chain_of(txid).raws.get(txid)

    def lie_esplora(self, index: int, kind: str) -> None:
        self.esplora_lies[index] = kind
        for source in self.esplora_sources[index]:
            if kind == "down":
                source.down = True
            elif kind in ("hide", "bogus"):
                source.hide_spender = True
            elif kind == "deep":
                source.lie_depth = 10_000

    def swap(
        self,
        swap_id: str = "swap-1",
        *,
        variant: str = "rxd",
        claimed: bool = True,
        state: SwapState = SwapState.BOTH_LOCKED,
        pin: bool | str = True,
        sidecar: bool = True,
        role: RecordRole = RecordRole.TAKER,
    ) -> SwapRecord:
        chain = FakeBtcChain()
        chain.locator = replace(chain.locator, network="bc")
        self.chains.append(chain)
        for sources in self.esplora_sources:
            sources.append(FakeBtcSource(chain))
        if claimed:
            chain.submit(chain.claim_tx())
            chain.mine(20)
        else:
            chain.mine(20)
        taker, maker = os.urandom(20), os.urandom(20)
        common = {"taker_pkh": taker, "maker_pkh": maker, "hashlock": chain.hashlock, "refund_csv": 144}
        ref = {"genesis_txid": _REF[:32][::-1].hex(), "genesis_vout": 0}
        if variant == "rxd":
            covenant = build_htlc_covenant_rxd(amount=_AMOUNT, **common)
        elif variant == "ft":
            covenant = build_htlc_covenant_ft(amount=_AMOUNT, **ref, **common)
        else:
            covenant = build_htlc_covenant_nft(nft_carrier_value=_AMOUNT, **ref, **common)
        terms = NegotiatedTerms(
            hashlock=chain.hashlock,
            btc_sats=100_000,
            radiant_amount=_AMOUNT,
            t_btc=chain.timeout,
            t_rxd=t.Timelock(144, t.TimeUnit.BLOCKS),
            asset_variant=variant,
            genesis_ref=b"" if variant == "rxd" else _REF,
            taker_dest_hash=covenant.expected_taker_hash,
            maker_dest_hash=covenant.expected_maker_hash,
            btc_claim_pubkey_xonly=_xonly(chain.maker),
            btc_refund_pubkey_xonly=_xonly(chain.taker),
        )
        outpoint = None
        if pin:
            txid = self.rxd.fund(covenant.funded_spk, _AMOUNT)
            outpoint = f"{txid}:0" if pin is True else str(pin)
        record = SwapRecord(
            state=state,
            terms=terms,
            counterchain_locator=chain.locator,
            radiant_covenant_outpoint=outpoint,
            radiant_covenant_spk_hex=covenant.funded_spk.hex() if pin else None,
            role=role,
        )
        path = self.dir / f"{swap_id}.json"
        path.write_text(json.dumps(record.to_dict()))
        if sidecar:
            write_claim_context(record_path=path, taker_pkh=taker, maker_pkh=maker)
        self.covenants[swap_id] = covenant
        return record

    def argv(self, *extra: str, drop: tuple[str, ...] = (), operators: int | None = None) -> list[str]:
        """The full honest mainnet command line; *drop* removes a flag and its value."""
        pairs: list[tuple[str, ...]] = [("--records-dir", str(self.dir))]
        pairs += [("--rxd-electrumx-url", op.url) for op in self.rxd.ops[:operators]]
        pairs += [("--mempool-base-url", _ESPLORAS[0])]
        pairs += [("--esplora-url", url) for url in _ESPLORAS[1:]]
        pairs += [
            ("--measured",),
            ("--rxd-block-interval-fast-s", "36"),
            ("--rxd-reorg-cost-per-block", "100000000"),
            ("--arm-claim",),
            ("--acknowledge-unaudited-swap-stack",),
            ("--claim-max-photons", str(_AMOUNT)),
            ("--claim-fee-wif-file", str(self.wif_file)),
            # With nothing funded yet, a name no server has a transaction for.
            *(("--claim-fee-outpoint", o) for o in self.named or [f"{os.urandom(32).hex()}:0"]),
            ("--claim-fee-cap-photons", "20000000"),
            ("--once",),
        ]
        return [word for pair in pairs if pair[0] not in drop for word in pair] + list(extra)

    def assert_one_claim(self, swap_id: str = "swap-1") -> None:
        covenant = self.covenants[swap_id]
        claims = [
            tx
            for tx in (Transaction.from_hex(raw) for raw in self.rxd.sent)
            if tx.outputs[0].locking_script.serialize() == covenant.taker_holder_script
        ]
        assert len(claims) == 1, (len(claims), self.said(swap_id))
        assert len(claims[0].outputs) == 1 and claims[0].outputs[0].satoshis == _AMOUNT


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _World:
    return _World(tmp_path, monkeypatch)


@pytest.fixture
def three(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _World:
    return _World(tmp_path, monkeypatch, operators=3)


class _WarpLoop(asyncio.SelectorEventLoop):
    """A loop whose clock jumps to the next timer instead of sleeping to it."""

    def __init__(self) -> None:
        super().__init__()
        self._jumped = 0.0
        select = self._selector.select

        def warp(timeout: float | None = None) -> Any:
            if not timeout or timeout < 0:
                return select(timeout)
            events = select(0)
            if not events:
                self._jumped += timeout
            return events

        self._selector.select = warp  # type: ignore[method-assign]

    def time(self) -> float:
        return super().time() + self._jumped


def _warp(coro: Any) -> Any:
    loop = _WarpLoop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def _ticks(monkeypatch: pytest.MonkeyPatch, count: int, before: Any = None) -> list[float]:
    """Run *count* ticks without waiting between them; *before(n)* runs at the start of tick n.
    Returns the list the loop-clock duration of each finished tick is appended to."""
    real = w.run_loop
    seconds: list[float] = []

    async def run_loop(reconciler: Any, **kw: Any) -> int:
        hook, beat, started, n = kw["on_tick_start"], kw["on_heartbeat"], [0.0], [0]

        def on_tick_start() -> None:
            n[0] += 1
            if before is not None:
                before(n[0])
            if hook is not None:
                hook()
            started[0] = asyncio.get_running_loop().time()

        def on_heartbeat(i: int, results: Any) -> None:
            seconds.append(asyncio.get_running_loop().time() - started[0])
            beat(i, results)

        kw.update(on_tick_start=on_tick_start, on_heartbeat=on_heartbeat, max_iterations=count, interval_s=0)
        return await real(reconciler, **kw)

    monkeypatch.setattr(w, "run_loop", run_loop)
    return seconds


# --------------------------------------------------------------------------- off by default


async def test_a_default_run_builds_no_claim_executor_and_opens_no_fee_wallet(world, monkeypatch) -> None:
    world.swap()
    world.fund_fee_wallet()

    def never(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("the claim is not armed")

    monkeypatch.setattr(w, "build_claim_executor", never)
    monkeypatch.setattr(w, "read_secret_file", never)
    urls = [word for op in world.rxd.ops for word in ("--rxd-electrumx-url", op.url)]
    esploras = ["--mempool-base-url", _ESPLORAS[0], "--esplora-url", _ESPLORAS[1], "--esplora-url", _ESPLORAS[2]]
    assert await w._amain(["--records-dir", str(world.dir), *urls, *esploras, "--once"]) == 0
    assert not world.rxd.sent
    assert "did NOT attempt a claim" in world.said()
    assert all(c.timeout == 30.0 for c in world.rxd.opened)
    assert set(world.btc_timeouts) == {None, 15.0}


# --------------------------------------------------------------------------- the honest path


async def test_an_armed_tick_broadcasts_exactly_one_claim_paying_the_taker(world) -> None:
    world.swap()
    world.fund_fee_wallet()
    assert await w._amain(world.argv()) == 0
    world.assert_one_claim()
    assert "broadcast the covenant claim" in world.said()
    assert all(c.timeout == claim_arming.CLAIM_CLIENT_TIMEOUT_S for c in world.rxd.opened)
    assert set(world.btc_timeouts) == {claim_arming.CLAIM_CLIENT_TIMEOUT_S}


async def test_the_armed_executor_is_built_as_the_tower_is_configured(world, monkeypatch) -> None:
    """The settings no tick here shows: the depth corroborator, single-source reads, the ceiling."""
    built: list[Any] = []
    real = w.build_claim_executor

    async def build(**kw: Any) -> Any:
        built.append(await real(**kw))
        return built[-1]

    monkeypatch.setattr(w, "build_claim_executor", build)
    world.swap()
    world.fund_fee_wallet()
    assert await w._amain(world.argv("--accept-single-source")) == 0
    (executor,) = built
    assert isinstance(executor._rxd_depth_corroborator, adapters.MultiSourceRxdChainSource)
    assert executor._accept_single_source is False and executor._accept_unbounded is False
    assert executor._claim_dust_ceiling == _AMOUNT and executor._reorg_cost_per_block == 100_000_000


def test_a_claim_already_sent_is_not_built_again(world, monkeypatch, caplog) -> None:
    world.swap()
    world.fund_fee_wallet()
    world.fund_fee_wallet()
    _ticks(monkeypatch, 3)
    assert _warp(w._amain(world.argv(drop=("--once",)))) == 0
    world.assert_one_claim()
    assert "already broadcast" in world.said()


# --------------------------------------------------------------------------- refusals


@pytest.mark.parametrize(
    ("drop", "extra", "match"),
    [
        (("--acknowledge-unaudited-swap-stack",), (), "no external audit"),
        (("--claim-fee-wif-file",), (), "needs --claim-fee-wif-file"),
        (("--claim-fee-outpoint",), (), "needs --claim-fee-outpoint"),
        (("--claim-fee-cap-photons",), (), "needs --claim-fee-cap-photons"),
        (("--claim-max-photons",), (), "needs --claim-max-photons"),
        ((), ("--claim-max-photons", "0"), "--claim-max-photons must be a positive"),
        ((), ("--network", "signet"), "needs --network bc"),
        (("--measured", "--rxd-block-interval-fast-s", "--rxd-reorg-cost-per-block"), (), "needs --measured"),
        (("--rxd-reorg-cost-per-block",), ("--accept-flat-burial",), "needs a reorg cost"),
        ((), ("--quorum", "1"), "needs --quorum 2"),
        ((), ("--rxd-quorum", "1"), "needs --rxd-quorum 2"),
    ],
)
async def test_each_refusal_comes_before_any_network_io(world, drop, extra, match) -> None:
    world.swap()
    world.fund_fee_wallet()
    with pytest.raises(ValidationError, match=match):
        await w._amain(world.argv(*extra, drop=drop))
    assert not world.rxd.opened and not world.rxd.sent


async def test_one_operator_is_refused_even_with_the_single_source_flags(world) -> None:
    for extra in ((), ("--accept-single-source", "--auto-refund-on-single-source")):
        with pytest.raises(ValidationError, match="servers of two operators"):
            await w._amain(world.argv(*extra, operators=1))
    for flag in ("--quorum", "--rxd-quorum"):
        with pytest.raises(ValidationError, match=f"needs {flag} 2"):
            await w._amain(world.argv(flag, "1", "--accept-single-source", "--auto-refund-on-single-source"))
    assert not world.rxd.opened


async def test_a_wif_file_that_does_not_hold_a_wif_refuses_to_start(world) -> None:
    secret = "not-a-wif-" + os.urandom(8).hex()
    world.wif_file.write_text(secret)
    with pytest.raises(ValidationError, match="valid WIF") as info:
        await w._amain(world.argv())
    assert secret not in str(info.value)
    assert info.value.__cause__ is None and info.value.__suppress_context__
    assert not world.rxd.opened


def test_every_claim_flag_is_refused_without_arm_claim(tmp_path: Path) -> None:
    parser = w._build_parser()
    group = next(g for g in parser._action_groups if (g.title or "").startswith("autonomous claim"))
    actions = [a for a in group._group_actions if a.dest != "arm_claim"]
    assert sorted(a.dest for a in actions) == sorted(w._CLAIM_FLAGS)
    named = {a.dest for a in parser._actions for o in a.option_strings if o.startswith("--claim")}
    assert named and named <= set(w._CLAIM_FLAGS)
    for action in actions:
        flag = action.option_strings[0]
        # The parser's own default where it has one: presence is what is refused.
        value = [] if action.nargs == 0 else [str(action.default if action.default is not None else 1)]
        argv = ["--records-dir", str(tmp_path), flag, *value]
        with pytest.raises(ValidationError, match=f"{flag} only apply with --arm-claim"):
            w._check_claim_args(w._parse_args(argv), MarginPolicy.estimated())
    assert w._check_claim_args(w._parse_args(["--records-dir", str(tmp_path)]), MarginPolicy.estimated()) is None


# --------------------------------------------------------------------------- the Radiant network drives the gates


async def test_the_radiant_network_not_the_bitcoin_one_drives_the_gates(world) -> None:
    for op in world.rxd.ops:
        op.genesis = GENESIS_BLOCK_HASHES["testnet"]
    with pytest.raises(ValidationError, match="needs --claim-max-photons"):
        await w._amain(world.argv("--network", "signet", "--rxd-network", "testnet", drop=("--claim-max-photons",)))
    with pytest.raises(ValidationError, match="needs --network bc"):
        await w._amain(world.argv("--network", "signet"))
    # testnet is value-bearing for the claim, but Bitcoin's network need not be mainnet.
    world.swap()
    world.fund_fee_wallet()
    assert await w._amain(world.argv("--network", "signet", "--rxd-network", "testnet")) == 0
    world.assert_one_claim()


async def test_regtest_needs_no_mainnet_flags(world) -> None:
    for op in world.rxd.ops:
        op.genesis = GENESIS_BLOCK_HASHES["regtest"]
    world.swap()
    world.fund_fee_wallet()
    drop = ("--measured", "--rxd-block-interval-fast-s", "--rxd-reorg-cost-per-block", "--claim-max-photons")
    assert await w._amain(world.argv("--rxd-network", "regtest", drop=drop)) == 0
    world.assert_one_claim()


async def test_servers_on_another_chain_refuse_to_start(world) -> None:
    world.swap()
    for op in world.rxd.ops:
        op.genesis = GENESIS_BLOCK_HASHES["testnet"]
    with pytest.raises(ValidationError, match="wrong chain"):
        await w._amain(world.argv())


async def test_a_network_without_a_genesis_constant_refuses_only_mainnet(world, monkeypatch) -> None:
    real = claim_arming.genesis_hash_for
    monkeypatch.setattr(claim_arming, "genesis_hash_for", lambda n: None if n == "signet-like" else real(n))
    client = world.rxd.client([world.rxd.ops[0].url])
    with pytest.raises(claim_arming.WrongChainError, match="mainnet"):
        await claim_arming.ChainProvenClient(client, "signet-like").prove()
    world.rxd.ops[0].genesis = "00" * 32
    await claim_arming.ChainProvenClient(client, "signet-like").prove()


# --------------------------------------------------------------------------- what is not claimed


@pytest.mark.parametrize("network", ["mainnet", "regtest"])
@pytest.mark.parametrize("variant", ["ft", "nft"])
async def test_a_token_swap_broadcasts_nothing_and_pages(world, variant, network) -> None:
    for op in world.rxd.ops:
        op.genesis = GENESIS_BLOCK_HASHES[network]
    world.swap(variant=variant)
    world.fund_fee_wallet()
    assert await w._amain(world.argv("--rxd-network", network)) == 0
    assert not world.rxd.sent and world.said()


async def test_an_eth_swap_broadcasts_nothing_and_pages(world) -> None:
    record = world.swap(sidecar=False)
    eth = replace(
        record.terms,
        counter_chain="eth",
        value_amount=10**15,
        eth_timeout_unix_s=4_000_000_000,
        btc_claim_pubkey_xonly=b"\x00" * 32,
        btc_refund_pubkey_xonly=b"\x00" * 32,
    )
    path = world.dir / "swap-1.json"
    path.write_text(json.dumps(replace(record, terms=eth, counterchain_locator=None).to_dict()))
    world.fund_fee_wallet()
    assert await w._amain(world.argv()) == 0
    assert not world.rxd.sent and world.said()


def _due() -> Decision:
    return Decision(Intent.PAGE_CLAIM, reason="due", recommended_action="claim", autonomous_asset_claim=True)


@pytest.mark.parametrize(
    ("change", "kind"),
    [
        ({"variant": "ft"}, "not_claimed_automatically"),
        ({"variant": "nft"}, "not_claimed_automatically"),
        ({"role": RecordRole.MAKER, "sidecar": False}, "not_the_takers"),
        ({"pin": False, "state": SwapState.BTC_LOCKED}, "covenant_unpinned"),
        ({"pin": "<unverifiable>", "state": SwapState.PARAMS_MISMATCH}, "covenant_unpinned"),
    ],
)
async def test_the_wrapper_declines_before_it_arms(world, change, kind) -> None:
    record = world.swap(**change)

    async def arm() -> Any:
        raise AssertionError("must not arm for a swap it will not claim")

    executor = claim_arming.ArmedClaimExecutor(arm)
    assert await executor.execute("swap-1", record, _due()) is ExecOutcome.DECLINED
    reason = executor.take_reason("swap-1")
    assert reason is not None and reason.kind == kind


async def test_a_pinned_rxd_record_reaches_the_arm(world) -> None:
    record = world.swap()

    async def arm() -> Any:
        raise NetworkError("down")

    executor = claim_arming.ArmedClaimExecutor(arm)
    assert await executor.execute("swap-1", record, _due()) is ExecOutcome.DECLINED
    assert executor.take_reason("swap-1").kind == "not_armed"


async def test_an_unpinned_record_broadcasts_nothing_and_pages(world) -> None:
    world.swap(pin=False, state=SwapState.BTC_LOCKED)
    world.fund_fee_wallet()
    assert await w._amain(world.argv()) == 0
    assert not world.rxd.sent and world.said()


async def test_an_arming_attempt_is_bounded(world) -> None:
    async def arm() -> Any:
        await asyncio.sleep(3600)

    executor = claim_arming.ArmedClaimExecutor(arm, arm_timeout_s=0.05)
    assert await asyncio.wait_for(executor.try_arm(), 5) is False


# --------------------------------------------------------------------------- refund and claim together


async def test_refund_and_claim_each_act_on_their_own_swap(world) -> None:
    world.swap("swap-1")
    refund = world.swap("swap-2", claimed=False, state=SwapState.BTC_LOCKED, pin=False, sidecar=False)
    chain = world.chains[1]
    raw = t.build_refund_tx(
        locator=chain.locator,
        refund_privkey=chain.taker._privkey.unsafe_raw_bytes(),
        timeout=chain.timeout,
        to_scriptpubkey=REFUND_SPK,
        fee_sats=95_000,
        aux_rand=t.fresh_aux_rand(),
    )
    assert refund.terms.t_btc == chain.timeout
    (world.dir / "swap-2.refund.json").write_text(json.dumps(PresignedRefund(raw, "swap-2").to_dict()))
    world.fund_fee_wallet()
    assert await w._amain(world.argv("--refund-spk", REFUND_SPK.hex(), "--audit-cleared")) == 0
    world.assert_one_claim("swap-1")
    assert world.refunds == [raw], world.said("swap-2")
    assert len(world.rxd.sent) == 1


# --------------------------------------------------------------------------- one lying server

_AT = pytest.mark.parametrize("at", [0, -1], ids=["first", "last"])
_RADIANT_LIES = ("hide", "under-depth", "invent", "down", "low-tip", "refuse", "drop", "wrong-chain")


def _lie(op: _Op, kind: str) -> None:
    if kind == "wrong-chain":
        op.genesis = GENESIS_BLOCK_HASHES["testnet"]
    else:
        op.lies.add(kind)


@_AT
@pytest.mark.parametrize("kind", _RADIANT_LIES)
async def test_one_lying_radiant_operator_does_not_stop_the_claim(three, kind, at) -> None:
    three.swap()
    three.fund_fee_wallet()
    _lie(three.rxd.ops[at], kind)
    assert await w._amain(three.argv()) == 0
    three.assert_one_claim()


@_AT
@pytest.mark.parametrize("kind", [*_RADIANT_LIES, "over-depth"])
async def test_one_lying_radiant_operator_cannot_trigger_a_claim(three, kind, at) -> None:
    three.swap(claimed=False)
    three.fund_fee_wallet()
    _lie(three.rxd.ops[at], kind)
    assert await w._amain(three.argv()) == 0
    assert not three.rxd.sent


@_AT
async def test_an_operator_over_reporting_depth_stops_the_claim_and_pages(three, at) -> None:
    three.swap()
    three.fund_fee_wallet()
    three.rxd.ops[at].lies.add("over-depth")
    assert await w._amain(three.argv()) == 0
    assert not three.rxd.sent and three.said()


@_AT
@pytest.mark.parametrize("kind", ["down", "hang"])
def test_with_two_operators_one_that_gives_no_answer_stops_the_claim_and_pages(world, monkeypatch, kind, at) -> None:
    """The observer's RXD quorum is two, so two operators have none to spare."""
    world.swap()
    world.fund_fee_wallet()
    world.rxd.ops[at].lies.add(kind)
    _ticks(monkeypatch, 1)
    assert _warp(w._amain(world.argv(drop=("--once",)))) == 0
    assert not world.rxd.sent and "quorum" in world.said()


@_AT
@pytest.mark.parametrize("kind", ["hide", "bogus", "down", "deep"])
async def test_one_lying_esplora_does_not_stop_the_claim(world, kind, at) -> None:
    world.swap()
    world.fund_fee_wallet()
    world.lie_esplora(at % 3, kind)
    assert await w._amain(world.argv()) == 0
    world.assert_one_claim()


@_AT
@pytest.mark.parametrize("kind", ["hide", "bogus", "down", "deep"])
async def test_one_lying_esplora_cannot_trigger_a_claim(world, kind, at) -> None:
    world.swap(claimed=False)
    world.fund_fee_wallet()
    world.lie_esplora(at % 3, kind)
    assert await w._amain(world.argv()) == 0
    assert not world.rxd.sent


# --------------------------------------------------------------------------- arming later


def test_a_named_output_not_broadcast_yet_pages_and_is_claimed_with_once_it_is(world, monkeypatch, caplog) -> None:
    caplog.set_level(logging.INFO)
    world.swap()
    txid, raw = _funding(world.fee_spk, _FEE_INPUT)
    world.named.append(f"{txid}:0")

    def before(n: int) -> None:
        if n == 2:
            world.rxd.raws[txid] = raw
            world.rxd.confs[txid] = 1
            world.rxd.utxos[world.rxd.fee_script_hash] = [
                UtxoRecord(tx_hash=txid, tx_pos=0, value=_FEE_INPUT, height=_TIP)
            ]

    _ticks(monkeypatch, 4, before)
    assert _warp(w._amain(world.argv(drop=("--once",)))) == 0
    world.assert_one_claim()
    assert "not armed" in world.said() and "broadcast the covenant claim" in world.said()
    assert any(r.levelno == logging.CRITICAL and "NOT ARMED" in r.getMessage() for r in caplog.records)
    assert sum("claim fee pool: 1 input(s)" in r.getMessage() for r in caplog.records) == 1


def test_servers_down_at_startup_do_not_stop_the_tower(world, monkeypatch) -> None:
    world.swap()
    world.fund_fee_wallet()
    for op in world.rxd.ops:
        op.lies.add("down")

    def before(n: int) -> None:
        if n == 2:
            for op in world.rxd.ops:
                op.lies.clear()

    _ticks(monkeypatch, 3, before)
    assert _warp(w._amain(world.argv(drop=("--once",)))) == 0
    world.assert_one_claim()


async def test_a_record_without_a_claim_context_is_warned_about_once(world, monkeypatch, caplog) -> None:
    world.swap(sidecar=False)
    world.fund_fee_wallet()
    _ticks(monkeypatch, 3)
    assert await w._amain(world.argv(drop=("--once",))) == 0
    assert sum("has no swap-1.claim.json" in r.getMessage() for r in caplog.records) == 1
    assert not world.rxd.sent


def test_the_missing_context_listing_never_raises(tmp_path: Path) -> None:
    warned: set[str] = set()
    claim_arming.warn_missing_contexts(tmp_path / "absent", tmp_path / "absent", warned)
    assert warned == set()


@_AT
def test_an_operator_stuck_on_the_fee_wallet_does_not_hold_the_startup(three, monkeypatch, at) -> None:
    three.swap()
    three.fund_fee_wallet()
    three.rxd.ops[at].lies.add("stuck-listing")

    async def timed() -> float:
        loop = asyncio.get_running_loop()
        start = loop.time()
        await w._amain(three.argv())
        return loop.time() - start

    assert _warp(timed()) < 2 * claim_arming.ARM_TIMEOUT_S
    assert claim_arming.ARM_TIMEOUT_S < 120


# --------------------------------------------------------------------------- the tick budget


@_AT
def test_a_hanging_broadcast_is_bounded_and_the_second_operator_takes_the_claim(world, monkeypatch, at) -> None:
    world.swap()
    world.fund_fee_wallet()
    world.rxd.ops[at].lies.add("hang-broadcast")
    seconds = _ticks(monkeypatch, 1)
    assert _warp(w._amain(world.argv(drop=("--once",)))) == 0
    world.assert_one_claim()
    assert len(seconds) == 1 and seconds[0] < 30, seconds


@_AT
def test_one_operator_hanging_on_every_call_fits_the_tick_budget(three, monkeypatch, at) -> None:
    three.swap()
    three.fund_fee_wallet()
    three.rxd.ops[at].lies.add("hang")
    seconds = _ticks(monkeypatch, 1)
    assert _warp(w._amain(three.argv(drop=("--once",)))) == 0
    three.assert_one_claim()
    assert len(seconds) == 1 and seconds[0] < claim_arming.CLAIM_TICK_DEFAULT_S, seconds
    print(f"claim tick with one hanging operator ({at}): {seconds[0]:.0f} s")


@pytest.mark.parametrize("which", [0, 2], ids=["first", "last"])
def test_one_esplora_hanging_on_every_call_fits_the_tick_budget(three, monkeypatch, which) -> None:
    three.swap()
    three.fund_fee_wallet()
    three.hanging_esplora = which
    source = three.esplora_sources[which][0]

    async def hang(*_a: Any, **_kw: Any) -> Any:
        await asyncio.sleep(three.btc_timeouts[0])  # the timeout the reader was built with
        raise NetworkError("timed out")

    for name in ("outpoint_spender", "confirmations", "tx_block"):
        setattr(source, name, hang)
    seconds = _ticks(monkeypatch, 1)
    assert _warp(w._amain(three.argv(drop=("--once",)))) == 0
    three.assert_one_claim()
    assert len(seconds) == 1 and seconds[0] < claim_arming.CLAIM_TICK_DEFAULT_S, seconds
    print(f"claim tick with one hanging Esplora ({which}): {seconds[0]:.0f} s")


# --------------------------------------------------------------------------- the fee pool load is bounded


class _FeeOp:
    """One operator's view of a fee wallet, counting what is fetched and how many at once."""

    def __init__(self, name: str) -> None:
        self.source_key = source_key(f"wss://electrum.{name}.example")
        self.listing: list[UtxoRecord] = []
        self.txs: dict[str, bytes] = {}
        self.fetched: list[str] = []
        self.busy = self.most_busy = 0
        self.hangs = False
        self.hangs_on: set[str] = set()

    async def get_utxos(self, script_hash: bytes) -> list[UtxoRecord]:
        if self.hangs:
            await asyncio.sleep(3600)
        return list(self.listing)

    async def get_transaction(self, txid: Any) -> bytes:
        self.fetched.append(str(txid))
        self.busy += 1
        self.most_busy = max(self.most_busy, self.busy)
        try:
            await asyncio.sleep(3600 if self.hangs or str(txid) in self.hangs_on else 0.001)
        finally:
            self.busy -= 1
        if str(txid) not in self.txs:
            raise NetworkError("unknown transaction")
        return self.txs[str(txid)]


def _fee_wallet() -> tuple[str, bytes, list[_FeeOp], str]:
    key = PrivateKey(os.urandom(32))
    spk = b"\x76\xa9\x14" + key.public_key().hash160() + b"\x88\xac"
    ops = [_FeeOp(name) for name in _OPERATORS]
    txid, raw = _funding(spk, _FEE_INPUT)
    for op in ops:
        op.listing.append(UtxoRecord(tx_hash=txid, tx_pos=0, value=_FEE_INPUT, height=5))
        op.txs[txid] = raw
    return key.wif(network=Network.MAINNET), spk, ops, txid


def _load_pool(wif: str, ops: list[_FeeOp], *txids: str) -> Any:
    return load_claim_fee_pool(
        wif=wif,
        clients=ops,
        outpoints=[f"{txid}:0" for txid in txids],
        total_cap_photons=20_000_000,
        max_input_photons=50_000_000,
    )


def _listed(value: int, height: int = 5) -> UtxoRecord:
    return UtxoRecord(tx_hash=os.urandom(32).hex(), tx_pos=0, value=value, height=height)


@_AT
def test_a_flood_of_listed_outputs_adds_nothing_and_is_never_fetched(at) -> None:
    wif, _spk, ops, txid = _fee_wallet()
    liar = ops[at]
    liar.listing += [_listed(1_000) for _ in range(3000)] + [_listed(_FEE_INPUT) for _ in range(2000)]
    pool = _warp(_load_pool(wif, ops, txid))
    assert pool.next_fee_input().txid == txid and pool.remaining_inputs == 0
    assert all(op.fetched == [txid] for op in ops)


@_AT
def test_an_operator_that_hangs_on_every_fetch_does_not_slow_the_load(at) -> None:
    wif, _spk, ops, txid = _fee_wallet()
    ops[at].hangs = True

    async def timed() -> tuple[Any, float]:
        loop = asyncio.get_running_loop()
        start = loop.time()
        pool = await _load_pool(wif, ops, txid)
        return pool, loop.time() - start

    pool, seconds = _warp(timed())
    assert pool.next_fee_input().txid == txid
    # The other operators serve the transaction; the hanging listing is waited for up to the limit.
    assert seconds < 20, seconds


def test_the_reader_takes_the_request_timeout() -> None:
    for network, url in (("bc", "https://mempool.space"), ("signet", "https://mempool.space/signet")):
        readers = w._build_funding_reader(network, [url], 1, timeout_s=10.0).panel()[0]
        assert [r._http._timeout_s for r in readers] == [10.0] * len(readers)
        default = w._build_funding_reader(network, [url], 1).panel()[0]
        assert {r._http._timeout_s for r in default} == {30.0}


# --------------------------------------------------------------------------- one operator floods and stalls


def _flood_and_stall(world: _World, op: _Op, count: int = 63) -> None:
    """*op* lists *count* outputs at the fee wallet that do not exist and never answers for them."""
    real = list(world.rxd.utxos[world.rxd.fee_script_hash])
    decoys = [_listed(_FEE_INPUT) for _ in range(count)]
    op.fee_view = real + decoys
    op.stalls = {u.tx_hash for u in decoys}


@_AT
def test_a_flood_and_stall_does_not_stop_arming_at_startup(three, monkeypatch, at) -> None:
    three.swap()
    three.fund_fee_wallet()
    _flood_and_stall(three, three.rxd.ops[at])
    _ticks(monkeypatch, 1)
    assert _warp(w._amain(three.argv(drop=("--once",)))) == 0
    three.assert_one_claim()


@_AT
def test_a_flood_and_stall_does_not_stop_arming_on_a_due_tick(three, monkeypatch, at) -> None:
    three.swap()
    three.fund_fee_wallet()
    for op in three.rxd.ops:
        op.lies.add("down")

    def before(n: int) -> None:
        if n == 1:
            for op in three.rxd.ops:
                op.lies.clear()
            _flood_and_stall(three, three.rxd.ops[at])

    seconds = _ticks(monkeypatch, 1, before)
    assert _warp(w._amain(three.argv(drop=("--once",)))) == 0
    three.assert_one_claim()
    assert seconds and seconds[0] < 120, seconds


def _timed_load(wif: str, ops: list[_FeeOp], txids: list[str]) -> tuple[Any, float]:
    async def timed() -> tuple[Any, float]:
        loop = asyncio.get_running_loop()
        start = loop.time()
        pool = await _load_pool(wif, ops, *txids)
        return pool, loop.time() - start

    return _warp(timed())


@pytest.mark.parametrize("down", ["refused", "hang"])
@pytest.mark.parametrize(("liar", "dead"), [(0, 1), (0, 2), (2, 0), (2, 1), (1, 0), (1, 2)])
def test_one_operator_down_and_one_flooding_and_stalling_keeps_the_honest_outputs(liar, dead, down) -> None:
    wif, spk, ops, first = _fee_wallet()
    honest = ops[({0, 1, 2} - {liar, dead}).pop()]
    real = {first}
    for _ in range(20):
        txid, raw = _funding(spk, _FEE_INPUT)
        real.add(txid)
        honest.listing.append(UtxoRecord(tx_hash=txid, tx_pos=0, value=_FEE_INPUT, height=5))
        honest.txs[txid] = raw
    ops[dead].listing = []
    ops[dead].txs = {}
    if down == "hang":
        ops[dead].hangs = True
    else:

        async def refused(_sh: bytes) -> list[UtxoRecord]:
            raise NetworkError("connection refused")

        ops[dead].get_utxos = refused  # type: ignore[method-assign]
    decoys = [_listed(_FEE_INPUT) for _ in range(100)]
    ops[liar].listing = decoys
    ops[liar].txs = {}
    ops[liar].hangs_on = {u.tx_hash for u in decoys} | real
    pool, seconds = _timed_load(wif, ops, sorted(real))
    held = []
    while pool.remaining_inputs:
        held.append(pool._CappedFeeWalletSource__pool[len(held)].txid)
        pool._CappedFeeWalletSource__cursor += 1
    assert set(held) == real, len(set(held) & real)
    # A chain proof and the load both fit the arming timeout.
    assert seconds + 10 < claim_arming.ARM_TIMEOUT_S, seconds


# --------------------------------------------------------------------------- one operator and the fee cap


def _decoys(world: _World, liar: _Op, values: list[int]) -> None:
    """*liar* hides the fee wallet's outputs and lists ones that were never mined, serving their bytes."""
    listed = []
    for value in values:
        txid, raw = _funding(world.fee_spk, value)
        liar.own_raws[txid] = raw
        listed.append(UtxoRecord(tx_hash=txid, tx_pos=0, value=value, height=1))
    liar.fee_view = listed


@_AT
@pytest.mark.parametrize(
    "values", [[20_000_000], [2_700_000] * 60, [19_999_999]], ids=["cap-sized", "many-small", "just-under-cap"]
)
@pytest.mark.parametrize("broadcast", ["refuse", "drop"])
def test_one_operators_decoys_do_not_use_up_the_cap(world, monkeypatch, at, values, broadcast) -> None:
    world.swap()
    for _ in range(4):
        world.fund_fee_wallet()
    liar = world.rxd.ops[at]
    _decoys(world, liar, values)
    liar.lies.add(broadcast)
    world.rxd.ops[-1 - at].checks_inputs = True
    _ticks(monkeypatch, 30)
    assert _warp(w._amain(world.argv(drop=("--once",)))) == 0
    # The honest server took a claim: it holds one only if the claim spends outputs that exist. The
    # fake does not refuse a second spend of the covenant, so there can be more than one.
    taker = world.covenants["swap-1"].taker_holder_script
    held = [Transaction.from_hex(raw).outputs[0].locking_script.serialize() for raw in world.rxd.mempool.values()]
    assert held and set(held) == {taker}, world.said()


# --------------------------------------------------------------------------- what a value-bearing claim refuses


_SIGNET = ("--network", "signet", "--rxd-network", "testnet")


async def test_testnet_needs_two_esplora_sources(world) -> None:
    for op in world.rxd.ops:
        op.genesis = GENESIS_BLOCK_HASHES["testnet"]
    one = world.argv(*_SIGNET, drop=("--esplora-url",))
    with pytest.raises(ValidationError, match="Esplora servers of two operators"):
        await w._amain(one)
    with pytest.raises(ValidationError, match="Esplora servers of two operators"):
        await w._amain([*one, "--esplora-url", _ESPLORAS[0] + "/signet"])
    assert not world.rxd.opened


async def test_the_default_bitcoin_mainnet_esploras_are_enough(world) -> None:
    args = w._parse_args(world.argv(drop=("--mempool-base-url", "--esplora-url")))
    assert w._check_claim_args(args, w._policy_from_args(args)) is not None


@pytest.mark.parametrize("network", ["mainnet", "testnet"])
@pytest.mark.parametrize("url", ["ws://electrum.alpha.example:50010", "ws://192.0.2.5:50010", "ws://0.0.0.0:1"])
@pytest.mark.parametrize("allow", [(), ("--allow-insecure",)], ids=["plain", "allow-insecure"])
async def test_a_remote_ws_server_is_refused_on_a_value_bearing_network(world, network, url, allow) -> None:
    for op in world.rxd.ops:
        op.genesis = GENESIS_BLOCK_HASHES[network]
    world.rxd.ops[0].url = url
    with pytest.raises(ValidationError, match="ws://"):
        await w._amain(world.argv("--rxd-network", network, *allow))
    assert not world.rxd.opened


@pytest.mark.parametrize("url", ["ws://127.0.0.1:1", "ws://localhost:1", "ws://[::1]:1"])
async def test_a_loopback_ws_server_is_allowed(world, url) -> None:
    world.rxd.ops[0].url = url
    world.swap()
    world.fund_fee_wallet()
    assert await w._amain(world.argv("--allow-insecure")) == 0
    world.assert_one_claim()


# --------------------------------------------------------------------------- the exhausted-pool page


@_AT
def test_an_exhausted_pool_page_says_a_restart_is_needed(world, monkeypatch, at) -> None:
    world.swap()
    world.fund_fee_wallet()
    for op in world.rxd.ops:
        op.lies.add("refuse")
    _ticks(monkeypatch, 3)
    assert _warp(w._amain(world.argv(drop=("--once",)))) == 0
    last = [p.message for p in world.pages if "fee pool exhausted" in p.message]
    assert last, world.said()
    assert "restart" in last[-1] and "--claim-fee-cap-photons" in last[-1], last[-1]
    assert "it tries again next tick" not in last[-1] and "Re-fund the capped pool to continue" not in last[-1]


# --------------------------------------------------------------------------- guards of the armed claim


@_AT
async def test_a_wrong_chain_server_is_not_used_for_the_claim(three, at) -> None:
    three.swap()
    three.fund_fee_wallet()
    wrong = three.rxd.ops[at]
    wrong.genesis = GENESIS_BLOCK_HASHES["testnet"]
    assert await w._amain(three.argv()) == 0
    three.assert_one_claim()
    assert wrong.listings == 0 and not wrong.broadcasts
    # The tower's own depth reads still ask it, as the runbook says.
    assert wrong.depth_reads


@pytest.mark.parametrize("first", ["raises", "has-nothing"])
async def test_the_claim_bytes_come_from_any_esplora(monkeypatch, first) -> None:
    async def tx_hex(_session: Any, base_url: str, _txid: str, **_kw: Any) -> bytes | None:
        if base_url != _ESPLORAS[2]:
            if first == "raises":
                raise NetworkError("down")
            return None
        return b"claim"

    monkeypatch.setattr(adapters, "mempool_space_tx_hex", tx_hex)
    assert await w._ClaimBytesFromAny(None, _ESPLORAS).claim_tx_bytes("ab" * 32) == b"claim"


@pytest.mark.parametrize(("budget", "arm_timeout"), [("40", 30.0), ("120", claim_arming.ARM_TIMEOUT_S)])
async def test_the_arming_timeout_fits_the_tick_budget(world, monkeypatch, budget, arm_timeout) -> None:
    given: list[float] = []

    class Spy(claim_arming.ArmedClaimExecutor):
        def __init__(self, arm: Any, *, arm_timeout_s: float) -> None:
            given.append(arm_timeout_s)
            super().__init__(arm, arm_timeout_s=arm_timeout_s)

    monkeypatch.setattr(w, "ArmedClaimExecutor", Spy)
    assert await w._amain(world.argv("--tick-timeout-s", budget)) == 0
    assert given == [arm_timeout]


def _budget_warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith("tick budget")]


@pytest.mark.parametrize(("budget", "warns"), [("67", True), ("68", False)])
async def test_a_tick_budget_too_small_for_one_swap_is_warned_about(three, caplog, budget, warns) -> None:
    three.swap()
    assert await w._amain(three.argv("--tick-timeout-s", budget)) == 0
    assert bool(_budget_warnings(caplog)) is warns


@pytest.mark.parametrize(("budget", "warns"), [("194", True), ("195", False)])
async def test_with_two_electrumx_operators_the_budget_covers_the_slow_one_on_every_call(
    world, caplog, budget, warns
) -> None:
    """Neither of two is ever cut, so the figure is larger: 160 s for the swap, 35 s for the ended record."""
    world.swap()
    _legacy(world, "old")
    assert await w._amain(world.argv("--tick-timeout-s", budget)) == 0
    assert bool(_budget_warnings(caplog)) is warns


@pytest.mark.parametrize(("budget", "warns"), [("249", True), ("250", False)])
async def test_with_two_esploras_the_budget_covers_the_slow_one_on_every_call(
    three, monkeypatch, caplog, budget, warns
) -> None:
    build = w._build_funding_reader

    def two(*args: Any, **kw: Any) -> Any:
        return MultiSourceBtcFundingReader(list(build(*args, **kw).panel()[0][:2]), quorum=2)

    monkeypatch.setattr(w, "_build_funding_reader", two)
    three.swap()
    argv = three.argv("--tick-timeout-s", budget)
    at = argv.index(_ESPLORAS[2])
    del argv[at - 1 : at + 1]
    assert await w._amain(argv) == 0
    assert bool(_budget_warnings(caplog)) is warns


@pytest.mark.parametrize("swaps", [2, 3])
@pytest.mark.parametrize("due", ["all", "last"])
@pytest.mark.parametrize("which", [0, 2], ids=["first", "last"])
def test_a_hanging_esplora_does_not_add_its_delay_once_for_each_swap(
    three, monkeypatch, caplog, swaps, due, which
) -> None:
    """One Esplora hanging takes at most its share of the default budget, however many swaps are due."""
    for n in range(swaps):
        three.swap(f"swap-{n}", claimed=due == "all" or n == swaps - 1)
        three.fund_fee_wallet()
    three.hanging_esplora = which

    async def hang(*_a: Any, **_kw: Any) -> Any:
        await asyncio.sleep(claim_arming.CLAIM_CLIENT_TIMEOUT_S)
        raise NetworkError("timed out")

    for source in three.esplora_sources[which]:
        for name in ("outpoint_spender", "confirmations", "tx_block"):
            setattr(source, name, hang)
    seconds = _ticks(monkeypatch, 1)
    assert _warp(w._amain(three.argv(drop=("--once",)))) == 0
    share = 0.75 * claim_arming.CLAIM_TICK_DEFAULT_S  # what one source may take of the default budget
    assert len(seconds) == 1 and seconds[0] < share + 1, seconds
    assert len(three.rxd.sent) == (swaps if due == "all" else 1)
    # The advice grows with the swaps: two fit the default budget by it, three do not.
    assert bool(_budget_warnings(caplog)) is (swaps == 3)


def test_the_tick_budget_warning_follows_the_number_of_active_swaps(three, monkeypatch, caplog) -> None:
    three.swap("swap-1", claimed=False)

    def before(n: int) -> None:
        if n == 3:
            three.swap("swap-2", claimed=False)
            three.swap("swap-3", claimed=False, state=SwapState.COMPLETED)

    _ticks(monkeypatch, 5, before)
    assert _warp(w._amain(three.argv("--tick-timeout-s", "100", drop=("--once",)))) == 0
    (said,) = _budget_warnings(caplog)
    assert "136 s" in said and "2 active swap(s)" in said, said


# --------------------------------------------------------------------------- outputs that fail their proof


_SMALL = 2_670_000


def _coinbase(world: _World, values: list[int]) -> None:
    """One named coinbase transaction paying the fee wallet *values*, listed confirmed by every server."""
    tx = Transaction(
        tx_inputs=[
            TransactionInput(
                source_txid="00" * 32, source_output_index=0xFFFFFFFF, unlocking_script=Script(b"\x01\x01")
            )
        ],
        tx_outputs=[TransactionOutput(Script(world.fee_spk), value) for value in values],
    )
    raw = tx.serialize()
    txid = hash256(raw)[::-1].hex()
    world.rxd.raws[txid] = raw
    world.rxd.confs[txid] = 3
    world.rxd.utxos.setdefault(world.rxd.fee_script_hash, []).extend(
        UtxoRecord(tx_hash=txid, tx_pos=n, value=value, height=_TIP - 2) for n, value in enumerate(values)
    )
    world.named += [f"{txid}:{n}" for n in range(len(values))]


def test_named_coinbase_outputs_are_not_used(world, monkeypatch, caplog) -> None:
    world.swap()
    world.fund_fee_wallet()
    _coinbase(world, [_SMALL] * 6)
    _ticks(monkeypatch, 1)
    assert _warp(w._amain(world.argv(drop=("--once",)))) == 0
    world.assert_one_claim()
    said = [r.getMessage() for r in caplog.records if "coinbase" in r.getMessage()]
    assert said and "mature" in said[0], said


# --------------------------------------------------------------------------- a tick cancelled in the first broadcast


def test_ticks_cancelled_in_the_first_broadcast_use_one_fee_input(world, monkeypatch) -> None:
    world.swap()
    world.fund_fee_wallet()
    world.rxd.ops[0].lies.add("hang-broadcast")

    def before(n: int) -> None:
        if n == 5:
            world.rxd.ops[0].lies.clear()

    _ticks(monkeypatch, 6, before)
    assert _warp(w._amain(world.argv("--tick-timeout-s", "5", drop=("--once",)))) == 0
    world.assert_one_claim()


# --------------------------------------------------------------------------- plaintext Esploras


@pytest.mark.parametrize("network", ["mainnet", "testnet"])
@pytest.mark.parametrize("url", ["http://esplora.one.example", "HTTP://192.0.2.5:3000", "Http://0.0.0.0:1"])
async def test_a_remote_http_esplora_is_refused_on_a_value_bearing_network(world, network, url) -> None:
    for op in world.rxd.ops:
        op.genesis = GENESIS_BLOCK_HASHES[network]
    argv = world.argv("--rxd-network", network, "--allow-insecure", "--esplora-url", url)
    with pytest.raises(ValidationError, match="http://"):
        await w._amain(argv)
    assert not world.rxd.opened


@pytest.mark.parametrize("url", ["WS://electrum.alpha.example:50010", "Ws://192.0.2.5:50010"])
async def test_a_remote_ws_server_is_refused_whatever_the_case_of_its_scheme(world, url) -> None:
    world.rxd.ops[0].url = url
    with pytest.raises(ValidationError, match="ws://"):
        await w._amain(world.argv("--allow-insecure"))
    assert not world.rxd.opened


@pytest.mark.parametrize("url", ["http://127.0.0.1:3000", "http://localhost:3000", "http://[::1]:3000"])
async def test_a_loopback_http_esplora_is_allowed(world, url) -> None:
    args = w._parse_args(world.argv("--esplora-url", url))
    assert w._check_claim_args(args, w._policy_from_args(args)) is not None


# --------------------------------------------------------------------------- the budget check at startup


async def test_the_tick_budget_is_checked_before_the_first_tick(world, monkeypatch, caplog) -> None:
    async def no_ticks(_reconciler: Any, **_kw: Any) -> int:
        return 0

    monkeypatch.setattr(w, "run_loop", no_ticks)
    world.swap()
    await w._amain(world.argv("--tick-timeout-s", "60"))
    assert _budget_warnings(caplog)


# --------------------------------------------------------------------------- ended records the tick also reads


def _legacy(world: _World, swap_id: str) -> None:
    """An ended record from before dispositions were recorded: the tower reads it until it is checked."""
    record = world.swap(swap_id, claimed=False, state=SwapState.ABORTED, sidecar=False)
    assert adapters.is_legacy_candidate(record)


@pytest.mark.parametrize(("legacy", "due"), [(0, 1), (1, 1), (5, 1), (8, 1), (5, 2)])
@pytest.mark.parametrize("which", [0, 2], ids=["first", "last"])
def test_the_budget_rule_covers_ended_records_the_tick_reads(three, monkeypatch, caplog, legacy, due, which) -> None:
    for n in range(due):
        three.swap(f"swap-{n}")
        three.fund_fee_wallet()
    for n in range(legacy):
        _legacy(three, f"old-{n}")
    three.hanging_esplora = which

    async def hang(*_a: Any, **_kw: Any) -> Any:
        await asyncio.sleep(claim_arming.CLAIM_CLIENT_TIMEOUT_S)
        raise NetworkError("timed out")

    for source in three.esplora_sources[which]:
        for name in ("outpoint_spender", "confirmations", "tx_block"):
            setattr(source, name, hang)
    seconds = _ticks(monkeypatch, 1)
    assert _warp(w._amain(three.argv("--tick-timeout-s", "60", drop=("--once",)))) == 0
    (said,) = _budget_warnings(caplog)
    needed = float(said.split(" is below the ")[1].split(" s ")[0])
    seconds.clear()
    three.pages.clear()
    assert _warp(w._amain(three.argv("--tick-timeout-s", str(needed + 1), drop=("--once",)))) == 0
    assert len(seconds) == 1 and seconds[0] < needed + 1, (seconds, needed)
    print(f"claim tick, hanging Esplora ({which}), {due} due, {legacy} ended: {seconds[0]:.0f} s of {needed:.0f}")


@pytest.mark.parametrize("corroborate", [False, True])
async def test_a_cancel_in_the_first_send_carries_the_bytes_only_with_corroboration(world, corroborate) -> None:
    op = world.rxd.ops[0]
    op.lies.add("hang-broadcast")
    client = world.rxd.client([op.url])
    other = (world.rxd.client([world.rxd.ops[1].url]),) if corroborate else ()
    chain_io = RadiantChainIO(client, second_opinion=other, corroborate_acceptance=corroborate)
    send = asyncio.ensure_future(chain_io.broadcast(b"claim"))
    await asyncio.sleep(0)
    send.cancel()
    with pytest.raises(asyncio.CancelledError) as info:
        await send
    seen, error = [], info.value
    while error is not None:
        seen.append(getattr(error, "raw", None))
        error = error.__cause__
    assert (b"claim" in seen) is corroborate, seen


@_AT
def test_the_limit_ends_a_read_in_flight_without_leftovers(caplog, at) -> None:
    wif, _spk, ops, real = _fee_wallet()
    liar = ops[at]
    stuck = os.urandom(32).hex()
    liar.hangs_on = {stuck}

    async def load() -> tuple[Any, float, int]:
        loop = asyncio.get_running_loop()
        start = loop.time()
        pool = await _load_pool(wif, ops, real, stuck)
        return pool, loop.time() - start, len(asyncio.all_tasks()) - 1

    with caplog.at_level(logging.DEBUG):
        pool, seconds, left = _warp(load())
        gc.collect()
    assert pool.next_fee_input().txid == real and pool.remaining_inputs == 0
    assert 10 <= seconds < 11, seconds
    assert left == 0 and liar.busy == 0
    assert liar.fetched.count(stuck) == 1
    said = [r.getMessage() for r in caplog.records if "within 10 s" in r.getMessage()]
    assert said and "restart the tower" in said[0], said
    assert [r.getMessage() for r in caplog.records if r.name == "asyncio" and r.levelno >= logging.WARNING] == []


@pytest.mark.parametrize("count", [8, 63])
@_AT
def test_one_oversized_transaction_does_not_crowd_out_the_real_input(caplog, at, count) -> None:
    """Its outputs are named too, and one server never answers for it."""
    wif, spk, ops, real = _fee_wallet()
    tx = Transaction(
        tx_inputs=[
            TransactionInput(source_txid=os.urandom(32).hex(), source_output_index=0, unlocking_script=Script(b""))
        ],
        tx_outputs=[TransactionOutput(Script(spk), _SMALL)] * count
        + [TransactionOutput(Script(bytes(MAX_FEE_TX_BYTES)), 0)],
    )
    raw = tx.serialize()
    big = hash256(raw)[::-1].hex()
    for op in ops:
        op.txs[big] = raw
    ops[at].hangs_on = {big}
    pool = _warp(
        load_claim_fee_pool(
            wif=wif,
            clients=ops,
            outpoints=[f"{real}:0", *(f"{big}:{v}" for v in range(count))],
            total_cap_photons=20_000_000,
            max_input_photons=50_000_000,
        )
    )
    assert pool.next_fee_input().txid == real and pool.remaining_inputs == 0
    assert [op.fetched.count(big) for op in ops] == [1, 1, 1]
    assert f"larger than {MAX_FEE_TX_BYTES} bytes" in caplog.text


# --------------------------------------------------------------------------- the named outputs, through the tower

_OPS = pytest.mark.parametrize("operators", [2, 3])


def _claim_inputs(world: _World) -> set[str]:
    """The fee outpoints spent by the claims an honest server holds."""
    covenant = world.covenants["swap-1"]
    held = [Transaction.from_hex(raw) for raw in world.rxd.mempool.values()]
    claims = [tx for tx in held if tx.outputs[0].locking_script.serialize() == covenant.taker_holder_script]
    return {f"{i.source_txid}:{i.source_output_index}" for tx in claims for i in tx.inputs[1:]}


def _run_ticks(world: _World, monkeypatch: pytest.MonkeyPatch, count: int = 1) -> None:
    _ticks(monkeypatch, count)
    assert _warp(w._amain(world.argv(drop=("--once",)))) == 0


@_OPS
@pytest.mark.parametrize("fault", ["fee-listing-down", "fee-listing-hangs"])
def test_a_listing_that_fails_on_every_server_still_claims(tmp_path, monkeypatch, caplog, operators, fault) -> None:
    world = _World(tmp_path, monkeypatch, operators=operators)
    world.swap()
    world.fund_fee_wallet()
    for op in world.rxd.ops:
        op.lies.add(fault)
    _run_ticks(world, monkeypatch)
    world.assert_one_claim()
    assert "may be spent or unconfirmed" in caplog.text


@_OPS
@_AT
@pytest.mark.parametrize("fault", ["fee-listing-down", "fee-listing-hangs"])
def test_a_listing_that_fails_on_one_server_still_claims(tmp_path, monkeypatch, operators, at, fault) -> None:
    world = _World(tmp_path, monkeypatch, operators=operators)
    world.swap()
    world.fund_fee_wallet()
    world.rxd.ops[at].lies.add(fault)
    _run_ticks(world, monkeypatch)
    world.assert_one_claim()


@_OPS
@_AT
def test_a_flood_of_listed_dust_still_claims_with_the_named_output(tmp_path, monkeypatch, operators, at) -> None:
    world = _World(tmp_path, monkeypatch, operators=operators)
    world.swap()
    world.fund_fee_wallet()
    real = [world.fund_fee_wallet(1_000, name=False) for _ in range(100)]
    liar = world.rxd.ops[at]
    liar.fee_view = [*world.rxd.utxos[world.rxd.fee_script_hash], *(_listed(_SMALL) for _ in range(5000))]
    _run_ticks(world, monkeypatch)
    world.assert_one_claim()
    assert real and _claim_inputs(world) == set(world.named)


@_AT
def test_one_server_hanging_on_everything_still_claims(three, monkeypatch, at) -> None:
    three.swap()
    three.fund_fee_wallet()
    three.rxd.ops[at].lies |= {"hang", "hang-broadcast"}
    _run_ticks(three, monkeypatch)
    three.assert_one_claim()


@_OPS
@_AT
@pytest.mark.parametrize("answer", ["wrong", "huge", "oversized-and-hashing"])
def test_one_server_serving_other_bytes_for_a_named_txid_still_claims(
    tmp_path, monkeypatch, operators, at, answer
) -> None:
    world = _World(tmp_path, monkeypatch, operators=operators)
    world.swap()
    txid = world.fund_fee_wallet()
    served = {
        "wrong": _funding(world.fee_spk, _FEE_INPUT * 2)[1],
        "huge": bytes(20 * MAX_FEE_TX_BYTES),
        "oversized-and-hashing": bytes(MAX_FEE_TX_BYTES + 1),
    }[answer]
    world.rxd.ops[at].own_raws[txid] = served
    _run_ticks(world, monkeypatch)
    world.assert_one_claim()


@_OPS
@_AT
def test_an_output_that_is_not_named_is_never_used(tmp_path, monkeypatch, operators, at) -> None:
    world = _World(tmp_path, monkeypatch, operators=operators)
    world.swap()
    world.fund_fee_wallet()
    unnamed = world.fund_fee_wallet(_SMALL, name=False)  # real, smaller, listed by every server
    world.rxd.ops[at].lies.add("refuse")
    _run_ticks(world, monkeypatch, 4)
    assert _claim_inputs(world) == set(world.named) and f"{unnamed}:0" not in _claim_inputs(world)


#: Ticks by which the tower has sent a claim that an honest server holds, when one of the named
#: outputs is spent and a liar lists it and hides the good one.
_SPENT_BOUND = {(2, "refuse"): 2, (2, "drop"): 12, (3, "refuse"): 1, (3, "drop"): 1}


@_OPS
@_AT
@pytest.mark.parametrize("broadcast", ["refuse", "drop"])
def test_a_liar_listing_a_spent_named_output_and_hiding_the_good_one(
    tmp_path, monkeypatch, operators, at, broadcast
) -> None:
    world = _World(tmp_path, monkeypatch, operators=operators)
    world.swap()
    good = world.fund_fee_wallet()
    spent, raw = _funding(world.fee_spk, _SMALL)  # smaller, so it is first where the listings tie
    world.rxd.raws[spent] = raw
    world.rxd.spent.add((spent, 0))
    world.named.append(f"{spent}:0")
    liar = world.rxd.ops[at]
    liar.fee_view = [UtxoRecord(tx_hash=spent, tx_pos=0, value=_SMALL, height=5)]
    liar.lies.add(broadcast)
    for op in world.rxd.ops:
        op.checks_inputs = op is not liar
    held_at: list[int] = []

    def before(n: int) -> None:
        if not held_at and _claim_inputs(world):
            held_at.append(n - 1)

    _ticks(monkeypatch, 15, before)
    assert _warp(w._amain(world.argv(drop=("--once",)))) == 0
    assert _claim_inputs(world) == {f"{good}:0"}, world.said()
    assert held_at and held_at[0] <= _SPENT_BOUND[operators, broadcast], held_at
    print(f"spent named output, {operators} operators, liar {at}, {broadcast}: claim held after tick {held_at[0]}")


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "ab" * 32,
        "ab" * 31 + ":0",
        "ab" * 33 + ":0",
        "zz" * 32 + ":0",
        "ab" * 32 + ":",
        "ab" * 32 + ":-1",
        "ab" * 32 + ":+1",
        "ab" * 32 + ":0x1",
        "ab" * 32 + ": 1",
        "ab" * 32 + ":1\n",
        "ab" * 32 + ":\u0661",
        "ab" * 32 + ":4294967296",
        "ab" * 32 + ":0:0",
    ],
)
async def test_a_bad_fee_outpoint_refuses_to_start(world, bad) -> None:
    world.swap()
    with pytest.raises(ValidationError, match="is not TXID:VOUT"):
        await w._amain(world.argv("--claim-fee-outpoint", bad))
    assert not world.rxd.opened


@pytest.mark.parametrize("good", ["AB" * 32 + ":0", "ab" * 32 + ":4294967295", "ab" * 32 + ":007"])
async def test_a_well_formed_fee_outpoint_starts(world, good) -> None:
    args = w._parse_args(world.argv("--claim-fee-outpoint", good))
    assert w._check_claim_args(args, w._policy_from_args(args)) is not None


@pytest.mark.parametrize("second", ["ab" * 32 + ":1", "AB" * 32 + ":01"])
async def test_a_fee_outpoint_given_twice_refuses_to_start(world, second) -> None:
    with pytest.raises(ValidationError, match="given twice"):
        await w._amain(world.argv("--claim-fee-outpoint", "ab" * 32 + ":1", "--claim-fee-outpoint", second))
    assert not world.rxd.opened
    args = w._parse_args(world.argv("--claim-fee-outpoint", "ab" * 32 + ":1", "--claim-fee-outpoint", "ab" * 32 + ":2"))
    assert w._check_claim_args(args, w._policy_from_args(args)) is not None


async def test_at_most_64_fee_outpoints(world) -> None:
    world.named = [f"{os.urandom(32).hex()}:0" for _ in range(64)]
    args = w._parse_args(world.argv())
    assert w._check_claim_args(args, w._policy_from_args(args)) is not None
    with pytest.raises(ValidationError, match="from 1 to 64"):
        await w._amain(world.argv("--claim-fee-outpoint", "ab" * 32 + ":0"))
    assert not world.rxd.opened


# --------------------------------------------------------------------------- a server down at start

_NO_CONNECT = pytest.mark.parametrize("kind", ["unreachable", "unanswering"])


def _start_warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    said = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    return [m for m in said if "could not be connected at start" in m]


@_AT
@_NO_CONNECT
def test_a_server_that_cannot_be_connected_does_not_stop_the_claim(three, monkeypatch, caplog, kind, at) -> None:
    three.swap()
    three.fund_fee_wallet()
    three.rxd.ops[at].lies.add(kind)
    _ticks(monkeypatch, 1)
    assert _warp(w._amain(three.argv(drop=("--once",)))) == 0
    three.assert_one_claim()
    (warning,) = _start_warnings(caplog)
    assert describe_source(source_key(three.rxd.ops[at].url)) in warning and "on each call" in warning
    assert "Failed to connect" not in warning
    assert len(three.rxd.opened) == 3 and all(c.closed for c in three.rxd.opened)


@_AT
@_NO_CONNECT
def test_a_server_back_at_the_third_tick_is_used_from_then_on(three, monkeypatch, kind, at) -> None:
    three.swap()
    three.fund_fee_wallet()
    op = three.rxd.ops[at]
    op.lies.add(kind)
    reads: dict[int, int] = {}

    def before(n: int) -> None:
        reads[n] = op.depth_reads
        if n == 3:
            op.lies.clear()

    _ticks(monkeypatch, 4, before)
    assert _warp(w._amain(three.argv(drop=("--once",)))) == 0
    three.assert_one_claim()
    assert reads[3] == 0 and reads[4] > 0 and op.depth_reads > reads[4], (reads, op.depth_reads)


@_AT
@_NO_CONNECT
def test_with_two_operators_one_down_at_start_pages_the_lost_quorum(world, monkeypatch, caplog, kind, at) -> None:
    world.swap()
    world.fund_fee_wallet()
    world.rxd.ops[at].lies.add(kind)
    _ticks(monkeypatch, 1)
    assert _warp(w._amain(world.argv(drop=("--once",)))) == 0
    assert not world.rxd.sent and len(_start_warnings(caplog)) == 1
    assert "reconcile error" in world.said().lower(), world.said()


@_NO_CONNECT
def test_with_no_server_connected_the_tower_starts_and_pages(three, monkeypatch, caplog, kind) -> None:
    three.swap()
    three.fund_fee_wallet()
    for op in three.rxd.ops:
        op.lies.add(kind)
    _ticks(monkeypatch, 1)
    assert _warp(w._amain(three.argv(drop=("--once",)))) == 0
    assert not three.rxd.sent and len(_start_warnings(caplog)) == 3
    assert "reconcile error" in three.said().lower(), three.said()


@_AT
async def test_an_unarmed_tower_still_fails_to_start_on_a_server_it_cannot_connect(three, at) -> None:
    three.swap()
    three.rxd.ops[at].lies.add("unreachable")
    urls = [word for op in three.rxd.ops for word in ("--rxd-electrumx-url", op.url)]
    with pytest.raises(TransportError):
        await w._amain(["--records-dir", str(three.dir), *urls, "--once"])
    assert not three.pages


@_AT
async def test_a_tls_pin_mismatch_stops_an_armed_start(three, at) -> None:
    three.swap()
    three.fund_fee_wallet()
    three.rxd.ops[at].lies.add("bad-pin")
    with pytest.raises(TlsPinMismatchError):
        await w._amain(three.argv())
    assert not three.rxd.sent and not three.pages


async def test_a_url_the_client_refuses_stops_an_armed_start(three) -> None:
    three.rxd.ops[2].url = "https://electrum.gamma.example"
    three.rxd.real.add(three.rxd.ops[2].url)
    with pytest.raises(NetworkError, match="must start with wss://"):
        await w._amain(three.argv())


def _closed_port() -> int:
    while True:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        if port != 50011:
            return port


@_AT
async def test_the_real_client_refused_at_start_does_not_stop_the_claim(three, caplog, at) -> None:
    three.swap()
    three.fund_fee_wallet()
    three.rxd.ops[at].url = f"ws://127.0.0.1:{_closed_port()}"
    three.rxd.real.add(three.rxd.ops[at].url)
    assert await w._amain(three.argv("--allow-insecure")) == 0
    three.assert_one_claim()
    (warning,) = _start_warnings(caplog)
    assert "loopback" in warning


@_AT
async def test_the_real_client_left_hanging_at_start_is_given_up_on(three, monkeypatch, caplog, at) -> None:
    """A server that accepts the connection and never answers it, with a short client timeout."""
    monkeypatch.setattr(w, "CLAIM_CLIENT_TIMEOUT_S", 0.3)
    held: list[asyncio.StreamWriter] = []
    server = await asyncio.start_server(lambda _r, writer: held.append(writer), "127.0.0.1", _closed_port())
    try:
        three.swap()
        three.fund_fee_wallet()
        three.rxd.ops[at].url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        three.rxd.real.add(three.rxd.ops[at].url)
        assert await asyncio.wait_for(w._amain(three.argv("--allow-insecure")), 8) == 0
        three.assert_one_claim()
        assert held and len(_start_warnings(caplog)) == 1
    finally:
        for writer in held:
            writer.close()
        server.close()


async def test_the_real_client_connects_on_a_later_call_after_a_failed_enter() -> None:
    port = _closed_port()
    client = ElectrumXClient([f"ws://127.0.0.1:{port}"], allow_insecure=True, timeout=2.0)
    with pytest.raises(TransportError):
        await client.__aenter__()

    async def serve(ws: Any) -> None:
        async for message in ws:
            await ws.send(json.dumps({"id": json.loads(message)["id"], "result": {"height": _TIP, "hex": ""}}))

    async with websockets.serve(serve, "127.0.0.1", port):
        assert await client.get_tip_height() == _TIP
        await client.close()
        assert client._ws is None
