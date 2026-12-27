"""The armed tower when one chain source is slow or hangs on every call, and the limits under it.

Most tests go through ``_amain`` with the fakes of ``test_watchtower_arm_claim``. A slow Esplora
waits once for each HTTP request the real reader would make, not once for each read.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from types import SimpleNamespace
from typing import Any

import pytest
import websockets

from pyrxd.btc_wallet import taproot as t
from pyrxd.btc_wallet.disposition import (
    BtcCounterDisposition,
    BtcDispositionKind,
    BtcSpender,
    SpendPath,
    spend_signature_verifies,
)
from pyrxd.gravity.watch import adapters
from pyrxd.gravity.watch import run as w
from pyrxd.gravity.watch.claim_arming import CLAIM_CLIENT_TIMEOUT_S
from pyrxd.gravity.watch.quorum import BtcClaimStatus, ChainObserver
from pyrxd.gravity.watch.source_allowance import AllowanceExhausted, BoundedSource, SourceAllowances
from pyrxd.network.bitcoin import MultiSourceBtcFundingReader
from pyrxd.network.electrumx import ElectrumXClient, verified_broadcast_txid
from pyrxd.network.source_identity import source_key
from pyrxd.security.errors import NetworkError, TransportError
from pyrxd.transaction.transaction import Transaction
from tests._fake_btc_chain import FakeBtcChain

from test_watchtower_arm_claim import (  # isort: skip
    _ESPLORAS,
    _legacy,
    _ticks,
    _warp,
)
from test_watchtower_arm_claim_partial_listing import _Partial  # isort: skip

_METHODS = ("assert_chain", "get_tip_height", "get_transaction_verbose", "get_utxos", "get_transaction", "broadcast")
_AT = pytest.mark.parametrize("at", [0, 1, 2], ids=["first", "middle", "last"])

#: What one slow source does with each request: ``hang`` never answers (past the real client's
#: per-request limit it raises), ``slow`` answers just under that limit, ``second`` is slow and
#: also names a second claim of the BTC outpoint.
_HOW = ("hang", "slow", "second")


def _waiting(real: Any, wait: float, requests: int = 1) -> Any:
    async def call(*args: Any, **kwargs: Any) -> Any:
        for _ in range(requests):
            await asyncio.sleep(wait)
        return await real(*args, **kwargs)

    return call


def _waiting_esplora(real: Any, wait: float, requests: int = 1) -> Any:
    """As :func:`_waiting`, with the 10 s limit the armed tower gives each HTTP request."""

    async def call(*args: Any, **kwargs: Any) -> Any:
        for _ in range(requests):
            await _request(wait)
        return await real(*args, **kwargs)

    return call


async def _request(wait: float) -> None:
    await asyncio.sleep(min(wait, CLAIM_CLIENT_TIMEOUT_S))
    if wait >= CLAIM_CLIENT_TIMEOUT_S:
        raise NetworkError("timed out")


def _slow_electrumx(p: _Partial, monkeypatch, at: int, wait: float, methods: tuple[str, ...] = _METHODS) -> None:
    make = w.ElectrumXClient

    def client(urls: list[str], **kw: Any) -> Any:
        server = make(urls, **kw)
        if urls[0] == p.ops[at].url:
            for name in methods:
                setattr(server, name, _waiting(getattr(server, name), wait))
        return server

    monkeypatch.setattr(w, "ElectrumXClient", client)


def _second_claim(chain: Any) -> tuple[str, bytes]:
    """Another claim of *chain*'s outpoint, signed by the maker, whose txid sorts before the real one."""
    real = chain.confirmed_spender()
    fee = 600
    while True:
        raw = chain.claim_tx(fee_sats=fee)
        txid = t.btc_txid_from_raw(raw)
        if txid < real:
            return txid, raw
        fee += 1


def _slow_esplora(p: _Partial, monkeypatch, at: int, wait: float, *, second: bool = False, known: bool = False) -> None:
    """Make Esplora *at* slow. Call after the swaps are set up. With *second* it names a second claim of
    each outpoint; with *known* every Esplora holds that one too, unmined."""
    world = p.world
    claimed = [c for c in world.chains if c.confirmed_spender() is not None]
    seconds = {chain.funding_txid: _second_claim(chain) for chain in claimed} if second else {}
    by_txid = dict(seconds.values())
    if known:
        for chain in claimed:
            chain.raws.update([seconds[chain.funding_txid]])
    outspend, tx_hex = w.mempool_space_outspend, adapters.mempool_space_tx_hex

    async def slow_outspend(session: Any, base_url: str, txid: str, vout: int, **kw: Any) -> Any:
        if base_url != _ESPLORAS[at]:
            return await outspend(session, base_url, txid, vout, **kw)
        await _request(wait)
        if txid in seconds:
            return True, seconds[txid][0]
        return await outspend(session, base_url, txid, vout, **kw)

    async def slow_tx_hex(session: Any, base_url: str, txid: str, **kw: Any) -> Any:
        if base_url != _ESPLORAS[at]:
            return await tx_hex(session, base_url, txid, **kw)
        await _request(wait)
        return by_txid.get(txid) or await tx_hex(session, base_url, txid, **kw)

    monkeypatch.setattr(w, "mempool_space_outspend", slow_outspend)
    monkeypatch.setattr(adapters, "mempool_space_tx_hex", slow_tx_hex)
    for source in world.esplora_sources[at]:
        spender = source.outpoint_spender
        if second:
            spender = _naming(seconds, spender)
        # The real reader: /outspend then /hex; /status then /blocks/tip/height.
        source.outpoint_spender = _waiting_esplora(spender, wait, 2)
        source.confirmations = _waiting_esplora(source.confirmations, wait, 2)
        source.tx_block = _waiting_esplora(source.tx_block, wait)


def _naming(seconds: dict[str, tuple[str, bytes]], honest: Any) -> Any:
    async def outpoint_spender(txid: str, vout: int) -> Any:
        return seconds[txid][1] if txid in seconds else await honest(txid, vout)

    return outpoint_spender


def _tower(
    tmp_path, monkeypatch, *, kind: str, at: int, how: str, swaps: int, ended: int = 0, listed: bool = True
) -> _Partial:
    p = _Partial(tmp_path, monkeypatch)
    wait = 10_000.0 if how == "hang" else 9.99
    ids = [f"swap-{n}" for n in range(swaps)]
    for swap_id in ids:
        p.swap(swap_id)
        if not listed:
            for i in range(3):
                p.set_listing(i, "fails", swap_id)
    for _ in range(2 * swaps):
        p.world.fund_fee_wallet()
    for n in range(ended):
        _legacy(p.world, f"old-{n}")
    if kind == "electrumx":
        _slow_electrumx(p, monkeypatch, at, wait)
    else:
        _slow_esplora(p, monkeypatch, at, wait, second=how == "second")
    return p


def _argv(p: _Partial, *extra: str) -> list[str]:
    return p.world.argv("--claim-fee-cap-photons", "100000000", *extra, drop=("--once", "--claim-fee-cap-photons"))


def _claimed(p: _Partial, swaps: int) -> None:
    sent = [Transaction.from_hex(raw).outputs[0].locking_script.serialize() for raw in p.world.rxd.sent]
    for n in range(swaps):
        holder = p.world.covenants[f"swap-{n}"].taker_holder_script
        assert holder in sent, (n, p.world.said(f"swap-{n}"))


_BAD = [("electrumx", i, how) for i in range(3) for how in ("hang", "slow")]
_BAD += [("esplora", i, how) for i in range(3) for how in _HOW]


@pytest.mark.parametrize(("kind", "at", "how"), _BAD)
@pytest.mark.parametrize("swaps", [1, 3])
def test_one_slow_source_leaves_every_tick_inside_the_default_budget(
    tmp_path, monkeypatch, kind, at, how, swaps
) -> None:
    p = _tower(tmp_path, monkeypatch, kind=kind, at=at, how=how, swaps=swaps)
    seconds = _ticks(monkeypatch, 2)
    assert _warp(w._amain(_argv(p))) == 0
    # A tick cut short by its budget records no duration.
    assert len(seconds) == 2, (seconds, p.world.said("swap-0"))
    # The slow source takes at most its share, 0.75 of 160 s; the fakes of the others answer at once.
    assert max(seconds) <= 121, seconds
    _claimed(p, swaps)


@_AT
def test_a_covenant_no_server_lists_and_ended_records_with_one_slow_server(tmp_path, monkeypatch, at) -> None:
    p = _tower(tmp_path, monkeypatch, kind="electrumx", at=at, how="slow", swaps=2, ended=5, listed=False)
    seconds = _ticks(monkeypatch, 2)
    assert _warp(w._amain(_argv(p))) == 0
    assert len(seconds) == 2 and max(seconds) <= 121, seconds
    _claimed(p, 2)


@_AT
def test_a_source_that_used_its_time_is_logged_once_a_tick_by_name(tmp_path, monkeypatch, caplog, at) -> None:
    """The budget leaves each source 6 s, less than the limit on one call, so every tick uses it up."""
    p = _tower(tmp_path, monkeypatch, kind="electrumx", at=at, how="hang", swaps=2)
    seconds = _ticks(monkeypatch, 3)
    assert _warp(w._amain(_argv(p, "--tick-timeout-s", "8"))) == 0
    assert len(seconds) == 3, seconds
    said = [r for r in caplog.records if "of this tick" in r.getMessage()]
    assert len(said) == 3 and all(r.levelno == logging.WARNING for r in said), said
    name = ("alpha", "beta", "gamma")[at]
    assert all(name in r.getMessage() and "6 s" in r.getMessage() for r in said), said[0].getMessage()


@pytest.mark.parametrize("wait", [3.0, 5.0, 7.0])
@pytest.mark.parametrize("listed", [True, False], ids=["listed", "no-listing"])
def test_three_honest_slow_servers_claim_at_the_default_budget(tmp_path, monkeypatch, wait, listed) -> None:
    p = _Partial(tmp_path, monkeypatch)
    p.swap("swap-0")
    p.world.fund_fee_wallet()
    for i in range(3):
        _slow_electrumx(p, monkeypatch, i, wait)
        if not listed:
            p.set_listing(i, "fails", "swap-0")
    seconds = _ticks(monkeypatch, 1)
    assert _warp(w._amain(_argv(p))) == 0
    assert len(seconds) == 1, (seconds, p.world.said("swap-0"))
    # Not vacuous: the servers are what fills the tick.
    assert seconds[0] > 3 * wait, seconds
    _claimed(p, 1)


async def _hang(*_a: Any, **_kw: Any) -> Any:
    await asyncio.sleep(10_000)


@_AT
def test_a_broadcast_ended_by_the_allowance_is_held_and_uses_one_fee_input(tmp_path, monkeypatch, caplog, at) -> None:
    """The budget leaves each source 6 s, less than the limit on one call."""
    p = _Partial(tmp_path, monkeypatch)
    txid = p.swap("swap-0")
    for _ in range(4):
        p.world.fund_fee_wallet()
    make = w.ElectrumXClient

    def client(urls: list[str], **kw: Any) -> Any:
        server = make(urls, **kw)
        if urls[0] == p.ops[at].url:
            server.broadcast = _hang
        return server

    monkeypatch.setattr(w, "ElectrumXClient", client)
    seconds = _ticks(monkeypatch, 3)
    assert _warp(w._amain(_argv(p, "--tick-timeout-s", "8"))) == 0
    assert len(seconds) == 3, seconds
    assert len(p.inputs_for(txid)) == 1, p.world.said("swap-0")
    _claimed(p, 1)
    if at == 0:  # the broadcast client is the first server
        assert "of this tick" in caplog.text


def test_every_source_the_armed_tower_builds_spends_an_allowance(tmp_path, monkeypatch) -> None:
    from pyrxd.gravity.watch import sshtr

    p = _Partial(tmp_path, monkeypatch)
    p.swap("swap-0")
    p.world.fund_fee_wallet()

    class _Node:
        def __init__(self, **_kw: Any) -> None:
            self.source_key = source_key("own-node.example")

        async def get_tip_height(self) -> int:
            return 1_000

        async def get_transaction_verbose(self, txid: str) -> dict:
            raise NetworkError("not found")

    monkeypatch.setattr(sshtr, "SshTrRxdReader", _Node)
    built: dict[str, Any] = {}
    for name in ("build_claim_executor", "build_reconciler", "_build_executor"):
        real = getattr(w, name)

        def record(*args: Any, _real: Any = real, _name: str = name, **kw: Any) -> Any:
            built[_name] = kw
            got = _real(*args, **kw)
            built[_name + ".result"] = got
            return got

        monkeypatch.setattr(w, name, record)
    argv = p.world.argv("--rxd-include-node", "--ssh-host", "node.example", "--ssh-container", "radiant",
                        "--refund-spk", "0014" + "11" * 20, "--audit-cleared",
                        "--btc-broadcast-url", f"{_ESPLORAS[0]}/api")  # fmt: skip
    assert _warp(w._amain(argv)) == 0

    claim, reconciler = built["build_claim_executor"], built["build_reconciler"]
    sources = [
        *claim["clients"],
        *(source._c for source in reconciler["rxd_source"]._sources),
        *claim["claim_status_source"]._outspends,
        *claim["claim_bytes_source"]._sources,
        *reconciler["btc_funding_reader"].panel()[0],
        built["_build_executor.result"]._b,
    ]
    assert len(sources) == 3 + 4 + 3 + 3 + 3 + 1, sources
    unbounded = [s for s in sources if getattr(s, "_allowance", None) is None]
    assert not unbounded, unbounded
    # One allowance for each source, shared by everything that reads it.
    assert len({id(s._allowance) for s in sources}) == 3 + 1 + 3, [s._allowance.name for s in sources]


async def _beside_two_that_answer_at_once(allowances: SourceAllowances) -> None:
    """A source is cut only beside two others called in the same tick."""

    async def quick() -> None:
        return None

    for name in ("quick-one", "quick-two"):
        key = source_key(f"wss://electrum.{name}.example")
        await BoundedSource(quick, allowances.for_source("ElectrumX", key))()


async def test_overlapping_calls_spend_the_allowance_once() -> None:

    class _Source:
        async def read(self, seconds: float) -> str:
            await asyncio.sleep(seconds)
            return "read"

    allowances = SourceAllowances(0.3)
    source = BoundedSource(_Source(), allowances.for_source("ElectrumX", source_key("wss://electrum.alpha.example")))
    await _beside_two_that_answer_at_once(allowances)
    loop = asyncio.get_running_loop()
    # Twenty calls side by side, then one more: about 0.1 s used, not 2 s.
    assert await asyncio.gather(*(source.read(0.1) for _ in range(20))) == ["read"] * 20
    assert await source.read(0.05) == "read"
    started = loop.time()
    ended = await asyncio.gather(source.read(10), source.read(10), return_exceptions=True)
    assert [type(e) for e in ended] == [AllowanceExhausted] * 2 and loop.time() - started < 0.5, ended
    started = loop.time()
    with pytest.raises(AllowanceExhausted):
        await source.read(0)
    assert loop.time() - started < 0.05
    allowances.new_tick()
    assert await source.read(0.05) == "read"

    # A task's own cancellation is not turned into the source's failure.
    call = asyncio.ensure_future(source.read(10))
    await asyncio.sleep(0.05)
    call.cancel()
    with pytest.raises(asyncio.CancelledError):
        await call


async def test_a_source_whose_allowance_ran_out_casts_no_absent_vote() -> None:
    class _Client:
        def __init__(self, name: str, wait: float) -> None:
            self.source_key = source_key(f"wss://electrum.{name}.example")
            self.wait = wait

        async def get_tip_height(self) -> int:
            return 100

        async def get_transaction_verbose(self, txid: str) -> dict:
            await asyncio.sleep(self.wait)
            raise NetworkError("not found")

    allowances = SourceAllowances(0.05)
    alpha = _Client("alpha", 10)
    spent = BoundedSource(alpha, allowances.for_source("ElectrumX", alpha.source_key))
    await _beside_two_that_answer_at_once(allowances)
    chain = adapters.MultiSourceRxdChainSource(
        [adapters.ElectrumRxdChainSource(c) for c in (spent, _Client("beta", 0))], quorum=2
    )
    with pytest.raises(NetworkError, match="uncorroborated: only 1 reachable"):
        await chain.covenant_confirmations(f"{'ab' * 32}:0")


# --------------------------------------------------------------------------- the limit on each call


@pytest.mark.parametrize("method", _METHODS)
async def test_the_armed_tower_ends_each_call_at_the_limit_with_the_clients_own_error(
    tmp_path, monkeypatch, method
) -> None:
    monkeypatch.setattr(w, "CLAIM_CLIENT_TIMEOUT_S", 0.05)

    class _Client:
        def __init__(self, urls: list[str], **_kw: Any) -> None:
            self.source_key = source_key(urls[0])

        async def __aenter__(self) -> _Client:
            return self

        async def __aexit__(self, *_a: Any) -> None:
            return None

    for name in _METHODS:
        setattr(_Client, name, _hang)
    monkeypatch.setattr(w, "ElectrumXClient", _Client)
    args = w._parse_args(
        [
            "--records-dir",
            str(tmp_path),
            "--rxd-electrumx-url",
            "wss://electrum.alpha.example",
            "--accept-single-source",
            "--arm-claim",
        ]
    )
    async with contextlib.AsyncExitStack() as stack:
        clients: list[Any] = []
        await w._build_rxd_source(args, stack, clients)
        with pytest.raises(TransportError) as failed:
            await asyncio.wait_for(getattr(clients[0], method)(b"\x00"), 2)
    assert type(failed.value) is TransportError


async def test_the_verbose_reply_keeps_its_fields_when_the_txid_is_rewritten(monkeypatch) -> None:
    txid = "ab" * 32
    reply = {"txid": txid.upper(), "confirmations": 3, "blockhash": "CD" * 32, "vout": [{"n": 0}]}

    async def call(method: str, params: list[Any]) -> Any:
        return dict(reply)

    client = ElectrumXClient(["wss://electrum.alpha.example"])
    monkeypatch.setattr(client, "_call", call)
    assert await client.get_transaction_verbose(txid) == {**reply, "txid": txid}


async def test_a_broadcast_echo_in_upper_case_is_the_same_txid(monkeypatch) -> None:
    raw = b"\x01" * 100
    local = str(verified_broadcast_txid(raw, verified_broadcast_txid.__globals__["hash256"](raw)[::-1].hex()))
    assert str(verified_broadcast_txid(raw, local.upper())) == local

    async def call(method: str, params: list[Any]) -> Any:
        return local.upper()

    client = ElectrumXClient(["wss://electrum.alpha.example"])
    monkeypatch.setattr(client, "_call", call)
    assert str(await client.broadcast(raw)) == local


# --------------------------------------------------------------------------- a reply that ends the reader

_REPLIES = {
    "nested": lambda i: f'{{"id":{i},"result":{"[" * 200_000}{"]" * 200_000}}}',
    "long number": lambda i: f'{{"id":{i},"result":{"7" * 10_000}}}',
    "unhashable error code": lambda i: f'{{"id":{i},"error":{{"code":[],"message":"MARKER"}}}}',
}


@pytest.mark.parametrize("reply", _REPLIES)
async def test_a_reply_that_cannot_be_handled_fails_the_call_and_leaves_no_socket_open(caplog, reply) -> None:
    caplog.set_level(logging.DEBUG, logger="pyrxd")
    opened: set[Any] = set()

    async def handle(connection: Any) -> None:
        opened.add(connection)
        try:
            async for message in connection:
                await connection.send(_REPLIES[reply](json.loads(message)["id"]))
        except websockets.ConnectionClosed:
            pass
        finally:
            opened.discard(connection)

    async def settled(count: int) -> bool:
        for _ in range(100):
            if len(opened) <= count:
                return True
            await asyncio.sleep(0.02)
        return False

    async with websockets.serve(handle, "127.0.0.1", 0) as server:
        url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        client = ElectrumXClient([url], allow_insecure=True, timeout=5)
        loop = asyncio.get_running_loop()
        for _ in range(20):
            started = loop.time()
            with pytest.raises(NetworkError) as failed:
                await client.get_tip_height()
            said = "could not be handled" if reply == "unhashable error code" else "to parse"
            assert said in str(failed.value) and loop.time() - started < 2, failed.value
        assert await settled(1), len(opened)
        await client.close()
        assert await settled(0), len(opened)
    ours = " ".join(r.getMessage() for r in caplog.records if r.name.startswith("pyrxd"))
    assert "MARKER" not in ours and "7777" not in ours and "[[[[" not in ours


# --------------------------------------------------------------------------- a second claim of one outpoint


@_AT
@pytest.mark.parametrize("lagging", [False, True], ids=["both-others-see-it", "one-other-not-yet"])
async def test_a_second_claim_one_esplora_names_does_not_stop_the_claim(tmp_path, monkeypatch, at, lagging) -> None:
    p = _Partial(tmp_path, monkeypatch)
    p.swap("swap-0")
    p.world.fund_fee_wallet()
    _slow_esplora(p, monkeypatch, at, 0, second=True)
    if lagging:  # one honest Esplora has not seen the real claim, so each claim is named once
        p.world.esplora_sources[(at + 1) % 3][0].hide_spender = True
    assert await w._amain(p.world.argv()) == 0
    _claimed(p, 1)
    assert "reconcile" not in p.world.said("swap-0").lower(), p.world.said("swap-0")


@_AT
async def test_a_claim_no_quorum_confirms_is_not_sent(tmp_path, monkeypatch, at) -> None:
    """The real claim is in the mempool only; one Esplora reports a second claim of its own as deep."""
    p = _Partial(tmp_path, monkeypatch)
    p.swap("swap-0")
    p.world.fund_fee_wallet()
    chain = p.world.chains[0]
    chain.reorg(20)
    _slow_esplora(p, monkeypatch, at, 0, second=False)

    async def deep(txid: str) -> int:
        return 10_000

    p.world.esplora_sources[at][0].confirmations = deep
    assert await w._amain(p.world.argv()) == 0
    assert not p.world.rxd.sent, p.world.said("swap-0")


@_AT
@pytest.mark.parametrize("known", [False, True], ids=["others-do-not-know-it", "others-hold-it-unmined"])
async def test_a_verified_second_claim_does_not_hide_a_mined_claim_with_two_inputs(
    tmp_path, monkeypatch, at, known
) -> None:
    """The mined claim has two inputs, so its signature is not checked. One Esplora names another claim
    signed by the maker, whose signature is."""
    p = _Partial(tmp_path, monkeypatch)
    _due_by_a_two_input_claim(p)
    _slow_esplora(p, monkeypatch, at, 0, second=True, known=known)
    assert await w._amain(p.world.argv()) == 0
    _claimed(p, 1)
    assert "reconcile" not in p.world.said("swap-0").lower(), p.world.said("swap-0")


async def test_a_mined_claim_with_two_inputs_is_claimed_with_every_esplora_honest(tmp_path, monkeypatch) -> None:
    p = _Partial(tmp_path, monkeypatch)
    _due_by_a_two_input_claim(p)
    assert await w._amain(p.world.argv()) == 0
    _claimed(p, 1)


def _due_by_a_two_input_claim(p: _Partial) -> None:
    p.world.swap("swap-0", claimed=False)
    p.world.fund_fee_wallet()
    (chain,) = p.world.chains
    raw = chain.two_input_claim_tx()
    assert spend_signature_verifies(raw, chain.locator) is None
    chain.submit(raw)
    chain.mine(20)


@_AT
@pytest.mark.parametrize("served", [False, True], ids=["name-only", "with-its-bytes"])
async def test_an_unrelated_mined_transaction_one_esplora_names_is_no_claim(tmp_path, monkeypatch, at, served) -> None:
    """Every Esplora reads the transaction 100 deep. The swap's own BTC is unspent."""
    p = _Partial(tmp_path, monkeypatch)
    p.world.swap("swap-0", claimed=False)
    p.world.fund_fee_wallet()
    other = FakeBtcChain()
    raw = other.claim_tx()
    txid = t.btc_txid_from_raw(raw)
    outspend = w.mempool_space_outspend

    async def names_it(session: Any, base_url: str, *args: Any, **kw: Any) -> Any:
        return (True, txid) if base_url == _ESPLORAS[at] else await outspend(session, base_url, *args, **kw)

    monkeypatch.setattr(w, "mempool_space_outspend", names_it)
    monkeypatch.setattr(adapters, "mempool_space_tx_hex", _returns(raw))
    asked: list[str] = []
    for i, sources in enumerate(p.world.esplora_sources):
        real = sources[0].confirmations

        async def confirmations(asked_txid: str, real: Any = real) -> int:
            asked.append(asked_txid)
            return 100 if asked_txid == txid else await real(asked_txid)

        sources[0].confirmations = confirmations
        if served and i == at:
            sources[0].forge_spender = raw
    assert await w._amain(p.world.argv()) == 0
    assert txid in asked  # its depth was read, and is not taken as a claim's
    assert not p.attempts and not p.world.rxd.sent
    said = p.world.said("swap-0")
    assert "finality un-assessable" in said and "reorg-safe" not in said, said


def _returns(value: Any) -> Any:
    async def call(*_a: Any, **_kw: Any) -> Any:
        return value

    return call


class _Depths:
    """A claim source that only knows depths, and what it was asked."""

    def __init__(self, depths: dict[str, int | Exception]) -> None:
        self.depths = depths
        self.asked: list[str] = []

    async def confirmations(self, txid: str) -> int:
        self.asked.append(txid)
        depth = self.depths[txid]
        if isinstance(depth, Exception):
            raise depth
        return depth


async def test_the_deepest_of_at_most_eight_claims_is_used() -> None:
    down = NetworkError("no quorum")
    depths: dict[str, Any] = {"a": 1, "b": down, "c": 0, "d": 2, "e": 2, "f": 2, "g": 2, "h": 9, "i": 50}
    observer = object.__new__(ChainObserver)
    observer._btc = source = _Depths(depths)
    assert await observer._deepest_btc_claim_depth(list("abcdefgh")) == 9
    assert await observer._deepest_btc_claim_depth(list("habc")) == 9
    source.asked.clear()
    assert await observer._deepest_btc_claim_depth(list(depths)) == 9
    assert source.asked == list("abcdefgh")
    with pytest.raises(NetworkError, match="no quorum"):
        await observer._deepest_btc_claim_depth(["b"])


def _seen(txid: str, path: SpendPath, *, verified: bool = True, claim_raw: bytes | None = None) -> BtcSpender:
    return BtcSpender(txid, path, b"raw", ("one",), 9, None, verified=verified, claim_raw=claim_raw)


async def _classified(*spenders: BtcSpender) -> tuple[bool, list[str]]:
    """What the observer takes as claims, and in which order, from a read that saw *spenders*."""
    chain = FakeBtcChain()

    class _Btc:
        async def spend_disposition(self, *_a: Any, **_kw: Any) -> BtcCounterDisposition:
            return BtcCounterDisposition(BtcDispositionKind.CLAIM_SEEN, "a read", spenders=spenders)

    observer = object.__new__(ChainObserver)
    observer._btc, observer._btc_burial_blocks = _Btc(), 6
    record = SimpleNamespace(terms=SimpleNamespace(hashlock=chain.hashlock))
    claimed, txids, _fields = await observer._classify_btc_spend(record, chain.locator, BtcClaimStatus(claimed=False))
    return claimed, txids


async def test_verified_claims_are_read_before_the_others() -> None:
    others = [_seen(f"other-{n}", SpendPath.CLAIM, verified=False) for n in range(8)]
    claimed, txids = await _classified(*others, _seen("verified", SpendPath.CLAIM))
    assert claimed and txids == ["verified", *(s.txid for s in others)]


async def test_the_depth_of_a_refund_served_with_a_claim_witness_is_not_a_claims() -> None:
    refund = _seen("refund", SpendPath.REFUND, claim_raw=b"with p")
    assert await _classified(refund) == (True, [])  # p is public, so it is still a claim seen
    assert await _classified(refund, _seen("claim", SpendPath.CLAIM, verified=False)) == (True, ["claim"])


# --------------------------------------------------------------------------- what the wrapped parts keep


def test_a_hook_that_raises_does_not_stop_the_allowances_starting_again(tmp_path, monkeypatch) -> None:
    p = _Partial(tmp_path, monkeypatch)
    p.swap("swap-0")
    p.world.fund_fee_wallet()
    started: list[int] = []
    monkeypatch.setattr(w.SourceAllowances, "new_tick", lambda self: started.append(1))

    def fails(*_a: Any) -> None:
        raise RuntimeError("a hook failed")

    monkeypatch.setattr(w, "warn_missing_contexts", fails)
    monkeypatch.setattr(w.FileAckInbox, "drain", fails)
    monkeypatch.setattr(w, "_require_acking_alerter", lambda alerter, _path: alerter)
    _ticks(monkeypatch, 3, before=lambda n: None)
    loop_hooks: list[str] = []
    real = w.run_loop

    async def run_loop(reconciler: Any, **kw: Any) -> int:
        hook = kw["on_tick_start"]

        def guarded() -> None:
            try:
                hook()
            except RuntimeError as exc:
                loop_hooks.append(str(exc))

        return await real(reconciler, **{**kw, "on_tick_start": guarded})

    monkeypatch.setattr(w, "run_loop", run_loop)
    assert _warp(w._amain(_argv(p, "--ack-inbox", str(tmp_path / "acks")))) == 0
    assert loop_hooks == ["a hook failed"] * 3 and len(started) == 3


async def test_a_wrapped_reader_keeps_the_quorum_and_the_dust_cap() -> None:
    class _Reader:
        def __init__(self, name: str, depth: int | None) -> None:
            self.source_key = source_key(f"https://{name}.example")
            self.depth = depth

        async def confirmations(self, txid: str) -> int:
            if self.depth is None:
                raise NetworkError("down")
            return self.depth

    readers = [_Reader("one", 7), _Reader("two", None), _Reader("three", None)]
    reader = MultiSourceBtcFundingReader(readers, quorum=2, dust_cap_sats=25_000).wrapped(lambda r: r)
    assert await reader.confirmations("ab" * 32, value_sats=25_000) == 7
    for value in (25_001, None):
        with pytest.raises(NetworkError, match="corroborated by only 1"):
            await reader.confirmations("ab" * 32, value_sats=value)
    readers[1].depth = 5
    assert await reader.confirmations("ab" * 32) == 5


async def test_closing_the_client_closes_the_socket_with_a_handshake() -> None:
    codes: list[int | None] = []

    async def handle(connection: Any) -> None:
        async for message in connection:
            await connection.send(json.dumps({"id": json.loads(message)["id"], "result": {"height": 5, "hex": ""}}))
        codes.append(connection.close_code)

    async with websockets.serve(handle, "127.0.0.1", 0) as server:
        client = ElectrumXClient([f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"], allow_insecure=True)
        await client.get_tip_height()
        await client.close()
        for _ in range(100):
            if codes:
                break
            await asyncio.sleep(0.02)
    assert codes == [1000]


# --------------------------------------------------------------------------- the fee cap with two live swaps


@_AT
@pytest.mark.parametrize(("inputs", "both"), [(3, False), (4, True)])
def test_the_fee_cap_counts_one_input_for_each_live_swap(tmp_path, monkeypatch, at, inputs, both) -> None:
    """One settled swap whose covenant one server still lists (two inputs), then two live swaps."""
    p = _Partial(tmp_path, monkeypatch)
    spent = p.swap()
    for _ in range(inputs):
        p.world.fund_fee_wallet()
    p.spend(spent)
    p.set_listing(at, "lists")
    p.ops[at].lies.add("refuse")

    def later(n: int) -> None:
        p.world.rxd.confs[spent] = 10 + n
        if n == 5:
            p.swap("swap-2")
            p.swap("swap-3")

    _ticks(monkeypatch, 8, before=later)
    assert _warp(w._amain(_argv(p))) == 0
    assert len(p.inputs_for(spent)) == 2, p.world.said()
    holders = [p.world.covenants[s].taker_holder_script for s in ("swap-2", "swap-3")]
    sent = {Transaction.from_hex(raw).outputs[0].locking_script.serialize() for raw in p.world.rxd.sent}
    assert all(h in sent for h in holders) is both, (p.world.said("swap-2"), p.world.said("swap-3"))


@_AT
@pytest.mark.parametrize("depth", [10, 134], ids=["far", "near-the-deadline"])
@pytest.mark.parametrize(("settled", "stale"), [(0, 0), (1, 1)])
@pytest.mark.parametrize("live", [1, 2, 3])
def test_the_fee_cap_rule_claims_every_live_swap_beside_one_bad_server(
    tmp_path, monkeypatch, live, settled, stale, depth, at
) -> None:
    """Three inputs for each live swap, two for each settled swap whose record is open, and each named
    output that is already spent. One server refuses every claim and keeps listing each covenant after
    it is spent. The swaps fall due one after another and each claim is mined in the next block."""
    claimed, used = _claims_beside_a_bad_server(
        tmp_path, monkeypatch, at, live=live, settled=settled, stale=stale, depth=depth, inputs=3 * live + 2 * settled
    )
    assert claimed == live, used
    # Not vacuous: as the broadcast client, the first server, the bad one costs a swap all three.
    assert max(used) >= (3 if at == 0 else 1) and sum(used) <= 3 * live + stale, used


def test_one_fee_input_for_each_live_swap_is_too_few_beside_one_bad_server(tmp_path, monkeypatch) -> None:
    claimed, used = _claims_beside_a_bad_server(
        tmp_path, monkeypatch, 0, live=2, settled=0, stale=0, depth=10, inputs=2
    )
    assert claimed == 1, used


def _claims_beside_a_bad_server(
    tmp_path: Any, monkeypatch, at: int, *, live: int, settled: int, stale: int, depth: int, inputs: int
) -> tuple[int, list[int]]:
    """How many live swaps are claimed, and the fee inputs each of them used."""
    p = _Partial(tmp_path, monkeypatch)
    p.ops[at].lies.add("refuse")
    due_at: dict[str, int] = {}
    funded: dict[str, str] = {}
    mined: set[str] = set()

    def due(swap_id: str, n: int) -> None:
        funded[swap_id] = p.swap(swap_id)
        due_at[swap_id] = n
        p.set_listing(at, "lists", swap_id)

    for n in range(settled):
        due(f"old-{n}", 0)
        p.spend(funded[f"old-{n}"], f"old-{n}")
    for _ in range(stale):
        p.world.rxd.spent.add((p.world.fund_fee_wallet(), 0))
    for _ in range(inputs):
        p.world.fund_fee_wallet()
    due("swap-0", 1)

    def claimed() -> set[str]:
        sent = {Transaction.from_hex(raw).outputs[0].locking_script.serialize() for raw in p.world.rxd.sent}
        return {s for s in due_at if p.world.covenants[s].taker_holder_script in sent and s.startswith("swap")}

    def block(n: int) -> None:
        for swap_id in claimed() - mined:
            p.spend(funded[swap_id], swap_id)
            mined.add(swap_id)
        if n % 8 == 1 and 1 < n < 8 * live:
            due(f"swap-{n // 8}", n)
        for swap_id, txid in funded.items():
            p.world.rxd.confs[txid] = min(depth + n - due_at[swap_id], 143)

    _ticks(monkeypatch, 8 * live, before=block)
    assert _warp(w._amain(_argv(p))) == 0
    assert len(due_at) == live + settled
    return len(claimed()), [len(p.inputs_for(txid)) for s, txid in funded.items() if s.startswith("swap")]
