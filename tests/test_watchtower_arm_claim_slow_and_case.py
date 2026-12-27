"""The armed tower when one server is slow, or spells txids in upper case.

Most tests go through ``_amain`` with the fakes of ``test_watchtower_arm_claim``. The real-socket
test goes through the tower's source wiring, and the case and marking checks below the tower call
the leg, the clients and the record directly.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from dataclasses import replace
from typing import Any

import pytest
import websockets

from pyrxd.gravity.radiant_leg import RadiantChainIO, UnlistedOutpoint
from pyrxd.gravity.swap_state import SwapRecord
from pyrxd.gravity.watch import adapters
from pyrxd.gravity.watch import run as w
from pyrxd.gravity.watch.claim_arming import TickBudgetWarning
from pyrxd.gravity.watch.claim_client import ClaimRxdClient
from pyrxd.network.electrumx import ElectrumXClient, UtxoRecord
from pyrxd.network.source_identity import source_key
from pyrxd.security.errors import NetworkError
from pyrxd.transaction.transaction import Transaction

from test_watchtower_arm_claim import (  # isort: skip
    _legacy,
    _sh,
    _ticks,
    _warp,
    _World,
)
from test_watchtower_arm_claim_partial_listing import (  # isort: skip
    _NEAR,
    _Partial,
    _run,
    _Server,
)

_AT = pytest.mark.parametrize("at", [0, 1, -1], ids=["first", "middle", "last"])


class _Upper(_Server):
    """A fake server that spells every txid it lists in upper case."""

    async def get_utxos(self, script_hash: bytes) -> Any:
        records = await super().get_utxos(script_hash)
        if self.op.url not in self.world.upper:
            return records
        return [replace(r, tx_hash=r.tx_hash.upper()) for r in records]


def _upper_world(tmp_path, monkeypatch, at: list[int]) -> _Partial:
    p = _Partial(tmp_path, monkeypatch)
    p.upper = {p.ops[i].url for i in at}

    def client(urls: list[str], **kw: Any) -> _Upper:
        (op,) = [o for o in p.ops if o.url == urls[0]]
        server = _Upper(op, kw.get("timeout", 30.0))
        server.world = p
        return server

    monkeypatch.setattr(w, "ElectrumXClient", client)
    return p


@_AT
async def test_a_server_that_answers_in_upper_case_does_not_stop_the_claim(tmp_path, monkeypatch, at) -> None:
    p = _upper_world(tmp_path, monkeypatch, [at])
    p.swap()
    p.world.fund_fee_wallet()
    assert await w._amain(p.world.argv()) == 0
    p.world.assert_one_claim()
    assert "not shown unspent" not in p.world.said()


@pytest.mark.parametrize("upper", [[0, 1], [1, 2], [0, 1, 2]])
def test_upper_case_listings_count_as_listing_the_covenant(tmp_path, monkeypatch, upper) -> None:
    p = _upper_world(tmp_path, monkeypatch, upper)
    p.swap()
    for _ in range(5):
        p.world.fund_fee_wallet()
    for op in p.ops:
        op.lies.add("refuse")
    seconds = _ticks(monkeypatch, 3)
    assert _warp(w._amain(p.world.argv(drop=("--once",)))) == 0
    assert len(seconds) == 3 and len(p.attempts) >= 3
    assert "not shown unspent" not in p.world.said(), p.world.said()


@pytest.mark.parametrize("listing", ["listed", "no listing"])
async def test_a_record_that_spells_its_outpoint_in_upper_case_is_claimed(tmp_path, monkeypatch, listing) -> None:
    p = _Partial(tmp_path, monkeypatch)
    txid = p.swap()
    p.world.fund_fee_wallet()
    path = p.world.dir / "swap-1.json"
    data = json.loads(path.read_text())
    data["radiant_covenant_outpoint"] = f"{txid.upper()}:0"
    path.write_text(json.dumps(data))
    if listing == "no listing":
        for i in range(3):
            p.set_listing(i, "fails")
    assert await w._amain(p.world.argv()) == 0
    p.world.assert_one_claim()


# --------------------------------------------------------------------------- one slow server


class _Slow(_Server):
    """A fake server, one of which takes 19.9 s over every call."""

    async def _wait(self) -> None:
        if self.op.url == self.world.slow:
            self.world.slow_calls += 1
            await asyncio.sleep(19.9)

    async def assert_chain(self, expected: str) -> str:
        await self._wait()
        return await super().assert_chain(expected)

    async def get_tip_height(self) -> int:
        await self._wait()
        return await super().get_tip_height()

    async def get_transaction_verbose(self, txid: Any) -> dict:
        await self._wait()
        return await super().get_transaction_verbose(txid)

    async def get_utxos(self, script_hash: bytes) -> Any:
        await self._wait()
        return await super().get_utxos(script_hash)

    async def get_transaction(self, txid: Any) -> bytes:
        await self._wait()
        return await super().get_transaction(txid)

    async def broadcast(self, raw: bytes) -> str:
        await self._wait()
        return await super().broadcast(raw)


def _slow_world(tmp_path, monkeypatch, at: int) -> _Partial:
    p = _Partial(tmp_path, monkeypatch)
    p.slow, p.slow_calls = p.ops[at].url, 0

    def client(urls: list[str], **kw: Any) -> _Slow:
        (op,) = [o for o in p.ops if o.url == urls[0]]
        server = _Slow(op, kw.get("timeout", 30.0))
        server.world = p
        return server

    monkeypatch.setattr(w, "ElectrumXClient", client)
    return p


@_AT
def test_one_server_taking_19_9_s_a_call_fits_the_default_budget(tmp_path, monkeypatch, at) -> None:
    p = _slow_world(tmp_path, monkeypatch, at)
    p.swap()
    p.world.fund_fee_wallet()
    for i in range(3):
        p.set_listing(i, "fails")
    seconds = _ticks(monkeypatch, 1)
    assert _warp(w._amain(p.world.argv(drop=("--once",)))) == 0
    assert p.slow_calls
    # A tick cut short by its budget records no duration.
    assert len(seconds) == 1, (seconds, p.world.said())
    p.world.assert_one_claim()


@contextlib.asynccontextmanager
async def _silent_server(delay: float):
    """A local websocket server that answers the handshake after *delay* and then says nothing."""
    received: list[str] = []

    async def handshake(connection: Any, request: Any) -> None:
        await asyncio.sleep(delay)

    async def handle(connection: Any) -> None:
        async for message in connection:
            received.append(message)

    async with websockets.serve(handle, "127.0.0.1", 0, process_request=handshake) as server:
        yield f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}", received


@pytest.mark.parametrize("armed", [True, False])
async def test_the_armed_bound_covers_connecting_on_a_real_socket(tmp_path, monkeypatch, armed) -> None:
    bound, delay = 1.0, 0.7
    monkeypatch.setattr(w, "CLAIM_CLIENT_TIMEOUT_S", bound)
    real = w.ElectrumXClient
    monkeypatch.setattr(w, "ElectrumXClient", lambda urls, **kw: real(urls, **{"timeout": bound, **kw}))
    async with _silent_server(delay) as (url, received), contextlib.AsyncExitStack() as stack:
        argv = ["--records-dir", str(tmp_path), "--rxd-electrumx-url", url, "--allow-insecure"]
        args = w._parse_args([*argv, "--accept-single-source", *(["--arm-claim"] if armed else [])])
        clients: list[Any] = []
        await w._build_rxd_source(args, stack, clients)
        (client,) = clients
        await client.close()  # so the next call connects again
        loop = asyncio.get_running_loop()
        # Twice: the call after a timed-out one works the same way.
        for n in (1, 2):
            started = loop.time()
            with pytest.raises(NetworkError, match="timed out"):
                await client.get_tip_height()
            took = loop.time() - started
            if armed:
                assert took < bound + 0.4, took
            else:
                assert n == 2 or took >= bound + delay - 0.1, took
        assert len(received) == 2

        # The task's own cancellation is not turned into a timeout.
        call = asyncio.ensure_future(client.get_tip_height())
        await asyncio.sleep(0.2)
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call


# --------------------------------------------------------------------------- a budget set to the runbook's advice


@pytest.mark.parametrize(("swaps", "ended"), [(1, 0), (2, 0), (1, 5)])
def test_a_budget_set_to_the_advice_is_not_cut_short_by_a_slow_server(
    tmp_path, monkeypatch, caplog, swaps, ended
) -> None:
    """The first server takes just under the per-call limit over every call and nothing lists the
    covenant. The budget is exactly the advised one: 68 s per swap plus 16 s per ended record."""
    p = _Partial(tmp_path, monkeypatch)
    make = w.ElectrumXClient
    names = ("assert_chain", "get_tip_height", "get_transaction_verbose", "get_utxos", "get_transaction", "broadcast")

    def client(urls: list[str], **kw: Any) -> Any:
        server = make(urls, **kw)
        if urls[0] == p.ops[0].url:
            for name in names:

                def slow(real: Any) -> Any:
                    async def call(*args: Any) -> Any:
                        await asyncio.sleep(9.999)
                        return await real(*args)

                    return call

                setattr(server, name, slow(getattr(server, name)))
        return server

    monkeypatch.setattr(w, "ElectrumXClient", client)
    ids = [f"swap-{n}" for n in range(swaps)]
    for swap_id in ids:
        p.swap(swap_id)
        for i in range(3):
            p.set_listing(i, "fails", swap_id)
    for _ in range(2 * swaps):
        p.world.fund_fee_wallet()
    for n in range(ended):
        _legacy(p.world, f"old-{n}")
    for op in p.ops:
        op.lies.add("refuse")
    budget = 68 * swaps + 16 * ended
    seconds = _ticks(monkeypatch, 4)
    argv = p.world.argv("--tick-timeout-s", str(budget), "--claim-fee-cap-photons", "100000000",
                        drop=("--once", "--claim-fee-cap-photons"))  # fmt: skip
    assert _warp(w._amain(argv)) == 0
    assert len(seconds) == 4, (seconds, budget)
    # Not vacuous: the slow server is what fills the tick.
    assert 0.7 * budget < max(seconds) <= 0.75 * budget + 1, (seconds, budget)
    # The tower asks for the same figure: one second less and it warns with it.
    caplog.clear()
    TickBudgetWarning(p.world.dir, budget - 1).check()
    assert f"is below the {budget} s" in caplog.text


# --------------------------------------------------------------------------- the fee cap for a settled swap


@pytest.mark.parametrize(("inputs", "claimed"), [(2, False), (3, True)])
@pytest.mark.parametrize("at", [0, 1, -1], ids=["first", "middle", "last"])
def test_the_fee_cap_needs_two_inputs_for_a_settled_swap(tmp_path, monkeypatch, at, inputs, claimed) -> None:
    p = _Partial(tmp_path, monkeypatch)
    spent = p.swap()
    for _ in range(inputs):
        p.world.fund_fee_wallet()
    p.spend(spent)
    p.set_listing(at, "lists")
    p.ops[at].lies.add("refuse")

    def later(n: int) -> None:
        if n == 5:
            p.swap("swap-2")

    _run(p, monkeypatch, ticks=8, txid=spent, depth=10, before=later)
    assert len(p.inputs_for(spent)) == 2
    second = p.world.covenants["swap-2"].taker_holder_script
    sent = [
        raw for raw in p.world.rxd.sent if Transaction.from_hex(raw).outputs[0].locking_script.serialize() == second
    ]
    assert bool(sent) is claimed, p.world.said("swap-2")


def test_a_swap_claimed_during_the_run_can_use_three_inputs(tmp_path, monkeypatch) -> None:
    """The first server keeps listing the covenant and refuses every claim, so only a second
    server's word says the real claim was taken and it is not marked as sent."""
    p = _Partial(tmp_path, monkeypatch)
    txid = p.swap()
    for _ in range(5):
        p.world.fund_fee_wallet()
    p.set_listing(0, "lists")
    p.ops[0].lies.add("refuse")

    def mined(n: int) -> None:
        if n == 2:
            p.spend(txid)

    _run(p, monkeypatch, ticks=7, txid=txid, depth=_NEAR, before=mined)
    assert len(p.inputs_for(txid)) == 3, p.world.said()


# --------------------------------------------------------------------------- how a covenant is judged unspent


def _refused_near(tmp_path, monkeypatch, listing: list[str], at: int) -> tuple[list[int], str]:
    """A live covenant, every send refused, the listings rotated so that ``listing[0]`` is *at*'s."""
    p = _Partial(tmp_path, monkeypatch)
    txid = p.swap()
    for _ in range(5):
        p.world.fund_fee_wallet()
    for i, how in enumerate(listing):
        if how:
            p.set_listing((at + i) % 3, how)
        p.ops[i].lies.add("refuse")
    return _run(p, monkeypatch, ticks=4, txid=txid, depth=_NEAR), p.world.said()


@_AT
def test_a_failed_server_is_not_counted_as_answering_without_the_covenant(tmp_path, monkeypatch, at) -> None:
    used, said = _refused_near(tmp_path, monkeypatch, ["dust", "fails", "fails"], at)
    assert used == [1, 2, 3, 4], (used, said)
    assert "a listing failed and 1 server(s) answer without it" in said


@_AT
def test_an_outpoint_listed_with_another_value_is_not_listed(tmp_path, monkeypatch, at) -> None:
    used, said = _refused_near(tmp_path, monkeypatch, ["", "wrong-value", "wrong-value"], at)
    assert used == [1, 2, 2, 2], (used, said)
    assert "listed by one server only while 2 other(s) answer without it" in said


@pytest.mark.parametrize("how", ["hides", "decoy"])
async def test_a_covenant_every_listing_answers_without_is_not_read_from_its_transaction(
    tmp_path, monkeypatch, how
) -> None:
    p = _Partial(tmp_path, monkeypatch)
    p.swap()
    p.world.fund_fee_wallet()
    for i in range(3):
        p.set_listing(i, how)
    assert await w._amain(p.world.argv()) == 0
    assert not p.attempts, p.world.said()
    assert p.world.said()


@_AT
async def test_the_page_says_so_when_only_the_build_saw_the_covenant_unlisted(tmp_path, monkeypatch, at) -> None:
    """The listing changes between the executor's read and the read the claim is built from."""
    p = _Partial(tmp_path, monkeypatch)
    p.swap()
    p.world.fund_fee_wallet()
    covenant = _sh(p.world.covenants["swap-1"].funded_spk)
    make = w.ElectrumXClient

    def client(urls: list[str], **kw: Any) -> Any:
        server = make(urls, **kw)
        real, asked = server.get_utxos, [0]

        async def get_utxos(script_hash: bytes) -> Any:
            records = await real(script_hash)
            if bytes(script_hash) != covenant:
                return records
            asked[0] += 1
            return [] if asked[0] > 1 and urls[0] != p.ops[at].url else records

        server.get_utxos = get_utxos
        return server

    monkeypatch.setattr(w, "ElectrumXClient", client)
    for op in p.ops:
        op.lies.add("refuse")
    assert await w._amain(p.world.argv()) == 0
    assert p.attempts
    assert "not shown unspent (listed by one server only while 2 other(s)" in p.world.said()


class _Lister:
    """A server with one fixed listing."""

    def __init__(self, name: str, records: list[UtxoRecord]) -> None:
        self.source_key = source_key(f"wss://electrum.{name}.example")
        self.records = records

    async def get_utxos(self, script_hash: bytes) -> list[UtxoRecord]:
        return list(self.records)

    async def broadcast(self, raw: bytes) -> str:
        raise NetworkError("not used")

    async def get_transaction_verbose(self, txid: str) -> dict:
        raise NetworkError("not used")


async def test_without_a_recorded_outpoint_nothing_is_marked_not_shown_unspent() -> None:
    record = UtxoRecord(tx_hash="ab" * 32, tx_pos=0, value=5_000, height=7)
    client = ClaimRxdClient([_Lister("alpha", [record]), _Lister("beta", []), _Lister("gamma", [])])
    io = RadiantChainIO(client)
    unpinned, _, _ = await io.find_covenant_utxo(b"\x51", expected_value=5_000)
    assert not isinstance(unpinned, UnlistedOutpoint)
    pinned, _, _ = await io.find_covenant_utxo(b"\x51", expected_value=5_000, pin_outpoint=f"{'ab' * 32}:0")
    assert isinstance(pinned, UnlistedOutpoint)


# --------------------------------------------------------------------------- upper case, below the tower


async def test_the_leg_compares_outpoints_without_regard_to_case() -> None:
    record = UtxoRecord(tx_hash="AB" * 32, tx_pos=0, value=5_000, height=7)
    io = RadiantChainIO(_Lister("alpha", [record]))
    for pin in (f"{'ab' * 32}:0", f"{'AB' * 32}:0"):
        outpoint, _, _ = await io.find_covenant_utxo(b"\x51", expected_value=5_000, pin_outpoint=pin)
        assert outpoint == f"{'ab' * 32}:0"
        assert await io.covenant_outpoint_unspent(b"\x51", pin)
    assert not await io.covenant_outpoint_unspent(b"\x51", f"{'ab' * 32}:1")


async def test_an_upper_case_entry_matches_the_pin_when_an_operator_failed() -> None:
    record = UtxoRecord(tx_hash="AB" * 32, tx_pos=0, value=5_000, height=7)

    class _Listing(list):
        failed, clients = 1, 2

        def listed_by(self, outpoint: str, value: int) -> int:
            return 1

        def answered_without(self, outpoint: str, value: int) -> int:
            return 0

    class _Failing(_Lister):
        async def get_utxos(self, script_hash: bytes) -> Any:
            return _Listing(self.records)

    io = RadiantChainIO(_Failing("alpha", [record]))
    outpoint, _, height = await io.find_covenant_utxo(b"\x51", expected_value=5_000, pin_outpoint=f"{'ab' * 32}:0")
    assert outpoint == f"{'ab' * 32}:0" and height == 7


async def test_the_merged_listing_spells_txids_in_lower_case() -> None:
    record = UtxoRecord(tx_hash="AB" * 32, tx_pos=0, value=5_000, height=7)
    merged = await ClaimRxdClient([_Lister("alpha", [record]), _Lister("beta", [])]).get_utxos(b"")
    assert [r.tx_hash for r in merged] == ["ab" * 32]


def test_a_record_keeps_its_outpoint_in_lower_case(tmp_path, monkeypatch) -> None:
    record = _World(tmp_path, monkeypatch).swap()
    data = record.to_dict()
    data["radiant_covenant_outpoint"] = data["radiant_covenant_outpoint"].upper()
    assert SwapRecord.from_dict(data).radiant_covenant_outpoint == record.radiant_covenant_outpoint


async def test_electrumx_client_returns_txids_in_lower_case(monkeypatch) -> None:
    txid = "ab" * 32
    replies = {
        "blockchain.scripthash.listunspent": [{"tx_hash": txid.upper(), "tx_pos": 0, "value": 1, "height": 1}],
        "blockchain.scripthash.get_history": [{"tx_hash": txid.upper(), "height": 1}],
        "blockchain.transaction.get": {"txid": txid.upper(), "confirmations": 3},
    }

    async def call(method: str, params: list[Any]) -> Any:
        return replies[method]

    client = ElectrumXClient(["wss://electrum.alpha.example"])
    monkeypatch.setattr(client, "_call", call)
    assert (await client.get_utxos(b"\x00" * 32))[0].tx_hash == txid
    assert (await client.get_history(b"\x00" * 32))[0]["tx_hash"] == txid
    assert (await client.get_transaction_verbose(txid))["txid"] == txid


async def test_an_esplora_spender_is_returned_in_lower_case() -> None:
    class _Response:
        async def __aenter__(self) -> _Response:
            return self

        async def __aexit__(self, *_a: Any) -> None:
            return None

        def raise_for_status(self) -> None:
            return None

        async def json(self) -> Any:
            return {"spent": True, "txid": "AB" * 32}

    class _Session:
        def get(self, url: str, **_kw: Any) -> _Response:
            return _Response()

    got = await adapters.mempool_space_outspend(_Session(), "https://esplora.example", "cd" * 32, 0)
    assert got == (True, "ab" * 32)
