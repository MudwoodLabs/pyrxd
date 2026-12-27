"""How the two-host scripts read the maker's covenant, run over a REAL ``RadiantCovenantLeg``.

Only the Radiant client under the leg is a fake, so a method the scripts call and the leg does not
have fails here. The counter leg, the BTC node and the ETH RPC are the recording fakes of
``tests/test_two_host_recovery_phases.py``. Nothing connects to a server.
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import inspect
import json
from pathlib import Path
from typing import Any

import pytest

from pyrxd.gravity.radiant_leg import RadiantChainIO, RadiantCovenantLeg
from pyrxd.gravity.swap_state import SwapState
from pyrxd.hash import hash256
from pyrxd.security.errors import NetworkError
from pyrxd.transaction.transaction import Transaction
from tests import test_two_host_recovery_phases as two_host
from tests.test_covenant_lookup_large_listing import _funding
from tests.test_radiant_leg import _MAKER_PKH, _TAKER_PKH, FakeFeeSource

_HEIGHT = 1_000
_NOT_UNSPENT = "NOT shown to be unspent"
_SCRIPTS = ["eth_swap_two_host", "btc_swap_two_host"]


class _Client:
    """One funded covenant. ``listing_failures`` listings raise before it answers."""

    def __init__(self, spk: bytes, value: int, *, listing_failures: int = 0) -> None:
        self.txid, self.raw = _funding(spk, value)
        self.value = value
        self.listing_failures = listing_failures
        self.listings = 0
        self.listed_vout = 0
        self.broadcasts: list[bytes] = []

    async def get_utxos(self, script_hash: bytes) -> list[Any]:
        self.listings += 1
        if self.listings <= self.listing_failures:
            raise NetworkError("ElectrumX response exceeds maximum allowed size")
        return [argparse.Namespace(tx_hash=self.txid, tx_pos=self.listed_vout, value=self.value, height=_HEIGHT)]

    async def get_transaction(self, txid: str) -> bytes:
        if txid != self.txid:
            raise NetworkError("No such mempool or blockchain transaction")
        return self.raw

    async def get_tip_height(self) -> int:
        return _HEIGHT + 200

    async def get_transaction_verbose(self, txid: str) -> dict:
        return {"txid": str(txid), "confirmations": 201}

    async def broadcast(self, raw: bytes) -> str:
        self.broadcasts.append(bytes(raw))
        raise AssertionError("a taker's recovery phase sends no Radiant transaction")


def _real_leg(client: Any, *, fee_source: Any = None) -> RadiantCovenantLeg:
    return RadiantCovenantLeg(
        network="bcrt",
        taker_pkh=_TAKER_PKH,
        maker_pkh=_MAKER_PKH,
        chain_io=RadiantChainIO(client),
        fee_source=fee_source or two_host._FeeSource(),
    )


def _taker(name: str, tmp_path: Path, monkeypatch, *, listing_fails: bool, phase: str = "refund"):
    """A taker's recovery scenario whose script builds a real covenant leg over ``_Client``."""
    eth = name == "eth_swap_two_host"
    scenario = two_host._eth_scenario if eth else two_host._btc_scenario
    mod = two_host._load(name)
    args, terms, io_dir = scenario(mod, tmp_path, role="taker", with_funding=True)
    args.phase = phase
    spk = bytes.fromhex(json.loads((io_dir / "envelope.json").read_text())["covenant_spk_hex"])
    client = _Client(spk, terms.radiant_amount, listing_failures=10**6 if listing_fails else 0)
    built = (two_host._wire_eth if eth else two_host._wire_btc)(mod, monkeypatch)
    monkeypatch.setattr(
        mod, "_radiant_leg", lambda args, *, taker_pkh, maker_pkh, fee_source: _real_leg(client, fee_source=fee_source)
    )

    async def seed(state: SwapState = SwapState.BOTH_LOCKED) -> None:
        record = two_host._seeded_record(terms, io_dir, eth=eth, state=state, pending=False)
        await two_host._seed(args, dataclasses.replace(record, radiant_covenant_outpoint=f"{client.txid}:0"))

    async def run() -> None:
        await mod._DISPATCH[("taker", phase)](args)

    def sent() -> int:
        return len(built["counter"].refund_calls) if "counter" in built else 0

    return args, client, seed, run, sent


@pytest.mark.parametrize("name", _SCRIPTS)
class TestTakerRefundOverARealLeg:
    async def test_the_listing_answers(self, name, tmp_path, monkeypatch, capsys) -> None:
        _args, client, _seed, run, sent = _taker(name, tmp_path, monkeypatch, listing_fails=False)
        await run()
        out = capsys.readouterr().out
        assert f"funded at {client.txid}:0" in out and _NOT_UNSPENT not in out
        assert sent() == 1 and client.broadcasts == []

    async def test_the_listing_fails_and_the_record_holds_the_outpoint(
        self, name, tmp_path, monkeypatch, capsys
    ) -> None:
        _args, client, seed, run, sent = _taker(name, tmp_path, monkeypatch, listing_fails=True)
        await seed()
        await run()
        out = capsys.readouterr().out
        assert f"funded at {client.txid}:0" in out and _NOT_UNSPENT in out
        assert sent() == 1 and client.broadcasts == []

    async def test_the_listing_fails_and_the_option_gives_the_outpoint(
        self, name, tmp_path, monkeypatch, capsys
    ) -> None:
        args, client, _seed, run, sent = _taker(name, tmp_path, monkeypatch, listing_fails=True)
        args.covenant_outpoint = f"{client.txid.upper()}:0"
        await run()
        out = capsys.readouterr().out
        assert f"funded at {client.txid}:0" in out and _NOT_UNSPENT in out
        assert sent() == 1 and client.broadcasts == []

    async def test_the_listing_fails_and_no_outpoint_is_known(self, name, tmp_path, monkeypatch) -> None:
        args, client, _seed, run, sent = _taker(name, tmp_path, monkeypatch, listing_fails=True)
        with pytest.raises(SystemExit, match="cannot be verified"):
            await run()
        assert sent() == 0 and client.broadcasts == []
        assert not two_host._record_path(args).exists()

    async def test_a_recorded_outpoint_the_listing_does_not_show_ends_the_phase(
        self, name, tmp_path, monkeypatch
    ) -> None:
        _args, client, seed, run, sent = _taker(name, tmp_path, monkeypatch, listing_fails=False)
        await seed()
        client.listed_vout = 1  # the listing answers: the recorded output is spent, another pays the same
        with pytest.raises(SystemExit, match="cannot be verified"):
            await run()
        assert sent() == 0

    @pytest.mark.parametrize("value", ["nonsense", "ee" * 32 + ":0"], ids=["malformed", "wrong"])
    async def test_a_refused_option_ends_the_phase(self, name, value, tmp_path, monkeypatch) -> None:
        args, _client, seed, run, sent = _taker(name, tmp_path, monkeypatch, listing_fails=True)
        await seed()
        args.covenant_outpoint = value
        with pytest.raises(SystemExit, match="--covenant-outpoint"):
            await run()
        assert sent() == 0


@pytest.mark.parametrize("name", _SCRIPTS)
class TestTakerAbortNeverWaitsForTheCovenant:
    async def test_the_record_outpoint_is_disclosed(self, name, tmp_path, monkeypatch, capsys) -> None:
        _args, client, seed, run, sent = _taker(name, tmp_path, monkeypatch, listing_fails=True, phase="abort")
        await seed(SwapState.BTC_LOCKED)
        await run()
        out = capsys.readouterr().out
        assert f"funded at {client.txid}:0" in out and _NOT_UNSPENT in out
        assert sent() == 1 and client.broadcasts == []

    async def test_the_option_outpoint_is_disclosed(self, name, tmp_path, monkeypatch, capsys) -> None:
        args, client, _seed, run, sent = _taker(name, tmp_path, monkeypatch, listing_fails=True, phase="abort")
        args.covenant_outpoint = f"{client.txid}:0"
        await run()
        out = capsys.readouterr().out
        assert f"funded at {client.txid}:0" in out and _NOT_UNSPENT in out
        assert sent() == 1

    @pytest.mark.parametrize(
        ("value", "said"),
        [("nonsense", "is not TXID:VOUT"), ("ee" * 32 + ":0", "was not accepted"), ("", "could not be read")],
        ids=["malformed", "wrong", "nothing-known"],
    )
    async def test_the_refund_is_sent_without_it(self, name, value, said, tmp_path, monkeypatch, capsys) -> None:
        args, client, _seed, run, sent = _taker(name, tmp_path, monkeypatch, listing_fails=True, phase="abort")
        args.covenant_outpoint = value
        await run()
        assert said in capsys.readouterr().out
        assert sent() == 1 and client.broadcasts == []


class TestTheMakersWaitOverARealLeg:
    @staticmethod
    async def _wait(client: Any, spk: bytes, value: int) -> Any:
        shared = two_host._load("_dust_swap_shared")
        wait = shared.wait_for_covenant_via_leg(_real_leg(client), covenant_spk=spk, expected_photons=value, poll_s=0)
        return await asyncio.wait_for(wait, timeout=5)

    async def test_it_returns_when_the_covenant_is_funded(self) -> None:
        client = _Client(b"\x51", 1_000)
        assert await self._wait(client, b"\x51", 1_000) == (f"{client.txid}:0", 1_000)

    async def test_it_keeps_waiting_on_a_network_error(self, capsys) -> None:
        client = _Client(b"\x51", 1_000, listing_failures=2)
        assert await self._wait(client, b"\x51", 1_000) == (f"{client.txid}:0", 1_000)
        assert client.listings == 3
        assert capsys.readouterr().out.count("not yet:") == 2

    async def test_it_stops_on_a_missing_method(self, monkeypatch) -> None:
        monkeypatch.delattr(RadiantChainIO, "find_covenant_utxo")
        with pytest.raises(AttributeError, match="find_covenant_utxo"):
            await self._wait(_Client(b"\x51", 1_000), b"\x51", 1_000)

    async def test_it_stops_on_a_type_error(self, monkeypatch) -> None:
        async def _wrong_signature(self) -> None:
            raise AssertionError("not reached")

        monkeypatch.setattr(RadiantChainIO, "find_covenant_utxo", _wrong_signature)
        with pytest.raises(TypeError):
            await self._wait(_Client(b"\x51", 1_000), b"\x51", 1_000)


def _public_methods(cls: type) -> set[str]:
    return {n for n in dir(cls) if not n.startswith("_") and inspect.isroutine(getattr(cls, n))}


@pytest.mark.parametrize(
    ("fake", "real"),
    [(two_host._FakeRadiantLeg, RadiantCovenantLeg), (two_host._FakeChainIO, RadiantChainIO)],
    ids=["leg", "chain_io"],
)
def test_the_fake_has_no_method_the_real_class_lacks(fake: type, real: type) -> None:
    methods = _public_methods(fake)
    assert methods
    assert methods - _public_methods(real) == set()


class _MakerClient(_Client):
    """A ``_Client`` that takes a broadcast, or refuses it in transport."""

    transport_down = False

    async def broadcast(self, raw: bytes) -> str:
        self.broadcasts.append(bytes(raw))
        if self.transport_down:
            raise NetworkError("connection reset")
        return hash256(raw)[::-1].hex()


def _maker(name: str, tmp_path: Path, monkeypatch, *, listing_fails: bool, funded: bool = False):
    """The maker's ``--phase abort`` with a real covenant leg over ``_MakerClient``."""
    eth = name == "eth_swap_two_host"
    scenario = two_host._eth_scenario if eth else two_host._btc_scenario
    mod = two_host._load(name)
    args, terms, io_dir = scenario(mod, tmp_path, role="maker", with_funding=funded)
    args.phase = "abort"
    args.fee_txid, args.fee_vout, args.fee_value = "ab" * 32, 0, 10_000_000
    args.fee_spk_hex, args.fee_wif = "76a914" + "11" * 20 + "88ac", two_host._FEE_WIF
    spk = bytes.fromhex(json.loads((io_dir / "envelope.json").read_text())["covenant_spk_hex"])
    client = _MakerClient(spk, terms.radiant_amount, listing_failures=10**6 if listing_fails else 0)
    (two_host._wire_eth if eth else two_host._wire_btc)(mod, monkeypatch)
    monkeypatch.setattr(
        mod,
        "_radiant_leg",
        lambda args, *, taker_pkh, maker_pkh, fee_source: RadiantCovenantLeg(
            network="bcrt",
            taker_pkh=taker_pkh,
            maker_pkh=maker_pkh,
            chain_io=RadiantChainIO(client),
            fee_source=FakeFeeSource(),
        ),
    )

    async def seed(**changes: Any) -> None:
        """A maker's PARAMS_MISMATCH record, which needs ``funded``."""
        record = two_host._seeded_record(
            terms, io_dir, eth=eth, state=SwapState.PARAMS_MISMATCH, pending=False, maker=True
        )
        await two_host._seed(args, dataclasses.replace(record, **changes))

    async def run() -> None:
        await mod._DISPATCH[("maker", "abort")](args)

    return args, client, spk, seed, run


def _spent_outpoints(client: Any) -> list[str]:
    return [
        f"{i.source_txid}:{i.source_output_index}"
        for i in (Transaction.from_hex(raw).inputs[0] for raw in client.broadcasts)
    ]


@pytest.mark.parametrize("name", _SCRIPTS)
class TestTheMakersAbortOverARealLeg:
    async def test_the_listing_answers(self, name, tmp_path, monkeypatch) -> None:
        args, client, _spk, _seed, run = _maker(name, tmp_path, monkeypatch, listing_fails=False)
        await run()
        assert _spent_outpoints(client) == [f"{client.txid}:0"]
        assert two_host._read_back(args).asset_refund_txid is not None

    async def test_the_listing_fails_and_the_option_gives_the_outpoint(self, name, tmp_path, monkeypatch) -> None:
        args, client, spk, _seed, run = _maker(name, tmp_path, monkeypatch, listing_fails=True)
        args.covenant_outpoint = f"{client.txid.upper()}:0"
        await run()
        assert _spent_outpoints(client) == [f"{client.txid}:0"]
        record = two_host._read_back(args)
        assert record.radiant_covenant_outpoint == f"{client.txid}:0"
        assert record.radiant_covenant_spk_hex == spk.hex()
        assert record.asset_refund_txid is not None

    async def test_the_outpoint_is_recorded_before_the_refund_is_sent(self, name, tmp_path, monkeypatch) -> None:
        args, client, _spk, _seed, run = _maker(name, tmp_path, monkeypatch, listing_fails=True)
        args.covenant_outpoint = f"{client.txid}:0"
        client.transport_down = True
        with pytest.raises(NetworkError):
            await run()
        assert len(client.broadcasts) == 1
        assert two_host._read_back(args).radiant_covenant_outpoint == f"{client.txid}:0"

    async def test_the_listing_fails_without_the_option(self, name, tmp_path, monkeypatch) -> None:
        args, client, _spk, _seed, run = _maker(name, tmp_path, monkeypatch, listing_fails=True)
        with pytest.raises(NetworkError, match="--covenant-outpoint"):
            await run()
        assert client.broadcasts == []
        assert not two_host._record_path(args).exists()

    @pytest.mark.parametrize("value", ["nonsense", "ee" * 32 + ":0"], ids=["malformed", "wrong"])
    async def test_a_refused_option(self, name, value, tmp_path, monkeypatch) -> None:
        args, client, _spk, _seed, run = _maker(name, tmp_path, monkeypatch, listing_fails=False)
        args.covenant_outpoint = value
        with pytest.raises(SystemExit, match="--covenant-outpoint"):
            await run()
        assert client.broadcasts == []
        assert not two_host._record_path(args).exists()

    async def test_the_unverifiable_placeholder_is_replaced(self, name, tmp_path, monkeypatch) -> None:
        args, client, spk, seed, run = _maker(name, tmp_path, monkeypatch, listing_fails=True, funded=True)
        await seed(radiant_covenant_outpoint="<unverifiable>", radiant_covenant_spk_hex="51")
        args.covenant_outpoint = f"{client.txid}:0"
        await run()
        assert _spent_outpoints(client) == [f"{client.txid}:0"]
        record = two_host._read_back(args)
        assert record.radiant_covenant_outpoint == f"{client.txid}:0"
        assert record.radiant_covenant_spk_hex == spk.hex()

    async def test_an_option_that_differs_from_the_record_is_refused(self, name, tmp_path, monkeypatch) -> None:
        args, client, spk, seed, run = _maker(name, tmp_path, monkeypatch, listing_fails=True, funded=True)
        kept = "cc" * 32 + ":0"
        await seed(radiant_covenant_outpoint=kept, radiant_covenant_spk_hex=spk.hex())
        args.covenant_outpoint = f"{client.txid}:0"
        with pytest.raises(SystemExit, match="is not the outpoint"):
            await run()
        assert client.broadcasts == []
        assert two_host._read_back(args).radiant_covenant_outpoint == kept

    async def test_the_recorded_outpoint_given_again_is_not_read_again(self, name, tmp_path, monkeypatch) -> None:
        args, client, spk, seed, run = _maker(name, tmp_path, monkeypatch, listing_fails=False, funded=True)
        await seed(radiant_covenant_outpoint=f"{client.txid}:0", radiant_covenant_spk_hex=spk.hex())
        client.listed_vout = 1  # the listing no longer shows the recorded output, as after the refund
        args.covenant_outpoint = f"{client.txid}:0"
        with pytest.raises(NetworkError, match="what spent the covenant is unknown"):  # the coordinator's answer
            await run()
        assert client.broadcasts == []

    async def test_a_funded_taker_is_refused_before_the_option_is_read(self, name, tmp_path, monkeypatch) -> None:
        args, client, _spk, _seed, run = _maker(name, tmp_path, monkeypatch, listing_fails=False, funded=True)
        args.covenant_outpoint = f"{client.txid}:0"
        with pytest.raises(SystemExit, match="the taker DID fund"):
            await run()
        assert client.listings == 0 and client.broadcasts == []

    async def test_a_claim_on_record_is_refused_before_the_option_is_read(self, name, tmp_path, monkeypatch) -> None:
        args, client, _spk, seed, run = _maker(name, tmp_path, monkeypatch, listing_fails=False, funded=True)
        claim = ("0x" if name == "eth_swap_two_host" else "") + "dd" * 32
        await seed(radiant_covenant_outpoint="<unverifiable>", counter_claim_tx=claim)
        args.covenant_outpoint = f"{client.txid}:0"
        with pytest.raises(SystemExit, match="counter-leg claim"):
            await run()
        assert client.listings == 0 and client.broadcasts == []
