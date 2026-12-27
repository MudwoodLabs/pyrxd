"""The armed tower when every server refuses the covenant's script listing.

Everything goes through ``_amain`` with the fakes of ``test_watchtower_arm_claim``. The claim leg
then reads the recorded covenant outpoint from its transaction, which needs the tip height from the
claim client.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from pyrxd.gravity.watch import run as w
from pyrxd.gravity.watch.claim_client import ClaimRxdClient
from pyrxd.network import electrumx
from pyrxd.network.source_identity import source_key
from pyrxd.security.errors import NetworkError
from pyrxd.security.types import BlockHeight
from pyrxd.transaction.transaction import Transaction

from test_watchtower_arm_claim import (  # isort: skip
    _TIP,
    _FakeElectrumX,
    _ticks,
    _warp,
    _World,
)

_REFUSALS = {
    "rpc-error": "ElectrumX server error: history too large",
    "oversized-reply": electrumx._OVERSIZED_RESPONSE,
}


class _Server(_FakeElectrumX):
    """The fake server, which can refuse covenant listings, lie about its tip, serve other bytes for a
    transaction and keep every send. It does not check what it serves against the txid."""

    world: _Unlisted

    async def get_utxos(self, script_hash: bytes) -> Any:
        if self.world.refusal is not None and bytes(script_hash) != self.op.chain.fee_script_hash:
            raise NetworkError(self.world.refusal)
        return await super().get_utxos(script_hash)

    async def get_tip_height(self) -> int:
        await self.op._enter(self.timeout)
        return self.world.tip_lies.get(self.op.url, self.world.tip)

    async def get_transaction(self, txid: Any) -> bytes:
        raw = await super().get_transaction(txid)
        if self.op.url not in self.world.wrong_bytes:
            if self.world.wrong_bytes:
                await asyncio.sleep(0.02)  # the server with other bytes answers first
            return raw
        tx = Transaction.from_hex(raw)
        tx.locktime += 1
        return tx.serialize()

    async def broadcast(self, raw: bytes) -> str:
        self.world.attempts.append(bytes(raw))
        return await super().broadcast(raw)


class _Unlisted:
    def __init__(self, world: _World, monkeypatch: pytest.MonkeyPatch) -> None:
        self.world = world
        self.refusal: str | None = _REFUSALS["oversized-reply"]
        self.tip = _TIP
        self.tip_lies: dict[str, int] = {}
        self.attempts: list[bytes] = []
        #: The URLs of the servers that answer ``get_transaction`` with another transaction.
        self.wrong_bytes: set[str] = set()

        def client(urls: list[str], **kw: Any) -> _Server:
            (op,) = [o for o in world.rxd.ops if o.url == urls[0]]
            server = _Server(op, kw.get("timeout", 30.0))
            server.world = self
            return server

        monkeypatch.setattr(w, "ElectrumXClient", client)

    def fee_inputs_used(self) -> set[str]:
        return {Transaction.from_hex(raw).inputs[1].source_txid for raw in self.attempts}


def _unlisted(tmp_path, monkeypatch, operators: int) -> _Unlisted:
    return _Unlisted(_World(tmp_path, monkeypatch, operators=operators), monkeypatch)


@pytest.mark.parametrize("operators", [2, 3])
@pytest.mark.parametrize("refusal", list(_REFUSALS))
async def test_a_claim_goes_out_when_every_server_refuses_the_listing(
    tmp_path, monkeypatch, refusal, operators
) -> None:
    u = _unlisted(tmp_path, monkeypatch, operators)
    u.refusal = _REFUSALS[refusal]
    u.world.swap()
    u.world.fund_fee_wallet()
    assert await w._amain(u.world.argv()) == 0
    u.world.assert_one_claim()


@pytest.mark.parametrize("operators", [2, 3])
@pytest.mark.parametrize("at", [0, 1])
@pytest.mark.parametrize("lie", [1, BlockHeight.MAX], ids=["far-too-low", "far-too-high"])
async def test_one_server_lying_about_the_tip_does_not_stop_the_claim(
    tmp_path, monkeypatch, lie, at, operators
) -> None:
    u = _unlisted(tmp_path, monkeypatch, operators)
    u.world.swap()
    u.world.fund_fee_wallet()
    u.tip_lies[u.world.rxd.ops[at].url] = lie
    assert await w._amain(u.world.argv()) == 0
    u.world.assert_one_claim()


@pytest.mark.parametrize("operators", [2, 3])
@pytest.mark.parametrize("at", [0, -1], ids=["first", "last"])
async def test_one_server_serving_wrong_bytes_does_not_stop_the_claim(tmp_path, monkeypatch, at, operators) -> None:
    u = _unlisted(tmp_path, monkeypatch, operators)
    u.world.swap()
    u.world.fund_fee_wallet()
    u.wrong_bytes.add(u.world.rxd.ops[at].url)
    assert await w._amain(u.world.argv()) == 0
    u.world.assert_one_claim()


def _refused_for(u: _Unlisted, monkeypatch, *, ticks: int, depth: int) -> list[int]:
    """Run *ticks* ticks, one block each, from covenant depth *depth*, with every send refused.
    Returns how many fee inputs had been used by the end of each tick."""
    record = u.world.swap()
    for _ in range(12):
        u.world.fund_fee_wallet()
    for op in u.world.rxd.ops:
        op.lies.add("refuse")
    txid = record.radiant_covenant_outpoint.split(":")[0]
    used: list[int] = []

    def new_block(n: int) -> None:
        if n > 1:
            used.append(len(u.fee_inputs_used()))
        u.tip = _TIP + n
        u.world.rxd.confs[txid] = depth + n

    _ticks(monkeypatch, ticks, new_block)
    argv = u.world.argv("--claim-fee-cap-photons", "100000000", drop=("--once", "--claim-fee-cap-photons"))
    assert _warp(w._amain(argv)) == 0
    used.append(len(u.fee_inputs_used()))
    return used


def test_the_unlisted_limit_applies_to_the_armed_claim_and_its_named_fee_outputs(tmp_path, monkeypatch) -> None:
    u = _unlisted(tmp_path, monkeypatch, 2)
    used = _refused_for(u, monkeypatch, ticks=6, depth=10)
    assert used == [1, 2, 2, 2, 2, 2], (used, u.world.said())
    named = {o.split(":")[0] for o in u.world.named}
    assert u.fee_inputs_used() <= named and len(named) == 12
    assert "not shown unspent" in u.world.said()


def test_a_listed_covenant_has_no_such_limit(tmp_path, monkeypatch) -> None:
    u = _unlisted(tmp_path, monkeypatch, 2)
    u.refusal = None
    used = _refused_for(u, monkeypatch, ticks=4, depth=10)
    assert used == [1, 2, 3, 4], (used, u.world.said())


#: A covenant depth from which six ticks, one block each, are near the claim deadline.
_NEAR = 134


@pytest.mark.parametrize("lie", [None, 1, BlockHeight.MAX], ids=["honest", "far-too-low", "far-too-high"])
def test_near_the_deadline_a_tip_lie_does_not_delay_a_new_claim(tmp_path, monkeypatch, lie) -> None:
    u = _unlisted(tmp_path, monkeypatch, 2)
    if lie is not None:
        u.tip_lies[u.world.rxd.ops[0].url] = lie
    used = _refused_for(u, monkeypatch, ticks=6, depth=_NEAR)
    assert used == [1, 2, 3, 4, 5, 6], (used, u.world.said())


# --------------------------------------------------------------------------- the claim client's tip


class _Tip:
    def __init__(self, name: str, answer: Any) -> None:
        self.source_key = source_key(f"wss://electrum.{name}.example")
        self.answer = answer

    async def get_tip_height(self) -> Any:
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def _tips(*answers: Any) -> ClaimRxdClient:
    return ClaimRxdClient([_Tip(n, a) for n, a in zip(("alpha", "beta", "gamma"), answers, strict=False)])


@pytest.mark.parametrize(
    "answers",
    [(5, 9, 7), (9, NetworkError("down"), 1), (-1, 9, "12"), (BlockHeight.MAX + 1, 9, 9)],
)
async def test_the_claim_client_takes_the_highest_readable_tip(answers) -> None:
    assert await _tips(*answers).get_tip_height() == 9


async def test_the_claim_client_raises_when_no_server_gives_a_tip() -> None:
    with pytest.raises(NetworkError, match="no operator gave a readable tip height"):
        await _tips(NetworkError("down"), -1).get_tip_height()
