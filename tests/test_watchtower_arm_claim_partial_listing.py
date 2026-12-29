"""The armed tower when the servers disagree about the covenant's listing.

Everything goes through ``_amain`` with the fakes of ``test_watchtower_arm_claim``. One server may
fail to list the covenant, list something else, or keep listing a spent one; the others may too
where a test says so.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from pyrxd.constants import GENESIS_BLOCK_HASHES, Network
from pyrxd.gravity.fee_policy import DEFAULT_RADIANT_DEADLINE_FEE_POLICY
from pyrxd.gravity.watch import run as w
from pyrxd.gravity.watch.claim_executor import UNLISTED_UNTAKEN_LIMIT
from pyrxd.network import electrumx
from pyrxd.network.electrumx import UtxoRecord
from pyrxd.security.errors import NetworkError, ValidationError
from pyrxd.transaction.transaction import Transaction

from test_watchtower_arm_claim import (  # isort: skip
    _FakeElectrumX,
    _sh,
    _ticks,
    _warp,
    _World,
)

_DUST = 546

#: A covenant depth from which a few ticks, one block each, are near the claim deadline.
_NEAR = 134


class _Server(_FakeElectrumX):
    """The fake server, whose answer for one covenant's listing can be chosen per server."""

    world: _Partial

    async def get_utxos(self, script_hash: bytes) -> Any:
        real = await super().get_utxos(script_hash)
        how = self.world.listing.get((self.op.url, bytes(script_hash)))
        if how is None:
            return real
        if how == "fails":
            raise NetworkError(electrumx._OVERSIZED_RESPONSE)
        if how == "hides":
            return []
        record = self.world.recorded[bytes(script_hash)]
        if how == "lists":  # also once it is spent
            return [record]
        txid, value = {
            "decoy": ("aa" * 32, int(record.value)),
            "dust": ("bb" * 32, _DUST),
            "wrong-value": (str(record.tx_hash), int(record.value) + 1),
        }[how]
        return [UtxoRecord(tx_hash=txid, tx_pos=0, value=value, height=record.height)]

    async def broadcast(self, raw: bytes) -> str:
        self.world.attempts.append(bytes(raw))
        return await super().broadcast(raw)


class _Partial:
    def __init__(self, tmp_path, monkeypatch: pytest.MonkeyPatch, operators: int = 3) -> None:
        self.world = _World(tmp_path, monkeypatch, operators=operators)
        self.ops = self.world.rxd.ops
        self.listing: dict[tuple[str, bytes], str] = {}
        self.recorded: dict[bytes, UtxoRecord] = {}
        self.attempts: list[bytes] = []

        def client(urls: list[str], **kw: Any) -> _Server:
            (op,) = [o for o in self.ops if o.url == urls[0]]
            server = _Server(op, kw.get("timeout", 30.0))
            server.world = self
            return server

        monkeypatch.setattr(w, "ElectrumXClient", client)

    def swap(self, swap_id: str = "swap-1") -> str:
        """A due swap. Returns its covenant's funding txid."""
        record = self.world.swap(swap_id)
        sh = _sh(self.world.covenants[swap_id].funded_spk)
        (self.recorded[sh],) = self.world.rxd.utxos[sh]
        return record.radiant_covenant_outpoint.split(":")[0]

    def set_listing(self, op: int, how: str, swap_id: str = "swap-1") -> None:
        self.listing[(self.ops[op].url, _sh(self.world.covenants[swap_id].funded_spk))] = how

    def spend(self, txid: str, swap_id: str = "swap-1") -> None:
        """The covenant is spent: it leaves the honest listings and a spend of it is refused."""
        self.world.rxd.utxos.pop(_sh(self.world.covenants[swap_id].funded_spk))
        self.world.rxd.spent.add((txid, 0))
        for op in self.ops:
            op.checks_inputs = True

    def inputs_for(self, txid: str) -> set[str]:
        """The fee inputs of every claim sent for the covenant funded by *txid*."""
        claims = (Transaction.from_hex(raw) for raw in self.attempts)
        return {tx.inputs[1].source_txid for tx in claims if tx.inputs[0].source_txid == txid}


def _others(operators: list[Any], at: int) -> list[int]:
    return [i for i in range(len(operators)) if i != at % len(operators)]


def _run(p: _Partial, monkeypatch, *, ticks: int, txid: str, depth: int, before: Any = None) -> list[int]:
    """Run *ticks* ticks, the covenant *txid* one block deeper each tick from *depth*. Returns how
    many fee inputs had been used for it by the end of each tick."""
    used: list[int] = []

    def new_block(n: int) -> None:
        if n > 1:
            used.append(len(p.inputs_for(txid)))
        p.world.rxd.confs[txid] = depth + n
        if before is not None:
            before(n)

    _ticks(monkeypatch, ticks, new_block)
    argv = p.world.argv("--claim-fee-cap-photons", "100000000", drop=("--once", "--claim-fee-cap-photons"))
    assert _warp(w._amain(argv)) == 0
    used.append(len(p.inputs_for(txid)))
    return used


# --------------------------------------------------------------------------- two cannot list, one misleads


@pytest.mark.parametrize("how", ["decoy", "dust", "wrong-value"])
@pytest.mark.parametrize("at", [0, -1], ids=["first", "last"])
async def test_a_list_without_the_covenant_beside_failures_does_not_stop_the_claim(
    tmp_path, monkeypatch, at, how
) -> None:
    p = _Partial(tmp_path, monkeypatch)
    p.swap()
    p.world.fund_fee_wallet()
    p.set_listing(at, how)
    for i in _others(p.ops, at):
        p.set_listing(i, "fails")
    assert await w._amain(p.world.argv()) == 0
    p.world.assert_one_claim()


# --------------------------------------------------------------------------- a spent covenant still listed


@pytest.mark.parametrize("depth", [10, _NEAR], ids=["far", "near"])
@pytest.mark.parametrize("at", [0, -1], ids=["first", "last"])
def test_a_spent_covenant_one_server_still_lists_leaves_the_pool_for_the_next_swap(
    tmp_path, monkeypatch, at, depth
) -> None:
    p = _Partial(tmp_path, monkeypatch)
    spent = p.swap()
    for _ in range(5):
        p.world.fund_fee_wallet()
    p.spend(spent)
    p.set_listing(at, "lists")
    p.ops[at].lies.add("refuse")

    def later(n: int) -> None:
        if n == 7:
            p.swap("swap-2")

    used = _run(p, monkeypatch, ticks=9, txid=spent, depth=depth, before=later)
    assert used[-1] == 2 and max(used) == 2, (used, p.world.said())
    p.world.assert_one_claim("swap-2")
    assert "listed by one server only while 2 other(s) answer without it" in p.world.said()
    # The bytes already built are still re-sent on every tick.
    assert len([r for r in p.attempts if Transaction.from_hex(r).inputs[0].source_txid == spent]) >= 9


@pytest.mark.parametrize("at", [0, -1], ids=["first", "last"])
def test_a_spent_covenant_two_servers_answer_without_gets_no_new_input_near_the_deadline(
    tmp_path, monkeypatch, at
) -> None:
    """The third server cannot list it, so the outpoint is read from its transaction."""
    p = _Partial(tmp_path, monkeypatch)
    spent = p.swap()
    for _ in range(5):
        p.world.fund_fee_wallet()
    p.spend(spent)
    p.set_listing(at, "fails")
    p.ops[at].lies.add("refuse")
    used = _run(p, monkeypatch, ticks=6, txid=spent, depth=_NEAR)
    assert used == [1, 2, 2, 2, 2, 2], (used, p.world.said())
    assert "a listing failed and 2 server(s) answer without it" in p.world.said()


def _settled_and_later(p: _Partial) -> str:
    """``swap-1``: its claim was mined before this run and its record is still open. ``swap-2``: live,
    with no BTC claim yet. Returns ``swap-1``'s funding txid."""
    settled = p.swap("swap-1")
    p.world.swap("swap-2", claimed=False)
    p.spend(settled, "swap-1")
    for i in range(3):
        p.set_listing(i, "fails", "swap-1")
    return settled


def test_a_settled_swap_no_server_can_list_takes_two_inputs_and_one_a_block_near_its_deadline(
    tmp_path, monkeypatch
) -> None:
    """The tower cannot tell the covenant is spent. It builds UNLISTED_UNTAKEN_LIMIT claims, then one for
    each new block while the claim window reads SAFE but will not ``urgency_horizon_blocks`` ahead (see
    ``ClaimExecutor._near_deadline``), so for that many blocks, and none once it stops reading SAFE.
    The fee wallet holds that many outputs and three for the live swap, which is then claimed."""
    horizon = DEFAULT_RADIANT_DEADLINE_FEE_POLICY.urgency_horizon_blocks
    settled_inputs = UNLISTED_UNTAKEN_LIMIT + horizon
    assert (UNLISTED_UNTAKEN_LIMIT, horizon) == (2, 6)
    p = _Partial(tmp_path, monkeypatch)
    settled = _settled_and_later(p)
    for _ in range(settled_inputs + 3):
        p.world.fund_fee_wallet()

    def later(n: int) -> None:
        if n == 43:  # after the last tick that takes an input for swap-1, which is tick 41
            chain = p.world.chains[1]
            chain.submit(chain.claim_tx())
            chain.mine(20)

    used = _run(p, monkeypatch, ticks=48, txid=settled, depth=100, before=later)
    assert used[-1] == settled_inputs == 8, (used, p.world.said())
    # One block a tick: two at once, then nothing until the deadline is near, then one a tick.
    first = used.index(UNLISTED_UNTAKEN_LIMIT + 1)
    assert used[:first] == [1] + [2] * (first - 1), used
    assert used[first : first + horizon] == list(range(3, settled_inputs + 1)), used
    assert first + horizon == 41 and used[41:] == [settled_inputs] * 7, (first, used)
    p.world.assert_one_claim("swap-2")


@pytest.mark.parametrize("how", ["completed", "moved", "secret_revealed"])
def test_a_settled_swaps_record_takes_no_fee_input_once_it_is_not_open(tmp_path, monkeypatch, how) -> None:
    """The tower reads ``<swap_id>.json`` in the records directory unless its state is terminal. So
    ``completed``, or the file moved away, stops it; ``secret_revealed`` is still an open state."""
    p = _Partial(tmp_path, monkeypatch)
    settled = _settled_and_later(p)
    for _ in range(5):
        p.world.fund_fee_wallet()
    record = p.world.dir / "swap-1.json"
    if how == "moved":
        record.rename(tmp_path / "swap-1.json")
    else:
        record.write_text(json.dumps({**json.loads(record.read_text()), "state": how}))
    used = _run(p, monkeypatch, ticks=4, txid=settled, depth=_NEAR)
    if how == "secret_revealed":
        assert used[-1] > 0, (used, p.world.said())
    else:
        assert used == [0, 0, 0, 0] and not p.world.said(), (used, p.world.said())


# --------------------------------------------------------------------------- honest paths


@pytest.mark.parametrize("operators", [2, 3])
@pytest.mark.parametrize("at", [0, -1], ids=["first", "last"])
async def test_a_live_covenant_one_server_hides_is_claimed(tmp_path, monkeypatch, at, operators) -> None:
    p = _Partial(tmp_path, monkeypatch, operators)
    p.swap()
    p.world.fund_fee_wallet()
    p.set_listing(at, "hides")
    assert await w._amain(p.world.argv()) == 0
    p.world.assert_one_claim()


@pytest.mark.parametrize("at", [0, -1], ids=["first", "last"])
async def test_with_two_servers_one_that_hides_and_refuses_does_not_stop_the_claim(tmp_path, monkeypatch, at) -> None:
    p = _Partial(tmp_path, monkeypatch, 2)
    p.swap()
    p.world.fund_fee_wallet()
    p.set_listing(at, "hides")
    p.ops[at].lies.add("refuse")
    assert await w._amain(p.world.argv()) == 0
    p.world.assert_one_claim()


def _refused(tmp_path, monkeypatch, listing: list[str], depth: int) -> tuple[list[int], str]:
    """A live covenant listed as *listing* says per server, with every send refused."""
    p = _Partial(tmp_path, monkeypatch)
    txid = p.swap()
    for _ in range(5):
        p.world.fund_fee_wallet()
    for i, how in enumerate(listing):
        if how:
            p.set_listing(i, how)
        p.ops[i].lies.add("refuse")
    return _run(p, monkeypatch, ticks=4, txid=txid, depth=depth), p.world.said()


@pytest.mark.parametrize("depth", [10, _NEAR], ids=["far", "near"])
@pytest.mark.parametrize("hider", [0, 2], ids=["first", "last"])
def test_a_covenant_two_servers_list_gets_a_new_fee_input_each_tick(tmp_path, monkeypatch, hider, depth) -> None:
    listing = ["", "", ""]
    listing[hider] = "hides"
    used, said = _refused(tmp_path, monkeypatch, listing, depth)
    assert used == [1, 2, 3, 4], (used, said)
    assert "not shown unspent" not in said


@pytest.mark.parametrize(
    ("listing", "why"),
    [
        (["", "fails", "fails"], "one server lists it and 2 could not list"),
        (["", "hides", "fails"], "listed by one server only while 1 other(s) answer without it"),
    ],
)
@pytest.mark.parametrize(("depth", "expected"), [(10, [1, 2, 2, 2]), (_NEAR, [1, 2, 3, 4])], ids=["far", "near"])
def test_a_covenant_one_server_lists_is_limited_only_away_from_the_deadline(
    tmp_path, monkeypatch, listing, why, depth, expected
) -> None:
    used, said = _refused(tmp_path, monkeypatch, listing, depth)
    assert used == expected, (used, said)
    assert f"not shown unspent ({why})" in said


# --------------------------------------------------------------------------- the default tick budget


def test_the_default_budget_covers_an_unlisted_claim_with_the_first_server_hanging(tmp_path, monkeypatch) -> None:
    p = _Partial(tmp_path, monkeypatch)
    p.swap()
    p.world.fund_fee_wallet()
    for i in range(3):
        p.set_listing(i, "fails")
    p.ops[0].lies.add("hang")
    seconds = _ticks(monkeypatch, 1)
    assert _warp(w._amain(p.world.argv(drop=("--once",)))) == 0
    p.world.assert_one_claim()
    # A tick cut short by its budget records no duration.
    assert len(seconds) == 1 and 120 <= seconds[0] < 170, seconds


@pytest.mark.parametrize(("armed", "extra", "budget"), [(True, (), 300), (False, (), 120), (True, ("200",), 200)])
async def test_the_tick_budget_given_to_the_loop(tmp_path, monkeypatch, armed, extra, budget) -> None:
    p = _Partial(tmp_path, monkeypatch)
    given: list[float] = []

    async def run_loop(reconciler: Any, **kw: Any) -> int:
        given.append(kw["tick_timeout_s"])
        return 0

    monkeypatch.setattr(w, "run_loop", run_loop)
    argv = p.world.argv(*(("--tick-timeout-s", *extra) if extra else ()))
    if not armed:
        argv = p.world.argv(
            drop=(
                "--arm-claim",
                "--acknowledge-unaudited-swap-stack",
                "--claim-max-photons",
                "--claim-fee-wif-file",
                "--claim-fee-outpoint",
                "--claim-fee-cap-photons",
            )
        )
    assert await w._amain(argv) == 0
    assert given == [budget]


# --------------------------------------------------------------------------- the fee wallet's network


async def test_a_mainnet_tower_refuses_a_testnet_fee_key(tmp_path, monkeypatch) -> None:
    p = _Partial(tmp_path, monkeypatch)
    wif = p.world.fee_key.wif(network=Network.TESTNET)
    p.world.wif_file.write_text(wif)
    with pytest.raises(ValidationError, match="testnet WIF") as refused:
        await w._amain(p.world.argv())
    assert wif not in str(refused.value)
    assert not p.world.rxd.opened


@pytest.mark.parametrize("key_network", [Network.MAINNET, Network.TESTNET])
@pytest.mark.parametrize("network", ["testnet", "regtest"])
async def test_a_test_chain_tower_takes_either_fee_key(tmp_path, monkeypatch, network, key_network) -> None:
    p = _Partial(tmp_path, monkeypatch)
    for op in p.ops:
        # Regtest has no genesis constant here: any chain that is not mainnet will do.
        op.genesis = GENESIS_BLOCK_HASHES.get(network, "00" * 32)
    p.swap()
    p.world.fund_fee_wallet()
    p.world.wif_file.write_text(p.world.fee_key.wif(network=key_network))
    assert await w._amain(p.world.argv("--rxd-network", network)) == 0
    p.world.assert_one_claim()
