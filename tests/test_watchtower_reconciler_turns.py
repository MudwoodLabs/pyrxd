"""Which swap a tick reads first after a tick was cut short.

The first tests drive ``Reconciler.tick`` with a store and an observer that only take time. The grid
below them runs the armed tower through ``_amain`` on the simulated clock.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import logging
import os
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pyrxd.gravity.swap_coordinator import MarginPolicy
from pyrxd.gravity.watch import run as w
from pyrxd.gravity.watch.adapters import JsonDirRecordStore
from pyrxd.gravity.watch.reconciler import Reconciler
from pyrxd.transaction.transaction import Transaction

from test_watchtower_arm_claim import _legacy, _ticks, _warp, _World  # isort: skip
from test_watchtower_arm_claim_one_slow_source import _argv, _slow_electrumx, _slow_esplora  # isort: skip
from test_watchtower_arm_claim_partial_listing import _Partial  # isort: skip

BUDGET = 100.0


class _Store:
    """A store of live ids and ended ids; its ``legacy`` is all of them, from the one it was told."""

    def __init__(self, live: list[str], ended: list[str] | None = None) -> None:
        self.live = live
        self.ended = ended or []
        self.start = 0

    async def list_active(self) -> list[tuple[str, Any]]:
        return [(s, None) for s in self.live]

    @property
    def legacy(self) -> list[tuple[str, Any]]:
        return [(s, None) for s in self.ended[self.start :] + self.ended[: self.start]]

    def legacy_from(self, swap_id: str) -> None:
        self.start = self.ended.index(swap_id)


class _Tower:
    """Each read takes ``takes[swap_id]`` seconds and then fails, so every swap read pages."""

    def __init__(self, store: Any, takes: dict[str, float]) -> None:
        self.takes = takes
        self.started: list[str] = []
        self.done: list[str] = []
        self.reconciler = Reconciler(
            store=store, observer=self, alerter=self, policy=MarginPolicy.estimated(), safety_window_blocks=6
        )

    async def observe(self, swap_id: str, record: Any) -> Any:
        self.started.append(swap_id)
        await asyncio.sleep(self.takes[swap_id])
        self.done.append(swap_id)
        raise RuntimeError("read")

    async def handle(self, swap_id: str, decision: Any) -> None:
        return None

    async def tick(self) -> tuple[list[str], list[str]]:
        """``(started, finished)`` in one tick of :data:`BUDGET` seconds."""
        self.started, self.done = [], []
        try:
            await asyncio.wait_for(self.reconciler.tick(), BUDGET)
        except TimeoutError:
            pass
        return self.started, self.done


def _run(tower: _Tower, ticks: int, before: Any = None) -> list[tuple[list[str], list[str]]]:
    async def go() -> list[tuple[list[str], list[str]]]:
        out = []
        for n in range(1, ticks + 1):
            if before is not None:
                before(n)
            out.append(await tower.tick())
        return out

    return _warp(go())


def test_ticks_that_finish_read_in_store_order() -> None:
    seen = _run(_Tower(_Store(list("bca"), list("xy")), dict.fromkeys("abcxy", 5)), 3)
    assert [started for started, _done in seen] == [list("bcaxy")] * 3


def test_a_swap_that_always_overruns_does_not_hold_up_the_others() -> None:
    seen = _run(_Tower(_Store(list("abc")), {"a": 1_000, "b": 20, "c": 20}), 4)
    assert [started for started, _done in seen] == [["a"], list("bca"), ["a"], list("bca")]
    assert [done for _started, done in seen] == [[], ["b", "c"], [], ["b", "c"]]


@pytest.mark.parametrize("swaps", [2, 3, 4])
def test_swaps_of_which_only_one_fits_a_tick_are_each_finished_within_as_many_ticks_as_there_are(swaps) -> None:
    """Each takes 0.6 of the budget, so a tick finishes one and is cut in the next. The next tick must
    start with the swap that was cut: starting after it would cut the same swap again when there are two."""
    ids = list("abcd")[:swaps]
    seen = _run(_Tower(_Store(ids), dict.fromkeys(ids, 60)), 3 * swaps)
    done = [d for _started, d in seen]
    assert all(len(d) == 1 for d in done), done
    for n in range(2 * swaps):
        assert {d[0] for d in done[n : n + swaps]} == set(ids), done


def test_a_tick_that_finishes_puts_the_order_back() -> None:
    takes = {"a": 60, "b": 60, "c": 10}
    tower = _Tower(_Store(list("abc")), takes)

    def before(n: int) -> None:
        if n == 2:
            takes.update(a=10, b=10)

    seen = _run(tower, 3, before)
    assert [started for started, _done in seen] == [["a", "b"], list("bca"), list("abc")]


def test_a_tick_in_which_the_store_cannot_be_read_keeps_the_turn() -> None:
    store = _Store(list("abc"))
    readable = store.list_active

    async def unreadable() -> list[tuple[str, Any]]:
        raise OSError("store")

    def before(n: int) -> None:
        store.list_active = unreadable if n == 2 else readable

    seen = _run(_Tower(store, {"a": 60, "b": 60, "c": 10}), 3, before)
    assert [started for started, _done in seen] == [["a", "b"], [], list("bca")]


@pytest.mark.parametrize(
    ("change", "second"),
    [
        (lambda live: live.remove("b"), ["c", "d", "a"]),  # the one the tick was cut in
        (lambda live: [live.remove(s) for s in "bcd"], ["a"]),
        (lambda live: live.insert(2, "bb"), ["b", "bb", "c", "d", "a"]),
        (lambda live: live.__setitem__(slice(None), ["x", "y"]), ["x", "y"]),
        (lambda live: live.clear(), []),
    ],
    ids=["cut-one-gone", "all-after-gone", "one-added", "all-replaced", "none-left"],
)
def test_swaps_added_or_removed_after_a_cut_tick(change, second) -> None:
    live = list("abcd")
    takes = dict.fromkeys([*"abcdxy", "bb"], 60)

    def before(n: int) -> None:
        if n == 2:
            change(live)
            takes.update(dict.fromkeys(takes, 1))

    seen = _run(_Tower(_Store(live), takes), 2, before)
    assert seen[0][0] == ["a", "b"] and seen[1][0] == second


def test_ended_records_get_a_turn_and_hold_a_live_swap_up_by_one_read_only() -> None:
    """One live swap always overruns, so the ended records would never be reached after the live ones."""
    live, ended = list("abc"), list("vwxyz")
    takes = {**dict.fromkeys("abvwxyz", 20), "c": 1_000}
    seen = _run(_Tower(_Store(live, ended), takes), 12)
    done = [d for _started, d in seen]
    assert set(ended) <= {s for d in done for s in d}, done
    for started, finished in seen:
        before_live = list(itertools.takewhile(lambda s: s in ended, started))
        assert len(before_live) <= 1, started
        assert started != ["c"] or not finished
    for n in range(10):
        assert {"a", "b"} <= {s for d in done[n : n + 3] for s in d}, done


def test_an_ended_record_that_always_overruns_does_not_hold_up_the_rest() -> None:
    takes = {"a": 20, "v": 1_000, "w": 20, "x": 20}
    seen = _run(_Tower(_Store(["a"], list("vwx")), takes), 6)
    done = [s for _started, d in seen for s in d]
    assert {"w", "x"} <= set(done) and done.count("a") >= 3, seen


def test_every_ended_record_is_checked_while_two_live_swaps_overrun_every_tick() -> None:
    """Each live read takes 0.6 of the budget, so every tick is cut among the live swaps or before the
    last ended record. An ended record that was read, and was not the first read of its tick, must hand
    the turn to the next one. Otherwise the next tick starts from the same record again."""
    takes = {"a": 60, "b": 60, "v": 1, "w": 1, "x": 1}
    seen = _run(_Tower(_Store(["a", "b"], list("vwx")), takes), 12)
    done = [s for _started, d in seen for s in d]
    assert {"v", "w", "x", "a", "b"} <= set(done), seen


@pytest.mark.parametrize("count", [7, 9])
def test_more_ended_records_than_a_tick_reads_are_all_reached_when_ticks_are_cut(tmp_path, monkeypatch, count) -> None:
    """The real store hands out 5 of them a tick. File names sort ``old-1-b.json`` before ``old-1.json``."""
    world = _World(tmp_path, monkeypatch)
    ids = [f"old-{n}" for n in range(count)] + ["old-1-b"]
    for swap_id in ids:
        _legacy(world, swap_id)
    world.swap("swap-0")
    takes = {**dict.fromkeys(ids, 40), "swap-0": 30}
    seen = _run(_Tower(JsonDirRecordStore(world.dir), takes), 2 * len(ids))
    done = [s for _started, d in seen for s in d]
    assert set(done) == set(takes), sorted(set(takes) - set(done))
    assert done.count("swap-0") >= len(ids)


def test_ended_records_are_not_passed_over_when_a_tick_is_cut_among_the_live_swaps(tmp_path, monkeypatch) -> None:
    """The real store moves on each time it hands records out, here without any of them being read."""
    world = _World(tmp_path, monkeypatch)
    ids = [f"old-{n}" for n in range(7)]
    for swap_id in ids:
        _legacy(world, swap_id)
    world.swap("swap-0")
    takes = {**dict.fromkeys(ids, 5), "swap-0": 1_000}
    seen = _run(_Tower(JsonDirRecordStore(world.dir), takes), 2)
    assert [started for started, _done in seen] == [["swap-0"], ["old-0", "swap-0"]]


# --------------------------------------------------------------------------- the armed tower, over a grid

#: For each group of cases, one string a case: for each swap the tick by which the tower had claimed it,
#: in base 36, ``.`` for never. Made by running this file as a script (its argument is the file to write)
#: in a checkout of commit 8c4e9d90, with this file and ``test_watchtower_arm_claim_one_slow_source.py``
#: copied in and ``PYTHONPATH=src:tests:.``. That commit reads the swaps in the same order on every tick.
#: Each case ran twice: with that commit's default budget (160 s) and with 300 s.
_FIXED_ORDER = Path(__file__).parent / "fixtures" / "watchtower_fixed_order_claims.json"

_EQUAL = [(s, s, s) for s in (2, 4, 6, 7, 8)]
_UNEQUAL = [(8, 2, 2), (2, 8, 2), (8, 8, 2), (3.9, 1, 1), (1, 3.9, 3.9), (6, 3, 1), (1, 6, 3), (3, 1, 6)]
_GROUPS = [("both", s) for s in _EQUAL + _UNEQUAL]
_GROUPS += [(side, s) for side in ("electrumx", "esplora") for s in ((8, 8, 8), (8, 2, 2), (1, 6, 3))]
_FAULTS = ["none", "electrumx-down", "electrumx-hang", "esplora-down", "esplora-hang", "unspent", "second"]


#: The suite runs every seventh case of each group, each group starting one case later than the one before,
#: so all faults, positions and numbers of swaps come up. ``PYRXD_FULL_TURNS_GRID=1`` runs all of them.
_STRIDE = 1 if os.environ.get("PYRXD_FULL_TURNS_GRID") == "1" else 7


def _cases(side: str, speeds: tuple[float, ...]) -> list[dict[str, Any]]:
    return [
        {"side": side, "speeds": speeds, "listed": listed, "swaps": swaps, "fault": fault, "at": at}
        for listed in (True, False)
        for swaps in (1, 2, 3, 4)
        for fault in _FAULTS
        for at in ((0, 1, 2) if fault != "none" else (0,))
    ]


def _outcome(tmp_path: Path, case: dict[str, Any], budget: int | None) -> SimpleNamespace:
    """What the tower did in 3 x swaps + 4 ticks, every swap due from the first."""
    swaps, fault, at = case["swaps"], case["fault"], case["at"]
    ids = [f"swap-{n}" for n in range(swaps)]
    ticks = 3 * swaps + 4
    with pytest.MonkeyPatch.context() as patch:
        p = _Partial(tmp_path, patch)
        funded = {s: p.swap(s) for s in ids}
        for _ in range(3 * swaps):
            p.world.fund_fee_wallet()
        for swap_id in ids if not case["listed"] else []:
            for i in range(3):
                p.set_listing(i, "fails", swap_id)
        waits = {kind: [0.5] * 3 for kind in ("electrumx", "esplora")}
        for kind in waits:
            if case["side"] in (kind, "both"):
                waits[kind] = list(case["speeds"])
            if fault == f"{kind}-hang":
                waits[kind][at] = 10_000
            elif fault == f"{kind}-down":
                waits[kind][at] = 0
        if fault == "electrumx-down":
            p.ops[at].lies.add("down")
        elif fault == "electrumx-refuses":
            p.ops[at].lies.add("refuse")
        elif fault == "esplora-down":
            p.world.lie_esplora(at, "down")
        elif fault == "unspent":
            p.world.lie_esplora(at, "hide")
        for i in range(3):
            _slow_electrumx(p, patch, i, waits["electrumx"][i])
            _slow_esplora(p, patch, i, waits["esplora"][i], second=fault == "second" and i == at)
        patch.setattr(logging.root.manager, "disable", logging.CRITICAL)  # thousands of cases: keep no log
        claimed: dict[str, int] = {}
        now = [0]

        def look(n: int) -> None:
            sent = {Transaction.from_hex(raw).outputs[0].locking_script.serialize() for raw in p.world.rxd.sent}
            for swap_id in ids:
                if p.world.covenants[swap_id].taker_holder_script in sent:
                    claimed.setdefault(swap_id, now[0])
            now[0] = n

        beats = _ticks(patch, ticks, look)
        assert _warp(w._amain(_argv(p, *(("--tick-timeout-s", str(budget)) if budget else ())))) == 0
        look(0)
        return SimpleNamespace(
            claimed=[claimed.get(s) for s in ids],
            paged={page.swap_id for page in p.world.pages},
            inputs=[len(p.inputs_for(txid)) for txid in funded.values()],
            beats=len(beats),
        )


_DIGITS = "0123456789abcdefghijklmnopqrstuvwxyz"


@pytest.mark.parametrize(("side", "speeds"), _GROUPS, ids=lambda v: v if isinstance(v, str) else "-".join(map(str, v)))
def test_every_swap_a_fixed_order_claims_is_claimed_and_every_due_swap_is_claimed_or_paged(
    tmp_path, side, speeds
) -> None:
    """At the default budget, beside what a tower with a fixed order did at its default and at 300 s."""
    table = json.loads(_FIXED_ORDER.read_text())[f"{side} {'-'.join(map(str, speeds))}"]
    cases = _cases(side, speeds)
    chosen = range(_GROUPS.index((side, speeds)) % _STRIDE, len(cases), _STRIDE)
    assert len(chosen) >= 20
    for n in chosen:
        case = cases[n]
        where = tmp_path / str(n)
        where.mkdir()
        got = _outcome(where, case, None)
        swaps = case["swaps"]
        for name, rows in table.items():
            assert len(rows) == len(cases)
            for tick, fixed in zip(got.claimed, rows[n], strict=True):
                if fixed != ".":
                    assert tick is not None, (case, name, rows[n], got)
                    # Taking turns can make a swap wait for each of the others once.
                    assert tick <= _DIGITS.index(fixed) + swaps - 1, (case, name, rows[n], got)
        for swap_id, tick in zip((f"swap-{i}" for i in range(swaps)), got.claimed, strict=True):
            assert tick is not None or swap_id in got.paged, (case, got)
        assert max(got.inputs) <= 3, (case, got)  # the fee-cap rule


#: ``(which sources are slow, seconds a request, fault, swaps, budget)``: cases in which some swap was once
#: claimed by a fixed order and not by a tower that stopped asking slow sources, or by neither.
_SEQUENCES = [
    ("both", (8, 8, 8), "none", 1, None),
    ("both", (7, 7, 7), "none", 3, None),
    ("esplora", (4, 4, 4), "none", 1, None),
    ("electrumx", (7, 7, 7), "electrumx-refuses", 2, None),
    ("electrumx", (6, 6, 6), "electrumx-refuses", 3, 204),
    ("esplora", (5, 5, 5), "unspent", 3, None),
    ("esplora", (6, 6, 6), "unspent", 3, 204),
    ("esplora", (4, 4, 4), "second", 2, None),
    ("esplora", (4.5, 4.5, 4.5), "second", 2, None),
    ("esplora", (3.5, 3.5, 3.5), "second", 3, None),
    ("esplora", (7, 7, 7), "second", 1, None),
    ("esplora", (8, 2, 5), "esplora-down", 1, None),
    ("esplora", (3.9, 1, 3.9), "esplora-down", 2, 170),
    ("esplora", (2.5, 0.3, 2.5), "esplora-down", 4, None),
    ("electrumx", (8, 3.9, 8), "electrumx-down", 3, 204),
    ("electrumx", (6, 3, 1), "none", 3, None),
]


@pytest.mark.parametrize("at", [0, 1, 2], ids=["first", "middle", "last"])
@pytest.mark.parametrize("listed", [True, False], ids=["listed", "no-listing"])
@pytest.mark.parametrize(("side", "speeds", "fault", "swaps", "budget"), _SEQUENCES)
def test_swaps_that_were_starved_are_all_claimed(tmp_path, side, speeds, fault, swaps, budget, listed, at) -> None:
    case = {"side": side, "speeds": speeds, "listed": listed, "swaps": swaps, "fault": fault, "at": at}
    got = _outcome(tmp_path, case, budget)
    assert None not in got.claimed and max(got.claimed) <= swaps, got
    assert max(got.inputs) <= 3, got  # the fee-cap rule


def _rows(group: tuple[str, tuple[float, ...]]) -> dict[str, list[str]]:
    rows: dict[str, list[str]] = {"default budget": [], "300 s": []}
    for case in _cases(*group):
        for name, budget in (("default budget", None), ("300 s", 300)):
            with tempfile.TemporaryDirectory() as where:
                claimed = _outcome(Path(where), case, budget).claimed
            rows[name].append("".join("." if n is None else _DIGITS[n] for n in claimed))
    return rows


def _record(out: str) -> None:
    """Write the table of :data:`_FIXED_ORDER` from the tower on the import path."""
    with ProcessPoolExecutor() as pool:
        table = {f"{side} {'-'.join(map(str, s))}": r for (side, s), r in zip(_GROUPS, pool.map(_rows, _GROUPS))}
    Path(out).write_text(json.dumps(table, indent=0, sort_keys=True) + "\n")


if __name__ == "__main__":
    _record(sys.argv[1])
