"""The time allowance changes nothing when the chain sources are all equally slow.

Each case runs ``_amain`` twice on the simulated clock with the same slow servers: once as shipped,
once with an allowance so large that it never applies. The swaps claimed, the fee inputs used, the
pages and the length of each finished tick must be the same.
"""

from __future__ import annotations

import re
from typing import Any

import pytest

from pyrxd.gravity.watch import run as w
from pyrxd.transaction.transaction import Transaction

from test_watchtower_arm_claim import _ticks, _warp  # isort: skip
from test_watchtower_arm_claim_allowance import _argv, _slow_electrumx, _slow_esplora  # isort: skip
from test_watchtower_arm_claim_partial_listing import _Partial  # isort: skip

#: More inputs than one for each tick of the longest run here, so a drain shows as a larger count.
_INPUTS = 12
_TICKS = 5


def _outcome(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    *,
    share: float | None,
    wait: float,
    swaps: int,
    advised: bool,
    listed: bool,
    slow: str,
    bad: tuple[str, int] | None,
) -> dict[str, Any]:
    tmp_path.mkdir()
    with monkeypatch.context() as patch:
        if share is not None:
            patch.setattr(w, "SOURCE_ALLOWANCE_SHARE", share)
        p = _Partial(tmp_path, patch)
        funded = {f"swap-{n}": p.swap(f"swap-{n}") for n in range(swaps)}
        for swap_id in funded:
            for i in range(3):
                if not listed:
                    p.set_listing(i, "fails", swap_id)
        for _ in range(_INPUTS):
            p.world.fund_fee_wallet()
        for i in range(3):
            if bad == ("refuses", i):  # at once, as it answers everything else
                p.ops[i].lies.add("refuse")
            elif slow != "esplora":
                _slow_electrumx(p, patch, i, wait)
            if bad == ("unspent", i):
                p.world.lie_esplora(i, "hide")
            elif slow != "electrumx":
                _slow_esplora(p, patch, i, wait)
        seconds = _ticks(patch, _TICKS)
        budget = ("--tick-timeout-s", str(68 * swaps)) if advised else ()
        assert _warp(w._amain(_argv(p, *budget))) == 0
    sent = {Transaction.from_hex(raw).outputs[0].locking_script.serialize() for raw in p.world.rxd.sent}
    return {
        "claimed": {s for s in funded if p.world.covenants[s].taker_holder_script in sent},
        "inputs": sum(len(p.inputs_for(txid)) for txid in funded.values()),
        "pages": [
            (g.swap_id, g.severity, g.intent, re.sub(r"[0-9a-f]{16,}", "<hex>", g.message)) for g in p.world.pages
        ],
        "ticks": [round(s) for s in seconds],
    }


def _same(tmp_path: Any, monkeypatch: pytest.MonkeyPatch, **case: Any) -> dict[str, Any]:
    shipped = _outcome(tmp_path / "shipped", monkeypatch, share=None, **case)
    without = _outcome(tmp_path / "without", monkeypatch, share=1e9, **case)
    assert shipped == without, (case, shipped, without)
    return shipped


_BUDGET = pytest.mark.parametrize("advised", [False, True], ids=["default-budget", "advised-budget"])
_SWAPS = pytest.mark.parametrize("swaps", [1, 2, 3])


@pytest.mark.parametrize("slow", ["electrumx", "esplora", "both"])
@pytest.mark.parametrize("listed", [True, False], ids=["listed", "no-listing"])
@_BUDGET
@_SWAPS
@pytest.mark.parametrize("wait", [1, 2, 3, 4, 5, 6, 7, 8])
def test_sources_all_equally_slow(tmp_path, monkeypatch, wait, swaps, advised, listed, slow) -> None:
    _same(tmp_path, monkeypatch, wait=wait, swaps=swaps, advised=advised, listed=listed, slow=slow, bad=None)


@pytest.mark.parametrize("at", [0, 1, 2], ids=["first", "middle", "last"])
@pytest.mark.parametrize(
    ("kind", "slow"), [("refuses", "electrumx"), ("refuses", "both"), ("unspent", "esplora"), ("unspent", "both")]
)
@_BUDGET
@_SWAPS
@pytest.mark.parametrize("wait", [2, 4, 5, 6, 7, 8])
def test_one_bad_source_and_the_others_equally_slow(
    tmp_path, monkeypatch, wait, swaps, advised, kind, slow, at
) -> None:
    _same(tmp_path, monkeypatch, wait=wait, swaps=swaps, advised=advised, listed=True, slow=slow, bad=(kind, at))
