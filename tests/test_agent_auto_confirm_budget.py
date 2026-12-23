"""``--auto-confirm-under`` is a budget per unlock, and keeps unprompted change near approved change.

0.29.0 release review residual: the threshold bounded each spend alone, so a same-uid process could
drain the wallet through many small unprompted spends, and a spend under it showed no prompt, so
nobody checked where its change went (a far-off index of the wallet, which a gap-limited balance
scan misses). Each refusal here is paired with the honest case it must still let through.
"""

from __future__ import annotations

import pytest

from pyrxd.agent import AgentSigner, ChangeClaim, InputToSign, SignerDeclined, SigningRequest
from pyrxd.agent import confirm as confirm_mod
from pyrxd.agent.confirm import TtyConfirmer
from pyrxd.agent.protocol import ExternalOutput, SpendSummary
from pyrxd.keys import PrivateKey
from pyrxd.script.type import P2PKH
from pyrxd.transaction.transaction import Transaction
from pyrxd.transaction.transaction_output import TransactionOutput
from tests.test_agent_signer import _src, _unsigned_input, _wallet


def _asked(monkeypatch: pytest.MonkeyPatch, *, answer: bool = False) -> list[SpendSummary]:
    """Replace the terminal prompt: record each spend that was ASKED, and answer *answer*."""
    asked: list[SpendSummary] = []

    def _prompt(self, summary):
        asked.append(summary)
        return answer

    monkeypatch.setattr(confirm_mod.TtyConfirmer, "_prompt", _prompt)
    return asked


def _spend(pay: int, *, fee: int = 100, change: tuple[tuple[int, int], ...] = ()) -> SpendSummary:
    outs = tuple(
        ExternalOutput(output_index=1 + i, dest=f"addr (wallet {c}/{x})", amount=1_000, wallet_path=(c, x))
        for i, (c, x) in enumerate(change)
    )
    return SpendSummary(
        external_outputs=(ExternalOutput(output_index=0, dest="1payee", amount=pay),),
        total_external=pay,
        change_total=1_000 * len(change),
        input_total=pay + fee + 1_000 * len(change),
        fee=fee,
        change_outputs=outs,
    )


# --------------------------------------------------------------------------- the budget


def test_unprompted_spends_stop_when_their_total_would_pass_the_budget(monkeypatch):
    asked = _asked(monkeypatch)
    c = TtyConfirmer(auto_confirm_under=1_000)
    # 400 + 100 fee = 500 each: two fit (1,000), the third would make 1,500.
    assert c(_spend(400)) is True
    assert c(_spend(400)) is True
    assert asked == []
    assert c(_spend(400)) is False and len(asked) == 1


def test_HONEST_spends_within_the_budget_all_go_through_unprompted(monkeypatch):
    asked = _asked(monkeypatch)
    c = TtyConfirmer(auto_confirm_under=1_000)
    for _ in range(10):
        assert c(_spend(0, fee=100)) is True  # 10 x 100 = 1,000, at the budget
    assert asked == []


def test_a_prompted_spend_does_not_use_up_the_budget(monkeypatch):
    asked = _asked(monkeypatch, answer=True)
    c = TtyConfirmer(auto_confirm_under=1_000)
    assert c(_spend(50_000)) is True and len(asked) == 1  # over the budget: asked, approved
    assert c(_spend(800)) is True and len(asked) == 1  # 900 still fits: not asked


def test_a_declined_spend_does_not_use_up_the_budget(monkeypatch):
    asked = _asked(monkeypatch, answer=False)
    c = TtyConfirmer(auto_confirm_under=1_000)
    assert c(_spend(5_000)) is False and len(asked) == 1
    assert c(_spend(800)) is True and len(asked) == 1


def test_the_budget_is_per_confirmer_so_a_new_unlock_starts_it_again(monkeypatch):
    asked = _asked(monkeypatch)
    assert TtyConfirmer(auto_confirm_under=500)(_spend(400)) is True
    assert TtyConfirmer(auto_confirm_under=500)(_spend(400)) is True
    assert asked == []


def test_a_zero_budget_always_asks(monkeypatch):
    asked = _asked(monkeypatch)
    assert TtyConfirmer(auto_confirm_under=0)(_spend(0, fee=1)) is False and len(asked) == 1
    # A spend that costs nothing (no payee, no fee) fits any budget, 0 included: still asked.
    assert TtyConfirmer(auto_confirm_under=0)(_spend(0, fee=0)) is False and len(asked) == 2


@pytest.mark.parametrize("threshold", [float("nan"), float("inf"), 1_000.0, True, False, -1, "1000", None], ids=repr)
def test_a_threshold_that_is_not_a_non_negative_int_is_refused(threshold):
    """0.30.0 release review, A-1: with NaN "spent + cost > threshold" is never true, so every spend
    without change was signed unprompted, whatever its size."""
    with pytest.raises(ValueError, match="auto_confirm_under must be a non-negative int"):
        TtyConfirmer(auto_confirm_under=threshold)


def test_HONEST_an_int_threshold_still_bounds_the_unprompted_spends(monkeypatch):
    asked = _asked(monkeypatch)
    c = TtyConfirmer(auto_confirm_under=500)
    assert c(_spend(400)) is True and asked == []
    assert c(_spend(400)) is False and len(asked) == 1
    assert TtyConfirmer()(_spend(1)) is False and len(asked) == 2  # the default, 0, always asks


# --------------------------------------------------------------------------- the change rule


def test_the_first_spend_with_change_is_asked(monkeypatch):
    asked = _asked(monkeypatch)
    assert TtyConfirmer(auto_confirm_under=10_000)(_spend(100, change=((1, 0),))) is False
    assert len(asked) == 1


def test_HONEST_change_one_past_approved_change_goes_through_unprompted(monkeypatch):
    asked = _asked(monkeypatch, answer=True)
    c = TtyConfirmer(auto_confirm_under=10_000)
    assert c(_spend(100, change=((1, 5),))) is True and len(asked) == 1  # asked once
    assert c(_spend(100, change=((1, 6),))) is True  # next index
    assert c(_spend(100, change=((1, 6),))) is True  # same index
    assert c(_spend(100, change=((1, 3),))) is True  # an earlier one
    assert len(asked) == 1


def test_change_parked_far_past_approved_change_is_asked(monkeypatch):
    asked = _asked(monkeypatch, answer=True)
    c = TtyConfirmer(auto_confirm_under=10_000)
    c(_spend(100, change=((1, 5),)))
    asked.clear()
    assert c(_spend(100, change=((1, 90_000),))) is True
    assert len(asked) == 1  # the person saw it, and approved it


def test_change_on_a_chain_with_no_approved_change_is_asked(monkeypatch):
    asked = _asked(monkeypatch, answer=True)
    c = TtyConfirmer(auto_confirm_under=10_000)
    c(_spend(100, change=((1, 5),)))
    asked.clear()
    c(_spend(100, change=((0, 6),)))
    assert len(asked) == 1


def test_every_change_output_must_be_near(monkeypatch):
    asked = _asked(monkeypatch, answer=True)
    c = TtyConfirmer(auto_confirm_under=10_000)
    c(_spend(100, change=((1, 5),)))
    asked.clear()
    c(_spend(100, change=((1, 6), (1, 500))))
    assert len(asked) == 1


def test_a_declined_spend_does_not_move_the_approved_change(monkeypatch):
    asked = _asked(monkeypatch, answer=False)
    c = TtyConfirmer(auto_confirm_under=10_000)
    assert c(_spend(100, change=((1, 50),))) is False
    assert c(_spend(100, change=((1, 51),))) is False
    assert len(asked) == 2


def test_change_the_summary_does_not_place_is_asked(monkeypatch):
    asked = _asked(monkeypatch)
    unplaced = SpendSummary(external_outputs=(), total_external=0, change_total=1_000, input_total=1_100, fee=100)
    assert TtyConfirmer(auto_confirm_under=10_000)(unplaced) is False and len(asked) == 1
    pathless = SpendSummary(
        external_outputs=(),
        total_external=0,
        change_total=1_000,
        input_total=1_100,
        fee=100,
        change_outputs=(ExternalOutput(output_index=0, dest="x", amount=1_000),),
    )
    assert TtyConfirmer(auto_confirm_under=10_000)(pathless) is False and len(asked) == 2


def test_HONEST_a_wallet_moving_change_forward_is_asked_every_second_spend(monkeypatch):
    """Each spend's change is the next index, as `wallet send` picks it: the prompted ones move the
    mark, so every other one goes through unprompted."""
    asked = _asked(monkeypatch, answer=True)
    c = TtyConfirmer(auto_confirm_under=10_000)
    for index in range(5, 11):
        assert c(_spend(100, change=((1, index),))) is True
    assert [s.change_outputs[0].wallet_path[1] for s in asked] == [5, 7, 9]


def test_unprompted_spends_cannot_walk_the_change_mark_forward(monkeypatch):
    """Re-review of the budget, finding 1: unprompted spends raised the mark, so a client could sign
    (and never broadcast) zero-cost self-spends to change 6, 7, ... 200, one past the last each, then
    send real funds to change 201 unprompted, past any gap-limited scan. Now only a prompt moves it."""
    asked: list[SpendSummary] = []
    c = TtyConfirmer(auto_confirm_under=10_000)
    monkeypatch.setattr(confirm_mod.TtyConfirmer, "_prompt", lambda self, s: (asked.append(s), True)[1])
    c(_spend(100, change=((1, 5),)))  # the person approves change at 1/5
    monkeypatch.setattr(confirm_mod.TtyConfirmer, "_prompt", lambda self, s: (asked.append(s), False)[1])
    assert c(_spend(0, fee=0, change=((1, 6),))) is True  # one past: unprompted
    for index in range(7, 201):
        assert c(_spend(0, fee=0, change=((1, index),))) is False
    assert c(_spend(100, change=((1, 201),))) is False
    assert len(asked) == 1 + 194 + 1


# --------------------------------------------------------------------------- through the real signer


def _sign_with_change_at(signer, wallet, index: int, confirm) -> bool:
    """Ask the real signer for a spend of 100 plus a fee of 100 with change at wallet path 1/*index*."""
    src = _src(wallet, 0, 0, 100_000)
    tx = Transaction()
    tx.add_input(_unsigned_input(src, 0))
    tx.add_output(TransactionOutput(P2PKH().lock(PrivateKey().public_key().hash160()), 100))
    tx.add_output(TransactionOutput(P2PKH().lock(wallet._derive_address(1, index)), 99_800))
    request = SigningRequest(
        unsigned_tx_hex=tx.serialize().hex(),
        inputs=(InputToSign(0, 0, 0, src.serialize().hex()),),
        change_claims=(ChangeClaim(output_index=1, change=1, index=index),),
    )
    try:
        return bool(signer.sign(request, confirm=confirm).signed_tx_hex)
    except SignerDeclined:
        return False


def test_the_change_rule_reads_the_index_the_signer_verified(monkeypatch):
    """0.30.0 release review, P-1: the tests above write ``wallet_path`` by hand, and the signer's own
    test uses change at 1/0, so a signer that reported every index as 0 passed them all, and change
    parked at any index was then signed unprompted. Here the real signer fills it in."""
    asked = _asked(monkeypatch, answer=True)
    wallet = _wallet()
    signer, confirm = AgentSigner(wallet), TtyConfirmer(auto_confirm_under=10_000)

    def prompted(index: int) -> bool:
        before = len(asked)
        assert _sign_with_change_at(signer, wallet, index, confirm)
        return len(asked) > before

    # (change index, asked): the first is asked, the next index is not, a far one is.
    assert [(i, prompted(i)) for i in (5, 6, 40)] == [(5, True), (6, False), (40, True)]
    # And a person who declines the far one gets no signature.
    declined = _asked(monkeypatch, answer=False)
    assert _sign_with_change_at(signer, wallet, 90, confirm) is False and len(declined) == 1
