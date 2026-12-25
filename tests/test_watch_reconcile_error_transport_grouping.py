"""A transport failure and a plain ``NetworkError`` share one reconcile-error page and one ACK.

A reconcile-error page is keyed by the error's class. ``TransportError`` subclasses ``NetworkError``,
and the failures that now raise it (a timeout, a lost connection) used to raise plain
``NetworkError``. Keyed by its own name, a source that alternated a timeout with an error reply
would page under two keys, and an ACK of one would not cover the other.

The failure is driven at the RXD tip read, which a tower with a single RXD source propagates as is.
"""

from __future__ import annotations

import pytest

from pyrxd.gravity.watch.alerts import DedupAlerter, Severity, ack_id
from pyrxd.gravity.watch.reconciler import SITUATION_RECONCILE_ERROR
from pyrxd.security.errors import NetworkError, PolicyRejection, TransportError, ValidationError
from tests.test_watch_eth_disposition_table import SWAP, _EthTower
from tests.test_watch_eth_one_endpoint_cannot_lower_a_page import _ack_line, _Channel, _Clock


class _SubTransport(TransportError):
    """A subclass of the transport class: folded in too, so narrowing ``isinstance`` to an exact type check fails."""


def _failing_with(w: _EthTower, exc: Exception) -> None:
    async def _raise():
        raise exc

    w.rxd.tip_height = _raise


@pytest.mark.parametrize("first_class", [TransportError, NetworkError, _SubTransport])
async def test_one_ack_covers_alternating_transport_and_network_errors(tmp_path, first_class):
    w = _EthTower(tmp_path)
    channel, clock = _Channel(), _Clock()  # the clock stands still: one repage period throughout
    alerter = DedupAlerter(channel=channel)
    rec = w.reconciler(alerter=alerter, clock=clock)
    second_class = TransportError if first_class is NetworkError else NetworkError

    _failing_with(w, first_class("first fault"))
    (first,) = await rec.tick()
    assert first.error.startswith(first_class.__name__)  # the error text still names the real class
    assert first.decision.situation == f"{SITUATION_RECONCILE_ERROR}:NetworkError:0"
    assert len(channel.sent) == 1 and channel.sent[0].severity is Severity.CRITICAL
    swap, key = _ack_line(channel.sent[0])
    assert swap == ack_id(SWAP) and alerter.ack(SWAP, key) is True

    for exc_class in [second_class, first_class] * 3:
        _failing_with(w, exc_class("same fault"))
        (res,) = await rec.tick()
        assert res.decision.situation == first.decision.situation, exc_class
    assert len(channel.sent) == 1 and alerter.unacked_critical_count() == 0


@pytest.mark.parametrize("other", [ValidationError, PolicyRejection, ValueError])
async def test_HONEST_another_error_class_still_pages_under_its_own_name(tmp_path, other):
    """``PolicyRejection`` is a ``NetworkError`` subclass too, and is not folded in."""
    w = _EthTower(tmp_path)
    channel, clock = _Channel(), _Clock()
    alerter = DedupAlerter(channel=channel)
    rec = w.reconciler(alerter=alerter, clock=clock)

    _failing_with(w, TransportError("timed out"))
    await rec.tick()
    _swap, key = _ack_line(channel.sent[-1])
    assert alerter.ack(SWAP, key) is True

    _failing_with(w, other("a different fault"))
    (res,) = await rec.tick()
    assert res.decision.situation == f"{SITUATION_RECONCILE_ERROR}:{other.__name__}:0"
    assert len(channel.sent) == 2 and channel.sent[-1].severity is Severity.CRITICAL
    assert alerter.unacked_critical_count() == 1
