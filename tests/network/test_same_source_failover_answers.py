"""A same-source failover must not shop for a friendlier answer, and a profile must not drop pins.

``SameSourceFailover`` moves on to the next URL of one source only when a URL is unreachable. Its
"unreachable" set held ``NetworkError``, the base class of several errors that are a server's
ANSWER: a TLS pin mismatch (this is not the server that was pinned), an inconsistency, too few
confirmations, a fee or policy refusal, "method not found". So a substituted URL that failed its
pin check was passed over, and the next URL's "accepted" came back as though nothing had happened.

``NetworkProfile`` de-duplicated endpoints by URL identity and kept the first, so a server listed
once unpinned and once with ``spki_pins`` ended up unpinned, with no error.
"""

from __future__ import annotations

import inspect

import pytest

from pyrxd.network import source_identity
from pyrxd.network.registry import Endpoint, NetworkProfile, genesis_hash_for
from pyrxd.network.source_identity import SameSourceFailover, source_key
from pyrxd.security import errors as errors_module
from pyrxd.security.errors import (
    FeeRejected,
    InsufficientConfirmationsError,
    NetworkError,
    PolicyRejection,
    RpcMethodNotFound,
    ServerInconsistencyError,
    TlsPinMismatchError,
    TransportError,
    ValidationError,
)

_URL = "https://h.example/"


def _public_network_error_subclasses() -> list[type[NetworkError]]:
    """Every public ``NetworkError`` subclass defined in :mod:`pyrxd.security.errors`."""
    found = [
        obj
        for name, obj in vars(errors_module).items()
        if inspect.isclass(obj)
        and issubclass(obj, NetworkError)
        and obj is not NetworkError
        and not name.startswith("_")
        and obj.__module__ == errors_module.__name__
    ]
    assert found, "expected NetworkError subclasses in pyrxd.security.errors"
    return found


def _answer_instances() -> list[NetworkError]:
    return [
        TlsPinMismatchError("pin mismatch"),
        ServerInconsistencyError("listing contradicts the tx"),
        InsufficientConfirmationsError(have=1, required=6),
        FeeRejected("fee too low", reason="min relay fee not met"),
        PolicyRejection("rejected"),
        RpcMethodNotFound("no such method"),
    ]


class _Member:
    def __init__(self, *, raises: BaseException | None = None, value: str = "accepted") -> None:
        self.source_key = source_key(_URL)
        self._raises = raises
        self._value = value
        self.calls = 0

    async def read(self) -> str:
        self.calls += 1
        if self._raises is not None:
            raise self._raises
        return self._value


@pytest.mark.parametrize("answer", _answer_instances(), ids=lambda e: type(e).__name__)
async def test_an_answer_from_the_first_url_is_not_failed_over(answer):
    first, second = _Member(raises=answer), _Member(value="accepted")
    with pytest.raises(type(answer)):
        await SameSourceFailover([first, second]).read()
    assert second.calls == 0, "the next URL was asked after an answer"


@pytest.mark.parametrize(
    "silence",
    [NetworkError("connection refused"), TransportError("connection lost"), OSError("unreachable"), TimeoutError()],
    ids=lambda e: type(e).__name__,
)
async def test_silence_from_the_first_url_still_fails_over(silence):
    """Honest path: an unreachable URL is still passed over to the next one."""
    first, second = _Member(raises=silence), _Member(value="accepted")
    assert await SameSourceFailover([first, second]).read() == "accepted"
    assert second.calls == 1


def test_every_public_network_error_subclass_is_classified_as_an_answer_or_as_silence():
    """Derived from the type: a new verdict class added to security.errors must be classified, as an
    answer or as silence, and not both."""
    misclassified = [
        cls.__name__
        for cls in _public_network_error_subclasses()
        if issubclass(cls, source_identity._ANSWERS) == issubclass(cls, source_identity._SILENCE)
    ]
    assert misclassified == []


# ── NetworkProfile duplicates ────────────────────────────────────────────────

_PIN_A = "sha256/" + "A" * 43 + "="
_PIN_B = "sha256/" + "B" * 42 + "A="


@pytest.mark.parametrize("pinned_first", [True, False])
def test_profile_refuses_one_endpoint_listed_pinned_and_unpinned(pinned_first):
    pinned = Endpoint("wss://h.example/", spki_pins=(_PIN_A,))
    unpinned = Endpoint("wss://h.example:443/")
    endpoints = (pinned, unpinned) if pinned_first else (unpinned, pinned)
    with pytest.raises(ValidationError, match="different settings"):
        NetworkProfile(network="mainnet", endpoints=endpoints, genesis_hash=genesis_hash_for("mainnet"))


def test_profile_refuses_one_endpoint_with_two_pin_sets():
    endpoints = (Endpoint("wss://h.example/", spki_pins=(_PIN_A,)), Endpoint("wss://h.example/", spki_pins=(_PIN_B,)))
    with pytest.raises(ValidationError, match="different settings"):
        NetworkProfile(network="mainnet", endpoints=endpoints, genesis_hash=genesis_hash_for("mainnet"))


def test_profile_still_folds_identical_duplicates():
    """Honest path: the same endpoint twice, with the same pins in any order, collapses to one."""
    endpoints = (
        Endpoint("wss://h.example/", spki_pins=(_PIN_A, _PIN_B)),
        Endpoint("wss://h.example:443/", spki_pins=(_PIN_B, _PIN_A)),
        Endpoint("wss://g.example/", spki_pins=(_PIN_A,)),
    )
    profile = NetworkProfile(network="mainnet", endpoints=endpoints, genesis_hash=genesis_hash_for("mainnet"))
    assert [e.url for e in profile.endpoints] == ["wss://h.example/", "wss://g.example/"]
    assert set(profile.endpoints[0].spki_pins) == {_PIN_A, _PIN_B}


def test_profile_refuses_one_endpoint_with_two_declared_operators():
    endpoints = (
        Endpoint("wss://h.example/", operator="op-a"),
        Endpoint("wss://h.example:443/", operator="op-a"),
        Endpoint("wss://h.example/", operator="op-b"),
    )
    with pytest.raises(ValidationError):
        NetworkProfile(network="mainnet", endpoints=endpoints, genesis_hash=genesis_hash_for("mainnet"))


def test_operator_is_part_of_the_settings_a_duplicate_must_match():
    """The guard itself, apart from require_one_key_per_host, which may refuse the same input first."""
    from pyrxd.network.registry import _endpoint_settings

    a = Endpoint("wss://h.example/", operator="op-a")
    b = Endpoint("wss://h.example/", operator="op-b")
    assert _endpoint_settings(a) != _endpoint_settings(b)
    assert _endpoint_settings(a) == _endpoint_settings(Endpoint("wss://h.example:443/", operator="op-a"))


# ── The shipped member: MempoolSpaceFundingReader's output-state answers ─────


def _funding_reader(*, spent: bool, confirmed: bool = True):
    from unittest.mock import AsyncMock, MagicMock

    from pyrxd.network.bitcoin import MempoolSpaceFundingReader

    http = MagicMock()
    http.source_key = source_key(_URL)
    tx = {
        "txid": "33" * 32,
        "status": {"confirmed": confirmed, "block_height": 100},
        "vout": [{"scriptpubkey": "76a914" + "11" * 20 + "88ac", "value": 50_000}],
    }
    http.tx_json = AsyncMock(return_value=tx)
    http.tx_status = AsyncMock(return_value=tx["status"])
    http.tip_height = AsyncMock(return_value=200)
    http.outspend = AsyncMock(return_value={"spent": spent, "txid": "22" * 32} if spent else {"spent": False})
    return MempoolSpaceFundingReader(client=http)


async def test_a_fresh_url_saying_spent_is_not_overruled_by_a_lagging_mirror():
    """One operator, two URLs: the first says the outpoint is spent, a lagging mirror says unspent.
    The source's answer is "spent", not the mirror's friendlier one."""
    fresh, lagging = _funding_reader(spent=True), _funding_reader(spent=False)
    failover = SameSourceFailover([fresh, lagging])
    with pytest.raises(errors_module.OutputStateAnswer, match="SPENT"):
        await failover.read_confirmed_unspent_output("33" * 32, 0)
    assert lagging._http.outspend.await_count == 0


async def test_an_unconfirmed_answer_is_not_overruled_by_another_url():
    first, second = _funding_reader(spent=False, confirmed=False), _funding_reader(spent=False)
    with pytest.raises(errors_module.OutputStateAnswer, match="unconfirmed or unknown"):
        await SameSourceFailover([first, second]).read_confirmed_unspent_output("33" * 32, 0)


async def test_an_unspent_confirmed_output_still_reads():
    """Honest path through the same reader."""
    script, value = await SameSourceFailover([_funding_reader(spent=False)]).read_confirmed_unspent_output("33" * 32, 0)
    assert value == 50_000 and script.hex().startswith("76a914")


async def test_a_spent_record_naming_no_spender_is_an_answer():
    from pyrxd.security.errors import OutputStateAnswer

    reader = _funding_reader(spent=True)
    reader._http.outspend.return_value = {"spent": True, "txid": "not-a-txid"}
    lagging = _funding_reader(spent=False)
    with pytest.raises(OutputStateAnswer, match="no usable txid"):
        await SameSourceFailover([reader, lagging]).outpoint_spender("33" * 32, 0)
    assert lagging._http.outspend.await_count == 0


def test_multi_source_keeps_its_own_copy_of_the_source_list():
    """A caller mutating its list after construction cannot shrink the count ChainTracker checked."""
    from pyrxd.network.bitcoin import MempoolSpaceSource, MultiSourceBtcDataSource
    from tests._source_hosts import distinct_host

    def _src():
        s = MempoolSpaceSource()
        s.source_key = distinct_host()
        return s

    sources = [_src(), _src()]
    multi = MultiSourceBtcDataSource(sources, quorum=2)
    sources.pop()
    assert multi.source_count == 2
