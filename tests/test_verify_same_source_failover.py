"""``verify`` and ``setup`` when the FIRST configured endpoint cannot be reached.

Seen on the shipped mainnet defaults: the first endpoint served a certificate for another host, so
every connection to it failed, while the same operator's second server (the third default) worked.
``verify`` pins its source-labelled reads to one URL, so it exited 2; ``setup`` probed only that
URL and reported ElectrumX unreachable.

WHAT IS FAKED: the websocket and the JSON-RPC replies of the servers that are up. The command, the
config loader, ``_endpoint_pair`` and ``FailoverElectrumXClient`` are the shipped code. For a
server that is down, ``ElectrumXClient``'s connect, send and reader loop are too, so it raises
whatever the shipped client really raises. For a server that is up, ``_ensure_connected`` and
``_call`` are replaced, so none of that transport runs; ``assert_chain`` is replaced for both.
"""

from __future__ import annotations

import asyncio
import copy
import json
import re
import ssl
from typing import Any

import pytest
from click.testing import CliRunner

from pyrxd.cli import config as config_module
from pyrxd.cli.main import cli
from pyrxd.glyph.mark_anchor import AnchorBindingError
from pyrxd.keys import PrivateKey
from pyrxd.network import electrumx
from pyrxd.network.electrumx import ElectrumXClient, _rpc_error
from pyrxd.network.failover import FailoverElectrumXClient
from pyrxd.network.redaction import redacted_url
from pyrxd.network.registry import SHIPPED_ENDPOINTS
from pyrxd.security.errors import NetworkError, TlsPinMismatchError, TransportError
from tests.test_hashmark_verify_one_record import (
    NAME,
    TIP,
    _address,
    _fake_walk,
    _signed,
    _tx,
)
from tests.test_hashmark_verify_one_record import _Server as _MarkServer
from tests.test_verify_cli_block_verification import REFERENCE, Chain, _checkpoint, _server

SHIPPED = tuple(e.url for e in SHIPPED_ENDPOINTS["mainnet"])
FIRST, OTHER_OPERATOR, SECOND = SHIPPED
MARK = Chain(REFERENCE)


def _hosts_in(text: str) -> set[str]:
    """The whole host of every ``wss://`` URL printed in ``text``."""
    return set(re.findall(r"wss://([A-Za-z0-9.-]+)", text))


def test_the_shipped_shape_these_tests_stand_on() -> None:
    """Non-vacuity: the first and third defaults are one operator, the second is another."""
    first, other, second = SHIPPED_ENDPOINTS["mainnet"]
    assert first.operator == second.operator != other.operator


# ── the transport ───────────────────────────────────────────────────────────────────────────


class _DroppingSocket:
    """A connection that opens and is lost before any reply: on send, or while reading."""

    def __init__(self, how: str) -> None:
        self.how = how
        self.sent = asyncio.Event()

    async def send(self, _payload: str) -> None:
        if self.how == "send_drop":
            raise OSError("broken pipe")
        self.sent.set()

    async def close(self) -> None:
        return None

    async def recv(self):
        await self.sent.wait()
        if self.how == "silent":
            await asyncio.Event().wait()
        raise OSError("connection reset by peer")


class Net:
    """``up[url]`` answers ``(method, params)``; ``down[url]`` says how that URL fails."""

    def __init__(self, monkeypatch, *, up: dict[str, Any], down: dict[str, str]) -> None:
        self.up, self.down = up, down
        self.calls: list[tuple[str, str]] = []
        self.dialled: list[str] = []
        real_ensure, real_call = ElectrumXClient._ensure_connected, ElectrumXClient._call
        net = self

        async def connect(url: str, *a: Any, **k: Any):
            net.dialled.append(url)
            how = net.down[url]  # a KeyError here: a live URL must never reach the socket layer
            if how == "tls":
                raise ssl.SSLCertVerificationError("Hostname mismatch, certificate is not valid for this host")
            return _DroppingSocket(how)

        async def ensure(client):
            if client._urls[0] not in net.up:
                await real_ensure(client)

        async def call(client, method, params):
            url = client._urls[0]
            net.calls.append((url, method))
            if url not in net.up:
                return await real_call(client, method, params)
            return net.up[url](method, list(params))

        async def assert_chain(client, expected):
            await client._ensure_connected()
            return expected

        monkeypatch.setattr(electrumx.websockets, "connect", connect)
        monkeypatch.setattr(ElectrumXClient, "_ensure_connected", ensure)
        monkeypatch.setattr(ElectrumXClient, "_call", call)
        monkeypatch.setattr(ElectrumXClient, "assert_chain", assert_chain)

    def asked(self, url: str) -> list[str]:
        return [m for u, m in self.calls if u == url]


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for var in ("PYRXD_NETWORK", "PYRXD_ELECTRUMX"):
        monkeypatch.delenv(var, raising=False)


def _mark_answers(**override: Any):
    """An honest server for the real mainnet mark in the block-verification fixture."""
    fake = _server(MARK, **override)  # its dispatch, not its client: the client under test is real

    def answer(method: str, params: list) -> Any:
        coro = fake._call(method, params)
        try:
            coro.send(None)
        except StopIteration as done:
            return done.value
        raise AssertionError("the fixture dispatch does not await")

    return answer


def _cli(tmp_path, *args: str, config: str | None = None):
    path = tmp_path / "c.toml"  # absent: the shipped defaults, as a new install has
    if config is not None:
        path.write_text(config)
    return CliRunner().invoke(cli, ["--wallet", str(tmp_path / "w"), "--config", str(path), *args])


def _verify(tmp_path, *, config: str | None = None, json_out: bool = True):
    head = ["--json"] if json_out else []
    return _cli(tmp_path, *head, "verify", MARK.txid, "--min-confirmations", "6", config=config)


def _servers_config(*urls: str) -> str:
    return 'network = "mainnet"\nelectrumx_servers = [' + ", ".join(f'"{u}"' for u in urls) + "]\n"


# ── verify ──────────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("how", ["tls", "send_drop", "read_drop"])
def test_verify_asks_the_same_operators_next_server(monkeypatch, tmp_path, how: str) -> None:
    _checkpoint(monkeypatch, MARK, MARK.tip)
    net = Net(monkeypatch, up={SECOND: _mark_answers(), OTHER_OPERATOR: _mark_answers()}, down={FIRST: how})
    r = _verify(tmp_path)
    assert r.exit_code == 0, r.output
    anchor = json.loads(r.output)["mark_anchor"]
    assert anchor["source"] == redacted_url(SECOND), "the label must name the server that answered"
    assert anchor["height"] == MARK.height
    # The block proof is asked of the server that answered too, not of the dead one.
    assert anchor["block_verification"]["state"] == "VERIFIED", anchor["block_verification"]["reason"]
    assert anchor["block_verification"]["source"] == redacted_url(SECOND)
    assert net.dialled and net.dialled[0] == FIRST, "the first server is still tried first"
    assert "blockchain.headers.subscribe" not in net.asked(OTHER_OPERATOR)


def test_a_request_that_is_never_answered_is_a_transport_failure(monkeypatch) -> None:
    from pyrxd.cli.glyph_inspect import _is_transport_failure

    url = "wss://silent.example/"
    Net(monkeypatch, up={}, down={url: "silent"})

    async def ask() -> None:
        async with ElectrumXClient([url], timeout=0.05) as client:
            await client.get_tip_height()

    with pytest.raises(NetworkError, match="timed out") as caught:
        asyncio.run(ask())
    assert _is_transport_failure(caught.value)
    assert not _is_transport_failure(_rpc_error(-32603, "internal error"))
    assert not _is_transport_failure(AnchorBindingError("no header binds"))


def _answered_with_a_problem() -> dict[str, dict[str, Any]]:
    return {
        # No header in the window hashes to the named block: AnchorBindingError.
        "binding_error": {"blockchain.block.header": lambda p: MARK.headers[MARK.start].hex()},
        "rpc_error": {"blockchain.headers.subscribe": _rpc_error(-32603, "internal error")},
        "refusal": {"blockchain.headers.subscribe": _rpc_error(1, "excessive resource usage")},
        "malformed": {"blockchain.headers.subscribe": lambda p: {"nothing": 1}},
    }


@pytest.mark.parametrize("case", list(_answered_with_a_problem()))
def test_a_server_that_answered_is_not_replaced(monkeypatch, tmp_path, case: str) -> None:
    bad = _mark_answers(**_answered_with_a_problem()[case])
    net = Net(monkeypatch, up={FIRST: bad, SECOND: _mark_answers(), OTHER_OPERATOR: _mark_answers()}, down={})
    r = _verify(tmp_path, json_out=False)
    assert r.exit_code == 2, r.output
    assert "could not establish which block the mark is in" in r.output
    assert net.asked(SECOND) == [], "an answer is a verdict, not an outage: nobody else is asked"


def test_another_operators_server_is_never_the_fallback(monkeypatch, tmp_path) -> None:
    net = Net(monkeypatch, up={OTHER_OPERATOR: _mark_answers()}, down={FIRST: "tls"})
    r = _verify(tmp_path, config=_servers_config(FIRST, OTHER_OPERATOR), json_out=False)
    assert r.exit_code == 2, r.output
    assert "could not establish which block the mark is in" in r.output
    assert redacted_url(FIRST) in r.output
    assert "blockchain.headers.subscribe" not in net.asked(OTHER_OPERATOR)


def test_when_every_server_of_the_operator_is_down_each_is_named(monkeypatch, tmp_path) -> None:
    net = Net(monkeypatch, up={OTHER_OPERATOR: _mark_answers()}, down={FIRST: "tls", SECOND: "tls"})
    r = _verify(tmp_path, json_out=False)
    assert r.exit_code == 2, r.output
    assert redacted_url(FIRST) in r.output and redacted_url(SECOND) in r.output, r.output
    assert "blockchain.headers.subscribe" not in net.asked(OTHER_OPERATOR)


@pytest.mark.parametrize(
    "lost",
    ["blockchain.block.header", "blockchain.headers.subscribe"],
    ids=["header-reads", "tip-read"],
)
def test_servers_that_were_reached_are_not_called_unreachable(monkeypatch, tmp_path, lost: str) -> None:
    drop = {lost: TransportError("ElectrumX connection lost")}
    Net(monkeypatch, up={FIRST: _mark_answers(**drop), SECOND: _mark_answers(**drop)}, down={})
    r = _verify(tmp_path, json_out=False)
    assert r.exit_code == 2, r.output
    flat = " ".join(r.output.split())
    assert "no endpoint of this operator gave a usable reply" in flat, flat
    assert f"no usable reply from {redacted_url(FIRST)} or {redacted_url(SECOND)}" in flat, flat
    assert "could be reached" not in flat and "is reachable" not in flat, flat
    assert "--electrumx URL" in flat


def test_a_credential_in_a_fallback_url_is_not_printed(monkeypatch, tmp_path) -> None:
    one = "wss://k1.radiant4people.com/?apikey=SEKRITONE"
    two = "wss://k2.radiant4people.com/?apikey=SEKRITTWO"
    Net(monkeypatch, up={OTHER_OPERATOR: _mark_answers()}, down={one: "tls", two: "tls"})
    r = _verify(tmp_path, config=_servers_config(one, OTHER_OPERATOR, two), json_out=False)
    assert r.exit_code == 2, r.output
    assert {"k1.radiant4people.com", "k2.radiant4people.com"} <= _hosts_in(r.output), r.output
    assert "SEKRIT" not in r.output


# ── verify --wave-name ──────────────────────────────────────────────────────────────────────


def _name_case(monkeypatch, tmp_path):
    key = PrivateKey()
    content = b"the release"
    txid, raw = _tx(_signed(content, key))
    mark = _MarkServer({txid: raw}, indexer=True, target=_address(key))
    _fake_walk(monkeypatch, _address(key))

    def answers(**override: Any):
        def answer(method: str, params: list) -> Any:
            if method in override:
                raise override[method]
            if method == "blockchain.transaction.get":
                t, verbose = params
                if not verbose:
                    return mark.raw[t].hex()
                return _run_now(mark.get_transaction_verbose(t))
            if method == "blockchain.headers.subscribe":
                return {"height": TIP, "hex": _run_now(mark.get_block_header(TIP)).hex()}
            if method == "blockchain.block.header":
                return _run_now(mark.get_block_header(params[0])).hex()
            if method == "wave.resolve":
                return _run_now(mark.call_extension(method, params))
            raise _rpc_error(-32601, "unknown method")

        return answer

    def run(config: str | None = None):
        return _cli(tmp_path, "--json", "verify", txid, "--wave-name", NAME, "--min-confirmations", "6", config=config)

    return answers, run


def _run_now(coro):
    try:
        coro.send(None)
    except StopIteration as done:
        return done.value
    raise AssertionError("the fake does not await")


def _name_at_mark(output: str) -> dict:
    return json.loads(output)["records"][0]["name_at_mark"]


def test_wave_name_uses_the_first_operators_second_server(monkeypatch, tmp_path) -> None:
    answers, run = _name_case(monkeypatch, tmp_path)
    Net(monkeypatch, up={SECOND: answers(), OTHER_OPERATOR: answers()}, down={FIRST: "tls"})
    r = run()
    assert r.exit_code == 0, r.output
    nam = _name_at_mark(r.output)
    assert nam["form"] == 2, nam
    assert nam["chain"]["discovery_source"] == redacted_url(SECOND)
    assert nam["chain"]["tip_source"] == redacted_url(OTHER_OPERATOR)
    assert sorted(nam["heights"]["agreed_by"]) == sorted(map(redacted_url, [SECOND, OTHER_OPERATOR]))


def test_wave_name_does_the_same_for_the_second_side(monkeypatch, tmp_path) -> None:
    a, b1, b2 = "wss://a.alpha.example/", "wss://b1.beta.example/", "wss://b2.beta.example/"
    answers, run = _name_case(monkeypatch, tmp_path)
    Net(monkeypatch, up={a: answers(), b2: answers()}, down={b1: "tls"})
    r = run(_servers_config(a, b1, b2))
    assert r.exit_code == 0, r.output
    nam = _name_at_mark(r.output)
    assert nam["chain"]["discovery_source"] == redacted_url(a) and nam["chain"]["tip_source"] == redacted_url(b2)


def test_wave_name_does_not_replace_a_server_that_answered(monkeypatch, tmp_path) -> None:
    answers, run = _name_case(monkeypatch, tmp_path)
    bad = answers(**{"blockchain.headers.subscribe": _rpc_error(-32603, "internal error")})
    net = Net(monkeypatch, up={FIRST: bad, SECOND: answers(), OTHER_OPERATOR: answers()}, down={})
    r = run()
    assert r.exit_code != 0, r.output
    assert net.asked(SECOND) == []


def test_wave_name_never_takes_the_other_operator_for_the_first_side(monkeypatch, tmp_path) -> None:
    answers, run = _name_case(monkeypatch, tmp_path)
    Net(monkeypatch, up={OTHER_OPERATOR: answers()}, down={FIRST: "tls", SECOND: "tls"})
    r = run()
    assert r.exit_code != 0, r.output
    assert redacted_url(FIRST) in r.output and redacted_url(SECOND) in r.output


# ── setup ───────────────────────────────────────────────────────────────────────────────────


def _setup(monkeypatch, tmp_path, *head: str):
    monkeypatch.setattr(config_module, "DEFAULT_CONFIG_PATH", tmp_path / "c.toml")
    monkeypatch.setattr("pyrxd.cli.setup_cmd._probe_local_node", lambda: False)
    return _cli(tmp_path, *head, "setup", "--no-interactive")


def _tip_only(method: str, params: list) -> Any:
    assert method == "blockchain.headers.subscribe"
    return {"height": MARK.tip, "hex": MARK.headers[MARK.tip].hex()}


def test_setup_reports_the_server_that_answered(monkeypatch, tmp_path) -> None:
    Net(monkeypatch, up={OTHER_OPERATOR: _tip_only, SECOND: _tip_only}, down={FIRST: "tls"})
    r = _setup(monkeypatch, tmp_path, "--json")
    assert r.exit_code == 0, r.output
    payload = json.loads(r.output[r.output.find("{") :])
    assert payload["electrumx_reachable"] is True
    assert payload["electrumx_url"] == redacted_url(FIRST)
    assert payload["electrumx_answered_url"] == redacted_url(OTHER_OPERATOR), "the configured order"
    human = _setup(monkeypatch, tmp_path).output
    assert f"electrumx: {redacted_url(OTHER_OPERATOR)} reachable" in human
    assert "ElectrumX not reachable" not in human


def test_setup_with_every_server_down_says_so(monkeypatch, tmp_path) -> None:
    Net(monkeypatch, up={}, down=dict.fromkeys(SHIPPED, "tls"))
    r = _setup(monkeypatch, tmp_path, "--json")
    payload = json.loads(r.output[r.output.find("{") :])
    assert payload["electrumx_reachable"] is False and payload["electrumx_answered_url"] == ""
    human = _setup(monkeypatch, tmp_path).output
    assert "NOT reachable" in human and all(redacted_url(u) in human for u in SHIPPED), human


# ── a drop AFTER the server answered the first reads ────────────────────────────────────────


def _lost() -> TransportError:
    return TransportError("ElectrumX connection lost")


def _two_of_one_operator(monkeypatch, **first: Any) -> Net:
    _checkpoint(monkeypatch, MARK, MARK.tip)
    return Net(
        monkeypatch,
        up={FIRST: _mark_answers(**first), SECOND: _mark_answers(), OTHER_OPERATOR: _mark_answers()},
        down={},
    )


def test_a_drop_on_every_header_read_fails_over(monkeypatch, tmp_path) -> None:
    net = _two_of_one_operator(monkeypatch, **{"blockchain.block.header": _lost()})
    r = _verify(tmp_path)
    assert r.exit_code == 0, r.output
    anchor = json.loads(r.output)["mark_anchor"]
    assert anchor["source"] == redacted_url(SECOND) and anchor["height"] == MARK.height
    assert anchor["block_verification"]["state"] == "VERIFIED", anchor["block_verification"]["reason"]
    assert "blockchain.headers.subscribe" not in net.asked(OTHER_OPERATOR)


def _header_reads(then: BaseException):
    """The first header read is served (and does not match); the rest raise *then*."""
    count = []

    def answer(params: list) -> str:
        count.append(1)
        if len(count) == 1:
            return MARK.headers[MARK.start].hex()
        raise then

    return answer


@pytest.mark.parametrize(
    "header",
    [_header_reads(_lost()), _rpc_error(-32603, "internal error")],
    ids=["one-header-served-then-lost", "error-reply"],
)
def test_a_server_that_replied_about_headers_is_not_replaced(monkeypatch, tmp_path, header) -> None:
    net = _two_of_one_operator(monkeypatch, **{"blockchain.block.header": header})
    r = _verify(tmp_path, json_out=False)
    assert r.exit_code == 2, r.output
    assert "the endpoint answered" in r.output
    assert net.asked(SECOND) == []


def test_with_no_other_server_a_header_drop_is_not_called_an_answer(monkeypatch, tmp_path) -> None:
    _two_of_one_operator(monkeypatch, **{"blockchain.block.header": _lost()})
    r = _verify(tmp_path, config=_servers_config(FIRST), json_out=False)
    assert r.exit_code == 2, r.output
    assert "answered" not in r.output, r.output
    assert "no usable reply" in r.output and redacted_url(FIRST) in r.output


@pytest.mark.parametrize(
    "method",
    ["blockchain.transaction.get_merkle", "blockchain.transaction.id_from_pos", "blockchain.block.headers"],
)
def test_a_drop_during_the_block_proof_fails_over(monkeypatch, tmp_path, method: str) -> None:
    net = _two_of_one_operator(monkeypatch, **{method: _lost()})
    r = _verify(tmp_path)
    assert r.exit_code == 0, r.output
    anchor = json.loads(r.output)["mark_anchor"]
    assert anchor["source"] == redacted_url(FIRST), "the anchor came from the first server"
    assert anchor["block_verification"]["state"] == "VERIFIED", anchor["block_verification"]["reason"]
    assert anchor["block_verification"]["source"] == redacted_url(SECOND)
    assert method not in net.asked(OTHER_OPERATOR)


def test_an_error_reply_during_the_block_proof_is_not_replaced(monkeypatch, tmp_path) -> None:
    method = "blockchain.transaction.get_merkle"
    net = _two_of_one_operator(monkeypatch, **{method: _rpc_error(-32603, "internal error")})
    r = _verify(tmp_path)
    assert r.exit_code == 0, r.output
    assert json.loads(r.output)["mark_anchor"]["block_verification"]["state"] == "NOT VERIFIED"
    assert net.asked(SECOND) == []


def test_when_the_fallback_replies_with_an_error_both_are_reported(monkeypatch, tmp_path) -> None:
    bad = _mark_answers(**{"blockchain.headers.subscribe": _rpc_error(-32603, "internal error")})
    Net(monkeypatch, up={SECOND: bad, OTHER_OPERATOR: _mark_answers()}, down={FIRST: "tls"})
    r = _verify(tmp_path, json_out=False)
    assert r.exit_code == 2, r.output
    flat = " ".join(r.output.split())
    assert f"the read from {redacted_url(SECOND)} failed" in flat, flat
    assert f"no usable reply from {redacted_url(FIRST)}" in flat, flat
    assert "is reachable" not in flat


def test_the_proof_goes_to_a_fallback_whose_url_is_changed_by_sanitising(monkeypatch, tmp_path) -> None:
    odd = "wss://odd\u00ad.radiant4people.com/"
    _checkpoint(monkeypatch, MARK, MARK.tip)
    # FIRST gives no reply to the anchor lookup, and would REPLY to the proof with an error,
    # which is not failed over: asking it for the proof would leave the block NOT VERIFIED.
    first = _mark_answers(
        **{
            "blockchain.headers.subscribe": _lost(),
            "blockchain.transaction.get_merkle": _rpc_error(-32603, "internal error"),
        }
    )
    net = Net(monkeypatch, up={FIRST: first, odd: _mark_answers()}, down={})
    r = _verify(tmp_path, config=_servers_config(FIRST, odd))
    assert r.exit_code == 0, r.output
    assert json.loads(r.output)["mark_anchor"]["block_verification"]["state"] == "VERIFIED"
    assert "blockchain.transaction.get_merkle" not in net.asked(FIRST)


THIRD = "wss://electrumx3.radiant4people.com:50022/"


def _three_of_one_operator(monkeypatch, *, first: dict, second: dict) -> Net:
    _checkpoint(monkeypatch, MARK, MARK.tip)
    return Net(
        monkeypatch,
        up={FIRST: _mark_answers(**first), SECOND: _mark_answers(**second), THIRD: _mark_answers()},
        down={},
    )


def _proof(tmp_path) -> dict:
    r = _verify(tmp_path, config=_servers_config(FIRST, SECOND, THIRD))
    assert r.exit_code == 0, r.output
    return json.loads(r.output)["mark_anchor"]["block_verification"]


_PROOF_METHODS = [
    "blockchain.transaction.get_merkle",
    "blockchain.transaction.id_from_pos",
    "blockchain.block.headers",
]


def test_a_failed_over_proof_takes_nothing_from_the_first_server(monkeypatch, tmp_path) -> None:
    net = _two_of_one_operator(monkeypatch, **{_PROOF_METHODS[-1]: _lost()})
    r = _verify(tmp_path)
    assert r.exit_code == 0, r.output
    assert json.loads(r.output)["mark_anchor"]["block_verification"]["source"] == redacted_url(SECOND)
    assert [m for m in net.asked(SECOND) if m in _PROOF_METHODS] == _PROOF_METHODS, "every part, asked again"


def test_an_error_reply_among_lost_header_reads_is_an_answer(monkeypatch, tmp_path) -> None:
    count: list[int] = []

    def header(params: list) -> str:
        count.append(1)
        raise _rpc_error(-32603, "internal error") if len(count) == 1 else _lost()

    net = _two_of_one_operator(monkeypatch, **{"blockchain.block.header": header})
    r = _verify(tmp_path, json_out=False)
    assert r.exit_code == 2, r.output
    assert "the endpoint answered" in r.output and len(count) > 1
    assert net.asked(SECOND) == []


def test_the_proof_tries_every_server_of_the_operator(monkeypatch, tmp_path) -> None:
    drop = {"blockchain.transaction.get_merkle": _lost()}
    _three_of_one_operator(monkeypatch, first=drop, second=drop)
    proof = _proof(tmp_path)
    assert proof["state"] == "VERIFIED", proof["reason"]
    assert proof["source"] == redacted_url(THIRD)


def test_one_servers_silence_is_not_carried_to_the_next(monkeypatch, tmp_path) -> None:
    method = "blockchain.transaction.get_merkle"
    net = _three_of_one_operator(
        monkeypatch, first={method: _lost()}, second={method: _rpc_error(-32603, "internal error")}
    )
    proof = _proof(tmp_path)
    assert proof["state"] == "NOT VERIFIED" and proof["source"] == redacted_url(SECOND)
    assert net.asked(THIRD) == []
    assert redacted_url(FIRST) in proof["reason"], "the first server's failure is still named"


def test_the_final_reason_names_every_server_the_proof_was_asked_of(monkeypatch, tmp_path) -> None:
    # The anchor comes from SECOND, whose proof drops; the proof then goes back to FIRST, which
    # drops too. The reason must not hide SECOND's failure.
    method = "blockchain.transaction.get_merkle"
    _checkpoint(monkeypatch, MARK, MARK.tip)
    first = _mark_answers(**{"blockchain.headers.subscribe": _lost(), method: _lost()})
    Net(monkeypatch, up={FIRST: first, SECOND: _mark_answers(**{method: _lost()})}, down={})
    r = _verify(tmp_path)
    assert r.exit_code == 0, r.output
    proof = json.loads(r.output)["mark_anchor"]["block_verification"]
    assert proof["state"] == "NOT VERIFIED" and proof["source"] == redacted_url(FIRST)
    assert redacted_url(FIRST) in proof["reason"] and redacted_url(SECOND) in proof["reason"], proof["reason"]


def _bad_branch() -> dict:
    wrong = copy.deepcopy(MARK.merkle)
    wrong["merkle"][0] = "11" * 32
    return wrong


def test_a_contradicting_proof_from_a_fallback_blames_no_single_server(monkeypatch, tmp_path) -> None:
    method = "blockchain.transaction.get_merkle"
    _checkpoint(monkeypatch, MARK, MARK.tip)
    Net(
        monkeypatch,
        up={FIRST: _mark_answers(**{method: _lost()}), SECOND: _mark_answers(**{method: lambda p: _bad_branch()})},
        down={},
    )
    r = _verify(tmp_path, config=_servers_config(FIRST, SECOND), json_out=False)
    assert r.exit_code == 2, r.output
    flat = " ".join(r.output.split())
    assert f"the block proof {redacted_url(SECOND)} served contradicts" in flat, flat
    assert "server's own proof" not in flat and "it reported" not in flat, flat


def test_a_contradicting_proof_is_not_replaced(monkeypatch, tmp_path) -> None:
    net = _two_of_one_operator(monkeypatch, **{"blockchain.transaction.get_merkle": lambda p: _bad_branch()})
    r = _verify(tmp_path, json_out=False)
    assert r.exit_code == 2, r.output
    assert "could not establish which block" in r.output
    assert net.asked(SECOND) == []


def test_only_a_not_verified_outcome_is_replaced(monkeypatch, tmp_path) -> None:
    """The verifier today answers a failed fetch with NOT VERIFIED only, so another outcome is
    manufactured here: whatever it says after a lost request, nobody else is asked."""
    from dataclasses import replace

    from pyrxd.glyph import mark_block

    real = mark_block.verify_with_fetched

    def verify(**k: Any):
        got = real(**k)
        if k["failed"] and isinstance(got, mark_block.BlockVerification):
            return replace(got, state=mark_block.CONTRADICTED)
        return got

    monkeypatch.setattr(mark_block, "verify_with_fetched", verify)
    net = _two_of_one_operator(monkeypatch, **{"blockchain.transaction.get_merkle": _lost()})
    r = _verify(tmp_path, json_out=False)
    assert r.exit_code == 2, r.output
    assert net.asked(SECOND) == []


# ── which URLs may be a fallback ────────────────────────────────────────────────────────────


def _declared(*entries: tuple[str, str]) -> str:
    tables = ", ".join(f'{{ url = "{url}", operator = "{op}" }}' for url, op in entries)
    return f'network = "mainnet"\nelectrumx_servers = [{tables}]\n'


def test_one_domain_declared_two_operators_is_never_a_fallback(monkeypatch, tmp_path) -> None:
    one, two = "wss://one.alpha.example/", "wss://two.alpha.example/"
    net = Net(monkeypatch, up={two: _mark_answers()}, down={one: "tls"})
    r = _verify(tmp_path, config=_declared((one, "acme"), (two, "someone-else")), json_out=False)
    assert r.exit_code == 2, r.output
    assert "blockchain.headers.subscribe" not in net.asked(two)


def test_two_domains_declared_one_operator_do_fail_over(monkeypatch, tmp_path) -> None:
    one, two = "wss://one.alpha.example/", "wss://two.beta.example/"
    _checkpoint(monkeypatch, MARK, MARK.tip)
    Net(monkeypatch, up={two: _mark_answers()}, down={one: "tls"})
    r = _verify(tmp_path, config=_declared((one, "acme"), (two, "acme")))
    assert r.exit_code == 0, r.output
    assert json.loads(r.output)["mark_anchor"]["source"] == redacted_url(two)


def _track_created(monkeypatch) -> list[FailoverElectrumXClient]:
    """Every client from the moment it is BUILT, so one that is used but never entered is seen."""
    created: list[FailoverElectrumXClient] = []
    real_init = FailoverElectrumXClient.__init__

    def init(self, *a: Any, **k: Any) -> None:
        real_init(self, *a, **k)
        created.append(self)

    monkeypatch.setattr(FailoverElectrumXClient, "__init__", init)
    return created


def _still_connected(created: list[FailoverElectrumXClient]) -> list[list[str]]:
    """The URLs of the clients that still hold a member client; ``close`` drops them all."""
    return [[e.url for e in c._profile.endpoints] for c in created if c._clients]


def test_wave_name_closes_every_client_it_opens(monkeypatch, tmp_path) -> None:
    answers, run = _name_case(monkeypatch, tmp_path)
    Net(monkeypatch, up={SECOND: answers(), OTHER_OPERATOR: answers()}, down={FIRST: "tls"})
    created = _track_created(monkeypatch)
    r = run()
    assert r.exit_code == 0, r.output
    assert len(created) >= 3
    assert _still_connected(created) == []


def test_the_block_proof_failover_closes_every_client_it_opens(monkeypatch, tmp_path) -> None:
    _two_of_one_operator(monkeypatch, **{"blockchain.transaction.get_merkle": _lost()})
    created = _track_created(monkeypatch)
    r = _verify(tmp_path)
    assert r.exit_code == 0, r.output
    assert json.loads(r.output)["mark_anchor"]["block_verification"]["source"] == redacted_url(SECOND)
    assert len(created) >= 3
    assert _still_connected(created) == []


# ── what the shipped client raises ──────────────────────────────────────────────────────────


class _ReplySocket:
    """Takes the request, then delivers ``reply(request_id)`` once."""

    def __init__(self, reply) -> None:
        self.reply = reply
        self.sent: asyncio.Queue[int] = asyncio.Queue()

    async def send(self, payload: str) -> None:
        self.sent.put_nowait(json.loads(payload)["id"])

    async def recv(self):
        return self.reply(await self.sent.get())

    async def close(self) -> None:
        return None


class _StuckSend(_ReplySocket):
    async def send(self, _payload: str) -> None:
        await asyncio.Event().wait()


def _raised_by_a_request(monkeypatch, socket, *, timeout: float = 2.0) -> BaseException:
    async def connect(*a: Any, **k: Any):
        if isinstance(socket, BaseException):
            raise socket
        return socket

    monkeypatch.setattr(electrumx.websockets, "connect", connect)

    async def ask() -> None:
        async with ElectrumXClient(["wss://x.example/"], timeout=timeout) as client:
            await client.get_tip_height()

    with pytest.raises(NetworkError) as caught:
        asyncio.run(ask())
    return caught.value


def test_a_send_that_times_out_is_a_transport_error(monkeypatch) -> None:
    err = _raised_by_a_request(monkeypatch, _StuckSend(None), timeout=0.05)
    # Which of the two send messages depends on the interpreter: `asyncio.TimeoutError` is an
    # `OSError` from 3.11, so the send-error clause takes it first.
    assert isinstance(err, TransportError) and "send" in str(err), repr(err)


def test_a_connection_that_is_not_available_is_a_transport_error(monkeypatch) -> None:
    async def nothing(self) -> None:
        return None

    async def ask() -> None:
        await ElectrumXClient(["wss://x.example/"]).get_tip_height()

    monkeypatch.setattr(ElectrumXClient, "_ensure_connected", nothing)
    with pytest.raises(TransportError, match="not available"):
        asyncio.run(ask())


def test_a_pin_mismatch_is_not_a_transport_error(monkeypatch) -> None:
    def mismatch(*a: Any, **k: Any) -> None:
        raise TlsPinMismatchError("pin mismatch")

    async def connect(*a: Any, **k: Any):
        return _ReplySocket(None)

    monkeypatch.setattr(electrumx.websockets, "connect", connect)
    monkeypatch.setattr(electrumx, "verify_connection_pin", mismatch)

    async def ask() -> None:
        async with ElectrumXClient(["wss://x.example/"], spki_pins=["sha256/" + "A" * 43 + "="]) as client:
            await client.get_tip_height()

    with pytest.raises(NetworkError) as caught:
        asyncio.run(ask())
    assert type(caught.value) is TlsPinMismatchError, repr(caught.value)


@pytest.mark.parametrize(
    "reply, says",
    [
        (lambda i: "x" * (electrumx._MAX_RESPONSE_BYTES + 1), "maximum allowed size"),
        (lambda i: "[" * 200_000, "nested too deeply"),
        (lambda i: json.dumps({"id": i}), "missing 'result'"),
    ],
    ids=["oversized", "too-deep", "no-result"],
)
def test_a_reply_the_client_refuses_is_not_a_transport_error(monkeypatch, reply, says: str) -> None:
    err = _raised_by_a_request(monkeypatch, _ReplySocket(reply))
    assert says in str(err) and not isinstance(err, TransportError), repr(err)


# ── setup: redaction, and the probe order ───────────────────────────────────────────────────

_CRED_ONE = "wss://k1.radiant4people.com/?apikey=SEKRITONE"
_CRED_TWO = "wss://k2.radiant4people.com/?apikey=SEKRITTWO"


def test_setup_redacts_the_urls_it_could_not_reach(monkeypatch, tmp_path) -> None:
    Net(monkeypatch, up={}, down={_CRED_ONE: "tls", _CRED_TWO: "tls"})
    (tmp_path / "c.toml").write_text(_servers_config(_CRED_ONE, _CRED_TWO))
    out = _setup(monkeypatch, tmp_path).output
    assert "NOT reachable" in out and {"k1.radiant4people.com", "k2.radiant4people.com"} <= _hosts_in(out), out
    assert "SEKRIT" not in out, out


def test_setup_redacts_the_urls_it_skipped(monkeypatch, tmp_path) -> None:
    Net(monkeypatch, up={_CRED_TWO: _tip_only}, down={_CRED_ONE: "tls"})
    (tmp_path / "c.toml").write_text(_servers_config(_CRED_ONE, _CRED_TWO))
    out = _setup(monkeypatch, tmp_path).output
    assert "(skipped " in out and {"k1.radiant4people.com"} <= _hosts_in(out), out
    assert "SEKRIT" not in out, out


def test_setup_asks_the_first_alone_then_the_others_at_once(monkeypatch) -> None:
    from pyrxd.cli import setup_cmd

    asked: list[str] = []
    both_asked = asyncio.Event()

    async def probe(url: str) -> bool:
        asked.append(url)
        if url == "b":
            # Only returns if "c" is asked while "b" is still waiting.
            await asyncio.wait_for(both_asked.wait(), timeout=1)
        if url == "c":
            both_asked.set()
        return url != "a"

    monkeypatch.setattr(setup_cmd, "_probe_electrumx", probe)
    assert asyncio.run(setup_cmd._first_reachable(["a", "b", "c"])) == "b", "configured order, not fastest"
    assert asked == ["a", "b", "c"]
    asked.clear()
    assert asyncio.run(setup_cmd._first_reachable(["b2", "c"])) == "b2" and asked == ["b2"]


def test_setup_cancels_the_probes_it_no_longer_needs(monkeypatch) -> None:
    from pyrxd.cli import setup_cmd

    state: list[str] = []

    async def probe(url: str) -> bool:
        if url == "c":
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                state.append("cancelled")
                raise
        return url == "b"

    async def run() -> None:
        assert await asyncio.wait_for(setup_cmd._first_reachable(["a", "b", "c"]), timeout=2) == "b"
        # Read inside the loop: `asyncio.run` cancels whatever is left when it returns.
        assert state == ["cancelled"]

    monkeypatch.setattr(setup_cmd, "_probe_electrumx", probe)
    asyncio.run(run())
