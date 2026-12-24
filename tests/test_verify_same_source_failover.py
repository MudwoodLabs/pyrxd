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
import json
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
from pyrxd.network.redaction import redacted_url
from pyrxd.network.registry import SHIPPED_ENDPOINTS
from pyrxd.security.errors import NetworkError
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


def test_a_credential_in_a_fallback_url_is_not_printed(monkeypatch, tmp_path) -> None:
    one = "wss://k1.radiant4people.com/?apikey=SEKRITONE"
    two = "wss://k2.radiant4people.com/?apikey=SEKRITTWO"
    Net(monkeypatch, up={OTHER_OPERATOR: _mark_answers()}, down={one: "tls", two: "tls"})
    r = _verify(tmp_path, config=_servers_config(one, OTHER_OPERATOR, two), json_out=False)
    assert r.exit_code == 2, r.output
    assert "k1.radiant4people.com" in r.output and "k2.radiant4people.com" in r.output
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
