"""The shipped checkpoint table, and the script that is the only thing allowed to write it.

The table is trust: a wrong entry degrades honest marks, an attacker-chosen one would verify a
forged chain. So beyond its shape, this asserts the file is EXACTLY what the refresh script renders
from the file's own recorded inputs — a hand-edit anywhere (an entry, the docstring's statement of
who vouched for it) fails here — and that the script refuses on every disagreement it promises to.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import re
import socket
import ssl
from pathlib import Path

import pytest

from pyrxd.constants import GENESIS_BLOCK_HASHES
from pyrxd.network.source_identity import source_key
from pyrxd.security import errors
from pyrxd.security.errors import NetworkError
from pyrxd.spv import radiant_checkpoints as cp

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "refresh_radiant_checkpoints", ROOT / "scripts" / "refresh_radiant_checkpoints.py"
)
assert _spec and _spec.loader
refresh = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(refresh)

MAINNET = cp.CHECKPOINTS["mainnet"]

#: The recorded last-interval work, as the renderer takes it (the byte-identity test re-renders from it).
_WORK = dict(
    last_interval_max_work=cp.LAST_INTERVAL_MAX_WORK["mainnet"],
    last_interval_max_work_height=cp.LAST_INTERVAL_MAX_WORK_HEIGHT["mainnet"],
    newest_checkpoint_work=cp.NEWEST_CHECKPOINT_WORK["mainnet"],
    newest_checkpoint_header=cp.NEWEST_CHECKPOINT_HEADER["mainnet"],
)


def test_mainnet_is_not_empty_and_other_networks_are() -> None:
    """Non-vacuity for everything below; and regtest/testnet must DEGRADE, so they carry none."""
    assert len(MAINNET) >= 200
    assert cp.CHECKPOINTS["testnet"] == ()
    assert cp.CHECKPOINTS["regtest"] == ()


def test_entries_are_every_2016_blocks_from_genesis() -> None:
    assert cp.CHECKPOINT_INTERVAL == 2016
    assert [h for h, _ in MAINNET] == list(range(0, 2016 * len(MAINNET), 2016))


def test_block_zero_is_the_genesis_pyrxd_already_declares() -> None:
    """A known answer from an independent source (``pyrxd.constants``, used by ``assert_chain``)."""
    assert MAINNET[0] == (0, GENESIS_BLOCK_HASHES["mainnet"])


def test_hashes_are_lowercase_hex_and_distinct() -> None:
    assert all(re.fullmatch(r"[0-9a-f]{64}", h) for _, h in MAINNET)
    assert len({h for _, h in MAINNET}) == len(MAINNET)


def test_every_entry_was_deep_when_pinned() -> None:
    assert all(cp.PINNED_AT_TIP["mainnet"] - h >= cp.MIN_DEPTH_BELOW_TIP > refresh.MAX_REORG_DEPTH for h, _ in MAINNET)
    assert cp.PINNED_AT_TIP["mainnet"] - MAINNET[-1][0] < cp.MIN_DEPTH_BELOW_TIP + 2016, "a whole interval was skipped"


def test_the_table_was_confirmed_by_the_maintainers_node() -> None:
    """Regenerated with ``--node-cli`` (most recently on ``GENERATED_UTC``): the maintainer's
    Radiant Core node was a further source, and ``reconcile`` refuses the write unless every source
    answers every height alike. A later ``--write`` WITHOUT the node flips both of these back, and this test fails."""
    assert cp.NODE_CONFIRMED == {"mainnet": True}
    doc = " ".join((cp.__doc__ or "").split())
    ordinal = {2: "third", 3: "fourth"}[len(cp.SOURCES["mainnet"])]
    assert f"maintainer was a {ordinal}, REQUIRED source: on {cp.GENERATED_UTC}" in doc
    assert "``radiant-cli getblockhash <height>`` for every entry" in doc
    assert "NO node" not in doc
    assert cp.SOURCES["mainnet"], "SOURCES lists the ElectrumX servers that agreed"
    assert all(u.startswith("wss://") for u in cp.SOURCES["mainnet"]), "the node is not one of SOURCES"


def test_a_table_written_without_a_node_says_so() -> None:
    """The other branch of the renderer: no node, no claim of one."""
    text = refresh.render_module(
        MAINNET[:1],
        servers=("wss://a/", "wss://b/"),
        node_cli=None,
        pinned_at_tip=5000,
        min_depth=1000,
        generated_utc="2026-01-01",
        **_WORK,
    )
    assert "NO node run by pyrxd's maintainer was consulted" in text
    assert 'NODE_CONFIRMED: dict[str, bool] = {"mainnet": False}' in text
    assert "REQUIRED" not in text


def test_the_file_is_exactly_what_the_script_renders() -> None:
    """No hand-edits: re-render from the recorded inputs and compare byte for byte."""
    text = refresh.render_module(
        MAINNET,
        servers=cp.SOURCES["mainnet"],
        node_cli="recorded" if cp.NODE_CONFIRMED["mainnet"] else None,
        pinned_at_tip=cp.PINNED_AT_TIP["mainnet"],
        min_depth=cp.MIN_DEPTH_BELOW_TIP,
        generated_utc=cp.GENERATED_UTC,
        **_WORK,
    )
    assert text == (ROOT / "src/pyrxd/spv/radiant_checkpoints.py").read_text(encoding="utf-8")


def test_the_sources_are_shipped_defaults_of_at_least_two_operators() -> None:
    """The table records the servers that ACTUALLY agreed when it was generated. Each is one pyrxd
    ships, and together they span two operators. They need not be every default: a default added
    since (a second server of an operator already listed) was not asked, and listing it here
    would claim a confirmation that never happened. The next regeneration asks every default."""
    from pyrxd.network.registry import DEFAULT_ENDPOINTS

    recorded = cp.SOURCES["mainnet"]
    assert set(recorded) <= set(DEFAULT_ENDPOINTS["mainnet"])
    assert len({source_key(u) for u in recorded}) >= 2


def test_reconcile_counts_operators_not_urls() -> None:
    """Two servers of one operator are one source: they cannot be the two a table needs."""
    one_op = {
        "wss://electrumx.radiant4people.com:50022/": {0: G, 2016: A},
        "wss://electrumx2.radiant4people.com:50022/": {0: G, 2016: A},
    }
    with pytest.raises(refresh.Disagreement, match="different operators"):
        refresh.reconcile(one_op, [0, 2016], G)


@pytest.mark.parametrize(
    "second",
    ["wss://electrumx.radiantcore.org/", "node"],
)
def test_reconcile_accepts_a_second_operator_or_the_node(second) -> None:
    """The honest pair: a server of another operator, or the maintainer's node, is a second source."""
    answers = {"wss://electrumx.radiant4people.com:50022/": {0: G, 2016: A}, second: {0: G, 2016: A}}
    assert refresh.reconcile(answers, [0, 2016], G) == [(0, G), (2016, A)]


def test_the_rendered_prose_counts_the_servers_it_lists() -> None:
    """Three servers must not render as "both servers" or "any of the three"."""
    three = ("wss://a.example/", "wss://b.example/", "wss://c.example/")
    with_node = refresh.render_module(
        MAINNET[:1],
        servers=three,
        node_cli="x",
        pinned_at_tip=5000,
        min_depth=1000,
        generated_utc="2026-01-01",
        **_WORK,
    )
    flat = " ".join(with_node.split())
    assert "all three servers agreed on every entry" in flat
    assert "it agreed with all three servers on every one" in flat
    assert "was a fourth, REQUIRED source" in flat
    assert "any of the four would have refused" in flat
    assert "both servers" not in flat and "of the three" not in flat
    no_node = " ".join(
        refresh.render_module(
            MAINNET[:1],
            servers=three,
            node_cli=None,
            pinned_at_tip=5000,
            min_depth=1000,
            generated_utc="2026-01-01",
            **_WORK,
        ).split()
    )
    assert "rests on the three public servers alone. All are ElectrumX" in no_node
    assert "the two public" not in no_node


# ── the refresh script's refusals, each paired with the honest case ─────────────────────────

G = GENESIS_BLOCK_HASHES["mainnet"]
A = "aa" * 32
B = "bb" * 32


def test_reconcile_accepts_agreeing_sources() -> None:
    assert refresh.reconcile({"s1": {0: G, 2016: A}, "s2": {0: G, 2016: A}}, [0, 2016], G) == [(0, G), (2016, A)]


@pytest.mark.parametrize(
    ("answers", "match"),
    [
        ({"s1": {0: G, 2016: A}}, "at least two sources"),
        ({"s1": {0: G, 2016: A}, "s2": {0: G, 2016: B}}, "disagree at height 2016"),
        ({"s1": {0: G, 2016: A}, "s2": {0: G}}, "no usable hash for height 2016"),
        ({"s1": {0: G, 2016: A}, "s2": {0: G, 2016: A.upper()}}, "no usable hash"),
        ({"s1": {0: A, 2016: A}, "s2": {0: A, 2016: A}}, "not the declared mainnet genesis"),
    ],
    ids=["one_source", "disagree", "missing", "uppercase", "wrong_genesis"],
)
def test_reconcile_refuses(answers: dict, match: str) -> None:
    with pytest.raises(refresh.Disagreement, match=match):
        refresh.reconcile(answers, [0, 2016], G)


def test_checkpoint_heights_respect_the_depth() -> None:
    assert refresh.checkpoint_heights(5032, 1000) == [0, 2016, 4032]  # 4032 is exactly 1000 deep
    assert refresh.checkpoint_heights(5031, 1000) == [0, 2016]  # one block short
    assert refresh.checkpoint_heights(999, 1000) == []


def test_the_node_hook_asks_getblockcount_and_getblockhash() -> None:
    """The documented node-signer hook, run against a fake ``radiant-cli`` (no network)."""
    calls = []

    class Done:
        def __init__(self, out: str) -> None:
            self.stdout = out + "\n"

    def run(argv: list[str], **kwargs: object) -> Done:
        calls.append(argv)
        assert kwargs["check"] is True
        return Done("12345" if argv[-1] == "getblockcount" else A.upper())

    tip, got = refresh.node_hashes(["ssh", "node.example.com", "radiant-cli"], [0, 2016], run=run)
    assert tip == 12345
    assert got == {0: A, 2016: A}
    assert calls[0] == ["ssh", "node.example.com", "radiant-cli", "getblockcount"]
    assert calls[1] == ["ssh", "node.example.com", "radiant-cli", "getblockhash", "0"]


# --------------------------------------------------------------------------- the last interval's work


def test_the_shipped_last_interval_work_is_consistent() -> None:
    """The recorded numbers describe the table's last interval: the hardest header lies in it, carries
    at least the checkpoint's own work, and the gate prices mainnet at the pow limit the script used."""
    from pyrxd.gravity import funding_spv

    lo, hi = MAINNET[-2][0], MAINNET[-1][0]
    assert lo <= cp.LAST_INTERVAL_MAX_WORK_HEIGHT["mainnet"] <= hi
    assert cp.LAST_INTERVAL_MAX_WORK["mainnet"] >= cp.NEWEST_CHECKPOINT_WORK["mainnet"] > 0
    assert funding_spv.MAINNET_CHAIN.pow_limit == refresh.MAINNET_POW_LIMIT
    assert funding_spv.MAINNET_CHAIN.last_interval_max_work == cp.LAST_INTERVAL_MAX_WORK["mainnet"]
    assert funding_spv.MAINNET_CHAIN.newest_checkpoint_work == cp.NEWEST_CHECKPOINT_WORK["mainnet"]


def _interval() -> tuple[dict[int, bytes], list[tuple[int, str]]]:
    """REAL mainnet headers 460,564..460,570 (the recorded fixture), checkpoints at both ends."""
    from pyrxd.hash import radiant_block_hash
    from tests.test_mark_block_verification import MARKS

    headers = {h: MARKS["reference_460572"].headers[h] for h in range(460_564, 460_571)}
    return headers, [(460_564, radiant_block_hash(headers[460_564])), (460_570, radiant_block_hash(headers[460_570]))]


def test_reconcile_interval_finds_the_hardest_header_when_every_source_agrees() -> None:
    from pyrxd.spv.radiant import radiant_header_work

    headers, table = _interval()
    got = refresh.reconcile_interval({"s1": headers, "node": dict(headers)}, table)
    works = {h: radiant_header_work(b, pow_limit=refresh.MAINNET_POW_LIMIT) for h, b in headers.items()}
    best = max(works.values())
    assert got == (best, min(h for h, w in works.items() if w == best), works[460_570])


def test_reconcile_interval_refuses_disagreement_a_gap_and_a_broken_link() -> None:
    headers, table = _interval()
    flipped = bytes(headers[460_566][:-1]) + bytes([headers[460_566][-1] ^ 1])
    with pytest.raises(refresh.Disagreement, match="disagree on the header at height 460566"):
        refresh.reconcile_interval({"s1": headers, "s2": {**headers, 460_566: flipped}}, table)
    with pytest.raises(refresh.Disagreement, match="no 80-byte header for height 460567"):
        refresh.reconcile_interval({"s1": {h: b for h, b in headers.items() if h != 460_567}}, table)
    with pytest.raises(refresh.Disagreement, match="does not link"):
        refresh.reconcile_interval({"s1": {**headers, 460_566: flipped}}, table)


def test_the_node_interval_hook_asks_getblockhash_then_the_raw_header() -> None:
    calls = []

    class Done:
        def __init__(self, out: str) -> None:
            self.stdout = out + "\n"

    def run(argv: list[str], **kwargs: object) -> Done:
        calls.append(argv[3:])
        if argv[3] == "getblockhash":
            return Done(A)
        return Done("ab" * 80)

    got = refresh.node_interval(["ssh", "node.example.com", "radiant-cli"], 10, 12, run=run)
    assert got == {10: bytes.fromhex("ab" * 80), 11: bytes.fromhex("ab" * 80), 12: bytes.fromhex("ab" * 80)}
    assert ["getblockheader", A, "false"] in calls and ["getblockhash", "11"] in calls


def test_the_newest_checkpoint_header_is_read_from_agreeing_sources_and_must_hash_to_it() -> None:
    """The header the taker gate reads the checkpoint's timestamp from: taken from the reconciled
    interval, and refused unless it hashes to the newest checkpoint."""
    headers, table = _interval()
    assert refresh.newest_checkpoint_header({"s1": headers, "node": dict(headers)}, table) == headers[460_570].hex()
    flipped = bytes(headers[460_570][:-1]) + bytes([headers[460_570][-1] ^ 1])
    with pytest.raises(refresh.Disagreement, match="does not hash to its checkpoint"):
        refresh.newest_checkpoint_header({"s1": {**headers, 460_570: flipped}}, table)
    with pytest.raises(refresh.Disagreement, match="disagree"):
        refresh.newest_checkpoint_header({"s1": headers, "s2": {**headers, 460_570: flipped}}, table)


# --- a server that cannot be connected to is skipped; nothing else is --------------------------------

_S_R4P = "wss://electrumx.radiant4people.com:50022/"
_S_R4P2 = "wss://electrumx2.radiant4people.com:50022/"  # the same operator as _S_R4P
_S_CORE = "wss://electrumx.radiantcore.org/"
_S_BLADE = "wss://electrumx.bladenet.io/"
_OK = {0: G, 2016: A}


def _cannot_connect(cause: BaseException | None = None) -> NetworkError:
    """What ``ElectrumXClient`` raises when *cause* stops the connection: a NetworkError chained to one
    that hides *cause* (its text could quote the URL's secrets) but still carries it as its context."""
    cause = cause or ConnectionRefusedError(111, "Connection refused")
    try:
        try:
            raise cause
        except Exception as exc:
            raise NetworkError(f"connect failed: {exc}") from None
    except NetworkError as inner:
        outer = NetworkError("Failed to connect to any ElectrumX server")
        outer.__cause__ = inner
        return outer


def _fake_servers(monkeypatch: pytest.MonkeyPatch, behaviour: dict) -> None:
    """Each URL maps to an exception its first tip query raises, or ``{height: hash}`` to answer with."""

    async def tip(url: str) -> int:
        if isinstance(behaviour[url], BaseException):
            raise behaviour[url]
        return 100_000

    async def hashes(url: str, heights):
        return 100_000, {h: behaviour[url][h] for h in heights}

    monkeypatch.setattr(refresh, "_tip", tip)
    monkeypatch.setattr(refresh, "electrumx_hashes", hashes)


def _collect(servers: list[str], node: list[str] | None = None):
    return asyncio.run(refresh._collect(servers, node, refresh.DEFAULT_MIN_DEPTH, [0, 2016]))


def test_an_unreachable_server_is_skipped_and_named(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    """Skippable: its operator still answers through its other server."""
    down = _cannot_connect(ssl.SSLCertVerificationError("tls name mismatch"))
    _fake_servers(monkeypatch, {_S_R4P: down, _S_CORE: _OK, _S_R4P2: _OK})
    _, heights, answers = _collect([_S_R4P, _S_CORE, _S_R4P2])
    assert set(answers) == {_S_CORE, _S_R4P2}
    assert refresh.reconcile(answers, heights, G) == [(0, G), (2016, A)]
    err = capsys.readouterr().err
    assert _S_R4P in err and "tls name mismatch" in err and err.count("skipping") == 1


@pytest.mark.parametrize("down_at", [0, 1, 2])
@pytest.mark.parametrize("with_node", [False, True], ids=["no_node", "node"])
def test_a_skip_that_loses_an_operator_fails(monkeypatch: pytest.MonkeyPatch, down_at: int, with_node: bool) -> None:
    """0.30.0 release review, C-1: with three operators configured and one of them down, the other two
    wrote the table without it. Two operators, or one and the node, are not every configured operator."""
    servers = [_S_R4P, _S_CORE, _S_BLADE]
    assert len({source_key(u) for u in servers}) == 3
    _fake_servers(monkeypatch, {u: _cannot_connect() if i == down_at else _OK for i, u in enumerate(servers)})
    monkeypatch.setattr(refresh, "node_hashes", lambda argv, heights: (100_000, {h: _OK[h] for h in heights}))
    with pytest.raises(refresh.Disagreement, match="no server of") as exc:
        _collect(servers, ["radiant-cli"] if with_node else None)
    assert source_key(servers[down_at]) in str(exc.value)


def test_every_server_of_one_operator_down_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """The shipped shape: both radiant4people servers down leaves radiantcore alone."""
    _fake_servers(monkeypatch, {_S_R4P: _cannot_connect(), _S_CORE: _OK, _S_R4P2: OSError("refused")})
    with pytest.raises(refresh.Disagreement, match="no server of.*radiant4people"):
        _collect([_S_R4P, _S_CORE, _S_R4P2])


def test_every_server_unreachable_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_servers(monkeypatch, {_S_R4P: _cannot_connect(), _S_CORE: _cannot_connect()})
    with pytest.raises(refresh.Disagreement, match="no source answered"):
        _collect([_S_R4P, _S_CORE])


def test_a_reachable_server_with_a_different_hash_still_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_servers(monkeypatch, {_S_R4P: _cannot_connect(), _S_CORE: _OK, _S_R4P2: {0: G, 2016: "b" * 64}})
    _, heights, answers = _collect([_S_R4P, _S_CORE, _S_R4P2])
    assert set(answers) == {_S_CORE, _S_R4P2}  # the liar was NOT skipped
    with pytest.raises(refresh.Disagreement, match="disagree at height 2016"):
        refresh.reconcile(answers, heights, G)


@pytest.mark.parametrize("exc_name", ["TlsPinMismatchError", "ServerInconsistencyError"])
def test_a_tip_failure_that_signals_tampering_ends_the_run(monkeypatch: pytest.MonkeyPatch, exc_name: str) -> None:
    """Both are NetworkErrors, and end the run even when a connection failure is in their chain."""
    exc_type = getattr(errors, exc_name)
    assert issubclass(exc_type, NetworkError)
    tampered = exc_type("pin")
    tampered.__cause__ = ConnectionResetError("reset")
    _fake_servers(monkeypatch, {_S_R4P: tampered, _S_CORE: _OK, _S_R4P2: _OK})
    with pytest.raises(exc_type, match="pin"):
        _collect([_S_R4P, _S_CORE, _S_R4P2])


def test_a_hash_failure_after_the_tip_answered_ends_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_servers(monkeypatch, {_S_R4P: _OK, _S_CORE: _OK, _S_R4P2: _OK})

    async def hashes(url: str, heights):
        if url == _S_R4P2:
            raise _cannot_connect()
        return 100_000, {h: _OK[h] for h in heights}

    monkeypatch.setattr(refresh, "electrumx_hashes", hashes)
    with pytest.raises(NetworkError, match="Failed to connect"):
        _collect([_S_R4P, _S_CORE, _S_R4P2])


# The same rule through the real ``_tip`` and the real ``ElectrumXClient``: only the socket is faked, so what
# separates "could not connect" from "answered wrongly" is what the client really raises.


class _FakeSocket:
    """A connected websocket that answers each request with ``reply(id)``, or never when it is None."""

    def __init__(self, reply) -> None:
        self._reply = reply
        self._sent: asyncio.Queue = asyncio.Queue()

    async def send(self, payload: str) -> None:
        self._sent.put_nowait(json.loads(payload)["id"])

    async def recv(self) -> str:
        answer = self._reply(await self._sent.get())
        if isinstance(answer, BaseException):
            raise answer
        if answer is None:
            await asyncio.Event().wait()
        return json.dumps(answer)

    async def close(self) -> None:
        pass


def _result(value):
    return lambda i: {"id": i, "result": value}


def _fake_sockets(monkeypatch: pytest.MonkeyPatch, first) -> None:
    """``_S_R4P`` does *first* (an exception at connect, or a reply function); every other URL answers well."""
    from pyrxd.network import electrumx

    async def connect(url: str, *args, **kwargs):
        behaviour = first if url == _S_R4P else _result({"height": 100_000, "hex": "00" * 80})
        if isinstance(behaviour, BaseException):
            raise behaviour
        return _FakeSocket(behaviour)

    async def hashes(url: str, heights):
        return 100_000, {h: _OK[h] for h in heights}

    monkeypatch.setattr(electrumx.websockets, "connect", connect)
    monkeypatch.setattr(refresh, "electrumx_hashes", hashes)


@pytest.mark.parametrize(
    "at_connect",
    [
        ConnectionRefusedError(111, "Connection refused"),
        socket.gaierror(-2, "Name or service not known"),
        ssl.SSLCertVerificationError("hostname mismatch"),
        asyncio.TimeoutError("timed out during opening handshake"),
    ],
    ids=["refused", "dns", "tls", "timeout"],
)
def test_a_real_connection_failure_is_skipped(monkeypatch: pytest.MonkeyPatch, at_connect) -> None:
    _fake_sockets(monkeypatch, at_connect)
    _, _, answers = _collect([_S_R4P, _S_CORE, _S_R4P2])
    assert set(answers) == {_S_CORE, _S_R4P2}


@pytest.mark.parametrize(
    "reply",
    [
        _result([1, 2]),
        _result({"height": "100000"}),
        _result({"height": -1}),
        _result({"hex": "00"}),
        lambda i: {"id": i, "error": {"code": 1, "message": "busy"}},
        lambda i: {"id": i, "error": {"code": -32601, "message": "unknown method"}},
        lambda i: {"id": i},
        lambda i: ConnectionResetError("dropped instead of answering"),
    ],
    ids=["wrong_type", "text", "negative", "no_height", "rpc_error", "no_method", "no_result", "dropped"],
)
def test_a_wrong_first_answer_ends_the_run(monkeypatch: pytest.MonkeyPatch, capsys, reply) -> None:
    """0.30.0 release review, C-3: each of these was reported as "unreachable" and skipped."""
    _fake_sockets(monkeypatch, reply)
    with pytest.raises(refresh.Disagreement, match="connected") as exc:
        _collect([_S_R4P, _S_CORE, _S_R4P2])
    assert _S_R4P in str(exc.value)
    assert "skipping" not in capsys.readouterr().err


def test_a_server_that_connects_and_never_answers_ends_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    """Its reply timeout has a TimeoutError in the chain, as a connect timeout does: the phase decides."""
    from pyrxd.network import electrumx

    real = electrumx.ElectrumXClient
    monkeypatch.setattr(electrumx, "ElectrumXClient", lambda urls: real(urls, timeout=0.05))
    _fake_sockets(monkeypatch, lambda i: None)
    with pytest.raises(refresh.Disagreement, match="connected.*timed out"):
        _collect([_S_R4P, _S_CORE, _S_R4P2])


def test_a_refused_websocket_upgrade_ends_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    """A host that answers the connection with something else than ElectrumX is up, not unreachable."""
    from websockets.exceptions import InvalidHandshake

    _fake_sockets(monkeypatch, InvalidHandshake("server rejected WebSocket connection: HTTP 502"))
    with pytest.raises(NetworkError, match="Failed to connect"):
        _collect([_S_R4P, _S_CORE, _S_R4P2])


def _run_write(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, urls: list[str], down: str) -> tuple[Path, list[str]]:
    """``main(["--write"])`` end to end, no network, with *down* unreachable: the target and the URLs the
    interval step asked.

    Faked: ``_servers``, ``_tip``, ``electrumx_hashes`` and ``electrumx_interval`` (the last only records which
    URLs it is asked about), plus ``reconcile_interval`` and ``newest_checkpoint_header``, which are replaced
    with the recorded values because consistent fake header chains for the interval check are impractical. So
    the interval *arithmetic* is not exercised here (``test_reconcile_interval_*`` cover it); what is exercised
    is which servers ``main`` asks and which it lists in the written module.
    """
    hash_at = {h: G if h == 0 else f"{h:064x}" for h in range(0, 100_001, 2016)}
    _fake_servers(monkeypatch, {u: _cannot_connect() if u == down else hash_at for u in urls})
    interval_asked: list[str] = []

    async def interval(url: str, lo: int, hi: int) -> dict[int, bytes]:
        interval_asked.append(url)
        return {}

    target = tmp_path / "radiant_checkpoints.py"
    monkeypatch.setattr(refresh, "REPO_ROOT", tmp_path)  # main() prints TARGET relative to it
    monkeypatch.setattr(refresh, "TARGET", target)
    monkeypatch.setattr(refresh, "_servers", lambda: tuple(urls))
    monkeypatch.setattr(refresh, "electrumx_interval", interval)
    monkeypatch.setattr(
        refresh,
        "reconcile_interval",
        lambda answers, table: (
            _WORK["last_interval_max_work"],
            _WORK["last_interval_max_work_height"],
            _WORK["newest_checkpoint_work"],
        ),
    )
    monkeypatch.setattr(refresh, "newest_checkpoint_header", lambda answers, table: _WORK["newest_checkpoint_header"])
    return target, interval_asked


def test_write_names_only_the_servers_that_answered(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    target, interval_asked = _run_write(monkeypatch, tmp_path, [_S_R4P, _S_CORE, _S_R4P2], down=_S_R4P)
    assert refresh.main(["--write"]) == 0
    assert interval_asked == [_S_CORE, _S_R4P2]
    text = target.read_text(encoding="utf-8")
    assert _S_R4P not in text
    assert _S_CORE in text and _S_R4P2 in text


def test_write_writes_nothing_when_an_operator_is_lost(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    target, _ = _run_write(monkeypatch, tmp_path, [_S_R4P, _S_CORE, _S_BLADE], down=_S_BLADE)
    with pytest.raises(refresh.Disagreement, match="no server of"):
        refresh.main(["--write"])
    assert not target.exists()


# --- the script's own prose ---------------------------------------------------------------------------


def _render(servers: tuple[str, ...], node_cli: str | None) -> str:
    text = refresh.render_module(
        MAINNET[:2],
        servers=servers,
        node_cli=node_cli,
        pinned_at_tip=5000,
        min_depth=1000,
        generated_utc="2026-01-01",
        **_WORK,
    )
    compile(text, "rendered", "exec")
    return " ".join(text.split())


@pytest.mark.parametrize(
    ("n", "agreed", "ordinal"),
    [
        (1, "the one server", "a second"),
        (2, "both servers", "a third"),
        (7, "all 7 servers", "an 8th"),
        (20, "all 20 servers", "a 21st"),
    ],
)
def test_the_rendered_counts_are_english(n: int, agreed: str, ordinal: str) -> None:
    """0.30.0 release review, C-1: one server and the node rendered "all 1 servers" and "a 2th"."""
    flat = _render(tuple(f"wss://s{i}.example/" for i in range(n)), "x")
    assert f"{agreed} agreed on every entry" in flat
    assert f"was {ordinal}, REQUIRED source" in flat
    assert f"{agreed} and the node served them" in flat


@pytest.mark.parametrize(("servers", "node_cli"), [((), "x"), (("wss://a.example/",), None)], ids=["none", "alone"])
def test_a_table_too_few_sources_vouch_for_is_not_rendered(servers, node_cli) -> None:
    with pytest.raises(refresh.Disagreement, match="cannot render"):
        _render(servers, node_cli)


def test_the_usage_text_and_the_module_state_the_skip_rule() -> None:
    usage = " ".join((refresh.__doc__ or "").split())
    module = " ".join((cp.__doc__ or "").split())
    assert "from every default public ElectrumX server (all must agree" not in usage
    assert "A server that cannot be connected to is skipped only while every operator" in usage
    assert "A server the script could not connect to is not listed" in module
    # What the committed module says of its own list: every operator pyrxd ships a server of is in it.
    from pyrxd.network.registry import DEFAULT_ENDPOINTS

    assert {source_key(u) for u in cp.SOURCES["mainnet"]} == {source_key(u) for u in DEFAULT_ENDPOINTS["mainnet"]}


def test_the_usage_text_says_from_which_point_nothing_is_skipped() -> None:
    """A stalled TLS or websocket handshake is skipped (the "timeout" case above), after the server
    accepted the connection: the line is the websocket being open."""
    said = " ".join(refresh.__doc__.split())
    assert "Once the websocket is open" in said
    assert "Once a server has accepted the connection" not in said
