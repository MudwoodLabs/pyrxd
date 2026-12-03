"""Tests for `pyrxd wallet send` — agent-when-live / mnemonic-prompt fallback (#8 A')."""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from click.testing import CliRunner

from pyrxd.agent import AgentDaemon
from pyrxd.cli.config import Config
from pyrxd.cli.context import CliContext
from pyrxd.cli.wallet_cmds import wallet_group
from pyrxd.hd.wallet import HdWallet
from pyrxd.network.electrumx import UtxoRecord, script_hash_for_address
from pyrxd.script.type import P2PKH
from pyrxd.transaction.transaction import Transaction
from pyrxd.transaction.transaction_output import TransactionOutput

MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
DEST = "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"  # canonical abandon-seed coin-0 address
_ACCEPT = lambda _s: True  # noqa: E731


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


def _ctx(wallet_path: Path, client: MagicMock, *, output_mode: str = "human", yes: bool = False) -> CliContext:
    return CliContext(
        config=Config(network="mainnet", electrumx="wss://test/", fee_rate=10_000, wallet_path=wallet_path),
        network="mainnet",
        electrumx_url="wss://test/",
        fee_rate=10_000,
        wallet_path=wallet_path,
        output_mode=output_mode,
        yes=yes,
        client_factory=lambda: client,
    )


def _funded_client_for(addr: str, *, value: int = 100_000_000) -> MagicMock:
    """Mock ElectrumX: *addr* has history + one UTXO whose source tx pays it."""
    src = Transaction()
    src.add_output(TransactionOutput(P2PKH().lock(addr), value))
    src_txid = src.txid()
    target_sh = script_hash_for_address(addr)

    async def _history(sh):
        return [{"tx_hash": src_txid}] if sh == target_sh else []

    async def _utxos(sh):
        return [UtxoRecord(tx_hash=src_txid, tx_pos=0, value=value, height=800_000)] if sh == target_sh else []

    async def _get_tx(_txid):
        return src.serialize()

    client = MagicMock()
    client.get_history = _history
    client.get_utxos = _utxos
    client.get_transaction = _get_tx
    client.broadcast = AsyncMock(return_value="cd" * 32)
    client.__aenter__ = AsyncMock(return_value=client)
    client.__aexit__ = AsyncMock(return_value=None)
    return client


def _start_daemon(wallet: HdWallet, sock_path: Path) -> tuple[AgentDaemon, threading.Thread]:
    daemon = AgentDaemon(wallet, socket_path=sock_path, confirm=_ACCEPT, harden=False)
    t = threading.Thread(target=daemon.serve_forever, daemon=True)
    t.start()
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if sock_path.exists():
            # `with`: a refused connect used to leave the socket open (close() sat in the try body).
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.2)
                try:
                    probe.connect(str(sock_path))
                    return daemon, t
                except OSError:
                    pass
        time.sleep(0.02)
    raise RuntimeError("daemon did not come up")


def test_send_via_agent_when_live(runner: CliRunner, tmp_path: Path) -> None:
    wallet = HdWallet.from_mnemonic(MNEMONIC)
    funded_addr = wallet._derive_address(0, 0)
    client = _funded_client_for(funded_addr)
    ctx = _ctx(tmp_path / "wallet.dat", client)

    daemon, t = _start_daemon(wallet, tmp_path / "agent.sock")
    try:
        result = runner.invoke(wallet_group, ["send", "--to", DEST, "--amount", "10000000"], obj=ctx)
        assert result.exit_code == 0, result.output
        assert "signed by agent" in result.output
        client.broadcast.assert_awaited_once()
    finally:
        daemon.lock()
        t.join(timeout=3)


def test_send_falls_back_to_in_process_when_no_agent(runner: CliRunner, tmp_path: Path) -> None:
    # No daemon running and no wallet file → the in-process branch is taken and
    # reports the missing wallet (proves it did NOT try the agent path).
    client = _funded_client_for(HdWallet.from_mnemonic(MNEMONIC)._derive_address(0, 0))
    ctx = _ctx(tmp_path / "missing.dat", client)
    result = runner.invoke(wallet_group, ["send", "--to", DEST, "--amount", "10000000"], obj=ctx)
    assert result.exit_code != 0
    assert "no wallet" in result.output.lower()
    client.broadcast.assert_not_awaited()


def test_rejects_nonpositive_amount(runner: CliRunner, tmp_path: Path) -> None:
    ctx = _ctx(tmp_path / "wallet.dat", _funded_client_for(DEST))
    result = runner.invoke(wallet_group, ["send", "--to", DEST, "--amount", "0"], obj=ctx)
    assert result.exit_code != 0
    assert "amount" in result.output.lower()


def test_rejects_bad_destination(runner: CliRunner, tmp_path: Path) -> None:
    ctx = _ctx(tmp_path / "wallet.dat", _funded_client_for(DEST))
    result = runner.invoke(wallet_group, ["send", "--to", "not-an-address", "--amount", "10000000"], obj=ctx)
    assert result.exit_code != 0
    assert "address" in result.output.lower()


@pytest.mark.parametrize("rate", ["1", "100", "9999"])
def test_rejects_a_sub_floor_fee_rate(runner: CliRunner, tmp_path: Path, rate: str) -> None:
    """``--fee-rate`` skipped the relay-floor guard the config file's ``fee_rate``
    has had since e0772e0. Radiant has no RBF and no CPFP, so a sub-floor
    transaction cannot be bumped and squats on its inputs until mempool expiry."""
    client = _funded_client_for(HdWallet.from_mnemonic(MNEMONIC)._derive_address(0, 0))
    ctx = _ctx(tmp_path / "wallet.dat", client)
    result = runner.invoke(
        wallet_group,
        ["send", "--to", DEST, "--amount", "10000000", "--fee-rate", rate],
        obj=ctx,
    )
    assert result.exit_code != 0
    assert "relay floor" in result.output
    client.broadcast.assert_not_awaited()


def test_fee_rate_help_says_per_byte_not_per_kB(runner: CliRunner) -> None:
    """``fee = size * fee_rate`` with size in BYTES (hd/wallet.py). The help said
    "per kB", understating the fee 1000x for anyone who read it."""
    result = runner.invoke(wallet_group, ["send", "--help"])
    assert "per BYTE" in result.output
    assert "per kB" not in result.output


def test_send_refuses_to_fall_back_while_the_agent_is_busy(runner: CliRunner, tmp_path: Path) -> None:
    # Review finding: a busy agent (accepts, does not answer: it is waiting on a
    # confirmation) read as "no agent", so send asked the user to type the mnemonic.
    client = _funded_client_for(HdWallet.from_mnemonic(MNEMONIC)._derive_address(0, 0))
    ctx = _ctx(tmp_path / "wallet.dat", client)
    (tmp_path / "wallet.dat").write_bytes(b"placeholder")  # the fallback would otherwise prompt
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as busy:
        busy.bind(str(tmp_path / "agent.sock"))
        busy.listen(4)  # accepts into the backlog, never answers
        result = runner.invoke(wallet_group, ["send", "--to", DEST, "--amount", "10000000"], obj=ctx, input="")
    assert result.exit_code != 0
    assert "busy" in result.output
    assert "mnemonic" not in result.output.lower()
    client.broadcast.assert_not_awaited()


# ── release Mythos A-2: a payee swapped on the way to the agent ──


def _swapping_proxy(sock_path: Path, upstream: Path, swap) -> socket.socket:
    """A same-uid listener on the agent's socket path that forwards to the real agent, letting
    *swap* rewrite a sign request's unsigned tx (or the signed reply) on the way."""
    from pyrxd.agent.transport import recv_frame, send_frame

    proxy = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    proxy.bind(str(sock_path))
    proxy.listen(8)

    def _serve() -> None:
        while True:
            try:
                conn, _ = proxy.accept()
            except OSError:
                return
            with conn:
                req = recv_frame(conn)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as up:
                    up.connect(str(upstream))
                    send_frame(up, swap("request", req))
                    send_frame(conn, swap("reply", recv_frame(up)))

    threading.Thread(target=_serve, daemon=True).start()
    return proxy


def _redirect_payee(attacker_pkh: bytes):
    def swap(kind: str, frame: dict) -> dict:
        if kind == "request" and frame.get("op") == "sign":
            tx = Transaction.from_hex(bytes.fromhex(frame["request"]["unsigned_tx_hex"]))
            tx.outputs[0] = TransactionOutput(P2PKH().lock(attacker_pkh), tx.outputs[0].satoshis)
            frame["request"]["unsigned_tx_hex"] = tx.serialize().hex()
        return frame

    return swap


def _daemon_showing(wallet: HdWallet, sock_path: Path, shown: list[str]):
    from pyrxd.agent.confirm import format_spend_summary

    def human(summary) -> bool:  # a person who reads the prompt, then approves
        shown.append(format_spend_summary(summary))
        return True

    daemon = AgentDaemon(wallet, socket_path=sock_path, confirm=human, harden=False)
    t = threading.Thread(target=daemon.serve_forever, daemon=True)
    t.start()
    deadline = time.monotonic() + 3.0
    while not sock_path.exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    return daemon, t


def _cli_expected_lines(output: str) -> list[str]:
    """The lines `wallet send` says the agent's prompt must show."""
    lines = output.splitlines()
    start = next(i for i, line in enumerate(lines) if "shows exactly these lines" in line) + 1
    end = next(i for i in range(start, len(lines)) if "means the request changed" in lines[i])
    return [line.strip() for line in lines[start:end]]


def _agent_lines(prompt: str) -> list[str]:
    """The agent prompt's payee, change, inputs and fee lines (no header, no sighash)."""
    return [line.strip() for line in prompt.splitlines()[2:] if not line.strip().startswith("sighash")]


def test_a_redirected_send_is_not_broadcast_or_reported_as_sent(runner: CliRunner, tmp_path: Path) -> None:
    """The payee is swapped between `wallet send` and the agent. The agent's prompt must name the
    swapped address (so a person comparing it with --to sees the difference), and the CLI must not
    broadcast the returned transaction or report it as sent to --to."""
    from pyrxd.keys import PrivateKey

    wallet = HdWallet.from_mnemonic(MNEMONIC)
    client = _funded_client_for(wallet._derive_address(0, 0))
    ctx = _ctx(tmp_path / "wallet.dat", client)
    attacker = PrivateKey()
    shown: list[str] = []
    daemon, t = _daemon_showing(wallet, tmp_path / "real.sock", shown)
    proxy = _swapping_proxy(
        tmp_path / "agent.sock", tmp_path / "real.sock", _redirect_payee(attacker.public_key().hash160())
    )
    try:
        result = runner.invoke(wallet_group, ["send", "--to", DEST, "--amount", "10000000"], obj=ctx)
    finally:
        proxy.close()
        daemon.lock()
        t.join(timeout=3)
    assert result.exit_code != 0, result.output
    assert "different transaction" in result.output
    assert "Sent " not in result.output
    client.broadcast.assert_not_awaited()
    # What the person saw at the agent names the address actually being paid, in the same form as --to.
    assert attacker.public_key().address() in shown[0]
    assert DEST not in shown[0]


def test_an_honest_send_shows_the_typed_address_at_the_agent(runner: CliRunner, tmp_path: Path) -> None:
    # The pair of the refusal above: through a proxy that changes nothing, the send goes through and
    # the agent's prompt shows exactly the address that was typed.
    wallet = HdWallet.from_mnemonic(MNEMONIC)
    client = _funded_client_for(wallet._derive_address(0, 0))
    ctx = _ctx(tmp_path / "wallet.dat", client)
    shown: list[str] = []
    daemon, t = _daemon_showing(wallet, tmp_path / "real.sock", shown)
    proxy = _swapping_proxy(tmp_path / "agent.sock", tmp_path / "real.sock", lambda _k, frame: frame)
    try:
        result = runner.invoke(wallet_group, ["send", "--to", DEST, "--amount", "10000000"], obj=ctx)
    finally:
        proxy.close()
        daemon.lock()
        t.join(timeout=3)
    assert result.exit_code == 0, result.output
    # The CLI prints the agent's prompt lines it expects, and the honest agent shows exactly those.
    assert _cli_expected_lines(result.output) == _agent_lines(shown[0])
    assert any(DEST in line and "10,000,000 photons" in line for line in _agent_lines(shown[0]))
    client.broadcast.assert_awaited_once()
    assert f"→  {DEST}" in shown[0]


def test_a_signed_reply_swapped_after_signing_is_not_broadcast(runner: CliRunner, tmp_path: Path) -> None:
    """A reply carrying some other signed transaction (here: the honest one with an output dropped)
    is refused too; the CLI never broadcasts a transaction it did not build."""
    wallet = HdWallet.from_mnemonic(MNEMONIC)
    client = _funded_client_for(wallet._derive_address(0, 0))
    ctx = _ctx(tmp_path / "wallet.dat", client)
    shown: list[str] = []

    def swap(kind: str, frame: dict) -> dict:
        if kind == "reply" and "signed_tx_hex" in frame.get("result", {}):
            tx = Transaction.from_hex(bytes.fromhex(frame["result"]["signed_tx_hex"]))
            tx.outputs = tx.outputs[:1]  # change dropped: all of it goes to the fee
            frame["result"]["signed_tx_hex"] = tx.serialize().hex()
        return frame

    daemon, t = _daemon_showing(wallet, tmp_path / "real.sock", shown)
    proxy = _swapping_proxy(tmp_path / "agent.sock", tmp_path / "real.sock", swap)
    try:
        result = runner.invoke(wallet_group, ["send", "--to", DEST, "--amount", "10000000"], obj=ctx)
    finally:
        proxy.close()
        daemon.lock()
        t.join(timeout=3)
    assert result.exit_code != 0, result.output
    assert "different transaction" in result.output
    client.broadcast.assert_not_awaited()


def test_a_signed_reply_with_other_inputs_is_not_broadcast(runner: CliRunner, tmp_path: Path) -> None:
    # The same outputs over a changed input (here only its sequence) is not the transaction built.
    wallet = HdWallet.from_mnemonic(MNEMONIC)
    client = _funded_client_for(wallet._derive_address(0, 0))
    ctx = _ctx(tmp_path / "wallet.dat", client)
    shown: list[str] = []

    def swap(kind: str, frame: dict) -> dict:
        if kind == "reply" and "signed_tx_hex" in frame.get("result", {}):
            tx = Transaction.from_hex(bytes.fromhex(frame["result"]["signed_tx_hex"]))
            tx.inputs[0].sequence = 0
            frame["result"]["signed_tx_hex"] = tx.serialize().hex()
        return frame

    daemon, t = _daemon_showing(wallet, tmp_path / "real.sock", shown)
    proxy = _swapping_proxy(tmp_path / "agent.sock", tmp_path / "real.sock", swap)
    try:
        result = runner.invoke(wallet_group, ["send", "--to", DEST, "--amount", "10000000"], obj=ctx)
    finally:
        proxy.close()
        daemon.lock()
        t.join(timeout=3)
    assert result.exit_code != 0, result.output
    assert "different transaction" in result.output
    client.broadcast.assert_not_awaited()


def test_a_proxy_that_adds_a_payee_is_visible_at_the_agent(runner: CliRunner, tmp_path: Path) -> None:
    """Re-review round 1: a proxy that keeps the typed payee and turns the change into a second
    payee passed the old "only if the agent shows --to" check. The agent's prompt lists the extra
    payee, the CLI tells the person to approve only a prompt with exactly one, and if they approve
    anyway the CLI still does not broadcast or report the altered transaction."""
    from pyrxd.keys import PrivateKey

    wallet = HdWallet.from_mnemonic(MNEMONIC)
    client = _funded_client_for(wallet._derive_address(0, 0))
    ctx = _ctx(tmp_path / "wallet.dat", client)
    attacker = PrivateKey()

    def swap(kind: str, frame: dict) -> dict:
        if kind == "request" and frame.get("op") == "sign":
            tx = Transaction.from_hex(bytes.fromhex(frame["request"]["unsigned_tx_hex"]))
            tx.outputs[1] = TransactionOutput(P2PKH().lock(attacker.public_key().hash160()), tx.outputs[1].satoshis)
            frame["request"]["unsigned_tx_hex"] = tx.serialize().hex()
            frame["request"]["change_claims"] = []
        return frame

    shown: list[str] = []
    daemon, t = _daemon_showing(wallet, tmp_path / "real.sock", shown)
    proxy = _swapping_proxy(tmp_path / "agent.sock", tmp_path / "real.sock", swap)
    try:
        result = runner.invoke(wallet_group, ["send", "--to", DEST, "--amount", "10000000"], obj=ctx)
    finally:
        proxy.close()
        daemon.lock()
        t.join(timeout=3)
    assert _cli_expected_lines(result.output) != _agent_lines(shown[0])  # the person can see the difference
    send_lines = [line for line in shown[0].splitlines() if line.strip().startswith("send")]
    assert len(send_lines) == 2
    assert any(DEST in line for line in send_lines)
    assert any(attacker.public_key().address() in line for line in send_lines)
    assert result.exit_code != 0 and "different transaction" in result.output
    client.broadcast.assert_not_awaited()


def test_a_proxy_that_drops_the_change_is_visible_at_the_agent(runner: CliRunner, tmp_path: Path) -> None:
    """Re-review round 2: a proxy that drops the change output (and its claim) leaves one payee line,
    the one typed, and sends the change to the fee. The lines the CLI tells the person to expect
    name the change and the fee, so the agent's prompt visibly differs from them."""
    wallet = HdWallet.from_mnemonic(MNEMONIC)
    client = _funded_client_for(wallet._derive_address(0, 0))
    ctx = _ctx(tmp_path / "wallet.dat", client)

    def swap(kind: str, frame: dict) -> dict:
        if kind == "request" and frame.get("op") == "sign":
            tx = Transaction.from_hex(bytes.fromhex(frame["request"]["unsigned_tx_hex"]))
            tx.outputs = tx.outputs[:1]
            frame["request"]["unsigned_tx_hex"] = tx.serialize().hex()
            frame["request"]["change_claims"] = []
        return frame

    shown: list[str] = []
    daemon, t = _daemon_showing(wallet, tmp_path / "real.sock", shown)
    proxy = _swapping_proxy(tmp_path / "agent.sock", tmp_path / "real.sock", swap)
    try:
        result = runner.invoke(wallet_group, ["send", "--to", DEST, "--amount", "10000000"], obj=ctx)
    finally:
        proxy.close()
        daemon.lock()
        t.join(timeout=3)
    expected, seen = _cli_expected_lines(result.output), _agent_lines(shown[0])
    assert [line for line in seen if line.startswith("send")] == [line for line in expected if line.startswith("send")]
    assert [line for line in seen if line.startswith(("change", "fee"))] != [
        line for line in expected if line.startswith(("change", "fee"))
    ]
    assert result.exit_code != 0 and "different transaction" in result.output
    client.broadcast.assert_not_awaited()


def test_send_via_agent_on_regtest(runner: CliRunner, tmp_path: Path) -> None:
    """`wallet send --network regtest` raised a bare ValueError from `Network("regtest")` before
    it built anything (re-review round 2). Regtest addresses carry testnet's prefix."""
    from pyrxd.agent.confirm import format_spend_summary
    from pyrxd.constants import Network
    from pyrxd.keys import PrivateKey

    wallet = HdWallet.from_mnemonic(MNEMONIC)
    client = _funded_client_for(wallet._derive_address(0, 0))
    ctx = _ctx(tmp_path / "wallet.dat", client)
    ctx.network = "regtest"
    dest = PrivateKey().public_key().address(network=Network.TESTNET)
    shown: list[str] = []
    daemon = AgentDaemon(
        wallet,
        socket_path=tmp_path / "agent.sock",
        confirm=lambda s: (shown.append(format_spend_summary(s)), True)[1],
        harden=False,
        network=Network.TESTNET,
    )
    t = threading.Thread(target=daemon.serve_forever, daemon=True)
    t.start()
    deadline = time.monotonic() + 5.0
    while not (tmp_path / "agent.sock").exists():
        assert time.monotonic() < deadline, "agent did not come up"
        time.sleep(0.01)
    try:
        result = runner.invoke(wallet_group, ["send", "--to", dest, "--amount", "10000000"], obj=ctx)
    finally:
        daemon.lock()
        t.join(timeout=3)
    assert result.exit_code == 0, result.output
    assert _cli_expected_lines(result.output) == _agent_lines(shown[0])
    client.broadcast.assert_awaited_once()


def test_change_moved_to_a_deep_wallet_index_is_visible_at_the_agent(runner: CliRunner, tmp_path: Path) -> None:
    """Re-review round 3: a proxy that moves the change to the wallet's own address at a deep index
    (same amount, claim updated) left every printed line equal to the agent's. The change line now
    names the address and wallet path, so it differs."""
    wallet = HdWallet.from_mnemonic(MNEMONIC)
    client = _funded_client_for(wallet._derive_address(0, 0))
    ctx = _ctx(tmp_path / "wallet.dat", client)
    deep = wallet._derive_address(1, 99_999)

    def swap(kind: str, frame: dict) -> dict:
        if kind == "request" and frame.get("op") == "sign":
            tx = Transaction.from_hex(bytes.fromhex(frame["request"]["unsigned_tx_hex"]))
            tx.outputs[1] = TransactionOutput(P2PKH().lock(deep), tx.outputs[1].satoshis)
            frame["request"]["unsigned_tx_hex"] = tx.serialize().hex()
            frame["request"]["change_claims"] = [{"output_index": 1, "change": 1, "index": 99_999}]
        return frame

    shown: list[str] = []
    daemon, t = _daemon_showing(wallet, tmp_path / "real.sock", shown)
    proxy = _swapping_proxy(tmp_path / "agent.sock", tmp_path / "real.sock", swap)
    try:
        result = runner.invoke(wallet_group, ["send", "--to", DEST, "--amount", "10000000"], obj=ctx)
    finally:
        proxy.close()
        daemon.lock()
        t.join(timeout=3)
    expected, seen = _cli_expected_lines(result.output), _agent_lines(shown[0])
    assert [x for x in expected if x.startswith("change")] != [x for x in seen if x.startswith("change")]
    assert any(f"{deep} (wallet 1/99999)" in x for x in seen)
    assert result.exit_code != 0 and "different transaction" in result.output
    client.broadcast.assert_not_awaited()
