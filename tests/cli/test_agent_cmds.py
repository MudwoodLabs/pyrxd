"""CLI tests for ``pyrxd agent status|lock|unlock`` (Phase 5, issue #8 A').

status/lock are exercised against a real AgentDaemon started in a thread on the
wallet-co-located socket; unlock's error paths are checked via CliRunner (the
serving path itself is covered by test_agent_daemon).
"""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

from pyrxd.agent import AgentDaemon
from pyrxd.cli.main import cli
from pyrxd.hd.bip32 import Xpub
from pyrxd.hd.wallet import HdWallet

TEST_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
_ACCEPT = lambda _s: True  # noqa: E731


def _start_daemon_on(sock_path: Path) -> tuple[AgentDaemon, threading.Thread]:
    daemon = AgentDaemon(HdWallet.from_mnemonic(TEST_MNEMONIC), socket_path=sock_path, confirm=_ACCEPT, harden=False)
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


def test_status_reports_not_running(runner: CliRunner, tmp_path: Path) -> None:
    result = runner.invoke(cli, ["--wallet", str(tmp_path / "wallet.dat"), "agent", "status"])
    assert result.exit_code == 0, result.output
    assert "not running" in result.output


def test_status_reports_live_with_xpub(runner: CliRunner, tmp_path: Path) -> None:
    daemon, t = _start_daemon_on(tmp_path / "agent.sock")
    try:
        result = runner.invoke(cli, ["--wallet", str(tmp_path / "wallet.dat"), "agent", "status"])
        assert result.exit_code == 0, result.output
        assert "LIVE" in result.output
        expected_xpub = str(Xpub.from_xprv(HdWallet.from_mnemonic(TEST_MNEMONIC)._xprv))
        assert expected_xpub in result.output
    finally:
        daemon.lock()
        t.join(timeout=3)


def test_status_json_shape(runner: CliRunner, tmp_path: Path) -> None:
    daemon, t = _start_daemon_on(tmp_path / "agent.sock")
    try:
        result = runner.invoke(cli, ["--json", "--wallet", str(tmp_path / "wallet.dat"), "agent", "status"])
        assert result.exit_code == 0, result.output
        payload = json.loads(result.output)
        assert payload["live"] is True
        assert payload["xpub"] == str(Xpub.from_xprv(HdWallet.from_mnemonic(TEST_MNEMONIC)._xprv))
    finally:
        daemon.lock()
        t.join(timeout=3)


def test_lock_when_not_running(runner: CliRunner, tmp_path: Path) -> None:
    result = runner.invoke(cli, ["--wallet", str(tmp_path / "wallet.dat"), "agent", "lock"])
    assert result.exit_code == 0, result.output
    assert "nothing to lock" in result.output


def test_lock_stops_a_running_agent(runner: CliRunner, tmp_path: Path) -> None:
    daemon, t = _start_daemon_on(tmp_path / "agent.sock")
    try:
        result = runner.invoke(cli, ["--wallet", str(tmp_path / "wallet.dat"), "agent", "lock"])
        assert result.exit_code == 0, result.output
        assert "locked" in result.output
        t.join(timeout=3)
        assert daemon.locked is True
        assert not (tmp_path / "agent.sock").exists()
    finally:
        daemon.lock()
        t.join(timeout=3)


def test_unlock_without_wallet_file_errors(runner: CliRunner, tmp_path: Path) -> None:
    result = runner.invoke(cli, ["--wallet", str(tmp_path / "missing.dat"), "agent", "unlock"])
    assert result.exit_code != 0
    assert "no wallet" in result.output.lower()


class _BlockedConfirm:
    def __init__(self) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()

    def __call__(self, _summary) -> bool:
        self.entered.set()
        self.release.wait(timeout=10)
        return True


def _busy_daemon(tmp_path: Path):
    """A daemon parked on a confirmation for a sign request from another thread."""
    from pyrxd.agent import AgentClient, WatchOnlyTxBuilder, WatchOnlyUtxo
    from pyrxd.script.type import P2PKH
    from pyrxd.transaction.transaction import Transaction
    from pyrxd.transaction.transaction_output import TransactionOutput

    w = HdWallet.from_mnemonic(TEST_MNEMONIC)
    sock_path = tmp_path / "agent.sock"
    confirm = _BlockedConfirm()
    daemon = AgentDaemon(w, socket_path=sock_path, confirm=confirm, harden=False)
    t = threading.Thread(target=daemon.serve_forever, daemon=True)
    t.start()
    deadline = time.monotonic() + 3.0
    while not sock_path.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    src = Transaction()
    src.add_output(TransactionOutput(P2PKH().lock(w._derive_address(0, 0)), 100_000_000))
    utxo = WatchOnlyUtxo(
        txid=src.txid(), vout=0, value=100_000_000, change=0, index=0, source_tx_hex=src.serialize().hex()
    )
    request = (
        WatchOnlyTxBuilder(Xpub.from_xprv(w._xprv))
        .build_send([utxo], w._derive_address(0, 5), photons=1_000_000, change_index=0)
        .request
    )
    signer = threading.Thread(target=lambda: AgentClient(sock_path).sign(request), daemon=True)
    signer.start()
    assert confirm.entered.wait(timeout=5)
    return daemon, t, confirm, signer


def test_lock_on_a_busy_agent_says_busy_not_nothing_to_lock(runner: CliRunner, tmp_path: Path) -> None:
    daemon, t, confirm, signer = _busy_daemon(tmp_path)
    try:
        result = runner.invoke(cli, ["--wallet", str(tmp_path / "wallet.dat"), "agent", "lock"])
        assert result.exit_code != 0, result.output
        assert "busy" in result.output
        assert "nothing to lock" not in result.output
        status = runner.invoke(cli, ["--json", "--wallet", str(tmp_path / "wallet.dat"), "agent", "status"])
        assert status.exit_code == 0, status.output
        payload = json.loads(status.output)
        assert payload["live"] is False and payload["state"] == "busy"
    finally:
        confirm.release.set()
        signer.join(timeout=5)
        daemon.lock()
        t.join(timeout=3)


def test_lock_refused_by_the_agent_is_a_user_error_not_a_crash(runner: CliRunner, tmp_path: Path, monkeypatch) -> None:
    # Re-review finding: a non-ok lock reply raised SignerError out of `agent lock`
    # and surfaced as "unexpected failure".
    from pyrxd.agent import AgentClient, SignerError

    def _refuse(self):
        raise SignerError("agent is locked")

    monkeypatch.setattr(AgentClient, "lock", _refuse)
    result = runner.invoke(cli, ["--wallet", str(tmp_path / "wallet.dat"), "agent", "lock"])
    assert result.exit_code != 0
    assert "refused the lock request" in result.output
    assert "unexpected" not in result.output.lower()


def _unlock_reaching_the_prompt(runner: CliRunner, tmp_path: Path, monkeypatch, budget: str):
    """``agent unlock --auto-confirm-under <budget>`` up to the mnemonic prompt, which only records it."""
    from pyrxd.cli import agent_cmds

    asked: list[bool] = []

    def _prompt() -> str:
        asked.append(True)
        return ""  # "mnemonic is required": the command stops here

    monkeypatch.setattr(agent_cmds, "harden_process", lambda: None)
    monkeypatch.setattr(agent_cmds, "prompt_mnemonic_input", _prompt)
    wallet = tmp_path / "wallet.dat"
    wallet.write_bytes(b"x")
    args = ["--wallet", str(wallet), "agent", "unlock", "--auto-confirm-under", budget]
    return runner.invoke(cli, args), asked


def test_a_negative_auto_confirm_budget_is_refused_before_any_prompt(
    runner: CliRunner, tmp_path: Path, monkeypatch
) -> None:
    result, asked = _unlock_reaching_the_prompt(runner, tmp_path, monkeypatch, "-1")
    assert asked == [], "the mnemonic was asked for before -1 was refused"
    assert result.exit_code == 2 and "--auto-confirm-under" in result.output


@pytest.mark.parametrize("budget", ["0", "5000"])
def test_HONEST_a_non_negative_auto_confirm_budget_reaches_the_prompt(
    runner: CliRunner, tmp_path: Path, monkeypatch, budget
) -> None:
    result, asked = _unlock_reaching_the_prompt(runner, tmp_path, monkeypatch, budget)
    assert asked == [True] and "mnemonic is required" in result.output
