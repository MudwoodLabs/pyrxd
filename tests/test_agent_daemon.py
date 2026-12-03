"""Tests for the agent transport, confirmation UI, process hygiene, and the
Unix-socket daemon + client (Phase 4, issue #8 A').

The daemon tests run a real AF_UNIX server in a thread against a tmp-dir socket
(no docker, deterministic). They cover the round-trip (status/xpub/sign), the
declined-confirmation path, socket permissions (0700 dir / 0600 socket), the
fallback when the agent is down, on-demand lock (seed zeroized), and — as pure
unit checks — peer authorization and the idle auto-lock predicate.
"""

from __future__ import annotations

import os
import re
import select
import socket
import stat
import threading
import time
from collections.abc import Callable

import pytest

from pyrxd.agent import (
    AgentClient,
    AgentDaemon,
    InputToSign,
    SignerBusyError,
    SignerDeclined,
    SignerError,
    SignerUnavailableError,
    SigningRequest,
    TtyConfirmer,
    WatchOnlyTxBuilder,
    WatchOnlyUtxo,
    format_spend_summary,
)
from pyrxd.agent import confirm as confirm_mod
from pyrxd.agent.hygiene import HardeningReport, harden_process
from pyrxd.agent.protocol import ExternalOutput, SpendSummary
from pyrxd.agent.transport import MAX_FRAME_BYTES, recv_frame, send_frame
from pyrxd.hd.bip32 import Xpub
from pyrxd.hd.wallet import HdWallet
from pyrxd.keys import PrivateKey
from pyrxd.script.type import P2PKH
from pyrxd.security.errors import KeyMaterialError
from pyrxd.transaction.transaction import Transaction
from pyrxd.transaction.transaction_input import TransactionInput
from pyrxd.transaction.transaction_output import TransactionOutput

TEST_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
_ACCEPT = lambda _s: True  # noqa: E731
_REJECT = lambda _s: False  # noqa: E731
_RECIPIENT_ADDR = PrivateKey().public_key().address()


def _wallet() -> HdWallet:
    return HdWallet.from_mnemonic(TEST_MNEMONIC)


def _utxo(w: HdWallet, change: int, index: int, value: int) -> WatchOnlyUtxo:
    src = Transaction()
    src.add_output(TransactionOutput(P2PKH().lock(w._derive_address(change, index)), value))
    return WatchOnlyUtxo(
        txid=src.txid(), vout=0, value=value, change=change, index=index, source_tx_hex=src.serialize().hex()
    )


def _signing_request(w: HdWallet) -> SigningRequest:
    builder = WatchOnlyTxBuilder(Xpub.from_xprv(w._xprv))
    utxos = [_utxo(w, 0, 0, 100_000_000)]
    return builder.build_send(utxos, _RECIPIENT_ADDR, photons=10_000_000, change_index=0).request


def _start(daemon: AgentDaemon) -> threading.Thread:
    t = threading.Thread(target=daemon.serve_forever, daemon=True)
    t.start()
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if daemon._socket_path.exists():
            # `with`: a refused connect used to leave the socket open (close() sat in the try body).
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.2)
                try:
                    probe.connect(str(daemon._socket_path))
                    return t
                except OSError:
                    pass
        time.sleep(0.02)
    raise RuntimeError("daemon did not come up")


# ─────────────────────────────── transport ────────────────────────────────────


def test_frame_roundtrip() -> None:
    a, b = socket.socketpair()
    try:
        send_frame(a, {"op": "status", "n": 7})
        assert recv_frame(b) == {"op": "status", "n": 7}
    finally:
        a.close()
        b.close()


def test_recv_rejects_oversize_length() -> None:
    a, b = socket.socketpair()
    try:
        a.sendall((MAX_FRAME_BYTES + 1).to_bytes(4, "big"))
        with pytest.raises(SignerError, match="frame too large"):
            recv_frame(b)
    finally:
        a.close()
        b.close()


def test_recv_raises_on_closed_connection() -> None:
    a, b = socket.socketpair()
    a.close()
    try:
        with pytest.raises(SignerError, match="closed mid-frame"):
            recv_frame(b)
    finally:
        b.close()


def test_recv_rejects_non_object_body() -> None:
    a, b = socket.socketpair()
    try:
        body = b"[1,2,3]"
        a.sendall(len(body).to_bytes(4, "big") + body)
        with pytest.raises(SignerError, match="must be a JSON object"):
            recv_frame(b)
    finally:
        a.close()
        b.close()


@pytest.mark.parametrize(
    "body",
    [b"[" * 200_000 + b"]" * 200_000, b'{"op":' + b"9" * 5000 + b"}", b"\xff\xfe"],
    ids=["deeply-nested", "over-long-integer", "not-utf8"],
)
def test_recv_maps_every_bad_body_to_signer_error(body: bytes) -> None:
    # json.loads raises RecursionError and a plain ValueError (int digit limit) as
    # well as JSONDecodeError; each must come out as SignerError (#46 class).
    a, b = socket.socketpair()
    sender = threading.Thread(target=a.sendall, args=(len(body).to_bytes(4, "big") + body,), daemon=True)
    sender.start()
    try:
        with pytest.raises(SignerError, match="malformed frame body"):
            recv_frame(b)
    finally:
        sender.join(timeout=3)
        a.close()
        b.close()


# ──────────────────────────── confirmation UI ──────────────────────────────────


def _summary(total_external: int) -> SpendSummary:
    return SpendSummary(
        external_outputs=(ExternalOutput(output_index=0, dest="p2pkh:deadbeef", amount=total_external),),
        total_external=total_external,
        change_total=0,
        input_total=total_external + 100,
        fee=100,
        sighash_flags=(0x41,),
    )


def test_format_spend_summary_shows_payees_and_fee() -> None:
    text = format_spend_summary(_summary(120_000))
    assert "120,000" in text
    assert "p2pkh:deadbeef" in text
    assert "fee" in text and "0x41" in text


def _no_tty(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Make every ``/dev/tty`` open fail (a detached agent) and record the attempts, so a test can
    tell "auto-confirmed without asking" (no attempt, True) from "asked and failed closed"."""
    attempts: list[str] = []

    def _open(path, *a, **k):
        attempts.append(path)
        raise OSError("no controlling terminal")

    monkeypatch.setattr(confirm_mod, "open", _open, raising=False)
    return attempts


def test_tty_confirmer_auto_confirms_under_threshold(monkeypatch: pytest.MonkeyPatch) -> None:
    # payees (100) + fee (100) = 200 <= threshold (200) → approved without touching any tty.
    attempts = _no_tty(monkeypatch)
    assert TtyConfirmer(auto_confirm_under=200)(_summary(100)) is True
    assert attempts == []


def test_auto_confirm_threshold_counts_the_fee(monkeypatch: pytest.MonkeyPatch) -> None:
    """Release Mythos A-1: the threshold bounded only what the payees receive, so a request paying
    600 photons out and the rest of its inputs as fee skipped the prompt under a 1,000 threshold.
    What leaves the wallet (payees plus fee) is what the threshold must bound."""
    attempts = _no_tty(monkeypatch)
    summary = SpendSummary(
        external_outputs=(ExternalOutput(output_index=0, dest="p2pkh:deadbeef", amount=600),),
        total_external=600,
        change_total=0,
        input_total=50_000_000,
        fee=49_999_400,
        sighash_flags=(0x41,),
    )
    assert TtyConfirmer(auto_confirm_under=1_000)(summary) is False
    assert attempts == ["/dev/tty"]  # it went to the prompt (and failed closed: no terminal)


def test_auto_confirm_threshold_counts_the_fee_of_a_self_spend(monkeypatch: pytest.MonkeyPatch) -> None:
    # No external payee at all: the whole loss is the fee, and a large one must still be asked.
    attempts = _no_tty(monkeypatch)
    summary = SpendSummary(
        external_outputs=(), total_external=0, change_total=1_000, input_total=50_000_000, fee=49_999_000
    )
    assert TtyConfirmer(auto_confirm_under=1_000)(summary) is False
    assert attempts == ["/dev/tty"]


def test_auto_confirm_threshold_is_inclusive_of_payees_plus_fee(monkeypatch: pytest.MonkeyPatch) -> None:
    attempts = _no_tty(monkeypatch)
    assert TtyConfirmer(auto_confirm_under=199)(_summary(100)) is False  # 100 + 100 fee = 200 > 199
    assert attempts == ["/dev/tty"]


class _Pty:
    """A real pseudo-terminal standing in for the confirmer's ``/dev/tty``.

    ``type`` sends keys only once the confirmer has flushed the terminal's input, which it does right
    after writing the prompt, so a slow runner cannot make an honest answer arrive early and be
    discarded. ``code`` is the approval code the prompt showed.
    """

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.master, slave = os.openpty()
        self.name = os.ttyname(slave)
        self.flushed = threading.Event()
        self.shown = ""
        real_open = open
        monkeypatch.setattr(
            confirm_mod,
            "open",
            lambda path, *a, **k: real_open(self.name if path == "/dev/tty" else path, *a, **k),
            raising=False,
        )
        real_discard = confirm_mod._discard_typeahead

        def _discard(tty) -> None:
            real_discard(tty)
            self.flushed.set()

        monkeypatch.setattr(confirm_mod, "_discard_typeahead", _discard)

    def type_after_prompt(self, keys: bytes | Callable[[], bytes]) -> None:
        def _go() -> None:
            if self.flushed.wait(10):
                os.write(self.master, keys() if callable(keys) else keys)

        threading.Thread(target=_go, daemon=True).start()

    def read_screen(self) -> str:
        """Everything written to the terminal so far (reads until nothing more arrives for 0.2 s)."""
        while select.select([self.master], [], [], 0.2)[0]:
            self.shown += os.read(self.master, 65536).decode("utf-8", "replace")
        return self.shown

    def code(self) -> str:
        found = re.search(r"type ([A-Z0-9]{4}) and press Enter", self.read_screen())
        assert found, self.shown
        return found.group(1)

    def close(self) -> None:
        os.close(self.master)


def _ask(timeout_s: float = 5.0, total: int = 120_000) -> bool:
    return TtyConfirmer(auto_confirm_under=0, timeout_s=timeout_s)(_summary(total))


def test_tty_confirmer_shows_the_prompt_on_a_real_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """A terminal cannot seek, and the confirmer used to open it "r+", which Python refuses on a
    non-seekable file: every prompt was declined before it was shown. On a real pseudo-terminal the
    summary must reach the screen and typing the shown code must approve."""
    pty = _Pty(monkeypatch)
    try:
        pty.type_after_prompt(lambda: pty.code().encode() + b"\n")
        assert _ask() is True
        assert "approve this spend" in pty.shown and "120,000" in pty.shown
    finally:
        pty.close()


@pytest.mark.parametrize(
    "answer",
    [lambda c: c, lambda c: c.lower(), lambda c: f"  {c}  "],
    ids=["as shown", "lower case", "padded"],
)
def test_typing_the_code_approves(monkeypatch: pytest.MonkeyPatch, answer) -> None:
    pty = _Pty(monkeypatch)
    try:
        pty.type_after_prompt(lambda: answer(pty.code()).encode() + b"\n")
        assert _ask() is True
    finally:
        pty.close()


@pytest.mark.parametrize("typed", [b"y\n", b"yes\n", b"Y\n", b"\n", b"n\n"])
def test_y_or_anything_but_the_code_declines(monkeypatch: pytest.MonkeyPatch, typed: bytes) -> None:
    pty = _Pty(monkeypatch)
    try:
        pty.type_after_prompt(typed)
        assert _ask() is False
    finally:
        pty.close()


@pytest.mark.parametrize("typed", [b"\xff\xfe\n", "K7MQ\u00e9\n".encode()])
def test_non_ascii_input_declines_without_raising(monkeypatch: pytest.MonkeyPatch, typed: bytes) -> None:
    monkeypatch.setattr(confirm_mod, "_new_code", lambda: "K7MQ")
    pty = _Pty(monkeypatch)
    try:
        pty.type_after_prompt(typed)
        assert _ask() is False
    finally:
        pty.close()


def test_a_wrong_code_declines(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(confirm_mod, "_new_code", lambda: "K7MQ")
    pty = _Pty(monkeypatch)
    try:
        pty.type_after_prompt(b"K7MR\n")
        assert _ask() is False
    finally:
        pty.close()


def test_each_prompt_draws_a_new_code() -> None:
    codes = {confirm_mod._new_code() for _ in range(200)}
    assert len(codes) > 190  # 31**4 possible codes; 200 draws all but never collide
    assert all(len(c) == confirm_mod.CONFIRM_CODE_LENGTH for c in codes)


def test_tty_confirmer_declines_when_nobody_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    """An unanswered prompt declines once timeout_s passes, rather than holding the daemon's
    serial loop (and the unlocked seed) until someone answers."""
    pty = _Pty(monkeypatch)
    try:
        started = time.monotonic()
        assert _ask(timeout_s=0.3) is False
        assert time.monotonic() - started < 3.0
        assert "no answer in time" in pty.read_screen()
    finally:
        pty.close()


def test_an_answer_for_an_earlier_prompt_does_not_approve_the_next(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prompt A times out. Its code, typed late, arrives after prompt B is on screen (in flight over
    ssh, or held by Ctrl-S): no flush can catch that, but B's code is a different one."""
    codes = iter(["AAAA", "BBBB"])
    monkeypatch.setattr(confirm_mod, "_new_code", lambda: next(codes))
    pty = _Pty(monkeypatch)
    try:
        assert _ask(timeout_s=0.2) is False
        pty.flushed.clear()
        pty.type_after_prompt(b"AAAA\n")  # A's answer, landing after B's prompt
        assert _ask(timeout_s=2.0, total=999_000) is False
    finally:
        pty.close()


def test_one_confirmer_shows_a_new_code_for_each_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    """``pyrxd agent unlock`` builds one TtyConfirmer for every prompt, so the code must be drawn per
    prompt, not per instance: the first prompt's code, typed late, must not approve the second."""
    confirm = TtyConfirmer(auto_confirm_under=0, timeout_s=0.3)
    pty = _Pty(monkeypatch)
    try:
        assert confirm(_summary(120_000)) is False  # nobody answers
        first = pty.code()
        pty.flushed.clear()
        pty.type_after_prompt(first.encode() + b"\n")
        assert confirm(_summary(999_000)) is False  # the same instance, a second prompt
    finally:
        pty.close()


def test_one_confirmer_approves_its_second_prompt_with_that_prompts_code(monkeypatch: pytest.MonkeyPatch) -> None:
    """Honest path for the test above: the same instance's second prompt approves on its own code."""
    codes = iter(["AB23", "K7MQ"])
    monkeypatch.setattr(confirm_mod, "_new_code", lambda: next(codes))
    confirm = TtyConfirmer(auto_confirm_under=0, timeout_s=0.3)
    pty = _Pty(monkeypatch)
    try:
        assert confirm(_summary(120_000)) is False
        pty.read_screen()
        pty.shown = ""
        pty.flushed.clear()
        pty.type_after_prompt(lambda: pty.code().encode() + b"\n")
        confirm._timeout_s = 5.0
        assert confirm(_summary(999_000)) is True
        assert "K7MQ" in pty.shown
    finally:
        pty.close()


def test_keys_pressed_before_the_prompt_is_written_do_not_answer_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """Even the right code, arriving before the prompt is on the terminal, is discarded."""
    monkeypatch.setattr(confirm_mod, "_new_code", lambda: "K7MQ")
    pty = _Pty(monkeypatch)
    real_format = confirm_mod.format_spend_summary

    def _racing_format(summary):
        os.write(pty.master, b"K7MQ\n")  # typed while the summary is still being produced
        return real_format(summary)

    monkeypatch.setattr(confirm_mod, "format_spend_summary", _racing_format)
    try:
        assert _ask(timeout_s=0.5) is False
    finally:
        pty.close()


def test_a_half_typed_answer_does_not_carry_into_the_next_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    """Part of a code left unfinished when prompt A timed out, then the rest typed at prompt B,
    must not combine into B's code."""
    codes = iter(["AB23", "K7MQ"])
    monkeypatch.setattr(confirm_mod, "_new_code", lambda: next(codes))
    pty = _Pty(monkeypatch)
    try:
        pty.type_after_prompt(b"K7")  # the start of B's code, typed during A
        assert _ask(timeout_s=0.3) is False
        pty.flushed.clear()
        pty.type_after_prompt(b"MQ\n")
        assert _ask(timeout_s=2.0) is False
    finally:
        pty.close()


def test_a_terminal_whose_input_cannot_be_flushed_declines(monkeypatch: pytest.MonkeyPatch) -> None:
    import termios

    pty = _Pty(monkeypatch)

    def _refuse(_fd, _queue):
        raise termios.error(25, "Inappropriate ioctl for device")

    monkeypatch.setattr(confirm_mod.termios, "tcflush", _refuse)
    try:
        assert _ask(timeout_s=1.0) is False
    finally:
        pty.close()


def test_text_then_ctrl_d_does_not_hold_the_prompt_past_its_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ctrl-D after some text hands it over with no newline; readline then blocked past the
    timeout, holding the daemon's loop and the unlocked seed. The prompt must still end on time."""
    pty = _Pty(monkeypatch)
    try:
        pty.type_after_prompt(b"K7\x04")
        started = time.monotonic()
        assert _ask(timeout_s=0.6) is False
        assert time.monotonic() - started < 3.0
    finally:
        pty.close()


def test_ctrl_d_on_an_empty_line_declines_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    pty = _Pty(monkeypatch)
    try:
        pty.type_after_prompt(b"\x04")
        started = time.monotonic()
        assert _ask(timeout_s=5.0) is False
        assert time.monotonic() - started < 3.0
    finally:
        pty.close()


def _raw(pty: _Pty) -> None:
    """Put the terminal in raw mode, as a program that crashed in raw mode leaves it."""
    import termios
    import tty as tty_mod

    fd = os.open(pty.name, os.O_RDWR | os.O_NOCTTY)
    try:
        tty_mod.setraw(fd, termios.TCSANOW)
    finally:
        os.close(fd)


def test_a_raw_mode_terminal_answer_ends_at_carriage_return(monkeypatch: pytest.MonkeyPatch) -> None:
    """A terminal left in raw mode sends "\\r" for Enter and never "\\n"."""
    pty = _Pty(monkeypatch)
    try:
        _raw(pty)
        pty.type_after_prompt(lambda: pty.code().encode() + b"\r")
        started = time.monotonic()
        assert _ask() is True
        assert time.monotonic() - started < 3.0
    finally:
        pty.close()


def test_the_answer_is_the_first_line_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty Enter followed by the code is an empty answer, whichever line ending comes first."""
    monkeypatch.setattr(confirm_mod, "_new_code", lambda: "K7MQ")
    pty = _Pty(monkeypatch)
    try:
        _raw(pty)
        pty.type_after_prompt(b"\rK7MQ\n")
        assert _ask() is False
    finally:
        pty.close()


def test_an_over_long_answer_declines(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(confirm_mod, "_new_code", lambda: "K7MQ")
    pty = _Pty(monkeypatch)
    try:
        _raw(pty)
        pty.type_after_prompt(b"x" * 200 + b"K7MQ\r")
        assert _ask() is False
    finally:
        pty.close()


def test_another_reader_taking_the_line_does_not_hold_the_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    """A second reader of the same terminal can take the line between select and the read. The read
    used to block then, with no deadline; it must wait again and still end on time."""
    pty = _Pty(monkeypatch)
    real_select = confirm_mod.select.select
    stolen = threading.Event()

    def _select_then_steal(r, w, x, timeout):
        ready = real_select(r, w, x, timeout)
        if ready[0] and not stolen.is_set():
            os.read(r[0], 1024)  # the other reader wins the race
            stolen.set()
        return ready

    monkeypatch.setattr(confirm_mod.select, "select", _select_then_steal)
    result: list[bool] = []
    try:
        pty.type_after_prompt(b"K7MQ\n")
        # In a thread with a bounded join: a read that blocks must fail this test, not hang the run.
        worker = threading.Thread(target=lambda: result.append(_ask(timeout_s=0.6)), daemon=True)
        worker.start()
        worker.join(5.0)
        assert not worker.is_alive(), "the confirmer's read blocked past its deadline"
        assert result == [False]
        assert stolen.is_set()
    finally:
        pty.close()


@pytest.mark.parametrize("bad", [0, -1.0, float("inf"), float("nan"), True, "5"])
def test_tty_confirmer_refuses_an_unbounded_or_bad_timeout(bad) -> None:
    with pytest.raises(ValueError):
        TtyConfirmer(timeout_s=bad)


def test_agent_unlock_bounds_the_prompt_by_the_idle_window() -> None:
    from pyrxd.agent.confirm import DEFAULT_CONFIRM_TIMEOUT_S
    from pyrxd.cli.agent_cmds import _confirm_timeout

    assert _confirm_timeout(60.0) == 60.0
    for odd in (0.0, -5.0, float("inf"), float("nan")):
        assert _confirm_timeout(odd) == DEFAULT_CONFIRM_TIMEOUT_S


def test_tty_confirmer_fails_closed_without_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    def _no_tty(*_a, **_k):
        raise OSError("no controlling tty")

    monkeypatch.setattr(confirm_mod, "open", _no_tty, raising=False)
    assert TtyConfirmer(auto_confirm_under=0)(_summary(120_000)) is False


def test_zero_threshold_does_not_auto_confirm_self_spend(monkeypatch: pytest.MonkeyPatch) -> None:
    # M1: at the default threshold 0, a self-spend (total_external == 0) must NOT be
    # auto-approved — it must reach the tty path (which fails closed here), proving the
    # agent did not silently sign a no-external-payee spend.
    def _no_tty(*_a, **_k):
        raise OSError("no controlling tty")

    monkeypatch.setattr(confirm_mod, "open", _no_tty, raising=False)
    assert TtyConfirmer(auto_confirm_under=0)(_summary(0)) is False


# ───────────── release Mythos A-4: an agent in the background of its terminal ─────────────

# Runs in a fresh process: pty.fork makes the pty the session's controlling terminal (the confirmer's
# real /dev/tty), and the confirmer runs in a grandchild put in its own process group, which is what
# `pyrxd agent unlock &` is. The session leader optionally hands it the foreground (`fg`) after a
# delay, then reports how the grandchild ended: 10 approved, 11 declined, 3 stopped by the kernel.
_BACKGROUND_SCENARIO = r"""
import os, pty, sys, time
from pyrxd.agent import TtyConfirmer
from pyrxd.agent.protocol import SpendSummary

timeout_s, fg_after = float(sys.argv[1]), float(sys.argv[2])
pid, fd = pty.fork()
if pid == 0:
    g = os.fork()
    if g == 0:
        os.setpgid(0, 0)
        s = SpendSummary(external_outputs=(), total_external=0, change_total=1, input_total=2, fee=1)
        os._exit(10 if TtyConfirmer(timeout_s=timeout_s)(s) else 11)
    os.setpgid(g, g)
    start = time.monotonic()
    handed = False
    while time.monotonic() - start < timeout_s + 8:
        if fg_after >= 0 and not handed and time.monotonic() - start >= fg_after:
            os.tcsetpgrp(0, g)
            handed = True
        done, st = os.waitpid(g, os.WNOHANG | os.WUNTRACED)
        if done:
            if os.WIFSTOPPED(st):
                os.kill(g, 9)
                os._exit(3)
            os._exit(os.WEXITSTATUS(st))
        time.sleep(0.05)
    os.kill(g, 9)
    os._exit(4)
screen = b""
start = time.monotonic()
while True:
    try:
        done, st = os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        break
    import select
    if done:
        while select.select([fd], [], [], 0.2)[0]:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            screen += chunk
        print(os.WEXITSTATUS(st), round(time.monotonic() - start, 2))
        print(screen.decode("utf-8", "replace"))
        break
    if select.select([fd], [], [], 0.1)[0]:
        try:
            screen += os.read(fd, 65536)
        except OSError:
            pass
    if fg_after >= 0 and b"run `fg`" in screen:
        import re
        m = re.search(rb"type ([A-Z0-9]{4}) and press Enter", screen)
        os.write(fd, m.group(1) + b"\n")
        time.sleep(0.2)
"""


def _run_background_scenario(timeout_s: float, fg_after: float) -> tuple[int, float, str]:
    import subprocess
    import sys

    out = subprocess.run(
        [sys.executable, "-c", _BACKGROUND_SCENARIO, str(timeout_s), str(fg_after)],
        capture_output=True,
        text=True,
        timeout=timeout_s + 20,
        check=False,
    )
    first, _, screen = out.stdout.partition("\n")
    assert first, out.stderr
    code, elapsed = first.split()
    return int(code), float(elapsed), screen


def test_the_answer_is_not_read_while_the_agent_is_in_the_background(monkeypatch: pytest.MonkeyPatch) -> None:
    """A read from the background stops the process (SIGTTIN), so the read loop must not read while
    another process group holds the terminal, even with a line waiting. Here the terminal is never
    handed back, so the line stays unread and the wait ends at its deadline."""
    master, slave = os.openpty()
    try:
        os.write(master, b"ABCD\n")
        monkeypatch.setattr(confirm_mod, "_is_foreground", lambda _tty: False)
        with open(slave, closefd=False) as tty:
            assert confirm_mod._read_answer(tty, 0.5) is None
            monkeypatch.setattr(confirm_mod, "_is_foreground", lambda _tty: True)
            assert confirm_mod._read_answer(tty, 2.0) == "abcd"  # the pair: in the foreground it is read
    finally:
        os.close(master)
        os.close(slave)


def test_a_background_agent_is_not_stopped_and_declines_at_its_deadline() -> None:
    """Started with `&` and never brought back: the confirmer used to flush the terminal's input
    from the background, the kernel stopped it (SIGTTOU), and it stayed stopped past its deadline
    with the seed unlocked. It must stay running and decline when the deadline passes."""
    code, elapsed, screen = _run_background_scenario(timeout_s=1.5, fg_after=-1)
    assert code == 11, f"exit {code} (3 = stopped by the kernel)\n{screen}"
    assert elapsed < 1.5 + 5
    assert "run `fg`" in screen and "no answer in time" in screen


def test_a_background_agent_brought_to_the_foreground_can_approve() -> None:
    # The pair of the refusal above: `fg` within the deadline, then the shown code, approves.
    code, _elapsed, screen = _run_background_scenario(timeout_s=8.0, fg_after=0.6)
    assert code == 10, f"exit {code}\n{screen}"


# ──────────────────────────────── hygiene ──────────────────────────────────────


def test_harden_process_returns_report_without_raising() -> None:
    report = harden_process()
    assert isinstance(report, HardeningReport)
    d = report.as_dict()
    assert set(d) == {"mlock", "non_dumpable", "core_dumps_disabled"}
    assert all(isinstance(v, bool) for v in d.values())


@pytest.mark.parametrize("failing", ["_try_mlockall", "_try_set_non_dumpable", "_try_disable_core_dumps"])
def test_harden_process_never_raises_even_when_a_measure_explodes(
    failing: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The "never raises" line in the docstring is now load-bearing.

    ``pyrxd agent unlock`` calls ``harden_process()`` BEFORE prompting for the
    mnemonic, so ``mlockall`` is in effect before a secret can be paged to swap.
    That ordering means an exception out of here does not merely skip hardening —
    it denies the user their own wallet, on a host whose only sin might be a
    missing ``CAP_IPC_LOCK``. The individual helpers catch ``OSError``; this pins
    the backstop for everything they cannot anticipate (a ``ctypes`` marshalling
    error, a libc without the symbol).
    """

    def _explode():
        raise RuntimeError("ctypes marshalling failed in a way nobody predicted")

    monkeypatch.setattr(f"pyrxd.agent.hygiene.{failing}", _explode)
    report = harden_process()
    assert (
        report.as_dict()[
            {
                "_try_mlockall": "mlock",
                "_try_set_non_dumpable": "non_dumpable",
                "_try_disable_core_dumps": "core_dumps_disabled",
            }[failing]
        ]
        is False
    )


# ──────────────────────────── daemon policy (pure) ─────────────────────────────


def test_peer_authorized_only_for_owner_uid() -> None:
    d = AgentDaemon(_wallet(), socket_path="/tmp/unused.sock", confirm=_ACCEPT, harden=False)
    assert d._peer_authorized(os.getuid()) is True
    assert d._peer_authorized(os.getuid() + 1) is False


def test_should_autolock_after_idle() -> None:
    now = [1000.0]
    d = AgentDaemon(
        _wallet(),
        socket_path="/tmp/unused.sock",
        confirm=_ACCEPT,
        idle_timeout_s=60.0,
        clock=lambda: now[0],
        harden=False,
    )
    assert d._should_autolock(1000.0 + 59.0) is False
    assert d._should_autolock(1000.0 + 60.0) is True
    d.lock()
    assert d._should_autolock(1000.0 + 10_000.0) is False  # already locked → no re-lock


def test_refused_requests_do_not_count_as_activity() -> None:
    """Release panel (red-team lane): a well-formed frame the daemon refuses (no op, an unknown op, a
    sign request that does not parse) used to refresh the idle timer, so junk sent inside every idle
    window kept the seed unlocked."""
    now = [1000.0]
    d = AgentDaemon(
        _wallet(),
        socket_path="/tmp/unused.sock",
        confirm=_ACCEPT,
        idle_timeout_s=60.0,
        clock=lambda: now[0],
        harden=False,
    )
    for req in ({}, {"op": "bogus"}, {"op": "sign", "request": {"nope": 1}}, {"op": "sign"}):
        now[0] += 59.0
        assert d._dispatch(req)["ok"] is False
    assert d._should_autolock(now[0]) is True


def _garbage_sign_request() -> dict:
    """Fields that parse, a transaction that does not: the signer refuses it before any prompt."""
    return {
        "op": "sign",
        "request": {"unsigned_tx_hex": "00", "inputs": [], "change_claims": []},
    }


def test_a_sign_request_the_signer_refuses_is_not_activity() -> None:
    """Release Mythos A-8: the idle timer was reset before the signer looked at the request, so a
    well-formed sign request carrying a garbage transaction, sent inside every idle window, kept the
    agent unlocked."""
    now = [1000.0]
    d = AgentDaemon(
        _wallet(),
        socket_path="/tmp/unused.sock",
        confirm=_ACCEPT,
        idle_timeout_s=60.0,
        clock=lambda: now[0],
        harden=False,
    )
    for _ in range(3):
        now[0] += 59.0
        reply = d._dispatch(_garbage_sign_request())
        assert reply["ok"] is False and reply["kind"] == "error"
    assert d._should_autolock(now[0]) is True


@pytest.mark.parametrize("approve", [True, False])
def test_a_sign_request_that_reaches_a_person_is_activity(approve: bool) -> None:
    """The pair of the refusal above. An approved spend counts from when it was approved, so a slow
    approval does not leave the idle clock already run out. A declined one (including a prompt
    nobody answered, which declines at its deadline) counts from when it arrived, so it cannot hold
    the seed for a further idle window after the prompt ends (re-review round 3)."""
    now = [1000.0]

    def slow_person(_summary) -> bool:
        now[0] += 50.0  # the person (or the prompt's deadline) takes 50 s
        return approve

    d = AgentDaemon(
        _wallet(),
        socket_path="/tmp/unused.sock",
        confirm=slow_person,
        idle_timeout_s=60.0,
        clock=lambda: now[0],
        harden=False,
    )
    w = _wallet()
    src = Transaction()
    src.add_output(TransactionOutput(P2PKH().lock(w._derive_address(0, 0)), 100_000))
    unsigned = Transaction()
    unsigned.add_input(TransactionInput(source_txid=src.txid(), source_output_index=0))
    unsigned.add_output(TransactionOutput(P2PKH().lock(PrivateKey().public_key().hash160()), 90_000))
    req = SigningRequest(
        unsigned_tx_hex=unsigned.serialize().hex(), inputs=(InputToSign(0, 0, 0, src.serialize().hex()),)
    )
    now[0] += 30.0
    arrived = now[0]
    reply = d._dispatch({"op": "sign", "request": req.to_dict()})
    assert reply["ok"] is approve
    counted_from = now[0] if approve else arrived
    assert now[0] == arrived + 50.0
    assert d._should_autolock(counted_from + 59.0) is False
    assert d._should_autolock(counted_from + 60.0) is True
    d.lock()


def test_accepted_requests_still_count_as_activity() -> None:
    """Honest path: status and xpub are accepted requests and keep the agent unlocked."""
    now = [1000.0]
    d = AgentDaemon(
        _wallet(),
        socket_path="/tmp/unused.sock",
        confirm=_ACCEPT,
        idle_timeout_s=60.0,
        clock=lambda: now[0],
        harden=False,
    )
    for req in ({"op": "status"}, {"op": "xpub"}, {"op": "status"}):
        now[0] += 59.0
        assert d._dispatch(req)["ok"] is True
    assert d._should_autolock(now[0]) is False


# ─────────────────────────── daemon ⇄ client (real socket) ─────────────────────


def test_daemon_client_status_xpub_and_sign(tmp_path) -> None:
    w = _wallet()
    sock_path = tmp_path / "agent" / "agent.sock"
    daemon = AgentDaemon(w, socket_path=sock_path, confirm=_ACCEPT, harden=False)
    t = _start(daemon)
    try:
        client = AgentClient(sock_path)
        assert client.is_live() is True
        assert client.account_xpub() == str(Xpub.from_xprv(_wallet()._xprv))

        result = client.sign(_signing_request(_wallet()))
        signed = Transaction.from_hex(bytes.fromhex(result.signed_tx_hex))
        assert signed is not None
        assert all(ti.unlocking_script and ti.unlocking_script.serialize() != b"" for ti in signed.inputs)
    finally:
        daemon.lock()
        t.join(timeout=3)


def test_socket_permissions_are_locked_down(tmp_path) -> None:
    sock_path = tmp_path / "agent" / "agent.sock"
    daemon = AgentDaemon(_wallet(), socket_path=sock_path, confirm=_ACCEPT, harden=False)
    t = _start(daemon)
    try:
        assert stat.S_IMODE(os.stat(sock_path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(sock_path.parent).st_mode) == 0o700
    finally:
        daemon.lock()
        t.join(timeout=3)


def test_declined_confirmation_propagates(tmp_path) -> None:
    sock_path = tmp_path / "agent.sock"
    daemon = AgentDaemon(_wallet(), socket_path=sock_path, confirm=_REJECT, harden=False)
    t = _start(daemon)
    try:
        with pytest.raises(SignerDeclined):
            AgentClient(sock_path).sign(_signing_request(_wallet()))
    finally:
        daemon.lock()
        t.join(timeout=3)


def test_client_against_missing_agent_is_unavailable(tmp_path) -> None:
    client = AgentClient(tmp_path / "nope.sock")
    assert client.is_live() is False
    with pytest.raises(SignerUnavailableError):
        client.sign(_signing_request(_wallet()))


def test_lock_zeroizes_seed_and_stops(tmp_path) -> None:
    w = _wallet()
    sock_path = tmp_path / "agent.sock"
    daemon = AgentDaemon(w, socket_path=sock_path, confirm=_ACCEPT, harden=False)
    t = _start(daemon)
    AgentClient(sock_path).lock()
    t.join(timeout=3)
    assert daemon.locked is True
    assert not sock_path.exists()  # socket cleaned up
    with pytest.raises(KeyMaterialError):  # seed scrubbed → access after zeroize raises
        w._seed.unsafe_raw_bytes()


def test_lock_drops_signing_key_not_just_seed(tmp_path) -> None:
    # H1: lock() must scrub the seed AND drop the signing-key reference, so the wallet
    # cannot derive/sign afterward (the seed-only zeroize left the xprv live before).
    w = _wallet()
    daemon = AgentDaemon(w, socket_path=tmp_path / "agent.sock", confirm=_ACCEPT, harden=False)
    t = _start(daemon)
    AgentClient(tmp_path / "agent.sock").lock()
    t.join(timeout=3)
    with pytest.raises(KeyMaterialError):
        w._seed.unsafe_raw_bytes()  # seed scrubbed
    with pytest.raises(Exception):  # signing key dropped → cannot derive
        w.privkey_for(0, 0)


def test_public_seam_matches_private_derivation() -> None:
    # M2: the agent-facing public seam must agree with the wallet's own derivation.
    w = _wallet()
    assert str(w.account_xpub()) == str(Xpub.from_xprv(w._xprv))
    assert w.derive_address(0, 3) == w._derive_address(0, 3)
    assert w.privkey_for(1, 2).serialize() == w._privkey_for(1, 2).serialize()


def test_stalled_client_does_not_wedge_daemon(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    # M3: a same-uid client that connects then sends nothing must not block the serial
    # loop forever — the per-conn recv timeout lets the daemon recover and serve others.
    monkeypatch.setattr("pyrxd.agent.daemon._CONN_TIMEOUT_S", 0.3)
    daemon = AgentDaemon(_wallet(), socket_path=tmp_path / "agent.sock", confirm=_ACCEPT, harden=False)
    t = _start(daemon)
    staller = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        staller.connect(str(tmp_path / "agent.sock"))  # connect, then send NOTHING
        # A well-behaved client is still served once the staller's recv times out.
        assert AgentClient(tmp_path / "agent.sock", connect_timeout_s=5.0).is_live() is True
    finally:
        staller.close()
        daemon.lock()
        t.join(timeout=3)


def test_idle_autolock_fires(tmp_path) -> None:
    sock_path = tmp_path / "agent.sock"
    daemon = AgentDaemon(
        _wallet(), socket_path=sock_path, confirm=_ACCEPT, idle_timeout_s=0.2, poll_interval_s=0.05, harden=False
    )
    t = _start(daemon)
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and not daemon.locked:
        time.sleep(0.05)
    t.join(timeout=3)
    assert daemon.locked is True


def test_concurrent_clients_all_get_valid_responses(tmp_path) -> None:
    """The serial accept loop must service many simultaneous clients correctly
    (each connection one request/response) — none dropped or cross-talked."""
    sock_path = tmp_path / "agent.sock"
    daemon = AgentDaemon(_wallet(), socket_path=sock_path, confirm=_ACCEPT, harden=False)
    t = _start(daemon)
    try:
        expected_xpub = str(Xpub.from_xprv(_wallet()._xprv))
        results: list[str] = []
        errors: list[Exception] = []

        def _query() -> None:
            try:
                results.append(AgentClient(sock_path).account_xpub())
            except Exception as exc:  # record for the assertion
                errors.append(exc)

        threads = [threading.Thread(target=_query) for _ in range(8)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=5)
        assert not errors, errors
        assert results == [expected_xpub] * 8
    finally:
        daemon.lock()
        t.join(timeout=3)


# ─────────────── bug report 2026-12 (#45, #46, is_live, idle auto-lock) ───────────────


def _send_raw(sock_path, body: bytes, *, timeout: float = 5.0) -> dict:
    """Send one hand-built frame body (bypassing send_frame) and read the reply."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(str(sock_path))
        s.sendall(len(body).to_bytes(4, "big") + body)
        return recv_frame(s)


def test_sign_waits_for_a_confirmation_slower_than_the_connect_timeout(tmp_path) -> None:
    # #45: the connect timeout used to stay on the socket and bound the reply wait,
    # so a human taking longer than it to approve lost the signed transaction.
    def _slow_accept(_summary: SpendSummary) -> bool:
        time.sleep(0.8)
        return True

    sock_path = tmp_path / "agent.sock"
    daemon = AgentDaemon(_wallet(), socket_path=sock_path, confirm=_slow_accept, harden=False)
    t = _start(daemon)
    try:
        result = AgentClient(sock_path, connect_timeout_s=0.2).sign(_signing_request(_wallet()))
        assert Transaction.from_hex(bytes.fromhex(result.signed_tx_hex)) is not None
    finally:
        daemon.lock()
        t.join(timeout=3)


def test_quick_ops_stay_bounded_by_the_timeout(tmp_path) -> None:
    # The other half of #45: status/xpub must NOT wait forever on a daemon that
    # accepted but is busy, and is_live must say False rather than raise.
    sock_path = tmp_path / "busy.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
        srv.bind(str(sock_path))
        srv.listen(4)  # connects queue in the backlog; nobody ever answers
        client = AgentClient(sock_path, connect_timeout_s=0.2)
        started = time.monotonic()
        assert client.is_live() is False
        with pytest.raises(SignerUnavailableError):
            client.account_xpub()
        assert time.monotonic() - started < 3.0


def test_is_live_is_false_not_raising_when_peer_hangs_up_mid_reply(tmp_path) -> None:
    sock_path = tmp_path / "hangup.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
        srv.bind(str(sock_path))
        srv.listen(1)

        def _accept_and_drop() -> None:
            conn, _ = srv.accept()
            conn.recv(65536)
            conn.sendall(b"\x00\x00")  # half a length header, then close
            conn.close()

        th = threading.Thread(target=_accept_and_drop, daemon=True)
        th.start()
        assert AgentClient(sock_path, connect_timeout_s=1.0).is_live() is False
        th.join(timeout=3)


def test_signer_rejects_bad_hex_with_signer_error() -> None:
    # #46 site fix: bytes.fromhex used to raise a bare ValueError.
    from pyrxd.agent.signer import AgentSigner

    good = _signing_request(_wallet())
    bad_unsigned = SigningRequest(unsigned_tx_hex="abc", inputs=good.inputs)
    with pytest.raises(SignerError, match="unsigned_tx_hex is not valid hex"):
        AgentSigner(_wallet()).sign(bad_unsigned, confirm=_ACCEPT)

    from dataclasses import replace

    bad_source = SigningRequest(
        unsigned_tx_hex=good.unsigned_tx_hex,
        inputs=(replace(good.inputs[0], source_tx_hex="zz"),),
        change_claims=good.change_claims,
    )
    with pytest.raises(SignerError, match="source_tx_hex is not valid hex"):
        AgentSigner(_wallet()).sign(bad_source, confirm=_ACCEPT)


def _hostile_bodies() -> dict[str, bytes]:
    good = _signing_request(_wallet()).to_dict()
    bad_unsigned = dict(good, unsigned_tx_hex="abc")
    bad_source = dict(good, inputs=[dict(good["inputs"][0], source_tx_hex="zz")])
    import json

    return {
        "unsigned_tx_hex not hex": json.dumps({"op": "sign", "request": bad_unsigned}).encode(),
        "source_tx_hex not hex": json.dumps({"op": "sign", "request": bad_source}).encode(),
        # json.loads accepts Infinity; int(inf) raises OverflowError.
        "Infinity input_index": json.dumps({"op": "sign", "request": good})
        .replace('"input_index":0', '"input_index":Infinity')
        .replace('"input_index": 0', '"input_index": Infinity')
        .encode(),
        # RecursionError inside json.loads.
        "deeply nested body": b"[" * 200_000 + b"]" * 200_000,
        # Plain ValueError (int digit limit), not JSONDecodeError.
        "over-long integer": b'{"op":' + b"9" * 5000 + b"}",
    }


@pytest.mark.parametrize("case", sorted(_hostile_bodies()))
def test_one_malformed_request_does_not_kill_the_daemon(tmp_path, case: str) -> None:
    # #46 and its class: any request that raised outside SignerError ended
    # serve_forever, wiping the wallet and exiting the agent.
    body = _hostile_bodies()[case]
    if case == "Infinity input_index":
        assert b"Infinity" in body  # the substitution must have happened
    sock_path = tmp_path / "agent.sock"
    daemon = AgentDaemon(_wallet(), socket_path=sock_path, confirm=_ACCEPT, harden=False)
    t = _start(daemon)
    try:
        reply = _send_raw(sock_path, body)
        assert reply["ok"] is False and reply["kind"] == "error"
        # Each known case is refused at its own site, not caught by the backstop.
        assert not reply["error"].startswith("internal error"), reply
        assert daemon.locked is False
        assert AgentClient(sock_path).is_live() is True
        # Honest path on the same daemon: a good request still signs.
        assert AgentClient(sock_path).sign(_signing_request(_wallet())).signed_tx_hex
    finally:
        daemon.lock()
        t.join(timeout=3)


def test_unexpected_error_is_answered_and_its_message_is_not_echoed(tmp_path, monkeypatch) -> None:
    # Backstop: an exception type no site fix anticipated still must not end the
    # loop, and its message (which could carry signing internals) is not sent back.
    from pyrxd.agent.signer import AgentSigner

    def _boom(self, request, *, confirm):
        raise RuntimeError("SECRET-INTERNAL-DETAIL")

    monkeypatch.setattr(AgentSigner, "sign", _boom)
    sock_path = tmp_path / "agent.sock"
    daemon = AgentDaemon(_wallet(), socket_path=sock_path, confirm=_ACCEPT, harden=False)
    t = _start(daemon)
    try:
        import json

        reply = _send_raw(
            sock_path, json.dumps({"op": "sign", "request": _signing_request(_wallet()).to_dict()}).encode()
        )
        assert reply == {"ok": False, "kind": "error", "error": "internal error (RuntimeError)"}
        assert daemon.locked is False
        assert AgentClient(sock_path).is_live() is True
    finally:
        daemon.lock()
        t.join(timeout=3)


def test_idle_autolock_fires_under_a_steady_stream_of_non_activity(tmp_path) -> None:
    # The auto-lock was evaluated only when accept() timed out, so connections
    # arriving faster than the poll interval kept the seed unlocked forever, even
    # though malformed (or unauthorized) connections never count as activity.
    sock_path = tmp_path / "agent.sock"
    daemon = AgentDaemon(
        _wallet(), socket_path=sock_path, confirm=_ACCEPT, idle_timeout_s=0.5, poll_interval_s=30.0, harden=False
    )
    t = _start(daemon)
    stop = threading.Event()

    def _hammer() -> None:
        while not stop.is_set():
            try:
                _send_raw(sock_path, b"not json", timeout=1.0)
            except (OSError, SignerError):
                pass
            time.sleep(0.02)

    hammer = threading.Thread(target=_hammer, daemon=True)
    hammer.start()
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not daemon.locked:
            time.sleep(0.05)
        assert daemon.locked is True
    finally:
        stop.set()
        hammer.join(timeout=3)
        daemon.lock()
        t.join(timeout=3)


def test_real_activity_still_holds_the_agent_unlocked(tmp_path) -> None:
    # Honest path for the auto-lock fix: authorized requests inside the window are
    # activity, so the agent stays unlocked while they keep arriving.
    sock_path = tmp_path / "agent.sock"
    daemon = AgentDaemon(
        _wallet(), socket_path=sock_path, confirm=_ACCEPT, idle_timeout_s=0.6, poll_interval_s=0.05, harden=False
    )
    t = _start(daemon)
    try:
        client = AgentClient(sock_path)
        end = time.monotonic() + 1.5
        while time.monotonic() < end:
            assert client.is_live() is True
            time.sleep(0.1)
        assert daemon.locked is False
    finally:
        daemon.lock()
        t.join(timeout=3)


# ─────────────── fix round: busy agent is not "absent"; whole-frame deadline ───────────────


class _BlockedConfirm:
    """A confirm callback that parks the (single-threaded) daemon until released."""

    def __init__(self) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()

    def __call__(self, _summary: SpendSummary) -> bool:
        self.entered.set()
        self.release.wait(timeout=10)
        return True


def _start_busy_daemon(sock_path):
    confirm = _BlockedConfirm()
    daemon = AgentDaemon(_wallet(), socket_path=sock_path, confirm=confirm, harden=False)
    t = _start(daemon)
    signer = threading.Thread(
        target=lambda: AgentClient(sock_path).sign(_signing_request(_wallet())),
        daemon=True,
    )
    signer.start()
    assert confirm.entered.wait(timeout=5)
    return daemon, t, confirm, signer


def test_busy_agent_reports_busy_and_lock_is_not_silently_lost(tmp_path) -> None:
    # Review finding: with is_live False while the agent waited on a confirmation,
    # `agent lock` said "nothing to lock" and left the seed unlocked.
    sock_path = tmp_path / "agent.sock"
    daemon, t, confirm, signer = _start_busy_daemon(sock_path)
    try:
        client = AgentClient(sock_path, connect_timeout_s=0.3)
        assert client.state() == "busy"
        assert client.is_live() is False
        with pytest.raises(SignerBusyError):
            client.lock()
        assert daemon.locked is False
    finally:
        confirm.release.set()
        signer.join(timeout=5)
        daemon.lock()
        t.join(timeout=3)


def test_state_live_absent_and_lock_return_values(tmp_path) -> None:
    # Honest paths: a free agent is "live" and lock() confirms; no agent is "absent".
    assert AgentClient(tmp_path / "nope.sock").state() == "absent"
    assert AgentClient(tmp_path / "nope.sock").lock() is False
    sock_path = tmp_path / "agent.sock"
    daemon = AgentDaemon(_wallet(), socket_path=sock_path, confirm=_ACCEPT, harden=False)
    t = _start(daemon)
    try:
        assert AgentClient(sock_path).state() == "live"
        assert AgentClient(sock_path).lock() is True
        t.join(timeout=3)
        assert daemon.locked is True
    finally:
        daemon.lock()
        t.join(timeout=3)


def test_trickling_client_cannot_postpone_idle_autolock(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Review finding: the recv timeout applied per recv(), so one byte just inside it,
    # repeated, held the serial loop (and the auto-lock check) forever.
    monkeypatch.setattr("pyrxd.agent.daemon._CONN_TIMEOUT_S", 0.4)
    sock_path = tmp_path / "agent.sock"
    daemon = AgentDaemon(
        _wallet(), socket_path=sock_path, confirm=_ACCEPT, idle_timeout_s=0.5, poll_interval_s=30.0, harden=False
    )
    t = _start(daemon)
    stop = threading.Event()

    def _trickle() -> None:
        # Reconnect whenever the daemon gives up on a connection, so the loop is
        # never idle in accept() (poll_interval_s is 30 s): only the per-pass check
        # between connections can fire the lock.
        while not stop.is_set():
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.connect(str(sock_path))
                    s.sendall(b"\x00\x00\x10\x00")  # header: a 4096-byte body follows
                    while not stop.is_set():
                        s.sendall(b" ")
                        time.sleep(0.3)
            except OSError:
                time.sleep(0.02)

    trickler = threading.Thread(target=_trickle, daemon=True)
    trickler.start()
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not daemon.locked:
            time.sleep(0.05)
        assert daemon.locked is True
    finally:
        stop.set()
        trickler.join(timeout=3)
        daemon.lock()
        t.join(timeout=3)


def test_recv_frame_deadline_allows_a_complete_frame() -> None:
    # Honest path for the deadline: a frame that arrives in pieces inside it is read.
    a, b = socket.socketpair()
    try:
        body = b'{"op":"status"}'
        frame = len(body).to_bytes(4, "big") + body

        def _send_in_pieces() -> None:
            for i in range(0, len(frame), 5):
                a.sendall(frame[i : i + 5])
                time.sleep(0.02)

        th = threading.Thread(target=_send_in_pieces, daemon=True)
        th.start()
        assert recv_frame(b, deadline=time.monotonic() + 3.0) == {"op": "status"}
        th.join(timeout=3)
    finally:
        a.close()
        b.close()


def test_busy_agent_stays_busy_once_its_listen_queue_is_full(tmp_path) -> None:
    # Re-review finding: each timed-out probe stays in the parked daemon's listen
    # queue; once it was full, connect() failed with EAGAIN and state() said
    # "absent", so `agent lock` reported "nothing to lock" again.
    sock_path = tmp_path / "agent.sock"
    daemon, t, confirm, signer = _start_busy_daemon(sock_path)
    try:
        states = [AgentClient(sock_path, connect_timeout_s=0.1).state() for _ in range(16)]
        assert states == ["busy"] * 16
        with pytest.raises(SignerBusyError):
            AgentClient(sock_path, connect_timeout_s=0.1).lock()
    finally:
        confirm.release.set()
        signer.join(timeout=5)
        daemon.lock()
        t.join(timeout=3)


def test_dead_listener_reads_absent_not_busy(tmp_path) -> None:
    # Honest path: a stale socket file whose daemon is gone is "absent".
    sock_path = tmp_path / "agent.sock"
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(str(sock_path))
    s.close()  # file remains, nobody listens: ECONNREFUSED
    assert sock_path.exists()
    assert AgentClient(sock_path).state() == "absent"
    assert AgentClient(sock_path).lock() is False


def test_the_daemon_shows_payees_on_the_network_it_was_given(tmp_path) -> None:
    # Re-review round 1: `agent unlock --network testnet` must reach the prompt's payee display.
    from pyrxd.agent import InputToSign, SigningRequest
    from pyrxd.constants import Network
    from pyrxd.transaction.transaction import Transaction
    from pyrxd.transaction.transaction_input import TransactionInput
    from pyrxd.transaction.transaction_output import TransactionOutput

    wallet = HdWallet.from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    )
    src = Transaction()
    src.add_output(TransactionOutput(P2PKH().lock(wallet._derive_address(0, 0)), 100_000))
    payee = PrivateKey()
    unsigned = Transaction()
    unsigned.add_input(TransactionInput(source_txid=src.txid(), source_output_index=0))
    unsigned.add_output(TransactionOutput(P2PKH().lock(payee.public_key().hash160()), 90_000))
    req = SigningRequest(
        unsigned_tx_hex=unsigned.serialize().hex(), inputs=(InputToSign(0, 0, 0, src.serialize().hex()),)
    )
    seen: list[SpendSummary] = []
    daemon = AgentDaemon(
        wallet,
        socket_path=tmp_path / "agent.sock",
        confirm=lambda s: (seen.append(s), True)[1],
        harden=False,
        network=Network.TESTNET,
    )
    try:
        assert daemon._dispatch({"op": "sign", "request": req.to_dict()})["ok"] is True
    finally:
        daemon.lock()
    assert seen[0].external_outputs[0].dest == payee.public_key().address(network=Network.TESTNET)


@pytest.mark.parametrize("peer_uid", [None, "other"])
def test_a_connection_from_another_or_unknown_uid_is_refused(monkeypatch: pytest.MonkeyPatch, peer_uid) -> None:
    """Release Mythos A-11: the peer-uid check in `_serve_conn` could fail open (an unreadable uid
    served) or be removed, and no test noticed: the only test called the policy helper directly.
    This goes through `_serve_conn` with a real socket pair."""
    d = AgentDaemon(_wallet(), socket_path="/tmp/unused.sock", confirm=_ACCEPT, harden=False)
    uid = None if peer_uid is None else os.getuid() + 1
    monkeypatch.setattr(d, "_read_peer_uid", lambda _conn: uid)
    server, client = socket.socketpair()
    try:
        send_frame(client, {"op": "xpub"})
        d._serve_conn(server)
        reply = recv_frame(client)
    finally:
        server.close()
        client.close()
        d.lock()
    assert reply == {"ok": False, "kind": "error", "error": "peer not authorized"}


def test_a_connection_from_the_owner_uid_is_served() -> None:
    # The pair: the real SO_PEERCRED read on a socket pair gives this process's uid, which is served.
    d = AgentDaemon(_wallet(), socket_path="/tmp/unused.sock", confirm=_ACCEPT, harden=False)
    server, client = socket.socketpair()
    try:
        send_frame(client, {"op": "xpub"})
        d._serve_conn(server)
        reply = recv_frame(client)
    finally:
        server.close()
        client.close()
        d.lock()
    assert reply["ok"] is True and reply["result"]["xpub"].startswith("xpub")
