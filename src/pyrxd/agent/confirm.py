"""Per-spend confirmation UI for the signing agent (load-bearing control H2).

The confirmation is THE control that separates A′ from a seed-vending agent: a
same-uid process passes ``SO_PEERCRED`` and can *originate* a signing request,
so the only thing standing between it and a signature is a human approving the
*attributed* spend. Therefore the prompt must reach the user through a channel
the requesting process cannot drive — the daemon's own controlling terminal
(``/dev/tty``), never the requester's stdin.

:func:`format_spend_summary` is pure (and unit-tested); :class:`TtyConfirmer`
does the I/O. If there is no controlling tty (a detached daemon with nowhere to
ask), confirmation FAILS CLOSED — the spend is declined, never auto-approved.

What this does NOT cover. The prompt keeps a requester from approving its own spend through the
agent's socket; it is not a boundary against a same-uid process that can reach the agent's
terminal itself. Such a process can open the terminal device (``/dev/pts/N``) to write to it,
redrawing the summary above a genuine code, and to read what the person types there. Where the
terminal is driven by something that same user controls (tmux, screen, an X11 terminal
emulator), it can also read the code off the screen and type it, approving its own spend. A
process in the agent's own session can inject keystrokes with ``TIOCSTI`` where the kernel still
allows it (``dev.tty.legacy_tiocsti``). The per-prompt code stops a stale or in-flight answer from
approving another spend; it does not authenticate the person. A same-uid process that can ptrace
the agent reads the seed directly (see :mod:`pyrxd.agent.hygiene`).
"""

from __future__ import annotations

import fcntl
import math
import os
import secrets
import select
import termios
import time

from .protocol import SpendSummary

#: How long the prompt waits for an answer before declining. An unanswered prompt holds the daemon's
#: serial loop, and with it the unlocked seed, so the wait must be bounded: ``pyrxd agent unlock``
#: passes its idle window, and this is the default for any other caller.
DEFAULT_CONFIRM_TIMEOUT_S = 300.0

#: A budget for spends that skip the prompt in one unlock window (the plan's UX-fatigue
#: mitigation): what they take out of the wallet (external payees plus the fee), summed, stays at or
#: below it. 0 = always confirm.
DEFAULT_AUTO_CONFIRM_UNDER = 0


def format_spend_summary(summary: SpendSummary) -> str:
    """Render the verified spend for human review (pure; no I/O).

    Shows every external payee + amount, the change total, the input total, and
    the fee — all derived from the *verified* tx (prevouts checked, change
    re-derived), so what the user sees is what gets signed.
    """
    lines = ["", "  ── pyrxd agent: approve this spend? ──"]
    if summary.external_outputs:
        for e in summary.external_outputs:
            lines.append(f"    send  {e.amount:>16,} photons  →  {e.dest}")
    else:
        lines.append("    (no external payees — self-spend / consolidation)")
    if summary.change_outputs:
        for c in summary.change_outputs:
            lines.append(f"    change      {c.amount:>16,} photons  →  {c.dest}")
    else:
        lines.append(f"    change      {summary.change_total:>16,} photons")
    lines.append(f"    inputs      {summary.input_total:>16,} photons")
    lines.append(f"    fee         {summary.fee:>16,} photons")
    flags = ", ".join(f"0x{f:02x}" for f in summary.sighash_flags)
    lines.append(f"    sighash     {flags or '(none)'}")
    return "\n".join(lines)


def spend_cost(summary: SpendSummary) -> int:
    """What the spend takes out of the wallet: every external output plus the fee.

    Equal to ``input_total - change_total``. Only verified change (re-derived by the
    agent) is excluded; everything else leaves the wallet.
    """
    return summary.total_external + summary.fee


class TtyConfirmer:
    """Confirms spends on the daemon's controlling terminal (``/dev/tty``).

    ``auto_confirm_under`` (a non-negative int, in photons) is a budget for spends that skip the
    prompt, documented as outside the trust boundary. A spend skips it only when

    * what it takes out of the wallet (external payees plus the fee, :func:`spend_cost`), added to
      what every spend this confirmer let through unprompted took, stays at or below the budget. The
      total is kept for the confirmer's life, which ``pyrxd agent unlock`` makes one unlock window;
      and
    * each change output goes to a wallet chain on which a spend a person approved AT THE PROMPT
      already sent change, at an index at most one past the highest such index. Spends let through
      unprompted do not move that mark. So the first spend with change is always asked, and change
      let through unprompted lands at most one past change a person saw, where a gap-limited balance
      scan finds it (release review residual: a small spend could park its change at a far-off index
      of the wallet). A wallet that sends change to a new index each time is therefore asked about
      every second spend with change.

    Spends that are asked do not count against the budget. With no tty available
    the call fails closed (returns ``False``). An answer that does not arrive within
    ``timeout_s`` declines the spend, so a request nobody answers cannot keep the
    daemon busy, and the seed unlocked, past its idle window.
    """

    def __init__(
        self,
        *,
        auto_confirm_under: int = DEFAULT_AUTO_CONFIRM_UNDER,
        timeout_s: float = DEFAULT_CONFIRM_TIMEOUT_S,
    ) -> None:
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or not math.isfinite(timeout_s):
            raise ValueError("timeout_s must be a finite number of seconds")
        if timeout_s <= 0:
            raise ValueError("timeout_s must be positive")
        # An int only: every comparison with NaN is false, so a NaN budget is never "exceeded" and would
        # let every spend without change through unprompted (0.30.0 release review, A-1).
        if isinstance(auto_confirm_under, bool) or not isinstance(auto_confirm_under, int) or auto_confirm_under < 0:
            raise ValueError("auto_confirm_under must be a non-negative int (photons)")
        self._threshold = auto_confirm_under
        self._timeout_s = float(timeout_s)
        #: What the spends let through unprompted have taken out of the wallet, summed.
        self._auto_spent = 0
        #: Per wallet chain, the highest change index of a spend a PERSON approved at the prompt.
        #: Unprompted spends never raise it: they are signed whether or not they are broadcast, so
        #: a run of them, each one past the last and none broadcast, would walk it, and the change
        #: of a final one, arbitrarily far (re-review of the budget, finding 1).
        self._change_high: dict[int, int] = {}

    def _may_skip_prompt(self, summary: SpendSummary) -> bool:
        # Only with a POSITIVE budget. At the default 0 nothing skips, a self-spend
        # (total_external == 0) included, which must be confirmed, not silently signed
        # (security-panel M1). The bound is on what the wallet loses, not on what the payees
        # receive (release Mythos A-1), and on the total of every unprompted spend, not each one.
        if self._threshold <= 0 or self._auto_spent + spend_cost(summary) > self._threshold:
            return False
        if summary.change_total and not summary.change_outputs:
            return False  # change this summary does not place cannot be checked
        for c in summary.change_outputs:
            if c.wallet_path is None:
                return False
            chain, index = c.wallet_path
            high = self._change_high.get(chain)
            if high is None or index > high + 1:
                return False
        return True

    def _approved(self, summary: SpendSummary) -> None:
        """Record the change of a spend a person approved at the prompt."""
        for c in summary.change_outputs:
            if c.wallet_path is not None:
                chain, index = c.wallet_path
                self._change_high[chain] = max(index, self._change_high.get(chain, index))

    def __call__(self, summary: SpendSummary) -> bool:
        if self._may_skip_prompt(summary):
            self._auto_spent += spend_cost(summary)
            return True
        approved = self._prompt(summary)
        if approved:
            self._approved(summary)
        return approved

    def _prompt(self, summary: SpendSummary) -> bool:
        """Ask on ``/dev/tty``; True only when the person typed this prompt's code."""
        # utf-8 + replace: the summary uses box/arrow glyphs; under a C/non-UTF-8 locale
        # a default-encoding write would raise UnicodeEncodeError (a ValueError, NOT an
        # OSError) and escape the fail-closed guard below (M7).
        # Two handles, not one "r+": a terminal cannot seek, and Python refuses a buffered
        # read-write handle on anything that cannot, raising io.UnsupportedOperation (an
        # OSError). With "r+" every prompt was declined before it was shown.
        try:
            tty_in = open("/dev/tty", encoding="utf-8", errors="replace")  # noqa: SIM115 — explicit lifetime
        except OSError:
            # No controlling terminal (detached daemon) → cannot ask → fail closed.
            return False
        try:
            tty_out = open("/dev/tty", "w", encoding="utf-8", errors="replace")  # noqa: SIM115 — explicit lifetime
        except OSError:
            tty_in.close()
            return False
        # Approval is typing a code fresh to this prompt, not "y": an answer meant for an earlier
        # prompt (one that timed out, still in flight over ssh or held by Ctrl-S when this one
        # appears) cannot match it, which no flush of the input can promise (re-review round 3).
        code = _new_code()
        deadline = time.monotonic() + self._timeout_s
        try:
            tty_out.write(format_spend_summary(summary))
            tty_out.write(f"\n  to approve, type {code} and press Enter (anything else declines): ")
            tty_out.flush()
            # An agent in the background of its terminal (`pyrxd agent unlock &`) must not touch the
            # terminal's input: the kernel stops a background process that flushes or reads it
            # (SIGTTOU, SIGTTIN), and a stopped agent never reaches its deadline or its idle
            # auto-lock (release Mythos A-4). Wait for `fg` until the deadline instead.
            if not _is_foreground(tty_in):
                tty_out.write(f"\n  (the agent is in the background: run `fg` in this terminal, then type {code})")
                tty_out.flush()
                if not _wait_for_foreground(tty_in, deadline):
                    tty_out.write("\n  no answer in time: declined\n")
                    tty_out.flush()
                    return False
            # Then discard anything typed so far, so keys pressed before the prompt was written
            # are not read as the answer. (No tcdrain: it waits without limit on a stopped terminal.)
            _discard_typeahead(tty_in)
            answer = _read_answer(tty_in, deadline - time.monotonic())
            if answer is None:
                tty_out.write("\n  no answer in time: declined\n")
                tty_out.flush()
                return False
        except (OSError, termios.error):
            # termios.error is not an OSError: a terminal whose input cannot be flushed declines.
            return False
        finally:
            tty_out.close()
            tty_in.close()
        return secrets.compare_digest(answer.encode(), code.lower().encode())  # str form raises on non-ASCII


#: Letters and digits that are hard to misread for one another (no 0/O, 1/I/L).
_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
CONFIRM_CODE_LENGTH = 4


def _new_code() -> str:
    """A code for one prompt, drawn fresh each time."""
    return "".join(secrets.choice(_CODE_ALPHABET) for _ in range(CONFIRM_CODE_LENGTH))


#: How often a background agent checks whether it has been brought to the foreground.
_FOREGROUND_POLL_S = 0.2


def _is_foreground(tty) -> bool:
    """True when this process's group owns the terminal's foreground, so it may read and flush it.

    A descriptor that is not this process's controlling terminal has no answer (``ENOTTY``); it is
    treated as foreground, which is how the confirmer behaved before it asked.
    """
    try:
        return os.tcgetpgrp(tty.fileno()) == os.getpgrp()
    except OSError:
        return True


def _wait_for_foreground(tty, deadline: float) -> bool:
    """Wait, without touching the terminal's input, until this process is in the foreground or
    *deadline* (``time.monotonic``) passes. True when it is in the foreground."""
    while not _is_foreground(tty):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(_FOREGROUND_POLL_S, remaining))
    return True


def _discard_typeahead(tty) -> None:
    """Drop input the terminal has received but nobody has read yet (``tcflush(TCIFLUSH)``)."""
    termios.tcflush(tty.fileno(), termios.TCIFLUSH)


#: Longest answer read; anything longer is not the code, so it declines without reading more.
_MAX_ANSWER_BYTES = 64


def _read_answer(tty, timeout_s: float) -> str | None:
    """The first line typed on *tty*, lower-cased and stripped, or None when none arrives in *timeout_s*.

    Reads the descriptor directly, non-blocking, never ``readline``, so the deadline holds whatever
    the terminal hands over: text then Ctrl-D releases it with no newline, a terminal left in raw
    mode ends a line with ``\\r`` and never ``\\n``, and another reader of the same terminal can
    take a line between ``select`` and the read. The line ends at the first ``\\n`` or ``\\r``.
    End of input (Ctrl-D) ends the answer with what was typed so far; on an empty line it is empty.
    """
    fd = tty.fileno()
    fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) | os.O_NONBLOCK)
    deadline = time.monotonic() + timeout_s
    buf = b""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        if not _is_foreground(tty):
            # Sent to the background mid-prompt: reading now would stop the process (SIGTTIN).
            time.sleep(min(_FOREGROUND_POLL_S, remaining))
            continue
        ready, _, _ = select.select([fd], [], [], min(remaining, _FOREGROUND_POLL_S))
        if not ready:
            continue
        try:
            chunk = os.read(fd, _MAX_ANSWER_BYTES)
        except BlockingIOError:
            continue  # someone else read it first: wait again, within the same deadline
        if not chunk:
            return _decode(buf)
        buf += chunk
        ends = [i for i in (buf.find(b"\n"), buf.find(b"\r")) if i >= 0]
        if ends:
            return _decode(buf[: min(ends)])
        if len(buf) > _MAX_ANSWER_BYTES:
            return ""


def _decode(line: bytes) -> str:
    return line.decode("utf-8", "replace").strip().lower()
