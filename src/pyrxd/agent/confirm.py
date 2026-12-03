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
"""

from __future__ import annotations

import math
import select
import termios
import time

from .protocol import SpendSummary

#: How long the prompt waits for an answer before declining. An unanswered prompt holds the daemon's
#: serial loop, and with it the unlocked seed, so the wait must be bounded: ``pyrxd agent unlock``
#: passes its idle window, and this is the default for any other caller.
DEFAULT_CONFIRM_TIMEOUT_S = 300.0

#: Spends whose total to EXTERNAL payees is at/below this skip the prompt within
#: an unlock window (the plan's UX-fatigue mitigation). 0 = always confirm.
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
    lines.append(f"    change      {summary.change_total:>16,} photons")
    lines.append(f"    inputs      {summary.input_total:>16,} photons")
    lines.append(f"    fee         {summary.fee:>16,} photons")
    flags = ", ".join(f"0x{f:02x}" for f in summary.sighash_flags)
    lines.append(f"    sighash     {flags or '(none)'}")
    return "\n".join(lines)


class TtyConfirmer:
    """Confirms spends on the daemon's controlling terminal (``/dev/tty``).

    ``auto_confirm_under`` lets small spends (total external ≤ threshold) skip
    the prompt — documented as outside the trust boundary. With no tty available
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
        self._threshold = auto_confirm_under
        self._timeout_s = float(timeout_s)

    def __call__(self, summary: SpendSummary) -> bool:
        # Only skip the prompt when a POSITIVE threshold is set and the spend is under it.
        # At the default 0 this never skips — including a self-spend (total_external == 0),
        # which must still be confirmed, not silently signed (security-panel M1).
        if self._threshold > 0 and summary.total_external <= self._threshold:
            return True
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
        try:
            # Discard anything typed before this prompt: a late "y" meant for a prompt that already
            # timed out, or a half-typed line, must not answer this one (re-review of the timeout).
            _discard_typeahead(tty_in)
            tty_out.write(format_spend_summary(summary))
            tty_out.write("\n  approve? [y/N]: ")
            tty_out.flush()
            if not _wait_readable(tty_in, self._timeout_s):
                # Whatever is typed from here on is discarded by the next prompt's own flush above.
                tty_out.write("\n  no answer in time: declined\n")
                tty_out.flush()
                return False
            answer = tty_in.readline().strip().lower()
        except (OSError, termios.error):
            # termios.error is not an OSError: a terminal whose input cannot be flushed declines.
            return False
        finally:
            tty_out.close()
            tty_in.close()
        return answer in ("y", "yes")


def _discard_typeahead(tty) -> None:
    """Drop input the terminal has received but nobody has read yet (``tcflush(TCIFLUSH)``)."""
    termios.tcflush(tty.fileno(), termios.TCIFLUSH)


def _wait_readable(tty, timeout_s: float) -> bool:
    """Whether a line is ready on *tty* within *timeout_s*. A terminal in canonical mode becomes
    readable only once the user presses Enter, so a ready ``readline`` does not block after this."""
    deadline = time.monotonic() + timeout_s
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        ready, _, _ = select.select([tty], [], [], remaining)
        if ready:
            return True
