"""``pyrxd agent`` — the local signing agent CLI surface (issue #8, Path A').

Three subcommands:

* ``unlock`` — prompt for the mnemonic once, then hold the unlocked wallet and
  serve signing requests in the FOREGROUND (this terminal). Per-spend
  confirmation prompts appear here, on the daemon's own terminal — the channel a
  hostile same-uid requester cannot drive. Ctrl-C locks (zeroizes) and exits, and so
  does Ctrl-Z: a suspended agent could not auto-lock.
* ``status`` — is an agent live on this wallet's socket? (and its account xpub).
* ``lock`` — tell a running agent to zeroize and shut down.

The socket lives next to the wallet (``<wallet dir>/agent.sock``) so ``--wallet``
co-locates it. Foreground is deliberate: a detached daemon has no terminal to
confirm on, so non-trivial spends would fail closed. Run it in a terminal of its own:
Ctrl-Z locks it rather than suspending it, and ``agent unlock &`` stops at the mnemonic
prompt like any background job that reads its terminal.
"""

from __future__ import annotations

import atexit
import math
import signal

import click

from ..agent import AgentClient, AgentDaemon, SignerBusyError, SignerError, TtyConfirmer, agent_socket_path
from ..agent.confirm import DEFAULT_CONFIRM_TIMEOUT_S
from ..agent.daemon import DEFAULT_IDLE_TIMEOUT_S
from ..agent.hygiene import harden_process
from ..constants import Network
from ..hd.wallet import HdWallet
from ..security.errors import ValidationError
from .context import CliContext
from .errors import UserError, WalletDecryptError
from .format import emit
from .prompts import prompt_mnemonic_input, prompt_passphrase_input


def _socket_path(ctx: CliContext):
    """The agent socket sits next to the wallet file (``--wallet`` co-locates it)."""
    return agent_socket_path(ctx.wallet_path)


@click.group(name="agent")
def agent_group() -> None:
    """Local signing agent: unlock once, sign on the CLI's behalf (key never leaves it)."""


@agent_group.command(name="status")
@click.pass_obj
def agent_status(ctx: CliContext) -> None:
    """Report whether a signing agent is live on this wallet's socket."""
    sock = _socket_path(ctx)
    client = AgentClient(sock)
    state = client.state()
    live = state == "live"
    payload: dict[str, object] = {"live": live, "state": state, "socket": str(sock)}
    if live:
        payload["xpub"] = client.account_xpub()

    if ctx.output_mode == "json":
        click.echo(emit(payload, mode="json"))
    elif ctx.output_mode == "quiet":
        click.echo(emit(payload, mode="quiet", quiet_field="live"))
    else:
        label = {"live": "LIVE", "busy": "BUSY (running, waiting for a confirmation)", "absent": "not running"}[state]
        click.echo(f"agent: {label}  ({sock})")
        if live:
            click.echo(f"  account xpub: {payload['xpub']}")


@agent_group.command(name="lock")
@click.pass_obj
def agent_lock(ctx: CliContext) -> None:
    """Tell a running agent to lock (zeroize the seed) and shut down."""
    client = AgentClient(_socket_path(ctx))
    try:
        locked = client.lock()
    except SignerBusyError as exc:
        # The agent is running (it accepted) but is waiting on a confirmation at its
        # own terminal. Never report this as "nothing to lock": the seed may be held.
        # If the connect succeeded, the request is queued and may take effect once that
        # prompt is answered; if the queue was full it was never sent. Nothing confirmed
        # either, so say so rather than claim an outcome.
        raise UserError(
            "the signing agent is busy and did not confirm the lock",
            cause="it is waiting for a spend confirmation on its own terminal",
            fix="answer that prompt (or press Ctrl-C there to lock), then check with `pyrxd agent status`",
        ) from exc
    except SignerError as exc:
        raise UserError(
            "the signing agent refused the lock request", cause=str(exc), fix="check with `pyrxd agent status`"
        ) from exc
    if not locked:
        click.echo("no agent running (nothing to lock)")
        return
    click.echo("agent locked (seed zeroized)")


def _confirm_timeout(idle_timeout: float) -> float:
    """The approve prompt waits at most the idle window, so a request nobody answers cannot hold the
    unlocked seed past it; an idle window that is not a positive finite number gets the default."""
    if math.isfinite(idle_timeout) and idle_timeout > 0:
        return idle_timeout
    return DEFAULT_CONFIRM_TIMEOUT_S


@agent_group.command(name="unlock")
@click.option(
    "--idle-timeout",
    type=float,
    default=DEFAULT_IDLE_TIMEOUT_S,
    show_default=True,
    metavar="SECONDS",
    help="Auto-lock (zeroize) after this many seconds with no activity.",
)
@click.option(
    "--auto-confirm-under",
    type=click.IntRange(min=0),
    default=0,
    show_default=True,
    metavar="PHOTONS",
    help="A budget for spends that skip the confirmation prompt in this unlock: what they cost the "
    "wallet (external payees plus the network fee), summed, stays at or below it. A spend whose "
    "change goes further than one index past change you approved at the prompt is always asked, and so is "
    "the first spend with change. 0 = always confirm.",
)
@click.option("--passphrase/--no-passphrase", default=False, help="Prompt for a BIP39 passphrase.")
@click.pass_obj
def agent_unlock(ctx: CliContext, idle_timeout: float, auto_confirm_under: int, passphrase: bool) -> None:
    """Unlock the wallet and hold it in a foreground signing agent.

    Prompts for the mnemonic once, then serves signing requests on
    ``<wallet dir>/agent.sock`` until you press Ctrl-C (or the idle timeout
    fires). Confirmation prompts for each non-trivial spend appear in THIS
    terminal — keep it where you can see it.
    """
    if not ctx.wallet_path.exists():
        raise UserError(
            f"no wallet at {ctx.wallet_path}",
            cause="the file does not exist",
            fix="run `pyrxd wallet new` to create one, or pass --wallet PATH",
        )
    if not math.isfinite(idle_timeout):
        # click's float type takes `nan` and `inf`; with either the idle check is never true and the
        # agent never auto-locks (release Mythos A-8). Refused before the mnemonic is asked for.
        raise UserError(
            "--idle-timeout must be a finite number of seconds",
            cause=f"got {idle_timeout!r}, which would never auto-lock",
            fix="pass a number of seconds, for example --idle-timeout 900",
        )
    # Harden BEFORE the mnemonic exists in this process, not after.
    #
    # ``harden_process()`` used to run only inside ``AgentDaemon.serve_forever``,
    # which is the LAST thing this command does — so the mnemonic was typed, the
    # passphrase prompted and the seed derived while the process was still
    # swappable, dumpable and ptrace-able. Measured on this path: 23.9 ms with an
    # automated prompt, however long the user takes to type with a real one, and
    # unbounded under ``--passphrase``, which waits on a human twice.
    #
    # What this actually buys, stated honestly:
    #   * ``mlockall`` — the real gain. Before it runs, the pages holding the
    #     plaintext mnemonic and the derived seed are ordinary swappable memory,
    #     and swap survives a reboot in a way a sub-second memory window does not.
    #   * ``RLIMIT_CORE = 0`` — a crash during the prompt or the scrypt decrypt
    #     can no longer write a core file containing the mnemonic. (Many distros
    #     already ship a 0 soft limit; the hard limit is unlimited, so this is a
    #     conditional gain, not a universal one.)
    #   * ``PR_SET_DUMPABLE 0`` — closes the attacker who arrives AFTER unlock.
    #     It does NOT close a watcher already holding an open ``/proc/<pid>/mem``
    #     fd, because the prctl does not revoke open descriptors. Moving the call
    #     earlier does not change that, and it should not be claimed to.
    #
    # ``harden_process`` is documented never to raise, and that contract is now
    # load-bearing: an exception here would deny the user their own wallet on a
    # host that merely lacks ``CAP_IPC_LOCK``. Every measure inside it is
    # best-effort and failures are reported, never fatal.
    harden_process()

    mnemonic = prompt_mnemonic_input()
    if not mnemonic:
        raise UserError("mnemonic is required", cause="no input received", fix="enter the wallet's BIP39 mnemonic")
    passphrase_str = ""  # nosec B105 — empty string is the BIP39 spec default (no passphrase)
    if passphrase:
        passphrase_str = prompt_passphrase_input(optional=False)
    try:
        wallet = HdWallet.load(ctx.wallet_path, mnemonic, passphrase_str)
    except (ValidationError, ValueError) as exc:
        raise WalletDecryptError() from exc

    sock = _socket_path(ctx)
    daemon = AgentDaemon(
        wallet,
        socket_path=sock,
        confirm=TtyConfirmer(auto_confirm_under=auto_confirm_under, timeout_s=_confirm_timeout(idle_timeout)),
        idle_timeout_s=idle_timeout,
        # Regtest addresses carry testnet's version byte (see glyph_cmds, the pinned-address check).
        network=Network.TESTNET if ctx.network == "regtest" else Network(ctx.network),
    )

    # Scrub on any exit path, not just Ctrl-C (security-panel H2): SIGTERM/SIGHUP
    # (kill, logout) and a normal process exit must also zeroize. lock() is
    # idempotent, so the overlapping handlers + atexit + serve_forever's own
    # finally are all safe.
    def _scrub_and_exit(signum, _frame):
        daemon.lock()
        raise SystemExit(128 + signum)

    for _sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(_sig, _scrub_and_exit)

    # A stopped agent runs no code, so neither its idle auto-lock nor its prompt deadline can fire,
    # and the seed stays unlocked for as long as it stays stopped (release Mythos A-4). Ctrl-Z
    # (SIGTSTP) therefore locks instead of suspending. SIGTTIN/SIGTTOU are ignored so an agent that
    # ends up in the background anyway (stopped with SIGSTOP, then `bg`) is not stopped again by the
    # kernel for touching its terminal: a write goes through, and the confirmer waits for `fg`
    # before it reads (pyrxd.agent.confirm), declining at its deadline.
    def _lock_on_suspend(signum, _frame):
        daemon.lock()
        click.echo("\nagent locked (seed zeroized): it cannot be suspended. Run it in a terminal of its own.")
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTSTP, _lock_on_suspend)
    for _sig in (signal.SIGTTIN, signal.SIGTTOU):
        signal.signal(_sig, signal.SIG_IGN)
    atexit.register(daemon.lock)

    click.echo(f"pyrxd agent: unlocked. Serving on {sock}.")
    click.echo("  Per-spend confirmations appear in THIS terminal. Ctrl-C to lock and exit.")
    try:
        daemon.serve_forever()
    except KeyboardInterrupt:
        daemon.lock()
        click.echo("\nagent locked (seed zeroized).")
    else:
        # serve_forever returns when locked (idle auto-lock or a `lock` request).
        click.echo("agent locked (seed zeroized).")
