"""``pyrxd setup`` — Cut 3 onboarding flow.

Walks a fresh install through the steps it needs to actually use
pyrxd. Designed to take a fresh ``pip install pyrxd`` to "ready to
mint a Glyph" in under five minutes without bundling a node.

Each step is non-destructive by default (prints what it found) and
emits a ``--json`` payload describing what it would do. Wallet
creation is the only destructive action; gated by ``--yes`` exactly
like ``wallet new``.
"""

from __future__ import annotations

import asyncio
import socket

import click

from ..network.redaction import redacted_url
from ..security.errors import ValidationError
from . import config as _config
from .context import CliContext
from .format import emit

# Default Radiant Core mainnet RPC port — matches `radiantd` on
# 127.0.0.1:7332. Used as a heuristic only; we never authenticate.
_NODE_PROBE_HOST = "127.0.0.1"
_NODE_PROBE_PORT = 7332
_NODE_PROBE_TIMEOUT_S = 1.0


def _probe_local_node() -> bool:
    """Return True if a TCP connection to the default Radiant RPC port
    succeeds. Does NOT authenticate or verify the service is actually
    radiantd — we only use this as an "is something listening" hint.
    """
    try:
        with socket.create_connection((_NODE_PROBE_HOST, _NODE_PROBE_PORT), timeout=_NODE_PROBE_TIMEOUT_S):
            return True
    except (TimeoutError, OSError):
        return False


async def _probe_electrumx(url: str) -> bool:
    """Try to open + close an ElectrumXClient at *url*. Returns True
    on success. Suppresses all exceptions — this is a "can we reach
    it" check, not a strict validation.

    An empty *url* means the selected network has no endpoint configured; report
    "not reachable" rather than constructing a client with a blank URL.
    """
    if not url:
        return False

    from ..network.electrumx import ElectrumXClient

    try:
        client = ElectrumXClient([url])
        async with client:
            await client.get_tip_height()
        return True
    except Exception:
        return False


def _configured_urls(ctx: CliContext) -> list[str]:
    """Every endpoint URL configured for the selected network, in the order they are used."""
    if ctx.config.endpoint_gap is None:
        try:
            return [e.url for e in ctx.config.require_profile().endpoints]
        except ValidationError:  # a malformed list: probe the display URL, as before
            pass
    return [ctx.electrumx_url]


async def _first_reachable(urls: list[str]) -> str | None:
    """The first of *urls*, in order, that passes :func:`_probe_electrumx`, or ``None``.

    The first is asked alone. Only if it fails are the others asked, all at once, so several
    unresponsive servers are waited for together rather than one after another.
    """
    if not urls:
        return None
    if await _probe_electrumx(urls[0]):
        return urls[0]
    probes = [asyncio.ensure_future(_probe_electrumx(url)) for url in urls[1:]]
    try:
        for url, probe in zip(urls[1:], probes):
            if await probe:
                return url
        return None
    finally:
        for probe in probes:
            probe.cancel()
        await asyncio.gather(*probes, return_exceptions=True)


# --coin-type choices, mapped to the wallet each value is for (Avian-UI
# style). 512 is the SLIP-0044 default; 0 is for Photonic / Electron-Radiant
# restores; 236 is the pre-#14 pyrxd path, surfaced for completeness but not
# promoted (no modern wallet creates at it).
_COIN_TYPE_CHOICES = ("0", "236", "512")
_COIN_TYPE_HELP = (
    "SLIP-0044 coin type for the wallet `wallet new` will derive: "
    "512 = Radiant (Standard, SLIP-0044) [default]; "
    "0 = Legacy Bitcoin-compatible (use for wallets created in Photonic or "
    "Electron-Radiant); "
    "236 = old pyrxd (pre-#14 BSV coin type; not promoted)."
)


@click.command(name="setup")
@click.option(
    "--no-interactive",
    is_flag=True,
    help="Don't prompt for any input. Just write the default config and exit.",
)
@click.option(
    "--coin-type",
    type=click.Choice(_COIN_TYPE_CHOICES),
    default=None,
    help=_COIN_TYPE_HELP + " Omitted: keep the existing config value (default 512).",
)
@click.pass_obj
def setup_cmd(ctx: CliContext, no_interactive: bool, coin_type: str | None) -> None:
    """Onboarding walkthrough — detects node, ElectrumX, wallet.

    Prints what it finds and how to fix any gaps. Writes
    ``~/.pyrxd/config.toml`` with built-in defaults if the file is
    missing. ``--coin-type`` records the SLIP-0044 coin type so a
    later ``pyrxd wallet new`` derives at ``m/44'/<coin_type>'/0'``.
    Does NOT create a wallet — run ``pyrxd wallet new`` afterwards.
    """
    # Persistence design: setup is non-destructive and does NOT create a
    # wallet, so it cannot bind the coin type to a seed here. Instead it
    # writes ``coin_type`` into ~/.pyrxd/config.toml; the next
    # ``wallet new`` reads ctx.config.coin_type and passes it to
    # HdWallet.from_mnemonic(coin_type=...), which records + persists it in
    # the wallet file. This is real persistence (not just an echoed hint)
    # and survives across processes.
    #
    # ``--coin-type`` is only persisted when explicitly passed (default is
    # None, not 512). A bare ``setup`` re-run must NOT clobber a coin type a
    # previous ``setup --coin-type 0`` recorded — it just reports the current
    # value. The effective coin type shown/emitted is the chosen value, else
    # the existing config value.
    chosen_coin_type = int(coin_type) if coin_type is not None else None
    coin_type_int = chosen_coin_type if chosen_coin_type is not None else ctx.config.coin_type

    # 1. Config file presence.
    config_path = _config.DEFAULT_CONFIG_PATH
    config_existed = config_path.exists()
    if not config_existed:
        if no_interactive:
            written = _config.write_default(coin_type=coin_type_int)
            click.echo(f"wrote default config to {written}") if ctx.output_mode == "human" else None
        else:
            click.echo(f"\nNo config at {config_path}.")
            if click.confirm("Create one with built-in defaults?", default=True):
                written = _config.write_default(coin_type=coin_type_int)
                click.echo(f"  wrote {written}")
    elif chosen_coin_type is not None:
        # Config exists and the user explicitly chose a coin type — update only
        # that key in place. This is the path that makes `setup --coin-type 0`
        # on an existing install stick, without disturbing other keys. A bare
        # `setup` (chosen is None) leaves the file untouched.
        _config.set_coin_type(chosen_coin_type, config_path)

    # 2. Node probe.
    has_node = _probe_local_node()

    # 3. ElectrumX probe.
    urls = _configured_urls(ctx)
    answered = asyncio.run(_first_reachable(urls))
    has_electrumx = answered is not None

    # 4. Wallet presence.
    wallet_path = ctx.wallet_path
    has_wallet = wallet_path.exists()

    payload = {
        "config_path": str(config_path),
        "config_existed": config_existed,
        "node_probed": f"{_NODE_PROBE_HOST}:{_NODE_PROBE_PORT}",
        "node_reachable": has_node,
        "electrumx_url": redacted_url(ctx.electrumx_url) if ctx.electrumx_url else "",
        "electrumx_reachable": has_electrumx,
        "electrumx_answered_url": redacted_url(answered) if answered else "",
        "wallet_path": str(wallet_path),
        "wallet_exists": has_wallet,
        "coin_type": coin_type_int,
        "derivation_path": f"m/44'/{coin_type_int}'/0'",
    }

    if ctx.output_mode == "json":
        click.echo(emit(payload, mode="json"))
        return
    if ctx.output_mode == "quiet":
        # In quiet mode, print "ok" if everything looks ready, "todo"
        # otherwise. Used for scripted readiness checks.
        ready = has_electrumx and has_wallet
        click.echo("ok" if ready else "todo")
        return

    # Human-readable summary with concrete next steps.
    click.echo("\npyrxd setup status:")
    click.echo(f"  config:    {config_path} {'(exists)' if config_existed else '(written with defaults)'}")
    click.echo(f"  node:      {_NODE_PROBE_HOST}:{_NODE_PROBE_PORT} {'reachable' if has_node else 'NOT reachable'}")
    if answered is None:
        tried = ", ".join(redacted_url(u) for u in urls if u) or redacted_url(ctx.electrumx_url)
        click.echo(f"  electrumx: {tried} NOT reachable")
    else:
        passed = ", ".join(redacted_url(u) for u in urls[: urls.index(answered)])
        note = f" (skipped {passed}: no usable reply to the probe)" if passed else ""
        click.echo(f"  electrumx: {redacted_url(answered)} reachable{note}")
    click.echo(f"  wallet:    {wallet_path} {'(exists)' if has_wallet else '(missing)'}")
    click.echo(f"  coin type: {coin_type_int}  (new wallets derive at m/44'/{coin_type_int}'/0')")

    next_steps: list[str] = []
    if not has_electrumx and not has_node:
        next_steps.append(
            "ElectrumX not reachable. Either:\n"
            "      - run a local Radiant Core node on 127.0.0.1:7332, or\n"
            f"      - point pyrxd at a public ElectrumX server via PYRXD_ELECTRUMX env\n"
            f"        (current: {redacted_url(ctx.electrumx_url) if ctx.electrumx_url else '<none configured for this network>'})"
        )
    if ctx.config.endpoint_error:
        # No endpoint resolved for the selected network. Print the full guidance
        # rather than a one-liner: this is the message that stops a `--network
        # regtest` run from silently using a mainnet server.
        next_steps.append(ctx.config.endpoint_error)
    if not has_wallet:
        next_steps.append("create a wallet:  pyrxd wallet new")

    if next_steps:
        click.echo("\nNext steps:")
        for i, step in enumerate(next_steps, 1):
            click.echo(f"  {i}. {step}")
    else:
        click.echo("\nReady to mint! Try: pyrxd glyph init-metadata --out my-nft.json")


__all__ = ["setup_cmd"]
