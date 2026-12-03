"""Fixed-length hex validators refuse whitespace (release panel, lane 2).

``bytes.fromhex`` skips whitespace, so a validator that checks a string's length and then that
``fromhex`` succeeds accepts a 64-character string that decodes to 31 bytes. #1012 and #1013 fixed
that in ``spv/merkle.py``, ``glyph/types.py`` and ``glyph/script.py``; these are the sibling sites
the panel found with the same shape. Each now uses :func:`pyrxd.security.types.is_strict_hex`.

The predicate, for a future grep: a length check on the hex STRING, then ``bytes.fromhex`` used only
as a validity test. Every case below pairs the refusal with the honest value passing.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from pyrxd.btc_wallet.taproot import BtcOutpoint
from pyrxd.constants import genesis_hash_for
from pyrxd.eth_wallet.locator import EthHtlcLocator
from pyrxd.gravity.htlc_spend import FeeInput, _validate_outpoint
from pyrxd.gravity.transactions import _validate_txid
from pyrxd.network.registry import Endpoint, NetworkProfile
from pyrxd.security.errors import ValidationError
from pyrxd.security.json_guards import hex_str
from pyrxd.security.types import is_strict_hex

GOOD = "ab" * 32
# 64 characters, but `bytes.fromhex` reads them as 31 bytes.
SPACED = " " + "ab" * 31 + " "
INNER = "ab" * 15 + "  " + "ab" * 16
assert len(SPACED) == len(INNER) == 64
assert len(bytes.fromhex(SPACED)) == len(bytes.fromhex(INNER)) == 31


def _locator(hashlock_hex: str) -> EthHtlcLocator:
    return EthHtlcLocator(
        chain_id=1,
        contract_address="0x" + "11" * 20,
        deploy_tx_hash="0x" + "22" * 32,
        hashlock="0x" + hashlock_hex,
        claimant="0x" + "44" * 20,
        refundee="0x" + "55" * 20,
        timeout=1_800_000_000,
        amount_wei=10**15,
    )


def _profile(genesis: str) -> NetworkProfile:
    return NetworkProfile(network="mainnet", endpoints=(Endpoint("wss://h.example/"),), genesis_hash=genesis)


def _hex_str(value: str) -> str:
    try:
        return hex_str(value, nbytes=32)
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc


SITES: dict[str, Callable[[str], object]] = {
    "gravity.transactions._validate_txid": _validate_txid,
    "gravity.htlc_spend.FeeInput": lambda t: FeeInput(txid=t, vout=0, value=1_000, scriptpubkey=b"\x51", wif="x"),
    "gravity.htlc_spend._validate_outpoint": lambda t: _validate_outpoint(f"{t}:0"),
    "btc_wallet.taproot.BtcOutpoint": lambda t: BtcOutpoint(txid=t, vout=0),
    "eth_wallet.locator.EthHtlcLocator.hashlock": _locator,
    "security.json_guards.hex_str": _hex_str,
}


@pytest.mark.parametrize("bad", [SPACED, INNER, "ab" * 31 + "\nab"])
@pytest.mark.parametrize("site", sorted(SITES))
def test_a_64_char_string_with_whitespace_is_refused(site: str, bad: str) -> None:
    with pytest.raises(ValidationError, match="hex"):
        SITES[site](bad)


@pytest.mark.parametrize("site", sorted(SITES))
def test_honest_hex_still_passes(site: str) -> None:
    SITES[site](GOOD)
    SITES[site](GOOD.upper())


def test_the_genesis_hash_refuses_inner_whitespace() -> None:
    honest = genesis_hash_for("mainnet")
    assert _profile(honest).genesis_hash == honest
    spaced = honest[:20] + " " + honest[21:]
    with pytest.raises(ValidationError, match="hex"):
        _profile(spaced)


def test_is_strict_hex() -> None:
    assert is_strict_hex(GOOD) and is_strict_hex("") and is_strict_hex("AbC0")
    for bad in (SPACED, "0x" + GOOD, "zz", None, b"ab", 12):
        assert not is_strict_hex(bad)
