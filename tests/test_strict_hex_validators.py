"""Fixed-length hex validators refuse whitespace (release panel, lane 2).

``bytes.fromhex`` skips whitespace, so a validator that checks a string's length and then that
``fromhex`` succeeds accepts a 64-character string that decodes to 31 bytes. #1012 and #1013 fixed
that for some sites in ``spv/merkle.py``, ``glyph/types.py`` and ``glyph/script.py``; these are the
sibling sites the panel and its re-review found with the same shape. Each now uses
:func:`pyrxd.security.types.is_strict_hex`. :func:`test_no_site_in_the_tree_has_the_shape` also
scans the source for the common spelling of the shape (a length check of a bare name within 8
lines above ``bytes.fromhex(name)``). It misses other spellings, such as a named length constant,
``fromhex(s.lower())`` or a call split over lines, so it backs up the list below rather than replacing it.

The predicate, for a future grep: a length check on the hex STRING, then ``bytes.fromhex`` used only
as a validity test. Every case below pairs the refusal with the honest value passing.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

import pytest

from pyrxd.btc_wallet.taproot import BtcOutpoint
from pyrxd.cli.swap_eth_refund import parse_eth_key
from pyrxd.constants import genesis_hash_for
from pyrxd.eth_wallet.locator import EthHtlcLocator
from pyrxd.glyph.timelock import parse_cek_hash
from pyrxd.gravity.htlc_spend import FeeInput, _validate_outpoint
from pyrxd.gravity.transactions import _validate_txid
from pyrxd.network.registry import Endpoint, NetworkProfile
from pyrxd.security.errors import ValidationError
from pyrxd.security.json_guards import hex_str
from pyrxd.security.types import is_strict_hex
from pyrxd.spv.merkle import build_branch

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


def _cek_hash(value: str) -> bytes:
    try:
        return parse_cek_hash("sha256:" + value)
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc


SITES: dict[str, Callable[[str], object]] = {
    "gravity.transactions._validate_txid": _validate_txid,
    "gravity.htlc_spend.FeeInput": lambda t: FeeInput(txid=t, vout=0, value=1_000, scriptpubkey=b"\x51", wif="x"),
    "gravity.htlc_spend._validate_outpoint": lambda t: _validate_outpoint(f"{t}:0"),
    "btc_wallet.taproot.BtcOutpoint": lambda t: BtcOutpoint(txid=t, vout=0),
    "eth_wallet.locator.EthHtlcLocator.hashlock": _locator,
    "security.json_guards.hex_str": _hex_str,
    "spv.merkle.build_branch sibling": lambda t: build_branch([t], 0),
    "glyph.timelock.parse_cek_hash": _cek_hash,
    "cli.swap_eth_refund.parse_eth_key": parse_eth_key,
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


# --------------------------------------------------------------------------- the shape, by scan

_SRC = Path(__file__).resolve().parents[1] / "src" / "pyrxd"
_FROMHEX = re.compile(r"(?:(\w+)\s*=\s*)?bytes\.fromhex\(([\w.\[\]]+)\)")


def _sites_with_the_shape(text: str) -> list[int]:
    """Line numbers where a hex string's LENGTH is checked and then ``bytes.fromhex`` reads it, with
    no strict-hex check of the string before and no length check of the bytes after."""
    lines = text.splitlines()
    found = []
    for i, line in enumerate(lines):
        m = _FROMHEX.search(line)
        if not m:
            continue
        result, arg = m.group(1), re.escape(m.group(2))
        before = "\n".join(lines[max(0, i - 8) : i])
        if not re.search(rf"len\(\s*{arg}\s*\)\s*(?:!=|==)\s*\d+", before):
            continue
        if re.search(rf"is_strict_hex\(\s*{arg}|_HEX\w*\.(?:full)?match\(\s*{arg}", before):
            continue
        after = "\n".join(lines[i + 1 : i + 4])
        if result and re.search(rf"len\(\s*{re.escape(result)}\s*\)\s*(?:!=|==)", after):
            continue
        found.append(i + 1)
    return found


def test_the_scan_finds_the_shape() -> None:
    planted = "def f(s):\n    if len(s) != 64:\n        raise ValueError\n    return bytes.fromhex(s)\n"
    assert _sites_with_the_shape(planted) == [4]
    guarded = planted.replace("    return", "    if not is_strict_hex(s):\n        raise ValueError\n    return")
    assert _sites_with_the_shape(guarded) == []


def test_no_site_in_the_tree_has_the_shape() -> None:
    files = sorted(_SRC.rglob("*.py"))
    assert len(files) > 100, "the scan read almost nothing: did the source tree move?"
    hits = [f"{p.relative_to(_SRC)}:{n}" for p in files for n in _sites_with_the_shape(p.read_text())]
    assert not hits, f"length-checked hex read with bytes.fromhex and no strict-hex check: {hits}"


# ── release Mythos C-4, C-7, C-10 ──


@pytest.mark.parametrize("bad", ["ab\n", "ab\r\n", "\nab", "ab ", "ab\t"])
def test_is_strict_hex_refuses_a_trailing_or_leading_newline_or_space(bad: str) -> None:
    """Release Mythos C-10: no test gave `is_strict_hex` a trailing newline, so a change that accepts
    one (spelled other than as a `$`-anchored regex) passed the whole suite."""
    assert is_strict_hex(bad) is False
    assert is_strict_hex(bad.strip()) is True  # the pair: the same digits alone pass


_ETH_BAD_HASHES = [
    "0x+" + "a" * 63,  # a sign
    "0x0x" + "a" * 62,  # a second prefix
    "0x" + "a" * 31 + "_" + "a" * 32,  # an underscore between digits
    "0x " + "a" * 63,  # leading whitespace
    "0x" + "a" * 63 + "\n",  # trailing newline
    "0x" + "a" * 63 + "١",  # an Arabic-Indic digit
]


@pytest.mark.parametrize("bad", _ETH_BAD_HASHES)
def test_check_tx_hash_refuses_what_int_base_16_accepts(bad: str) -> None:
    """Release Mythos C-4: `int(x, 16)` takes each of these, so 66-character strings that name no
    transaction were stored in durable records."""
    from pyrxd.eth_wallet.locator import check_tx_hash

    assert len(bad) == 66
    with pytest.raises(ValidationError, match="not hex"):
        check_tx_hash(bad)


def test_check_tx_hash_accepts_a_real_hash() -> None:
    from pyrxd.eth_wallet.locator import check_tx_hash

    assert check_tx_hash("0x" + "aB" * 32) == "0x" + "aB" * 32


@pytest.mark.parametrize("vout", [" 1", "1 ", "+1", "-1", "1_0", "١", "1\n", "4294967296", "9" * 20, ""])
def test_the_outpoint_vout_must_be_ascii_decimal_digits(vout: str) -> None:
    """Release Mythos C-7: `int()` took these, so two strings named one outpoint and "1_0" named
    output 10."""
    with pytest.raises(ValidationError, match="vout"):
        _validate_outpoint(f"{GOOD}:{vout}")


@pytest.mark.parametrize(("vout", "expected"), [("0", 0), ("1", 1), ("01", 1), ("10", 10), ("4294967295", 4294967295)])
def test_a_decimal_vout_is_accepted(vout: str, expected: int) -> None:
    # "01" stays accepted, as every sibling outpoint parser accepts it (radiant_leg._VOUT_RE): a
    # stored outpoint that parses there must still build a claim here.
    assert _validate_outpoint(f"{GOOD}:{vout}") == (GOOD, expected)
