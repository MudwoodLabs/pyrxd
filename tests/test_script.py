"""Tests for script execution engine (spend.py) and script templates.

Scope per module docstring in spend.py:
  - P2PKH fully implemented — tested here
  - Unknown opcode raises ValidationError via script_evaluation_error()
  - Malformed script bytes raise on construction/chunk-build

Note: Full P2PKH spend execution requires a complete Transaction context with
source satoshis, which involves significant setup. These tests cover:
  1. P2PKH locking script construction (script/type.py)
  2. Script byte serialization round-trip
  3. ValidationError raised on script execution errors
  4. UnsupportedScriptError is importable and is a subclass of RxdSdkError
"""

from __future__ import annotations

import pytest

from pyrxd.constants import REF_OPERAND_OPCODES
from pyrxd.keys import PrivateKey
from pyrxd.script.script import Script, ScriptMalformedError
from pyrxd.script.type import P2PKH, BareMultisig, RPuzzle
from pyrxd.security.errors import RxdSdkError, UnsupportedScriptError, ValidationError

# ── UnsupportedScriptError is properly defined ───────────────────────────────


def test_unsupported_script_error_is_sdk_error():
    """UnsupportedScriptError must be a subclass of RxdSdkError."""
    assert issubclass(UnsupportedScriptError, RxdSdkError)


def test_unsupported_script_error_can_be_raised():
    """UnsupportedScriptError can be raised and caught."""
    with pytest.raises(UnsupportedScriptError):
        raise UnsupportedScriptError("opcode OP_UNKNOWN not yet supported")


# ── P2PKH locking script construction ────────────────────────────────────────


def test_p2pkh_locking_script_from_address():
    """P2PKH.lock() from a known address must produce the canonical locking script.

    The pubkey hash below is the HASH160 of the Genesis-block-style
    BTC mainnet address ``1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa``. Using
    the hash directly avoids pulling base58 / bech32 decode into this
    test — those paths are exercised elsewhere.
    """
    # Known pubkey hash for 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa.
    pubkey_hash = bytes.fromhex("20bb5c3bfaef0231dc05190e7f1c8e22e098991e")
    script = P2PKH().lock(pubkey_hash)

    # P2PKH = OP_DUP OP_HASH160 <20-byte-pkh> OP_EQUALVERIFY OP_CHECKSIG
    hex_script = script.hex()
    assert hex_script == "76a91420bb5c3bfaef0231dc05190e7f1c8e22e098991e88ac"


def test_p2pkh_locking_script_wrong_hash_length():
    """P2PKH.lock() must raise ValidationError for a public key hash that is not 20 bytes."""
    with pytest.raises(ValidationError, match="invalid byte length"):
        P2PKH().lock(b"\x00" * 19)


# ── Script round-trip ─────────────────────────────────────────────────────────


def test_script_hex_round_trip():
    """Script constructed from hex must serialize back to the same hex."""
    hex_str = "76a91420bb5c3bfaef0231dc05190e7f1c8e22e098991e88ac"
    script = Script(hex_str)
    assert script.hex() == hex_str


def test_script_bytes_round_trip():
    """Script constructed from bytes must serialize back to the same bytes."""
    raw = bytes.fromhex("76a91420bb5c3bfaef0231dc05190e7f1c8e22e098991e88ac")
    script = Script(raw)
    assert script.serialize() == raw


def test_empty_script_is_valid():
    """Script(None) and Script(b'') must produce an empty, valid Script."""
    assert Script(None).byte_length() == 0
    assert Script(b"").byte_length() == 0


# ── BareMultisig validation ───────────────────────────────────────────────────


def test_bare_multisig_bad_threshold_raises():
    """BareMultisig.lock() must raise ValidationError for threshold > n-of-n."""
    priv = PrivateKey.from_hex("0101010101010101010101010101010101010101010101010101010101010101")
    pubkey = priv.public_key().serialize()
    with pytest.raises(ValidationError, match="bad threshold"):
        BareMultisig().lock([pubkey], threshold=2)  # 2-of-1 is invalid


# ── RPuzzle validation ────────────────────────────────────────────────────────


def test_rpuzzle_invalid_type_raises():
    """RPuzzle constructor must raise ValidationError for an unknown puzzle type."""
    with pytest.raises(ValidationError, match="unsupported puzzle type"):
        RPuzzle(puzzle_type="BLAKE3")


def test_rpuzzle_valid_types():
    """RPuzzle constructor must accept all defined puzzle types."""
    for ptype in ["raw", "SHA1", "SHA256", "HASH256", "RIPEMD160", "HASH160"]:
        rp = RPuzzle(puzzle_type=ptype)
        assert rp.type == ptype


# ── from_asm / to_asm round trip ──────────────────────────────────────────────

_REF36 = bytes(range(36))


@pytest.mark.parametrize("op", sorted(REF_OPERAND_OPCODES))
def test_from_asm_reads_the_ref_operand_to_asm_writes(op):
    """to_asm writes a ref opcode as "<OP_NAME> <72 hex chars>" (its bare
    36-byte operand). from_asm must read that back to the same bytes, not as
    an opcode followed by a separate 36-byte push."""
    script = Script(bytes([op]) + _REF36 + bytes.fromhex("7576a914" + "cc" * 20 + "88ac"))
    asm = script.to_asm()
    assert asm.split()[1] == _REF36.hex()
    back = Script.from_asm(asm)
    assert back.hex() == script.hex()
    assert back.to_asm() == asm


@pytest.mark.parametrize(
    "operand",
    [
        "",  # nothing follows the opcode
        "ab" * 35,  # one byte short
        "ab" * 37,  # one byte long
        "zz" * 36,  # not hex
        "AB" * 36,  # not the lowercase hex to_asm writes
        "OP_DUP",  # an opcode where the operand belongs
    ],
)
def test_from_asm_refuses_a_malformed_ref_operand(operand):
    asm = f"OP_PUSHINPUTREF {operand}".strip()
    with pytest.raises(ScriptMalformedError, match="36-byte operand"):
        Script.from_asm(asm)


def test_from_asm_of_the_empty_string_is_the_empty_script():
    """The empty script disassembles to "" and must read back as empty, not
    as a lone OP_0."""
    assert Script(b"").to_asm() == ""
    assert Script.from_asm("").hex() == ""


@pytest.mark.parametrize("script_hex", ["4c0051", "4d000051", "4e0000000051", "514c00", "514c0052"])
def test_from_asm_keeps_an_empty_push_to_asm_writes_as_an_empty_token(script_hex):
    """to_asm renders a non-minimal empty push as an empty token ("4c0051" is
    " OP_1"). Reading it back must keep that stack item (as OP_0, its minimal
    form), not drop it: the empty-string case above is the whole string only."""
    asm = Script(script_hex).to_asm()
    expected = Script(script_hex.replace("4e00000000", "00").replace("4d0000", "00").replace("4c00", "00"))
    assert Script.from_asm(asm).hex() == expected.hex()
    assert len(Script.from_asm(asm).chunks) == len(Script(script_hex).chunks)
