"""``redact`` and ``_FixedBytes.from_hex`` gaps.

* A key held in a ``bytearray`` or ``memoryview`` fell through to "other types" and was
  printed verbatim by every ``RxdSdkError``.
* ``"0x" + 64 hex`` (how EVM tooling and this SDK's own ETH side write a key) failed the
  all-hex test because of the prefix and passed through whole.
* ``from_hex`` documents that it rejects whitespace; ``bytes.fromhex`` skips it.
"""

from __future__ import annotations

import os

import pytest

from pyrxd.security.errors import KeyMaterialError, ValidationError, redact
from pyrxd.security.types import Hex20, Hex32

# ----------------------------------------------------------------------- buffers


@pytest.mark.parametrize("wrap", [bytearray, memoryview, bytes], ids=["bytearray", "memoryview", "bytes"])
def test_a_key_in_any_byte_buffer_is_redacted(wrap) -> None:
    secret = os.urandom(32)
    err = KeyMaterialError(wrap(secret))
    for rendered in (str(err), repr(err)):
        assert secret.hex() not in rendered.replace("\\x", "")
        assert "<redacted:32b>" in rendered


def test_a_multibyte_memoryview_counts_bytes_not_items() -> None:
    view = memoryview(bytearray(os.urandom(32))).cast("I")  # 8 items, 32 bytes
    assert len(view) == 8
    assert redact(view) == "<redacted:32b>"


@pytest.mark.parametrize("wrap", [bytearray, memoryview])
def test_a_short_buffer_is_returned_unchanged(wrap) -> None:
    value = wrap(b"\x01\x02\x03\x04")
    assert redact(value) is value


# ----------------------------------------------------------------------- 0x hex


@pytest.mark.parametrize("prefix", ["0x", "0X"])
def test_a_0x_prefixed_private_key_is_redacted(prefix: str) -> None:
    key = prefix + os.urandom(32).hex()
    assert redact(key) == "<redacted>"
    assert key[2:] not in str(KeyMaterialError(key))


@pytest.mark.parametrize("pad", [" ", "\n", "\t "])
def test_a_0x_key_with_surrounding_whitespace_is_redacted(pad: str) -> None:
    key = pad + "0x" + os.urandom(32).hex() + pad
    assert redact(key) == "<redacted>"


@pytest.mark.parametrize(("digits", "should_redact"), [(8, False), (9, True), (40, True)])
def test_the_0x_threshold_counts_hex_digits_like_the_bare_form(digits: int, should_redact: bool) -> None:
    value = "0x" + os.urandom(32).hex()[:digits]
    was_redacted = redact(value) == "<redacted>"
    assert was_redacted is should_redact


@pytest.mark.parametrize("value", ["0x1f", "0xdeadbeef", "0xZZZZZZZZZZZZ", "0x", "expected 0x02 or 0x03"])
def test_short_or_non_hex_0x_values_are_kept(value: str) -> None:
    assert redact(value) == value


# ----------------------------------------------------------------------- from_hex


@pytest.mark.parametrize("cls", [Hex32, Hex20])
@pytest.mark.parametrize("spot", ["inner", "leading", "trailing", "newline"])
def test_from_hex_rejects_whitespace(cls, spot: str) -> None:
    good = os.urandom(cls._expected_len).hex()
    bad = {
        "inner": good[:2] + " " + good[2:],
        "leading": " " + good,
        "trailing": good + " ",
        "newline": good + "\n",
    }[spot]
    with pytest.raises(ValidationError, match="invalid hex"):
        cls.from_hex(bad)


@pytest.mark.parametrize("cls", [Hex32, Hex20])
def test_from_hex_accepts_plain_hex_in_either_case(cls) -> None:
    raw = os.urandom(cls._expected_len)
    assert cls.from_hex(raw.hex()) == raw
    assert cls.from_hex(raw.hex().upper()) == raw
