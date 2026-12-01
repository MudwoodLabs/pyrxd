"""``build_mutable_scriptsig`` pushes a payload above 64 KB, as the reveal builder does.

The update envelope spelled its own push ladder and stopped at OP_PUSHDATA2, so a payload
of 65,536 bytes or more raised ``push_bytes: data too large`` although the reveal builder
(``_encode_payload_push``) accepts it up to ``_MAX_CBOR_PAYLOAD_BYTES``. A token minted with
such a payload could be revealed by pyrxd and then never updated by it.

A >64 KB OP_PUSHDATA4 push in a scriptSig, hashed by ``OP_HASH256``, is consensus-valid on
Radiant: the GLYPH deploy reveal ``b965b32d…9dd6`` (block 228604) carries a 65,569-byte
payload that way. That is the chain's verdict on a >64 KB element, not this test's.
"""

from __future__ import annotations

import cbor2
import pytest

from pyrxd.glyph.payload import _MAX_CBOR_PAYLOAD_BYTES, build_mutable_scriptsig
from pyrxd.script.script import Script
from pyrxd.security.errors import ValidationError


def _cbor_of_size(n: int) -> bytes:
    """A valid envelope whose CBOR encoding is exactly ``n`` bytes."""
    base = len(cbor2.dumps({"p": [2], "name": "t", "pad": b""}))
    # A CBOR byte-string header grows with its length; search the pad size that lands on n.
    for pad in range(max(0, n - base - 8), n):
        raw = cbor2.dumps({"p": [2], "name": "t", "pad": b"\x00" * pad})
        if len(raw) == n:
            return raw
    raise AssertionError(f"no pad gives {n} bytes")


def _payload_push(cbor: bytes) -> bytes:
    sig = build_mutable_scriptsig("mod", cbor, 0, 0, 0, 1)
    chunks = Script(sig).chunks
    assert chunks[0].data == b"gly"
    assert chunks[1].data == cbor, "the payload did not round-trip through the script parser"
    return sig[4 : sig.index(cbor, 4)]  # the push opcode + length prefix


@pytest.mark.parametrize("n", [65_536, 70_000, _MAX_CBOR_PAYLOAD_BYTES])
def test_a_payload_above_64_kb_is_pushed_with_pushdata4(n: int) -> None:
    cbor = _cbor_of_size(n)
    assert _payload_push(cbor) == b"\x4e" + n.to_bytes(4, "little")


@pytest.mark.parametrize(
    ("n", "prefix_len", "opcode"),
    [(75, 1, None), (76, 2, 0x4C), (255, 2, 0x4C), (256, 3, 0x4D), (65_535, 3, 0x4D)],
)
def test_smaller_payloads_keep_their_minimal_push(n: int, prefix_len: int, opcode: int | None) -> None:
    """Honest path, and MINIMALDATA: below 64 KB the push is unchanged and minimal."""
    prefix = _payload_push(_cbor_of_size(n))
    assert len(prefix) == prefix_len
    assert prefix[0] == (n if opcode is None else opcode)


def test_a_payload_over_the_cap_is_still_refused() -> None:
    with pytest.raises(ValidationError, match="too large"):
        build_mutable_scriptsig("mod", b"\xa0" + b"\x00" * _MAX_CBOR_PAYLOAD_BYTES, 0, 0, 0, 1)
