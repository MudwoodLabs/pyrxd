"""``keys.py`` defects on the message-signing and ECIES paths.

* ``verify_signed_text`` rebuilt the address with the MAINNET prefix whatever the address
  said, so a testnet key's own ``sign_text`` output never verified.
* ``PrivateKey.decrypt`` let non-UTF-8 magic bytes escape as ``UnicodeDecodeError`` and a bad
  ephemeral public key as coincurve's ``ValueError``, not the ``ValidationError`` it raises
  for every other malformed ciphertext.
* ``_sign_custom_k`` used ``x(R)`` as ``r`` without reducing it mod n. An ``x`` in ``[n, p)``
  happens about once in 2**128 nonces, so no real nonce is known to hit it: the test below
  substitutes the point multiplication to produce one (a mocked point, not a real signature).
"""

from __future__ import annotations

import pytest

import pyrxd.keys as keys_module
from pyrxd.base58 import base58check_encode
from pyrxd.constants import ADDRESS_PREFIX_NETWORK_DICT, Network
from pyrxd.curve import Point, curve
from pyrxd.keys import PrivateKey, verify_signed_text
from pyrxd.security.errors import ValidationError
from pyrxd.utils import deserialize_ecdsa_der

# ----------------------------------------------------------------------- verify_signed_text


@pytest.mark.parametrize("network", [Network.MAINNET, Network.TESTNET])
def test_a_keys_own_signed_text_verifies_on_its_network(network: Network) -> None:
    key = PrivateKey(network=network)
    address, signature = key.sign_text("hi")
    assert verify_signed_text("hi", address, signature)


@pytest.mark.parametrize("network", [Network.MAINNET, Network.TESTNET])
def test_another_keys_address_does_not_verify_on_either_network(network: Network) -> None:
    signer, other = PrivateKey(network=Network.TESTNET), PrivateKey()
    _, signature = signer.sign_text("hi")
    assert not verify_signed_text("hi", other.address(network=network), signature)


def test_a_signature_does_not_verify_other_text() -> None:
    key = PrivateKey(network=Network.TESTNET)
    address, signature = key.sign_text("hi")
    assert not verify_signed_text("bye", address, signature)


def test_an_address_with_an_unknown_network_prefix_does_not_verify() -> None:
    key = PrivateKey()
    _, signature = key.sign_text("hi")
    hash160 = key.public_key().hash160()
    # A prefix byte the network table does not know, whose encoding still passes the
    # P2PKH shape check: derived by search, not hand-picked.
    for byte in range(256):
        prefix = bytes([byte])
        if prefix in ADDRESS_PREFIX_NETWORK_DICT:
            continue
        candidate = base58check_encode(prefix + hash160)
        if candidate[0] in "1mn":
            break
    else:  # pragma: no cover - the search space always has one
        pytest.fail("no unknown prefix encodes to a P2PKH-shaped address")
    assert not verify_signed_text("hi", candidate, signature)


def test_a_non_address_is_false_not_an_exception() -> None:
    key = PrivateKey()
    _, signature = key.sign_text("hi")
    assert verify_signed_text("hi", "not-an-address", signature) is False


# ----------------------------------------------------------------------- decrypt


def _ciphertext(key: PrivateKey) -> bytes:
    return key.public_key().encrypt(b"hello ECIES")


def test_non_utf8_magic_bytes_raise_validation_error() -> None:
    key = PrivateKey()
    bad = b"\xff\xfe\xfd\xfc" + _ciphertext(key)[4:]
    with pytest.raises(ValidationError, match="invalid magic bytes"):
        key.decrypt(bad)


def test_a_bad_ephemeral_public_key_raises_validation_error() -> None:
    key = PrivateKey()
    good = _ciphertext(key)
    bad = good[:4] + b"\x05" + b"\x00" * 32 + good[37:]  # 0x05 is no SEC1 prefix
    with pytest.raises(ValidationError, match="invalid ephemeral public key"):
        key.decrypt(bad)


def test_a_well_formed_ciphertext_still_decrypts() -> None:
    key = PrivateKey()
    assert key.decrypt(_ciphertext(key)) == b"hello ECIES"


# ----------------------------------------------------------------------- custom-k r


def test_custom_k_reduces_r_mod_n(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mocked: the point multiplication returns an x in [n, p), the case that cannot be found."""
    excess = 5
    assert curve.n + excess < curve.p
    monkeypatch.setattr(keys_module, "curve_multiply", lambda k, g: Point(curve.n + excess, 1))
    r, _s = deserialize_ecdsa_der(PrivateKey().sign(b"msg", k=7))
    assert r == excess


def test_custom_k_signature_still_verifies() -> None:
    key = PrivateKey()
    signature = key.sign(b"msg", k=123456789)
    assert key.verify(signature, b"msg")


def test_custom_k_refuses_r_of_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mocked: x(R) == n reduces to r == 0, which is no signature."""
    monkeypatch.setattr(keys_module, "curve_multiply", lambda k, g: Point(curve.n, 1))
    with pytest.raises(ValueError, match="Invalid r value"):
        PrivateKey().sign(b"msg", k=7)
