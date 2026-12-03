"""BIP32 edges that used to derive the wrong keys, or refuse valid input, without error.

* ``bip32_derive_xkeys_from_xkey`` replaced a relative base path such as ``./0'`` by ``.``,
  so it derived at ``xkey/<change>/i`` instead of ``xkey/0'/<change>/i``.
* ``step_to_index`` refused ``0xFFFFFFFF`` (the hardened index ``2147483647'``), though a
  BIP32 child index is any uint32.
* ``Xprv.from_seed`` refused every seed that is not 64 bytes, though BIP32 allows 16 to 64,
  so BIP32's own test vector 1 (a 16-byte seed) could not be loaded.

Expected values are BIP32 test vector 1, as published in BIP32 itself.
"""

from __future__ import annotations

import pytest

from pyrxd.hd.bip32 import Xprv, bip32_derive_xkeys_from_xkey, ckd, step_to_index
from pyrxd.security.errors import ValidationError

_TV1_SEED = "000102030405060708090a0b0c0d0e0f"
_TV1 = {
    "m": "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
    "m/0'": "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
    "m/0'/1": "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
    "m/0'/1/2'/2/1000000000": (
        "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76"
    ),
}


def _master() -> Xprv:
    return Xprv.from_seed(_TV1_SEED)


# ----------------------------------------------------------------------- from_seed


def test_bip32_test_vector_1_loads_and_derives_the_published_keys() -> None:
    master = _master()
    assert master.serialize() == _TV1["m"]
    for path, expected in _TV1.items():
        assert ckd(master, path).serialize() == expected, path


@pytest.mark.parametrize("length", [16, 32, 64])
def test_every_bip32_seed_length_in_range_is_accepted(length: int) -> None:
    assert Xprv.from_seed(bytes(range(length))).depth == 0


@pytest.mark.parametrize("length", [0, 15, 65])
def test_a_seed_outside_128_to_512_bits_is_refused(length: int) -> None:
    with pytest.raises(ValidationError, match="seed byte length"):
        Xprv.from_seed(bytes(length))


# ----------------------------------------------------------------------- step_to_index


@pytest.mark.parametrize("step", [0xFFFFFFFF, "2147483647'"])
def test_the_largest_hardened_index_is_accepted(step: int | str) -> None:
    assert step_to_index(step) == 0xFFFFFFFF
    child = _master().ckd(step_to_index(step))
    assert child.index == 0xFFFFFFFF


@pytest.mark.parametrize("step", [0x100000000, "2147483648'", -1, "-1"])
def test_an_index_outside_uint32_is_refused(step: int | str) -> None:
    with pytest.raises(ValidationError, match="step out of range"):
        step_to_index(step)


# ----------------------------------------------------------------------- relative base path


def test_a_relative_base_path_keeps_every_level() -> None:
    master = _master()
    keys = bip32_derive_xkeys_from_xkey(master, 0, 2, path="./0'", change=1)
    # m/0'/1 is published; its children are what a "./0'" base with change 1 must yield.
    change_level = Xprv(_TV1["m/0'/1"])
    assert [k.serialize() for k in keys] == [change_level.ckd(0).serialize(), change_level.ckd(1).serialize()]


def test_the_default_path_still_derives_from_the_key_itself() -> None:
    """Honest path: the default base "m/" on a NON-master key means "from this key"."""
    account = ckd(_master(), "m/0'")
    keys = bip32_derive_xkeys_from_xkey(account, 0, 1, change=1)
    assert keys[0].serialize() == Xprv(_TV1["m/0'/1"]).ckd(0).serialize()


def test_an_absolute_base_path_still_works_from_the_master() -> None:
    keys = bip32_derive_xkeys_from_xkey(_master(), 0, 1, path="m/0'", change=1)
    assert keys[0].serialize() == Xprv(_TV1["m/0'/1"]).ckd(0).serialize()


def test_a_base_path_with_no_root_is_refused_not_dropped() -> None:
    with pytest.raises(ValidationError, match="must start with"):
        bip32_derive_xkeys_from_xkey(_master(), 0, 1, path="0'", change=1)
