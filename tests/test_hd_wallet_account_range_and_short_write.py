"""Two ``HdWallet`` defects that each lose or misplace funds without an error.

* ``account=-1`` was accepted: the path became ``m/44'/<coin>'/-1'``, which derives at the
  UNhardened index ``0x7FFFFFFF``, keys no other wallet reproduces.
* ``save`` made a single ``os.write`` call and ignored its count, so a short write (a disk
  filling partway) renamed a truncated blob over the good wallet file.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from pyrxd.hd import wallet as hd_wallet_module
from pyrxd.hd.bip39 import mnemonic_from_entropy
from pyrxd.hd.wallet import HdWallet
from pyrxd.security.errors import ValidationError


@pytest.fixture
def mnemonic() -> str:
    return mnemonic_from_entropy()


# ----------------------------------------------------------------------- account range


@pytest.mark.parametrize("account", [-1, 2**31, True, "0", 0.0])
def test_an_account_outside_the_hardened_range_is_refused(mnemonic: str, account: object) -> None:
    with pytest.raises(ValidationError, match="account"):
        HdWallet.from_mnemonic(mnemonic, account=account)  # type: ignore[arg-type]


@pytest.mark.parametrize("account", [0, 1, 2**31 - 1])
def test_an_account_in_range_is_accepted(mnemonic: str, account: int) -> None:
    wallet = HdWallet.from_mnemonic(mnemonic, account=account)
    assert wallet.account_path.endswith(f"/{account}'")


# ----------------------------------------------------------------------- short writes


def _short_writes(monkeypatch: pytest.MonkeyPatch, chunk: int) -> list[int]:
    """Make every ``os.write`` in the wallet module write at most *chunk* bytes."""
    real_write = os.write
    counts: list[int] = []

    def short_write(fd: int, data: bytes) -> int:
        written = real_write(fd, bytes(data)[:chunk])
        counts.append(written)
        return written

    monkeypatch.setattr(hd_wallet_module.os, "write", short_write)
    return counts


def test_save_survives_short_writes_and_round_trips(
    mnemonic: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wallet = HdWallet.from_mnemonic(mnemonic, account=3)
    wallet.external_tip = 7
    path = tmp_path / "wallet.dat"
    counts = _short_writes(monkeypatch, chunk=5)
    wallet.save(path)
    assert len(counts) > 1, "the stub never forced a short write"
    monkeypatch.undo()
    loaded = HdWallet.load(path, mnemonic)
    assert (loaded.account, loaded.external_tip) == (3, 7)
    assert sum(counts) == path.stat().st_size


def test_a_write_that_makes_no_progress_keeps_the_old_file(
    mnemonic: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The atomic-replace half: a failed save leaves the previous file and no temp file."""
    path = tmp_path / "wallet.dat"
    HdWallet.from_mnemonic(mnemonic).save(path)
    before = path.read_bytes()
    _short_writes(monkeypatch, chunk=0)
    with pytest.raises(OSError, match="wrote no bytes"):
        HdWallet.from_mnemonic(mnemonic, account=1).save(path)
    assert path.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["wallet.dat"]


def test_save_without_short_writes_still_round_trips(mnemonic: str, tmp_path: Path) -> None:
    path = tmp_path / "wallet.dat"
    HdWallet.from_mnemonic(mnemonic, account=2).save(path)
    assert HdWallet.load(path, mnemonic).account == 2
