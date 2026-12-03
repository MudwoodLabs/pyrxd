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
from pyrxd.hd.bip32 import ckd, master_xprv_from_seed
from pyrxd.hd.bip39 import mnemonic_from_entropy, seed_from_mnemonic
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


# ----------------------------------------------------------------------- loading an old file


def _save_with_account(mnemonic: str, path: Path, account: int) -> None:
    """Write a file as an earlier pyrxd could: the account is set after construction."""
    wallet = HdWallet.from_mnemonic(mnemonic, coin_type=512)
    wallet.account = account
    wallet.save(path)


def test_loading_an_old_negative_account_names_the_derivation_it_used(mnemonic: str, tmp_path: Path) -> None:
    path = tmp_path / "wallet.dat"
    _save_with_account(mnemonic, path, -1)
    with pytest.raises(ValidationError) as excinfo:
        HdWallet.load(path, mnemonic)
    message = str(excinfo.value)
    assert "records account -1" in message
    assert "m/44'/512'/2147483647/<change>/<index>" in message
    # The path the message names is the one the old "/-1'" step parsed to (2**31 - 1, unhardened),
    # so following it reaches the keys the earlier wallet used.
    master = master_xprv_from_seed(seed_from_mnemonic(mnemonic))
    old = ckd(master, "m/44'/512'/-1'/0/0")
    named = ckd(master, "m/44'/512'/2147483647/0/0")
    assert old.address() == named.address()


@pytest.mark.parametrize("account", [2**31, -(2**31) - 1])
def test_loading_an_account_that_never_derived_says_so(mnemonic: str, tmp_path: Path, account: int) -> None:
    path = tmp_path / "wallet.dat"
    _save_with_account(mnemonic, path, account)
    with pytest.raises(ValidationError, match="no key was derived"):
        HdWallet.load(path, mnemonic)


# ----------------------------------------------------------------------- short writes

_MAX_WRITE_CALLS = 10_000


def _short_writes(monkeypatch: pytest.MonkeyPatch, chunk: int) -> list[int]:
    """Make every ``os.write`` in the wallet module write at most *chunk* bytes."""
    real_write = os.write
    counts: list[int] = []

    def short_write(fd: int, data: bytes) -> int:
        # Bounded: a save loop that never gives up on zero-byte writes must fail here, not hang.
        if len(counts) >= _MAX_WRITE_CALLS:
            raise RuntimeError("save kept calling os.write after it stopped making progress")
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


def test_an_interrupted_save_keeps_the_old_file_and_leaves_no_temp_file(
    mnemonic: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Ctrl-C mid-save is a BaseException, not an Exception: it must still clean up the temp file."""
    path = tmp_path / "wallet.dat"
    HdWallet.from_mnemonic(mnemonic).save(path)
    before = path.read_bytes()

    def interrupted(fd: int) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(hd_wallet_module.os, "fsync", interrupted)
    with pytest.raises(KeyboardInterrupt):
        HdWallet.from_mnemonic(mnemonic, account=1).save(path)
    assert path.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["wallet.dat"]


def test_save_flushes_the_directory_after_the_rename(
    mnemonic: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The rename is durable only once the directory entry is flushed too."""
    real_fsync = os.fsync
    synced: list[bool] = []

    def recording_fsync(fd: int) -> None:
        synced.append(os.path.isdir(f"/proc/self/fd/{fd}"))
        real_fsync(fd)

    monkeypatch.setattr(hd_wallet_module.os, "fsync", recording_fsync)
    HdWallet.from_mnemonic(mnemonic).save(tmp_path / "wallet.dat")
    assert synced == [False, True], synced


def test_a_directory_that_cannot_be_flushed_does_not_fail_the_save(
    mnemonic: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_fsync = os.fsync

    def no_dir_fsync(fd: int) -> None:
        if os.path.isdir(f"/proc/self/fd/{fd}"):
            raise OSError("fsync not supported on this directory")
        real_fsync(fd)

    monkeypatch.setattr(hd_wallet_module.os, "fsync", no_dir_fsync)
    path = tmp_path / "wallet.dat"
    HdWallet.from_mnemonic(mnemonic, account=4).save(path)
    monkeypatch.undo()
    assert HdWallet.load(path, mnemonic).account == 4
