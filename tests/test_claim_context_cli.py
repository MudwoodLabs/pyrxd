"""``pyrxd-claim-context``: the writer of ``<swap_id>.claim.json``.

Every key and pubkey-hash is generated. The written file is read back by the watchtower's own
``load_claim_context`` and its leg builds the covenant the record committed to.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

import coincurve
import pytest

from pyrxd.btc_wallet import taproot as t
from pyrxd.constants import Network
from pyrxd.gravity.htlc_covenant import holder_hash
from pyrxd.gravity.radiant_leg import RadiantChainIO
from pyrxd.gravity.swap_state import NegotiatedTerms, RecordRole, SwapRecord, SwapState
from pyrxd.gravity.watch.claim_context import main, write_claim_context
from pyrxd.gravity.watch.claim_executor import load_claim_context, make_radiant_claim_leg
from pyrxd.keys import PrivateKey
from pyrxd.security.errors import ValidationError

_REF = os.urandom(32) + (1).to_bytes(4, "little")


class _Party:
    def __init__(self) -> None:
        self.key = PrivateKey(os.urandom(32))
        self.pkh = self.key.public_key().hash160()
        self.address = self.key.public_key().address(network=Network.MAINNET)


def _xonly() -> bytes:
    return coincurve.PublicKeyXOnly.from_secret(os.urandom(32)).format()


def _record(taker: _Party, maker: _Party, *, variant: str = "rxd", role: RecordRole | None = None, **over: Any):
    ref = b"" if variant == "rxd" else _REF
    terms: dict[str, Any] = {
        "hashlock": hashlib.sha256(os.urandom(32)).digest(),
        "btc_sats": 100_000,
        "radiant_amount": 1_000_000,
        "t_btc": t.Timelock(36, t.TimeUnit.BLOCKS),
        "t_rxd": t.Timelock(72, t.TimeUnit.BLOCKS),
        "asset_variant": variant,
        "genesis_ref": ref,
        "taker_dest_hash": holder_hash(taker.pkh, variant=variant, genesis_ref=ref),
        "maker_dest_hash": holder_hash(maker.pkh, variant=variant, genesis_ref=ref),
        "btc_claim_pubkey_xonly": _xonly(),
        "btc_refund_pubkey_xonly": _xonly(),
    }
    terms.update(over)
    return SwapRecord(state=SwapState.SECRET_REVEALED, terms=NegotiatedTerms(**terms), role=role)


def _save(tmp_path: Path, record: SwapRecord) -> Path:
    path = tmp_path / "swap1.json"
    path.write_text(json.dumps(record.to_dict()))
    return path


class _Client:
    async def broadcast(self, raw_tx: bytes) -> str:  # pragma: no cover - never called
        raise AssertionError

    async def get_transaction_verbose(self, txid: str) -> dict:  # pragma: no cover - never called
        raise AssertionError

    async def get_utxos(self, script_hash: bytes) -> list:  # pragma: no cover - never called
        raise AssertionError


class _NoFees:
    def next_fee_input(self):  # pragma: no cover - never called
        raise AssertionError


@pytest.mark.parametrize("variant", ["rxd", "ft", "nft"])
@pytest.mark.parametrize("form", ["address", "hex"])
async def test_the_watchtower_accepts_the_written_file(
    tmp_path: Path, variant: str, form: str, capsys: pytest.CaptureFixture[str]
) -> None:
    taker, maker = _Party(), _Party()
    record = _record(taker, maker, variant=variant)
    path = _save(tmp_path, record)
    t_arg, m_arg = (taker.address, maker.address) if form == "address" else (taker.pkh.hex(), maker.pkh.hex())

    assert main(["--record", str(path), "--taker", t_arg, "--maker", m_arg]) == 0

    dest = tmp_path / "swap1.claim.json"
    assert str(dest) in capsys.readouterr().out
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    context = load_claim_context(tmp_path, "swap1")
    assert context is not None and (context.taker_pkh, context.maker_pkh) == (taker.pkh, maker.pkh)
    leg = make_radiant_claim_leg(context, chain_io=RadiantChainIO(_Client()), fee_source=_NoFees(), network="bc")
    # Raises unless these pubkey-hashes give the holder hashes the record committed to.
    assert await leg.expected_covenant_scriptpubkey(record.terms)


def test_out_dir_is_where_the_file_goes(tmp_path: Path) -> None:
    taker, maker = _Party(), _Party()
    path = _save(tmp_path, _record(taker, maker))
    out = tmp_path / "blobs"
    assert main(["--record", str(path), "--taker", taker.address, "--maker", maker.address, "--out-dir", str(out)]) == 0
    assert load_claim_context(out, "swap1") is not None
    assert not (tmp_path / "swap1.claim.json").exists()


@pytest.mark.parametrize("role", [None, RecordRole.TAKER, RecordRole.NONE])
def test_a_record_that_is_not_the_makers_is_accepted(tmp_path: Path, role: RecordRole | None) -> None:
    taker, maker = _Party(), _Party()
    path = _save(tmp_path, _record(taker, maker, role=role))
    assert write_claim_context(record_path=path, taker_pkh=taker.pkh, maker_pkh=maker.pkh).exists()


def _refused(tmp_path: Path, path: Path, taker_pkh: bytes, maker_pkh: bytes) -> str:
    with pytest.raises(ValidationError) as info:
        write_claim_context(record_path=path, taker_pkh=taker_pkh, maker_pkh=maker_pkh)
    assert not (tmp_path / "swap1.claim.json").exists()
    return str(info.value)


@pytest.mark.parametrize("variant", ["rxd", "ft", "nft"])
def test_a_wrong_taker_is_named(tmp_path: Path, variant: str) -> None:
    taker, maker = _Party(), _Party()
    path = _save(tmp_path, _record(taker, maker, variant=variant))
    message = _refused(tmp_path, path, _Party().pkh, maker.pkh)
    assert "--taker" in message and "--maker" not in message


def test_a_wrong_maker_is_named(tmp_path: Path) -> None:
    taker, maker = _Party(), _Party()
    path = _save(tmp_path, _record(taker, maker))
    message = _refused(tmp_path, path, taker.pkh, _Party().pkh)
    assert "--maker does not match" in message and "--taker" not in message


def test_swapped_parties_are_hinted(tmp_path: Path) -> None:
    taker, maker = _Party(), _Party()
    path = _save(tmp_path, _record(taker, maker))
    message = _refused(tmp_path, path, maker.pkh, taker.pkh)
    assert "look swapped" in message


def test_two_unrelated_hashes_are_not_called_swapped(tmp_path: Path) -> None:
    path = _save(tmp_path, _record(_Party(), _Party()))
    message = _refused(tmp_path, path, _Party().pkh, _Party().pkh)
    assert "--taker" in message and "--maker" in message and "swapped" not in message


def test_a_maker_record_is_refused(tmp_path: Path) -> None:
    taker, maker = _Party(), _Party()
    path = _save(tmp_path, _record(taker, maker, role=RecordRole.MAKER))
    assert "maker-role" in _refused(tmp_path, path, taker.pkh, maker.pkh)


def test_an_eth_swap_is_refused(tmp_path: Path) -> None:
    taker, maker = _Party(), _Party()
    record = _record(
        taker,
        maker,
        counter_chain="eth",
        value_amount=10**15,
        eth_timeout_unix_s=4_000_000_000,
        btc_claim_pubkey_xonly=bytes(32),
        btc_refund_pubkey_xonly=bytes(32),
    )
    path = _save(tmp_path, record)
    assert "'eth' swap" in _refused(tmp_path, path, taker.pkh, maker.pkh)


@pytest.mark.parametrize("content", [None, "not json", "[]", "{}"])
def test_an_unreadable_record_is_refused(tmp_path: Path, content: str | None) -> None:
    path = tmp_path / "swap1.json"
    if content is not None:
        path.write_text(content)
    _refused(tmp_path, path, os.urandom(20), os.urandom(20))


@pytest.mark.parametrize("flag", ["--taker", "--maker"])
def test_a_private_key_pasted_as_a_party_is_refused_and_not_echoed(
    tmp_path: Path, flag: str, capsys: pytest.CaptureFixture[str]
) -> None:
    taker, maker = _Party(), _Party()
    path = _save(tmp_path, _record(taker, maker))
    wif = taker.key.wif(network=Network.MAINNET)
    args = {"--record": str(path), "--taker": taker.address, "--maker": maker.address, flag: wif}

    assert main([x for pair in args.items() for x in pair]) == 1

    captured = capsys.readouterr()
    assert flag in captured.err and wif not in captured.err + captured.out
    assert not (tmp_path / "swap1.claim.json").exists()


@pytest.mark.parametrize("bad", ["ab" * 19, "zz" * 20, "1" * 34])
def test_a_party_that_is_neither_address_nor_hex_is_refused(
    tmp_path: Path, bad: str, capsys: pytest.CaptureFixture[str]
) -> None:
    taker, maker = _Party(), _Party()
    path = _save(tmp_path, _record(taker, maker))
    assert main(["--record", str(path), "--taker", bad, "--maker", maker.address]) == 1
    assert "--taker must be" in capsys.readouterr().err


def test_the_console_script_is_registered() -> None:
    pyproject = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text()
    assert 'pyrxd-claim-context = "pyrxd.gravity.watch.claim_context:main"' in pyproject


@pytest.mark.parametrize("variant", ["rxd", "ft", "nft"])
def test_a_token_swap_is_told_the_watchtower_does_not_claim_it(
    tmp_path: Path, variant: str, capsys: pytest.CaptureFixture[str]
) -> None:
    taker, maker = _Party(), _Party()
    path = _save(tmp_path, _record(taker, maker, variant=variant))
    assert main(["--record", str(path), "--taker", taker.address, "--maker", maker.address]) == 0
    said = capsys.readouterr().out
    assert ("does not claim" in said) is (variant != "rxd")
