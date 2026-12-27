"""``swap build-claim`` / ``build-refund`` when a UTXO listing cannot be read.

The server is a fake whose listing fails for the chosen script and which still serves a
transaction by txid. With no listing, the covenant output is the one named by
``--covenant-outpoint`` or the recovery file, the fee output is the one named by ``--fee-utxo``,
and each is checked against its transaction's bytes.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from pyrxd.cli import swap_cmds
from pyrxd.hash import hash256
from pyrxd.network.electrumx import UtxoRecord
from pyrxd.script.script import Script
from pyrxd.security.errors import NetworkError, TlsPinMismatchError
from pyrxd.transaction.transaction import Transaction
from pyrxd.transaction.transaction_input import TransactionInput
from pyrxd.transaction.transaction_output import TransactionOutput

from .test_swap_recovery import P
from .test_swap_recovery_cmds import FEE_VALUE, _ctx, _invoke, swap  # noqa: F401  (fixture)

_TIP = 500


def _funding(spk: bytes, value: int) -> tuple[str, bytes]:
    tx = Transaction(
        [TransactionInput(source_txid="11" * 32, source_output_index=0, unlocking_script=Script(b"\x51"))],
        [TransactionOutput(Script(spk), value)],
    )
    raw = tx.serialize()
    return hash256(raw)[::-1].hex(), raw


class _Server:
    def __init__(self) -> None:
        self.listing: dict[Any, list[UtxoRecord]] = {}
        self.failing: set[Any] = set()
        self.error: type[NetworkError] = NetworkError
        self.raw: dict[str, bytes] = {}
        self.confirmations = 25
        self.read: list[str] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return None

    async def get_utxos(self, sh):
        if sh in self.failing:
            raise self.error("history too large")
        return self.listing.get(sh, [])

    async def get_history(self, sh):
        if sh in self.failing:
            raise self.error("history too large")
        return []

    async def get_tip_height(self):
        return _TIP

    async def get_transaction(self, txid):
        self.read.append(str(txid))
        if str(txid) not in self.raw:
            raise NetworkError("no such transaction")
        return self.raw[str(txid)]

    async def get_transaction_verbose(self, txid):
        return {"confirmations": self.confirmations}

    async def broadcast(self, raw):  # pragma: no cover - asserted never to run
        raise AssertionError("the cold recovery toolkit must never broadcast")


@pytest.fixture
def scene(swap):  # noqa: F811
    server = _Server()
    cov_spk = swap["cov"].funded_spk
    fee_spk = b"\x76\xa9\x14" + bytes(swap["fee_key"].public_key().hash160()) + b"\x88\xac"
    cov_txid, server.raw_cov = _funding(cov_spk, 100_000)
    fee_txid, fee_raw = _funding(fee_spk, FEE_VALUE)
    server.raw = {cov_txid: server.raw_cov, fee_txid: fee_raw}
    server.listing = {
        swap["cov_sh"]: [UtxoRecord(tx_hash=cov_txid, tx_pos=0, value=100_000, height=_TIP - 24)],
        swap["fee_sh"]: [UtxoRecord(tx_hash=fee_txid, tx_pos=0, value=FEE_VALUE, height=90)],
    }
    return {**swap, "server": server, "cov_out": f"{cov_txid}:0", "fee_out": f"{fee_txid}:0"}


def _build(scene, verb: str, *extra):
    args = [verb, "--swap-file", str(scene["keys"]), "--fee-wif-file", str(scene["fee_file"]), *extra]
    if verb == "build-claim":
        args += ["--preimage", P.hex()]
    return _invoke(args, _ctx(scene["server"], output_mode="json"))


def _payload(res) -> dict[str, Any]:
    assert res.exit_code == 0, res.output
    # A warning may be logged ahead of the JSON document.
    return json.loads(res.output[res.output.index("{") :])


_VERBS = ["build-claim", "build-refund"]


# --------------------------------------------------------------------------- the covenant


@pytest.mark.parametrize("verb", _VERBS)
def test_the_named_covenant_output_is_used_when_its_listing_fails(scene, verb: str) -> None:
    scene["server"].failing = {scene["cov_sh"]}
    payload = _payload(_build(scene, verb, "--covenant-outpoint", scene["cov_out"]))
    assert payload["covenant_outpoint"] == scene["cov_out"]
    assert payload["covenant_identified_by"] == "pinned"
    assert payload["covenant_unspent_checked"] is False
    assert payload["ignored_outputs"] is None
    assert payload["fee_unspent_checked"] is True


def test_the_recorded_covenant_output_is_used_when_its_listing_fails(scene) -> None:
    doc = json.loads(scene["keys"].read_text())
    doc["rxd_covenant_outpoint"] = scene["cov_out"]
    scene["keys"].write_text(json.dumps(doc))
    scene["server"].failing = {scene["cov_sh"]}
    assert _payload(_build(scene, "build-refund"))["covenant_outpoint"] == scene["cov_out"]


@pytest.mark.parametrize("verb", _VERBS)
def test_an_answered_listing_reads_no_covenant_transaction(scene, verb: str) -> None:
    payload = _payload(_build(scene, verb, "--covenant-outpoint", scene["cov_out"]))
    assert payload["covenant_unspent_checked"] is True
    assert payload["ignored_outputs"] == 0
    assert scene["server"].read == []


def test_an_answered_listing_without_the_outpoint_is_still_refused(scene) -> None:
    scene["server"].listing[scene["cov_sh"]] = []
    res = _build(scene, "build-refund", "--covenant-outpoint", scene["cov_out"])
    assert res.exit_code != 0
    assert "neither live at the covenant script nor in its history" in res.output


def test_a_failed_listing_with_no_outpoint_says_how_to_name_one(scene) -> None:
    scene["server"].failing = {scene["cov_sh"]}
    res = _build(scene, "build-refund")
    assert res.exit_code != 0
    assert "--covenant-outpoint" in res.output
    assert scene["server"].read == []


def test_the_human_output_says_the_output_was_not_shown_unspent(scene) -> None:
    scene["server"].failing = {scene["cov_sh"]}
    args = ["build-refund", "--swap-file", str(scene["keys"]), "--fee-wif-file", str(scene["fee_file"])]
    res = _invoke([*args, "--covenant-outpoint", scene["cov_out"]], _ctx(scene["server"]))
    assert res.exit_code == 0, res.output
    assert "NOT SHOWN UNSPENT: the covenant listing failed" in res.output


@pytest.mark.parametrize(
    ("case", "said"),
    [
        ("wrong-bytes", "do not hash to its txid"),
        ("wrong-script", "does not pay this scriptPubKey"),
        ("wrong-value", "not the covenant amount"),
        ("no-such-output", "is not an output of its transaction"),
        ("not-served", "history too large"),
    ],
)
def test_a_named_covenant_output_its_bytes_do_not_support_is_refused(scene, case: str, said: str) -> None:
    server = scene["server"]
    server.failing = {scene["cov_sh"]}
    outpoint = scene["cov_out"]
    txid = outpoint.split(":")[0]
    if case == "wrong-bytes":
        server.raw[txid] = _funding(scene["cov"].funded_spk, 99_999)[1]
    elif case in ("wrong-script", "wrong-value"):
        spk = b"\x51" if case == "wrong-script" else scene["cov"].funded_spk
        value = 100_000 if case == "wrong-script" else 99_999
        txid, raw = _funding(spk, value)
        server.raw[txid] = raw
        outpoint = f"{txid}:0"
    elif case == "no-such-output":
        outpoint = f"{txid}:7"
    else:
        del server.raw[txid]
    # The amount is recorded, so the value is checked against it.
    res = _build(scene, "build-refund", "--covenant-outpoint", outpoint, "--covenant-amount", "100000")
    assert res.exit_code != 0
    assert said in res.output


def test_an_unconfirmed_output_read_this_way_is_still_refused(scene) -> None:
    scene["server"].failing = {scene["cov_sh"]}
    scene["server"].confirmations = 0
    res = _build(scene, "build-claim", "--covenant-outpoint", scene["cov_out"])
    assert res.exit_code != 0
    assert "unconfirmed" in res.output.lower() or "0-conf" in res.output


def test_an_immature_refund_read_this_way_is_still_refused(scene) -> None:
    scene["server"].failing = {scene["cov_sh"]}
    scene["server"].confirmations = 5
    res = _build(scene, "build-refund", "--covenant-outpoint", scene["cov_out"])
    assert res.exit_code != 0
    assert "immature" in res.output.lower()


# --------------------------------------------------------------------------- the fee input


@pytest.mark.parametrize("verb", _VERBS)
def test_the_named_fee_output_is_used_when_the_fee_listing_fails(scene, verb: str) -> None:
    scene["server"].failing = {scene["fee_sh"]}
    payload = _payload(_build(scene, verb, "--fee-utxo", scene["fee_out"]))
    assert payload["fee_outpoint"] == scene["fee_out"]
    assert payload["fee_photons"] == FEE_VALUE
    assert payload["fee_unspent_checked"] is False
    assert payload["covenant_unspent_checked"] is True


def test_both_listings_failing_with_both_outputs_named(scene) -> None:
    scene["server"].failing = {scene["cov_sh"], scene["fee_sh"]}
    payload = _payload(
        _build(scene, "build-claim", "--covenant-outpoint", scene["cov_out"], "--fee-utxo", scene["fee_out"])
    )
    assert payload["covenant_unspent_checked"] is False
    assert payload["fee_unspent_checked"] is False


def test_an_answered_fee_listing_reads_no_fee_transaction(scene) -> None:
    payload = _payload(_build(scene, "build-refund", "--fee-utxo", scene["fee_out"]))
    assert payload["fee_unspent_checked"] is True
    assert scene["server"].read == []


def test_an_answered_fee_listing_without_the_named_output_is_still_refused(scene) -> None:
    scene["server"].listing[scene["fee_sh"]] = []
    res = _build(scene, "build-refund", "--fee-utxo", scene["fee_out"])
    assert res.exit_code != 0
    assert "is not an unspent output of the fee key" in res.output


def test_a_failed_fee_listing_with_no_fee_utxo_says_how_to_name_one(scene) -> None:
    scene["server"].failing = {scene["fee_sh"]}
    res = _build(scene, "build-refund")
    assert res.exit_code != 0
    assert "Name the fee output with --fee-utxo" in res.output


def test_a_named_fee_output_paying_another_script_is_refused(scene) -> None:
    scene["server"].failing = {scene["fee_sh"]}
    res = _build(scene, "build-refund", "--fee-utxo", scene["cov_out"])
    assert res.exit_code != 0
    assert "does not pay this scriptPubKey" in res.output


def test_an_oversized_named_fee_output_is_still_refused(scene) -> None:
    server = scene["server"]
    server.failing = {scene["fee_sh"]}
    spk = b"\x76\xa9\x14" + bytes(scene["fee_key"].public_key().hash160()) + b"\x88\xac"
    txid, raw = _funding(spk, 50_000_000_000)
    server.raw[txid] = raw
    res = _build(scene, "build-refund", "--fee-utxo", f"{txid}:0")
    assert res.exit_code != 0
    assert "OVERPAY refused" in res.output


@pytest.mark.parametrize("which", ["cov_sh", "fee_sh"])
def test_a_certificate_pin_mismatch_is_not_read_around(scene, which: str) -> None:
    server = scene["server"]
    server.failing = {scene[which]}
    server.error = TlsPinMismatchError
    res = _build(scene, "build-refund", "--covenant-outpoint", scene["cov_out"], "--fee-utxo", scene["fee_out"])
    assert res.exit_code != 0
    assert server.read == []


def test_a_depth_greater_than_the_chain_is_refused(scene) -> None:
    scene["server"].failing = {scene["cov_sh"]}
    scene["server"].confirmations = _TIP + 1
    res = _build(scene, "build-refund", "--covenant-outpoint", scene["cov_out"])
    assert res.exit_code != 0
    assert "reported deeper than the chain" in res.output


@pytest.mark.parametrize("which", ["cov_sh", "fee_sh"])
def test_a_pin_mismatch_on_the_transaction_read_is_reported_as_itself(scene, which: str) -> None:
    server = scene["server"]
    server.failing = {scene[which]}

    async def mismatch(txid):
        raise TlsPinMismatchError("certificate pin mismatch")

    server.get_transaction = mismatch
    res = _build(scene, "build-refund", "--covenant-outpoint", scene["cov_out"], "--fee-utxo", scene["fee_out"])
    assert res.exit_code != 0
    assert "pin mismatch" in res.output
    assert "history too large" not in res.output


# --------------------------------------------------------------------------- swap status --check-chain


def _status(scene, *extra, output_mode: str = "json"):
    args = ["status", "--swap-file", str(scene["keys"]), "--check-chain", *extra]
    return _invoke(args, _ctx(scene["server"], output_mode=output_mode))


def _fail_history_only(scene) -> None:
    """The listing answers without the covenant output, and the script's history cannot be read."""

    async def _get_history(sh):
        raise NetworkError("history too large")

    scene["server"].listing[scene["cov_sh"]] = []
    scene["server"].get_history = _get_history


@pytest.mark.parametrize("failing", ["listing", "history"])
@pytest.mark.parametrize("named_by", ["option", "file"])
def test_status_reads_the_named_covenant_from_its_transaction(scene, failing: str, named_by: str) -> None:
    if failing == "listing":
        scene["server"].failing = {scene["cov_sh"]}
    else:
        _fail_history_only(scene)
    extra = ["--covenant-outpoint", scene["cov_out"]]
    if named_by == "file":
        doc = json.loads(scene["keys"].read_text())
        doc["rxd_covenant_outpoint"] = scene["cov_out"]
        scene["keys"].write_text(json.dumps(doc))
        extra = []
    payload = _payload(_status(scene, *extra))
    chain = payload["chain"]
    assert chain["covenant_state"] == "unspent_unknown"
    assert chain["covenant_outpoint"] == scene["cov_out"]
    assert (chain["value_photons"], chain["funding_height"], chain["depth"]) == (100_000, _TIP - 24, 25)
    assert "could not tell whether the output is still unspent" in chain["covenant_reason"]
    assert "history too large" in chain["covenant_reason"]
    assert payload["situation"] == "COVENANT_SPEND_UNKNOWN"
    assert "IF it is still unspent" in chain["next_action"]
    assert "blocks_to_refund" not in chain


@pytest.mark.parametrize(
    ("confirmations", "said"),
    [
        (25, "already valid (from RXD height"),
        (20, "already valid (from RXD height"),  # t_rxd is 20
        (19, "can be mined from RXD height"),
        (5, "can be mined from RXD height"),
        (0, "the funding is not confirmed"),
    ],
)
def test_status_of_an_unlisted_covenant_states_the_refund_height_conditionally(
    scene, confirmations: int, said: str
) -> None:
    scene["server"].failing = {scene["cov_sh"]}
    scene["server"].confirmations = confirmations
    chain = _payload(_status(scene, "--covenant-outpoint", scene["cov_out"]))["chain"]
    assert chain["depth"] == (confirmations or None)
    assert said in chain["next_action"]


def test_status_human_and_quiet_output_never_say_the_unlisted_covenant_is_live(scene) -> None:
    scene["server"].failing = {scene["cov_sh"]}
    res = _status(scene, "--covenant-outpoint", scene["cov_out"], output_mode="human")
    assert res.exit_code == 0, res.output
    assert "covenant UNSPENT_UNKNOWN" in res.output
    assert f"funded@{_TIP - 24} depth=25 value=100000 ph" in res.output
    assert "LIVE" not in res.output and "covenant is live" not in res.output
    quiet = _status(scene, "--covenant-outpoint", scene["cov_out"], output_mode="quiet")
    assert quiet.exit_code == 0, quiet.output
    assert quiet.output.strip().splitlines()[-1] == "COVENANT_SPEND_UNKNOWN"


def test_status_with_an_answered_listing_reads_no_covenant_transaction(scene) -> None:
    payload = _payload(_status(scene, "--covenant-outpoint", scene["cov_out"]))
    assert payload["chain"]["covenant_state"] == "live"
    assert payload["situation"] == "REFUND_OPEN"
    assert scene["server"].read == []


def test_status_with_a_failed_listing_and_no_outpoint_is_an_error(scene) -> None:
    scene["server"].failing = {scene["cov_sh"]}
    res = _status(scene)
    assert res.exit_code == 1, res.output
    assert "history too large" in res.output
    assert scene["server"].read == []


@pytest.mark.parametrize("where", ["listing", "transaction"])
def test_status_raises_a_tls_pin_mismatch(scene, where: str) -> None:
    server = scene["server"]
    server.failing = {scene["cov_sh"]}
    if where == "listing":
        server.error = TlsPinMismatchError
    else:

        async def _pin(txid):
            raise TlsPinMismatchError("TLS pin mismatch")

        server.get_transaction = _pin
    res = _status(scene, "--covenant-outpoint", scene["cov_out"])
    assert res.exit_code == 1, res.output
    assert "TlsPinMismatchError" in res.output
    assert server.read == []


def test_status_of_an_unlisted_outpoint_with_another_value_names_no_covenant(scene) -> None:
    server = scene["server"]
    server.failing = {scene["cov_sh"]}
    txid, raw = _funding(scene["cov"].funded_spk, 99_999)
    server.raw[txid] = raw
    doc = json.loads(scene["keys"].read_text())
    doc["rxd_covenant_amount"] = 100_000
    scene["keys"].write_text(json.dumps(doc))
    chain = _payload(_status(scene, "--covenant-outpoint", f"{txid}:0"))["chain"]
    assert chain["covenant_state"] == "unidentified"
    assert "not the covenant amount" in chain["covenant_reason"]


def test_an_unknown_covenant_state_is_not_classified_as_live() -> None:
    with pytest.raises(ValueError, match="unknown covenant state"):
        swap_cmds.classify_covenant(covenant_state="nonsense", funding_height=1, now_height=2, t_rxd_blocks=20)
