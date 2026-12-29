"""#520: the two-host harnesses' ``--phase refund`` / ``--phase abort`` recovery paths.

Both harnesses dispatched exactly five phases — intro, fund, claim, envelope, lock-claim — so each
role could reach funded-but-unrecoverable INSIDE the harness that drives the two-party adversarial
run: the taker funds and the maker stalls with nothing to drive an unwind; the maker's covenant is
locked and the taker never claims, with nothing to drive the CSV refund and a ``_NoFeeSource`` that
raises from inside the transaction builder if anything tries.

These tests cover the four recovery phases that close it. They touch NO chain and broadcast
NOTHING: the leg constructors are replaced with recording fakes and the REAL ``SwapCoordinator`` —
built by the harness's own ``_coordinator``, with the harness's own role tagging and margin policy —
runs over them, so the FSM, the P3 role guard and the maturity gates are the shipped ones.

The one thing these must never get wrong is WHICH refund each role drives.
``maybe_refund_asset_on_maker_stall`` refunds the asset only, and its CSV refund pays the MAKER in
both directions, so a taker driven to it gifts the asset back and destroys its own only recourse
while its counter leg stays locked — after which the maker, still holding p, takes both
(``tests/test_xchain_swap_regtest_e2e.py::TestMakerStallAssetOnlyRefundIsTakerLoss``). So there is a
structural test that no ``taker_phase_*`` function in either script can reach it, and a behavioural
one that the coordinator each harness builds for a taker refuses it outright.
"""

from __future__ import annotations

import argparse
import ast
import dataclasses
import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path

import coincurve
import pytest

from pyrxd.btc_wallet import taproot as bt
from pyrxd.btc_wallet.keys import generate_keypair
from pyrxd.eth_wallet.events import function_selector
from pyrxd.gravity.swap_state import SWAP_RECORD_SCHEMA_VERSION, SwapRole, SwapState
from pyrxd.keys import PrivateKey
from pyrxd.security.errors import InsufficientConfirmationsError, NetworkError, ValidationError
from pyrxd.security.types import Hex20

_SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
_COORDINATOR_SRC = Path(__file__).resolve().parent.parent / "src" / "pyrxd" / "gravity" / "swap_coordinator.py"


def _load(name: str):
    sys.path.insert(0, str(_SCRIPTS))  # the harnesses import their sibling _dust_swap_shared
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def eth_mod():
    return _load("eth_swap_two_host")


@pytest.fixture
def btc_mod():
    return _load("btc_swap_two_host")


# ---------------------------------------------------------------------------
# Recording fakes — nothing here reaches a node, and nothing signs
# ---------------------------------------------------------------------------


class _FakeChainIO:
    def __init__(self, confs: int, *, funded: bool = True) -> None:
        self.confs = confs
        self._funded = funded

    async def confirmations(self, txid: str) -> int:
        return self.confs

    async def find_covenant_utxo(self, spk, *, expected_value=None, pin_outpoint=None):
        if not self._funded:
            raise NetworkError("no UTXO found for the covenant scriptPubKey (not yet funded / wrong SPK)")
        return pin_outpoint or "cc" * 32 + ":0", int(expected_value or 0), 1


class _FakeRadiantLeg:
    """A RadiantCovenantLeg stand-in. ``network='bcrt'`` keeps it non-value-bearing, so the
    coordinator's value-bearing setup gates behave exactly as they do on the real regtest leg."""

    network = "bcrt"

    def __init__(self, *, fee_source, confs: int = 10_000, funded: bool = True) -> None:
        self.fee_source = fee_source
        self.chain_io = _FakeChainIO(confs, funded=funded)
        self._confs = confs
        self._funded = funded
        self.refund_calls: list[object] = []

    async def covenant_outpoint(self, terms):
        if not self._funded:
            raise NetworkError("no UTXO found for the covenant scriptPubKey (not yet funded / wrong SPK)")
        return "cc" * 32 + ":0"

    async def expected_covenant_scriptpubkey(self, terms):
        return b"\x51"

    async def covenant_spend(self, record, *, burial_blocks):
        """The covenant read (#850 PR 11): unspent until this fake has refunded it, then the refund,
        buried as deep as ``confs``."""
        from pyrxd.gravity.radiant_leg import CovenantSpend, CovenantSpendKind

        if not (self.refund_calls or self.already_refunded):
            return CovenantSpend(CovenantSpendKind.UNSPENT, "scripted: unspent", sources=("a",), operators=1)
        return CovenantSpend(
            CovenantSpendKind.REFUNDED,
            "scripted: refunded",
            txid=self.REFUND_TXID,
            depth=self._confs,
            buried=self._confs >= burial_blocks,
            sources=("a",),
            operators=1,
        )

    REFUND_TXID = "ad" * 32
    #: A covenant refunded by an EARLIER run (each phase builds a fresh leg).
    already_refunded = False

    async def refund_asset(self, record):
        # Two properties of the REAL leg that the phases under test are built around, kept here so
        # the fixture is a situation that can actually occur rather than a permissive stand-in:
        #  1. it dispenses a fee input before it can build anything, so a phase wired with
        #     _NoFeeSource fails here rather than silently "refunding";
        #  2. its P3 maturity self-check refuses a non-final CSV refund (radiant_leg.refund_asset:
        #     "needs N confirmations, has M"). Without this the taker-refund pre-check could be
        #     deleted and the fake would happily "refund" an immature covenant.
        self.fee_source.next_fee_input()
        if self._confs < record.terms.t_rxd.value:
            raise NetworkError(
                f"covenant CSV refund is not yet mature: needs {record.terms.t_rxd.value} "
                f"confirmations, has {self._confs}"
            )
        self.refund_calls.append(record)
        return self.REFUND_TXID


class _FakeFundingReader:
    def __init__(self, confs: int) -> None:
        self.confs = confs

    async def confirmations(self, txid: str) -> int:
        return self.confs


class _FakeCounterLeg:
    def __init__(self, *, confs: int = 10_000) -> None:
        self.funding_reader = _FakeFundingReader(confs)
        self.refund_calls: list[object] = []

    async def refund(self, locator, timeout=None) -> str:
        self.refund_calls.append(locator)
        return "0x" + "ef" * 32

    # The reads the ETH taker's --phase refund pre-check makes (#850 PR R): an honest, unsettled
    # contract with no claim in its logs. Subclasses below model the other answers.
    async def is_settled(self, locator) -> bool:
        return False

    async def observed_claim_tx(self, locator):
        return None


class _FakeEthRpc:
    def __init__(self, now_ts: int) -> None:
        self._now = now_ts
        self.closed = False

    async def latest_block_timestamp_min(self) -> int:
        return self._now

    async def close(self) -> None:
        self.closed = True


class _FakeBtcSource:
    """The BTC node as the runner reads it. ``spender`` is what ``get_outpoint_spender`` returns
    (``None`` = the HTLC outpoint is unspent), and ``spender_error`` makes that read fail."""

    def __init__(
        self, spender: bytes | None = None, spender_error: Exception | None = None, spender_confs: int = 0
    ) -> None:
        self.closed = False
        self.spender, self.spender_error, self.spender_confs = spender, spender_error, spender_confs
        self.spender_reads: list[tuple[str, int]] = []

    async def get_raw_tx(self, txid, min_confirmations: int = 6):
        """The spender's depth, as ``BitcoinCoreRpcSource.get_raw_tx`` reports it."""
        assert self.spender is not None and str(txid) == bt.btc_txid_from_raw(self.spender)
        if self.spender_confs < min_confirmations:
            raise InsufficientConfirmationsError(have=self.spender_confs, required=min_confirmations)
        return self.spender

    async def get_outpoint_spender(self, txid, vout):
        self.spender_reads.append((str(txid), int(vout)))
        if self.spender_error is not None:
            raise self.spender_error
        return self.spender

    async def close(self) -> None:
        self.closed = True


class _FeeSource:
    def next_fee_input(self):
        from pyrxd.gravity.htlc_spend import FeeInput

        return FeeInput(txid="ab" * 32, vout=0, value=100_000, scriptpubkey=b"\x76\xa9", wif=_FEE_WIF)


# A throwaway regtest WIF for the fee input — generated, never hand-written.
_FEE_WIF = PrivateKey(os.urandom(32)).wif()


# ---------------------------------------------------------------------------
# Scenario builders: a real envelope + a real locator on disk, as the harness writes them
# ---------------------------------------------------------------------------


def _eth_scenario(
    mod,
    tmp_path: Path,
    *,
    role: str,
    with_funding: bool,
    with_claim: bool = False,
    preimage: bytes | None = None,
    **over,
):
    io_dir = tmp_path / "swapdir"
    io_dir.mkdir()
    taker_rxd, maker_rxd = PrivateKey(os.urandom(32)), PrivateKey(os.urandom(32))
    taker_pkh = bytes(Hex20(taker_rxd.public_key().hash160()))
    maker_pkh = bytes(Hex20(maker_rxd.public_key().hash160()))
    # `preimage` lets a test play the maker's reveal: the scenario's H is then sha256(preimage).
    h = hashlib.sha256(preimage if preimage is not None else os.urandom(32)).digest()
    eth_timeout = 1_800_000_000
    terms, cov = mod._terms_from_public(
        hashlock=h,
        rxd_photons=100_000,
        eth_amount_wei=10**14,
        t_rxd_blocks=120,
        margin_blocks=36,
        eth_timeout_unix_s=eth_timeout,
        taker_pkh=taker_pkh,
        maker_pkh=maker_pkh,
    )
    (io_dir / "envelope.json").write_text(
        json.dumps(
            {
                "schema": "eth_rxd_two_host_envelope_v1",
                "terms": terms.to_dict(),
                "maker_pkh_hex": maker_pkh.hex(),
                "eth_maker_claim_addr": "0x" + "11" * 20,
                "eth_taker_refund_addr": "0x" + "22" * 20,
                "eth_chain_id": 31337,
                "rxd_network": "bcrt",
                "covenant_spk_hex": cov.funded_spk.hex(),
            }
        )
    )
    if with_funding:
        from pyrxd.eth_wallet.locator import EthHtlcLocator

        loc = EthHtlcLocator(
            chain_id=31337,
            contract_address="0x" + "33" * 20,
            deploy_tx_hash="0x" + "44" * 32,
            hashlock="0x" + h.hex(),
            claimant="0x" + "11" * 20,
            refundee="0x" + "22" * 20,
            timeout=eth_timeout,
            amount_wei=10**14,
        )
        (io_dir / "taker_funding.json").write_text(json.dumps({"eth_locator": loc.to_dict()}))
    if with_claim:
        (io_dir / "maker_claim.json").write_text(json.dumps({"eth_claim_tx_hash": "0x" + "55" * 32}))

    local = tmp_path / f".{role}_local.json"
    local.write_text(
        json.dumps(
            {
                "role": role,
                "taker_pkh_hex": taker_pkh.hex(),
                "maker_pkh_hex": maker_pkh.hex(),
                "eth_taker_refund_addr": "0x" + "22" * 20,
                "eth_maker_claim_addr": "0x" + "11" * 20,
            }
        )
    )
    args = argparse.Namespace(
        role=role,
        phase="refund",
        io=str(io_dir),
        local_out=str(local),
        yes=True,
        audit_cleared=False,
        eth_chain_id=31337,
        eth_network="anvil",
        eth_rpc_url="http://127.0.0.1:8545",
        eth_key_hex="",
        eth_artifact="",
        rxd_network="bcrt",
        rxd_electrumx_url="tcp://127.0.0.1:50001",
        rxd_electrumx_insecure=False,
        asset_locked_at_height=0,
        fee_txid="",
        fee_vout=0,
        fee_value=0,
        fee_spk_hex="",
        fee_wif="",
        margin_blocks=36,
        taker_min_rxd_confs=1,
        btc_block_interval_s=600.0,
        rxd_block_interval_s=300.0,
        rxd_block_interval_fast_s=36.0,
        eth_finalization_window_s=768,
        eth_finality_stall_tolerance_s=3600,
        rxd_claim_burial_s=1800,
        rxd_confirm_slack_s=600,
        rounding_slack_s=300,
        max_covenant_confirm_wait_s=600,
        poll_interval_s=0.0,
        abort_poll_timeout_s=0.0,
        resume_deadline_s=1.0,
    )
    for k, v in over.items():
        setattr(args, k, v)
    return args, terms, io_dir


def _btc_scenario(
    mod,
    tmp_path: Path,
    *,
    role: str,
    with_funding: bool,
    with_claim: bool = False,
    preimage: bytes | None = None,
    **over,
):
    io_dir = tmp_path / "btc_swapdir"
    io_dir.mkdir()
    taker_rxd, maker_rxd = PrivateKey(os.urandom(32)), PrivateKey(os.urandom(32))
    taker_pkh = bytes(Hex20(taker_rxd.public_key().hash160()))
    maker_pkh = bytes(Hex20(maker_rxd.public_key().hash160()))
    taker_btc_refund = generate_keypair("bcrt")
    maker_btc_claim = coincurve.PrivateKey(os.urandom(32))
    refund_xonly = mod._xonly_of(taker_btc_refund._privkey.unsafe_raw_bytes())
    claim_xonly = mod._xonly_of(maker_btc_claim.secret)
    h = hashlib.sha256(preimage if preimage is not None else os.urandom(32)).digest()
    # The self-check's proven honest layout: t_rxd 120 blk x 300 s dominates t_btc 20 blk x 600 s
    # plus the 36-block margin, so these terms are ones a real negotiation could produce.
    terms, cov = mod._terms_from_public(
        hashlock=h,
        btc_sats=100_000,
        t_rxd_blocks=120,
        t_btc_blocks=20,
        taker_pkh=taker_pkh,
        maker_pkh=maker_pkh,
        btc_claim_xonly=claim_xonly,
        btc_refund_xonly=refund_xonly,
    )
    (io_dir / "envelope.json").write_text(
        json.dumps(
            {
                "schema": "btc_rxd_two_host_envelope_v1",
                "terms": terms.to_dict(),
                "maker_pkh_hex": maker_pkh.hex(),
                "btc_maker_payout_spk_hex": "00" * 22,
                "rxd_network": "bcrt",
                "btc_network": "bcrt",
                "covenant_spk_hex": cov.funded_spk.hex(),
            }
        )
    )
    if with_funding:
        htlc = bt.build_htlc(
            hashlock=h,
            claim_pubkey_xonly=claim_xonly,
            refund_pubkey_xonly=refund_xonly,
            timeout=terms.t_btc,
            network="bcrt",
        )
        loc = htlc.with_funding(bt.BtcOutpoint("ab" * 32, 0), 100_000)
        (io_dir / "taker_funding.json").write_text(json.dumps({"btc_locator": loc.to_dict()}))
    if with_claim:
        (io_dir / "maker_claim.json").write_text(json.dumps({"btc_claim_tx_hex": "00" * 40}))

    local = tmp_path / f".{role}_local.json"
    local.write_text(
        json.dumps(
            {
                "role": role,
                "taker_pkh_hex": taker_pkh.hex(),
                "maker_pkh_hex": maker_pkh.hex(),
                "taker_btc_refund_wif": taker_btc_refund.unsafe_wif(),
                "maker_btc_claim_privkey_hex": maker_btc_claim.secret.hex(),
            }
        )
    )
    args = argparse.Namespace(
        role=role,
        phase="refund",
        io=str(io_dir),
        local_out=str(local),
        yes=True,
        rxd_network="bcrt",
        rxd_electrumx_url="tcp://127.0.0.1:50001",
        rxd_electrumx_insecure=False,
        rxd_block_interval_s=300.0,
        rxd_block_interval_fast_s=36.0,
        btc_network="bcrt",
        btc_rpc_url="http://127.0.0.1:18443",
        btc_rpc_user="u",
        btc_rpc_password="p",
        btc_block_interval_s=600.0,
        btc_fee_sats=2_000,
        btc_sats=100_000,
        t_rxd_blocks=120,
        margin_blocks=36,
        taker_min_rxd_confs=1,
        btc_funding_txid="",
        btc_funding_vout=0,
        btc_funding_value=0,
        btc_taker_payout_spk_hex="00" * 22,
        btc_maker_payout_spk_hex="00" * 22,
        fee_txid="",
        fee_vout=0,
        fee_value=0,
        fee_spk_hex="",
        fee_wif="",
        asset_locked_at_height=0,
        resume_deadline_s=1.0,
        poll_interval_s=0.0,
        abort_poll_timeout_s=0.0,  # one pass (#850 PR 9a)
    )
    for k, v in over.items():
        setattr(args, k, v)
    return args, terms, io_dir


def _wire_eth(mod, monkeypatch, *, covenant_confs=10_000, covenant_funded=True, now_ts=1_900_000_000, counter_leg=None):
    """Replace ONLY the chain-leg constructors. The coordinator, the FSM, the role guard and the
    margin policy stay the shipped ones, built by the harness's own ``_coordinator``."""
    built: dict[str, object] = {}

    def _fake_radiant(args, *, taker_pkh, maker_pkh, fee_source):
        leg = _FakeRadiantLeg(fee_source=fee_source, confs=covenant_confs, funded=covenant_funded)
        built["rxd"] = leg
        return leg

    def _fake_eth(args, *, claim_to, refund_to, eth_timeout):
        rpc, leg = _FakeEthRpc(now_ts), (counter_leg if counter_leg is not None else _FakeCounterLeg())
        if hasattr(leg, "configure"):  # the addresses the runner hands the REAL leg, as it typed them
            leg.configure(claim_to=claim_to, refund_to=refund_to)
        built["rpc"], built["counter"] = rpc, leg
        return rpc, leg

    monkeypatch.setattr(mod, "_radiant_leg", _fake_radiant)
    monkeypatch.setattr(mod, "_eth_leg", _fake_eth)
    return built


def _wire_btc(
    mod,
    monkeypatch,
    *,
    covenant_confs=10_000,
    covenant_funded=True,
    btc_confs=10_000,
    counter_leg=None,
    spender=None,
    spender_error=None,
    spender_confs=0,
):
    built: dict[str, object] = {}

    def _fake_radiant(args, *, taker_pkh, maker_pkh, fee_source):
        leg = _FakeRadiantLeg(fee_source=fee_source, confs=covenant_confs, funded=covenant_funded)
        built["rxd"] = leg
        return leg

    def _fake_source(args):
        src = _FakeBtcSource(spender, spender_error, spender_confs)
        built["source"] = src
        return src

    def _fake_btc_leg(args, source, **kw):
        leg = counter_leg if counter_leg is not None else _FakeCounterLeg(confs=btc_confs)
        built["counter"] = leg
        built["counter_kw"] = kw
        return leg

    monkeypatch.setattr(mod, "_radiant_leg", _fake_radiant)
    monkeypatch.setattr(mod, "_btc_source", _fake_source)
    monkeypatch.setattr(mod, "_btc_leg", _fake_btc_leg)
    return built


def _wire_rxd_height(mod, monkeypatch, *, tip: int, locked_at: int):
    async def _height(args):
        return tip

    async def _anchor(rxd_leg, *, covenant_spk, expected_photons, explicit, now_rxd_height, pin_outpoint=None):
        return locked_at

    monkeypatch.setattr(mod, "_rxd_height", _height)
    monkeypatch.setattr(mod, "resolve_asset_locked_at_height", _anchor)


def _with_fee(args):
    args.fee_txid = "ab" * 32
    args.fee_vout = 0
    args.fee_value = 100_000
    args.fee_spk_hex = "76a914" + "11" * 20 + "88ac"
    args.fee_wif = _FEE_WIF
    return args


# ---------------------------------------------------------------------------
# 1. The phase set: dispatchable, reachable, and the same in both directions
# ---------------------------------------------------------------------------

_EXPECTED_PHASES = {
    ("taker", "intro"),
    ("taker", "fund"),
    ("taker", "claim"),
    ("taker", "abort"),
    ("taker", "refund"),
    ("maker", "envelope"),
    ("maker", "lock-claim"),
    ("maker", "abort"),
    ("maker", "refund"),
}


class TestEveryPhaseIsBothDispatchableAndReachable:
    """A phase in ``_DISPATCH`` that argparse rejects is unreachable; a phase argparse accepts that
    ``_DISPATCH`` lacks is an error message pretending to be a feature. Both directions, both files.
    """

    def test_eth_dispatch_table(self, eth_mod):
        # #850 PR 7b: the ETH runner alone has the gated abandon (an ETH counter-leg step).
        assert set(eth_mod._DISPATCH) == _EXPECTED_PHASES | {("taker", "abandon")}

    def test_btc_dispatch_table(self, btc_mod):
        assert set(btc_mod._DISPATCH) == _EXPECTED_PHASES

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    def test_the_cli_accepts_exactly_the_dispatchable_phases(self, name, monkeypatch):
        mod = _load(name)
        dispatchable = sorted({phase for _role, phase in mod._DISPATCH})
        assert mod._all_phases() == dispatchable
        # And argparse really uses that list — parse each phase through the shipped parser.
        for phase in dispatchable:
            if name == "btc_swap_two_host":
                parsed = mod._build_parser().parse_args(["--role", "taker", "--phase", phase])
            else:
                monkeypatch.setattr(sys, "argv", ["x", "--role", "taker", "--phase", phase])
                parsed = mod._args()
            assert parsed.phase == phase

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    def test_both_roles_have_a_refund_and_an_abort(self, name):
        mod = _load(name)
        for role in ("taker", "maker"):
            for phase in ("refund", "abort"):
                assert (role, phase) in mod._DISPATCH, f"{role} cannot {phase}"


# ---------------------------------------------------------------------------
# 2. The taker must never reach the asset-only refund
# ---------------------------------------------------------------------------


def _functions_of(path: Path) -> dict[str, ast.AST]:
    tree = ast.parse(path.read_text())
    return {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


def _names_used(node: ast.AST) -> set[str]:
    used = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute):
            used.add(sub.attr)
        elif isinstance(sub, ast.Name):
            used.add(sub.id)
    return used


_TRAP = "maybe_refund_asset_on_maker_stall"


class TestNoTakerPhaseCanReachTheAssetOnlyRefund:
    """The asset CSV refund pays the MAKER in both directions. A taker that runs it gifts the asset
    back AND destroys its only recourse while its own counter leg is still locked, after which the
    maker — still holding p — takes both legs. This is derived over EVERY ``taker_phase_*`` function
    the file defines, not over a list someone has to remember to extend."""

    @pytest.mark.parametrize("script", ["eth_swap_two_host.py", "btc_swap_two_host.py"])
    def test_no_taker_phase_names_it(self, script):
        funcs = _functions_of(_SCRIPTS / script)
        taker_phases = {n: f for n, f in funcs.items() if n.startswith("taker_phase_")}
        # Non-vacuity: this must be scanning the phases that actually exist, including the new ones.
        assert {"taker_phase_abort", "taker_phase_refund"} <= set(taker_phases), taker_phases.keys()
        assert len(taker_phases) >= 5
        for name, fn in taker_phases.items():
            assert _TRAP not in _names_used(fn), f"{script}:{name} reaches the taker-stranding refund"

    @pytest.mark.parametrize("script", ["eth_swap_two_host.py", "btc_swap_two_host.py"])
    def test_exactly_one_maker_phase_names_it_and_it_is_the_refund(self, script):
        """The other direction: a guard entry with no item is a check that has stopped running. If
        the maker's refund stopped driving it, this scan would still pass vacuously above."""
        funcs = _functions_of(_SCRIPTS / script)
        namers = {n for n, f in funcs.items() if _TRAP in _names_used(f)}
        assert namers == {"maker_phase_refund"}, namers

    @pytest.mark.parametrize("script", ["eth_swap_two_host.py", "btc_swap_two_host.py"])
    def test_the_takers_own_counter_leg_refund_is_what_the_taker_phases_drive(self, script):
        funcs = _functions_of(_SCRIPTS / script)
        assert "taker_refund_btc" in _names_used(funcs["taker_phase_abort"])
        assert "mutual_refund" in _names_used(funcs["taker_phase_refund"])


class TestTheHarnessRoleTagMakesTheTrapUnreachableAtRuntime:
    """The structural scan proves no taker phase NAMES it. This proves the coordinator the harness
    builds for a taker REFUSES it — so a future mis-wiring fails closed instead of paying the maker.
    """

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_a_taker_role_coordinator_refuses_the_asset_only_refund(self, name, tmp_path, monkeypatch):
        mod = _load(name)
        if name == "eth_swap_two_host":
            args, terms, _io = _eth_scenario(mod, tmp_path, role="taker", with_funding=True)
            legs = {"eth_leg": _FakeCounterLeg()}
        else:
            args, terms, _io = _btc_scenario(mod, tmp_path, role="taker", with_funding=True)
            legs = {"btc_leg": _FakeCounterLeg()}
        rxd_leg = _FakeRadiantLeg(fee_source=_FeeSource())
        coord = mod._coordinator(args, terms=terms, rxd_leg=rxd_leg, keys_out=str(tmp_path / "k"), record=None, **legs)
        assert coord.config.role is SwapRole.TAKER
        with pytest.raises(ValidationError, match="MAKER-side primitive"):
            await coord.maybe_refund_asset_on_maker_stall(
                now_block_height=1_000, asset_locked_at_height=1, maker_has_claimed_btc=False
            )
        assert rxd_leg.refund_calls == []

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    def test_a_maker_role_coordinator_is_tagged_maker(self, name, tmp_path):
        """The honest half: the role tag must not simply be TAKER everywhere, or the guard above
        would pass for the wrong reason and the maker's own recovery would be refused."""
        mod = _load(name)
        if name == "eth_swap_two_host":
            args, terms, _io = _eth_scenario(mod, tmp_path, role="maker", with_funding=True)
            legs = {"eth_leg": _FakeCounterLeg()}
        else:
            args, terms, _io = _btc_scenario(mod, tmp_path, role="maker", with_funding=True)
            legs = {"btc_leg": _FakeCounterLeg()}
        coord = mod._coordinator(
            args,
            terms=terms,
            rxd_leg=_FakeRadiantLeg(fee_source=_FeeSource()),
            keys_out=str(tmp_path / "k"),
            record=None,
            **legs,
        )
        assert coord.config.role is SwapRole.MAKER


class TestTheLibraryHasNoAssetRefundOutsideBothLocked:
    """Which coordinator methods can send the covenant's CSV refund, and from which states, pinned in
    both directions: the membership of the asset-refunding methods, and their state guards. Until
    #850 PR 11 there were two, both BOTH_LOCKED only, and the maker's ``--phase abort`` called the
    leg directly. PR 11 adds ``maker_refund_covenant``, the maker's step from the states in which it
    never revealed p. Grow a fourth, or relax a state guard, and this fails."""

    def test_exactly_three_coordinator_methods_refund_the_asset(self):
        # A private helper that calls ``refund_asset`` (``_refund_the_covenant_once``, #850 PR 6) is
        # followed up to the public methods that reach it, so moving the call into a helper cannot
        # hide a new entry point.
        tree = ast.parse(_COORDINATOR_SRC.read_text())
        calls: dict[str, set[str]] = {}
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            calls[node.name] = {
                sub.func.attr
                for sub in ast.walk(node)
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute)
            }
        direct = {name for name, called in calls.items() if "refund_asset" in called}
        assert direct, "the scan found no asset-refund caller at all — it has stopped running"
        reached, frontier = set(direct), set(direct)
        while frontier:
            frontier = {name for name, called in calls.items() if called & frontier} - reached
            reached |= frontier
        public = {name for name in reached if not name.startswith("_")}
        assert public == {"maybe_refund_asset_on_maker_stall", "mutual_refund", "maker_refund_covenant"}, (
            public,
            reached,
        )

    def test_the_makers_step_sends_only_from_states_before_the_reveal(self):
        """``maker_refund_covenant`` sends from NEGOTIATED, BTC_LOCKED and PARAMS_MISMATCH: never from
        BOTH_LOCKED (whose maker refund checks the counter-leg claim) or any state after the reveal."""
        from pyrxd.gravity.swap_coordinator import _MAKER_COVENANT_SEND_STATES
        from pyrxd.gravity.swap_state import REVEALED_STATES

        assert {SwapState.NEGOTIATED, SwapState.BTC_LOCKED, SwapState.PARAMS_MISMATCH} == _MAKER_COVENANT_SEND_STATES
        assert not _MAKER_COVENANT_SEND_STATES & (REVEALED_STATES | {SwapState.BOTH_LOCKED})

    async def test_the_two_both_locked_ones_refuse_from_negotiated(self, eth_mod, tmp_path):
        args, terms, _io = _eth_scenario(eth_mod, tmp_path, role="maker", with_funding=True)
        rxd_leg = _FakeRadiantLeg(fee_source=_FeeSource())
        coord = eth_mod._coordinator(
            args,
            terms=terms,
            eth_leg=_FakeCounterLeg(),
            rxd_leg=rxd_leg,
            keys_out=str(tmp_path / "k"),
            record=None,  # defaults to NEGOTIATED — the state a maker whose taker never funded is in
        )
        assert coord.record.state is SwapState.NEGOTIATED
        with pytest.raises(ValidationError, match="BOTH_LOCKED"):
            await coord.mutual_refund()
        with pytest.raises(ValidationError, match="BOTH_LOCKED"):
            await coord.maybe_refund_asset_on_maker_stall(
                now_block_height=1_000, asset_locked_at_height=1, maker_has_claimed_btc=False
            )
        assert rxd_leg.refund_calls == []


# ---------------------------------------------------------------------------
# 3. The taker's phases
# ---------------------------------------------------------------------------


class TestTakerAbortRecoversOnlyTheTakersOwnLeg:
    async def test_eth_abort_refunds_the_counter_leg_and_reaches_aborted(self, eth_mod, tmp_path, monkeypatch):
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        built = _wire_eth(eth_mod, monkeypatch)
        await eth_mod.taker_phase_abort(args)
        assert len(built["counter"].refund_calls) == 1
        assert built["rxd"].refund_calls == [], "the taker's abort must not spend the maker's covenant"
        assert built["rpc"].closed

    async def test_btc_abort_refunds_the_counter_leg_and_reaches_aborted(self, btc_mod, tmp_path, monkeypatch):
        args, _terms, _io = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        built = _wire_btc(btc_mod, monkeypatch)
        await btc_mod.taker_phase_abort(args)
        assert len(built["counter"].refund_calls) == 1
        assert built["rxd"].refund_calls == []
        assert built["source"].closed

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_the_radiant_leg_cannot_dispense_a_fee_so_no_covenant_spend_is_buildable(
        self, name, tmp_path, monkeypatch
    ):
        """Not "we did not call it" — it CANNOT be called successfully. Every covenant spend
        dispenses a fee input first, so a leg holding _NoFeeSource is structurally incapable."""
        mod = _load(name)
        if name == "eth_swap_two_host":
            args, _terms, _io = _eth_scenario(mod, tmp_path, role="taker", with_funding=True)
            built = _wire_eth(mod, monkeypatch)
            await mod.taker_phase_abort(_with_fee(args))  # even WITH --fee-*, the abort must not use it
        else:
            args, _terms, _io = _btc_scenario(mod, tmp_path, role="taker", with_funding=True)
            built = _wire_btc(mod, monkeypatch)
            await mod.taker_phase_abort(_with_fee(args))
        assert isinstance(built["rxd"].fee_source, mod._NoFeeSource)
        with pytest.raises(SystemExit):
            built["rxd"].fee_source.next_fee_input()

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_an_unreadable_radiant_node_does_not_block_the_takers_own_recovery(
        self, name, tmp_path, monkeypatch, capsys
    ):
        """The covenant read here is a DISCLOSURE, not a gate. A recovery that needs the OTHER
        chain to be reachable is not a recovery — and a guard that refuses valid work is a bug."""
        mod = _load(name)
        if name == "eth_swap_two_host":
            args, _terms, _io = _eth_scenario(mod, tmp_path, role="taker", with_funding=True)
            built = _wire_eth(mod, monkeypatch, covenant_funded=False)
            await mod.taker_phase_abort(args)
        else:
            args, _terms, _io = _btc_scenario(mod, tmp_path, role="taker", with_funding=True)
            built = _wire_btc(mod, monkeypatch, covenant_funded=False)
            await mod.taker_phase_abort(args)
        assert len(built["counter"].refund_calls) == 1
        assert "could not be read" in capsys.readouterr().out


class TestTakerRefundOnEthRefundsOnlyTheTakersLeg:
    """#850, ETH: the taker's ``--phase refund`` refunds the ETH HTLC and never the covenant. The
    covenant refund pays the MAKER; sent from the taker's side after the maker claimed the ETH with
    p, it takes away the taker's claim on the covenant. The record stays BOTH_LOCKED."""

    async def test_eth_refund_refunds_the_counter_leg_and_not_the_covenant(self, eth_mod, tmp_path, monkeypatch):
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        built = _wire_eth(eth_mod, monkeypatch)
        await eth_mod.taker_phase_refund(args)  # no --fee-*: it is not needed any more
        assert len(built["counter"].refund_calls) == 1
        assert built["rxd"].refund_calls == [], "the taker's refund phase spent the maker's covenant"
        assert built["rpc"].closed

    async def test_eth_refund_cannot_spend_the_covenant_even_with_a_fee_utxo(self, eth_mod, tmp_path, monkeypatch):
        """Not "we did not call it" — the leg is structurally incapable, as in --phase abort."""
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        built = _wire_eth(eth_mod, monkeypatch)
        await eth_mod.taker_phase_refund(_with_fee(args))
        assert isinstance(built["rxd"].fee_source, eth_mod._NoFeeSource)
        assert built["rxd"].refund_calls == []

    async def test_an_immature_covenant_no_longer_blocks_the_takers_own_eth_refund(
        self, eth_mod, tmp_path, monkeypatch
    ):
        """The honest path for the gate this replaced: the covenant's CSV maturity was checked only
        because the phase used to send the covenant refund too. Refusing the taker's own matured ETH
        refund on the covenant's clock would be a guard refusing valid work."""
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        built = _wire_eth(eth_mod, monkeypatch, covenant_confs=1)  # t_rxd is 120
        await eth_mod.taker_phase_refund(args)
        assert len(built["counter"].refund_calls) == 1
        assert built["rxd"].refund_calls == []

    async def test_an_unverifiable_covenant_refuses_rather_than_guessing(self, eth_mod, tmp_path, monkeypatch):
        """ "Not funded" and "the node cannot answer" are the SAME exception from find_covenant_utxo.
        The phase pins the covenant outpoint in a BOTH_LOCKED record, so it must not guess."""
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        built = _wire_eth(eth_mod, monkeypatch, covenant_funded=False)
        with pytest.raises(SystemExit, match="cannot tell those apart"):
            await eth_mod.taker_phase_refund(args)
        assert built["counter"].refund_calls == []


class _ClaimedEthCounterLeg(_FakeCounterLeg):
    """The ETH HTLC after the maker claimed it, as the REAL leg reports it.

    ``EthHtlcContractLeg.refund`` preflights with ``eth_call``; against a claimed contract that
    reverts ``AlreadySettled()`` and ``EthRpc.preflight`` raises a ``ValidationError`` whose text is
    "tx would revert (preflight eth_call): " plus web3's rendering of the custom error — the 4-byte
    selector, not a name. The claim itself is readable from the contract's logs.
    """

    def __init__(
        self,
        preimage: bytes | None,
        *,
        claim_tx: str | None = "0x" + "55" * 32,
        settled: bool = True,
        lands_after_precheck: bool = False,
    ):
        super().__init__()
        self._p = preimage
        self._claim_tx = claim_tx
        self._settled = settled
        # The race the runner's pre-check cannot close: the contract is unsettled with no claim when
        # --phase refund reads it, and the maker's claim lands before the refund's own preflight. The
        # reads answer "unsettled, no claim" until the refund is attempted, then the configured values.
        self._lands_after_precheck = lands_after_precheck
        self.provenance_checked: list[str] = []

    def _not_yet(self) -> bool:
        return self._lands_after_precheck and not self.refund_calls

    async def refund(self, locator, timeout=None, **_kw) -> str:
        self.refund_calls.append(locator)
        sel = "0x" + function_selector("AlreadySettled()").hex()
        raise ValidationError(f"tx would revert (preflight eth_call): ('{sel}', '{sel}')")

    async def observed_claim_tx(self, locator):
        return None if self._not_yet() else self._claim_tx

    async def is_settled(self, locator) -> bool:
        return False if self._not_yet() else self._settled

    async def fetch_claim_artifacts(self, tx_hash):
        return [b"\x00\x00\x00\x00" + self._p]

    def scrape_secret(self, artifacts, hashlock) -> bytes:
        from pyrxd.eth_wallet.secret import recover_secret

        return recover_secret(artifacts, hashlock)

    async def assert_claim_provenance(self, tx_hash, *, contract_address, preimage) -> None:
        self.provenance_checked.append(tx_hash)


def _wire_eth_claimed(mod, monkeypatch, leg, *, now_ts=1_900_000_000):
    built: dict[str, object] = {"counter": leg}

    def _fake_radiant(args, *, taker_pkh, maker_pkh, fee_source):
        rxd = _FakeRadiantLeg(fee_source=fee_source)
        built["rxd"] = rxd
        return rxd

    def _fake_eth(args, *, claim_to, refund_to, eth_timeout):
        rpc = _FakeEthRpc(now_ts)
        built["rpc"] = rpc
        return rpc, leg

    monkeypatch.setattr(mod, "_radiant_leg", _fake_radiant)
    monkeypatch.setattr(mod, "_eth_leg", _fake_eth)
    return built


def _disposition(kind: str, *, tx=None, seen=(), reason="scripted"):
    """A ``CounterDisposition`` as the shared reader returns it. ``seen`` is ``(tx, verified)`` pairs."""
    from pyrxd.eth_wallet.disposition import ClaimSeen, CounterDisposition, DispositionEvidence, DispositionKind

    k = DispositionKind(kind)
    evidence = None
    if k in (DispositionKind.CLAIMED, DispositionKind.REFUNDED):
        evidence = DispositionEvidence(k, 90, "0x" + "b1" * 32, tx, ("a.test", "b.test"), False)
    claims = tuple(ClaimSeen(t, 70, ("a.test",), v) for t, v in seen)
    return CounterDisposition(k, reason, 90, evidence, claims_seen=claims)


class _ReadingClaimedLeg(_ClaimedEthCounterLeg):
    """``_ClaimedEthCounterLeg`` that reads its disposition, as the shipped ``EthLeg`` does (#850 PR 6).
    ``answers`` are returned in order, the last one repeating. Its refund still fails the way the
    real leg's preflight does against a settled contract."""

    def __init__(self, preimage, answers, **kw) -> None:
        super().__init__(preimage, **kw)
        self.answers = list(answers)
        self.reads = 0

    async def counter_disposition(self, locator, **_kw):
        self.reads += 1
        return self.answers[min(self.reads, len(self.answers)) - 1]


_SETTLED_NOTHING_VERIFIES = "settled at the finalized block with neither a verified refund nor a verified claim"


class TestTakerEthRefundSaysWhatHappenedWhenItFails:
    """#850: the real leg's failure for "the maker claimed" is a bare preflight revert, the same text
    as "your refund already landed". The phase must tell the operator which.

    Since #850 PR 6 the coordinator's disposition reader decides, read before anything is sent; the
    single-endpoint explanation (#851) is gone. These drive the race the phase's first read cannot
    close: the claim is seen only by the coordinator's own read, or never verifies."""

    async def test_a_claim_seen_only_by_the_coordinators_read_ends_secret_revealed(
        self, eth_mod, tmp_path, monkeypatch
    ):
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        claimed = _disposition("claimed", tx="0x" + "55" * 32)
        leg = _ReadingClaimedLeg(None, [_disposition("tip_expired"), claimed])
        built = _wire_eth_claimed(eth_mod, monkeypatch, leg)
        with pytest.raises(SystemExit) as raised:
            await eth_mod.taker_phase_refund(args)
        msg = str(raised.value.code)
        assert "secret_revealed" in msg and "--phase claim" in msg, msg
        assert leg.refund_calls == [] and built["rxd"].refund_calls == []
        rec = _read_back(args)
        assert rec.state is SwapState.SECRET_REVEALED and rec.counter_claim_tx == "0x" + "55" * 32

    @pytest.mark.parametrize("phase", ["refund", "abort"])
    async def test_a_real_claim_hidden_by_the_logs_exits_non_zero_and_never_says_done(
        self, eth_mod, tmp_path, monkeypatch, capsys, phase
    ):
        """The #851 re-review probe through the runner: the maker really claimed (settled), but the
        endpoints withhold the claim log. The reader says UNKNOWN; the refund the leg refuses must
        end the phase non-zero with the check and the claim steps, never "done"."""
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        leg = _ReadingClaimedLeg(None, [_disposition("unknown", reason=_SETTLED_NOTHING_VERIFIES)], claim_tx=None)
        built = _wire_eth_claimed(eth_mod, monkeypatch, leg)
        run = eth_mod.taker_phase_refund if phase == "refund" else eth_mod.taker_phase_abort
        with pytest.raises(SystemExit) as raised:
            await run(args)
        assert len(leg.refund_calls) == 1, "the refund was attempted, and refused by the leg"
        assert raised.value.code not in (None, 0), "the phase exited 0: the operator would stop here"
        msg = str(raised.value.code)
        assert "Do not read this as refunded" in msg and _SETTLED_NOTHING_VERIFIES in msg, msg
        assert "maker_claim.json" in msg and "--phase claim" in msg and "t_rxd" in msg, msg
        assert "0x" + "33" * 20 in msg  # the contract to check
        assert "done" not in capsys.readouterr().out.lower()
        assert built["rxd"].refund_calls == []

    async def test_claim_phase_finds_the_claim_on_the_contract_without_maker_claim_json(
        self, eth_mod, tmp_path, monkeypatch
    ):
        p = os.urandom(32)
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True, preimage=p)
        assert not (Path(args.io) / "maker_claim.json").exists()

        class _Stop(Exception):
            pass

        class _Leg(_ReadingClaimedLeg):
            async def assert_claim_provenance(self, tx_hash, *, contract_address, preimage) -> None:
                self.provenance_checked.append(tx_hash)
                raise _Stop  # far enough: the discovered hash reached the verified reveal

        # A verified claim is preferred over one that does not verify (yet).
        seen = (("0x" + "77" * 32, False), ("0x" + "66" * 32, True))
        leg = _Leg(p, [_disposition("settled_unfinal", seen=seen)])
        _wire_eth_claimed(eth_mod, monkeypatch, leg)
        with pytest.raises(_Stop):
            await eth_mod.taker_phase_claim(_with_fee(args))
        assert leg.provenance_checked == ["0x" + "66" * 32]

    async def test_claim_phase_uses_the_claim_this_hosts_record_holds(self, eth_mod, tmp_path, monkeypatch):
        """A Claimed log an earlier phase's read recorded (counter_claim_tx) is used before any read."""
        from pyrxd.gravity.swap_state import SwapRecord

        p = os.urandom(32)
        args, terms, io_dir = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True, preimage=p)
        loc = _exchange_locator(io_dir, eth=True)
        await _seed(
            args,
            SwapRecord(state=SwapState.BOTH_LOCKED, terms=terms, counter_claim_tx="0x" + "99" * 32).with_counter_lock(
                loc
            ),
        )

        class _Stop(Exception):
            pass

        class _Leg(_ReadingClaimedLeg):
            async def assert_claim_provenance(self, tx_hash, *, contract_address, preimage) -> None:
                self.provenance_checked.append(tx_hash)
                raise _Stop

        leg = _Leg(p, [_disposition("tip_expired")])
        _wire_eth_claimed(eth_mod, monkeypatch, leg)
        with pytest.raises(_Stop):
            await eth_mod.taker_phase_claim(_with_fee(args))
        assert leg.provenance_checked == ["0x" + "99" * 32] and leg.reads == 0

    async def test_claim_phase_without_maker_claim_json_or_a_claim_refuses_clearly(
        self, eth_mod, tmp_path, monkeypatch
    ):
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        leg = _ReadingClaimedLeg(None, [_disposition("unknown", reason="no endpoint answered the log scan")])
        _wire_eth_claimed(eth_mod, monkeypatch, leg)
        with pytest.raises(SystemExit, match="no claim found in the logs") as raised:
            await eth_mod.taker_phase_claim(_with_fee(args))
        msg = str(raised.value.code)
        assert "NOT proof" in msg and "t_rxd = 120" in msg and "eth_claim_tx_hash" in msg, msg
        assert "no endpoint answered the log scan" in msg, msg


def _btc_spend(outpoint, witness: list[bytes]) -> bytes:
    """A minimal segwit transaction spending *outpoint* with *witness* as its one input's stack."""

    def varint(n: int) -> bytes:
        return bytes([n])

    body = (2).to_bytes(4, "little") + b"\x00\x01" + varint(1)
    body += outpoint.prevout_bytes() + b"\x00" + (0xFFFFFFFD).to_bytes(4, "little")
    body += varint(1) + (90_000).to_bytes(8, "little") + varint(1) + b"\x51"
    body += varint(len(witness)) + b"".join(varint(len(item)) + item for item in witness)
    return body + (0).to_bytes(4, "little")


def _funding_outpoint(io_dir: Path):
    return bt.BtcHtlcLocator.from_dict(
        json.loads((io_dir / "taker_funding.json").read_text())["btc_locator"]
    ).funding_outpoint


def _refund_like(outpoint) -> bytes:
    """A spend of *outpoint* shaped like a refund (no push opening any H)."""
    return _btc_spend(outpoint, [os.urandom(64), os.urandom(40), b"\xc0" + os.urandom(32)])


class _DispositionBtcLeg(_FakeCounterLeg):
    """A BTC leg that reads its disposition (#850 PR 9a): ``answers`` are what each read returns, in
    order (the last repeats); a raise is a read that fails. It signs refunds that spend the record's
    outpoint and counts what it broadcasts."""

    network = "bcrt"
    min_confirmations = 1

    def __init__(self, outpoint, answers, *, sign_error: Exception | None = None, confs: int = 10_000) -> None:
        super().__init__(confs=confs)
        self.outpoint = outpoint
        self.answers = list(answers)
        self.sign_error = sign_error
        self.signed: list[bytes] = []
        self.broadcasts: list[bytes] = []
        self.reads = 0

    async def counter_disposition(self, locator, *, hashlock, burial_blocks):
        self.reads += 1
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        return answer

    async def sign_refund(self, locator, timeout, *, fee_sats=None) -> bytes:
        if self.sign_error is not None:
            raise self.sign_error
        raw = _refund_like(self.outpoint)
        self.signed.append(raw)
        return raw

    async def broadcast_refund(self, raw) -> str:
        self.broadcasts.append(bytes(raw))
        return bt.btc_txid_from_raw(bytes(raw))

    def refund_bump_fee(self, locator, pending_raw) -> int:
        return 1_000


def _btc_answer(kind: str, *, spender: bytes | None = None, path: str = "refund", confs: int | None = 0, buried=False):
    """A ``BtcCounterDisposition`` as the reader returns it."""
    from pyrxd.btc_wallet.disposition import (
        BtcCounterDisposition,
        BtcDispositionEvidence,
        BtcDispositionKind,
        BtcSpender,
        SpendPath,
    )

    spenders: tuple = ()
    evidence = None
    if spender is not None:
        txid = bt.btc_txid_from_raw(spender)
        block = (160, "b1" * 32) if buried else None
        spenders = (
            BtcSpender(
                txid=txid,
                path=SpendPath(path),
                raw=spender,
                nominated_by=("node",),
                confirmations=confs,
                block=block,
            ),
        )
        if buried:
            evidence = BtcDispositionEvidence(
                kind=BtcDispositionKind(kind),
                block_number=160,
                block_hash="b1" * 32,
                txid=txid,
                confirmations=confs or 1,
                sources=("node",),
                single_source=True,
            )
    return BtcCounterDisposition(
        kind=BtcDispositionKind(kind),
        reason=f"scripted {kind}",
        evidence=evidence,
        spenders=spenders,
        sources=("node",),
        single_source=True,
    )


def _btc_claim_of(outpoint, terms, p: bytes) -> bytes:
    return _btc_spend(outpoint, [os.urandom(64), p, b"\x20" + terms.hashlock + b"\x87", b"\xc0" + os.urandom(32)])


class TestTakerBtcRecoveryFollowsTheChain:
    """#850 PR 9a, replacing PR 1c's pre-check: ``--phase abort`` and ``--phase refund`` drive the
    coordinator, which reads the BTC HTLC's funding outpoint before it sends anything, records our
    refund before it broadcasts, and moves the record only once a refund is buried. The phase
    follows it (``_poll_btc_refund_to_terminal``). These run one pass (``--abort-poll-timeout-s 0``)
    unless they say otherwise; the coordinator's own rules are tested on a fake chain in
    ``tests/test_btc_counter_refund_coordinator.py``."""

    @pytest.mark.parametrize("phase", ["refund", "abort"])
    async def test_a_claim_seen_ends_the_phase_naming_the_claim_and_sends_nothing(
        self, btc_mod, tmp_path, monkeypatch, phase
    ):
        p = os.urandom(32)
        args, terms, io_dir = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True, preimage=p)
        claim = _btc_claim_of(_funding_outpoint(io_dir), terms, p)
        leg = _DispositionBtcLeg(_funding_outpoint(io_dir), [_btc_answer("claim_seen", spender=claim, path="claim")])
        built = _wire_btc(btc_mod, monkeypatch, counter_leg=leg)
        with pytest.raises(SystemExit) as raised:
            await getattr(btc_mod, f"taker_phase_{phase}")(_with_fee(args))
        msg = str(raised.value.code)
        assert bt.btc_txid_from_raw(claim) in msg and "p is public" in msg, msg
        assert "--phase claim" in msg and "t_rxd = 120" in msg, msg
        assert f'{{"btc_claim_tx_hex": "{claim.hex()}"}}' in msg, "the claim's bytes are in hand: print them"
        assert leg.broadcasts == [] and built["rxd"].refund_calls == []
        assert _read_back(args).counter_claim_tx == bt.btc_txid_from_raw(claim)
        assert built["source"].closed

    async def test_a_held_abort_with_no_covenant_pinned_does_not_promise_a_later_run_ends_it(
        self, btc_mod, tmp_path, monkeypatch
    ):
        """Mythos review of #850 PR 9a, F2: --phase abort pins no covenant, so the D14 hold cannot read
        the covenant's age and holds for good. The message must not say a later run ends it."""
        p = os.urandom(32)
        args, terms, io_dir = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True, preimage=p)
        op = _funding_outpoint(io_dir)
        claim = _btc_claim_of(op, terms, p)
        refunded = _btc_answer("refunded", spender=_refund_like(op), confs=3, buried=True)
        leg = _DispositionBtcLeg(op, [_btc_answer("claim_seen", spender=claim, path="claim"), refunded])
        _wire_btc(btc_mod, monkeypatch, counter_leg=leg)
        with pytest.raises(SystemExit):
            await btc_mod.taker_phase_abort(_with_fee(args))  # the claim is recorded
        with pytest.raises(SystemExit) as raised:
            await btc_mod.taker_phase_abort(_with_fee(args))
        msg = str(raised.value.code)
        back = _read_back(args)
        assert back.state is SwapState.BTC_LOCKED and back.radiant_covenant_outpoint is None
        assert back.counter_disposition.kind == "refunded"
        assert "no BTC of yours is at risk" in msg and "the record stays held" in msg, msg
        assert "run --phase abort again then" not in msg, msg

    async def test_a_buried_claim_reveals_and_names_the_claim_phase(self, btc_mod, tmp_path, monkeypatch):
        p = os.urandom(32)
        args, terms, io_dir = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True, preimage=p)
        claim = _btc_claim_of(_funding_outpoint(io_dir), terms, p)
        answer = _btc_answer("claimed", spender=claim, path="claim", confs=3, buried=True)
        leg = _DispositionBtcLeg(_funding_outpoint(io_dir), [answer])
        _wire_btc(btc_mod, monkeypatch, counter_leg=leg)
        with pytest.raises(SystemExit, match="secret_revealed") as raised:
            await btc_mod.taker_phase_refund(args)
        assert f'{{"btc_claim_tx_hex": "{claim.hex()}"}}' in str(raised.value.code)
        assert _read_back(args).state is SwapState.SECRET_REVEALED and leg.broadcasts == []

    @pytest.mark.parametrize(("phase", "terminal"), [("abort", SwapState.ABORTED), ("refund", SwapState.MUTUAL_REFUND)])
    async def test_an_unspent_outpoint_sends_a_recorded_refund_and_follows_it_to_burial(
        self, btc_mod, tmp_path, monkeypatch, phase, terminal
    ):
        args, _terms, io_dir = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        op = _funding_outpoint(io_dir)
        leg = _DispositionBtcLeg(op, [_btc_answer("unspent")])
        built = _wire_btc(btc_mod, monkeypatch, counter_leg=leg)
        # One pass: the refund is sent and recorded, and the phase stops saying it is not yet buried.
        with pytest.raises(SystemExit, match="not yet buried"):
            await getattr(btc_mod, f"taker_phase_{phase}")(args)
        assert len(leg.broadcasts) == 1 and built["rxd"].refund_calls == []
        recorded = _read_back(args).counter_refund_raw
        assert bytes.fromhex(recorded) == leg.broadcasts[0]
        # A second run follows that refund: pending, then buried. Nothing more is sent.
        sent = leg.broadcasts[0]
        leg2 = _DispositionBtcLeg(
            op,
            [_btc_answer("refund_pending", spender=sent), _btc_answer("refunded", spender=sent, confs=1, buried=True)],
        )
        built2 = _wire_btc(btc_mod, monkeypatch, counter_leg=leg2)
        args.abort_poll_timeout_s = 60.0
        await getattr(btc_mod, f"taker_phase_{phase}")(args)
        assert leg2.broadcasts == [] and leg2.reads == 2 and built2["rxd"].refund_calls == []
        back = _read_back(args)
        assert back.state is terminal and back.counter_disposition.tx_hash == bt.btc_txid_from_raw(sent)

    @pytest.mark.parametrize("phase", ["refund", "abort"])
    async def test_contradicting_sources_end_the_phase_and_send_nothing(self, btc_mod, tmp_path, monkeypatch, phase):
        args, _terms, io_dir = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        op = _funding_outpoint(io_dir)
        leg = _DispositionBtcLeg(op, [_btc_answer("unknown", spender=_refund_like(op))])
        _wire_btc(btc_mod, monkeypatch, counter_leg=leg)
        with pytest.raises(SystemExit, match="UNKNOWN"):
            await getattr(btc_mod, f"taker_phase_{phase}")(args)
        assert leg.broadcasts == [] and leg.signed == []

    @pytest.mark.parametrize("phase", ["refund", "abort"])
    async def test_a_refund_that_cannot_be_signed_yet_ends_the_phase(self, btc_mod, tmp_path, monkeypatch, phase):
        args, _terms, io_dir = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        leg = _DispositionBtcLeg(
            _funding_outpoint(io_dir),
            [_btc_answer("unspent")],
            sign_error=NetworkError("BTC CSV refund is not yet mature: needs 20 confirmations, has 19"),
        )
        _wire_btc(btc_mod, monkeypatch, counter_leg=leg)
        with pytest.raises(SystemExit, match="not yet mature"):
            await getattr(btc_mod, f"taker_phase_{phase}")(args)
        assert leg.broadcasts == []

    async def test_a_failed_read_while_following_our_refund_retries(self, btc_mod, tmp_path, monkeypatch):
        args, _terms, io_dir = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        op = _funding_outpoint(io_dir)
        leg = _DispositionBtcLeg(op, [_btc_answer("unspent")])
        _wire_btc(btc_mod, monkeypatch, counter_leg=leg)
        with pytest.raises(SystemExit):
            await btc_mod.taker_phase_abort(args)
        sent = leg.broadcasts[0]
        leg2 = _DispositionBtcLeg(
            op, [NetworkError("node unreachable"), _btc_answer("refunded", spender=sent, confs=1, buried=True)]
        )
        _wire_btc(btc_mod, monkeypatch, counter_leg=leg2)
        args.abort_poll_timeout_s = 60.0
        await btc_mod.taker_phase_abort(args)
        assert _read_back(args).state is SwapState.ABORTED and leg2.reads == 2 and leg2.broadcasts == []


class TestTakerRefundOnBtcRefundsOnlyTheTakersLeg:
    """#850 PR 9a (F-A on BTC), rewriting the interim pins: the taker's ``--phase refund`` refunds
    the BTC HTLC and never the covenant, whose CSV refund pays the MAKER and is the maker's to send.
    The Radiant leg cannot dispense a fee, so no ``--fee-*`` is needed and none is used."""

    async def test_btc_refund_refunds_the_counter_leg_and_not_the_covenant(self, btc_mod, tmp_path, monkeypatch):
        args, _terms, _io = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        built = _wire_btc(btc_mod, monkeypatch)  # a leg that reads no disposition: one refund, no follow
        await btc_mod.taker_phase_refund(args)  # no --fee-*: it is not needed any more
        assert len(built["counter"].refund_calls) == 1
        assert built["rxd"].refund_calls == [], "the taker's refund phase spent the maker's covenant"
        assert built["source"].closed

    async def test_btc_refund_cannot_spend_the_covenant_even_with_a_fee_utxo(self, btc_mod, tmp_path, monkeypatch):
        args, _terms, _io = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        built = _wire_btc(btc_mod, monkeypatch)
        await btc_mod.taker_phase_refund(_with_fee(args))
        assert isinstance(built["rxd"].fee_source, btc_mod._NoFeeSource)
        assert built["rxd"].refund_calls == []

    async def test_an_immature_covenant_no_longer_blocks_the_takers_btc_refund(self, btc_mod, tmp_path, monkeypatch):
        """The covenant's t_rxd gated the old "both legs" unwind; the taker's half needs only t_btc."""
        args, _terms, _io = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        built = _wire_btc(btc_mod, monkeypatch, covenant_confs=1)
        await btc_mod.taker_phase_refund(args)
        assert len(built["counter"].refund_calls) == 1 and built["rxd"].refund_calls == []

    async def test_an_unverifiable_covenant_refuses_rather_than_guessing(self, btc_mod, tmp_path, monkeypatch):
        args, _terms, _io = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        built = _wire_btc(btc_mod, monkeypatch, covenant_funded=False)
        with pytest.raises(SystemExit, match="cannot tell those apart"):
            await btc_mod.taker_phase_refund(args)
        assert built["counter"].refund_calls == []


class TestTheEthTimeoutIsCheckedTooNotOnlyTheCovenant:
    async def test_a_live_eth_htlc_refuses_the_unwind(self, eth_mod, tmp_path, monkeypatch):
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        built = _wire_eth(eth_mod, monkeypatch, now_ts=1_700_000_000)  # before the 1_800_000_000 timeout
        with pytest.raises(SystemExit, match="has NOT timed out"):
            await eth_mod.taker_phase_refund(_with_fee(args))
        assert built["counter"].refund_calls == []

    async def test_an_immature_btc_csv_refuses_the_unwind(self, btc_mod, tmp_path, monkeypatch):
        args, _terms, _io = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        built = _wire_btc(btc_mod, monkeypatch, btc_confs=19)  # t_btc is 20
        with pytest.raises(SystemExit, match="NOT yet mature"):
            await btc_mod.taker_phase_refund(_with_fee(args))
        assert built["counter"].refund_calls == []
        assert built["rxd"].refund_calls == []


# ---------------------------------------------------------------------------
# 4. The maker's phases
# ---------------------------------------------------------------------------


class TestMakerRefundIsTheMakersHalfOfTheUnwind:
    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_it_refunds_the_asset_when_the_taker_went_dark(self, name, tmp_path, monkeypatch):
        mod = _load(name)
        if name == "eth_swap_two_host":
            args, _terms, _io = _eth_scenario(mod, tmp_path, role="maker", with_funding=True)
            built = _wire_eth(mod, monkeypatch)
        else:
            args, _terms, _io = _btc_scenario(mod, tmp_path, role="maker", with_funding=True)
            built = _wire_btc(mod, monkeypatch)
        _wire_rxd_height(mod, monkeypatch, tip=1_120, locked_at=1_000)  # t_rxd 120 => matured exactly
        await mod.maker_phase_refund(_with_fee(args))
        assert len(built["rxd"].refund_calls) == 1
        assert built["counter"].refund_calls == [], "the counter leg is the taker's to refund"

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_a_maker_that_ALREADY_CLAIMED_does_not_also_take_the_asset(self, name, tmp_path, monkeypatch):
        """The maker publishes maker_claim.json when it claims the counter leg — it has been paid.
        Refunding the asset as well is the FSM's ONE_SIDED_LOSS_TAKER edge. The flag has to be READ
        from the exchange directory: hardcoding it False fires the refund and takes both legs."""
        mod = _load(name)
        if name == "eth_swap_two_host":
            args, _terms, _io = _eth_scenario(mod, tmp_path, role="maker", with_funding=True, with_claim=True)
            built = _wire_eth(mod, monkeypatch)
        else:
            args, _terms, _io = _btc_scenario(mod, tmp_path, role="maker", with_funding=True, with_claim=True)
            built = _wire_btc(mod, monkeypatch)
        _wire_rxd_height(mod, monkeypatch, tip=1_120, locked_at=1_000)
        with pytest.raises(SystemExit, match="declined to refund"):
            await mod.maker_phase_refund(_with_fee(args))
        assert built["rxd"].refund_calls == [], "the maker was already paid; this would be BOTH legs"

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_an_unopened_stall_window_broadcasts_nothing(self, name, tmp_path, monkeypatch):
        mod = _load(name)
        if name == "eth_swap_two_host":
            args, _terms, _io = _eth_scenario(mod, tmp_path, role="maker", with_funding=True)
            built = _wire_eth(mod, monkeypatch)
        else:
            args, _terms, _io = _btc_scenario(mod, tmp_path, role="maker", with_funding=True)
            built = _wire_btc(mod, monkeypatch)
        # N = 6, t_rxd = 120: the trigger opens at locked_at + 114. Sit well below it.
        _wire_rxd_height(mod, monkeypatch, tip=1_050, locked_at=1_000)
        with pytest.raises(SystemExit, match="declined to refund"):
            await mod.maker_phase_refund(_with_fee(args))
        assert built["rxd"].refund_calls == []

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_a_triggered_but_immature_csv_is_refused_by_the_coordinator_not_broadcast(
        self, name, tmp_path, monkeypatch
    ):
        """The trigger fires N blocks BEFORE maturity ("stop waiting"), and the coordinator's own
        maturity pre-check must still refuse the non-final broadcast."""
        mod = _load(name)
        if name == "eth_swap_two_host":
            args, _terms, _io = _eth_scenario(mod, tmp_path, role="maker", with_funding=True)
            built = _wire_eth(mod, monkeypatch)
        else:
            args, _terms, _io = _btc_scenario(mod, tmp_path, role="maker", with_funding=True)
            built = _wire_btc(mod, monkeypatch)
        _wire_rxd_height(mod, monkeypatch, tip=1_115, locked_at=1_000)  # triggered (>=1114), immature (<1120)
        with pytest.raises(NetworkError, match="not yet mature"):
            await mod.maker_phase_refund(_with_fee(args))
        assert built["rxd"].refund_calls == []

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_with_no_counter_leg_it_points_at_abort_rather_than_faking_both_locked(
        self, name, tmp_path, monkeypatch
    ):
        mod = _load(name)
        if name == "eth_swap_two_host":
            args, _terms, _io = _eth_scenario(mod, tmp_path, role="maker", with_funding=False)
            _wire_eth(mod, monkeypatch)
        else:
            args, _terms, _io = _btc_scenario(mod, tmp_path, role="maker", with_funding=False)
            _wire_btc(mod, monkeypatch)
        with pytest.raises(SystemExit, match="--phase abort"):
            await mod.maker_phase_refund(_with_fee(args))

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_without_a_fee_utxo_it_refuses_up_front_naming_the_flags(self, name, tmp_path, monkeypatch):
        mod = _load(name)
        if name == "eth_swap_two_host":
            args, _terms, _io = _eth_scenario(mod, tmp_path, role="maker", with_funding=True)
            _wire_eth(mod, monkeypatch)
        else:
            args, _terms, _io = _btc_scenario(mod, tmp_path, role="maker", with_funding=True)
            _wire_btc(mod, monkeypatch)
        with pytest.raises(SystemExit, match="--fee-txid"):
            await mod.maker_phase_refund(args)


class TestMakerAbortUnlocksAnAssetTheTakerNeverMatched:
    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_it_refunds_the_covenant_when_the_taker_never_funded(self, name, tmp_path, monkeypatch):
        mod = _load(name)
        if name == "eth_swap_two_host":
            args, _terms, _io = _eth_scenario(mod, tmp_path, role="maker", with_funding=False)
            built = _wire_eth(mod, monkeypatch)
        else:
            args, _terms, _io = _btc_scenario(mod, tmp_path, role="maker", with_funding=False)
            built = _wire_btc(mod, monkeypatch)
        await mod.maker_phase_abort(_with_fee(args))
        assert len(built["rxd"].refund_calls) == 1
        assert built["rxd"].refund_calls[0].state is SwapState.NEGOTIATED, "no fabricated BOTH_LOCKED"

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_a_later_run_ends_the_record_once_the_refund_is_buried(self, name, tmp_path, monkeypatch, capsys):
        """#850 PR 11: the abort goes through the coordinator, so the record no longer stays NEGOTIATED
        after the covenant is refunded. The first run sends and records the refund; a run after it is
        buried reads it and ends the record, sending nothing; a third says it is closed."""
        from pyrxd.gravity.swap_state import AbortReason

        mod = _load(name)
        eth = name == "eth_swap_two_host"
        args, _terms, _io = (_eth_scenario if eth else _btc_scenario)(mod, tmp_path, role="maker", with_funding=False)
        built = (_wire_eth if eth else _wire_btc)(mod, monkeypatch)
        await mod.maker_phase_abort(_with_fee(args))
        rec = _read_back(args)
        assert rec.state is SwapState.NEGOTIATED and rec.asset_refund_txid == _FakeRadiantLeg.REFUND_TXID
        assert rec.radiant_covenant_outpoint is not None, "the covenant is pinned before the refund"

        monkeypatch.setattr(_FakeRadiantLeg, "already_refunded", True)
        built = (_wire_eth if eth else _wire_btc)(mod, monkeypatch)
        await mod.maker_phase_abort(_with_fee(args))
        rec = _read_back(args)
        assert rec.state is SwapState.ABORTED and rec.abort_reason is AbortReason.COVENANT_REFUNDED
        assert built["rxd"].refund_calls == []

        await mod.maker_phase_abort(_with_fee(args))
        assert "already closed" in capsys.readouterr().out

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_a_params_mismatch_record_is_refunded_though_the_taker_funded(self, name, tmp_path, monkeypatch):
        """The deferred maker params-mismatch exit: the maker's own revalidation failed, so it never
        revealed p, and --phase refund (BOTH_LOCKED only) cannot end the record."""
        mod = _load(name)
        eth = name == "eth_swap_two_host"
        args, terms, io_dir = (_eth_scenario if eth else _btc_scenario)(mod, tmp_path, role="maker", with_funding=True)
        await _seed(
            args, _seeded_record(terms, io_dir, eth=eth, state=SwapState.PARAMS_MISMATCH, pending=False, maker=True)
        )
        assert (io_dir / "taker_funding.json").exists()
        built = (_wire_eth if eth else _wire_btc)(mod, monkeypatch)
        await mod.maker_phase_abort(_with_fee(args))
        assert len(built["rxd"].refund_calls) == 1
        assert _read_back(args).state is SwapState.PARAMS_MISMATCH

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_it_refuses_once_the_taker_HAS_funded_and_points_at_refund(self, name, tmp_path, monkeypatch):
        """A funded counter leg makes this the mutual unwind, which belongs in --phase refund where
        the coordinator's stall trigger, maturity pre-check and P3 role guard all apply."""
        mod = _load(name)
        if name == "eth_swap_two_host":
            args, _terms, _io = _eth_scenario(mod, tmp_path, role="maker", with_funding=True)
            built = _wire_eth(mod, monkeypatch)
        else:
            args, _terms, _io = _btc_scenario(mod, tmp_path, role="maker", with_funding=True)
            built = _wire_btc(mod, monkeypatch)
        with pytest.raises(SystemExit, match="--phase refund"):
            await mod.maker_phase_abort(_with_fee(args))
        # It refuses before a Radiant leg is even constructed — nothing exists that could spend.
        assert "rxd" not in built

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    @pytest.mark.parametrize("state", [SwapState.SECRET_REVEALED, SwapState.COMPLETED])
    async def test_it_refuses_when_the_record_says_the_maker_claimed(self, name, state, tmp_path, monkeypatch):
        """taker_funding.json can be absent on this host (never copied, deleted) while the record
        says this maker claimed the counter leg. Refunding the covenant then takes both legs."""
        mod = _load(name)
        eth = name == "eth_swap_two_host"
        args, terms, io_dir = (_eth_scenario if eth else _btc_scenario)(mod, tmp_path, role="maker", with_funding=True)
        await _seed(args, _seeded_record(terms, io_dir, eth=eth, state=state, pending=False))
        (io_dir / "taker_funding.json").unlink()
        built = _wire_eth(mod, monkeypatch) if eth else _wire_btc(mod, monkeypatch)
        with pytest.raises(SystemExit, match="claimed the counter leg and revealed p"):
            await mod.maker_phase_abort(_with_fee(args))
        assert "rxd" not in built

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_it_refuses_when_the_record_holds_a_funded_counter_leg(self, name, tmp_path, monkeypatch):
        """At a state the table allows (BTC_LOCKED), a counter-leg locator in this host's record says
        the taker DID fund: abort is only for a taker that never funded."""
        mod = _load(name)
        eth = name == "eth_swap_two_host"
        args, terms, io_dir = (_eth_scenario if eth else _btc_scenario)(mod, tmp_path, role="maker", with_funding=True)
        await _seed(args, _seeded_record(terms, io_dir, eth=eth, state=SwapState.BTC_LOCKED, pending=False))
        (io_dir / "taker_funding.json").unlink()
        built = _wire_eth(mod, monkeypatch) if eth else _wire_btc(mod, monkeypatch)
        with pytest.raises(SystemExit, match="record holds a funded counter leg") as raised:
            await mod.maker_phase_abort(_with_fee(args))
        assert "Nothing was sent" in str(raised.value.code)
        assert built["rxd"].refund_calls == []

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_without_a_fee_utxo_it_refuses_up_front_naming_the_flags(self, name, tmp_path, monkeypatch):
        """The gap #520 named: this path used to reach _NoFeeSource and raise from inside the
        transaction builder, which reads like a crash rather than a missing flag."""
        mod = _load(name)
        if name == "eth_swap_two_host":
            args, _terms, _io = _eth_scenario(mod, tmp_path, role="maker", with_funding=False)
            _wire_eth(mod, monkeypatch)
        else:
            args, _terms, _io = _btc_scenario(mod, tmp_path, role="maker", with_funding=False)
            _wire_btc(mod, monkeypatch)
        with pytest.raises(SystemExit, match="--fee-txid"):
            await mod.maker_phase_abort(args)

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_a_covenant_the_envelope_does_not_describe_is_refused(self, name, tmp_path, monkeypatch):
        mod = _load(name)
        if name == "eth_swap_two_host":
            args, _terms, io_dir = _eth_scenario(mod, tmp_path, role="maker", with_funding=False)
            built = _wire_eth(mod, monkeypatch)
        else:
            args, _terms, io_dir = _btc_scenario(mod, tmp_path, role="maker", with_funding=False)
            built = _wire_btc(mod, monkeypatch)
        env = json.loads((io_dir / "envelope.json").read_text())
        env["covenant_spk_hex"] = "00" * 32
        (io_dir / "envelope.json").write_text(json.dumps(env))
        with pytest.raises(SystemExit, match="does not match"):
            await mod.maker_phase_abort(_with_fee(args))
        assert "rxd" not in built


# ---------------------------------------------------------------------------
# 5. The re-derivation both roles depend on
# ---------------------------------------------------------------------------


class TestBothRolesReDeriveTheSameCovenant:
    """The trust anchor: the recovery phases spend/inspect the covenant they re-derive from the
    terms they agreed to, never a hex string the envelope carries. That derivation is now one
    function rather than a shape copied at four sites, so it is worth one round-trip test."""

    def test_eth(self, eth_mod, tmp_path):
        args, terms, io_dir = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        env = json.loads((io_dir / "envelope.json").read_text())
        local = json.loads(Path(args.local_out).read_text())
        cov = eth_mod._rederive_covenant(
            args,
            terms=terms,
            taker_pkh=bytes.fromhex(local["taker_pkh_hex"]),
            maker_pkh=bytes.fromhex(env["maker_pkh_hex"]),
        )
        assert cov.funded_spk.hex() == env["covenant_spk_hex"]

    def test_btc(self, btc_mod, tmp_path):
        args, terms, io_dir = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        env = json.loads((io_dir / "envelope.json").read_text())
        local = json.loads(Path(args.local_out).read_text())
        cov = btc_mod._rederive_covenant(
            args,
            terms=terms,
            taker_pkh=bytes.fromhex(local["taker_pkh_hex"]),
            maker_pkh=bytes.fromhex(env["maker_pkh_hex"]),
        )
        assert cov.funded_spk.hex() == env["covenant_spk_hex"]


# ---------------------------------------------------------------------------
# 6. The persisted record survives every phase, and a disagreement refuses (#850 PR R)
# ---------------------------------------------------------------------------
#
# Before PR R every recovery phase built a FRESH record from the exchange files, and the coordinator
# persisted it over `<local_out>.swaprec.json` (today `<local_out>.<H>.swaprec.json`), dropping whatever an earlier phase had saved (#850
# review B1). These drive the RUNNER ENTRY POINTS: each run loads a fresh copy of the script module,
# and the record is read back from disk through a new sink after every run.

#: What the fake Radiant leg reports for the covenant (`_FakeChainIO.find_covenant_utxo`).
_FAKE_COVENANT_OUTPOINT = "cc" * 32 + ":0"

_OVERRIDE_STATEMENT = "single-operator depth accepted up to 5 RXD by user override (default 1 RXD)"


def _record_path(args) -> Path:
    from pyrxd.gravity.record_sink import swap_record_path

    envelope = json.loads((Path(args.io) / "envelope.json").read_text())
    return swap_record_path(args.local_out, bytes.fromhex(envelope["terms"]["hashlock"]))


def _read_back(args):
    """The record as a NEW process would see it: a new sink, reading the file."""
    from pyrxd.gravity.record_sink import JsonFileRecordSink

    return JsonFileRecordSink(_record_path(args)).load_record()


def _exchange_locator(io_dir: Path, *, eth: bool):
    doc = json.loads((io_dir / "taker_funding.json").read_text())
    if eth:
        from pyrxd.eth_wallet.locator import EthHtlcLocator

        return EthHtlcLocator.from_dict(doc["eth_locator"])
    return bt.BtcHtlcLocator.from_dict(doc["btc_locator"])


async def _seed(args, record) -> None:
    """Write a record the way the coordinator does: through the real sink."""
    from pyrxd.gravity.record_sink import JsonFileRecordSink

    await JsonFileRecordSink(_record_path(args))(record)


def _seeded_record(terms, io_dir: Path, *, eth: bool, state: SwapState, pending: bool = True, maker: bool = False):
    """The record an earlier phase of this host left behind, holding every field scenario 19 names.

    FIXTURE NOTE: on ETH this carries the funded locator AND the pending deploy/push handles of the
    same contract. Today's coordinator clears the pending handles when it attaches the locator
    (``SwapRecord.with_counter_lock``), and PR 3 of the #850 plan keeps the push handles beside the
    locator, so this exact combination is not one a 0.26.x run writes. It is the superset: the merge
    must carry whatever the record holds, and a field it drops fails here."""
    from pyrxd.gravity.swap_state import SwapRecord

    loc = _exchange_locator(io_dir, eth=eth)
    if eth and maker:  # a maker records the taker's locator without its deploy hash (`_maker_view`)
        from pyrxd.eth_wallet.locator import UNKNOWN_DEPLOY_TX_HASH

        loc = dataclasses.replace(loc, deploy_tx_hash=UNKNOWN_DEPLOY_TX_HASH)
    env = json.loads((io_dir / "envelope.json").read_text())
    rec = (
        SwapRecord(state=state, terms=terms)
        .with_counter_lock(loc)
        .with_radiant_lock(_FAKE_COVENANT_OUTPOINT, env["covenant_spk_hex"])
    )
    extra: dict[str, object] = {"single_operator_override": _OVERRIDE_STATEMENT}
    if eth and pending:
        extra.update(
            pending_counter_contract=loc.contract_address,
            pending_counter_deploy_tx=loc.deploy_tx_hash,
            pending_push_nonce=7,
            pending_push_tx_hash="0x" + "77" * 32,
        )
    return dataclasses.replace(rec, **extra)


def _kept_fields(rec) -> dict:
    """Every field but ``state``, in wire form: what must survive a phase."""
    d = rec.to_dict()
    d.pop("state")
    return d


#: (script, role, phase, the persisted state before run 1, the state the phase persists). Each
#: persists through the coordinator. Run 2 starts from what run 1 persisted, so the second run of
#: each is a same-state run or a retry: a claim from SECRET_REVEALED, a lock-claim from BTC_LOCKED,
#: an abort or refund re-run from the terminal state its broadcast wrote.
_PERSISTING_PHASES = [
    ("eth_swap_two_host", "taker", "claim", SwapState.BTC_LOCKED, SwapState.SECRET_REVEALED),
    ("eth_swap_two_host", "taker", "abort", SwapState.BTC_LOCKED, SwapState.ABORTED),
    ("eth_swap_two_host", "maker", "lock-claim", SwapState.BOTH_LOCKED, SwapState.BTC_LOCKED),
    ("eth_swap_two_host", "maker", "refund", SwapState.BOTH_LOCKED, SwapState.ASSET_REFUNDED_TAKER_ACTS),
    ("btc_swap_two_host", "taker", "claim", SwapState.BTC_LOCKED, SwapState.SECRET_REVEALED),
    ("btc_swap_two_host", "taker", "abort", SwapState.BTC_LOCKED, SwapState.ABORTED),
    # No ("btc_swap_two_host", "taker", "refund") row since #850 PR 9a, as on ETH: the taker's refund
    # with a leg that reads no disposition sends once and writes nothing; one that reads one is
    # followed to a written terminal in TestTakerBtcRecoveryFollowsTheChain.
    ("btc_swap_two_host", "maker", "lock-claim", SwapState.BOTH_LOCKED, SwapState.BTC_LOCKED),
    ("btc_swap_two_host", "maker", "refund", SwapState.BOTH_LOCKED, SwapState.ASSET_REFUNDED_TAKER_ACTS),
]


class _Stop(Exception):
    """Ends a long phase right after the coordinator step under test has persisted."""


class _RevealAndFundingLeg(_FakeCounterLeg):
    """A counter leg for the claim and lock-claim phases: the maker's reveal verifies (sha256(p) == H,
    provenance recorded), and the maker's verification of the taker's funding returns the funded
    locator. Unsettled, with no claim in the logs, for the refund pre-check."""

    def __init__(self, preimage: bytes, locator) -> None:
        super().__init__()
        self._p = preimage
        self._loc = locator
        self._addresses: dict[str, str] = {}
        self.provenance_checked: list[str] = []

    def configure(self, *, claim_to: str, refund_to: str) -> None:
        self._addresses = {"claim_to": claim_to, "refund_to": refund_to}

    async def fetch_claim_artifacts(self, tx_hash):
        return [b"\x00\x00\x00\x00" + self._p]

    def scrape_secret(self, claim, hashlock) -> bytes:
        return self._p

    async def assert_claim_provenance(self, tx_hash, *, contract_address, preimage) -> None:
        self.provenance_checked.append(tx_hash)

    async def verify_counterparty_funded(self, ref, terms, **kw):
        # The REAL leg's method, over a stand-in for the chain only, so the locator it returns has
        # the shape production returns. Returning the exchange-file locator here hid #853's
        # regression: the real ETH leg rebuilds the locator without the deploy hash.
        return await _real_verify_counterparty_funded(self._loc, ref, terms, **self._addresses, **kw)


async def _real_verify_counterparty_funded(funded, ref, terms, *, claim_to=None, refund_to=None, **kw):
    """``EthLeg`` / ``BitcoinTaprootLeg.verify_counterparty_funded`` itself, run over a stand-in
    for the chain reads that reports *funded* as what is on chain. Everything the method builds
    from the maker's own config and the terms is the shipped code.

    ``claim_to``/``refund_to`` are the ETH addresses the runner passed to ``_eth_leg``, i.e. the
    maker's config as the operator typed it. Taking them from *funded* instead (the taker's
    checksum-cased locator) hid a lowercase address refusing the maker's next phase."""
    import types

    from pyrxd.btc_wallet.htlc_leg import BitcoinTaprootLeg
    from pyrxd.eth_wallet.locator import EthHtlcLocator
    from pyrxd.gravity.eth_leg import EthLeg

    if isinstance(funded, EthHtlcLocator):

        class _Contract:
            chain_id = funded.chain_id
            token = None

            async def verify_funded(self, expected, *, expected_amount_wei, block_identifier=None):
                # Addresses compare without case, as the real `verify_funded` checksums both sides.
                def fold(v):
                    return v.lower() if isinstance(v, str) and v.startswith("0x") else v

                for key, value in expected.to_dict().items():
                    if key != "deploy_tx_hash" and fold(value) != fold(funded.to_dict()[key]):
                        raise ValidationError(f"the contract on chain does not match the expected {key}")

        leg = types.SimpleNamespace(
            _leg=_Contract(),
            _claim_to=claim_to if claim_to is not None else funded.claimant,
            _refund_to=refund_to if refund_to is not None else funded.refundee,
            _eth_timeout_unix_s=funded.timeout,
        )
        leg.expected_locator = types.MethodType(EthLeg.expected_locator, leg)
        return await EthLeg.verify_counterparty_funded(leg, ref, terms, **kw)

    class _Reader:
        async def read_confirmed_unspent_output(self, txid, vout):
            return funded.scriptpubkey, funded.amount_sats

        async def confirmations(self, txid):
            return 10_000

    leg = types.SimpleNamespace(
        network=funded.network,
        min_confirmations=1,
        funding_reader=_Reader(),
        _counterparty_outpoint=BitcoinTaprootLeg._counterparty_outpoint,  # a staticmethod
    )
    for name in ("_htlc", "derive_funding_scriptpubkey"):
        setattr(leg, name, types.MethodType(getattr(BitcoinTaprootLeg, name), leg))
    return await BitcoinTaprootLeg.verify_counterparty_funded(leg, ref, terms, **kw)


def _btc_claim_tx(locator) -> bytes:
    """A minimal legacy transaction spending the HTLC funding outpoint: what the coordinator's
    provenance check parses (the inputs). The witness is not read: the fake leg returns p."""
    return (
        b"\x02\x00\x00\x00"
        + b"\x01"
        + locator.funding_outpoint.prevout_bytes()
        + b"\x00"
        + b"\xfd\xff\xff\xff"
        + b"\x01"
        + (1_000).to_bytes(8, "little")
        + b"\x00"
        + b"\x00\x00\x00\x00"
    )


def _phase_scenario(name: str, tmp_path: Path, *, role: str, phase: str):
    """The scenario a phase needs, plus the counter leg and the step that ends it (or None)."""
    eth = name == "eth_swap_two_host"
    p = os.urandom(32)
    scenario = _eth_scenario if eth else _btc_scenario
    args, terms, io_dir = scenario(_load(name), tmp_path, role=role, with_funding=True, preimage=p)
    leg, stop_at = None, None
    if phase in ("claim", "lock-claim"):
        leg = _RevealAndFundingLeg(p, _exchange_locator(io_dir, eth=eth))
    if phase == "claim":
        stop_at = "resolve_asset_locked_at_height"  # right after taker_observed_reveal persisted
        if eth:
            (io_dir / "maker_claim.json").write_text(json.dumps({"eth_claim_tx_hash": "0x" + "55" * 32}))
        else:
            claim = _btc_claim_tx(_exchange_locator(io_dir, eth=False)).hex()
            (io_dir / "maker_claim.json").write_text(json.dumps({"btc_claim_tx_hex": claim}))
    if phase == "lock-claim":
        stop_at = "wait_for_covenant_via_leg"  # right after maker_verify_counter_funding persisted
        local = json.loads(Path(args.local_out).read_text())
        local["preimage_p_hex"] = p.hex()
        Path(args.local_out).write_text(json.dumps(local))
    return args, terms, io_dir, leg, stop_at


async def _run_phase(name: str, args, monkeypatch, *, role: str, phase: str, counter_leg=None, stop_at=None):
    """Run one phase through the runner's own dispatch table, in a FRESH copy of the module."""
    mod = _load(name)
    wire = _wire_eth if name == "eth_swap_two_host" else _wire_btc
    built = wire(mod, monkeypatch, counter_leg=counter_leg)
    _wire_rxd_height(mod, monkeypatch, tip=1_120, locked_at=1_000)  # t_rxd 120 => matured exactly
    if stop_at is not None:

        async def _stop(*_a, **_k):
            raise _Stop

        monkeypatch.setattr(mod, stop_at, _stop)
    try:
        await mod._DISPATCH[(role, phase)](_with_fee(argparse.Namespace(**vars(args))))
    except _Stop:
        assert stop_at is not None
    return built


class TestEveryPhaseKeepsThePersistedRecord:
    """Scenario 19 (#850 PR R): each phase that persists, run twice, keeps every field the record holds."""

    @pytest.mark.parametrize(("name", "role", "phase", "start", "lands_in"), _PERSISTING_PHASES)
    async def test_run_twice_and_every_field_survives(self, name, role, phase, start, lands_in, tmp_path, monkeypatch):
        eth = name == "eth_swap_two_host"
        args, terms, io_dir, leg, stop_at = _phase_scenario(name, tmp_path, role=role, phase=phase)
        # The maker's lock-claim re-attaches the verified locator through `with_counter_lock`, which
        # clears pending handles by design; a maker record never holds them anyway.
        seeded = _seeded_record(
            terms, io_dir, eth=eth, state=start, pending=phase != "lock-claim", maker=role == "maker"
        )
        await _seed(args, seeded)
        before = _kept_fields(_read_back(args))
        assert before == _kept_fields(seeded), "the fixture did not round-trip through the sink"
        assert before["radiant_covenant_outpoint"] == _FAKE_COVENANT_OUTPOINT
        assert before["single_operator_override"] == _OVERRIDE_STATEMENT
        if eth and phase != "lock-claim":
            assert before["pending_push_nonce"] == 7 and before["pending_counter_contract"]

        for run in (1, 2):
            await _run_phase(name, args, monkeypatch, role=role, phase=phase, counter_leg=leg, stop_at=stop_at)
            after = _read_back(args)
            assert after.state is lands_in, f"run {run}: the phase did not persist ({after.state.value})"
            # The one field a phase adds: the coordinator stamps the role it ran as (#850 PR 3), which
            # takes the record to schema v3. Everything the record held must survive unchanged.
            kept = _kept_fields(after)
            assert kept.pop("role") == role, f"run {run}: the record does not name the {role} role"
            assert kept.pop("schema_version") == SWAP_RECORD_SCHEMA_VERSION
            # The seeded record names no role, so the stamped one says it was read without one (#850 PR 8).
            assert kept.pop("read_without_role") is True, f"run {run}: the record lost read_without_role"
            assert kept == {k: v for k, v in before.items() if k != "schema_version"}, (
                f"run {run}: the phase dropped persisted fields"
            )

    async def test_the_outpoint_one_phase_persisted_is_the_one_the_next_phase_spends(self, tmp_path, monkeypatch):
        """The maker's lock-claim pins the covenant outpoint it verified; its later --phase refund must
        spend THAT outpoint. The refund leg receives the coordinator's record, so this reads what the
        next phase actually drove, not only what it wrote."""
        from pyrxd.gravity.swap_state import SwapRecord

        name = "eth_swap_two_host"
        args, terms, io_dir = _eth_scenario(_load(name), tmp_path, role="maker", with_funding=True)
        spk = json.loads((io_dir / "envelope.json").read_text())["covenant_spk_hex"]
        pinned = "dd" * 32 + ":1"
        lock_claim_left = (
            SwapRecord(state=SwapState.BOTH_LOCKED, terms=terms)
            .with_counter_lock(_exchange_locator(io_dir, eth=True))
            .with_radiant_lock(pinned, spk)
        )
        await _seed(args, lock_claim_left)
        built = await _run_phase(name, args, monkeypatch, role="maker", phase="refund")
        assert len(built["rxd"].refund_calls) == 1
        assert built["rxd"].refund_calls[0].radiant_covenant_outpoint == pinned
        assert _read_back(args).radiant_covenant_outpoint == pinned


class TestAnHonestMakerCanRecoverAfterItsOwnLockClaim:
    """The maker's lock-claim persists the locator its leg RE-DERIVES (``verify_counterparty_funded``),
    and every later maker phase rebuilds one from taker_funding.json. On ETH the re-derived locator
    has no deploy hash (the leg cannot know it), so a whole-locator compare refused the maker's
    --phase refund and its lock-claim retry on every honest swap (#853). Starts from NO record, as an
    honest first run does, and each phase is a fresh module: a process restart in between."""

    async def _lock_claim_then(self, name: str, tmp_path, monkeypatch, *, then: str):
        eth = name == "eth_swap_two_host"
        args, _terms, io_dir, leg, stop_at = _phase_scenario(name, tmp_path, role="maker", phase="lock-claim")
        await _run_phase(name, args, monkeypatch, role="maker", phase="lock-claim", counter_leg=leg, stop_at=stop_at)
        persisted = _read_back(args)
        assert persisted is not None and persisted.counterchain_locator is not None, "lock-claim persisted nothing"
        if then == "refund":
            built = await _run_phase(name, args, monkeypatch, role="maker", phase="refund")
            assert len(built["rxd"].refund_calls) == 1, "the maker's own asset refund did not run"
        else:
            await _run_phase(
                name, args, monkeypatch, role="maker", phase="lock-claim", counter_leg=leg, stop_at=stop_at
            )
        return eth, io_dir, _read_back(args)

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    @pytest.mark.parametrize("then", ["refund", "lock-claim"])
    async def test_the_next_maker_phase_runs(self, name, then, tmp_path, monkeypatch):
        from pyrxd.eth_wallet.locator import UNKNOWN_DEPLOY_TX_HASH

        eth, io_dir, after = await self._lock_claim_then(name, tmp_path, monkeypatch, then=then)
        exchanged = _exchange_locator(io_dir, eth=eth)
        if eth:
            # The maker's record never holds the taker's deploy hash: it is the taker's word, and a
            # log scan would start at it. Every bound field is the taker's contract.
            assert after.counterchain_locator.deploy_tx_hash == UNKNOWN_DEPLOY_TX_HASH
            exchanged = dataclasses.replace(exchanged, deploy_tx_hash=UNKNOWN_DEPLOY_TX_HASH)
        assert after.counterchain_locator.to_dict() == exchanged.to_dict()

    @pytest.mark.parametrize("then", ["refund", "lock-claim"])
    async def test_an_address_typed_in_lowercase_still_recovers(self, then, tmp_path, monkeypatch):
        """The maker's leg records the ETH addresses as the operator typed them (``--eth-maker-addr``,
        and the taker's from its intro), while taker_funding.json carries them EIP-55 checksum-cased,
        as ``EthHtlcContractLeg.fund`` writes them. Same 20 bytes, so the swap is honest; a
        case-sensitive compare refused the maker's next phase anyway (pre-release review F1). The
        scenario's default addresses are digits only, whose checksum form IS their lowercase form."""
        import web3

        name = "eth_swap_two_host"
        args, _terms, io_dir, _leg, stop_at = _phase_scenario(name, tmp_path, role="maker", phase="lock-claim")
        typed = {"eth_maker_claim_addr": "0x" + "ab" * 20, "eth_taker_refund_addr": "0x" + "cd" * 20}
        for path in (Path(args.local_out), io_dir / "envelope.json"):
            path.write_text(json.dumps({**json.loads(path.read_text()), **typed}))
        doc = json.loads((io_dir / "taker_funding.json").read_text())
        doc["eth_locator"]["claimant"] = web3.Web3.to_checksum_address(typed["eth_maker_claim_addr"])
        doc["eth_locator"]["refundee"] = web3.Web3.to_checksum_address(typed["eth_taker_refund_addr"])
        assert doc["eth_locator"]["claimant"] != typed["eth_maker_claim_addr"], "the fixture must differ in case"
        (io_dir / "taker_funding.json").write_text(json.dumps(doc))
        leg = _RevealAndFundingLeg(_leg._p, _exchange_locator(io_dir, eth=True))

        await _run_phase(name, args, monkeypatch, role="maker", phase="lock-claim", counter_leg=leg, stop_at=stop_at)
        persisted = _read_back(args).counterchain_locator
        assert persisted.claimant == typed["eth_maker_claim_addr"], "the record should hold the typed address"
        built = await _run_phase(name, args, monkeypatch, role="maker", phase=then, counter_leg=leg, stop_at=stop_at)
        if then == "refund":
            assert len(built["rxd"].refund_calls) == 1, "the maker's own asset refund did not run"

    async def test_a_different_address_in_another_case_still_refuses(self, tmp_path, monkeypatch):
        """Folding hex case must not fold away a real disagreement: a DIFFERENT claimant, checksum-cased,
        still refuses the maker's refund and sends nothing."""
        import web3

        name = "eth_swap_two_host"
        args, terms, io_dir, _leg, _stop = _phase_scenario(name, tmp_path, role="maker", phase="refund")
        seeded = _seeded_record(terms, io_dir, eth=True, state=SwapState.BOTH_LOCKED, pending=False, maker=True)
        other = web3.Web3.to_checksum_address("0x" + "ef" * 20)
        await _seed(
            args,
            dataclasses.replace(
                seeded, counterchain_locator=dataclasses.replace(seeded.counterchain_locator, claimant=other)
            ),
        )
        mod = _load(name)
        built = _wire_eth(mod, monkeypatch)
        _wire_rxd_height(mod, monkeypatch, tip=1_120, locked_at=1_000)
        with pytest.raises(SystemExit, match="disagree on counterchain_locator"):
            await mod.maker_phase_refund(_with_fee(args))
        assert built.get("rxd") is None or built["rxd"].refund_calls == []

    @pytest.mark.parametrize("then", ["refund", "lock-claim"])
    async def test_a_record_holding_the_takers_deploy_hash_still_recovers(self, then, tmp_path, monkeypatch):
        """A maker record written before this change can hold taker_funding.json's deploy hash, while
        the phase now rebuilds the locator with the placeholder. The merge compares the locator
        without the hash, so the phase runs."""
        from pyrxd.gravity.swap_state import SwapRecord

        name = "eth_swap_two_host"
        args, terms, io_dir, leg, stop_at = _phase_scenario(name, tmp_path, role="maker", phase=then)
        spk = json.loads((io_dir / "envelope.json").read_text())["covenant_spk_hex"]
        left = (
            SwapRecord(state=SwapState.BOTH_LOCKED, terms=terms)
            .with_counter_lock(_exchange_locator(io_dir, eth=True))
            .with_radiant_lock(_FAKE_COVENANT_OUTPOINT, spk)
        )
        await _seed(args, left)
        built = await _run_phase(name, args, monkeypatch, role="maker", phase=then, counter_leg=leg, stop_at=stop_at)
        if then == "refund":
            assert len(built["rxd"].refund_calls) == 1
        assert _read_back(args).counterchain_locator.contract_address == left.counterchain_locator.contract_address

    @pytest.mark.parametrize("first", ["lock-claim", "refund"])
    async def test_a_lying_deploy_hash_cannot_move_the_claim_scan_past_a_real_claim(self, first, tmp_path, monkeypatch):
        """taker_funding.json names a LATER transaction as the deploy, past a real claim. The maker's
        record must not carry it: ``claim_status`` starts its log scan at that transaction's block and
        would report the claimed contract unclaimed. With the placeholder the scan refuses instead. Both
        orders: after a lock-claim (the leg re-derives the locator) and a refund that is the first phase
        to write the record (the locator comes from taker_funding.json alone)."""
        from pyrxd.gravity.watch.eth_adapters import CLAIMED_TOPIC0, RpcEthChainSource

        name = "eth_swap_two_host"
        args, _terms, io_dir, leg, stop_at = _phase_scenario(name, tmp_path, role="maker", phase="lock-claim")
        lie = "0x" + "66" * 32
        doc = json.loads((io_dir / "taker_funding.json").read_text())
        real_deploy = doc["eth_locator"]["deploy_tx_hash"]
        doc["eth_locator"]["deploy_tx_hash"] = lie
        (io_dir / "taker_funding.json").write_text(json.dumps(doc))
        leg = _RevealAndFundingLeg(leg._p, _exchange_locator(io_dir, eth=True))
        if first == "lock-claim":
            await _run_phase(
                name, args, monkeypatch, role="maker", phase="lock-claim", counter_leg=leg, stop_at=stop_at
            )
        await _run_phase(name, args, monkeypatch, role="maker", phase="refund")
        loc = _read_back(args).counterchain_locator
        assert loc.deploy_tx_hash != lie
        # A maker's record keeps the placeholder: the refusal below must come from that, not from the
        # deploy check refusing whatever hash the record holds.
        from pyrxd.eth_wallet.locator import UNKNOWN_DEPLOY_TX_HASH

        assert loc.deploy_tx_hash == UNKNOWN_DEPLOY_TX_HASH

        from pyrxd.eth_wallet.htlc_leg import create_address

        deployer = "0x" + "de" * 20
        contract = create_address(deployer, 0)

        class _Chain:  # deploy at block 10, a real claim at 100, the lying tx (a call) at 500
            blocks = {real_deploy: 10, lie: 500}

            async def get_transaction(self, tx_hash):
                if tx_hash not in self.blocks:
                    raise NetworkError(f"eth_getTransactionByHash failed: {tx_hash} not found")
                if tx_hash == real_deploy:
                    return {"blockNumber": 10, "from": deployer, "nonce": 0, "to": None}
                return {"blockNumber": self.blocks[tx_hash], "from": deployer, "nonce": 1, "to": contract}

            async def get_logs(self, *, address, topics=None, from_block="earliest", to_block="latest"):
                claim = {"topics": [CLAIMED_TOPIC0], "transactionHash": "0x" + "12" * 32, "blockNumber": 100}
                return [claim] if int(from_block) <= 100 else []

        source = RpcEthChainSource(_Chain())
        assert (await source.claim_status(contract, real_deploy)).claimed  # control
        # What the lie did before the scan checked its start: it read the claimed contract unclaimed.
        # A transaction that did not create the contract now refuses the scan.
        with pytest.raises(NetworkError, match="did not create"):
            await source.claim_status(contract, lie)
        with pytest.raises(NetworkError):
            await source.claim_status(loc.contract_address, loc.deploy_tx_hash)


class TestARerunFundNeverOverwritesTheRecord:
    """Re-running ``--phase fund`` used to build a fresh NEGOTIATED record whatever the file held. The
    ETH runner now reads the record first as the BTC one does, and both refuse a record a fresh fund
    would overwrite, before anything is read from a chain."""

    async def test_eth_refuses_an_interrupted_deploy_and_leaves_the_record(self, eth_mod, tmp_path, monkeypatch):
        from pyrxd.gravity.swap_state import SwapRecord

        args, terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=False)
        await _seed(
            args,
            SwapRecord(
                state=SwapState.NEGOTIATED,
                terms=terms,
                pending_counter_contract="0x" + "98" * 20,
                pending_counter_deploy_tx="0x" + "97" * 32,
                pending_push_nonce=3,
            ),
        )
        before = _record_path(args).read_bytes()
        built = _wire_eth(eth_mod, monkeypatch)
        with pytest.raises(SystemExit, match="interrupted fund") as raised:
            await eth_mod.taker_phase_fund(_with_fee(args))
        msg = str(raised.value.code)
        assert "0x" + "98" * 20 in msg and "Nothing was sent" in msg
        # The next step: the deadline, that anyone can call refund() after it, and how.
        assert f"unix {terms.eth_timeout_unix_s}" in msg and "ANY account can call its refund()" in msg
        assert ("cast send 0x" + "98" * 20 + " 'refund()'") in msg
        assert _record_path(args).read_bytes() == before
        assert built == {}, "a leg was built before the refusal"

    async def test_a_TOKEN_interrupted_deploy_names_who_may_refund_it(self, eth_mod, tmp_path, monkeypatch):
        """#850 PR C: an Erc20Htlc's refund() is callable by its refundee or deployer only, so the
        refusal must not tell the operator that any account can call it (review LOW-2)."""
        import dataclasses

        from pyrxd.gravity.swap_state import SwapRecord

        args, terms, io_dir = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=False)
        terms = dataclasses.replace(terms, token_address="0x" + "70" * 20)
        env = json.loads((io_dir / "envelope.json").read_text())
        env["terms"] = terms.to_dict()
        (io_dir / "envelope.json").write_text(json.dumps(env))
        await _seed(
            args,
            SwapRecord(
                state=SwapState.NEGOTIATED,
                terms=terms,
                pending_counter_contract="0x" + "98" * 20,
                pending_counter_deploy_tx="0x" + "97" * 32,
                pending_push_nonce=3,
            ),
        )
        built = _wire_eth(eth_mod, monkeypatch)
        with pytest.raises(SystemExit, match="interrupted fund") as raised:
            await eth_mod.taker_phase_fund(_with_fee(args))
        msg = str(raised.value.code)
        assert "ANY account" not in msg
        assert "its refundee (your refund address) or the key that sent its deploy" in msg
        assert ("cast send 0x" + "98" * 20 + " 'refund()'") in msg
        assert built == {}

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_a_completed_fund_is_not_funded_again(self, name, tmp_path, monkeypatch):
        mod = _load(name)
        eth = name == "eth_swap_two_host"
        args, terms, io_dir = (_eth_scenario if eth else _btc_scenario)(mod, tmp_path, role="taker", with_funding=True)
        await _seed(args, _seeded_record(terms, io_dir, eth=eth, state=SwapState.BTC_LOCKED, pending=False))
        before = _record_path(args).read_bytes()
        built = _wire_eth(mod, monkeypatch) if eth else _wire_btc(mod, monkeypatch)
        with pytest.raises(SystemExit, match="already on chain"):
            await mod.taker_phase_fund(_with_fee(args))
        assert _record_path(args).read_bytes() == before
        assert built == {}

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_an_unreadable_record_refuses_the_fund(self, name, tmp_path, monkeypatch):
        mod = _load(name)
        args, _terms, _io = (_eth_scenario if name == "eth_swap_two_host" else _btc_scenario)(
            mod, tmp_path, role="taker", with_funding=False
        )
        _record_path(args).write_text('{"state": "negot')
        with pytest.raises(SystemExit, match="could not be read"):
            await mod.taker_phase_fund(_with_fee(args))
        assert _record_path(args).read_text() == '{"state": "negot'


def test_every_maker_phase_reads_the_takers_eth_locator_through_maker_view():
    """Structural, derived from the runner's source: in every ``maker_phase_*`` function, each
    ``EthHtlcLocator.from_dict`` call is the direct argument of ``_maker_view``. The lock-claim's
    record would not show a bypass (its verification replaces the locator before anything persists),
    so this is what pins it there."""
    tree = ast.parse((_SCRIPTS / "eth_swap_two_host.py").read_text())
    makers = [n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name.startswith("maker_phase_")]
    assert len(makers) >= 3, "the scan found too few maker phases: it is broken"
    wrapped, reads = set(), []
    for fn in makers:
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "_maker_view":
                wrapped.update(id(a) for a in node.args)
            if isinstance(node, ast.Call) and ast.unparse(node.func) == "EthHtlcLocator.from_dict":
                reads.append((fn.name, node))
    assert {name for name, _ in reads} == {"maker_phase_lock_claim", "maker_phase_refund"}, reads
    bare = [f"{name}:{node.lineno}" for name, node in reads if id(node) not in wrapped]
    assert bare == [], f"a maker phase reads the taker's locator without _maker_view: {bare}"


@pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
async def test_build_refund_does_not_read_the_files_the_runners_write(name, tmp_path, monkeypatch):
    """The maker-revealed refusal says `pyrxd swap build-refund` does not apply to a two-host
    record as it stands. That sentence is checked here: its parser refuses the envelope, the local
    file and the swap record the runner leaves."""
    from pyrxd.cli.swap_cmds import parse_recovery_file
    from pyrxd.gravity.swap_state import SwapRecord

    mod = _load(name)
    eth = name == "eth_swap_two_host"
    args, terms, io_dir = (_eth_scenario if eth else _btc_scenario)(mod, tmp_path, role="maker", with_funding=True)
    await _seed(args, SwapRecord(state=SwapState.SECRET_REVEALED, terms=terms))
    for path in (io_dir / "envelope.json", Path(args.local_out), _record_path(args)):
        os.chmod(path, 0o600)
        with pytest.raises((ValueError, ValidationError)):
            parse_recovery_file(path)
    assert "pyrxd swap build-refund" in _shared().PHASE_STATE_RULES[("maker", "refund")][SwapState.SECRET_REVEALED][1]


class TestARetryNeverRewindsTheRecordOfTheReveal:
    """A maker whose record says SECRET_REVEALED (the claim was sent, p may be public) but who lacks
    maker_claim.json is told to re-run lock-claim. That retry rebuilds BTC_LOCKED and its first
    coordinator step persists; if it then stops, the record must still say the reveal happened, or
    the maker's next --phase refund takes the asset as well. Each phase is a fresh module: a process
    restart in between."""

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    @pytest.mark.parametrize("revealed", [SwapState.SECRET_REVEALED, SwapState.COMPLETED])
    async def test_a_stopped_lock_claim_retry_keeps_the_refund_refused(self, name, revealed, tmp_path, monkeypatch):
        eth = name == "eth_swap_two_host"
        args, terms, io_dir, leg, stop_at = _phase_scenario(name, tmp_path, role="maker", phase="lock-claim")
        await _seed(args, _seeded_record(terms, io_dir, eth=eth, state=revealed, pending=False))
        assert not (io_dir / "maker_claim.json").exists()

        await _run_phase(name, args, monkeypatch, role="maker", phase="lock-claim", counter_leg=leg, stop_at=stop_at)
        assert _read_back(args).state is revealed, "the retry moved the persisted record back before the reveal"

        mod = _load(name)
        built = (_wire_eth if eth else _wire_btc)(mod, monkeypatch)
        _wire_rxd_height(mod, monkeypatch, tip=1_120, locked_at=1_000)
        if revealed is SwapState.SECRET_REVEALED:
            with pytest.raises(SystemExit, match="claimed the counter leg and revealed p"):
                await mod.maker_phase_refund(_with_fee(argparse.Namespace(**vars(args))))
        with pytest.raises(SystemExit, match="claimed the counter leg and revealed p"):
            await mod.maker_phase_abort(_with_fee(argparse.Namespace(**vars(args))))
        assert built.get("rxd") is None or built["rxd"].refund_calls == []

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_a_retry_from_before_the_reveal_still_persists_its_own_state(self, name, tmp_path, monkeypatch):
        """The honest-path pair: from BOTH_LOCKED the lock-claim retry persists BTC_LOCKED as before."""
        eth = name == "eth_swap_two_host"
        args, terms, io_dir, leg, stop_at = _phase_scenario(name, tmp_path, role="maker", phase="lock-claim")
        await _seed(args, _seeded_record(terms, io_dir, eth=eth, state=SwapState.BOTH_LOCKED, pending=False))
        await _run_phase(name, args, monkeypatch, role="maker", phase="lock-claim", counter_leg=leg, stop_at=stop_at)
        assert _read_back(args).state is SwapState.BTC_LOCKED


class TestADisagreementRefusesAndSendsNothing:
    """A binding field (terms, hashlock, the counter-leg contract, the covenant) that differs between
    the persisted record and what a phase rebuilt REFUSES: nothing is broadcast and the file is left
    as it was. The survival tests above are the honest-path pair: same fields, equal values."""

    async def test_eth_taker_abort_refuses_a_different_counter_contract(self, eth_mod, tmp_path, monkeypatch):
        from pyrxd.gravity.swap_state import SwapRecord

        args, terms, io_dir = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        other = dataclasses.replace(_exchange_locator(io_dir, eth=True), contract_address="0x" + "99" * 20)
        await _seed(args, SwapRecord(state=SwapState.BTC_LOCKED, terms=terms).with_counter_lock(other))
        before = _record_path(args).read_bytes()
        built = _wire_eth(eth_mod, monkeypatch)
        with pytest.raises(SystemExit, match="disagree on counterchain_locator") as raised:
            await eth_mod.taker_phase_abort(args)
        assert "Nothing was sent" in str(raised.value.code)
        assert built["counter"].refund_calls == []
        assert _record_path(args).read_bytes() == before

    async def test_eth_taker_abort_refuses_a_pending_contract_that_is_not_the_funded_one(
        self, eth_mod, tmp_path, monkeypatch
    ):
        from pyrxd.gravity.swap_state import SwapRecord

        args, terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        await _seed(
            args,
            SwapRecord(
                state=SwapState.NEGOTIATED,
                terms=terms,
                pending_counter_contract="0x" + "98" * 20,
                pending_counter_deploy_tx="0x" + "97" * 32,
                fund_refusal="the taker gate refused",
            ),
        )
        built = _wire_eth(eth_mod, monkeypatch)
        with pytest.raises(SystemExit, match="counter-leg contract"):
            await eth_mod.taker_phase_abort(args)
        assert built["counter"].refund_calls == []

    async def test_btc_taker_abort_refuses_a_pending_funding_that_is_not_the_funded_one(
        self, btc_mod, tmp_path, monkeypatch
    ):
        """The BTC twin of the pending-contract check: a record holding an interrupted fund's
        transaction whose txid is not the funding outpoint taker_funding.json names refuses."""
        from pyrxd.btc_wallet.payment import BtcUtxo, build_payment_tx
        from pyrxd.gravity.swap_state import SwapRecord

        args, terms, io_dir = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        payment = build_payment_tx(
            generate_keypair("bcrt"),
            BtcUtxo(txid="cd" * 32, vout=0, value=terms.btc_sats * 3),
            to_hash=b"\x11" * 32,
            to_type="p2tr",
            amount_sats=terms.btc_sats,
            fee_sats=1_000,
        )
        pending = SwapRecord(state=SwapState.NEGOTIATED, terms=terms, pending_btc_funding_tx=payment.tx_hex)
        assert pending.pending_btc_funding_txid != _exchange_locator(io_dir, eth=False).funding_outpoint.txid
        await _seed(args, pending)
        before = _record_path(args).read_bytes()
        built = _wire_btc(btc_mod, monkeypatch)
        with pytest.raises(SystemExit, match="BTC funding transaction") as raised:
            await btc_mod.taker_phase_abort(args)
        assert "Nothing was sent" in str(raised.value.code)
        assert built["counter"].refund_calls == []
        assert _record_path(args).read_bytes() == before

    async def test_btc_taker_abort_accepts_the_pending_funding_that_is_the_funded_one(
        self, btc_mod, tmp_path, monkeypatch
    ):
        """The honest-path pair: the same pending transaction, and taker_funding.json naming its
        output, merges, and the abort refunds the taker's own leg."""
        from pyrxd.btc_wallet.payment import BtcUtxo, build_payment_tx
        from pyrxd.gravity.swap_state import SwapRecord

        args, terms, io_dir = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        payment = build_payment_tx(
            generate_keypair("bcrt"),
            BtcUtxo(txid="cd" * 32, vout=0, value=terms.btc_sats * 3),
            to_hash=b"\x11" * 32,
            to_type="p2tr",
            amount_sats=terms.btc_sats,
            fee_sats=1_000,
        )
        pending = SwapRecord(state=SwapState.NEGOTIATED, terms=terms, pending_btc_funding_tx=payment.tx_hex)
        loc = _exchange_locator(io_dir, eth=False)
        funded = dataclasses.replace(loc, funding_outpoint=bt.BtcOutpoint(pending.pending_btc_funding_txid, 0))
        (io_dir / "taker_funding.json").write_text(json.dumps({"btc_locator": funded.to_dict()}))
        await _seed(args, pending)
        built = _wire_btc(btc_mod, monkeypatch)
        await btc_mod.taker_phase_abort(args)
        assert len(built["counter"].refund_calls) == 1

    async def test_btc_taker_refund_refuses_a_different_covenant_outpoint(self, btc_mod, tmp_path, monkeypatch):
        args, terms, io_dir = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        seeded = _seeded_record(terms, io_dir, eth=False, state=SwapState.BOTH_LOCKED)
        await _seed(args, dataclasses.replace(seeded, radiant_covenant_outpoint="ee" * 32 + ":3"))
        built = _wire_btc(btc_mod, monkeypatch)
        # Without the option the phase reads at the record's outpoint, so there is nothing to differ.
        args.covenant_outpoint = _FAKE_COVENANT_OUTPOINT
        with pytest.raises(SystemExit, match="disagree on radiant_covenant_outpoint"):
            await btc_mod.taker_phase_refund(_with_fee(args))
        assert built["counter"].refund_calls == [] and built["rxd"].refund_calls == []

    async def test_eth_maker_lock_claim_refuses_different_terms_under_the_same_hashlock(
        self, eth_mod, tmp_path, monkeypatch
    ):
        p = os.urandom(32)
        args, terms, io_dir = _eth_scenario(eth_mod, tmp_path, role="maker", with_funding=True, preimage=p)
        local = json.loads(Path(args.local_out).read_text())
        local["preimage_p_hex"] = p.hex()  # lock-claim checks the maker's local p against H first
        Path(args.local_out).write_text(json.dumps(local))
        seeded = _seeded_record(terms, io_dir, eth=True, state=SwapState.BOTH_LOCKED)
        changed = dataclasses.replace(terms, radiant_amount=terms.radiant_amount + 1)
        await _seed(args, dataclasses.replace(seeded, terms=changed))
        built = _wire_eth(eth_mod, monkeypatch)
        with pytest.raises(SystemExit, match="disagree on terms"):
            await eth_mod.maker_phase_lock_claim(_with_fee(args))
        assert built["counter"].refund_calls == []

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_a_record_for_a_different_swap_refuses_the_maker_abort(self, name, tmp_path, monkeypatch):
        from pyrxd.gravity.swap_state import SwapRecord

        mod = _load(name)
        scenario = _eth_scenario if name == "eth_swap_two_host" else _btc_scenario
        args, terms, _io = scenario(mod, tmp_path, role="maker", with_funding=False)
        other = dataclasses.replace(terms, hashlock=hashlib.sha256(b"another swap").digest())
        await _seed(args, SwapRecord(state=SwapState.NEGOTIATED, terms=other))
        built = _wire_eth(mod, monkeypatch) if name == "eth_swap_two_host" else _wire_btc(mod, monkeypatch)
        with pytest.raises(SystemExit, match="different swaps"):
            await mod.maker_phase_abort(_with_fee(args))
        assert "counter" not in built and "rxd" not in built, "refused after a leg was built"


class TestTheMergeHelperOnItsOwn:
    """``merge_with_persisted_record`` as ``dust_swap_resume.py`` uses it (no two-host phase around it)."""

    def _merge(self, sink_path: Path, rebuilt):
        sys.path.insert(0, str(_SCRIPTS))
        from _dust_swap_shared import merge_with_persisted_record

        from pyrxd.gravity.record_sink import JsonFileRecordSink

        return merge_with_persisted_record(
            JsonFileRecordSink(sink_path), rebuilt, source="the test's rebuild", role="none", phase="resume"
        )

    async def test_no_record_returns_the_rebuild_unchanged(self, btc_mod, tmp_path):
        from pyrxd.gravity.swap_state import SwapRecord

        _args, terms, _io = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        rebuilt = SwapRecord(state=SwapState.BTC_LOCKED, terms=terms)
        assert self._merge(tmp_path / "none.swaprec.json", rebuilt) is rebuilt

    async def test_a_btc_locator_rebuilt_from_the_chain_equals_the_persisted_one(self, btc_mod, tmp_path):
        """The resume rebuilds the locator with ``build_htlc(...).with_funding(...)``; the forward run
        persisted the one its leg returned. Equal content must merge, or every resume would refuse."""
        from pyrxd.gravity.swap_state import SwapRecord

        args, terms, io_dir = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        persisted_loc = _exchange_locator(io_dir, eth=False)
        await _seed(args, SwapRecord(state=SwapState.BTC_LOCKED, terms=terms).with_counter_lock(persisted_loc))
        fresh = bt.build_htlc(
            hashlock=terms.hashlock,
            claim_pubkey_xonly=terms.btc_claim_pubkey_xonly,
            refund_pubkey_xonly=terms.btc_refund_pubkey_xonly,
            timeout=terms.t_btc,
            network="bcrt",
        ).with_funding(bt.BtcOutpoint("ab" * 32, 0), 100_000)
        rebuilt = SwapRecord(state=SwapState.BTC_LOCKED, terms=terms).with_counter_lock(fresh)
        merged = self._merge(_record_path(args), rebuilt)
        assert merged.counterchain_locator.to_dict() == persisted_loc.to_dict()

    @pytest.mark.parametrize(
        "data",
        [
            pytest.param(b'{"state": "btc_lo', id="torn"),
            pytest.param(b"[" * 100_000 + b"]" * 100_000, id="nested-past-the-recursion-limit"),
            pytest.param(b'{"state": "\xff"}', id="not-utf8"),
        ],
    )
    async def test_an_unreadable_record_refuses(self, btc_mod, tmp_path, monkeypatch, data):
        from pyrxd.gravity.swap_state import SwapRecord

        args, terms, _io = _btc_scenario(btc_mod, tmp_path, role="taker", with_funding=True)
        torn = tmp_path / "torn.swaprec.json"
        torn.write_bytes(data)
        with pytest.raises(SystemExit, match="could not be read"):
            self._merge(torn, SwapRecord(state=SwapState.BTC_LOCKED, terms=terms))
        # And through a runner phase: the refusal, not a traceback.
        _record_path(args).write_bytes(data)
        _wire_btc(btc_mod, monkeypatch)
        with pytest.raises(SystemExit, match="could not be read"):
            await btc_mod.taker_phase_abort(args)

    def test_only_0x_hex_case_is_folded_in_the_compare(self):
        """An EIP-55 address and its lowercase form are one address; a base58 BTC address in two cases
        is two addresses, so only ``0x`` hex is folded, at any depth of the wire form."""
        sys.path.insert(0, str(_SCRIPTS))
        import _dust_swap_shared as shared

        class _Wire:
            def __init__(self, wire: dict) -> None:
                self._wire = wire

            def to_dict(self) -> dict:
                return dict(self._wire)

        def same(a: dict, b: dict) -> bool:
            return shared._comparable(_Wire(a), field="counterchain_locator") == shared._comparable(
                _Wire(b), field="counterchain_locator"
            )

        assert same({"claimant": "0xABab" + "ab" * 18}, {"claimant": "0x" + "ab" * 20})
        assert same({"nested": {"a": ["0xFF"]}}, {"nested": {"a": ["0xff"]}})
        assert not same(
            {"address": "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"}, {"address": "1boatslrhtknngkdxeeobr76b53lettpyt"}
        )
        assert not same({"claimant": "0x" + "ab" * 20}, {"claimant": "0x" + "ac" * 20})

    def test_exactly_the_informational_locator_keys_are_left_out_of_the_compare(self, eth_mod, btc_mod, tmp_path):
        """Derived from the real locators' wire keys: changing any key refuses except the ones in
        LOCATOR_INFORMATIONAL_KEYS, and that set is exactly the deploy hash."""
        from pyrxd.eth_wallet.locator import Erc20HtlcLocator

        sys.path.insert(0, str(_SCRIPTS))
        import _dust_swap_shared as shared

        assert frozenset({"deploy_tx_hash"}) == shared.LOCATOR_INFORMATIONAL_KEYS
        _a, _t, eth_io = _eth_scenario(eth_mod, tmp_path, role="maker", with_funding=True)
        _a, _t, btc_io = _btc_scenario(btc_mod, tmp_path, role="maker", with_funding=True)
        eth_loc = _exchange_locator(eth_io, eth=True)
        token_loc = Erc20HtlcLocator(**eth_loc.to_dict(), token_address="0x" + "aa" * 20)

        class _Wire:
            def __init__(self, wire: dict) -> None:
                self._wire = wire

            def to_dict(self) -> dict:
                return dict(self._wire)

        ignored: set[str] = set()
        for loc in (eth_loc, token_loc, _exchange_locator(btc_io, eth=False)):
            wire = loc.to_dict()
            for key in wire:
                changed = _Wire({**wire, key: ("changed", wire[key])})
                if shared._comparable(_Wire(wire), field="counterchain_locator") == shared._comparable(
                    changed, field="counterchain_locator"
                ):
                    ignored.add(key)
        assert ignored == {"deploy_tx_hash"}, ignored

    async def test_the_persisted_value_wins_and_the_rebuild_fills_only_gaps(self, eth_mod, tmp_path):
        """A field outside the binding set that differs keeps the PERSISTED value; one the record
        lacks takes the rebuild's. A persisted deploy hash is kept whether real or the placeholder: the
        rebuild's hash is the taker's word."""
        from pyrxd.eth_wallet.locator import UNKNOWN_DEPLOY_TX_HASH
        from pyrxd.gravity.swap_state import SwapRecord

        args, terms, io_dir = _eth_scenario(eth_mod, tmp_path, role="maker", with_funding=True)
        loc = _exchange_locator(io_dir, eth=True)
        path = _record_path(args)
        base = SwapRecord(state=SwapState.BOTH_LOCKED, terms=terms)

        await _seed(args, dataclasses.replace(base.with_counter_lock(loc), single_operator_override="persisted"))
        rebuilt = dataclasses.replace(
            base.with_counter_lock(dataclasses.replace(loc, deploy_tx_hash="0x" + "56" * 32)),
            single_operator_override="rebuilt",
            radiant_covenant_spk_hex="ab" * 25,
        )
        merged = self._merge(path, rebuilt)
        assert merged.single_operator_override == "persisted"
        assert merged.counterchain_locator.deploy_tx_hash == loc.deploy_tx_hash
        assert merged.radiant_covenant_spk_hex == "ab" * 25  # a gap, filled

        # A maker's placeholder is kept, not replaced by a hash the rebuild names (the taker's word).
        path.unlink()
        await _seed(args, base.with_counter_lock(dataclasses.replace(loc, deploy_tx_hash=UNKNOWN_DEPLOY_TX_HASH)))
        merged = self._merge(path, base.with_counter_lock(loc))
        assert merged.counterchain_locator.deploy_tx_hash == UNKNOWN_DEPLOY_TX_HASH
        assert merged.single_operator_override is None


# ---------------------------------------------------------------------------
# 7. The ETH taker's --phase refund pre-check (#850 PR R, Mythos M1)
# ---------------------------------------------------------------------------


class TestTakerEthRefundPreCheck:
    """``--phase refund`` reads the HTLC's disposition first (#850 PR 6, the shared reader): a claim
    proven at the finalized block refuses; an unproven Claimed log is printed and the phase goes on.
    It never concludes "refunded"."""

    @pytest.mark.parametrize(
        ("tx", "said"), [("0x" + "55" * 32, "verified at the finalized block"), (None, "no claim log")]
    )
    async def test_a_proven_claim_refuses_and_names_the_claim_phase(self, eth_mod, tmp_path, monkeypatch, tx, said):
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        leg = _ReadingClaimedLeg(None, [_disposition("claimed", tx=tx)])
        built = _wire_eth_claimed(eth_mod, monkeypatch, leg)
        with pytest.raises(SystemExit) as raised:
            await eth_mod.taker_phase_refund(args)
        msg = str(raised.value.code)
        assert msg.startswith("REFUSING to refund") and said in msg, msg
        assert "--phase claim" in msg and "t_rxd = 120" in msg and "Nothing was sent" in msg, msg
        if tx:
            assert tx in msg
        assert leg.refund_calls == [] and built["rxd"].refund_calls == []

    async def test_it_runs_before_the_timeout_check(self, eth_mod, tmp_path, monkeypatch):
        """A claim before the ETH timeout is when the covenant claim is most urgent; the "has NOT
        timed out" refusal must not hide it."""
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        leg = _ReadingClaimedLeg(None, [_disposition("claimed", tx="0x" + "55" * 32)])
        _wire_eth_claimed(eth_mod, monkeypatch, leg, now_ts=1_700_000_000)  # before the 1_800_000_000 timeout
        with pytest.raises(SystemExit, match="REFUSING to refund: the ETH HTLC"):
            await eth_mod.taker_phase_refund(args)

    async def test_an_unproven_claim_is_printed_and_the_refund_goes_on(self, eth_mod, tmp_path, monkeypatch, capsys):
        """Design §3.7: a claim seen from one endpoint only pages; after the timeout no claim can
        succeed, so refunding the HTLC is still right. The coordinator records it (D14)."""
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        leg = _SeenClaimDispositionLeg()
        _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
        with pytest.raises(SystemExit, match="is sent but not yet REFUNDED"):
            await eth_mod.taker_phase_refund(args)
        out = capsys.readouterr().out
        assert "WARNING: a Claimed log" in out and "0x" + "dd" * 32 in out and "--phase claim" in out, out
        assert len(leg.refund_calls) == 1 and _read_back(args).counter_claim_tx == "0x" + "dd" * 32

    async def test_HONEST_a_leg_that_reads_no_disposition_skips_it(self, eth_mod, tmp_path, monkeypatch):
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        built = _wire_eth(eth_mod, monkeypatch)
        await eth_mod.taker_phase_refund(args)
        assert len(built["counter"].refund_calls) == 1


# ---------------------------------------------------------------------------
# 8. Every runner states its role (#850 D11)
# ---------------------------------------------------------------------------


def test_every_coordinator_config_a_script_builds_names_its_role():
    """Derived from the source: every ``CoordinatorConfig(...)`` call under scripts/ passes ``role=``.
    The two-host runners pass MAKER/TAKER; the single-process runners pass SINGLE_OPERATOR_ROLE."""
    calls: list[tuple[str, int, bool]] = []
    for path in sorted(_SCRIPTS.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            name = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", None)
            if name == "CoordinatorConfig":
                calls.append((path.name, node.lineno, any(k.arg == "role" for k in node.keywords)))
    found = {f for f, _line, _has in calls}
    # Non-vacuity: the six runners this rule was written for are all found.
    assert {
        "eth_swap_two_host.py",
        "btc_swap_two_host.py",
        "eth_swap_run.py",
        "eth_swap_grief_run.py",
        "dust_swap_run.py",
        "dust_swap_resume.py",
    } <= found, found
    missing = [f"{f}:{line}" for f, line, has_role in calls if not has_role]
    assert missing == [], f"CoordinatorConfig built without an explicit role= at {missing}"


# ---------------------------------------------------------------------------
# 9. The persisted state each phase may run on (#850 PR R, review F1)
# ---------------------------------------------------------------------------


def _shared():
    sys.path.insert(0, str(_SCRIPTS))
    import _dust_swap_shared

    return _dust_swap_shared


_P_PUBLIC = (SwapState.SECRET_REVEALED, SwapState.ASSET_VULNERABLE, SwapState.COMPLETED)


class TestThePhaseStateTable:
    def test_every_runner_phase_has_a_verdict_for_every_state(self, eth_mod, btc_mod):
        """Derived from ``SwapState`` and from the runners' own dispatch tables: a new state or a new
        phase without a verdict fails here instead of being allowed by default."""
        rules = _shared().PHASE_STATE_RULES
        assert set(rules) == set(eth_mod._DISPATCH) | set(btc_mod._DISPATCH) | {("none", "resume")}
        for key, row in rules.items():
            assert set(row) == set(SwapState), f"{key}: missing {set(SwapState) - set(row)}"
            assert {verdict for verdict, _why in row.values()} <= {"allow", "refuse", "n/a"}, key
            assert all(why for _verdict, why in row.values()), key

    def test_the_refusals_are_exactly_these(self):
        """Membership pinned: a change to WHICH combinations refuse must be made here on purpose.
        Terminal states are not refused for being terminal (written at broadcast; PR 5b/9a); COMPLETED
        is refused only as a state where p is public."""
        refused = {
            (role, phase, state)
            for (role, phase), row in _shared().PHASE_STATE_RULES.items()
            for state, (verdict, _why) in row.items()
            if verdict == "refuse"
        }
        # Every state that means p is public refuses both sides' refunds and aborts (review F7: the
        # maker's refund used to allow COMPLETED and ASSET_VULNERABLE, and its abort ASSET_VULNERABLE).
        expected = {
            (role, phase, state) for role in ("taker", "maker") for phase in ("abort", "refund") for state in _P_PUBLIC
        }
        # #850 PR 7b: the taker's abandon refuses where p is public too, and where there is no
        # btc_locked / both_locked / params_mismatch record for it to end.
        abandon = {s for s in SwapState} - {SwapState.BTC_LOCKED, SwapState.BOTH_LOCKED, SwapState.PARAMS_MISMATCH}
        expected |= {("taker", "abandon", state) for state in abandon}
        assert refused == expected

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    def test_n_a_marks_exactly_the_phases_that_never_apply_the_rule(self, name):
        """Derived from each runner's source: a phase applies the rule iff its function calls
        ``_refuse_by_persisted_state`` with its own phase name. Those rows hold a real verdict for
        every state; the other rows are wholly ``n/a``. So a row cannot claim a check nobody runs,
        and a phase cannot apply a rule its row does not define."""
        mod = _load(name)
        fns = _functions_of(_SCRIPTS / f"{name}.py")
        rules = _shared().PHASE_STATE_RULES
        applied = set()
        for (role, phase), fn in mod._DISPATCH.items():
            for node in ast.walk(fns[fn.__name__]):
                if (
                    isinstance(node, ast.Call)
                    and getattr(node.func, "id", None) == "_refuse_by_persisted_state"
                    and any(k.arg == "phase" and getattr(k.value, "value", None) == phase for k in node.keywords)
                ):
                    applied.add((role, phase))
        assert applied, "the derivation found no phase applying the rule"
        for key in mod._DISPATCH:
            verdicts = {verdict for verdict, _why in rules[key].values()}
            if key in applied:
                assert "n/a" not in verdicts, key
            else:
                assert verdicts == {"n/a"}, key
        assert set(mod._DISPATCH) - applied == {("taker", "intro"), ("taker", "fund"), ("maker", "envelope")}

    def test_applying_an_n_a_row_raises(self):
        # The row raises before it reads the record's terms, so a state-only stand-in suffices.
        rec = argparse.Namespace(state=SwapState.BOTH_LOCKED, terms=None)
        with pytest.raises(ValueError, match="does not apply"):
            _shared().persisted_state_refusal("taker", "fund", rec)


class TestThePersistedStateGuardThroughTheRunners:
    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    @pytest.mark.parametrize("phase", ["abort", "refund"])
    @pytest.mark.parametrize("state", _P_PUBLIC)
    async def test_taker_recovery_refuses_once_p_is_public(self, name, phase, state, tmp_path, monkeypatch):
        """The probe that motivated it: a BTC taker --phase refund on SECRET_REVEALED or COMPLETED
        sent BOTH refunds, the maker-paying covenant refund included."""
        args, terms, io_dir, _leg, _stop = _phase_scenario(name, tmp_path, role="taker", phase=phase)
        await _seed(args, _seeded_record(terms, io_dir, eth=name == "eth_swap_two_host", state=state, pending=False))
        before = _record_path(args).read_bytes()
        mod = _load(name)
        wire = _wire_eth if name == "eth_swap_two_host" else _wire_btc
        built = wire(mod, monkeypatch)
        with pytest.raises(SystemExit) as raised:
            await mod._DISPATCH[("taker", phase)](_with_fee(args))
        msg = str(raised.value.code)
        assert f"says {state.value}" in msg and "--phase claim" in msg and "t_rxd = 120" in msg, msg
        assert "Nothing was sent" in msg, msg
        assert "counter" not in built and "rxd" not in built, "refused after a leg was built"
        assert _record_path(args).read_bytes() == before

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    @pytest.mark.parametrize("phase", ["abort", "refund"])
    async def test_before_maturity_the_claim_instruction_is_not_hidden(self, name, phase, tmp_path, monkeypatch):
        """Re-review MEDIUM: the guard used to run at the merge, AFTER the maturity and timeout checks,
        so a SECRET_REVEALED record with the covenant 5 of 120 deep got "not yet mature, retry at
        maturity" (BTC) or "Nothing is recoverable on the ETH leg yet" (ETH): the claim-before-t_rxd
        instruction only appeared once t_rxd had passed. It must come first, before any chain read."""
        eth = name == "eth_swap_two_host"
        args, terms, io_dir, _leg, _stop = _phase_scenario(name, tmp_path, role="taker", phase=phase)
        await _seed(args, _seeded_record(terms, io_dir, eth=eth, state=SwapState.SECRET_REVEALED, pending=False))
        mod = _load(name)
        if eth:
            built = _wire_eth(mod, monkeypatch, covenant_confs=5, now_ts=1_700_000_000)  # before the timeout
        else:
            built = _wire_btc(mod, monkeypatch, covenant_confs=5, btc_confs=5)  # neither CSV is mature
        with pytest.raises(SystemExit) as raised:
            await mod._DISPATCH[("taker", phase)](_with_fee(args))
        msg = str(raised.value.code)
        assert "--phase claim" in msg and "t_rxd = 120" in msg, msg
        assert "mature" not in msg and "Nothing is recoverable" not in msg, msg
        assert "counter" not in built and "rxd" not in built, "a leg was built before the refusal"

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    async def test_maker_refund_refuses_after_the_maker_revealed_p(self, name, tmp_path, monkeypatch):
        args, terms, io_dir, _leg, _stop = _phase_scenario(name, tmp_path, role="maker", phase="refund")
        seeded = _seeded_record(
            terms, io_dir, eth=name == "eth_swap_two_host", state=SwapState.SECRET_REVEALED, pending=False
        )
        await _seed(args, seeded)
        mod = _load(name)
        built = (_wire_eth if name == "eth_swap_two_host" else _wire_btc)(mod, monkeypatch)
        _wire_rxd_height(mod, monkeypatch, tip=1_120, locked_at=1_000)  # the stall window is open
        with pytest.raises(SystemExit, match="take both legs") as raised:
            await mod.maker_phase_refund(_with_fee(args))
        assert "--phase lock-claim" in str(raised.value.code)
        assert "counter" not in built and "rxd" not in built, "refused after a leg was built"

    @pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
    @pytest.mark.parametrize(
        ("role", "phase", "persisted", "lands_in"),
        [
            # A claim retry must rewind the reveal it already recorded.
            ("taker", "claim", SwapState.SECRET_REVEALED, SwapState.SECRET_REVEALED),
            ("taker", "claim", SwapState.ASSET_VULNERABLE, SwapState.SECRET_REVEALED),
            # A lock-claim retry after the maker's claim was sent (and may have been dropped). It runs
            # (its verification persists, then the run is stopped), and the record keeps the reveal:
            # the record sink never writes a state before SECRET_REVEALED over one at or after it.
            ("maker", "lock-claim", SwapState.SECRET_REVEALED, SwapState.SECRET_REVEALED),
            # The maker's refund after a covenant mismatch.
            ("maker", "refund", SwapState.PARAMS_MISMATCH, SwapState.ASSET_REFUNDED_TAKER_ACTS),
            # Re-sending a refund whose broadcast already wrote the terminal state.
            ("taker", "abort", SwapState.ABORTED, SwapState.ABORTED),
            ("maker", "refund", SwapState.ASSET_REFUNDED_TAKER_ACTS, SwapState.ASSET_REFUNDED_TAKER_ACTS),
        ],
    )
    async def test_the_legitimate_retries_still_run(
        self, name, role, phase, persisted, lands_in, tmp_path, monkeypatch
    ):
        """The honest-path pair of the refusals above."""
        eth = name == "eth_swap_two_host"
        args, terms, io_dir, leg, stop_at = _phase_scenario(name, tmp_path, role=role, phase=phase)
        await _seed(args, _seeded_record(terms, io_dir, eth=eth, state=persisted, pending=False))
        await _run_phase(name, args, monkeypatch, role=role, phase=phase, counter_leg=leg, stop_at=stop_at)
        assert _read_back(args).state is lands_in

    async def test_btc_taker_refund_from_mutual_refund_re_sends(self, btc_mod, tmp_path, monkeypatch):
        """BTC's terminal MUTUAL_REFUND is written at broadcast: a dropped refund must be re-sendable."""
        args, terms, io_dir, _leg, _stop = _phase_scenario("btc_swap_two_host", tmp_path, role="taker", phase="refund")
        await _seed(args, _seeded_record(terms, io_dir, eth=False, state=SwapState.MUTUAL_REFUND, pending=False))
        built = await _run_phase("btc_swap_two_host", args, monkeypatch, role="taker", phase="refund")
        assert len(built["counter"].refund_calls) == 1
        assert _read_back(args).state is SwapState.MUTUAL_REFUND


# ---------------------------------------------------------------------------
# 10. The second door: ETH taker --phase abort sends the same refund (#850 PR R, review F2)
# ---------------------------------------------------------------------------


class TestTakerEthAbortHasTheSameChecks:
    async def test_a_proven_claim_sends_nothing_and_names_the_claim(self, eth_mod, tmp_path, monkeypatch):
        """``taker_refund_btc`` reads first (#850 PR 5a). With the covenant outpoint pinned the record
        goes to SECRET_REVEALED; the phase exits naming --phase claim. Nothing is sent."""
        from pyrxd.gravity.swap_state import SwapRecord

        args, terms, io_dir = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        loc = _exchange_locator(io_dir, eth=True)
        await _seed(
            args,
            SwapRecord(state=SwapState.BTC_LOCKED, terms=terms)
            .with_counter_lock(loc)
            .with_radiant_lock("cc" * 32 + ":0", "51"),
        )
        leg = _ReadingClaimedLeg(None, [_disposition("claimed", tx="0x" + "55" * 32)])
        built = _wire_eth_claimed(eth_mod, monkeypatch, leg)
        with pytest.raises(SystemExit) as raised:
            await eth_mod.taker_phase_abort(args)
        msg = str(raised.value.code)
        assert "secret_revealed" in msg and "--phase claim" in msg, msg
        assert leg.refund_calls == [] and built["rxd"].refund_calls == []

    async def test_a_proven_claim_with_no_covenant_pinned_still_names_the_claim(self, eth_mod, tmp_path, monkeypatch):
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        leg = _ReadingClaimedLeg(None, [_disposition("claimed", tx="0x" + "55" * 32)])
        _wire_eth_claimed(eth_mod, monkeypatch, leg)
        with pytest.raises(SystemExit) as raised:
            await eth_mod.taker_phase_abort(args)
        msg = str(raised.value.code)
        assert "CLAIMED" in msg and "claim it with p before t_rxd" in msg, msg
        assert leg.refund_calls == []
        assert _read_back(args).counter_claim_tx == "0x" + "55" * 32


# ---------------------------------------------------------------------------
# 11. A locator filled into a pending record clears what it supersedes (#850 PR R, review F4)
# ---------------------------------------------------------------------------


async def test_a_filled_locator_clears_the_pending_handles_and_the_fund_refusal(eth_mod, tmp_path, monkeypatch):
    from pyrxd.gravity.swap_state import SwapRecord

    args, terms, io_dir = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
    loc = _exchange_locator(io_dir, eth=True)
    await _seed(
        args,
        SwapRecord(
            state=SwapState.NEGOTIATED,
            terms=terms,
            pending_counter_contract=loc.contract_address,
            pending_counter_deploy_tx=loc.deploy_tx_hash,
            pending_push_nonce=4,
            fund_refusal="the taker gate refused",
            single_operator_override=_OVERRIDE_STATEMENT,
        ),
    )
    built = _wire_eth(eth_mod, monkeypatch)
    await eth_mod.taker_phase_abort(args)
    assert len(built["counter"].refund_calls) == 1
    after = _read_back(args)
    assert after.state is SwapState.ABORTED
    assert after.counterchain_locator.to_dict() == loc.to_dict()
    assert after.pending_counter_contract is None and after.pending_counter_deploy_tx is None
    assert after.fund_refusal is None
    # Not cleared since #850 PR 3: the push nonce says which transaction moved the tokens, and it is
    # what later proves no other push can land (design §2.7). Only the pending deploy handle goes.
    assert after.pending_push_nonce == 4
    assert after.single_operator_override == _OVERRIDE_STATEMENT, "only what the locator supersedes is cleared"


# ---------------------------------------------------------------------------
# 12. dust_swap_resume.py merges THROUGH the script (#850 PR R, review F3)
# ---------------------------------------------------------------------------


def _resume_argv(keys: Path) -> list[str]:
    return [
        "--keys-out",
        str(keys),
        "--btc-htlc-funding-txid",
        "ab" * 32,
        "--rxd-ssh-host",
        "unused-host",
        "--rxd-container",
        "unused-container",
    ]


class TestDustSwapResumeMergesThroughTheScript:
    """``resume()`` runs for real up to the coordinator it builds; the transports, the legs and the
    coordinator are stand-ins. The coordinator stand-in records the record it was handed and stops."""

    def _keys(self, tmp_path: Path) -> tuple[Path, int]:
        from pyrxd.gravity.htlc_covenant import build_htlc_covenant_rxd

        p = os.urandom(32)
        h = hashlib.sha256(p).digest()
        maker_btc = coincurve.PrivateKey(os.urandom(32))
        taker_btc = generate_keypair("bcrt")
        taker_rxd, maker_rxd = PrivateKey(os.urandom(32)), PrivateKey(os.urandom(32))
        taker_pkh = bytes(Hex20(taker_rxd.public_key().hash160()))
        maker_pkh = bytes(Hex20(maker_rxd.public_key().hash160()))
        claim_xo = coincurve.PublicKeyXOnly.from_secret(maker_btc.secret).format()
        refund_xo = coincurve.PublicKeyXOnly.from_secret(bytes(taker_btc._privkey.unsafe_raw_bytes())).format()
        t_btc = bt.Timelock(20, bt.TimeUnit.BLOCKS)
        cov = build_htlc_covenant_rxd(amount=1000, taker_pkh=taker_pkh, maker_pkh=maker_pkh, hashlock=h, refund_csv=120)
        htlc = bt.build_htlc(
            hashlock=h, claim_pubkey_xonly=claim_xo, refund_pubkey_xonly=refund_xo, timeout=t_btc, network="bcrt"
        )
        keys = tmp_path / "run_keys.json"
        keys.write_text(
            json.dumps(
                {
                    "btc_network": "bcrt",
                    "rxd_network": "bcrt",
                    "hashlock_H": h.hex(),
                    "preimage_p_hex": p.hex(),
                    "maker_btc_wif_raw_hex": maker_btc.secret.hex(),
                    "taker_btc_wif": taker_btc.unsafe_wif(),
                    "taker_rxd_wif": taker_rxd.wif(),
                    "maker_rxd_wif": maker_rxd.wif(),
                    "t_btc_blocks": 20,
                    "t_rxd_blocks": 120,
                    "btc_htlc_address": htlc.address,
                    "rxd_covenant_spk": cov.funded_spk.hex(),
                    "btc_claim_payout_spk": "00" * 22,
                    "btc_refund_payout_spk": "00" * 22,
                }
            )
        )
        return keys, htlc

    def _wire(self, mod, monkeypatch, htlc, seen: list):
        class _Reader:
            def __init__(self, *a, **k):
                self._http = self

            async def read_output_amount_sats(self, txid, vout, *, min_confirmations=1):
                return 1260

            async def tx_json(self, txid):
                return {"vout": [{"scriptpubkey": htlc.scriptpubkey.hex()}]}

            async def close(self):
                return None

        class _Client:
            def __init__(self, *a, **k):
                pass

            def register_spk(self, spk):
                return None

        async def _margin(args):
            return object(), {}

        def _coordinator(**kw):
            seen.append(kw["record"])
            raise _Stop

        monkeypatch.setattr(mod, "measured_margin_from_mainnet", _margin)
        for name in ("MempoolSpaceFundingReader", "MempoolSpaceBroadcaster", "MempoolSpaceSource"):
            monkeypatch.setattr(mod, name, _Reader)
        monkeypatch.setattr(mod, "SshTrRadiantClient", _Client)
        for name in ("BitcoinTaprootLeg", "RadiantCovenantLeg", "RadiantChainIO", "DurableSeenStore"):
            monkeypatch.setattr(mod, name, lambda *a, **k: object())
        monkeypatch.setattr(mod, "CoordinatorConfig", lambda **kw: kw)
        monkeypatch.setattr(mod, "SwapCoordinator", _coordinator)

    async def _resume(self, keys: Path, htlc, monkeypatch) -> object:
        mod = _load("dust_swap_resume")
        seen: list = []
        self._wire(mod, monkeypatch, htlc, seen)
        args = mod._parse_args(_resume_argv(keys))
        with pytest.raises(_Stop):
            await mod.resume(args)
        assert len(seen) == 1
        return seen[0]

    async def test_the_persisted_fields_reach_the_coordinator(self, tmp_path, monkeypatch):
        from pyrxd.gravity.record_sink import JsonFileRecordSink, swap_record_path

        keys, htlc = self._keys(tmp_path)
        rebuilt = await self._resume(keys, htlc, monkeypatch)  # no record yet: the rebuild as before
        assert rebuilt.radiant_covenant_outpoint is None and rebuilt.state is SwapState.BTC_LOCKED
        persisted = dataclasses.replace(
            rebuilt,
            radiant_covenant_outpoint="cc" * 32 + ":0",
            radiant_covenant_spk_hex="51",
            single_operator_override=_OVERRIDE_STATEMENT,
        )
        await JsonFileRecordSink(swap_record_path(keys, rebuilt.terms.hashlock))(persisted)
        merged = await self._resume(keys, htlc, monkeypatch)
        assert merged.radiant_covenant_outpoint == "cc" * 32 + ":0"
        assert merged.single_operator_override == _OVERRIDE_STATEMENT
        assert merged.counterchain_locator.to_dict() == rebuilt.counterchain_locator.to_dict()

    async def test_the_coordinator_writes_back_to_the_record_it_merged(self, tmp_path, monkeypatch):
        """The resume drives the reveal and the claims; with no ``persist=`` none of it reached the file
        (pre-release review F3). The coordinator must get a sink, and a write through it must land in
        the record the next process reads, the same file the merge read from."""
        from pyrxd.gravity.record_sink import JsonFileRecordSink, swap_record_path

        keys, htlc = self._keys(tmp_path)
        mod = _load("dust_swap_resume")
        seen: list = []
        self._wire(mod, monkeypatch, htlc, seen)
        handed: dict = {}

        def _coordinator(**kw):
            handed.update(kw)
            raise _Stop

        monkeypatch.setattr(mod, "SwapCoordinator", _coordinator)
        with pytest.raises(_Stop):
            await mod.resume(mod._parse_args(_resume_argv(keys)))
        sink = handed.get("persist")
        assert sink is not None, "the resume coordinator persists nothing"
        await sink(handed["record"].with_state(SwapState.BOTH_LOCKED))
        written = JsonFileRecordSink(swap_record_path(keys, handed["record"].terms.hashlock)).load_record()
        assert written.state is SwapState.BOTH_LOCKED

    async def test_different_terms_refuse_before_the_coordinator(self, tmp_path, monkeypatch):
        from pyrxd.gravity.record_sink import JsonFileRecordSink, swap_record_path

        keys, htlc = self._keys(tmp_path)
        rebuilt = await self._resume(keys, htlc, monkeypatch)
        other = dataclasses.replace(rebuilt.terms, radiant_amount=rebuilt.terms.radiant_amount + 1)
        await JsonFileRecordSink(swap_record_path(keys, other.hashlock))(dataclasses.replace(rebuilt, terms=other))
        mod = _load("dust_swap_resume")
        seen: list = []
        self._wire(mod, monkeypatch, htlc, seen)
        args = mod._parse_args(_resume_argv(keys))
        with pytest.raises(SystemExit, match="disagree on terms"):
            await mod.resume(args)
        assert seen == [], "the coordinator was built on a record that disagrees with the rebuild"


@pytest.mark.parametrize("name", ["eth_swap_two_host", "btc_swap_two_host"])
async def test_a_phase_refuses_a_record_written_by_the_other_side(name, tmp_path, monkeypatch):
    """#850 PR 3: the record names the side that wrote it, and a phase run as the other side refuses
    at the top, before any chain read (``refuse_by_persisted_state``), so the phases that build no
    coordinator are covered too. The honest path is every other test here: a record that names
    the same side, or none."""
    from pyrxd.gravity.swap_state import RecordRole, SwapRecord

    mod = _load(name)
    scenario = _eth_scenario if name == "eth_swap_two_host" else _btc_scenario
    args, terms, _io = scenario(mod, tmp_path, role="taker", with_funding=True)
    await _seed(args, SwapRecord(state=SwapState.BTC_LOCKED, terms=terms, role=RecordRole.MAKER))
    built = (_wire_eth if name == "eth_swap_two_host" else _wire_btc)(mod, monkeypatch)
    with pytest.raises(SystemExit, match="written by the maker side, and this phase runs as taker"):
        await mod.taker_phase_abort(_with_fee(args))
    assert built.get("counter") is None or built["counter"].refund_calls == []


# --------------------------------------------------------------------------- #850 PR 5b: abort polls


class _DispositionCounterLeg(_FakeCounterLeg):
    """An ETH counter leg that reads its disposition (the shipped ``EthLeg`` does): unsettled and
    past the timeout until ``refunded`` is set, then REFUNDED at the finalized block by our refund.
    Its refund records through ``on_signed`` and then reads as settled at the tip, as a mined one is."""

    _TX = "0x" + "ab" * 32

    def __init__(self) -> None:
        super().__init__()
        self.refunded_after_reads: int | None = None
        self.reads = 0
        self.settled = False

    async def refund(self, locator, timeout=None, *, on_signed=None, replace=None) -> str:
        if on_signed is not None:
            await on_signed(self._TX, 5)
        self.refund_calls.append(locator)
        self.settled = True
        return self._TX

    async def is_settled(self, locator) -> bool:
        return self.settled

    async def refund_progress(self, tx_hash, nonce):
        from pyrxd.eth_wallet.htlc_leg import RefundProgress

        return RefundProgress("mined")

    async def counter_disposition(self, locator, **_kw):
        from pyrxd.eth_wallet.disposition import CounterDisposition, DispositionEvidence, DispositionKind

        self.reads += 1
        if self.refunded_after_reads is not None and self.reads > self.refunded_after_reads:
            evidence = DispositionEvidence(
                kind=DispositionKind.REFUNDED,
                block_number=90,
                block_hash="0x" + "b1" * 32,
                tx_hash=self._TX,
                sources=("a.test", "b.test"),
                single_source=False,
            )
            return CounterDisposition(DispositionKind.REFUNDED, "a refund verifies", 90, evidence)
        if self.settled:
            return CounterDisposition(DispositionKind.SETTLED_UNFINAL, "settled at the tip", 90)
        return CounterDisposition(DispositionKind.TIP_EXPIRED, "past the timeout", 60)


class _SeenClaimDispositionLeg(_DispositionCounterLeg):
    """As ``_DispositionCounterLeg``, with an unverified Claimed log that opens H on every read."""

    async def counter_disposition(self, locator, **kw):
        d = await super().counter_disposition(locator, **kw)
        return dataclasses.replace(d, claims_seen=_disposition("open", seen=(("0x" + "dd" * 32, False),)).claims_seen)


class TestTakerEthAbortPollsToTerminal:
    """#850 PR 5b (design §4.4): the record no longer goes ABORTED on our broadcast, so the abort
    phase follows the refund until the chain shows it refunded at the finalized block."""

    async def test_the_abort_polls_until_the_refund_is_final(self, eth_mod, tmp_path, monkeypatch, capsys):
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        args.abort_poll_timeout_s = 60.0
        leg = _DispositionCounterLeg()
        leg.refunded_after_reads = 2  # final on the third read
        _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
        await eth_mod.taker_phase_abort(args)
        rec = _read_back(args)
        assert rec.state is SwapState.ABORTED and rec.counter_refund_tx_hash == leg._TX
        assert len(leg.refund_calls) == 1 and leg.reads == 3
        assert "REFUNDED at the finalized block" in capsys.readouterr().out

    async def test_a_run_that_times_out_leaves_the_record_and_a_rerun_follows_it(self, eth_mod, tmp_path, monkeypatch):
        """The second run must not stop at the pre-check: after OUR refund mined, the contract reads
        settled at one endpoint's tip, and the pre-check refuses exactly that. Plant "always run the
        pre-check" and the second run exits REFUSING to refund."""
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        leg = _DispositionCounterLeg()
        _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
        with pytest.raises(SystemExit, match="is sent but not yet REFUNDED"):
            await eth_mod.taker_phase_abort(args)  # one pass: sent, recorded, not final
        assert _read_back(args).state is SwapState.BTC_LOCKED
        assert _read_back(args).counter_refund_tx_hash == leg._TX
        leg.refunded_after_reads = leg.reads  # final from the next read on
        _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
        await eth_mod.taker_phase_abort(args)
        assert _read_back(args).state is SwapState.ABORTED
        assert len(leg.refund_calls) == 1  # followed, never sent twice

    async def test_HONEST_a_first_run_sends_nothing_to_a_contract_settled_before_we_sent(
        self, eth_mod, tmp_path, monkeypatch
    ):
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        leg = _DispositionCounterLeg()
        leg.settled = True  # settled by someone else before any refund of ours was recorded
        _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
        with pytest.raises(SystemExit, match="settled at the chain tip but not yet final, and nothing was sent"):
            await eth_mod.taker_phase_abort(args)
        assert leg.refund_calls == []


class _RevertedRefundLeg(_DispositionCounterLeg):
    """Our refund mined and reverted; a refund now would not revert (the payout works again)."""

    def __init__(self, reason=None) -> None:
        super().__init__()
        self.reason = reason

    async def refund(self, locator, timeout=None, *, on_signed=None, replace=None) -> str:
        if on_signed is not None:
            await on_signed("0x" + f"{len(self.refund_calls) + 1:064x}", 5 + len(self.refund_calls))
        self.refund_calls.append(locator)
        return "0x" + "ab" * 32

    async def refund_progress(self, tx_hash, nonce):
        from pyrxd.eth_wallet.htlc_leg import RefundProgress

        return RefundProgress("reverted", gas_limit=150_000)

    async def refund_revert_reason(self, locator):
        return self.reason


class TestTakerEthAbortStopsOnARevertedRefund:
    async def test_it_stops_and_names_the_flag_then_the_flag_sends_one_more(self, eth_mod, tmp_path, monkeypatch):
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        args.abort_poll_timeout_s = 60.0
        leg = _RevertedRefundLeg()
        _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
        with pytest.raises(SystemExit, match="--resend-reverted-refund"):
            await eth_mod.taker_phase_abort(args)  # sent once; the next pass finds it reverted
        assert len(leg.refund_calls) == 1
        args.resend_reverted_refund = True
        _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
        with pytest.raises(SystemExit, match="--resend-reverted-refund"):
            await eth_mod.taker_phase_abort(args)
        # ONE more, although every pass finds the new refund reverted too: the flag is one-shot.
        assert len(leg.refund_calls) == 2

    async def test_the_flag_does_not_resend_while_the_payout_reverts(self, eth_mod, tmp_path, monkeypatch):
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        args.resend_reverted_refund = True
        args.abort_poll_timeout_s = 60.0
        leg = _RevertedRefundLeg(reason="TransferFailed")
        _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
        with pytest.raises(SystemExit, match="TransferFailed"):
            await eth_mod.taker_phase_abort(args)
        assert len(leg.refund_calls) == 1


class _FlakyReadLeg(_DispositionCounterLeg):
    """Our refund is recorded; the next disposition read fails once (an outage), then reads final."""

    def __init__(self) -> None:
        super().__init__()
        self.fail_next = False

    async def counter_disposition(self, locator, **kw):
        if self.fail_next:
            self.fail_next = False
            raise NetworkError("endpoint down")
        return await super().counter_disposition(locator, **kw)


class TestTakerEthAbortRetriesAFailedReadWhileFollowing:
    async def test_a_failed_read_while_following_is_retried_not_explained(self, eth_mod, tmp_path, monkeypatch):
        """A NetworkError after our refund is recorded must not go to the #851 explanation: with our
        own refund mined it reads "settled, no verified claim" and exits as if something were wrong."""
        args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        args.abort_poll_timeout_s = 60.0
        leg = _FlakyReadLeg()
        _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
        real = leg.refund

        async def refund_then_flake(*a, **k):
            out = await real(*a, **k)
            leg.fail_next = True
            leg.refunded_after_reads = leg.reads  # final from the read after the failure
            return out

        leg.refund = refund_then_flake
        await eth_mod.taker_phase_abort(args)
        assert _read_back(args).state is SwapState.ABORTED and len(leg.refund_calls) == 1


class _FlakyRevertedLeg(_RevertedRefundLeg):
    def __init__(self) -> None:
        super().__init__()
        self.fail_reads = 0

    async def counter_disposition(self, locator, **kw):
        if self.fail_reads:
            self.fail_reads -= 1
            raise NetworkError("endpoint down")
        return await super().counter_disposition(locator, **kw)


async def test_the_resend_flag_survives_a_pass_whose_read_failed(eth_mod, tmp_path, monkeypatch):
    """Review of 5b (LOW): the one-shot flag was spent by a pass that decided nothing."""
    args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
    args.abort_poll_timeout_s = 60.0
    leg = _FlakyRevertedLeg()
    _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
    with pytest.raises(SystemExit, match="--resend-reverted-refund"):
        await eth_mod.taker_phase_abort(args)
    args.resend_reverted_refund = True
    leg.fail_reads = 1  # the first pass of the operator's retry reads nothing
    _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
    with pytest.raises(SystemExit, match="--resend-reverted-refund"):
        await eth_mod.taker_phase_abort(args)
    assert len(leg.refund_calls) == 2  # the flag still sent its one refund


async def test_the_resend_flag_is_spent_once_a_refund_was_signed_even_if_its_broadcast_errored(
    eth_mod, tmp_path, monkeypatch
):
    """Review round 2 of 5b (LOW): a broadcast that timed out may still have delivered the refund the
    flag paid for, so a signed refund spends the flag; keeping it sent a second one in the same run."""
    args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
    args.abort_poll_timeout_s = 60.0
    leg = _RevertedRefundLeg()
    _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
    with pytest.raises(SystemExit, match="--resend-reverted-refund"):
        await eth_mod.taker_phase_abort(args)
    real = leg.refund

    async def delivered_then_timed_out(*a, **k):
        await real(*a, **k)
        raise NetworkError("eth_sendRawTransaction failed: ReadTimeout")

    leg.refund = delivered_then_timed_out
    args.resend_reverted_refund = True
    _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
    with pytest.raises(SystemExit, match="--resend-reverted-refund"):
        await eth_mod.taker_phase_abort(args)
    assert len(leg.refund_calls) == 2  # the first send, and exactly ONE for the flag


async def test_a_single_source_answer_stops_the_abort_with_its_cause(eth_mod, tmp_path, monkeypatch):
    """Review round 2 of 5b (LOW): it was retried as an outage for the whole poll timeout, then a raw
    traceback. Configuration, not an outage: one SystemExit naming it, and --phase claim if CLAIMED."""
    from pyrxd.gravity.swap_coordinator import SwapCoordinator

    args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
    args.abort_poll_timeout_s = 60.0
    leg = _DispositionCounterLeg()
    leg.refunded_after_reads = 1
    real = leg.counter_disposition

    async def one_endpoint(locator, **kw):
        d = await real(locator, **kw)
        return dataclasses.replace(d, single_source=True)

    leg.counter_disposition = one_endpoint
    monkeypatch.setattr(SwapCoordinator, "_single_source_may_decide", staticmethod(lambda _cid: False))
    _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
    with pytest.raises(SystemExit, match="REFUNDED at the finalized block, but from ONE endpoint"):
        await eth_mod.taker_phase_abort(args)
    assert leg.reads == 2 and len(leg.refund_calls) == 1


# --------------------------------------------------------------------------- Mythos review of #894


class _OtherTxLeg(_DispositionCounterLeg):
    """Our refund is recorded; what holds its nonce is none of ours."""

    async def refund(self, *a, **k):
        out = await super().refund(*a, **k)
        self.settled = False  # ours waits behind the gap: nothing settled the contract
        return out

    async def refund_progress(self, tx_hash, nonce, **_k):
        from pyrxd.eth_wallet.htlc_leg import RefundProgress

        return RefundProgress("nonce_gap")


async def test_a_refusal_the_flag_cannot_fix_does_not_point_at_the_flag(eth_mod, tmp_path, monkeypatch):
    """F4: every operator refusal said "run again with --resend-reverted-refund", which does nothing
    when another transaction of the key is in the way."""
    args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
    args.abort_poll_timeout_s = 60.0
    leg = _OtherTxLeg()
    _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
    with pytest.raises(SystemExit) as info:
        await eth_mod.taker_phase_abort(args)
    assert "does not apply here" in str(info.value) and len(leg.refund_calls) == 1


async def test_a_validation_error_while_following_exits_with_the_record_kept(eth_mod, tmp_path, monkeypatch):
    """F4: AlreadySettled (our refund mined between two reads), say, escaped as a traceback."""
    args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
    args.abort_poll_timeout_s = 60.0
    leg = _RevertedRefundLeg()
    _wire_eth(eth_mod, monkeypatch, counter_leg=leg)

    async def settled_meanwhile(_locator):
        raise ValidationError("tx would revert (eth_estimateGas): AlreadySettled")

    leg.refund_revert_reason = settled_meanwhile
    with pytest.raises(SystemExit, match="the record stays btc_locked: ValidationError"):
        await eth_mod.taker_phase_abort(args)
    assert _read_back(args).counter_refund_tx_hash is not None


async def test_phase_refund_follows_a_refund_abort_recorded(eth_mod, tmp_path, monkeypatch):
    """Mythos N1 on #894: --phase refund sent a SECOND counter refund, so 5b made it refuse. Since
    #850 PR 6 mutual_refund follows the recorded refund like taker_refund_btc, so the phase follows it
    to MUTUAL_REFUND and sends nothing more."""
    args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
    leg = _DispositionCounterLeg()
    _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
    with pytest.raises(SystemExit, match="is sent but not yet REFUNDED"):
        await eth_mod.taker_phase_abort(args)
    calls = len(leg.refund_calls)
    _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
    with pytest.raises(SystemExit, match="the record stays both_locked: our ETH refund"):
        await eth_mod.taker_phase_refund(args)
    assert len(leg.refund_calls) == calls
    leg.refunded_after_reads = leg.reads
    _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
    await eth_mod.taker_phase_refund(args)
    assert len(leg.refund_calls) == calls and _read_back(args).state is SwapState.MUTUAL_REFUND


async def test_phase_refund_polls_until_the_refund_is_final(eth_mod, tmp_path, monkeypatch, capsys):
    args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
    args.abort_poll_timeout_s = 60.0
    leg = _DispositionCounterLeg()
    leg.refunded_after_reads = 3  # the phase's first read, then two coordinator reads
    built = _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
    await eth_mod.taker_phase_refund(args)
    rec = _read_back(args)
    assert rec.state is SwapState.MUTUAL_REFUND and rec.counter_refund_tx_hash == leg._TX
    assert len(leg.refund_calls) == 1 and built["rxd"].refund_calls == []
    assert "covenant is the maker's to refund" in capsys.readouterr().out


async def test_phase_refund_names_itself_after_a_reverted_refund(eth_mod, tmp_path, monkeypatch):
    args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
    args.abort_poll_timeout_s = 60.0
    leg = _RevertedRefundLeg()
    _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
    with pytest.raises(SystemExit) as raised:
        await eth_mod.taker_phase_refund(args)
    msg = str(raised.value.code)
    assert "mutual_refund(resend_reverted_refund=True)" in msg and "run --phase refund again" in msg, msg
    args.resend_reverted_refund = True
    _wire_eth(eth_mod, monkeypatch, counter_leg=leg)
    with pytest.raises(SystemExit, match="--resend-reverted-refund"):
        await eth_mod.taker_phase_refund(args)
    assert len(leg.refund_calls) == 2


async def test_a_leg_that_reads_no_disposition_is_sent_once_however_long_the_phase_polls(
    eth_mod, tmp_path, monkeypatch
):
    """A pre-0.27 leg has no recorded refund to follow: another pass would send another refund."""
    args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
    args.abort_poll_timeout_s = 60.0
    built = _wire_eth(eth_mod, monkeypatch)
    await eth_mod.taker_phase_refund(args)
    assert len(built["counter"].refund_calls) == 1


async def test_HONEST_phase_refund_still_runs_with_no_recorded_refund(eth_mod, tmp_path, monkeypatch):
    args, _terms, _io = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
    built = _wire_eth(eth_mod, monkeypatch)
    await eth_mod.taker_phase_refund(args)
    assert len(built["counter"].refund_calls) == 1


# ---------------------------------------------------------------------------
# 13. The grief run follows mutual_refund to the end (#850 PR 6)
# ---------------------------------------------------------------------------


class _ScriptedMutualRefund:
    """A coordinator whose ``mutual_refund`` returns the scripted states (or raises), in order."""

    def __init__(self, steps) -> None:
        from pyrxd.gravity.swap_state import SwapRecord

        self.steps = list(steps)
        self.calls = 0
        self.record = SwapRecord.__new__(SwapRecord)
        object.__setattr__(self.record, "counter_refund_tx_hash", "0x" + "ab" * 32)

    async def mutual_refund(self):
        step = self.steps[min(self.calls, len(self.steps) - 1)]
        self.calls += 1
        if isinstance(step, Exception):
            raise step
        rec = type("Rec", (), {})()
        rec.state = step
        rec.counter_refund_tx_hash = self.record.counter_refund_tx_hash
        rec.counter_claim_tx = None
        rec.counter_disposition = None
        return rec


async def test_the_grief_run_calls_mutual_refund_until_the_record_is_terminal():
    mod = _load("eth_swap_grief_run")
    coord = _ScriptedMutualRefund(
        [SwapState.BOTH_LOCKED, NetworkError("a read failed"), SwapState.BOTH_LOCKED, SwapState.MUTUAL_REFUND]
    )
    rec = await mod._mutual_refund_to_terminal(coord, timeout_s=60.0, interval_s=0.0)
    assert rec.state is SwapState.MUTUAL_REFUND
    assert coord.calls == 4


async def test_the_grief_run_stops_at_its_deadline_and_leaves_the_record_as_it_is():
    """HONEST bound: a refund that never finalizes is not followed for ever."""
    mod = _load("eth_swap_grief_run")
    coord = _ScriptedMutualRefund([SwapState.BOTH_LOCKED])
    rec = await mod._mutual_refund_to_terminal(coord, timeout_s=0.0, interval_s=0.0)
    assert rec.state is SwapState.BOTH_LOCKED
    assert coord.calls == 1


async def test_the_grief_run_does_not_retry_a_refusal_that_needs_the_operator():
    """An UNKNOWN disposition is a NetworkError too, but retrying it for an hour changes nothing."""
    from pyrxd.security.errors import CounterLegDispositionUnknown

    mod = _load("eth_swap_grief_run")
    coord = _ScriptedMutualRefund([CounterLegDispositionUnknown("unknown", reason="r"), SwapState.MUTUAL_REFUND])
    with pytest.raises(CounterLegDispositionUnknown):
        await mod._mutual_refund_to_terminal(coord, timeout_s=60.0, interval_s=0.0)
    assert coord.calls == 1


# ---------------------------------------------------------------------------
# --phase abandon (#850 PR 7b): the runner drives abandon_counter_leg and broadcasts nothing
# ---------------------------------------------------------------------------


class _PayoutRevertsLeg(_FakeCounterLeg):
    """An ETH counter leg past its timeout at the finalized block whose refund would revert
    ``revert`` (``SendFailed``: the refundee cannot take ETH). ``None`` = a refund would succeed."""

    def __init__(self, revert: str | None = "SendFailed") -> None:
        super().__init__()
        self.revert = revert

    async def counter_disposition(self, locator, **_kw):
        from pyrxd.eth_wallet.disposition import CounterDisposition, DispositionKind

        return CounterDisposition(
            DispositionKind.F_EXPIRED,
            "unsettled and past the timeout at the finalized block",
            90,
            finalized_hash="0x" + "c1" * 32,
            sources=("a.test", "b.test"),
        )

    async def refund_revert_reason(self, locator):
        return self.revert


class _ClosedEmptyLeg(_PayoutRevertsLeg):
    """Reads EXPIRED_EMPTY_CLOSED: its own edge from BTC_LOCKED, an abandon from BOTH_LOCKED (§3.6)."""

    async def counter_disposition(self, locator, **_kw):
        from pyrxd.eth_wallet.disposition import DispositionKind

        d = await super().counter_disposition(locator)
        return dataclasses.replace(d, kind=DispositionKind.EXPIRED_EMPTY_CLOSED, reason="expired, empty, closed")


def _abandon_args(args, io_dir: Path, **over):
    loc = _exchange_locator(io_dir, eth=True)
    base = {
        "phase": "abandon",
        "confirm_contract": loc.contract_address.upper().replace("0X", "0x"),
        "abandon_case": "payout_reverts",
        "abandon_note": "the refundee is a contract that rejects ETH",
    }
    return argparse.Namespace(**{**vars(args), **base, **over})


class TestTheAbandonPhase:
    async def _seeded(self, eth_mod, tmp_path, state=SwapState.BTC_LOCKED):
        from pyrxd.gravity.swap_state import SwapRecord

        args, terms, io_dir = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        loc = _exchange_locator(io_dir, eth=True)
        await _seed(args, SwapRecord(state=SwapState.NEGOTIATED, terms=terms).with_counter_lock(loc).with_state(state))
        return args, io_dir

    @pytest.mark.parametrize("state", [SwapState.BTC_LOCKED, SwapState.BOTH_LOCKED])
    async def test_a_payout_that_reverts_ends_the_record_and_sends_nothing(self, eth_mod, tmp_path, monkeypatch, state):
        from pyrxd.gravity.swap_state import AbandonCase, AbortReason

        args, io_dir = await self._seeded(eth_mod, tmp_path, state)
        built = _wire_eth(eth_mod, monkeypatch, counter_leg=_PayoutRevertsLeg())
        await eth_mod.taker_phase_abandon(_abandon_args(args, io_dir))
        rec = _read_back(args)
        assert rec.state is SwapState.ABORTED and rec.abort_reason is AbortReason.OPERATOR_ABANDONED
        assert rec.abandon_case is AbandonCase.PAYOUT_REVERTS
        note = Path(str(_record_path(args)) + ".abort-note").read_bytes()
        assert rec.abort_note_sha256 == hashlib.sha256(note).hexdigest()
        assert json.loads(note)["note"] == "the refundee is a contract that rejects ETH"
        assert built["counter"].refund_calls == [] and built["rpc"].closed
        assert built["rxd"].refund_calls == []

    async def test_the_persisted_state_is_the_one_the_coordinator_judges(self, eth_mod, tmp_path, monkeypatch):
        """Review of #850 PR 7b: the runner rebuilt every record as BTC_LOCKED, so a BOTH_LOCKED
        record was judged by BTC_LOCKED's rules. A closed empty contract is an abandon from
        BOTH_LOCKED and its own edge (taker_refund_btc) from BTC_LOCKED."""
        from pyrxd.gravity.swap_state import AbandonCase

        args, io_dir = await self._seeded(eth_mod, tmp_path, SwapState.BOTH_LOCKED)
        _wire_eth(eth_mod, monkeypatch, counter_leg=_ClosedEmptyLeg())
        await eth_mod.taker_phase_abandon(_abandon_args(args, io_dir, abandon_case="expired_empty"))
        rec = _read_back(args)
        assert rec.state is SwapState.ABORTED and rec.abandon_case is AbandonCase.EXPIRED_EMPTY

        (tmp_path / "b").mkdir()
        args2, io_dir2 = await self._seeded(eth_mod, tmp_path / "b", SwapState.BTC_LOCKED)
        _wire_eth(eth_mod, monkeypatch, counter_leg=_ClosedEmptyLeg())
        with pytest.raises(SystemExit, match="NEXT: taker_refund_btc"):
            await eth_mod.taker_phase_abandon(_abandon_args(args2, io_dir2, abandon_case="expired_empty"))
        assert _read_back(args2).state is SwapState.BTC_LOCKED

    async def test_a_case_the_chain_does_not_show_is_refused_with_the_next_step(self, eth_mod, tmp_path, monkeypatch):
        """A refund that would succeed has its own end: the phase says which, and records nothing."""
        args, io_dir = await self._seeded(eth_mod, tmp_path)
        before = _record_path(args).read_bytes()
        built = _wire_eth(eth_mod, monkeypatch, counter_leg=_PayoutRevertsLeg(revert=None))
        with pytest.raises(SystemExit, match=r"REFUSED: .*\n  NEXT: taker_refund_btc"):
            await eth_mod.taker_phase_abandon(_abandon_args(args, io_dir))
        assert _record_path(args).read_bytes() == before
        assert not Path(str(_record_path(args)) + ".abort-note").exists()
        assert built["counter"].refund_calls == [] and built["rpc"].closed

    async def test_another_contract_is_refused(self, eth_mod, tmp_path, monkeypatch):
        args, io_dir = await self._seeded(eth_mod, tmp_path)
        before = _record_path(args).read_bytes()
        _wire_eth(eth_mod, monkeypatch, counter_leg=_PayoutRevertsLeg())
        with pytest.raises(SystemExit, match="REFUSED"):
            await eth_mod.taker_phase_abandon(_abandon_args(args, io_dir, confirm_contract="0x" + "99" * 20))
        assert _record_path(args).read_bytes() == before

    @pytest.mark.parametrize("missing", ["confirm_contract", "abandon_case", "abandon_note"])
    async def test_each_operator_argument_is_required(self, eth_mod, tmp_path, monkeypatch, missing):
        args, io_dir = await self._seeded(eth_mod, tmp_path)
        before = _record_path(args).read_bytes()
        built = _wire_eth(eth_mod, monkeypatch, counter_leg=_PayoutRevertsLeg())
        with pytest.raises(SystemExit, match="--phase abandon needs --confirm-contract"):
            await eth_mod.taker_phase_abandon(_abandon_args(args, io_dir, **{missing: ""}))
        assert _record_path(args).read_bytes() == before and built == {}

    async def test_a_host_with_no_record_has_nothing_to_abandon(self, eth_mod, tmp_path, monkeypatch):
        args, _terms, io_dir = _eth_scenario(eth_mod, tmp_path, role="taker", with_funding=True)
        built = _wire_eth(eth_mod, monkeypatch, counter_leg=_PayoutRevertsLeg())
        with pytest.raises(SystemExit, match="no swap record"):
            await eth_mod.taker_phase_abandon(_abandon_args(args, io_dir))
        assert not _record_path(args).exists() and built == {}

    async def test_a_record_past_the_reveal_is_refused_before_any_read(self, eth_mod, tmp_path, monkeypatch):
        """p is public at SECRET_REVEALED: the persisted-state gate refuses before any leg is built."""
        args, io_dir = await self._seeded(eth_mod, tmp_path, SwapState.BOTH_LOCKED)
        from pyrxd.gravity.swap_state import SwapRecord

        rec = _read_back(args)
        await _seed(args, SwapRecord.from_dict({**rec.to_dict(), "state": SwapState.SECRET_REVEALED.value}))
        before = _record_path(args).read_bytes()
        built = _wire_eth(eth_mod, monkeypatch, counter_leg=_PayoutRevertsLeg())
        with pytest.raises(SystemExit):
            await eth_mod.taker_phase_abandon(_abandon_args(args, io_dir))
        assert _record_path(args).read_bytes() == before and built == {}
