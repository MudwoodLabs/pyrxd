"""``pyrxd-watchtower --arm-claim`` on a real Radiant node, through the installed console script.

``tests/test_watchtower_arm_claim.py`` proves the arming logic with fake network clients. Here the
Radiant side is real: a ``radiant-core`` regtest node at mainnet's relay floor, two RXinDexer
ElectrumX servers in front of it, a covenant and a fee wallet funded on chain, a claim context
written by ``pyrxd-claim-context``'s ``main``, and the ``pyrxd-watchtower`` script run as a
subprocess with ``--rxd-network regtest``. No pyrxd function is patched in the tower.

The Bitcoin side is fake: a local HTTP server answering the Esplora routes, serving a claim
transaction built and signed by the BTC HTLC leg. No Bitcoin node is involved.

**The two Radiant operators are not independent.** Sources are counted by operator, and every
loopback spelling is one source, so the two servers are addressed by the two containers' own IP
addresses, which count as two. Both ElectrumX front ONE node: these runs exercise the two-source
code path and say nothing about one operator checking another. The two Esplora addresses are one
fake server listening twice, for the same reason.

The cases:

1. Armed: one claim is broadcast and mined, pays the taker the whole amount and spends one of the
   fee inputs, over several ticks before and after mining.
2. The same setup without the claim flags: nothing is broadcast and the claim is paged.
3. The first operator's server answers a broadcast with the right txid and drops the transaction:
   the claim is in the node's mempool after that one tick (``--once``).
4. The transaction that makes the named fee output does not exist at startup: the tower runs and
   pages, then claims after that transaction is broadcast, in the same process.
5. The claim is mined below the covenant's refund height; at that height the maker's refund is
   refused by the node, while the same refund of an unclaimed covenant is accepted.

OPERATOR-RUN, not in ``task test-regtest`` or ``.github/workflows/integration.yml``: it needs the
``rxindexer-electrumx:regtest`` image, which no workflow builds and ``pyrxd regtest setup`` does not
provide, on top of the radiant-core image. ``RADIANT_ELECTRUMX_IMAGE`` names another image of the
same server. Opt-in with ``RADIANT_REGTEST=1``; skips when docker or either image is absent. It
needs a host that can reach container IPs (Linux bridge networking). Its own docker network and
container names, no published ports; REGTEST ONLY; every key is generated here.

Run::

    RADIANT_REGTEST=1 pytest -o "addopts=" -m integration -s tests/test_watchtower_arm_claim_regtest_e2e.py
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp import web
from test_htlc_regtest_e2e import _IMAGE, _pay_to_spk, _RegtestNode

from pyrxd.btc_wallet import taproot as t
from pyrxd.btc_wallet.htlc_leg import BitcoinTaprootLeg
from pyrxd.btc_wallet.keys import generate_keypair
from pyrxd.btc_wallet.payment import BtcUtxo
from pyrxd.btc_wallet.taproot import btc_txid_from_raw
from pyrxd.gravity.htlc_covenant import HtlcCovenant, build_htlc_covenant_rxd
from pyrxd.gravity.htlc_spend import FeeInput, build_htlc_refund_tx
from pyrxd.gravity.swap_state import NegotiatedTerms, RecordRole, SwapRecord, SwapState
from pyrxd.gravity.watch import claim_context
from pyrxd.hash import hash256
from pyrxd.keys import PrivateKey
from pyrxd.network.electrumx import ElectrumXClient
from pyrxd.security.types import Hex20
from pyrxd.transaction.transaction import Transaction
from tests._xdist_names import per_worker

from test_watch_claim_executor import _FakeFundingReader, _RecordingBroadcaster, _xonly  # isort: skip

pytestmark = pytest.mark.integration

_NETWORK = per_worker("pyrxd-armclaim-net")
_CONTAINER = per_worker("pyrxd-armclaim-node")
_ELECTRUMX_A = per_worker("pyrxd-armclaim-electrumx-a")
_ELECTRUMX_B = per_worker("pyrxd-armclaim-electrumx-b")
_ELECTRUMX_IMAGE = os.environ.get("RADIANT_ELECTRUMX_IMAGE", "rxindexer-electrumx:regtest")
#: The RPC port radiantd listens on in regtest (no ``-rpcport`` is passed).
_RPC_PORT = 17443
_WS_PORT = 50011  # inside the container only; nothing is published
_AMOUNT = 1_000_000
#: A claim pays its whole fee input to the miner; this clears it at the mainnet floor.
_FEE = 10_000_000
_REFUND_CSV = 144
_ESPLORA_TIP = 1_000
_WAIT_S = 120.0


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120)


def _must(done: subprocess.CompletedProcess[str]) -> str:
    if done.returncode != 0:
        raise RuntimeError(f"docker failed: {done.stderr.strip()}")
    return done.stdout.strip()


def _until(what: str, check: Callable[[], Any], timeout: float = _WAIT_S, detail: Callable[[], str] = str) -> Any:
    """The first truthy ``check()``; fails with ``detail()`` after ``timeout`` seconds."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = check()
        if got:
            return got
        time.sleep(0.3)
    raise AssertionError(f"timed out after {timeout:g}s waiting for {what}\n{detail()}")


def _run_apart(coro: Any) -> Any:
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


async def _tip(url: str) -> int:
    client = ElectrumXClient([url], allow_insecure=True)
    try:
        return int(await client.get_tip_height())
    finally:
        await client.close()


class _Stack:
    """The node, and two ElectrumX servers in front of it on a docker network of their own."""

    def __init__(self) -> None:
        # ElectrumX reaches the node by container name, which the node refuses unless it is allowed.
        self.node = _RegtestNode(container=_CONTAINER, extra_args=(f"-rpcallowhost={_CONTAINER}",))
        self.urls: list[str] = []
        self.gateway = ""

    def start(self) -> None:
        self.stop()
        _must(_docker("network", "create", _NETWORK))
        self.gateway = _must(_docker("network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", _NETWORK))
        self.node.start()
        _must(_docker("network", "connect", _NETWORK, _CONTAINER))
        daemon = f"DAEMON_URL=http://{self.node.user}:{self.node.password}@{_CONTAINER}:{_RPC_PORT}/"
        settings = [
            "-e", "NET=regtest", "-e", "COIN=Radiant", "-e", "DB_ENGINE=rocksdb",
            "-e", "DB_DIRECTORY=/data", "-e", "SSL_CERTFILE=/data/s.crt", "-e", "SSL_KEYFILE=/data/s.key",
            "-e", daemon, "-e", f"SERVICES=tcp://0.0.0.0:50010,ws://0.0.0.0:{_WS_PORT}",
            "-e", "REST_API_ENABLED=0", "-e", "CACHE_MB=200",
        ]  # fmt: skip
        run = ["--network", _NETWORK, "--tmpfs", "/data:exec,mode=1777", *settings, _ELECTRUMX_IMAGE]
        _must(_docker("run", "-d", "--name", _ELECTRUMX_A, *run))
        _must(_docker("run", "-d", "--name", _ELECTRUMX_B, *run))
        template = f'{{{{(index .NetworkSettings.Networks "{_NETWORK}").IPAddress}}}}'
        addresses = [
            _must(_docker("inspect", "-f", template, _ELECTRUMX_A)),
            _must(_docker("inspect", "-f", template, _ELECTRUMX_B)),
        ]
        self.urls = [f"ws://{ip}:{_WS_PORT}/" for ip in addresses]
        self.wait_synced()

    def stop(self) -> None:
        _docker("rm", "-f", _ELECTRUMX_A)
        _docker("rm", "-f", _ELECTRUMX_B)
        self.node.stop()
        _docker("network", "rm", _NETWORK)

    def wait_synced(self) -> None:
        """Until both ElectrumX tips are the node's."""
        want = self.height()

        def synced(url: str) -> bool:
            try:
                return _run_apart(_tip(url)) == want
            except Exception:  # not serving yet
                return False

        for url in self.urls:
            _until(f"ElectrumX at the node's tip {want}", lambda url=url: synced(url))

    def height(self) -> int:
        return int(self.node.cli("getblockcount"))  # type: ignore[call-overload]

    def mine(self, n: int = 1) -> None:
        self.node.mine(n)
        self.wait_synced()

    def fund(self, spk: bytes, amount: int) -> str:
        txid = _pay_to_spk(self.node, spk, amount)
        self.wait_synced()
        return txid

    def mempool(self) -> list[str]:
        return list(self.node.cli("getrawmempool"))  # type: ignore[call-overload]

    def unspent(self, outpoint: str) -> bool:
        """Unspent counting the mempool."""
        return self.node.cli("gettxout", *outpoint.split(":"), "true") not in ("", None)


class _FakeNet:
    """The local servers, on one background event loop.

    Two Esplora listeners (one fake, two addresses) that serve :attr:`routes`, and a ws proxy in
    front of one ElectrumX that answers each broadcast with the right txid and does not forward it.
    """

    def __init__(self, gateway: str, upstream: str) -> None:
        self.routes: dict[str, tuple[str, str]] = {}  # path -> (content type, body)
        self.hits: list[str] = []
        self.unknown: list[str] = []
        self.dropped: list[bytes] = []
        self.esploras: list[str] = []
        self.proxy_url = ""
        self._gateway = gateway
        self._upstream = upstream
        self._loop = asyncio.new_event_loop()
        self._runners: list[web.AppRunner] = []
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()
        asyncio.run_coroutine_threadsafe(self._serve(), self._loop).result(30)

    def stop(self) -> None:
        for runner in self._runners:
            asyncio.run_coroutine_threadsafe(runner.cleanup(), self._loop).result(30)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(30)

    async def _listen(self, app: web.Application, host: str) -> int:
        runner = web.AppRunner(app, shutdown_timeout=1.0)
        await runner.setup()
        self._runners.append(runner)
        site = web.TCPSite(runner, host, 0)
        await site.start()
        return int(runner.addresses[0][1])

    async def _serve(self) -> None:
        esplora = web.Application()
        esplora.router.add_get("/{path:.*}", self._esplora)
        for host in ("127.0.0.1", self._gateway):
            port = await self._listen(esplora, host)
            self.esploras.append(f"http://{host}:{port}")
        proxy = web.Application()
        proxy.router.add_get("/", self._proxy)
        port = await self._listen(proxy, self._gateway)
        self.proxy_url = f"ws://{self._gateway}:{port}/"

    async def _esplora(self, request: web.Request) -> web.Response:
        path = request.path
        self.hits.append(path)
        if path not in self.routes:
            self.unknown.append(path)
            return web.Response(status=404)
        kind, body = self.routes[path]
        return web.Response(text=body, content_type=kind)

    async def _proxy(self, request: web.Request) -> web.WebSocketResponse:
        down = web.WebSocketResponse()
        await down.prepare(request)
        async with aiohttp.ClientSession() as session, session.ws_connect(self._upstream) as up:

            async def answers() -> None:
                async for message in up:
                    await down.send_str(message.data)

            relay = asyncio.ensure_future(answers())
            try:
                async for message in down:
                    call = json.loads(message.data)
                    if call.get("method") != "blockchain.transaction.broadcast":
                        await up.send_str(message.data)
                        continue
                    raw = bytes.fromhex(call["params"][0])
                    self.dropped.append(raw)
                    txid = hash256(raw)[::-1].hex()
                    await down.send_str(json.dumps({"jsonrpc": "2.0", "id": call["id"], "result": txid}))
            finally:
                relay.cancel()
        return down


@pytest.fixture(scope="module")
def stack():
    if not os.environ.get("RADIANT_REGTEST"):
        pytest.skip("RADIANT_REGTEST not set (opt-in for the live regtest e2e)")
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    for image in (_IMAGE, _ELECTRUMX_IMAGE):
        if _docker("image", "inspect", image).returncode != 0:
            pytest.skip(f"{image} image not available")
    s = _Stack()
    try:
        s.start()
        yield s
    finally:
        s.stop()


@pytest.fixture
def net(stack):
    fake = _FakeNet(stack.gateway, stack.urls[0])
    fake.start()
    try:
        yield fake
    finally:
        fake.stop()


# --------------------------------------------------------------------------- one swap


def _p2pkh(key: PrivateKey) -> bytes:
    return b"\x76\xa9\x14" + bytes(Hex20(key.public_key().hash160())) + b"\x88\xac"


@dataclass
class _Covenant:
    covenant: HtlcCovenant
    outpoint: str
    funded_height: int


def _fund_covenant(stack: _Stack, hashlock: bytes) -> tuple[_Covenant, bytes, bytes]:
    taker_pkh = bytes(Hex20(PrivateKey().public_key().hash160()))
    maker_pkh = bytes(Hex20(PrivateKey().public_key().hash160()))
    covenant = build_htlc_covenant_rxd(
        amount=_AMOUNT, taker_pkh=taker_pkh, maker_pkh=maker_pkh, hashlock=hashlock, refund_csv=_REFUND_CSV
    )
    txid = stack.fund(covenant.funded_spk, _AMOUNT)
    return _Covenant(covenant, f"{txid}:0", stack.height()), taker_pkh, maker_pkh


def _btc_claim(net: _FakeNet) -> tuple[bytes, Any, Any]:
    """A claimed BTC HTLC on the fake Esplora: ``(hashlock, terms fields, locator)``."""
    taker_kp, maker_kp = generate_keypair("bcrt"), generate_keypair("bcrt")
    preimage = os.urandom(32)
    hashlock = hashlib.sha256(preimage).digest()
    keys = {"btc_claim_pubkey_xonly": _xonly(maker_kp), "btc_refund_pubkey_xonly": _xonly(taker_kp)}
    sent = _RecordingBroadcaster()
    leg = BitcoinTaprootLeg(
        network="bcrt",
        taker_keypair=taker_kp,
        funding_utxo=BtcUtxo(txid=os.urandom(32).hex(), vout=0, value=200_000),
        maker_claim_pubkey_xonly=_xonly(maker_kp),
        broadcaster=sent,
        funding_reader=_FakeFundingReader(),
        refund_to_scriptpubkey=b"\x00\x14" + os.urandom(20),
        claim_to_scriptpubkey=b"\x00\x14" + os.urandom(20),
        fee_sats=500,
        min_confirmations=1,
        maker_claim_privkey=maker_kp._privkey.unsafe_raw_bytes(),
    )
    terms = NegotiatedTerms(
        hashlock=hashlock,
        btc_sats=100_000,
        radiant_amount=_AMOUNT,
        t_btc=t.Timelock(72, t.TimeUnit.BLOCKS),
        # _REFUND_CSV as a literal, so test_opt_in_fixtures_satisfy_production_guards can compare it.
        t_rxd=t.Timelock(144, t.TimeUnit.BLOCKS),
        asset_variant="rxd",
        genesis_ref=b"",
        taker_dest_hash=b"\x00" * 32,  # filled from the covenant by the caller
        maker_dest_hash=b"\x00" * 32,
        **keys,
    )
    funding_txid = os.urandom(32).hex()
    locator = leg._htlc(terms).with_funding(t.BtcOutpoint(funding_txid, 0), terms.btc_sats)
    _run_apart(leg.claim(locator, preimage))
    raw = sent.raw_seen[0]
    claim_txid = btc_txid_from_raw(raw)

    status = {"confirmed": True, "block_height": _ESPLORA_TIP - 19, "block_hash": os.urandom(32).hex()}
    funded = {**status, "block_height": _ESPLORA_TIP - 39, "block_hash": os.urandom(32).hex()}
    as_json = "application/json"
    net.routes.update(
        {
            f"/api/tx/{funding_txid}/outspend/0": (
                as_json,
                json.dumps({"spent": True, "txid": claim_txid, "vin": 0, "status": status}),
            ),
            f"/api/tx/{funding_txid}/status": (as_json, json.dumps(funded)),
            f"/api/tx/{claim_txid}/status": (as_json, json.dumps(status)),
            f"/api/tx/{claim_txid}/hex": ("text/plain", raw.hex()),
            "/api/blocks/tip/height": ("text/plain", str(_ESPLORA_TIP)),
        }
    )
    return hashlock, terms, locator


class _Swap:
    """One funded swap with its records dir, claim context and fee wallet."""

    def __init__(self, stack: _Stack, net: _FakeNet, tmp_path: Path, *, fee_inputs: int = 2) -> None:
        self.stack, self.net, self.tmp = stack, net, tmp_path
        hashlock, terms, locator = _btc_claim(net)
        cov, taker_pkh, maker_pkh = _fund_covenant(stack, hashlock)
        self.covenant = cov
        terms = NegotiatedTerms(
            **{
                **{name: getattr(terms, name) for name in terms.__dataclass_fields__},
                "taker_dest_hash": cov.covenant.expected_taker_hash,
                "maker_dest_hash": cov.covenant.expected_maker_hash,
            }
        )
        self.records = tmp_path / "records"
        self.records.mkdir()
        record = SwapRecord(
            state=SwapState.BOTH_LOCKED,
            terms=terms,
            counterchain_locator=locator,
            radiant_covenant_outpoint=cov.outpoint,
            radiant_covenant_spk_hex=cov.covenant.funded_spk.hex(),
            role=RecordRole.TAKER,
        )
        path = self.records / "swap-1.json"
        path.write_text(json.dumps(record.to_dict()))
        assert claim_context.main(["--record", str(path), "--taker", taker_pkh.hex(), "--maker", maker_pkh.hex()]) == 0

        self.fee_key = PrivateKey()
        self.wif_file = tmp_path / "fee.wif"
        self.wif_file.write_text(self.fee_key.wif())
        self.wif_file.chmod(0o600)
        self.fee_outpoints: list[str] = []
        for _ in range(fee_inputs):
            self.fund_fee()

    def fund_fee(self) -> None:
        self.fee_outpoints.append(f"{self.stack.fund(_p2pkh(self.fee_key), _FEE)}:0")

    def argv(self, *, armed: bool = True, first_url: str | None = None, once: bool = False) -> list[str]:
        urls = [first_url or self.stack.urls[0], self.stack.urls[1]]
        argv = ["--records-dir", str(self.records), "--network", "bcrt", "--allow-insecure"]
        for url in urls:
            argv += ["--rxd-electrumx-url", url]
        argv += ["--mempool-base-url", self.net.esploras[0], "--esplora-url", self.net.esploras[1]]
        argv += ["--poll-interval-s", "2", "--tick-timeout-s", "120"]
        argv += ["--heartbeat-file", str(self.tmp / "heartbeat.json")]
        if armed:
            argv += ["--arm-claim", "--acknowledge-unaudited-swap-stack", "--rxd-network", "regtest"]
            argv += ["--claim-fee-wif-file", str(self.wif_file), "--claim-fee-cap-photons", str(3 * _FEE)]
            for outpoint in self.fee_outpoints:
                argv += ["--claim-fee-outpoint", outpoint]
        return argv + (["--once"] if once else [])


class _Unsent:
    """The node, except that a transaction is kept here instead of sent."""

    def __init__(self, node: _RegtestNode) -> None:
        self.node, self.raw = node, ""

    def cli(self, *args: Any, **kw: Any) -> Any:
        if args[0] != "sendrawtransaction":
            return self.node.cli(*args, **kw)
        self.raw = args[1]
        return hash256(bytes.fromhex(self.raw))[::-1].hex()

    def relay_rate(self) -> int:
        return self.node.relay_rate()

    def mine(self, n: int = 1) -> None:
        pass


class _Tower:
    """The installed ``pyrxd-watchtower`` as a subprocess, its output in one log file."""

    def __init__(self, swap: _Swap, argv: list[str]) -> None:
        script = Path(sys.executable).parent / "pyrxd-watchtower"
        assert script.is_file(), f"pyrxd-watchtower is not installed beside {sys.executable}"
        self.log = swap.tmp / "tower.log"
        self.heartbeat = swap.tmp / "heartbeat.json"
        # A HOME of its own: no config file or state of the operator's is read.
        env = {**os.environ, "HOME": str(swap.tmp)}
        with self.log.open("w") as out:
            self.proc = subprocess.Popen([str(script), *argv], stdout=out, stderr=subprocess.STDOUT, env=env)

    def said(self) -> str:
        return self.log.read_text()

    def ticks(self) -> int:
        try:
            return int(json.loads(self.heartbeat.read_text())["tick"])
        except (OSError, ValueError, KeyError):
            return 0

    def wait(self, what: str, check: Callable[[], Any]) -> Any:
        def alive_and() -> Any:
            got = check()
            assert got or self.proc.poll() is None, f"the tower exited {self.proc.returncode}\n{self.said()}"
            return got

        return _until(what, alive_and, detail=self.said)

    def wait_ticks(self, more: int) -> None:
        """Until *more* further ticks have finished."""
        want = self.ticks() + more
        self.wait(f"tick {want}", lambda: self.ticks() >= want)

    def finish(self) -> str:
        """Stop it (a ``--once`` run stops by itself), require exit 0, return the log."""
        if "--once" not in self.proc.args:  # type: ignore[operator]
            self.proc.terminate()
        assert self.proc.wait(timeout=_WAIT_S) == 0, self.said()
        return self.said()

    def __enter__(self) -> _Tower:
        return self

    def __exit__(self, *_exc: object) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=30)
        print(f"\n----- tower log ({self.log}) -----\n{self.said()}")


_SENT = "covenant claim broadcast txid="


def _assert_the_claim(swap: _Swap, txid: str) -> None:
    """*txid* spends the covenant and one fee input, and pays the taker the whole amount."""
    tx = swap.stack.node.cli("getrawtransaction", txid, "true")
    assert isinstance(tx, dict), tx
    spends = {f"{i['txid']}:{i['vout']}" for i in tx["vin"]}
    fees = spends - {swap.covenant.outpoint}
    assert swap.covenant.outpoint in spends and len(fees) == 1 and fees <= set(swap.fee_outpoints), spends
    assert len(tx["vout"]) == 1
    assert tx["vout"][0]["scriptPubKey"]["hex"] == swap.covenant.covenant.taker_holder_script.hex()
    assert round(tx["vout"][0]["value"] * 100_000_000) == _AMOUNT
    spent = [o for o in swap.fee_outpoints if not swap.stack.unspent(o)]
    assert spent == sorted(fees), f"exactly the claim's fee input is spent, got {spent}"


def _claim_in_mempool(tower: _Tower, stack: _Stack) -> str:
    (txid,) = tower.wait("a claim in the node's mempool", stack.mempool)
    return str(txid)


# --------------------------------------------------------------------------- the cases


def test_the_node_is_regtest_at_the_mainnet_floor(stack) -> None:
    assert stack.node.cli("getblockchaininfo")["chain"] == "regtest"  # type: ignore[index]
    assert stack.node.relay_rate() == 10_000, "photons per byte: mainnet's 0.10 RXD/kB"


def test_1_armed_one_claim_lands_pays_the_taker_and_spends_one_fee_input(stack, net, tmp_path) -> None:
    swap = _Swap(stack, net, tmp_path)
    assert stack.mempool() == []
    started = time.monotonic()
    with _Tower(swap, swap.argv()) as tower:
        txid = _claim_in_mempool(tower, stack)
        print(f"\nclaim in the mempool {time.monotonic() - started:.1f}s after the tower was started")
        tower.wait_ticks(4)
        assert stack.mempool() == [txid]
        stack.mine(1)
        tower.wait_ticks(4)
        assert stack.mempool() == []
        said = tower.finish()
    assert "autonomous claim is armed" in said
    assert said.count(_SENT) == 1 and f"{_SENT}{txid}" in said
    # Every later tick stopped before building: no second claim was made and refused.
    declines = [line for line in said.splitlines() if "autonomous claim DECLINED for swap-1:" in line]
    assert len(declines) >= 8, said
    for line in declines:
        assert "not been checked since" in line or "already spent" in line, line
    assert net.unknown == [] and any(path.endswith("/hex") for path in net.hits), net.unknown
    _assert_the_claim(swap, txid)
    assert int(stack.node.cli("getrawtransaction", txid, "true")["confirmations"]) >= 1  # type: ignore[index]


def test_2_without_arm_claim_nothing_is_broadcast_and_the_claim_is_paged(stack, net, tmp_path) -> None:
    swap = _Swap(stack, net, tmp_path)
    with _Tower(swap, swap.argv(armed=False)) as tower:
        tower.wait_ticks(4)
        assert stack.mempool() == []
        stack.mine(1)
        tower.wait_ticks(2)
        said = tower.finish()
    assert "ALERT-ONLY (broadcasts nothing)" in said
    assert "WATCHTOWER" in said and "maker revealed p" in said, said
    assert _SENT not in said
    assert stack.mempool() == []
    assert all(stack.unspent(o) for o in [swap.covenant.outpoint, *swap.fee_outpoints])


def test_3_a_first_operator_that_drops_the_claim_does_not_hold_it_back(stack, net, tmp_path) -> None:
    swap = _Swap(stack, net, tmp_path)
    with _Tower(swap, swap.argv(first_url=net.proxy_url, once=True)) as tower:
        said = tower.finish()
        assert tower.ticks() == 1, "one tick, and the process is gone"
    assert net.dropped, "the claim was sent to the first operator, which dropped it"
    (txid,) = stack.mempool()
    assert {hash256(raw)[::-1].hex() for raw in net.dropped} == {txid}
    assert f"{_SENT}{txid}" in said
    stack.mine(1)
    _assert_the_claim(swap, txid)


def test_4_a_fee_output_broadcast_after_the_start_is_claimed_with_without_a_restart(stack, net, tmp_path) -> None:
    swap = _Swap(stack, net, tmp_path, fee_inputs=0)
    held = _Unsent(stack.node)
    funding = _pay_to_spk(held, _p2pkh(swap.fee_key), _FEE)  # type: ignore[arg-type]
    swap.fee_outpoints.append(f"{funding}:0")
    with _Tower(swap, swap.argv()) as tower:
        tower.wait("the not-armed page", lambda: "the autonomous claim is not armed" in tower.said())
        tower.wait_ticks(2)
        assert stack.mempool() == []
        assert "autonomous claim NOT ARMED: NetworkError: claim fee pool: no named output could be read" in tower.said()
        assert "autonomous claim is armed" not in tower.said()
        pid = tower.proc.pid
        assert stack.node.cli("sendrawtransaction", held.raw) == funding
        stack.mine(1)
        txid = _claim_in_mempool(tower, stack)
        assert tower.proc.pid == pid and tower.proc.poll() is None
        said = tower.finish()
    assert "autonomous claim is armed" in said and f"{_SENT}{txid}" in said
    stack.mine(1)
    _assert_the_claim(swap, txid)


def test_5_the_claim_lands_first_and_the_maker_refund_then_fails(stack, net, tmp_path) -> None:
    swap = _Swap(stack, net, tmp_path)
    # The control: a covenant of the same shape that nobody claims, so the refund built below is
    # shown to be one the node accepts when the covenant is still there.
    control, _, _ = _fund_covenant(stack, os.urandom(32))
    with _Tower(swap, swap.argv(once=True)) as tower:
        tower.finish()
    (txid,) = stack.mempool()
    stack.mine(1)
    refund_height = swap.covenant.funded_height + _REFUND_CSV
    assert stack.height() < refund_height, "the claim is mined below the refund height"
    _assert_the_claim(swap, txid)

    stack.mine(control.funded_height + _REFUND_CSV - stack.height())
    assert stack.height() >= refund_height

    def refund(cov: _Covenant) -> str:
        key = PrivateKey()
        fee = FeeInput(txid=stack.fund(_p2pkh(key), _FEE), vout=0, value=_FEE, scriptpubkey=_p2pkh(key), wif=key.wif())
        return (
            build_htlc_refund_tx(covenant=cov.covenant, covenant_outpoint=cov.outpoint, carrier_value=_AMOUNT, fee=fee)
            .serialize()
            .hex()
        )

    claimed, unclaimed = refund(swap.covenant), refund(control)
    with pytest.raises(RuntimeError) as refused:
        stack.node.cli("sendrawtransaction", claimed)
    print(f"\n[refund after the claim] node -> {str(refused.value)!r}")
    assert "Missing inputs" in str(refused.value) or "missingorspent" in str(refused.value)
    accepted = stack.node.cli("sendrawtransaction", unclaimed)
    assert accepted == Transaction.from_hex(unclaimed).txid()  # type: ignore[union-attr]
    stack.mine(1)
    assert not stack.unspent(control.outpoint)
