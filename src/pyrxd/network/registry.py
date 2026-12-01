"""Per-network ElectrumX endpoint registry and chain-binding constants.

Why this module exists
----------------------
An ElectrumX URL is meaningless on its own: the same client code talking to
``wss://electrumx.radiant4people.com:50022/`` is on **mainnet**, and talking to
``ws://127.0.0.1:50022/`` is (probably) on regtest. Nothing in the URL says so.
Before this module, ``pyrxd --network regtest`` carried the *mainnet* default
endpoint forward and reported itself as regtest — a developer "testing on
regtest" could broadcast a real transaction to mainnet.

Two things fix that, and both live here:

1. **Per-network endpoint defaults** (:data:`DEFAULT_ENDPOINTS`). A network with
   no shipped default has an EMPTY tuple, not mainnet's. Callers that find no
   endpoint must fail closed and say what to configure — they must never fall
   back across networks.
2. **A declared genesis hash per network** (:data:`GENESIS_BLOCK_HASHES`), so the
   binding can be *verified* against the server rather than merely asserted.
   :meth:`pyrxd.network.electrumx.ElectrumXClient.assert_chain` reads block 0
   from the server and compares.

Provenance of the genesis hashes
--------------------------------
Every value below was checked twice, from independent sources:

* ``Radiant-Core`` @ tag ``v3.1.2`` (the pin in
  ``tests/vendor/radiant_core/MANIFEST.json``), ``src/chainparams.cpp`` — the
  ``assert(consensus.hashGenesisBlock == uint256S(...))`` in each chainparams
  class: ``CMainParams`` (:182-185), ``CTestNetParams`` (:308-311),
  ``CRegTestParams`` (:508-511). (Re-checked at v3.1.2; the values are unchanged
  from v3.0.0 but the line numbers moved.)
* A live node. mainnet: ``radiant-cli getblockhash 0`` against the reference
  mainnet node (Radiant Core 3.1.2). testnet + regtest: ``radiant-cli
  -testnet/-regtest getblockhash 0`` against a local ``radiant-core:v3.1.1``
  container. All three matched the source constants (checked 2026-08-10).

``CScaleNetParams`` also exists in Radiant-Core but pyrxd exposes no ``scalenet``
network, so it is deliberately absent here.

Block-hash algorithm
--------------------
Radiant does **not** use Bitcoin's SHA-256d for block hashes. ``CBlockHeader::GetHash``
(``src/primitives/block.cpp:15`` -> ``BlockHashCalculator::CalculateBlockHashFromHeader_sha512_256``,
``src/primitives/block.h:129``) is a **double SHA-512/256** over the 80-byte serialised
header, displayed in reversed byte order. :func:`block_hash_hex` implements exactly that
and was validated against the live mainnet genesis header (see the module tests).

Endpoint set — deliberately small
---------------------------------
Only endpoints confirmed reachable are shipped. ``testnet`` and ``regtest`` ship
**none**: no public Radiant testnet ElectrumX server was confirmed, and regtest is
by definition a local, per-developer chain. That is honest rather than convenient
— a guessed endpoint is exactly the failure mode this module exists to remove.

Each shipped endpoint carries its OPERATOR (:class:`ShippedEndpoint`), and
:data:`KNOWN_OPERATORS` records which registered domain each operator runs. Source
counting (:func:`pyrxd.network.source_identity.source_key`) uses them, so two
servers of one operator are one source however many there are.
"""

from __future__ import annotations

import functools
import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from urllib.parse import urlsplit

from ..constants import GENESIS_BLOCK_HASHES, genesis_hash_for
from ..security.errors import ValidationError
from .redaction import redacted_url
from .source_identity import _canonical_host_of, canonical_host, registered_domain, require_one_key_per_host, source_key
from .tls_pin import normalize_pin

__all__ = [
    "DEFAULT_ENDPOINTS",
    "GENESIS_BLOCK_HASHES",
    "KNOWN_NETWORKS",
    "KNOWN_OPERATORS",
    "SHIPPED_ENDPOINTS",
    "Endpoint",
    "NetworkProfile",
    "ShippedEndpoint",
    "block_hash_hex",
    "default_endpoints",
    "genesis_hash_for",
    "shipped_operator_domains",
]

#: Networks the CLI/config layer understands. Mirrors ``--network``'s choices.
KNOWN_NETWORKS: tuple[str, ...] = ("mainnet", "testnet", "regtest")

#: Expected genesis block hash per network, in display (reversed) byte order —
#: the form ``getblockhash 0`` prints. See the module docstring for provenance.

#: Which OPERATOR runs each registered domain pyrxd knows about, keyed by registered domain
#: (eTLD+1). Source counting treats every host under one of these domains as that operator
#: (:func:`pyrxd.network.source_identity.source_key`).
#:
#: SOURCE: the Radiant maintainer's statement of 2026-09-29 that radiant4people.com,
#: radiantcore.org and bladenet.online are three DIFFERENT operators. That is a statement, not
#: something a client can observe; the limit is in :mod:`pyrxd.network.source_identity`.
KNOWN_OPERATORS: Mapping[str, str] = {
    "radiant4people.com": "radiant4people",
    "radiantcore.org": "radiantcore",
    "bladenet.online": "bladenet",
}


@dataclass(frozen=True)
class ShippedEndpoint:
    """A default endpoint and the operator that runs it (one of :data:`KNOWN_OPERATORS`)."""

    url: str
    operator: str


#: Shipped ElectrumX endpoints per network, in preference order, each with its operator.
#:
#: mainnet: two operators, three servers. Operators per the maintainer's statement of 2026-09-29
#: (:data:`KNOWN_OPERATORS`). Liveness, measured 2026-09-29 (~03:02 UTC on 09-30) from one vantage
#: point: all three answered ``blockchain.block.header`` 0 with the mainnet genesis above and
#: reported tip 468,606. ``electrumx2.radiant4people.com`` is radiant4people's SECOND server and
#: is here for FAILOVER, not corroboration: it is the same operator as the first entry, so it is
#: one source with it. It comes last so that a two-endpoint pick (HashMark §7.6 form 2) reaches a
#: second operator first.
#:
#: NOT shipped, deliberately: bladenet. Photonic's ``packages/app/src/config.json``
#: ``defaultConfig.servers.mainnet`` (Radiant-Core/Photonic-Wallet @ ``becf41a``) lists
#: ``wss://radiant2.bladenet.online:50022``, ``wss://radiantus.bladenet.online:50022`` and
#: ``wss://radiant4.bladenet.online:50022`` beside the three above, but none answered on
#: 2026-09-29 from here: radiant2 :50022 timed out and its :443 accepted TCP but failed the TLS
#: handshake (alert 80, no certificate); radiantus had no route to host on :50022 or :443;
#: radiant4 timed out on both. A dead default only slows failover. They are listed in
#: :data:`KNOWN_OPERATORS`, so a user who configures one gets it counted as bladenet.
#:
#: testnet/regtest: EMPTY, on purpose. Shipping a mainnet URL under a non-mainnet
#: key is the bug this module exists to prevent, and inventing a plausible-looking
#: testnet host would be worse than admitting there isn't one.
SHIPPED_ENDPOINTS: Mapping[str, tuple[ShippedEndpoint, ...]] = {
    "mainnet": (
        ShippedEndpoint("wss://electrumx.radiant4people.com:50022/", operator="radiant4people"),
        ShippedEndpoint("wss://electrumx.radiantcore.org/", operator="radiantcore"),
        ShippedEndpoint("wss://electrumx2.radiant4people.com:50022/", operator="radiant4people"),
    ),
    "testnet": (),
    "regtest": (),
}

#: The URLs of :data:`SHIPPED_ENDPOINTS`, per network, in the same order. Derived, so the two
#: cannot drift.
DEFAULT_ENDPOINTS: Mapping[str, tuple[str, ...]] = {
    network: tuple(e.url for e in endpoints) for network, endpoints in SHIPPED_ENDPOINTS.items()
}


@functools.cache
def shipped_operator_domains() -> Mapping[str, str]:
    """:data:`KNOWN_OPERATORS`, checked against the Public Suffix List and the shipped endpoints.

    Each key must BE a registered domain (a key that is a public suffix, or has a subdomain, would
    silently match more or fewer hosts than the statement covers), and each shipped endpoint's
    declared operator must be the one its domain is recorded under. Checked here, at first use,
    rather than at import, so importing pyrxd does not read the list.
    """
    for domain in KNOWN_OPERATORS:
        if registered_domain(canonical_host(domain)) != domain:
            raise ValidationError(f"KNOWN_OPERATORS key {domain!r} is not a registered domain")
    for network, endpoints in SHIPPED_ENDPOINTS.items():
        for endpoint in endpoints:
            host = _canonical_host_of(endpoint.url)
            recorded = KNOWN_OPERATORS.get(registered_domain(host) or "")
            if recorded != endpoint.operator:
                raise ValidationError(
                    f"shipped {network} endpoint {redacted_url(endpoint.url)!r} declares operator {endpoint.operator!r}, "
                    f"but KNOWN_OPERATORS records its domain as {recorded!r}"
                )
    return MappingProxyType(dict(KNOWN_OPERATORS))


def block_hash_hex(header: bytes) -> str:
    """Return the Radiant block hash of an 80-byte *header*, in display order.

    Double SHA-512/256, reversed — see the module docstring for the Radiant-Core
    reference. Not SHA-256d: feeding a Radiant header through Bitcoin's hash gives
    a value that matches nothing on any Radiant chain.

    Raises:
        ValidationError: if *header* is not exactly 80 bytes.
    """
    if not isinstance(header, (bytes, bytearray)):
        raise ValidationError(f"block header must be bytes, got {type(header).__name__}")
    if len(header) != 80:
        raise ValidationError(f"block header must be 80 bytes, got {len(header)}")
    from ..hash import radiant_block_hash  # the one definition; see its docstring for why it lives there

    return radiant_block_hash(bytes(header))


def default_endpoints(network: str) -> tuple[str, ...]:
    """Shipped endpoints for *network* (possibly empty). Never falls across networks."""
    return DEFAULT_ENDPOINTS.get(str(network), ())


def _normalize_pins(pins: Iterable[str]) -> tuple[str, ...]:
    """Validate + canonicalise SPKI pins, dropping duplicates but keeping order."""
    out: list[str] = []
    for pin in pins:
        canonical = normalize_pin(pin)
        if canonical not in out:
            out.append(canonical)
    return tuple(out)


@dataclass(frozen=True)
class Endpoint:
    """One ElectrumX server, with the trust decisions that apply to *it*.

    Attributes
    ----------
    url:
        ``wss://`` (or ``ws://`` with *allow_insecure*) WebSocket URL.
    allow_insecure:
        Permit a plaintext ``ws://`` URL. Needed for a local regtest indexer;
        never appropriate for a public endpoint.
    spki_pins:
        Optional TLS SubjectPublicKeyInfo pins (``sha256/<base64>``). Empty
        (the default) means pinning is OFF for this endpoint. See
        :mod:`pyrxd.network.tls_pin` for why that is the default.
    operator:
        Optional declared operator id (the config file's ``operator = "…"``). It
        decides which SOURCE this endpoint is (:attr:`source`), overriding the
        grouping by registered domain. ``None`` (the default) means "not declared".
    """

    url: str
    allow_insecure: bool = False
    spki_pins: tuple[str, ...] = ()
    operator: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.url, str) or not self.url.strip():
            raise ValidationError("endpoint url must be a non-empty string")
        url = self.url.strip()
        object.__setattr__(self, "url", url)
        if not (url.startswith("wss://") or url.startswith("ws://")):
            raise ValidationError(f"endpoint url must start with wss:// or ws:// (got {redacted_url(url)})")
        try:
            urlsplit(url)
        except ValueError as exc:  # e.g. "wss://[::1": an unclosed IPv6 bracket (#754)
            raise ValidationError(f"endpoint url is malformed: {exc}") from exc
        if url.startswith("ws://") and not self.allow_insecure:
            raise ValidationError(
                f"insecure endpoint {redacted_url(url)} rejected. Use wss://, or set allow_insecure for this network."
            )
        if self.spki_pins and url.startswith("ws://"):
            raise ValidationError("TLS SPKI pinning is meaningless on a plaintext ws:// endpoint")
        object.__setattr__(self, "spki_pins", _normalize_pins(self.spki_pins))
        if self.operator is not None:
            object.__setattr__(self, "operator", str(self.operator).strip())
        # Refused HERE, at wiring time, rather than when a quorum first counts it: a URL that names
        # no host (``wss://``), or an operator id that is malformed or contradicts one pyrxd ships.
        source_key(url, operator=self.operator)

    @property
    def key(self) -> str:
        """Normalised identity used for de-duplication: ONE server, however its URL is spelled.

        Case, a trailing slash, the scheme's DEFAULT PORT written out (``wss://h`` and
        ``wss://h:443``) and a fully-qualified TRAILING DOT on the host (``h`` and ``h.``) all
        name the same socket. The key used to fold only case and the slash, and the difference
        was not cosmetic: HashMark §7.6 form 2 treats two endpoints as two DISTINCT sources,
        so ``wss://evil.example/`` plus ``wss://evil.example:443/`` — one lying server — reached
        ESTABLISHED as though two servers had agreed (0.25.0 panel). Profiles de-duplicate by
        this key, so the two spellings now collapse into one endpoint and every source rule sees
        one source.

        The host is canonical (:func:`~pyrxd.network.source_identity.canonical_host`), so an IP
        literal in another spelling is the same endpoint too. This key keeps the port, path and
        query: it is the CONNECT identity. Whether two endpoints are distinct SOURCES is
        :attr:`source`, which is coarser.

        What a URL CANNOT show is that two different names — a hostname and its IP address, or
        two DNS names — reach one machine. That is not detectable here and is not claimed.
        """
        try:
            parts = urlsplit(self.url)
            host = canonical_host(parts.hostname or "")
            port = parts.port
        except ValueError:  # an unparseable port: fall back to the plain fold rather than raise
            return self.url.rstrip("/").lower()
        scheme = parts.scheme.lower()
        if port == {"wss": 443, "ws": 80}.get(scheme):
            port = None
        if ":" in host:  # IPv6: urlsplit dropped the brackets
            host = f"[{host}]"
        netloc = host + (f":{port}" if port is not None else "")
        path = parts.path.rstrip("/").lower()  # folded as before: collapsing more is the safe side
        query = f"?{parts.query}" if parts.query else ""
        return f"{scheme}://{netloc}{path}{query}"

    @property
    def source(self) -> str:
        """Which SOURCE this endpoint is, for counting sources: :func:`~pyrxd.network.source_identity.source_key`.

        Coarser than :attr:`key` on purpose. Two endpoints of one operator — another path
        (``wss://h/x``), another port, the same IP address spelled another way, another host
        under one registered domain, or a host of an operator pyrxd knows (the two radiant4people
        servers) — are ONE source: a single lying operator reached through two such URLs must not
        corroborate itself (0.25.0 panel, round 3). This endpoint's own declared
        :attr:`operator` decides it instead; no other endpoint's declaration, and nothing
        process-wide, does. Nothing is refused by this — a profile may still list both for failover; they
        simply do not count as two when HashMark §7.6 form 2 needs two.

        It is the same key every other source count in pyrxd uses — distinct operators, as
        declared, or by registered domain — with the same limit (the operator limit in
        :mod:`pyrxd.network.source_identity`).
        """
        return source_key(self.url, operator=self.operator)


def _is_loopback_url(url: str) -> bool:
    """True when *url*'s host is unambiguously this machine's loopback interface.

    Deliberately strict, and it fails to ``False`` — the only caller uses this to EXEMPT an
    endpoint from a security rule, so anything it cannot prove is loopback must keep the rule.
    A literal loopback IP (``127.0.0.0/8``, ``::1``) or the exact name ``localhost`` qualifies;
    ``127.0.0.1.evil.com``, ``localhost.evil.com``, a bare ``0.0.0.0``, a LAN address and the
    abbreviated ``127.1`` (which :mod:`ipaddress` rejects) all do not.
    """
    try:
        host = urlsplit(url).hostname  # lowercases, strips userinfo and IPv6 brackets
    except ValueError:  # malformed (e.g. an unclosed IPv6 bracket): not provably loopback
        return False
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _assert_uniform_posture(network: str, endpoints: Sequence[Endpoint]) -> None:
    """Refuse a profile whose endpoints do not all carry the same security posture.

    A profile is the statement "these servers are interchangeable for this network", and
    :class:`~pyrxd.network.failover.FailoverElectrumXClient` acts on it: one transport error and
    the next call silently runs against the next endpoint in the list. Nothing compared what that
    move costs. So a profile of ``[wss:// + SPKI pins, wss:// unpinned]`` degraded to *unpinned*
    the first time the pinned primary hiccupped — and a profile mixing ``wss://`` with
    ``ws://`` degraded to *plaintext* — with no error, no warning, and the operator still
    believing the control they configured was in force. That is worse than never configuring it,
    because it is believed.

    Failing here, at wiring time, is the point: the same argument
    :func:`pyrxd.network.tls_pin.normalize_pin` makes for a malformed pin. An operator whose
    endpoints genuinely differ has two honest options — level them up (pin both, or publish both
    pins in one list), or split them into separate profiles and choose deliberately.

    A profile where NO endpoint is pinned is fine (pinning is opt-in, see
    :mod:`pyrxd.network.tls_pin`); the refusal is only for a MIX, where failover would relax.

    **Loopback endpoints are exempt, and are the only exemption.** The rule above is about what
    failover *costs*, and failing over to ``ws://127.0.0.1`` costs nothing it protects: that
    session never leaves the host, so there is no link to eavesdrop, no MITM position to take,
    and no remote identity for TLS or an SPKI pin to authenticate — an attacker who can read
    loopback already owns the process holding the keys. (This is the same judgement
    :class:`Endpoint` already encodes by refusing ``spki_pins`` on a plaintext URL as
    "meaningless".) The mix that motivated the rule is a *remote* plaintext or unpinned server,
    where the downgrade is real and silent, and that is still refused. Mixing a local indexer
    with a public one is the ordinary developer and operator layout — a guard that refuses it
    refuses valid work, and a ``ws://`` URL is already an explicit opt-in via ``allow_insecure``.
    ``_is_loopback_url`` fails closed, so anything it cannot prove local keeps the rule.
    """
    if len(endpoints) < 2:
        return
    remote = [e for e in endpoints if not _is_loopback_url(e.url)]
    if len(remote) < 2:
        return
    plaintext = [e.url for e in remote if e.url.startswith("ws://")]
    if plaintext and len(plaintext) != len(remote):
        raise ValidationError(
            f"network {network!r} mixes TLS and plaintext endpoints ({len(plaintext)} of "
            f"{len(remote)} non-loopback are ws://). Failover between them silently downgrades a "
            "wss:// session to plaintext on the first transport error. Use one transport per "
            "profile (a loopback ws:// endpoint is exempt — it never leaves the host)."
        )
    pinned = [e.url for e in remote if e.spki_pins]
    if pinned and len(pinned) != len(remote):
        raise ValidationError(
            f"network {network!r} mixes TLS-pinned and unpinned endpoints ({len(pinned)} of "
            f"{len(remote)} non-loopback carry spki_pins). Failover to an unpinned endpoint "
            "silently drops the pin, so the check reads as enabled while not being in force. Pin "
            "every endpoint in the profile (one pin list may hold several servers' pins), or "
            "none of them."
        )


def _endpoint_settings(endpoint: Endpoint) -> tuple[frozenset[str], str | None]:
    """What two spellings of one endpoint must agree on before one of them may be dropped.

    The SPKI pins (as a set: their order carries nothing) and the declared operator. The scheme
    is part of :attr:`Endpoint.key`, so two entries with one key are both ``wss://`` or both
    ``ws://``, and ``allow_insecure`` is already forced by that.
    """
    return frozenset(endpoint.spki_pins), endpoint.operator


@dataclass(frozen=True)
class NetworkProfile:
    """An ordered endpoint list bound to one network, plus its chain fingerprint.

    This is the object the client layer consumes: it answers both "where do I
    connect?" and "how do I know that server is on the chain I asked for?".

    Attributes
    ----------
    network:
        ``mainnet`` / ``testnet`` / ``regtest`` (or any caller-defined name).
    endpoints:
        Preference-ordered, de-duplicated, non-empty.
    genesis_hash:
        Expected genesis block hash in display order, or ``None`` when pyrxd has
        no constant for this network (then no chain check is possible).
    """

    network: str
    endpoints: tuple[Endpoint, ...] = field(default_factory=tuple)
    genesis_hash: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.network, str) or not self.network.strip():
            raise ValidationError("profile network must be a non-empty string")
        object.__setattr__(self, "network", self.network.strip())
        if not self.endpoints:
            raise ValidationError(f"network {self.network!r} has no ElectrumX endpoint configured")
        for endpoint in self.endpoints:
            if not isinstance(endpoint, Endpoint):
                raise ValidationError(f"profile endpoints must be Endpoint, got {type(endpoint).__name__}")
        # ONE HOST, ONE OPERATOR, over every endpoint as given — before de-duplication, which would
        # otherwise keep whichever of `wss://h/` (operator a) and `wss://h:443/` (operator b) came
        # first and hide the contradiction. Each `Endpoint.source` alone cannot see the others, so
        # `wss://h:1/` as "a" and `wss://h:2/` as "b" were two sources on one machine.
        require_one_key_per_host(
            (endpoint.source for endpoint in self.endpoints), what=f"network {self.network!r} profile"
        )
        deduped: list[Endpoint] = []
        seen: dict[str, Endpoint] = {}
        for endpoint in self.endpoints:
            kept = seen.get(endpoint.key)
            if kept is not None:
                # A repeat is dropped only when it says the same thing. One spelling pinned and
                # another not (or two pin sets, or two security postures) is a contradiction, and
                # keeping whichever came first silently dropped the pins the operator configured.
                if _endpoint_settings(kept) != _endpoint_settings(endpoint):
                    raise ValidationError(
                        f"network {self.network!r} profile lists one endpoint twice with different "
                        f"settings ({redacted_url(kept.url)}): SPKI pins and operator must match, or "
                        "the entry is given once"
                    )
                continue
            seen[endpoint.key] = endpoint
            deduped.append(endpoint)
        object.__setattr__(self, "endpoints", tuple(deduped))
        _assert_uniform_posture(self.network, deduped)
        if self.genesis_hash is not None:
            genesis = str(self.genesis_hash).strip().lower()
            if len(genesis) != 64:
                raise ValidationError("genesis_hash must be a 64-character hex string")
            try:
                bytes.fromhex(genesis)
            except ValueError as exc:
                raise ValidationError("genesis_hash must be valid hex") from exc
            object.__setattr__(self, "genesis_hash", genesis)

    @property
    def urls(self) -> tuple[str, ...]:
        return tuple(endpoint.url for endpoint in self.endpoints)

    @classmethod
    def build(
        cls,
        network: str,
        urls: Sequence[str],
        *,
        allow_insecure: bool = False,
        spki_pins: Sequence[str] = (),
        genesis_hash: str | None = None,
        operators: Mapping[str, str] | None = None,
    ) -> NetworkProfile:
        """Build a profile from plain URLs, defaulting the genesis hash from the registry.

        Pass ``genesis_hash`` explicitly only to override the shipped constant (a
        custom chain). Leaving it ``None`` looks the network up in
        :data:`GENESIS_BLOCK_HASHES`, so ``build("mainnet", [...])`` is chain-bound
        with no extra ceremony. *operators* maps a URL (exactly as given in *urls*) to
        its declared operator (:attr:`Endpoint.operator`). The declaration stays on that
        endpoint: it decides :attr:`Endpoint.source` and nothing else in the process.
        """
        declared = dict(operators or {})
        unknown = sorted(set(declared) - set(urls))
        if unknown:
            raise ValidationError(f"operators given for URLs that are not in the profile: {unknown}")
        endpoints = tuple(
            Endpoint(url=url, allow_insecure=allow_insecure, spki_pins=tuple(spki_pins), operator=declared.get(url))
            for url in urls
        )
        return cls(
            network=network,
            endpoints=endpoints,
            genesis_hash=genesis_hash if genesis_hash is not None else genesis_hash_for(network),
        )
