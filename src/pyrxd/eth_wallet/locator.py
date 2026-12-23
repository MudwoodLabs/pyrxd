"""Durable locator for a funded ETH HTLC — the ETH sibling of ``BtcHtlcLocator``.

Captures everything needed to claim or refund a deployed+funded ``EthHtlc`` contract,
and to re-derive/verify it independently. Like the BTC locator it carries NO secret
(only the hashlock ``H``); losing it strands the ETH the same way losing the BTC locator
strands the BTC, so it is JSON-serialisable for crash-recovery.

The locator is also the funding-verification anchor: ``claimant``/``refundee``/``timeout``
/``hashlock`` are the contract immutables the taker's pre-fund gate reads back on-chain
(via view calls / decoded constructor args) and compares to the negotiated terms before
the maker is told to lock RXD.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import ClassVar

from pyrxd.security.errors import ValidationError
from pyrxd.security.types import is_strict_hex

__all__ = [
    "UNKNOWN_DEPLOY_TX_HASH",
    "Erc20HtlcLocator",
    "EthHtlcLocator",
    "PendingDeploy",
    "check_hex_addr",
    "check_tx_hash",
    "normalise_tx_hash",
]


#: The ONLY accepted spelling of an EVM address anywhere in this package. Anchored, ASCII-only.
#:
#: `bytes.fromhex` is NOT a substitute and was the round-5 hole: it silently skips ASCII
#: whitespace, so "0x" + "ab"*19 + "  " passed the length check (42 chars) AND the hex round-trip
#: while decoding to NINETEEN bytes. The failure was then deferred to `to_checksum_address` at
#: first on-chain use — far from the construction that introduced it, and for the field that IS
#: the identity of the asset being swapped. Three modules had independently copied that check.
_HEX_ADDR_RE = re.compile(r"0x[0-9a-fA-F]{40}\Z")

#: The ``deploy_tx_hash`` of a locator built where the deploy transaction is not known: the maker's
#: :meth:`pyrxd.gravity.eth_leg.EthLeg.expected_locator` re-derives a contract from terms and an
#: address, and nothing in the contract names the transaction that created it. Not a real hash
#: (none is all zeros in practice); a reader that needs the deploy (the watchtower's claim scan
#: starts at its block) must treat it as absent. It is informational only and binds nothing.
UNKNOWN_DEPLOY_TX_HASH = "0x" + "00" * 32


def normalise_tx_hash(val: str) -> str:
    """`0x`-prefix a transaction hash, idempotently.

    A node may return a hash with or without the prefix, and the two writers of the durable deploy
    handle disagreed about it: the locator producer normalised, while the record hook passed it
    straight through to a field that REQUIRES the prefix. Reading the code, that looked cosmetic.
    On a real chain it raised mid-fund, AFTER the contract was deployed — the first defect this
    corridor's end-to-end run caught that nine rounds of review did not.
    """
    if not isinstance(val, str) or not val:
        raise ValidationError("transaction hash must be a non-empty string")
    return check_tx_hash(val if val.startswith("0x") else "0x" + val)


def check_tx_hash(val: str) -> str:
    """The one shape check for a transaction hash: ``0x`` + exactly 64 hex characters.

    A prefix test alone accepted ``"0x"`` itself, and ``"0xzz"``, into a DURABLE record whose whole
    purpose is to be the surviving reference to a funded contract (#502 item 7). A handle that
    round-trips garbage is worse than none: it reads as a record and points nowhere.

    Shape only. Nothing here can confirm this hash created that address — that needs a chain read,
    and the caller does it by deriving the CREATE address and cross-checking.
    """
    if not isinstance(val, str):
        raise ValidationError("transaction hash must be a string")
    if len(val) != 66 or not val.startswith("0x"):
        raise ValidationError(
            f"transaction hash must be 0x + 64 hex characters (66 total), got {len(val)}: {val[:12]!r}"
        )
    # Not `int(val[2:], 16)`: that takes a sign, a second "0x", underscores, surrounding whitespace and
    # any Unicode decimal digit, so 66-character strings that are no hash were stored (release Mythos C-4).
    if not is_strict_hex(val[2:]):
        raise ValidationError(f"transaction hash is not hex: {val[:12]!r}")
    return val


def check_hex_addr(name: str, val: str) -> str:
    """Validate an EVM address strictly, or raise :class:`ValidationError`.

    Canonical for the whole package — `tokens.Erc20Token` and `swap_state.NegotiatedTerms` both
    call this rather than keeping their own copy, so a hole can only ever exist in one place.
    """
    if not isinstance(val, str):
        raise ValidationError(f"{name} must be a 0x-prefixed 20-byte hex address")
    if not _HEX_ADDR_RE.fullmatch(val):
        raise ValidationError(f"{name} must be a 0x-prefixed 20-byte hex address, got {val!r}")
    return val


def _check_hex_addr(name: str, val: str) -> str:
    return check_hex_addr(name, val)


@dataclass(frozen=True)
class PendingDeploy:
    """An HTLC that exists on chain but is not yet an accepted funded locator.

    The handle a resume needs, and the smallest thing that makes one possible. A CREATE address
    depends on the deployer's nonce, so it is unknowable until the deploy receipt returns; the
    deploy tx hash is equally unrecoverable afterwards and the watchtower's claim-status path reads
    it. Persisting both is what turns "value on chain that nothing references" into "a fund that
    can be completed".
    """

    address: str
    deploy_tx_hash: str

    def __post_init__(self) -> None:
        check_hex_addr("PendingDeploy.address", self.address)
        check_tx_hash(self.deploy_tx_hash)
        object.__setattr__(self, "address", self.address.lower())


@dataclass(frozen=True)
class EthHtlcLocator:
    """Durable retained state for a funded ETH HTLC (must NOT be lost — strands ETH).

    Attributes
    ----------
    chain_id:
        EIP-155 chain id (Sepolia = 11155111, mainnet = 1). RECORDS which network this
        locator was created on, so a durable record read back later says which chain its
        ``contract_address`` lives on. It is a note, not a gate: as of 2026-09-03 NO code
        compares it to anything. ``EthRpc.assert_chain`` checks the NODE against the rpc's
        own ``expected_chain_id``; ``_sign_tx`` refuses unless the LEG's ``chain_id`` equals it
        — so a leg pointed at the wrong network is caught, but a locator from a DIFFERENT
        network driven by a correctly-configured leg is not. This entry claimed "the leg
        refuses a chain_id mismatch up front" until 2026-09-03; it never did. Adding the
        comparison is a behaviour change on fund-moving code and is deliberately left for
        its own review rather than smuggled in with a docstring correction.
    contract_address:
        The deployed ``EthHtlc`` instance (deploy-per-swap).
    deploy_tx_hash:
        The funding/deploy tx hash (the contract is funded in its payable constructor).
    hashlock:
        ``H = sha256(p)`` (hex, 0x-prefixed, 32 bytes). The ONLY secret-derived value
        here; ``p`` itself is never stored.
    claimant:
        Maker address — receives ETH on ``claim(p)``.
    refundee:
        Taker address — receives ETH on ``refund()`` after ``timeout``.
    timeout:
        Absolute unix deadline (matches the contract immutable).
    amount_wei:
        The NEGOTIATED value. Before the maker reveals p, ``verify_funded`` asserts the
        contract's on-chain balance is ``>=`` this — a LOWER bound, because anyone can
        force-send wei to a contract and an ``==`` check would be griefable into a
        permanent verify failure. This said "verified == negotiated" until 2026-09-03; a
        reader who took that literally would have believed an over-funded HTLC is refused.
    """

    #: The wire tag this locator serialises under inside ``counterchain_locator``.
    #: ``SwapRecord.to_dict`` reads THIS rather than branching on the type, so a new locator
    #: variant carries its own tag and cannot be silently mis-serialised by a missing branch —
    #: which for a token locator would mean an older reader interpreting base units as wei.
    CHAIN_TAG: ClassVar[str] = "eth"

    chain_id: int
    contract_address: str
    deploy_tx_hash: str
    hashlock: str
    claimant: str
    refundee: str
    timeout: int
    amount_wei: int

    def __post_init__(self) -> None:
        if not isinstance(self.chain_id, int) or isinstance(self.chain_id, bool) or self.chain_id <= 0:
            raise ValidationError("chain_id must be a positive int")
        _check_hex_addr("contract_address", self.contract_address)
        _check_hex_addr("claimant", self.claimant)
        _check_hex_addr("refundee", self.refundee)
        if not isinstance(self.deploy_tx_hash, str) or not self.deploy_tx_hash.startswith("0x"):
            raise ValidationError("deploy_tx_hash must be a 0x-prefixed hex hash")
        if not isinstance(self.hashlock, str) or not self.hashlock.startswith("0x") or len(self.hashlock) != 66:
            raise ValidationError("hashlock must be a 0x-prefixed 32-byte hex string")
        if not is_strict_hex(self.hashlock[2:]):
            raise ValidationError("hashlock is not valid hex")
        for name, val in (("timeout", self.timeout), ("amount_wei", self.amount_wei)):
            if not isinstance(val, int) or isinstance(val, bool) or val < 0:
                raise ValidationError(f"{name} must be a non-negative int")
        if self.amount_wei == 0:
            raise ValidationError("amount_wei must be > 0 (the contract rejects a zero-value deploy)")

    @property
    def hashlock_bytes(self) -> bytes:
        return bytes.fromhex(self.hashlock[2:])

    def to_dict(self) -> dict:
        """JSON-serialisable; contains NO preimage (only the hashlock)."""
        return {
            "chain_id": self.chain_id,
            "contract_address": self.contract_address,
            "deploy_tx_hash": self.deploy_tx_hash,
            "hashlock": self.hashlock,
            "claimant": self.claimant,
            "refundee": self.refundee,
            "timeout": self.timeout,
            "amount_wei": self.amount_wei,
        }

    @classmethod
    def from_dict(cls, d: dict) -> EthHtlcLocator:
        try:
            return cls(
                chain_id=d["chain_id"],
                contract_address=d["contract_address"],
                deploy_tx_hash=d["deploy_tx_hash"],
                hashlock=d["hashlock"],
                claimant=d["claimant"],
                refundee=d["refundee"],
                timeout=d["timeout"],
                amount_wei=d["amount_wei"],
            )
        except KeyError as exc:
            raise ValidationError(f"EthHtlcLocator.from_dict missing key: {exc}") from exc


@dataclass(frozen=True)
class Erc20HtlcLocator(EthHtlcLocator):
    """Durable retained state for a funded **ERC-20** HTLC.

    **A subclass on purpose.** Six of the seven ``isinstance(..., EthHtlcLocator)`` sites in the
    coordinator are settlement and finality paths — claim provenance, secret scraping, finality
    verdicts — and every one of them applies to a token swap unchanged, for the same reason
    :class:`~pyrxd.eth_wallet.erc20_leg.Erc20HtlcLeg` could inherit them: the contract keeps the
    same ``claim(bytes32)``/``refund()`` shape and the same un-indexed ``Claimed`` event. Making
    this a separate type would have required editing all seven and risked missing one.

    The seventh site is serialisation, and it is handled by :attr:`CHAIN_TAG` rather than by
    isinstance ordering — see the note there. That matters: had ``to_dict`` kept branching on the
    type, a subclass would have serialised as ``chain: "eth"`` and an older binary would have read
    the ``amount`` field, denominated in USDC's 6 decimals, as **wei**. A 10^12 error, arriving
    through the very mechanism meant to prevent it.

    ``amount_wei`` is inherited and carries the amount in the token's **BASE UNITS** — the field
    name is the parent's, the unit is the token's. Prefer :attr:`amount_base_units` when reading;
    the unit is unambiguous from the TYPE, which is the discriminator that matters.

    ``deployer`` is the account that created the contract: ``Erc20Htlc.refund`` is callable by the
    refundee or the deployer only (#850 PR C, design D1(c)), and the runtime compare needs the
    ``deployer`` immutable's value like any other. It is DERIVED, never taken from a counterparty: the
    taker's leg writes its own key (the key that sent the deploy), and the maker's
    :meth:`~pyrxd.gravity.eth_leg.EthLeg.verify_counterparty_funded` derives it from the chain
    (:meth:`~pyrxd.eth_wallet.erc20_leg.Erc20HtlcLeg.derive_deployer`). ``None`` is a record written
    before the field existed, for a contract built without it; verifying against ``None`` fails
    closed (no value for the immutable). An older binary reading a record that has it ignores it.
    """

    CHAIN_TAG: ClassVar[str] = "eth-erc20"

    token_address: str = ""
    deployer: str | None = None

    def __post_init__(self) -> None:
        super().__post_init__()
        if not self.token_address:
            raise ValidationError(
                "Erc20HtlcLocator.token_address is required — a token amount without the token it "
                "is denominated in is not interpretable"
            )
        _check_hex_addr("token_address", self.token_address)
        object.__setattr__(self, "token_address", self.token_address.lower())
        if self.deployer is not None:
            _check_hex_addr("deployer", self.deployer)
            object.__setattr__(self, "deployer", self.deployer.lower())

    @property
    def amount_base_units(self) -> int:
        """The amount in the TOKEN's base units. USDC has 6 decimals, not 18."""
        return self.amount_wei

    def to_dict(self) -> dict:
        d = super().to_dict()
        d["token_address"] = self.token_address
        if self.deployer is not None:
            d["deployer"] = self.deployer
        return d

    @classmethod
    def from_dict(cls, d: dict) -> Erc20HtlcLocator:
        try:
            return cls(
                chain_id=d["chain_id"],
                contract_address=d["contract_address"],
                deploy_tx_hash=d["deploy_tx_hash"],
                hashlock=d["hashlock"],
                claimant=d["claimant"],
                refundee=d["refundee"],
                timeout=d["timeout"],
                amount_wei=d["amount_wei"],
                token_address=d["token_address"],
                # Absent in a record written before #850 PR C (a contract built without it).
                deployer=d.get("deployer"),
            )
        except KeyError as exc:
            raise ValidationError(f"Erc20HtlcLocator.from_dict missing field: {exc}") from exc
