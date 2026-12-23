"""Persistent BIP44 HD wallet with gap-limit scanning for Radiant (coin type 512, per SLIP-0044).

Usage
-----
    async with ElectrumXClient(urls) as client:
        wallet = HdWallet.from_mnemonic("word1 ... word12")
        await wallet.refresh(client)
        addr = wallet.next_receive_address()
        balance = await wallet.get_balance(client)
        wallet.save(Path("wallet.dat"))

    # Later:
    wallet = HdWallet.load(Path("wallet.dat"), mnemonic="word1 ... word12")
    # or, if the file may not yet exist:
    wallet = HdWallet.load_or_create(Path("wallet.dat"), mnemonic="...")

File format (v2)
----------------
``[version(1B)][scrypt_salt(16B)][gcm_nonce(12B)][gcm_tag(16B)][ciphertext]``

Stream C/HD-hardening rationale (closes ultrareview re-review N1-N6):
- N1: ``_seed`` lives in :class:`SecretBytes` so repr/copy/pickle cannot
  exfiltrate it and ``zeroize()`` is available.
- N2: ``save()`` is atomic — mkstemp + fchmod 0o600 + fsync + os.replace.
  Mode 0o600 is set BEFORE any bytes are written so the file is never
  visible at a wider mode.
- N3: encryption key is derived via scrypt (per-file random salt) instead
  of static ``hash256(seed)[:32]``. Slow per-attempt cost limits offline
  brute force when the seed leaks but the file is recoverable.
- N4: AES-256-GCM (AEAD) replaces AES-256-CBC. A tampered ciphertext now
  fails ``decrypt_and_verify`` with ``ValueError`` instead of returning
  attacker-controlled JSON that would silently corrupt wallet state.
- N5: gap-scan re-raises network errors instead of silently treating
  failed lookups as "address unused" — a flaky network used to make a
  funded wallet look empty.
- N6: ``load()`` raises :class:`FileNotFoundError` when the file is
  missing. The previous silent-fresh-wallet behavior is preserved
  behind ``load_or_create()`` so callers opt in explicitly. A typo'd
  path no longer overwrites a real wallet on the next save.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import secrets
import stat
import tempfile
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from Cryptodome.Cipher import AES

from ..fee_sizing import (
    assert_fee_rate_clears_relay_floor,
    assert_tx_pays_for_itself,
    required_fee,
    trial_size_with_slack,
)
from ..hd.bip32 import Xprv, Xpub, ckd, master_xprv_from_seed
from ..hd.bip39 import seed_from_mnemonic
from ..hd.descriptor import AccountDescriptors, account_descriptors
from ..keys import PrivateKey
from ..network.electrumx import UtxoRecord, script_hash_for_address, verified_broadcast_txid
from ..network.redaction import redacted_url
from ..script.type import P2PKH
from ..security.errors import KeyMaterialError, NetworkError, ValidationError
from ..security.secrets import SecretBytes
from ..transaction.transaction import Transaction
from ..transaction.transaction_input import TransactionInput
from ..transaction.transaction_output import TransactionOutput
from ..utils import address_to_public_key_hash, validate_address
from ..wallet import (
    DEFAULT_FEE_RATE,
    DUST_THRESHOLD,
    SELECTION_BASE_BYTES,
    SELECTION_INPUT_BYTES,
    greedy_select_count,
)

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Iterable

    from ..network.electrumx import ElectrumXClient

logger = logging.getLogger(__name__)

_GAP_LIMIT = 20

#: The most addresses one gap-limit scan derives on one chain (external or change). A server that
#: reports history for every address never lets the 20-unused gap close, and the scan derived
#: without end (#772). The cap is a choice, not a measurement: it is far above any wallet the CLI
#: is built for, and reaching it is refused (a :class:`NetworkError` naming the server), never
#: truncated, so a wallet that really is this deep fails loudly instead of losing addresses.
#: It counts addresses, not server calls: each address costs at most one P2PKH read plus one read
#: per owned token shape (see :func:`_has_token_history`), a constant, so the calls one chain's
#: scan makes are bounded by this cap times that constant. Counting calls instead would let a
#: wallet of token-only addresses reach a shallower depth than one of plain-RXD addresses.
_MAX_SCAN_ADDRESSES_PER_CHAIN = 100_000


# Radiant's BIP44 derivation path. Default is the SLIP-0044 spec-correct
# coin type 512 (also what Tangem's hardware wallet uses). The most-used
# Radiant software wallet (Photonic) uses coin type 0 (Bitcoin's, copied
# from upstream); users restoring a Photonic mnemonic should pass
# ``coin_type=0`` to from_mnemonic / load_or_create. Earlier pyrxd versions
# used 236 (BSV's coin type); funds at that path are recoverable with
# ``coin_type=236``.
#
# Resolution order, highest precedence first:
#   1. ``coin_type=`` kwarg on HdWallet.from_mnemonic / load_or_create
#   2. RXD_PY_SDK_BIP44_DERIVATION_PATH env var
#   3. Module default (SLIP-0044 spec, coin type 512)
def _parse_radiant_path(path: str | None = None) -> tuple[str, int]:
    """Parse a BIP44 path into (path_without_account, coin_type).

    With *path* None, reads the configured ``BIP44_DERIVATION_PATH`` from
    pyrxd.constants (which itself reads the env var or falls back to the
    SLIP-0044 default). With *path* supplied, parses that string directly
    — used when callers thread a per-instance override through
    HdWallet.from_mnemonic.

    Either form expects "m/44'/<coin_type>'" or "m/44'/<coin_type>'/<account>'".
    Trailing account level is stripped so HdWallet can append its own
    account number.
    """
    if path is None:
        from ..constants import BIP44_DERIVATION_PATH

        path = BIP44_DERIVATION_PATH

    parts = path.split("/")
    # Expected shape: ["m", "44'", "<coin_type>'", "<account>'"]
    if len(parts) < 3:
        raise ValueError(f"derivation path {path!r} is malformed; expected at least m/44'/<coin_type>'")
    coin_type_str = parts[2].rstrip("'")
    try:
        coin_type = int(coin_type_str)
    except ValueError as exc:
        raise ValueError(f"derivation path {path!r} has non-integer coin type {coin_type_str!r}") from exc
    # Trim back to "m/44'/<coin_type>'" so HdWallet can append "/{account}'"
    return f"m/44'/{coin_type}'", coin_type


def _validate_coin_type(value: object, *, source: str) -> int:
    """Validate that *value* is a non-bool int in BIP44 hardened range.

    Single source of truth for coin_type validation. Called from every
    entry point where a coin_type value enters the system: the kwarg
    path (``_resolve_coin_type``), the load path (after reading the
    persisted JSON), and ``__post_init__`` (after direct dataclass
    construction). Centralizing the rule closes the SEV-1 finding from
    the patch-on-patch review where validation only fired at one entry
    point and persisted-file values bypassed it on load.

    *source* names where the value came from, so error messages tell
    the user which fix to apply ("kwarg" vs "wallet file" vs
    "constructor").

    Rejects:
      - ``bool`` (subclass of int in Python; without this guard,
        ``True`` formats into the path as the literal ``"True"``,
        persists as JSON ``true``, reloads via ``int(True)`` as ``1``
        — silent path-tree mismatch).
      - non-int types (``str``, ``float``, ``None``, ``list``, etc.).
      - negative values (BIP32 parses ``-1`` as unhardened index
        ``0x7FFFFFFF``, colliding with the unhardened sibling).
      - values >= ``2**31`` (collides with or exceeds the BIP32
        hardening bit).
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{source} coin_type must be a non-bool int (got {type(value).__name__})")
    if not 0 <= value < 2**31:
        raise ValidationError(
            f"{source} coin_type {value} out of BIP44 hardened range [0, 2**31). "
            "BIP44 reserves the high bit for the hardening flag; pyrxd applies "
            "it automatically, so the unhardened integer must fit in 31 bits."
        )
    return value


def _validate_account(value: object, *, source: str) -> int:
    """Validate a BIP44 account number: a non-bool int in ``[0, 2**31)``.

    The account is appended as a hardened step, ``/{account}'``. ``-1'`` parses to the
    UNhardened index ``0x7FFFFFFF`` and ``2**31'`` overflows the index, so either would
    derive keys no other wallet reproduces. Same rule as :func:`_validate_coin_type`.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{source} account must be a non-bool int (got {type(value).__name__})")
    if not 0 <= value < 2**31:
        raise ValidationError(f"{source} account {value} out of BIP44 hardened range [0, 2**31)")
    return value


def _out_of_range_account_message(path: Path, account: int, coin_type: int) -> str:
    """Say what an earlier pyrxd derived for a saved out-of-range *account*, and how to reach it.

    Before the account range was enforced, ``HdWallet`` formatted the account into the hardened
    step ``/{account}'`` and BIP32 parsing added ``2**31`` to it. For ``-2**31 <= account < 0``
    that is the UNhardened index ``2**31 + account`` (``-1`` became ``2147483647``), a real
    derivation that may hold funds. Any other out-of-range value made every derivation raise,
    so no key was ever derived from it. HdWallet cannot express an unhardened account, so the
    recovery is a direct BIP32 derivation.
    """
    head = f"Wallet file at {path} records account {account}, outside BIP44's hardened range [0, 2**31). "
    if -(2**31) <= account < 0:
        index = 2**31 + account
        return (
            head + f"Earlier pyrxd accepted it and derived this wallet's keys at the UNHARDENED "
            f"account index {index}: m/44'/{coin_type}'/{index}/<change>/<index> (not /{account}'). "
            "HdWallet no longer derives there. To move those funds, derive each key directly with "
            f"pyrxd.hd.bip32.ckd(master_xprv_from_seed(seed_from_mnemonic(mnemonic, passphrase=...)), "
            f"\"m/44'/{coin_type}'/{index}/<change>/<index>\").private_key() and sweep them to a "
            "wallet made with a valid account."
        )
    return head + "Earlier pyrxd raised on every derivation from this account, so no key was derived from it."


def _resolve_coin_type(coin_type: int | None) -> tuple[str, int]:
    """Resolve a coin_type kwarg to (path_without_account, coin_type).

    *coin_type* None → use module default (env var or SLIP-0044). An
    integer → use that coin type at the standard BIP44 layout
    ``m/44'/<coin_type>'``. Validation is delegated to
    ``_validate_coin_type``; this function only handles the
    None-means-default fallback and path formatting.
    """
    if coin_type is None:
        return _parse_radiant_path()
    validated = _validate_coin_type(coin_type, source="kwarg")
    return f"m/44'/{validated}'", validated


_RADIANT_PATH, _COIN_TYPE = _parse_radiant_path()

# File-format constants. v2 changed encryption from CBC to GCM and the
# KDF from raw hash256 to scrypt — incompatible with v1 by design (v1
# never carried a salt or auth tag, so loading it under the new code path
# is impossible without a one-shot conversion). Pre-Stream-C-hard
# wallets must be re-saved to upgrade.
_FILE_VERSION_V2 = 2

# Header layout for v2: version || salt || nonce || tag || ciphertext.
_SALT_LEN = 16  # scrypt
_NONCE_LEN = 12  # AES-GCM standard
_TAG_LEN = 16  # AES-GCM tag
_HEADER_LEN = 1 + _SALT_LEN + _NONCE_LEN + _TAG_LEN  # 45

# scrypt parameters. Lower-cost than the signer-key scrypt because the
# input here (BIP39 seed) is already 64 bytes of high-entropy material —
# the protection is per-attempt slowness, not entropy stretching. n=2^14
# stays under OpenSSL's default memory cap so callers don't need to
# tune ``maxmem``.
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1

#: Ceiling on a wallet-file read. The blob is a 45-byte header plus a JSON address
#: book; a wallet approaching this is a wrong path, not a wallet.
_MAX_WALLET_FILE_BYTES = 8 * 1024 * 1024


def _read_wallet_file(path: Path) -> tuple[bytes, int | None]:
    """Return ``(contents, posix_mode)`` read and stat-ed through ONE descriptor.

    ``fstat`` on the fd the bytes are read from is the whole point: it makes the
    permission verdict a statement about the file that was actually opened, not about
    whatever the path resolved to at some earlier instant. The pattern (and this
    function's shape) mirrors
    :func:`pyrxd.gravity.watch.cli_secrets.read_secret_file`, which has always done it
    this way for a webhook secret — a far less valuable thing than a BIP39 seed.

    Two deliberate differences from that function:

    * **No ``O_NOFOLLOW``.** A watchtower credential path is machine-managed and a
      symlink there is a red flag. A wallet path is operator-chosen and symlinking it
      into external storage (a removable volume, an encrypted mount, a synced
      directory) is a legitimate and common setup. Refusing outright would break it —
      and with ``fstat`` the mode gate now reports on the symlink's *target*, which is
      the file whose permissions actually matter, so allowing the symlink no longer
      weakens the check.
    * **No owner check.** Loading a wallet file owned by another uid is odd but not
      obviously wrong (a shared recovery host, a root-owned read-only restore mount),
      and unlike a credential file the contents are AES-256-GCM sealed under a key
      derived from the operator's own mnemonic — a substituted file fails the tag
      rather than being trusted. Left out on purpose rather than by omission.

    Returns ``mode=None`` on a non-POSIX platform, where the bits are dummy values and
    a check on them would be superstition.
    """
    if os.name != "posix":
        return path.read_bytes(), None
    # ``O_NONBLOCK`` is inert for a regular file and load-bearing for everything else:
    # without it, ``os.open`` on a FIFO parks forever waiting for a writer, so a FIFO
    # at the wallet path hangs the process before ``S_ISREG`` ever gets to reject it.
    # A check that cannot be reached is not a check.
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValidationError(f"Wallet file at {path} is not a regular file — refusing to read a seed from it")
        chunks: list[bytes] = []
        remaining = _MAX_WALLET_FILE_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1 << 16))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > _MAX_WALLET_FILE_BYTES:
        raise ValidationError(f"Wallet file at {path} is larger than {_MAX_WALLET_FILE_BYTES} bytes — refusing to read")
    return raw, st.st_mode & 0o777


class Spendable(list):
    """What :meth:`HdWallet.collect_spendable` returns: the ``(utxo, address, privkey)`` triples,
    plus ``unread``, the addresses whose UTXO read failed.

    ``unread`` is always empty after a strict collection, which raises instead. After a
    non-strict one it is what a caller needs before it reports a shortfall: "fund this
    wallet" is false when the funds may sit at an address that could not be read. See
    :func:`raise_if_reads_failed`.
    """

    def __init__(self, triples: Iterable[tuple[UtxoRecord, str, PrivateKey]] = (), *, unread: Iterable[str] = ()):
        super().__init__(triples)
        self.unread: tuple[str, ...] = tuple(unread)


def _server_name(client: object) -> str:
    """The server a scan was reading from, for an error: its URL with any credential, path or query
    removed, or a generic name for a client that does not expose one."""
    url = getattr(client, "active_url", None)
    if url is None:
        urls = getattr(client, "_urls", None)
        url = urls[0] if isinstance(urls, (list, tuple)) and len(urls) == 1 else None
    if not isinstance(url, str):
        return "the ElectrumX server"
    return f"ElectrumX server {redacted_url(url)}"


def raise_if_reads_failed(triples: object, shortfall: str) -> None:
    """Raise :class:`NetworkError` if *triples* came from a collection that could not read everything.

    Call it where a partial collection turned out to be NOT enough, just before reporting
    the shortfall. When every read answered (or *triples* is a plain list from a wallet that
    does not report reads), it returns and the caller reports the shortfall as usual.
    """
    unread = getattr(triples, "unread", ())
    if unread:
        raise NetworkError(
            f"{shortfall}, but {len(unread)} of this wallet's address reads failed, so what those "
            "addresses hold was not counted — this is not a shortfall to fund. Retry, or use a "
            "different ElectrumX endpoint."
        )


def refuse_unbounded_scan(client: object, change: int, index: int, *, gap_limit: int = _GAP_LIMIT) -> None:
    """Raise :class:`NetworkError` once a gap-limit scan has reached :data:`_MAX_SCAN_ADDRESSES_PER_CHAIN`.

    Shared by :meth:`HdWallet._scan_chain` and the watch-only scan in
    :mod:`pyrxd.agent.discover`, so both stop at the same depth with the same message (#772).
    The cap is read from this module at call time.
    """
    if index >= _MAX_SCAN_ADDRESSES_PER_CHAIN:
        raise NetworkError(
            f"{_server_name(client)} reported history for {_MAX_SCAN_ADDRESSES_PER_CHAIN:,} "
            f"{'change' if change else 'receive'} addresses without the {gap_limit}-address "
            "unused gap that ends a wallet scan; refusing to keep deriving. A server that "
            "claims history everywhere is misbehaving: use a different ElectrumX endpoint."
        )


@dataclass
class AddressRecord:
    address: str
    change: int  # 0 = external, 1 = internal
    index: int
    used: bool


@dataclass
class HdWallet:
    """BIP44 HD wallet for Radiant with gap-limit discovery and encrypted persistence.

    Attributes
    ----------
    account:
        BIP44 account index (usually 0).
    coin_type:
        BIP44 coin type (read-only property; back-store ``_coin_type``
        is set at construction and never mutated). 512 is SLIP-0044 spec
        for Radiant (default, also Tangem); 0 matches Photonic and
        Electron-Radiant; 236 matches pre-#14 pyrxd. Persisted in the
        wallet file and validated on load. Read-only because mutating
        it post-construction would desync from the already-derived
        ``_xprv`` and silently route subsequent addresses to a
        different path (closes SEV-2 red-team finding).
    external_tip:
        Highest derived index on external chain (change=0).
    internal_tip:
        Highest derived index on internal chain (change=1).
    addresses:
        ``{path_key: AddressRecord}`` where path_key is ``f"{change}/{index}"``.
    """

    _seed: SecretBytes = field(repr=False)
    account: int = 0
    _coin_type: int = field(default_factory=lambda: _COIN_TYPE)
    external_tip: int = 0
    internal_tip: int = 0
    addresses: dict[str, AddressRecord] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Validate coin_type and seal it against post-construction mutation.

        Closes two SEV-1 patch-on-patch findings:
          - Direct ``HdWallet(_coin_type=-99)`` previously bypassed
            ``_resolve_coin_type``; ``__post_init__`` re-runs the same
            validator so every code path that constructs a wallet hits
            it.
          - ``wallet._coin_type = X`` and ``wallet.__dict__['_coin_type']
            = X`` were not blocked by the read-only property because
            they target the underscored backing field directly. The
            ``_initialized`` sentinel flag activates the
            ``__setattr__`` guard at the end of construction; from
            that point on, any write to ``_coin_type`` raises.
        """
        _validate_coin_type(self._coin_type, source="HdWallet constructor")
        _validate_account(self.account, source="HdWallet constructor")
        # Seal the field. Other dataclass attributes (external_tip,
        # internal_tip, addresses) remain mutable — gap scanning and
        # next_receive_address need to update them. Only _coin_type
        # is sealed.
        object.__setattr__(self, "_initialized", True)

    def __setattr__(self, name: str, value: object) -> None:
        """Block post-construction mutation of ``_coin_type``.

        Raises ``AttributeError`` for ``_coin_type`` writes after
        ``__post_init__`` has set the sentinel. All other attributes
        remain mutable. Bypasses (``object.__setattr__``,
        ``__dict__`` manipulation, ``dataclasses.replace``) still work
        — this is a guardrail against honest mistakes, not a
        sandboxing primitive.
        """
        if name == "_coin_type" and getattr(self, "_initialized", False):
            raise AttributeError(
                "HdWallet._coin_type is read-only after construction. "
                "Mutating it would desync from the already-derived "
                "_xprv and silently route subsequent addresses to a "
                "different path. Construct a new wallet via "
                "HdWallet.from_mnemonic(..., coin_type=...) instead."
            )
        object.__setattr__(self, name, value)

    @property
    def coin_type(self) -> int:
        """BIP44 coin type this wallet was constructed with. Read-only.

        Read-only because mutating it post-construction would desync
        from the already-derived ``_xprv``; subsequent address
        derivations would still happen at the original path while the
        persisted JSON would advertise the new path. The
        ``__setattr__`` override blocks ``wallet._coin_type = X``;
        the property blocks ``wallet.coin_type = X``.
        """
        return self._coin_type

    @property
    def _xprv(self) -> Xprv:
        """The account-level extended private key, **re-derived transiently** from the
        seed on every access — it is NEVER stored as a long-lived field (hardening #8 /
        threat-model gap #5, H1).

        Why a property and not a stored field: the BIP39 seed lives in a scrubbable
        :class:`SecretBytes` (``zeroize`` memsets it), but an ``Xprv``'s private bytes are
        immutable ``bytes`` plus copies inside libsecp256k1's C memory, which CPython
        cannot overwrite in place. Holding the account xprv for the whole unlock window
        therefore left a non-erasable long-lived secret. Re-deriving it per operation
        (``master_xprv_from_seed`` → hardened ``m/44'/coin'/account'``) means the only
        resident long-lived secret is the scrubbable seed; each derived xprv is a local
        that is GC-eligible the moment the caller is done. The re-derivation is
        byte-for-byte identical to the previously-stored xprv (proved in
        ``tests/test_hd_wallet.py``), so callers are unaffected.

        Cost: one HMAC-SHA512 + the hardened path walk per access — microseconds, but it is NOT
        free in a loop. Hot paths (gap-limit scans, multi-input signing) bind it once into a local
        and reuse that for the operation — see ``_account_xprv``/``_derive_address``/``_privkey_for``
        below — never holding it beyond the operation.
        """
        if getattr(self, "_zeroed", False):
            # Match SecretBytes' post-scrub signal (KeyMaterialError), so a caller catching the
            # documented "secret accessed after zeroize" type sees the locked-wallet raise too.
            raise KeyMaterialError("wallet is locked/zeroized; re-create it from the mnemonic to sign")
        # The path is ALWAYS the canonical m/44'/<coin>'/<account>' — _parse_radiant_path
        # normalises any configured path to that shape, so reconstructing it here matches
        # what from_mnemonic/load derived (the env override only ever changes the coin int).
        master = master_xprv_from_seed(self._seed.unsafe_raw_bytes())
        account_xprv = ckd(master, self.account_path)
        if not isinstance(account_xprv, Xprv):  # pragma: no cover - private seed + hardened path => Xprv
            raise KeyMaterialError("account derivation did not yield a private xprv")
        return account_xprv

    # ------------------------------------------------------------------
    # Construction

    @classmethod
    def from_mnemonic(
        cls,
        mnemonic: str,
        passphrase: str = "",  # nosec B107 — BIP39 passphrase, not a hardcoded password
        account: int = 0,
        coin_type: int | None = None,
        *,
        normalize: bool = True,
    ) -> HdWallet:
        """Create a fresh wallet from a BIP39 mnemonic.

        *coin_type* selects the BIP44 derivation path:
          - ``None`` (default) uses the module-level configured coin type
            (env var ``RXD_PY_SDK_BIP44_DERIVATION_PATH``, or SLIP-0044's
            512 if unset).
          - ``512`` is SLIP-0044 Radiant (also Tangem).
          - ``0`` matches Photonic and Electron-Radiant — pass this when
            restoring a mnemonic from those wallets.
          - ``236`` matches pre-#14 pyrxd wallets.

        The chosen coin type is recorded on the wallet and persisted in
        the wallet file; subsequent :meth:`load` calls validate it.

        *normalize* controls BIP39 NFKD normalization — see
        :func:`~pyrxd.hd.bip39.seed_from_mnemonic`. Leave it ``True`` unless
        you are recovering funds from a wallet created before 0.12.0 using a
        **non-ASCII passphrase**, which pyrxd then hashed unnormalized. Wrong
        for every other case: it derives a wallet no other BIP39
        implementation can reproduce.
        """
        # Only the coin type is needed — the _xprv property reconstructs the canonical path from
        # _coin_type + account; the path string is no longer used here.
        _, resolved_coin_type = _resolve_coin_type(coin_type)
        seed = seed_from_mnemonic(mnemonic, passphrase=passphrase, normalize=normalize)
        # The account xprv is NOT stored — the _xprv property re-derives it from this seed
        # on demand (hardening #8/H1). _coin_type + account fully determine the path.
        return cls(
            _seed=SecretBytes(seed),
            account=account,
            _coin_type=resolved_coin_type,
        )

    @classmethod
    def load(
        cls,
        path: Path,
        mnemonic: str,
        passphrase: str = "",  # nosec B107 — BIP39 passphrase, not a hardcoded password
        coin_type: int | None = None,
        *,
        normalize: bool = True,
    ) -> HdWallet:
        """Load a previously saved wallet from *path*.

        The mnemonic is needed to derive the decryption key. Raises
        :class:`FileNotFoundError` if *path* does not exist — a typo'd
        path will not silently produce an empty wallet that subsequently
        overwrites a real wallet on save. Callers that explicitly want
        the create-on-missing behavior should use :meth:`load_or_create`.

        *coin_type* (optional) is validated against the value persisted
        in the wallet file. A mismatch raises :class:`ValidationError` —
        this catches the silent-empty-wallet failure mode where a
        default change between pyrxd versions would otherwise have the
        loaded wallet derive at a different path than it was saved at.
        Pass ``None`` (default) to accept whatever was persisted.

        *normalize* controls BIP39 NFKD normalization of the mnemonic and
        passphrase — see :func:`~pyrxd.hd.bip39.seed_from_mnemonic`. It
        matters here because the derived seed is also the wallet file's
        AES-GCM decryption key: a wallet saved by pyrxd before 0.12.0 with
        a **non-ASCII passphrase** was encrypted under the old,
        unnormalized seed, and can only be decrypted by reproducing that
        seed with ``normalize=False``. Leave the default ``True`` for
        every other case. Loading never guesses the mode: a GCM failure
        raises rather than silently retrying with the other seed, so the
        legacy mode is only ever entered by explicit opt-in.
        """
        if not path.exists():
            raise FileNotFoundError(
                f"Wallet file not found: {path}. Use HdWallet.load_or_create(...) "
                f"if you intended to create a new wallet on this path."
            )
        return cls._load_existing(path, mnemonic, passphrase, coin_type, normalize=normalize)

    @classmethod
    def load_or_create(
        cls,
        path: Path,
        mnemonic: str,
        passphrase: str = "",  # nosec B107 — BIP39 passphrase, not a hardcoded password
        account: int = 0,
        coin_type: int | None = None,
        *,
        normalize: bool = True,
    ) -> HdWallet:
        """Load a wallet from *path*, or build a fresh one if the file is missing.

        Spelled separately from :meth:`load` so the create-on-missing
        intent is explicit at the call site. A common safety failure
        with the old single-load API was that a typo in *path* would
        produce an empty wallet that subsequently overwrote the real
        wallet on save.

        *coin_type* applies to both branches: when loading, it is
        validated against the persisted value; when creating, it is the
        coin type the new wallet uses.

        *normalize* also applies to the load branch — see :meth:`load` for
        why it matters there (the seed doubles as the wallet file's
        decryption key). ``False`` is a fund-recovery escape for
        pre-0.12.0 wallets with non-ASCII passphrases.

        Raises:
            ValidationError: if *path* does not exist and ``normalize=False``.
                The legacy seed mode exists solely to reach funds already held
                under a pre-0.12.0 wallet; there is nothing to recover at a path
                that has no wallet on it. Creating one there instead would mint a
                brand-new, permanently non-conformant wallet whose mnemonic no
                other BIP39 implementation can restore — and the likeliest way to
                land in that branch is a typo in *path*, which is exactly the
                failure ``load_or_create`` was split out to make visible.
        """
        if path.exists():
            return cls._load_existing(path, mnemonic, passphrase, coin_type, normalize=normalize)
        if not normalize:
            raise ValidationError(
                f"refusing to CREATE a wallet at {path} with normalize=False. "
                "No wallet file exists there, and normalize=False is a recovery mode for "
                "wallets created before 0.12.0 — a new wallet made this way would derive "
                "from an unnormalized seed that no other BIP39 wallet reproduces. "
                "Check the path for a typo; to create a new wallet here, drop normalize=False."
            )
        return cls.from_mnemonic(
            mnemonic, passphrase=passphrase, account=account, coin_type=coin_type, normalize=normalize
        )

    @classmethod
    def _load_existing(
        cls,
        path: Path,
        mnemonic: str,
        passphrase: str,
        coin_type: int | None = None,
        *,
        normalize: bool = True,
    ) -> HdWallet:
        # Mode check: refuse to load a wallet that's group/world readable.
        # ``save()`` always writes 0o600, but a user who restored from
        # backup with ``cp`` or ``rsync`` might end up with a wider
        # mode and not realize it. Catch it at load rather than silently
        # operating with a world-readable seed file.
        #
        # The mode and the bytes come from ONE descriptor (see
        # :func:`_read_wallet_file`). This used to be ``path.stat()`` on line A and
        # ``path.read_bytes()`` on line B — a check-then-use pair on a *path*, which
        # tests nothing about the file that actually gets read. Worse, the two were
        # separated by ``seed_from_mnemonic``, i.e. 2048 rounds of PBKDF2-HMAC-SHA512
        # deliberately tuned to be slow: the gap between checking the permissions and
        # reading the bytes was the single widest race window in the wallet path.
        # Anyone able to replace the path in that window had the mode gate report on a
        # file that was never read.
        raw, mode = _read_wallet_file(path)
        if mode is not None and (mode & 0o077):
            raise ValidationError(
                f"Wallet file at {path} has mode {oct(mode)}; "
                "must be 0o600 (owner-only). Run `chmod 0600 <path>` and retry."
            )

        seed = seed_from_mnemonic(mnemonic, passphrase=passphrase, normalize=normalize)

        if len(raw) < _HEADER_LEN:
            raise ValidationError("Wallet file too short to contain header")

        version = raw[0]
        if version != _FILE_VERSION_V2:
            raise ValidationError(
                f"Unsupported wallet file version: {version} (expected {_FILE_VERSION_V2}). "
                "Pre-v2 wallets used unauthenticated AES-CBC and a static KDF — "
                "re-create the wallet from mnemonic and save it under the new format."
            )

        salt = raw[1 : 1 + _SALT_LEN]
        nonce = raw[1 + _SALT_LEN : 1 + _SALT_LEN + _NONCE_LEN]
        tag = raw[1 + _SALT_LEN + _NONCE_LEN : _HEADER_LEN]
        ciphertext = raw[_HEADER_LEN:]

        enc_key = _derive_enc_key(seed, salt)
        try:
            cipher = AES.new(enc_key, AES.MODE_GCM, nonce=nonce)
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        except (ValueError, KeyError) as exc:
            # GCM tag mismatch raises ValueError; bad key length raises
            # ValueError too. Surface a single static message (no
            # context-leaking detail) — closes Stream C #4 finding pattern.
            #
            # The optional legacy-mode hint below varies ONLY on the
            # caller's own inputs (the passphrase they typed and the
            # normalize flag they passed) — never on the file contents or
            # the crypto internals — so it opens no new information
            # channel. It fires only when NFKD would actually change the
            # passphrase bytes, because for NFKD-stable (e.g. all-ASCII)
            # passphrases the two modes derive identical seeds and the
            # hint would be pure noise. Control flow stays fail-closed:
            # there is NO automatic retry under the other mode — silently
            # switching seeds on a GCM failure could mask a genuinely
            # wrong passphrase and land the user on an unexpected keyset.
            message = "Could not decrypt wallet file — wrong mnemonic, wrong passphrase, or ciphertext tampered."
            if unicodedata.normalize("NFKD", passphrase) != passphrase:
                if normalize:
                    message += (
                        " Note: this passphrase contains characters changed by NFKD normalization. "
                        "If this wallet file was created by pyrxd before 0.12.0, its encryption key "
                        "came from the old, unnormalized seed — retry with normalize=False (fund-"
                        "recovery mode; see docs/how-to/recover-funds-across-wallet-paths.md)."
                    )
                else:
                    message += (
                        " Note: normalize=False (legacy fund-recovery mode) was requested. If this "
                        "wallet file was created with the spec-conformant seed (pyrxd 0.12.0+, or "
                        "an ASCII passphrase), load it without normalize=False."
                    )
            raise ValidationError(message) from exc

        try:
            data = json.loads(plaintext.decode())
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            # Should not happen with AEAD: a tampered ciphertext would
            # have failed the tag check above. If we land here the disk
            # is corrupt or someone bypassed the AEAD layer — surface
            # explicitly, do not return a partial wallet.
            raise ValidationError("Wallet file decrypted but contains invalid JSON — disk corruption?") from exc

        try:
            account = int(data.get("account", 0))
            # The wallet file records the coin type it was saved at. Validate the
            # caller's expectation against it: a mismatch means the file was
            # created at one path and the caller is trying to load it at another,
            # which would silently derive different addresses and look like an
            # empty wallet. Surface this loudly with a fix-it message rather
            # than letting a default flip in a routine ``pip install -U`` change
            # which addresses an indexer or exchange watches.
            #
            # A missing coin_type field is a HARD ERROR (closes SEV-1 finding
            # from red-team review): silently falling back to the module default
            # would re-introduce the exact silent-default-flip footgun this
            # field was added to prevent. v2 has always written coin_type;
            # absence means the file is corrupt, hand-edited, or from a future
            # format that should bump _FILE_VERSION instead of dropping the
            # field. Either way, refuse to guess.
            if "coin_type" not in data:
                raise ValidationError(
                    f"Wallet file at {path} is missing required field 'coin_type'. "
                    "v2 wallets always persist this field; absence indicates corruption "
                    "or hand-editing. Re-create the wallet from mnemonic with an "
                    "explicit coin_type kwarg to recover."
                )
            # Validate the persisted value with the same guard as the kwarg path.
            # Closes SEV-1 from the patch-on-patch review: previously, ``int(...)``
            # was applied without type/range checks, so a hand-edited or corrupted
            # file with ``coin_type: -1`` (unhardened-sibling collision),
            # ``coin_type: true`` (silent flip to 1), ``coin_type: "0"`` (string
            # bypass), or ``coin_type: 512.0`` (silent float→int truncation) would
            # load without complaint and silently route the wallet to the wrong
            # path. The persisted value must pass the same gate as a fresh kwarg.
            persisted_coin_type = _validate_coin_type(data["coin_type"], source=f"wallet file at {path}")
            if not 0 <= account < 2**31:
                raise ValidationError(_out_of_range_account_message(path, account, persisted_coin_type))
            if coin_type is not None and coin_type != persisted_coin_type:
                raise ValidationError(
                    f"Wallet file at {path} was saved at coin type {persisted_coin_type} "
                    f"(BIP44 path m/44'/{persisted_coin_type}'/...) but you passed "
                    f"coin_type={coin_type}. Pass coin_type={persisted_coin_type} to load "
                    f"this wallet, or use a different file."
                )
            # The persisted coin_type pins the path; the _xprv property re-derives the
            # account xprv from the seed at m/44'/<persisted_coin_type>'/<account>' on
            # demand (hardening #8/H1) — this is what prevents a module-default change from
            # silently watching the wrong addresses for already-saved wallets.
            wallet = cls(
                _seed=SecretBytes(seed),
                account=account,
                _coin_type=persisted_coin_type,
                external_tip=int(data.get("external_tip", 0)),
                internal_tip=int(data.get("internal_tip", 0)),
            )
            for key, rec in data.get("addresses", {}).items():
                wallet.addresses[key] = AddressRecord(
                    address=rec["address"],
                    change=int(rec["change"]),
                    index=int(rec["index"]),
                    used=bool(rec["used"]),
                )
        except (KeyError, TypeError, ValueError) as exc:
            # AEAD makes structural corruption an "impossible" path —
            # if we land here the disk is genuinely damaged or someone
            # has bypassed the AEAD layer. Refuse to return a partial
            # wallet rather than silently dropping the malformed bits;
            # users would otherwise lose external_tip / address records
            # without any indication.
            raise ValidationError(
                "Wallet file decrypted but contains malformed wallet state — disk corruption?"
            ) from exc
        return wallet

    # ------------------------------------------------------------------
    # Persistence

    def save(self, path: Path) -> None:
        """Encrypt and atomically save wallet state to *path*.

        Atomicity & permissions
        -----------------------
        Writes via mkstemp + fchmod(0o600) + fsync + os.replace, so:
          - The file is never visible at a wider mode than 0o600 — the
            mode is set on the fd before any bytes are written.
          - A crash mid-write cannot leave a half-encrypted blob in
            place — either the old file remains, or the new
            fully-fsynced file does.

        Encryption
        ----------
        AES-256-GCM under a key derived from the BIP39 seed via scrypt
        with a per-file random salt. Tampering with the ciphertext
        breaks the GCM tag — :meth:`load` raises rather than returning
        attacker-shaped JSON.
        """
        salt = secrets.token_bytes(_SALT_LEN)
        nonce = secrets.token_bytes(_NONCE_LEN)
        enc_key = _derive_enc_key(self._seed.unsafe_raw_bytes(), salt)

        data = {
            "version": _FILE_VERSION_V2,
            "account": self.account,
            # Persist the wallet's own coin_type, not the module-level
            # default. A wallet built with coin_type=0 must save coin_type=0
            # so a subsequent load validates correctly even if the env var
            # or default has changed in the meantime.
            "coin_type": self.coin_type,
            "external_tip": self.external_tip,
            "internal_tip": self.internal_tip,
            "addresses": {
                k: {
                    "address": r.address,
                    "change": r.change,
                    "index": r.index,
                    "used": r.used,
                }
                for k, r in self.addresses.items()
            },
        }
        plaintext = json.dumps(data).encode()

        cipher = AES.new(enc_key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        blob = bytes([_FILE_VERSION_V2]) + salt + nonce + tag + ciphertext

        parent = path.parent
        parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=f".{path.name}.", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            # os.write may write fewer bytes than asked (a filling disk, a signal); the return
            # value used to be ignored, so a short write was renamed over the good wallet file.
            view = memoryview(blob)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("os.write wrote no bytes while saving the wallet file")
                view = view[written:]
            os.fsync(fd)
            fd, to_close = -1, fd  # cleared first: an interrupt must not close a reused fd number
            os.close(to_close)
            os.replace(tmp_path, path)
        except BaseException:
            # BaseException, not Exception: a Ctrl-C or SystemExit between mkstemp and the
            # rename must not leave a partial temp file holding wallet ciphertext beside it.
            if fd != -1:
                try:
                    os.close(fd)
                except OSError:
                    # Best-effort cleanup; original exception is re-raised below.
                    pass
            try:
                os.unlink(tmp_path)
            except OSError:
                # Best-effort cleanup; original exception is re-raised below.
                pass
            raise
        _fsync_dir(parent)

    # ------------------------------------------------------------------
    # Address derivation

    def _derive_address(self, change: int, index: int, account_xprv: Xprv | None = None) -> str:
        """Derive the P2PKH address at change/index on the account key.

        ``account_xprv`` lets a hot loop bind ``self._xprv`` ONCE and reuse it (the property
        re-derives the master per access; passing the cached account key restores O(1) ckd per
        index instead of a full master derivation each call). None → re-derive (the safe default).
        """
        acct = account_xprv if account_xprv is not None else self._xprv
        child = acct.ckd(change).ckd(index)
        return child.address()

    def _path_key(self, change: int, index: int) -> str:
        return f"{change}/{index}"

    # ------------------------------------------------------------------
    # Gap-limit scanning

    async def refresh(self, client: ElectrumXClient) -> int:
        """Run BIP44 gap-limit scan on both external and internal chains.

        Discovers which derived addresses have on-chain history.  Stops
        after :data:`_GAP_LIMIT` (20) consecutive unused addresses per chain.

        Network errors (a transient ElectrumX outage, a server hangup
        mid-scan) propagate to the caller as :class:`NetworkError` —
        previously they were silently treated as "address unused",
        which made a funded wallet look empty after a flaky lookup.

        An address already recorded as used is never marked unused by a
        scan, even when this server reports no history for it: a server
        that lags or indexes partially does not get to hide funds the
        wallet already knew about.

        An address counts as used when its P2PKH script hash has history,
        or, when that is empty, when any of its token script hashes does
        (:func:`_has_token_history`). A Radiant ElectrumX lists a token
        output under the token script's hash with its refs zeroed, not under
        the owner's P2PKH hash, so an address that has only received a Glyph
        token has no P2PKH history at all (#787).

        Returns the count of newly discovered used addresses.
        """
        newly_used = 0
        for change in (0, 1):
            newly_used += await self._scan_chain(client, change)
        return newly_used

    async def _scan_chain(self, client: ElectrumXClient, change: int) -> int:
        consecutive_unused = 0
        index = 0
        newly_used = 0
        # Bind the account xprv ONCE for the whole scan (the property re-derives the master per
        # access; an attacker who seeds dust on K sequential addresses forces K+gap derivations —
        # caching keeps that O(1) HMAC per index instead of a full master walk each call).
        account_xprv = self._xprv
        while consecutive_unused < _GAP_LIMIT:
            refuse_unbounded_scan(client, change, index)
            # Fetch one address at a time — correct BIP44 gap-limit semantics.
            addr = self._derive_address(change, index, account_xprv)
            pkey = self._path_key(change, index)
            # Closes N5: do NOT swallow the exception. A failed lookup
            # cannot be safely interpreted as "unused" — the seemingly-
            # empty result would mark a real funded address as
            # unused, hide it from get_balance/get_utxos, and
            # potentially cause duplicate-spend scenarios when next-
            # receive picks it again.
            hist = await client.get_history(script_hash_for_address(addr))
            old = self.addresses.get(pkey)
            # Never demote. An address this wallet already knows is used stays used even when
            # this server reports no history for it: a lagging or partial index must not hide
            # funds the wallet knew about, on this scan or any later one. (Demoting here made a
            # guard in collect_spendable protect only the first of two calls in a row.)
            was_used = old is not None and old.used
            # An address with no P2PKH history may still have received a token, listed under the
            # token script's zeroed-ref hash (#787). Ask only then: an address with P2PKH history,
            # or one already known used, is used whatever its token hashes say, so the token reads
            # are spent only on addresses that would otherwise count toward the gap.
            is_used = bool(hist) or was_used or await _has_token_history(client, addr)
            self.addresses[pkey] = AddressRecord(address=addr, change=change, index=index, used=is_used)
            if is_used:
                consecutive_unused = 0
                if not was_used:
                    newly_used += 1
            else:
                consecutive_unused += 1
            index += 1

        if change == 0:
            self.external_tip = (
                max(
                    (r.index for r in self.addresses.values() if r.change == 0 and r.used),
                    default=-1,
                )
                + 1
            )
        else:
            self.internal_tip = (
                max(
                    (r.index for r in self.addresses.values() if r.change == 1 and r.used),
                    default=-1,
                )
                + 1
            )
        return newly_used

    # ------------------------------------------------------------------
    # Public query API

    def next_receive_address(self) -> str:
        """Return the first external (change=0) address with no recorded history."""
        for idx in range(self.external_tip + _GAP_LIMIT):
            pkey = self._path_key(0, idx)
            rec = self.addresses.get(pkey)
            if rec is None or not rec.used:
                if rec is None:
                    addr = self._derive_address(0, idx)
                    self.addresses[pkey] = AddressRecord(address=addr, change=0, index=idx, used=False)
                else:
                    addr = rec.address
                return addr
        # Extend if all known addresses are used (edge case)
        idx = self.external_tip + _GAP_LIMIT
        addr = self._derive_address(0, idx)
        self.addresses[self._path_key(0, idx)] = AddressRecord(address=addr, change=0, index=idx, used=False)
        return addr

    def known_addresses(self, *, change: int | None = None) -> list[AddressRecord]:
        """Return all known address records, optionally filtered by chain."""
        recs = list(self.addresses.values())
        if change is not None:
            recs = [r for r in recs if r.change == change]
        return recs

    async def _read_per_address(
        self,
        used: list[AddressRecord],
        read: Callable[[str], Awaitable[object]],
        *,
        what: str,
        strict: bool,
    ) -> list[object | None]:
        """Fan a per-address read across *used*; ``None`` marks an address that failed.

        The one place the three readers below share, because they were three
        spellings of one rule and the rule was wrong in all three. Each gathered
        its own results with ``return_exceptions=True`` and then filtered by
        ``isinstance(result, list | tuple)`` — which silently reads "this address
        could not be read" as "this address holds nothing".

        ``_scan_chain`` refuses to do that, in as many words: *"A failed lookup
        cannot be safely interpreted as 'unused'."* Two rules, one truth, and the
        half without the comment was the half that swallowed it.

        Whole-connection loss is not the interesting case — that fails every read,
        yields nothing, and the callers refuse loudly. The reachable one is
        partial: ``electrumx.py`` raises "Malformed UTXO entry in server response"
        from ``listunspent`` content validation alone, so ``get_history`` keeps
        answering and ``refresh()``'s own fail-closed gate sees a clean scan.

        ``strict`` raises instead of returning a short list. It is for callers
        whose result is a completeness CLAIM (see :meth:`send_max`). A spend's
        shortfall message is one too — "fund this wallet" is a claim about every
        address — so :meth:`collect_spendable` is strict by default. The callers
        that only need *enough* opt out (see there), because refusing them over
        one unreadable address would be a fail-closed refusal to move funds —
        worse than the partial view whenever a deadline is running — and report
        a shortfall after a failed read through :func:`raise_if_reads_failed`.
        """
        results = await asyncio.gather(*[read(r.address) for r in used], return_exceptions=True)
        failures = [r for r in results if isinstance(r, BaseException)]
        if failures:
            summary = f"{len(failures)} of {len(used)} address reads failed during {what}"
            if strict:
                raise NetworkError(
                    f"{summary} — refusing to report a partial view as a complete one. "
                    "Retry, or use a different ElectrumX endpoint."
                ) from failures[0]
            logger.warning(
                "%s; the returned view is INCOMPLETE (first error: %s: %s)",
                summary,
                type(failures[0]).__name__,
                failures[0],
            )
        return [None if isinstance(r, BaseException) else r for r in results]

    async def get_utxos(self, client: ElectrumXClient, *, strict: bool = False) -> list[UtxoRecord]:
        """Return all UTXOs across all known addresses.

        A per-address read that fails is logged and contributes nothing; pass
        ``strict=True`` to refuse a partial answer instead (see
        :meth:`_read_per_address`).
        """
        all_utxos: list[UtxoRecord] = []
        used = [r for r in self.addresses.values() if r.used]
        if not used:
            return []
        results = await self._read_per_address(
            used,
            lambda address: client.get_utxos(script_hash_for_address(address)),
            what="get_utxos",
            strict=strict,
        )
        for result in results:
            if isinstance(result, list):
                all_utxos.extend(result)
        return all_utxos

    async def get_balance(self, client: ElectrumXClient, *, strict: bool = False) -> int:
        """Return total confirmed + unconfirmed satoshis across all known addresses.

        Uses ``ElectrumXClient.get_balance`` per address.  Call ``refresh()``
        first to ensure the address set is current.

        A per-address read that fails is logged and contributes zero — so the
        total is a LOWER BOUND, not a balance. Pass ``strict=True`` when the
        number is being shown to somebody or compared against a threshold.
        """
        used = [r for r in self.addresses.values() if r.used]
        if not used:
            return 0
        results = await self._read_per_address(
            used,
            lambda address: client.get_balance(script_hash_for_address(address)),
            what="get_balance",
            strict=strict,
        )
        total = 0
        for result in results:
            if isinstance(result, tuple) and len(result) == 2:
                confirmed, unconfirmed = result
                total += int(confirmed) + int(unconfirmed)
        return total

    # ------------------------------------------------------------------
    # Spending — Cut 1A of v0.3 wallet/CLI plan.
    #
    # Mirrors RxdWallet.send / send_max but signs each input with the
    # per-UTXO derived key (BIP44 m/44'/512'/account'/change/index). The
    # fee uses the same two-pass trial→measure→rebuild pattern that
    # RxdWallet uses; see test_preimage.py for the stale-signature
    # pitfall that motivated the reset between passes.

    def _privkey_for(self, change: int, index: int, account_xprv: Xprv | None = None) -> PrivateKey:
        """Return the PrivateKey at ``m/.../change/index`` from the account xprv.

        ``account_xprv`` lets a multi-input signing loop bind ``self._xprv`` ONCE and reuse it
        (avoids re-deriving the master per input); None → re-derive (the safe default)."""
        acct = account_xprv if account_xprv is not None else self._xprv
        return acct.ckd(change).ckd(index).private_key()

    # ------------------------------------------------------------------
    # Public signing seam (used by the signing agent, so it does not reach
    # into private attributes — security-panel M2). Derive-only + zeroize;
    # never exports key material.

    def account_xpub(self) -> Xpub:
        """The account-level xpub (watch-only safe; no private key)."""
        return self._xprv.xpub()

    @property
    def account_path(self) -> str:
        """This wallet's BIP44 account path, e.g. ``m/44'/512'/0'``.

        Single source of truth for the string several callers used to build
        inline. The ``_xprv`` property derives from exactly this path.
        """
        return f"m/44'/{self._coin_type}'/{self.account}'"

    def master_fingerprint(self) -> bytes:
        """The BIP32 **master** key fingerprint: ``hash160(master pubkey)[:4]``.

        This is what an output-script descriptor's key-origin field wants, and
        it is NOT ``account_xpub().fingerprint`` — that attribute is the
        *parent* fingerprint (payload bytes 5:9), i.e. the fingerprint of
        ``m/44'/<coin>'``, one level up. The two values differ for every
        account at depth > 1.

        The distinction matters because using the parent fingerprint produces
        a descriptor that still derives the correct addresses, so nothing
        appears broken — but it misidentifies the key's origin, and any
        consumer that later tries to match the descriptor to a signing device
        (or to another descriptor from the same seed) will fail to.

        Public (no private material leaves): the return value is a truncated
        hash of a public key.
        """
        if getattr(self, "_zeroed", False):
            raise KeyMaterialError("wallet is locked/zeroized; re-create it from the mnemonic")
        master = master_xprv_from_seed(self._seed.unsafe_raw_bytes())
        return master.public_key().hash160()[:4]

    def descriptors(self, *, checksum: bool = False) -> AccountDescriptors:
        """Output-script descriptors for this account's receive + change chains.

        Watch-only safe: the descriptors embed the account **xpub**, never the
        xprv or the seed. Note that an xpub still discloses every address this
        wallet will ever derive on both chains — a larger privacy surface than
        handing out a single address.

        *checksum* appends the BIP380 suffix. Off by default because Radiant
        Core rejects the checksummed form; see
        :mod:`pyrxd.hd.descriptor`.
        """
        return account_descriptors(
            self.account_xpub(),
            master_fingerprint=self.master_fingerprint(),
            account_path=self.account_path,
            checksum=checksum,
        )

    def privkey_for(self, change: int, index: int) -> PrivateKey:
        """Derive the signing key at ``change/index`` (public seam over ``_privkey_for``)."""
        return self._privkey_for(change, index)

    def derive_address(self, change: int, index: int) -> str:
        """Derive the P2PKH address at ``change/index`` (public seam)."""
        return self._derive_address(change, index)

    def privkey_for_address(self, address: str) -> PrivateKey:
        """Derive the signing key for an address this wallet derives.

        The path is looked up in ``self.addresses`` first. An address not recorded there
        is searched for locally, with no network: both chains, from index 0 to
        :data:`_GAP_LIMIT` past the highest index the wallet knows on that chain. A
        wallet file records only what something saved, and ``pyrxd wallet new`` saves
        before it derives a single address, so without the search a new wallet could not
        find the key for its own first receive address. On regtest that stranded a new
        wallet's Glyph commit: ``glyph resume-mint`` refused to reveal it.

        Added for :class:`pyrxd.glyph.mint.GlyphMinter`, which must re-derive the key
        that spends a Glyph commit output after a crash. It deliberately does not
        persist the key, only the funding address, so it needs address → key. Keeping
        that lookup here also keeps the minter's wallet contract down to two methods
        (:meth:`collect_spendable` and this one), which is what makes it practical to
        drive the minter with a non-HD wallet in a test or a dev script.

        :raises ValidationError: if the address is not one this wallet derives within
            that window — the caller has the wrong wallet (or an address past the gap
            limit), and signing with a key that hashes to a different PKH would produce
            a transaction the network rejects.
        """
        change, index = self._path_for_address(address)
        return self._privkey_for(change, index)

    def _path_for_address(self, address: str) -> tuple[int, int]:
        """``(change, index)`` of *address*: a recorded one, else one derived in the gap window.

        The window is the one a gap-limit scan covers: on each chain, :data:`_GAP_LIMIT`
        indices past the highest index this wallet knows (recorded, or below its tip). It
        is searched without recording anything, so a lookup never changes the wallet.
        """
        for rec in self.addresses.values():
            if rec.address == address:
                return rec.change, rec.index
        account_xprv = self._xprv
        for change, tip in ((0, self.external_tip), (1, self.internal_tip)):
            known = {rec.index for rec in self.addresses.values() if rec.change == change}
            stop = max(max(known, default=-1) + 1, tip) + _GAP_LIMIT
            chain_xprv = account_xprv.ckd(change)
            for index in range(stop):
                if index not in known and chain_xprv.ckd(index).address() == address:
                    return change, index
        raise ValidationError(
            f"address {address} is not known to this wallet: it is not recorded, and neither chain derives it "
            f"within {_GAP_LIMIT} addresses past the highest index this wallet knows"
        )

    def zeroize(self) -> None:
        """Scrub the seed and mark the wallet dead; it cannot derive or sign after.

        Hardening #8/H1: the account xprv is NO LONGER stored long-lived — the ``_xprv``
        property re-derives it transiently from the seed per operation — so the ONLY
        resident long-lived secret is this 64-byte seed, which lives in a
        :class:`SecretBytes` and IS memset here. Setting ``_zeroed`` (matching
        ``SecretBytes._zeroed``) makes the ``_xprv`` property fail closed (rather than silently
        re-deriving a garbage key from the now-zeroed seed). Any account-xprv copies that existed
        only during an in-flight derivation are short-lived locals (GC-eligible immediately, never
        held across the unlock window); their residency until the pages are reused is bounded by
        the agent's best-effort process hygiene (``mlock`` / ``PR_SET_DUMPABLE 0`` / no core
        dumps), NOT a guaranteed erase — do not over-state it as "erased".
        """
        self._seed.zeroize()
        # Bypass the __setattr__ guard (it only blocks _coin_type, but be explicit).
        object.__setattr__(self, "_zeroed", True)

    def _next_change_index(self) -> int:
        """Return the next unused internal-chain index for change outputs.

        Picks the lowest internal index whose ``AddressRecord.used`` is
        False, falling back to ``internal_tip`` if all known indices are
        used. The returned index is NOT marked used here — the wallet
        only flips the bit after a subsequent ``refresh()`` confirms
        chain history.
        """
        for idx in range(self.internal_tip + _GAP_LIMIT):
            pkey = self._path_key(1, idx)
            rec = self.addresses.get(pkey)
            if rec is None or not rec.used:
                if rec is None:
                    addr = self._derive_address(1, idx)
                    self.addresses[pkey] = AddressRecord(address=addr, change=1, index=idx, used=False)
                return idx
        # Edge case: every known internal index is used. Extend.
        return self.internal_tip + _GAP_LIMIT

    def _build_utxo_input(self, utxo: UtxoRecord, address: str, privkey: PrivateKey) -> TransactionInput:
        """Build a signable TransactionInput for *utxo* spending *address*.

        Mirrors :meth:`RxdWallet._make_input` but parameterizes the
        signing key (different per address in HD wallets).
        """
        if utxo.value <= 0:
            raise ValidationError("UTXO value must be positive")

        locking = P2PKH().lock(address)
        tx_input = TransactionInput(
            source_txid=utxo.tx_hash,
            source_output_index=utxo.tx_pos,
            unlocking_script_template=P2PKH().unlock(privkey),
        )
        tx_input.satoshis = utxo.value
        tx_input.locking_script = locking

        # Stub source-tx so fee()/preimage() can read this output's value.
        stub_out = TransactionOutput(locking, utxo.value)
        vout = utxo.tx_pos

        class _SrcTx:
            outputs = {vout: stub_out}

        tx_input.source_transaction = _SrcTx()
        return tx_input

    async def collect_spendable(
        self, client: ElectrumXClient, *, strict: bool = True, include_tokens: bool = False
    ) -> Spendable:
        """Return ``(utxo, address, privkey)`` triples for every UTXO across known addresses.

        Address→key mapping is preserved so signing works correctly per UTXO.

        By default it reads each address's P2PKH script hash only, and a Radiant ElectrumX
        lists a Glyph token output there NOT AT ALL: it lists it under the token script's
        hash with its refs zeroed (:func:`~pyrxd.network.electrumx.script_hash_for_output`,
        measured against both public mainnet servers on 2026-09-29). So the default result
        is the wallet's plain outputs, which is what a plain-RXD spend wants.
        ``include_tokens=True`` also reads every used address's owned token script hashes
        (:func:`~pyrxd.glyph.scanner.owned_token_script_hashes`, the ones ``glyph list``
        reads) and adds what they list. It is for a caller looking for a token to spend:
        without it ``transfer-nft`` and ``transfer-ft`` reported a token ``glyph list`` had
        just shown as "not held by this wallet". A caller that takes both kinds from the
        result must still check each output's on-chain script before spending it as one
        kind or the other (:func:`pyrxd.glyph.transfer.find_plain_rxd_utxo` does), because
        the listing is the server's word.

        Runs the gap-limit scan (:meth:`refresh`) first, every call. An address is
        read here only once it is marked ``used``, only the scan marks it, and the
        mark is not something a caller can be trusted to have made: before this,
        every CLI spend command but ``wallet send`` / ``wallet sweep`` collected
        from a wallet nobody had scanned, so a freshly created, funded wallet
        reported nothing to spend (#759). Scanning on every call, not once per
        wallet, is deliberate too: a command that spends twice (a mint's commit,
        then its reveal) needs the change address the first spend just used. A
        scan that cannot read an address raises :class:`NetworkError` rather than
        reading it as unused (see :meth:`refresh`).

        ``strict`` (the default) raises :class:`NetworkError` when any address's
        UTXO read fails, instead of returning what the other addresses answered.
        Almost every caller turns a short result into a claim about the whole
        wallet — "fund this wallet", "no spendable UTXOs", "not held by this
        wallet" — and after a failed read that claim is false: ``pyrxd mark``
        printed "fund this wallet" when ``get_utxos`` failed for the one funded
        address. ``strict=False`` returns the partial view, LOGS the failed reads
        and names them in :attr:`Spendable.unread`; it is for a caller that only
        needs *enough* (:meth:`send`, ``pyrxd wallet send``, ``pyrxd swap
        cancel``), which must go through :func:`raise_if_reads_failed` before it
        reports that what it read is not enough. The scan above fails closed
        either way.
        """
        # An address already known to be used stays used through the scan even if this server
        # reports no history for it (_scan_chain never demotes), so a lagging or partial index
        # cannot hide funds the wallet knew about, on this call or the next.
        await self.refresh(client)
        used = [rec for rec in self.addresses.values() if rec.used]
        if not used:
            return Spendable()

        # Fan out one get_utxos call per used address; preserve the
        # address (and therefore the key derivation path) per result.
        if include_tokens:
            # Lazy, as in _has_token_history: pyrxd.glyph is a heavier import than this module.
            from ..glyph.scanner import owned_token_script_hashes
            from ..security.types import Hex20

            async def _read(address: str) -> list[UtxoRecord]:
                # One address's reads succeed or fail together, so a failed token read marks
                # the whole address unread rather than leaving its tokens silently out.
                utxos = list(await client.get_utxos(script_hash_for_address(address)))
                for script_hash in owned_token_script_hashes(Hex20(address_to_public_key_hash(address))):
                    utxos.extend(await client.get_utxos(script_hash))
                return utxos

        else:

            async def _read(address: str) -> list[UtxoRecord]:
                return await client.get_utxos(script_hash_for_address(address))

        results = await self._read_per_address(used, _read, what="collect_spendable", strict=strict)

        # Bind the account xprv once for the whole collection (avoid re-deriving the master per
        # used address — see _scan_chain).
        account_xprv = self._xprv
        triples: list[tuple[UtxoRecord, str, PrivateKey]] = []
        unread: list[str] = []
        for rec, result in zip(used, results, strict=True):
            if not isinstance(result, list):
                unread.append(rec.address)  # already logged by _read_per_address
                continue
            privkey = self._privkey_for(rec.change, rec.index, account_xprv)
            for utxo in result:
                triples.append((utxo, rec.address, privkey))
        return Spendable(triples, unread=unread)

    def build_send_tx(
        self,
        triples: list[tuple[UtxoRecord, str, PrivateKey]],
        to_address: str,
        photons: int,
        *,
        fee_rate: int = DEFAULT_FEE_RATE,
        allow_below_relay_floor: bool = False,
        allow_overpay: bool = False,
        change_address: str | None = None,
    ) -> Transaction:
        """Build and sign a P2PKH transfer from HD UTXOs to *to_address*.

        Pure offline operation. Mirrors :meth:`RxdWallet.build_send_tx`
        but accepts (utxo, address, privkey) triples so each input is
        signed by the correct HD-derived key.

        ``change_address`` defaults to the next unused internal index;
        callers can override (e.g. to keep change on the external chain
        for a single-address-style wallet).

        ``fee_rate`` is refused below Radiant's effective relay floor unless
        ``allow_below_relay_floor`` is set — the deliberate opt-out for regtest
        and chains you control. Unlike :class:`~pyrxd.wallet.RxdWallet`, the rate
        arrives per CALL here, so this is where it has to be judged.

        ``allow_overpay`` is the mirror opt-out for a rate above the overpay
        ceiling. A ceiling with no reachable override is its own fund-safety bug:
        a caller who genuinely means a high rate would be refused outright, and
        Radiant has neither RBF nor CPFP, so a refusal during a timelock race
        costs the funds the ceiling was protecting.
        """
        if not isinstance(photons, int) or isinstance(photons, bool):
            raise ValidationError("photons must be int")
        if photons <= 0:
            raise ValidationError("photons must be > 0")
        if photons < DUST_THRESHOLD:
            raise ValidationError(
                f"photons ({photons}) is below pyrxd's {DUST_THRESHOLD}-photon send-policy floor. "
                "This is a pyrxd guard against uneconomic outputs, NOT a Radiant rule: the chain "
                "accepts any output of 1 photon or more."
            )
        if not validate_address(to_address):
            raise ValidationError("to_address is not a valid P2PKH address")
        if not isinstance(fee_rate, int) or isinstance(fee_rate, bool) or fee_rate <= 0:
            raise ValidationError("fee_rate must be a positive int")
        # See RxdWallet.__init__: `required_fee` binds the caller's rate and nothing
        # else, so a sub-floor rate has to be refused HERE or not at all.
        assert_fee_rate_clears_relay_floor(
            fee_rate,
            what="HdWallet.build_send_tx",
            allow_below_relay_floor=allow_below_relay_floor,
            allow_overpay=allow_overpay,
            error_type=ValidationError,
        )
        if not triples:
            raise_if_reads_failed(triples, "no UTXOs to send from")
            raise ValidationError("Insufficient funds: no UTXOs supplied")

        if change_address is None:
            change_idx = self._next_change_index()
            change_address = self._derive_address(1, change_idx)
        elif not validate_address(change_address):
            raise ValidationError("change_address is not a valid P2PKH address")

        # Greedy descending-by-value selection (shared algorithm; see greedy_select_count).
        sorted_triples = sorted(triples, key=lambda t: t[0].value, reverse=True)

        recipient_script = P2PKH().lock(to_address)
        change_script = P2PKH().lock(change_address)

        # Cushion constants shared with ``RxdWallet`` — including the per-input signature
        # slack the FEE is sized with. Budgeting a bare 148/input left selection
        # ``3n - 2`` bytes short of the fee it was about to be charged, so the build
        # raised "Insufficient funds after fee" with UTXOs still unselected.
        per_input_fee_cushion = SELECTION_INPUT_BYTES * fee_rate
        base_fee_cushion = SELECTION_BASE_BYTES * fee_rate
        try:
            n_selected = greedy_select_count(
                [t[0].value for t in sorted_triples],
                photons,
                base_cushion=base_fee_cushion,
                per_input_cushion=per_input_fee_cushion,
            )
        except ValidationError:
            raise_if_reads_failed(triples, f"the UTXOs read cannot fund {photons:,} photons")
            raise

        # Trial pass. The cushion is an ESTIMATE and ``fee`` is a MEASUREMENT; where they
        # disagree, take one more UTXO and measure again rather than refusing a send the
        # caller's coins can cover. Terminates: every pass returns or consumes a UTXO.
        selected: list[tuple[UtxoRecord, str, PrivateKey]]
        while True:
            selected = sorted_triples[:n_selected]
            total_in = sum(t[0].value for t in selected)
            inputs = [self._build_utxo_input(u, addr, pk) for u, addr, pk in selected]
            trial_change = max(DUST_THRESHOLD, total_in - photons - base_fee_cushion)
            trial_outputs = [
                TransactionOutput(recipient_script, photons),
                TransactionOutput(change_script, trial_change),
            ]
            trial_tx = Transaction(tx_inputs=inputs, tx_outputs=trial_outputs)
            trial_tx.sign()
            # Pad by the most a signature can grow between the trial and final passes —
            # they sign different messages, so their DER lengths differ. See
            # :mod:`pyrxd.fee_sizing`; without this the fee pays for the TRIAL bytes.
            trial_size = trial_size_with_slack(trial_tx.byte_length(), len(inputs))
            fee = required_fee(trial_size, fee_rate)
            if total_in >= photons + fee:
                break
            if n_selected >= len(sorted_triples):
                raise_if_reads_failed(triples, f"the UTXOs read cannot fund {photons:,} photons and the fee")
                raise ValidationError("Insufficient funds after fee")
            n_selected += 1

        change_value = total_in - photons - fee

        # Reset unlocking scripts so sign() rebuilds signatures over the
        # FINAL outputs, not the trial outputs (test_preimage.py).
        for inp in inputs:
            inp.unlocking_script = None

        final_outputs = [TransactionOutput(recipient_script, photons)]
        if change_value >= DUST_THRESHOLD:
            final_outputs.append(TransactionOutput(change_script, change_value))

        final_tx = Transaction(tx_inputs=inputs, tx_outputs=final_outputs)
        final_tx.sign()
        # Prove the headroom was enough rather than trust it. Dropping the change
        # output makes the transaction smaller than the fee paid for — safe — but
        # a longer final signature makes it larger, which is not, and cannot be
        # fee-bumped on Radiant. Fail closed.
        assert_tx_pays_for_itself(final_tx, fee_rate, what="HdWallet.build_send_tx", error_type=ValidationError)
        return final_tx

    def build_send_max_tx(
        self,
        triples: list[tuple[UtxoRecord, str, PrivateKey]],
        to_address: str,
        *,
        fee_rate: int = DEFAULT_FEE_RATE,
        allow_below_relay_floor: bool = False,
        allow_overpay: bool = False,
    ) -> Transaction:
        """Sweep all *triples* to *to_address* minus fee. No change output.

        ``fee_rate`` is refused below Radiant's effective relay floor unless
        ``allow_below_relay_floor`` is set, and above the overpay ceiling unless
        ``allow_overpay`` is — see :meth:`build_send_tx`. A sweep has NO change
        output, so an unintended overpay leaves entirely with the miner, which is
        why the ceiling exists; it is also why the override has to be reachable.
        """
        if not validate_address(to_address):
            raise ValidationError("to_address is not a valid P2PKH address")
        if not isinstance(fee_rate, int) or isinstance(fee_rate, bool) or fee_rate <= 0:
            raise ValidationError("fee_rate must be a positive int")
        assert_fee_rate_clears_relay_floor(
            fee_rate,
            what="HdWallet.build_send_max_tx",
            allow_below_relay_floor=allow_below_relay_floor,
            allow_overpay=allow_overpay,
            error_type=ValidationError,
        )
        if not triples:
            raise ValidationError("Insufficient funds: no UTXOs supplied")

        total_in = sum(t[0].value for t in triples)
        if total_in <= DUST_THRESHOLD:
            raise ValidationError(
                "Insufficient funds: the selected UTXOs cannot pay the amount plus fee and still clear "
                "pyrxd's send-policy floor (a pyrxd guard, not a Radiant rule)"
            )

        recipient_script = P2PKH().lock(to_address)
        inputs = [self._build_utxo_input(u, addr, pk) for u, addr, pk in triples]

        trial_tx = Transaction(
            tx_inputs=inputs,
            tx_outputs=[TransactionOutput(recipient_script, total_in - DUST_THRESHOLD)],
        )
        trial_tx.sign()
        size = trial_size_with_slack(trial_tx.byte_length(), len(inputs))
        fee = required_fee(size, fee_rate)
        out_value = total_in - fee
        if out_value < DUST_THRESHOLD:
            raise ValidationError("Insufficient funds to cover fee")

        for inp in inputs:
            inp.unlocking_script = None

        final_tx = Transaction(
            tx_inputs=inputs,
            tx_outputs=[TransactionOutput(recipient_script, out_value)],
        )
        final_tx.sign()
        # A sweep has no change output, so the headroom comes out of the payout —
        # decided once, up front, never shaved after signing. See
        # :meth:`RxdWallet.build_send_max_tx` for why that is the right trade here.
        assert_tx_pays_for_itself(final_tx, fee_rate, what="HdWallet.build_send_max_tx", error_type=ValidationError)
        return final_tx

    async def send(
        self,
        client: ElectrumXClient,
        to_address: str,
        photons: int,
        *,
        fee_rate: int = DEFAULT_FEE_RATE,
        allow_below_relay_floor: bool = False,
        allow_overpay: bool = False,
        change_address: str | None = None,
    ) -> str:
        """Fetch UTXOs, build, sign, broadcast. Returns broadcast txid.

        Raises :class:`ValidationError` on bad inputs or insufficient
        funds, :class:`NetworkError` on RPC failure.

        Collects with ``strict=False``: an amount send needs *enough*, not *all*,
        so an address whose UTXO read failed is logged and skipped rather than
        refusing a send the other addresses can fund. The gap-limit scan before it
        still fails closed. When what was read is short AND a read failed, it
        raises :class:`NetworkError` rather than calling that insufficient funds
        (:func:`raise_if_reads_failed`, inside :meth:`build_send_tx`).
        """
        triples = await self.collect_spendable(client, strict=False)
        tx = self.build_send_tx(
            triples,
            to_address,
            photons,
            fee_rate=fee_rate,
            allow_below_relay_floor=allow_below_relay_floor,
            allow_overpay=allow_overpay,
            change_address=change_address,
        )
        raw = tx.serialize()
        # Checked here as well as in ElectrumXClient.broadcast: `client` is the caller's, and a
        # client that is not a pyrxd one would otherwise hand back whatever the server said.
        return str(verified_broadcast_txid(raw, await client.broadcast(raw)))

    async def send_max(
        self,
        client: ElectrumXClient,
        to_address: str,
        *,
        fee_rate: int = DEFAULT_FEE_RATE,
        allow_below_relay_floor: bool = False,
        allow_overpay: bool = False,
    ) -> str:
        """Sweep all UTXOs to *to_address* minus fee. Returns broadcast txid.

        Collection is ``strict``: "sweep everything" is a completeness claim, and
        a sweep built from a view that silently lost an address moves *most* of
        the funds while reporting that it moved all of them. Raises
        :class:`NetworkError` if any per-address read failed — nothing is
        broadcast, and a retry (or a different endpoint) sweeps the whole set.
        Use :meth:`send` for an amount, which does not make that claim.
        """
        triples = await self.collect_spendable(client, strict=True)
        tx = self.build_send_max_tx(
            triples,
            to_address,
            fee_rate=fee_rate,
            allow_below_relay_floor=allow_below_relay_floor,
            allow_overpay=allow_overpay,
        )
        raw = tx.serialize()
        return str(verified_broadcast_txid(raw, await client.broadcast(raw)))  # as in `send`


async def _has_token_history(client: ElectrumXClient, address: str) -> bool:
    """Whether a Radiant ElectrumX lists history for any token output *address* owns.

    Reads the hashes of :func:`~pyrxd.glyph.scanner.owned_token_script_hashes`, one per owned
    token shape, in order, and stops at the first with history: an address with no token history
    costs one read per shape, and one holding a token stops at its shape. A failed read raises,
    as the P2PKH read in :meth:`HdWallet._scan_chain` does: a lookup that failed is not evidence
    the address is unused.
    """
    # Lazy: ``pyrxd.glyph`` is a heavier import than this module, so importing the wallet does
    # not load it; the first address a scan finds with no P2PKH history does.
    from ..glyph.scanner import owned_token_script_hashes
    from ..security.types import Hex20

    for script_hash in owned_token_script_hashes(Hex20(address_to_public_key_hash(address))):
        if await client.get_history(script_hash):
            return True
    return False


def _derive_enc_key(seed: bytes, salt: bytes) -> bytes:
    """Derive a 32-byte AES-256-GCM key from the BIP39 seed and a per-file salt.

    scrypt with n=2^14 puts a per-attempt CPU+memory cost on offline
    cracking even if the file salt is known. The seed itself is the
    high-entropy secret — scrypt's role here is slowing brute-force
    rather than entropy stretching.

    Closes ultrareview re-review N3 (was previously hash256(seed)[:32],
    a single SHA-256d round with no salt — a precomputed table built
    once would attack every wallet derived from the same mnemonic).
    """
    return hashlib.scrypt(
        seed,
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=128 * 1024 * 1024,
        dklen=32,
    )


def _fsync_dir(directory: Path) -> None:
    """Flush the directory entry after the rename, so the new wallet file's name survives a crash.

    Best-effort, as in :func:`pyrxd.cli.glyph_timelock_cmds._fsync_dir`: the file's bytes are
    already flushed, and some hosts (Windows, some network filesystems) cannot fsync a directory.
    """
    try:
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)
