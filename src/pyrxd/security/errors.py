"""Exception hierarchy for pyrxd.

Design rules
------------
1. No exception class in this SDK may embed raw private-key bytes, mnemonics,
   or WIF strings in its ``args``. The ``redact`` helper enforces this by
   replacing any ``str``/``bytes`` value longer than 8 characters that
   "looks like" key material with the literal ``"<redacted>"``.
2. All SDK-defined exceptions inherit from :class:`RxdSdkError`, so callers can
   catch the whole family with a single handler.
3. Call sites SHOULD construct these exceptions via ``redact`` on any
   caller-supplied value, e.g. ``raise KeyMaterialError(redact(bad_wif))``.

Redaction heuristic
-------------------
The heuristic is intentionally aggressive: anything longer than 8 chars/bytes
that is hex-only, base58-only, or high-entropy bytes is treated as potential
key material. False positives (a long error code or filename) are acceptable
— a slightly less informative error message is a much better failure mode
than a private key in a stack trace.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, ClassVar

__all__ = [
    "AbandonNotAccepted",
    "Base58Error",
    "BroadcastEchoMismatch",
    "ClaimNotConfirmed",
    "ConfirmationTimeoutError",
    "ContractExhaustedError",
    "CounterLegClaimedByCounterparty",
    "CounterLegDispositionUnknown",
    "CounterLegPayoutReverts",
    "CounterLegRefundNeedsOperator",
    "CounterLegSettledUnverified",
    "CounterLegSingleSourceAnswer",
    "CovenantError",
    "DmintError",
    "FeePoolExhaustedError",
    "FeeRejected",
    "InsufficientConfirmationsError",
    "InsufficientFundsError",
    "InvalidFundingUtxoError",
    "KeyMaterialError",
    "MaxAttemptsError",
    "NetworkError",
    "NothingToRefund",
    "PolicyRejection",
    "PoolTooSmallError",
    "PreRevealAbort",
    "PreRevealExpired",
    "RefundFeeUnaffordable",
    "RefundGasAboveCeiling",
    "RpcMethodNotFound",
    "RxdSdkError",
    "ServerInconsistencyError",
    "SpvVerificationError",
    "TlsPinMismatchError",
    "TransportError",
    "UnrecognizedDaaBytecodeError",
    "UnsupportedScriptError",
    "ValidationError",
    "redact",
]

_HEX_RE = re.compile(r"^[0-9a-fA-F]+\Z")
_BASE58_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]+\Z")


#: Every word of every BIP-39 wordlist the SDK ships, casefolded. Populated on
#: first use by :func:`_bip39_vocabulary`; ``None`` until then.
_BIP39_VOCABULARY: frozenset[str] | None = None


#: Where :mod:`pyrxd.hd.bip39` keeps its wordlists. Reached as *data*, deliberately
#: not by importing that module: this package is the SDK's dependency leaf, and
#: ``pyrxd.hd.bip39`` pulls in ``pyrxd.utils``, ``pyrxd.constants`` and from there most
#: of the tree. That is not only an architectural smell — ``task ci`` type-checks
#: ``src/pyrxd/security/`` and mypy follows function-local imports, so the import turned
#: a 5-file check into a 36-file one and reported 266 pre-existing errors from modules
#: this package has nothing to do with.
#:
#: Globbing beats naming the files: ``WordList.files`` hardcodes ``en``/``zh-cn``, so a
#: newly-shipped wordlist would be covered here automatically but not there.
#: ``tests/security/test_key_material_never_echoed.py`` pins the two together.
_WORDLIST_DIR = Path(__file__).resolve().parent.parent / "hd" / "wordlist"


def _bip39_vocabulary() -> frozenset[str]:
    """Return the shipped BIP-39 words, casefolded, or an empty set if unavailable.

    Two properties this must hold, because it runs inside exception construction:

    * **It never raises.** ``redact`` is called from ``RxdSdkError.__init__``; an
      exception raised while building an exception replaces a real error with an
      unrelated one. Any failure degrades to the shape heuristic in
      :func:`_looks_like_mnemonic`.
    * **Failure is not cached.** Only a non-empty result is memoised, so a transient
      read failure cannot silently disable this branch for the life of the process.
    """
    global _BIP39_VOCABULARY
    if _BIP39_VOCABULARY is not None:
        return _BIP39_VOCABULARY
    words: set[str] = set()
    try:
        for path in sorted(_WORDLIST_DIR.glob("*.txt")):
            words.update(path.read_text(encoding="utf-8").split())
    except Exception:
        # Deliberately broad, and it RETURNS rather than swallowing: see "never raises"
        # above. Any failure degrades this branch, it does not break the exception being
        # constructed. (No `nosec` needed — bandit's B110 is about a bare `pass`.)
        return frozenset()
    vocabulary = frozenset(word.casefold() for word in words)
    if vocabulary:
        _BIP39_VOCABULARY = vocabulary
    return vocabulary


def _looks_like_mnemonic(value: str) -> bool:
    """Return True if ``value`` looks like a BIP-39 seed phrase.

    Two branches, because neither alone is sufficient:

    1. **Shape** — >=8 space-separated alphabetic tokens carrying no uppercase.
       This is the BIP-39 lowercase convention, and it holds for wordlists this
       SDK does not ship (fr/es/it/ja/ko/cs/pt) as well as the two it does.
       It used to additionally require ``t.isascii()``, which silently exempted
       every non-Latin wordlist — ``hd/wordlist/chinese_simplified.txt`` is a
       first-class ``lang=`` option, and a Chinese mnemonic passed through
       completely unredacted. ``str.islower()`` is False for CJK (no case at all),
       so the test is "contains no uppercase" rather than "is lowercase".

    2. **Vocabulary, case-insensitively** — all tokens are real BIP-39 words.
       Branch 1 assumed a mnemonic is *written* in the case the spec stores it in.
       Operators do not: every stamped-tile steel backup product (Cryptosteel,
       Billfodl, …) is UPPERCASE-only, and phone keyboards and spreadsheets
       autocapitalise the first word. Those phrases sailed through branch 1 and
       were interpolated verbatim. The disclosure is total, not partial —
       wordlists are lowercase, so lowercasing a leaked phrase reproduces the
       mnemonic exactly.

    Branch 2 is a vocabulary test rather than a second shape test on purpose:
    simply dropping branch 1's case condition would redact every capitalised
    sentence of eight or more words, and ``redact`` runs over the args of EVERY
    exception this SDK raises. Requiring real BIP-39 words is a far narrower net.

    **What this deliberately does NOT claim.** An earlier version of this note said
    the vocabulary test "cannot match a sentence". It can, and both branches
    over-match by design — measured 2026-08-12 against the shipped 4096-word
    vocabulary (en + zh-cn):

    * Branch 1 matches any run of >= 8 lowercase alphabetic tokens, so
      ``"could not connect to the remote peer at this time"`` IS redacted.
    * Branch 2 matches a sentence built only from BIP-39 words, and English ones
      exist: ``"Client Must Supply Valid Input Before Program Can Process Order"``
      is ten words, every one on the list, and IS redacted.

    That direction of error is the intended one and is not worth narrowing. The cost
    of a false positive is one exception message reading ``<redacted>``; the cost of a
    false negative is a seed phrase in a log. A caller who needs prose to survive
    should not be passing it as a whole exception arg alongside secrets.

    **The residual gap, stated rather than left to be discovered.** An UPPERCASE or
    Title-Case phrase from a wordlist this SDK does not SHIP (fr/es/it/ja/ko/cs/pt) is
    matched by neither branch — branch 1 sees the case, branch 2 has never read those
    words — and passes through unredacted. Verified: a 12-word uppercase French
    mnemonic is not redacted. Closing it means shipping those wordlists, which is a
    packaging decision rather than a fix here; the two shipped languages and every
    lowercase phrase in any language are covered.
    """
    tokens = value.split()
    if len(tokens) < 8 or not all(t.isalpha() for t in tokens):
        return False
    if all(not t.isupper() and t == t.lower() for t in tokens):
        return True
    vocabulary = _bip39_vocabulary()
    return bool(vocabulary) and all(t.casefold() in vocabulary for t in tokens)


def _looks_like_key_material(value: str) -> bool:
    """Return True if ``value`` looks like it could be key material.

    Checks for:
      * all hex characters (private keys, hashes, ciphertext)
      * all base58 characters (WIF, addresses, mnemonic seeds in base58)
      * a BIP-39 seed phrase, in any script and any case (see
        :func:`_looks_like_mnemonic`)
    """
    # Surrounding whitespace does not make a key safe to print: `$` used to tolerate a trailing
    # newline here, and anchoring at `\Z` (#769) must not narrow what is redacted.
    stripped = value.strip()
    if _HEX_RE.match(stripped):
        return True
    if _BASE58_RE.match(stripped):
        return True
    return _looks_like_mnemonic(value)


def redact(value: Any) -> Any:
    """Return a redacted representation of ``value`` if it looks sensitive.

    * ``str`` longer than 8 chars that looks like key material -> ``"<redacted>"``
    * ``str`` of ``0x`` + more than 8 hex digits -> ``"<redacted>"``
    * ``bytes``, ``bytearray`` or ``memoryview`` longer than 8 bytes -> ``"<redacted:Nb>"``
    * other types -> returned unchanged

    .. warning::
       This matches the value as a **whole**. ``redact(wif)`` redacts; ``redact(f"bad wif
       {wif}")`` does **not** — the interpolated string is neither all-hex nor all-base58,
       so the heuristic declines and the secret passes through verbatim. So the idiom at
       the top of this module, ``raise KeyMaterialError(redact(bad_wif))``, is the *only*
       defended shape, and ``raise ValidationError(f"bad wif {wif}")`` is undefended by
       construction.

       Making this per-token instead is not the fix: nearly every English word longer than
       8 characters is also a valid base58 string (``"transaction"`` is), so per-token
       redaction would replace ordinary prose with ``<redacted>``, and it would also
       swallow the public txids that errors like :class:`ConfirmationTimeoutError`
       deliberately keep verbatim because they are the only thing that makes the failure
       actionable. The defence for the embedded shape is therefore the call-site
       discipline this module documents, enforced by
       ``tests/security/test_key_material_never_echoed.py`` — not a wider heuristic here.
    """
    if isinstance(value, (bytes, bytearray, memoryview)):
        # A key is as often held in a mutable bytearray (so it can be zeroed) or viewed through a
        # memoryview as in bytes; those used to fall through to "other types" and print verbatim.
        nbytes = value.nbytes if isinstance(value, memoryview) else len(value)
        if nbytes > 8:
            return f"<redacted:{nbytes}b>"
        return value
    if isinstance(value, str):
        if len(value) > 8 and _looks_like_key_material(value):
            return "<redacted>"
        # "0x" + hex is how the SDK's own EVM side and most tooling write a key. The prefix made
        # the value fail the all-hex test, so it passed through whole. The threshold applies to
        # the hex digits, as it does unprefixed: "0x" + 8 hex digits is kept, + 9 is redacted.
        if value.strip()[:2] in ("0x", "0X") and len(value.strip()) > 10 and _HEX_RE.match(value.strip()[2:]):
            return "<redacted>"
        return value
    return value


def _rebuild_error(cls: type[BaseException], args: tuple[Any, ...]) -> BaseException:
    """Reconstruct *cls* from its ``args`` without going through ``__init__``.

    The unpickle half of :meth:`RxdSdkError.__reduce__`. Deliberately bypasses the
    subclass constructor: several of the classes below take **keyword-only**
    arguments and derive ``args`` from them, so replaying ``args`` positionally
    (what the default ``BaseException.__reduce__`` does) cannot work. Instance
    attributes are restored separately by pickle, from the state dict.
    """
    exc = cls.__new__(cls)
    BaseException.__init__(exc, *args)
    return exc


class RxdSdkError(Exception):
    """Base class for every exception raised by pyrxd.

    Applying ``redact`` to each positional arg on construction defends against
    accidental key-material leakage when callers pass user-supplied values
    straight into the exception.
    """

    def __init__(self, *args: Any) -> None:
        super().__init__(*(redact(a) for a in args))

    def __reduce__(self) -> tuple[Any, ...]:
        """Make the whole family picklable, including keyword-only subclasses.

        ``BaseException.__reduce__`` returns ``(type(self), self.args)`` and pickle
        then calls ``type(self)(*args)``. That is wrong for any subclass whose
        constructor is keyword-only and *derives* ``args`` from those keywords —
        :class:`InsufficientConfirmationsError` and :class:`ConfirmationTimeoutError`
        both build a single message string from ``have``/``required``/…, so the replay
        raised ``TypeError: __init__() takes 1 positional argument but 2 were given``.
        That breaks ``pickle``, ``copy.copy``, and — the one that bites in production —
        re-raising an SDK exception across a ``ProcessPoolExecutor`` boundary, where the
        real error is replaced by an opaque unpickling ``TypeError``.

        Rebuilding via :func:`_rebuild_error` skips ``__init__`` entirely and restores
        ``args`` verbatim (already redacted at construction — never re-redacted, so a
        round trip is idempotent). Instance attributes ride along in the state dict,
        which pickle applies to ``__dict__`` after the call. Defined on the base class
        so a *new* subclass with keyword-only arguments is correct by default.
        """
        return (_rebuild_error, (type(self), self.args), self.__dict__.copy())


class KeyMaterialError(RxdSdkError):
    """Raised for errors touching private keys, mnemonics, or WIFs.

    Constructors raising this error MUST NOT include the offending key
    material in the message — pass a static description only.
    """


class ValidationError(RxdSdkError):
    """Raised when input fails a trust-boundary validation check."""


class Base58Error(ValidationError, ValueError):
    """A base58 / base58check string could not be decoded.

    **Never carries the offending string, or any part of it.** The decoder cannot
    know whether the thing it was handed is an address (public) or a WIF / xprv
    (spending authority), so it must assume the worst. Echoing a WIF with one
    mistyped character — a line wrap, a stray space, an ``O``/``I``/``l`` typo —
    publishes 51 of its 52 characters into terminal scrollback and any pasted bug
    report, and a few thousand checksum-verifiable candidates recover the key.
    Length, position, and the decoded prefix are all withheld for the same reason.

    Parentage is deliberately dual:

    * :class:`ValidationError` — this is a trust-boundary rejection like every
      other, and ``except RxdSdkError`` handlers must catch it.
    * :class:`ValueError` — :mod:`pyrxd.base58` and :func:`pyrxd.utils.decode_wif`
      raised bare ``ValueError`` for the SDK's whole history, and callers across
      the CLI, ``hd``, and ``gravity`` still catch that. Widening rather than
      swapping keeps every one of them working.
    """


class InsufficientFundsError(ValidationError):
    """A pre-flight value check found less funding than the operation provably needs.

    Deliberately a **subclass of** :class:`ValidationError`: the SDK already raises
    a bare ``ValidationError("Insufficient funds…")`` from ~16 sites in
    ``wallet.py``, ``hd/wallet.py``, ``agent/watch_only.py`` and
    ``btc_wallet/payment.py``, and every existing ``except ValidationError``
    handler must keep catching this. The subclass only *adds* the machine-readable
    ``available`` / ``required`` / ``shortfall`` triple so a caller can say how much
    more is needed instead of substring-matching a message.

    Not to be confused with :class:`pyrxd.transaction.transaction.InsufficientFunds`,
    which is a bare ``ValueError`` raised by the low-level transaction builder and is
    **not** part of the :class:`RxdSdkError` family. That one means "these inputs do
    not cover these outputs" at serialisation time; this one means "we checked before
    spending anything and the operation cannot succeed". The two are not
    interchangeable and neither catches the other; new library code should raise this
    one.

    Args:
        message: static description — must not embed key material.
        available: value the caller actually has, in the operation's own units.
        required: value the operation needs, same units.
    """

    def __init__(self, message: str, *, available: int | None = None, required: int | None = None) -> None:
        super().__init__(message)
        self.available = available
        self.required = required

    @property
    def shortfall(self) -> int | None:
        """``required - available`` when both are known, else ``None``."""
        if self.available is None or self.required is None:
            return None
        return self.required - self.available


class NothingToRefund(ValidationError):
    """A refund was refused BEFORE broadcast because the HTLC holds nothing to refund.

    Raised by the ERC-20 counter leg when its contract has passed its timeout, is not settled, and
    holds a zero token balance — typically a deploy whose token push failed or was never sent. The
    contract itself refuses the same call (``Erc20Htlc.refund`` reverts ``NothingToRefund``) and,
    since that revert, does NOT settle, so tokens that arrive later can still be refunded (unless
    someone settles the contract first by calling ``refund()`` while it holds a non-zero balance).

    Its own type, not a borrowed one, because the cause is specific and the right response differs
    from both neighbours: it is not "not yet mature" (:class:`NetworkError`, wait and retry) and not
    "already claimed or refunded". Nothing was sent, nothing moved, and the swap must NOT be recorded
    as refunded. A :class:`ValidationError`, so a driver stops rather than retrying: the balance only
    changes if someone pushes tokens into the contract, after which a refund works.

    ``contract_address`` is carried so the operator knows which contract to check.
    """

    def __init__(self, message: str, *, contract_address: str | None = None) -> None:
        super().__init__(message)
        self.contract_address = contract_address


class RefundGasAboveCeiling(ValidationError):
    """An EVM refund was refused BEFORE signing because ``eth_estimateGas`` says it needs more gas
    than the refund's fixed limit (#850 PR 4a).

    A refund sent anyway would run out of gas, revert, and leave the contract unsettled while the
    sender pays for the whole limit. Measured honest refunds use about 51k (ETH) and 86k (token)
    gas against the 150k limit, so an estimate above it means something about this contract, its
    refundee or the chain is not what the swap was built for. Its own type so the operator is told that, not "would
    revert" or "not yet mature". Nothing was signed or sent.
    """

    def __init__(self, message: str, *, estimate: int, ceiling: int) -> None:
        super().__init__(message)
        self.estimate = estimate
        self.ceiling = ceiling


class RefundFeeUnaffordable(ValidationError):
    """An EVM refund was refused BEFORE signing because the sender cannot hold even the ESTIMATED
    gas at the quoted ``maxFeePerGas`` (#850 PR 4a). A node would refuse the broadcast ("insufficient
    funds for gas * price + value"), which arrives as a retryable network error and would be retried
    forever. Its own type because the fix is the operator's: add ETH to the sending account. A
    :class:`ValidationError`, so a driver stops and says so rather than retrying. Nothing was signed.
    """

    def __init__(self, message: str, *, need_wei: int, have_wei: int) -> None:
        super().__init__(message)
        self.need_wei = need_wei
        self.have_wei = have_wei


class CounterLegPayoutReverts(ValidationError):
    """Our mined refund of the ETH counter leg reverted, and a refund now would revert the same way
    because the PAYOUT fails: ``TransferFailed`` (the token refused to move, for example a frozen
    address) or ``SendFailed`` (the refundee refused the ETH) (#850 PR 5b, design §2.3
    ``PAYOUT_REVERTS``). Re-sending only burns gas until that changes, so nothing is re-sent
    automatically. The contract stays unsettled and still refundable. ``reason`` is the contract
    error's name, read from one endpoint's error text."""

    def __init__(self, message: str, *, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


class CounterLegRefundNeedsOperator(ValidationError):
    """Our ETH counter-leg refund is in a state an automatic step may not fix (#850 PR 5b, design
    §3.4), and nothing more is sent until the operator has looked:

    * it MINED and failed: ran out of gas although signed at or above the current estimate, or
      reverted for a reason this does not recognise. ``taker_refund_btc(resend_reverted_refund=True)``
      sends one more refund. ``tx_hash`` is the refund that mined.
    * a transaction is pending at its nonce that is none of the refunds the record signed there (it
      may be another transaction from the same key), or a lower nonce of the key is missing so ours
      waits behind it. Nothing is replaced, and the flag does not change that. ``tx_hash`` is the
      newest refund recorded.

    ``cause`` says which: ``"mined_failed"`` (the flag applies) or ``"other_tx"`` (it does not)."""

    def __init__(self, message: str, *, tx_hash: str, cause: str = "mined_failed") -> None:
        super().__init__(message)
        self.tx_hash = tx_hash
        self.cause = cause


class CounterLegClaimedByCounterparty(ValidationError):
    """A taker's counter-leg refund failed because the counterparty CLAIMED that leg, revealing ``p``.

    **No longer raised** (#850 PR 6): ``mutual_refund`` now reads the counter leg's disposition from
    the chain first, and a claim proven there moves the record to ``SECRET_REVEALED`` instead. Kept
    so code that catches it still imports. What follows describes 0.26.x.

    Raised by ``SwapCoordinator.mutual_refund`` on a TAKER-role ETH swap, only after the claim has
    been verified from the chain: a claim tx found in the HTLC contract's logs, ``p`` scraped from
    it with ``sha256(p) == H``, and the provenance gate passed (a successful tx emitting ``p`` from
    this swap's contract). The refund can never succeed now, and the right next step is the
    opposite of retrying it: claim the RXD covenant with ``p`` before its CSV refund opens.

    Its own type because the generic failure it replaces (a preflight revert, usually a bare
    revert code) reads the same as "your refund already landed", which calls for doing nothing.
    ``tx_hash`` is the verified claim, the value to pass to ``taker_observed_reveal``.
    """

    def __init__(self, message: str, *, tx_hash: str | None = None, contract_address: str | None = None) -> None:
        super().__init__(message)
        self.tx_hash = tx_hash
        self.contract_address = contract_address


class CounterLegSettledUnverified(ValidationError):
    """A taker's counter-leg refund failed: the HTLC is already settled, and no claim was VERIFIED.

    **No longer raised** (#850 PR 6): the same situation now reads as an ``UNKNOWN`` disposition and
    raises :class:`CounterLegDispositionUnknown`. Kept so code that catches it still imports. What
    follows describes 0.26.x.

    This is NOT "refunded". The contract's ``settled`` flag says someone claimed or refunded it, and
    both emit an event, so an honest log source always shows one of them. Seeing no verified claim
    therefore means either a refund or a log source that is incomplete or not telling the truth (a
    pruned node, a log-range limit, withheld or forged logs) — and the logs are read from ONE
    endpoint. The two call for opposite actions, and if the maker did claim, the taker must claim
    the covenant with ``p`` before ``t_rxd``. So this never concludes anything: it tells the operator
    to check the contract's events on another source. ``contract_address`` names the contract.

    Proving "refunded" without trusting logs (settled before the timeout ⇒ claimed) is #850's
    disposition reader, not this exception.
    """

    def __init__(self, message: str, *, contract_address: str | None = None) -> None:
        super().__init__(message)
        self.contract_address = contract_address


class SpvVerificationError(RxdSdkError):
    """Raised when an SPV proof (Merkle path, header chain) fails to verify."""


class ClaimNotConfirmed(RxdSdkError):
    """A claim was broadcast but could NOT be confirmed to have succeeded on chain.

    The exact inverse of :class:`PreRevealAbort`: this one is raised only AFTER the transaction
    left the process, so the preimage must be assumed **public**. It covers three outcomes that a
    bare "submitted" return could not distinguish from success:

    * the tx mined and REVERTED (``status != 1``) — expired, underfunded, already settled, frozen,
      out of gas. A reverted claim is still mined WITH ``p`` in its calldata, so the counterparty
      can take the other leg while this side received nothing.
    * the tx mined but emitted no ``Claimed(p)`` log from this swap's own contract.
    * no receipt arrived before the deadline — the outcome is simply unknown.

    ``tx_hash`` is carried as an attribute because it is the only handle an operator has on a claim
    that may be public but did not pay: without it there is nothing to investigate. The swap must
    NOT be advanced to a revealed/completed state on this exception.
    """

    def __init__(self, message: str, *, tx_hash: str | None = None) -> None:
        super().__init__(message)
        self.tx_hash = tx_hash


class PreRevealAbort(RxdSdkError):
    """A claim was abandoned BEFORE the preimage could leave this process.

    Raised only by the checks that run strictly before a claim is submitted — chain-id assertion,
    fee/nonce reads, the ERC-20 freeze gate and funded-balance re-read. It is a promise about
    *where* the failure happened, not about why: nothing was broadcast, no ``eth_call`` carried the
    calldata to a provider, and the preimage is therefore **still secret**.

    That distinction is load-bearing for the caller. ``SwapCoordinator.maker_claims_btc`` zeroizes
    the preimage once a claim has been attempted, because from that point ``p`` may be public and
    keeping a copy in memory buys nothing. Doing the same on a pre-broadcast failure would destroy
    the holder of a secret that is still safe, stranding a swap that a retry would have
    completed — a transient RPC blip turning into a dead swap (see #479). ("The holder", not
    "the only copy": a caller that pulled the raw bytes out has an immutable copy the zeroize
    cannot reach. What it clears is the long-lived buffer — see ``SecretBytes.zeroize``.)

    Any new check added before the submit MUST raise this rather than a bare ``NetworkError``, or
    the caller will treat a recoverable failure as an irreversible one.

    ``retryable`` says whether trying again can succeed. It is True here because every original
    member was a transient read — an RPC blip, a stale balance — and the docstring above promises
    "a swap that a retry would have completed". A later check broke that promise: refusing to
    build a claim too close to the HTLC timeout is a condition that strictly WORSENS with time, so
    a driver honouring the contract would spin until the deadline instead of pivoting to refund.
    That case is :class:`PreRevealExpired` (#485). Check ``retryable`` — or catch the subclass
    first — before retrying.
    """

    #: Can trying again succeed? See :class:`PreRevealExpired` for the case where it cannot.
    retryable: ClassVar[bool] = True


class PreRevealExpired(PreRevealAbort):
    """A pre-reveal abort that a retry can NEVER resolve, because time is the thing that failed.

    Subclass of :class:`PreRevealAbort` so the preimage handling is unchanged — nothing was
    broadcast, ``p`` is still secret, and the caller must not zeroize it. What differs is the
    caller's NEXT move: retrying walks further past the deadline, so the driver must stop and take
    the refund path.

    Raised when a claim is refused for being too close to the HTLC timeout. A claim that mines
    late still publishes the preimage in its calldata while paying nothing, which hands the
    counterparty both legs — so refusing is right, and refusing again a second later is still
    right, forever.

    Also raised when the HTLC is already SETTLED at the tip: the contract never clears that flag,
    so a retry can only be refused again. Same handling — keep ``p``, stop retrying.
    """

    retryable: ClassVar[bool] = False


class NetworkError(RxdSdkError):
    """Raised for transport / RPC / network failures."""


class TransportError(NetworkError):
    """No usable reply to this request was received: the connection could not be made, or was lost,
    or the wait for the reply timed out.

    That is not proof the server sent nothing. A timeout or a lost connection may follow a reply or
    a refusal pyrxd could not use (not JSON, no matching integer id, a frame or a handshake status
    the websocket layer rejects). An error reply matched to the request is raised as something
    else. A caller pinned to one URL may ask another URL of the same source on this error. A
    subclass of :class:`NetworkError`, so every existing ``except NetworkError`` handler still
    catches it.
    """


def is_transport_failure(exc: BaseException) -> bool:
    """Is *exc* a :class:`TransportError`, or a plain :class:`NetworkError` raised from one?

    The second shape is how a failover client pinned to one URL reports its one member's error
    ("failed on all 1 endpoint(s)"). Any other subclass of :class:`NetworkError` is False.
    """
    return isinstance(exc, TransportError) or (type(exc) is NetworkError and isinstance(exc.__cause__, TransportError))


class BroadcastEchoMismatch(RxdSdkError):
    """The server's broadcast reply named a txid other than the transaction we sent.

    Deliberately NOT a :class:`ValidationError`, and NOT a :class:`NetworkError`. Those
    are what a caller retries on — a ``ValidationError`` is raised before anything is
    sent, a ``NetworkError`` reads as "the server could not be reached" — whereas this
    one can only happen after the broadcast, when the transaction may well have relayed.
    A caller with ``except NetworkError: retry`` that rebuilds would send a SECOND
    transaction, paying twice if the first one went through.

    Carries ``local_txid`` (hashed from the bytes that were sent) so the caller can check
    the chain for what was actually sent, and ``echoed`` (the server's claim, unverified).

    Raised by :func:`pyrxd.network.electrumx.verified_broadcast_txid`, the one echo
    check; re-exported as ``pyrxd.glyph.client.BroadcastEchoMismatch`` and
    ``pyrxd.BroadcastEchoMismatch``.
    """

    def __init__(self, local_txid: str, echoed: object) -> None:
        super().__init__(
            f"broadcast echoed txid {echoed!r} but the signed transaction hashes to "
            f"{local_txid!r}. The server may not have relayed what was sent. Check "
            f"{local_txid} on an explorer before treating this transaction as done; if it is "
            "there, the transaction went through and only the server's reply was wrong."
        )
        self.local_txid = local_txid
        self.echoed = echoed


class InsufficientConfirmationsError(NetworkError):
    """A tx exists but has fewer confirmations than the caller required.

    Subclass of :class:`NetworkError` so existing handlers still catch it, but
    catchable as a distinct class for ``wait-for-conf`` retry loops that need to
    discriminate "tx is just shallow, retry later" from "real transport error,
    fail fast". The legacy substring match (``"confirmations, required" in
    str(exc)``) was fragile across reader implementations — this class is the
    typed replacement.

    Args:
        have: observed confirmation depth at read time (0 if unconfirmed).
        required: the caller-supplied ``min_confirmations`` threshold.
        detail: optional extra context appended in parentheses (e.g. why the
            wait gave up). Static description only — never key material.
    """

    def __init__(self, *, have: int, required: int, detail: str | None = None) -> None:
        message = f"tx has {have} confirmations, required {required}"
        if detail:
            message = f"{message} ({detail})"
        super().__init__(message)
        self.have = have
        self.required = required


class ConfirmationTimeoutError(InsufficientConfirmationsError):
    """A confirmation wait gave up before the tx reached the required depth.

    A subclass of :class:`InsufficientConfirmationsError` (and therefore of
    :class:`NetworkError`) — which is exactly the distinction that class exists to
    make: "the tx is just shallow, retry / check the explorer" is a fundamentally
    different operator response from "the transport is broken". A confirmation
    timeout is the former, so raising a bare :class:`NetworkError` would tell the
    caller the wrong thing.

    Carries ``txid`` and ``waited_s`` so a caller can render a resume hint. The txid
    is public chain data and is intentionally kept verbatim — it is the only thing
    that makes the failure actionable.

    Args:
        txid: the transaction that failed to reach ``required`` confirmations.
        have: the last observed depth (0 if the tx was never seen).
        required: the caller-supplied ``min_confirmations`` threshold.
        waited_s: elapsed seconds on the injected clock when the wait gave up.
        reason: why the wait stopped (``"timeout"``, ``"max_iterations"``, …).
    """

    def __init__(
        self,
        *,
        txid: str,
        have: int,
        required: int,
        waited_s: float,
        reason: str = "timeout",
    ) -> None:
        super().__init__(
            have=have,
            required=required,
            detail=f"{reason} after {waited_s:.0f}s waiting for {txid}",
        )
        self.txid = txid
        self.waited_s = waited_s
        self.reason = reason


class TlsPinMismatchError(NetworkError):
    """Raised when a TLS SPKI pin check fails, or cannot be performed at all.

    A subclass of :class:`NetworkError` so the ~30 existing ``except NetworkError``
    handlers keep working, but a distinct class because the operator response is
    completely different from a dropped socket: either the server operator rotated
    their key (add the new pin) or you are not talking to the server you pinned
    (stop). Pinning is opt-in — see :mod:`pyrxd.network.tls_pin` — so this can only
    fire for someone who deliberately asked for the check.

    "Cannot be performed" (no peer certificate available) raises this too, on
    purpose: a check that silently degrades to no check is worse than no check,
    because it is believed.
    """


class RpcMethodNotFound(NetworkError):
    """The server answered, and its answer was JSON-RPC ``-32601``: it does not implement
    the method.

    That is how a plain ElectrumX server answers an RXinDexer extension (``wave.*``,
    ``glyph.*``, ``swap.*``) it does not run, and a plain server is not expected to run one.
    :class:`~pyrxd.network.failover.FailoverElectrumXClient` treats it as an answer rather
    than a fault in ONE case: an idempotent ``call_extension``, where it skips such a server
    without dropping its client, and without that answer demoting it. Everywhere else — a
    non-idempotent extension call, a core method, or the genesis read behind the chain
    check — it is handled as a fault, like any other ``NetworkError``.

    A subclass of :class:`NetworkError`, so every existing ``except NetworkError`` handler
    still catches it.
    """


class ServerInconsistencyError(NetworkError):
    """The server answered, and a transaction it served contradicts the rest of its answer.

    Raised by :class:`~pyrxd.glyph.scanner.GlyphScanner` under ``strict`` when a UTXO the
    server lists is not at the script hash it was listed under, or is a token owned by a key
    other than the address being scanned (#782). The transaction is bound to its txid, so it
    is the listing that is wrong. The operator response differs from a dropped connection:
    retrying the same server will not help, and another endpoint might.

    A subclass of :class:`NetworkError`, so every existing ``except NetworkError`` handler
    still catches it.
    """


class OutputStateAnswer(NetworkError):
    """The server answered about an output, and its answer refuses the read: the output is already
    spent, is unconfirmed or unknown to it, or its spender record is unusable.

    An answer, not silence: a same-source failover
    (:class:`~pyrxd.network.source_identity.SameSourceFailover`) raises it rather than asking the
    next URL of that source, which might be a lagging mirror that still reports the output unspent.
    A subclass of :class:`NetworkError`, so every existing handler still catches it.
    """


class FeeRejected(NetworkError):
    """A BTC node refused a broadcast because its fee is too low to relay or to replace
    (#850 PR 9a). ``reason`` is the matched marker from
    :data:`pyrxd.network.bitcoin.BTC_FEE_REJECTION_MARKERS`, our own string, never the node's text.

    Only this lets the coordinator re-sign our BTC refund at a higher fee: a transport failure
    (connection refused, a timeout, a 429) must not raise the fee. Deliberately not a
    :class:`PolicyRejection`: the watchtower treats that as a pre-signed refund made permanently
    unusable, and a fee that is too low today may relay tomorrow. A subclass of
    :class:`NetworkError`, so every existing handler still catches it.
    """

    def __init__(self, *args: Any, reason: str) -> None:
        super().__init__(*args)
        self.reason = reason


class CovenantError(RxdSdkError):
    """Raised for covenant construction or verification failures."""


class PolicyRejection(CovenantError, NetworkError):
    """Raised when a node rejects a transaction on a consensus/policy rule
    (e.g. ``mandatory-script-verify-flag-failed``, dust, min-relay-fee, an
    ElectrumX ``code 1``).

    Surface this distinctly rather than letting a node rejection be reclassified as a
    plain :class:`NetworkError` — that masking hid a critical dMint covenant-rejection
    bug for weeks (see docs/solutions/logic-errors/dmint-v1-mint-scriptsig-divergence.md).
    The masking harm was that the node's *reason* was discarded, so a script failure
    was indistinguishable from a dropped socket.

    Parentage: it inherits from **both** :class:`CovenantError` (its original parent —
    keeps every ``except CovenantError`` handler working) and :class:`NetworkError`
    (so the ~30 ``except NetworkError`` handlers that already wrap broadcast calls do
    not silently stop catching rejections now that this class is actually raised).
    A node rejection is not covenant-specific — a dust or min-relay-fee rejection has
    nothing to do with covenants — so the covenant-only parentage it shipped with was
    too narrow. Widening it here is the compatible fix; re-rooting it under a
    dedicated ``NodeRejection`` base would be the cleaner shape but is a breaking
    change for existing handlers.

    Args:
        message: sanitized, caller-safe description. Node messages are
            attacker-influencable text — run them through :func:`redact` and strip
            control characters *before* constructing this.
        code: the RPC error code, when the server supplied one.
        reason: the sanitized server reason on its own, for programmatic matching.
    """

    def __init__(self, *args: Any, code: Any = None, reason: str | None = None) -> None:
        super().__init__(*args)
        self.code = code
        self.reason = reason


class FeePoolExhaustedError(RxdSdkError):
    """Raised by a capped fee source when it refuses to dispense another fee UTXO —
    the pre-funded pool is empty or the configured total-spend cap would be exceeded.

    Fail-closed: the caller (e.g. an autonomous covenant spend) must surface this and
    refuse/page rather than fall back to an uncapped wallet. This is the structural
    spend ceiling for autonomous RXD fee-paying (see
    ``pyrxd.gravity.capped_fee_source.CappedFeeWalletSource``).
    """


class UnsupportedScriptError(RxdSdkError):
    """Raised when the script engine encounters an opcode or script type it
    does not fully implement.

    Callers should treat this as a hard failure — silently returning "valid"
    for an unrecognised script is a security vulnerability.
    """


class DmintError(RxdSdkError):
    """Base class for dMint-specific errors (mint, deploy, mining)."""


class ContractExhaustedError(DmintError):
    """Raised when a dMint contract has reached its max_height and cannot be minted."""


class PoolTooSmallError(DmintError):
    """Raised when a dMint contract's pool cannot cover reward + fee + dust."""


class InvalidFundingUtxoError(DmintError):
    """Raised when a candidate funding UTXO is itself a token-bearing UTXO.

    Spending an FT or dMint UTXO as fee silently destroys the token. Callers
    assembling miner inputs must filter out token UTXOs and surface this
    error if no plain-RXD candidates remain.
    """


class UnrecognizedDaaBytecodeError(DmintError, ValidationError):
    """Raised when a V2 dMint contract's retarget bytecode matches NO known template.

    The miner must recompute the next target with the exact formula baked into the
    contract (legacy stepper vs the fractional v2 retarget — see
    ``pyrxd.glyph.dmint.types.DaaBytecodeVersion``). A contract whose Part B matches
    neither is reported with this error rather than mined under a guessed formula:
    a guessed target produces a next state the covenant rejects, after the PoW grind.
    """


class MaxAttemptsError(DmintError):
    """Raised by ``mine_solution`` when ``max_attempts`` is reached without a solution.

    Carries ``attempts`` and ``elapsed_s`` attributes for telemetry; callers
    can either widen ``max_attempts`` or escalate to an external miner.
    """

    def __init__(self, *args: Any, attempts: int = 0, elapsed_s: float = 0.0) -> None:
        super().__init__(*args)
        self.attempts = attempts
        self.elapsed_s = elapsed_s


class AbandonNotAccepted(ValidationError):
    """An operator's ``abandon_counter_leg`` was refused: what the chain shows at the finalized block
    is not a case the gated abandon accepts from this state, or not the case the operator named
    (#850 PR 7b, design §3.6). Nothing was recorded and nothing was sent. ``kind`` is what the read
    showed (a ``DispositionKind`` value, or ``"payout_reverts"``), and ``next_step`` names the step
    that applies instead, or is empty when there is none yet (wait for the finalized block)."""

    def __init__(self, message: str, *, kind: str, next_step: str = "") -> None:
        super().__init__(message)
        self.kind = kind
        self.next_step = next_step


class CounterLegSingleSourceAnswer(NetworkError):
    """The ETH counter leg reads settled (claimed or refunded) at the finalized block, but from ONE
    endpoint, on a chain that carries value (#850, design §2.5 / D4). Nothing changes and nothing is
    sent until a multi-source rpc agrees. A :class:`NetworkError`, so a library caller may retry; its
    own type because retrying the SAME configuration never succeeds: configure more endpoints.
    ``kind`` is what that endpoint answered (``"claimed"`` or ``"refunded"``)."""

    def __init__(self, message: str, *, kind: str) -> None:
        super().__init__(message)
        self.kind = kind


class CounterLegDispositionUnknown(NetworkError):
    """The ETH counter leg's disposition is ``UNKNOWN`` (a read failed, fell below quorum, or the
    evidence contradicts itself), and the counter-leg refund it would have sent did not go out
    (#850 PR 6, design §3.3 "UNKNOWN"). Nothing changed on the record beyond what the read recorded.

    Raised in place of the leg's own refusal (most often a preflight revert against a contract that
    is already settled) when the chain could not say what happened. "Settled, and neither a refund
    nor a claim verifies" is one such answer, and it is what a real claim looks like when its log is
    withheld or pruned, so it is never read as "refunded". A :class:`NetworkError`, so a caller may
    retry once the endpoints agree. ``reason`` is the reader's reason; a ``Claimed`` log seen on
    the contract is on the record as ``counter_claim_tx``."""

    def __init__(self, message: str, *, reason: str) -> None:
        super().__init__(message)
        self.reason = reason
