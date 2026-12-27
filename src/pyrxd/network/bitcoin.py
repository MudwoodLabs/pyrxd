"""Bitcoin / Radiant data source abstraction layer.

Provides an abstract base class ``BtcDataSource`` and concrete implementations:

* ``MempoolSpaceSource`` — mempool.space HTTP API
* ``BlockstreamSource`` — blockstream.info HTTP API
* ``BitcoinCoreRpcSource`` — Bitcoin Core JSON-RPC over HTTP
* ``MultiSourceBtcDataSource`` — quorum-based multi-source with agreement check

Security notes
--------------
* All URL construction uses ``urllib.parse`` — f-string interpolation with
  external inputs is never used.
* All txids are validated as ``Txid`` before use.
* HTTP responses are bounded to 10 MB to prevent memory exhaustion.
* Auth credentials in ``BitcoinCoreRpcSource`` are stored as ``SecretBytes``
  and never logged.
* Raw HTTP response bodies are never included in exception messages.
"""

from __future__ import annotations

import asyncio
import json
import logging
from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Callable, Sequence
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any, cast
from urllib.parse import quote, urljoin

import aiohttp

from ..hash import hash256
from ..security.errors import (
    FeeRejected,
    InsufficientConfirmationsError,
    NetworkError,
    OutputStateAnswer,
    ValidationError,
)
from ..security.secrets import SecretBytes
from ..security.types import BlockHeight, Hex32, RawTx, Satoshis, Txid
from ._guards import finite_int, merkle_branch, nonneg_int, require_bool
from .quorum_depth import depth_vouched_by_quorum
from .source_identity import SameSourceFailover, SourceKey, group_by_source, require_distinct_sources, source_key

logger = logging.getLogger(__name__)

_MAX_RESPONSE_BYTES: int = 10 * 1024 * 1024  # 10 MB


# ─────────────────────────────────────────────── Abstract Base Class


class BtcDataSource(ABC):
    """Abstract interface for blockchain data providers.

    ``source_key`` names the source — the operator group — a source reads from
    (:func:`~pyrxd.network.source_identity.source_key` of its URL), which is how
    :class:`MultiSourceBtcDataSource` counts it. ``None`` means "cannot say", and a quorum
    refuses such a source rather than guess.
    """

    source_key: SourceKey | None = None

    @abstractmethod
    async def get_tip_height(self) -> BlockHeight:
        """Return the current chain tip block height."""

    @abstractmethod
    async def get_block_hash(self, height: BlockHeight) -> Hex32:
        """Return the 32-byte block hash at *height*."""

    @abstractmethod
    async def get_block_header_hex(self, height: BlockHeight) -> bytes:
        """Return the raw 80-byte block header at *height*."""

    @abstractmethod
    async def get_header_chain(self, start_height: BlockHeight, count: int) -> list[bytes]:
        """Return *count* consecutive 80-byte headers starting at *start_height*."""

    @abstractmethod
    async def get_raw_tx(self, txid: Txid, min_confirmations: int = 6) -> RawTx:
        """Return raw transaction bytes, enforcing *min_confirmations*."""

    @abstractmethod
    async def get_tx_output_script_type(self, txid: Txid, output_index: int) -> str:
        """Return the output script type: ``p2pkh``, ``p2wpkh``, ``p2sh``, ``p2tr``, or ``unknown``."""

    @abstractmethod
    async def get_tx_block_height(self, txid: Txid) -> BlockHeight:
        """Return the block height at which *txid* was confirmed.

        Raises ``NetworkError`` if the transaction is unconfirmed or not found.
        """

    @abstractmethod
    async def get_merkle_proof(self, txid: Txid, height: BlockHeight) -> tuple[list[str], int]:
        """Return ``(branch_hashes_hex, leaf_position)`` for *txid* at *height*."""

    @abstractmethod
    async def close(self) -> None:
        """Close any underlying connections held by this source."""

    async def __aenter__(self) -> BtcDataSource:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()


# ─────────────────────────────────────────────── shared HTTP helpers


def _safe_txid_path(txid: Txid) -> str:
    """Return a URL-safe txid path segment (validates input first)."""
    return quote(str(txid), safe="")


def _safe_int_path(value: int) -> str:
    """Return a URL-safe integer path segment."""
    return quote(str(int(value)), safe="")


#: Backwards-compatible alias. This guard used to live here and be applied at exactly three
#: call sites; it now lives in :mod:`pyrxd.network._guards` so ``electrumx.py`` shares one
#: implementation rather than growing a second, subtly different copy.
_finite_int = finite_int


def _assert_tx_identity(data: Any, txid: Txid) -> None:
    """Refuse a ``/tx/{txid}`` body that is not about the transaction we asked for (audit B6).

    Esplora echoes the transaction's own ``txid``. Without binding it, a single malicious or
    MITM'd source could answer a funding-verification read with ANOTHER transaction's favorable
    ``(scriptPubKey, value)`` — the maker/taker gates would then bind the right numbers to the
    wrong outpoint. A missing echo is equally un-verifiable, so it also refuses.
    """
    echoed = data.get("txid") if isinstance(data, dict) else None
    if not isinstance(echoed, str) or echoed.strip().lower() != str(txid).lower():
        raise NetworkError(
            f"tx response does not identify the requested transaction {str(txid)[:16]}… "
            "(missing or mismatched txid — the source may be answering about a different transaction); fail-closed"
        )


def _output_index(value: Any) -> int:
    """Validate a caller-supplied output index (audit B7).

    ``data["vout"][-1]`` silently WRAPS to the LAST output, so ``get_tx_output_script_type(txid, -1)``
    reported the script type of a *different* output than the one named, with no error at all. An
    index into someone else's transaction must be a real non-negative ``int``.
    """
    try:
        return nonneg_int(value)
    except ValueError as exc:
        raise ValidationError("output index must be a non-negative int") from exc


def _is_hex64(value: str) -> bool:
    """Exactly 64 hex characters: a txid or block hash, and nothing that can escape a URL path."""
    return len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value)


def _esplora_status_height(status: Any) -> int | None:
    """Read an Esplora ``/tx/{txid}/status`` body into "confirmed at height N", or ``None``.

    Returns ``None`` when the body unambiguously says the tx is not confirmed; the height when it
    unambiguously says it is. Anything in between REFUSES (audit B7):

    * ``confirmed`` must be a real JSON boolean. It was truthiness-tested, so the non-empty string
      ``"false"`` read as CONFIRMED — the same shape as the ``spent`` bug one layer down.
    * ``block_height`` must be a finite, non-negative, integral JSON number. It went into a bare
      ``int()`` with **no** ``try`` around it in ``get_raw_tx``, so ``"twelve"`` escaped as
      ``ValueError`` and ``Infinity`` as ``OverflowError`` — straight past the ``except NetworkError``
      that every caller on the SPV/gravity finalize path relies on.
    """
    if not isinstance(status, dict):
        raise NetworkError("Unexpected tx status response")
    try:
        confirmed = require_bool(status.get("confirmed", False))
    except ValueError as exc:
        raise NetworkError("tx status 'confirmed' is not a JSON boolean; fail-closed") from exc
    raw_height = status.get("block_height")
    if not confirmed or raw_height is None:
        return None
    try:
        return nonneg_int(raw_height)
    except ValueError as exc:
        raise NetworkError("tx status 'block_height' is not a usable block height; fail-closed") from exc


def _esplora_merkle_proof(data: Any, height: BlockHeight) -> tuple[list[str], int]:
    """Read an Esplora merkle-proof body, bound to the block we asked about.

    Refuses a type-confused branch or an unusable position — and refuses a proof for a
    DIFFERENT block. Esplora's ``/tx/{txid}/merkle-proof`` returns electrum's
    ``blockchain.transaction.get_merkle`` shape, so it echoes ``block_height``; that echo went
    unread, and the ``height`` argument the callers passed in was used only to build the URL of
    a *sibling* call. The server therefore chose which block it proved inclusion in, exactly the
    gap :meth:`pyrxd.network.electrumx.ElectrumXClient.get_transaction_merkle` closes on the
    ElectrumX side. A missing echo is equally un-verifiable, so it also refuses.
    """
    if not isinstance(data, dict):
        raise NetworkError("Malformed merkle proof response from server")
    try:
        proved_height = nonneg_int(data["block_height"])
        branch = merkle_branch(data["merkle"])
        pos = nonneg_int(data["pos"])
    except (KeyError, TypeError, ValueError) as exc:
        raise NetworkError("Malformed merkle proof response from server") from exc
    if proved_height != int(height):
        raise NetworkError(f"merkle proof is for block {proved_height}, not the requested {int(height)}; fail-closed")
    return branch, pos


async def _check_response_size(response: aiohttp.ClientResponse) -> bytes:
    """Read the response body, raising NetworkError if it exceeds 10 MB."""
    body = await response.read()
    if len(body) > _MAX_RESPONSE_BYTES:
        raise NetworkError("HTTP response exceeds maximum allowed size (10 MB)")
    return body


async def _get_json(session: aiohttp.ClientSession, url: str) -> Any:
    """GET *url*, parse JSON, enforce size limit, raise NetworkError on failure."""
    try:
        async with session.get(url, allow_redirects=False) as resp:
            body = await _check_response_size(resp)
            if resp.status != 200:
                raise NetworkError(f"HTTP request failed with status {resp.status}")
            content_type = resp.content_type or ""
            if "json" not in content_type and "text" not in content_type:
                raise NetworkError(f"Unexpected Content-Type from server: {content_type}")
            try:
                return json.loads(body)
            except json.JSONDecodeError:
                raise NetworkError("Server returned non-JSON response")
    except aiohttp.ClientError as exc:
        raise NetworkError("HTTP request failed") from exc


async def _get_hex_bytes(session: aiohttp.ClientSession, url: str, expected_len: int | None = None) -> bytes:
    """GET *url*, decode hex body, return raw bytes."""
    try:
        async with session.get(url, allow_redirects=False) as resp:
            body = await _check_response_size(resp)
            if resp.status != 200:
                raise NetworkError(f"HTTP request failed with status {resp.status}")
            try:
                result = bytes.fromhex(body.decode("ascii").strip())
            except (ValueError, UnicodeDecodeError):
                raise NetworkError("Server returned invalid hex data")
            if expected_len is not None and len(result) != expected_len:
                raise NetworkError(f"Expected {expected_len} bytes, got {len(result)}")
            return result
    except aiohttp.ClientError as exc:
        raise NetworkError("HTTP request failed") from exc


# ─────────────────────────────────────────────── MempoolSpaceSource


class MempoolSpaceSource(BtcDataSource):
    """BtcDataSource backed by the mempool.space HTTP API.

    Parameters
    ----------
    base_url:
        Base URL of the API (default ``https://mempool.space/api``).
    """

    def __init__(self, base_url: str = "https://mempool.space/api") -> None:
        self._base_url = base_url.rstrip("/") + "/"
        self.source_key = source_key(base_url)
        self._session: aiohttp.ClientSession | None = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
        return self._session

    async def close(self) -> None:
        """Close the underlying HTTP session."""
        if self._session and not self._session.closed:
            await self._session.close()
            self._session = None

    def _url(self, *parts: str) -> str:
        """Build a URL by joining parts onto the base using urllib.parse."""
        result = self._base_url
        for part in parts:
            result = urljoin(result, part)
        return result

    async def get_tip_height(self) -> BlockHeight:
        session = await self._get_session()
        url = self._url("blocks/tip/height")
        try:
            async with session.get(url, allow_redirects=False) as resp:
                body = await _check_response_size(resp)
                if resp.status != 200:
                    raise NetworkError(f"HTTP {resp.status} fetching tip height")
                try:
                    return BlockHeight(int(body.strip()))
                except (ValueError, ValidationError):
                    raise NetworkError("Invalid tip height value from server")
        except aiohttp.ClientError as exc:
            raise NetworkError("HTTP request failed") from exc

    async def get_block_hash(self, height: BlockHeight) -> Hex32:
        if not isinstance(height, BlockHeight):
            height = BlockHeight(height)
        session = await self._get_session()
        url = self._url(f"block-height/{_safe_int_path(height)}")
        try:
            async with session.get(url, allow_redirects=False) as resp:
                body = await _check_response_size(resp)
                if resp.status != 200:
                    raise NetworkError(f"HTTP {resp.status} fetching block hash")
                try:
                    hash_hex = body.decode("ascii").strip()
                    return Hex32(bytes.fromhex(hash_hex))
                except (ValueError, UnicodeDecodeError, ValidationError):
                    raise NetworkError("Server returned invalid block hash")
        except aiohttp.ClientError as exc:
            raise NetworkError("HTTP request failed") from exc

    async def get_block_header_hex(self, height: BlockHeight) -> bytes:
        if not isinstance(height, BlockHeight):
            height = BlockHeight(height)
        # First get the block hash, then the header.
        block_hash = await self.get_block_hash(height)
        session = await self._get_session()
        url = self._url(f"block/{block_hash.hex()}/header")
        return await _get_hex_bytes(session, url, expected_len=80)

    async def get_header_chain(self, start_height: BlockHeight, count: int) -> list[bytes]:
        if not isinstance(start_height, BlockHeight):
            start_height = BlockHeight(start_height)
        if count <= 0:
            raise ValidationError("count must be a positive integer")
        headers: list[bytes] = []
        # Fetch headers one at a time (mempool.space doesn't have a batch endpoint).
        tasks = [self.get_block_header_hex(BlockHeight(int(start_height) + i)) for i in range(count)]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for res in results:
            if isinstance(res, Exception):
                raise NetworkError("Failed to fetch header in chain") from res
            headers.append(res)  # type: ignore[arg-type]
        return headers

    async def get_raw_tx(self, txid: Txid, min_confirmations: int = 6) -> RawTx:
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        session = await self._get_session()

        # Fetch tx status to check confirmations.
        status_url = self._url(f"tx/{_safe_txid_path(txid)}/status")
        status = await _get_json(session, status_url)
        block_height = _esplora_status_height(status)
        # A mempool tx has depth 0, which satisfies `min_confirmations=0` (Bitcoin Core's
        # sibling returns it too). This raised "0 confirmations, required 0", so a visibility
        # probe at 0 read a mempool tx as not found. Any depth >= 1 still refuses it here.
        if block_height is None and min_confirmations > 0:
            raise InsufficientConfirmationsError(have=0, required=min_confirmations)

        if block_height is not None and min_confirmations > 0:
            # To check confirmations we need the tip height.
            tip = await self.get_tip_height()
            # Audit 2026-05-29 F-17: floor block_height to [1, tip]. A source that
            # under-reports block_height inflates confs (an unburied/reorgable tx
            # looks final); a height above tip is inconsistent. Reject either rather
            # than trust the arithmetic (mirrors MempoolSpaceFundingReader.confirmations).
            if block_height < 1 or block_height > int(tip):
                raise NetworkError(
                    f"inconsistent confirmation data: block_height={block_height}, tip={int(tip)} "
                    "(expected 1 <= block_height <= tip)"
                )
            confs = int(tip) - block_height + 1
            if confs < min_confirmations:
                raise InsufficientConfirmationsError(have=confs, required=min_confirmations)

        # Fetch raw hex.
        hex_url = self._url(f"tx/{_safe_txid_path(txid)}/hex")
        try:
            async with session.get(hex_url, allow_redirects=False) as resp:
                body = await _check_response_size(resp)
                if resp.status != 200:
                    raise NetworkError(f"HTTP {resp.status} fetching raw tx")
                try:
                    raw = bytes.fromhex(body.decode("ascii").strip())
                except (ValueError, UnicodeDecodeError):
                    raise NetworkError("Server returned invalid hex for transaction")
                _verify_raw_matches_txid(raw, txid)
                return RawTx(raw)
        except aiohttp.ClientError as exc:
            raise NetworkError("HTTP request failed") from exc

    async def get_tx_block_height(self, txid: Txid) -> BlockHeight:
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        session = await self._get_session()
        status_url = self._url(f"tx/{_safe_txid_path(txid)}/status")
        status = await _get_json(session, status_url)
        block_height = _esplora_status_height(status)
        if block_height is None:
            raise NetworkError(f"tx {str(txid)[:16]}… is unconfirmed")
        try:
            return BlockHeight(block_height)
        except ValidationError:
            raise NetworkError("Invalid block_height in tx status response")

    async def get_tx_output_script_type(self, txid: Txid, output_index: int) -> str:
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        session = await self._get_session()
        url = self._url(f"tx/{_safe_txid_path(txid)}")
        data = await _get_json(session, url)
        # audit B7: the body must be about the tx we ASKED for. `_assert_tx_identity` already
        # guarded the funding-reader reads; this one never called it, so a malicious or MITM'd
        # source could answer with ANOTHER transaction's outputs.
        _assert_tx_identity(data, txid)
        index = _output_index(output_index)
        try:
            vout = data["vout"][index]
            script_type = vout.get("scriptpubkey_type", "unknown")
            # Map mempool.space types to canonical names.
            type_map = {
                "p2pkh": "p2pkh",
                "p2wpkh": "p2wpkh",
                "p2sh": "p2sh",
                "p2tr": "p2tr",
                "v0_p2wpkh": "p2wpkh",
                "v1_p2tr": "p2tr",
            }
            return type_map.get(script_type, "unknown")
        except (KeyError, IndexError, TypeError):
            raise NetworkError("Could not parse output script type from server response")

    async def get_merkle_proof(self, txid: Txid, height: BlockHeight) -> tuple[list[str], int]:
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        if not isinstance(height, BlockHeight):
            height = BlockHeight(height)
        session = await self._get_session()
        # `/merkle-proof` is Esplora's JSON proof; `/merkleblock-proof` is a hex merkleblock
        # in plain text, which `_get_json` cannot read, so this never worked against the real API.
        url = self._url(f"tx/{_safe_txid_path(txid)}/merkle-proof")
        data = await _get_json(session, url)
        return _esplora_merkle_proof(data, height)


# ─────────────────────────────────────────────── BlockstreamSource


class BlockstreamSource(BtcDataSource):
    """BtcDataSource backed by the blockstream.info HTTP API."""

    def __init__(self, base_url: str = "https://blockstream.info/api") -> None:
        self._base_url = base_url.rstrip("/") + "/"
        self.source_key = source_key(base_url)
        self._session: aiohttp.ClientSession | None = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()
            self._session = None

    def _url(self, *parts: str) -> str:
        result = self._base_url
        for part in parts:
            result = urljoin(result, part)
        return result

    async def get_tip_height(self) -> BlockHeight:
        session = await self._get_session()
        url = self._url("blocks/tip/height")
        try:
            async with session.get(url, allow_redirects=False) as resp:
                body = await _check_response_size(resp)
                if resp.status != 200:
                    raise NetworkError(f"HTTP {resp.status} fetching tip height")
                try:
                    return BlockHeight(int(body.strip()))
                except (ValueError, ValidationError):
                    raise NetworkError("Invalid tip height value from server")
        except aiohttp.ClientError as exc:
            raise NetworkError("HTTP request failed") from exc

    async def get_block_hash(self, height: BlockHeight) -> Hex32:
        if not isinstance(height, BlockHeight):
            height = BlockHeight(height)
        session = await self._get_session()
        url = self._url(f"block-height/{_safe_int_path(height)}")
        try:
            async with session.get(url, allow_redirects=False) as resp:
                body = await _check_response_size(resp)
                if resp.status != 200:
                    raise NetworkError(f"HTTP {resp.status} fetching block hash")
                try:
                    hash_hex = body.decode("ascii").strip()
                    return Hex32(bytes.fromhex(hash_hex))
                except (ValueError, UnicodeDecodeError, ValidationError):
                    raise NetworkError("Server returned invalid block hash")
        except aiohttp.ClientError as exc:
            raise NetworkError("HTTP request failed") from exc

    async def get_block_header_hex(self, height: BlockHeight) -> bytes:
        if not isinstance(height, BlockHeight):
            height = BlockHeight(height)
        block_hash = await self.get_block_hash(height)
        session = await self._get_session()
        url = self._url(f"block/{block_hash.hex()}/header")
        return await _get_hex_bytes(session, url, expected_len=80)

    async def get_header_chain(self, start_height: BlockHeight, count: int) -> list[bytes]:
        if not isinstance(start_height, BlockHeight):
            start_height = BlockHeight(start_height)
        if count <= 0:
            raise ValidationError("count must be a positive integer")
        tasks = [self.get_block_header_hex(BlockHeight(int(start_height) + i)) for i in range(count)]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        headers: list[bytes] = []
        for res in results:
            if isinstance(res, Exception):
                raise NetworkError("Failed to fetch header in chain") from res
            headers.append(res)  # type: ignore[arg-type]
        return headers

    async def get_raw_tx(self, txid: Txid, min_confirmations: int = 6) -> RawTx:
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        session = await self._get_session()

        status_url = self._url(f"tx/{_safe_txid_path(txid)}/status")
        status = await _get_json(session, status_url)
        block_height = _esplora_status_height(status)
        if block_height is None and min_confirmations > 0:  # see MempoolSpaceSource.get_raw_tx
            raise InsufficientConfirmationsError(have=0, required=min_confirmations)

        if block_height is not None and min_confirmations > 0:
            tip = await self.get_tip_height()
            # Audit 2026-05-29 F-17: floor block_height to [1, tip] (see above).
            if block_height < 1 or block_height > int(tip):
                raise NetworkError(
                    f"inconsistent confirmation data: block_height={block_height}, tip={int(tip)} "
                    "(expected 1 <= block_height <= tip)"
                )
            confs = int(tip) - block_height + 1
            if confs < min_confirmations:
                raise InsufficientConfirmationsError(have=confs, required=min_confirmations)

        hex_url = self._url(f"tx/{_safe_txid_path(txid)}/hex")
        try:
            async with session.get(hex_url, allow_redirects=False) as resp:
                body = await _check_response_size(resp)
                if resp.status != 200:
                    raise NetworkError(f"HTTP {resp.status} fetching raw tx")
                try:
                    raw = bytes.fromhex(body.decode("ascii").strip())
                except (ValueError, UnicodeDecodeError):
                    raise NetworkError("Server returned invalid hex for transaction")
                _verify_raw_matches_txid(raw, txid)
                return RawTx(raw)
        except aiohttp.ClientError as exc:
            raise NetworkError("HTTP request failed") from exc

    async def get_tx_block_height(self, txid: Txid) -> BlockHeight:
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        session = await self._get_session()
        status_url = self._url(f"tx/{_safe_txid_path(txid)}/status")
        status = await _get_json(session, status_url)
        block_height = _esplora_status_height(status)
        if block_height is None:
            raise NetworkError(f"tx {str(txid)[:16]}… is unconfirmed")
        try:
            return BlockHeight(block_height)
        except ValidationError:
            raise NetworkError("Invalid block_height in tx status response")

    async def get_tx_output_script_type(self, txid: Txid, output_index: int) -> str:
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        session = await self._get_session()
        url = self._url(f"tx/{_safe_txid_path(txid)}")
        data = await _get_json(session, url)
        # audit B7: the body must be about the tx we ASKED for. `_assert_tx_identity` already
        # guarded the funding-reader reads; this one never called it, so a malicious or MITM'd
        # source could answer with ANOTHER transaction's outputs.
        _assert_tx_identity(data, txid)
        index = _output_index(output_index)
        try:
            vout = data["vout"][index]
            script_type = vout.get("scriptpubkey_type", "unknown")
            type_map = {
                "p2pkh": "p2pkh",
                "p2wpkh": "p2wpkh",
                "p2sh": "p2sh",
                "p2tr": "p2tr",
                "v0_p2wpkh": "p2wpkh",
                "v1_p2tr": "p2tr",
            }
            return type_map.get(script_type, "unknown")
        except (KeyError, IndexError, TypeError):
            raise NetworkError("Could not parse output script type from server response")

    async def get_merkle_proof(self, txid: Txid, height: BlockHeight) -> tuple[list[str], int]:
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        if not isinstance(height, BlockHeight):
            height = BlockHeight(height)
        session = await self._get_session()
        url = self._url(f"tx/{_safe_txid_path(txid)}/merkle-proof")
        data = await _get_json(session, url)
        return _esplora_merkle_proof(data, height)


# ─────────────────────────────────────────────── BitcoinCoreRpcSource


class BitcoinCoreRpcSource(BtcDataSource):
    """BtcDataSource backed by a Bitcoin Core JSON-RPC endpoint.

    Credentials are stored as ``SecretBytes`` and never logged.

    Parameters
    ----------
    url:
        RPC endpoint URL, e.g. ``http://localhost:8332/``.
    user:
        RPC username.
    password:
        RPC password (stored securely as SecretBytes).
    """

    def __init__(self, url: str, user: str, password: str) -> None:
        self._url = url
        self.source_key = source_key(url)
        self._user = user
        # Store password as SecretBytes to prevent accidental logging.
        self._password = SecretBytes(password.encode())
        self._session: aiohttp.ClientSession | None = None
        self._id_counter = 0

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            auth = aiohttp.BasicAuth(
                self._user,
                self._password.unsafe_raw_bytes().decode("utf-8"),
            )
            self._session = aiohttp.ClientSession(auth=auth)
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()
            self._session = None

    async def _rpc(self, method: str, params: list) -> Any:
        """Execute a Bitcoin Core RPC call."""
        session = await self._get_session()
        self._id_counter += 1
        payload = {
            "jsonrpc": "1.1",
            "id": self._id_counter,
            "method": method,
            "params": params,
        }
        try:
            async with session.post(self._url, json=payload, allow_redirects=False) as resp:
                body = await _check_response_size(resp)
                if resp.status not in (200, 500):
                    raise NetworkError(f"RPC HTTP error: {resp.status}")
                try:
                    # parse_float=Decimal (review MEDIUM): Bitcoin Core reports BTC amounts as JSON numbers.
                    # The default float parser is lossy, so downstream sat conversion could round-trip a
                    # wrong value. Decimal keeps the node's decimal exact all the way into _btc_to_sats.
                    # NB (latent): a Decimal is NOT json-serializable — any future code that json.dumps a raw
                    # RPC result would TypeError. Today no consumer does (all coerce to int/str/bytes first).
                    data = json.loads(body, parse_float=Decimal)
                except json.JSONDecodeError:
                    raise NetworkError("Bitcoin Core returned non-JSON response")
                # The envelope is untrusted too: `[]`/`null` raised AttributeError and `{}` raised
                # KeyError, neither a NetworkError, past every caller's fail-closed handler.
                if not isinstance(data, dict):
                    raise NetworkError("Bitcoin Core returned a JSON-RPC reply that is not an object")
                if data.get("error") is not None:
                    err = data["error"]
                    msg = err.get("message", "Unknown RPC error") if isinstance(err, dict) else "RPC error"
                    raise NetworkError(f"Bitcoin Core RPC error: {msg}")
                if "result" not in data:
                    raise NetworkError("Bitcoin Core JSON-RPC reply has neither a result nor an error")
                return data["result"]
        except aiohttp.ClientError as exc:
            raise NetworkError("HTTP request to Bitcoin Core failed") from exc

    async def get_tip_height(self) -> BlockHeight:
        result = await self._rpc("getblockcount", [])
        try:
            return BlockHeight(nonneg_int(result))
        except (ValueError, ValidationError):
            raise NetworkError("Invalid block count from Bitcoin Core")

    async def get_block_hash(self, height: BlockHeight) -> Hex32:
        if not isinstance(height, BlockHeight):
            height = BlockHeight(height)
        result = await self._rpc("getblockhash", [int(height)])
        if not isinstance(result, str):
            raise NetworkError("Unexpected block hash response from Bitcoin Core")
        try:
            return Hex32(bytes.fromhex(result))
        except (ValueError, ValidationError):
            raise NetworkError("Invalid block hash from Bitcoin Core")

    async def get_block_header_hex(self, height: BlockHeight) -> bytes:
        if not isinstance(height, BlockHeight):
            height = BlockHeight(height)
        block_hash = await self.get_block_hash(height)
        # verbose=False returns hex string
        result = await self._rpc("getblockheader", [block_hash.hex(), False])
        if not isinstance(result, str):
            raise NetworkError("Unexpected block header response from Bitcoin Core")
        try:
            header = bytes.fromhex(result)
        except ValueError:
            raise NetworkError("Invalid block header hex from Bitcoin Core")
        if len(header) != 80:
            raise NetworkError(f"Block header must be 80 bytes, got {len(header)}")
        return header

    async def get_header_chain(self, start_height: BlockHeight, count: int) -> list[bytes]:
        if not isinstance(start_height, BlockHeight):
            start_height = BlockHeight(start_height)
        if count <= 0:
            raise ValidationError("count must be a positive integer")
        tasks = [self.get_block_header_hex(BlockHeight(int(start_height) + i)) for i in range(count)]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        headers: list[bytes] = []
        for res in results:
            if isinstance(res, Exception):
                raise NetworkError("Failed to fetch header in chain") from res
            headers.append(res)  # type: ignore[arg-type]
        return headers

    async def get_raw_tx(self, txid: Txid, min_confirmations: int = 6) -> RawTx:
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        # getrawtransaction with verbose=True for confirmation count.
        data = await self._rpc("getrawtransaction", [str(txid), True])
        if not isinstance(data, dict):
            raise NetworkError("Unexpected raw tx response from Bitcoin Core")
        # audit B7: `confs < min_confirmations` ran on a completely unvalidated field. A
        # `{"confirmations": null}` or `"12"` raised a bare TypeError from the comparison, and —
        # the fail-OPEN — `{"confirmations": Infinity}` compared False and the tx was accepted as
        # sufficiently buried, forging the depth this gate exists to check. A MISSING key still
        # means depth 0 (Bitcoin Core omits it for a mempool tx), which fails closed.
        try:
            confs = nonneg_int(data.get("confirmations", 0))
        except ValueError as exc:
            raise NetworkError("getrawtransaction 'confirmations' is not a usable depth; fail-closed") from exc
        if confs < min_confirmations:
            raise InsufficientConfirmationsError(have=confs, required=min_confirmations)
        hex_str = data.get("hex", "")
        if not isinstance(hex_str, str):
            raise NetworkError("Missing hex field in raw tx response")
        try:
            raw = bytes.fromhex(hex_str)
        except ValueError:
            raise NetworkError("Invalid hex in raw tx response from Bitcoin Core")
        _verify_raw_matches_txid(raw, txid)
        return RawTx(raw)

    async def get_tx_block_height(self, txid: Txid) -> BlockHeight:
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        data = await self._rpc("getrawtransaction", [str(txid), True])
        if not isinstance(data, dict):
            raise NetworkError("Unexpected raw tx response from Bitcoin Core")
        # audit B7, missed site: the height this returns picks the header the SPV proof is
        # verified against, so it must come from the transaction we asked about.
        _assert_tx_identity(data, txid)
        # Core's getrawtransaction names the block by hash and reports no height (checked on a
        # Core 24 regtest node: no `blockheight` key). This read a `blockheight` key, so against a
        # real node it raised "unconfirmed" for every mined transaction. The height comes from
        # the block's own header.
        block_hash = data.get("blockhash")
        if not isinstance(block_hash, str):
            raise NetworkError(f"tx {str(txid)[:16]}… is unconfirmed (no blockhash)")
        header = await self._rpc("getblockheader", [block_hash, True])
        if not isinstance(header, dict) or header.get("hash") != block_hash:
            raise NetworkError(
                "getblockheader returned a header for another block than the tx's blockhash; fail-closed"
            )
        try:
            return BlockHeight(nonneg_int(header.get("height")))
        except (ValueError, ValidationError):
            raise NetworkError("Invalid height in getblockheader response")

    async def get_tx_output_script_type(self, txid: Txid, output_index: int) -> str:
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        data = await self._rpc("getrawtransaction", [str(txid), True])
        _assert_tx_identity(data, txid)  # audit B7 — see the Esplora sibling
        index = _output_index(output_index)
        try:
            vout = data["vout"][index]
            script_type = vout["scriptPubKey"].get("type", "unknown")
            type_map = {
                "pubkeyhash": "p2pkh",
                "scripthash": "p2sh",
                "witness_v0_keyhash": "p2wpkh",
                "witness_v1_taproot": "p2tr",
            }
            return type_map.get(script_type, "unknown")
        except (KeyError, IndexError, TypeError):
            raise NetworkError("Could not parse output script type from Bitcoin Core response")

    async def get_outpoint_spender(self, txid: Txid, vout: int, *, max_scan_blocks: int = 2016) -> RawTx | None:
        """The transaction spending ``txid:vout`` as this node sees it, or ``None`` while it is unspent.

        ``gettxout`` (mempool included) answers "unspent". Otherwise the spender is looked for in
        the mempool (``gettxspendingprevout``, Bitcoin Core 24 and later; an older node skips this)
        and then in every block from the funding transaction's block to the tip. Each candidate's
        bytes are re-hashed against its txid and must spend the outpoint.

        Fails closed: ``NetworkError`` when the node does not hold the outpoint unspent and no
        spender is found. That covers a funding transaction the node does not know, one that is
        unconfirmed with no spender in the mempool, and a span of more than ``max_scan_blocks``
        blocks. On a node older than Core 24 a spender that is only in the mempool cannot be seen,
        so it raises too, saying so. Reading the funding transaction's block needs ``-txindex``
        (or a wallet that holds the transaction), as the rest of this class's confirmed-transaction
        reads do. A spender is returned at whatever depth it has, mempool included; the caller
        decides what depth it needs before acting on it.

        It trusts this one node. A node that lags the chain (still syncing, or partitioned) answers
        from stale state, so "unspent" means unspent at that node's tip. The txid check covers the
        witness-stripped bytes only: a witness the node serves is not bound by it.
        """
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        index = _output_index(vout)
        prevout = bytes.fromhex(str(txid))[::-1] + index.to_bytes(4, "little")
        utxo = await self._rpc("gettxout", [str(txid), index, True])
        if utxo is not None:
            if not isinstance(utxo, dict):
                raise NetworkError("Unexpected gettxout response from Bitcoin Core")
            return None
        mempool_readable = True
        try:
            mempool = await self._rpc("gettxspendingprevout", [[{"txid": str(txid), "vout": index}]])
        except NetworkError:
            mempool = None  # a node without the RPC: only the block scan below can find the spender
            mempool_readable = False
        if isinstance(mempool, list):
            for entry in mempool:
                spender = entry.get("spendingtxid") if isinstance(entry, dict) else None
                if isinstance(spender, str):
                    return self._spender_bytes(
                        await self._rpc("getrawtransaction", [spender, True]), Txid(spender), prevout
                    )
        # The funding tx's height: get_tx_block_height reads it from the block header (Core's
        # getrawtransaction names the block by hash and reports no height), and raises for an
        # unknown or unconfirmed funding transaction.
        try:
            funding_height = int(await self.get_tx_block_height(txid))
        except NetworkError as exc:
            raise NetworkError(
                f"outpoint {str(txid)[:16]}…:{index} is not unspent, and its funding tx cannot be placed in a block "
                f"({exc}); no spender is in the mempool; fail-closed"
            ) from exc
        tip = int(await self.get_tip_height())
        if tip - funding_height + 1 > max_scan_blocks:  # the scan reads funding_height..tip inclusive
            raise NetworkError(
                f"outpoint {str(txid)[:16]}…:{index} is spent and its spender is not in the mempool; it lies in "
                f"{tip - funding_height + 1} blocks, more than this search reads ({max_scan_blocks}); fail-closed"
            )
        for height in range(funding_height, tip + 1):
            block_hash = await self._rpc("getblockhash", [height])
            block = await self._rpc("getblock", [block_hash, 2])
            txs = block.get("tx") if isinstance(block, dict) else None
            if not isinstance(txs, list):
                raise NetworkError(f"Unexpected getblock response at height {height}")
            for tx in txs:
                vins = tx.get("vin") if isinstance(tx, dict) else None
                if not isinstance(vins, list):
                    raise NetworkError(f"Unexpected transaction in getblock response at height {height}")
                if any(isinstance(v, dict) and v.get("txid") == str(txid) and v.get("vout") == index for v in vins):
                    return self._spender_bytes(tx, Txid(str(tx.get("txid"))), prevout)
        raise NetworkError(
            f"outpoint {str(txid)[:16]}…:{index} is not unspent at this node, and no transaction spending it was "
            + (
                "found in the mempool or the blocks since it was mined; fail-closed"
                if mempool_readable
                else "found in the blocks since it was mined. This node cannot list mempool spenders "
                "(no gettxspendingprevout: Bitcoin Core before 24), so the spender may be unconfirmed: "
                "retry once it confirms, or use a Core 24+ node; fail-closed"
            )
        )

    @staticmethod
    def _spender_bytes(data: Any, spender: Txid, prevout: bytes) -> RawTx:
        """A spender candidate's raw bytes, bound to its txid and checked to spend *prevout*."""
        from pyrxd.btc_wallet.taproot import btc_input_outpoints_from_raw

        hex_str = data.get("hex") if isinstance(data, dict) else None
        if not isinstance(hex_str, str):
            raise NetworkError("Missing hex field for a spending transaction")
        try:
            raw = bytes.fromhex(hex_str)
        except ValueError:
            raise NetworkError("Invalid hex for a spending transaction")
        _verify_raw_matches_txid(raw, spender)
        try:
            spends = prevout in btc_input_outpoints_from_raw(raw)
        except ValidationError as exc:
            raise NetworkError(f"could not parse a spending transaction's inputs; fail-closed ({exc})") from exc
        if not spends:
            raise NetworkError("the reported spending transaction does not spend the outpoint; fail-closed")
        return RawTx(raw)

    async def get_merkle_proof(self, txid: Txid, height: BlockHeight) -> tuple[list[str], int]:
        # gettxoutproof returns a hex-encoded merkle block; parsing it fully is
        # out of scope here.  Return a stub that raises unless overridden.
        raise NetworkError(
            "get_merkle_proof is not directly available via Bitcoin Core RPC "
            "in this implementation — use a dedicated indexer or electrumx source."
        )


# ─────────────────────────────────────────────── MultiSourceBtcDataSource


_hash256 = hash256  # Bitcoin SHA-256d, from the one definition in pyrxd.hash


def _verify_raw_matches_txid(raw: bytes, txid: Txid) -> None:
    """Bind server-returned tx bytes to the REQUESTED txid (fail-closed) — F-004.

    A source (or a MITM'd endpoint) can return a *different* transaction than the
    one asked for — e.g. a same-preimage claim with a different txid that happens to
    be buried deeper — and the reorg/claim path would then measure the wrong tx's
    depth, firing an irreversible asset claim off a still-reorgable BTC claim. We
    recompute the txid locally from the returned bytes (witness-stripped, the same
    derivation the BTC leg already trusts) and reject any mismatch.
    """
    from pyrxd.btc_wallet.taproot import btc_txid_from_raw

    try:
        derived = btc_txid_from_raw(bytes(raw))
    except Exception as exc:
        raise NetworkError("could not derive a txid from the returned tx bytes; fail-closed") from exc
    if derived.lower() != str(txid).lower():
        raise NetworkError(f"returned tx bytes do not match the requested txid {str(txid)[:16]}…; fail-closed")


class MultiSourceBtcDataSource(BtcDataSource):
    """A quorum-based composite data source.

    For read operations, all sources are queried concurrently and the result is
    returned only if at least *quorum* sources agree.  For broadcast-style
    operations, sources are tried in order until one succeeds.

    Parameters
    ----------
    sources:
        Two or more ``BtcDataSource`` instances of DISTINCT OPERATORS (known operators, else
        registered domain; this quorum takes no declarations). Each must carry a ``source_key``
        (every shipped source derives one from its URL); two sources with one key are refused,
        because one operator agreeing with itself is not a quorum. That grouping is not proof of independence — see
        :mod:`pyrxd.network.source_identity`.
    quorum:
        Minimum number of agreeing sources required (default 2).
    """

    def __init__(self, sources: list[BtcDataSource], quorum: int = 2) -> None:
        if not sources:
            raise ValidationError("MultiSourceBtcDataSource requires at least one source")
        require_distinct_sources(sources, what="MultiSourceBtcDataSource")
        # `quorum` went unvalidated here while both sibling quorum readers
        # (:class:`MultiSourceBtcFundingReader`, :class:`~pyrxd.gravity.watch.adapters.
        # MultiSourceRxdChainSource`) refuse `quorum < 1`. A 0 or negative quorum makes
        # `_require_quorum`'s `len(group) >= self._quorum` vacuously true, so the FIRST
        # source's answer is returned as "the quorum's" — corroboration silently switched off
        # by a typo, which is the failure this class exists to prevent.
        if not isinstance(quorum, int) or isinstance(quorum, bool) or quorum < 1:
            raise ValidationError("quorum must be an int >= 1")
        self._sources = list(sources)  # a copy: the caller's list cannot change the count after checks
        self._quorum = quorum

    @property
    def source_count(self) -> int:
        """How many distinct sources this composite reads (each one operator, enforced at construction)."""
        return len(self._sources)

    async def close(self) -> None:
        """Close all underlying sources."""
        for source in self._sources:
            await source.close()

    def _check_quorum_possible(self) -> None:
        if len(self._sources) < self._quorum:
            raise NetworkError(f"Not enough sources: have {len(self._sources)}, need quorum {self._quorum}")

    async def _gather_results(self, coro_factory) -> list[Any]:
        """Run coro_factory(source) for all sources concurrently."""
        tasks = [coro_factory(source) for source in self._sources]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        return list(results)

    def _require_quorum(self, results: list[Any], key_fn) -> Any:
        """Return the value backed by the LARGEST group of ≥ quorum sources; raise otherwise.

        Every value read through here (a block hash, a header, a header chain, a raw transaction,
        a tx height, an output script type, a merkle proof) is *deterministic*: honest sources on
        the same chain cannot disagree about it. So the counting rule is a majority vote, and it
        has had two different bugs:

        1. It returned the FIRST group to reach the quorum, in source order. With five sources at
           ``quorum=2``, two colluding sources placed early beat three honest ones simply by
           being listed first, and the caller was handed the minority answer with no signal that
           anything disagreed.
        2. Closing (1) by refusing whenever more than one group reached the quorum swapped a
           wrong answer for no answer, and handed the same two colluding sources a **veto** over
           the three honest ones: 3-vs-2 at ``quorum=2`` raised, regardless of order. That is
           still a minority deciding the outcome — availability is an attack surface, and on a
           chain with no RBF or CPFP an aborted confirmation wait can cost funds.

        Neither the position nor the mere existence of a rival group is evidence. The *size* of
        the group is, so the largest qualifying group wins: a lying minority can no longer
        inflate a value (it is outvoted) and can no longer deny one (it is outvoted).

        **The tie-break is deliberately not content-derived.** On an exact tie the caller gets a
        ``NetworkError``, which is deterministic — it depends only on the multiset of answers,
        never on source order. Every content-based alternative (smallest hash, first seen) is
        worse than refusing: a source that is lying is free to *choose* what it reports, so it
        can trivially grind a value that wins any ordering on the bytes. A genuine tie means half
        the sources are lying or forked and there is no majority truth to find; naming that is
        the signal the operator needs to find the bad endpoint.

        (Tip height is the one value where honest sources legitimately differ, by a block, at a
        propagation boundary, so it is deliberately NOT read through here — see
        :meth:`get_tip_height`, which applies the same majority rule to a *lower bound* instead
        of demanding an exact match. Everything still routed here is exact-match by
        construction.)
        """
        counts: dict = {}
        non_responders = sum(1 for r in results if isinstance(r, Exception))
        for r in results:
            if isinstance(r, Exception):
                continue
            k = key_fn(r)
            counts[k] = [*counts.get(k, []), r]

        agreed = [group for group in counts.values() if len(group) >= self._quorum]
        if agreed:
            best = max(len(group) for group in agreed)
            winners = [group for group in agreed if len(group) == best]
            if len(winners) != 1:
                raise NetworkError(
                    f"Sources disagree: {len(winners)} DIFFERENT values are tied at {best} source(s) "
                    f"each (quorum {self._quorum} of {len(self._sources)}). These reads are "
                    "deterministic, so a tie means half the sources are lying or on another chain; "
                    "refusing to pick one, because a lying source chooses what it reports and would "
                    "win any tie-break on the value itself. Fail-closed."
                )
            # SILENCE IS NOT CORROBORATION. The winning group must outvote every source that did
            # not back it — including the ones that answered nothing. A source that failed to
            # respond might have disagreed, and an attacker does not have to out-argue an honest
            # endpoint it can simply make unreachable (public endpoints rate-limit; a network
            # partition is indistinguishable from an outage). Counting only RESPONDERS let a
            # minority of the configured set win by attrition: measured, 3 lying sources of 7 at
            # quorum=2 returned their forged value once 2 honest endpoints were down.
            if best <= len(self._sources) - best:
                raise NetworkError(
                    f"Source quorum not reached: the leading value is backed by {best} of "
                    f"{len(self._sources)} configured sources, which is not a majority "
                    f"({non_responders} did not respond). These reads are deterministic, so a "
                    "source that did not answer cannot be counted as agreeing — refusing rather "
                    "than letting a minority decide a value while the rest are unreachable. "
                    "Fail-closed."
                )
            return winners[0][0]

        successful = sum(1 for r in results if not isinstance(r, Exception))
        raise NetworkError(
            f"Source quorum not reached: {successful}/{len(self._sources)} sources responded, quorum is {self._quorum}"
        )

    async def get_tip_height(self) -> BlockHeight:
        """Highest tip a strict MAJORITY of the responding sources corroborate (never fewer than
        ``quorum`` of them).

        Tip height is the ONE value in this interface that honest, non-malicious sources on the
        same chain legitimately disagree about: a block takes time to propagate, so at any moment
        some endpoints are one (occasionally two) blocks ahead of the others. Routing it through
        :meth:`_require_quorum`, which demands an EXACT match, therefore refused a completely
        ordinary reading — ``[900000, 900001]`` at ``quorum=1``, or an even 2/2 split at
        ``quorum=2`` — and a refusal here is not a safe default. The caller is a confirmation
        wait on a chain with neither RBF nor CPFP (``gravity.trade``), so an abort during a
        timelock race costs the funds the check was protecting. A guard that refuses valid work
        is its own fund-safety bug.

        **Why dropping the exact-match rule is safe here, and what replaces it.** Heights are
        *monotone and cumulative*: a source reporting tip ``H`` asserts "the chain has reached at
        least ``H``", which implies every weaker claim ``tip >= h`` for ``h <= H``. Corroboration
        therefore does not need identical replies — the count backing a candidate ``H`` is simply
        how many sources reported at least ``H``. Sorting the answers descending, the value at
        index ``r - 1`` is the largest ``H`` that ``r`` sources back. Set ``r`` to a strict
        majority of the sources that answered, floored at ``quorum``:

        * **Inflation is refused.** A minority reporting a high tip sits above index ``r - 1``
          and never moves the answer — and it is discarded silently, with no DoS. This is the
          attack that matters, because an inflated tip overstates confirmation depth and can talk
          a caller into treating a shallow or absent transaction as buried. Two colluding sources
          out of five lose to the three honest ones (the same majority rule
          :meth:`_require_quorum` applies to exact-match values), rather than winning by being
          the ``quorum``-th answer.
        * **Deflation is refused too** — which a plain ``min()`` across all sources would NOT be.
          One stuck or lying source reporting height 0 would drag ``min()`` to 0 forever and
          stall every confirmation wait behind it. A minority low answer sits below index
          ``r - 1`` and is discarded just the same. (This is the one property the old exact-match
          gate did have, and losing it would have traded one refusal bug for another.)
        * **Honest skew is tolerated**, because a one-block spread is no longer a disagreement to
          adjudicate. It just means the corroborated lower bound is the older block — the same
          "only as buried as the most pessimistic source" conservatism as
          :meth:`MultiSourceBtcFundingReader.confirmations`, applied to whichever block the
          majority has actually seen.

        **The majority is over the CONFIGURED sources, not the ones that answered.** Counting
        only responders let an attacker win by attrition rather than by argument: it does not
        have to out-vote an honest endpoint it can make unreachable, and a rate-limited public
        endpoint is indistinguishable from a suppressed one. ``quorum`` stays as the availability
        gate — that many sources must answer — but it no longer decides the *value*, because
        raising it above a majority used to make the result MORE deflatable, not less: at 5
        sources with ``quorum=5`` the answer was ``heights[4]``, the minimum, so one source
        reporting 0 returned 0. That is the exact ``min()`` failure this method was written to
        avoid, reappearing in the configuration an operator would choose for *more* assurance.

        **The cost, stated rather than buried.** Discarding the lowest ``len(sources) - r``
        readings is what makes a stuck or lying source unable to drag the tip down — but those
        same readings are where genuine pessimism lives. Three honest sources reporting
        900_002 / 900_001 / 900_000 now yield **900_001**, not the minimum 900_000, so a depth
        computed as ``tip - tx_height`` can read one block deeper than the most cautious source
        would say. That is the exchange: tolerate up to ``len(sources) - r`` malicious or stuck
        sources, and accept a tip up to that many propagation steps above the absolute floor.
        It cannot be had both ways — honouring the lowest reading *is* what let one source
        reporting 0 return 0. A caller wanting more conservatism should require more
        confirmations, which is the knob that exists for it.

        Two further consequences worth knowing:

        * At ``len(sources) == 2`` a majority is both of them, so one unreachable source fails
          the read. Two endpoints cannot tell a liar from a laggard. An operator who genuinely
          wants to trust a single source should configure ONE source, where the majority is
          that source and the read succeeds; configuring two is a request for cross-checking,
          and losing one means the cross-check cannot be performed.
        * ``quorum`` below the majority no longer buys availability, because the majority
          governs. It still governs :meth:`_require_quorum`'s minimum group size.
        """
        self._check_quorum_possible()
        results = await self._gather_results(lambda s: s.get_tip_height())
        heights = sorted((int(r) for r in results if not isinstance(r, Exception)), reverse=True)
        required = len(self._sources) // 2 + 1
        if len(heights) < max(self._quorum, required):
            raise NetworkError(
                f"Source quorum not reached: {len(heights)}/{len(self._sources)} sources responded, "
                f"quorum is {self._quorum} and a majority of the configured sources is {required}. "
                "A source that did not answer cannot be counted as corroborating a height."
            )
        # heights is sorted DESCENDING and a reported tip H asserts "the chain reached at least
        # H", so the value at index required-1 is the largest height `required` sources back.
        return BlockHeight(heights[required - 1])

    async def get_block_hash(self, height: BlockHeight) -> Hex32:
        if not isinstance(height, BlockHeight):
            height = BlockHeight(height)
        self._check_quorum_possible()
        results = await self._gather_results(lambda s: s.get_block_hash(height))
        return self._require_quorum(results, bytes)

    async def get_block_header_hex(self, height: BlockHeight) -> bytes:
        if not isinstance(height, BlockHeight):
            height = BlockHeight(height)
        self._check_quorum_possible()
        results = await self._gather_results(lambda s: s.get_block_header_hex(height))
        return self._require_quorum(results, lambda h: h)

    async def get_header_chain(self, start_height: BlockHeight, count: int) -> list[bytes]:
        if not isinstance(start_height, BlockHeight):
            start_height = BlockHeight(start_height)
        self._check_quorum_possible()
        results = await self._gather_results(lambda s: s.get_header_chain(start_height, count))

        # Agreement check: compare concatenated bytes.
        def chain_key(chain: list[bytes]) -> bytes:
            return b"".join(chain)

        return self._require_quorum(results, chain_key)

    async def get_raw_tx(self, txid: Txid, min_confirmations: int = 6) -> RawTx:
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        self._check_quorum_possible()
        results = await self._gather_results(lambda s: s.get_raw_tx(txid, min_confirmations))
        # Agreement: compare hash256 of the raw bytes.
        agreed = self._require_quorum(results, lambda tx: _hash256(bytes(tx)))
        # F-004: even with quorum agreement, bind the agreed bytes to the requested txid.
        _verify_raw_matches_txid(bytes(agreed), txid)
        return agreed

    async def get_tx_block_height(self, txid: Txid) -> BlockHeight:
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        self._check_quorum_possible()
        results = await self._gather_results(lambda s: s.get_tx_block_height(txid))
        return self._require_quorum(results, int)

    async def get_tx_output_script_type(self, txid: Txid, output_index: int) -> str:
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        self._check_quorum_possible()
        results = await self._gather_results(lambda s: s.get_tx_output_script_type(txid, output_index))
        return self._require_quorum(results, lambda t: t)

    async def get_merkle_proof(self, txid: Txid, height: BlockHeight) -> tuple[list[str], int]:
        if not isinstance(txid, Txid):
            txid = Txid(txid)
        if not isinstance(height, BlockHeight):
            height = BlockHeight(height)
        self._check_quorum_possible()
        results = await self._gather_results(lambda s: s.get_merkle_proof(txid, height))
        return self._require_quorum(results, lambda r: (tuple(r[0]), r[1]))


# ─────────────────────────────────────────── mempool.space value-moving adapters
#
# The HTLC BtcLeg injects a BtcBroadcaster (POST /api/tx) and a BtcFundingReader
# (read confs/amount). On mainnet there is no Bitcoin node — mempool.space HTTP is
# the proven path. These satisfy the leg's duck-typed Protocols (htlc_leg.py).
# Broadcast is kept OFF the read-only BtcDataSource ABC (a deliberate split): these
# are the value-moving edge and get their own auditable classes.
#
# DECISION (dust-mainnet plan, panel): a single mempool.space endpoint reporting a
# false confirmation depth DEFEATS the reorg gate. For dust this is accepted with an
# explicit SPOF acknowledgement + operator corroboration; for any above-dust value the
# conf reader MUST be backed by a multi-source quorum. The reader below is the
# single-source dust adapter; it is fail-closed (unknown/unconfirmed => 0 => raise),
# never "assume confirmed".


class _MempoolHttpClient:
    """Shared HTTP plumbing for the mempool.space value-moving adapters.

    A thin session + URL helper mirroring MempoolSpaceSource, so the broadcaster and
    funding reader don't each re-implement it. TLS validation stays on (aiohttp
    default) — do NOT disable it; a MITM'd endpoint defeats the reorg gate.

    Sessions carry an EXPLICIT total request timeout. Without one, aiohttp's default
    is "no timeout" — a stalled mempool.space endpoint can hang a request indefinitely,
    blowing through the resume_deadline check at the loop top by minutes per call.
    30s is conservative for the small JSON / hex blobs the adapters fetch.
    (Red-team finding NEW #7 on 44707a3.)
    """

    DEFAULT_TIMEOUT_S: float = 30.0

    def __init__(self, base_url: str = "https://mempool.space/api", *, timeout_s: float | None = None) -> None:
        self._base_url = base_url.rstrip("/") + "/"
        self.source_key = source_key(base_url)
        self._session: aiohttp.ClientSession | None = None
        self._timeout_s = self.DEFAULT_TIMEOUT_S if timeout_s is None else float(timeout_s)

    async def session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self._timeout_s))
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()
            self._session = None

    def url(self, *parts: str) -> str:
        result = self._base_url
        for part in parts:
            result = urljoin(result, part)
        return result

    async def tip_height(self) -> int:
        s = await self.session()
        try:
            async with s.get(self.url("blocks/tip/height"), allow_redirects=False) as resp:
                body = await _check_response_size(resp)
                if resp.status != 200:
                    raise NetworkError(f"HTTP {resp.status} fetching tip height")
                return int(body.strip())
        except (aiohttp.ClientError, ValueError) as exc:
            raise NetworkError("could not fetch tip height") from exc

    async def tx_status(self, txid: Txid) -> dict:
        """``/tx/{txid}/status`` -> dict (confirmed, block_height) or fail-closed."""
        s = await self.session()
        status = await _get_json(s, self.url(f"tx/{_safe_txid_path(txid)}/status"))
        if not isinstance(status, dict):
            raise NetworkError("unexpected tx status response")
        return status

    async def tx_json(self, txid: Txid) -> dict:
        s = await self.session()
        data = await _get_json(s, self.url(f"tx/{_safe_txid_path(txid)}"))
        if not isinstance(data, dict):
            raise NetworkError("unexpected tx json response")
        return data

    async def outspend(self, txid: Txid, vout: int) -> dict:
        """``/tx/{txid}/outspend/{vout}`` -> dict (``spent``, and the spender when spent).

        ``spent`` must be a real JSON boolean. Checking only ``"spent" in data`` let
        ``{"spent": null}`` — what a broken or hostile Esplora-shaped server emits for "no
        data" — reach the caller, where it evaluated falsy and was read as UNSPENT (audit B1).
        An un-interpretable liveness answer is refused at the wire, not normalized.
        """
        s = await self.session()
        data = await _get_json(s, self.url(f"tx/{_safe_txid_path(txid)}/outspend/{_safe_int_path(vout)}"))
        if not isinstance(data, dict) or not isinstance(data.get("spent"), bool):
            raise NetworkError("unexpected outspend response: 'spent' is missing or not a boolean; fail-closed")
        return data


#: Bitcoin Core's reject reasons for a transaction whose fee is too low to relay ("min relay fee not
#: met", "mempool min fee not met", "mempool full": trimmed on arrival) or to replace another under
#: BIP125 ("insufficient fee"). Matched
#: in a broadcaster's error text to raise :class:`FeeRejected` (#850 PR 9a). From Bitcoin Core's
#: reject strings; not checked against a pinned Core source here.
BTC_FEE_REJECTION_MARKERS = ("min relay fee not met", "mempool min fee not met", "mempool full", "insufficient fee")


def btc_fee_rejection(text: str) -> str | None:
    """The :data:`BTC_FEE_REJECTION_MARKERS` entry *text* contains, case-insensitively, else ``None``."""
    low = text.lower()
    return next((m for m in BTC_FEE_REJECTION_MARKERS if m in low), None)


class MempoolSpaceBroadcaster:
    """``BtcBroadcaster`` over mempool.space ``POST /api/tx`` (the value-moving edge).

    Idempotent: a node that already has the tx ("already in mempool" / "txn-already-
    known" / "already in block chain") is SUCCESS — the txid is derived LOCALLY from
    the raw bytes (no node decode on mainnet), consistent with the reorg gate's
    serialize-don't-trust discipline. Any other error is a fail-closed ``NetworkError``.
    """

    def __init__(
        self, client: _MempoolHttpClient | None = None, *, base_url: str = "https://mempool.space/api"
    ) -> None:
        self._http = client or _MempoolHttpClient(base_url)

    async def broadcast(self, raw_tx: bytes) -> str:
        from ..btc_wallet.taproot import btc_txid_from_raw

        if not isinstance(raw_tx, (bytes, bytearray)) or len(raw_tx) == 0:
            raise ValidationError("raw_tx must be non-empty bytes")
        raw = bytes(raw_tx)
        # The txid is a pure function of the bytes we are about to post, so it is derived
        # BEFORE the request and the server is never asked what it is.
        expected_txid = btc_txid_from_raw(raw)
        s = await self._http.session()
        try:
            async with s.post(self._http.url("tx"), data=raw.hex(), allow_redirects=False) as resp:
                body = (await _check_response_size(resp)).decode("ascii", "replace").strip()
                if resp.status == 200:
                    # mempool.space echoes the txid as the body. That echo is a CLAIM, not
                    # evidence, and it was returned to the caller verbatim: an endpoint that
                    # answers 200 with a different id — or that never relayed anything — had
                    # `BitcoinTaprootLeg.claim()` / `.refund()` return, record and watch a txid
                    # that does not exist, while the operator believes the leg is broadcast.
                    # (`fund()` was safe only because it re-binds against the builder's txid one
                    # layer up; claim/refund return this value unbound.) Bind it here, the same
                    # way `FailoverElectrumXClient.broadcast` binds the RXD side.
                    try:
                        echoed = str(Txid(body))
                    except ValidationError:
                        raise NetworkError("broadcast returned a non-txid body")
                    if echoed.lower() != expected_txid.lower():
                        raise NetworkError(
                            f"broadcast echoed txid {echoed[:16]}… for a transaction whose id is "
                            f"{expected_txid[:16]}…; fail-closed"
                        )
                    return expected_txid
                low = body.lower()
                # Idempotent success = the tx is ALREADY PRESENT (re-broadcast is a no-op). Match only
                # SPECIFIC present-phrases, NOT a bare "already" (audit LOW-R4): a conflict/rejection like
                # "inputs already spent" (the counterparty spent the HTLC output first) contains "already"
                # but is NOT a success — misreading it would return a txid for a tx that never landed.
                # Anything not unambiguously "already present" is fail-closed.
                if any(m in low for m in ("txn-already-known", "already in block chain", "already in mempool")):
                    # Idempotent success — derive the txid locally (no node on mainnet).
                    return btc_txid_from_raw(raw)
                fee = btc_fee_rejection(body)
                if fee is not None:
                    raise FeeRejected(f"broadcast rejected (HTTP {resp.status}): {fee}", reason=fee)
                raise NetworkError(f"broadcast rejected (HTTP {resp.status})")
        except aiohttp.ClientError as exc:
            raise NetworkError("broadcast HTTP request failed") from exc

    async def close(self) -> None:
        """Release the shared HTTP client. Idempotent; mirrors :meth:`MempoolSpaceFundingReader.close`.

        Without this method every caller had to reach into ``_http`` directly to clean
        up — flagged by the post-cbd5fc0 review as a library-API gap that leaked
        through scripts.
        """
        await self._http.close()


class MempoolSpaceFundingReader:
    """``BtcFundingReader`` over mempool.space (single-source; fail-closed).

    Satisfies the leg's reader Protocol: ``read_output_amount_sats`` (funding read-back,
    D4), ``confirmations`` (the reorg gate's depth oracle — SPOF for dust, see module
    note), and ``txid_of`` (local, node-free; the gate derives its own txid but the
    Protocol method exists for non-gate callers). EVERY uncertain outcome reads 0/raises
    — never "assume confirmed".
    """

    def __init__(
        self, client: _MempoolHttpClient | None = None, *, base_url: str = "https://mempool.space/api"
    ) -> None:
        self._http = client or _MempoolHttpClient(base_url)
        #: The source this reader counts as in a quorum: its HTTP client's, which was
        #: derived from the URL it connects to. ``None`` for an injected client that cannot say.
        self.source_key: SourceKey | None = getattr(self._http, "source_key", None)

    async def confirmations(self, txid: str) -> int:
        tx = txid if isinstance(txid, Txid) else Txid(txid)
        status = await self._http.tx_status(tx)
        # `confirmed` was truthiness-tested, so the NON-EMPTY string `"false"` read as
        # CONFIRMED — the same shape as the `spent` bug below. `_esplora_status_height`
        # requires a real JSON boolean and a usable height, and still returns None (-> 0,
        # the gate's fail-closed direction) for an honest "not confirmed yet".
        block_height = _esplora_status_height(status)
        if block_height is None:
            return 0  # unconfirmed / unknown -> 0 (the gate's >= N check fails closed)
        tip = await self._http.tip_height()
        # F-005: internal consistency check. A tx cannot be in a block above the tip, and
        # a real confirmed tx sits at height >= 1. An inverted/garbage response is a
        # confused or lying source — fail-closed LOUD (raise) rather than silently
        # computing a depth from it. NOTE: over-reporting via a plausible-but-false LOW
        # height is NOT detectable from a single source; above-dust value MUST corroborate
        # across sources of distinct operators / SPV header burial (see the module DECISION note).
        if block_height < 1 or block_height > int(tip):
            raise NetworkError(
                f"inconsistent confirmation data for {str(tx)[:16]}…: block_height={block_height}, tip={int(tip)}; "
                "fail-closed"
            )
        confs = int(tip) - block_height + 1
        return confs if confs > 0 else 0

    async def read_output_amount_sats(self, txid: str, vout: int, *, min_confirmations: int) -> int:
        tx = txid if isinstance(txid, Txid) else Txid(txid)
        confs = await self.confirmations(tx)
        if confs < min_confirmations:
            raise InsufficientConfirmationsError(have=confs, required=min_confirmations)
        data = await self._http.tx_json(tx)
        _assert_tx_identity(data, tx)
        # audit B7, missed site: `data["vout"][vout]` WRAPS on a negative index, so
        # `read_output_amount_sats(txid, -1)` returned the LAST output's amount as if it were
        # output -1's — the sibling `read_confirmed_unspent_output` and every
        # `get_tx_output_script_type` already refuse that, this one did not. The value read here
        # is what a maker's counter-funding gate compares against the amount it expects at a
        # SPECIFIC outpoint, so binding the amount to the wrong output is the whole failure.
        index = _output_index(vout)
        try:
            return _finite_int(data["vout"][index]["value"])  # mempool.space vout value is in sats
        except (KeyError, IndexError, TypeError, ValueError, OverflowError) as exc:
            raise NetworkError(f"could not read output value for {str(tx)[:16]}…:{index}") from exc

    async def read_confirmed_unspent_output(self, txid: str, vout: int) -> tuple[bytes, int]:
        """Return the ``(scriptPubKey, value_sats)`` of a CONFIRMED, UNSPENT output — the
        :class:`pyrxd.btc_wallet.htlc_leg.BtcConfirmedOutputReader` capability the maker-side
        counter-funding gate needs where there is no local node (mainnet).

        Esplora has no ``gettxout``, so this composes the three reads that make the same
        statement: the tx is confirmed (``/tx/{txid}/status`` via :meth:`confirmations`), the
        output exists with this SPK/value (``/tx/{txid}``), and it is still UNSPENT
        (``/tx/{txid}/outspend/{vout}``). Every uncertain outcome RAISES — a caller is deciding
        whether to lock its own asset against this output, so "probably fine" is not an answer.
        Single-source: for real value wrap several in :class:`MultiSourceBtcFundingReader`."""
        tx = txid if isinstance(txid, Txid) else Txid(txid)
        index = _output_index(vout)  # `int(vout)` read 1.9 and True as output 1
        if await self.confirmations(tx) < 1:
            raise OutputStateAnswer(f"output {str(tx)[:16]}…:{index} is unconfirmed or unknown; fail-closed")
        data = await self._http.tx_json(tx)
        _assert_tx_identity(data, tx)
        try:
            out = data["vout"][index]
            spk = bytes.fromhex(str(out["scriptpubkey"]))
            value = _finite_int(out["value"])  # Esplora reports the output value in sats
        except (KeyError, IndexError, TypeError, ValueError, OverflowError) as exc:
            raise NetworkError(f"could not read output {str(tx)[:16]}…:{index}; fail-closed") from exc
        if not spk or value < 0:
            raise NetworkError(f"output {str(tx)[:16]}…:{index} has an empty scriptPubKey or negative value")
        spend = await self._http.outspend(tx, index)
        # Only the boolean ``False`` means UNSPENT (audit B1). The old
        # ``bool(spend.get("spent", True))`` defaulted a MISSING key to SPENT but read a key that
        # was PRESENT-and-falsy — ``null`` / ``0`` / ``""`` / ``[]`` — as UNSPENT, so a hostile or
        # buggy source could present an already-swept HTLC output as live and the maker's
        # counter-funding gate would lock its own asset against BTC that is already gone.
        spent_flag = spend.get("spent", True)
        if spent_flag is not False:
            if not isinstance(spent_flag, bool):
                raise NetworkError(
                    f"output {str(tx)[:16]}…:{index} has an uninterpretable 'spent' field "
                    f"({type(spent_flag).__name__}); refusing to read it as UNSPENT — fail-closed"
                )
            raise OutputStateAnswer(f"output {str(tx)[:16]}…:{index} is already SPENT; fail-closed")
        return spk, value

    async def outpoint_spender(self, txid: str, vout: int) -> RawTx | None:
        """The transaction spending ``txid:vout`` as this Esplora sees it (mempool included), or
        ``None`` while it is unspent (#850 PR 9a, the BTC disposition reader's discovery read).

        ``/tx/{txid}/outspend/{vout}`` names the spender; its bytes come from ``/tx/{spender}/hex``
        and must hash to that txid and spend the outpoint. A spend with no usable txid, or bytes
        that fail either check, raise: only the boolean ``spent: false`` reads as unspent."""
        tx = txid if isinstance(txid, Txid) else Txid(txid)
        index = _output_index(vout)
        spend = await self._http.outspend(tx, index)
        if spend["spent"] is False:
            return None
        spender = spend.get("txid")
        if not isinstance(spender, str) or not _is_hex64(spender):
            raise OutputStateAnswer(
                f"outspend for {str(tx)[:16]}…:{index} says spent but names no usable txid; fail-closed"
            )
        s = await self._http.session()
        raw = await _get_hex_bytes(s, self._http.url(f"tx/{_safe_txid_path(Txid(spender))}/hex"))
        return BitcoinCoreRpcSource._spender_bytes(
            {"hex": raw.hex()}, Txid(spender), bytes.fromhex(str(tx))[::-1] + index.to_bytes(4, "little")
        )

    async def tx_block(self, txid: str) -> tuple[int, str] | None:
        """``(height, block hash)`` of the block holding *txid* per ``/tx/{txid}/status``, or ``None``
        while it is unconfirmed."""
        tx = txid if isinstance(txid, Txid) else Txid(txid)
        status = await self._http.tx_status(tx)
        height = _esplora_status_height(status)
        if height is None:
            return None
        block_hash = status.get("block_hash")
        if not isinstance(block_hash, str) or not _is_hex64(block_hash):
            raise NetworkError(
                f"tx status for {str(tx)[:16]}… is confirmed but names no usable block hash; fail-closed"
            )
        return height, block_hash.lower()

    async def txid_of(self, raw_tx: bytes) -> str:
        from ..btc_wallet.taproot import btc_txid_from_raw

        return btc_txid_from_raw(bytes(raw_tx))

    async def list_address_utxos(self, address: str) -> list[dict]:
        """``/address/{addr}/utxo`` -> [{txid, vout, value_sats, confirmed, height}].

        The operator uses this (no node on mainnet) to find the funding UTXO to hand the
        BtcLeg. Returns confirmed+unconfirmed; the caller filters/conf-gates as needed.
        """
        if not isinstance(address, str) or not address:
            raise ValidationError("address must be a non-empty string")
        s = await self._http.session()
        data = await _get_json(s, self._http.url(f"address/{quote(address, safe='')}/utxo"))
        if not isinstance(data, list):
            raise NetworkError("unexpected address utxo response")
        out: list[dict] = []
        for u in data:
            try:
                st = u.get("status", {}) if isinstance(u, dict) else {}
                # audit B7: these were bare `int()`. A negative `value`/`vout` was returned
                # verbatim, `1234.99` was silently truncated to `1234`, and `Infinity` escaped as
                # OverflowError — absent from the tuple below. This is how the operator picks the
                # funding outpoint to hand the BTC leg.
                out.append(
                    {
                        "txid": str(Txid(u["txid"])),
                        "vout": nonneg_int(u["vout"]),
                        "value_sats": int(Satoshis(nonneg_int(u["value"]))),
                        "confirmed": require_bool(st.get("confirmed", False)),
                        "height": nonneg_int(st["block_height"]) if st.get("block_height") is not None else None,
                    }
                )
            except (KeyError, TypeError, ValueError, ValidationError) as exc:
                raise NetworkError("malformed address utxo entry") from exc
        return out

    async def close(self) -> None:
        await self._http.close()


_SATS_PER_BTC = Decimal(100_000_000)


class BitcoinCoreFundingReader:
    """``BtcFundingReader`` over a Bitcoin Core JSON-RPC node (the regtest/local-node milestone).

    The node-backed sibling of :class:`MempoolSpaceFundingReader`: reads funding value +
    confirmation depth from a local Bitcoin Core node (needs ``-txindex`` so ``getrawtransaction``
    resolves any tx, not only wallet txs). Shares the injected async ``rpc(method, params)`` callable
    (e.g. :attr:`BitcoinCoreRpcSource._rpc`) with :class:`BitcoinCoreBroadcaster`, so one
    session/auth backs both. Fail-closed, mirroring the mempool.space reader: every uncertain outcome
    reads 0 / raises — never "assume confirmed".
    """

    def __init__(self, rpc: Any) -> None:
        if not callable(rpc):
            raise ValidationError("rpc must be an async callable rpc(method, params)")
        self._rpc = rpc
        #: The source key, when *rpc* is a bound method of a client that knows its URL
        #: (e.g. :attr:`BitcoinCoreRpcSource._rpc`); otherwise ``None``, which a quorum refuses.
        self.source_key: SourceKey | None = getattr(getattr(rpc, "__self__", None), "source_key", None)

    async def _verbose_tx(self, txid: str) -> dict:
        tx = txid if isinstance(txid, Txid) else Txid(txid)
        data = await self._rpc("getrawtransaction", [str(tx), True])
        if not isinstance(data, dict):
            raise NetworkError("getrawtransaction did not return a verbose object; fail-closed")
        # Bind the body to the request. `getrawtransaction ... true` echoes `txid`, and both
        # readers built on this helper — the confirmation depth AND the funded amount — are
        # value gates: an endpoint answering with a DIFFERENT (deeper, or differently-valued)
        # transaction's verbose body satisfies both without fabricating a single field. The
        # sibling `BitcoinCoreRpcSource.get_tx_output_script_type` has bound this since audit B7;
        # this path never did.
        _assert_tx_identity(data, tx)
        return data

    async def confirmations(self, txid: str) -> int:
        # NB (review MEDIUM, source-trust): this is the node's SELF-REPORTED depth — a single hostile/buggy
        # node could OVER-report it, defeating a reorg-depth gate that trusts one source. The txid pin can't
        # catch this (depth isn't in the tx). For real value use MultiSourceBtcFundingReader (quorum) so no
        # single source's depth is load-bearing.
        data = await self._verbose_tx(txid)
        confs = data.get("confirmations")
        if confs is None:
            # In the mempool / unconfirmed / unknown -> 0, so the reorg gate's ``>= N`` check
            # fails closed rather than treating an un-mined tx as buried.
            return 0
        try:
            confs = finite_int(confs)
        except ValueError as exc:
            raise NetworkError("node reported an unreadable confirmation depth; fail-closed") from exc
        return confs if confs > 0 else 0

    @staticmethod
    def _btc_to_sats(btc_value) -> int:
        # BTC -> sats WITHOUT float error: str(value) is round-trip-safe for the node's ≤8-dp decimal,
        # and Decimal makes the *1e8 exact (a naive float *1e8 can land on 99999.999… and truncate).
        # audit B7: every failure mode here escaped as something the caller does not catch.
        # `Decimal("twelve")` raises decimal.InvalidOperation (an ArithmeticError, NOT a
        # ValueError); `Decimal("Infinity")` reaches int() as OverflowError and `Decimal("NaN")`
        # as ValueError. All three left the maker's counter-funding gate as a bare traceback.
        try:
            amount = Decimal(str(btc_value))
        except InvalidOperation as exc:
            raise NetworkError("node reported an unreadable output value; fail-closed") from exc
        if not amount.is_finite():
            raise NetworkError("node reported a non-finite output value (Infinity/NaN); fail-closed")
        sats = int((amount * _SATS_PER_BTC).to_integral_value(rounding=ROUND_HALF_UP))
        if sats < 0:
            raise NetworkError("node reported a negative output value; fail-closed")
        return sats

    async def read_output_amount_sats(self, txid: str, vout: int, *, min_confirmations: int) -> int:
        confs = await self.confirmations(txid)
        if confs < min_confirmations:
            raise InsufficientConfirmationsError(have=confs, required=min_confirmations)
        data = await self._verbose_tx(txid)
        index = _output_index(vout)  # audit B7, missed site — see MempoolSpaceFundingReader
        try:
            btc_value = data["vout"][index]["value"]  # Bitcoin Core reports the output value in BTC
        except (KeyError, IndexError, TypeError) as exc:
            raise NetworkError(f"could not read output value for {str(txid)[:16]}…:{index}") from exc
        return self._btc_to_sats(btc_value)

    async def read_confirmed_unspent_output(self, txid: str, vout: int) -> tuple[bytes, int]:
        """Return the ``(scriptPubKey, value_sats)`` of a CONFIRMED, UNSPENT output — read authoritatively
        from the node via ``gettxout`` (``include_mempool=False``), NOT from any self-reported locator.

        A spent/unconfirmed/unknown outpoint makes ``gettxout`` return ``null`` -> fail closed. This is
        the binding a maker needs to prove the taker's advertised funding outpoint actually pays the
        expected HTLC scriptPubKey (and is still spendable) before locking its own asset — the
        locator's own ``scriptpubkey()`` is attacker-supplied and proves nothing about the outpoint.
        """
        tx = str(txid if isinstance(txid, Txid) else Txid(txid))
        index = _output_index(vout)  # `int(vout)` read 1.9 and True as output 1
        res = await self._rpc("gettxout", [tx, index, False])  # False: confirmed UTXO set only
        if not isinstance(res, dict):
            # An answer (the node says spent, unconfirmed or unknown), not silence: a multi-source
            # dust read must count it as disagreement (release Mythos B-3).
            raise OutputStateAnswer(
                f"gettxout for {tx[:16]}…:{index} returned null — the output is spent, unconfirmed, or "
                "unknown; fail-closed"
            )
        spk_hex = (res.get("scriptPubKey") or {}).get("hex") if isinstance(res.get("scriptPubKey"), dict) else None
        if not isinstance(spk_hex, str) or not spk_hex:
            raise NetworkError("gettxout returned no scriptPubKey hex; fail-closed")
        try:
            spk = bytes.fromhex(spk_hex)
        except ValueError as exc:
            raise NetworkError("gettxout scriptPubKey hex is not valid hex; fail-closed") from exc
        if "value" not in res:
            raise NetworkError("gettxout returned no value; fail-closed")
        return spk, self._btc_to_sats(res["value"])

    async def outpoint_spender(self, txid: str, vout: int) -> RawTx | None:
        """The transaction spending ``txid:vout`` as this node sees it, or ``None`` while it is
        unspent (#850 PR 9a, the BTC disposition reader's discovery read).

        :meth:`BitcoinCoreRpcSource.get_outpoint_spender` does the work, so this needs *rpc* to be
        that source's bound ``_rpc`` (how every shipped caller builds this reader); otherwise it
        raises rather than guess. Fails closed exactly as that method does."""
        source = getattr(self._rpc, "__self__", None)
        read = getattr(source, "get_outpoint_spender", None)
        if read is None:
            raise NetworkError(
                "this BitcoinCoreFundingReader was not built on a BitcoinCoreRpcSource, so it cannot read "
                "an outpoint's spender; fail-closed"
            )
        return cast("RawTx | None", await read(Txid(str(txid)), _output_index(vout)))

    async def tx_block(self, txid: str) -> tuple[int, str] | None:
        """``(height, block hash)`` of the block holding *txid*, or ``None`` while it is in no block.
        The height is read from that block's own header, as :meth:`BitcoinCoreRpcSource.
        get_tx_block_height` reads it."""
        data = await self._verbose_tx(txid)
        block_hash = data.get("blockhash")
        if block_hash is None:
            return None
        if not isinstance(block_hash, str) or not _is_hex64(block_hash):
            raise NetworkError("getrawtransaction returned an unusable blockhash; fail-closed")
        header = await self._rpc("getblockheader", [block_hash, True])
        if not isinstance(header, dict) or header.get("hash") != block_hash:
            raise NetworkError(
                "getblockheader returned a header for another block than the tx's blockhash; fail-closed"
            )
        try:
            return nonneg_int(header.get("height")), block_hash.lower()
        except ValueError as exc:
            raise NetworkError("getblockheader returned an unusable height; fail-closed") from exc

    async def txid_of(self, raw_tx: bytes) -> str:
        # Local, node-free (mirrors MempoolSpaceFundingReader): the reorg gate derives its own txid,
        # but the Protocol method exists for non-gate callers.
        from ..btc_wallet.taproot import btc_txid_from_raw

        return btc_txid_from_raw(bytes(raw_tx))


class MultiSourceBtcFundingReader:
    """Quorum ``BtcFundingReader`` over N Esplora-style providers of DISTINCT OPERATORS.

    Audit 2026-05-29 F-17: mitigates the single-source confirmation-depth SPOF — a
    lone compromised/MITM'd source that OVER-reports depth (under-reports
    ``block_height``) can make an unburied/reorgable tx look final and trigger a
    premature release.

    Operator policy (decided 2026-05-29):
      * ``quorum`` = 2 of 3 providers (majority): tolerates one source down or lying.
      * ``dust_cap_sats`` = 10_000: at/below the cap a single successful read is
        accepted (the documented dust posture); ABOVE it the quorum is REQUIRED
        (fail-closed).
      * :meth:`confirmations` returns the depth that the quorum and a majority of the CONFIGURED
        sources vouch for (:func:`~pyrxd.network.quorum_depth.depth_vouched_by_quorum` at
        ``max(quorum, configured // 2 + 1)``): a minority of over-reporters cannot raise it, and
        an under-reporting minority cannot hold it down. With exactly that many answers it is their
        minimum.
      * :meth:`read_output_amount_sats` requires >= ``quorum`` sources to agree on the
        EXACT amount, and a majority of the CONFIGURED sources (a silent source is not
        agreement); disagreement fails closed unless that rule picks one answer alone.

    Satisfies the same duck-typed reader Protocol as :class:`MempoolSpaceFundingReader`,
    so it is a drop-in for the reorg gate / funding read-back on above-dust swaps. A
    failing source is simply dropped from the quorum (never fails the whole read).
    """

    #: Default mainnet Esplora endpoints: three registered domains (mempool.space, blockstream.info,
    #: emzy.de), so three sources — not proven independent (the operator limit in
    #: :mod:`pyrxd.network.source_identity`).
    DEFAULT_MAINNET_ENDPOINTS = (
        "https://mempool.space/api",
        "https://blockstream.info/api",
        "https://mempool.emzy.de/api",
    )

    def __init__(self, readers: list, *, quorum: int = 2, dust_cap_sats: int = 10_000) -> None:
        readers = list(readers)
        # ONE OPERATOR, ONE VOTE. Each reader names its source (`source_key`, derived from its URL:
        # known operator, else registered domain), and two readers with one key are refused:
        # they would agree with each other and be counted as corroboration. Several URLs of one
        # source belong in ONE `SameSourceFailover` reader, which is what `from_endpoints` builds.
        require_distinct_sources(readers, what="MultiSourceBtcFundingReader")
        if quorum < 1:
            raise ValidationError("quorum must be >= 1")
        if len(readers) < quorum:
            raise ValidationError(f"need at least quorum={quorum} readers, got {len(readers)}")
        if dust_cap_sats < 0:
            raise ValidationError("dust_cap_sats must be >= 0")
        self._readers = readers
        self._quorum = quorum
        self._dust_cap_sats = dust_cap_sats

    @classmethod
    def from_endpoints(
        cls,
        urls: Sequence[str],
        *,
        quorum: int = 2,
        dust_cap_sats: int = 10_000,
        allow_insufficient_diversity: bool = False,
        timeout_s: float | None = None,
    ) -> MultiSourceBtcFundingReader:
        """Build the reader from Esplora base URLs, requiring at least ``quorum`` DISTINCT sources.

        URLs are grouped by :func:`~pyrxd.network.source_identity.source_key` (by registered
        domain, or an operator pyrxd ships knowledge of; no declaration reaches this count), and
        each group becomes ONE reader — several URLs of
        one group are that reader's failover list
        (:class:`~pyrxd.network.source_identity.SameSourceFailover`), never several votes.

        A quorum of one operator's endpoints is false corroboration (one hostile/buggy/MITM'd operator
        satisfies the whole "quorum"), so e.g. two ``mempool.space`` URLs can never form a genuine
        2-of-2. By default this **fails closed** (raises ``ValidationError``) when the endpoints
        resolve to fewer than ``quorum`` distinct sources, rather than silently clamping the effective quorum down to 1 —
        a log-only clamp could arm single-source above-dust custody (the F-17 SPOF) on a misconfig.

        Pass ``allow_insufficient_diversity=True`` to explicitly accept the degraded low-/single-source
        posture (mirrors the refund executor's ``--auto-refund-on-single-source`` dust opt-in); the clamp is then logged
        loudly so the operator sees the real corroboration level."""
        if not urls:
            raise ValidationError("from_endpoints requires at least one endpoint URL")
        groups = group_by_source(urls)
        distinct = len(groups)
        if distinct < quorum:
            if not allow_insufficient_diversity:
                raise ValidationError(
                    f"BTC funding quorum: {len(urls)} endpoint(s) resolve to only {distinct} distinct "
                    f"source(s) (registered domains, or operators pyrxd ships knowledge of), short of quorum={quorum}. "
                    f"A quorum of one operator's endpoints is false corroboration (one hostile/buggy "
                    f"operator satisfies it), so this fails closed. "
                    f"Configure >= {quorum} DISTINCT operators, or pass allow_insufficient_diversity=True "
                    f"to explicitly accept the degraded single-/low-source posture."
                )
            logger.warning(
                "BTC funding quorum: %d endpoint(s) resolve to only %d distinct source(s); clamping quorum "
                "%d -> %d (allow_insufficient_diversity). A quorum of one operator's endpoints is false "
                "corroboration — configure >= %d DISTINCT operators for a %d-of-N quorum.",
                len(urls),
                distinct,
                quorum,
                max(1, distinct),
                quorum,
                quorum,
            )
        effective = max(1, min(quorum, distinct))

        def one(url: str) -> MempoolSpaceFundingReader:
            if timeout_s is None:
                return MempoolSpaceFundingReader(base_url=url)
            return MempoolSpaceFundingReader(_MempoolHttpClient(url, timeout_s=timeout_s))

        readers = [
            one(group[0]) if len(group) == 1 else SameSourceFailover([one(u) for u in group]) for _key, group in groups
        ]
        return cls(readers, quorum=effective, dust_cap_sats=dust_cap_sats)

    @classmethod
    def default_mainnet(
        cls, *, quorum: int = 2, dust_cap_sats: int = 10_000, timeout_s: float | None = None
    ) -> MultiSourceBtcFundingReader:
        """Wire the three default mainnet Esplora endpoints (three registered domains, 2-of-3).
        ``timeout_s`` is each request's timeout (default: the HTTP client's own)."""
        return cls.from_endpoints(
            cls.DEFAULT_MAINNET_ENDPOINTS, quorum=quorum, dust_cap_sats=dust_cap_sats, timeout_s=timeout_s
        )

    def wrapped(self, wrap: Callable[[Any], Any]) -> MultiSourceBtcFundingReader:
        """The same quorum and dust cap over ``wrap(reader)`` of each source's reader."""
        readers = [wrap(r) for r in self._readers]
        return type(self)(readers, quorum=self._quorum, dust_cap_sats=self._dust_cap_sats)

    def panel(self) -> tuple[tuple[Any, ...], int]:
        """``(readers, quorum)``: the per-source readers and how many must agree, for a read that
        asks each source itself (the BTC disposition reader, #850 PR 9a). One reader per source,
        as the constructor enforces."""
        return tuple(self._readers), self._quorum

    def _agreed(self, answers: list, *, value_of: Callable[[Any], int], what: str) -> tuple[Any, int]:
        """The answer the sources back, refusing whenever a quorum is needed and not met.

        The documented dust posture holds only while no source disagrees: one or more answers,
        all the same and at or below ``dust_cap_sats``, are accepted. Every other answer needs
        the quorum, judged by three rules:

        * ``count >= quorum``;
        * on disagreement, no other answer is backed as often. ``Counter.most_common`` broke a
          tie by list order, so a lying primary's below-dust value won a 1-1 split with one vote
          and moved the read into single-source dust mode. One endpoint must not choose what the
          others verify;
        * SILENCE IS NOT CORROBORATION: the winner must outvote every CONFIGURED source that did
          not back it, the silent ones included (the rule ``MultiSourceBtcDataSource.
          _require_quorum`` applies). ``_gather`` drops failed sources, so counting responders
          let two colluders of five win once the honest sources were made unreachable.

        The tie rule is implied by the silence rule today: a tie means at least ``2 * count``
        sources answered, so ``count <= configured - count`` already refuses it, and no test can
        tell the tie clause apart (release panel, lane 7). It is kept on purpose, so a tie stays
        refused if the silence rule is ever relaxed.
        """
        ranked = Counter(answers).most_common()
        agreed, count = ranked[0]
        disagree = len(ranked) > 1
        if not disagree and value_of(agreed) <= self._dust_cap_sats:
            return agreed, count
        configured = len(self._readers)
        if count < self._quorum or (disagree and ranked[1][1] == count) or count <= configured - count:
            reason = "sources disagree" if disagree else "above-dust answer"
            raise NetworkError(
                f"{reason} on the {what}: the most-backed answer ({value_of(agreed)} sats) is "
                f"corroborated by only {count} source(s) ({len(answers)} answered, {len(ranked)} distinct) "
                f"of {configured} configured; it needs quorum={self._quorum} backing it alone and a "
                "majority of the configured sources, since a source that did not answer is not "
                "agreement. Fail-closed."
            )
        return agreed, count

    async def _gather(self, coro_fn) -> list:
        """Run ``coro_fn`` on every reader; return only the successful (non-Exception)
        results. A failing source is dropped — it never fails the whole read."""
        results = await asyncio.gather(*(coro_fn(r) for r in self._readers), return_exceptions=True)
        return [x for x in results if not isinstance(x, Exception)]

    async def confirmations(self, txid: str, *, value_sats: int | None = None) -> int:
        """Quorum'd confirmation depth: the deepest that at least ``max(quorum, configured // 2 + 1)``
        sources report (:func:`~pyrxd.network.quorum_depth.depth_vouched_by_quorum`; the minimum when
        fewer answer).

        ``value_sats`` selects the dust gate: ``None`` (the default, used by the
        reorg gate) or any value above ``dust_cap_sats`` REQUIRES the quorum and
        fails closed otherwise; a value at/below the cap accepts a single source.
        """
        oks = [int(c) for c in await self._gather(lambda r: r.confirmations(txid))]
        require_quorum = value_sats is None or int(value_sats) > self._dust_cap_sats
        # The depth must be vouched for by as many sources as an amount needs (`_agreed`): the quorum
        # AND a majority of the configured sources. With the quorum alone, `quorum` colluders of a
        # larger panel set the depth against an answering honest majority (release Mythos B-1: 2 of
        # 5 answering 100 against three answering 1 gave 100). On the shipped 3-source, quorum-2
        # panel the two rules agree.
        need = max(self._quorum, len(self._readers) // 2 + 1)
        if require_quorum and len(oks) < need:
            raise NetworkError(
                f"confirmation depth corroborated by only {len(oks)} source(s); above-dust reads "
                f"require quorum={self._quorum} and a majority ({need}) of {len(self._readers)} "
                "configured sources (F-17). Fail-closed."
            )
        if not oks:
            return 0  # below-dust, no source responded -> 0 (the gate's >= N check fails closed)
        # Below dust with fewer than `need` answers this is their minimum (the dust posture).
        return depth_vouched_by_quorum(oks, need)

    async def read_output_amount_sats(self, txid: str, vout: int, *, min_confirmations: int) -> int:
        """Quorum'd output-amount read-back. Above the dust cap the exact amount must
        be corroborated by >= ``quorum`` sources; the conf depth is quorum'd separately."""
        # Read amounts WITHOUT each reader's own conf gate (min_confirmations=0); a
        # single quorum'd conf check is applied below.
        amounts = [
            int(a) for a in await self._gather(lambda r: r.read_output_amount_sats(txid, vout, min_confirmations=0))
        ]
        if not amounts:
            raise NetworkError("no source returned the output amount (F-17 fail-closed)")
        agreed, _count = self._agreed(amounts, value_of=lambda a: a, what="output amount")
        confs = await self.confirmations(txid, value_sats=agreed)
        if confs < min_confirmations:
            raise InsufficientConfirmationsError(have=confs, required=min_confirmations)
        return agreed

    async def read_confirmed_unspent_output(self, txid: str, vout: int) -> tuple[bytes, int]:
        """Quorum'd ``(scriptPubKey, value_sats)`` of a confirmed, unspent output.

        The maker-side counter-funding gate decides whether to lock the maker's own asset on this
        answer, so it gets the same F-17 treatment as the amount read: the EXACT ``(spk, value)``
        pair must be corroborated by >= ``quorum`` sources above the dust cap, and a source that
        reports the output as spent/unconfirmed simply fails and drops out. Fail-closed when no
        source answers or the quorum is short — a single MITM'd endpoint must not be able to
        certify a funding output that is not there."""
        results = await asyncio.gather(
            *(r.read_confirmed_unspent_output(txid, vout) for r in self._readers), return_exceptions=True
        )
        pairs = [x for x in results if not isinstance(x, BaseException)]
        if not pairs:
            raise NetworkError("no source returned a confirmed unspent output (F-17 fail-closed)")
        normalized = [(bytes(spk), int(value)) for spk, value in pairs]
        said_spent = sum(isinstance(x, OutputStateAnswer) for x in results)
        if said_spent and max(v for _s, v in normalized) <= self._dust_cap_sats:
            # The dust posture accepts one source "while no source disagrees". A source that answers
            # "spent" or "unconfirmed" disagrees; it is not silence (release Mythos B-3). Above dust
            # `_agreed` already needs a majority of the configured sources.
            raise NetworkError(
                f"{said_spent} source(s) answered that this output is spent or unconfirmed while "
                f"{len(normalized)} reported it unspent; a dust read is accepted from one source only "
                "when no source disagrees. Fail-closed."
            )
        (agreed_spk, agreed_value), _count = self._agreed(
            normalized, value_of=lambda p: p[1], what="confirmed unspent output (scriptPubKey/value)"
        )
        return agreed_spk, agreed_value

    async def txid_of(self, raw_tx: bytes) -> str:
        from ..btc_wallet.taproot import btc_txid_from_raw

        return btc_txid_from_raw(bytes(raw_tx))

    async def list_address_utxos(self, address: str) -> list[dict]:
        """UTXO discovery (not a value gate): return the first source that responds."""
        for r in self._readers:
            try:
                return await r.list_address_utxos(address)
            except NetworkError:
                continue
        raise NetworkError("no source returned address utxos")

    async def close(self) -> None:
        await asyncio.gather(*(r.close() for r in self._readers if hasattr(r, "close")), return_exceptions=True)


def choose_funding_reader(value_sats: int, *, single, multi, dust_cap_sats: int = 10_000):
    """Route a funding-reader choice by swap value (audit 2026-05-29 F-17).

    Returns the SINGLE-source reader for a value at/below ``dust_cap_sats`` (the
    documented dust posture — a deliberate single-source SPOF the operator accepts
    for trivial value) and the MULTI-source quorum reader ABOVE it (fail-closed
    corroboration; see :class:`MultiSourceBtcFundingReader`). Inject the result as
    a :class:`~pyrxd.btc_wallet.htlc_leg.BtcLeg`'s ``funding_reader``.

    ``single`` and ``multi`` may each be a reader INSTANCE or a zero-argument
    FACTORY — a factory is invoked only for the chosen reader, so the unused one
    (e.g. the quorum reader's three HTTP sessions on a dust swap) is never built.

    Use network-appropriate readers: the quorum reader's ``default_mainnet()``
    endpoints are mainnet-only, so a signet/testnet above-dust path must supply its
    own endpoint set.
    """
    if int(value_sats) < 0:
        raise ValidationError("value_sats must be >= 0")
    if int(dust_cap_sats) < 0:
        raise ValidationError("dust_cap_sats must be >= 0")
    chosen = single if int(value_sats) <= int(dust_cap_sats) else multi
    return chosen() if callable(chosen) else chosen
