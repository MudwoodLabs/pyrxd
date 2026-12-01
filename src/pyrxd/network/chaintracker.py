"""ChainTracker — verifies Merkle inclusion proofs against block headers.

Usage
-----
    source = MultiSourceBtcDataSource(
        [MempoolSpaceSource(), BlockstreamSource()], quorum=2
    )
    tracker = ChainTracker(source)
    valid = await tracker.is_valid_root(merkle_root_bytes, block_height)

Trust
-----
The header is the only thing that ties a Merkle root to the chain, and a header from
one server is that server's claim: it can write any Merkle root into an 80-byte blob,
and a proof-of-work check against the header's own ``nBits`` does not stop it, because
the server also picks ``nBits`` (a minimum-difficulty header takes seconds to mine). So
the header must come from a majority of distinct operators. ``ChainTracker`` refuses a
single source unless the caller passes ``allow_single_source=True``, which says, in the
code, that this one server is trusted to tell the truth about headers.
"""

from __future__ import annotations

from ..security.errors import ValidationError
from ..security.types import BlockHeight, Hex32
from ..spv.pow import verify_header_pow
from .bitcoin import BtcDataSource, MultiSourceBtcDataSource


class ChainTracker:
    """Verifies Merkle inclusion proofs against confirmed block headers.

    Bitcoin block header layout (80 bytes, all fields little-endian):
      - version      :  4 bytes  [0:4]
      - prev_hash    : 32 bytes  [4:36]
      - merkle_root  : 32 bytes  [36:68]  ← compared here
      - time         :  4 bytes  [68:72]
      - bits         :  4 bytes  [72:76]
      - nonce        :  4 bytes  [76:80]

    The ``merkle_root`` in the header is stored in little-endian byte order,
    matching the convention used by ``MerklePath.compute_root()``.

    *btc_source* must be a :class:`~pyrxd.network.bitcoin.MultiSourceBtcDataSource` over at
    least two sources, whose majority rule makes at least two distinct operators agree on the
    header bytes. Any other source is refused with ``ValidationError`` unless
    ``allow_single_source=True`` is passed (see the module docstring for why).

    Every header is also checked to be 80 bytes with valid proof of work against its own
    ``nBits``. That catches a garbled or carelessly forged header; it is not a difficulty
    check and is not what makes the header trustworthy.
    """

    def __init__(self, btc_source: BtcDataSource, *, allow_single_source: bool = False) -> None:
        if allow_single_source is not True and allow_single_source is not False:
            raise ValidationError("allow_single_source must be a bool")
        if not allow_single_source and not (
            isinstance(btc_source, MultiSourceBtcDataSource) and btc_source.source_count >= 2
        ):
            raise ValidationError(
                "ChainTracker needs headers corroborated by distinct operators: pass a "
                "MultiSourceBtcDataSource over at least two sources. One server can forge a header "
                "carrying any Merkle root, so a single source is refused unless you pass "
                "allow_single_source=True to say that server is trusted."
            )
        self._source = btc_source

    async def is_valid_root(
        self,
        merkle_root: Hex32,
        height: BlockHeight,
    ) -> bool:
        """Fetch the block header at *height* and check its Merkle root.

        Parameters
        ----------
        merkle_root:
            The 32-byte Merkle root to verify (as ``Hex32``).
        height:
            Block height of the header to check against.

        Returns
        -------
        bool
            ``True`` if the header's Merkle root matches *merkle_root*.

        Raises
        ------
        ValidationError
            The source returned a header that is not 80 bytes, or whose ``nBits`` is malformed.
        SpvVerificationError
            The header's hash does not meet the target its own ``nBits`` states.
        NetworkError
            The source could not supply a header (for a quorum source: the sources disagreed).
        """
        if not isinstance(height, BlockHeight):
            height = BlockHeight(height)
        if not isinstance(merkle_root, Hex32):
            merkle_root = Hex32(merkle_root)

        header = bytes(await self._source.get_block_header_hex(height))
        # Length and proof of work against the header's own nBits. Raises on failure: a header
        # that fails either is a source misbehaving, not an ordinary "root does not match".
        verify_header_pow(header)
        # Merkle root occupies bytes 36–68 (little-endian, 32 bytes).
        extracted_root = header[36:68]
        return extracted_root == bytes(merkle_root)

    async def is_valid_root_for_height(
        self,
        root_hex: str,
        height: int,
    ) -> bool:
        """Convenience wrapper accepting hex string root and plain int height.

        This matches the signature expected by ``MerklePath.verify()``.

        Parameters
        ----------
        root_hex:
            64-char lowercase hex string (big-endian display order, as returned
            by ``MerklePath.compute_root()``).
        height:
            Block height as a plain ``int``.

        Returns
        -------
        bool
        """
        # ``compute_root()`` returns display-order (reversed) hex.
        # We must reverse to get the little-endian bytes stored in the header.
        root_bytes = bytes.fromhex(root_hex)[::-1]
        return await self.is_valid_root(
            Hex32(root_bytes),
            BlockHeight(height),
        )
