"""Watch-only UTXO discovery from an account xpub (CLI-side, no private key).

The agent vends the account ``xpub`` on unlock; this turns it into a spendable
UTXO set the way ``HdWallet.refresh``/``collect_spendable`` do — but key-free.
For each spendable output it also fetches the FULL source tx, because the agent
verifies every prevout against it (C1) before signing. Network I/O only; the
returned coords + source txs are exactly what :class:`WatchOnlyTxBuilder` needs.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..hash import hash256
from ..hd.bip32 import Xpub
from ..hd.wallet import _has_token_history, refuse_unbounded_scan
from ..network.electrumx import ElectrumXClient, UtxoRecord, script_hash_for_address
from ..script.type import P2PKH
from ..security.errors import NetworkError, ValidationError
from ..security.types import Txid
from ..transaction.transaction import Transaction
from .watch_only import WatchOnlyUtxo

#: BIP44 chains: 0 = external/receive, 1 = internal/change.
_EXTERNAL_CHAIN = 0
_INTERNAL_CHAIN = 1
_DEFAULT_GAP_LIMIT = 20


@dataclass(frozen=True)
class WatchOnlyScan:
    """Result of a watch-only scan: spendable UTXOs + the next unused change index."""

    utxos: list[WatchOnlyUtxo]
    next_change_index: int


async def collect_watch_only_utxos(
    account_xpub: Xpub, client: ElectrumXClient, *, gap_limit: int = _DEFAULT_GAP_LIMIT
) -> WatchOnlyScan:
    """Gap-limit scan both BIP44 chains from the public xpub and collect spendable UTXOs.

    An address is used by the same rule :meth:`HdWallet._scan_chain` applies: history at
    its P2PKH script hash, or, when that is empty, at any of its token script hashes
    (:func:`~pyrxd.hd.wallet._has_token_history`, #787). Without the second half, a run
    of ``gap_limit`` token-only addresses ended this scan and hid the plain RXD beyond
    them, and a token-only change address was handed out again as change. The scan stops
    at the same depth as the HD one (:func:`~pyrxd.hd.wallet.refuse_unbounded_scan`), so
    a server that reports history everywhere cannot keep it deriving forever.

    ``get_utxos`` enumerates a used address's spendable outputs; ``get_transaction`` fetches each output's source tx (for the
    agent's C1 prevout check). Also reports the next unused internal index, so the
    caller can place change on a fresh change address. No private key is touched.
    """
    if not isinstance(account_xpub, Xpub):
        raise ValidationError("account_xpub must be an Xpub (watch-only discovery: no private key)")
    if not isinstance(gap_limit, int) or isinstance(gap_limit, bool) or gap_limit <= 0:
        raise ValidationError("gap_limit must be a positive int")

    utxos: list[WatchOnlyUtxo] = []
    next_change_index = 0
    for change in (_EXTERNAL_CHAIN, _INTERNAL_CHAIN):
        chain_xpub = account_xpub.ckd(change)
        consecutive_unused = 0
        index = 0
        while consecutive_unused < gap_limit:
            refuse_unbounded_scan(client, change, index, gap_limit=gap_limit)
            address = chain_xpub.ckd(index).address()
            script_hash = script_hash_for_address(address)
            if await client.get_history(script_hash) or await _has_token_history(client, address):
                consecutive_unused = 0
                if change == _INTERNAL_CHAIN:
                    next_change_index = index + 1
                for utxo in await client.get_utxos(script_hash):
                    raw = bytes(await client.get_transaction(Txid(utxo.tx_hash)))
                    utxos.append(
                        WatchOnlyUtxo(
                            txid=utxo.tx_hash,
                            vout=utxo.tx_pos,
                            value=_value_from_source(utxo, raw, address),
                            change=change,
                            index=index,
                            source_tx_hex=raw.hex(),
                        )
                    )
            else:
                consecutive_unused += 1
            index += 1
    return WatchOnlyScan(utxos=utxos, next_change_index=next_change_index)


def _value_from_source(utxo: UtxoRecord, raw: bytes, address: str) -> int:
    """The output's value read from its source transaction, not from the indexer's UTXO list.

    The builder sizes change from this value, and the agent signs the value in the source tx. When
    the indexer under-reported it, the difference went to the fee unseen: the CLI showed and reported
    the indexer's fee while the signed transaction paid more (release Mythos A-3). The bytes are
    bound to the outpoint by their hash, so they, not the list, decide the value. An indexer that
    disagrees with them is lying or broken, and the send stops rather than pick one.
    """
    if hash256(raw)[::-1].hex() != utxo.tx_hash:
        raise NetworkError(f"source transaction for {utxo.tx_hash[:16]}… does not hash to its txid; fail-closed")
    src = Transaction.from_hex(raw)
    if src is None or not 0 <= utxo.tx_pos < len(src.outputs):
        raise NetworkError(f"indexer listed {utxo.tx_hash[:16]}…:{utxo.tx_pos}, which its source transaction lacks")
    out = src.outputs[utxo.tx_pos]
    if out.locking_script.serialize() != P2PKH().lock(address).serialize():
        raise NetworkError(
            f"indexer listed {utxo.tx_hash[:16]}…:{utxo.tx_pos} under {address}, but that output does not pay it"
        )
    if out.satoshis != utxo.value:
        raise NetworkError(
            f"indexer reports {utxo.value} photons for {utxo.tx_hash[:16]}…:{utxo.tx_pos}, but its source "
            f"transaction says {out.satoshis}; refusing to size a send from a disputed value"
        )
    return int(out.satoshis)
