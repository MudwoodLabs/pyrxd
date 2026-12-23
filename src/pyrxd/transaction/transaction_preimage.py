from __future__ import annotations

import struct
from io import BytesIO

from ..constants import PUSH_REF_OPCODES, REF_OPERAND_OPCODES, REF_OPERAND_WIDTH, SIGHASH
from ..hash import hash256
from ..script.script import _PUSHDATA_SIZE_WIDTH
from .transaction_input import TransactionInput
from .transaction_output import TransactionOutput

_ZERO_REF = b"\x00" * 32


def _get_push_refs(script_bytes: bytes) -> list:
    """Return sorted, deduplicated list of 36-byte ref buffers found in script_bytes.

    Collects OP_PUSHINPUTREF (0xd0) and OP_PUSHINPUTREFSINGLETON (0xd8) — the
    two opcodes whose refs Radiant files into an output's *push-ref set*. All
    other opcodes are skipped using their standard encoding (data-push length or
    single byte).

    **All five** ref-operand opcodes are WALKED, not just the two collected.
    ``OP_REQUIREINPUTREF`` (0xd1), ``OP_DISALLOWPUSHINPUTREF`` (0xd2) and
    ``OP_DISALLOWPUSHINPUTREFSIBLING`` (0xd3) carry a 36-byte immediate operand
    too (Radiant-Core ``src/script/script.cpp:710-726``); they merely land in a
    different set (``:585-607``). Treating one of them as a bare single-byte
    opcode — which this function did through 0.15.0 — resumes the walk *inside*
    the ref bytes and reads them as opcodes. On a Photonic ``nftAuthScript``
    (``OP_REQUIREINPUTREF <ref> <sha256> OP_2DROP ... OP_PUSHINPUTREFSINGLETON
    <tokenRef> ...``) that produced the wrong ref set for **~80% of refs**
    measured over 2,000 random refs, and therefore a ``hashOutputHashes`` that
    disagreed with consensus — an invalid signature on every input of any
    transaction paying to such a script. See
    ``tests/test_mut_wave_regtest_e2e.py::test_signing_an_output_that_requires_a_ref``.
    The shared operand set is :data:`pyrxd.constants.REF_OPERAND_OPCODES`; never
    hard-code a range, and never assume "not collected" means "no operand".

    The sort + dedup behavior is **consensus-required**, not a bug. Radiant
    consensus collects an output's refs into a ``std::set<uint288>`` and
    hashes them in iteration order — i.e. ascending by the *uint288 numeric
    value* of each 36-byte ref, which is **little-endian** (byte[35] is the
    most-significant). Two different files, and the distinction matters:
    Radiant-Core ``src/primitives/transaction.h``
    (``getRefHashDataSummary`` / ``writeOutputDataSummaryVector`` /
    ``GetHashOutputHashes``) holds the ``std::set`` and hashes it in
    iteration order, but the ORDER itself is ``base_blob::Compare`` and
    ``operator<`` in ``src/uint256.h:47-63`` and ``:71-73`` — ``Compare``
    walks ``m_data`` from ``WIDTH - 1`` down, so the last byte is the most
    significant, and ``operator<`` is ``Compare(...) < 0``, which is what
    ``std::less`` and therefore ``std::set`` sort by. ``uint288`` is
    ``base_blob<288>``, i.e. 36 bytes (``:178``). We therefore sort by
    ``ref[::-1]`` (the
    fully-reversed bytes), NOT by the raw byte order (which would be
    big-endian / lexicographic and diverges for any output with 2+ refs —
    the bug that made dMint contract-output signing fail ~50% of the time on
    a real node; single-ref outputs are unaffected since order is moot).
    Validated end-to-end against radiant-core regtest by
    ``tests/test_dmint_v1_regtest_e2e.py`` (2-ref contract output), and
    against the vendored ``uint256.h`` itself by
    ``tests/test_preimage_differential.py::TestUint288OrderIsTheOneRadiantUses``.

    Raises ``ValidationError`` on any script ``GetOp`` cannot walk: a ref
    opcode followed by fewer than 36 bytes, an ``OP_PUSHDATAn`` missing its
    size operand, or a push declaring more bytes than remain. The node's
    ``GetPushRefs`` returns false there and ``writeOutputDataSummaryVector``
    (``primitives_transaction.h``) throws rather than hash, so there is no
    consensus value to match. Earlier versions silently produced a hash (or
    an ``IndexError``) for such a script.
    """
    from pyrxd.security.errors import ValidationError

    refs = {}
    n_total = len(script_bytes)
    i = 0
    while i < n_total:
        op = script_bytes[i]
        i += 1
        if op in REF_OPERAND_OPCODES:
            if i + REF_OPERAND_WIDTH > n_total:
                raise ValidationError(
                    f"truncated pushref at offset {i - 1}: expected {REF_OPERAND_WIDTH} bytes "
                    f"of ref data, only {n_total - i} available"
                )
            ref = script_bytes[i : i + REF_OPERAND_WIDTH]
            i += REF_OPERAND_WIDTH
            if op in PUSH_REF_OPCODES:
                refs[ref.hex()] = ref
            continue
        if 0x01 <= op <= 0x4B:
            n = op  # direct push: the opcode is the length
        elif op in _PUSHDATA_SIZE_WIDTH:
            width = _PUSHDATA_SIZE_WIDTH[op]
            if i + width > n_total:
                raise ValidationError(
                    f"truncated push at offset {i - 1}: OP_PUSHDATA needs a {width}-byte size, "
                    f"only {n_total - i} available"
                )
            n = int.from_bytes(script_bytes[i : i + width], "little")
            i += width
        else:
            continue  # single-byte opcode, already advanced by 1
        if i + n > n_total:
            raise ValidationError(f"truncated push at offset {i - 1}: declares {n} bytes, only {n_total - i} available")
        i += n
    # Sort by uint288 numeric value (little-endian: byte[35] most-significant),
    # matching Radiant's std::set<uint288> iteration order — NOT raw lexicographic.
    return sorted(refs.values(), key=lambda r: r[::-1])


def _compute_hash_output_hashes(outputs: list[TransactionOutput], index: int = None) -> bytes:
    """Radiant-specific hashOutputHashes field in the BIP143 preimage.

    For each output (all outputs, or just output[index] for SIGHASH_SINGLE):
      - value (8-byte LE)
      - hash256(locking_script)
      - count of push refs (4-byte LE)
      - if count > 0: hash256(sorted ref bytes concatenated); else: 32 zero bytes

    The whole blob is then hash256'd.
    """
    buf = BytesIO()
    start = 0 if index is None else index
    end = (len(outputs) - 1) if index is None else index
    for i in range(start, end + 1):
        out = outputs[i]
        script_bytes = out.locking_script.serialize()
        buf.write(out.satoshis.to_bytes(8, "little"))
        buf.write(hash256(script_bytes))
        push_refs = _get_push_refs(script_bytes)
        buf.write(struct.pack("<I", len(push_refs)))
        if push_refs:
            combined = b"".join(push_refs)
            buf.write(hash256(combined))
        else:
            buf.write(_ZERO_REF)
    return hash256(buf.getvalue())


def _preimage(
    tx_input: TransactionInput,
    tx_version: int,
    tx_locktime: int,
    hash_prevouts: bytes,
    hash_sequence: bytes,
    hash_output_hashes: bytes,
    hash_outputs: bytes,
) -> bytes:
    """
    Radiant BIP-143 extension of the sighash preimage.

    Identical to Bitcoin SV BIP143 except field 8 (hashOutputHashes) is
    inserted before hashOutputs. This extra field hashes each output's value,
    script hash, ref count, and (when refs are present) the hash of the
    sorted+deduplicated refs. The ref count is 0 only for plain outputs
    (e.g. P2PKH); FT outputs carry one ``OP_PUSHINPUTREF`` and NFT singletons
    one ``OP_PUSHINPUTREFSINGLETON``, so their ref count is >= 1 — see
    ``_compute_hash_output_hashes`` / ``_get_push_refs`` above.

     1. nVersion (4-byte LE)
     2. hashPrevouts (32-byte hash)
     3. hashSequence (32-byte hash)
     4. outpoint (32-byte hash + 4-byte LE)
     5. scriptCode of the input (varint-length-prefixed)
     6. value of the output spent by this input (8-byte LE)
     7. nSequence (4-byte LE)
     8. hashOutputHashes (32-byte hash) ← Radiant extension
     9. hashOutputs (32-byte hash)
    10. nLocktime (4-byte LE)
    11. sighash type (4-byte LE)
    """
    stream = BytesIO()
    stream.write(tx_version.to_bytes(4, "little"))  # 1
    stream.write(hash_prevouts)  # 2
    stream.write(hash_sequence)  # 3
    stream.write(bytes.fromhex(tx_input.source_txid)[::-1])  # 4
    stream.write(tx_input.source_output_index.to_bytes(4, "little"))
    stream.write(tx_input.locking_script.byte_length_varint())  # 5
    stream.write(tx_input.locking_script.serialize())
    stream.write(tx_input.satoshis.to_bytes(8, "little"))  # 6
    stream.write(tx_input.sequence.to_bytes(4, "little"))  # 7
    stream.write(hash_output_hashes)  # 8 Radiant extension
    stream.write(hash_outputs)  # 9
    stream.write(tx_locktime.to_bytes(4, "little"))  # 10
    stream.write(tx_input.sighash.to_bytes(4, "little"))  # 11
    return stream.getvalue()


def tx_preimages(
    inputs: list[TransactionInput],
    outputs: list[TransactionOutput],
    tx_version: int,
    tx_locktime: int,
) -> list[bytes]:
    """
    :returns: the preimages of unsigned transaction (one per input)
    """
    _hash_prevouts = hash256(
        b"".join(bytes.fromhex(_in.source_txid)[::-1] + _in.source_output_index.to_bytes(4, "little") for _in in inputs)
    )
    _hash_sequence = hash256(b"".join(_in.sequence.to_bytes(4, "little") for _in in inputs))
    _hash_outputs = hash256(b"".join(tx_output.serialize() for tx_output in outputs))
    _compute_hash_output_hashes_all = _compute_hash_output_hashes(outputs)
    digests = []
    for i in range(len(inputs)):
        sighash = inputs[i].sighash
        # hash previous outs
        if not sighash & SIGHASH.ANYONECANPAY:
            hash_prevouts = _hash_prevouts
        else:
            hash_prevouts = b"\x00" * 32
        # hash sequence
        if not sighash & SIGHASH.ANYONECANPAY and sighash & 0x1F != SIGHASH.SINGLE and sighash & 0x1F != SIGHASH.NONE:
            hash_sequence = _hash_sequence
        else:
            hash_sequence = b"\x00" * 32
        # hash outputs and hashOutputHashes
        if sighash & 0x1F != SIGHASH.SINGLE and sighash & 0x1F != SIGHASH.NONE:
            hash_outputs = _hash_outputs
            hash_output_hashes = _compute_hash_output_hashes_all
        elif sighash & 0x1F == SIGHASH.SINGLE and i < len(outputs):
            hash_outputs = hash256(outputs[i].serialize())
            hash_output_hashes = _compute_hash_output_hashes(outputs, index=i)
        else:
            hash_outputs = b"\x00" * 32
            hash_output_hashes = b"\x00" * 32
        digests.append(
            _preimage(
                inputs[i], tx_version, tx_locktime, hash_prevouts, hash_sequence, hash_output_hashes, hash_outputs
            )
        )
    return digests


def tx_preimage(
    input_index: int,
    inputs: list[TransactionInput],
    outputs: list[TransactionOutput],
    tx_version: int,
    tx_locktime: int,
) -> bytes:
    """Calculates and returns the Radiant BIP143 preimage for a specific input index."""
    sighash = inputs[input_index].sighash

    # hash previous outs
    if not sighash & SIGHASH.ANYONECANPAY:
        hash_prevouts = hash256(
            b"".join(
                bytes.fromhex(_in.source_txid)[::-1] + _in.source_output_index.to_bytes(4, "little") for _in in inputs
            )
        )
    else:
        hash_prevouts = b"\x00" * 32

    # hash sequence
    if not sighash & SIGHASH.ANYONECANPAY and sighash & 0x1F != SIGHASH.SINGLE and sighash & 0x1F != SIGHASH.NONE:
        hash_sequence = hash256(b"".join(_in.sequence.to_bytes(4, "little") for _in in inputs))
    else:
        hash_sequence = b"\x00" * 32

    # hash outputs and hashOutputHashes (Radiant extension)
    if sighash & 0x1F != SIGHASH.SINGLE and sighash & 0x1F != SIGHASH.NONE:
        hash_outputs = hash256(b"".join(tx_output.serialize() for tx_output in outputs))
        hash_output_hashes = _compute_hash_output_hashes(outputs)
    elif sighash & 0x1F == SIGHASH.SINGLE and input_index < len(outputs):
        hash_outputs = hash256(outputs[input_index].serialize())
        hash_output_hashes = _compute_hash_output_hashes(outputs, index=input_index)
    else:
        hash_outputs = b"\x00" * 32
        hash_output_hashes = b"\x00" * 32

    return _preimage(
        inputs[input_index],
        tx_version,
        tx_locktime,
        hash_prevouts,
        hash_sequence,
        hash_output_hashes,
        hash_outputs,
    )
