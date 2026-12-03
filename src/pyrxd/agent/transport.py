"""Length-prefixed JSON framing for the agent's Unix socket.

A frame is a 4-byte big-endian unsigned length followed by that many bytes of
UTF-8 JSON. Both sides cap the frame size so a hostile peer cannot make the
daemon (or the CLI) allocate unbounded memory. This module is pure transport —
it knows nothing about signing; the request/response *shapes* live in
:mod:`pyrxd.agent.protocol` and are carried as the JSON body.
"""

from __future__ import annotations

import json
import socket
import struct
import time

from .errors import SignerError

#: Hard cap on a single frame (8 MiB). A normal signing request — an unsigned tx
#: plus a handful of full source txs — is kilobytes; this is pure abuse defense.
MAX_FRAME_BYTES = 8 * 1024 * 1024

_LEN = struct.Struct(">I")


def send_frame(sock: socket.socket, obj: dict) -> None:
    """Serialize ``obj`` as JSON and write it as one length-prefixed frame."""
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_FRAME_BYTES:
        raise SignerError(f"frame too large to send ({len(body)} > {MAX_FRAME_BYTES})")
    sock.sendall(_LEN.pack(len(body)) + body)


def recv_frame(sock: socket.socket, *, deadline: float | None = None) -> dict:
    """Read exactly one length-prefixed JSON frame and return the decoded dict.

    Raises :class:`SignerError` on a closed/short connection, an over-cap length,
    or a non-object/invalid JSON body — fail-closed, never a partial parse.

    ``deadline`` (a ``time.monotonic()`` value) bounds the WHOLE frame, not each
    ``recv``: past it, :class:`TimeoutError` is raised. Without it a peer sending
    one byte just inside the socket timeout could hold the read open forever.
    """
    header = _recv_exact(sock, _LEN.size, deadline)
    (length,) = _LEN.unpack(header)
    if length > MAX_FRAME_BYTES:
        raise SignerError(f"frame too large ({length} > {MAX_FRAME_BYTES})")
    body = _recv_exact(sock, length, deadline)
    try:
        obj = json.loads(body.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        # ValueError covers UnicodeDecodeError, JSONDecodeError and the int-digit
        # limit on an over-long integer literal; RecursionError a deeply nested body.
        # Both are hostile-peer input and must fail as SignerError, not escape (#46).
        raise SignerError(f"malformed frame body: {type(exc).__name__}") from exc
    if not isinstance(obj, dict):
        raise SignerError("frame body must be a JSON object")
    return obj


def _recv_exact(sock: socket.socket, n: int, deadline: float | None = None) -> bytes:
    """Read exactly ``n`` bytes or raise — a short read means the peer hung up."""
    chunks: list[bytes] = []
    remaining = n
    while remaining:
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("frame not received before the deadline")
            sock.settimeout(left)
        chunk = sock.recv(remaining)
        if not chunk:
            raise SignerError("connection closed mid-frame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)
