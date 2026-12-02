"""CLI-side client for the signing agent.

Thin, stateless wrapper over the Unix socket: each call opens a connection, does
one request/response round-trip, and closes. If the socket is absent or refuses
the connection the agent is simply not running — the caller gets a typed
:class:`SignerUnavailableError` and falls back to the in-process mnemonic prompt.
Daemon-side refusals (declined confirmation, validation failures) surface as the
same typed errors the in-process signer raises, so callers handle one vocabulary.
"""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Literal

from .errors import SignerBusyError, SignerDeclined, SignerError, SignerUnavailableError
from .protocol import SignedResult, SigningRequest
from .transport import recv_frame, send_frame


def agent_socket_path(wallet_path: Path) -> Path:
    """The agent socket co-located with the wallet file: ``<wallet dir>/agent.sock``.

    Single definition so the CLI's ``agent`` and ``wallet send`` commands cannot drift
    to different (possibly looser) socket locations (security-panel M6).
    """
    return Path(wallet_path).parent / "agent.sock"


class AgentClient:
    """Talks to a running :class:`~pyrxd.agent.daemon.AgentDaemon`."""

    def __init__(self, socket_path: str | Path, *, connect_timeout_s: float = 2.0) -> None:
        self._socket_path = Path(socket_path)
        self._timeout = connect_timeout_s

    def state(self) -> Literal["live", "busy", "absent"]:
        """Probe the agent without raising.

        ``live``: it answered a status query. ``busy``: a listener did not answer
        within the timeout, or (on Linux) its listen queue was full, which is what a
        running agent looks like while it waits for a person to confirm another
        spend; it may still hold the unlocked seed. On macOS a full queue refuses
        the connection like a dead listener does, so it reads ``absent``. ``absent``: no socket, a refused connect, a dropped
        connection, or a non-ok answer.
        """
        try:
            resp = self._roundtrip({"op": "status"})
        except SignerBusyError:
            return "busy"
        except (SignerUnavailableError, SignerError):
            return "absent"
        return "live" if resp.get("ok") else "absent"

    def is_live(self) -> bool:
        """True iff an agent answers a status query on the socket (never raises).

        False for a busy agent too; use :meth:`state` where "busy" must not be
        read as "not running".
        """
        return self.state() == "live"

    def account_xpub(self) -> str:
        """The account xpub the agent vends (for watch-only tx building)."""
        return self._unwrap(self._roundtrip({"op": "xpub"}))["xpub"]

    def sign(self, request: SigningRequest) -> SignedResult:
        """Send a signing request; return the signed tx or raise the typed error."""
        # The daemon answers only after a human approves the spend on its own tty,
        # so the reply wait must not inherit the 2 s connect bound (#45).
        resp = self._roundtrip({"op": "sign", "request": request.to_dict()}, wait_for_human=True)
        return SignedResult.from_dict(self._unwrap(resp))

    def lock(self) -> bool:
        """Ask the agent to lock (zeroize + shut down).

        Returns True once the agent confirms the lock, False if no agent is
        reachable (nothing to lock). Raises :class:`SignerBusyError` if the agent is
        running but did not answer (see :meth:`state`), so the lock is NOT confirmed,
        and :class:`SignerError` if the agent refused.
        """
        try:
            resp = self._roundtrip({"op": "lock"})
        except SignerBusyError:
            raise
        except SignerUnavailableError:
            return False
        self._unwrap(resp)
        return True

    # ---- internals -------------------------------------------------------

    def _connect(self) -> socket.socket:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self._timeout)
        try:
            sock.connect(str(self._socket_path))
        except (BlockingIOError, TimeoutError) as exc:
            # A full listen queue means a listener exists but is not accepting: the
            # serial daemon is parked on a confirmation. Linux reports it as EAGAIN on
            # a socket with a timeout. macOS reports ECONNREFUSED (from XNU source, not
            # run here), which cannot be told apart from a dead listener and falls
            # through to "unavailable" below.
            sock.close()
            raise SignerBusyError(f"signing agent at {self._socket_path} is not accepting connections: {exc}") from exc
        except OSError as exc:
            sock.close()
            raise SignerUnavailableError(f"signing agent not reachable at {self._socket_path}: {exc}") from exc
        return sock

    def _roundtrip(self, request: dict, *, wait_for_human: bool = False) -> dict:
        """One request/response exchange.

        ``connect_timeout_s`` always bounds the connect. It also bounds the reply
        wait for the quick ops (status, xpub, lock), so a busy daemon cannot hang
        ``is_live``. With ``wait_for_human`` the reply wait is unbounded: a sign
        reply comes only after the person at the daemon's terminal answers.

        After connecting, a timeout is raised as :class:`SignerBusyError` (the
        agent is running but did not answer) and any other ``OSError`` as
        :class:`SignerUnavailableError`, never as a bare ``OSError``. No signed
        transaction has been returned at that point.
        """
        sock = self._connect()
        try:
            if wait_for_human:
                sock.settimeout(None)
            send_frame(sock, request)
            return recv_frame(sock)
        except TimeoutError as exc:
            raise SignerBusyError(f"signing agent at {self._socket_path} did not answer in time: {exc}") from exc
        except OSError as exc:
            raise SignerUnavailableError(f"signing agent at {self._socket_path} did not answer: {exc}") from exc
        finally:
            sock.close()

    @staticmethod
    def _unwrap(resp: dict) -> dict:
        """Return the ``result`` payload, or raise the typed error the daemon sent."""
        if resp.get("ok"):
            return resp["result"]
        kind = resp.get("kind")
        message = str(resp.get("error", "agent error"))
        if kind == "declined":
            raise SignerDeclined(message)
        raise SignerError(message)
