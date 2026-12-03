"""The signing-agent daemon: a local Unix-socket server holding the unlocked
wallet and signing on the CLI's behalf (load-bearing §6-7).

Security posture (all THREE required, not any one):
* ``0700`` on the socket's directory **and** ``0600`` on the socket itself, so
  only the owner can reach it at the filesystem layer.
* ``SO_PEERCRED`` — the connecting process's uid must equal the daemon owner's;
  a different uid is refused before any request is read.

The seed lives in the held :class:`HdWallet` for the unlock window only. An idle
timeout auto-locks (zeroizes the seed and shuts down); ``lock`` does it on
demand. Confirmation is delegated to an injected :data:`ConfirmFn` that must
prompt on the daemon's OWN terminal (see :mod:`pyrxd.agent.confirm`) — never the
requester, who is the very same-uid process the confirmation defends against.

The accept loop is single-threaded and serial: one connection, one request, one
response. That is plenty for a single-user CLI agent and keeps the seed-touching
path free of concurrency. The listening socket carries a short timeout so the
loop wakes to evaluate the idle auto-lock even with no traffic.
"""

from __future__ import annotations

import os
import socket
import struct
import time
from collections.abc import Callable
from pathlib import Path

from ..constants import Network
from .errors import SignerDeclined, SignerError
from .hygiene import harden_process
from .protocol import SigningRequest
from .signer import AgentSigner, ConfirmFn
from .transport import recv_frame, send_frame

#: ``struct ucred`` from SO_PEERCRED: pid, uid, gid (three 32-bit ints).
_UCRED = struct.Struct("3i")

#: Default idle window before auto-lock (15 minutes).
DEFAULT_IDLE_TIMEOUT_S = 900.0

#: Max time to RECEIVE a complete request frame from an accepted peer, so a same-uid
#: client that connects then stalls cannot wedge the serial accept loop (security-panel
#: M3). It is a deadline for the whole frame, not a per-recv timeout, so trickling one
#: byte at a time cannot hold the loop (and postpone the idle auto-lock) indefinitely.
#: It bounds only the recv of the request. The post-recv confirmation wait (the human at
#: the tty) is bounded by the confirmer itself (``TtyConfirmer(timeout_s=...)``), which
#: ``pyrxd agent unlock`` sets to the idle window.
_CONN_TIMEOUT_S = 30.0


class AgentDaemon:
    """Holds an unlocked wallet and signs requests arriving on a Unix socket."""

    def __init__(
        self,
        wallet,
        *,
        socket_path: str | Path,
        confirm: ConfirmFn,
        idle_timeout_s: float = DEFAULT_IDLE_TIMEOUT_S,
        poll_interval_s: float = 0.5,
        clock: Callable[[], float] = time.monotonic,
        harden: bool = True,
        network: Network | None = None,
    ) -> None:
        self._wallet = wallet
        # *network*: the chain payee addresses are shown for in the approve prompt (see AgentSigner).
        self._signer: AgentSigner | None = AgentSigner(wallet, network=network)
        # The account xpub is public — cache it so it survives lock() and the CLI
        # can keep building watch-only after the seed is gone. Via the public seam
        # (no reach into wallet internals — security-panel M2).
        self._account_xpub = str(wallet.account_xpub())
        self._socket_path = Path(socket_path)
        self._confirm = confirm
        self._idle_timeout_s = idle_timeout_s
        self._poll = poll_interval_s
        self._clock = clock
        self._harden = harden
        self._owner_uid = os.getuid()
        self._last_activity = clock()
        self._locked = False
        self._sock: socket.socket | None = None
        self._hardening: dict | None = None

    # ---- pure, unit-testable policy --------------------------------------

    def _peer_authorized(self, uid: int) -> bool:
        """A peer is authorized iff its uid is the daemon owner's."""
        return uid == self._owner_uid

    def _should_autolock(self, now: float) -> bool:
        return not self._locked and (now - self._last_activity) >= self._idle_timeout_s

    @property
    def locked(self) -> bool:
        return self._locked

    # ---- lifecycle -------------------------------------------------------

    def serve_forever(self) -> None:
        """Bind, harden, then serve until locked (idle, on-demand, or signal)."""
        self._bind()
        if self._harden:
            self._hardening = harden_process().as_dict()
        try:
            while not self._locked:
                # Checked on every pass, not only when accept() times out: a steady
                # stream of connections (even unauthorized or malformed ones, which
                # never count as activity) would otherwise keep accept() returning
                # and hold the seed unlocked past the idle window.
                if self._should_autolock(self._clock()):
                    self.lock()
                    break
                try:
                    conn, _ = self._sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break  # socket closed under us (lock() / shutdown)
                with conn:
                    self._serve_conn_guarded(conn)
        finally:
            # Backstop: ANY exit from the loop (break, exception, return) scrubs the
            # seed + drops the key, not just the lock-op/idle paths (security-panel H2).
            self.lock()

    def lock(self) -> None:
        """Zeroize the seed, drop the wallet, and stop serving. Idempotent."""
        if self._locked:
            return
        self._locked = True
        wallet, self._wallet, self._signer = self._wallet, None, None
        try:
            wallet.zeroize()  # scrubs the seed + drops the signing-key reference (H1)
        except Exception:  # nosec B110 — best-effort scrub; locking must succeed even if zeroize raises
            pass
        self._close_socket()

    # ---- socket plumbing -------------------------------------------------

    def _bind(self) -> None:
        directory = self._socket_path.parent
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(directory, 0o700)  # enforce even if it pre-existed looser
        if self._socket_path.exists():
            if self._probe_live():
                raise SignerError(f"an agent is already running at {self._socket_path}")
            self._socket_path.unlink()  # stale socket from a dead daemon

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        # umask so the socket is created 0600 (no group/other), then chmod to be sure.
        old_umask = os.umask(0o177)
        try:
            sock.bind(str(self._socket_path))
        finally:
            os.umask(old_umask)
        os.chmod(self._socket_path, 0o600)
        sock.listen(8)
        sock.settimeout(self._poll)
        self._sock = sock

    def _probe_live(self) -> bool:
        """True iff something is accepting on the existing socket (single-instance)."""
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.5)
        try:
            probe.connect(str(self._socket_path))
            return True
        except OSError:
            return False
        finally:
            probe.close()

    def _close_socket(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None
        try:
            self._socket_path.unlink()
        except OSError:
            pass

    # ---- request handling ------------------------------------------------

    def _serve_conn_guarded(self, conn: socket.socket) -> None:
        """Serve one connection; an unexpected error answers that peer, not the loop.

        Backstop for #46: one malformed request used to raise an exception nothing
        caught, which ended ``serve_forever``. No signature is returned on this path.
        The reply names only the exception type, because its message could carry
        data from the signing internals.
        """
        try:
            self._serve_conn(conn)
        except Exception as exc:  # deliberate backstop, see docstring
            self._safe_send(conn, {"ok": False, "kind": "error", "error": f"internal error ({type(exc).__name__})"})

    def _serve_conn(self, conn: socket.socket) -> None:
        uid = self._read_peer_uid(conn)
        if uid is None or not self._peer_authorized(uid):
            self._safe_send(conn, {"ok": False, "kind": "error", "error": "peer not authorized"})
            return
        # Bound the whole request recv so a stalled or trickling same-uid client cannot
        # wedge the loop (M3) or postpone the idle auto-lock past idle + _CONN_TIMEOUT_S.
        conn.settimeout(_CONN_TIMEOUT_S)
        try:
            req = recv_frame(conn, deadline=time.monotonic() + _CONN_TIMEOUT_S)
        except (SignerError, OSError) as exc:
            # OSError covers a recv timeout (TimeoutError) / reset from a slow or gone peer.
            self._safe_send(conn, {"ok": False, "kind": "error", "error": str(exc)})
            return
        # recv_frame shrank the socket timeout toward its deadline; restore it so the
        # reply (sent after a possibly long confirmation) gets the full window.
        conn.settimeout(_CONN_TIMEOUT_S)
        self._safe_send(conn, self._dispatch(req))

    def _read_peer_uid(self, conn: socket.socket) -> int | None:
        try:
            raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UCRED.size)
            _pid, uid, _gid = _UCRED.unpack(raw)
            return uid
        except OSError:
            return None

    def _dispatch(self, req: dict) -> dict:
        if self._locked or self._signer is None:
            return {"ok": False, "kind": "locked", "error": "agent is locked"}
        # Only a request the daemon accepts counts as activity; a refused frame (no op, an unknown op,
        # a sign request that does not parse) does not postpone the idle auto-lock. This is hygiene,
        # not a defence: a same-uid process can send a status request inside every idle window.
        op = req.get("op")
        if op == "status":
            self._last_activity = self._clock()
            return {"ok": True, "result": {"unlocked": True, "xpub": self._account_xpub, "hardening": self._hardening}}
        if op == "xpub":
            self._last_activity = self._clock()
            return {"ok": True, "result": {"xpub": self._account_xpub}}
        if op == "lock":
            self.lock()
            return {"ok": True, "result": {"locked": True}}
        if op == "sign":
            return self._handle_sign(req)
        return {"ok": False, "kind": "error", "error": f"unknown op {op!r}"}

    def _handle_sign(self, req: dict) -> dict:
        try:
            request = SigningRequest.from_dict(req["request"])
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            # OverflowError: int() of a JSON Infinity in a numeric field (#46 class).
            return {"ok": False, "kind": "error", "error": f"bad signing request: {exc}"}
        # A request the signer refuses (a garbage transaction in well-formed fields) is not activity,
        # the same as one that does not parse (release Mythos A-8). A signed one counts from when it
        # was approved, so a slow approval does not leave the idle clock already run out. A declined
        # one counts from when it arrived: a prompt nobody answers (it declines at its deadline, the
        # idle window) must not then hold the seed for a further idle window (re-review round 3).
        arrived = self._clock()
        try:
            result = self._signer.sign(request, confirm=self._confirm)
        except SignerDeclined as exc:
            self._last_activity = max(self._last_activity, arrived)
            return {"ok": False, "kind": "declined", "error": str(exc)}
        except SignerError as exc:
            return {"ok": False, "kind": "error", "error": str(exc)}
        self._last_activity = self._clock()
        return {"ok": True, "result": result.to_dict()}

    @staticmethod
    def _safe_send(conn: socket.socket, obj: dict) -> None:
        try:
            send_frame(conn, obj)
        except (OSError, SignerError):
            pass  # peer hung up; nothing more to do
