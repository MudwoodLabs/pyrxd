"""Agent transport and client branches the release panel (lane 4) found no test reached."""

from __future__ import annotations

import socket
import threading
import time

import pytest

from pyrxd.agent import AgentClient
from pyrxd.agent.transport import recv_frame


def test_a_frame_trickled_past_its_deadline_is_cut_off() -> None:
    """Each byte arrives well inside the socket timeout; only the whole-frame deadline stops it."""
    a, b = socket.socketpair()
    stop = threading.Event()

    def _trickle() -> None:
        try:
            b.sendall(b"\x00\x00\x10\x00")  # a 4096-byte body follows
            while not stop.is_set():
                b.sendall(b" ")
                time.sleep(0.05)
        except OSError:
            pass

    t = threading.Thread(target=_trickle, daemon=True)
    t.start()
    try:
        start = time.monotonic()
        with pytest.raises(TimeoutError):
            recv_frame(a, deadline=start + 0.3)
        assert time.monotonic() - start < 2.0
    finally:
        stop.set()
        a.close()
        t.join(timeout=2)
        b.close()


def test_a_deadline_that_has_passed_refuses_even_bytes_already_waiting() -> None:
    """The explicit deadline check, not the socket timeout: bytes are ready to read, but the
    frame's deadline is already behind it, so no recv is attempted."""
    a, b = socket.socketpair()
    try:
        b.sendall(b"\x00\x00\x00\x02{}")
        with pytest.raises(TimeoutError, match="before the deadline"):
            recv_frame(a, deadline=time.monotonic() - 1.0)
    finally:
        a.close()
        b.close()


def test_a_frame_that_arrives_in_time_is_read() -> None:
    """Honest path for the deadline."""
    a, b = socket.socketpair()
    try:
        body = b'{"op": "status"}'
        b.sendall(len(body).to_bytes(4, "big") + body)
        assert recv_frame(a, deadline=time.monotonic() + 2.0) == {"op": "status"}
    finally:
        a.close()
        b.close()


def _listener_that_drops(path) -> tuple[socket.socket, threading.Thread]:
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(path))
    srv.listen(4)
    srv.settimeout(5)

    def _serve() -> None:
        for _ in range(2):
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            conn.close()  # accepted, then dropped before any answer

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return srv, t


def test_a_listener_that_drops_the_connection_reads_absent_and_has_nothing_to_lock(tmp_path) -> None:
    """The documented reading (`AgentClient.state`): a dropped connection is `absent`, and `lock`
    reports nothing to lock rather than raising a bare OSError."""
    path = tmp_path / "agent.sock"
    srv, t = _listener_that_drops(path)
    try:
        client = AgentClient(path, connect_timeout_s=2.0)
        assert client.state() == "absent"
        assert client.lock() is False
    finally:
        srv.close()
        t.join(timeout=3)
