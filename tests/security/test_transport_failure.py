"""``is_transport_failure``: which errors say no usable reply was received."""

from __future__ import annotations

import pytest

from pyrxd.security.errors import (
    NetworkError,
    RpcMethodNotFound,
    TransportError,
    ValidationError,
    is_transport_failure,
)


def _from(exc: BaseException, cause: BaseException) -> BaseException:
    exc.__cause__ = cause
    return exc


@pytest.mark.parametrize(
    "exc",
    [TransportError("lost"), _from(NetworkError("failed on all 1 endpoint(s)"), TransportError("lost"))],
    ids=["itself", "plain-network-error-raised-from-one"],
)
def test_no_usable_reply(exc: BaseException) -> None:
    assert is_transport_failure(exc)


@pytest.mark.parametrize(
    "exc",
    [
        NetworkError("ElectrumX RPC error"),
        _from(NetworkError("failed on all 1 endpoint(s)"), NetworkError("RPC error")),
        _from(RpcMethodNotFound("no such method"), TransportError("lost")),
        ValidationError("bad"),
        OSError("unreachable"),
    ],
    ids=["reply", "raised-from-a-reply", "a-subclass-is-a-verdict", "not-a-network-error", "os-error"],
)
def test_anything_else(exc: BaseException) -> None:
    assert not is_transport_failure(exc)
