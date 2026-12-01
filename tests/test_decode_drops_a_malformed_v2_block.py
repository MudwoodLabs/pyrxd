"""``decode_payload`` drops a malformed ``creator``/``royalty``/``policy``/``rights`` block.

The decoder's contract for an OPTIONAL third-party field is "log it and drop it": one bad
field must not make an otherwise-valid token undecodable. The ``crypto`` and ``timelock``
blocks catch :data:`pyrxd.glyph.payload._DECODE_REFUSALS`; these four caught only
``(ValidationError, KeyError, ValueError)``. ``GlyphRoyalty.from_cbor_dict`` iterates
``splits``, so ``"splits": 5`` (or ``null``) raised **TypeError**, which escaped the narrow
catch and took the whole token down with it.
"""

from __future__ import annotations

import logging

import cbor2
import pytest

from pyrxd.glyph.payload import decode_payload

_GOOD_ROYALTY = {"bps": 100, "address": "x", "splits": [{"address": "y", "bps": 50}]}


@pytest.fixture(autouse=True)
def _quiet_decoder_warnings():
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


def _decode(**fields: object):
    return decode_payload(cbor2.dumps({"p": [2], "name": "t", **fields}))


@pytest.mark.parametrize("splits", [5, None, 1.5, True], ids=repr)
def test_a_non_iterable_royalty_splits_drops_the_royalty_not_the_token(splits: object) -> None:
    meta = _decode(royalty={"bps": 100, "address": "x", "splits": splits})
    assert meta.name == "t"
    assert meta.royalty is None


def test_a_well_formed_royalty_still_decodes() -> None:
    """Honest path: the widened catch must not drop a royalty that parses."""
    meta = _decode(royalty=_GOOD_ROYALTY)
    assert meta.royalty is not None
    assert meta.royalty.bps == 100
    assert meta.royalty.splits == (("y", 50),)


def test_the_four_v2_blocks_catch_the_shared_refusal_tuple() -> None:
    """Class check: every optional V2 block uses `_DECODE_REFUSALS`, not a narrower tuple.

    Derived from the source, so a fifth block added later with the narrow tuple fails here.
    """
    import inspect

    from pyrxd.glyph import payload

    src = inspect.getsource(payload.decode_payload)
    blocks = [line.strip() for line in src.splitlines() if "malformed '" in line and "ignored" in line]
    assert blocks, "found no optional-field blocks; the source pattern changed"
    narrow = [line for line in src.splitlines() if "except (ValidationError, KeyError, ValueError)" in line]
    assert narrow == []
