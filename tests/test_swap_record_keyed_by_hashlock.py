"""Each swap's record has its own file, keyed by its hashlock H (#504 item 3).

The runners kept a swap's record at ``<--keys-out>.swaprec.json``: one file per run, so two swaps run
from one ``--keys-out`` shared it. ``swap_record_sink(beside, H)`` keeps it at
``<beside>.<H hex>.swaprec.json`` instead, and still reads a record an older pyrxd saved at the old path.

What must hold through the move, each pinned below: no live swap's record is lost (an old-path record
resumes; the first write copies it, then renames the old file aside, never deletes it), none is
shadowed (two different records for one swap refuse every read and write instead of one silently
winning), none is overwritten (an old-path record of ANOTHER swap is never read, written or moved), and
the merge guards still see the old record as the prior (a reveal recorded there is not rewound).
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest

from pyrxd.gravity.record_sink import JsonFileRecordSink, swap_record_path, swap_record_sink
from pyrxd.gravity.swap_state import SwapRecord, SwapState
from pyrxd.security.errors import NetworkError, ValidationError

H_A = b"\x33" * 32
H_B = b"\x44" * 32


def _rec(hashlock: bytes, *, nonce: int = 41, state: SwapState = SwapState.NEGOTIATED) -> SwapRecord:
    from tests.test_swap_coordinator import _eth_terms

    return SwapRecord(
        state=state,
        terms=_eth_terms(hashlock=hashlock, eth_timeout_unix_s=1_700_040_000),
        pending_counter_contract="0x" + "ab" * 20,
        pending_counter_deploy_tx="0x" + "cd" * 32,
        pending_push_nonce=nonce,
    )


def _legacy(beside: Path) -> Path:
    return Path(str(beside) + ".swaprec.json")


def _write_legacy(beside: Path, record: SwapRecord) -> bytes:
    """What pyrxd 0.30 and earlier did: a plain sink at ``<beside>.swaprec.json``."""
    asyncio.run(JsonFileRecordSink(_legacy(beside))(record))
    return _legacy(beside).read_bytes()


def test_the_path_is_beside_the_run_and_names_the_hashlock(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    assert swap_record_path(beside, H_A) == Path(str(beside) + "." + H_A.hex() + ".swaprec.json")
    sink = swap_record_sink(beside, H_A)
    assert sink.path == swap_record_path(beside, H_A)
    assert sink.legacy_path == _legacy(beside)


def test_two_swaps_from_one_keys_out_each_keep_their_own_record(tmp_path: Path) -> None:
    """The defect: one file per run. Two swaps from one ``--keys-out`` now get two files."""
    beside = tmp_path / "run.json"
    asyncio.run(swap_record_sink(beside, H_A)(_rec(H_A, nonce=41)))
    asyncio.run(swap_record_sink(beside, H_B)(_rec(H_B, nonce=77)))
    a = swap_record_sink(beside, H_A).load_record()
    b = swap_record_sink(beside, H_B).load_record()
    assert a.terms.hashlock == H_A and a.pending_push_nonce == 41
    assert b.terms.hashlock == H_B and b.pending_push_nonce == 77
    assert swap_record_path(beside, H_A) != swap_record_path(beside, H_B)


def test_the_same_swap_may_be_written_repeatedly(tmp_path: Path) -> None:
    """The honest path: one swap persists many times as it advances."""
    sink = swap_record_sink(tmp_path / "run.json", H_A)
    for nonce in (41, 42, 43):
        asyncio.run(sink(_rec(H_A, nonce=nonce)))
    assert sink.load_record().pending_push_nonce == 43


def test_an_old_path_record_of_this_swap_is_read(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, nonce=55))
    back = swap_record_sink(beside, H_A).load_record()
    assert back is not None and back.terms.hashlock == H_A and back.pending_push_nonce == 55


def test_an_old_path_record_resumes_an_interrupted_btc_fund(tmp_path: Path) -> None:
    """Through the production read side: a 0.30 runner crashed mid-fund and left its record at the old
    path; a resume through ``swap_record_sink`` completes that fund without sending a second one."""
    from tests import test_btc_fund_interrupted_resume as R

    beside = tmp_path / "keys.json"
    old_sink = JsonFileRecordSink(_legacy(beside))
    coord, btc, terms, _ = R._coord(persist=old_sink)
    btc.read = "network"
    with pytest.raises(NetworkError):
        asyncio.run(coord.taker_funds_btc(terms))
    on_disk = old_sink.load_record()
    assert on_disk.pending_btc_funding_tx is not None

    sink = swap_record_sink(beside, terms.hashlock)
    coord.record = SwapRecord(state=SwapState.NEGOTIATED, terms=terms)  # a fresh process
    coord._persist = sink  # the upgraded runner's sink
    btc.read = "ok"
    rec = asyncio.run(coord.resume_interrupted_fund(terms, sink=sink, now_unix_s=None))
    assert rec.state is SwapState.BTC_LOCKED
    assert rec.counterchain_locator.funding_outpoint.txid == on_disk.pending_btc_funding_txid
    assert len(btc.broadcasts) == 1, "the resume must not send a second funding transaction"
    assert sink.load_record().state is SwapState.BTC_LOCKED
    assert swap_record_path(beside, terms.hashlock).exists()


def test_the_first_write_moves_the_old_record_and_keeps_the_old_file(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    original = _write_legacy(beside, _rec(H_A, nonce=55))
    note = Path(str(_legacy(beside)) + ".abort-note")
    note.write_bytes(b'{"why": "operator note"}')
    sink = swap_record_sink(beside, H_A)
    asyncio.run(sink(_rec(H_A, nonce=56)))

    assert not _legacy(beside).exists()
    moved = Path(f"{_legacy(beside)}.migrated-{H_A.hex()}")
    assert moved.read_bytes() == original, "the old file is renamed, unchanged, never deleted"
    assert sink.load_record().pending_push_nonce == 56
    assert sink.abort_note_path.read_bytes() == b'{"why": "operator note"}'
    assert oct(sink.path.stat().st_mode & 0o777) == "0o600"


def test_a_reveal_recorded_at_the_old_path_is_not_rewound_by_the_first_write(tmp_path: Path) -> None:
    """The old record is the PRIOR of the first new write, so the reveal guard still holds across the
    move (a rewound reveal lets a refund go out after the counter leg was claimed, #850)."""
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, state=SwapState.SECRET_REVEALED))
    sink = swap_record_sink(beside, H_A)
    asyncio.run(sink(_rec(H_A, state=SwapState.NEGOTIATED)))
    assert sink.load_record().state is SwapState.SECRET_REVEALED


def test_an_old_path_record_of_another_swap_is_never_read_written_or_moved(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    original = _write_legacy(beside, _rec(H_B, nonce=77))
    before = os.stat(_legacy(beside))
    sink = swap_record_sink(beside, H_A)
    assert sink.load_record() is None, "another swap's record is not this swap's"
    asyncio.run(sink(_rec(H_A, nonce=41)))
    assert _legacy(beside).read_bytes() == original
    assert os.stat(_legacy(beside)).st_mtime_ns == before.st_mtime_ns
    assert sink.load_record().pending_push_nonce == 41
    assert not list(tmp_path.glob("*.migrated-*"))


def test_two_different_records_for_one_swap_refuse_every_read_and_write(tmp_path: Path) -> None:
    """An older pyrxd run after a newer one writes only the old path, so either file may be the later
    one: neither is picked."""
    beside = tmp_path / "run.json"
    asyncio.run(JsonFileRecordSink(swap_record_path(beside, H_A))(_rec(H_A, nonce=60)))
    legacy_bytes = _write_legacy(beside, _rec(H_A, state=SwapState.SECRET_REVEALED))
    new_bytes = swap_record_path(beside, H_A).read_bytes()
    sink = swap_record_sink(beside, H_A)
    with pytest.raises(ValidationError, match="two different records"):
        sink.load_record()
    with pytest.raises(ValidationError, match="two different records"):
        asyncio.run(sink(_rec(H_A, nonce=61)))
    assert _legacy(beside).read_bytes() == legacy_bytes
    assert swap_record_path(beside, H_A).read_bytes() == new_bytes


def test_a_move_interrupted_after_the_copy_reads_as_one_record_and_finishes(tmp_path: Path, monkeypatch) -> None:
    """A crash between the copy and the rename leaves two identical files: read as one, and the next
    write completes the move."""
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, nonce=55))
    sink = swap_record_sink(beside, H_A)
    real_replace = os.replace

    def rename_fails(src, dst):
        if str(dst).endswith(f".migrated-{H_A.hex()}"):
            raise OSError("simulated crash before the rename")
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", rename_fails)
    with pytest.raises(NetworkError, match="move the swap record"):
        asyncio.run(sink(_rec(H_A, nonce=56)))
    monkeypatch.setattr(os, "replace", real_replace)
    assert _legacy(beside).exists() and sink.path.exists()
    assert sink.load_record().pending_push_nonce == 55, "the write that failed changed nothing"
    asyncio.run(sink(_rec(H_A, nonce=56)))
    assert not _legacy(beside).exists() and sink.load_record().pending_push_nonce == 56


def test_an_unreadable_old_path_record_fails_closed(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    _legacy(beside).write_bytes(b"")
    sink = swap_record_sink(beside, H_A)
    with pytest.raises(ValidationError, match="EMPTY"):
        sink.load_record()
    _legacy(beside).write_text(json.dumps({"state": "negotiated"}))
    with pytest.raises(ValidationError, match="names no hashlock"):
        sink.load_record()


def test_a_record_of_another_swap_is_not_written_to_this_swaps_file(tmp_path: Path) -> None:
    sink = swap_record_sink(tmp_path / "run.json", H_A)
    with pytest.raises(ValidationError, match="record of swap"):
        asyncio.run(sink(_rec(H_B)))
    assert not sink.path.exists()
