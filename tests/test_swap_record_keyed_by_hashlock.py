"""Each swap's record has its own file, keyed by its hashlock H (#504 item 3).

The runners kept a swap's record at ``<--keys-out>.swaprec.json``: one file per run, so two swaps run
from one ``--keys-out`` shared it. ``swap_record_sink(beside, H)`` keeps it at
``<beside>.<H hex>.swaprec.json`` instead, and still reads a record an older pyrxd saved at the old path.

What must hold through the move, each pinned below: no live swap's record is lost (an old-path record
resumes; the first write copies it, keeps its bytes, and leaves a marker; nothing is deleted), none is
shadowed (two different records for one swap refuse every read and write instead of one silently
winning; a reader during a move gets a record or a refusal, never "none"; an older pyrxd refuses the
marker the move leaves), none is overwritten (an old-path record of ANOTHER swap is never written or
moved; two first writers cannot put old bytes over a newer record), and the merge guards still see the
old record as the prior (a reveal recorded there is not rewound).
"""

from __future__ import annotations

import asyncio
import json
import os
import threading
from pathlib import Path

import pytest

from pyrxd.gravity.record_sink import MOVED_RECORD_MARKER, JsonFileRecordSink, swap_record_path, swap_record_sink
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


def _kept(beside: Path, n: int = 1) -> Path:
    stem = f"{_legacy(beside)}.migrated-{H_A.hex()}"
    return Path(stem if n == 1 else f"{stem}-{n}")


def test_the_first_write_moves_the_old_record_keeps_its_bytes_and_leaves_a_marker(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    original = _write_legacy(beside, _rec(H_A, nonce=55))
    note = Path(str(_legacy(beside)) + ".abort-note")
    note.write_bytes(b'{"why": "operator note"}')
    sink = swap_record_sink(beside, H_A)
    asyncio.run(sink(_rec(H_A, nonce=56)))

    assert _kept(beside).read_bytes() == original, "the old bytes are kept, unchanged, never deleted"
    marker = json.loads(_legacy(beside).read_text())
    assert marker[0] == MOVED_RECORD_MARKER and marker[1]["moved_to"] == sink.path.name
    assert sink.load_record().pending_push_nonce == 56
    assert sink.abort_note_path.read_bytes() == b'{"why": "operator note"}'
    for path in (sink.path, _kept(beside), _legacy(beside)):
        assert oct(path.stat().st_mode & 0o777) == "0o600", path


def test_an_older_pyrxd_refuses_the_marker_instead_of_reading_no_record(tmp_path: Path) -> None:
    """pyrxd 0.30 reads only the old path. After the move it must refuse there, not see "no record" and
    act as if nothing was funded or revealed (a maker refund after its reveal, a second fund)."""
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, state=SwapState.SECRET_REVEALED))
    asyncio.run(swap_record_sink(beside, H_A)(_rec(H_A, state=SwapState.SECRET_REVEALED)))
    old_style = JsonFileRecordSink(_legacy(beside))  # what 0.30's runners build
    with pytest.raises(ValidationError, match="not an object"):
        old_style.load_record()
    with pytest.raises(ValidationError, match="not an object"):
        asyncio.run(old_style(_rec(H_A)))
    assert json.loads(_legacy(beside).read_text())[0] == MOVED_RECORD_MARKER


def test_a_second_move_never_replaces_the_first_kept_copy(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    first = _write_legacy(beside, _rec(H_A, nonce=1))
    sink = swap_record_sink(beside, H_A)
    asyncio.run(sink(_rec(H_A, nonce=2)))
    # An operator puts a record back at the old path by hand and moves the new one aside.
    sink.path.rename(tmp_path / "aside.json")
    _legacy(beside).unlink()
    second = _write_legacy(beside, _rec(H_A, nonce=3))
    asyncio.run(sink(_rec(H_A, nonce=4)))
    assert _kept(beside).read_bytes() == first
    assert _kept(beside, 2).read_bytes() == second


def test_a_reveal_recorded_at_the_old_path_is_not_rewound_by_the_first_write(tmp_path: Path) -> None:
    """The old record is the PRIOR of the first new write, so the reveal guard still holds across the
    move (a rewound reveal lets a refund go out after the counter leg was claimed, #850)."""
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, state=SwapState.SECRET_REVEALED))
    sink = swap_record_sink(beside, H_A)
    asyncio.run(sink(_rec(H_A, state=SwapState.NEGOTIATED)))
    assert sink.load_record().state is SwapState.SECRET_REVEALED


def test_an_old_path_record_of_another_swap_is_never_written_or_moved(tmp_path: Path) -> None:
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
    """A crash after the copies and before the marker leaves two identical records: read as one, and the
    next write completes the move."""
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, nonce=55))
    sink = swap_record_sink(beside, H_A)
    real_replace = os.replace

    def marker_write_fails(src, dst):
        if Path(dst) == _legacy(beside):
            raise OSError("simulated crash before the marker")
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", marker_write_fails)
    with pytest.raises(NetworkError, match="moved-record marker"):
        asyncio.run(sink(_rec(H_A, nonce=56)))
    monkeypatch.setattr(os, "replace", real_replace)
    assert json.loads(_legacy(beside).read_text())["state"] == "negotiated" and sink.path.exists()
    assert sink.load_record().pending_push_nonce == 55, "the write that failed changed nothing"
    asyncio.run(sink(_rec(H_A, nonce=56)))
    assert json.loads(_legacy(beside).read_text())[0] == MOVED_RECORD_MARKER
    assert sink.load_record().pending_push_nonce == 56


def test_a_first_writer_racing_another_does_not_put_the_old_bytes_over_the_newer_record(tmp_path: Path, monkeypatch) -> None:
    """B has read the old record; before it copies, A moves it and records the reveal. B must not
    replace A's record with the old bytes."""
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, nonce=55))
    a, b = swap_record_sink(beside, H_A), swap_record_sink(beside, H_A)
    real_create = JsonFileRecordSink._atomic_create
    raced = []

    def a_runs_first(target, payload, *, what):
        if not raced:
            raced.append(True)
            monkeypatch.setattr(JsonFileRecordSink, "_atomic_create", staticmethod(real_create))
            t = threading.Thread(target=lambda: asyncio.run(a(_rec(H_A, state=SwapState.SECRET_REVEALED))))
            t.start()
            t.join(timeout=30)
        return real_create(target, payload, what=what)

    monkeypatch.setattr(JsonFileRecordSink, "_atomic_create", staticmethod(a_runs_first))
    with pytest.raises(ValidationError, match="two different records"):
        asyncio.run(b(_rec(H_A, nonce=56)))
    assert raced and a.load_record().state is SwapState.SECRET_REVEALED


def test_a_reader_during_a_move_never_finds_no_record(tmp_path: Path, monkeypatch) -> None:
    """A reader that found no new file, then no old one, while a move ran in between, read "nothing was
    funded". The old path is read first and never goes missing, so the reader gets a record or a refusal."""
    import pyrxd.gravity.record_sink as rs

    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, nonce=55))
    reader, writer = swap_record_sink(beside, H_A), swap_record_sink(beside, H_A)
    real_load = rs._load_record_file
    moved = []

    def a_move_runs_between_the_two_reads(path):
        if not moved and Path(path) == reader.path:
            moved.append(True)
            asyncio.run(writer(_rec(H_A, state=SwapState.SECRET_REVEALED)))
        return real_load(path)

    monkeypatch.setattr(rs, "_load_record_file", a_move_runs_between_the_two_reads)
    try:
        got = reader.load()
    except ValidationError as exc:
        assert "two different records" in str(exc)
    else:
        assert got is not None
    assert moved


def test_an_unreadable_old_path_record_fails_closed(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    _legacy(beside).write_bytes(b"")
    sink = swap_record_sink(beside, H_A)
    with pytest.raises(ValidationError, match="EMPTY"):
        sink.load_record()
    _legacy(beside).write_text(json.dumps({"state": "negotiated"}))
    with pytest.raises(ValidationError, match="no readable hashlock"):
        sink.load_record()


@pytest.mark.parametrize("bad", ["0x" + "33" * 32, "33" * 31, "33" * 32 + " ", "33 " * 32])
def test_an_old_path_hashlock_that_is_not_plain_hex_fails_closed(tmp_path: Path, bad: str) -> None:
    """Not read as "another swap's" (which would start a second record beside it)."""
    beside = tmp_path / "run.json"
    raw = _rec(H_A).to_dict()
    raw["terms"]["hashlock"] = bad
    _legacy(beside).write_text(json.dumps(raw))
    with pytest.raises(ValidationError, match="no readable hashlock"):
        swap_record_sink(beside, H_A).load_record()


def test_an_upper_case_old_path_hashlock_moves_and_later_writes_still_land(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    raw = _rec(H_A, nonce=55).to_dict()
    raw["terms"]["hashlock"] = H_A.hex().upper()
    _legacy(beside).write_text(json.dumps(raw))
    sink = swap_record_sink(beside, H_A)
    assert sink.load_record().pending_push_nonce == 55
    asyncio.run(sink(_rec(H_A, nonce=56)))
    asyncio.run(sink(_rec(H_A, nonce=57)))
    assert sink.load_record().pending_push_nonce == 57


def test_a_record_of_another_swap_is_not_written_to_this_swaps_file(tmp_path: Path) -> None:
    sink = swap_record_sink(tmp_path / "run.json", H_A)
    with pytest.raises(ValidationError, match="record of swap"):
        asyncio.run(sink(_rec(H_B)))
    assert not sink.path.exists()
