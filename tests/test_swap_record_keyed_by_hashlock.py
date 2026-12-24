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
import errno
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
H_C = b"\xab" * 32  # hex with letters, so its upper case differs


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


def test_a_first_writer_racing_another_does_not_put_the_old_bytes_over_the_newer_record(
    tmp_path: Path, monkeypatch
) -> None:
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
    asyncio.run(b(_rec(H_A, nonce=56)))  # A finished the move: B writes over A's record, through the guards
    assert raced
    back = a.load_record()
    assert back.state is SwapState.SECRET_REVEALED, "the reveal A recorded is kept"
    assert back.pending_push_nonce == 56
    assert _kept(beside).read_bytes() != b"" and not _kept(beside, 2).exists()


def test_a_reader_during_a_move_never_finds_no_record(tmp_path: Path, monkeypatch) -> None:
    """A move that runs between a reader's two reads (old path, new path, in whichever order the reader
    takes them) must not leave the reader with "no record": it reads the record the move produced."""
    import pyrxd.gravity.record_sink as rs

    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, nonce=55))
    reader, writer = swap_record_sink(beside, H_A), swap_record_sink(beside, H_A)
    real_read = rs._read_json_bytes
    moving: list[bool] = []

    def a_move_runs_after_the_readers_first_read(path):
        out = real_read(path)
        if not moving and Path(path) in (reader.path, _legacy(beside)):
            moving.append(True)
            asyncio.run(writer(_rec(H_A, state=SwapState.SECRET_REVEALED)))
        return out

    monkeypatch.setattr(rs, "_read_json_bytes", a_move_runs_after_the_readers_first_read)
    got = reader.load()
    assert moving
    assert got is not None and got["state"] == SwapState.SECRET_REVEALED.value


def test_a_fresh_swap_leaves_a_marker_an_older_pyrxd_refuses(tmp_path: Path) -> None:
    """A swap started on this pyrxd has no old-path record to move, and 0.30 reads only the old path:
    without the marker it would read "no record" for a swap that is under way."""
    beside = tmp_path / "run.json"
    sink = swap_record_sink(beside, H_A)
    asyncio.run(sink(_rec(H_A, state=SwapState.SECRET_REVEALED)))
    with pytest.raises(ValidationError, match="not an object"):
        JsonFileRecordSink(_legacy(beside)).load_record()
    asyncio.run(swap_record_sink(beside, H_B)(_rec(H_B)))  # a second swap beside it is unaffected
    assert sink.load_record().state is SwapState.SECRET_REVEALED
    assert swap_record_sink(beside, H_B).load_record().terms.hashlock == H_B


def test_a_marker_naming_this_swap_with_its_record_gone_refuses(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, state=SwapState.SECRET_REVEALED))
    sink = swap_record_sink(beside, H_A)
    asyncio.run(sink(_rec(H_A, state=SwapState.SECRET_REVEALED)))
    sink.path.unlink()  # a partial restore
    with pytest.raises(ValidationError, match="there is no file there"):
        sink.load_record()
    with pytest.raises(ValidationError, match="there is no file there"):
        asyncio.run(sink(_rec(H_A)))
    assert not sink.path.exists()


def test_an_old_path_write_during_the_move_is_not_replaced_by_the_marker(tmp_path: Path, monkeypatch) -> None:
    """An older pyrxd writing the same swap between the move's read and its marker: its write stays."""
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, nonce=55))
    sink = swap_record_sink(beside, H_A)
    real_create = JsonFileRecordSink._atomic_create
    late = {}

    def an_old_runner_writes_meanwhile(target, payload, *, what):
        real_create(target, payload, what=what)
        if "kept copy" in what and not late:
            raw = _rec(H_A, state=SwapState.SECRET_REVEALED).to_dict()
            late["bytes"] = json.dumps(raw).encode()
            _legacy(beside).write_bytes(late["bytes"])

    monkeypatch.setattr(JsonFileRecordSink, "_atomic_create", staticmethod(an_old_runner_writes_meanwhile))
    with pytest.raises(ValidationError, match="changed while"):
        asyncio.run(sink(_rec(H_A, nonce=56)))
    assert _legacy(beside).read_bytes() == late["bytes"], "the older run's write is not replaced"


@pytest.mark.parametrize("err", [errno.EPERM, errno.EOPNOTSUPP])
def test_a_filesystem_without_hard_links_still_moves_the_record(tmp_path: Path, monkeypatch, err: int) -> None:
    beside = tmp_path / "run.json"
    original = _write_legacy(beside, _rec(H_A, nonce=55))

    def no_links(src, dst, *a, **k):
        raise OSError(err, "hard links not supported")

    monkeypatch.setattr(os, "link", no_links)
    sink = swap_record_sink(beside, H_A)
    asyncio.run(sink(_rec(H_A, nonce=56)))
    assert sink.load_record().pending_push_nonce == 56
    assert _kept(beside).read_bytes() == original
    assert json.loads(_legacy(beside).read_text())[0] == MOVED_RECORD_MARKER


def test_a_failed_write_without_hard_links_leaves_no_torn_file(tmp_path: Path, monkeypatch) -> None:
    beside = tmp_path / "run.json"
    original = _write_legacy(beside, _rec(H_A, nonce=55))
    real_fdopen = os.fdopen
    opened: list[int] = []

    def no_links(src, dst, *a, **k):
        raise OSError(errno.EPERM, "hard links not supported")

    class _Full:
        def __init__(self, fh):
            self._fh = fh

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._fh.close()
            return False

        def write(self, data):
            raise OSError(errno.ENOSPC, "no space left")

    def fdopen(fd, *a, **k):
        fh = real_fdopen(fd, *a, **k)
        opened.append(fd)
        return _Full(fh) if len(opened) == 2 else fh  # the second open is the in-place O_EXCL copy

    monkeypatch.setattr(os, "link", no_links)
    monkeypatch.setattr(os, "fdopen", fdopen)
    sink = swap_record_sink(beside, H_A)
    with pytest.raises(NetworkError, match="no space left"):
        asyncio.run(sink(_rec(H_A, nonce=56)))
    monkeypatch.setattr(os, "fdopen", real_fdopen)
    assert not sink.path.exists(), "the failed copy must not stay behind, torn"
    assert _legacy(beside).read_bytes() == original
    assert sink.load_record().pending_push_nonce == 55
    asyncio.run(sink(_rec(H_A, nonce=56)))  # once space is back, the move completes
    assert sink.load_record().pending_push_nonce == 56


def test_a_fallback_copy_that_failed_after_its_whole_write_is_left_for_others(tmp_path: Path, monkeypatch) -> None:
    """Without hard links, a copy whose fsync fails after the whole payload is in: another writer may
    already have read it and finished the move, so it is NOT unlinked (unlinking by path deleted that
    writer's record and let its next write skip the reveal guard)."""
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, state=SwapState.SECRET_REVEALED))
    real_fsync = os.fsync
    fsyncs: list[int] = []

    def no_links(src, dst, *a, **k):
        raise OSError(errno.EPERM, "hard links not supported")

    def fsync(fd):
        fsyncs.append(fd)
        if len(fsyncs) == 2:  # the in-place copy's fsync, after its whole write
            raise OSError(errno.EIO, "fsync failed")
        return real_fsync(fd)

    monkeypatch.setattr(os, "link", no_links)
    monkeypatch.setattr(os, "fsync", fsync)
    sink = swap_record_sink(beside, H_A)
    with pytest.raises(NetworkError, match="fsync failed"):
        asyncio.run(sink(_rec(H_A, state=SwapState.NEGOTIATED)))
    monkeypatch.setattr(os, "fsync", real_fsync)
    assert sink.path.exists(), "a complete copy is left in place"
    asyncio.run(sink(_rec(H_A, state=SwapState.NEGOTIATED)))  # the retry accepts the identical file
    assert sink.load_record().state is SwapState.SECRET_REVEALED


def test_an_old_record_landing_just_before_the_fresh_marker_is_moved_and_merged(tmp_path: Path, monkeypatch) -> None:
    """An older pyrxd writes this swap's reveal at the old path between this write's read (nothing
    there) and its marker: the reveal is moved and kept, not ignored."""
    beside = tmp_path / "run.json"
    sink = swap_record_sink(beside, H_A)
    real_create = JsonFileRecordSink._atomic_create
    landed: list[bool] = []

    def the_old_record_lands_first(target, payload, *, what):
        if Path(target) == _legacy(beside) and not landed:
            landed.append(True)
            _legacy(beside).write_text(json.dumps(_rec(H_A, state=SwapState.SECRET_REVEALED).to_dict()))
        return real_create(target, payload, what=what)

    monkeypatch.setattr(JsonFileRecordSink, "_atomic_create", staticmethod(the_old_record_lands_first))
    asyncio.run(sink(_rec(H_A, state=SwapState.NEGOTIATED)))
    assert landed
    assert sink.load_record().state is SwapState.SECRET_REVEALED
    assert json.loads(_legacy(beside).read_text())[0] == MOVED_RECORD_MARKER


def test_another_link_error_is_a_classified_error_and_changes_nothing(tmp_path: Path, monkeypatch) -> None:
    beside = tmp_path / "run.json"
    original = _write_legacy(beside, _rec(H_A, nonce=55))

    def io_error(src, dst, *a, **k):
        raise OSError(errno.EIO, "disk error")

    monkeypatch.setattr(os, "link", io_error)
    with pytest.raises(NetworkError, match="could not persist"):
        asyncio.run(swap_record_sink(beside, H_A)(_rec(H_A, nonce=56)))
    assert _legacy(beside).read_bytes() == original
    assert not swap_record_path(beside, H_A).exists()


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
    raw = _rec(H_C, nonce=55).to_dict()
    raw["terms"]["hashlock"] = H_C.hex().upper()
    assert raw["terms"]["hashlock"] != H_C.hex(), "the fixture must differ by case"
    _legacy(beside).write_text(json.dumps(raw))
    sink = swap_record_sink(beside, H_C)
    assert sink.load_record().pending_push_nonce == 55
    asyncio.run(sink(_rec(H_C, nonce=56)))
    asyncio.run(sink(_rec(H_C, nonce=57)))
    assert sink.load_record().pending_push_nonce == 57


def test_a_record_of_another_swap_is_not_written_to_this_swaps_file(tmp_path: Path) -> None:
    sink = swap_record_sink(tmp_path / "run.json", H_A)
    with pytest.raises(ValidationError, match="record of swap"):
        asyncio.run(sink(_rec(H_B)))
    assert not sink.path.exists()
