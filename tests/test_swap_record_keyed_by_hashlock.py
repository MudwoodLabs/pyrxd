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

import ast
import asyncio
import contextlib
import dataclasses
import errno
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from pyrxd.btc_wallet.keys import generate_keypair
from pyrxd.gravity.record_sink import MOVED_RECORD_MARKER, JsonFileRecordSink, swap_record_path, swap_record_sink
from pyrxd.gravity.swap_state import TERMINAL_STATES, SwapRecord, SwapState
from pyrxd.security.errors import NetworkError, ValidationError


@pytest.fixture(autouse=True)
def _no_blocking_flock(monkeypatch):
    """A blocking ``flock`` in the runners' lock would hang the run; here it fails at once."""
    import fcntl

    real = fcntl.flock

    def checked(fd, op):
        assert not (op & fcntl.LOCK_EX) or op & fcntl.LOCK_NB, "flock without LOCK_NB"
        return real(fd, op)

    monkeypatch.setattr(fcntl, "flock", checked)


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

    def a_runs_first(target, payload, *, what, **kw):
        if not raced:
            raced.append(True)
            monkeypatch.setattr(JsonFileRecordSink, "_atomic_create", staticmethod(real_create))
            t = threading.Thread(target=lambda: asyncio.run(a(_rec(H_A, state=SwapState.SECRET_REVEALED))))
            t.start()
            t.join(timeout=30)
        return real_create(target, payload, what=what, **kw)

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

    def an_old_runner_writes_meanwhile(target, payload, *, what, **kw):
        real_create(target, payload, what=what, **kw)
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

    def the_old_record_lands_first(target, payload, *, what, **kw):
        if Path(target) == _legacy(beside) and not landed:
            landed.append(True)
            _legacy(beside).write_text(json.dumps(_rec(H_A, state=SwapState.SECRET_REVEALED).to_dict()))
        return real_create(target, payload, what=what, **kw)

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


# ── the two-host runners: an envelope that names another H ──────────────────────────────────────

#: Stated here, not read from the module: the states a finished swap can rest in. Every other state,
#: ``asset_refunded_taker_acts`` included (the taker's own leg may still be locked), is unfinished.
_FINISHED = {SwapState.COMPLETED, SwapState.MUTUAL_REFUND, SwapState.ABORTED, SwapState.ONE_SIDED_LOSS_TAKER}


def _bare(hashlock: bytes, state: SwapState = SwapState.NEGOTIATED) -> SwapRecord:
    """A record of *hashlock* at *state* with no pending handles."""
    return dataclasses.replace(
        _rec(hashlock, state=state),
        pending_counter_contract=None,
        pending_counter_deploy_tx=None,
        pending_push_nonce=None,
    )


def _put(beside: Path, record: SwapRecord) -> None:
    asyncio.run(swap_record_sink(beside, record.terms.hashlock)(record))


def _guard(beside: Path, hashlock: bytes):
    from tests.test_two_host_recovery_phases import _load

    return _load("_dust_swap_shared").two_host_record_sink(beside, hashlock)


@pytest.mark.parametrize("state", list(SwapState), ids=lambda s: s.value)
def test_an_unknown_hashlock_beside_another_record_passes_only_when_that_one_is_finished(
    tmp_path: Path, state: SwapState
) -> None:
    beside = tmp_path / "local.json"
    _put(beside, _bare(H_A, state))
    if state in _FINISHED:
        assert _guard(beside, H_B).path == swap_record_path(beside, H_B)
    else:
        with pytest.raises(SystemExit, match=f"not finished \\(state {state.value}\\)"):
            _guard(beside, H_B)


def test_a_record_for_this_hashlock_passes_beside_an_unfinished_one(tmp_path: Path) -> None:
    beside = tmp_path / "local.json"
    _put(beside, _bare(H_A, SwapState.BTC_LOCKED))
    asyncio.run(JsonFileRecordSink(swap_record_path(beside, H_B))(_bare(H_B)))
    assert _guard(beside, H_B).load_record().terms.hashlock == H_B


def test_another_swaps_record_only_at_the_old_path_refuses(tmp_path: Path) -> None:
    beside = tmp_path / "local.json"
    _write_legacy(beside, _bare(H_A, SwapState.BTC_LOCKED))
    with pytest.raises(SystemExit, match="not finished"):
        _guard(beside, H_B)


def test_the_moved_marker_alone_passes(tmp_path: Path) -> None:
    beside = tmp_path / "local.json"
    _put(beside, _bare(H_A))
    swap_record_path(beside, H_A).unlink()  # only the marker a first write leaves at the old path remains
    assert json.loads(_legacy(beside).read_text())[0] == MOVED_RECORD_MARKER
    assert _guard(beside, H_B).load_record() is None


def test_a_marker_whose_moved_record_is_missing_refuses(tmp_path: Path) -> None:
    beside = tmp_path / "local.json"
    _write_legacy(beside, _bare(H_A, SwapState.BTC_LOCKED))
    _put(beside, _bare(H_A, SwapState.BTC_LOCKED))  # moves it: the marker now names H_A
    asyncio.run(JsonFileRecordSink(swap_record_path(beside, H_A))(_bare(H_A, SwapState.COMPLETED)))
    assert _guard(beside, H_B).load_record() is None  # the record is there, and finished
    swap_record_path(beside, H_A).unlink()
    with pytest.raises(SystemExit, match="there is no file there"):
        _guard(beside, H_B)


def test_an_unreadable_record_of_another_swap_refuses(tmp_path: Path) -> None:
    beside = tmp_path / "local.json"
    swap_record_path(beside, H_A).write_bytes(b"")
    with pytest.raises(SystemExit, match="unreadable"):
        _guard(beside, H_B)


@pytest.mark.parametrize("other", ["other.json", "local.json.old", "xlocal.json"])
def test_an_unfinished_record_of_another_local_out_does_not_matter(tmp_path: Path, other: str) -> None:
    _put(tmp_path / other, _bare(H_A, SwapState.BTC_LOCKED))
    assert _guard(tmp_path / "local.json", H_B).load_record() is None


@pytest.mark.parametrize("script", ["btc_swap_two_host", "eth_swap_two_host"])
def test_both_two_host_scripts_look_their_record_up_through_the_guard(tmp_path: Path, script: str) -> None:
    from tests.test_two_host_recovery_phases import _load

    mod = _load(script)
    beside = tmp_path / "local.json"
    assert mod._record_sink(str(beside), H_B).path == swap_record_path(beside, H_B)
    _put(beside, _bare(H_A, SwapState.BTC_LOCKED))
    with pytest.raises(SystemExit, match="different swap"):
        mod._record_sink(str(beside), H_B)


# ── a file holding JSON null ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("where", ["new", "old", "plain"])
def test_a_record_file_holding_null_is_refused_not_read_as_absent(tmp_path: Path, where: str) -> None:
    beside = tmp_path / "run.json"
    target = {"new": swap_record_path(beside, H_A), "old": _legacy(beside), "plain": tmp_path / "plain.json"}[where]
    target.write_bytes(b"null")
    sink = JsonFileRecordSink(target) if where == "plain" else swap_record_sink(beside, H_A)
    for act in (sink.load, sink.load_record, lambda: asyncio.run(sink(_rec(H_A)))):
        with pytest.raises(ValidationError, match="not an object"):
            act()
        assert target.read_bytes() == b"null"


# ── the file a message names ────────────────────────────────────────────────────────────────────


def test_found_at_names_the_old_path_until_the_first_write_moves_the_record(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A))
    sink = swap_record_sink(beside, H_A)
    assert sink.found_at == _legacy(beside)
    asyncio.run(sink(_rec(H_A, nonce=56)))
    assert sink.found_at == swap_record_path(beside, H_A)


def test_runner_messages_name_the_file_the_record_is_in(tmp_path: Path) -> None:
    from tests.test_two_host_recovery_phases import _load

    beside = tmp_path / "run.json"
    _write_legacy(beside, _bare(H_A, SwapState.BTC_LOCKED))
    sink = swap_record_sink(beside, H_A)
    with pytest.raises(SystemExit) as funded:
        _load("_dust_swap_shared").prior_fund_record(sink, terms=_rec(H_A).terms)
    assert str(_legacy(beside)) in str(funded.value)
    assert str(sink.path) not in str(funded.value)
    with pytest.raises(SystemExit) as no_funding:
        _load("dust_swap_resume")._funding_txid_from_record(str(beside), H_A)
    assert str(_legacy(beside)) in str(no_funding.value)
    assert str(sink.path) not in str(no_funding.value)


# ── a file name too long for the names beside it ────────────────────────────────────────────────


def _longest_keys_out_name(directory: Path) -> int:
    """The longest ``--keys-out`` file name whose sibling names the filesystem still allows, measured
    from the names a sink builds for a short one."""
    probe = swap_record_sink(directory / "p", H_A)
    overhead = max(len(probe.abort_note_path.name), len(probe._kept_copy_path(999).name)) - 1
    return os.pathconf(directory, "PC_NAME_MAX") - overhead


def test_the_longest_accepted_name_can_move_a_record_with_its_note_and_the_last_kept_name(tmp_path: Path) -> None:
    beside = tmp_path / ("k" * _longest_keys_out_name(tmp_path))
    original = _write_legacy(beside, _rec(H_A, nonce=55))
    Path(str(_legacy(beside)) + ".abort-note").write_bytes(b"note")
    sink = swap_record_sink(beside, H_A)
    for n in range(1, 999):
        sink._kept_copy_path(n).touch()
    asyncio.run(sink(_rec(H_A, nonce=56)))
    assert sink._kept_copy_path(999).read_bytes() == original
    assert sink.abort_note_path.read_bytes() == b"note"
    assert sink.load_record().pending_push_nonce == 56


def test_a_name_one_byte_longer_is_refused_at_construction_and_nothing_is_created(tmp_path: Path) -> None:
    beside = tmp_path / ("k" * (_longest_keys_out_name(tmp_path) + 1))
    before = sorted(tmp_path.iterdir())
    with pytest.raises(ValidationError, match="1 bytes shorter"):
        swap_record_sink(beside, H_A)
    assert sorted(tmp_path.iterdir()) == before


# ── refusals along the move ─────────────────────────────────────────────────────────────────────


def test_a_legacy_path_and_a_hashlock_go_together(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="go together"):
        JsonFileRecordSink(tmp_path / "a.json", legacy_path=tmp_path / "b.json")
    with pytest.raises(ValueError, match="go together"):
        JsonFileRecordSink(tmp_path / "a.json", hashlock=H_A)


@pytest.mark.parametrize("body", [b"[]", b'"s"', b"7", b'["something else"]'])
def test_an_old_path_file_that_is_neither_a_record_nor_a_marker_refuses(tmp_path: Path, body: bytes) -> None:
    beside = tmp_path / "run.json"
    _legacy(beside).write_bytes(body)
    sink = swap_record_sink(beside, H_A)
    with pytest.raises(ValidationError, match="not an object"):
        sink.load_record()
    with pytest.raises(ValidationError, match="not an object"):
        asyncio.run(sink(_rec(H_A)))
    assert _legacy(beside).read_bytes() == body
    assert not sink.path.exists()


def test_the_move_does_not_replace_a_note_already_beside_the_new_record(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, nonce=55))
    Path(str(_legacy(beside)) + ".abort-note").write_bytes(b"old note")
    sink = swap_record_sink(beside, H_A)
    sink.abort_note_path.write_bytes(b"newer note")
    asyncio.run(sink(_rec(H_A, nonce=56)))
    assert sink.abort_note_path.read_bytes() == b"newer note"


def test_a_note_that_appears_during_the_move_is_not_replaced(tmp_path: Path, monkeypatch) -> None:
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, nonce=55))
    Path(str(_legacy(beside)) + ".abort-note").write_bytes(b"old note")
    sink = swap_record_sink(beside, H_A)
    real_create = JsonFileRecordSink._atomic_create
    real_replace = JsonFileRecordSink._atomic_replace
    landed: list[bool] = []

    def land(target):
        if Path(target) == sink.abort_note_path and not landed:
            landed.append(True)
            sink.abort_note_path.write_bytes(b"newer note")

    def create(target, payload, *, what, **kw):
        land(target)
        return real_create(target, payload, what=what, **kw)

    def replace(target, payload, *, what):
        land(target)
        return real_replace(target, payload, what=what)

    monkeypatch.setattr(JsonFileRecordSink, "_atomic_create", staticmethod(create))
    monkeypatch.setattr(JsonFileRecordSink, "_atomic_replace", staticmethod(replace))
    asyncio.run(sink(_rec(H_A, nonce=56)))
    assert landed
    assert sink.abort_note_path.read_bytes() == b"newer note"


def test_an_old_note_that_cannot_be_read_refuses_and_the_old_record_stays(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    original = _write_legacy(beside, _rec(H_A, nonce=55))
    Path(str(_legacy(beside)) + ".abort-note").mkdir()
    with pytest.raises(NetworkError, match="could not read the abandon note"):
        asyncio.run(swap_record_sink(beside, H_A)(_rec(H_A, nonce=56)))
    assert _legacy(beside).read_bytes() == original


def test_the_move_refuses_when_every_kept_copy_name_is_taken(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    original = _write_legacy(beside, _rec(H_A, nonce=55))
    sink = swap_record_sink(beside, H_A)
    for n in range(1, 1000):
        sink._kept_copy_path(n).touch()
    with pytest.raises(NetworkError, match="name is taken"):
        asyncio.run(sink(_rec(H_A, nonce=56)))
    assert _legacy(beside).read_bytes() == original


def test_another_first_writer_finishing_before_the_final_reread_is_not_a_refusal(tmp_path: Path, monkeypatch) -> None:
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, nonce=55))
    a, b = swap_record_sink(beside, H_A), swap_record_sink(beside, H_A)
    real_create = JsonFileRecordSink._atomic_create
    raced: list[bool] = []

    errors: list[BaseException] = []

    # A's write needs its own thread: b's write is already inside an event loop.
    def a_in_a_thread(target, payload, *, what, **kw):
        real_create(target, payload, what=what, **kw)
        if "kept copy" in what and not raced:
            raced.append(True)

            def run_a():
                try:
                    asyncio.run(a(_rec(H_A, nonce=55)))
                except BaseException as exc:
                    errors.append(exc)

            t = threading.Thread(target=run_a)
            t.start()
            t.join(timeout=30)

    monkeypatch.setattr(JsonFileRecordSink, "_atomic_create", staticmethod(a_in_a_thread))
    asyncio.run(b(_rec(H_A, nonce=56)))
    assert raced and not errors
    assert b.load_record().pending_push_nonce == 56
    assert json.loads(_legacy(beside).read_text())[0] == MOVED_RECORD_MARKER


def test_the_no_hard_link_fallback_never_replaces_an_existing_target(tmp_path: Path, monkeypatch) -> None:
    def no_links(src, dst, *a, **k):
        raise OSError(errno.EPERM, "hard links not supported")

    monkeypatch.setattr(os, "link", no_links)
    target = tmp_path / "kept"
    target.write_bytes(b"first")
    with pytest.raises(FileExistsError):
        JsonFileRecordSink._atomic_create(target, b"second", what="x")
    assert target.read_bytes() == b"first"
    fresh = tmp_path / "fresh"
    JsonFileRecordSink._atomic_create(fresh, b"second", what="x")
    assert fresh.read_bytes() == b"second"


def test_a_create_fsyncs_the_file_before_linking_it_and_the_directory_after(tmp_path: Path, monkeypatch) -> None:
    real_fsync, real_link = os.fsync, os.link
    calls: list[tuple[str, int]] = []

    def fsync(fd):
        st = os.fstat(fd)
        calls.append(("fsync-dir" if stat.S_ISDIR(st.st_mode) else "fsync-file", st.st_ino))
        return real_fsync(fd)

    def link(src, dst, *a, **k):
        calls.append(("link", os.stat(src).st_ino))
        return real_link(src, dst, *a, **k)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "link", link)
    target = tmp_path / "rec"
    JsonFileRecordSink._atomic_create(target, b"x", what="x")
    ino = target.stat().st_ino
    assert calls == [("fsync-file", ino), ("link", ino), ("fsync-dir", tmp_path.stat().st_ino)]


# ── the guard's own path handling ───────────────────────────────────────────────────────────────


def test_the_guard_follows_a_home_relative_local_out(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    local_out = Path("~/local.json")
    assert _guard(local_out, H_A).path == swap_record_path(tmp_path / "local.json", H_A)
    _put(tmp_path / "local.json", _bare(H_A, SwapState.BTC_LOCKED))
    with pytest.raises(SystemExit, match="different swap"):
        _guard(local_out, H_B)


def test_a_local_out_name_with_regex_characters_still_sees_its_sibling(tmp_path: Path) -> None:
    beside = tmp_path / "a+b(1).json"
    _put(beside, _bare(H_A, SwapState.BTC_LOCKED))
    with pytest.raises(SystemExit, match="different swap"):
        _guard(beside, H_B)


def test_of_two_sinks_built_before_either_writes_the_second_write_is_refused(tmp_path: Path) -> None:
    beside = tmp_path / "local.json"
    first, second = _guard(beside, H_A), _guard(beside, H_B)
    asyncio.run(first(_bare(H_A)))
    with pytest.raises(ValidationError, match="different swap"):
        asyncio.run(second(_bare(H_B)))
    assert not swap_record_path(beside, H_B).exists()
    assert first.load_record().terms.hashlock == H_A


def test_a_guarded_sink_writes_its_swap_repeatedly_and_beside_a_finished_one(tmp_path: Path) -> None:
    beside = tmp_path / "local.json"
    first = _guard(beside, H_A)
    for state in (SwapState.NEGOTIATED, SwapState.BTC_LOCKED, SwapState.COMPLETED):
        asyncio.run(first(_bare(H_A, state)))
        assert first.load_record().state is state
    second = _guard(beside, H_B)
    asyncio.run(second(_bare(H_B)))
    assert second.load_record().terms.hashlock == H_B


# ── the maker checks before it publishes ────────────────────────────────────────────────────────


def _envelope_run(script: str, tmp_path: Path):
    """``--phase envelope`` for a fresh maker: the taker's intro in the exchange dir, nothing else."""
    from tests import test_two_host_recovery_phases as R

    mod = R._load(script)
    eth = script == "eth_swap_two_host"
    args, _terms, io_dir = (R._eth_scenario if eth else R._btc_scenario)(
        mod, tmp_path, role="maker", with_funding=False
    )
    (io_dir / "envelope.json").unlink()
    intro = {"taker_pkh_hex": "11" * 20}
    if eth:
        intro["eth_taker_refund_addr"] = "0x" + "22" * 20
        args.eth_timeout_s, args.rxd_photons, args.eth_amount_wei = 14_400, 100_000, 10**14
        args.eth_maker_addr, args.eth_key_hex = "0x" + "11" * 20, os.urandom(32).hex()
        args.t_rxd_blocks = 120
    else:
        kp = generate_keypair("bcrt")
        intro["taker_btc_refund_xonly_hex"] = mod._xonly_of(kp._privkey.unsafe_raw_bytes()).hex()
    (io_dir / "taker_intro.json").write_text(json.dumps(intro))
    out = tmp_path / "out"
    out.mkdir()
    args.phase, args.local_out = "envelope", str(out / "maker.json")
    return mod, args, io_dir, out


_SCRIPTS_TWO_HOST = ["btc_swap_two_host", "eth_swap_two_host"]


@pytest.mark.parametrize("script", _SCRIPTS_TWO_HOST)
def test_an_honest_envelope_writes_the_local_secret_and_the_envelope(tmp_path: Path, script: str) -> None:
    mod, args, io_dir, _out = _envelope_run(script, tmp_path)
    asyncio.run(mod.maker_phase_envelope(args))
    assert Path(args.local_out).exists() and (io_dir / "envelope.json").exists()


@pytest.mark.parametrize("script", _SCRIPTS_TWO_HOST)
def test_envelope_beside_another_unfinished_swap_writes_nothing(tmp_path: Path, script: str) -> None:
    mod, args, io_dir, _out = _envelope_run(script, tmp_path)
    _put(Path(args.local_out), _bare(H_A, SwapState.BTC_LOCKED))
    with pytest.raises(SystemExit, match="different swap"):
        asyncio.run(mod.maker_phase_envelope(args))
    assert not Path(args.local_out).exists() and not (io_dir / "envelope.json").exists()


@pytest.mark.parametrize("script", _SCRIPTS_TWO_HOST)
def test_envelope_with_a_local_out_one_byte_too_long_writes_nothing(tmp_path: Path, script: str) -> None:
    mod, args, io_dir, out = _envelope_run(script, tmp_path)
    args.local_out = str(out / ("k" * (_longest_keys_out_name(out) + 1)))
    with pytest.raises(SystemExit, match="1 bytes shorter"):
        asyncio.run(mod.maker_phase_envelope(args))
    assert not Path(args.local_out).exists() and not (io_dir / "envelope.json").exists()


# ── every message names the file the record is in ───────────────────────────────────────────────


def _names_the_old_file_only(message: str, beside: Path, hashlock: bytes) -> None:
    assert str(_legacy(beside)) in message
    assert str(swap_record_path(beside, hashlock)) not in message


def test_a_decode_error_names_the_old_file(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    _legacy(beside).write_text(json.dumps({"terms": {"hashlock": H_A.hex()}}))
    with pytest.raises(ValidationError, match="could not be decoded") as raised:
        swap_record_sink(beside, H_A).load_record()
    _names_the_old_file_only(str(raised.value), beside, H_A)


def test_a_merge_refusal_names_the_old_file(tmp_path: Path) -> None:
    from tests.test_two_host_recovery_phases import _load

    beside = tmp_path / "run.json"
    persisted = _bare(H_A, SwapState.BTC_LOCKED)
    _write_legacy(beside, persisted)
    rebuilt = dataclasses.replace(persisted, terms=dataclasses.replace(persisted.terms, radiant_amount=777))
    with pytest.raises(SystemExit, match="disagree on") as raised:
        _load("_dust_swap_shared").merge_with_persisted_record(
            swap_record_sink(beside, H_A), rebuilt, source="the rebuild", role="taker", phase="claim"
        )
    _names_the_old_file_only(str(raised.value), beside, H_A)


def test_the_eth_takers_interrupted_fund_refusal_names_the_old_file(tmp_path: Path, monkeypatch) -> None:
    from tests import test_two_host_recovery_phases as R

    mod = R._load("eth_swap_two_host")
    args, terms, _io = R._eth_scenario(mod, tmp_path, role="taker", with_funding=False)
    beside = Path(args.local_out)
    _write_legacy(
        beside,
        SwapRecord(
            state=SwapState.NEGOTIATED,
            terms=terms,
            pending_counter_contract="0x" + "98" * 20,
            pending_counter_deploy_tx="0x" + "97" * 32,
            pending_push_nonce=3,
        ),
    )
    R._wire_eth(mod, monkeypatch)
    with pytest.raises(SystemExit, match="interrupted fund") as raised:
        asyncio.run(mod.taker_phase_fund(R._with_fee(args)))
    _names_the_old_file_only(str(raised.value.code), beside, terms.hashlock)


@pytest.mark.parametrize("script", _SCRIPTS_TWO_HOST)
def test_a_maker_abort_refused_for_a_counter_leg_names_the_old_file(tmp_path: Path, monkeypatch, script: str) -> None:
    from tests import test_two_host_recovery_phases as R

    mod = R._load(script)
    eth = script == "eth_swap_two_host"
    args, terms, io_dir = (R._eth_scenario if eth else R._btc_scenario)(mod, tmp_path, role="maker", with_funding=True)
    beside = Path(args.local_out)
    _write_legacy(
        beside, R._seeded_record(terms, io_dir, eth=eth, state=SwapState.BTC_LOCKED, pending=False, maker=True)
    )
    (io_dir / "taker_funding.json").unlink()
    (R._wire_eth if eth else R._wire_btc)(mod, monkeypatch)
    with pytest.raises(SystemExit, match="holds a funded counter leg") as raised:
        asyncio.run(mod._DISPATCH[("maker", "abort")](R._with_fee(args)))
    _names_the_old_file_only(str(raised.value.code), beside, terms.hashlock)


# ── found_at itself ─────────────────────────────────────────────────────────────────────────────


def test_found_at_names_a_corrupt_old_file_even_when_the_new_one_is_there(tmp_path: Path) -> None:
    beside = tmp_path / "run.json"
    asyncio.run(JsonFileRecordSink(swap_record_path(beside, H_A))(_rec(H_A)))
    _legacy(beside).write_bytes(b"{torn")
    assert swap_record_sink(beside, H_A).found_at == _legacy(beside)


@pytest.mark.parametrize("error", [PermissionError(errno.EACCES, "denied"), OSError(errno.EIO, "io")], ids=type)
def test_found_at_returns_a_path_when_the_filesystem_errors(tmp_path: Path, monkeypatch, error: OSError) -> None:
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A))
    sink = swap_record_sink(beside, H_A)
    real_exists = Path.exists
    asked: list[Path] = []

    def exists(self, *a, **k):
        if self == sink.path:
            asked.append(self)
            raise error
        return real_exists(self, *a, **k)

    monkeypatch.setattr(Path, "exists", exists)
    assert sink.found_at in (sink.path, sink.legacy_path)
    assert asked, "the injected error never happened"


# ── a filesystem that states no name limit, or cannot be asked ──────────────────────────────────


def test_a_filesystem_stating_no_name_limit_is_accepted(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(os, "pathconf", lambda *a: -1)
    assert swap_record_sink(tmp_path / "run.json", H_A).path == swap_record_path(tmp_path / "run.json", H_A)


def test_a_pathconf_that_fails_falls_back_to_255_bytes(tmp_path: Path, monkeypatch) -> None:
    probe = swap_record_sink(tmp_path / "p", H_A)
    overhead = max(len(probe.abort_note_path.name), len(probe._kept_copy_path(999).name)) - 1

    def fails(*a):
        raise OSError(errno.EINVAL, "no pathconf here")

    monkeypatch.setattr(os, "pathconf", fails)
    swap_record_sink(tmp_path / ("k" * (255 - overhead)), H_A)
    with pytest.raises(ValidationError, match="allows 255"):
        swap_record_sink(tmp_path / ("k" * (255 - overhead + 1)), H_A)


# ── the two-host scripts build their sinks in one place ─────────────────────────────────────────


@pytest.mark.parametrize("script", _SCRIPTS_TWO_HOST)
def test_no_two_host_script_builds_a_record_sink_around_the_guard(script: str) -> None:
    """A sink built directly would skip the other-unfinished-swap check."""
    source = Path(__file__).resolve().parent.parent / "scripts" / f"{script}.py"
    tree = ast.parse(source.read_text())
    names = [
        getattr(n, "id", getattr(n, "attr", None)) for n in ast.walk(tree) if isinstance(n, (ast.Name, ast.Attribute))
    ]
    assert not {"swap_record_sink", "JsonFileRecordSink"} & set(names)
    assert names.count("_record_sink") >= 5, "the scan found too few _record_sink uses to mean anything"
    assert "two_host_record_sink" in names


# ── the ETH taker's fund against a changed envelope ─────────────────────────────────────────────


def _changed_envelope_fund(tmp_path: Path, monkeypatch, *, first_state: SwapState):
    """The ETH taker's ``--phase fund`` with a record for the first H and an envelope naming another."""
    from tests import test_two_host_recovery_phases as R

    mod = R._load("eth_swap_two_host")
    args, terms, io_dir = R._eth_scenario(mod, tmp_path, role="taker", with_funding=False)
    _put(Path(args.local_out), SwapRecord(state=first_state, terms=terms))
    env = json.loads((io_dir / "envelope.json").read_text())
    local = json.loads(Path(args.local_out).read_text())
    other, cov = mod._terms_from_public(
        hashlock=hashlib.sha256(os.urandom(32)).digest(),
        rxd_photons=100_000,
        eth_amount_wei=10**14,
        t_rxd_blocks=120,
        margin_blocks=36,
        eth_timeout_unix_s=int(time.time()) + 14_400,
        taker_pkh=bytes.fromhex(local["taker_pkh_hex"]),
        maker_pkh=bytes.fromhex(local["maker_pkh_hex"]),
    )
    env["terms"], env["covenant_spk_hex"] = other.to_dict(), cov.funded_spk.hex()
    (io_dir / "envelope.json").write_text(json.dumps(env))
    built = R._wire_eth(mod, monkeypatch)
    funded: list[bytes] = []

    async def _verified(self, terms, *, now_unix_s):
        return ("ab" * 32 + ":0", terms.radiant_amount, 6)

    async def _fund(self, terms, *, now_unix_s=None):
        from pyrxd.eth_wallet.locator import EthHtlcLocator

        funded.append(terms.hashlock)
        locator = EthHtlcLocator(
            chain_id=31337,
            contract_address="0x" + "33" * 20,
            deploy_tx_hash="0x" + "44" * 32,
            hashlock="0x" + terms.hashlock.hex(),
            claimant="0x" + "11" * 20,
            refundee="0x" + "22" * 20,
            timeout=int(terms.eth_timeout_unix_s),
            amount_wei=10**14,
        )
        return self.record.with_counter_lock(locator).with_state(SwapState.BTC_LOCKED)

    monkeypatch.setattr(mod.SwapCoordinator, "taker_verify_asset_funding", _verified)
    monkeypatch.setattr(mod.SwapCoordinator, "taker_funds_btc", _fund)
    return mod, R._with_fee(args), other, built, funded


def test_an_eth_taker_fund_with_a_changed_envelope_refuses_and_never_deploys(tmp_path: Path, monkeypatch) -> None:
    mod, args, _other, built, funded = _changed_envelope_fund(tmp_path, monkeypatch, first_state=SwapState.BTC_LOCKED)
    with pytest.raises(SystemExit, match="different swap"):
        asyncio.run(mod.taker_phase_fund(args))
    assert funded == [] and built == {}


def test_an_eth_taker_funds_the_next_swap_after_a_finished_one(tmp_path: Path, monkeypatch) -> None:
    mod, args, other, _built, funded = _changed_envelope_fund(tmp_path, monkeypatch, first_state=SwapState.COMPLETED)
    asyncio.run(mod.taker_phase_fund(args))
    assert funded == [other.hashlock]


# ── an old-path file nobody can name a swap from ────────────────────────────────────────────────

_UNNAMED_OLD_FILES = {
    "empty": b"",
    "torn": b'{"state": "btc_lo',
    "no-hashlock": json.dumps({"state": "btc_locked", "terms": {}}).encode(),
}


@pytest.mark.parametrize("body", list(_UNNAMED_OLD_FILES.values()), ids=list(_UNNAMED_OLD_FILES))
@pytest.mark.parametrize("script", _SCRIPTS_TWO_HOST)
def test_envelope_beside_an_unreadable_old_path_file_writes_nothing(tmp_path: Path, script: str, body: bytes) -> None:
    mod, args, io_dir, _out = _envelope_run(script, tmp_path)
    _legacy(Path(args.local_out)).write_bytes(body)
    with pytest.raises(SystemExit, match="could not be read"):
        asyncio.run(mod.maker_phase_envelope(args))
    assert not Path(args.local_out).exists() and not (io_dir / "envelope.json").exists()
    assert _legacy(Path(args.local_out)).read_bytes() == body


# ── only a write at NEGOTIATED is refused ───────────────────────────────────────────────────────


def _record_at(hashlock: bytes, state: SwapState) -> SwapRecord:
    """A record as a swap at *state* would hold it: past NEGOTIATED it names the funded counter leg and
    the covenant."""
    from pyrxd.eth_wallet.locator import EthHtlcLocator

    record = _bare(hashlock, state)
    if state is SwapState.NEGOTIATED:
        return record
    locator = EthHtlcLocator(
        chain_id=31337,
        contract_address="0x" + "33" * 20,
        deploy_tx_hash="0x" + "44" * 32,
        hashlock="0x" + hashlock.hex(),
        claimant="0x" + "11" * 20,
        refundee="0x" + "22" * 20,
        timeout=int(record.terms.eth_timeout_unix_s),
        amount_wei=record.terms.btc_sats,
    )
    return record.with_counter_lock(locator).with_radiant_lock("cc" * 32 + ":0", "51")


@pytest.mark.parametrize("state", list(SwapState), ids=lambda s: s.value)
def test_a_first_write_is_refused_beside_a_new_unfinished_record_only_at_negotiated(
    tmp_path: Path, state: SwapState
) -> None:
    beside = tmp_path / "local.json"
    sink = _guard(beside, H_B)  # built while nothing else is there
    _put(beside, _record_at(H_A, SwapState.BTC_LOCKED))
    if state is SwapState.NEGOTIATED:
        with pytest.raises(ValidationError, match="different swap"):
            asyncio.run(sink(_record_at(H_B, state)))
        assert not swap_record_path(beside, H_B).exists()
    else:
        asyncio.run(sink(_record_at(H_B, state)))
        assert sink.load_record().state is state


@pytest.mark.parametrize("script", _SCRIPTS_TWO_HOST)
def test_a_maker_refund_is_recorded_when_another_record_appears_during_the_send(
    tmp_path: Path, monkeypatch, script: str
) -> None:
    """The record written after the covenant refund is this host's first for the swap, and the only
    record of what was sent."""
    from tests import test_two_host_recovery_phases as R

    mod = R._load(script)
    eth = script == "eth_swap_two_host"
    args, terms, _io = (R._eth_scenario if eth else R._btc_scenario)(mod, tmp_path, role="maker", with_funding=True)
    beside, sent = Path(args.local_out), []

    class _SiblingAppears(R._FakeRadiantLeg):
        async def refund_asset(self, record):
            assert not swap_record_path(beside, terms.hashlock).exists(), "not a first write any more"
            await swap_record_sink(beside, H_A)(_record_at(H_A, SwapState.BTC_LOCKED))
            sent.append(await super().refund_asset(record))
            return sent[-1]

    monkeypatch.setattr(R, "_FakeRadiantLeg", _SiblingAppears)
    (R._wire_eth if eth else R._wire_btc)(mod, monkeypatch)
    R._wire_rxd_height(mod, monkeypatch, tip=1_120, locked_at=1_000)
    asyncio.run(mod._DISPATCH[("maker", "refund")](R._with_fee(args)))
    assert len(sent) == 1
    written = JsonFileRecordSink(swap_record_path(beside, terms.hashlock)).load_record()
    assert written.state is SwapState.ASSET_REFUNDED_TAKER_ACTS


# ── a --local-out directory that cannot be listed ───────────────────────────────────────────────


def test_a_local_out_directory_that_cannot_be_listed_refuses(tmp_path: Path, monkeypatch) -> None:
    real_iterdir = Path.iterdir
    asked: list[Path] = []

    def iterdir(self):
        if self == tmp_path:
            asked.append(self)
            raise PermissionError(errno.EACCES, "denied")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", iterdir)
    with pytest.raises(SystemExit, match="could not be listed"):
        _guard(tmp_path / "local.json", H_A)
    assert asked, "the injected error never happened"


# ── two first writes landing together (the check and the write are one step) ───────────────────


def _guarded(beside: Path, hashlock: bytes):
    """The guard's module and sink: the module is what a test patches the lock's constants on."""
    from tests.test_two_host_recovery_phases import _load

    mod = _load("_dust_swap_shared")
    return mod, mod.two_host_record_sink(beside, hashlock)


def _lock_file(directory: Path) -> Path:
    return directory / ".pyrxd-swap-records.lock"


def _lock_is_free(directory: Path) -> bool:
    import fcntl

    fd = os.open(_lock_file(directory), os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    finally:
        os.close(fd)
    return True


@pytest.mark.parametrize(
    ("names", "hashlocks"),
    [(("local.json", "local.json"), (H_A, H_B)), (("local.json", "copy.json"), (H_A, H_A))],
    ids=["two-swaps-one-name", "one-swap-two-names"],
)
def test_a_first_write_between_anothers_check_and_its_replace_is_refused(
    tmp_path: Path, monkeypatch, names: tuple[str, str], hashlocks: tuple[bytes, bytes]
) -> None:
    """B's whole first write runs after A passed the check and before A's record is in place."""
    a = _guard(tmp_path / names[0], hashlocks[0])
    b = _guard(tmp_path / names[1], hashlocks[1])
    real_replace = JsonFileRecordSink._atomic_replace
    refused: list[BaseException] = []
    threads: list[threading.Thread] = []

    def b_writes() -> None:
        try:
            asyncio.run(b(_bare(hashlocks[1])))
        except BaseException as exc:
            refused.append(exc)

    def b_runs_first(target, payload, *, what):
        if Path(target) == a.path and not threads:
            threads.append(threading.Thread(target=b_writes))
            threads[0].start()
            threads[0].join(timeout=1.0)  # with the lock, B is still waiting for it here
        return real_replace(target, payload, what=what)

    monkeypatch.setattr(JsonFileRecordSink, "_atomic_replace", staticmethod(b_runs_first))
    asyncio.run(a(_bare(hashlocks[0])))
    threads[0].join(timeout=20)
    assert not threads[0].is_alive()
    assert [p.name for p in tmp_path.glob("*.swaprec.json") if p.read_bytes()[:1] == b"{"] == [a.path.name]
    assert len(refused) == 1 and isinstance(refused[0], ValidationError), refused


_WORKER = """
import asyncio, json, sys, time
from pathlib import Path

repo, root, spec, me, workers, rounds = sys.argv[1:7]
sys.path[:0] = [repo + "/scripts", repo + "/src"]
import pyrxd
import _dust_swap_shared as shared
from pyrxd.gravity.swap_state import SwapRecord

record = SwapRecord.from_dict(json.loads(Path(spec).read_text()))
print(json.dumps({"pyrxd": pyrxd.__file__}))
for i in range(int(rounds)):
    directory = Path(root) / str(i)
    sink = shared.two_host_record_sink(directory / "local.json", record.terms.hashlock)
    (directory / f"ready-{me}").touch()
    deadline = time.monotonic() + 30
    while len(list(directory.glob("ready-*"))) < int(workers):
        if time.monotonic() > deadline:
            sys.exit("barrier timed out")
        time.sleep(0.0005)
    try:
        asyncio.run(sink(record))
        print(json.dumps({"round": i, "wrote": True}))
    except Exception as exc:
        print(json.dumps({"round": i, "wrote": False, "why": f"{type(exc).__name__}: {exc}"}))
"""


def test_processes_funding_different_swaps_from_one_local_out_leave_one_record(tmp_path: Path) -> None:
    import pyrxd

    workers, rounds = 4, 15
    repo = Path(__file__).resolve().parent.parent
    for i in range(rounds):
        (tmp_path / str(i)).mkdir()
    procs = []
    for n in range(workers):
        spec = tmp_path / f"record-{n}.json"
        spec.write_text(json.dumps(_bare(bytes([n + 1]) * 32).to_dict()))
        argv = [sys.executable, "-c", _WORKER, str(repo), str(tmp_path), str(spec), str(n), str(workers), str(rounds)]
        procs.append(subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
    reports = []
    try:
        for proc in procs:
            out, err = proc.communicate(timeout=60)
            assert proc.returncode == 0, err
            first, *rest = [json.loads(line) for line in out.splitlines()]
            assert first["pyrxd"] == pyrxd.__file__, "a worker loaded another pyrxd"
            assert [r["round"] for r in rest] == list(range(rounds))
            reports.append(rest)
    finally:
        for proc in procs:
            proc.kill()
    for i in range(rounds):
        seen = [report[i] for report in reports]
        assert sum(r["wrote"] for r in seen) == 1, seen
        assert all(r["wrote"] or "different swap" in r["why"] for r in seen), seen
        assert len(list((tmp_path / str(i)).glob("local.json.*.swaprec.json"))) == 1, seen


# ── the records lock ───────────────────────────────────────────────────────────────────────────


@contextlib.contextmanager
def _someone_else_holds_the_lock(directory: Path):
    import fcntl

    fd = os.open(_lock_file(directory), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def test_a_first_write_waits_without_blocking_the_loop_then_refuses(tmp_path: Path, monkeypatch) -> None:
    mod, sink = _guarded(tmp_path / "local.json", H_A)
    monkeypatch.setattr(mod, "_RECORDS_LOCK_WAIT_S", 0.3, raising=False)
    ticks: list[int] = []

    async def run() -> None:
        async def ticker() -> None:
            while True:
                ticks.append(1)
                await asyncio.sleep(0.02)

        task = asyncio.create_task(ticker())
        try:
            await asyncio.wait_for(sink(_bare(H_A)), 5)  # a wait with no deadline fails here
        finally:
            task.cancel()

    ended: list[BaseException] = []

    def in_a_thread() -> None:
        try:
            asyncio.run(run())
        except BaseException as exc:
            ended.append(exc)

    thread = threading.Thread(target=in_a_thread, daemon=True)
    with _someone_else_holds_the_lock(tmp_path):
        thread.start()
        thread.join(timeout=8)
        assert not thread.is_alive(), "the wait for the lock never ended"
    assert len(ended) == 1 and isinstance(ended[0], NetworkError), ended
    assert "Nothing was sent; retry" in str(ended[0])
    assert len(ticks) >= 5, "the event loop did not run during the wait"
    assert not sink.path.exists() and not _legacy(tmp_path / "local.json").exists()


def test_a_write_naming_a_pending_contract_never_waits_for_the_lock(tmp_path: Path, monkeypatch) -> None:
    """An ETH fund writes at NEGOTIATED again around its deploy: that write may be the only record of a
    contract holding value. It is not held up, and not refused beside another unfinished swap."""
    mod, sink = _guarded(tmp_path / "local.json", H_B)
    monkeypatch.setattr(mod, "_RECORDS_LOCK_WAIT_S", 0.1, raising=False)
    _put(tmp_path / "local.json", _bare(H_A, SwapState.BTC_LOCKED))
    _put(tmp_path / "other.json", _bare(H_B))  # and the same hashlock under another name
    again = _rec(H_B, nonce=9)
    with _someone_else_holds_the_lock(tmp_path):
        asyncio.run(sink(again))
    assert sink.load() == again.to_dict()


def test_a_later_state_takes_no_lock(tmp_path: Path, monkeypatch) -> None:
    mod, sink = _guarded(tmp_path / "local.json", H_A)
    monkeypatch.setattr(mod, "_RECORDS_LOCK_WAIT_S", 0.1, raising=False)
    with _someone_else_holds_the_lock(tmp_path):
        asyncio.run(sink(_record_at(H_A, SwapState.BTC_LOCKED)))
    assert sink.load_record().state is SwapState.BTC_LOCKED


def test_the_lock_is_released_after_a_write_a_refusal_and_a_cancel(tmp_path: Path, monkeypatch) -> None:
    mod, first = _guarded(tmp_path / "local.json", H_A)
    second = mod.two_host_record_sink(tmp_path / "local.json", H_B)
    umask = os.umask(0)  # the most permissive: the mode is the runner's own, not the umask's
    try:
        asyncio.run(first(_bare(H_A)))
    finally:
        os.umask(umask)
    assert stat.S_IMODE(_lock_file(tmp_path).stat().st_mode) == 0o600
    assert _lock_is_free(tmp_path)
    with pytest.raises(ValidationError, match="different swap"):
        asyncio.run(second(_bare(H_B)))
    assert _lock_is_free(tmp_path)

    third = mod.two_host_record_sink(tmp_path / "third.json", H_C)

    async def cancelled(self, record):
        raise asyncio.CancelledError

    monkeypatch.setattr(JsonFileRecordSink, "__call__", cancelled)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(third(_bare(H_C)))
    assert _lock_is_free(tmp_path)


def test_a_lock_file_that_cannot_be_opened_for_writing_is_locked_read_only(tmp_path: Path, monkeypatch) -> None:
    """Another user's lock file in a shared sticky directory."""
    _lock_file(tmp_path).touch()
    real_open = os.open
    refused: list[int] = []

    def no_writing(path, flags, *a, **k):
        if Path(path) == _lock_file(tmp_path) and flags & os.O_RDWR:
            refused.append(flags)
            raise PermissionError(errno.EACCES, "denied")
        return real_open(path, flags, *a, **k)

    sink = _guard(tmp_path / "local.json", H_A)
    monkeypatch.setattr(os, "open", no_writing)
    asyncio.run(sink(_bare(H_A)))
    assert refused and sink.load_record().terms.hashlock == H_A


@pytest.mark.parametrize("failing", ["flock", "open"])
def test_a_lock_that_cannot_be_taken_at_all_refuses(tmp_path: Path, monkeypatch, failing: str) -> None:
    import fcntl

    sink = _guard(tmp_path / "local.json", H_A)
    tried: list[int] = []

    if failing == "flock":

        def fails(*a):
            tried.append(1)
            raise OSError(errno.ENOLCK, "no locks available")

        monkeypatch.setattr(fcntl, "flock", fails)
        says = "move the --local-out file, its records and its .seen.sqlite files"
    else:
        says = (
            "fix this and retry. If it is another user's, move your --local-out file, its records and its "
            ".seen.sqlite files to a directory of your own."
        )
        real_open = os.open

        def fails(path, *a, **k):
            if Path(path) == _lock_file(tmp_path):
                tried.append(1)
                raise OSError(errno.EROFS, "read-only file system")
            return real_open(path, *a, **k)

        monkeypatch.setattr(os, "open", fails)
    with pytest.raises(NetworkError, match="Nothing was sent") as raised:
        asyncio.run(sink(_bare(H_A)))
    assert says in str(raised.value)
    assert tried and not sink.path.exists()


# ── the same hashlock under another --local-out name ───────────────────────────────────────────


def _with_role(record: SwapRecord, role: str | None) -> SwapRecord:
    from pyrxd.gravity.swap_state import RecordRole

    return dataclasses.replace(record, role=None if role is None else RecordRole(role))


_SAME_SWAP_ELSEWHERE = ["keyed", "old-path", "finished", "no-role", "single-operator", "unreadable"]


def _record_under_another_name(directory: Path, record: SwapRecord, kind: str) -> Path:
    """A record of *record*'s swap under ``--local-out other.json``; returns the file."""
    other, hashlock = directory / "other.json", record.terms.hashlock
    if kind == "old-path":
        _write_legacy(other, _with_role(record, "taker"))
        return _legacy(other)
    if kind == "unreadable":
        swap_record_path(other, hashlock).write_bytes(b"")
    elif kind == "finished":
        _put(other, _with_role(dataclasses.replace(record, state=SwapState.ABORTED), "taker"))
    else:
        _put(other, _with_role(record, {"keyed": "taker", "no-role": None, "single-operator": "none"}[kind]))
    return swap_record_path(other, hashlock)


@pytest.mark.parametrize("kind", _SAME_SWAP_ELSEWHERE)
def test_a_first_write_of_a_hashlock_recorded_under_another_name_is_refused(tmp_path: Path, kind: str) -> None:
    sink = _guard(tmp_path / "local.json", H_C)
    found = _record_under_another_name(tmp_path, _bare(H_C), kind)
    with pytest.raises(ValidationError, match="under another --local-out|as a record of this swap") as raised:
        asyncio.run(sink(_with_role(_bare(H_C), "taker")))
    assert str(found) in str(raised.value) and "Nothing was sent" in str(raised.value)
    assert not sink.path.exists()


def test_an_old_path_record_naming_the_hashlock_in_upper_case_is_seen(tmp_path: Path) -> None:
    raw = _bare(H_C).to_dict()
    raw["terms"]["hashlock"] = H_C.hex().upper()
    _legacy(tmp_path / "other.json").write_text(json.dumps(raw))
    with pytest.raises(ValidationError, match="under another --local-out"):
        asyncio.run(_guard(tmp_path / "local.json", H_C)(_bare(H_C)))


@pytest.mark.parametrize(
    "beside_it",
    [
        "maker-keyed",
        "maker-old-path",
        "other-swap-finished",
        "other-swap-unfinished",
        "bad-file",
        "marker",
        "other-swap-old-path",
        "other-list",
        "marker-without-info",
        "marker-with-odd-info",
        "terms-not-an-object",
        "dangling-symlinks",
        "a-directory",
    ],
)
def test_what_does_not_stop_a_fund(tmp_path: Path, beside_it: str) -> None:
    other = tmp_path / "other.json"
    if beside_it == "maker-keyed":  # a one-host dry run keeps both roles' files in one directory
        _put(other, _with_role(_bare(H_C), "maker"))
    elif beside_it == "maker-old-path":
        _write_legacy(other, _with_role(_bare(H_C), "maker"))
    elif beside_it == "other-swap-finished":
        _put(other, _bare(H_A, SwapState.COMPLETED))
    elif beside_it == "other-swap-unfinished":
        _put(other, _bare(H_A, SwapState.BTC_LOCKED))
    elif beside_it == "bad-file":
        _legacy(other).write_bytes(b"{torn")
        swap_record_path(tmp_path / "third.json", H_A).write_bytes(b"")
    elif beside_it == "marker":  # it names another swap, whose record is gone
        _legacy(other).write_text(json.dumps([MOVED_RECORD_MARKER, {"hashlock": H_A.hex()}]))
    elif beside_it == "marker-without-info":
        _legacy(other).write_text(json.dumps([MOVED_RECORD_MARKER]))
    elif beside_it == "marker-with-odd-info":
        _legacy(other).write_text(json.dumps([MOVED_RECORD_MARKER, 7]))
    elif beside_it == "other-swap-old-path":
        _write_legacy(other, _with_role(_bare(H_A, SwapState.BTC_LOCKED), "taker"))
    elif beside_it == "a-directory":
        _legacy(other).mkdir()
    elif beside_it == "terms-not-an-object":
        _legacy(other).write_text(json.dumps({"terms": 5, "state": "negotiated"}))
    elif beside_it == "dangling-symlinks":  # another name's record of this swap, and this name's of another
        swap_record_path(other, H_C).symlink_to(tmp_path / "gone")
        _legacy(other).symlink_to(tmp_path / "gone")
        swap_record_path(tmp_path / "local.json", H_A).symlink_to(tmp_path / "gone")
    else:  # a list that is not the marker, naming another hashlock
        _legacy(other).write_text(json.dumps(["something else", {"hashlock": H_A.hex()}]))
    mod, sink = _guarded(tmp_path / "local.json", H_C)
    assert mod.prior_fund_record(sink, terms=_bare(H_C).terms) is None
    asyncio.run(sink(_with_role(_bare(H_C), "taker")))
    assert sink.load_record().terms.hashlock == H_C


def test_a_makers_first_write_is_not_refused_by_the_takers_record(tmp_path: Path) -> None:
    """``--phase abort`` writes at NEGOTIATED; only funding asks about other names."""
    _put(tmp_path / "taker.json", _with_role(_bare(H_C, SwapState.NEGOTIATED), "taker"))
    sink = _guard(tmp_path / "maker.json", H_C)
    asyncio.run(sink(_with_role(_bare(H_C), "maker")))
    assert sink.load_record().terms.hashlock == H_C


def _interrupted_btc_fund(beside: Path):
    """A BTC fund through the real coordinator and the guarded sink, stopped after its funding
    transaction was recorded and sent."""
    from tests import test_btc_fund_interrupted_resume as R

    coord, btc, terms, _ = R._coord()
    mod, sink = _guarded(beside, terms.hashlock)
    coord._persist = sink
    btc.read = "network"
    with pytest.raises(NetworkError):
        asyncio.run(coord.taker_funds_btc(terms))
    assert sink.load_record().pending_btc_funding_tx is not None
    return mod, sink, coord, btc, terms


def test_a_resume_with_its_own_record_is_not_refused(tmp_path: Path) -> None:
    mod, sink, coord, btc, terms = _interrupted_btc_fund(tmp_path / "local.json")
    _put(tmp_path / "other.json", _with_role(SwapRecord(state=SwapState.NEGOTIATED, terms=terms), "taker"))
    assert mod.prior_fund_record(sink, terms=terms).pending_btc_funding_tx is not None
    btc.read = "ok"
    rec = asyncio.run(coord.resume_interrupted_fund(terms, sink=sink, now_unix_s=None))
    assert rec.state is SwapState.BTC_LOCKED and len(btc.broadcasts) == 1
    assert sink.load_record().state is SwapState.BTC_LOCKED


def test_an_interrupted_eth_deploy_is_not_asked_about_other_names(tmp_path: Path) -> None:
    mod, sink = _guarded(tmp_path / "local.json", H_C)
    asyncio.run(sink(_with_role(_rec(H_C), "taker")))
    _put(tmp_path / "other.json", _with_role(_bare(H_C), "taker"))
    assert mod.prior_fund_record(sink, terms=_bare(H_C).terms).pending_counter_contract is not None


@pytest.mark.parametrize("other_state", ["bare", "funded", "finished"])
def test_a_bare_record_under_both_names_funds_from_neither(tmp_path: Path, other_state: str) -> None:
    """The intent was written and nothing is pending: this name's record does not excuse the other's."""
    beside, other = tmp_path / "local.json", tmp_path / "other.json"
    _put(beside, _with_role(_bare(H_C), "taker"))
    theirs = {
        "bare": _bare(H_C),
        "funded": _record_at(H_C, SwapState.BTC_LOCKED),
        "finished": _record_at(H_C, SwapState.COMPLETED),
    }[other_state]
    _put(other, _with_role(theirs, "taker"))
    mod, sink = _guarded(beside, H_C)
    says = "This hashlock was already used" if other_state == "finished" else "two records of this swap"
    for message in _refusal_of_both(mod, sink, _bare(H_C).terms):
        assert says in message
        if other_state != "finished":
            assert "There are two records of this swap: continue with the one that shows the fund." in message
        if other_state == "bare":
            assert (
                "If neither shows one, move one of them out of this directory, with the .swaprec.json marker "
                "beside it if that says it moved."
            ) in message
        assert str(swap_record_path(beside, H_C)) in message and str(swap_record_path(other, H_C)) in message
        assert ("move one of them out of this directory" in message) is (other_state == "bare")
        assert (_REUSED_HINT in message) is (other_state == "bare")
        assert "Run this swap with" not in message  # the other name would point back here


def test_an_unreadable_record_of_its_own_is_still_one_of_two(tmp_path: Path) -> None:
    _mod, sink = _guarded(tmp_path / "local.json", H_C)
    sink.path.write_bytes(b"{torn")
    _put(tmp_path / "other.json", _with_role(_bare(H_C), "taker"))
    assert "two records of this swap" in sink.recorded_under_another_name()


@pytest.mark.parametrize("script", _SCRIPTS_TWO_HOST)
def test_taker_fund_with_a_bare_record_under_both_names_waits_for_one_to_be_moved(
    tmp_path: Path, monkeypatch, script: str
) -> None:
    mod, args, terms, funded = _taker_fund_run(script, tmp_path, monkeypatch)
    other = Path(args.local_out).parent / "other.json"
    record = _with_role(SwapRecord(state=SwapState.NEGOTIATED, terms=terms), "taker")
    _put(Path(args.local_out), record)
    _put(other, record)
    with pytest.raises(SystemExit, match="two records of this swap"):
        asyncio.run(mod.taker_phase_fund(args))
    assert funded == []
    swap_record_path(other, terms.hashlock).rename(tmp_path / "moved-aside")
    with pytest.raises(_Funded):
        asyncio.run(mod.taker_phase_fund(args))
    assert funded == [terms.hashlock]


def _moved_then_lost(other: Path, role: str) -> Path:
    """Another name's record that was moved off the old path, so its marker names H_C."""
    _write_legacy(other, _with_role(_bare(H_C), role))
    _put(other, _with_role(_bare(H_C), role))
    assert json.loads(_legacy(other).read_text())[1]["hashlock"] == H_C.hex()
    return swap_record_path(other, H_C)


@pytest.mark.parametrize("case", ["as-written", "upper-case"])
def test_a_marker_naming_this_hashlock_whose_record_is_missing_refuses(tmp_path: Path, case: str) -> None:
    other = tmp_path / "other.json"
    keyed = _moved_then_lost(other, "taker")
    keyed.unlink()
    if case == "upper-case":
        _legacy(other).write_text(json.dumps([MOVED_RECORD_MARKER, {"hashlock": H_C.hex().upper()}]))
    mod, sink = _guarded(tmp_path / "local.json", H_C)
    with pytest.raises(SystemExit, match="Restore that file") as raised:
        mod.prior_fund_record(sink, terms=_bare(H_C).terms)
    assert keyed.name in str(raised.value.code) and str(_legacy(other)) in str(raised.value.code)
    with pytest.raises(ValidationError, match="Restore that file"):
        asyncio.run(sink(_with_role(_bare(H_C), "taker")))
    assert not sink.path.exists()


def test_beside_a_marker_the_record_that_is_there_decides(tmp_path: Path) -> None:
    _moved_then_lost(tmp_path / "other.json", "maker")
    _mod, sink = _guarded(tmp_path / "local.json", H_C)
    assert sink.recorded_under_another_name() is None


def test_its_own_name_is_not_another_name(tmp_path: Path) -> None:
    beside = tmp_path / "local.json"
    _write_legacy(beside, _with_role(_bare(H_C), "taker"))
    swap_record_path(beside, H_C).write_bytes(_legacy(beside).read_bytes())
    _mod, sink = _guarded(beside, H_C)
    assert sink.recorded_under_another_name() is None


def test_the_other_name_check_refuses_a_directory_it_cannot_list(tmp_path: Path, monkeypatch) -> None:
    _mod, sink = _guarded(tmp_path / "local.json", H_C)

    def iterdir(self):
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(Path, "iterdir", iterdir)
    assert "could not be listed" in sink.recorded_under_another_name()


# ── which writes are an intent to fund ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("own", ["absent", "bare"])
def test_a_write_naming_a_btc_funding_transaction_is_never_held_up(tmp_path: Path, monkeypatch, own: str) -> None:
    """It may follow a send. No lock, and no refusal beside another unfinished swap."""
    _mod, _sink, coord, _btc, terms = _interrupted_btc_fund(tmp_path / "source" / "local.json")
    record = coord.record
    assert record.state is SwapState.NEGOTIATED and record.pending_btc_funding_tx is not None
    beside = tmp_path / "local.json"
    mod, sink = _guarded(beside, terms.hashlock)
    monkeypatch.setattr(mod, "_RECORDS_LOCK_WAIT_S", 0.1)
    if own == "bare":
        asyncio.run(sink(dataclasses.replace(record, pending_btc_funding_tx=None)))
    _put(beside, _bare(H_A, SwapState.BTC_LOCKED))
    with _someone_else_holds_the_lock(tmp_path):
        asyncio.run(sink(record))
    assert sink.load_record().pending_btc_funding_tx == record.pending_btc_funding_tx


@pytest.mark.parametrize("own", ["pending-btc-funding", "pending-eth-contract", "funded", "revealed"])
def test_a_bare_write_over_a_record_past_its_intent_is_refused_without_the_lock(
    tmp_path: Path, monkeypatch, own: str
) -> None:
    beside = tmp_path / "local.json"
    if own == "pending-btc-funding":
        mod, sink, _coord, _btc, _terms = _interrupted_btc_fund(beside)
        again = dataclasses.replace(sink.load_record(), pending_btc_funding_tx=None)
    else:
        mod, sink = _guarded(beside, H_C)
        theirs = {
            "pending-eth-contract": _rec(H_C),
            "funded": _record_at(H_C, SwapState.BTC_LOCKED),
            "revealed": _record_at(H_C, SwapState.SECRET_REVEALED),
        }[own]
        _put(beside, _with_role(theirs, "taker"))
        again = _with_role(_bare(H_C), "taker")
    before = sink.path.read_bytes()
    monkeypatch.setattr(mod, "_RECORDS_LOCK_WAIT_S", 0.1)
    with (
        _someone_else_holds_the_lock(tmp_path),
        pytest.raises(
            ValidationError, match="already shows more than an intent to fund.*this run sent nothing"
        ) as raised,
    ):
        asyncio.run(sink(again))
    assert "If it shows a fund, continue the swap from it" in str(raised.value)
    assert f"intent to fund: {sink.path} (state " in str(raised.value)
    assert sink.path.read_bytes() == before


def test_a_fund_recorded_while_a_second_run_waits_for_the_lock_is_kept(tmp_path: Path) -> None:
    """The second run's first look finds a bare record; the look under the lock finds the fund."""
    beside = tmp_path / "local.json"
    _mod, sink = _guarded(beside, H_C)
    _put(beside, _with_role(_bare(H_C), "taker"))
    funded = _with_role(_rec(H_C), "taker")

    async def run() -> None:
        with _someone_else_holds_the_lock(tmp_path):
            task = asyncio.create_task(sink(_with_role(_bare(H_C), "taker")))
            await asyncio.sleep(0.2)
            assert not task.done()
            await swap_record_sink(beside, H_C)(funded)
        with pytest.raises(ValidationError, match="already shows more than an intent to fund"):
            await asyncio.wait_for(task, 5)

    asyncio.run(run())
    assert sink.load() == funded.to_dict()


@pytest.mark.parametrize("roleless", [False, True], ids=["same", "naming-no-role"])
def test_a_fund_recorded_after_the_second_run_looked_is_not_written_over(
    tmp_path: Path, monkeypatch, roleless: bool
) -> None:
    """The other run's pending write takes no lock, so it can land between the look and the write: a
    bare record that would not change the file is not written."""
    beside = tmp_path / "local.json"
    _mod, sink = _guarded(beside, H_C)
    _put(beside, _with_role(_bare(H_C), "taker"))
    funded = _with_role(_rec(H_C), "taker")
    real_check = sink.recorded_under_another_name

    def the_first_run_records_its_fund():
        found = real_check()
        thread = threading.Thread(target=_put, args=(beside, funded))  # its own event loop
        thread.start()
        thread.join(timeout=10)
        return found

    monkeypatch.setattr(sink, "recorded_under_another_name", the_first_run_records_its_fund)
    asyncio.run(sink(_bare(H_C) if roleless else _with_role(_bare(H_C), "taker")))
    assert sink.load() == funded.to_dict()


@pytest.mark.parametrize("own", ["no-role", "old-path"])
def test_a_bare_write_that_changes_the_file_is_written(tmp_path: Path, own: str) -> None:
    beside = tmp_path / "local.json"
    _mod, sink = _guarded(beside, H_C)
    if own == "no-role":
        _put(beside, _bare(H_C))
    else:
        _write_legacy(beside, _with_role(_bare(H_C), "taker"))
    asyncio.run(sink(_with_role(_bare(H_C), "taker")))
    assert json.loads(sink.path.read_text())["role"] == "taker"
    assert json.loads(_legacy(beside).read_text())[0] == MOVED_RECORD_MARKER


def test_an_ordinary_rerun_of_a_fund_that_stopped_before_sending_writes_nothing_new(
    tmp_path: Path, monkeypatch
) -> None:
    """Through the real coordinator: the intent it records the second time is the one on disk."""
    from tests import test_btc_fund_interrupted_resume as R

    beside = tmp_path / "local.json"
    writes: list[Path] = []
    real_replace = JsonFileRecordSink._atomic_replace

    def counting(target, payload, *, what):
        writes.append(Path(target))
        return real_replace(target, payload, what=what)

    monkeypatch.setattr(JsonFileRecordSink, "_atomic_replace", staticmethod(counting))

    def stops(_h):
        raise OSError("seen-store is down")

    terms = None
    for run in range(2):
        coord, btc, terms, _ = R._coord(terms=terms)
        _mod, sink = _guarded(beside, terms.hashlock)
        coord._persist = sink
        monkeypatch.setattr(coord.seen_store, "reserve", stops)
        with pytest.raises(ValidationError, match="seen-store unavailable"):
            asyncio.run(coord.taker_funds_btc(terms))
        assert writes == [sink.path] and btc.broadcasts == [], run
    coord, btc, terms, _ = R._coord(terms=terms)
    coord._persist = _guarded(beside, terms.hashlock)[1]
    assert asyncio.run(coord.taker_funds_btc(terms)).state is SwapState.BTC_LOCKED
    assert len(btc.broadcasts) == 1


@pytest.mark.parametrize("readback", ["network", "ok"])
def test_a_second_fund_run_does_not_overwrite_what_the_first_recorded_and_sent(tmp_path: Path, readback: str) -> None:
    """Both runs passed ``prior_fund_record`` and the coordinator's first look. The first records its
    funding and sends, then the second reaches its intent write. One broadcast; the record survives."""
    from tests import test_btc_fund_interrupted_resume as R

    beside = tmp_path / "local.json"
    first, btc_a, terms, _ = R._coord()
    _mod, sink_a = _guarded(beside, terms.hashlock)
    first._persist = sink_a
    btc_a.read = readback
    second, btc_b, _terms, _ = R._coord(terms=terms)
    _mod, sink_b = _guarded(beside, terms.hashlock)
    second.seen_store = first.seen_store
    recorded: list[dict] = []

    class _TheFirstRunGoesFirst:
        path, load_record = sink_b.path, staticmethod(sink_b.load_record)

        async def __call__(self, record):
            if not recorded:
                with contextlib.suppress(NetworkError):
                    await first.taker_funds_btc(terms)
                recorded.append(sink_a.load())
            await sink_b(record)

    second._persist = _TheFirstRunGoesFirst()
    with pytest.raises(ValidationError, match="already shows more than an intent to fund"):
        asyncio.run(second.taker_funds_btc(terms))
    assert len(btc_a.broadcasts) + len(btc_b.broadcasts) == 1
    assert sink_b.load() == recorded[0]
    if readback == "network":
        assert sink_b.load_record().pending_btc_funding_tx is not None
    else:
        assert sink_b.load_record().state is SwapState.BTC_LOCKED


@pytest.mark.parametrize("state", [s for s in SwapState if s is not SwapState.NEGOTIATED], ids=lambda s: s.value)
def test_a_makers_later_write_is_not_refused(tmp_path: Path, state: SwapState) -> None:
    beside = tmp_path / "local.json"
    sink = _guard(beside, H_B)
    _put(beside, _record_at(H_A, SwapState.BTC_LOCKED))
    asyncio.run(sink(_with_role(_record_at(H_B, state), "maker")))
    assert sink.load_record().state is state


def test_a_makers_first_write_needs_no_file_locks(tmp_path: Path, monkeypatch) -> None:
    """``--phase abort`` persists before its refund: a filesystem without ``flock`` must not stop it."""
    import fcntl

    def no_locks(*a):
        raise OSError(errno.ENOLCK, "no locks available")

    monkeypatch.setattr(fcntl, "flock", no_locks)
    sink = _guard(tmp_path / "local.json", H_C)
    asyncio.run(sink(_with_role(_bare(H_C), "maker")))
    assert sink.load_record().terms.hashlock == H_C and not _lock_file(tmp_path).exists()

    beside = tmp_path / "second.json"
    blocked = _guard(beside, H_B)
    _put(beside, _bare(H_A, SwapState.BTC_LOCKED))
    with pytest.raises(ValidationError, match="different swap"):
        asyncio.run(blocked(_with_role(_bare(H_B), "maker")))
    assert not blocked.path.exists()


@pytest.mark.parametrize("script", _SCRIPTS_TWO_HOST)
def test_a_makers_abort_sends_its_refund_where_there_are_no_file_locks(
    tmp_path: Path, monkeypatch, script: str
) -> None:
    import fcntl

    from tests import test_two_host_recovery_phases as R

    mod = R._load(script)
    eth = script == "eth_swap_two_host"
    args, terms, _io = (R._eth_scenario if eth else R._btc_scenario)(mod, tmp_path, role="maker", with_funding=False)
    (R._wire_eth if eth else R._wire_btc)(mod, monkeypatch)
    R._wire_rxd_height(mod, monkeypatch, tip=1_120, locked_at=1_000)

    def no_locks(*a):
        raise OSError(errno.ENOLCK, "no locks available")

    monkeypatch.setattr(fcntl, "flock", no_locks)
    asyncio.run(mod._DISPATCH[("maker", "abort")](R._with_fee(args)))
    written = JsonFileRecordSink(swap_record_path(args.local_out, terms.hashlock)).load_record()
    assert written.asset_refund_txid is not None


def test_a_record_that_cannot_be_read_is_judged_again_under_the_lock(tmp_path: Path, monkeypatch) -> None:
    """The first look fails; by the second the record shows an interrupted fund, which is kept."""
    _mod, sink = _guarded(tmp_path / "local.json", H_C)
    asyncio.run(sink(_with_role(_rec(H_C), "taker")))
    before = sink.path.read_bytes()
    real_load, looks = sink.load, []

    def load():
        looks.append(1)
        if len(looks) == 1:
            raise ValidationError("half written")
        return real_load()

    monkeypatch.setattr(sink, "load", load)
    with pytest.raises(ValidationError, match="already shows more than an intent to fund"):
        asyncio.run(sink(_with_role(_bare(H_C), "taker")))
    assert len(looks) > 1 and _lock_file(tmp_path).exists() and sink.path.read_bytes() == before


def test_a_record_that_stays_unreadable_is_reported_by_the_write(tmp_path: Path) -> None:
    sink = _guard(tmp_path / "local.json", H_C)
    sink.path.write_bytes(b"{torn")
    with pytest.raises(ValidationError, match="not valid JSON"):
        asyncio.run(sink(_with_role(_bare(H_C), "taker")))
    assert sink.path.read_bytes() == b"{torn" and _lock_is_free(tmp_path)


def test_without_hard_links_a_half_written_marker_does_not_let_a_second_write_skip_the_checks(
    tmp_path: Path, monkeypatch
) -> None:
    """B looks while A, inside its first write, has half of the marker both share in place."""
    beside = tmp_path / "local.json"
    a, b = _guard(beside, H_A), _guard(beside, H_B)
    _no_hard_links(monkeypatch)
    real_open, real_fdopen, real_load = os.open, os.fdopen, b.load
    in_place: list[int] = []
    b_looked, a_done = threading.Event(), threading.Event()
    failed_looks: list[BaseException] = []
    refused: list[BaseException] = []

    def b_load():
        try:
            return real_load()
        except ValidationError as exc:
            failed_looks.append(exc)
            b_looked.set()
            assert a_done.wait(10)  # by the time B goes on, A's write is whole
            raise

    def b_writes() -> None:
        try:
            asyncio.run(b(_with_role(_bare(H_B), "taker")))
        except BaseException as exc:
            refused.append(exc)

    thread = threading.Thread(target=b_writes)

    class _HalfThenB:
        def __init__(self, fh):
            self._fh = fh

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._fh.close()
            return False

        def __getattr__(self, name):
            return getattr(self._fh, name)

        def write(self, data):
            self._fh.write(data[: len(data) // 2])
            self._fh.flush()
            thread.start()
            assert b_looked.wait(10)
            return self._fh.write(data[len(data) // 2 :])

    def watch_open(path, flags, *args, **kw):
        fd = real_open(path, flags, *args, **kw)
        if Path(path) == _legacy(beside) and flags & os.O_EXCL:
            in_place.append(fd)
        return fd

    def fdopen(fd, *args, **kw):
        fh = real_fdopen(fd, *args, **kw)
        if fd in in_place:
            in_place.remove(fd)  # the number is reused
            return _HalfThenB(fh)
        return fh

    monkeypatch.setattr(b, "load", b_load)
    monkeypatch.setattr(os, "open", watch_open)
    monkeypatch.setattr(os, "fdopen", fdopen)
    try:
        asyncio.run(a(_with_role(_bare(H_A), "taker")))
    finally:
        a_done.set()
    thread.join(timeout=20)
    assert not thread.is_alive() and failed_looks, "the interleaving never happened"
    assert len(refused) == 1 and "different swap" in str(refused[0]), refused
    assert [p.name for p in tmp_path.glob("local.json.*.swaprec.json")] == [a.path.name]


# ── a lock file that is deleted or replaced ────────────────────────────────────────────────────


@pytest.mark.parametrize("how", ["deleted", "replaced"])
def test_a_holder_whose_lock_file_went_away_does_not_write_beside_the_next_taker(
    tmp_path: Path, monkeypatch, how: str
) -> None:
    a, b = _guard(tmp_path / "local.json", H_A), _guard(tmp_path / "local.json", H_B)
    real_check = a.recorded_under_another_name

    def check_then_lose_the_lock_file():
        found = real_check()
        _lock_file(tmp_path).unlink()
        if how == "replaced":
            _lock_file(tmp_path).touch()
        thread = threading.Thread(target=lambda: asyncio.run(b(_bare(H_B))))
        thread.start()
        thread.join(timeout=20)
        assert not thread.is_alive()
        return found

    monkeypatch.setattr(a, "recorded_under_another_name", check_then_lose_the_lock_file)
    with pytest.raises(NetworkError, match="deleted or replaced while held"):
        asyncio.run(a(_bare(H_A)))
    assert b.path.exists() and not a.path.exists()


@pytest.mark.parametrize("new_file", ["none", "free", "held"])
def test_a_waiter_moves_on_from_a_lock_file_that_went_away(tmp_path: Path, new_file: str) -> None:
    """It was waiting on the old file, which locks nothing once another is at that name."""
    import fcntl

    sink = _guard(tmp_path / "local.json", H_A)

    async def run() -> None:
        with _someone_else_holds_the_lock(tmp_path):
            task = asyncio.create_task(sink(_bare(H_A)))
            await asyncio.sleep(0.2)
            _lock_file(tmp_path).unlink()
            newer = None
            if new_file != "none":
                newer = os.open(_lock_file(tmp_path), os.O_RDWR | os.O_CREAT, 0o600)
            if new_file == "held":
                fcntl.flock(newer, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            if new_file == "held":
                await asyncio.sleep(0.3)
                assert not task.done() and not sink.path.exists(), "it wrote while the lock was held"
                fcntl.flock(newer, fcntl.LOCK_UN)
            await asyncio.wait_for(task, 5)
        finally:
            if newer is not None:
                os.close(newer)

    asyncio.run(run())
    assert sink.load_record().terms.hashlock == H_A
    assert _lock_file(tmp_path).exists(), "it wrote under a lock on a file that is no longer there"


def _open_fds() -> int:
    return len(os.listdir("/proc/self/fd"))


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc")
@pytest.mark.parametrize("how", ["cancelled", "timed-out", "kept-replaced"])
def test_a_wait_for_the_lock_that_ends_badly_leaves_no_file_open(tmp_path: Path, monkeypatch, how: str) -> None:
    mod, sink = _guarded(tmp_path / "local.json", H_A)
    monkeypatch.setattr(mod, "_RECORDS_LOCK_WAIT_S", 30.0 if how == "cancelled" else 0.3)
    real_check = mod._is_the_file_at

    async def run() -> None:
        held = contextlib.nullcontext() if how == "kept-replaced" else _someone_else_holds_the_lock(tmp_path)
        if how == "kept-replaced":
            monkeypatch.setattr(mod, "_is_the_file_at", lambda fd, path: False)
        with held:
            before = _open_fds()
            task = asyncio.create_task(sink(_bare(H_A)))
            if how == "cancelled":
                await asyncio.sleep(0.2)
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            else:
                why = "deleted or replaced" if how == "kept-replaced" else "another process held"
                with pytest.raises(NetworkError, match=why):
                    await asyncio.wait_for(task, 5)
            assert _open_fds() == before

    asyncio.run(run())
    assert not sink.path.exists()
    monkeypatch.setattr(mod, "_is_the_file_at", real_check)
    assert _lock_is_free(tmp_path)
    asyncio.run(sink(_bare(H_A)))
    assert sink.load_record().terms.hashlock == H_A


def test_prior_fund_record_accepts_a_plain_sink(tmp_path: Path) -> None:
    mod, _sink = _guarded(tmp_path / "local.json", H_C)
    assert mod.prior_fund_record(swap_record_sink(tmp_path / "local.json", H_C), terms=_bare(H_C).terms) is None


def test_a_copied_local_out_funds_the_next_swap_and_the_old_name_then_cannot(tmp_path: Path) -> None:
    """The route the refusal message gives: finish nothing, copy to a new name, fund there. Once the old
    name's swap ends, funding the new one again from the old name is refused."""
    _put(tmp_path / "local.json", _with_role(_bare(H_A, SwapState.BTC_LOCKED), "taker"))
    mod, copy = _guarded(tmp_path / "copy.json", H_B)
    assert mod.prior_fund_record(copy, terms=_bare(H_B).terms) is None
    asyncio.run(copy(_with_role(_bare(H_B), "taker")))
    _put(tmp_path / "local.json", _with_role(_bare(H_A, SwapState.COMPLETED), "taker"))
    original = mod.two_host_record_sink(tmp_path / "local.json", H_B)
    with pytest.raises(SystemExit, match="under another --local-out") as raised:
        mod.prior_fund_record(original, terms=_bare(H_B).terms)
    assert f"--local-out {tmp_path / 'copy.json'}," in str(raised.value.code)
    assert (
        f"If {tmp_path / 'copy.json'} was renamed to {tmp_path / 'local.json'}, rename that --local-out file back"
        in str(raised.value.code)
    )


def _taker_fund_run(script: str, tmp_path: Path, monkeypatch):
    """The real ``taker_phase_fund`` of *script*, with the chain read and the fund itself faked."""
    from tests import test_two_host_recovery_phases as R

    mod = R._load(script)
    eth = script == "eth_swap_two_host"
    args, terms, _io = (R._eth_scenario if eth else R._btc_scenario)(mod, tmp_path, role="taker", with_funding=False)
    (R._wire_eth if eth else R._wire_btc)(mod, monkeypatch)
    if eth:  # the scenario's fixed deadline is years out; that margin check is not what is tested here
        monkeypatch.setattr(mod, "assert_t_rxd_fits_the_eth_deadline", lambda **kw: None)
    funded: list[bytes] = []

    async def _verified(self, terms, *, now_unix_s, **kw):
        return ("ab" * 32 + ":0", terms.radiant_amount, 6)

    async def _fund(self, terms, *, now_unix_s=None):
        funded.append(terms.hashlock)
        raise _Funded

    monkeypatch.setattr(mod.SwapCoordinator, "taker_verify_asset_funding", _verified)
    monkeypatch.setattr(mod.SwapCoordinator, "taker_funds_btc", _fund)
    return mod, R._with_fee(args), terms, funded


class _Funded(Exception):
    """The fake fund was reached."""


@pytest.mark.parametrize("kind", _SAME_SWAP_ELSEWHERE)
@pytest.mark.parametrize("script", _SCRIPTS_TWO_HOST)
def test_taker_fund_of_a_swap_recorded_under_another_name_never_funds(
    tmp_path: Path, monkeypatch, script: str, kind: str
) -> None:
    mod, args, terms, funded = _taker_fund_run(script, tmp_path, monkeypatch)
    directory = Path(args.local_out).parent
    record = SwapRecord(state=SwapState.NEGOTIATED, terms=terms)
    found = _record_under_another_name(directory, record, kind)
    with pytest.raises(SystemExit, match="REFUSING taker --phase fund") as raised:
        asyncio.run(mod.taker_phase_fund(args))
    assert str(found) in str(raised.value.code)
    assert funded == [] and not swap_record_path(args.local_out, terms.hashlock).exists()


@pytest.mark.parametrize("script", _SCRIPTS_TWO_HOST)
def test_taker_fund_beside_the_makers_record_of_the_same_swap_funds(tmp_path: Path, monkeypatch, script: str) -> None:
    mod, args, terms, funded = _taker_fund_run(script, tmp_path, monkeypatch)
    _put(
        Path(args.local_out).parent / "other.json",
        _with_role(SwapRecord(state=SwapState.NEGOTIATED, terms=terms), "maker"),
    )
    with pytest.raises(_Funded):
        asyncio.run(mod.taker_phase_fund(args))
    assert funded == [terms.hashlock]


# ── without hard links the abandon note is not copied ──────────────────────────────────────────


def _no_hard_links(monkeypatch) -> None:
    def no_links(src, dst, *a, **k):
        raise OSError(errno.EPERM, "hard links not supported")

    monkeypatch.setattr(os, "link", no_links)


def test_a_failing_note_copy_never_removes_another_writers_note(tmp_path: Path, monkeypatch) -> None:
    """Without hard links, ``write_abort_note`` lands while the old note is being written in place and
    that write then fails: the newer note must survive."""
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, nonce=55))
    Path(str(_legacy(beside)) + ".abort-note").write_bytes(b"old note")
    sink = swap_record_sink(beside, H_A)
    _no_hard_links(monkeypatch)
    real_open, real_fdopen = os.open, os.fdopen
    in_place: list[int] = []
    landed: list[bool] = []

    def watch_open(path, flags, *a, **k):
        fd = real_open(path, flags, *a, **k)
        if Path(path) == sink.abort_note_path and flags & os.O_EXCL:
            in_place.append(fd)
        return fd

    class _OtherWriterThenFull:
        def __init__(self, fh):
            self._fh = fh

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._fh.close()
            return False

        def write(self, data):
            monkeypatch.setattr(os, "fdopen", real_fdopen)
            sink.write_abort_note(b"newer note")
            landed.append(True)
            raise OSError(errno.ENOSPC, "no space left")

    def fdopen(fd, *a, **k):
        fh = real_fdopen(fd, *a, **k)
        return _OtherWriterThenFull(fh) if fd in in_place else fh

    monkeypatch.setattr(os, "open", watch_open)
    monkeypatch.setattr(os, "fdopen", fdopen)
    with contextlib.suppress(NetworkError):
        asyncio.run(sink(_rec(H_A, nonce=56)))
    if landed:
        assert sink.abort_note_path.read_bytes() == b"newer note"
    assert in_place == [], "the note must not be written in place"


def test_without_hard_links_the_move_completes_and_the_note_stays_at_the_old_path(
    tmp_path: Path, monkeypatch, caplog: pytest.LogCaptureFixture
) -> None:
    beside = tmp_path / "run.json"
    original = _write_legacy(beside, _rec(H_A, nonce=55))
    note = Path(str(_legacy(beside)) + ".abort-note")
    note.write_bytes(b"old note")
    sink = swap_record_sink(beside, H_A)
    _no_hard_links(monkeypatch)
    with caplog.at_level("WARNING", logger="pyrxd.gravity.record_sink"):
        asyncio.run(sink(_rec(H_A, nonce=56)))
    assert sink.load_record().pending_push_nonce == 56
    assert _kept(beside).read_bytes() == original
    assert json.loads(_legacy(beside).read_text())[0] == MOVED_RECORD_MARKER
    assert note.read_bytes() == b"old note" and not sink.abort_note_path.exists()
    assert str(note) in caplog.text and "no hard" in caplog.text
    assert not list(tmp_path.glob(".swaprec-*")), "a temporary file was left"


# ── a listing taken before a record was moved ──────────────────────────────────────────────────


def _hide_from_the_listing(monkeypatch, hidden: Path) -> None:
    """The directory as it was listed before *hidden* was created by a move."""
    real = Path.iterdir
    monkeypatch.setattr(Path, "iterdir", lambda self: [p for p in real(self) if p != hidden])


def test_a_record_moved_after_the_listing_is_still_seen_under_another_name(tmp_path: Path, monkeypatch) -> None:
    keyed = _moved_then_lost(tmp_path / "other.json", "taker")
    _mod, sink = _guarded(tmp_path / "local.json", H_C)
    _hide_from_the_listing(monkeypatch, keyed)
    assert f"{keyed} is a record of this swap" in sink.recorded_under_another_name()


def test_another_swaps_record_moved_after_the_listing_still_refuses(tmp_path: Path, monkeypatch) -> None:
    beside = tmp_path / "local.json"
    _write_legacy(beside, _bare(H_A, SwapState.BTC_LOCKED))
    _put(beside, _bare(H_A, SwapState.BTC_LOCKED))
    _hide_from_the_listing(monkeypatch, swap_record_path(beside, H_A))
    with pytest.raises(SystemExit, match="different swap run from this --local-out.*state btc_locked"):
        _guard(beside, H_B)


def test_this_swaps_own_record_appearing_during_the_check_is_not_another_swaps(tmp_path: Path, monkeypatch) -> None:
    beside = tmp_path / "local.json"
    mod, sink = _guarded(beside, H_A)
    _write_legacy(beside, _bare(H_A, SwapState.BTC_LOCKED))
    _put(beside, _bare(H_A, SwapState.BTC_LOCKED))
    monkeypatch.setattr(sink, "load", lambda: None)  # it was not there at the first look
    assert mod._another_swap_unfinished(sink, beside, H_A) is None


# ── what else under another name does or does not stop a fund ──────────────────────────────────


@pytest.mark.parametrize(
    "body",
    [
        b'{"terms": {"hashlock": "' + H_C.hex().encode() + b'"',
        b"{torn " + H_C.hex().upper().encode(),
        b"\xff\xfe " + H_C.hex().encode(),
        json.dumps(["something else", {"hashlock": H_C.hex()}]).encode(),
    ],
    ids=["torn", "torn-upper-case", "not-utf8", "not-a-marker"],
)
def test_a_damaged_old_path_file_naming_the_hashlock_refuses(tmp_path: Path, body: bytes) -> None:
    damaged = _legacy(tmp_path / "other.json")
    damaged.write_bytes(body)
    mod, sink = _guarded(tmp_path / "local.json", H_C)
    with pytest.raises(SystemExit, match="could not be read") as raised:
        mod.prior_fund_record(sink, terms=_bare(H_C).terms)
    assert str(damaged) in str(raised.value.code)
    assert not sink.path.exists()


def test_a_single_operator_record_is_not_offered_as_a_local_out_to_use(tmp_path: Path) -> None:
    _put(tmp_path / "other.json", _with_role(_bare(H_C), "none"))
    message = _guard(tmp_path / "local.json", H_C).recorded_under_another_name()
    assert "written by a single-operator run: recover it with that runner" in message
    assert "do not use its --local-out here" in message and "Run this swap with" not in message


def test_a_home_relative_local_out_funds(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    mod, sink = _guarded(Path("~/local.json"), H_C)
    assert mod.prior_fund_record(sink, terms=_bare(H_C).terms) is None
    asyncio.run(sink(_with_role(_bare(H_C), "taker")))
    assert swap_record_path(tmp_path / "local.json", H_C).exists()


def test_with_hard_links_the_note_is_copied_and_nothing_is_warned(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    beside = tmp_path / "run.json"
    _write_legacy(beside, _rec(H_A, nonce=55))
    Path(str(_legacy(beside)) + ".abort-note").write_bytes(b"old note")
    sink = swap_record_sink(beside, H_A)
    with caplog.at_level("WARNING", logger="pyrxd.gravity.record_sink"):
        asyncio.run(sink(_rec(H_A, nonce=56)))
    assert sink.abort_note_path.read_bytes() == b"old note"
    assert not [r for r in caplog.records if r.levelname == "WARNING"], caplog.text


def test_a_skipped_intent_write_still_needs_a_directory_that_takes_a_new_file(tmp_path: Path, monkeypatch) -> None:
    sink = _guard(tmp_path / "local.json", H_A)
    asyncio.run(sink(_bare(H_A)))
    before = sink.path.read_bytes()
    asyncio.run(sink(_bare(H_A)))  # the honest rerun: the probe leaves nothing behind
    assert not list(tmp_path.glob(".swaprec-*"))

    real_fsync = os.fsync
    synced: list[int] = []

    def disk_full(fd):
        synced.append(os.fstat(fd).st_size)
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(os, "fsync", disk_full)
    with pytest.raises(NetworkError, match="could not persist a copy.*No space left.*record is unchanged"):
        asyncio.run(sink(_bare(H_A)))
    assert synced == [len(before)]  # the whole copy was written before the flush
    assert sink.path.read_bytes() == before
    assert not list(tmp_path.glob(".swaprec-*"))
    monkeypatch.setattr(os, "fsync", real_fsync)

    def read_only(*a, **k):
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(tempfile, "mkstemp", read_only)
    with pytest.raises(NetworkError, match="could not persist"):
        asyncio.run(sink(_bare(H_A)))
    assert sink.path.read_bytes() == before


@pytest.mark.parametrize("kind", ["file", "directory", "dangling-link"])
def test_an_old_path_file_of_another_name_that_cannot_be_opened(tmp_path: Path, monkeypatch, kind: str) -> None:
    """A regular file refuses; a directory or a link to nothing of that name is not a record."""
    other = _legacy(tmp_path / "other.json")
    if kind == "file":
        other.write_text("{}")
        real_read = Path.read_bytes

        def denied(self):
            if self == other:
                raise PermissionError(errno.EACCES, "denied")
            return real_read(self)

        monkeypatch.setattr(Path, "read_bytes", denied)
    elif kind == "directory":
        other.mkdir()
    else:
        other.symlink_to(tmp_path / "nothing")
    refusal = _guard(tmp_path / "local.json", H_A).recorded_under_another_name()
    if kind == "file":
        assert refusal is not None and str(other) in refusal and "could not be opened" in refusal
        assert refusal.endswith(
            "Nothing was sent. Make it readable and retry: that swap may already be funded. Only if you know it "
            "is not a record of this swap, move your --local-out file, its records and its .seen.sqlite files to "
            "a directory of your own."
        )
    else:
        assert refusal is None


def test_without_fcntl_a_fund_intent_refuses_and_writes_nothing(tmp_path: Path, monkeypatch) -> None:
    sink = _guard(tmp_path / "local.json", H_A)
    monkeypatch.setitem(sys.modules, "fcntl", None)
    with pytest.raises(NetworkError, match="file locks are not available"):
        asyncio.run(sink(_bare(H_A)))
    assert list(tmp_path.iterdir()) == []


def test_a_file_named_for_the_hashlock_refuses_whatever_its_contents_name(tmp_path: Path) -> None:
    named = swap_record_path(tmp_path / "other.json", H_A)
    asyncio.run(JsonFileRecordSink(named)(_with_role(_bare(H_B), "taker")))
    refusal = _guard(tmp_path / "local.json", H_A).recorded_under_another_name()
    assert refusal is not None and str(named) in refusal


# ── what the other-name refusal tells the operator to do ───────────────────────────────────────

_REUSED_HINT = "do not fund this hashlock; agree a new swap with a fresh hashlock."
_FINAL_STATES = sorted(TERMINAL_STATES, key=lambda s: s.value)
assert _FINAL_STATES, "no terminal state to check"


def _refusal_of_both(mod, sink, terms) -> list[str]:
    """What the two places that refuse an intent to fund say: before the fund, and at the write."""
    with pytest.raises(SystemExit) as asked:
        mod.prior_fund_record(sink, terms=terms)
    with pytest.raises(ValidationError) as written:
        asyncio.run(sink(_with_role(SwapRecord(state=SwapState.NEGOTIATED, terms=terms), "taker")))
    return [str(asked.value.code), str(written.value)]


def test_a_fund_stopped_after_reserving_h_is_named_when_the_other_name_is_advised(tmp_path: Path, monkeypatch) -> None:
    """A real fund from ``other.json`` stops between the reservation and the recording of a transaction.
    ``local.json`` is told to run from ``other.json``; that run is refused, with the words the advice quotes."""
    from pyrxd.gravity.seen_store import DurableSeenStore
    from tests import test_btc_fund_interrupted_resume as R

    other, local = tmp_path / "other.json", tmp_path / "local.json"

    def _run_from(beside: Path, terms=None):
        coord, btc, terms, _ = R._coord(terms=terms)
        coord.record = _with_role(coord.record, "taker")  # as the two-host runners build it
        coord.seen_store = DurableSeenStore(str(beside) + ".seen.sqlite")
        mod, sink = _guarded(beside, terms.hashlock)
        coord._persist = sink
        return mod, sink, coord, btc, terms

    async def _killed(*args, **kwargs):
        raise OSError("killed here")

    _mod, sink, coord, btc, terms = _run_from(other)
    monkeypatch.setattr(coord.counter_leg, "fund", _killed)
    with pytest.raises(OSError, match="killed here"):
        asyncio.run(coord.taker_funds_btc(terms))
    left = sink.load_record()
    assert left.role.value == "taker"
    assert left.state is SwapState.NEGOTIATED and left.pending_btc_funding_tx is None and btc.broadcasts == []
    assert coord.seen_store.has_seen(terms.hashlock)

    mod, sink, _coord, _btc, _ = _run_from(local, terms)
    quoted = set()
    for message in _refusal_of_both(mod, sink, terms):
        assert f"Run this swap with --local-out {other}" in message and "Nothing was sent" in message
        assert _REUSED_HINT in message and "while no other fund of this swap is running" in message
        assert "cannot be funded" not in message and "names no role" not in message
        quoted.add(message.split('refused as "')[1].split('"')[0])
    (words,) = quoted
    assert words.strip()  # an empty quote would be "in" any refusal

    mod, sink, coord, btc, _ = _run_from(other, terms)  # follow the advice
    assert mod.prior_fund_record(sink, terms=terms) is not None
    with pytest.raises(ValidationError, match="pre-BTC-lock gate refused") as at_the_gate:
        asyncio.run(coord.taker_funds_btc(terms))
    assert words in str(at_the_gate.value)
    # The coordinator's other refusal of a reused H, at the reservation itself.
    _mod, _sink, coord, btc2, _ = _run_from(other, terms)
    monkeypatch.setattr(coord.seen_store, "has_seen", lambda h: False)
    with pytest.raises(ValidationError, match="already reserved") as at_the_reserve:
        asyncio.run(coord.taker_funds_btc(terms))
    assert words in str(at_the_reserve.value)
    assert btc.broadcasts == [] and btc2.broadcasts == []


@pytest.mark.parametrize("pending", ["contract", "btc-funding", "funded"])
def test_a_record_that_shows_a_transaction_is_not_said_to_show_none(tmp_path: Path, pending: str) -> None:
    other = tmp_path / "other.json"
    if pending == "btc-funding":
        (tmp_path / "scratch").mkdir()
        left = _interrupted_btc_fund(tmp_path / "scratch" / "one.json")[1].load_record()
        _put(other, _with_role(left, "taker"))
        terms = left.terms
    else:
        record = _rec(H_C) if pending == "contract" else _record_at(H_C, SwapState.BTC_LOCKED)
        _put(other, _with_role(record, "taker"))
        terms = record.terms
    mod, sink = _guarded(tmp_path / "local.json", terms.hashlock)
    for message in _refusal_of_both(mod, sink, terms):
        assert "Run this swap with --local-out" in message and "names no role" not in message
        assert _REUSED_HINT not in message and "free-option" not in message


@pytest.mark.parametrize("own", [False, True], ids=["no-own-record", "own-bare-record"])
@pytest.mark.parametrize("role", ["taker", None], ids=["taker", "naming-no-role"])
@pytest.mark.parametrize("state", _FINAL_STATES, ids=lambda s: s.value)
@pytest.mark.parametrize("script", _SCRIPTS_TWO_HOST)
def test_a_used_hashlock_under_another_name_is_not_to_be_funded_again(
    tmp_path: Path, monkeypatch, script: str, state: SwapState, role: str | None, own: bool
) -> None:
    mod, args, terms, funded = _taker_fund_run(script, tmp_path, monkeypatch)
    other = Path(args.local_out).parent / "other.json"
    # Hand-built: a runner's record at this state also holds a locator, which the refusal does not read.
    record = SwapRecord(state=SwapState.NEGOTIATED, terms=terms)
    _put(other, _with_role(dataclasses.replace(record, state=state), role))
    if own:
        _put(Path(args.local_out), _with_role(record, "taker"))
    with pytest.raises(SystemExit, match="REFUSING taker --phase fund") as raised:
        asyncio.run(mod.taker_phase_fund(args))
    message = str(raised.value.code)
    theirs = str(swap_record_path(other, terms.hashlock))
    assert "Nothing was sent" in message
    assert (
        "This hashlock was already used: do not fund it again. If the swap's claim or refund is not confirmed, or "
        f"your leg is still locked, finish it with --local-out {other} and --phase claim or --phase abort, and "
        f"keep {theirs}. Otherwise agree a new swap with a fresh hashlock."
    ) in message
    assert (str(swap_record_path(args.local_out, terms.hashlock)) in message) is own
    for bad in ("finished", "Run this swap with", "continue with", "move one of them", "directory of their own"):
        assert bad not in message.replace(str(tmp_path), "D")
    assert funded == []
    # Following it: the other name's record does not stop its own claim phase.
    shared, sink = _guarded(other, terms.hashlock)
    shared.refuse_by_persisted_state(sink, terms=terms, role="taker", phase="claim")


_PAST_THE_INTENT = [s.value for s in SwapState if s not in TERMINAL_STATES and s is not SwapState.NEGOTIATED]
_PAST_THE_INTENT += ["pending-contract", "pending-btc-funding"]
assert len(_PAST_THE_INTENT) > 2, "no unfinished state past NEGOTIATED to check"


def _other_that_shows_more_than_an_intent(tmp_path: Path, kind: str, role: str | None):
    """``other.json``'s record of a swap past a bare intent to fund; returns its terms."""
    other = tmp_path / "other.json"
    if kind == "pending-btc-funding":
        (tmp_path / "scratch").mkdir()
        record = _interrupted_btc_fund(tmp_path / "scratch" / "one.json")[1].load_record()
    elif kind == "pending-contract":
        record = _rec(H_C)
    else:
        record = _record_at(H_C, SwapState(kind))
    _put(other, _with_role(record, role))  # naming no role: what runners before 0.27 wrote
    return record.terms


@pytest.mark.parametrize("own", [False, True], ids=["no-own-record", "own-bare-record"])
@pytest.mark.parametrize("kind", _PAST_THE_INTENT)
def test_a_record_naming_no_role_past_the_intent_says_not_to_fund_again(tmp_path: Path, kind: str, own: bool) -> None:
    other, local = tmp_path / "other.json", tmp_path / "local.json"
    terms = _other_that_shows_more_than_an_intent(tmp_path, kind, None)
    if own:
        _put(local, _with_role(SwapRecord(state=SwapState.NEGOTIATED, terms=terms), "taker"))
    mod, sink = _guarded(local, terms.hashlock)
    theirs = str(swap_record_path(other, terms.hashlock))
    for message in _refusal_of_both(mod, sink, terms):
        assert "Nothing was sent" in message
        assert f"{theirs} names no role, so it may be the maker's or the taker's." in message
        assert "This hashlock may already be funded: do not fund it again." in message
        assert "Find the taker's record of this swap and continue from it" in message
        assert f"if {theirs} is the taker's, run with --local-out {other}." in message
        words = message.replace(str(tmp_path), "D").lower()
        for bad in ("move", "rename", "directory", "new swap", "fresh", "run this swap", "free-option", "already used"):
            assert bad not in words


@pytest.mark.parametrize("own", [False, True], ids=["no-own-record", "own-bare-record"])
@pytest.mark.parametrize("kind", _PAST_THE_INTENT)
def test_a_takers_record_past_the_intent_is_not_to_be_moved_or_called_used(
    tmp_path: Path, kind: str, own: bool
) -> None:
    local = tmp_path / "local.json"
    terms = _other_that_shows_more_than_an_intent(tmp_path, kind, "taker")
    if own:
        _put(local, _with_role(SwapRecord(state=SwapState.NEGOTIATED, terms=terms), "taker"))
    mod, sink = _guarded(local, terms.hashlock)
    for message in _refusal_of_both(mod, sink, terms):
        words = message.replace(str(tmp_path), "D")
        assert ("two records of this swap" if own else "Run this swap with --local-out") in words
        for bad in ("names no role", "already used", "move one of them", "directory of", "free-option", "new swap"):
            assert bad not in words


@pytest.mark.parametrize("own", [False, True], ids=["no-own-record", "own-bare-record"])
def test_a_bare_record_naming_no_role_gets_the_advice_a_takers_does(tmp_path: Path, own: bool) -> None:
    other, local = tmp_path / "other.json", tmp_path / "local.json"
    if own:
        _put(local, _with_role(_bare(H_C), "taker"))
    said = []
    # A bare record naming no role is what a 0.26 ETH taker leaves: its coordinator saves the intent before it
    # reserves the hashlock, and records had no role field. The one here is hand-built.
    for role in ("taker", None):
        swap_record_path(other, H_C).unlink(missing_ok=True)
        _put(other, _with_role(_bare(H_C), role))
        mod, sink = _guarded(local, H_C)
        said.append(_refusal_of_both(mod, sink, _bare(H_C).terms))
    assert said[0] == said[1]
    for message in said[1]:
        assert _REUSED_HINT in message and "names no role" not in message


@pytest.mark.parametrize("script", _SCRIPTS_TWO_HOST)
def test_a_renamed_takers_file_beside_a_funded_record_naming_no_role_is_told_not_to_fund(
    tmp_path: Path, monkeypatch, script: str
) -> None:
    """A one-host dry run begun before 0.27: both roles' records name none. The taker's file is renamed and
    funded from; only the maker's record, which sorts first, is reported."""
    mod, args, terms, funded = _taker_fund_run(script, tmp_path, monkeypatch)
    local = Path(args.local_out)
    record = SwapRecord(state=SwapState.NEGOTIATED, terms=terms)
    # Hand-built: a runner's records at these states also hold a locator, which the refusal does not read.
    for name, state in (("maker.json", SwapState.BOTH_LOCKED), ("taker.json", SwapState.BTC_LOCKED)):
        _write_legacy(local.parent / name, _with_role(dataclasses.replace(record, state=state), None))
    renamed = local.parent / "z.json"
    local.rename(renamed)
    args.local_out = str(renamed)
    with pytest.raises(SystemExit, match="REFUSING taker --phase fund") as raised:
        asyncio.run(mod.taker_phase_fund(args))
    message = str(raised.value.code)
    assert str(_legacy(local.parent / "maker.json")) in message
    assert "do not fund it again" in message and "Nothing was sent" in message
    assert "move" not in message.replace(str(tmp_path), "D").lower()
    assert funded == []


@pytest.mark.parametrize("role", ["taker", None], ids=["taker", "naming-no-role"])
@pytest.mark.parametrize("state", [["a"], {"a": 1}, 7, None], ids=["list", "object", "number", "null"])
def test_a_corrupt_state_under_another_name_still_refuses(tmp_path: Path, state: object, role: str | None) -> None:
    other = tmp_path / "other.json"
    raw = _with_role(_bare(H_C), role).to_dict()
    raw["state"] = state
    swap_record_path(other, H_C).write_text(json.dumps(raw))
    mod, sink = _guarded(tmp_path / "local.json", H_C)
    for message in _refusal_of_both(mod, sink, _bare(H_C).terms):
        assert str(swap_record_path(other, H_C)) in message and "Nothing was sent" in message
        assert _REUSED_HINT not in message


@pytest.mark.parametrize("script", _SCRIPTS_TWO_HOST)
def test_following_the_advice_to_the_other_name_funds_when_h_was_never_reserved(
    tmp_path: Path, monkeypatch, script: str
) -> None:
    mod, args, terms, funded = _taker_fund_run(script, tmp_path, monkeypatch)
    local = Path(args.local_out)
    other = local.parent / "other.json"
    other.write_bytes(local.read_bytes())
    _put(other, _with_role(SwapRecord(state=SwapState.NEGOTIATED, terms=terms), "taker"))
    with pytest.raises(SystemExit, match="Run this swap with --local-out") as raised:
        asyncio.run(mod.taker_phase_fund(args))
    args.local_out = str(raised.value.code).split("Run this swap with --local-out ")[1].split(", the one")[0]
    assert args.local_out == str(other) and funded == []
    with pytest.raises(_Funded):
        asyncio.run(mod.taker_phase_fund(args))
    assert funded == [terms.hashlock]
