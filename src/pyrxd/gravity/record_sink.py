"""Durable persistence for one in-flight swap record, and the lock that guards resuming it.

Both exist because of the same class of failure: a coordinator that *can* record its progress but
was never wired to anything that writes it, and a resume path that skipped the only mutual
exclusion the funding path had. Neither is useful as an option a caller may forget — see
:meth:`SwapCoordinator.taker_funds_btc`, which now refuses to fund an ETH counter-leg without them.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import logging
import os
import re
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from pyrxd.security.errors import NetworkError, ValidationError

logger = logging.getLogger(__name__)

__all__ = ["FileFundLock", "JsonFileRecordSink", "swap_record_path", "swap_record_sink"]

#: First element of the JSON list a migration leaves at a swap's old record path (``<beside>.swaprec.json``)
#: once its record has moved to ``<beside>.<H>.swaprec.json``. pyrxd 0.30 and earlier load only a JSON
#: object there, so they refuse the file rather than read it as "no record".
MOVED_RECORD_MARKER = "pyrxd swap record moved"

_HEX_32 = re.compile(r"[0-9a-fA-F]{64}")

#: What :func:`_read_json_bytes` returns as the value when there is no file. Not ``None``: a file holding
#: JSON ``null`` parses to that, and it is an unreadable record, not an absent one.
_NO_FILE: Any = object()

#: ``os.link`` errors that mean the filesystem has no hard links (FAT, some network mounts).
_NO_HARD_LINKS = frozenset({errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EXDEV, errno.ENOSYS})


class JsonFileRecordSink:
    """Write a :class:`SwapRecord` to one JSON file, atomically.

    ATOMIC because a torn record is worse than no record: the whole point is that a process which
    dies mid-fund leaves behind a file that says where the value went, and a half-written file says
    nothing while looking like it should. Write to a temporary file in the same directory, fsync it,
    then ``os.replace`` — which is atomic within a filesystem — and fsync the directory so the
    rename itself survives a power loss.

    Mode 600. A swap record carries no secret (``p`` is excluded by construction) but it does carry
    addresses, amounts and counterparties.
    """

    def __init__(
        self, path: str | Path, *, legacy_path: str | Path | None = None, hashlock: bytes | None = None
    ) -> None:
        self._path = Path(path).expanduser()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        if (legacy_path is None) != (hashlock is None):
            raise ValueError("JsonFileRecordSink: legacy_path and hashlock go together (see swap_record_sink)")
        self._legacy_path = Path(legacy_path).expanduser() if legacy_path is not None else None
        self._hashlock_hex = bytes(hashlock).hex() if hashlock is not None else None
        if self._legacy_path is not None:
            self._refuse_a_name_too_long_for_its_siblings()

    def _refuse_a_name_too_long_for_its_siblings(self) -> None:
        """Refuse here, when a runner builds its sink, rather than at a write that comes after value
        moved: the record name carries H, so a long ``--keys-out`` name that fit before may not now."""
        longest = max(len(os.fsencode(p.name)) for p in (self.abort_note_path, self._kept_copy_path(999)))
        try:
            limit = os.pathconf(self._path.parent, "PC_NAME_MAX")
        except (OSError, ValueError):
            limit = 255
        if limit <= 0:  # the filesystem states no limit
            return
        if longest > limit:
            raise ValidationError(
                f"the name of {self._legacy_path} is too long: the swap record's files beside it need names of up to "
                f"{longest} bytes, and this filesystem allows {limit}. Use a --keys-out / --local-out whose file name "
                f"is {longest - limit} bytes shorter; for a swap already begun, rename every file that starts with the "
                "old name the same way."
            )

    def _kept_copy_path(self, n: int) -> Path:
        """The *n*-th name for a kept copy of the old bytes (see :meth:`_move_the_legacy_record_here`)."""
        legacy = self._legacy_path or self._path
        return legacy.with_name(f"{legacy.name}.migrated-{self._hashlock_hex}" + ("" if n == 1 else f"-{n}"))

    @property
    def path(self) -> Path:
        return self._path

    @property
    def legacy_path(self) -> Path | None:
        """Where pyrxd 0.30 and earlier kept this swap's record (``<beside>.swaprec.json``), read
        until the first write moves it here; ``None`` for a sink built on one plain path."""
        return self._legacy_path

    @property
    def found_at(self) -> Path:
        """The file a message should name: :attr:`legacy_path` while this swap's record is only there,
        or when the file there cannot be read (which refuses every read); else :attr:`path`. Never
        raises: it is used while reporting an error."""
        if self._legacy_path is None:
            return self._path
        try:
            only_there = self._read_legacy()[0] == "this" and not self._path.exists()
        except (ValidationError, NetworkError):
            return self._legacy_path
        except OSError:
            return self._path
        return self._legacy_path if only_there else self._path

    def _read_legacy(self) -> tuple[str, dict[str, Any] | None, bytes]:
        """What is at :attr:`legacy_path`, from ONE read (so the bytes a move copies are the bytes it
        judged): ``("absent", None, b"")``; ``("marker", None, bytes)`` for a :data:`MOVED_RECORD_MARKER`
        file; ``("this", record, bytes)`` for this swap's record; ``("other", None, bytes)`` for
        another swap's, parsed only for its hashlock and never written or moved (#504 item 3: one
        ``--keys-out`` may now hold several swaps, each in its own file).

        Fails closed (``ValidationError``) on a file that cannot be read, a record whose hashlock is not
        32 bytes of plain hex (whose it is cannot be told, and it may be the only trace of a contract
        that holds value), and a marker that names THIS swap while :attr:`path` holds no record: the
        marker says this swap had a record, and it is gone (a partial restore or rollback)."""
        if self._legacy_path is None:
            return "absent", None, b""
        raw, raw_bytes = _read_json_bytes(self._legacy_path)
        if raw is _NO_FILE:
            return "absent", None, b""
        if isinstance(raw, list) and raw and raw[0] == MOVED_RECORD_MARKER:
            info = raw[1] if len(raw) > 1 and isinstance(raw[1], dict) else {}
            if str(info.get("hashlock", "")).lower() == self._hashlock_hex and not self._path.exists():
                raise ValidationError(
                    f"{self._legacy_path} says this swap's record ({str(self._hashlock_hex)[:16]}…) moved to "
                    f"{self._path}, and there is no file there. Refusing to read that as 'no record': restore it."
                )
            return "marker", None, raw_bytes
        if not isinstance(raw, dict):
            raise ValidationError(f"the swap record at {self._legacy_path} is a {type(raw).__name__}, not an object")
        terms = raw.get("terms")
        legacy_h = terms.get("hashlock") if isinstance(terms, dict) else None
        if not isinstance(legacy_h, str) or _HEX_32.fullmatch(legacy_h) is None:
            raise ValidationError(
                f"the swap record at {self._legacy_path} names no readable hashlock (32 bytes of hex), so whether it "
                f"is this swap's ({str(self._hashlock_hex)[:16]}…) cannot be told. Inspect it by hand: its contract "
                "may hold real value."
            )
        if legacy_h.lower() == self._hashlock_hex:
            return "this", raw, raw_bytes
        return "other", None, raw_bytes

    def _legacy_record_of_this_swap(self) -> dict[str, Any] | None:
        """This swap's record at :attr:`legacy_path`, or ``None`` (see :meth:`_read_legacy`)."""
        return self._read_legacy()[1]

    def _marker(self, *, kept: Path | None) -> bytes:
        info: dict[str, Any] = {
            "note": "pyrxd keeps one record per swap here: <this name minus .swaprec.json>.<H>.swaprec.json"
        }
        if kept is not None:
            info.update({"hashlock": self._hashlock_hex, "moved_to": self._path.name, "kept_as": kept.name})
        return json.dumps([MOVED_RECORD_MARKER, info], indent=2).encode()

    def _move_the_legacy_record_here(self) -> None:
        """Before the first write: move this swap's record from :attr:`legacy_path` to :attr:`path`,
        or, when nothing is at the old path, leave a marker there.

        The marker is a JSON list. This sink reads it as "records are per swap now"; pyrxd 0.30 and
        earlier, which read only the old path and accept only a JSON object there, refuse it, so an
        older runner refuses instead of reading "no record" and acting as if nothing was funded or
        revealed. A record of ANOTHER swap at the old path is left as it is (0.30 then refuses this
        swap on its hashlock).

        A move is four steps, each leaving a state :meth:`load` reads as the same record:

        1. the legacy bytes are copied to :attr:`path`, created EXCLUSIVELY, so two first writers
           cannot put old bytes over a record the other has already advanced;
        2. its abandon note is copied beside the new path when there is one and none is there. Where the
           filesystem has no hard links it is NOT copied (see :meth:`_atomic_create`): it stays at the old
           path, which is warned about, and the move goes on;
        3. the legacy bytes are copied to ``<legacy>.migrated-<H>`` (``-2``, ``-3`` … when taken, so an
           earlier copy is never replaced);
        4. the old file is re-read, and replaced by the marker only if it still holds those bytes; a
           record written there before the re-read (a pyrxd 0.30 run of the same swap) refuses
           instead. A write between the re-read and the replace is still lost, so running two pyrxd
           versions on one swap at the same moment is unsupported.

        A crash before step 4 leaves the legacy record and an identical new one (read as one). The
        legacy path never goes missing, so a reader that reads it first, then :attr:`path`, never
        finds neither while a move runs."""
        if self._legacy_path is None:
            return
        kind, legacy, legacy_bytes = self._read_legacy()
        if kind == "absent":
            try:
                self._atomic_create(self._legacy_path, self._marker(kept=None), what="the moved-record marker")
                return
            except FileExistsError:
                # Something landed there since the read (another writer's marker, or an older pyrxd's
                # record of this swap, which must be moved and merged, not ignored): judge it once more.
                kind, legacy, legacy_bytes = self._read_legacy()
                if kind == "absent":
                    raise NetworkError(f"{self._legacy_path} appeared and vanished during this write; retry") from None
        if kind != "this" or legacy is None:
            return
        try:
            self._atomic_create(self._path, legacy_bytes, what="the swap record")
        except FileExistsError:
            if _load_record_file(self._path) != legacy:
                if self._read_legacy()[0] == "marker":
                    return  # another first writer finished this move after this one read the old file
                raise ValidationError(self._two_records_disagree()) from None
        legacy_note = self._legacy_path.with_name(self._legacy_path.name + ".abort-note")
        if not self.abort_note_path.exists():
            try:
                note = legacy_note.read_bytes()
            except FileNotFoundError:
                note = None
            except OSError as exc:
                raise NetworkError(f"could not read the abandon note {legacy_note}: {exc}") from exc
            if note is not None:
                with contextlib.suppress(FileExistsError):
                    # No in-place fallback for the note: `write_abort_note` may replace this path at any
                    # moment, and removing a partial copy by path would delete that writer's note.
                    if not self._atomic_create(
                        self.abort_note_path, note, what="the abandon note", in_place_fallback=False
                    ):
                        logger.warning(
                            "swap record: the abandon note was not copied to %s (this filesystem has no hard "
                            "links); it stays at %s",
                            self.abort_note_path,
                            legacy_note,
                        )
        kept = None
        for n in range(1, 1000):
            candidate = self._kept_copy_path(n)
            try:
                self._atomic_create(candidate, legacy_bytes, what="the kept copy of the swap record")
            except FileExistsError:
                continue
            kept = candidate
            break
        if kept is None:
            raise NetworkError(
                f"could not keep a copy of {self._legacy_path}: every {self._kept_copy_path(1).name}-N name is taken"
            )
        _, now = _read_json_bytes(self._legacy_path)
        if now != legacy_bytes:
            if _read_legacy_kind_is_marker(now):
                return  # another first writer finished this move
            raise ValidationError(
                f"{self._legacy_path} changed while this swap's record was moved to {self._path} (an older pyrxd "
                "writing the same swap?). Refusing to replace it; both files are kept. Run one pyrxd on a swap."
            )
        self._atomic_replace(self._legacy_path, self._marker(kept=kept), what="the moved-record marker")
        logger.info("swap record: moved %s to %s (its old bytes kept as %s)", self._legacy_path, self._path, kept)

    def _two_records_disagree(self) -> str:
        return (
            f"swap {str(self._hashlock_hex)[:16]}… has two different records, {self._path} and {self._legacy_path} "
            "(an older pyrxd's). Refusing to pick one: either may be the later. Keep the one that describes "
            "the swap and move the other aside."
        )

    def _refuse_to_clobber_a_different_swap(self, incoming: dict[str, Any]) -> dict[str, Any] | None:
        """Refuse to overwrite a record that belongs to a DIFFERENT swap (#504 item 3).

        `os.replace` below is unconditional, and the record path derives from `--keys-out`, which
        is per-RUN rather than per-swap. So re-running with a `--keys-out` that already has a
        record silently replaced it — and the record it replaced may reference a contract that
        still holds value. It is the only durable trace of where that value went: the pending
        counter-contract address and the funded locator live nowhere else.

        Until now the only thing standing in the way was incidental — the KEYS file's `O_EXCL`.
        The runbook tells operators to delete that file after sweep, which removes the accident
        and leaves the record unprotected.

        Keyed on the HASHLOCK, not on existence, because this sink is called repeatedly through
        one swap as state advances. Refusing any existing file would break every update after the
        first, which is the shape of guard this project treats as a bug in its own right. Same
        hashlock is the normal path and must stay silent; a different one is the clobber.

        A record whose hashlock cannot be read is refused too, by `load()` — which already fails
        closed on a torn or hand-edited file, and says so in its own words. Deliberately not
        `NetworkError`: this is not transient and must not be retried.

        Returns the record on disk (its raw dict), or ``None`` when there is none.
        """
        if not self._path.exists():
            return None
        prior = self.load()  # fails closed on torn / corrupt / non-object, with its own message
        if prior is None:  # pragma: no cover - only a file removed since exists() reads as absent
            return None
        prior_h = (prior.get("terms") or {}).get("hashlock")
        incoming_h = (incoming.get("terms") or {}).get("hashlock")
        if prior_h and incoming_h and str(prior_h).lower() != str(incoming_h).lower():
            raise ValidationError(
                f"the swap record at {self._path} belongs to a DIFFERENT swap "
                f"(hashlock {prior_h[:16]}…, this one is {incoming_h[:16]}…). Refusing to "
                "overwrite it: it is the only durable trace of that swap's pending contract and "
                "funded locator, and the contract it references may still hold value. Settle or "
                "sweep that swap, verify the record is no longer needed, then move it aside — or "
                "use a different --keys-out for this run."
            )
        return prior

    @staticmethod
    def _keep_a_persisted_reveal(prior: dict[str, Any] | None, incoming: dict[str, Any], where: Any = None) -> None:
        """Never move the record from a state at or after the reveal to one before it.

        ``REVEALED_STATES`` (SECRET_REVEALED and every state reachable from it, derived from the
        transition table) say the maker's counter-leg claim was sent, so ``p`` may be public. No FSM
        edge leaves that set, so a coordinator never makes that move on its own. A runner retry does:
        a maker lock-claim retry rebuilds BTC_LOCKED in memory and its first step persists. Written
        through, that erased the only record of the reveal, and a later ``--phase refund`` from the
        rewound state sent the asset refund while the counter leg had been claimed (#850 PR R
        review). So the write keeps every other field it carries and the state on disk. The
        coordinator's in-memory record is untouched; its next forward step writes normally.
        """
        if prior is None:
            return
        from pyrxd.gravity.swap_state import REVEALED_STATES

        revealed = {s.value for s in REVEALED_STATES}
        if prior.get("state") in revealed and incoming.get("state") not in revealed:
            logger.warning(
                "swap record %s: kept the persisted state %s instead of writing %s (a state before the reveal "
                "is never written over one at or after it); the coordinator's in-memory state differs from the file "
                "until its next forward step",
                where,
                prior["state"],
                incoming.get("state"),
            )
            incoming["state"] = prior["state"]

    @staticmethod
    def _keep_a_persisted_claim(prior: dict[str, Any] | None, incoming: dict[str, Any]) -> None:
        """A recorded counter-leg claim (``counter_claim_tx``) says ``p`` may be public; no step clears
        it. A write without one, from a coordinator that read the record before the claim was written,
        keeps the one on disk (and the schema version it needs) rather than dropping it (re-review of
        the Mythos fixes, #850 PR 7b)."""
        if prior is None or not prior.get("counter_claim_tx") or incoming.get("counter_claim_tx"):
            return
        from pyrxd.gravity.swap_state import SWAP_RECORD_SCHEMA_VERSION

        logger.warning(
            "swap record: kept the recorded counter-leg claim %s, which this write did not carry; p may be public",
            prior["counter_claim_tx"],
        )
        incoming["counter_claim_tx"] = prior["counter_claim_tx"]
        incoming["schema_version"] = max(
            int(incoming.get("schema_version") or 0),
            int(prior.get("schema_version") or 0),
            SWAP_RECORD_SCHEMA_VERSION,
        )

    def _keep_the_persisted_role(self, prior: dict[str, Any] | None, incoming: dict[str, Any]) -> None:
        """The role on disk binds every later write (#850 PR 3). A write naming ANOTHER role is
        refused: the record is the other party's, and its role-scoped steps would act for the wrong
        side. A write naming none (a record built outside a coordinator) keeps the persisted one,
        and the schema version that comes with it, rather than dropping it.

        A write naming a role over a record on disk that names none, or that was once read without
        one, says so (``read_without_role``, #850 PR 8): the record may be from pyrxd 0.26.x or earlier,
        and the role this write adds must not hide that."""
        if prior is None:
            return
        a_role_is_written = incoming.get("role") is not None or prior.get("role") is not None
        if a_role_is_written and (prior.get("role") is None or prior.get("read_without_role") is True):
            incoming["read_without_role"] = True
        if prior.get("role") is None:
            return
        role = incoming.get("role")
        if role is None:
            incoming["role"] = prior["role"]
            # A hand-edited prior may name a role without a version; this pyrxd's own is the floor.
            from pyrxd.gravity.swap_state import SWAP_RECORD_SCHEMA_VERSION

            incoming["schema_version"] = max(
                int(incoming.get("schema_version") or 0),
                int(prior.get("schema_version") or 0),
                SWAP_RECORD_SCHEMA_VERSION,
            )
        elif role != prior["role"]:
            raise ValidationError(
                f"the swap record at {self._path} was written by the {prior['role']} side; refusing to "
                f"overwrite it with a {role}-role record. Run this with the role the record names."
            )

    def _refuse_a_write_that_cannot_be_read_back(self, as_dict: dict[str, Any]) -> None:
        """The merges above keep fields from disk beside the incoming ones; a combination no reader
        accepts (an abandon beside a kept revealed state, say) is refused rather than written, so the
        file stays the last record that loads (Mythos review of #850 PR 7b)."""
        from pyrxd.gravity.swap_state import SwapRecord

        try:
            SwapRecord.from_dict(as_dict)
        except ValidationError as exc:
            raise ValidationError(
                f"refusing to write the swap record at {self._path}: merged with the record on disk it would not "
                f"load ({exc}). The record on disk is unchanged."
            ) from exc

    async def __call__(self, record: Any) -> None:
        as_dict = record.to_dict()
        if self._legacy_path is not None:
            incoming_h = (as_dict.get("terms") or {}).get("hashlock")
            if isinstance(incoming_h, str) and incoming_h.lower() != self._hashlock_hex:
                raise ValidationError(
                    f"refusing to write a record for swap {incoming_h[:16]}… to {self._path}, which is the record of "
                    f"swap {str(self._hashlock_hex)[:16]}…"
                )
            self._move_the_legacy_record_here()
        prior = self._refuse_to_clobber_a_different_swap(as_dict)
        self._keep_the_persisted_role(prior, as_dict)
        if getattr(record, "read_without_role", False) and as_dict.get("role") is not None:
            # A record without a role does not write its mark; the role this write takes from disk must
            # not hide it (#850 PR 8).
            as_dict["read_without_role"] = True
        self._keep_a_persisted_reveal(prior, as_dict, self._path)
        self._keep_a_persisted_claim(prior, as_dict)
        from pyrxd.gravity.swap_state import SwapRecord

        if isinstance(record, SwapRecord):  # a duck-typed record names no wire form to hold it to
            self._refuse_a_write_that_cannot_be_read_back(as_dict)
        payload = json.dumps(as_dict, indent=2, sort_keys=True).encode()
        self._atomic_replace(self._path, payload, what="the swap record")

    @property
    def abort_note_path(self) -> Path:
        """Where :meth:`write_abort_note` keeps the operator's abandon note: beside the record, under
        a name a record store's ``*.json`` scan does not pick up (#850 PR 7b, design D18)."""
        return self._path.with_name(self._path.name + ".abort-note")

    def write_abort_note(self, payload: bytes) -> str:
        """Write the operator's abandon note (``payload``, UTF-8 JSON) atomically, mode 600, and
        return its SHA-256 (lower-case hex), which the record carries as ``abort_note_sha256``. Each
        abandon replaces the note; a record names only the one it was ended with."""
        self._atomic_replace(self.abort_note_path, bytes(payload), what="the abandon note")
        return hashlib.sha256(bytes(payload)).hexdigest()

    @staticmethod
    def _atomic_replace(target: Path, payload: bytes, *, what: str) -> None:
        tmp = None
        try:
            # INSIDE the try: creating the temp file is itself a filesystem operation that fails on
            # a read-only or missing directory, and an unwrapped OSError escaping here would reach
            # the coordinator as something it cannot classify — while the whole reason it awaits
            # this call is to distinguish "persisted" from "could not persist" before value moves.
            fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".swaprec-", suffix=".tmp")
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, target)
            dir_fd = os.open(str(target.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except Exception as exc:
            if tmp is not None:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(tmp)
            raise NetworkError(f"could not persist {what} to {target}: {exc}") from exc

    @staticmethod
    def _atomic_create(target: Path, payload: bytes, *, what: str, in_place_fallback: bool = True) -> bool:
        """Write *payload* to *target* only if *target* does not exist (``FileExistsError`` if it
        does), durably and mode 600: a temporary file, fsynced, then hard-linked into place. Where
        the filesystem has no hard links, an ``O_EXCL`` create written in place instead: a write
        that fails before the whole payload is in removes it, but a crash mid-write can leave it torn,
        and a reader during the write sees it empty or partial (and refuses it). With
        ``in_place_fallback=False`` there is no such create: without hard links nothing is written at
        *target* and this returns ``False``; it returns ``True`` when it created *target*. Other errors
        are ``NetworkError``, as :meth:`_atomic_replace` raises."""
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".swaprec-", suffix=".tmp")
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.link(tmp, target)
            except FileExistsError:
                raise
            except OSError as exc:
                if exc.errno not in _NO_HARD_LINKS:
                    raise
                if not in_place_fallback:
                    return False
                xfd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                whole = False
                try:
                    with os.fdopen(xfd, "wb") as fh:
                        fh.write(payload)
                        fh.flush()
                        whole = True
                        os.fsync(fh.fileno())
                except BaseException:
                    # This call created the file. Remove it only while it is still incomplete: once the
                    # whole payload is in it, another writer may have read it and moved on (or replaced
                    # it), and unlinking by path would delete that writer's work. A retry accepts an
                    # identical file.
                    if not whole:
                        with contextlib.suppress(FileNotFoundError):
                            os.unlink(target)
                    raise
            dir_fd = os.open(str(target.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
            return True
        except FileExistsError:
            raise
        except Exception as exc:
            raise NetworkError(f"could not persist {what} to {target}: {exc}") from exc
        finally:
            if tmp is not None:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(tmp)

    def load(self) -> dict | None:
        """Read the raw record dict back, or None if it was never written.

        FAIL CLOSED on anything unreadable. This is called on a crash-restart — precisely when disk
        state is least trustworthy — so a truncated write, a corrupted file or a hand-edited one
        must raise a classified error rather than a bare `JSONDecodeError` or, worse, a partially
        populated dict that a caller mistakes for a valid record.

        A sink from :func:`swap_record_sink` also reads this swap's record at :attr:`legacy_path`
        when :attr:`path` holds none (a record an older pyrxd saved). When both hold one they must
        be the same record, or this refuses: neither is assumed to be the later one.
        """
        legacy = self._legacy_record_of_this_swap()  # first: a migration replaces it only after the copy
        new = _load_record_file(self._path)
        if legacy is None:
            return new
        if new is None:
            return legacy
        if new != legacy:
            # A move may have finished between the two reads (the old file is now its marker); read again.
            if self._legacy_record_of_this_swap() is None:
                return _load_record_file(self._path)
            raise ValidationError(self._two_records_disagree())
        return new

    def load_record(self) -> Any:
        """Read the record back as a :class:`SwapRecord`, or None if it was never written.

        The reason this exists rather than leaving callers to do `SwapRecord.from_dict(sink.load())`
        themselves: the durable handle was WRITTEN for a whole release before anything read it back,
        so the recoverability it promised did not exist. A load path that reconstructs the real type
        — and therefore runs `__post_init__`, including the both-or-neither pending invariant — is
        what makes the write side worth anything.
        """
        from pyrxd.gravity.swap_state import SwapRecord

        raw = self.load()
        if raw is None:
            return None
        try:
            return SwapRecord.from_dict(raw)
        except ValidationError:
            raise
        except Exception as exc:
            raise ValidationError(
                f"the swap record at {self.found_at} could not be decoded into a SwapRecord: {exc}. "
                "Inspect it by hand — the contract it references may hold real value."
            ) from exc


def _load_record_file(path: Path) -> dict | None:
    """The raw record dict in *path*, or None when there is no file; fails closed (see
    :meth:`JsonFileRecordSink.load`)."""
    loaded = _read_json_bytes(path)[0]
    if loaded is _NO_FILE:
        return None
    if not isinstance(loaded, dict):
        raise ValidationError(f"the swap record at {path} is a {type(loaded).__name__}, not an object")
    return loaded


def _read_json_bytes(path: Path) -> tuple[Any, bytes]:
    """The JSON value in *path* and the bytes it was parsed from, from ONE read; ``(_NO_FILE, b"")`` when
    there is no file. Fails closed on anything unreadable."""
    try:
        raw_bytes = path.read_bytes()
    except FileNotFoundError:
        return _NO_FILE, b""
    except OSError as exc:
        raise NetworkError(f"could not read the swap record at {path}: {exc}") from exc
    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError(
            f"the swap record at {path} is not UTF-8 text ({exc}); this sink writes only UTF-8 JSON. "
            "Inspect the file by hand: the contract it referenced may hold real value."
        ) from None
    if not raw.strip():
        raise ValidationError(
            f"the swap record at {path} is EMPTY. A zero-length record is a torn write, "
            "not an absent swap — refusing to treat it as 'nothing was funded'. (On a filesystem without hard "
            "links it may be another process's copy still being written: read it again once before acting.)"
        )
    try:
        loaded = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValidationError(
            f"the swap record at {path} is not valid JSON ({exc}). It may be a torn "
            "write (or, on a filesystem without hard links, another process's copy still being written: read it "
            "again once). Do NOT re-run the swap from scratch: the contract it referenced may hold "
            "real value. Inspect the file by hand before doing anything else."
        ) from exc
    except (RecursionError, ValueError) as exc:  # nesting deeper than the decoder recurses, and the like
        raise ValidationError(
            f"the swap record at {path} could not be decoded ({type(exc).__name__}); this sink never "
            "writes such a file. Inspect it by hand: the contract it referenced may hold real value."
        ) from None
    return loaded, raw_bytes


def _read_legacy_kind_is_marker(raw_bytes: bytes) -> bool:
    try:
        value = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    return isinstance(value, list) and bool(value) and value[0] == MOVED_RECORD_MARKER


def swap_record_path(beside: str | Path, hashlock: bytes) -> Path:
    """Where a runner keeps the record of the swap with hashlock *hashlock*:
    ``<beside>.<H hex>.swaprec.json``, beside the run's recovery file *beside* (its ``--keys-out``
    or ``--local-out``).

    Keyed by H as well as by the run (#504 item 3). The path used to be ``<beside>.swaprec.json``,
    one file per run, so two swaps run from one ``--keys-out`` shared a record, and the second was
    refused (#659) or, before that, overwrote the first. Each swap now has its own file. Records
    that were separate stay separate: this only splits what one file used to hold."""
    return Path(str(Path(beside).expanduser()) + f".{bytes(hashlock).hex()}.swaprec.json")


def swap_record_sink(beside: str | Path, hashlock: bytes) -> JsonFileRecordSink:
    """The :class:`JsonFileRecordSink` for the swap with hashlock *hashlock* run from *beside*, at
    :func:`swap_record_path`. It still reads a record an older pyrxd saved for this swap at
    ``<beside>.swaprec.json``, and its first write moves that record to the new path; a record
    there for another swap is left alone."""
    return JsonFileRecordSink(
        swap_record_path(beside, hashlock),
        legacy_path=str(Path(beside).expanduser()) + ".swaprec.json",
        hashlock=bytes(hashlock),
    )


class FileFundLock:
    """Exclusive, crash-safe mutual exclusion for funding ONE swap.

    ``reserve(H)`` used to provide this incidentally — it is an atomic test-and-set, so two funders
    of the same hashlock could not both proceed. The resume path deliberately skips it (the record
    already holds that reservation), which removed the only lock: two resumers would both read the
    same pre-push balance, both compute the same shortfall, and both send it, leaving twice the
    negotiated amount in a contract whose claim sweeps the whole balance to the counterparty.

    ``flock`` is the right primitive here and a lease is not: the kernel releases it when the
    holding process dies, so a crashed funder cannot deadlock the swap it was funding — which is
    exactly the situation a resume exists to recover from.

    **SCOPE — read before wiring this anywhere.** It is advisory and HOST-LOCAL. Two processes on
    one host, sharing one path, are excluded. Nothing else is: two hosts get two independent lock
    files, an operator who copies the keys directory gets a third, and ``flock`` over NFS is
    unreliable and silently local on many configurations. This class **cannot detect** any of those
    — it will grant the lock and report success.

    So a deployment where funding can be driven from more than one host must NOT pass this and
    pretend it is covered. Pass nothing instead: the coordinator refuses to resume without a lock,
    which is the honest outcome. `scripts/eth_swap_two_host.py` does exactly that.

    **WHAT THE KEY ACTUALLY IS.** The lock file is ``<the path you pass> + ".fundlock"``, and
    nothing more. It is not keyed by the hashlock, and it is not keyed by the funding key either.

    This paragraph used to say the path came from "the caller's key path, so two swaps sharing a
    funding key share a lock — conservative (over-exclusion) rather than unsafe". That was false in
    the direction that matters. Both runners construct it from ``args.keys_out``, which is
    PER-RUN, so two concurrent swaps on ONE funding key with different ``--keys-out`` get two
    different lock files and **exclude nothing**. Measured, not reasoned: same path, the second
    acquisition is refused; different paths, both acquire.

    So the over-exclusion the old wording offered as reassurance does not exist, and the case it
    described as covered is the case that is not. A lock whose documented scope is wider than its
    real scope is worse than no lock: the next person reasons from the sentence.

    The exclusion this DOES give you is exact and worth stating positively: **two processes that
    pass the same path are excluded.** Anything else — a different path, another host, a copied
    directory — is not, and cannot be detected here.

    ``tests/test_fund_lock_scope_is_the_path.py`` pins both halves, and pins the two construction
    sites, so keying this by ``H`` (see #504 item 3) fails that test and forces this paragraph to
    be re-read rather than silently inherited.
    """

    def __init__(self, path: str | Path) -> None:
        self._path = Path(str(path) + ".fundlock").expanduser()
        self._path.parent.mkdir(parents=True, exist_ok=True)

    @contextlib.contextmanager
    def __call__(self) -> Iterator[None]:
        import fcntl

        fd = os.open(str(self._path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise ValidationError(
                    f"another process is already funding this swap (lock {self._path} is held). "
                    "Two funders would each read the same pre-push balance and each send the "
                    "shortfall, leaving twice the negotiated amount in the HTLC — whose claim "
                    "sweeps the whole balance to the counterparty. Wait for the other process."
                ) from exc
            yield
        finally:
            os.close(fd)
