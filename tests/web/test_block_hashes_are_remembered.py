"""The pages hash a block proof's headers a few at a time, and the last verify call hashes none (#808).

* GLUE. For every case of ``test_block_proof_on_the_pages.py`` (real mainnet replies, plus the refused
  and contradicted ones), ``glue.verify_mark_block`` gives the same answer whether or not
  ``glue.remember_block_hashes`` saw the headers first, and when it did, the last call computes zero
  block hashes. The memo is bounded, holds one proof's headers, and only ever holds hashes Python
  computed.
* THE PAGE'S LOOP. ``proveMarkBlock``, from shared.js verbatim, drives the REAL glue in this process
  (``block_hash_chunks_harness.mjs``) on a clock the test controls: every header of every range is
  handed over once and in order, each call gets only its own headers' text, the event loop turns each
  time the page's budget is spent and not before, a reader who moves on ends it, and the answer is the
  one given without the bridge.
* THE PAGES. Each shipped script that calls ``proveMarkBlock`` passes it the bridge.

The counts are of ``pyrxd.hash._sha512_256`` calls, two per block hash; the wrapper still does the
work. How long a call takes in a browser is not measured here.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess  # nosec B404 — fixed argv, no shell, repo-local script
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

import pyrxd.hash as pyrxd_hash
from pyrxd.glyph.mark_block import MAX_HEADERS_FROM_CHECKPOINT, MAX_HEADERS_PER_REQUEST, plan_block_verification
from pyrxd.hash import radiant_block_hash
from pyrxd.spv import radiant_checkpoints
from tests.test_verify_cli_block_verification import PYRXD, REFERENCE, Chain, _server
from tests.web.test_block_proof_on_the_pages import CASES, _call, _setup, page_anchor, page_proof

_REPO_ROOT = Path(__file__).resolve().parents[2]
_STATIC = _REPO_ROOT / "docs" / "inspect_static"
_GLUE_DIR = _STATIC / "inspect"
_HARNESS = _REPO_ROOT / "tests" / "web" / "block_hash_chunks_harness.mjs"
_PER_CALL = 8  # shared.js's HEADERS_PER_HASH_CALL

C = Chain(REFERENCE)


@pytest.fixture
def glue():
    """The page's bridge module, imported fresh: its memo is module state."""
    sys.path.insert(0, str(_GLUE_DIR))
    sys.modules.pop("glue", None)
    try:
        import glue as module

        yield module
    finally:
        sys.path.remove(str(_GLUE_DIR))
        sys.modules.pop("glue", None)


@pytest.fixture
def hashed(monkeypatch) -> list[bytes]:
    """Every payload ``_sha512_256`` was asked for; the real function still answers."""
    real = pyrxd_hash._sha512_256
    calls: list[bytes] = []

    def counting(payload: bytes) -> bytes:
        calls.append(payload)
        return real(payload)

    monkeypatch.setattr(pyrxd_hash, "_sha512_256", counting)
    return calls


def _remember_in_chunks(glue, headers_hex: str) -> int:
    step = _PER_CALL * 160
    return sum(glue.remember_block_hashes(headers_hex[i : i + step]) for i in range(0, len(headers_hex), step))


def _remembering_proof(glue, chain: Chain, client, anchor: dict, hashed: list[bytes]) -> tuple[dict, int]:
    """``page_proof``, handing each header range to the remember bridge as the page does. Returns the
    answer and how many ``_sha512_256`` calls its LAST ``verify_mark_block`` made."""
    fetched: dict = {"replies": {}, "errors": {}}
    for _ in range(12):
        before = len(hashed)
        answer = glue.verify_mark_block(chain.txid, chain.raw.hex(), json.dumps(anchor), json.dumps(fetched))
        need = answer["needs"]
        if need is None:
            return answer, len(hashed) - before
        try:
            reply = _call(client, need["method"], need["params"])
        except Exception as exc:
            fetched["errors"][need["key"]] = str(exc)
            continue
        fetched["replies"][need["key"]] = reply
        if need["method"] == "blockchain.block.headers":
            _remember_in_chunks(glue, reply["hex"])
    raise AssertionError("the proof bridge kept asking")


# ── glue ────────────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("case", list(CASES), ids=list(CASES))
def test_remembering_first_changes_no_answer_and_leaves_nothing_to_hash(
    glue, monkeypatch, hashed: list[bytes], case: str
) -> None:
    chain, client, state = _setup(monkeypatch, case)
    anchor = page_anchor(glue, chain, client)
    before = len(hashed)
    plain, _ = page_proof(glue, chain, client, anchor)
    without = len(hashed) - before
    remembered, last_call = _remembering_proof(glue, chain, client, anchor, hashed)
    assert plain["anchor"]["block_verification"]["state"] == state, "the premise: the case reaches its state"
    assert remembered == plain
    assert last_call == 0, "the last verify call still hashed a header"
    if state == "VERIFIED":
        assert without > 0, "the control: without the bridge, that call does hash"


def test_the_memo_holds_only_what_python_computes(glue) -> None:
    """No bridge takes a hash: after hostile input to both, each entry is its header's own hash."""
    good = C.headers[C.start].hex()
    liar = json.dumps({"hash": "00" * 32})
    assert glue.remember_block_hashes(good + "zz" * 80 + good) == 1, "stops at the header that is not hex"
    # A reply carrying hashes of its own, under every name one might be read from.
    fetched = {
        "replies": {"headers:0:1": {"count": 1, "hex": good, "hashes": ["00" * 32], "hash": "00" * 32}},
        "errors": {},
        "memo": {good: "00" * 32},
    }
    glue.verify_mark_block(C.txid, C.raw.hex(), json.dumps(page_anchor(glue, C, _server(C))), json.dumps(fetched))
    assert glue.remember_block_hashes(liar) == 0
    assert glue.remember_block_hashes(good) == 1, "the premise: verify_mark_block emptied the memo"
    assert dict(glue._BLOCK_HASHES) == {bytes.fromhex(good): C.hash_at(C.start)}


def test_glue_never_writes_the_memo_itself(glue) -> None:
    """The only writers are ``radiant_block_hash`` (under the context) and ``clear``: in glue's source
    the memo is made, emptied, measured and activated, and never assigned into."""
    source = (_GLUE_DIR / "glue.py").read_text(encoding="utf-8")
    code = re.sub(r'"""(?:.|\n)*?"""|#[^\n]*', "", source)
    uses = re.findall(r"[\w(]*_BLOCK_HASHES\b[^\s)]*\)?", code)
    assert set(uses) == {
        "_BLOCK_HASHES",  # its definition
        "_BLOCK_HASHES.clear()",
        "len(_BLOCK_HASHES)",
        "remembered_block_hashes(_BLOCK_HASHES)",
    }


@pytest.mark.parametrize(
    "text",
    [
        None,
        7,
        True,
        b"00" * 80,
        ["00" * 80],
        "",
        "00" * 79,
        "zz" * 80,
        " " * 160,
        "00" * 80 * (MAX_HEADERS_PER_REQUEST + 1),
    ],
    ids=lambda a: repr(a)[:24],
)
def test_input_it_cannot_use_is_zero_and_never_an_exception(glue, text) -> None:
    assert glue.remember_block_hashes(text) == 0
    assert not glue._BLOCK_HASHES
    assert glue.remember_block_hashes("00" * 80) == 1, "the honest path"
    assert glue.remember_block_hashes("11" * 80 * MAX_HEADERS_PER_REQUEST) == 1, "one full reply is not too long"


def test_a_runtime_that_cannot_hash_is_zero(glue, monkeypatch) -> None:
    def cannot(payload: bytes) -> bytes:
        raise ValueError("no SHA-512/256 here")

    monkeypatch.setattr(pyrxd_hash, "_sha512_256", cannot)
    assert glue.remember_block_hashes("00" * 80) == 0


def test_the_memo_covers_the_longest_plan_and_stops_there(glue, monkeypatch, hashed: list[bytes]) -> None:
    monkeypatch.setitem(radiant_checkpoints.CHECKPOINTS, "mainnet", ((100_000, "ab" * 32), (104_032, "cd" * 32)))
    heights = [100_000, 100_001, 104_027, 104_031, 104_032, 104_033, 104_032 + MAX_HEADERS_FROM_CHECKPOINT]
    needed = []
    for height in heights:
        plan = plan_block_verification(
            height=height, min_confirmations=1, target_confirmations=glue._PROOF_TARGET_DEPTH, network="mainnet"
        )
        assert plan.reason is None, plan.reason
        needed.append(len({h for start, count in plan.header_ranges for h in range(start, start + count)}))
    assert max(needed) > MAX_HEADERS_FROM_CHECKPOINT, "the premise: a longest plan is among them"
    assert max(needed) <= glue._block_hash_memo_cap()

    monkeypatch.setattr(glue, "_block_hash_memo_cap", lambda: 5)
    text = "".join(h.hex() for h in C.headers.values())
    assert glue.remember_block_hashes(text) == 5 == len(glue._BLOCK_HASHES)
    assert len(hashed) == 10, "a hash that could not be kept was computed"
    assert glue.remember_block_hashes(text[5 * 160 : 6 * 160]) == 0 and len(hashed) == 10


def test_a_full_memo_still_verifies_and_does_not_grow(glue, monkeypatch, hashed: list[bytes]) -> None:
    chain, client, _ = _setup(monkeypatch, "verified_checkpoint_reference")
    anchor = page_anchor(glue, chain, client)
    plain, _ = page_proof(glue, chain, client, anchor)
    monkeypatch.setattr(glue, "_block_hash_memo_cap", lambda: 3)
    capped, last_call = _remembering_proof(glue, chain, client, anchor, hashed)
    assert capped == plain and plain["anchor"]["block_verification"]["state"] == "VERIFIED"
    assert len(glue._BLOCK_HASHES) == 3 and last_call > 0


def test_a_new_proof_starts_with_an_empty_memo(glue, monkeypatch, hashed: list[bytes]) -> None:
    chain, client, _ = _setup(monkeypatch, "verified_checkpoint_reference")
    anchor = page_anchor(glue, chain, client)
    other = Chain(PYRXD)
    assert glue.remember_block_hashes(other.headers[other.start].hex()) == 1
    _remembering_proof(glue, chain, client, anchor, hashed)
    assert set(glue._BLOCK_HASHES) == {h for at, h in chain.headers.items() if at >= chain.height}


# ── the page's loop ─────────────────────────────────────────────────────────────────────────


def _long_chain(above: int) -> dict[int, bytes]:
    """The reference mark's real block, then *above* headers each linked to the one below. Below a
    checkpoint the verifier checks the links and the checkpoint's hash, not each header's own work,
    so these need none."""
    headers = {C.height: C.headers[C.height]}
    for h in range(C.height + 1, C.height + above + 1):
        below = bytes.fromhex(radiant_block_hash(headers[h - 1]))[::-1]
        headers[h] = (1).to_bytes(4, "little") + below + h.to_bytes(32, "little") + bytes(12)
    return headers


def _drive(glue, tmp_path: Path, spec: dict) -> dict:
    """Run the harness on *spec*, answering its bridge calls from *glue* in this process."""
    node = shutil.which("node")
    if node is None:
        pytest.fail("node is required to drive the pages' block proof")
    case, errors = tmp_path / "case.json", tmp_path / "stderr.txt"
    case.write_text(json.dumps(spec), encoding="utf-8")
    done = None
    with errors.open("w") as err:
        proc = subprocess.Popen(  # nosec B603 — fixed argv, no shell, repo-local script
            [node, str(_HARNESS), str(case)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=err,
            text=True,
            cwd=str(_REPO_ROOT),
        )
        assert proc.stdin is not None and proc.stdout is not None
        watchdog = threading.Timer(120, proc.kill)
        watchdog.start()
        try:
            for line in proc.stdout:
                message = json.loads(line)
                if "done" in message:
                    done = message["done"]
                    continue
                call = message["call"]
                proc.stdin.write(json.dumps(getattr(glue, call["fn"])(*call["args"])) + "\n")
                proc.stdin.flush()
            code = proc.wait(timeout=30)
        finally:
            watchdog.cancel()
            proc.stdin.close()
            proc.stdout.close()
    assert code == 0 and done is not None, f"the harness failed (exit {code}):\n{errors.read_text()[-3000:]}"
    return done


_ABOVE = 149  # 150 headers: 18 calls of 8, and one of 6
_CALLS = 19


@pytest.fixture
def long_walk(glue, monkeypatch) -> dict:
    """A 150-header proof of the reference mark's real block, as the harness's case."""
    headers = _long_chain(_ABOVE)
    top = max(headers)
    monkeypatch.setitem(radiant_checkpoints.CHECKPOINTS, "mainnet", ((top, radiant_block_hash(headers[top])),))
    return {
        "txid": C.txid,
        "raw_hex": C.raw.hex(),
        "anchor": page_anchor(glue, C, _server(C)),
        "proof": {
            "merkle": C.merkle,
            "coinbase": C.coinbase,
            "headers": {str(h): b.hex() for h, b in headers.items()},
        },
        "remember": True,
        "ms_per_call": 10,
        "clock": "performance",
    }


def _remembered(out: dict) -> list[list[Any]]:
    return [e for e in out["events"] if e[0] == "remember"]


def test_the_page_hands_over_every_header_in_order_and_the_last_call_hashes_none(
    glue, long_walk, tmp_path, hashed: list[bytes], monkeypatch
) -> None:
    per_call: list[tuple[str, int]] = []
    for fn in ("verify_mark_block", "remember_block_hashes"):

        def counted(*args, _real=getattr(glue, fn), _fn=fn):
            before = len(hashed)
            answer = _real(*args)
            per_call.append((_fn, len(hashed) - before))
            return answer

        monkeypatch.setattr(glue, fn, counted)
    out = _drive(glue, tmp_path, long_walk)
    bv = out["answer"]["anchor"]["block_verification"]
    assert bv["state"] == "VERIFIED" and bv["linked_headers"] == _ABOVE + 1, bv
    sent = _remembered(out)
    whole = "".join(long_walk["proof"]["headers"].values())
    step = _PER_CALL * 160
    # Its own headers' text and nothing else: a longer string is converted into Python on every call.
    assert sent == [["remember", whole[i : i + step]] for i in range(0, len(whole), step)]
    assert len(sent) == _CALLS
    # Two hash calls per header, all of them in the remember calls.
    assert [n for fn, n in per_call if fn == "remember_block_hashes"] == [16] * 18 + [12]
    assert per_call[-1] == ("verify_mark_block", 0)


@pytest.mark.parametrize("clock", ["performance", "date"])
@pytest.mark.parametrize(
    ("ms_per_call", "stretches"),
    [
        (10, [3] * 6 + [1]),  # 10, 20, 30: spent at the third call
        (25, [1] * _CALLS),  # a call that takes the whole budget
        (140, [1] * _CALLS),  # a slow device: one call is already over it
        (12, [3] * 6 + [1]),  # 24 is not yet spent
        (1, [_CALLS]),  # a fast one: 19 ms in all, and no timer waited for
    ],
)
def test_the_browser_runs_each_time_the_budget_is_spent_and_not_before(
    glue, long_walk, tmp_path, ms_per_call: int, stretches: list[int], clock: str
) -> None:
    """How many remember calls run between two macrotask turns. The browser's own time is long on this
    clock, so a budget that counted it would give more turns than these."""
    out = _drive(glue, tmp_path, {**long_walk, "ms_per_call": ms_per_call, "clock": clock})
    kinds = [e if isinstance(e, str) else e[0] for e in out["events"]]
    first = kinds.index("remember")
    assert kinds[-1] == "verify" and kinds.count("remember") == _CALLS, kinds
    runs = [part.count("r") for part in "".join(k[0] for k in kinds[first:-1]).split("t") if part]
    assert set(kinds[first:-1]) <= {"remember", "turn"}, kinds
    assert runs == stretches
    # The last stretch too: a turn before the verify call when the budget is spent, none when not.
    assert (kinds[-2] == "turn") == (stretches[-1] * ms_per_call >= 25)


def test_a_reader_who_moves_on_stops_the_hashing(glue, long_walk, tmp_path) -> None:
    """At the first turn the browser gets, which at 10 ms a call is after the third."""
    out = _drive(glue, tmp_path, {**long_walk, "supersede_after": 1})
    assert out["answer"] is None
    assert len(_remembered(out)) == 3, "headers were hashed for a lookup nobody is waiting for"
    assert out["events"][-1] == "turn", "Python was called again after the reader moved on"


def test_the_answer_is_the_one_given_without_the_bridge(glue, long_walk, tmp_path) -> None:
    with_it = _drive(glue, tmp_path, long_walk)
    without = _drive(glue, tmp_path, {**long_walk, "remember": False})
    raising = _drive(glue, tmp_path, {**long_walk, "remember_throws": True})
    assert _remembered(with_it) and not _remembered(without)
    assert len(_remembered(raising)) == 1, "a bridge that raises is not called again for that range"
    assert with_it["answer"] == without["answer"] == raising["answer"]
    assert with_it["answer"]["anchor"]["block_verification"]["state"] == "VERIFIED"


def test_a_header_reply_python_refuses_is_refused_the_same_way(glue, long_walk, tmp_path) -> None:
    """Handing a reply over before it is judged must not change the judgement."""
    text = "".join(long_walk["proof"]["headers"].values())
    for hexes in ("zz" * 80, text[:-160] + "zz" * 80, text[:-7], "", 5):
        long_walk["proof"]["headers_reply"] = {"count": _ABOVE + 1, "hex": hexes}
        with_it = _drive(glue, tmp_path, long_walk)["answer"]
        without = _drive(glue, tmp_path, {**long_walk, "remember": False})["answer"]
        assert with_it == without
        assert with_it["anchor"]["block_verification"]["state"] == "NOT VERIFIED"


# ── the pages ───────────────────────────────────────────────────────────────────────────────


def test_every_page_that_proves_a_block_hands_over_the_bridge() -> None:
    """The parameter is optional, so a page that leaves it out works and freezes. Derived from the
    shipped scripts: each ``proveMarkBlock`` call's last argument is the remember bridge."""
    calls = {}
    for path in sorted(_STATIC.glob("*/[a-z]*.js")):
        source = re.sub(r"(?m)^\s*//.*$", "", path.read_text(encoding="utf-8"))
        for match in re.finditer(r"await proveMarkBlock\((.*?)\);", source, re.S):
            calls[path.name] = " ".join(match.group(1).split()).rstrip(",").split(", ")[-1]
    assert calls == {
        "inspect.js": "pyRememberBlockHashes",
        "verify.js": "bridges && bridges.rememberBlockHashes",
    }
    inspect_js = (_GLUE_DIR / "inspect.js").read_text(encoding="utf-8")
    assert "pyRememberBlockHashes = runtime.bridges.rememberBlockHashes;" in inspect_js
