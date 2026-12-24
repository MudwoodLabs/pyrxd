"""The Node harnesses read stdin as a Buffer and decode it afterwards (issue #1009).

Node 24.21.0 to 24.24.0, and 26.8.0 until the fix in 26.14.0, have a heap overflow
(nodejs/node#66341) in ``readFileSync`` of fd 0 with an encoding, when a pipe delivers
short reads. Reading a Buffer and calling ``.toString("utf8")`` on it avoids the faulty path.

The guard below matches the literal spellings ``0``, ``"/dev/stdin"`` and
``process.stdin.fd`` as the first argument. It does not see stdin behind a variable or an
expression, so keep stdin reads in that literal form. The runtime test can only catch a
regression on a Node release that has the bug; on others it passes regardless.
"""

from __future__ import annotations

import json
import re
import subprocess  # nosec B404 — fixed argv, no shell, repo-local script
import time
from pathlib import Path

import pytest

from tests.web.test_verify_page import _HARNESS, _as_script_result, _payload_with_status, _require_node

_WEB = Path(__file__).resolve().parent

#: ``readFileSync(<stdin>`` with stdin spelled literally (see the module docstring for what this misses).
_STDIN_READ = r"""\breadFileSync\s*\(\s*(?:0|["'`]/dev/stdin["'`]|process\.stdin\.fd)\s*"""
_BUFFER_READ = re.compile(_STDIN_READ + r",?\s*\)")
#: A second argument that is anything but an options object with no ``encoding`` key.
_ENCODED_READ = re.compile(_STDIN_READ + r",(?!\s*(?:\)|\{(?![^}]*\bencoding\b)))")


@pytest.mark.parametrize(
    ("source", "encoded"),
    [
        ('readFileSync(0, "utf8")', True),
        ('fs.readFileSync("/dev/stdin", "utf-8")', True),
        ('readFileSync(process.stdin.fd, { encoding: "utf8" })', True),
        ("readFileSync(\n  0,\n  encoding,\n)", True),
        ("readFileSync(0)", False),
        ("readFileSync(\n  0,\n)", False),
        ('readFileSync(0, { flag: "r" })', False),
        ('readFileSync(payloadPath, "utf8")', False),
    ],
)
def test_the_pattern_tells_an_encoded_stdin_read_from_the_rest(source: str, encoded: bool) -> None:
    assert bool(_ENCODED_READ.search(source)) is encoded


def test_no_harness_reads_stdin_with_an_encoding() -> None:
    harnesses = sorted([*_WEB.glob("*.mjs"), *_WEB.glob("*.js")])
    assert harnesses, f"no *.mjs or *.js harness found in {_WEB}"

    offenders: list[str] = []
    buffer_reads = 0
    for path in harnesses:
        source = path.read_text(encoding="utf-8")
        buffer_reads += len(_BUFFER_READ.findall(source))
        offenders += [
            f"{path.name}:{source.count(chr(10), 0, match.start()) + 1}" for match in _ENCODED_READ.finditer(source)
        ]

    assert not offenders, (
        "these read stdin through readFileSync with an encoding, which overflows the heap on some Node "
        'releases (nodejs/node#66341, issue #1009); use readFileSync(0).toString("utf8"): ' + ", ".join(offenders)
    )
    assert buffer_reads, "no buffer-form stdin read was found, so the pattern above may be matching nothing"


def test_the_verify_harness_survives_short_reads_on_stdin() -> None:
    node = _require_node()
    version = subprocess.run([node, "--version"], capture_output=True, text=True, check=True).stdout.strip()  # nosec B603
    case = {"result": _as_script_result(_payload_with_status("valid"))}
    cases = {f"case{i}": case for i in range(3000)}
    data = json.dumps(cases).encode()
    assert len(data) > 1_000_000

    for attempt in range(6):
        proc = subprocess.Popen(  # nosec B603 — fixed argv, no shell, repo-local script
            [node, str(_HARNESS), "-"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        try:
            # Let Node block on the empty pipe, then feed it a little at a time.
            time.sleep(0.15)
            sent = 0
            try:
                for _ in range(24):
                    sent += proc.stdin.write(data[sent : sent + 4000])
                    time.sleep(0.005)
            except BrokenPipeError:
                pass  # it died mid-read; the exit code below says how
            out, err = proc.communicate(data[sent:], timeout=60)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)

        context = (
            f"node {version}, attempt {attempt + 1}, exit {proc.returncode}: {err.decode(errors='replace')[-600:]}"
        )
        assert proc.returncode == 0, context
        try:
            results = json.loads(out)
        except ValueError:
            raise AssertionError(f"output is not JSON; {context}") from None
        assert set(cases) <= set(results), context
