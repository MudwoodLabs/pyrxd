"""Every floor in `src/pyrxd` carries a `# floor-is-deliberate: <reason>` marker, or is pinned.

Enforces CLAUDE.md, "Consensus, chains and units": the safe rounding direction depends on how a
value is used, so justify every floor with a `# floor-is-deliberate: <reason>` comment at the call.

Derived from the source tree with `ast`: every `//` (`ast.FloorDiv` BinOp and AugAssign), every
call to `math.floor`, and every call to `floor` imported from math (aliases followed). A site is
justified when the marker is in a comment on any line of its statement (header lines only for a
compound statement), or in the contiguous comment block directly above that statement.

Unjustified sites are pinned in `tests/floor_sites_allowlist.json`, keyed
`relative/path.py::QualifiedFunctionName` -> count (by function, not line, so edits elsewhere do
not shift it). The test fails when a function has MORE unjustified floors than pinned (a new floor:
add the marker with a reason) and when it has FEWER (lower the pin: the list only shrinks).

What it cannot see: a floor spelled `int(a / b)`, `divmod`, `>>`, or a `.__floordiv__` call;
and whether the stated reason is right. It checks that a reason was written, not that it holds.
"""

from __future__ import annotations

import ast
import io
import json
import tokenize
from collections import Counter
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_SRC = _ROOT / "src" / "pyrxd"
_ALLOWLIST = Path(__file__).resolve().parent / "floor_sites_allowlist.json"
_MARKER = "floor-is-deliberate:"


def _comments(source: str) -> dict[int, str]:
    out: dict[int, str] = {}
    for tok in tokenize.generate_tokens(io.StringIO(source).readline):
        if tok.type == tokenize.COMMENT:
            out[tok.start[0]] = tok.string
    return out


def _stmt_lines(stmt: ast.stmt) -> tuple[int, int]:
    body = getattr(stmt, "body", None)
    if isinstance(body, list) and body:
        return stmt.lineno, max(stmt.lineno, body[0].lineno - 1)
    return stmt.lineno, stmt.end_lineno or stmt.lineno


def unjustified_sites(source: str, relpath: str) -> Counter[str]:
    """Count floor sites with no marker, keyed `relpath::QualifiedName`."""
    tree = ast.parse(source)
    comments = _comments(source)
    lines = source.splitlines()
    math_names = {"math"}
    floor_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            math_names |= {a.asname or a.name for a in node.names if a.name == "math"}
        elif isinstance(node, ast.ImportFrom) and node.module == "math":
            floor_names |= {a.asname or a.name for a in node.names if a.name == "floor"}

    def is_floor(node: ast.AST) -> bool:
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.FloorDiv):
            return True
        if isinstance(node, ast.AugAssign) and isinstance(node.op, ast.FloorDiv):
            return True
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Attribute) and f.attr == "floor":
                return isinstance(f.value, ast.Name) and f.value.id in math_names
            return isinstance(f, ast.Name) and f.id in floor_names
        return False

    def justified(stmt: ast.stmt) -> bool:
        first, last = _stmt_lines(stmt)
        if any(_MARKER in comments.get(n, "") for n in range(first, last + 1)):
            return True
        n = first - 1
        while n >= 1 and lines[n - 1].strip().startswith("#"):
            if _MARKER in comments.get(n, ""):
                return True
            n -= 1
        return False

    found: Counter[str] = Counter()

    def visit(node: ast.AST, scope: list[str], stmt: ast.stmt | None) -> None:
        if isinstance(node, ast.stmt):
            stmt = node
        if is_floor(node) and stmt is not None and not justified(stmt):
            found[f"{relpath}::{'.'.join(scope) or '<module>'}"] += 1
        is_scope = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        inner = [*scope, node.name] if is_scope else scope
        for child in ast.iter_child_nodes(node):
            visit(child, inner, stmt)

    visit(tree, [], None)
    return found


def _live() -> tuple[Counter[str], int]:
    total: Counter[str] = Counter()
    files = sorted(_SRC.rglob("*.py"))
    for path in files:
        total.update(unjustified_sites(path.read_text(encoding="utf-8"), path.relative_to(_ROOT / "src").as_posix()))
    return total, len(files)


def test_every_floor_is_justified_or_pinned():
    live, nfiles = _live()
    pinned = json.loads(_ALLOWLIST.read_text(encoding="utf-8"))
    assert pinned["reason"] and pinned["sites"], "allowlist is empty or has no reason"
    sites: dict[str, int] = pinned["sites"]
    assert nfiles > 50 and sum(live.values()) > 0, "scan found nothing: the walker is broken"
    new = {k: f"{live[k]} floor(s), pinned {sites.get(k, 0)}" for k in live if live[k] > sites.get(k, 0)}
    assert not new, (
        f"unjustified floor(s) in {new}. Add `# floor-is-deliberate: <reason>` on the line or in the "
        "comment block directly above (CLAUDE.md, Consensus, chains and units)."
    )
    fewer = {k: f"pinned {v}, now {live[k]}" for k, v in sites.items() if live[k] < v}
    assert not fewer, f"floors were justified or removed: lower the pin in {_ALLOWLIST.name} for {fewer}."
    print(f"FLOORS_ARE_JUSTIFIED: PASS ({nfiles} files, {sum(live.values())} pinned unjustified)")


def test_marker_forms_are_honoured_and_bare_floors_refused():
    bare = "def f(a, b):\n    return a // b\n"
    assert unjustified_sites(bare, "m.py") == {"m.py::f": 1}
    same = "def f(a, b):\n    return a // b  # floor-is-deliberate: shrinks the cap\n"
    above = "def f(a, b):\n    # floor-is-deliberate: shrinks the cap\n    # more words\n    return a // b\n"
    multi = "def f(a, b):\n    x = (\n        a // b\n    )  # floor-is-deliberate: why\n    return x\n"
    for src in (same, above, multi):
        assert not unjustified_sites(src, "m.py"), src
    detached = "def f(a, b):\n    # floor-is-deliberate: why\n\n    return a // b\n"
    assert unjustified_sites(detached, "m.py") == {"m.py::f": 1}


def test_all_floor_spellings_are_found():
    src = (
        "import math\nimport math as mm\nfrom math import floor as fl\n"
        "class C:\n    def m(self, a):\n        a //= 2\n        return math.floor(a) + mm.floor(a) + fl(a)\n"
        "X = 5 // 2\n"
    )
    assert unjustified_sites(src, "m.py") == {"m.py::C.m": 4, "m.py::<module>": 1}
    assert not unjustified_sites("def f(a):\n    return a / 2 + a % 3\n", "m.py")
