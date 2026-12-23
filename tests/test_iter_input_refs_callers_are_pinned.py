"""Every caller of `iter_input_refs` outside `glyph/script.py` is pinned and has a stated reason.

Enforces CLAUDE.md, "Consensus, chains and units": only `0xd0` and `0xd8` mean an output holds a
ref; use `pyrxd.glyph.script.script_carries_ref`, never a hand filter over `iter_input_refs`. That
walk yields all five operand-carrying opcodes, and a hand filter over it has been wrong before.

Derived with `ast` from every `.py` under `src/`, `scripts/` and `examples/` (minus
`src/pyrxd/glyph/script.py`, which defines it): each call to `iter_input_refs`, bare or as an
attribute, keyed `relative/path.py::QualifiedFunctionName` -> count. A new caller fails the test:
decide whether it answers "does this output hold a ref"; if so use `script_carries_ref`, if not
pin it here with the reason. A pinned caller that disappears must be removed from the pin.

What it cannot see: a caller that reaches the walk through another helper (`count_input_refs`,
`parse_*`), or one that rebinds the name (`walk = iter_input_refs`). It does not judge the reasons.
"""

from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_DEFINER = "src/pyrxd/glyph/script.py"
_NAME = "iter_input_refs"

# key -> (count, reason). "SUSPECT" would mark a hand filter answering "holds a ref"; none today.
_PINNED: dict[str, tuple[int, str]] = {
    "src/pyrxd/glyph/_inspect_core.py::_ref_summary": (
        1,
        "inspection output: partitions every ref op into carried (PUSH_REF_OPCODES = d0/d8) and named; reports, decides nothing",
    ),
    "src/pyrxd/glyph/_inspect_core.py::_output_ref_type": (
        1,
        "mirrors node getRefTypeOutput: keeps d8 (singleton) and d0 (normal) apart for one wire_ref; the filter is exactly those two bytes",
    ),
    "src/pyrxd/glyph/_inspect_core.py::_minting_inputs": (
        1,
        "keeps only PUSH_REF_OPCODES (d0/d8) operands that match a spent outpoint; correct holds-a-ref filter, could use script_carries_ref per ref",
    ),
    "src/pyrxd/glyph/dmint/chain.py::is_token_bearing_script": (
        1,
        "deliberately ANY ref opcode (d0-d3, d8): coin selection refuses to spend a ref-bearing UTXO as funding, conservative direction",
    ),
    "src/pyrxd/glyph/relationships.py::output_ref_operands": (
        1,
        "keeps INPUT_BACKED_REF_OPCODES (d0, d1, d8): the set consensus checks as spent inputs, a different question from holds-a-ref",
    ),
}


def callers(source: str, relpath: str) -> Counter[str]:
    found: Counter[str] = Counter()

    def visit(node: ast.AST, scope: list[str]) -> None:
        if isinstance(node, ast.Call):
            f = node.func
            if (isinstance(f, ast.Name) and f.id == _NAME) or (isinstance(f, ast.Attribute) and f.attr == _NAME):
                found[f"{relpath}::{'.'.join(scope) or '<module>'}"] += 1
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            scope = [*scope, node.name]
        for child in ast.iter_child_nodes(node):
            visit(child, scope)

    visit(ast.parse(source), [])
    return found


def _live() -> tuple[Counter[str], int]:
    total: Counter[str] = Counter()
    n = 0
    for top in ("src", "scripts", "examples"):
        for path in sorted((_ROOT / top).rglob("*.py")):
            rel = path.relative_to(_ROOT).as_posix()
            if rel == _DEFINER:
                continue
            n += 1
            total.update(callers(path.read_text(encoding="utf-8"), rel))
    return total, n


def test_iter_input_refs_callers_are_pinned():
    live, n = _live()
    assert n > 100 and live, "scan found nothing: the walker is broken"
    pins = {k: v[0] for k, v in _PINNED.items()}
    assert all(v[1] for v in _PINNED.values()), "every pin needs a reason"
    new = {k: c for k, c in live.items() if c > pins.get(k, 0)}
    assert not new, (
        f"new iter_input_refs caller(s) {new}. If it answers 'does this output hold a ref', use "
        "pyrxd.glyph.script.script_carries_ref; otherwise pin it in _PINNED with the reason."
    )
    gone = {k: c for k, c in pins.items() if live[k] < c}
    assert not gone, f"pinned caller(s) gone or reduced: lower or remove {gone} in _PINNED."
    print(f"ITER_INPUT_REFS_CALLERS_PINNED: PASS ({n} files, {sum(live.values())} call sites)")


def test_detects_bare_attribute_and_nested_calls_and_ignores_mentions():
    src = (
        "from x import iter_input_refs\nimport m\n"
        "class C:\n    def a(self, s):\n        return list(iter_input_refs(s))\n"
        "def b(s):\n    def inner():\n        return m.iter_input_refs(s)\n    return inner\n"
        "def c():\n    '''iter_input_refs(s) in a docstring'''\n    return 1\n"
    )
    assert callers(src, "p.py") == {"p.py::C.a": 1, "p.py::b.inner": 1}


def test_honest_script_carries_ref_use_is_not_a_caller():
    assert not callers("from s import script_carries_ref\ndef f(s, r):\n    return script_carries_ref(s, r)\n", "p.py")
