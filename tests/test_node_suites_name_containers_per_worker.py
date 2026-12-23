"""Every docker container and network a test names is different on each xdist worker.

The defect, as one sentence: a test passes docker a container or network name that is the same on
every worker of a ``pytest -n`` run. Two workers then share it, and the second ``docker rm -f``
removes the first worker's live node. This walks every module under tests/, finds each docker
argv (a list or ``_docker(...)`` call that starts with ``"docker"``) and each ``container=``
keyword, resolves the name operand to where it is assigned, and requires it to come from
:func:`tests._xdist_names.per_worker` or to differ per process (an f-string with a call in it,
such as ``os.getpid()``).

A module that binds to a node it did not start (one shared chain, named by the operator) cannot
be isolated this way. It declares ``XDIST_SERIAL_ONLY = "<reason>"``, and tests/conftest.py refuses
``-n`` while its opt-in is set (tests/_node_optins.py). The declaration is checked in both
directions: such a module must name an opt-in and must really have a shared name.

Not seen: docker run through a shell string (``f"docker exec {ct} ..."``). No node-backed suite
does that today; tests/test_watch_sshtr.py builds such strings but never runs them.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests._node_optins import node_optin_names, serial_only_modules
from tests._xdist_names import per_worker

_TESTS = Path(__file__).resolve().parent

#: Split so this module, which runs no docker, is not itself read as a node-backed suite by
#: tests/test_node_suites_refuse_xdist.py (which looks for the mark and a docker argv).
_INTEGRATION_MARK = "pytest.mark." + "integration"
#: Docker words whose next argv element names a container or network.
_ONE_OPERAND = frozenset({"--name", "--network", "exec", "rm", "port", "logs", "stop", "kill", "start", "inspect"})
#: ``docker network connect NET CT`` names two.
_TWO_OPERANDS = frozenset({"connect", "disconnect"})


@dataclass(frozen=True)
class Site:
    module: str
    line: int
    verdict: str  # "per-worker", or why it is shared


def _module_assignments(tree: ast.Module) -> dict[str, ast.expr]:
    out: dict[str, ast.expr] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    out[target.id] = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            out[node.target.id] = node.value
    return out


def _param_default(func: ast.FunctionDef, name: str) -> ast.expr | None:
    args = func.args
    positional = args.posonlyargs + args.args
    for arg, default in zip(positional[len(positional) - len(args.defaults) :], args.defaults, strict=True):
        if arg.arg == name:
            return default
    for arg, kw_default in zip(args.kwonlyargs, args.kw_defaults, strict=True):
        if arg.arg == name:
            return kw_default
    return None


class _Resolver:
    def __init__(self, tree: ast.Module) -> None:
        self.consts = _module_assignments(tree)
        self.parents: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                self.parents[child] = parent

    def _enclosing(self, node: ast.AST, kind: type) -> ast.AST | None:
        cur = self.parents.get(node)
        while cur is not None and not isinstance(cur, kind):
            cur = self.parents.get(cur)
        return cur

    def _passed_as(self, func: ast.FunctionDef, param: str) -> list[ast.expr]:
        """What each call of ``func`` in this module passes for ``param`` (``self.f(...)`` or ``f(...)``)."""
        names = [a.arg for a in func.args.posonlyargs + func.args.args]
        if param not in names:
            return []
        index = names.index(param)
        out: list[ast.expr] = []
        for call in (n for n in self.parents if isinstance(n, ast.Call)):
            callee = call.func
            if isinstance(callee, ast.Attribute) and callee.attr == func.name:
                position = index - 1  # a method called through ``self.``: ``self`` is not in args
            elif isinstance(callee, ast.Name) and callee.id == func.name:
                position = index
            else:
                continue
            out.extend(kw.value for kw in call.keywords if kw.arg == param)
            if 0 <= position < len(call.args):
                out.append(call.args[position])
        return out

    @staticmethod
    def _looped_over(func: ast.FunctionDef, name: str) -> list[ast.expr]:
        """The elements of a literal tuple or list that ``for name in (...)`` in ``func`` walks."""
        return [
            elt
            for loop in ast.walk(func)
            if isinstance(loop, ast.For)
            and isinstance(loop.target, ast.Name)
            and loop.target.id == name
            and isinstance(loop.iter, ast.Tuple | ast.List)
            for elt in loop.iter.elts
        ]

    def verdict(self, expr: ast.expr, depth: int = 0) -> str:
        if depth > 8:
            return "shared: name does not resolve"
        if isinstance(expr, ast.Constant):
            return f"shared: literal {expr.value!r}"
        if isinstance(expr, ast.JoinedStr):
            calls = [v for v in expr.values if isinstance(v, ast.FormattedValue) and isinstance(v.value, ast.Call)]
            return "per-worker" if calls else "shared: f-string with no per-process part"
        if isinstance(expr, ast.Call):
            func = expr.func
            name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
            return "per-worker" if name == "per_worker" else f"shared: from {ast.unparse(expr)}"
        if isinstance(expr, ast.Name):
            func = self._enclosing(expr, ast.FunctionDef)
            if isinstance(func, ast.FunctionDef):
                default = _param_default(func, expr.id)
                if default is not None:
                    return self.verdict(default, depth + 1)
                passed = self._passed_as(func, expr.id) or self._looped_over(func, expr.id)
                if passed:
                    verdicts = [self.verdict(arg, depth + 1) for arg in passed]
                    shared = [v for v in verdicts if v != "per-worker"]
                    return shared[0] if shared else "per-worker"
            if expr.id in self.consts:
                return self.verdict(self.consts[expr.id], depth + 1)
            return f"shared: {expr.id} does not resolve"
        if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name) and expr.value.id == "self":
            cls = self._enclosing(expr, ast.ClassDef)
            values = [
                (node, node.value)
                for node in ast.walk(cls or ast.Module(body=[], type_ignores=[]))
                if isinstance(node, ast.Assign)
                for target in node.targets
                if isinstance(target, ast.Attribute) and target.attr == expr.attr
            ]
            if not values:
                return f"shared: self.{expr.attr} does not resolve"
            verdicts = [self.verdict(value, depth + 1) for _, value in values]
            shared = [v for v in verdicts if v != "per-worker"]
            return shared[0] if shared else "per-worker"
        if isinstance(expr, ast.Attribute):
            # e.g. ``self.node.container``: the name was checked where that object was built.
            return "per-worker"
        return f"shared: {ast.unparse(expr)} does not resolve"


def _docker_argv(node: ast.AST) -> list[ast.expr] | None:
    if isinstance(node, ast.List) and node.elts:
        first = node.elts[0]
        if isinstance(first, ast.Constant) and first.value == "docker":
            return list(node.elts[1:])
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_docker":
        return list(node.args)
    return None


def _operands(argv: list[ast.expr]) -> list[ast.expr]:
    words = [e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else None for e in argv]
    out: list[ast.expr] = []
    for i, word in enumerate(words):
        if word is None or (word == "inspect" and i and words[i - 1] == "image"):
            continue
        if (word == "create" and i and words[i - 1] == "network") or word in _ONE_OPERAND:
            want = 1
        elif word in _TWO_OPERANDS:
            want = 2
        else:
            continue
        j = i + 1
        while want and j < len(argv):
            if words[j] is not None and words[j].startswith("-") and word != "--name" and word != "--network":
                j += 1  # a flag such as ``rm -f`` or ``inspect -f FMT``
                if words[j - 1] == "-f" and word == "inspect":
                    j += 1
                continue
            out.append(argv[j])
            want -= 1
            j += 1
    return out


def docker_name_sites(tests_dir: Path = _TESTS) -> list[Site]:
    sites: list[Site] = []
    for path in sorted(tests_dir.rglob("*.py")):
        if "vendor" in path.relative_to(tests_dir).parts:
            continue
        text = path.read_text(encoding="utf-8")
        if _INTEGRATION_MARK not in text:
            continue  # the unit tests build docker argv and pass container= without running docker
        tree = ast.parse(text)
        resolver = _Resolver(tree)
        rel = path.relative_to(tests_dir.parent).as_posix()
        for node in ast.walk(tree):
            argv = _docker_argv(node)
            if argv is not None:
                for operand in _operands(argv):
                    sites.append(Site(rel, operand.lineno, resolver.verdict(operand)))
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "container":
                        sites.append(Site(rel, kw.value.lineno, resolver.verdict(kw.value)))
    return sites


def test_the_sweep_finds_the_known_sites() -> None:
    """Non-vacuity: the sweep reaches the suites it exists for, through each argv shape."""
    modules = {s.module for s in docker_name_sites()}
    for expected in (
        "tests/test_htlc_regtest_e2e.py",  # list argv through self.container
        "tests/test_claim_executor_echo_mismatch_regtest_e2e.py",  # _docker(...) and a network
        "tests/test_xchain_swap_regtest_e2e.py",  # two containers
        "tests/test_fee_floor_boundary_regtest_e2e.py",  # container= keyword
    ):
        assert expected in modules, sorted(modules)
    assert len(docker_name_sites()) >= 30


def test_every_docker_name_is_per_worker() -> None:
    allowed = serial_only_modules()
    shared = [s for s in docker_name_sites() if s.verdict != "per-worker" and s.module not in allowed]
    assert not shared, "\n".join(f"{s.module}:{s.line}: {s.verdict}" for s in shared)


def test_a_serial_only_module_names_an_opt_in_and_really_shares_a_name() -> None:
    """The exemption is executable: it must be needed, and the refusal must be able to reach it."""
    names = node_optin_names()
    sites = docker_name_sites()
    declared = serial_only_modules()
    assert declared, "nothing declares XDIST_SERIAL_ONLY; drop this test with the declaration"
    for module in declared:
        text = (_TESTS.parent / module).read_text(encoding="utf-8")
        assert any(n in text for n in names), f"{module} names none of {sorted(names)}"
        assert any(s.module == module and s.verdict != "per-worker" for s in sites), (
            f"{module} declares XDIST_SERIAL_ONLY but every docker name in it is per-worker"
        )


@pytest.mark.parametrize(
    ("source", "shared"),
    [
        ('_C = "fixed"\nsubprocess.run(["docker", "rm", "-f", _C])\n', True),
        ('_C = per_worker("fixed")\nsubprocess.run(["docker", "rm", "-f", _C])\n', False),
        ('_C = f"fixed-{os.getpid()}"\nsubprocess.run(["docker", "exec", _C, "true"])\n', False),
        ('subprocess.run(["docker", "run", "-d", "--name", "fixed", "img"])\n', True),
        ('_docker("network", "connect", "net", per_worker("ct"))\n', True),
        ('_N = per_worker("n")\n_docker("network", "connect", _N, per_worker("ct"))\n', False),
        ('subprocess.run(["docker", "image", "inspect", "img"])\n', False),
        (
            'class N:\n    def __init__(self, *, container="fixed"):\n        self.c = container\n'
            '    def stop(self):\n        subprocess.run(["docker", "rm", "-f", self.c])\n',
            True,
        ),
        ('Node(container="fixed")\n', True),
        ('Node(container=per_worker("fixed"))\n', False),
        (
            'def _cli(ct, *args):\n    subprocess.run(["docker", "exec", ct, *args])\n'
            '_cli("fixed", "x")\n_cli(per_worker("ok"), "y")\n',
            True,
        ),
        (
            'def _cli(ct, *args):\n    subprocess.run(["docker", "exec", ct, *args])\n_cli(per_worker("ok"), "y")\n',
            False,
        ),
        (
            'class N:\n    def _cli(self, ct):\n        subprocess.run(["docker", "exec", ct])\n'
            '    def go(self):\n        self._cli("fixed")\n',
            True,
        ),
        (
            'def stop():\n    for ct in (per_worker("a"), "fixed"):\n'
            '        subprocess.run(["docker", "rm", "-f", ct])\n',
            True,
        ),
        ('self_ct = os.environ.get("CT", "fixed")\nsubprocess.run(["docker", "exec", self_ct])\n', True),
    ],
)
def test_the_sweep_tells_shared_from_per_worker(tmp_path: Path, source: str, shared: bool) -> None:
    (tmp_path / "test_x.py").write_text(f"pytestmark = {_INTEGRATION_MARK}\n" + source, encoding="utf-8")
    sites = docker_name_sites(tmp_path)
    assert sites or "image" in source, "the sweep found no docker name in the sample"
    assert any(s.verdict != "per-worker" for s in sites) is shared, sites


def test_per_worker_differs_on_each_worker_and_is_bare_outside_xdist(monkeypatch: pytest.MonkeyPatch) -> None:
    """The sweep trusts ``per_worker``; this is what makes that trust hold."""
    names = set()
    for worker in ("gw0", "gw1", "gw7"):
        monkeypatch.setenv("PYTEST_XDIST_WORKER", worker)
        names.add(per_worker("gravity-regtest-pytest"))
    assert len(names) == 3, names
    assert all(n.startswith("gravity-regtest-pytest-gw") for n in names), names
    monkeypatch.delenv("PYTEST_XDIST_WORKER")
    assert per_worker("gravity-regtest-pytest") == "gravity-regtest-pytest"
