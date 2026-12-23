"""Shared helpers for tests/test_funnel_*.py: load a funnel script by path, build throwaway git repos,
and put a fake `gh` on PATH."""

from __future__ import annotations

import importlib.util
import json
import stat
import subprocess
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parent.parent
FUNNEL_DIR = ROOT / "scripts" / "funnel"

_GIT_ID = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]


def load(name: str) -> ModuleType:
    """Import scripts/funnel/<name>.py as a module (the directory is not a normal import path)."""
    if str(FUNNEL_DIR) not in sys.path:
        sys.path.insert(0, str(FUNNEL_DIR))
    spec = importlib.util.spec_from_file_location(f"funnel_{name}", FUNNEL_DIR / f"{name}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", *_GIT_ID, *args], cwd=repo, capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def init_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-q", "-b", "main", ".")
    return path


def commit_all(repo: Path, message: str, files: dict[str, str]) -> str:
    for rel, text in files.items():
        dest = repo / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
        git(repo, "add", rel)
    git(repo, "commit", "-q", "--allow-empty", "-m", message)
    return git(repo, "rev-parse", "HEAD")


def last_line(capsys) -> str:
    out = capsys.readouterr().out.strip().splitlines()
    assert out, "the script printed nothing"
    return out[-1]


def install_fake_gh(tmp_path: Path, monkeypatch, rules: list[tuple[str, str, int]]) -> None:
    """Put a `gh` first on PATH. *rules* are (needle, stdout, exit code); the first needle found in
    the space-joined arguments answers, and any call no rule matches fails loudly."""
    bindir = tmp_path / "fakebin"
    bindir.mkdir(exist_ok=True)
    (tmp_path / "gh-rules.json").write_text(json.dumps(rules), encoding="utf-8")
    gh = bindir / "gh"
    gh.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        f"rules = json.load(open({str(tmp_path / 'gh-rules.json')!r}))\n"
        "joined = ' '.join(sys.argv[1:])\n"
        "for needle, out, rc in rules:\n"
        "    if needle in joined:\n"
        "        sys.stdout.write(out)\n"
        "        sys.exit(rc)\n"
        "sys.stderr.write('fake gh: no rule for ' + joined)\n"
        "sys.exit(99)\n",
        encoding="utf-8",
    )
    gh.chmod(gh.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bindir}:" + __import__("os").environ["PATH"])
