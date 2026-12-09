"""N8 (PR text leaks) and N9 (commit trailers): scripts/funnel/pr_text_leaks.py, commit_trailers.py."""

from __future__ import annotations

import pytest

from tests._funnel_support import commit_all, git, init_repo, last_line, load

leaks = load("pr_text_leaks")
trailers = load("commit_trailers")

# Built at runtime so this file holds no literal the repository's own scanner would flag.
LEAK = "/home/" + "someone" + "/notes.md"
SIGN = "Signed-off-by: Mudwood Labs <opensource@mudwoodlabs.com>"


# ---- N8 ------------------------------------------------------------------------------------------


def test_n8_clean_text_passes(monkeypatch, capsys) -> None:
    monkeypatch.setenv("PR_TITLE", "fix: handle empty input")
    monkeypatch.setenv("PR_BODY", "Summary\n\nTested with the unit suite.")
    assert leaks.main([]) == 0
    assert last_line(capsys) == "PR-TEXT-LEAKS: PASS"


@pytest.mark.parametrize("where", ["title", "body"])
def test_n8_refuses_a_leak_and_never_echoes_it(where, monkeypatch, capsys) -> None:
    monkeypatch.setenv("PR_TITLE", f"see {LEAK}" if where == "title" else "fix: x")
    monkeypatch.setenv("PR_BODY", f"see {LEAK}" if where == "body" else "ok")
    assert leaks.main([]) == 1
    out = capsys.readouterr()
    assert out.out.strip().splitlines()[-1].startswith("PR-TEXT-LEAKS: FAIL — ")
    assert "someone" not in out.out + out.err, "the leaked text was echoed"


def test_n8_empty_text_fails(monkeypatch, capsys) -> None:
    monkeypatch.setenv("PR_TITLE", "")
    monkeypatch.setenv("PR_BODY", "  ")
    assert leaks.main([]) == 1
    assert "nothing was scanned" in last_line(capsys)


# ---- N9 ------------------------------------------------------------------------------------------


def _range(tmp_path, messages: list[str]):
    repo = init_repo(tmp_path / "repo")
    base = commit_all(repo, f"base\n\n{SIGN}", {"a.txt": "a"})
    for i, msg in enumerate(messages):
        commit_all(repo, msg, {f"f{i}.txt": str(i)})
    return repo, base, git(repo, "rev-parse", "HEAD")


def test_n9_signed_commits_pass(tmp_path, capsys) -> None:
    repo, base, head = _range(tmp_path, [f"one\n\n{SIGN}", f"two\n\n{SIGN}"])
    assert trailers.main([base, head, "--repo-dir", str(repo)]) == 0
    assert last_line(capsys) == "COMMIT-TRAILERS: PASS"


def test_n9_refuses_unsigned_and_claude_coauthor_naming_short_shas_only(tmp_path, capsys) -> None:
    coauthor = "Co-Authored-By: Claude <noreply@anthropic.com>"
    repo, base, head = _range(
        tmp_path, [f"ok\n\n{SIGN}", "unsigned commit with a secret subject", f"signed\n\n{SIGN}\n{coauthor}"]
    )
    shas = git(repo, "log", "--format=%H", f"{base}..{head}").splitlines()  # newest first
    assert trailers.main([base, head, "--repo-dir", str(repo)]) == 1
    line = last_line(capsys)
    assert line.startswith("COMMIT-TRAILERS: FAIL — ")
    assert shas[1][:10] in line and shas[0][:10] in line and shas[2][:10] not in line
    assert "secret subject" not in line


def test_n9_a_human_coauthor_is_allowed(tmp_path, capsys) -> None:
    repo, base, head = _range(tmp_path, [f"x\n\n{SIGN}\nCo-Authored-By: Pat <pat@example.invalid>"])
    assert trailers.main([base, head, "--repo-dir", str(repo)]) == 0


def test_n9_empty_range_fails(tmp_path, capsys) -> None:
    repo, _base, head = _range(tmp_path, [])
    assert trailers.main([head, head, "--repo-dir", str(repo)]) == 1
    assert "no commits" in last_line(capsys)
