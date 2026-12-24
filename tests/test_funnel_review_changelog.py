"""N5 (review tier) and N7 (changelog or reason): scripts/funnel/review_tier.py, changelog_or_reason.py.

Each refusal has an honest-path twin, and N5 also runs against the real defensive profile so the
profile cannot rot: its Tier 2 table must parse non-empty and every path in it must exist.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests._funnel_support import ROOT, last_line, load

rt = load("review_tier")
cl = load("changelog_or_reason")

PROFILE = """\
# profile

## Tier 2 paths

| Component | Paths |
|---|---|
| Keys | `keys.py`, `hd/`, `agent/` (the signing agent) |
| Watch | `gravity/watch/` (observer, `decide`, reconciler) |
| Wire | `glyph/` builders (`payload.py`, `dmint/`), and `docs/wire.md` |

## Harness
| not | `a.py` |
"""


def _root(tmp_path: Path, *, create: bool = True, profile: str = PROFILE) -> Path:
    (tmp_path / ".claude").mkdir(parents=True)
    (tmp_path / ".claude" / "defensive-profile.md").write_text(profile, encoding="utf-8")
    if create:
        pkg = tmp_path / "src" / "pyrxd"
        for d in ("hd", "agent", "gravity/watch", "glyph/dmint"):
            (pkg / d).mkdir(parents=True)
        for f in ("keys.py", "glyph/payload.py"):
            (pkg / f).write_text("")
        (tmp_path / "docs").mkdir()
        (tmp_path / "docs" / "wire.md").write_text("")
    return tmp_path


def _run_tier(
    root: Path, changed: list[str], body: str, monkeypatch, capsys, tmp_path: Path, author: str | None = None
) -> tuple[int, str]:
    listing = tmp_path / "changed.txt"
    listing.write_text("\n".join(changed) + ("\n" if changed else ""), encoding="utf-8")
    monkeypatch.setenv("PR_BODY", body)
    if author is None:
        monkeypatch.delenv("PR_AUTHOR", raising=False)
    else:
        monkeypatch.setenv("PR_AUTHOR", author)
    rc = rt.main([str(listing), "--root", str(root)])
    return rc, last_line(capsys)


# ---- N5 ------------------------------------------------------------------------------------------


def test_n5_parses_files_dirs_and_parenthesised_files_but_not_identifiers() -> None:
    paths = rt.parse_tier2(PROFILE)
    assert paths == [
        "src/pyrxd/keys.py",
        "src/pyrxd/hd/",
        "src/pyrxd/agent/",
        "src/pyrxd/gravity/watch/",
        "src/pyrxd/glyph/",
        "src/pyrxd/glyph/payload.py",
        "src/pyrxd/glyph/dmint/",
        "docs/wire.md",
    ]  # `decide` (a function in prose) is dropped; the Harness table is out of scope


def test_n5_real_profile_parses_nonempty_and_every_path_exists() -> None:
    paths = rt.parse_tier2((ROOT / rt.PROFILE).read_text(encoding="utf-8"))
    assert len(paths) > 20, paths
    missing = [p for p in paths if not (ROOT / p).exists()]
    assert not missing, f"the defensive profile lists paths that do not exist: {missing}"


def test_n5_real_profile_end_to_end(monkeypatch, capsys, tmp_path) -> None:
    rc, line = _run_tier(
        ROOT, ["src/pyrxd/keys.py"], "Review tier: 2\nMythos: not needed: docstring only", monkeypatch, capsys, tmp_path
    )
    assert (rc, line) == (0, "REVIEW-TIER: PASS")


def test_n5_tier2_honest_path(monkeypatch, capsys, tmp_path) -> None:
    root = _root(tmp_path / "r")
    body = "Summary\nReview tier: 2\nMythos: requested\n"
    rc, line = _run_tier(root, ["src/pyrxd/hd/path.py", "README.md"], body, monkeypatch, capsys, tmp_path)
    assert (rc, line) == (0, "REVIEW-TIER: PASS")


def test_n5_refuses_a_tier2_diff_whose_body_has_no_review_tier_line(monkeypatch, capsys, tmp_path) -> None:
    """The planted defect: the same honest body with its `Review tier:` line removed."""
    root = _root(tmp_path / "r")
    rc, line = _run_tier(root, ["src/pyrxd/keys.py"], "Summary\nMythos: requested\n", monkeypatch, capsys, tmp_path)
    assert rc == 1
    assert line.startswith("REVIEW-TIER: FAIL — ") and "no `Review tier" in line


@pytest.mark.parametrize(
    ("body", "fragment"),
    [
        ("Review tier: 1\nMythos: requested", "declares 1"),
        ("Review tier: 2", "Mythos"),
        ("Review tier: 2\nMythos: <requested | not needed: reason>", "Mythos"),
        ("Review tier: <0|1|2>\nMythos: requested", "no `Review tier"),
    ],
)
def test_n5_other_refusals(body, fragment, monkeypatch, capsys, tmp_path) -> None:
    root = _root(tmp_path / "r")
    rc, line = _run_tier(root, ["src/pyrxd/keys.py"], body, monkeypatch, capsys, tmp_path)
    assert rc == 1 and fragment in line


def test_n5_tier1_and_tier0_need_no_mythos(monkeypatch, capsys, tmp_path) -> None:
    root = _root(tmp_path / "r")
    assert _run_tier(root, ["src/pyrxd/other.py"], "Review tier: 1", monkeypatch, capsys, tmp_path)[0] == 0
    assert _run_tier(root, ["docs/x.md"], "Review tier: 0", monkeypatch, capsys, tmp_path)[0] == 0
    rc, line = _run_tier(root, ["src/pyrxd/other.py"], "Review tier: 0", monkeypatch, capsys, tmp_path)
    assert rc == 1 and "computed tier 1" in line


def test_n5_never_passes_on_empty_or_rotted_input(monkeypatch, capsys, tmp_path) -> None:
    root = _root(tmp_path / "ok")
    rc, line = _run_tier(root, [], "Review tier: 2\nMythos: requested", monkeypatch, capsys, tmp_path)
    assert rc == 1 and "no changed files" in line
    bad = _root(tmp_path / "empty", profile="# profile\n\n## Tier 2 paths\n\nno table\n")
    rc, line = _run_tier(bad, ["src/pyrxd/keys.py"], "Review tier: 2\nMythos: x", monkeypatch, capsys, tmp_path)
    assert rc == 1 and "no Tier 2 paths parsed" in line
    rotted = _root(tmp_path / "rot", create=False)
    rc, line = _run_tier(rotted, ["src/pyrxd/keys.py"], "Review tier: 2\nMythos: x", monkeypatch, capsys, tmp_path)
    assert rc == 1 and "do not exist" in line and "src/pyrxd/keys.py" in line


def test_n5_dependabot_tier0_needs_no_review_tier_line_and_says_why(monkeypatch, capsys, tmp_path) -> None:
    root = _root(tmp_path / "r")
    listing = tmp_path / "changed.txt"
    listing.write_text("pyproject.toml\n.github/workflows/ci.yml\n", encoding="utf-8")
    monkeypatch.setenv("PR_BODY", "Bumps something from 1 to 2.")
    monkeypatch.setenv("PR_AUTHOR", "dependabot[bot]")
    assert rt.main([str(listing), "--root", str(root)]) == 0
    out = capsys.readouterr().out.strip().splitlines()
    assert out[-1] == "REVIEW-TIER: PASS"
    assert out[-2].startswith("exempt: author is dependabot[bot] and computed tier is 0")


@pytest.mark.parametrize(("changed", "tier"), [("src/pyrxd/other.py", 1), ("src/pyrxd/keys.py", 2)])
def test_n5_dependabot_above_tier0_still_needs_the_line(changed, tier, monkeypatch, capsys, tmp_path) -> None:
    root = _root(tmp_path / "r")
    rc, line = _run_tier(root, [changed], "", monkeypatch, capsys, tmp_path, author="dependabot[bot]")
    assert rc == 1 and f"computed tier {tier}" in line and "no `Review tier" in line


@pytest.mark.parametrize(
    "author",
    [None, "", "a-human", "dependabot", "Dependabot[bot]", "dependabot[bot] ", "not-dependabot[bot]"],
)
def test_n5_nobody_else_is_exempt_at_tier0(author, monkeypatch, capsys, tmp_path) -> None:
    root = _root(tmp_path / "r")
    rc, line = _run_tier(root, ["docs/x.md"], "", monkeypatch, capsys, tmp_path, author=author)
    assert rc == 1 and "computed tier 0" in line and "no `Review tier" in line


def test_n5_dependabot_tier0_with_a_line_still_passes(monkeypatch, capsys, tmp_path) -> None:
    root = _root(tmp_path / "r")
    rc, line = _run_tier(root, ["docs/x.md"], "Review tier: 0", monkeypatch, capsys, tmp_path, author="dependabot[bot]")
    assert (rc, line) == (0, "REVIEW-TIER: PASS")


# ---- N7 ------------------------------------------------------------------------------------------


def _run_cl(changed: list[str], body: str, monkeypatch, capsys, tmp_path: Path) -> tuple[int, str]:
    listing = tmp_path / "c.txt"
    listing.write_text("\n".join(changed) + "\n", encoding="utf-8")
    monkeypatch.setenv("PR_BODY", body)
    rc = cl.main([str(listing)])
    return rc, last_line(capsys)


def test_n7_checkpoint_file_exists_in_the_tree() -> None:
    assert cl.CHECKPOINT_FILES and all((ROOT / f).is_file() for f in cl.CHECKPOINT_FILES)


@pytest.mark.parametrize(
    ("changed", "body"),
    [
        (["src/pyrxd/a.py", "CHANGELOG.md"], ""),
        (["docs/a.md"], ""),
        (["src/pyrxd/spv/radiant_checkpoints.py"], ""),
        (["src/pyrxd/a.py"], "Changelog: none — internal refactor"),
        (["src/pyrxd/a.py"], "Changelog: none - internal refactor"),
        (["src/pyrxd/a.py"], "Changelog: none: internal refactor"),
    ],
)
def test_n7_honest_paths(changed, body, monkeypatch, capsys, tmp_path) -> None:
    assert _run_cl(changed, body, monkeypatch, capsys, tmp_path) == (0, "CHANGELOG-OR-REASON: PASS")


@pytest.mark.parametrize(
    "body",
    ["", "Changelog: none", "Changelog: none — ", "Changelog: none — <reason>", "Changelog: updated"],
)
def test_n7_refuses_src_change_without_changelog_or_reason(body, monkeypatch, capsys, tmp_path) -> None:
    rc, line = _run_cl(["src/pyrxd/a.py"], body, monkeypatch, capsys, tmp_path)
    assert rc == 1 and line.startswith("CHANGELOG-OR-REASON: FAIL — ")


def test_n7_checkpoint_exemption_does_not_cover_other_src_files(monkeypatch, capsys, tmp_path) -> None:
    changed = ["src/pyrxd/spv/radiant_checkpoints.py", "src/pyrxd/spv/other.py"]
    assert _run_cl(changed, "", monkeypatch, capsys, tmp_path)[0] == 1


def test_n7_empty_input_fails(monkeypatch, capsys, tmp_path) -> None:
    listing = tmp_path / "c.txt"
    listing.write_text("", encoding="utf-8")
    monkeypatch.setenv("PR_BODY", "Changelog: none — x")
    assert cl.main([str(listing)]) == 1
    assert "no changed files" in last_line(capsys)
