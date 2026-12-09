"""N10 (merged tree equals tested), N11 (scheduled lanes), N12 (protection matches pin).

Each runs against a fake `gh` on PATH, so no network and no token. N10 also runs against a real
throwaway git repo for the tree comparison.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from tests._funnel_support import ROOT, commit_all, git, init_repo, install_fake_gh, last_line, load

mt = load("merged_tree_equals_tested")
sl = load("scheduled_lanes")
pp = load("protection_matches_pin")
common = load("_common")

REQUIRED = common.required_checks(ROOT)


def test_required_checks_are_parsed_from_the_guard_test_not_copied() -> None:
    assert len(REQUIRED) >= 9 and "leak-scan" in REQUIRED and "lint" in REQUIRED


# ---- N10 -----------------------------------------------------------------------------------------


def _squash_repo(tmp_path: Path, *, same_tree: bool = True):
    repo = init_repo(tmp_path / "repo")
    base = commit_all(repo, "base", {"a.txt": "a"})
    head = commit_all(repo, "pr head", {"b.txt": "b"})
    tree = git(repo, "rev-parse", f"{head}^{{tree}}")
    if not same_tree:
        git(repo, "checkout", "-q", head)
        commit_all(repo, "extra", {"c.txt": "c"})
        tree = git(repo, "rev-parse", "HEAD^{tree}")
    merged = git(repo, "commit-tree", tree, "-p", base, "-m", "squash")
    git(repo, "update-ref", "refs/heads/merged", merged)
    return repo, merged, head


def _gh_rules(head: str, *, merged_at: str = "2026-01-01T00:00:00Z", conclusions: dict[str, str] | None = None):
    conclusions = conclusions or {}
    runs = "".join(f"{c}\t{conclusions.get(c, 'success')}\n" for c in REQUIRED)
    return [
        ("/pulls", f"7\t{merged_at}\t{head}\tmain\n" if merged_at is not None else "", 0),
        ("/check-runs", runs, 0),
    ]


def test_n10_honest_squash_merge_with_every_required_check_green(tmp_path, monkeypatch, capsys) -> None:
    repo, merged, head = _squash_repo(tmp_path)
    install_fake_gh(tmp_path, monkeypatch, _gh_rules(head))
    assert mt.main([merged, "--repo", "o/r", "--repo-dir", str(repo)]) == 0
    assert last_line(capsys) == "MERGED-TREE-EQUALS-TESTED: PASS"


def test_n10_refuses_a_merged_tree_that_differs_from_the_tested_head(tmp_path, monkeypatch, capsys) -> None:
    repo, merged, head = _squash_repo(tmp_path, same_tree=False)
    install_fake_gh(tmp_path, monkeypatch, _gh_rules(head))
    assert mt.main([merged, "--repo", "o/r", "--repo-dir", str(repo)]) == 1
    assert "differs from the tree" in last_line(capsys)


@pytest.mark.parametrize("bad", ["failure", "cancelled", ""])
def test_n10_refuses_a_required_check_that_is_not_success(bad, tmp_path, monkeypatch, capsys) -> None:
    repo, merged, head = _squash_repo(tmp_path)
    install_fake_gh(tmp_path, monkeypatch, _gh_rules(head, conclusions={"leak-scan": bad}))
    assert mt.main([merged, "--repo", "o/r", "--repo-dir", str(repo)]) == 1
    line = last_line(capsys)
    assert "leak-scan" in line and "test (3.12)" not in line


def test_n10_refuses_a_required_check_that_never_reported(tmp_path, monkeypatch, capsys) -> None:
    repo, merged, head = _squash_repo(tmp_path)
    rules = _gh_rules(head)
    rules[1] = ("/check-runs", "unrelated\tsuccess\n", 0)
    install_fake_gh(tmp_path, monkeypatch, rules)
    assert mt.main([merged, "--repo", "o/r", "--repo-dir", str(repo)]) == 1


def test_n10_unknown_pr_and_unmerged_pr_fail(tmp_path, monkeypatch, capsys) -> None:
    repo, merged, head = _squash_repo(tmp_path)
    install_fake_gh(tmp_path, monkeypatch, [("/pulls", "", 0)])
    assert mt.main([merged, "--repo", "o/r", "--repo-dir", str(repo)]) == 1
    assert "no merged PR" in last_line(capsys)
    install_fake_gh(tmp_path, monkeypatch, _gh_rules(head, merged_at=""))
    assert mt.main([merged, "--repo", "o/r", "--repo-dir", str(repo)]) == 1


def test_n10_gh_failure_fails(tmp_path, monkeypatch, capsys) -> None:
    repo, merged, _head = _squash_repo(tmp_path)
    install_fake_gh(tmp_path, monkeypatch, [("/pulls", "", 1)])
    assert mt.main([merged, "--repo", "o/r", "--repo-dir", str(repo)]) == 1
    assert last_line(capsys).startswith("MERGED-TREE-EQUALS-TESTED: FAIL — crashed")


# ---- N11 -----------------------------------------------------------------------------------------


def _workflows(tmp_path: Path) -> Path:
    d = tmp_path / "wf"
    d.mkdir(exist_ok=True)
    (d / "weekly.yml").write_text("on:\n  schedule:\n    - cron: '0 0 * * 1'\njobs: {}\n")
    (d / "nightly.yml").write_text("on:\n  push:\n  schedule:\n    - cron: '0 0 * * *'\njobs: {}\n")
    (d / "pr.yml").write_text("on:\n  pull_request:\njobs: {}\n")
    return d


def test_n11_real_workflows_have_scheduled_lanes() -> None:
    lanes = sl.scheduled_workflows(ROOT / ".github" / "workflows")
    assert len(lanes) >= 3 and "pr.yml" not in lanes and "ci.yml" not in lanes


def test_n11_derives_lanes_from_the_schedule_trigger_only(tmp_path) -> None:
    assert sl.scheduled_workflows(_workflows(tmp_path)) == ["nightly.yml", "weekly.yml"]


def _run_n11(tmp_path, monkeypatch, rules, n=3):
    install_fake_gh(tmp_path, monkeypatch, rules)
    return sl.main(["--repo", "o/r", "--workflows", str(_workflows(tmp_path)), "-n", str(n)])


def test_n11_passes_when_a_recent_run_succeeded(tmp_path, monkeypatch, capsys) -> None:
    rules = [("weekly.yml", "failure\nfailure\nsuccess\n", 0), ("nightly.yml", "success\nfailure\nfailure\n", 0)]
    assert _run_n11(tmp_path, monkeypatch, rules) == 0
    assert last_line(capsys) == "SCHEDULED-LANES: PASS"


def test_n11_fails_naming_the_lane_whose_last_three_all_failed(tmp_path, monkeypatch, capsys) -> None:
    rules = [("weekly.yml", "failure\ntimed_out\nfailure\n", 0), ("nightly.yml", "success\nsuccess\nsuccess\n", 0)]
    assert _run_n11(tmp_path, monkeypatch, rules) == 1
    line = last_line(capsys)
    assert "weekly.yml" in line and "nightly.yml" not in line


def test_n11_a_short_history_is_not_judged_but_no_history_at_all_fails(tmp_path, monkeypatch, capsys) -> None:
    rules = [("weekly.yml", "failure\n", 0), ("nightly.yml", "success\nsuccess\nsuccess\n", 0)]
    assert _run_n11(tmp_path, monkeypatch, rules) == 0
    assert _run_n11(tmp_path, monkeypatch, [("weekly.yml", "", 0), ("nightly.yml", "", 0)]) == 1
    assert "no completed scheduled runs" in last_line(capsys)


def test_n11_no_scheduled_workflow_and_gh_errors_fail(tmp_path, monkeypatch, capsys) -> None:
    empty = tmp_path / "none"
    empty.mkdir()
    (empty / "pr.yml").write_text("on:\n  pull_request:\njobs: {}\n")
    install_fake_gh(tmp_path, monkeypatch, [])
    assert sl.main(["--repo", "o/r", "--workflows", str(empty)]) == 1
    assert "no workflow with a schedule" in last_line(capsys)
    assert _run_n11(tmp_path, monkeypatch, [("weekly.yml", "", 1)]) == 1


# ---- N12 -----------------------------------------------------------------------------------------


def _pin_root(tmp_path: Path, script_contexts: list[str]) -> Path:
    root = tmp_path / "root"
    (root / "tests").mkdir(parents=True, exist_ok=True)
    (root / "scripts").mkdir(exist_ok=True)
    shutil.copy(ROOT / common.REQUIRED_CHECKS_FILE, root / common.REQUIRED_CHECKS_FILE)
    body = ",\n".join(f'      {{"context": "{c}", "app_id": 15368}}' for c in script_contexts)
    (root / "scripts" / "post-public-flip.sh").write_text(f"cat <<'EOF'\n{{\"checks\": [\n{body}\n]}}\nEOF\n")
    return root


def test_n12_real_script_and_pin_agree() -> None:
    assert sorted(pp.script_contexts(ROOT)) == sorted(REQUIRED)


def test_n12_passes_when_live_pin_and_script_agree(tmp_path, monkeypatch, capsys) -> None:
    root = _pin_root(tmp_path, list(REQUIRED))
    install_fake_gh(tmp_path, monkeypatch, [("/protection", json.dumps(list(REQUIRED)), 0)])
    assert pp.main(["--repo", "o/r", "--root", str(root)]) == 0
    assert last_line(capsys) == "PROTECTION-MATCHES-PIN: PASS"


@pytest.mark.parametrize("where", ["live_extra", "live_missing", "script_missing"])
def test_n12_refuses_any_disagreement(where, tmp_path, monkeypatch, capsys) -> None:
    live, script = list(REQUIRED), list(REQUIRED)
    if where == "live_extra":
        live.append("brand-new-check")
    elif where == "live_missing":
        live.remove("lint")
    else:
        script.remove("lint")
    install_fake_gh(tmp_path, monkeypatch, [("/protection", json.dumps(live), 0)])
    assert pp.main(["--repo", "o/r", "--root", str(_pin_root(tmp_path, script))]) == 1
    assert last_line(capsys).startswith("PROTECTION-MATCHES-PIN: FAIL — ")


def test_n12_empty_live_list_and_unparsable_script_fail(tmp_path, monkeypatch, capsys) -> None:
    install_fake_gh(tmp_path, monkeypatch, [("/protection", "[]", 0)])
    assert pp.main(["--repo", "o/r", "--root", str(_pin_root(tmp_path, list(REQUIRED)))]) == 1
    install_fake_gh(tmp_path, monkeypatch, [("/protection", json.dumps(list(REQUIRED)), 0)])
    assert pp.main(["--repo", "o/r", "--root", str(_pin_root(tmp_path, []))]) == 1
    assert "no contexts parsed" in last_line(capsys)
