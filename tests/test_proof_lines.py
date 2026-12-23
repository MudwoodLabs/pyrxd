"""Tests for scripts/check_proof_lines.py and its workflow.

The script is reached through ``main()`` with a real git repository and the PR
text in the environment, as the workflow calls it.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_proof_lines as pl

OK_APP = "Browser proof: PASS (screenshots in the first comment)"
OK_MODEL = "Real-model proof: PASS (run log attached to the PR)"
GOOD = f"{OK_APP}\n{OK_MODEL}"
BOT = "dependabot[bot]"


def _git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


def _write(repo, files):
    for name in files:
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(f"content of {name}\n" * 5)


def _make_repo(path, head_files=(), base_files=("seed.txt",), rename=None):
    """A repo whose HEAD~1...HEAD diff is head_files, or one rename."""
    path.mkdir(parents=True)
    _git(path, "init", "-q", "-b", "main")
    _git(path, "config", "user.email", "t@t")
    _git(path, "config", "user.name", "t")
    _git(path, "config", "commit.gpgsign", "false")
    _git(path, "config", "diff.renames", "true")
    _write(path, base_files)
    _git(path, "add", "-A")
    _git(path, "commit", "-qm", "base")
    _write(path, head_files)
    if rename:
        (path / rename[1]).parent.mkdir(parents=True, exist_ok=True)
        _git(path, "mv", *rename)
    _git(path, "add", "-A")
    _git(path, "commit", "-qm", "head", "--allow-empty")
    return path


@pytest.fixture(scope="module")
def code_repo(tmp_path_factory):
    return _make_repo(tmp_path_factory.mktemp("code") / "r", ["src/app.py"])


@pytest.fixture
def run(monkeypatch, capsys):
    def _run(repo, body="", author="someone", args=(), base="HEAD~1"):
        monkeypatch.setenv("PR_BODY", body)
        monkeypatch.setenv("PR_AUTHOR", author)
        rc = pl.main(["--repo", str(repo), "--base", base, *args])
        out, err = capsys.readouterr()
        assert err == "" and out.count("\n") == 1 and out.startswith("proof-lines: "), (out, err)
        assert rc == (0 if out.startswith("proof-lines: PASS (") else 1), (rc, out)
        return rc, out.strip()

    return _run


# ── accepted and refused lines ─────────────────────────────────────────────


@pytest.mark.parametrize(
    "line,status",
    [
        (OK_APP, "PASS"),
        ("- **Browser proof:** PASS (x1)", "PASS"),
        ("**Browser proof**: PASS (x1)", "PASS"),
        ("> Browser proof: **PASS** (x1)", "PASS"),
        ("* browser PROOF: pass (x1)", "PASS"),
        ("+ Browser proof: PASS (x1)", "PASS"),
        ("**Browser proof: PASS (x1)**", "PASS"),
        ("Browser proof: PASS - comment 3", "PASS"),
        ("Browser proof: PASS — comment 3", "PASS"),
        ("Browser proof: PASS – comment 3", "PASS"),
        ("Browser proof: PASS: comment 3", "PASS"),
        ("Browser proof: PASS (https://example.com/run/1)", "PASS"),
        ("Browser proof: PASS (<https://example.com/run/1>)", "PASS"),
        ("Browser proof: PASS (the sanitiser strips <script> tags, see comment)", "PASS"),
        ("Browser proof: PASS (all screens; the print view was not run)", "PASS"),
        ("Browser proof: PASS (none of the pages broke, later ones too)", "PASS"),
        ("Browser proof: PASS (log | grep shows 3 hits)", "PASS"),
        ("Browser proof: not applicable (no page changes)", "not applicable"),
        ("Browser proof: **Not Applicable** - server only", "not applicable"),
        ("Browser proof: waived by the maintainer", "waived"),
        ("Browser proof: **waived by The Maintainer**, hotfix", "waived"),
        ("Browser proof: waived by the maintainer (site is down)", "waived"),
        ("Browser proof: waived by the maintainer — site is down", "waived"),
    ],
)
def test_an_accepted_line(run, code_repo, line, status):
    assert run(code_repo, f"{line}\n{OK_MODEL}") == (
        0,
        f"proof-lines: PASS (Browser proof: {status}; Real-model proof: PASS)",
    )


BAD, EMPTY = "not an accepted value", "no evidence or reason given"


@pytest.mark.parametrize(
    "value,kind",
    [
        ("", BAD),
        ("not measured", BAD),
        ("FAIL", BAD),
        ("n/a (server only)", BAD),
        ("PASSED (x1)", BAD),
        ("PASSED?", BAD),
        ("PASS? (x1)", BAD),
        ("PASS-ish", BAD),
        ("PASS/FAIL (x1)", BAD),
        ("not applicably (x1)", BAD),
        ("PASS | not applicable", BAD),
        ("PASS (x1) | not applicable (y1)", BAD),
        ("waived", BAD),
        ("waived by the assistant", BAD),
        ("not waived by the maintainer", BAD),
        ("waived by the maintainers", BAD),
        ("waived by the maintainer's assistant", BAD),
        ("waived by the maintainer-bot", BAD),
        ("waived by the maintainer?", BAD),
        ("PASS", EMPTY),
        ("PASS.", EMPTY),
        ("PASS ()", EMPTY),
        ("PASS (...)", EMPTY),
        ("PASS - ?", EMPTY),
        ("PASS see the comment", EMPTY),
        ("PASS (tbd)", EMPTY),
        ("PASS (TODO.)", EMPTY),
        ("PASS - none", EMPTY),
        ("PASS (n/a)", EMPTY),
        ("PASS (na)", EMPTY),
        ("PASS: pending", EMPTY),
        ("PASS (later)", EMPTY),
        ("PASS (<link>)", EMPTY),
        ("PASS (**<link here>**)", EMPTY),
        ("PASS (<where the evidence is>)", EMPTY),
        ("PASS (<where the evidence is> goes here)", EMPTY),
        ("PASS (see <reason> above)", EMPTY),
        ("PASS (where the evidence is)", EMPTY),
        ("not applicable (reason)", EMPTY),
        ("PASS (not measured)", EMPTY),
        ("PASS - Not run, TR busy", EMPTY),
        ("PASS (not yet measured)", EMPTY),
        ("PASS (unmeasured)", EMPTY),
        ("PASS (not been tested)", EMPTY),
        ("PASS (untested)", EMPTY),
        ("not applicable", EMPTY),
        ("not applicable (<reason>)", EMPTY),
        ("not applicable (tbd)", EMPTY),
    ],
)
def test_a_refused_value(run, code_repo, value, kind):
    rc, out = run(code_repo, f"Browser proof: {value}\n{OK_MODEL}")
    assert rc == 1 and out.startswith(f"proof-lines: FAIL (Browser proof: {kind}). Accepted"), out


def test_each_missing_key_is_named_and_the_accepted_forms_follow(run, code_repo):
    rc, out = run(code_repo, "Fixes a bug.")
    assert rc == 1
    assert out.startswith("proof-lines: FAIL (Browser proof: missing; Real-model proof: missing).")
    for form in (
        "`Browser proof: PASS (<where the evidence is>)`",
        "`Real-model proof: PASS (<where the evidence is>)`",
        "`not applicable (<reason>)`",
        "`waived by the maintainer`",
    ):
        assert form in out


def test_the_model_key_is_judged_too(run, code_repo):
    rc, out = run(code_repo, f"{OK_APP}\nReal-model proof: not measured")
    assert rc == 1 and "FAIL (Real-model proof: not an accepted value)." in out


@pytest.mark.parametrize(
    "body",
    [
        "Browser proof:\nPASS (x1)",
        "Browser proof: PASS\n(x1)",
        "The Browser proof: PASS (x1)",
    ],
)
def test_a_key_and_its_value_share_one_line_that_starts_with_the_key(run, code_repo, body):
    assert run(code_repo, f"{body}\n{OK_MODEL}")[0] == 1


@pytest.mark.parametrize("newline", ["\r\n", "\r"])
def test_other_line_endings(run, code_repo, newline):
    assert run(code_repo, newline.join(["Intro", OK_APP, OK_MODEL, "footer"]))[0] == 0
    assert run(code_repo, newline.join(["Browser proof: PASS", "(x1)", OK_MODEL]))[0] == 1


def test_a_unicode_line_separator_does_not_split_a_line(run, code_repo):
    assert run(code_repo, f"Intro\u2028{OK_APP}\n{OK_MODEL}")[0] == 1


@pytest.mark.parametrize(
    "second,kind",
    [
        ("Browser proof: not measured", BAD),
        ("Browser proof: PASS", EMPTY),
        ("Browser proof: not applicable (server only)", "conflicting lines"),
    ],
)
@pytest.mark.parametrize("good_first", [True, False])
def test_every_occurrence_of_a_key_counts(run, code_repo, second, kind, good_first):
    pair = [OK_APP, second] if good_first else [second, OK_APP]
    rc, out = run(code_repo, "\n".join([*pair, OK_MODEL]))
    assert rc == 1 and f"FAIL (Browser proof: {kind})." in out, out


def test_a_repeated_key_with_one_status_passes(run, code_repo):
    assert run(code_repo, f"{GOOD}\nBrowser proof: PASS (second run)")[0] == 0


# ── comments and fenced code ───────────────────────────────────────────────


@pytest.mark.parametrize(
    "body",
    [
        f"<!--\n{GOOD}\n-->",
        f"<!-- note\n{GOOD}\nend -->",
        f"text <!--\n{GOOD}\n-->",
        f"<!--\n{GOOD}",
        f"  <!-- never closed\n{GOOD}",
        f"<!-- a --> <!-- never closed\n{GOOD}",
        f"```\n{GOOD}\n```",
        f"~~~text\n{GOOD}\n~~~",
        f"   ```\n{GOOD}\n   ```",
        f"````\n```\n{GOOD}\n````",
        f"```\n~~~\n{GOOD}\n```",
        f"```\n``` not a close\n{GOOD}\n```",
        f"```\n    ```\n{GOOD}\n```",
        f"```\n{GOOD}",
        f"<!--\n```\n-->\n```\n{GOOD}",
        f"> ```\n> {OK_APP}\n> {OK_MODEL}\n> ```",
        f"> ```\n> code\n> ```\n> ~~~\n> {OK_APP}\n> {OK_MODEL}",
        f"- item\n\n    ```\n    {OK_APP}\n\n    {OK_MODEL}\n    ```",
        f"1. ```\n   {OK_APP}\n   {OK_MODEL}\n   ```",
        f"- > ```\n  > {OK_APP}\n  > {OK_MODEL}\n  > ```",
    ],
)
def test_hidden_lines_do_not_count(run, code_repo, body):
    rc, out = run(code_repo, body)
    assert rc == 1 and "Browser proof: missing; Real-model proof: missing" in out, out


@pytest.mark.parametrize(
    "before",
    [
        "<!-- a comment -->",
        "<!-->",
        "<!--\nhidden\n-->",
        "The parser drops <!-- in the middle of a line.",
        "The parser now drops `<!--` blocks.\n<!-- a later comment -->",
        "```\n<!--\n```",
        "<!--\n```\n-->",
        "```\ncode\n```",
        "```\ncode\n`````  ",
        "``` inline ``` is not a fence",
        "    ```",
        "   ```\ncode\n   ```",
        "<!--\nhidden\n--> visible",
        "> ```\n> never closed",
        "- ```\n  never closed\n",
    ],
)
def test_lines_after_a_closed_or_literal_marker_count(run, code_repo, before):
    assert run(code_repo, f"{before}\n{GOOD}")[0] == 0


@pytest.mark.parametrize(
    "body",
    [
        f"> ```\n> code\n> ```\n> {OK_APP}\n> {OK_MODEL}",
        f"- item\n    ```\n    code\n    ```\n  {OK_APP}\n  {OK_MODEL}",
    ],
)
def test_lines_after_a_closed_fence_in_the_same_quote_or_list_count(run, code_repo, body):
    assert run(code_repo, body)[0] == 0


def test_a_line_between_two_comments_counts(run, code_repo):
    assert run(code_repo, f"<!-- a -->\n{OK_APP}\n<!-- b -->\n{OK_MODEL} <!-- c -->")[0] == 0


@pytest.mark.parametrize(
    "body",
    [
        f"<!--\nhidden\n--> {OK_APP}\n{OK_MODEL}",
        f"<!-- a --> {OK_APP} <!-- b -->\n{OK_MODEL}",
        f"The parser drops `<!--` blocks.\n{GOOD}\n<!-- a later comment -->",
    ],
)
def test_text_beside_a_comment_or_after_code_counts(run, code_repo, body):
    assert run(code_repo, body)[0] == 0


def test_removing_a_comment_does_not_join_two_lines(run, code_repo):
    rc, out = run(code_repo, f"Browser proof: PASS <!--\n--> (x1)\n{OK_MODEL}")
    assert rc == 1 and EMPTY in out


# ── options ────────────────────────────────────────────────────────────────


def test_a_custom_waiver_name(run, code_repo):
    def go(value):
        return run(code_repo, f"Browser proof: {value}\n{OK_MODEL}", args=["--waiver-name", "Alex"])

    assert go("waived by Alex")[0] == 0
    assert go("waived by alex (release day)")[0] == 0
    for value in (
        "waived by the assistant",
        "waived",
        "waived by Alexa",
        "waived by Alex's assistant",
        "not waived by Alex",
        "waived by the maintainer",
    ):
        rc, out = go(value)
        assert rc == 1 and "`waived by Alex`" in out, value


def test_a_waiver_name_is_matched_literally(run, code_repo):
    def go(name):
        return run(code_repo, f"Browser proof: waived by {name}\n{OK_MODEL}", args=["--waiver-name", "A. (ops)"])[0]

    assert go("A. (ops)") == 0
    assert go("Ab ops") == 1


def test_a_custom_app_label_replaces_the_default(run, code_repo):
    args = ["--app-label", "Running-app proof"]
    rc, out = run(code_repo, f"Running-app proof: PASS (device video)\n{OK_MODEL}", args=args)
    assert (rc, out) == (0, "proof-lines: PASS (Running-app proof: PASS; Real-model proof: PASS)")
    rc, out = run(code_repo, GOOD, args=args)
    assert rc == 1 and "FAIL (Running-app proof: missing)." in out
    assert "`Running-app proof: PASS" in out and "Browser" not in out


def test_an_app_label_with_regex_characters_is_literal(run, code_repo):
    args = ["--app-label", "App (iOS+Android) proof."]
    assert run(code_repo, f"App (iOS+Android) proof.: PASS (video)\n{OK_MODEL}", args=args)[0] == 0
    assert run(code_repo, f"App iOSAndroid proof!: PASS (video)\n{OK_MODEL}", args=args)[0] == 1


@pytest.mark.parametrize("where", ["reason", "bad value", "waiver text", "other text"])
def test_body_text_is_never_printed(run, code_repo, where):
    marker = "zzMARKERzz"
    line = {
        "reason": f"Browser proof: not applicable ({marker})",
        "bad value": f"Browser proof: {marker}",
        "waiver text": f"Browser proof: waived by the maintainer {marker}",
        "other text": f"{marker}\n{OK_APP}",
    }[where]
    _, out = run(code_repo, f"{line}\n{OK_MODEL}")  # run() asserts stderr is empty
    assert marker not in out


def test_help_states_how_globs_treat_a_slash(capsys):
    with pytest.raises(SystemExit) as e:
        pl.main(["--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert e.value.code == 0
    assert '* and ? never match "/"' in text and '** matches across "/"' in text
    assert "leading **/ also matches zero directories" in text


# ── the diff and the exemptions ────────────────────────────────────────────

DOCS_PASS = "proof-lines: PASS (docs-only change, no proof lines needed)"
BOT_PASS = "proof-lines: PASS (Dependabot update: exempt, app proof not measured)"


@pytest.mark.parametrize(
    "files",
    [
        ["docs/a.md"],
        ["docs/deep/er/tool.py"],
        ["CHANGELOG.md"],
        ["README.md"],
        ["pkg/sub/README.md"],
        ["docs/x.png", "NOTES.md", "web/README.md"],
    ],
)
def test_a_docs_only_change_needs_no_lines(run, tmp_path, files):
    assert run(_make_repo(tmp_path / "r", files)) == (0, DOCS_PASS)


@pytest.mark.parametrize(
    "files",
    [
        ["src/app.py"],
        ["docs/a.md", "src/app.py"],
        ["pkg/notes.md"],
        ["web/docs/a.txt"],
        ["docs.py"],
        ["pkg/XREADME.md"],
        ["pkg/readme.md"],
        ["NOTES.MD"],
    ],
)
def test_other_changes_need_the_lines(run, tmp_path, files):
    repo = _make_repo(tmp_path / "r", files)
    rc, out = run(repo, "This is a docs-only change.")
    assert rc == 1 and "missing" in out
    assert run(repo, GOOD)[0] == 0


@pytest.mark.parametrize("src,dst", [("docs/tool.py", "src/tool.py"), ("src/tool.py", "docs/tool.py")])
def test_a_code_file_renamed_across_docs_needs_the_lines(run, tmp_path, src, dst):
    repo = _make_repo(tmp_path / "r", base_files=[src], rename=(src, dst))
    assert run(repo)[0] == 1
    assert run(repo, GOOD)[0] == 0


def test_a_path_with_a_space_or_newline_is_one_name(run, tmp_path):
    assert run(_make_repo(tmp_path / "r", ["docs/a b.txt", "docs/c\nd.txt"])) == (0, DOCS_PASS)


def test_docs_globs_replace_the_default_and_a_single_star_stops_at_a_slash(run, tmp_path):
    args = ["--docs-glob", "manual/*", "--docs-glob", "**/*.rst", "--docs-glob", "v?.txt"]
    ok = _make_repo(tmp_path / "ok", ["manual/a.py", "top.rst", "a/b/c.rst", "v1.txt"])
    assert run(ok, args=args) == (0, DOCS_PASS)
    for i, name in enumerate(["manual/deep/a.py", "docs/a.md", "README.md", "v/.txt", "v12.txt"]):
        assert run(_make_repo(tmp_path / str(i), [name]), args=args)[0] == 1, name


@pytest.mark.parametrize(
    "glob,path,matches",
    [
        ("a/**", "a/b/c", True),
        ("a/**", "ab/c", False),
        ("a**z", "a/b/z", True),
        ("a*z", "a/z", False),
        ("a?z", "a/z", False),
        ("a.b", "axb", False),
        ("**/x", "x", True),
        ("**/x", "p/q/x", True),
        ("**/x", "px", False),
    ],
)
def test_glob_rules(glob, path, matches):
    assert bool(pl.glob_regex(glob).fullmatch(path)) is matches


def test_no_docs_exemption(run, tmp_path):
    repo = _make_repo(tmp_path / "r", ["docs/a.md"])
    assert run(repo, args=["--no-docs-exemption"])[0] == 1
    assert run(repo, GOOD, args=["--no-docs-exemption"])[0] == 0


def test_docs_glob_and_no_docs_exemption_together_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as e:
        pl.main(["--base", "x", "--docs-glob", "a", "--no-docs-exemption"])
    assert e.value.code == 2 and "not allowed with" in capsys.readouterr().err


@pytest.mark.parametrize(
    "files",
    [
        ["constraints.txt", "requirements.txt"],
        ["package.json", "package-lock.json"],
        ["requirements-test.txt"],
        [".github/workflows/ci.yml", "svc/Dockerfile"],
        ["docker/docker-compose.production.yml", "docker-compose.staging.yml"],
        ["gradle/wrapper/gradle-wrapper.jar", "gradle/wrapper/gradle-wrapper.properties", "gradlew", "gradlew.bat"],
        ["Package.swift", "App.xcworkspace/xcshareddata/swiftpm/Package.resolved"],
    ],
)
def test_a_dependabot_update_is_exempt(run, tmp_path, files):
    assert run(_make_repo(tmp_path / "r", files), "Bumps a library.", author=BOT) == (0, BOT_PASS)


@pytest.mark.parametrize(
    "files,author",
    [
        (["requirements.txt", "src/app.py"], BOT),
        (["requirements.txt"], "someone"),
        (["requirements.txt"], "dependabot"),
        (["requirements.txt"], "Dependabot[bot]"),
    ],
)
def test_the_dependabot_exemption_needs_the_author_and_the_files(run, tmp_path, files, author):
    repo = _make_repo(tmp_path / "r", files)
    assert run(repo, author=author)[0] == 1
    assert run(repo, GOOD, author=author)[0] == 0


@pytest.mark.parametrize(
    "path",
    [
        "requirements.in",
        "svc/requirements-dev.txt",
        "constraints-ci.txt",
        "requirements/base.txt",
        "a/requirements/dev.in",
        "pyproject.toml",
        "poetry.lock",
        "uv.lock",
        "Pipfile",
        "Pipfile.lock",
        "web/package.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "go.mod",
        "go.sum",
        "Cargo.toml",
        "Cargo.lock",
        "Gemfile",
        "Gemfile.lock",
        "app/build.gradle",
        "build.gradle.kts",
        "gradle/libs.versions.toml",
        "Dockerfile",
        "Dockerfile.gpu",
        "svc/api.Dockerfile",
        ".github/workflows/ci.yaml",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        "compose.prod.yml",
        "compose.prod.yaml",
        "Package.swift",
        "Package.resolved",
        "gradle-wrapper.jar",
        "gradle-wrapper.properties",
        "gradlew",
        "gradlew.bat",
    ],
)
def test_a_dependency_file(path):
    assert pl.is_dependency_file(path)


@pytest.mark.parametrize(
    "path",
    [
        "src/app.py",
        "dev-requirements.txt",
        "requirements.py",
        "requirements/setup.py",
        "requirements/old/base.txt",
        "Package.json",
        "dockerfile",
        "Dockerfiles/run.sh",
        ".github/workflows/sub/ci.yml",
        ".github/workflows/run.sh",
        ".github/dependabot.yml",
        "x/.github/workflows/ci.yml",
        "package.json/run.js",
        "composer.yml",
        "gradlew.sh",
        "Sources/App.swift",
        "ci/pin.in",
    ],
)
def test_not_a_dependency_file(path):
    assert not pl.is_dependency_file(path)


def test_dependency_globs_add_to_the_list_for_dependabot_only(run, tmp_path):
    args = ["--dependency-glob", "ci/*-pin.in", "--dependency-glob", "ci/*-pin.txt"]
    repo = _make_repo(tmp_path / "r", ["ci/tool-pin.in", "ci/tool-pin.txt", "package.json"])
    assert run(repo, author=BOT, args=args) == (0, BOT_PASS)
    assert run(repo, author=BOT)[0] == 1
    assert run(repo, author="someone", args=args)[0] == 1
    other = _make_repo(tmp_path / "o", ["ci/tool-pin.in", "ci/sub/tool-pin.in"])
    assert run(other, author=BOT, args=args)[0] == 1


def test_an_empty_diff_fails_even_with_both_lines(run, tmp_path):
    rc, out = run(_make_repo(tmp_path / "r"), GOOD, author=BOT)
    assert rc == 1 and "no changed files" in out


@pytest.mark.parametrize("base", ["0" * 40, "--output=planted"])
def test_a_bad_base_is_one_fail_line(run, code_repo, base):
    rc, out = (
        run(code_repo, GOOD, base=base) if not base.startswith("-") else run(code_repo, GOOD, args=[f"--base={base}"])
    )
    assert rc == 1 and "git diff failed" in out
    assert not list(code_repo.glob("planted*"))


def test_a_repo_that_does_not_exist_is_one_fail_line(run, tmp_path):
    rc, out = run(tmp_path / "absent", GOOD)
    assert rc == 1 and "git diff failed" in out


def test_the_diff_is_from_the_merge_base(run, tmp_path):
    # A code change that landed on the base branch is not part of this PR.
    repo = _make_repo(tmp_path / "r", ["docs/a.md"])
    _git(repo, "checkout", "-q", "-b", "moved", "HEAD~1")
    _write(repo, ["src/other.py"])
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base moves on")
    assert run(repo, base="moved", args=["--head", "main"]) == (0, DOCS_PASS)


def test_run_as_a_script_it_checks_its_own_repo_by_default(tmp_path):
    repo = _make_repo(tmp_path / "r", ["src/app.py"])
    (repo / "scripts").mkdir()
    shutil.copy(pl.__file__, repo / "scripts" / "check.py")
    p = subprocess.run(
        [sys.executable, str(repo / "scripts" / "check.py"), "--base", "HEAD~1"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin:/bin", "PR_BODY": "nothing"},
    )
    assert p.returncode == 1 and p.stderr == ""
    assert p.stdout.startswith("proof-lines: FAIL (Browser proof: missing")


# ── the PR template and the workflow ───────────────────────────────────────


def test_the_unfilled_template_fails_and_the_filled_one_passes(run, code_repo):
    template = (ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md").read_text()
    assert run(code_repo, template)[0] == 1
    assert run(code_repo, f"{template}\n{GOOD}\n")[0] == 0


def _workflow():
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "proof-lines.yml").read_text())
    return wf, wf["jobs"]["proof-lines"]


def test_the_workflow_runs_on_every_pr_and_on_body_edits():
    wf, job = _workflow()
    on = wf.get(True) or wf.get("on")  # PyYAML reads the key `on` as True
    assert list(on) == ["pull_request"]
    assert set(on["pull_request"]) == {"types"}, "no paths or branches filters"
    assert set(on["pull_request"]["types"]) == {"opened", "synchronize", "reopened", "edited"}
    assert job["name"] == "proof lines" and "if" not in job


def test_the_workflow_reads_only_and_passes_pr_text_through_env():
    wf, job = _workflow()
    assert wf["permissions"] == {"contents": "read"} and "permissions" not in job
    steps = job["steps"]
    assert all("${{" not in s.get("run", "") for s in steps)
    (check,) = [s for s in steps if "check_proof_lines.py" in s.get("run", "")]
    pr = "github.event.pull_request"
    assert check["env"] == {
        "PR_BODY": f"${{{{ {pr}.body }}}}",
        "PR_AUTHOR": f"${{{{ {pr}.user.login }}}}",
        "BASE_SHA": f"${{{{ {pr}.base.sha }}}}",
        "HEAD_SHA": f"${{{{ {pr}.head.sha }}}}",
    }


def test_the_workflow_step_can_fail_the_job():
    _, job = _workflow()
    (check,) = [s for s in job["steps"] if "check_proof_lines.py" in s.get("run", "")]
    run_text = check["run"]
    assert run_text.startswith("set -o pipefail\n") and "|| true" not in run_text
    assert 'python scripts/check_proof_lines.py --base "$BASE_SHA" --head "$HEAD_SHA"' in run_text
    assert 'tee -a "$GITHUB_STEP_SUMMARY"' in run_text
    assert "continue-on-error" not in check and "if" not in check


def test_the_workflow_checks_out_history_and_installs_nothing():
    _, job = _workflow()
    (checkout,) = [s for s in job["steps"] if "actions/checkout@" in s.get("uses", "")]
    assert checkout["with"]["fetch-depth"] == 0
    assert not any("pip install" in s.get("run", "") for s in job["steps"])
    assert all(len(s["uses"].split("@")[1]) == 40 for s in job["steps"] if "uses" in s)


def test_the_workflow_runs_this_exact_command_last():
    """A stray flag such as --docs-glob '**' would pass every PR."""
    _, job = _workflow()
    assert job["steps"][-1]["run"] == (
        "set -o pipefail\n"
        'python scripts/check_proof_lines.py --base "$BASE_SHA" --head "$HEAD_SHA" \\\n'
        "  --app-label 'Running-app proof' --docs-glob '*.md' --docs-glob 'docs/**.md' \\\n"
        "  --docs-glob '**/README.md' --docs-glob 'docs/**.rst' \\\n"
        "  --dependency-glob 'ci/*-pin.in' --dependency-glob 'ci/*-pin.txt' \\\n"
        '  | tee -a "$GITHUB_STEP_SUMMARY"\n'
    )
    assert all("continue-on-error" not in part and "if" not in part for part in (job, *job["steps"]))
