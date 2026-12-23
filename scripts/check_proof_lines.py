#!/usr/bin/env python3
"""Check that a PR description lists its browser proof and its real-model proof.

The PR body needs both of these, each on one line (a bullet, quote or bold
markup around them is fine; case does not matter):

    Browser proof: PASS (<where the evidence is>)
    Real-model proof: PASS (<where the evidence is>)

Either line may instead read ``not applicable (<reason>)`` or
``waived by <waiver name>`` (--waiver-name, default "the maintainer"; text may
follow). Evidence and reasons go in parentheses or after a dash or colon.
--app-label renames the first key. Text in HTML comments and fenced code blocks
does not count (a block made only by indenting is not recognised).
A key written more than once must be valid every time and have
the same status every time.

Exemptions are decided from the changed files, never from the body:

* docs-only: every changed file matches the docs globs (see --help);
* Dependabot: the author is "dependabot[bot]" and every changed file is a
  dependency manifest, a lockfile, a Dockerfile or compose file, a Gradle
  wrapper file, a workflow file, or matches a --dependency-glob.

Inputs: PR_BODY and PR_AUTHOR in the environment (never interpolated into a
shell), and ``git diff -z --name-only --no-renames BASE...HEAD``. Prints one
line starting ``proof-lines:`` and never any text from the body. Exit 0 on
PASS, 1 on FAIL (2 on a command-line usage error).

What this check CANNOT prove: it reads text. It cannot tell whether the
evidence is real, or whether the maintainer really gave a waiver (an
assistant's PRs can be opened under the maintainer's own GitHub account); a
change-verdict pass or a person checks that. It also runs the PR's own copy of
this script, so a PR can change the check that judges it.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODEL_LABEL = "Real-model proof"
DEFAULT_DOCS_GLOBS = ("docs/**", "*.md", "**/README.md")
DEPENDABOT = "dependabot[bot]"
MANIFESTS = (
    "requirements*.txt",
    "requirements*.in",
    "constraints*.txt",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "Pipfile",
    "Pipfile.lock",
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "go.mod",
    "go.sum",
    "Cargo.toml",
    "Cargo.lock",
    "Gemfile",
    "Gemfile.lock",
    "build.gradle",
    "build.gradle.kts",
    "libs.versions.toml",
    "Dockerfile",
    "Dockerfile.*",
    "*.Dockerfile",
    "docker-compose*.yml",
    "docker-compose*.yaml",
    "compose.yml",
    "compose.yaml",
    "compose.*.yml",
    "compose.*.yaml",
    "Package.swift",
    "Package.resolved",
    "gradle-wrapper.jar",
    "gradle-wrapper.properties",
    "gradlew",
    "gradlew.bat",
)

MISSING = "missing"
BAD_VALUE = "not an accepted value"
NO_EVIDENCE = "no evidence or reason given"
CONFLICT = "conflicting lines"

# The first group is what a quote, a list item or an indent puts before a fence.
FENCE_OPEN = re.compile(r"([ \t]*(?:(?:>|[*+-]|\d{1,9}[.)])[ \t]*)*)(`{3,}(?=[^`]*$)|~{3,})")
# A backtick code span on one line, or the start of a comment: whichever comes
# first wins, so `<!--` written as code does not open a comment.
CODE_OR_COMMENT = re.compile(r"(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)|<!--")
# Another status after a "|" is the template's list of choices, not a choice.
CHOICES = re.compile(r"\|[ \t*]*(?:PASS|not[ \t]+applicable|waived)\b", re.IGNORECASE)
PUNCTUATION = " \t.,;:!?()[]{}*_`~\"'—–-|/\\"
FILLER = {"tbd", "todo", "none", "n/a", "na", "pending", "later"}
PLACEHOLDER = re.compile(r"<(?!https?://)[^<>]*>")
TEMPLATE_TEXT = ("<where the evidence is>", "<reason>")
TEMPLATE_WORDS = {"where the evidence is", "reason"}
CONTRADICTS = re.compile(r"(?:not[ \t]+(?:yet[ \t]+)?(?:been[ \t]+)?(?:measured|run|tested)|unmeasured|untested)\b")


def leaves_fence(line, prefix):
    """True if this line is outside the quote or list a nested fence sits in."""
    if not line.strip() or (not prefix.strip(" ") and len(prefix) <= 3):
        return False
    if ">" in prefix:
        return not line.lstrip(" \t").startswith(">")
    return line[0] not in " \t"


def closes_fence(line, prefix, fence):
    if not prefix.strip(" ") and len(prefix) <= 3:
        rest = line.lstrip(" ")
        if len(line) - len(rest) > 3:
            return False
    else:
        rest = line.lstrip(" \t>")
    rest = rest.rstrip(" \t")
    return len(rest) >= len(fence) and set(rest) == {fence[0]}


def visible_lines(body):
    """The body's lines with HTML comments and fenced code blocks blanked.

    One top-to-bottom pass, so a comment marker inside a fence and a fence
    inside a comment are both inert. Line breaks are kept.
    """
    lines = (body or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    last_close = max((i for i, line in enumerate(lines) if "-->" in line), default=-1)
    out = []
    fence = None
    prefix = ""
    in_comment = False
    for i, line in enumerate(lines):
        if fence and leaves_fence(line, prefix):
            fence = None
        if fence:
            if closes_fence(line, prefix, fence):
                fence = None
            out.append("")
            continue
        pos = 0
        if in_comment:
            end = line.find("-->")
            if end < 0:
                out.append("")
                continue
            in_comment = False
            pos = end + 3
        else:
            opened = FENCE_OPEN.match(line)
            if opened:
                prefix, fence = opened.groups()
                out.append("")
                continue
        kept = ""
        while True:
            m = CODE_OR_COMMENT.search(line, pos)
            if not m:
                kept += line[pos:]
                break
            if m.group(0) != "<!--":
                kept += line[pos : m.end()]
                pos = m.end()
                continue
            kept += line[pos : m.start()]
            # From two characters in, so that "<!-->" is a whole comment.
            end = line.find("-->", m.start() + 2)
            if end >= 0:
                pos = end + 3
            elif not kept.strip() or last_close > i:
                in_comment = True
                break
            else:
                kept += line[m.start() :]
                break
        out.append(kept)
    return out


def has_real_text(text):
    """False for nothing, filler, a template slot, or "not measured"."""
    if any(t in text.lower() for t in TEMPLATE_TEXT):
        return False
    if PLACEHOLDER.fullmatch(text.strip(PUNCTUATION)):
        return False
    core = text.strip(PUNCTUATION + "<>").lower()
    if not any(c.isalnum() for c in core):
        return False
    return core not in FILLER | TEMPLATE_WORDS and not CONTRADICTS.match(core)


def judge_value(value, waiver_name):
    """(status, None) for an accepted value, else (None, kind of problem)."""
    value = value.strip().lstrip("*").lstrip()
    if CHOICES.search(value):
        return None, BAD_VALUE
    if re.match(rf"waived[ \t]+by[ \t]+{re.escape(waiver_name)}(?![\w?]|['’-]\w)", value, re.IGNORECASE):
        return "waived", None
    m = re.match(r"(PASS|not[ \t]+applicable)\**(?=$|[ \t(:—–.,;!])", value, re.IGNORECASE)
    if not m:
        return None, BAD_VALUE
    sep = re.match(r"[ \t]*[(:—–]|[ \t]+-", value[m.end() :])
    if not sep or not has_real_text(value[m.end() + sep.end() :]):
        return None, NO_EVIDENCE
    return ("PASS" if m.group(1).upper() == "PASS" else "not applicable"), None


def judge_key(lines, label, waiver_name):
    """(status, problem) over every line that carries this key."""
    key = re.compile(rf"[ \t>*+-]*{re.escape(label)}\**[ \t]*:(.*)", re.IGNORECASE)
    results = [judge_value(m.group(1), waiver_name) for m in map(key.match, lines) if m]
    if not results:
        return None, MISSING
    for _, problem in results:
        if problem:
            return None, problem
    if len({status for status, _ in results}) > 1:
        return None, CONFLICT
    return results[0][0], None


def body_verdict(body, app_label, waiver_name):
    lines = visible_lines(body)
    results = [(label, *judge_key(lines, label, waiver_name)) for label in (app_label, MODEL_LABEL)]
    bad = [f"{label}: {problem}" for label, _, problem in results if problem]
    if not bad:
        return True, "PASS (" + "; ".join(f"{label}: {status}" for label, status, _ in results) + ")"
    return False, (
        f"FAIL ({'; '.join(bad)}). Accepted, on one line each: "
        f"`{app_label}: PASS (<where the evidence is>)` and "
        f"`{MODEL_LABEL}: PASS (<where the evidence is>)`; either may instead be "
        f"`not applicable (<reason>)` or `waived by {waiver_name}`"
    )


def glob_regex(glob):
    """* and ? stay inside one path segment; ** crosses "/"."""
    out = ""
    i = 0
    if glob.startswith("**/"):
        out, i = "(?:.*/)?", 3
    while i < len(glob):
        if glob.startswith("**", i):
            out += ".*"
            i += 2
            continue
        c = glob[i]
        out += "[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c)
        i += 1
    return re.compile(out, re.DOTALL)


def is_docs_only(changed, globs):
    regexes = [glob_regex(g) for g in globs]
    return all(any(r.fullmatch(path) for r in regexes) for path in changed)


def is_dependency_file(path):
    folder, _, name = path.rpartition("/")
    if folder == ".github/workflows" and name.endswith((".yml", ".yaml")):
        return True
    if folder.rpartition("/")[2] == "requirements" and name.endswith((".txt", ".in")):
        return True
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in MANIFESTS)


def changed_files(repo, base, head):
    """The changed paths, or None if git could not say."""
    try:
        out = subprocess.run(
            ["git", "diff", "-z", "--name-only", "--no-renames", "--end-of-options", f"{base}...{head}", "--"],
            cwd=repo,
            check=True,
            capture_output=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]


def verdict(changed, body, author, docs_globs, app_label, waiver_name, dependency_globs=()):
    if changed is None:
        return False, "FAIL (git diff failed; check --repo, --base and --head)"
    if not changed:
        return False, "FAIL (git diff returned no changed files; the base or head is wrong)"
    if docs_globs and is_docs_only(changed, docs_globs):
        return True, "PASS (docs-only change, no proof lines needed)"
    extra = [glob_regex(g) for g in dependency_globs]
    if author == DEPENDABOT and all(is_dependency_file(p) or any(r.fullmatch(p) for r in extra) for p in changed):
        return True, "PASS (Dependabot update: exempt, app proof not measured)"
    return body_verdict(body, app_label, waiver_name)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--repo", default=str(ROOT))
    ap.add_argument("--waiver-name", default="the maintainer", help="who may waive a proof (default: %(default)s)")
    ap.add_argument("--app-label", default="Browser proof", help="first key, matched literally (default: %(default)s)")
    docs = ap.add_mutually_exclusive_group()
    docs.add_argument(
        "--docs-glob",
        action="append",
        metavar="GLOB",
        help="a change is docs-only when every file matches one of these; repeatable, and "
        f"replaces the defaults ({' '.join(DEFAULT_DOCS_GLOBS)}). Matched against the "
        'whole repo-relative path, case-sensitive: * and ? never match "/", ** matches '
        'across "/", and a leading **/ also matches zero directories.',
    )
    docs.add_argument("--no-docs-exemption", action="store_true", help="docs-only changes need the proof lines too")
    ap.add_argument(
        "--dependency-glob",
        action="append",
        default=[],
        metavar="GLOB",
        help="another file a Dependabot PR may change and stay exempt; repeatable, "
        "adds to the built-in list, same rules as --docs-glob",
    )
    a = ap.parse_args(argv)
    globs = () if a.no_docs_exemption else (a.docs_glob or DEFAULT_DOCS_GLOBS)
    ok, msg = verdict(
        changed_files(a.repo, a.base, a.head),
        os.environ.get("PR_BODY", ""),
        os.environ.get("PR_AUTHOR", ""),
        globs,
        a.app_label,
        a.waiver_name,
        a.dependency_glob,
    )
    print(f"proof-lines: {msg}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
