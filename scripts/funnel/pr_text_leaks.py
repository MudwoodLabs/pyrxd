#!/usr/bin/env python3
"""N8: the PR title and body must pass the repository's leak scanner.

The text is committed into a throwaway git repo (as a file and as a commit message, the two
places the scanner reads) and scripts/check-no-private-links.py is run over that commit in
`--redact` mode, so its output names a check and a location and never the matched text. The text
itself is never printed here. A squash merge copies the PR body into history, which is why it is
scanned before the merge.

Usage: pr_text_leaks.py   (env PR_TITLE, PR_BODY)
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import ROOT, env_text, finish, git, guarded, run

NAME = "PR-TEXT-LEAKS"
SCANNER = ROOT / "scripts" / "check-no-private-links.py"


def check(title: str, body: str, scanner: Path = SCANNER) -> int:
    if not (title.strip() or body.strip()):
        return finish(NAME, False, "PR title and body are both empty; nothing was scanned")
    if not scanner.is_file():
        return finish(NAME, False, "scanner script not found")
    text = f"{title}\n\n{body}\n"
    with tempfile.TemporaryDirectory(prefix="pr-text-") as tmp:
        repo = Path(tmp)
        git(repo, "init", "-q", "-b", "main", ".")
        (repo / "pr-text.md").write_text(text, encoding="utf-8")
        (repo / "message.txt").write_text(text, encoding="utf-8")
        git(repo, "add", "pr-text.md")
        git(
            repo,
            "-c", "user.name=funnel", "-c", "user.email=funnel@example.invalid",
            "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
            "commit", "-q", "-F", "message.txt",
        )  # fmt: skip
        sha = git(repo, "rev-parse", "HEAD").strip()
        proc = run([sys.executable, str(scanner), "--redact", "--no-tree", "--range", sha], cwd=repo)
    if proc.returncode == 0:
        return finish(NAME, True)
    if proc.returncode == 1:
        # --redact output: check names and locations inside the throwaway repo, never the text.
        print(proc.stdout.strip()[:800])
        print(proc.stderr.strip()[:800])
        return finish(NAME, False, "the scanner found a private path, host or ssh target in the PR text (redacted)")
    return finish(NAME, False, f"the scanner failed to run (exit {proc.returncode})")


def main(argv: list[str] | None = None) -> int:
    return guarded(NAME, lambda: check(env_text("PR_TITLE"), env_text("PR_BODY")))


if __name__ == "__main__":
    sys.exit(main())
