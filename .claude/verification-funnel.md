# Verification funnel

This file says which checks look at a change before the maintainer does, where each one runs, and which of
them can block a merge. The short version: only the ten contexts in branch protection block anything. N1 to N4 and N13 run inside
the required `test` jobs, so they block like any other test. N9 is a required context of its own. N5 to N8 and N10 to N12 are advisory. A red one is information on the PR, not a gate.

The three layers go from cheap and mechanical to expensive and human. A change should reach the next layer
only with the earlier one's findings read.

## Layer 1: mechanical checks

Layer 1 checks are scripts or tests that read the repository and print a single verdict. None of them uses a
model. Each scripts/funnel/ check ends with one line, `<NAME>: PASS` or `<NAME>: FAIL, <reason>`, and fails
on empty input rather than passing on it.

| ID | What it enforces | Where it runs | Required? |
|---|---|---|---|
| N1 to N4 | Guard tests over the source tree and workflows. Built in sibling PRs: see `tests/test_*` and their docstrings for what each guards | The `test` jobs in `ci.yml` (part of `task ci`) | Only as part of `test (3.11)`, `test (3.12)` |
| N5 | The PR body declares `Review tier: <0\|1\|2>` at least as high as the diff computes from the Tier 2 table in `.claude/defensive-profile.md`, plus a `Mythos:` line for tier 2. Also fails if the table is empty or lists a path that no longer exists. A PR authored by `dependabot[bot]` whose computed tier is 0 passes without a `Review tier:` line | `funnel.yml`, job `pr-checks` (`scripts/funnel/review_tier.py`) | No |
| N6 | A PR titled `fix...` ships a test that fails on the base commit and passes on head. A collection error on base does not count | `funnel.yml`, job `fails-on-base` (`scripts/funnel/fails_on_base.py`) | No |
| N7 | A PR that changes `src/` updates `CHANGELOG.md`, or only refreshes the checkpoint data file, or has `Changelog: none — <reason>` in the body | `funnel.yml`, job `pr-checks` (`scripts/funnel/changelog_or_reason.py`) | No |
| N8 | The PR title and body pass `scripts/check-no-private-links.py` in redacted mode (a squash merge copies the body into history). The private-names list is local, so that part never runs here | `funnel.yml`, job `pr-checks` (`scripts/funnel/pr_text_leaks.py`) | No |
| N9 | Every commit in the PR has `Signed-off-by:` (except a clean merge of the base, such as GitHub's "Update branch", which changes no line) and none has a Claude or anthropic.com `Co-Authored-By:` | `funnel.yml`, job `commit-trailers`, check name `commit trailers` (`scripts/funnel/commit_trailers.py`) | Yes: `commit trailers` |
| N10 | After a merge, the tree on main equals the tree of the PR head, and every required context passed on that head | `funnel.yml`, job `merged-tree`, on push to main (`scripts/funnel/merged_tree_equals_tested.py`) | No, and it cannot be: it runs after the merge, and on a PR it reports as skipped, which GitHub counts as passing |
| N11 | No scheduled workflow has failed its last three completed scheduled runs | Agent-run: `scripts/funnel/scheduled_lanes.py` with `gh` | No |
| N12 | Live branch protection equals `_REQUIRED_CHECKS` and the list in `scripts/post-public-flip.sh`. Needs an admin token | Agent-run: `scripts/funnel/protection_matches_pin.py` | No |
| N13 | A test that passes having run no assertion fails the session, unless pinned in `tests/expected_assertionless.py`. Built in a sibling PR: see `tests/conftest.py` | The test run, inside the `test` jobs | Only as part of `test (3.11)`, `test (3.12)` |

The ten required contexts today are `test (3.12)`, `test (3.11)`, `lint`,
`Scan for leaked secrets`, `Analyze (Python)`, `scan-pr / osv-scan`, `leak-scan`,
`counter-leg artifacts rebuild`, `proof lines` and `commit trailers`. The authoritative list is `_REQUIRED_CHECKS` in
`tests/test_ci_workflows_check_every_pr_base.py`.

Making an advisory check required changes three things in one PR: branch protection, `_REQUIRED_CHECKS`, and
the contexts list in `scripts/post-public-flip.sh`. The workflow that produces it must run on every PR with no
`paths:` filter. A required check that never reports blocks docs-only PRs forever.

What Layer 1 cannot see: whether a test asserts the right thing, whether a claim in prose is true, and whether
the PR body is honest. A passing N5 means the author declared a tier, not that the tier is right.

## Layer 2: the change-verdict skill

The `change-verdict` skill judges one PR in a fresh read-only session against a fixed rubric and returns one
PASS or FAIL with evidence. It never edits files and never pushes. It is pinned to a specific commit, so the
verdict names the exact head it read.

Its catch rate has not been measured. Until someone plants known defects in a sample of PRs and counts how
many it flags, treat a PASS as one more reader who found nothing, not as proof. It runs beside the Tier 1 Opus
review described in `.claude/defensive-profile.md`, never instead of it, and it does not replace the Tier 2
Mythos pass for a Tier 2 change.

## Layer 3: what needs the maintainer

An agent can prepare each of these, but only the maintainer decides or performs it:

- Merging a PR, force-pushing, deleting a remote branch, tagging, and publishing a release.
- Approving a publish, and running the checkpoint refresh (it needs a live node).
- Starting a Mythos run, and any other paid or sandbox run.
- Accepting a known risk, or deciding that an open finding stays open.
- Product, naming and tone calls: what a message says to users, what the project promises, what is deprecated.
- Deciding whether a disclosure embargo applies to an upstream vulnerability.
- Making an advisory check required, which means editing branch protection (admin only).

When an agent hands a PR to the maintainer it should say which checks ran on which commit, which are red, and
which of the items above are waiting.
