<!--
Thanks for sending a PR! Fill in what's relevant and delete the rest.
Keep it short — reviewers prefer a clear "why" over a long checklist.
-->

<!-- Read by the advisory checks in scripts/funnel/ (.claude/verification-funnel.md). Keep these three lines. -->
Review tier: <0|1|2>
Mythos: <requested | not needed: reason>
Changelog: <updated | none — reason>

(Mythos is needed for Tier 2 only; the tier comes from `.claude/defensive-profile.md`.)

## Summary

<!-- One or two sentences: what does this change and why? -->

## Type of change

- [ ] Bug fix
- [ ] Feature
- [ ] Documentation
- [ ] Refactor (no behavior change)
- [ ] Test (only)
- [ ] Build / packaging
- [ ] CI
- [ ] Chore

## Testing performed

<!-- How did you verify this works? `pytest`, a specific test, manual repro, etc. -->

## Proof

<!--
Write both lines outside this comment, each on one line:

Running-app proof: PASS (<where the evidence is>)
Real-model proof: PASS (<where the evidence is>)

Either one may instead read:
  not applicable (<reason>)
  waived by the maintainer   (only when the maintainer waived that proof by name)
-->

## Checklist

- [ ] Commits are signed off via DCO (`git commit -s`)
- [ ] Tests added or updated for the change
- [ ] Docs updated if public API or behavior changed
- [ ] CHANGELOG updated if this is user-facing
- [ ] No secrets, private keys, mnemonics, or credentials in the diff
