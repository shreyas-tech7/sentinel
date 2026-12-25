## Summary
<!-- One or two sentences: what changes and why. -->

## Linked issue
<!-- Closes #<number> (or "No issue" with a short reason). -->

## What changed
<!-- Files and behavior changed. Note any docs or catalog updates. -->

## Tests run
Paste the exact commands and the real result. Do not edit or shorten the output.
- [ ] `python -m unittest discover -s tests` — result:
- [ ] `python -m unittest discover -s validation` — result:
- [ ] `python scripts/check_repo.py` — result:
- [ ] `ruff check --isolated --select F sentinel scripts tests validation` — result:
- [ ] `python -m sentinel gate . --changed-only origin/main` — result:
- [ ] Benchmark rerun (if rules or scanner changed) — command and result:

If you did not run a check, say so and why.

## AI help statement (required)
Every PR must state AI help, including the owner's PRs. Check one:
- [ ] I used no AI help.
- [ ] I used AI help. Tool(s) and what part it helped with:

Confirm:
- [ ] I reviewed every line myself, including AI-written lines.
- [ ] I can explain every line in review.
- [ ] I did not send secrets, private code, or third-party data to an AI tool.
- [ ] The owner's AI help, if any, is stated above.

## No weakened checks (required)
- [ ] I did not weaken, delete, skip, or xfail any test, assertion, or fixture.
- [ ] I did not weaken lint, repo checks, CI checks, or the gate.
- [ ] I did not suppress or hide a finding to make a check pass.
- [ ] I did not edit benchmark labels or manifests to improve a number.
- [ ] If I changed scanner rules or detection behavior, the benchmark was rerun and
      the before/after numbers are in this PR.

## Checklist
- [ ] One focused change; I did not mix unrelated edits.
- [ ] Docs and tests are updated where behavior changed.
- [ ] No `.env` file, secret, or real credential is staged.
- [ ] Defensive use only; no live third-party target was scanned.
- [ ] I understand the merge rule: squash merge by the owner only, after all
      checks and the owner's judge review pass.
