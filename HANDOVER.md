# HANDOVER.md

## S5 open item (PR #12, branch v11/s5-holdout)

PR #12 is open. Do not merge until the owner resolves the item below and the hostile judge gives all YES.

Hostile judge rounds 1, 2 and 3:
- Round 1: items 2, 3, 4, 5, 7 YES. Item 1 NO (2 stacks had 1 app and a scratch fixture-shape scan ran before baseline). Item 6 NO (draft release not created yet).
- Round 1 fixes: created unpublished GitHub draft release 490813257 for tag v11.0.0 targeting main. No tag exists yet. Kept existing V-class tool map plus S3 core rules in the free-tool comparison. Fixed ruff F841. Hosted CI 3/3 green.
- Round 2: items 2, 3, 4, 5, 6, 7 YES. Item 1 NO: 8 apps across 5 stacks cannot give at least 2 apps per stack because 5 x 2 = 10. The holdout has 8 apps and 5 stacks, with 1 app each in php-laravel and go-nethttp.
- Round 2 fixes: D-018 draft-release and gate-time text corrected; FOOTGUNS.md and HANDOVER.md open item added; hosted CI 3/3 green.
- Round 3 (second re-judge): items 2, 3, 4, 5, 6, 7 YES. Item 1 still NO for the same impossible 8-app vs 2-per-stack conflict. PR #12 stays open.

Exact next step for the owner or a new sub-chat:
1. Choose one reading of the S5 brief. Option A is to keep the 8-app holdout across 5 stacks with 2 stacks at 1 app, as recorded in ASSUMPTIONS and D-018. Option B is to add 2 apps (one php-laravel, one go-nethttp) for 10 apps total, then regenerate labels, baseline raw scan, baseline/after JSON, tools JSON, README, BENCHMARKS and RELEASE notes. If Option B is chosen, write a new unfreeze decision only if a rule must change. Do not edit detection files unless the owner unfreezes first.
2. Re-run `python scripts/run_s5_checks.py`, `python scripts/finish_check.py` and `python scripts/finish_check_v11.py`.
3. Run one fresh hostile judge with only the S5 milestone rubric, the PR diff and the draft report. Merge only when all rubric checks are YES and CI is green under the MERGE RULE.
4. Never publish the draft release from this run. Draft release 490813257 is unpublished. Tag v11.0.0 does not exist. Publishing later creates it from main.

Do not weaken a check or test to raise a score. Never move or delete tag v11-rules-frozen.

## Next milestone

S6: guard the owner repos. Run the agent gate on owner repositories and wire the pre-commit hook and composite action there.
