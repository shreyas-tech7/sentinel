# GOAL.md: SENTINEL v11 S5 (blind holdout and draft release)

Read AGENTS.md before you do anything.

GOAL: A new 10-app blind holdout across 5 stacks with 2 apps per stack, at least 2 stacks not in the current bench, labels written only after the baseline blind scan finishes, SENTINEL recall >= 0.90 and precision >= 0.95, SENTINEL recall >= 3x combined free tools on the same holdout, label SHA256 recorded in `results/s5_blind.json`, gate under 10.0 seconds, and frozen rules unchanged. Release notes are a draft only.
FINISH WHEN: `python scripts/run_s5_checks.py` exits 0, `python scripts/finish_check.py` exits 0, `python scripts/finish_check_v11.py` exits 0 for the S2 + S3 + S4 + S5 scope, and all tests pass; PR merged under the MERGE RULE.
ROLE: execution assistant for Track S (SENTINEL), milestone S5 only. Judge: fresh sub-chat, same model family when no provider key is available.
CHECKS:
- blind holdout size 10 new apps, 5 stacks, 2 apps per stack, >= 2 new stacks (`node-express`, `python-django`), 10 clean look-alike files with 0 findings
- labels live in `bench/s5_blind/labels/labels.json`; label SHA256 `151c0db5e43271e813e1f9fb2a464643c7079b87ae02ca04a64ccb23135e7248` recorded in `results/s5_blind.json`; labels absent when the baseline blind scan ran
- baseline and after JSON with commands in `results/`; 28 TP / 0 FP / 0 FN, precision 1.0000, recall 1.0000, F1 1.0000
- free-tool comparison on the same holdout: semgrep, gitleaks, osv-scanner, trufflehog; combined 5 TP / 2 FP / 23 FN, combined recall 0.1786 and SENTINEL multiple 5.5991x (target >= 3x)
- `scripts/finish_check_v11.py` S5 scope: 10 apps, 5 stacks, 2 apps per stack, scores, 3x comparison, label hash, blind proof, frozen rules, README/BENCHMARKS/RELEASE-v11 values from JSON
- frozen rules unchanged against tag `v11-rules-frozen`; no detection file edit
- gate on the blind holdout apps: 0.306 s
- draft `docs/RELEASE-v11.md` and unpublished GitHub draft release 490813257 for `v11.0.0` only if a tag can be made without publishing
STOP RULES:
- One change per loop. Verify. Keep or revert. One row in DECISIONS.md under Build log.
- Same error 3 times: write FOOTGUNS.md and HANDOVER.md, stop that item and report.
- Wait for the owner for publish, post, pay, delete, production secrets, sign-ups: list under MANUAL STEPS and continue. Never publish a release, never move or delete an existing tag, never force-push.
- Open one PR to main from branch `v11/s5-holdout`; merge only under the MERGE RULE. Never weaken a rule or test to raise a score.

---

## Previous milestone (v11 S4, merged)

GOAL: Every Critical/High class SENTINEL reports has a fixer and a proof test, all 14 V classes V01 to V14 have a fixer on the stack where they occur, fix mode covers all 8 apps across 5 stacks, the proof guard never marks a finding fixed when its proof test cannot run, and the end-to-end gate on the 8-app bench stays under 10.0 seconds. Result: merged in PR #11 at `60045bd9bc48ef88434387af9c69f37d347e6b2a`; fix 39/39, proof 39/39, 21 classes, gate 0.357s, holdout 41 TP / 1 FP / 0 FN, main checks 3/3 green; tag `v11-rules-frozen` unchanged.

---

## Previous milestone (v11 S3, merged)

GOAL: Add rule coverage for at least five stacks, add stack apps and clean look-alikes, freeze the rules at tag `v11-rules-frozen`. Result: merged in PR #10 at `9fbb503f188aa4f0859d29f84a22cfc2695612dc`; holdout 41 TP / 1 FP / 0 FN (P 0.9762, R 1.0000), combined tools 0.2683, SENTINEL 3.7272x; fix 31/31; main checks 3/3 green.

---

## Previous milestone (v11 S2, merged)

GOAL: Close the two blind-holdout misses from v10 without weakening tests or labels: ho-04 V07 (`ticket_id` update with no owner check) and ho-04 V03 (`FOR UPDATE USING (true)` with no WITH CHECK). Rule ids and versions unchanged; `bench/corpus` and `bench/vibe` untouched.
Result: merged in PR #9 at `afc0b353592e9e46f0492beeaaa288ead96e1b41`; holdout 33 TP, 1 FP, 0 FN (P 0.97, R 1.00), combined tools 0.12, SENTINEL 8.25x; fix 31/31; main checks 3/3 green.

## Previous milestone (v11 S1, merged)

GOAL: one command for agents: `sentinel gate <path>` with CLI (`gate`, `scan`, `fix --proof`, `explain`), MCP server (`python -m sentinel.mcp`, 5 tools), composite action, skill `sentinel`, pre-commit hook, AGENTS.md snippet and Python API. Rule detection logic frozen.
Result: merged at `f8aaeb68b7a8fa6d15dbfcc6c1f835a0cb1c1251` (PR #8); 182 unit tests, 18 validation tests, MCP smoke pass, action seeded exit 1 / clean exit 0, judge 5/5 YES (same model family).

## Previous milestone (v10, merged)

GOAL: SENTINEL finds at least 90% of the labeled flaws in a blind holdout of AI-generated Next.js + Supabase apps, with precision of at least 0.90. Its recall is at least 2x the combined recall of Semgrep, gitleaks and osv-scanner on the same files. Every fix it writes in fix mode ships with a test that fails before the fix and passes after it.
FINISH WHEN: `python scripts/finish_check.py` exits 0.
Result: holdout precision 1.00, recall 0.94, 7.75x combined tools recall, fix 30/30 with fail-then-pass, 182 unit tests, 18 validation tests. Merged on main at 10.0.0; the two misses were assigned to S2.
