# GOAL.md: SENTINEL v11 S4 (proof and fix)

Read AGENTS.md before you do anything.

GOAL: Every Critical/High class SENTINEL reports has a fixer and a proof test, all 14 V classes V01 to V14 have a fixer on the stack where they occur, fix mode covers all 8 apps across 5 stacks, the proof guard never marks a finding fixed when its proof test cannot run, and the end-to-end gate on the 8-app bench stays under 10.0 seconds. Keep holdout recall 1.0000, precision >= 0.9706, and SENTINEL recall >= 3.73x the combined free tools. Rules stay frozen at tag `v11-rules-frozen`.
FINISH WHEN: `python scripts/run_s4_checks.py` exits 0, `python scripts/finish_check.py` exits 0, `python scripts/finish_check_v11.py` exits 0 for the S2 + S3 + S4 scope, and all tests pass; PR merged under the MERGE RULE.
ROLE: execution assistant for Track S (SENTINEL), milestone S4 only. Judge: fresh sub-chat, same model family when no provider key is available.
CHECKS:
- fix coverage per class V01 to V14 and for the seven core classes across the 5 benchmark stacks
- proof per Critical/High fix recorded as failing-before/passing-after in `tests/test_s4_fix_coverage.py` and `results/s4_checks.json`
- unproven-fix guard: proof not run or failed keeps the finding open and logs the reason; test in `tests/test_s4_fix_coverage.py`
- gate timing on the 8-app bench recorded in `results/s4_gate_timing.json` under 10.0 seconds
- frozen-rules check: no detection path changed against tag `v11-rules-frozen`
- holdout precision/recall and 3x comparison unchanged; README and BENCHMARKS values come from result JSON
STOP RULES:
- One change per loop. Verify. Keep or revert. One row in DECISIONS.md under Build log.
- Same error 3 times: write FOOTGUNS.md and HANDOVER.md, stop that item and report.
- Wait for the owner for send, post, pay, delete, publish, production secrets, sign-ups: list under MANUAL STEPS and continue.
- Open one PR to main from branch `v11/s4-proof`; merge only under the MERGE RULE. Never force-push and never move or delete an existing tag.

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
