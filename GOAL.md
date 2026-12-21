# GOAL.md: SENTINEL v11 S2 (scanner accuracy)

Read AGENTS.md before you do anything.

GOAL: Close the two blind-holdout misses from v10 without weakening tests or labels: ho-04 V07 (`ticket_id` update with no owner check) and ho-04 V03 (`FOR UPDATE USING (true)` with no WITH CHECK). Test-first, generalise the rules, keep stdlib Python only, keep rule ids and versions unchanged, and keep `bench/corpus` and `bench/vibe` untouched.
FINISH WHEN: `python scripts/run_s2_checks.py` exits 0, `python scripts/finish_check.py` exits 0, `python scripts/finish_check_v11.py` exits 0 for the S2 scope, and all tests pass.
ROLE: execution assistant for Track S (SENTINEL), milestone S2 only. Judge: fresh sub-chat, same model family (cross-family judge in TITAN-Runner waits for an owner provider key).
CHECKS:
- baseline recorded first in `results/s2_baseline_*.json`; after JSON in `results/vibebench_holdout.json` and `results/headtohead_holdout.json`; both copied in `results/`
- holdout recall >= 0.90 and precision >= 0.95; recall >= 3x combined recall of semgrep + gitleaks + osv-scanner + trufflehog
- a failing-then-passing test for each miss (`tests/test_s2_rules.py`), no label edited, no test weakened, no allow-list hiding the miss
- a proof test for each Critical/High fix; gate verdict under 10 seconds
- README numbers equal result JSON; no secret; SCOPE.md and SECURITY.md rules kept
STOP RULES:
- One change per loop. Verify. Keep or revert. One row in DECISIONS.md.
- Same error 3 times: write FOOTGUNS.md and HANDOVER.md, stop that item and report.
- Wait for the owner for send, post, pay, delete, publish, production secrets, sign-ups: list under MANUAL STEPS and continue.
- Open one PR to main from branch `v11/s2-scanner`; merge only under the MERGE RULE. Never push to main directly.

---

## Previous milestone (v11 S1, merged)

GOAL: one command for agents: `sentinel gate <path>` with CLI (`gate`, `scan`, `fix --proof`, `explain`), MCP server (`python -m sentinel.mcp`, 5 tools), composite action, skill `sentinel`, pre-commit hook, AGENTS.md snippet and Python API. Rule detection logic frozen.
Result: merged at `f8aaeb68b7a8fa6d15dbfcc6c1f835a0cb1c1251` (PR #8); 182 unit tests, 18 validation tests, MCP smoke pass, action seeded exit 1 / clean exit 0, judge 5/5 YES (same model family).

## Previous milestone (v10, merged)

GOAL: SENTINEL finds at least 90% of the labeled flaws in a blind holdout of AI-generated Next.js + Supabase apps, with precision of at least 0.90. Its recall is at least 2x the combined recall of Semgrep, gitleaks and osv-scanner on the same files. Every fix it writes in fix mode ships with a test that fails before the fix and passes after it.
FINISH WHEN: `python scripts/finish_check.py` exits 0.
Result: holdout precision 1.00, recall 0.94, 7.75x combined tools recall, fix 30/30 with fail-then-pass, 182 unit tests, 18 validation tests. Merged on main at 10.0.0; the two misses were assigned to S2.
