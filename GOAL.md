# GOAL.md: SENTINEL v11 S1 (gate for agents)

Read AGENTS.md before you do anything.

GOAL: An agent can call SENTINEL with one command: `sentinel gate <path>` exits 0 pass, 1 block, 2 error, with a stdlib CLI (`gate`, `scan`, `fix --proof`, `explain`), MCP server (`python -m sentinel.mcp`, 5 tools), composite GitHub Action (blocks a seeded vulnerable PR and passes a clean PR), skill named `sentinel`, pre-commit hook, AGENTS.md snippet and Python API `from sentinel import gate`. Rule detection logic stays frozen (7 taint + 14 vibe rules).
FINISH WHEN: `python scripts/run_s1_checks.py` exits 0, `python scripts/finish_check.py` exits 0, all tests pass.
ROLE: execution assistant for Track S (SENTINEL), milestone S1 only. Judge: fresh sub-chat, same model family.
CHECKS:
- unit tests and validation tests pass (real counts in results/s1_checks.json)
- MCP smoke test: initialize, tools/list, tools/call on fixtures
- action fixture run: seeded vulnerable PR exit 1, clean PR exit 0
- finish_check.py exits 0
- no test weakened, no label edited, no secret, README numbers equal results/s1_checks.json
- SCOPE.md and SECURITY.md rules kept: scan only the owner's repos and local fixtures
STOP RULES:
- One change per loop. Verify. Keep or revert. One row in DECISIONS.md.
- Never edit bench/corpus or bench/vibe. Never change the 7 taint or 14 vibe detection rules in S1.
- Same error 3 times: write FOOTGUNS.md and HANDOVER.md, stop that item and report.
- Wait for the owner for send, post, pay, delete, publish, production secrets, sign-ups: list under MANUAL STEPS and continue.
- Open one PR to main from branch v11/s1-gate; merge only under the MERGE RULE (green checks, tests pass, judge yes, security gate, no weakening, repo rules kept). Never push to main directly.

---

## Previous milestone (v10, merged)

GOAL: SENTINEL finds at least 90% of the labeled flaws in a blind holdout of AI-generated Next.js + Supabase apps, with precision of at least 0.90. Its recall is at least 2x the combined recall of Semgrep, gitleaks and osv-scanner on the same files. Every fix it writes in fix mode ships with a test that fails before the fix and passes after it.
FINISH WHEN: `python scripts/finish_check.py` exits 0.
Result: holdout precision 1.00, recall 0.94, 7.75x combined tools recall, fix 30/30 with fail-then-pass, 152 unit tests, 18 validation tests. Merged on main at 10.0.0.
