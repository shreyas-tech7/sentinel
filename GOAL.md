# GOAL.md: SENTINEL v10

Read AGENTS.md before you do anything.

GOAL: SENTINEL finds at least 90% of the labeled flaws in a blind holdout of AI-generated Next.js + Supabase apps, with precision of at least 0.90. Its recall is at least 2x the combined recall of Semgrep, gitleaks and osv-scanner on the same files. Every fix it writes in fix mode ships with a test that fails before the fix and passes after it.
FINISH WHEN: `python scripts/finish_check.py` exits 0.
ROLE: execution assistant. JUDGE: hostile judge from a different model family.

MILESTONES
1. M1 vibebench and baseline | check: tests pass, scorer runs, BASELINE.md equals the JSON, no scanner rule changed
2. M2 vibe rule pack in the scanner | check: fixtures precision and recall >= 0.95, dev apps recall >= 0.80, Gauntlet-vibe retention >= 0.90, tag v10-rules-frozen
3. M3 skill v10 (gate, audit and fix modes, no questions, scanner evidence first, v9 ports) | check: audit mode recall >= 0.90 on dev apps, fix mode fail-then-pass rate 100%, 0 new findings after fixes
4. M4 blind holdout and release | check: 4 new apps made after the tag v10-rules-frozen, finish_check.py exits 0

LOOP RULES
- One change per loop. Verify. Keep or revert. One row in DECISIONS.md.
- Never fix files in bench/corpus or bench/vibe. They are labeled test data.
- Never weaken a check or edit a test to make it pass.
- Same error 3 times: stop, write it in FOOTGUNS.md, write HANDOVER.md.
- Never merge. Open one PR per milestone.

STOP WHEN: FINISH WHEN passes, or the same error fails 3 times, or a limit hits (write HANDOVER.md), or a step needs merge, publish, delete or pay.
