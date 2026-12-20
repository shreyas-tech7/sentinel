# PROJECT_CONTEXT

## Purpose

SENTINEL is a defensive static vulnerability scanner and a Claude Skill. It finds seven classes of injection and exposure flaws in PHP, Python, JavaScript and TypeScript, Java and Go, and pairs each finding with a fix. Since v10 M2 it also carries a 14-rule vibe pack (SENT-VIBE-01 to SENT-VIBE-14) for Next.js + Supabase flaws, see bench/vibe/M2-RESULTS.md.

## Stack

- Python 3.10 or newer, standard library only
- unittest for tests, ruff (pyflakes rules) for lint
- GitHub Actions CI: repo checks, tests, lint, gitleaks over full history

## Where things live

- Scanner: sentinel/. Skill: skill/SKILL.md and skill/references
- Benchmark: bench/ (corpus, ground truth, Gauntlet mutator, scripts). Numbers: BENCHMARKS.md
- Rules for agents: AGENTS.md. Limits: SCOPE.md and SECURITY.md. Decisions: DECISIONS.md. History: CHANGELOG.md

## Current state (2026-12-20)

- Maintained. Release version 10.0.0. M1, M2 and M3 are merged on main; M4 (blind holdout, release prep) is on branch v10/m4-release. `sentinel/` stays frozen at tag `v10-rules-frozen` and reports __version__ 4.1.0.
- 152 unit tests and 18 validation tests pass. Repo checks pass. gitleaks finds nothing outside the allowlisted fixtures.
- M2 dev results: fixtures P/R 1.00/1.00; dev apps P/R 1.00/0.95. M3 skill: audit recall 0.9474, precision 1.0000; fix 8/8 on four dev apps.
- M4 blind holdout: 4 fresh apps, 33 certified labels, sha256 manifest; SENTINEL precision 1.00, recall 0.94 (31 TP, 0 FP, 2 FN); combined semgrep+gitleaks+osv-scanner recall 0.12 (4 TP, 0 FP, 29 FN), SENTINEL 7.75x; fix mode 30/30 Critical/High fixed, fail-then-pass 30/30, 0 new findings. Results: results/vibebench_holdout.json and results/headtohead_holdout.json. Gate: python scripts/finish_check.py.
- A July 2026 line of work (v5 to v9) sits on claude/sentinel-v* branches and never merged.
- The Netlify site sentinel-x-security is a July 2026 hand upload, not built from this repo.

## Next work

1. Merge PR v10/m4-release after CI is green, then publish the 10.0.0 release (not done in M4).
2. Scanner rule gaps found by the blind holdout (V07 ticket id, V03 UPDATE policy without WITH CHECK) are recorded in BENCHMARKS.md and FOOTGUNS.md for a future scanner version; sentinel/ is frozen for v10.
