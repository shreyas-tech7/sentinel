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

- Maintained. Version 4.1.0. M1 (vibebench and baseline) is merged; M2 (vibe rule pack) is on branch v10/m2-vibe-rules.
- 138 unit tests pass. Repo checks pass. gitleaks finds nothing outside the allowlisted fixtures.
- M2 results: fixtures P/R 1.00/1.00; dev apps P/R 1.00/0.95; old corpus 1.00/1.00 unchanged; DVWA unchanged (18 TP, 0 FP, 5 FN); Gauntlet-vibe retention 1.00; one app scan about 0.04 s. See bench/vibe/M2-RESULTS.md and bench/vibe/BASELINE.md.
- A July 2026 line of work (v5 to v9) sits on claude/sentinel-v* branches and never merged.
- The Netlify site sentinel-x-security is a July 2026 hand upload, not built from this repo.

## Next work

1. M3: build skill v10 (gate, audit and fix modes, no questions, scanner evidence first, v9 ports). Check: audit mode recall >= 0.90 on dev apps, fix mode fail-then-pass rate 100%, 0 new findings after fixes.
2. M4: blind holdout and release. Check: 4 new apps made after the tag v10-rules-frozen, finish_check.py exits 0.
