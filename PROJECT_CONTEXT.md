# PROJECT_CONTEXT

## Purpose

SENTINEL is a defensive static vulnerability scanner and a Claude Skill. It finds seven classes of injection and exposure flaws in PHP, Python, JavaScript and TypeScript, Java and Go, and pairs each finding with a fix.

## Stack

- Python 3.10 or newer, standard library only
- unittest for tests, ruff (pyflakes rules) for lint
- GitHub Actions CI: repo checks, tests, lint, gitleaks over full history

## Where things live

- Scanner: sentinel/. Skill: skill/SKILL.md and skill/references
- Benchmark: bench/ (corpus, ground truth, Gauntlet mutator, scripts). Numbers: BENCHMARKS.md
- Rules for agents: AGENTS.md. Limits: SCOPE.md and SECURITY.md. Decisions: DECISIONS.md. History: CHANGELOG.md

## Current state (2026-12-02)

- Maintained. Version 4.1.0. Last change 2026-09-29.
- 88 unit tests pass. Repo checks pass. gitleaks finds nothing outside the allowlisted fixtures.
- A July 2026 line of work (v5 to v9) sits on claude/sentinel-v* branches and never merged.
- The Netlify site sentinel-x-security is a July 2026 hand upload, not built from this repo.

## Next work

1. M2: add the v10 vibe rule pack to the scanner. Check: fixtures precision and recall >= 0.95, dev apps recall >= 0.80, Gauntlet-vibe retention >= 0.90, tag v10-rules-frozen.
2. M3: build skill v10 (gate, audit and fix modes, no questions, scanner evidence first, v9 ports). Check: audit mode recall >= 0.90 on dev apps, fix mode fail-then-pass rate 100%, 0 new findings after fixes.
3. M4: blind holdout and release. Check: 4 new apps made after the tag v10-rules-frozen, finish_check.py exits 0.
