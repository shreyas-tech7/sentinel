# PROJECT_CONTEXT

## Purpose

SENTINEL is a defensive static vulnerability scanner and a Claude Skill. It finds seven classes of injection and exposure flaws in PHP, Python, JavaScript and TypeScript, Java and Go, and pairs each finding with a fix. Since v10 M2 it also carries a 14-rule vibe pack (SENT-VIBE-01 to SENT-VIBE-14) for Next.js + Supabase flaws, see bench/vibe/M2-RESULTS.md.

## Stack

- Python 3.10 or newer, standard library only
- unittest for tests, ruff (pyflakes rules) for lint
- GitHub Actions CI: repo checks, tests, lint, gitleaks over full history

## Where things live

- Scanner and agent interfaces: sentinel/ (gate, fix, explain, sarif, cli, mcp), scripts/action_gate.py, action.yml, pyproject.toml. Skill: skill/SKILL.md (name `sentinel`) and skill/references
- Benchmark: bench/ (corpus, ground truth, Gauntlet mutator, scripts). Numbers: BENCHMARKS.md
- Rules for agents: AGENTS.md. Limits: SCOPE.md and SECURITY.md. Decisions: DECISIONS.md. History: CHANGELOG.md

## Current state (2026-12-21)

- Maintained. Release version 10.0.0 on main. S1 (gate for agents) and S2 (scanner accuracy) are merged, and S3 (stack coverage) is on branch `v11/s3-coverage`: stdlib CLI (`sentinel gate|scan|fix|explain`), MCP server (`python -m sentinel.mcp`, 5 tools), composite action (`action.yml`), skill named `sentinel`, pre-commit hook, AGENTS.md snippet and Python API (`from sentinel import gate`). The rule set stays at 7 taint and 14 vibe rules; S2 unfroze only the detection files needed for the two holdout misses, and S3 extends existing rule ids for framework sinks/sources and adds stack assets under `bench/stacks/`. `sentinel.__version__` still reports 4.1.0.
- 207 unit tests and 18 validation tests pass. `python scripts/run_s1_checks.py` writes `results/s1_checks.json`; `python scripts/run_s2_checks.py` writes `results/s2_checks.json`; `python scripts/run_s3_checks.py` writes `results/s3_checks.json`, README S3 keys and the BENCHMARKS S3 block from JSON; `python scripts/finish_check.py` and `python scripts/finish_check_v11.py` (S2 + S3 scope) exit 0. Repo checks pass. gitleaks finds nothing outside the allowlisted fixtures.
- M2 dev results: fixtures P/R 1.00/1.00; dev apps P/R 1.00/0.95 (re-run after S2 with the same numbers). M3 skill: audit recall 0.9474, precision 1.0000; fix 8/8 on four dev apps.
- Blind holdout after S3: 8 fresh apps across 5 stacks (Next.js + Supabase, Python + Flask, PHP + Laravel, Java + Spring Boot, Go + net/http), 41 certified labels, sha256 manifests; SENTINEL precision 0.98, recall 1.00 (41 TP, 1 FP, 0 FN); combined semgrep+gitleaks+osv-scanner+trufflehog recall 0.27 (11 TP, 4 FP, 30 FN), SENTINEL 3.73x; fix mode on M4 apps 31/31 Critical/High fixed, fail-then-pass 31/31, 0 new findings, 4/4 apps; every clean look-alike in the new stacks has 0 findings. S3 baseline before the new stacks (4 apps, 33 labels: precision 0.97, recall 1.00, 33 TP, 1 FP, 0 FN, combined 0.12 / 8.25x) is kept in `results/s3_baseline_*`; S2 baseline in `results/s2_baseline_*`. Results: results/vibebench_holdout.json, results/headtohead_holdout.json, results/s3_checks.json. Gate: python scripts/finish_check.py and python scripts/finish_check_v11.py; open PR on `v11/s3-coverage`.
- A July 2026 line of work (v5 to v9) sits on claude/sentinel-v* branches and never merged.
- The Netlify site sentinel-x-security is a July 2026 hand upload, not built from this repo.

## Next work

1. S3 is ready for hostile judge and merge under `v11/s3-coverage`; `finish_check_v11.py` covers S2 + S3 scope. The cross-family judge in TITAN-Runner still needs a provider key from the owner.
2. After merge and green main, freeze rules with annotated tag `v11-rules-frozen` on the merge commit.
3. Later, S4 and V1/Track T build on the merged gate interfaces and frozen rules: use `sentinel gate`, the MCP server and `from sentinel import gate`.
