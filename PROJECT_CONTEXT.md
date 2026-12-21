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

- Maintained. Release version 10.0.0 on main. Milestone S1 (gate for agents) is on branch `v11/s1-gate`: stdlib CLI (`sentinel gate|scan|fix|explain`), MCP server (`python -m sentinel.mcp`, 5 tools), composite action (`action.yml`), skill named `sentinel`, pre-commit hook, AGENTS.md snippet and Python API (`from sentinel import gate`). The detection logic (7 taint rules, 14 vibe rules, taint model, scanner, model, advisories) stays frozen at tag `v10-rules-frozen`; `sentinel.__version__` still reports 4.1.0.
- 179 unit tests and 18 validation tests pass. `python scripts/run_s1_checks.py` writes `results/s1_checks.json`; `python scripts/finish_check.py` exits 0. Repo checks pass. gitleaks finds nothing outside the allowlisted fixtures.
- M2 dev results: fixtures P/R 1.00/1.00; dev apps P/R 1.00/0.95. M3 skill: audit recall 0.9474, precision 1.0000; fix 8/8 on four dev apps.
- M4 blind holdout: 4 fresh apps, 33 certified labels, sha256 manifest; SENTINEL precision 1.00, recall 0.94 (31 TP, 0 FP, 2 FN); combined semgrep+gitleaks+osv-scanner recall 0.12 (4 TP, 0 FP, 29 FN), SENTINEL 7.75x; fix mode 30/30 Critical/High fixed, fail-then-pass 30/30, 0 new findings. Results: results/vibebench_holdout.json and results/headtohead_holdout.json. Gate: python scripts/finish_check.py.
- A July 2026 line of work (v5 to v9) sits on claude/sentinel-v* branches and never merged.
- The Netlify site sentinel-x-security is a July 2026 hand upload, not built from this repo.

## Next work

1. Merge the S1 PR (`v11/s1-gate`) to main when its checks and judge pass.
2. S2 (scanner unfreeze): fix the two blind-holdout misses — ho-04 V07 `ticket_id` update with no owner check and ho-04 V03 `FOR UPDATE USING (true)` with no WITH CHECK — without weakening existing tests or labels, then re-run the benchmark and holdout scripts.
3. Later, V1 and Track T depend on S1: use `sentinel gate`, the MCP server and `from sentinel import gate`.
