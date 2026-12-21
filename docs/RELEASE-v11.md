# SENTINEL v11.0.0 draft release notes

Status: draft. Do not publish without owner approval.

## What v11 adds over v10

- One agent gate command, MCP server, composite GitHub action, pre-commit hook and the renamed `sentinel` skill.
- Holdout coverage for 5 stacks, including stack apps and clean look-alikes. Rules froze at tag `v11-rules-frozen`.
- Proof and fix coverage for 14 V classes and 7 core classes, with a fail-then-pass proof test for every Critical/High fix.
- Fix safety guard: a finding stays open and logs why when its proof cannot run.
- A new 10-app S5 blind holdout across 5 stacks, with 2 apps per stack and labels written after the baseline blind scan finished.
- S6 guard for owner repos: composite action `action/action.yml`, root `pre-commit-hooks.yaml`, `sentinel install-hook`, `docs/AGENT-GATE.md`, read-only owner audit and an open wiring PR on `shreyas-tech7/agentqueue` (#30).

## S5 blind holdout

Stack shape: 10 apps across 5 stacks, 2 apps per stack minimum (go-nethttp 2, nextjs-supabase 2, node-express 2, php-laravel 2, python-django 2). Command: `python scripts/run_s5_checks.py`.
Labels file: `bench/s5_blind/labels/labels.json`. SHA256: `151c0db5e43271e813e1f9fb2a464643c7079b87ae02ca04a64ccb23135e7248`.

Command: `python scripts/run_s5_checks.py`. Baseline scan command: `python -m sentinel scan bench/s5_blind/apps --json results/s5_baseline_raw.json`. After scan command: `python -m sentinel scan bench/s5_blind/apps --json results/s5_after_raw.json`.

Result: 28 TP, 0 FP, 0 FN. Precision 1.0000, recall 1.0000, F1 1.0000.
Baseline score: 28 TP, 0 FP, 0 FN. Precision 1.0000, recall 1.0000.

| App | Stack | Labels | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| s5-ne-01 | node-express | 1 | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| s5-ne-02 | node-express | 1 | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| s5-dj-01 | python-django | 1 | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| s5-dj-02 | python-django | 1 | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| s5-nx-01 | nextjs-supabase | 10 | 10 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| s5-nx-02 | nextjs-supabase | 10 | 10 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| s5-php-01 | php-laravel | 1 | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| s5-go-01 | go-nethttp | 1 | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| s5-php-02 | php-laravel | 1 | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| s5-go-02 | go-nethttp | 1 | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |

S2/S3 8-app holdout: 41 TP, 1 FP, 0 FN; precision 0.98, recall 1.00, F1 0.99. Command: `python bench/run_holdout.py`.

## Free tool comparison on the S5 blind holdout

Combined free tools (semgrep + gitleaks + osv-scanner + trufflehog, union): 5 TP, 2 FP, 23 FN. Precision 0.7143, recall 0.1786.
SENTINEL recall is 1.0000 vs combined 0.1786, a 5.5991x multiple. Target is 3x or better. Command: `python scripts/run_s5_checks.py`.

## Fix coverage

21 classes: 14 V classes V01..V14 and 7 core classes. 39/39 Critical/High fixes on 8 apps across 5 stacks, 39/39 proof tests passed, 0 new findings. Command: `python bench/run_holdout.py` and `python scripts/run_s4_checks.py`.

## Gate time

S4 8-app bench gate: 0.357 s. Command: `python scripts/run_s4_checks.py` (gate command `python -m sentinel gate <staged 8-app bench copy of bench/vibe/holdout/apps + bench/stacks/apps>`).
S5 blind holdout gate: 0.306 s. Command: `python -m sentinel gate bench/s5_blind/apps`.

## Owner repo guard (S6)

Composite action: `action/action.yml` with inputs `path` (default `.`), `changed-only` (default `false`), `fail-on` (default `high`), `python-version` (default `3.11`), `version` (pip install target, default this repo at the called action ref) and `report` (default `sentinel-report.json`). Outputs: `findings` and `blocked`. Test: `python -m unittest tests.test_s6_guard -v`.

Pre-commit hook: root `pre-commit-hooks.yaml` defines `sentinel-gate` with `language: python`, `entry: sentinel gate`, `pass_filenames: true` and `types: [text]`. Install with `sentinel install-hook --pre-commit` or `sentinel install-hook --plain`. The plain hook backs up an existing hook as `.git/hooks/.pre-commit.sentinel-backup`. Agent brief: `docs/AGENT-GATE.md`. False positives need an exact `.sentinelignore` line `path/to/file:line RULE_ID`.

Read-only owner audit command: `python scripts/run_owner_audit.py`. Raw JSON: `results/s6_owner_audit/`. Table: `docs/OWNER-AUDIT.md`. Five rows:

| Repo | Seconds | Critical | High | Medium | Low | Findings by class | Top class |
|---|---:|---:|---:|---:|---:|---|---|
| shreyas-tech7/agentqueue | 0.557 | 0 | 2 | 0 | 0 | hardcoded_secrets: 2 | hardcoded_secrets |
| shreyas-tech7/toolshape | 0.629 | 0 | 2 | 0 | 0 | hardcoded_secrets: 2 | hardcoded_secrets |
| shreyas-tech7/malicious-url-detector | 0.591 | 0 | 2 | 0 | 0 | hardcoded_secrets: 1, vibe_rls_open: 1 | hardcoded_secrets |
| shreyas-tech7/tracefault | 0.526 | 0 | 1 | 0 | 0 | path_traversal: 1 | path_traversal |
| shreyas-tech7/gatedmind | 0.712 | 0 | 5 | 0 | 0 | hardcoded_secrets: 4, ssrf: 1 | hardcoded_secrets |

Wiring proof: open PR https://github.com/shreyas-tech7/agentqueue/pull/30 on branch `sentinel/s6-hook` adds only `.pre-commit-config.yaml` and one README comment line. The owner merges it. Gate on that PR diff: exit 0, verdict pass, 0 findings in the changed files. No other owner repo was changed.

## Known limits

- Fix mode auto-fixes Critical and High findings only. Medium V03, V11 and V13 fixers exist and have proof tests.
- Rules are frozen at `v11-rules-frozen`. This release does not change detection rules.
- The S5 blind holdout has 28 planted labels on 10 apps across 5 stacks, 2 apps per stack. It is a new sample, not a guarantee for every stack or coding style.
- No paid API is used and the scanner makes no network call at scan time.
- The hostile judge uses the same model family because no cross-family provider key is available.
- Labels in `bench/s5_blind/apps` are deliberate vulnerable test data. Do not deploy these apps.

## Upgrade steps

1. Fetch the release commit and tag `v11.0.0`.
2. Use `python -m sentinel gate <path>` or `sentinel gate . --changed-only origin/main` in local checks.
3. Use `python -m sentinel fix <path> --write` for Critical/High fixes with proof checks.
4. Start the MCP server with `python -m sentinel.mcp` if your agent client uses MCP.
5. Reinstall the agent skill with `npx -y skills add shreyas-tech7/sentinel --skill sentinel` if you use the skill.
6. Install the pre-commit hook with `sentinel install-hook --pre-commit` or `sentinel install-hook --plain`, or call `shreyas-tech7/sentinel/action@<tag>` in CI.
7. Run `python scripts/finish_check.py` and `python scripts/finish_check_v11.py` to verify a checkout.

Scanner version: `4.1.0`. Rules frozen at `v11-rules-frozen`.
