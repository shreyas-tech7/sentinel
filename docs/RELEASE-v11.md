# SENTINEL v11.0.0 draft release notes

Status: draft. Do not publish without owner approval.

## What v11 adds over v10

- One agent gate command, MCP server, composite GitHub action, pre-commit hook and the renamed `sentinel` skill.
- Holdout coverage for 5 stacks, including stack apps and clean look-alikes. Rules froze at tag `v11-rules-frozen`.
- Proof and fix coverage for 14 V classes and 7 core classes, with a fail-then-pass proof test for every Critical/High fix.
- Fix safety guard: a finding stays open and logs why when its proof cannot run.
- A new 10-app S5 blind holdout across 5 stacks, with 2 apps per stack and labels written after the baseline blind scan finished.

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
6. Run `python scripts/finish_check.py` and `python scripts/finish_check_v11.py` to verify a checkout.

Scanner version: `4.1.0`. Rules frozen at `v11-rules-frozen`.
