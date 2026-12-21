# HANDOVER.md

## S5 Option B update (PR #12, branch v11/s5-holdout)

The owner chose Option B for the S5 brief conflict. The blind holdout now has 10 apps across 5 stacks with 2 apps per stack. The prior open item is resolved by D-019.

New apps:
- `s5-php-02` CrateTrack (php-laravel): planted command injection in `routes/api.php` line 8, clean `SafeCrateController.php` and `config/warehouse.php`.
- `s5-go-02` HarborLink (go-nethttp): planted SQL injection in `berths.go` line 14, clean `health.go` and `go.mod`.

Blind proof:
- Old labels were moved out of the repo while the new apps were written.
- Baseline scan ran with no labels in reach: `python -m sentinel scan bench/s5_blind/apps --json results/s5_baseline_raw.json`, 38 files, 479 lines, 28 findings, finished 2026-12-21T07:08:54Z.
- New labels were added after the scan finished. Labels file: `bench/s5_blind/labels/labels.json`. SHA256: `151c0db5e43271e813e1f9fb2a464643c7079b87ae02ca04a64ccb23135e7248`. 28 labels (20 V + 8 core), 10 clean look-alikes.
- Baseline and after: 28 TP, 0 FP, 0 FN, precision 1.0000, recall 1.0000, F1 1.0000. Baseline equals after with frozen rules.
- Free tools (semgrep + gitleaks + osv-scanner + trufflehog, union): 5 TP, 2 FP, 23 FN, recall 0.1786, precision 0.7143. SENTINEL multiple 5.5991x (target 3x or better).
- Gate on blind apps: 0.306 s, exit 1 BLOCK expected.
- Unit tests 227 pass, validation tests 18 pass. `scripts/finish_check.py` exit 0. `scripts/finish_check_v11.py` exit 0.
- Security: gitleaks S5 paths 0, semgrep product paths 3 warnings and 0 Critical/High, osv-scanner S5 0 results, sentinel gate changed-only BLOCK has 28 findings all in labeled fixture apps and 0 product findings.
- Frozen rules: 0 detection files changed after `v11-rules-frozen`. Tag object SHA is `b8bca8fe5fb64da819d494a7351418c33306fba1`.
- Draft release 490813257 for `v11.0.0` stays draft, target main, body updated from `docs/RELEASE-v11.md`. No tag `v11.0.0` exists. No release was published.

Next steps:
1. Run hosted CI on the new head. CI must be 3/3 green.
2. Run one fresh hostile judge with the S5 milestone rubric. Rubric item 1 is: the blind holdout has at least 2 apps per stack across at least 5 stacks, labels were hashed after the blind scan, and the PR states the counts.
3. Merge PR #12 (squash) only when every rubric check is YES and the MERGE RULE holds.
4. If any round still fails, keep PR #12 open and write the open item in FOOTGUNS.md and HANDOVER.md.
5. Never publish release 490813257 from this run. Never create or move tag `v11.0.0`. Never move or delete tag `v11-rules-frozen`.

## Next milestone

S6: guard the owner repos. Run the agent gate on owner repositories and wire the pre-commit hook and composite action there.
