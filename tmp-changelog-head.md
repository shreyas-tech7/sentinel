## [10.0.0] — 2026-12-20

v10 release: a measured vibe-code security benchmark, a 14-rule Next.js + Supabase rule pack, the v10 skill (gate, audit, fix modes), and a blind holdout measured with a frozen scanner.

### Added
- **vibench (M1/M2):** 70 labeled fixtures (V01..V14), 8 dev AI-generated apps with certified labels, 14 new vibe rules (SENT-VIBE-01 .. SENT-VIBE-14), and free-tool baseline comparison. See `bench/vibe/BASELINE.md` and `M2-RESULTS.md`.
- **skill v10 (M3):** gate, audit and fix modes in `scripts/skill_modes.py`; proof tests for all 14 classes; M3 targets.
- **Blind holdout (M4):** 4 fresh apps (`ho-01`..`ho-04`) from new founder prompts, 33 certified labels (two independent labelers plus fresh adjudicator), sha256 manifest. Frozen scanner holdout result: precision 1.00, recall 0.94 (31 TP, 0 FP, 2 FN); combined free tools recall 0.12; SENTINEL 7.75x combined. Fix mode: 30/30 Critical/High fixed, fail-then-pass 30/30, 0 new findings. Misses are listed in `BENCHMARKS.md`.
- **Release gate:** `scripts/finish_check.py` checks holdout recall/precision >= 0.90, the 2x comparison, fix proof, tests, repo checks, README/JSON number equality and the holdout manifest; it runs in CI.

### Notes
- `sentinel/` is unchanged and stays frozen at tag `v10-rules-frozen`; `sentinel.__version__` therefore still reports 4.1.0 while the release version is 10.0.0.
