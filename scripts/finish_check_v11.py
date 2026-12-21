#!/usr/bin/env python3
"""SENTINEL v11 finish check, S2 scope only.

S2 scope (implemented here):
  1. holdout recall >= 0.90 and precision >= 0.95 (results/vibebench_holdout.json)
  2. SENTINEL holdout recall >= 3x the combined recall of semgrep + gitleaks +
     osv-scanner + trufflehog (results/headtohead_holdout.json)
  3. fix mode: every Critical/High fix has a fail-then-pass proof test, 0 unfixed,
     0 new findings, all apps passed
  4. baseline and after JSON exist in results/; recall improved and both targets hold
  5. a live `sentinel gate` verdict on the holdout apps takes under 10 seconds
  6. scripts/finish_check.py passes (unit + validation tests, repo checks, README
     numbers equal result JSON, holdout manifest)

Not in S2 scope yet (reported as SKIP, not failures):
  - cross-family judge dispatch (.github/workflows/judge.yml in TITAN-Runner;
    needs a provider key the owner has not added)
  - V1 / Track T and later milestone checks

Usage: python3 scripts/finish_check_v11.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
TOOLS = ("semgrep", "gitleaks", "osv", "trufflehog")
failures: list[str] = []


def report(name: str, passed: bool, detail: str) -> None:
    print(f"[{'PASS' if passed else 'FAIL'}] {name}: {detail}")
    if not passed:
        failures.append(name)


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    vibe_path = RESULTS / "vibebench_holdout.json"
    h2h_path = RESULTS / "headtohead_holdout.json"
    base_vibe_path = RESULTS / "s2_baseline_vibebench_holdout.json"
    base_h2h_path = RESULTS / "s2_baseline_headtohead_holdout.json"
    missing = [p.name for p in (vibe_path, h2h_path, base_vibe_path, base_h2h_path) if not p.exists()]
    if missing:
        report("S2 result JSON files exist", False, f"missing: {', '.join(missing)}")
        print("finish_check_v11: FAILED")
        return 1
    vibe = load(vibe_path)
    h2h = load(h2h_path)
    base_vibe = load(base_vibe_path)
    base_h2h = load(base_h2h_path)

    o = vibe["sentinel"]["apps"]["overall"]
    report("holdout recall >= 0.90", o["recall"] >= 0.90,
           f"{o['tp']}/{vibe['meta']['labels']} TP, {o['fn']} FN, recall {o['recall']:.4f}")
    report("holdout precision >= 0.95", o["precision"] >= 0.95,
           f"{o['tp']} TP, {o['fp']} FP, precision {o['precision']:.4f}")

    comp = h2h["comparison"]
    sr = comp["sentinel_recall"]
    cr = comp["tools_combined_recall"]
    tools_ok = all(t in h2h.get("tools", {}) for t in TOOLS)
    ratio_ok = bool(comp.get("sentinel_at_least_3x_tools")) and cr > 0 and sr >= 3 * cr and tools_ok
    report("SENTINEL recall >= 3x combined recall of semgrep+gitleaks+osv-scanner+trufflehog", ratio_ok,
           f"SENTINEL {sr:.4f} vs combined {cr:.4f} -> {comp['recall_ratio']:.2f}x; tools={list(h2h.get('tools', {}))}")

    fx = vibe["fix"]["totals"]
    fix_ok = (fx["proof_pass_rate"] == 1.0
              and fx["proof_tests_passed"] == fx["proof_tests_total"] == fx["critical_high_before"]
              and fx["critical_high_fixed"] == fx["critical_high_before"]
              and fx["all_apps_passed"] and fx["new_findings_total"] == 0)
    report("fix mode proof test for every Critical/High fix, 0 new findings", fix_ok,
           f"{fx['critical_high_fixed']}/{fx['critical_high_before']} Critical/High fixed, "
           f"proof {fx['proof_tests_passed']}/{fx['proof_tests_total']} ({fx['proof_pass_rate']:.2f}), "
           f"new {fx['new_findings_total']}, apps {fx['apps']}/{fx['apps']}")

    bo = base_vibe["sentinel"]["apps"]["overall"]
    improved = o["recall"] >= bo["recall"] and o["fn"] <= bo["fn"] and o["tp"] >= bo["tp"]
    report("baseline -> after: recall did not regress and both S2 targets hold", improved,
           f"baseline TP/FP/FN {bo['tp']}/{bo['fp']}/{bo['fn']} recall {bo['recall']:.4f} precision {bo['precision']:.4f} "
           f"-> after {o['tp']}/{o['fp']}/{o['fn']} recall {o['recall']:.4f} precision {o['precision']:.4f}; "
           f"baseline combined {base_h2h['comparison']['tools_combined_recall']:.4f}, "
           f"after combined {cr:.4f}")

    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-m", "sentinel", "gate", "bench/vibe/holdout/apps"],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
    )
    seconds = round(time.monotonic() - started, 3)
    verdict = "pass" if proc.returncode == 0 else ("block" if proc.returncode == 1 else "error")
    report("gate verdict under 10 seconds", seconds < 10.0 and proc.returncode in (0, 1),
           f"sentinel gate bench/vibe/holdout/apps -> {verdict} (exit {proc.returncode}) in {seconds}s")

    checks = subprocess.run([sys.executable, "scripts/finish_check.py"], cwd=ROOT,
                            capture_output=True, text=True, timeout=900)
    tail = [ln for ln in (checks.stdout or "").strip().splitlines() if ln.startswith("[")]
    report("scripts/finish_check.py passes", checks.returncode == 0,
           f"exit {checks.returncode}; " + ("; ".join(tail[-3:]) if tail else (checks.stderr or "").strip()[-200:]))

    print("[SKIP] cross-family judge: .github/workflows/judge.yml in TITAN-Runner needs a provider key (owner has not added one)")
    print("[SKIP] V1 / Track T checks: not in S2 scope")

    if failures:
        print(f"finish_check_v11: FAILED ({len(failures)} check(s): {', '.join(failures)})")
        return 1
    print("finish_check_v11: ALL S2 CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
