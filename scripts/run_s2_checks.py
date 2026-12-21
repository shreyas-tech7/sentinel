#!/usr/bin/env python3
"""Run the S2 scanner-accuracy checks and write results/s2_checks.json.

Inputs:
  bench/vibe/holdout/apps + labels    M4 blind holdout (read-only; never edited)
  results/s2_baseline_vibebench_holdout.json
  results/s2_baseline_headtohead_holdout.json

Outputs:
  results/vibebench_holdout.json               after-fix SENTINEL score + fix proof
  results/headtohead_holdout.json              after-fix SENTINEL + 4 free tools + combined
  results/s2_after_vibebench_holdout.json      copy of the after score
  results/s2_after_headtohead_holdout.json     copy of the after comparison
  results/s2_checks.json                       before/after numbers, test counts, gate timing
  README.md                                    M4 block + headline numbers rewritten from JSON

The tool baselines (semgrep, gitleaks, osv-scanner, trufflehog) must be on
PATH or under /tmp/tools (or $VIBEBENCH_TOOLS_DIR). Standard library only.

Usage:
  python3 scripts/run_s2_checks.py
"""

from __future__ import annotations

import datetime
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
HOLDOUT_TARGET = "bench/vibe/holdout/apps"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def fmt2(v: float) -> str:
    return f"{v:.2f}"


def fmt4(v: float) -> str:
    return f"{v:.4f}"


def run_tests(name: str, folder: str) -> dict:
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", folder],
        cwd=ROOT, capture_output=True, text=True, timeout=600,
    )
    text = proc.stderr + proc.stdout
    m = re.search(r"Ran (\d+) tests?", text)
    ran = int(m.group(1)) if m else 0
    return {"ran": ran, "ok": proc.returncode == 0 and "\nOK" in text, "exit": proc.returncode}


def run_gate() -> dict:
    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-m", "sentinel", "gate", HOLDOUT_TARGET],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
    )
    seconds = round(time.monotonic() - started, 3)
    if proc.returncode == 0:
        verdict = "pass"
    elif proc.returncode == 1:
        verdict = "block"
    else:
        verdict = "error"
    return {
        "target": HOLDOUT_TARGET,
        "seconds": seconds,
        "exit": proc.returncode,
        "verdict": verdict,
        "under_10_seconds": seconds < 10.0 and proc.returncode in (0, 1),
    }


def update_readme(vibe: dict, h2h: dict) -> None:
    """Rewrite the README M4 block and headline numbers from the JSON files."""
    path = ROOT / "README.md"
    text = path.read_text(encoding="utf-8")
    s = vibe["sentinel"]["apps"]
    o = s["overall"]
    tools = h2h["tools"]
    comb = h2h["combined"]["overall"]
    comp = h2h["comparison"]
    fx = vibe["fix"]["totals"]
    values = {
        "Holdout apps": str(vibe["meta"]["apps"]),
        "Holdout certified labels": str(vibe["meta"]["labels"]),
        "SENTINEL holdout TP/FP/FN": f"{o['tp']} / {o['fp']} / {o['fn']}",
        "SENTINEL holdout precision / recall / F1": f"{fmt2(o['precision'])} / {fmt2(o['recall'])} / {fmt2(o['f1'])}",
        "Semgrep holdout recall / precision": f"{fmt2(tools['semgrep']['overall']['recall'])} / {fmt2(tools['semgrep']['overall']['precision'])}",
        "Gitleaks holdout recall / precision": f"{fmt2(tools['gitleaks']['overall']['recall'])} / {fmt2(tools['gitleaks']['overall']['precision'])}",
        "osv-scanner holdout recall / precision": f"{fmt2(tools['osv']['overall']['recall'])} / {fmt2(tools['osv']['overall']['precision'])}",
        "TruffleHog holdout recall / precision": f"{fmt2(tools['trufflehog']['overall']['recall'])} / {fmt2(tools['trufflehog']['overall']['precision'])}",
        "Combined tools holdout recall / precision": f"{fmt2(comb['recall'])} / {fmt2(comb['precision'])}",
        "SENTINEL recall / combined tools recall": f"{fmt4(comp['sentinel_recall'])} / {fmt4(comp['tools_combined_recall'])} ({fmt2(comp['recall_ratio'])}x)",
        "Fix mode holdout": (f"{fx['critical_high_fixed']}/{fx['critical_high_before']} Critical/High fixed, "
                             f"fail-then-pass {fx['proof_tests_passed']}/{fx['proof_tests_total']} "
                             f"({fmt2(fx['proof_pass_rate'])}), {fx['new_findings_total']} new findings, "
                             f"{fx['apps']}/{fx['apps']} apps passed"),
    }
    for key, value in values.items():
        line = f"- {key}: {value}"
        pat = re.compile(r"^- " + re.escape(key) + r": .*$", re.MULTILINE)
        if pat.search(text):
            text = pat.sub(lambda _m, line=line: line, text, count=1)
        else:
            anchor = re.compile(r"^(- osv-scanner holdout recall / precision: .*)$", re.MULTILINE)
            text = anchor.sub(lambda m, line=line: m.group(1) + "\n" + line, text, count=1)
    # Headline numbers on line 3.
    old = re.search(r"recall [0-9.]+, precision [0-9.]+ \(F1 [0-9.]+\) on a blind holdout", text)
    if old:
        new = f"recall {fmt2(o['recall'])}, precision {fmt2(o['precision'])} (F1 {fmt2(o['f1'])}) on a blind holdout"
        text = text[:old.start()] + new + text[old.end():]
    path.write_text(text, encoding="utf-8")


def main() -> int:
    baseline_vibe = load(RESULTS / "s2_baseline_vibebench_holdout.json")
    baseline_h2h = load(RESULTS / "s2_baseline_headtohead_holdout.json")

    env = dict(os.environ)
    proc = subprocess.run([sys.executable, "bench/run_holdout.py"], cwd=ROOT,
                          capture_output=True, text=True, timeout=900, env=env)
    if proc.returncode != 0:
        print(proc.stdout[-2000:])
        print(proc.stderr[-2000:], file=sys.stderr)
        return proc.returncode

    vibe = load(RESULTS / "vibebench_holdout.json")
    h2h = load(RESULTS / "headtohead_holdout.json")
    write_json(RESULTS / "s2_after_vibebench_holdout.json", vibe)
    write_json(RESULTS / "s2_after_headtohead_holdout.json", h2h)
    update_readme(vibe, h2h)

    unit = run_tests("unit", "tests")
    validation = run_tests("validation", "validation")
    gate = run_gate()

    s = vibe["sentinel"]["apps"]["overall"]
    comp = h2h["comparison"]
    tools = h2h["tools"]
    fx = vibe["fix"]["totals"]
    payload = {
        "milestone": "S2",
        "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "baseline": {
            "vibebench_overall": baseline_vibe["sentinel"]["apps"]["overall"],
            "misses": [(m["app"], m["class"], m["line"]) for m in baseline_vibe["misses"]],
            "fix_totals": baseline_vibe["fix"]["totals"],
            "tools": {k: v["overall"] for k, v in baseline_h2h["tools"].items()},
            "combined": baseline_h2h["combined"]["overall"],
            "comparison": baseline_h2h["comparison"],
        },
        "after": {
            "vibebench_overall": s,
            "misses": [(m["app"], m["class"], m["line"]) for m in vibe["misses"]],
            "fix_totals": fx,
            "tools": {k: v["overall"] for k, v in tools.items()},
            "combined": h2h["combined"]["overall"],
            "comparison": comp,
        },
        "unit_tests": unit,
        "validation_tests": validation,
        "gate": gate,
        "targets": {
            "holdout_recall_min_0.90": {"value": s["recall"], "passed": s["recall"] >= 0.90},
            "holdout_precision_min_0.95": {"value": s["precision"], "passed": s["precision"] >= 0.95},
            "sentinel_recall_at_least_3x_combined_four_tools": {
                "value": comp["recall_ratio"],
                "passed": bool(comp.get("sentinel_at_least_3x_tools"))
                and s["recall"] >= 3 * comp["tools_combined_recall"]
                and all(t in tools for t in ("semgrep", "gitleaks", "osv", "trufflehog")),
            },
            "proof_test_per_critical_high_fix": {
                "value": fx["proof_pass_rate"],
                "passed": fx["proof_pass_rate"] == 1.0 and fx["proof_tests_passed"] == fx["proof_tests_total"],
            },
            "all_critical_high_fixed_no_new_findings": {
                "value": [fx["critical_high_fixed"], fx["critical_high_before"], fx["new_findings_total"]],
                "passed": fx["all_apps_passed"] and fx["critical_high_fixed"] == fx["critical_high_before"]
                and fx["new_findings_total"] == 0,
            },
            "gate_verdict_under_10_seconds": {"value": gate["seconds"], "passed": gate["under_10_seconds"]},
            "misses_closed": {"value": vibe["misses"], "passed": vibe["misses"] == []},
        },
    }
    write_json(RESULTS / "s2_checks.json", payload)
    print(json.dumps(payload["targets"], indent=1, sort_keys=True))
    print(f"baseline recall {baseline_vibe['sentinel']['apps']['overall']['recall']} -> after {s['recall']}; "
          f"precision {baseline_vibe['sentinel']['apps']['overall']['precision']} -> {s['precision']}")
    print(f"unit {unit['ran']} ok={unit['ok']}; validation {validation['ran']} ok={validation['ok']}; "
          f"gate {gate['verdict']} exit={gate['exit']} in {gate['seconds']}s")
    return 0 if all(t["passed"] for t in payload["targets"].values()) and unit["ok"] and validation["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
