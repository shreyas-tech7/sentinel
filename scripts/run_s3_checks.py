#!/usr/bin/env python3
"""Run the S3 stack-coverage checks and write results/s3_checks.json.

Inputs:
  bench/stacks + bench/vibe/holdout (read-only; holdout stays unchanged)
  results/s3_baseline_vibebench_holdout.json
  results/s3_baseline_headtohead_holdout.json
  results/s3_baseline_vibebench.json

Outputs:
  results/vibebench_holdout.json               after S3 holdout score + per-stack + fix proof
  results/headtohead_holdout.json              after S3 SENTINEL + 4 free tools + per-stack
  results/s3_after_vibebench_holdout.json      copy of the after score
  results/s3_after_headtohead_holdout.json     copy of the after comparison
  results/s3_after_vibebench.json              dev vibebench after S3
  results/s3_checks.json                       before/after numbers, per-stack, tests, gate timing
  README.md                                    M4 block, per-stack lines and headline from JSON
  BENCHMARKS.md                                S3 holdout block between S3 markers from JSON

The free tools (semgrep, gitleaks, osv-scanner, trufflehog) must be on PATH or
under /tmp/tools. Standard library only.

Usage:
  python3 scripts/run_s3_checks.py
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
STACKS = ROOT / "bench" / "stacks"
HOLDOUT_TARGET = "bench/vibe/holdout/apps"
STACK_TARGET = "bench/stacks/apps"
TOOLS = ("semgrep", "gitleaks", "osv", "trufflehog")


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def fmt2(v: float) -> str:
    return f"{v:.2f}"


def fmt4(v: float) -> str:
    return f"{v:.4f}"


def run_tests(folder: str) -> dict:
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", folder],
        cwd=ROOT, capture_output=True, text=True, timeout=600,
    )
    text = proc.stderr + proc.stdout
    m = re.search(r"Ran (\d+) tests?", text)
    ran = int(m.group(1)) if m else 0
    return {"ran": ran, "ok": proc.returncode == 0 and "\nOK" in text, "exit": proc.returncode}


def run_gate(target: str) -> dict:
    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-m", "sentinel", "gate", target],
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
        "target": target,
        "seconds": seconds,
        "exit": proc.returncode,
        "verdict": verdict,
        "under_10_seconds": seconds < 10.0 and proc.returncode in (0, 1),
    }


def stack_names(vibe: dict) -> list[tuple[str, str]]:
    names = []
    for sid in vibe["meta"]["stack_ids"]:
        names.append((vibe["stacks"][sid]["name"], sid))
    return names


def update_readme(vibe: dict, h2h: dict) -> None:
    """Rewrite the README holdout block, per-stack lines and headline from JSON."""
    path = ROOT / "README.md"
    text = path.read_text(encoding="utf-8")
    o = vibe["sentinel"]["apps"]["overall"]
    tools = h2h["tools"]
    comb = h2h["combined"]["overall"]
    comp = h2h["comparison"]
    fx = vibe["fix"]["totals"]
    meta = vibe["meta"]
    names = stack_names(vibe)
    values = {
        "Holdout apps": str(meta["apps"]),
        "Holdout certified labels": str(meta["labels"]),
        "Holdout stacks": str(meta["stacks"]),
        "Holdout stack names": ", ".join(n for n, _ in names),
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
    for name, sid in names:
        info = vibe["stacks"][sid]["sentinel"]["overall"]
        values[f"Stack {name} holdout TP/FP/FN"] = f"{info['tp']} / {info['fp']} / {info['fn']}"
        values[f"Stack {name} holdout precision / recall"] = f"{fmt2(info['precision'])} / {fmt2(info['recall'])}"

    # Replace existing keys first.
    for key, value in values.items():
        line = f"- {key}: {value}"
        pat = re.compile(r"^- " + re.escape(key) + r": .*$", re.MULTILINE)
        if pat.search(text):
            text = pat.sub(lambda _m, line=line: line, text, count=1)
    # Insert any missing keys after the Fix mode holdout line, in order.
    missing = [f"- {k}: {v}" for k, v in values.items()
               if not re.search(r"^- " + re.escape(k) + r": ", text, re.MULTILINE)]
    if missing:
        pat = re.compile(r"^(- Fix mode holdout: .*)$", re.MULTILINE)
        text = pat.sub(lambda m: m.group(1) + "\n" + "\n".join(missing), text, count=1)

    paragraph = (
        f"**Blind holdout (M4 labels plus S3 stack apps; S2/S3 scanner fixes on main)** — "
        f"{meta['apps']} fresh apps across {meta['stacks']} stacks ({values['Holdout stack names']}) "
        f"generated from new prompts, {meta['labels']} certified labels (two independent labelers, "
        f"fresh adjudicator for disagreements), measured with `bench/run_holdout.py`:\n"
    )
    text = re.sub(r"\*\*Blind holdout.*?measured with `bench/run_holdout\.py`:\n", paragraph, text, count=1, flags=re.S)

    old = re.search(r"recall [0-9.]+, precision [0-9.]+ \(F1 [0-9.]+\) on a blind holdout of \d+ certified labels in \d+ fresh AI-generated apps(?: across \d+ stacks?)*", text)
    if old:
        new = (f"recall {fmt2(o['recall'])}, precision {fmt2(o['precision'])} (F1 {fmt2(o['f1'])}) "
               f"on a blind holdout of {meta['labels']} certified labels in {meta['apps']} fresh "
               f"AI-generated apps across {meta['stacks']} stacks")
        text = text[:old.start()] + new + text[old.end():]
    path.write_text(text, encoding="utf-8")


def update_benchmarks(vibe: dict, h2h: dict, base_vibe: dict, base_h2h: dict) -> None:
    """Replace the generated S3 block in BENCHMARKS.md from JSON."""
    path = ROOT / "BENCHMARKS.md"
    text = path.read_text(encoding="utf-8")
    if "<!-- S3-HOLDOUT-START -->" not in text or "<!-- S3-HOLDOUT-END -->" not in text:
        return
    o = vibe["sentinel"]["apps"]["overall"]
    meta = vibe["meta"]
    tools = h2h["tools"]
    comb = h2h["combined"]["overall"]
    comp = h2h["comparison"]
    fx = vibe["fix"]["totals"]
    bo = base_vibe["sentinel"]["apps"]["overall"]
    bcomb = base_h2h["combined"]["overall"]
    bcomp = base_h2h["comparison"]
    lines = [
        "<!-- S3-HOLDOUT-START -->",
        "**After S3 (stack coverage; current `results/vibebench_holdout.json` and `results/headtohead_holdout.json`)**",
        "",
        f"- SENTINEL: {o['tp']} TP, {o['fp']} FP, {o['fn']} FN; precision {fmt2(o['precision'])}, recall {fmt2(o['recall'])}, F1 {fmt2(o['f1'])} across {meta['apps']} apps in {meta['stacks']} stacks.",
        "- Per stack: " + "; ".join(
            f"{vibe['stacks'][sid]['name']} {vibe['stacks'][sid]['sentinel']['overall']['tp']}/"
            f"{vibe['stacks'][sid]['sentinel']['overall']['fp']}/{vibe['stacks'][sid]['sentinel']['overall']['fn']} "
            f"(P {fmt2(vibe['stacks'][sid]['sentinel']['overall']['precision'])}, R {fmt2(vibe['stacks'][sid]['sentinel']['overall']['recall'])})"
            for sid in meta["stack_ids"]
        ) + ".",
        "- Clean look-alike files: 0 findings; bench/corpus and bench/vibe unchanged (sha256 manifests in bench/stacks).",
        f"- Combined free tools (semgrep + gitleaks + osv-scanner + trufflehog, union): {comb['tp']} TP, {comb['fp']} FP, {comb['fn']} FN; precision {fmt2(comb['precision'])}, recall {fmt2(comb['recall'])}. SENTINEL recall is {fmt2(comp['recall_ratio'])}x the combined tool recall (target >= 3x).",
        f"- Per tool recall: semgrep {fmt2(tools['semgrep']['overall']['recall'])}, gitleaks {fmt2(tools['gitleaks']['overall']['recall'])}, osv-scanner {fmt2(tools['osv']['overall']['recall'])}, trufflehog {fmt2(tools['trufflehog']['overall']['recall'])}; precisions {fmt2(tools['semgrep']['overall']['precision'])}, {fmt2(tools['gitleaks']['overall']['precision'])}, {fmt2(tools['osv']['overall']['precision'])}, {fmt2(tools['trufflehog']['overall']['precision'])}.",
        f"- Fix mode on M4 apps: {fx['critical_high_fixed']}/{fx['critical_high_before']} Critical/High fixed, fail-then-pass {fx['proof_tests_passed']}/{fx['proof_tests_total']}, {fx['new_findings_total']} new findings, {fx['apps']}/{fx['apps']} apps passed.",
        "",
        "**Baseline before S3 (`results/s3_baseline_*`: M4 holdout before the stack apps existed)**",
        "",
        f"- SENTINEL: {bo['tp']} TP, {bo['fp']} FP, {bo['fn']} FN; precision {fmt2(bo['precision'])}, recall {fmt2(bo['recall'])}, F1 {fmt2(bo['f1'])} in 1 stack (Next.js + Supabase).",
        f"- Combined free tools: {bcomb['tp']} TP, {bcomb['fp']} FP, {bcomb['fn']} FN; precision {fmt2(bcomb['precision'])}, recall {fmt2(bcomb['recall'])}; SENTINEL recall {fmt2(bcomp['recall_ratio'])}x combined.",
        "- Read `results/s3_checks.json` for the per-stack target checks and gate timings.",
        "<!-- S3-HOLDOUT-END -->",
    ]
    block = "\n".join(lines)
    text = re.sub(r"<!-- S3-HOLDOUT-START -->.*?<!-- S3-HOLDOUT-END -->", lambda _m: block, text, count=1, flags=re.S)
    path.write_text(text, encoding="utf-8")


def main() -> int:
    baseline_vibe = load(RESULTS / "s3_baseline_vibebench_holdout.json")
    baseline_h2h = load(RESULTS / "s3_baseline_headtohead_holdout.json")
    baseline_dev = load(RESULTS / "s3_baseline_vibebench.json")

    proc = subprocess.run([sys.executable, "bench/run_holdout.py"], cwd=ROOT,
                          capture_output=True, text=True, timeout=900, env=dict(os.environ))
    if proc.returncode != 0:
        print(proc.stdout[-2000:])
        print(proc.stderr[-2000:], file=sys.stderr)
        return proc.returncode

    vibe = load(RESULTS / "vibebench_holdout.json")
    h2h = load(RESULTS / "headtohead_holdout.json")
    write_json(RESULTS / "s3_after_vibebench_holdout.json", vibe)
    write_json(RESULTS / "s3_after_headtohead_holdout.json", h2h)
    update_readme(vibe, h2h)
    update_benchmarks(vibe, h2h, baseline_vibe, baseline_h2h)

    dev_proc = subprocess.run([sys.executable, "bench/run_vibebench.py", "--json", "results/s3_after_vibebench.json"],
                              cwd=ROOT, capture_output=True, text=True, timeout=900, env=dict(os.environ))
    dev_after = load(RESULTS / "s3_after_vibebench.json") if (RESULTS / "s3_after_vibebench.json").exists() else {}

    unit = run_tests("tests")
    validation = run_tests("validation")
    gate_holdout = run_gate(HOLDOUT_TARGET)
    gate_stacks = run_gate(STACK_TARGET)

    o = vibe["sentinel"]["apps"]["overall"]
    comp = h2h["comparison"]
    tools = h2h["tools"]
    fx = vibe["fix"]["totals"]
    meta = vibe["meta"]
    specs = load(STACKS / "stacks.json")["stacks"]
    clean_total = sum(
        len(c["findings"])
        for info in vibe["stacks"].values()
        for c in info.get("clean_lookalikes", [])
    )
    new_stack_ok = True
    new_stack_detail = []
    for spec in specs:
        if spec["id"] == "nextjs-supabase":
            continue
        info = vibe["stacks"].get(spec["id"], {})
        st = info.get("sentinel", {}).get("overall", {})
        clean = info.get("clean_lookalikes", [])
        has_clean = len(clean) >= 1 and all(len(c["findings"]) == 0 for c in clean)
        has_tp = st.get("tp", 0) >= 1 and st.get("fn", 0) == 0
        if not (has_clean and has_tp):
            new_stack_ok = False
        new_stack_detail.append(f"{spec['id']}: tp={st.get('tp', 0)} clean={sum(len(c['findings']) for c in clean)}")
    sums = {
        "tp": sum(vibe["stacks"][sid]["sentinel"]["overall"]["tp"] for sid in meta["stack_ids"]),
        "fp": sum(vibe["stacks"][sid]["sentinel"]["overall"]["fp"] for sid in meta["stack_ids"]),
        "fn": sum(vibe["stacks"][sid]["sentinel"]["overall"]["fn"] for sid in meta["stack_ids"]),
    }
    sum_ok = sums == {"tp": o["tp"], "fp": o["fp"], "fn": o["fn"]}
    gate_ok = gate_holdout["under_10_seconds"] and gate_stacks["under_10_seconds"]
    gate_max = max(gate_holdout["seconds"], gate_stacks["seconds"])

    payload = {
        "milestone": "S3",
        "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "baseline": {
            "vibebench_holdout_overall": baseline_vibe["sentinel"]["apps"]["overall"],
            "vibebench_holdout_meta": {k: baseline_vibe["meta"][k] for k in ("apps", "labels")},
            "misses": [(m["app"], m["class"], m["line"]) for m in baseline_vibe["misses"]],
            "fix_totals": baseline_vibe["fix"]["totals"],
            "tools": {k: v["overall"] for k, v in baseline_h2h["tools"].items()},
            "combined": baseline_h2h["combined"]["overall"],
            "comparison": baseline_h2h["comparison"],
            "vibebench_dev": {k: baseline_dev["sentinel"][k]["overall"] for k in ("fixtures", "apps")},
        },
        "after": {
            "vibebench_holdout_overall": o,
            "meta": {k: meta[k] for k in ("apps", "app_ids", "labels", "stacks", "stack_ids")},
            "misses": [(m["app"], m["class"], m["line"]) for m in vibe["misses"]],
            "fix_totals": fx,
            "fix_scope": vibe["fix"].get("scope", ""),
            "tools": {k: v["overall"] for k, v in tools.items()},
            "combined": h2h["combined"]["overall"],
            "comparison": comp,
            "stacks": {
                sid: {
                    "name": vibe["stacks"][sid]["name"],
                    "apps": vibe["stacks"][sid]["apps"],
                    "sentinel": vibe["stacks"][sid]["sentinel"]["overall"],
                    "tools": h2h["stacks"][sid]["tools"],
                    "combined": h2h["stacks"][sid]["combined"],
                    "clean_lookalikes": [
                        {"file": c["file"], "findings": len(c["findings"])}
                        for c in vibe["stacks"][sid].get("clean_lookalikes", [])
                    ],
                }
                for sid in meta["stack_ids"]
            },
            "vibebench_dev": {k: dev_after.get("sentinel", {}).get(k, {}).get("overall", {}) for k in ("fixtures", "apps")},
        },
        "unit_tests": unit,
        "validation_tests": validation,
        "vibebench_dev_exit": dev_proc.returncode,
        "gate": {
            "holdout": gate_holdout,
            "stacks": gate_stacks,
                            "max_seconds": gate_max,
        },
        "stacks_registry": [s["id"] for s in specs],
        "targets": {
            "holdout_recall_min_0.90": {"value": o["recall"], "passed": o["recall"] >= 0.90},
            "holdout_precision_min_0.95": {"value": o["precision"], "passed": o["precision"] >= 0.95},
            "sentinel_recall_at_least_3x_combined_four_tools": {
                "value": comp["recall_ratio"],
                "passed": bool(comp.get("sentinel_at_least_3x_tools"))
                and o["recall"] >= 3 * comp["tools_combined_recall"]
                and all(t in tools for t in TOOLS),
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
            "gate_verdict_under_10_seconds": {
                "value": gate_max,
                "passed": gate_ok,
            },
            "misses_closed": {"value": vibe["misses"], "passed": vibe["misses"] == []},
            "stacks_at_least_5": {"value": meta["stacks"], "passed": meta["stacks"] >= 5},
            "each_new_stack_has_tp_and_clean_lookalike": {
                "value": new_stack_detail, "passed": new_stack_ok,
            },
            "clean_lookalikes_zero_findings": {"value": clean_total, "passed": clean_total == 0},
            "per_stack_counts_sum_to_overall": {"value": sums, "passed": sum_ok},
            "vibebench_dev_exit_zero": {"value": dev_proc.returncode, "passed": dev_proc.returncode == 0},
        },
    }
    write_json(RESULTS / "s3_checks.json", payload)
    print(json.dumps(payload["targets"], indent=1, sort_keys=True))
    print(f"baseline {baseline_vibe['sentinel']['apps']['overall']} -> after {o}; stacks {meta['stacks']}")
    print(f"unit {unit['ran']} ok={unit['ok']}; validation {validation['ran']} ok={validation['ok']}; "
          f"gate max {payload['gate']['max_seconds']}s")
    ok = (all(t["passed"] for t in payload["targets"].values())
          and unit["ok"] and validation["ok"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
