#!/usr/bin/env python3
"""SENTINEL v11 finish check, S2 + S3 scope.

S2 scope:
  1. holdout recall >= 0.90 and precision >= 0.95 (results/vibebench_holdout.json)
  2. SENTINEL holdout recall >= 3x the combined recall of semgrep + gitleaks +
     osv-scanner + trufflehog (results/headtohead_holdout.json)
  3. fix mode: every Critical/High fix has a fail-then-pass proof test, 0 unfixed,
     0 new findings, all M4 apps passed
  4. S2 baseline and after JSON exist; recall did not regress
  5. a live `sentinel gate` verdict on the M4 holdout apps takes under 10 seconds
  6. scripts/finish_check.py passes (unit + validation tests, repo checks, README
     numbers equal result JSON, M4 holdout manifest)

S3 scope:
  7. the holdout has at least 5 stacks (Next.js + Supabase, Python + Flask,
     PHP + Laravel, Java + Spring Boot, Go + net/http) with per-stack counts
  8. each new stack has at least one true positive label and a clean look-alike
     file with zero findings; per-stack TP/FP/FN sums equal the overall score
  9. S3 baseline and after JSON exist in results/; targets hold on the expanded holdout
  10. clean look-alike files have zero findings; per-stack results and dev
      vibebench results are recorded in results/s3_checks.json and match JSON
  11. bench/stacks MANIFEST.sha256 matches files on disk; bench/vibe and
      bench/corpus match their sha256 manifests; certified stack labels rebuild
  12. a live `sentinel gate` verdict on the S3 stack apps takes under 10 seconds
  13. README stack numbers and per-stack lines equal the result JSON

Not in S2/S3 scope (reported as SKIP, not failures):
  - cross-family judge dispatch (.github/workflows/judge.yml in TITAN-Runner;
    needs a provider key the owner has not added)
  - V1 / Track T and later milestone checks

Usage: python3 scripts/finish_check_v11.py
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
STACKS = ROOT / "bench" / "stacks"
TOOLS = ("semgrep", "gitleaks", "osv", "trufflehog")
failures: list[str] = []


def report(name: str, passed: bool, detail: str) -> None:
    print(f"[{'PASS' if passed else 'FAIL'}] {name}: {detail}")
    if not passed:
        failures.append(name)


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def fmt2(v: float) -> str:
    return f"{v:.2f}"


def check_tree_manifest(manifest_path: Path, base: Path, exclude_name: str) -> tuple[bool, str]:
    if not manifest_path.exists():
        return False, f"{manifest_path.relative_to(ROOT).as_posix()} missing"
    expected: dict[str, str] = {}
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        expected[rel] = digest
    actual: dict[str, str] = {}
    for p in sorted(base.rglob("*")):
        if not p.is_file() or p.name == exclude_name:
            continue
        rel_parts = p.relative_to(base).parts
        if "__pycache__" in rel_parts or p.suffix == ".pyc":
            continue
        actual[p.relative_to(ROOT).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    changed = sorted(k for k in set(expected) & set(actual) if expected[k] != actual[k])
    ok = not missing and not extra and not changed
    detail = (f"{len(expected)} entries, {len(actual)} files on disk, "
              f"missing={len(missing)}, extra={len(extra)}, changed={len(changed)}")
    return ok, detail


def check_hash_list(path: Path) -> tuple[bool, str]:
    if not path.exists():
        return False, f"{path.name} missing"
    checked = bad = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        target = ROOT / rel
        checked += 1
        if not target.is_file() or hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            bad += 1
    return bad == 0, f"{checked} files checked, {bad} changed/missing"


def check_readme_s3(vibe: dict) -> tuple[bool, str]:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    meta = vibe["meta"]
    names = [vibe["stacks"][sid]["name"] for sid in meta["stack_ids"]]
    lines: dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"^- ([^:]+): (.*)$", line)
        if m:
            lines.setdefault(m.group(1), m.group(2))
    expected = {
        "Holdout stacks": str(meta["stacks"]),
        "Holdout stack names": ", ".join(names),
    }
    for name in names:
        info = next(vibe["stacks"][sid]["sentinel"]["overall"]
                    for sid in meta["stack_ids"] if vibe["stacks"][sid]["name"] == name)
        expected[f"Stack {name} holdout TP/FP/FN"] = f"{info['tp']} / {info['fp']} / {info['fn']}"
        expected[f"Stack {name} holdout precision / recall"] = f"{fmt2(info['precision'])} / {fmt2(info['recall'])}"
    bad = []
    for key, want in expected.items():
        got = lines.get(key)
        if got != want:
            bad.append(f"{key!r} README={got!r} JSON={want!r}")
    headline = text.splitlines()[2]
    needle = (f"{meta['labels']} certified labels in {meta['apps']} fresh AI-generated apps "
              f"across {meta['stacks']} stacks")
    if not re.search(re.escape(needle) + r"; precision ", headline):
        bad.append(f"headline missing {needle!r} followed by '; precision ' ")
    stack_phrase = f"across {meta['stacks']} stacks"
    if headline.count(stack_phrase) != 1:
        bad.append(f"headline repeats {stack_phrase!r} {headline.count(stack_phrase)} times")
    if "stacks across" in headline:
        bad.append("headline has duplicated 'stacks across' text")
    return not bad, ("; ".join(bad) if bad else f"{len(expected)} README stack values match JSON and headline names apps/labels/stacks")


def main() -> int:
    s2_paths = [RESULTS / "vibebench_holdout.json", RESULTS / "headtohead_holdout.json",
                RESULTS / "s2_baseline_vibebench_holdout.json", RESULTS / "s2_baseline_headtohead_holdout.json"]
    s3_paths = [RESULTS / "s3_baseline_vibebench_holdout.json", RESULTS / "s3_baseline_headtohead_holdout.json",
                RESULTS / "s3_baseline_vibebench.json", RESULTS / "s3_after_vibebench_holdout.json",
                RESULTS / "s3_after_headtohead_holdout.json", RESULTS / "s3_after_vibebench.json",
                RESULTS / "s3_checks.json"]
    missing = [p.name for p in s2_paths + s3_paths if not p.exists()]
    if missing:
        report("v11 result JSON files exist", False, f"missing: {', '.join(missing)}")
        print("finish_check_v11: FAILED")
        return 1
    vibe = load(RESULTS / "vibebench_holdout.json")
    h2h = load(RESULTS / "headtohead_holdout.json")
    base_vibe = load(RESULTS / "s2_baseline_vibebench_holdout.json")
    base_h2h = load(RESULTS / "s2_baseline_headtohead_holdout.json")
    s3_base = load(RESULTS / "s3_baseline_vibebench_holdout.json")
    s3_base_dev = load(RESULTS / "s3_baseline_vibebench.json")
    s3_after_dev = load(RESULTS / "s3_after_vibebench.json")
    s3_checks = load(RESULTS / "s3_checks.json")

    # ── S2 scope ────────────────────────────────────────────────────────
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
           f"new {fx['new_findings_total']}, M4 apps {fx['apps']}/{fx['apps']}")

    bo = base_vibe["sentinel"]["apps"]["overall"]
    improved = o["recall"] >= bo["recall"] and o["fn"] <= bo["fn"] and o["tp"] >= bo["tp"]
    report("baseline -> after: recall did not regress and both S2 targets hold", improved,
           f"S2 baseline TP/FP/FN {bo['tp']}/{bo['fp']}/{bo['fn']} recall {bo['recall']:.4f} precision {bo['precision']:.4f} "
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
    report("S2 gate verdict under 10 seconds", seconds < 10.0 and proc.returncode in (0, 1),
           f"sentinel gate bench/vibe/holdout/apps -> {verdict} (exit {proc.returncode}) in {seconds}s")

    # ── S3 scope ────────────────────────────────────────────────────────
    registry = load(STACKS / "stacks.json")["stacks"]
    reg_ids = [s["id"] for s in registry]
    meta = vibe["meta"]
    report("S3 holdout has >= 5 stacks", meta["stacks"] >= 5 and len(meta["stack_ids"]) >= 5
           and set(meta["stack_ids"]) == set(reg_ids),
           f"stacks={meta['stacks']} ids={meta['stack_ids']}; registry={reg_ids}")

    st_ok = True
    st_detail = []
    clean_files = 0
    clean_total = 0
    for spec in registry:
        sid = spec["id"]
        info = vibe.get("stacks", {}).get(sid)
        if not info:
            st_ok = False
            st_detail.append(f"{sid}: missing")
            continue
        st = info["sentinel"]["overall"]
        clean = info.get("clean_lookalikes", [])
        n_clean_findings = sum(len(c.get("findings", [])) for c in clean)
        clean_files += len(clean)
        clean_total += n_clean_findings
        if sid != "nextjs-supabase":
            has_tp = st["tp"] >= 1 and st["fn"] == 0
            has_clean = len(clean) >= 1 and n_clean_findings == 0
            if not (has_tp and has_clean):
                st_ok = False
            st_detail.append(f"{sid}: tp={st['tp']} fn={st['fn']} clean_files={len(clean)} clean_findings={n_clean_findings}")
        else:
            if not info.get("sentinel"):
                st_ok = False
            st_detail.append(f"{sid}: tp={st['tp']} fn={st['fn']}")
    report("S3 each new stack has TP labels and a clean look-alike with 0 findings", st_ok,
           "; ".join(st_detail))

    sums = {
        "tp": sum(vibe["stacks"][sid]["sentinel"]["overall"]["tp"] for sid in meta["stack_ids"]),
        "fp": sum(vibe["stacks"][sid]["sentinel"]["overall"]["fp"] for sid in meta["stack_ids"]),
        "fn": sum(vibe["stacks"][sid]["sentinel"]["overall"]["fn"] for sid in meta["stack_ids"]),
    }
    report("S3 clean look-alike files stay clean", clean_total == 0 and clean_files >= 4,
           f"clean look-alike files={clean_files}, findings={clean_total}")
    report("S3 per-stack counts sum to the overall score",
           sums == {"tp": o["tp"], "fp": o["fp"], "fn": o["fn"]},
           f"sum TP/FP/FN {sums['tp']}/{sums['fp']}/{sums['fn']} vs overall {o['tp']}/{o['fp']}/{o['fn']}")

    base_o = s3_base["sentinel"]["apps"]["overall"]
    base_meta = s3_base["meta"]
    s3_compare_ok = (
        base_meta["apps"] == 4 and base_meta["labels"] == 33
        and meta["stacks"] >= 5 and meta["labels"] >= base_meta["labels"]
        and len(h2h.get("stacks", {})) == len(reg_ids)
        and all(t in h2h["stacks"][sid]["tools"] for sid in reg_ids for t in TOOLS)
        and s3_checks["after"]["vibebench_holdout_overall"] == o
        and s3_checks["baseline"]["vibebench_holdout_overall"] == base_o
        and s3_checks.get("vibebench_dev_exit") == 0
    )
    report("S3 baseline -> after recorded and per-stack tool results present", s3_compare_ok,
           f"S3 baseline {base_meta['apps']} apps/{base_meta['labels']} labels TP/FP/FN "
           f"{base_o['tp']}/{base_o['fp']}/{base_o['fn']} -> after {meta['apps']} apps/{meta['labels']} labels/"
           f"{meta['stacks']} stacks TP/FP/FN {o['tp']}/{o['fp']}/{o['fn']}; "
           f"dev fixtures/apps {s3_base_dev['sentinel']['fixtures']['overall']['precision']:.2f}/"
           f"{s3_base_dev['sentinel']['apps']['overall']['precision']:.2f} -> "
           f"{s3_after_dev['sentinel']['fixtures']['overall']['precision']:.2f}/"
           f"{s3_after_dev['sentinel']['apps']['overall']['precision']:.2f}")

    bad_targets = [k for k, v in s3_checks["targets"].items() if not v.get("passed")]
    report("S3 checks JSON targets all passed", not bad_targets and s3_checks["unit_tests"]["ok"]
           and s3_checks["validation_tests"]["ok"],
           f"targets={len(s3_checks['targets'])}, failed={bad_targets}; unit {s3_checks['unit_tests']['ran']} "
           f"ok={s3_checks['unit_tests']['ok']}, validation {s3_checks['validation_tests']['ran']} "
           f"ok={s3_checks['validation_tests']['ok']}")

    report("S3 gate timing recorded under 10 seconds", s3_checks["gate"]["max_seconds"] < 10.0,
           f"holdout {s3_checks['gate']['holdout']['seconds']}s, stacks {s3_checks['gate']['stacks']['seconds']}s")

    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-m", "sentinel", "gate", "bench/stacks/apps"],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
    )
    seconds_s3 = round(time.monotonic() - started, 3)
    verdict_s3 = "pass" if proc.returncode == 0 else ("block" if proc.returncode == 1 else "error")
    report("S3 gate verdict under 10 seconds", seconds_s3 < 10.0 and proc.returncode in (0, 1),
           f"sentinel gate bench/stacks/apps -> {verdict_s3} (exit {proc.returncode}) in {seconds_s3}s")

    ok_m, detail_m = check_tree_manifest(STACKS / "MANIFEST.sha256", STACKS, "MANIFEST.sha256")
    report("S3 bench/stacks MANIFEST.sha256 matches files on disk", ok_m, detail_m)
    ok_v, detail_v = check_hash_list(STACKS / "BENCH_VIBE.sha256")
    ok_c, detail_c = check_hash_list(STACKS / "BENCH_CORPUS.sha256")
    report("bench/vibe and bench/corpus unchanged (sha256 manifests)", ok_v and ok_c,
           f"bench/vibe: {detail_v}; bench/corpus: {detail_c}")

    build = subprocess.run([sys.executable, "bench/stacks/build_agreed.py", "--check"], cwd=ROOT,
                           capture_output=True, text=True, timeout=120)
    report("S3 certified stack labels rebuild from A/B", build.returncode == 0,
           f"build_agreed.py --check exit {build.returncode}" + (f": {(build.stdout + build.stderr).strip()[-160:]}" if build.returncode else ""))

    ok_r, detail_r = check_readme_s3(vibe)
    report("S3 README stack numbers equal result JSON", ok_r, detail_r)

    checks = subprocess.run([sys.executable, "scripts/finish_check.py"], cwd=ROOT,
                            capture_output=True, text=True, timeout=900)
    tail = [ln for ln in (checks.stdout or "").strip().splitlines() if ln.startswith("[")]
    report("scripts/finish_check.py passes", checks.returncode == 0,
           f"exit {checks.returncode}; " + ("; ".join(tail[-3:]) if tail else (checks.stderr or "").strip()[-200:]))

    print("[SKIP] cross-family judge: .github/workflows/judge.yml in TITAN-Runner needs a provider key (owner has not added one)")
    print("[SKIP] V1 / Track T checks: not in S2/S3 scope")

    if failures:
        print(f"finish_check_v11: FAILED ({len(failures)} check(s): {', '.join(failures)})")
        return 1
    print("finish_check_v11: ALL v11 CHECKS PASSED (S2 + S3 scope)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
