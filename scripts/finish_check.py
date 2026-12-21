#!/usr/bin/env python3
"""M4 release gate. Exits non-zero unless every finish condition holds.

Checks (each prints its numbers):
  1. holdout recall >= 0.90
  2. holdout precision >= 0.90
  3. SENTINEL holdout recall >= 3x the combined recall of semgrep + gitleaks + osv-scanner + trufflehog
  4. fix mode fail-then-pass 100% on the holdout apps, 0 new findings
  5. unit tests and validation tests pass
  6. scripts/check_repo.py passes
  7. every holdout/headline number in README.md equals the matching result JSON number
  8. bench/vibe/holdout/MANIFEST.sha256 matches the files on disk

Standard library only. Run from the repo root: python3 scripts/finish_check.py
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
HOLDOUT = ROOT / "bench" / "vibe" / "holdout"
MANIFEST = HOLDOUT / "MANIFEST.sha256"

failures: list[str] = []


def report(name: str, passed: bool, detail: str) -> None:
    status = "PASS" if passed else "FAIL"
    print(f"[{status}] {name}: {detail}")
    if not passed:
        failures.append(name)


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def fmt2(v: float) -> str:
    return f"{v:.2f}"


def fmt4(v: float) -> str:
    return f"{v:.4f}"


def readme_lines() -> dict[str, str]:
    """Parse the M4 README block keyed by the text before the colon."""
    out: dict[str, str] = {}
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    for line in text.splitlines():
        m = re.match(r"^\s*(?:- )?([^:]+):\s*(.+?)\s*$", line)
        if m:
            out.setdefault(m.group(1).strip(), m.group(2).strip())
    return out


def check_manifest() -> tuple[bool, str]:
    if not MANIFEST.exists():
        return False, "manifest missing"
    expected: dict[str, str] = {}
    for line in MANIFEST.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        expected[rel] = digest
    files = [HOLDOUT / "PROMPTS.md"]
    for sub in ("apps", "labels"):
        files += sorted(p for p in (HOLDOUT / sub).rglob("*") if p.is_file())
    actual = {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    changed = sorted(k for k in set(expected) & set(actual) if expected[k] != actual[k])
    ok = not missing and not extra and not changed
    detail = (f"{len(expected)} entries, {len(actual)} files on disk, "
              f"missing={len(missing)}, extra={len(extra)}, changed={len(changed)}")
    return ok, detail


def check_tests() -> tuple[bool, str]:
    counts = []
    ok = True
    for name, cmd in (
        ("unit", [sys.executable, "-m", "unittest", "discover", "-s", "tests"]),
        ("validation", [sys.executable, "-m", "unittest", "discover", "-s", "validation"]),
    ):
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=600)
        m = re.search(r"Ran (\d+) tests?", proc.stderr + proc.stdout)
        n = m.group(1) if m else "?"
        counts.append(f"{name} {n} tests exit {proc.returncode}")
        if proc.returncode != 0:
            ok = False
    return ok, "; ".join(counts)


def check_repo() -> tuple[bool, str]:
    proc = subprocess.run([sys.executable, "scripts/check_repo.py"], cwd=ROOT,
                          capture_output=True, text=True, timeout=300)
    last = (proc.stdout or proc.stderr).strip().splitlines()
    summary = last[-1] if last else "(no output)"
    return proc.returncode == 0, f"exit {proc.returncode}; {summary}"


def check_readme(vibe: dict, h2h: dict) -> tuple[bool, str]:
    readme = readme_lines()
    s = vibe["sentinel"]["apps"]
    o = s["overall"]
    tools = h2h["tools"]
    comb = h2h["combined"]["overall"]
    comp = h2h["comparison"]
    fx = vibe["fix"]["totals"]
    expected = {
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
    bad = []
    for key, want in expected.items():
        got = readme.get(key)
        if got != want:
            bad.append(f"{key!r} README={got!r} JSON={want!r}")
    # Headline numbers must also appear in the top headline sentence.
    headline = (ROOT / "README.md").read_text(encoding="utf-8").splitlines()[2]
    for needle in (f"recall {fmt2(o['recall'])}", f"precision {fmt2(o['precision'])}"):
        if needle not in headline:
            bad.append(f"headline missing {needle!r}")
    ok = not bad
    detail = f"{len(expected)} README values match JSON" if ok else "; ".join(bad)
    return ok, detail


def main() -> int:
    vibe = load(RESULTS / "vibebench_holdout.json")
    h2h = load(RESULTS / "headtohead_holdout.json")
    score = vibe["sentinel"]["apps"]
    o = score["overall"]
    labels = vibe["meta"]["labels"]

    report("holdout recall >= 0.90", o["recall"] >= 0.90,
           f"{o['tp']}/{labels} TP, {o['fn']} FN, recall {fmt4(o['recall'])}")

    report("holdout precision >= 0.90", o["precision"] >= 0.90,
           f"{o['tp']} TP, {o['fp']} FP, precision {fmt4(o['precision'])}")

    comp = h2h["comparison"]
    sr = comp["sentinel_recall"]
    cr = comp["tools_combined_recall"]
    ratio = comp["recall_ratio"]
    report("SENTINEL recall >= 3x combined tools recall",
           bool(comp.get("sentinel_at_least_3x_tools")) and sr >= 3 * cr,
           f"SENTINEL {fmt4(sr)} vs combined {fmt4(cr)} -> {fmt2(ratio)}x")

    fx = vibe["fix"]["totals"]
    fix_ok = (fx["proof_pass_rate"] == 1.0 and fx["all_apps_passed"]
              and fx["proof_tests_passed"] == fx["proof_tests_total"] == fx["critical_high_before"]
              and fx["critical_high_fixed"] == fx["critical_high_before"]
              and fx["new_findings_total"] == 0)
    report("fix mode fail-then-pass 100% on holdout, 0 new findings", fix_ok,
           f"{fx['critical_high_fixed']}/{fx['critical_high_before']} Critical/High fixed, "
           f"proof {fx['proof_tests_passed']}/{fx['proof_tests_total']} ({fmt2(fx['proof_pass_rate'])}), "
           f"new {fx['new_findings_total']}, apps {fx['apps']}/{fx['apps']}")

    tests_ok, tests_detail = check_tests()
    report("unit tests and validation tests pass", tests_ok, tests_detail)

    repo_ok, repo_detail = check_repo()
    report("scripts/check_repo.py passes", repo_ok, repo_detail)

    readme_ok, readme_detail = check_readme(vibe, h2h)
    report("README numbers equal result JSON", readme_ok, readme_detail)

    manifest_ok, manifest_detail = check_manifest()
    report("holdout sha256 manifest matches files on disk", manifest_ok, manifest_detail)

    if failures:
        print(f"finish_check: FAILED ({len(failures)} check(s): {', '.join(failures)})")
        return 1
    print("finish_check: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
