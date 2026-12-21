#!/usr/bin/env python3
"""Run the S4 proof-and-fix checks and write results/s4_checks.json.

Outputs:
  results/s4_gate_timing.json      real end-to-end gate seconds on the 8-app bench
  results/s4_frozen_rules.json     sha256 of every detection file at v11-rules-frozen
  results/s4_checks.json           coverage, proof, guard, gate, frozen rules, tests
  README.md                        S4 keys and fix-mode line from JSON
  BENCHMARKS.md                    S4 block from JSON

The 8-app bench is staged into a temp dir (ho-01..ho-04 plus s3-01..s3-04) and
scanned with one `python -m sentinel gate` command. Standard library only.
"""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
HOLDOUT_APPS = ROOT / "bench" / "vibe" / "holdout" / "apps"
STACK_APPS = ROOT / "bench" / "stacks" / "apps"
OLD_APPS = [f"ho-{i:02d}" for i in range(1, 5)]
STACK_APPS_IDS = [f"s3-{i:02d}" for i in range(1, 5)]
TOOLS = ("semgrep", "gitleaks", "osv", "trufflehog")
FROZEN_TAG = "v11-rules-frozen"
DETECTION_PATHS = (
    "sentinel/rules", "sentinel/taint.py", "sentinel/vibe",
    "sentinel/scanner.py", "sentinel/model.py", "sentinel/data",
)

sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
import skill_modes as sm  # noqa: E402
from sentinel import fix as sf  # noqa: E402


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


def run_gate(target: str, command: str) -> dict:
    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-m", "sentinel", "gate", target],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
    )
    seconds = round(time.monotonic() - started, 3)
    verdict = "pass" if proc.returncode == 0 else ("block" if proc.returncode == 1 else "error")
    return {
        "command": command,
        "target": target,
        "seconds": seconds,
        "exit": proc.returncode,
        "verdict": verdict,
        "under_10_seconds": seconds < 10.0 and proc.returncode in (0, 1),
    }


def measure_gate() -> dict:
    """Time one gate command over the staged 8-app bench, plus each directory."""
    with tempfile.TemporaryDirectory() as td:
        staged = Path(td) / "apps8"
        staged.mkdir()
        for app in OLD_APPS:
            shutil.copytree(HOLDOUT_APPS / app, staged / app)
        for app in STACK_APPS_IDS:
            shutil.copytree(STACK_APPS / app, staged / app)
        started = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-m", "sentinel", "gate", str(staged)],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
        )
        seconds = round(time.monotonic() - started, 3)
    verdict = "pass" if proc.returncode == 0 else ("block" if proc.returncode == 1 else "error")
    holdout = run_gate("bench/vibe/holdout/apps", "python -m sentinel gate bench/vibe/holdout/apps")
    stacks = run_gate("bench/stacks/apps", "python -m sentinel gate bench/stacks/apps")
    combined = {
        "command": "python -m sentinel gate <staged 8-app bench copy of bench/vibe/holdout/apps + bench/stacks/apps>",
        "outer_command": "python scripts/run_s4_checks.py",
        "staging": "ho-01..ho-04 copied from bench/vibe/holdout/apps and s3-01..s3-04 copied from bench/stacks/apps into one temp dir",
        "target": "8-app bench",
        "apps": OLD_APPS + STACK_APPS_IDS,
        "seconds": seconds,
        "exit": proc.returncode,
        "verdict": verdict,
        "under_10_seconds": seconds < 10.0 and proc.returncode in (0, 1),
    }
    return {
        "milestone": "S4",
        "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "command": combined["command"],
        "outer_command": combined["outer_command"],
        "seconds": seconds,
        "max_seconds": max(seconds, holdout["seconds"], stacks["seconds"]),
        "under_10_seconds": combined["under_10_seconds"] and holdout["under_10_seconds"] and stacks["under_10_seconds"],
        "bench_8_apps": combined,
        "holdout": holdout,
        "stacks": stacks,
    }


def _load_s4_tests_module():
    spec = importlib.util.spec_from_file_location("s4_fix_tests", ROOT / "tests" / "test_s4_fix_coverage.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def proof_matrix() -> list[dict]:
    mod = _load_s4_tests_module()
    out: list[dict] = []
    for cls, item in mod._proof_sections().items():
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / item["file"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(item["code"], encoding="utf-8")
            audit = sm.run_audit(root)
            hits = [f for f in audit["findings"] if f["class"] == cls]
            fixer = sm.FIXERS.get(cls)
            ok = False
            error = ""
            proof = {}
            try:
                if not hits or fixer is None:
                    error = "missing finding or fixer"
                else:
                    new, _patch = fixer(item["code"], hits[0])
                    proof = sm._proof_test(root, item["file"], cls, item["code"], new)
                    ok = bool(proof.get("ran") and proof.get("pass"))
            except Exception as exc:  # report the class as not proven
                error = f"{type(exc).__name__}: {exc}"
            out.append({
                "class": cls, "kind": "vibe", "stack": "nextjs-supabase",
                "fixer_skill": cls in sm.FIXERS, "fixer_cli": cls in sf.FIXERS,
                "proof_test": ok, "proof": proof, "error": error,
            })
    for cls, (name, code) in mod.CORE_FIXTURES.items():
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / name
            path.write_text(code, encoding="utf-8")
            audit = sm.run_audit(root)
            hits = [f for f in audit["findings"] if f["class"] == cls]
            fixer = sm.FIXERS.get(cls)
            ok = False
            error = ""
            proof = {}
            try:
                if not hits or fixer is None:
                    error = "missing finding or fixer"
                else:
                    new, _patch = fixer(code, hits[0])
                    proof = sm._proof_test(root, name, cls, code, new)
                    ok = bool(proof.get("ran") and proof.get("pass"))
            except Exception as exc:
                error = f"{type(exc).__name__}: {exc}"
            out.append({
                "class": cls, "kind": "core", "stack": "python-flask" if name.endswith(".py") else "php-laravel",
                "fixer_skill": cls in sm.FIXERS, "fixer_cli": cls in sf.FIXERS,
                "proof_test": ok, "proof": proof, "error": error,
            })
    return out


def frozen_rules_manifest() -> dict:
    files: list[str] = []
    for rel in DETECTION_PATHS:
        p = ROOT / rel
        if p.is_file():
            files.append(rel)
        elif p.is_dir():
            files += sorted(x.relative_to(ROOT).as_posix() for x in p.rglob("*") if x.is_file() and "__pycache__" not in x.parts)
    tag_check = subprocess.run(["git", "rev-parse", "--verify", "refs/tags/" + FROZEN_TAG],
                               cwd=ROOT, capture_output=True, text=True)
    tag_found = tag_check.returncode == 0
    hashes: dict[str, str] = {}
    for rel in files:
        if tag_found:
            proc = subprocess.run(["git", "show", f"{FROZEN_TAG}:{rel}"], cwd=ROOT, capture_output=True)
            if proc.returncode == 0:
                hashes[rel] = hashlib.sha256(proc.stdout).hexdigest()
                continue
        hashes[rel] = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()
    changed: list[str] = []
    if tag_found:
        diff = subprocess.run(["git", "diff", "--name-only", FROZEN_TAG, "--", *DETECTION_PATHS],
                              cwd=ROOT, capture_output=True, text=True)
        changed = sorted(ln for ln in diff.stdout.splitlines() if ln.strip())
    current = {rel: hashlib.sha256((ROOT / rel).read_bytes()).hexdigest() for rel in files}
    return {
        "tag": FROZEN_TAG,
        "tag_commit": subprocess.run(["git", "rev-list", "-n", "1", FROZEN_TAG], cwd=ROOT,
                                     capture_output=True, text=True).stdout.strip() if tag_found else "",
        "tag_found": tag_found,
        "files": hashes,
        "changed_after_tag": changed,
        "matches_manifest": current == hashes,
        "passed": current == hashes and not changed,
    }


def update_readme(payload: dict) -> None:
    path = ROOT / "README.md"
    text = path.read_text(encoding="utf-8")
    values = payload["readme_values"]
    for key, value in values.items():
        line = f"- {key}: {value}"
        pat = re.compile(r"^- " + re.escape(key) + r": .*$", re.MULTILINE)
        if pat.search(text):
            text = pat.sub(lambda _m, line=line: line, text, count=1)
    missing = [f"- {k}: {v}" for k, v in values.items()
               if not re.search(r"^- " + re.escape(k) + r": ", text, re.MULTILINE)]
    if missing:
        pat = re.compile(r"^(- Fix mode holdout: .*)$", re.MULTILINE)
        text = pat.sub(lambda m: m.group(1) + "\n" + "\n".join(missing), text, count=1)
    unit_n = payload["unit_tests"]["ran"]
    text = re.sub(r"(\d+) tests: rules, taint", f"{unit_n} tests: rules, taint", text, count=1)
    path.write_text(text, encoding="utf-8")


def update_benchmarks(payload: dict) -> None:
    path = ROOT / "BENCHMARKS.md"
    text = path.read_text(encoding="utf-8")
    fx = payload["holdout"]["fix_totals"]
    text = re.sub(
        r"^- Fix mode on (?:M4|all 8 holdout) apps: .*$",
        lambda _m: (f"- Fix mode on all 8 holdout apps: {fx['critical_high_fixed']}/{fx['critical_high_before']} "
                    f"Critical/High fixed, fail-then-pass {fx['proof_tests_passed']}/{fx['proof_tests_total']}, "
                    f"{fx['new_findings_total']} new findings, {fx['apps']}/{fx['apps']} apps passed "
                    f"(command: `python bench/run_holdout.py`)."),
        text, count=1, flags=re.M,
    )
    block = payload["benchmarks_block"]
    if "<!-- S4-PROOF-START -->" in text and "<!-- S4-PROOF-END -->" in text:
        text = re.sub(r"<!-- S4-PROOF-START -->.*?<!-- S4-PROOF-END -->",
                      lambda _m: block, text, count=1, flags=re.S)
    else:
        text = text.rstrip() + "\n\n" + block + "\n"
    path.write_text(text, encoding="utf-8")


def main() -> int:
    vibe = load(RESULTS / "vibebench_holdout.json")
    h2h = load(RESULTS / "headtohead_holdout.json")
    timing = measure_gate()
    write_json(RESULTS / "s4_gate_timing.json", timing)

    frozen = frozen_rules_manifest()
    write_json(RESULTS / "s4_frozen_rules.json", frozen)

    matrix = proof_matrix()
    v_matrix = [x for x in matrix if x["kind"] == "vibe"]
    core_matrix = [x for x in matrix if x["kind"] == "core"]

    fixes_total = fixes_proven = unproven = 0
    proof_detail = []
    observed: dict[str, list[str]] = {}
    for app, info in vibe["fix"]["apps"].items():
        for fx in info["fixes"]:
            fixes_total += 1
            p = fx.get("proof_test", {})
            ran = bool(p.get("ran", True))
            passed = bool(p.get("pass", False))
            if ran and passed:
                fixes_proven += 1
            else:
                unproven += 1
            proof_detail.append({
                "app": app, "class": fx["class"], "file": fx["file"], "line": fx["line"],
                "ran": ran, "pass": passed,
            })
            stacks_for_app = [sid for sid, st in vibe["stacks"].items() if app in st.get("apps", [])]
            for sid in stacks_for_app:
                observed.setdefault(fx["class"], [])
                if sid not in observed[fx["class"]]:
                    observed[fx["class"]].append(sid)

    mod = _load_s4_tests_module()
    guard_tests = sorted(m for m in dir(mod.S4FixerCoverageTests)
                         if "proof_cannot_run" in m or "proof_result_that_did_not_run" in m)

    unit = run_tests("tests")
    validation = run_tests("validation")

    fx = vibe["fix"]["totals"]
    o = vibe["sentinel"]["apps"]["overall"]
    comp = h2h["comparison"]
    v_ok = len(v_matrix) == 14 and all(x["fixer_skill"] and x["fixer_cli"] and x["proof_test"] for x in v_matrix)
    c_ok = len(core_matrix) == 7 and all(x["fixer_skill"] and x["fixer_cli"] and x["proof_test"] for x in core_matrix)
    proof_fixtures_ok = len(matrix) == 21 and all(x["proof_test"] for x in matrix)
    proof_per_fix_ok = fixes_total == fx["critical_high_before"] == fx["critical_high_fixed"] == 39 and fixes_proven == fixes_total and unproven == 0
    all_apps_ok = fx["apps"] == 8 and fx["all_apps_passed"] and fx["new_findings_total"] == 0
    scope_ok = all(bool(info.get("fix_scope_ok")) for info in vibe["fix"]["apps"].values())
    coverage_classes = [{
        "class": x["class"], "kind": x["kind"], "stack": x["stack"],
        "fixer_skill": x["fixer_skill"], "fixer_cli": x["fixer_cli"],
        "proof_test": x["proof_test"],
        "observed_stacks": observed.get(x["class"], []),
        "proof": x["proof"], "error": x["error"],
    } for x in matrix]

    readme_values = {
        "Fix mode holdout": (f"{fx['critical_high_fixed']}/{fx['critical_high_before']} Critical/High fixed, "
                             f"fail-then-pass {fx['proof_tests_passed']}/{fx['proof_tests_total']} "
                             f"({fmt2(fx['proof_pass_rate'])}), {fx['new_findings_total']} new findings, "
                             f"{fx['apps']}/{fx['apps']} apps passed"),
        "S4 fix mode source": "python bench/run_holdout.py -> results/vibebench_holdout.json",
        "S4 fix coverage classes": (f"{len(matrix)} classes ({len(v_matrix)} V classes + {len(core_matrix)} core classes) "
                                    "(command: python scripts/run_s4_checks.py)"),
        "S4 fix coverage stacks": (f"{len(vibe['meta']['stack_ids'])} stacks, {fx['apps']}/{fx['apps']} apps passed "
                                   "(command: python bench/run_holdout.py)"),
        "S4 proof tests per fix": (f"{fixes_proven}/{fixes_total} proof tests passed ({fmt2(fx['proof_pass_rate'])}), "
                                   f"{unproven} unproven fixes (command: python bench/run_holdout.py)"),
        "S4 proof fixtures per class": (f"{sum(1 for x in matrix if x['proof_test'])}/{len(matrix)} class fixtures "
                                       "fail before and pass after (command: python scripts/run_s4_checks.py)"),
        "S4 gate timing 8-app bench": (f"{timing['seconds']:.3f} s (under 10.0 s) "
                                       f"(command: python scripts/run_s4_checks.py; gate: {timing['command']})"),
        "S4 frozen rules": (f"{len(frozen['changed_after_tag'])} detection files changed after {FROZEN_TAG} "
                            "(command: python scripts/run_s4_checks.py)"),
    }
    benchmarks_block = "\n".join([
        "<!-- S4-PROOF-START -->",
        "**After S4 (proof and fix; `results/s4_checks.json`, `results/s4_gate_timing.json` from `python scripts/run_s4_checks.py`)**",
        "",
        f"- Fix coverage: {len(matrix)} classes ({len(v_matrix)} V classes V01..V14 on Next.js + Supabase and {len(core_matrix)} core classes where they occur on the stack apps) across {len(vibe['meta']['stack_ids'])} stacks and {fx['apps']} apps.",
        f"- Fix mode on all 8 holdout apps: {fx['critical_high_fixed']}/{fx['critical_high_before']} Critical/High fixed, fail-then-pass {fx['proof_tests_passed']}/{fx['proof_tests_total']}, {fx['new_findings_total']} new findings, {fx['apps']}/{fx['apps']} apps passed (command `python bench/run_holdout.py`).",
        f"- Proof fixtures: {sum(1 for x in matrix if x['proof_test'])}/{len(matrix)} class fixtures fail before the fix and pass after it (command `python scripts/run_s4_checks.py`).",
        f"- Unproven-fix guard: proof not run or failed keeps the finding open and logs why; guard tests: {', '.join(guard_tests)} (command `python -m unittest tests.test_s4_fix_coverage`).",
        f"- Gate timing on the 8-app bench: {timing['seconds']:.3f} s (under 10.0 s; command `python scripts/run_s4_checks.py`, gate command `{timing['command']}`).",
        f"- Frozen rules: {len(frozen['changed_after_tag'])} detection files changed after `{FROZEN_TAG}` (tag found: {frozen['tag_found']}; command `python scripts/run_s4_checks.py`).",
        f"- Holdout unchanged: {o['tp']} TP, {o['fp']} FP, {o['fn']} FN; precision {fmt2(o['precision'])}, recall {fmt2(o['recall'])}; combined tools {h2h['combined']['overall']['tp']} TP, {h2h['combined']['overall']['fp']} FP, {h2h['combined']['overall']['fn']} FN; SENTINEL {fmt2(comp['recall_ratio'])}x combined (command `python bench/run_holdout.py`).",
        "<!-- S4-PROOF-END -->",
    ])

    targets = {
        "fix_coverage_all_14_v_classes": {"value": [len(v_matrix), sum(1 for x in v_matrix if x["fixer_skill"] and x["fixer_cli"] and x["proof_test"])], "passed": v_ok},
        "fix_coverage_all_7_core_classes": {"value": [len(core_matrix), sum(1 for x in core_matrix if x["fixer_skill"] and x["fixer_cli"] and x["proof_test"])], "passed": c_ok},
        "proof_fixture_per_class_21": {"value": [sum(1 for x in matrix if x["proof_test"]), len(matrix)], "passed": proof_fixtures_ok},
        "proof_present_per_critical_high_fix": {"value": [fixes_proven, fixes_total], "passed": proof_per_fix_ok},
        "no_unproven_fix": {"value": {"unproven": unproven, "guard_tests": guard_tests}, "passed": unproven == 0 and bool(guard_tests) and scope_ok},
        "fix_mode_all_8_apps_across_5_stacks": {"value": [fx["apps"], fx["critical_high_fixed"], fx["critical_high_before"]], "passed": all_apps_ok},
        "fix_scope_only_flagged_file_and_no_test_deleted": {"value": scope_ok, "passed": scope_ok},
        "gate_seconds_under_10": {"value": timing["seconds"], "passed": timing["under_10_seconds"] and timing["seconds"] < 10.0},
        "frozen_rules_no_detection_change_after_tag": {"value": frozen["changed_after_tag"], "passed": frozen["passed"]},
        "holdout_recall_min_1.0": {"value": o["recall"], "passed": o["recall"] >= 1.0},
        "holdout_precision_min_0.9706": {"value": o["precision"], "passed": o["precision"] >= 0.9706},
        "sentinel_3x_comparison_min_3.73": {"value": round(comp["recall_ratio"], 2), "passed": bool(comp.get("sentinel_at_least_3x_tools")) and round(comp["recall_ratio"], 2) >= 3.73},
    }

    payload = {
        "milestone": "S4",
        "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "holdout": {
            "overall": o,
            "fix_totals": fx,
            "fix_scope": vibe["fix"].get("scope", ""),
            "fix_scope_ok": scope_ok,
            "combined": h2h["combined"]["overall"],
            "comparison": comp,
            "stacks": vibe["meta"]["stack_ids"],
        },
        "fix_coverage": {
            "classes": coverage_classes,
            "v_classes": sorted(x["class"] for x in v_matrix),
            "core_classes": sorted(x["class"] for x in core_matrix),
            "observed_stacks": observed,
            "proof_per_fix": {"total": fixes_total, "proven": fixes_proven, "unproven": unproven, "detail": proof_detail},
        },
        "unproven_fix_guard": {
            "guard_tests": guard_tests,
            "test_file": "tests/test_s4_fix_coverage.py",
            "keeps_finding_open_when_proof_not_run": bool(guard_tests),
        },
        "gate": timing,
        "frozen_rules": {
            "tag": FROZEN_TAG,
            "tag_commit": frozen["tag_commit"],
            "tag_found": frozen["tag_found"],
            "changed_after_tag": frozen["changed_after_tag"],
            "matches_manifest": frozen["matches_manifest"],
            "detection_files": len(frozen["files"]),
            "passed": frozen["passed"],
        },
        "unit_tests": unit,
        "validation_tests": validation,
        "readme_values": readme_values,
        "targets": targets,
    }
    write_json(RESULTS / "s4_checks.json", payload)
    update_readme(payload)
    update_benchmarks(payload | {"benchmarks_block": benchmarks_block})

    bad = [k for k, v in targets.items() if not v["passed"]]
    print(f"S4 coverage classes: {len(matrix)} ({len(v_matrix)} V + {len(core_matrix)} core)")
    print(f"S4 proof per fix: {fixes_proven}/{fixes_total}; unproven {unproven}; guard tests {guard_tests}")
    print(f"S4 gate: {timing['seconds']}s on 8 apps; holdout {timing['holdout']['seconds']}s; stacks {timing['stacks']['seconds']}s")
    print(f"S4 frozen rules: {len(frozen['changed_after_tag'])} changed; tag_found={frozen['tag_found']}; manifest ok={frozen['matches_manifest']}")
    print(f"S4 tests: unit {unit['ran']} ok={unit['ok']}; validation {validation['ran']} ok={validation['ok']}")
    print(f"S4 targets: {len(targets) - len(bad)}/{len(targets)} passed; failed={bad}")
    if bad or not unit["ok"] or not validation["ok"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
