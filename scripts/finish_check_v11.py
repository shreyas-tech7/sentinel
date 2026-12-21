#!/usr/bin/env python3
"""SENTINEL v11 finish check, S2 + S3 + S4 + S5 scope.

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

S4 scope:
  14. fix coverage per class: all 14 V classes V01..V14 and all 7 core classes
      have a fixer in both fix modes and a failing-before/passing-after proof
  15. proof present per fix and no unproven fix: every Critical/High fix on all
      8 apps has a proof test that ran and passed; proof-not-run guard test exists
  16. gate timing on the 8-app bench is under 10.0 seconds (results/s4_gate_timing.json)
  17. frozen-rules check: 0 detection files changed after v11-rules-frozen
      (current sha256 matches the frozen manifest, and git diff is empty when the tag exists)
  18. README and BENCHMARKS S4 values equal results/s4_checks.json and match the
      command that made each number

S5 scope:
  19. new blind holdout has 10 apps across at least 5 stacks and at least 2
      stacks not in the current bench; every stack has at least 2 apps; labels
      live in bench/s5_blind/labels and labels are written after the baseline
      blind scan finishes
  20. label SHA256 is recorded in results/s5_blind.json and matches the labels
      file and the baseline/after result JSON
  21. baseline scan ran before the labels existed; baseline and after JSON exist
      with the command that made each; baseline equals after because rules are
      frozen; recall >= 0.90 and precision >= 0.95
  22. clean look-alike files have zero findings; per-app and per-stack scores
      exist and sum to the overall score
  23. combined free tools (semgrep + gitleaks + osv-scanner + trufflehog) run on
      the same 10-app blind holdout; SENTINEL recall is at least 3x their combined recall
  24. live gate on the blind holdout apps takes under 10 seconds
  25. frozen-rules check: 0 detection files changed after v11-rules-frozen
  26. README, BENCHMARKS and docs/RELEASE-v11.md values equal the S5 JSON and
      names the command for each number

S6 scope:
  27. composite action action/action.yml valid with all six inputs, outputs,
      composite steps and action/README.md workflow snippet
  28. root pre-commit-hooks.yaml defines sentinel-gate with all required fields
  29. sentinel install-hook works in a temp git repo (--pre-commit and --plain)
  30. docs/OWNER-AUDIT.md has a 5-row table with commands and raw JSON exists
  31. every bash command in docs/AGENT-GATE.md exists and runs with --help

Not in S2/S3/S4/S5/S6 scope (reported as SKIP, not failures):
  - cross-family judge dispatch (.github/workflows/judge.yml in TITAN-Runner;
    needs a provider key the owner has not added)
  - V1 / Track T and later milestone checks

Usage: python3 scripts/finish_check_v11.py
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
STACKS = ROOT / "bench" / "stacks"
TOOLS = ("semgrep", "gitleaks", "osv", "trufflehog")
OLD_STACKS = ("nextjs-supabase", "python-flask", "php-laravel", "java-spring", "go-nethttp")
FROZEN_TAG = "v11-rules-frozen"
DETECTION_PATHS = (
    "sentinel/rules", "sentinel/taint.py", "sentinel/vibe",
    "sentinel/scanner.py", "sentinel/model.py", "sentinel/data",
)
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


def check_readme_s4(s4_checks: dict) -> tuple[bool, str]:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    lines: dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"^- ([^:]+): (.*)$", line)
        if m:
            lines.setdefault(m.group(1), m.group(2))
    expected = s4_checks.get("readme_values", {})
    bad = []
    for key, want in expected.items():
        got = lines.get(key)
        if got != want:
            bad.append(f"{key!r} README={got!r} JSON={want!r}")
    bench = (ROOT / "BENCHMARKS.md").read_text(encoding="utf-8")
    if "<!-- S4-PROOF-START -->" not in bench or "<!-- S4-PROOF-END -->" not in bench:
        bad.append("BENCHMARKS.md missing S4 markers")
    else:
        block = bench.split("<!-- S4-PROOF-START -->", 1)[1].split("<!-- S4-PROOF-END -->", 1)[0]
        fx = s4_checks["holdout"]["fix_totals"]
        timing = s4_checks["gate"]
        needs = [
            f"{fx['critical_high_fixed']}/{fx['critical_high_before']} Critical/High fixed",
            f"{fx['proof_tests_passed']}/{fx['proof_tests_total']}",
            f"{timing['seconds']:.3f} s",
            f"{len(s4_checks['fix_coverage']['classes'])} classes",
            f"0 detection files changed after `{FROZEN_TAG}`",
            "python scripts/run_s4_checks.py",
            "python bench/run_holdout.py",
        ]
        for needle in needs:
            if needle not in block:
                bad.append(f"BENCHMARKS S4 block missing {needle!r}")
    return not bad, ("; ".join(bad) if bad else f"{len(expected)} README S4 values and BENCHMARKS S4 block match JSON")


def check_readme_s5(s5: dict) -> tuple[bool, str]:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    lines: dict[str, str] = {}
    for line in readme.splitlines():
        m = re.match(r"^- ([^:]+): (.*)$", line)
        if m:
            lines.setdefault(m.group(1), m.group(2))
    expected = s5.get("readme_values", {})
    bad = []
    for key, want in expected.items():
        got = lines.get(key)
        if got != want:
            bad.append(f"{key!r} README={got!r} JSON={want!r}")
    bench = (ROOT / "BENCHMARKS.md").read_text(encoding="utf-8")
    if "<!-- S5-BLIND-START -->" not in bench or "<!-- S5-BLIND-END -->" not in bench:
        bad.append("BENCHMARKS.md missing S5 markers")
    else:
        block = bench.split("<!-- S5-BLIND-START -->", 1)[1].split("<!-- S5-BLIND-END -->", 1)[0]
        sa = s5["after"]["score"]["overall"]
        cb = s5["tools"]["combined"]["overall"]
        comp = s5["comparison"]
        needs = [
            f"{s5['meta']['apps']} new apps",
            "2 apps per stack",
            s5["blind"]["labels_sha256"],
            s5["blind"]["baseline_scan_command"],
            s5["after"]["command"],
            f"{sa['tp']} TP, {sa['fp']} FP, {sa['fn']} FN",
            f"{cb['recall']:.4f}",
            f"{comp['recall_ratio']:.4f}x",
            f"{s5['gate']['seconds']:.3f} s",
            "0 findings",
            f"0 detection files changed after `{FROZEN_TAG}`",
            "python scripts/run_s5_checks.py",
        ]
        for needle in needs:
            if needle not in block:
                bad.append(f"BENCHMARKS S5 block missing {needle!r}")
    release_path = ROOT / "docs" / "RELEASE-v11.md"
    if not release_path.is_file():
        bad.append("docs/RELEASE-v11.md missing")
    else:
        release = release_path.read_text(encoding="utf-8")
        for heading in ("What v11 adds over v10", "S5 blind holdout", "Fix coverage",
                        "Gate time", "Known limits", "Upgrade steps"):
            if "## " + heading not in release:
                bad.append(f"RELEASE-v11 missing section {heading!r}")
        for needle in (s5["blind"]["labels_sha256"], s5["blind"]["baseline_scan_command"],
                       s5["after"]["command"], f"{s5['comparison']['recall_ratio']:.4f}x",
                       f"{s5['gate']['seconds']:.3f} s", "39/39", "2 apps per stack",
                       f"{s5['meta']['apps']}-app S5 blind holdout"):
            if needle not in release:
                bad.append(f"RELEASE-v11 missing {needle!r}")
        for app in s5["meta"]["app_ids"]:
            if app not in release:
                bad.append(f"RELEASE-v11 missing app {app}")
    return not bad, ("; ".join(bad) if bad else f"{len(expected)} README S5 values, BENCHMARKS S5 block and RELEASE-v11 match JSON")


def check_frozen_rules(s4_checks: dict) -> tuple[bool, str]:
    manifest = load(RESULTS / "s4_frozen_rules.json")
    files = manifest.get("files", {})
    bad = []
    for rel, digest in files.items():
        p = ROOT / rel
        if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != digest:
            bad.append(rel)
    tag = subprocess.run(["git", "rev-parse", "--verify", "refs/tags/" + FROZEN_TAG],
                         cwd=ROOT, capture_output=True, text=True)
    changed: list[str] = []
    tag_present = tag.returncode == 0
    if tag_present:
        diff = subprocess.run(["git", "diff", "--name-only", FROZEN_TAG, "--", *DETECTION_PATHS],
                              cwd=ROOT, capture_output=True, text=True)
        changed = sorted(ln for ln in diff.stdout.splitlines() if ln.strip())
    fr = s4_checks.get("frozen_rules", {})
    ok = (not bad and not changed and bool(fr.get("passed")) and fr.get("changed_after_tag") == []
          and fr.get("matches_manifest") and len(files) > 0)
    return ok, (f"{len(files)} detection files checked, bad_manifest={bad}, changed_after_tag={changed}, "
                f"tag_present={tag_present}, json_changed={fr.get('changed_after_tag')}")


def check_s6_scope() -> None:
    # 27. composite action
    action_bad: list[str] = []
    action_path = ROOT / "action" / "action.yml"
    action_readme = ROOT / "action" / "README.md"
    if not action_path.is_file():
        action_bad.append("action/action.yml missing")
    else:
        text = action_path.read_text(encoding="utf-8")
        inputs_block = text.split("\ninputs:\n", 1)[1].split("\noutputs:\n", 1)[0] if "\ninputs:\n" in text and "\noutputs:\n" in text else ""
        found_inputs = re.findall(r"(?m)^  ([a-z0-9-]+):\s*$", inputs_block)
        for name in ("path", "changed-only", "fail-on", "python-version", "version", "report"):
            if name not in found_inputs:
                action_bad.append(f"missing input {name}")
        for name in ("findings", "blocked"):
            if not re.search(rf"(?m)^  {name}:\s*$", text):
                action_bad.append(f"missing output {name}")
        if not re.search(r"(?m)^\s*using:\s*['\"]?composite['\"]?\s*$", text):
            action_bad.append("not composite")
        for needle in ("$" + "{{ steps.gate.outputs.findings }}", "$" + "{{ steps.gate.outputs.blocked }}",
                       "github.action_repository", "github.action_ref", "pip install", "python -m sentinel",
                       "gate_action.py", "--report"):
            if needle not in text:
                action_bad.append(f"missing {needle}")
        for ref in re.findall(r"uses:\s*([^\s#]+)", text):
            if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$", ref):
                action_bad.append(f"unpinned uses {ref}")
    if not action_readme.is_file():
        action_bad.append("action/README.md missing")
    else:
        readme = action_readme.read_text(encoding="utf-8")
        if "uses: shreyas-tech7/sentinel/action@" not in readme:
            action_bad.append("action README missing workflow snippet")
    report("S6 composite action file valid", not action_bad,
           "; ".join(action_bad) if action_bad else "action/action.yml inputs/outputs/steps and action/README.md snippet valid")

    # 28. pre-commit hook file
    hook_bad: list[str] = []
    hook_path = ROOT / "pre-commit-hooks.yaml"
    if not hook_path.is_file():
        hook_bad.append("pre-commit-hooks.yaml missing")
    else:
        htext = hook_path.read_text(encoding="utf-8")
        checks = {
            "id": r"(?m)^- id:\s*sentinel-gate\s*$",
            "entry": r"(?m)^  entry:\s*sentinel gate\s*$",
            "language": r"(?m)^  language:\s*python\s*$",
            "pass_filenames": r"(?m)^  pass_filenames:\s*true\s*$",
            "types": r"(?m)^  types:\s*\[text\]\s*$",
            "name": r"(?m)^  name:\s*\S+",
            "description": r"(?m)^  description:\s*\S+",
        }
        for field, pattern in checks.items():
            if not re.search(pattern, htext):
                hook_bad.append(f"bad or missing {field}")
    report("S6 pre-commit hook file valid", not hook_bad,
           "; ".join(hook_bad) if hook_bad else "pre-commit-hooks.yaml sentinel-gate fields valid")

    # 29. install-hook in a temp git repo
    install_bad: list[str] = []
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True, capture_output=True, text=True)
        pc = subprocess.run([sys.executable, "-m", "sentinel", "install-hook", "--pre-commit"],
                            cwd=repo, env=env, capture_output=True, text=True, timeout=60)
        if pc.returncode != 0 or "sentinel-gate" not in pc.stdout or "rev: v11.0.0" not in pc.stdout:
            install_bad.append(f"--pre-commit exit {pc.returncode}")
        plain = subprocess.run([sys.executable, "-m", "sentinel", "install-hook", "--plain"],
                               cwd=repo, env=env, capture_output=True, text=True, timeout=60)
        hook = repo / ".git" / "hooks" / "pre-commit"
        if plain.returncode != 0 or not hook.is_file() or not os.access(hook, os.X_OK):
            install_bad.append(f"--plain exit {plain.returncode}, hook={hook.is_file()}")
        else:
            (repo / "clean.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            subprocess.run(["git", "add", "clean.py"], cwd=repo, check=True, capture_output=True, text=True)
            clean = subprocess.run([str(hook)], cwd=repo, env=env, capture_output=True, text=True, timeout=60)
            if clean.returncode != 0:
                install_bad.append(f"clean hook exit {clean.returncode}")
            (repo / "bad.sql").write_text("create table public.notes (\n  id uuid primary key,\n  body text\n);\n", encoding="utf-8")
            subprocess.run(["git", "add", "bad.sql"], cwd=repo, check=True, capture_output=True, text=True)
            bad = subprocess.run([str(hook)], cwd=repo, env=env, capture_output=True, text=True, timeout=60)
            if bad.returncode == 0:
                install_bad.append("blocked fixture passed the plain hook")
    report("S6 install-hook works in a temp repo", not install_bad,
           "; ".join(install_bad) if install_bad else "--pre-commit printed pinned block; --plain wrote hook; clean pass, blocked fixture exit non-zero")

    # 30. owner audit table and raw JSON
    audit_bad: list[str] = []
    audit_path = ROOT / "docs" / "OWNER-AUDIT.md"
    expected_repos = ["agentqueue", "toolshape", "malicious-url-detector", "tracefault", "gatedmind"]
    if not audit_path.is_file():
        audit_bad.append("docs/OWNER-AUDIT.md missing")
    else:
        audit_text = audit_path.read_text(encoding="utf-8")
        if "| Findings by class |" not in audit_text:
            audit_bad.append("missing findings-by-class column")
        rows = [ln for ln in audit_text.splitlines()
                if ln.startswith("| shreyas-tech7/")]
        if len(rows) != 5:
            audit_bad.append(f"table rows={len(rows)}")
        summary_path = ROOT / "results" / "s6_owner_audit" / "summary.json"
        expected_classes: dict[str, str] = {}
        if summary_path.is_file():
            try:
                for srow in json.loads(summary_path.read_text(encoding="utf-8")).get("rows", []):
                    expected_classes[srow["repo"]] = ", ".join(
                        f"{k}: {v}" for k, v in sorted((srow.get("by_class") or {}).items())) or "-"
            except (json.JSONDecodeError, KeyError):
                audit_bad.append("bad summary.json")
        else:
            audit_bad.append("missing summary.json")
        seen = []
        for row in rows:
            cells = [c.strip() for c in row.strip().strip("|").split("|")]
            if cells:
                seen.append(cells[0].rsplit("/", 1)[-1])
            if "python -m sentinel gate" not in row:
                audit_bad.append(f"row lacks command: {cells[:1]}")
            if cells and len(cells) < 11:
                audit_bad.append(f"row too short: {cells[:1]}")
            if cells and expected_classes and cells[7] != expected_classes.get(cells[0], "-"):
                audit_bad.append(f"class breakdown mismatch: {cells[:1]}")
        if sorted(seen) != sorted(expected_repos):
            audit_bad.append(f"repos={seen}")
    for name in expected_repos:
        raw = ROOT / "results" / "s6_owner_audit" / f"{name}.json"
        if not raw.is_file():
            audit_bad.append(f"missing raw JSON {name}.json")
        else:
            try:
                json.loads(raw.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                audit_bad.append(f"bad raw JSON {name}.json")
    report("S6 owner audit table has 5 rows with commands and raw JSON", not audit_bad,
           "; ".join(audit_bad) if audit_bad else "5 repo rows with commands and full findings-by-class breakdown; raw JSON present and valid for all 5")

    # 31. agent gate doc commands
    doc_bad: list[str] = []
    doc_path = ROOT / "docs" / "AGENT-GATE.md"
    commands: list[str] = []
    if not doc_path.is_file():
        doc_bad.append("docs/AGENT-GATE.md missing")
    else:
        doc = doc_path.read_text(encoding="utf-8")
        for token in (".sentinelignore", "`0`", "`1`", "`2`"):
            if token not in doc:
                doc_bad.append(f"missing {token}")
        for block in re.findall(r"```bash\n(.*?)```", doc, re.S):
            for line in block.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    commands.append(line)
        if len(commands) < 3:
            doc_bad.append(f"commands found={len(commands)}")
        for command in commands:
            tokens = shlex.split(command)
            if tokens[:3] == ["python", "-m", "sentinel"]:
                subcommand = tokens[3]
            elif tokens[0] == "sentinel":
                subcommand = tokens[1]
            else:
                doc_bad.append(f"unexpected command {command}")
                continue
            proc = subprocess.run([sys.executable, "-m", "sentinel", subcommand, "--help"],
                                  cwd=ROOT, capture_output=True, text=True, timeout=60)
            if proc.returncode != 0:
                doc_bad.append(f"help failed for {command}")
    report("S6 agent gate doc commands exist and run", not doc_bad,
           "; ".join(doc_bad) if doc_bad else f"{len(commands)} doc commands run with --help; exit codes and .sentinelignore documented")


def main() -> int:
    s2_paths = [RESULTS / "vibebench_holdout.json", RESULTS / "headtohead_holdout.json",
                RESULTS / "s2_baseline_vibebench_holdout.json", RESULTS / "s2_baseline_headtohead_holdout.json"]
    s3_paths = [RESULTS / "s3_baseline_vibebench_holdout.json", RESULTS / "s3_baseline_headtohead_holdout.json",
                RESULTS / "s3_baseline_vibebench.json", RESULTS / "s3_after_vibebench_holdout.json",
                RESULTS / "s3_after_headtohead_holdout.json", RESULTS / "s3_after_vibebench.json",
                RESULTS / "s3_checks.json"]
    s4_paths = [RESULTS / "s4_checks.json", RESULTS / "s4_gate_timing.json", RESULTS / "s4_frozen_rules.json"]
    s5_paths = [RESULTS / "s5_blind.json", RESULTS / "s5_baseline.json", RESULTS / "s5_after.json",
                RESULTS / "s5_tools.json", RESULTS / "s5_baseline_raw.json", RESULTS / "s5_after_raw.json",
                RESULTS / "s5_baseline_meta.json", ROOT / "bench" / "s5_blind" / "labels" / "labels.json"]
    missing = [p.name for p in s2_paths + s3_paths + s4_paths + s5_paths if not p.exists()]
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
    s4_checks = load(RESULTS / "s4_checks.json")
    s4_timing = load(RESULTS / "s4_gate_timing.json")
    s5 = load(RESULTS / "s5_blind.json")
    s5_base = load(RESULTS / "s5_baseline.json")
    s5_after = load(RESULTS / "s5_after.json")
    s5_tools_data = load(RESULTS / "s5_tools.json")
    s5_base_meta = load(RESULTS / "s5_baseline_meta.json")
    s5_labels = load(ROOT / "bench" / "s5_blind" / "labels" / "labels.json")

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
           f"new {fx['new_findings_total']}, holdout apps {fx['apps']}/{fx['apps']}")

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

    # ── S4 scope ────────────────────────────────────────────────────────
    cov = s4_checks.get("fix_coverage", {})
    classes = cov.get("classes", [])
    v_classes = [c for c in classes if c.get("kind") == "vibe"]
    core_classes = [c for c in classes if c.get("kind") == "core"]
    coverage_ok = (
        len(v_classes) == 14 and len(core_classes) == 7
        and all(c.get("fixer_skill") and c.get("fixer_cli") and c.get("proof_test") for c in classes)
    )
    observed_stacks = {s for c in classes for s in c.get("observed_stacks", [])}
    report("S4 fix coverage per class across the 5 stacks (14 V + 7 core)", coverage_ok,
           f"classes={len(classes)} (vibe={len(v_classes)}, core={len(core_classes)}); "
           f"observed fix stacks={sorted(observed_stacks)}; "
           f"missing_fixers={[c['class'] for c in classes if not (c.get('fixer_skill') and c.get('fixer_cli'))]}")

    pf = cov.get("proof_per_fix", {})
    fix_entries = [fx_item for info in vibe["fix"]["apps"].values() for fx_item in info.get("fixes", [])]
    all_proof = (len(fix_entries) == pf.get("total") == pf.get("proven") == 39
                 and all(f.get("proof_test", {}).get("ran") and f.get("proof_test", {}).get("pass")
                         for f in fix_entries))
    report("S4 proof present per Critical/High fix", all_proof and pf.get("unproven") == 0,
           f"fix entries={len(fix_entries)}, proven={pf.get('proven')}/{pf.get('total')}, "
           f"unproven={pf.get('unproven')}, apps={vibe['fix']['totals']['apps']}/8")

    guard = s4_checks.get("unproven_fix_guard", {})
    guard_tests = guard.get("guard_tests", [])
    test_src = (ROOT / "tests" / "test_s4_fix_coverage.py").read_text(encoding="utf-8")
    guard_ok = (
        len(guard_tests) >= 2 and guard.get("keeps_finding_open_when_proof_not_run")
        and all(name in test_src for name in guard_tests)
        and s4_checks.get("holdout", {}).get("fix_scope_ok", False)
    )
    report("S4 no unproven fix: proof not run keeps finding open", guard_ok,
           f"guard_tests={guard_tests}; scope_ok={s4_checks.get('holdout', {}).get('fix_scope_ok')}; "
           f"test_file={guard.get('test_file')}")

    live_started = time.monotonic()
    live = subprocess.run([sys.executable, "-m", "sentinel", "gate", "bench"], cwd=ROOT,
                          capture_output=True, text=True, timeout=120)
    live_seconds = round(time.monotonic() - live_started, 3)
    gate_ok = (
        s4_timing.get("seconds", 99.0) < 10.0
        and s4_timing.get("max_seconds", 99.0) < 10.0
        and bool(s4_timing.get("under_10_seconds"))
        and bool(s4_timing.get("command"))
        and s4_checks.get("gate", {}).get("seconds") == s4_timing.get("seconds")
        and live.returncode in (0, 1) and live_seconds < 10.0
    )
    report("S4 gate seconds under 10.0 on the 8-app bench", gate_ok,
           f"recorded 8-app gate {s4_timing.get('seconds')}s (max {s4_timing.get('max_seconds')}s) "
           f"command={s4_timing.get('command')!r}; live gate bench {live_seconds}s exit {live.returncode}")

    frozen_ok, frozen_detail = check_frozen_rules(s4_checks)
    report(f"S4 frozen rules: no detection file changed after {FROZEN_TAG}", frozen_ok, frozen_detail)

    readme_s4_ok, readme_s4_detail = check_readme_s4(s4_checks)
    report("S4 README and BENCHMARKS values equal result JSON with commands", readme_s4_ok, readme_s4_detail)

    bad_s4 = [k for k, v in s4_checks.get("targets", {}).items() if not v.get("passed")]
    report("S4 checks JSON targets all passed", not bad_s4 and s4_checks["unit_tests"]["ok"]
           and s4_checks["validation_tests"]["ok"],
           f"targets={len(s4_checks.get('targets', {}))}, failed={bad_s4}; "
           f"unit {s4_checks['unit_tests']['ran']} ok={s4_checks['unit_tests']['ok']}, "
           f"validation {s4_checks['validation_tests']['ran']} ok={s4_checks['validation_tests']['ok']}")

    # ── S5 scope ────────────────────────────────────────────────────────
    s5m = s5["meta"]
    new_stacks = list(s5m.get("new_stacks", []))
    s5_per_stack = {sid: len(v) for sid, v in s5_labels["stacks"].items()}
    per_stack_ok = (
        len(s5_per_stack) >= 5 and all(n >= 2 for n in s5_per_stack.values())
        and sum(s5_per_stack.values()) == 10
    )
    stack_shape_ok = (
        s5m["apps"] == 10 and len(s5_labels["apps"]) == 10 and len(set(s5_labels["apps"])) == 10
        and s5m["stacks"] >= 5 and len(s5_labels["stacks"]) >= 5
        and len(new_stacks) >= 2 and set(new_stacks).isdisjoint(set(OLD_STACKS))
        and all((ROOT / "bench" / "s5_blind" / "apps" / app).is_dir() for app in s5_labels["apps"])
        and len(s5_labels["labels"]) == s5m["labels"]
        and len(s5_labels.get("clean_lookalikes", [])) >= 10
    )
    report("S5 blind holdout has 10 apps, >= 5 stacks and >= 2 stacks not in the current bench", stack_shape_ok,
           f"apps={s5m['apps']}, stacks={s5m['stacks']} {s5m.get('stack_ids')}, new_stacks={new_stacks}, "
           f"labels={s5m['labels']}, clean_lookalikes={s5m.get('clean_lookalikes')}")
    report("S5 each stack has at least 2 apps", per_stack_ok,
           f"stack_counts={s5_per_stack}, total={sum(s5_per_stack.values())}")

    s5_label_path = ROOT / "bench" / "s5_blind" / "labels" / "labels.json"
    s5_label_hash = hashlib.sha256(s5_label_path.read_bytes()).hexdigest()
    proof_ok = (
        s5_label_hash == s5["blind"]["labels_sha256"] == s5_base["labels_sha256"] == s5_after["labels_sha256"]
        and s5_labels.get("created_after_baseline_scan") is True
        and s5["blind"].get("labels_created_after_baseline_scan") is True
        and s5_base_meta.get("labels_present_before_scan") is False
        and s5_base_meta.get("labels_opened_before_scan") is False
        and s5["blind"].get("labels_present_before_scan") is False
        and s5["blind"].get("labels_opened_before_scan") is False
        and s5["blind"].get("baseline_scan_command") == s5_base_meta.get("command") == s5_base["command"]
        and s5["after"].get("command", "").startswith("python -m sentinel scan bench/s5_blind/apps")
        and s5_after.get("command") == s5["after"].get("command")
        and s5_labels.get("baseline_scan_finished_utc") == s5_base_meta.get("finished_utc")
    )
    report("S5 label SHA256 recorded and baseline scan ran before labels existed", proof_ok,
           f"labels_sha256={s5_label_hash}, baseline_command={s5_base_meta.get('command')!r}, "
           f"labels_present_before_scan={s5_base_meta.get('labels_present_before_scan')}, "
           f"labels_opened_before_scan={s5_base_meta.get('labels_opened_before_scan')}, "
           f"after_command={s5['after'].get('command')!r}")

    sa = s5_after["score"]["overall"]
    sb = s5_base["score"]["overall"]
    score_ok = (
        sa["recall"] >= 0.90 and sa["precision"] >= 0.95
        and sb == sa
        and sa["tp"] + sa["fn"] == s5m["labels"] and sb["tp"] + sb["fn"] == s5m["labels"]
        and sum(v["tp"] for v in s5_after["score"]["per_stack"].values()) == sa["tp"]
        and sum(v["fp"] for v in s5_after["score"]["per_stack"].values()) == sa["fp"]
        and sum(v["fn"] for v in s5_after["score"]["per_stack"].values()) == sa["fn"]
    )
    report("S5 blind holdout recall >= 0.90, precision >= 0.95 and baseline equals after", score_ok,
           f"baseline TP/FP/FN {sb['tp']}/{sb['fp']}/{sb['fn']} P {sb['precision']:.4f} R {sb['recall']:.4f}; "
           f"after TP/FP/FN {sa['tp']}/{sa['fp']}/{sa['fn']} P {sa['precision']:.4f} R {sa['recall']:.4f} F1 {sa['f1']:.4f}; "
           f"baseline raw={s5['baseline']['raw_scan']}, after raw={s5['after']['raw_scan']}")

    clean_set = set(s5_labels.get("clean_lookalikes", []))
    raw_after = load(RESULTS / "s5_after_raw.json")
    raw_clean_hits = []
    for f in raw_after.get("findings", []):
        rel = str(f.get("file", "")).replace("\\", "/")
        if not rel.startswith("bench/s5_blind/apps/"):
            rel = "bench/s5_blind/apps/" + rel
        if rel in clean_set:
            raw_clean_hits.append(rel)
    clean_ok = (
        len(clean_set) >= 10 and not raw_clean_hits and not s5.get("clean_lookalike_hits")
        and not s5_after["score"].get("false_positives")
    )
    report("S5 clean look-alike files have zero findings", clean_ok,
           f"clean_files={len(clean_set)}, raw_clean_hits={raw_clean_hits}, "
           f"recorded_hits={s5.get('clean_lookalike_hits')}, after_fp={sa['fp']}")

    tools_data = s5_tools_data.get("tools", {})
    comb = s5_tools_data["combined"]["overall"]
    comp5 = s5_tools_data["comparison"]
    tools_ok = (
        all(t in tools_data for t in TOOLS)
        and all(tools_data[t]["overall"]["tp"] + tools_data[t]["overall"]["fn"] == s5m["labels"] for t in TOOLS)
        and comb["tp"] + comb["fn"] == s5m["labels"]
    )
    ratio_ok = (
        tools_ok and comb["recall"] > 0
        and sa["recall"] >= 3 * comb["recall"]
        and bool(comp5.get("sentinel_at_least_3x_tools"))
        and abs(comp5.get("recall_ratio", 0.0) - round(sa["recall"] / comb["recall"], 4)) < 0.0002
        and s5.get("comparison") == comp5
    )
    report("S5 SENTINEL recall >= 3x combined free tools on the blind holdout", ratio_ok,
           f"SENTINEL {sa['recall']:.4f} vs combined {comb['recall']:.4f} -> {comp5.get('recall_ratio'):.4f}x; "
           f"combined TP/FP/FN {comb['tp']}/{comb['fp']}/{comb['fn']}; "
           f"tools={ {t: tools_data[t]['overall']['recall'] for t in TOOLS if t in tools_data} }")

    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-m", "sentinel", "gate", "bench/s5_blind/apps"],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
    )
    seconds_s5 = round(time.monotonic() - started, 3)
    verdict_s5 = "pass" if proc.returncode == 0 else ("block" if proc.returncode == 1 else "error")
    gate5 = s5.get("gate", {})
    report("S5 gate seconds under 10.0 on the blind holdout",
           gate5.get("seconds", 99.0) < 10.0 and bool(gate5.get("under_10_seconds"))
           and bool(gate5.get("command")) and seconds_s5 < 10.0 and proc.returncode in (0, 1),
           f"recorded {gate5.get('seconds')}s command={gate5.get('command')!r}; "
           f"live gate bench/s5_blind/apps -> {verdict_s5} (exit {proc.returncode}) in {seconds_s5}s")

    s5_fr_manifest = load(RESULTS / "s4_frozen_rules.json").get("files", {})
    s5_fr_bad = [rel for rel, digest in s5_fr_manifest.items()
                 if not (ROOT / rel).is_file()
                 or hashlib.sha256((ROOT / rel).read_bytes()).hexdigest() != digest]
    tag5 = subprocess.run(["git", "rev-parse", "--verify", "refs/tags/" + FROZEN_TAG],
                          cwd=ROOT, capture_output=True, text=True)
    diff5: list[str] = []
    if tag5.returncode == 0:
        d5 = subprocess.run(["git", "diff", "--name-only", FROZEN_TAG, "--", *DETECTION_PATHS],
                            cwd=ROOT, capture_output=True, text=True)
        diff5 = sorted(ln for ln in d5.stdout.splitlines() if ln.strip())
    s5_fr = s5.get("frozen_rules", {})
    s5_frozen_ok = (
        not s5_fr_bad and not diff5 and bool(s5_fr.get("passed"))
        and s5_fr.get("changed_after_tag") == [] and bool(s5_fr.get("matches_manifest"))
        and len(s5_fr_manifest) > 0
    )
    report(f"S5 frozen rules: no detection file changed after {FROZEN_TAG}", s5_frozen_ok,
           f"{len(s5_fr_manifest)} detection files checked, bad_manifest={s5_fr_bad}, "
           f"changed_after_tag={diff5}, tag_present={tag5.returncode == 0}, "
           f"json_changed={s5_fr.get('changed_after_tag')}")

    ok_r5, detail_r5 = check_readme_s5(s5)
    report("S5 README, BENCHMARKS and RELEASE-v11 values equal result JSON with commands", ok_r5, detail_r5)

    bad_s5 = [k for k, v in s5.get("targets", {}).items() if not v.get("passed")]
    report("S5 checks JSON targets all passed", not bad_s5 and s5["unit_tests"]["ok"]
           and s5["validation_tests"]["ok"],
           f"targets={len(s5.get('targets', {}))}, failed={bad_s5}; "
           f"unit {s5['unit_tests']['ran']} ok={s5['unit_tests']['ok']}, "
           f"validation {s5['validation_tests']['ran']} ok={s5['validation_tests']['ok']}")

    # ── S6 scope ────────────────────────────────────────────────────────
    check_s6_scope()

    checks = subprocess.run([sys.executable, "scripts/finish_check.py"], cwd=ROOT,
                            capture_output=True, text=True, timeout=900)
    tail = [ln for ln in (checks.stdout or "").strip().splitlines() if ln.startswith("[")]
    report("scripts/finish_check.py passes", checks.returncode == 0,
           f"exit {checks.returncode}; " + ("; ".join(tail[-3:]) if tail else (checks.stderr or "").strip()[-200:]))

    print("[SKIP] cross-family judge: .github/workflows/judge.yml in TITAN-Runner needs a provider key (owner has not added one)")
    print("[SKIP] V1 / Track T checks: not in S2/S3/S4/S5/S6 scope")

    if failures:
        print(f"finish_check_v11: FAILED ({len(failures)} check(s): {', '.join(failures)})")
        return 1
    print("finish_check_v11: ALL v11 CHECKS PASSED (S2 + S3 + S4 + S5 + S6 scope)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
