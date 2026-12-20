#!/usr/bin/env python3
"""Run the M3 skill targets and write the result files.

Writes:
  results/m3_audit.json           audit mode on app-01..app-08 scored against the app labels
  results/m3_fix.json             fix mode on fresh /tmp copies of 4 dev apps
  results/m3_skill_scanners.json  SkillSpector and cisco-ai-skill-scanner on skill/
  results/m3_findings.json        every finding from bench/run_vibebench.py --findings

Raw scanner reports are written to results/ as skillspector_skill.json,
skillspector_skill_dir.json and cisco_skill_scanner.json; results/ is gitignored
except the summary JSONs the M3 document renders from.

Standard library only. The skill scanners are free tools installed in a venv
(default /tmp/skillsvenv); pass --skillspector-bin and --skill-scanner-bin to
point at them, or --skip-scanners to reuse an existing scanners result file.

Usage:
  python3 bench/run_m3_skill.py
  python3 bench/run_m3_skill.py --fix-apps app-01,app-03,app-04,app-08
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "bench"))
import skill_modes as sm  # noqa: E402
import run_vibebench as vb  # noqa: E402

RESULTS = ROOT / "results"
DEFAULT_FIX_APPS = ("app-01", "app-03", "app-04", "app-08")


def write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def run_audit() -> dict:
    apps: dict[str, dict] = {}
    preds: list[dict] = []
    for i in range(1, 9):
        name = f"app-{i:02d}"
        audit = sm.run_audit(Path("bench/vibe/apps") / name)
        apps[name] = audit
        for f in audit["findings"]:
            preds.append({"file": f["file"], "line": f["line"], "class": f["class"],
                          "rule": f["rule"], "catalog_id": f["catalog_id"],
                          "skill_severity": f["severity"]})
    truth = vb.app_truth()
    score = vb.score(preds, truth, vb.vibe_classes(), line_match=True)
    payload = {
        "meta": {
            "milestone": "M3",
            "mode": "audit",
            "skill": sm.SKILL_NAME,
            "skill_version": sm.SKILL_VERSION,
            "source": "skill output from scripts/skill_modes.py audit (not raw scanner JSON)",
            "matching": "file + class + line within 5, same as bench/run_vibebench.py apps",
        },
        "apps": apps,
        "app_summaries": {name: a["summary"] for name, a in apps.items()},
        "score": score,
        "targets": {
            "audit_recall_min_0.90": {
                "value": score["overall"]["recall"],
                "passed": score["overall"]["recall"] >= 0.90,
            },
            "audit_precision_min_0.85": {
                "value": score["overall"]["precision"],
                "passed": score["overall"]["precision"] >= 0.85,
            },
        },
    }
    write_json(RESULTS / "m3_audit.json", payload)
    return payload


def run_fix(fix_apps: tuple[str, ...]) -> dict:
    base = Path("/tmp/m3-fix")
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)
    apps: dict[str, dict] = {}
    total_ch = total_fixed = total_proof = total_new = 0
    for name in fix_apps:
        src = ROOT / "bench" / "vibe" / "apps" / name
        dst = base / name
        shutil.copytree(src, dst)
        result = sm.run_fix(dst, write=True)
        write_json(RESULTS / f"m3_fix_{name}.json", result)
        ch_before = sum(1 for f in result["before"]["findings"] if f["severity"] in ("critical", "high"))
        fixed = len(result["fixes"])
        proof_pass = result["proof_tests"]["passed"]
        apps[name] = {
            "copy": dst.as_posix(),
            "critical_high_before": ch_before,
            "critical_high_fixed": fixed,
            "unfixed": result["unfixed"],
            "remaining_critical_high": len(result["remaining_critical_high"]),
            "proof_tests_total": result["proof_tests"]["total"],
            "proof_tests_passed": proof_pass,
            "proof_pass_rate": result["proof_tests"]["rate"],
            "new_findings": result["new_findings_count"],
            "before_summary": result["before"]["summary"],
            "after_summary": result["after"]["summary"],
            "after_findings": [
                {"class": f["class"], "severity": f["severity"], "file": f["file"], "line": f["line"]}
                for f in result["after"]["findings"]
            ],
            "fixes": [
                {"class": x["class"], "rule": x["rule"], "file": x["file"], "line": x["line"],
                 "patch": x["patch"], "proof_test": x["proof_test"]}
                for x in result["fixes"]
            ],
            "exit_code": result["exit_code"],
            "passed": bool(result["exit_code"] == 0 and result["all_critical_high_fixed"]
                           and result["new_findings_count"] == 0
                           and result["proof_tests"]["rate"] == 1.0),
        }
        total_ch += ch_before
        total_fixed += fixed
        total_proof += proof_pass
        total_new += result["new_findings_count"]
    payload = {
        "meta": {
            "milestone": "M3",
            "mode": "fix",
            "skill": sm.SKILL_NAME,
            "skill_version": sm.SKILL_VERSION,
            "copies": base.as_posix(),
            "source": "skill output from scripts/skill_modes.py fix (not raw scanner JSON)",
        },
        "apps": apps,
        "totals": {
            "apps": len(apps),
            "critical_high_before": total_ch,
            "critical_high_fixed": total_fixed,
            "proof_tests_passed": total_proof,
            "proof_tests_total": total_ch,
            "proof_pass_rate": round(total_proof / total_ch, 4) if total_ch else 1.0,
            "new_findings_total": total_new,
            "all_apps_passed": all(a["passed"] for a in apps.values()),
        },
    }
    write_json(RESULTS / "m3_fix.json", payload)
    return payload


def _count_issues(issues: list[dict]) -> dict:
    sev: dict[str, int] = {}
    for i in issues:
        s = str(i.get("severity", "")).upper()
        sev[s] = sev.get(s, 0) + 1
    return {
        "total": len(issues),
        "critical": sev.get("CRITICAL", 0),
        "high": sev.get("HIGH", 0),
        "medium": sev.get("MEDIUM", 0),
        "low": sev.get("LOW", 0),
        "info": sev.get("INFO", 0),
        "high_or_critical": sev.get("HIGH", 0) + sev.get("CRITICAL", 0),
    }


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=600)


def run_scanners(skillspector: str, skill_scanner: str) -> dict:
    sp_file = RESULTS / "skillspector_skill.json"
    sp_dir = RESULTS / "skillspector_skill_dir.json"
    cs_file = RESULTS / "cisco_skill_scanner.json"
    commands = {
        "skillspector_version": [skillspector, "--version"],
        "skillspector_skill_md": [skillspector, "scan", "skill/SKILL.md", "--no-llm",
                                  "--format", "json", "--output", str(sp_file)],
        "skillspector_skill_dir": [skillspector, "scan", "skill/", "--no-llm",
                                   "--format", "json", "--output", str(sp_dir)],
        "skill_scanner_version": [skill_scanner, "--version"],
        "skill_scanner_skill_dir": [skill_scanner, "scan", "skill/",
                                    "--format", "json", "--output", str(cs_file)],
    }
    versions: dict[str, str] = {}
    for key in ("skillspector_version", "skill_scanner_version"):
        proc = _run(commands[key])
        versions[key] = (proc.stdout or proc.stderr).strip().splitlines()[-1] if (proc.stdout or proc.stderr).strip() else ""
    # The skill scanners exit non-zero when they report findings; the JSON report is the result.
    for key, out in (("skillspector_skill_md", sp_file), ("skillspector_skill_dir", sp_dir),
                     ("skill_scanner_skill_dir", cs_file)):
        proc = _run(commands[key])
        if not out.exists() or out.stat().st_size == 0:
            raise RuntimeError(f"{key} failed (exit {proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}")

    sp_single = json.loads(sp_file.read_text(encoding="utf-8"))
    sp_directory = json.loads(sp_dir.read_text(encoding="utf-8"))
    cs = json.loads(cs_file.read_text(encoding="utf-8"))
    single_counts = _count_issues(sp_single.get("issues", []))
    dir_counts = _count_issues(sp_directory.get("issues", []))
    cs_counts = _count_issues(cs.get("findings", []))
    dir_high_ids = sorted({str(i.get("id", "")) for i in sp_directory.get("issues", [])
                           if str(i.get("severity", "")).upper() in ("HIGH", "CRITICAL")})
    payload = {
        "meta": {
            "milestone": "M3",
            "tools": "free and open source only: SkillSpector (PyPI skillspector) and cisco-ai-skill-scanner",
        },
        "skillspector": {
            "version": versions["skillspector_version"],
            "command": "skillspector scan skill/SKILL.md --no-llm --format json --output results/skillspector_skill.json",
            "raw_report": "results/skillspector_skill.json (local, gitignored)",
            "counts": single_counts,
            "high_findings": single_counts["high_or_critical"],
            "pass": single_counts["high_or_critical"] == 0,
            "directory_scan": {
                "command": "skillspector scan skill/ --no-llm --format json --output results/skillspector_skill_dir.json",
                "raw_report": "results/skillspector_skill_dir.json (local, gitignored)",
                "counts": dir_counts,
                "high_findings": dir_counts["high_or_critical"],
                "high_rule_ids": dir_high_ids,
                "note": ("Directory scan also inspects the long reference documents under skill/references/. "
                         "Some of its HIGH results are AE1 'referenced artifact was not completely inspected' "
                         "coverage notes: the bounded static parser stops on very large markdown references "
                         "and on local path-like strings (for example '@/lib/supabase/server'). AE1 is a "
                         "scanner ledger signal, not a content finding from a rule; the rest are static "
                         "pattern matches on defensive security examples in the references (for example "
                         "'debug mode on' or a deliberately bad JSX snippet). The skill manifest scan "
                         "(skill/SKILL.md, the supported single-file mode) is the gating SkillSpector result."),
            },
        },
        "skill_scanner": {
            "version": versions["skill_scanner_version"],
            "command": "skill-scanner scan skill/ --format json --output results/cisco_skill_scanner.json",
            "raw_report": "results/cisco_skill_scanner.json (local, gitignored)",
            "counts": cs_counts,
            "max_severity": cs.get("max_severity"),
            "is_safe": cs.get("is_safe"),
            "high_findings": cs_counts["high_or_critical"],
            "pass": cs_counts["high_or_critical"] == 0,
        },
        "targets": {
            "skillspector_zero_high": {
                "value": single_counts["high_or_critical"],
                "passed": single_counts["high_or_critical"] == 0,
            },
            "skill_scanner_zero_high": {
                "value": cs_counts["high_or_critical"],
                "passed": cs_counts["high_or_critical"] == 0,
            },
        },
    }
    write_json(RESULTS / "m3_skill_scanners.json", payload)
    return payload


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fix-apps", default=",".join(DEFAULT_FIX_APPS))
    ap.add_argument("--skillspector-bin", default="/tmp/skillsvenv/bin/skillspector")
    ap.add_argument("--skill-scanner-bin", default="/tmp/skillsvenv/bin/skill-scanner")
    ap.add_argument("--skip-scanners", action="store_true")
    args = ap.parse_args(argv)

    audit = run_audit()
    fix_apps = tuple(x.strip() for x in args.fix_apps.split(",") if x.strip())
    fix = run_fix(fix_apps)
    if not args.skip_scanners:
        run_scanners(args.skillspector_bin, args.skill_scanner_bin)

    # Stable findings export from the bench scorer's new --findings flag.
    proc = _run([sys.executable, "bench/run_vibebench.py", "--only", "apps",
                 "--findings", "results/m3_findings.json"])
    if proc.returncode != 0:
        print(proc.stderr, file=sys.stderr)
        return proc.returncode

    print(json.dumps({
        "audit": audit["score"]["overall"],
        "audit_targets": audit["targets"],
        "fix_totals": fix["totals"],
    }, indent=1))
    return 0 if (all(t["passed"] for t in audit["targets"].values())
                 and fix["totals"]["all_apps_passed"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
