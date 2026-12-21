#!/usr/bin/env python3
"""Measure the frozen SENTINEL scanner on the M4 blind holdout.

Inputs:
  bench/vibe/holdout/apps/ho-01 .. ho-04       fresh blind generated apps
  bench/vibe/holdout/labels/ho-NN.json         certified labels (A, B, adjudicator)
  bench/vibe/holdout/PROMPTS.md                prompt record

Outputs:
  results/vibebench_holdout.json               SENTINEL score + fix mode proof + misses
  results/headtohead_holdout.json              SENTINEL + semgrep + gitleaks + osv + trufflehog + combined
  bench/vibe/holdout/MANIFEST.sha256           sha256 of every holdout file

The scanner is imported from sentinel/ unchanged; nothing under sentinel/ is
edited by this script. Standard library only (plus the free baseline tools if
installed on PATH or in /tmp/tools).

Usage:
  python3 bench/run_holdout.py
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))
import skill_modes as sm  # noqa: E402
import bench.run_vibebench as vb  # noqa: E402
from sentinel import __version__ as SENTINEL_VERSION  # noqa: E402

HOLDOUT = ROOT / "bench" / "vibe" / "holdout"
RESULTS = ROOT / "results"
APPS = [f"ho-{i:02d}" for i in range(1, 5)]
TARGET_REL = "bench/vibe/holdout/apps"


def write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def holdout_truth() -> list[dict]:
    out = []
    for app in APPS:
        data = json.loads((HOLDOUT / "labels" / f"{app}.json").read_text(encoding="utf-8"))
        for label in data["labels"]:
            out.append({**label, "app": app})
    return out


def read_sentinel() -> list[dict]:
    return vb.run_sentinel(TARGET_REL)


def combined(pred_lists: list[list[dict]]) -> list[dict]:
    merged: list[dict] = []
    seen = set()
    for preds in pred_lists:
        for p in sorted(preds, key=lambda x: (x["file"], x["line"], x["class"], x["rule"])):
            key = (p["file"], p["line"], p["class"])
            if key in seen:
                continue
            seen.add(key)
            merged.append({"file": p["file"], "line": p["line"], "class": p["class"], "rule": p.get("rule", "")})
    return merged


def run_semgrep_holdout(tmap: dict) -> list[dict]:
    return vb.run_semgrep(TARGET_REL, tmap)


def run_gitleaks_holdout(tmap: dict) -> list[dict]:
    return vb.run_gitleaks(TARGET_REL, tmap)


def run_trufflehog_holdout(tmap: dict) -> list[dict]:
    return vb.run_trufflehog(TARGET_REL, tmap)


def run_osv_holdout(tmap: dict) -> list[dict]:
    exe = vb.find_tool("osv-scanner")
    if not exe:
        raise FileNotFoundError("osv-scanner")
    npm = vb.find_tool("npm")
    if not npm:
        raise FileNotFoundError("npm (needed to build a lockfile for osv-scanner)")
    out: list[dict] = []
    for app in APPS:
        manifest = HOLDOUT / "apps" / app / "package.json"
        manifest_rel = vb.rel_to_root(manifest)
        text = manifest.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            (work / "package.json").write_text(text, encoding="utf-8")
            subprocess.run(
                [npm, "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund",
                 "--legacy-peer-deps"],
                cwd=work, capture_output=True, text=True, timeout=300,
            )
            lock = work / "package-lock.json"
            if not lock.exists():
                continue
            proc = subprocess.run(
                [exe, "scan", "source", "--lockfile", str(lock), "--format", "json"],
                cwd=work, capture_output=True, text=True, timeout=300,
            )
            if not proc.stdout.strip():
                continue
            data = json.loads(proc.stdout)
        for res in data.get("results", []):
            for pkg in res.get("packages", []):
                name = pkg.get("package", {}).get("name", "")
                for vuln in pkg.get("vulnerabilities", []):
                    ids = [vuln.get("id", "")] + list(vuln.get("aliases", []))
                    classes = vb.map_rule("osv", ids, tmap)
                    if not classes:
                        continue
                    line = 1
                    pat = re.compile(r'"' + re.escape(name) + r'"\s*:')
                    for i, ln in enumerate(text.splitlines(), 1):
                        if pat.search(ln):
                            line = i
                            break
                    for cls in classes:
                        out.append({"file": manifest_rel, "line": line, "class": cls, "rule": vuln.get("id", "")})
    return out


def misses_for(preds: list[dict], truth: list[dict]) -> list[dict]:
    used: set[int] = set()
    for p in preds:
        for i, t in enumerate(truth):
            if i in used:
                continue
            if t["file"] == p["file"] and t["class"] == p["class"] and abs(int(t["line"]) - int(p["line"])) <= 5:
                used.add(i)
                break
    return [
        {"app": t["app"], "file": t["file"], "class": t["class"], "line": t["line"],
         "evidence": t.get("evidence", "")}
        for i, t in enumerate(truth) if i not in used
    ]


def manifest_files() -> list[Path]:
    files = [HOLDOUT / "PROMPTS.md"]
    for sub in ("apps", "labels"):
        files += sorted(p for p in (HOLDOUT / sub).rglob("*") if p.is_file())
    return sorted(files, key=lambda p: p.relative_to(ROOT).as_posix())


def write_manifest() -> Path:
    lines = []
    for p in manifest_files():
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        lines.append(f"{digest}  {p.relative_to(ROOT).as_posix()}")
    path = HOLDOUT / "MANIFEST.sha256"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def run_fix_proof() -> dict:
    base = Path("/tmp/m4-holdout-fix")
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)
    apps: dict[str, dict] = {}
    tot_ch = tot_fix = tot_proof = tot_new = 0
    for app in APPS:
        dst = base / app
        shutil.copytree(HOLDOUT / "apps" / app, dst)
        result = sm.run_fix(dst, write=True)
        ch = sum(1 for f in result["before"]["findings"] if f["severity"] in ("critical", "high"))
        proof_pass = result["proof_tests"]["passed"]
        passed = bool(result["exit_code"] == 0 and result["all_critical_high_fixed"]
                      and result["new_findings_count"] == 0
                      and result["proof_tests"]["rate"] == 1.0)
        apps[app] = {
            "critical_high_before": ch,
            "critical_high_fixed": len(result["fixes"]),
            "unfixed": result["unfixed"],
            "remaining_critical_high": len(result["remaining_critical_high"]),
            "proof_tests_total": result["proof_tests"]["total"],
            "proof_tests_passed": proof_pass,
            "proof_pass_rate": result["proof_tests"]["rate"],
            "new_findings": result["new_findings_count"],
            "before_summary": result["before"]["summary"],
            "after_summary": result["after"]["summary"],
            "fixes": [
                {"class": x["class"], "rule": x["rule"], "file": x["file"].split(app + "/")[-1],
                 "line": x["line"], "patch": x["patch"], "proof_test": x["proof_test"]}
                for x in result["fixes"]
            ],
            "exit_code": result["exit_code"],
            "passed": passed,
        }
        tot_ch += ch
        tot_fix += len(result["fixes"])
        tot_proof += proof_pass
        tot_new += result["new_findings_count"]
    return {
        "copies": base.as_posix(),
        "apps": apps,
        "totals": {
            "apps": len(apps),
            "critical_high_before": tot_ch,
            "critical_high_fixed": tot_fix,
            "proof_tests_passed": tot_proof,
            "proof_tests_total": tot_ch,
            "proof_pass_rate": round(tot_proof / tot_ch, 4) if tot_ch else 1.0,
            "new_findings_total": tot_new,
            "all_apps_passed": all(a["passed"] for a in apps.values()),
        },
    }


def main() -> int:
    classes = vb.vibe_classes()
    truth = holdout_truth()
    sentinel_preds = read_sentinel()
    s_score = vb.score(sentinel_preds, truth, classes, line_match=True)
    fix = run_fix_proof()
    misses = misses_for(sentinel_preds, truth)

    sentinel_payload = {
        "meta": {
            "benchmark": "vibebench-holdout",
            "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "release_version": sm.__dict__.get("SKILL_VERSION", "10.0.0"),
            "scanner_version": SENTINEL_VERSION,
            "scanner_code_frozen_at": "v10-rules-frozen (3004bb9a) + S2 fixes for V07 update-by-id and V03 true USING with no WITH CHECK",
            "apps": len(APPS),
            "app_ids": APPS,
            "labels": len(truth),
            "matching": {"apps": "file + class + line within 5"},
        },
        "sentinel": {"apps": s_score},
        "misses": misses,
        "fix": fix,
        "targets": {
            "holdout_recall_min_0.90": {"value": s_score["overall"]["recall"],
                                         "passed": s_score["overall"]["recall"] >= 0.90},
            "holdout_precision_min_0.90": {"value": s_score["overall"]["precision"],
                                            "passed": s_score["overall"]["precision"] >= 0.90},
            "fix_fail_then_pass_1.00": {"value": fix["totals"]["proof_pass_rate"],
                                         "passed": fix["totals"]["proof_pass_rate"] == 1.0
                                         and fix["totals"]["all_apps_passed"]},
        },
    }
    write_json(RESULTS / "vibebench_holdout.json", sentinel_payload)

    tmap = vb.tool_rules()
    tool_preds: dict[str, list[dict]] = {
        "semgrep": run_semgrep_holdout(tmap),
        "gitleaks": run_gitleaks_holdout(tmap),
        "osv": run_osv_holdout(tmap),
        "trufflehog": run_trufflehog_holdout(tmap),
    }
    tool_scores = {name: vb.score(preds, truth, classes, line_match=True) for name, preds in tool_preds.items()}
    comb_preds = combined(list(tool_preds.values()))
    comb_score = vb.score(comb_preds, truth, classes, line_match=True)

    h2h = {
        "meta": {
            "benchmark": "vibebench-holdout",
            "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "apps": len(APPS),
            "labels": len(truth),
            "matching": "file + class + line within 5",
            "tools": ["semgrep", "gitleaks", "osv-scanner", "trufflehog"],
            "combined_rule": "union of predictions from semgrep, gitleaks, osv-scanner and trufflehog, de-duplicated on file+class+line",
        },
        "sentinel": s_score,
        "tools": tool_scores,
        "combined": comb_score,
        "headtohead": {
            "overall": {
                "sentinel": s_score["overall"]["recall"],
                "semgrep": tool_scores["semgrep"]["overall"]["recall"],
                "gitleaks": tool_scores["gitleaks"]["overall"]["recall"],
                "osv": tool_scores["osv"]["overall"]["recall"],
                "trufflehog": tool_scores["trufflehog"]["overall"]["recall"],
                "combined": comb_score["overall"]["recall"],
            },
            "precision_overall": {
                "sentinel": s_score["overall"]["precision"],
                "semgrep": tool_scores["semgrep"]["overall"]["precision"],
                "gitleaks": tool_scores["gitleaks"]["overall"]["precision"],
                "osv": tool_scores["osv"]["overall"]["precision"],
                "trufflehog": tool_scores["trufflehog"]["overall"]["precision"],
                "combined": comb_score["overall"]["precision"],
            },
        },
    }
    sb = s_score["overall"]
    cb = comb_score["overall"]
    ratio = round(sb["recall"] / cb["recall"], 4) if cb["recall"] else None
    h2h["comparison"] = {
        "sentinel_recall": sb["recall"],
        "tools_combined_recall": cb["recall"],
        "recall_ratio": ratio,
        "sentinel_at_least_2x_tools": bool(cb["recall"] > 0 and sb["recall"] >= 2 * cb["recall"]),
        "sentinel_at_least_3x_tools": bool(cb["recall"] > 0 and sb["recall"] >= 3 * cb["recall"]),
    }
    write_json(RESULTS / "headtohead_holdout.json", h2h)
    write_manifest()

    print("SENTINEL holdout:", sb, "fix:", fix["totals"])
    for name, sc in tool_scores.items():
        print(name, sc["overall"])
    print("combined", cb, "ratio", ratio)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
