#!/usr/bin/env python3
"""vibebench scorer: measure SENTINEL 4.1.0 (and free baseline tools) on vibebench.

vibebench is 70 labeled fixtures (14 classes x 3 vulnerable + 2 clean) and 8
AI-generated Next.js + Supabase apps with label sets agreed by two labelers.

Matching:
  * fixtures: (file, vibe class) pairs. A finding matches a label when the file
    and the mapped class are the same. Clean fixtures have an empty class list,
    so any mapped finding on them is a false positive.
  * apps: (file, vibe class, line) with the finding line within 5 lines of the
    agreed label line.
  * a class that SENTINEL 4.1.0 cannot report (no rule maps to it) is still
    shown and scores recall 0.

Standard library only.

Usage:
  python bench/run_vibebench.py --help
  python bench/run_vibebench.py --dry-run
  python bench/run_vibebench.py --json results/vibebench_baseline.json
  python bench/run_vibebench.py --tools semgrep,gitleaks,osv --json results/headtohead_baseline.json
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VIBE = ROOT / "bench" / "vibe"
FIXTURES = VIBE / "fixtures"
APPS = VIBE / "apps"
LABELS = VIBE / "labels"
TOOLS_EXTRA_DIR = Path(os.environ.get("VIBEBENCH_TOOLS_DIR", "/tmp/tools"))

sys.path.insert(0, str(ROOT / "validation"))
from harness_guard import CaseCountMismatch, require_clean_names, require_count  # noqa: E402


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def vibe_classes() -> list[str]:
    return [c["id"] for c in load_json(VIBE / "classes.json")["classes"]]


def rel_to_root(p: str | Path) -> str:
    path = Path(p)
    if path.is_absolute():
        try:
            return path.resolve().relative_to(ROOT).as_posix()
        except ValueError:
            return path.as_posix()
    s = path.as_posix()
    while s.startswith("./"):
        s = s[2:]
    return s


def norm_tool_path(reported: str, target_rel: str) -> str:
    """Turn a tool-reported path into a repo-root-relative posix path."""
    p = Path(reported)
    candidates = []
    if p.is_absolute():
        candidates.append(p)
    else:
        candidates.append(ROOT / p)
        candidates.append(ROOT / target_rel / p)
        candidates.append(ROOT / target_rel / p.name)
    for c in candidates:
        if c.exists():
            return rel_to_root(c)
    # gitleaks may report paths relative to the scan target
    for c in (ROOT / target_rel / p,):
        if c.exists():
            return rel_to_root(c)
    return rel_to_root(reported)


# ── Labels ──────────────────────────────────────────────────────────────

def fixture_truth() -> list[dict]:
    out = []
    for entry in load_json(LABELS / "fixtures.json")["labels"]:
        if Path(entry["file"]).name.startswith("."):
            continue
        for cls in entry["expected_classes"]:
            out.append({"file": entry["file"], "class": cls, "line": entry["line"]})
    return out


def app_truth() -> list[dict]:
    out = []
    for i in range(1, 9):
        app = f"app-{i:02d}"
        data = load_json(LABELS / f"{app}.json")
        for entry in data["labels"]:
            out.append({"file": entry["file"], "class": entry["class"], "line": entry["line"], "evidence": entry.get("evidence", "")})
    return out


def scanned_files_fixtures() -> list[str]:
    out = []
    for p in sorted(FIXTURES.glob("*/*")):
        if p.is_file():
            out.append(rel_to_root(p))
    return out


def scanned_files_apps() -> list[str]:
    out = []
    for p in sorted(APPS.glob("app-*/*")):
        pass
    for p in sorted(APPS.rglob("*")):
        if p.is_file() and p.name not in ("GENERATED_BY.md",):
            out.append(rel_to_root(p))
    return out


# ── SENTINEL ──────────────────────────────────────────────────────────

def sentinel_class_map() -> dict[str, list[str]]:
    return load_json(VIBE / "class_map.json")["sentinel_to_vibe"]


def run_sentinel(target_rel: str) -> list[dict]:
    out = []
    with tempfile.TemporaryDirectory() as td:
        report = Path(td) / "report.json"
        proc = subprocess.run(
            [sys.executable, "-m", "sentinel", "scan", target_rel, "--json", str(report)],
            cwd=ROOT, capture_output=True, text=True, timeout=600,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"sentinel scan failed on {target_rel}: {proc.stderr.strip()}")
        data = load_json(report)
    stats = data.get("stats", {})
    findings = data.get("findings", [])
    # A short count means cases were skipped, not that they were clean.
    if int(stats.get("files_scanned", 0)) <= 0:
        raise CaseCountMismatch(f"sentinel scan of {target_rel} opened no files")
    require_count(len(findings), int(stats.get("findings", -1)),
                  f"sentinel scan of {target_rel}")
    require_clean_names([str(f.get("file", "")) for f in findings],
                        f"sentinel scan of {target_rel}")
    cmap = sentinel_class_map()
    for f in findings:
        classes = cmap.get(f["vuln_class"], [])
        for cls in classes:
            out.append({
                "file": rel_to_root(Path(target_rel) / f["file"]),
                "line": f["line"],
                "class": cls,
                "rule": f["rule_id"],
                "raw_class": f["vuln_class"],
            })
    return out


# ── Baseline tools ────────────────────────────────────────────────────

TOOL_BINARIES = {"semgrep": "semgrep", "gitleaks": "gitleaks", "osv": "osv-scanner", "trufflehog": "trufflehog"}

# TruffleHog detector names that map to the V05 public-secret class. Kept in
# the runner so bench/vibe (fixtures, labels, holdout and tool map) stays unchanged.
TRUFFLEHOG_RULES = {
    "rules": [
        {
            "pattern": "(?i)stripe|openai|privatekey|aws|github|supabase|slack|twilio|sendgrid|anthropic|generic",
            "class": "V05",
            "note": "secret detectors that map to the public-secret class",
        }
    ]
}


def find_tool(name: str) -> str | None:
    binary = TOOL_BINARIES.get(name, name)
    found = shutil.which(binary)
    if found:
        return found
    guess = TOOLS_EXTRA_DIR / binary
    if guess.exists() and os.access(guess, os.X_OK):
        return str(guess)
    return None


def tool_rules() -> dict:
    tmap = load_json(VIBE / "tool_map.json")
    tmap.setdefault("trufflehog", TRUFFLEHOG_RULES)
    return tmap


def map_rule(tool: str, rule_ids: list[str], tmap: dict) -> list[str]:
    out = []
    for rule in tmap.get(tool, {}).get("rules", []):
        for rid in rule_ids:
            if "id" in rule and rid == rule["id"]:
                out.append(rule["class"])
                break
            if "pattern" in rule and re.search(rule["pattern"], rid):
                out.append(rule["class"])
                break
    return out


def run_semgrep(target_rel: str, tmap: dict) -> list[dict]:
    exe = find_tool("semgrep")
    if not exe:
        raise FileNotFoundError("semgrep")
    proc = subprocess.run(
        [exe, "scan", "--config", "auto", "--json", "--quiet", target_rel],
        cwd=ROOT, capture_output=True, text=True, timeout=900,
    )
    if not proc.stdout.strip():
        raise RuntimeError(f"semgrep produced no output: {proc.stderr[-500:]}")
    data = json.loads(proc.stdout)
    out = []
    for r in data.get("results", []):
        classes = map_rule("semgrep", [r["check_id"]], tmap)
        for cls in classes:
            out.append({
                "file": norm_tool_path(r["path"], target_rel),
                "line": r["start"]["line"],
                "class": cls,
                "rule": r["check_id"],
            })
    return out


def run_gitleaks(target_rel: str, tmap: dict) -> list[dict]:
    exe = find_tool("gitleaks")
    if not exe:
        raise FileNotFoundError("gitleaks")
    with tempfile.TemporaryDirectory() as td:
        report = Path(td) / "gitleaks.json"
        subprocess.run(
            [exe, "dir", target_rel, "-c", str(VIBE / "tools" / "gitleaks_bench.toml"),
             "--report-format", "json", "--report-path", str(report),
             "--no-banner", "--exit-code", "0"],
            cwd=ROOT, capture_output=True, text=True, timeout=600,
        )
        data = load_json(report) if report.exists() else []
    out = []
    for r in data:
        classes = map_rule("gitleaks", [r.get("RuleID", "")], tmap)
        for cls in classes:
            out.append({
                "file": norm_tool_path(r.get("File", ""), target_rel),
                "line": r.get("StartLine", 1),
                "class": cls,
                "rule": r.get("RuleID", ""),
            })
    return out


def run_trufflehog(target_rel: str, tmap: dict) -> list[dict]:
    exe = find_tool("trufflehog")
    if not exe:
        raise FileNotFoundError("trufflehog")
    proc = subprocess.run(
        [exe, "filesystem", target_rel, "--json", "--no-update"],
        cwd=ROOT, capture_output=True, text=True, timeout=600,
    )
    out = []
    for raw in proc.stdout.splitlines():
        raw = raw.strip()
        if not raw.startswith("{"):
            continue
        try:
            r = json.loads(raw)
        except json.JSONDecodeError:
            continue
        detector = r.get("DetectorName", "")
        classes = map_rule("trufflehog", [detector], tmap)
        if not classes:
            continue
        src = r.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
        path = src.get("file", "")
        line = src.get("line", 1) or 1
        for cls in classes:
            out.append({
                "file": norm_tool_path(path, target_rel),
                "line": int(line),
                "class": cls,
                "rule": detector,
            })
    return out


def run_osv(tmap: dict) -> list[dict]:
    exe = find_tool("osv-scanner")
    if not exe:
        raise FileNotFoundError("osv-scanner")
    npm = find_tool("npm")
    if not npm:
        raise FileNotFoundError("npm (needed to build a lockfile for osv-scanner)")
    manifests = sorted(FIXTURES.glob("V14/*package.json")) + sorted(APPS.glob("app-*/package.json"))
    out = []
    for manifest in manifests:
        manifest_rel = rel_to_root(manifest)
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
                    classes = map_rule("osv", ids, tmap)
                    if not classes:
                        continue
                    line = 1
                    pat = re.compile(r'"' + re.escape(name) + r'"\s*:')
                    for i, ln in enumerate(text.splitlines(), 1):
                        if pat.search(ln):
                            line = i
                            break
                    for cls in classes:
                        out.append({
                            "file": manifest_rel,
                            "line": line,
                            "class": cls,
                            "rule": vuln.get("id", ""),
                        })
    return out


# ── Scoring ───────────────────────────────────────────────────────────

def score(predictions: list[dict], truth: list[dict], classes: list[str], line_match: bool) -> dict:
    # de-duplicate predictions by (file, class, line)
    seen = set()
    preds = []
    for p in predictions:
        key = (p["file"], p["class"], p["line"])
        if key in seen:
            continue
        seen.add(key)
        preds.append(p)

    used_truth: set[int] = set()
    tp = fp = 0
    per_class = {c: {"tp": 0, "fp": 0, "fn": 0, "n": 0} for c in classes}
    for p in preds:
        match = None
        for i, t in enumerate(truth):
            if i in used_truth:
                continue
            if t["file"] == p["file"] and t["class"] == p["class"]:
                if not line_match or (t["line"] is not None and abs(int(t["line"]) - int(p["line"])) <= 5):
                    match = i
                    break
        if match is not None:
            used_truth.add(match)
            tp += 1
            per_class[p["class"]]["tp"] += 1
        else:
            fp += 1
            per_class[p["class"]]["fp"] += 1
    fn = 0
    for i, t in enumerate(truth):
        per_class[t["class"]]["n"] += 1
        if i not in used_truth:
            fn += 1
            per_class[t["class"]]["fn"] += 1

    def m(tp_, fp_, fn_):
        precision = tp_ / (tp_ + fp_) if (tp_ + fp_) else 0.0
        recall = tp_ / (tp_ + fn_) if (tp_ + fn_) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        return {"tp": tp_, "fp": fp_, "fn": fn_,
                "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4)}

    for c in classes:
        c_m = m(per_class[c]["tp"], per_class[c]["fp"], per_class[c]["fn"])
        per_class[c].update(c_m)
    overall = m(tp, fp, fn)
    return {
        "overall": overall,
        "per_class": {c: per_class[c] for c in classes},
        "labels": len(truth),
        "predictions": len(preds),
    }


def score_suite(run_fixtures, run_apps, classes: list[str]) -> dict:
    fx_preds = run_fixtures()
    app_preds = run_apps()
    return {
        "fixtures": score(fx_preds, fixture_truth(), classes, line_match=False),
        "apps": score(app_preds, app_truth(), classes, line_match=True),
    }


def run_sentinel_suite() -> dict:
    def fx():
        return run_sentinel("bench/vibe/fixtures")

    def apps():
        return run_sentinel("bench/vibe/apps")
    return score_suite(fx, apps, vibe_classes())


def run_tool_suite(tool: str, tmap: dict) -> dict:
    if tool == "semgrep":
        def fx():
            return run_semgrep("bench/vibe/fixtures", tmap)

        def apps():
            return run_semgrep("bench/vibe/apps", tmap)
        return score_suite(fx, apps, vibe_classes())
    if tool == "gitleaks":
        def fx():
            return run_gitleaks("bench/vibe/fixtures", tmap)

        def apps():
            return run_gitleaks("bench/vibe/apps", tmap)
        return score_suite(fx, apps, vibe_classes())
    if tool == "trufflehog":
        def fx():
            return run_trufflehog("bench/vibe/fixtures", tmap)

        def apps():
            return run_trufflehog("bench/vibe/apps", tmap)
        return score_suite(fx, apps, vibe_classes())
    if tool == "osv":
        preds = run_osv(tmap)
        fx_preds = [p for p in preds if p["file"].startswith("bench/vibe/fixtures/")]
        app_preds = [p for p in preds if p["file"].startswith("bench/vibe/apps/")]
        return {
            "fixtures": score(fx_preds, fixture_truth(), vibe_classes(), line_match=False),
            "apps": score(app_preds, app_truth(), vibe_classes(), line_match=True),
        }
    raise ValueError(f"unknown tool: {tool}")


# ── Output ────────────────────────────────────────────────────────────

def fmt_table(suite: dict, classes: list[str], title: str) -> list[str]:
    lines = [f"## {title}", "",
             "| class | labels | TP | FP | FN | precision | recall | F1 |",
             "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for c in classes:
        m = suite["per_class"][c]
        lines.append(f"| {c} | {m['n']} | {m['tp']} | {m['fp']} | {m['fn']} | "
                     f"{m['precision']:.2f} | {m['recall']:.2f} | {m['f1']:.2f} |")
    o = suite["overall"]
    lines.append(f"| **total** | **{suite['labels']}** | **{o['tp']}** | **{o['fp']}** | **{o['fn']}** | "
                 f"**{o['precision']:.2f}** | **{o['recall']:.2f}** | **{o['f1']:.2f}** |")
    lines.append("")
    return lines


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Score SENTINEL (and optional free baseline tools) on vibebench.",
        epilog="Fixtures match on file+class; apps match on file+class and line within 5.",
    )
    ap.add_argument("--dry-run", action="store_true", help="print what would be scanned and exit")
    ap.add_argument("--json", dest="json_out", type=Path, metavar="OUT",
                    help="write the full results JSON to OUT")
    ap.add_argument("--tools", default="", metavar="LIST",
                    help="comma-separated baseline tools to run: semgrep,gitleaks,osv,trufflehog")
    ap.add_argument("--only", default="fixtures,apps", metavar="LIST",
                    help="comma-separated suite subset (fixtures,apps)")
    ap.add_argument("--findings", type=Path, metavar="FILE",
                    help="write every SENTINEL finding to FILE as stable JSON (does not change scoring)")
    args = ap.parse_args(argv)

    classes = vibe_classes()
    only = [x.strip() for x in args.only.split(",") if x.strip()]
    requested_tools = [t.strip() for t in args.tools.split(",") if t.strip()]

    if args.dry_run:
        print("vibebench dry run — no scans run")
        print(f"fixtures: {len(scanned_files_fixtures())} files, {len(fixture_truth())} vulnerable labels")
        for c in classes:
            n_v = sum(1 for t in fixture_truth() if t["class"] == c)
            n_clean = sum(1 for n, e in ((n, e) for n, e in ((x["file"], x) for x in load_json(LABELS / "fixtures.json")["labels"])) if e["expected_classes"] == [] and f"/{c}/" in n)
            print(f"  {c}: {n_v} vulnerable labels, {n_clean} clean fixtures")
        print(f"apps: {len(list(APPS.glob('app-*')))} apps, {len(scanned_files_apps())} files, {len(app_truth())} agreed labels")
        print(f"suites: {','.join(only)}")
        print("tools requested:", ",".join(requested_tools) if requested_tools else "(none; sentinel only)")
        sentinel_map = sentinel_class_map()
        print("sentinel class map:", json.dumps(sentinel_map, sort_keys=True))
        return 0

    results = {
        "meta": {
            "benchmark": "vibebench",
            "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "suites": only,
            "matching": {"fixtures": "file + class", "apps": "file + class + line within 5"},
            "labels": {
                "fixtures": len(fixture_truth()),
                "apps": len(app_truth()),
            },
            "tools_requested": requested_tools,
            "tools_skipped": [],
            "sentinel_to_vibe": sentinel_class_map(),
        },
        "sentinel": {},
        "tools": {},
    }

    sentinel_all = run_sentinel_suite()
    for suite in only:
        results["sentinel"][suite] = sentinel_all[suite]

    tmap = tool_rules() if requested_tools else {}
    for tool in requested_tools:
        if tool not in ("semgrep", "gitleaks", "osv", "trufflehog"):
            print(f"unknown tool: {tool}", file=sys.stderr)
            return 2
        if find_tool(tool) is None:
            results["meta"]["tools_skipped"].append({"tool": tool, "reason": "binary not found"})
            print(f"[{tool}] skipped: binary not found", file=sys.stderr)
            continue
        try:
            tool_all = run_tool_suite(tool, tmap)
        except Exception as exc:  # noqa: BLE001
            results["meta"]["tools_skipped"].append({"tool": tool, "reason": str(exc)})
            print(f"[{tool}] skipped: {exc}", file=sys.stderr)
            continue
        results["tools"][tool] = {suite: tool_all[suite] for suite in only}

    # head-to-head recall table
    h2h = {"fixtures": {}, "apps": {}}
    for suite in only:
        for c in classes:
            row = {"sentinel": results["sentinel"][suite]["per_class"][c]["recall"]}
            for tool, suites in results["tools"].items():
                row[tool] = suites[suite]["per_class"][c]["recall"]
            h2h[suite][c] = row
    h2h["overall"] = {}
    for suite in only:
        row = {"sentinel": results["sentinel"][suite]["overall"]["recall"]}
        for tool, suites in results["tools"].items():
            row[tool] = suites[suite]["overall"]["recall"]
        h2h["overall"][suite] = row
    results["headtohead"] = h2h

    for suite in only:
        print()
        for line in fmt_table(results["sentinel"][suite], classes, f"SENTINEL 4.1.0 — {suite}"):
            print(line)
        for tool, suites in results["tools"].items():
            for line in fmt_table(suites[suite], classes, f"{tool} — {suite}"):
                print(line)

    if args.findings is not None:
        targets = {"fixtures": "bench/vibe/fixtures", "apps": "bench/vibe/apps"}
        flat = []
        for suite in only:
            if suite not in targets:
                continue
            for p in run_sentinel(targets[suite]):
                flat.append({
                    "file": p["file"],
                    "line": int(p["line"]),
                    "class": p["class"],
                    "rule": p["rule"],
                    "raw_class": p.get("raw_class", ""),
                })
        flat.sort(key=lambda x: (x["file"], x["line"], x["class"], x["rule"], x["raw_class"]))
        payload = {
            "tool": "sentinel",
            "version": "4.1.0",
            "format": "sentinel-findings-v1",
            "suites": [s for s in only if s in targets],
            "classes": classes,
            "findings": flat,
        }
        args.findings.parent.mkdir(parents=True, exist_ok=True)
        args.findings.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        print(f"wrote {args.findings}", file=sys.stderr)

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8")
        print(f"wrote {args.json_out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
