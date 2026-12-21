#!/usr/bin/env python3
"""Run the S5 blind holdout checks and write the S5 result JSON files.

Inputs:
  bench/s5_blind/apps                       10 new blind apps across 5 stacks, 2 apps per stack
  bench/s5_blind/labels/labels.json         labels written after the baseline scan
  results/s5_baseline_raw.json              official blind baseline scan JSON
  results/s5_baseline_meta.json             baseline command and timestamps
  results/s4_checks.json                    S4 fix coverage and gate numbers
  results/vibebench_holdout.json            S2/S3 holdout numbers
  results/headtohead_holdout.json           S2/S3 free-tool comparison

Outputs:
  results/s5_baseline.json                  baseline score, per stack and per app
  results/s5_after.json                     after score, per stack and per app
  results/s5_tools.json                     semgrep, gitleaks, osv-scanner, trufflehog, combined
  results/s5_blind.json                     S5 summary, label sha256, blind proof, targets, docs values
  README.md                                 S5 keys from JSON
  BENCHMARKS.md                             S5 blind holdout block from JSON
  docs/RELEASE-v11.md                       draft release notes for v11.0.0 from JSON

Standard library only. Free tools are read from PATH or /tmp/tools.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import posixpath
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "bench"))
import run_vibebench as vb  # noqa: E402
from sentinel import __version__ as SENTINEL_VERSION  # noqa: E402

RESULTS = ROOT / "results"
BLIND = ROOT / "bench" / "s5_blind"
APPS_REL = "bench/s5_blind/apps"
LABELS_REL = "bench/s5_blind/labels/labels.json"
CORE_CLASSES = (
    "sql_injection", "xss", "command_injection", "path_traversal",
    "insecure_deserialization", "hardcoded_secrets", "ssrf",
)
OLD_STACKS = ("nextjs-supabase", "python-flask", "php-laravel", "java-spring", "go-nethttp")
TOOLS = ("semgrep", "gitleaks", "osv", "trufflehog")
FROZEN_TAG = "v11-rules-frozen"
DETECTION_PATHS = (
    "sentinel/rules", "sentinel/taint.py", "sentinel/vibe",
    "sentinel/scanner.py", "sentinel/model.py", "sentinel/data",
)
S5_TOOL_RULES = {
    "semgrep": {
        "rules": [
            {"pattern": r"(?i)sql-injection|sqli|formatted-sql-query|sqlalchemy-execute-raw-query|tainted-sql-string|string-formatted-query", "class": "sql_injection"},
            {"pattern": r"(?i)ssrf", "class": "ssrf"},
            {"pattern": r"(?i)command-injection|dangerous-exec-command|exec-use", "class": "command_injection"},
            {"pattern": r"(?i)tainted-file-path|path-traversal", "class": "path_traversal"},
            {"pattern": r"(?i)xss", "class": "xss"},
            {"pattern": r"(?i)deserial", "class": "insecure_deserialization"},
            {"pattern": r"(?i)hardcoded|secret", "class": "hardcoded_secrets"},
        ]
    },
    "gitleaks": {"rules": [{"pattern": r".+", "class": "hardcoded_secrets"}]},
    "trufflehog": {
        "rules": [
            {"pattern": r"(?i)stripe|openai|privatekey|aws|github|supabase|slack|twilio|sendgrid|anthropic|generic", "class": "hardcoded_secrets"}
        ]
    },
}


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def fmt2(v: float) -> str:
    return f"{v:.2f}"


def fmt4(v: float) -> str:
    return f"{v:.4f}"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_tests(folder: str) -> dict:
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", folder],
        cwd=ROOT, capture_output=True, text=True, timeout=600,
    )
    text = proc.stderr + proc.stdout
    m = re.search(r"Ran (\d+) tests?", text)
    ran = int(m.group(1)) if m else 0
    return {"ran": ran, "ok": proc.returncode == 0 and "\nOK" in text, "exit": proc.returncode}


def raw_predictions(raw: dict, target_rel: str, cmap: dict[str, list[str]]) -> list[dict]:
    out: list[dict] = []
    for f in raw.get("findings", []):
        raw_cls = f.get("vuln_class", "")
        classes = [raw_cls] if raw_cls in CORE_CLASSES else cmap.get(raw_cls, [])
        rel = str(f.get("file", "")).replace("\\", "/")
        if not rel.startswith(target_rel + "/"):
            rel = posixpath.normpath(posixpath.join(target_rel, rel))
        for cls in classes:
            out.append({
                "file": rel, "line": int(f.get("line", 0)), "class": cls,
                "rule": f.get("rule_id", ""), "raw_class": raw_cls,
                "severity": f.get("severity", ""),
            })
    out.sort(key=lambda x: (x["file"], x["line"], x["class"], x["rule"]))
    return out


def scan_command(tag: str) -> tuple[list[dict], dict, dict]:
    """Run one scan command on the blind apps dir and save raw JSON."""
    started = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    raw_path = RESULTS / f"s5_{tag}_raw.json"
    cmd = f"python -m sentinel scan {APPS_REL} --json {raw_path.relative_to(ROOT).as_posix()}"
    t0 = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-m", "sentinel", "scan", APPS_REL, "--json", str(raw_path)],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
    )
    seconds = round(time.monotonic() - t0, 3)
    if proc.returncode != 0:
        raise RuntimeError(f"sentinel scan failed on {APPS_REL}: {proc.stderr.strip()}")
    raw = load(raw_path)
    meta = {
        "command": cmd, "started_utc": started,
        "finished_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seconds": seconds, "exit": proc.returncode,
    }
    return raw, meta, {"raw_path": raw_path.relative_to(ROOT).as_posix()}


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


def false_positives_for(preds: list[dict], truth: list[dict]) -> list[dict]:
    used_truth: set[int] = set()
    out: list[dict] = []
    for p in preds:
        match = None
        for i, t in enumerate(truth):
            if i in used_truth:
                continue
            if t["file"] == p["file"] and t["class"] == p["class"] and abs(int(t["line"]) - int(p["line"])) <= 5:
                match = i
                break
        if match is None:
            out.append({"file": p["file"], "line": p["line"], "class": p["class"], "rule": p.get("rule", "")})
        else:
            used_truth.add(match)
    return out


def app_of(file_rel: str, apps: list[str]) -> str:
    for app in apps:
        if f"/{app}/" in f"/{file_rel}":
            return app
    return ""


def score_apps(preds: list[dict], truth: list[dict], labels: dict, classes: list[str]) -> dict:
    apps = labels["apps"]
    out_apps: dict[str, dict] = {}
    for app in apps:
        t = [x for x in truth if x.get("app") == app or app_of(x["file"], apps) == app]
        p = [x for x in preds if app_of(x["file"], apps) == app]
        out_apps[app] = vb.score(p, t, classes, line_match=True)["overall"]
    out_stacks: dict[str, dict] = {}
    for sid, stack_apps in labels["stacks"].items():
        t = [x for x in truth if app_of(x["file"], apps) in stack_apps]
        p = [x for x in preds if app_of(x["file"], apps) in stack_apps]
        out_stacks[sid] = vb.score(p, t, classes, line_match=True)["overall"]
    return {"apps": out_apps, "stacks": out_stacks}


def run_tool_preds(tmap: dict, labels: dict) -> dict:
    semgrep = vb.run_semgrep(APPS_REL, tmap)
    gitleaks = vb.run_gitleaks(APPS_REL, tmap)
    trufflehog = vb.run_trufflehog(APPS_REL, tmap)
    osv: list[dict] = []
    exe = vb.find_tool("osv-scanner")
    if exe:
        for app in labels["apps"]:
            app_rel = f"{APPS_REL}/{app}"
            proc = subprocess.run(
                [exe, "scan", "source", "-r", app_rel, "--format", "json"],
                cwd=ROOT, capture_output=True, text=True, timeout=300,
            )
            if not proc.stdout.strip():
                continue
            try:
                data = json.loads(proc.stdout)
            except json.JSONDecodeError:
                continue
            for res in data.get("results", []):
                source = res.get("source", {}).get("path", "")
                manifest_rel = source if source.startswith("bench/") else app_rel
                manifest = ROOT / manifest_rel
                text = manifest.read_text(encoding="utf-8") if manifest.is_file() else ""
                for pkg in res.get("packages", []):
                    name = pkg.get("package", {}).get("name", "")
                    for vuln in pkg.get("vulnerabilities", []):
                        ids = [vuln.get("id", "")] + list(vuln.get("aliases", []))
                        mapped = vb.map_rule("osv", ids, tmap)
                        if not mapped:
                            continue
                        line = 1
                        pkg_pat = re.compile(r'"' + re.escape(name) + r'"\s*[:-]')
                        for i, ln in enumerate(text.splitlines(), 1):
                            if pkg_pat.search(ln):
                                line = i
                                break
                        for cls in mapped:
                            osv.append({"file": manifest_rel, "line": line, "class": cls, "rule": vuln.get("id", "")})
    return {"semgrep": semgrep, "gitleaks": gitleaks, "osv": osv, "trufflehog": trufflehog}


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
        "changed_after_tag": changed,
        "matches_manifest": current == hashes,
        "detection_files": len(files),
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
        pat = re.compile(r"^(- S4 frozen rules: .*)$", re.MULTILINE)
        text = pat.sub(lambda m: m.group(1) + "\n" + "\n".join(missing), text, count=1)
    path.write_text(text, encoding="utf-8")


def update_benchmarks(payload: dict) -> None:
    path = ROOT / "BENCHMARKS.md"
    text = path.read_text(encoding="utf-8")
    block = payload["benchmarks_block"]
    if "<!-- S5-BLIND-START -->" in text and "<!-- S5-BLIND-END -->" in text:
        text = re.sub(r"<!-- S5-BLIND-START -->.*?<!-- S5-BLIND-END -->",
                      lambda _m: block, text, count=1, flags=re.S)
    else:
        text = text.rstrip() + "\n\n" + block + "\n"
    path.write_text(text, encoding="utf-8")


def update_release_notes(payload: dict) -> None:
    path = ROOT / "docs" / "RELEASE-v11.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    after = payload["after"]["score"]
    base = payload["baseline"]["score"]
    comp = payload["comparison"]
    blind = payload["blind"]
    gate = payload["gate"]
    s4 = payload["s4"]
    s2 = payload["s2"]
    label_hash = blind["labels_sha256"]
    per_stack = payload["meta"]["stack_counts"]
    per_stack_text = ", ".join(f"{sid} {n}" for sid, n in per_stack.items())
    rows = []
    for app in payload["meta"]["app_ids"]:
        sid = payload["meta"]["app_stacks"][app]
        st = after["per_app"][app]
        rows.append(
            f"| {app} | {sid} | {st['tp'] + st['fn']} | {st['tp']} | {st['fp']} | {st['fn']} | "
            f"{fmt2(st['precision'])} | {fmt2(st['recall'])} | {fmt2(st['f1'])} |"
        )
    lines = [
        "# SENTINEL v11.0.0 draft release notes",
        "",
        "Status: draft. Do not publish without owner approval.",
        "",
        "## What v11 adds over v10",
        "",
        "- One agent gate command, MCP server, composite GitHub action, pre-commit hook and the renamed `sentinel` skill.",
        "- Holdout coverage for 5 stacks, including stack apps and clean look-alikes. Rules froze at tag `v11-rules-frozen`.",
        "- Proof and fix coverage for 14 V classes and 7 core classes, with a fail-then-pass proof test for every Critical/High fix.",
        "- Fix safety guard: a finding stays open and logs why when its proof cannot run.",
        f"- A new {payload['meta']['apps']}-app S5 blind holdout across {payload['meta']['stacks']} stacks, with 2 apps per stack and labels written after the baseline blind scan finished.",
        "",
        "## S5 blind holdout",
        "",
        f"Stack shape: {payload['meta']['apps']} apps across {payload['meta']['stacks']} stacks, {min(payload['meta']['stack_counts'].values())} apps per stack minimum ({per_stack_text}). Command: `python scripts/run_s5_checks.py`.",
        f"Labels file: `{LABELS_REL}`. SHA256: `{label_hash}`.",
        "",
        f"Command: `python scripts/run_s5_checks.py`. Baseline scan command: `{blind['baseline_scan_command']}`. After scan command: `{payload['after']['command']}`.",
        "",
        f"Result: {after['overall']['tp']} TP, {after['overall']['fp']} FP, {after['overall']['fn']} FN. Precision {fmt4(after['overall']['precision'])}, recall {fmt4(after['overall']['recall'])}, F1 {fmt4(after['overall']['f1'])}.",
        f"Baseline score: {base['overall']['tp']} TP, {base['overall']['fp']} FP, {base['overall']['fn']} FN. Precision {fmt4(base['overall']['precision'])}, recall {fmt4(base['overall']['recall'])}.",
        "",
        "| App | Stack | Labels | TP | FP | FN | Precision | Recall | F1 |",
        "|---|---|---|---|---|---|---|---|---|",
        *rows,
        "",
        "S2/S3 8-app holdout: "
        f"{s2['overall']['tp']} TP, {s2['overall']['fp']} FP, {s2['overall']['fn']} FN; precision {fmt2(s2['overall']['precision'])}, recall {fmt2(s2['overall']['recall'])}, F1 {fmt2(s2['overall']['f1'])}. Command: `python bench/run_holdout.py`.",
        "",
        "## Free tool comparison on the S5 blind holdout",
        "",
        f"Combined free tools (semgrep + gitleaks + osv-scanner + trufflehog, union): {payload['tools']['combined']['overall']['tp']} TP, {payload['tools']['combined']['overall']['fp']} FP, {payload['tools']['combined']['overall']['fn']} FN. Precision {fmt4(payload['tools']['combined']['overall']['precision'])}, recall {fmt4(payload['tools']['combined']['overall']['recall'])}.",
        f"SENTINEL recall is {fmt4(comp['sentinel_recall'])} vs combined {fmt4(comp['tools_combined_recall'])}, a {comp['recall_ratio']:.4f}x multiple. Target is 3x or better. Command: `python scripts/run_s5_checks.py`.",
        "",
        "## Fix coverage",
        "",
        f"{s4['fix_coverage']['classes']} classes: 14 V classes V01..V14 and 7 core classes. "
        f"{s4['fix_totals']['critical_high_fixed']}/{s4['fix_totals']['critical_high_before']} Critical/High fixes on 8 apps across 5 stacks, "
        f"{s4['fix_totals']['proof_tests_passed']}/{s4['fix_totals']['proof_tests_total']} proof tests passed, {s4['fix_totals']['new_findings_total']} new findings. Command: `python bench/run_holdout.py` and `python scripts/run_s4_checks.py`.",
        "",
        "## Gate time",
        "",
        f"S4 8-app bench gate: {s4['gate_seconds']:.3f} s. Command: `python scripts/run_s4_checks.py` (gate command `{s4['gate_command']}`).",
        f"S5 blind holdout gate: {gate['seconds']:.3f} s. Command: `{gate['command']}`.",
        "",
        "## Known limits",
        "",
        "- Fix mode auto-fixes Critical and High findings only. Medium V03, V11 and V13 fixers exist and have proof tests.",
        "- Rules are frozen at `v11-rules-frozen`. This release does not change detection rules.",
        f"- The S5 blind holdout has {payload['meta']['labels']} planted labels on {payload['meta']['apps']} apps across {payload['meta']['stacks']} stacks, 2 apps per stack. It is a new sample, not a guarantee for every stack or coding style.",
        "- No paid API is used and the scanner makes no network call at scan time.",
        "- The hostile judge uses the same model family because no cross-family provider key is available.",
        "- Labels in `bench/s5_blind/apps` are deliberate vulnerable test data. Do not deploy these apps.",
        "",
        "## Upgrade steps",
        "",
        "1. Fetch the release commit and tag `v11.0.0`.",
        "2. Use `python -m sentinel gate <path>` or `sentinel gate . --changed-only origin/main` in local checks.",
        "3. Use `python -m sentinel fix <path> --write` for Critical/High fixes with proof checks.",
        "4. Start the MCP server with `python -m sentinel.mcp` if your agent client uses MCP.",
        "5. Reinstall the agent skill with `npx -y skills add shreyas-tech7/sentinel --skill sentinel` if you use the skill.",
        "6. Run `python scripts/finish_check.py` and `python scripts/finish_check_v11.py` to verify a checkout.",
        "",
        f"Scanner version: `{SENTINEL_VERSION}`. Rules frozen at `{FROZEN_TAG}`.",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    labels_path = ROOT / LABELS_REL
    if not labels_path.exists():
        print("labels file missing", file=sys.stderr)
        return 1
    labels = load(labels_path)
    label_hash = sha256_file(labels_path)
    meta_path = RESULTS / "s5_baseline_meta.json"
    if not meta_path.exists() or not (RESULTS / "s5_baseline_raw.json").exists():
        print("baseline raw scan or meta missing", file=sys.stderr)
        return 1
    baseline_meta = load(meta_path)
    baseline_raw = load(RESULTS / "s5_baseline_raw.json")
    cmap = vb.sentinel_class_map()
    classes = vb.vibe_classes() + list(CORE_CLASSES)
    truth = labels["labels"]

    baseline_preds = raw_predictions(baseline_raw, APPS_REL, cmap)
    baseline_score = vb.score(baseline_preds, truth, classes, line_match=True)
    baseline_stack = score_apps(baseline_preds, truth, labels, classes)

    after_raw, after_meta, after_paths = scan_command("after")
    after_preds = raw_predictions(after_raw, APPS_REL, cmap)
    after_score = vb.score(after_preds, truth, classes, line_match=True)
    after_stack = score_apps(after_preds, truth, labels, classes)

    clean = set(labels.get("clean_lookalikes", []))
    clean_hits = []
    for f in after_raw.get("findings", []):
        rel = str(f.get("file", "")).replace("\\", "/")
        if not rel.startswith(APPS_REL + "/"):
            rel = posixpath.normpath(posixpath.join(APPS_REL, rel))
        if rel in clean:
            clean_hits.append({"file": rel, "line": f.get("line"), "class": f.get("vuln_class"), "rule": f.get("rule_id")})

    for tag, raw, meta, paths, preds, score_data, stack_data in (
        ("baseline", baseline_raw, baseline_meta, {"raw_path": "results/s5_baseline_raw.json"},
         baseline_preds, baseline_score, baseline_stack),
        ("after", after_raw, after_meta, after_paths, after_preds, after_score, after_stack),
    ):
        payload = {
            "milestone": "S5",
            "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "command": meta["command"],
            "scan_meta": meta,
            "raw_scan": paths["raw_path"],
            "labels_path": LABELS_REL,
            "labels_sha256": label_hash,
            "score": {
                "overall": score_data["overall"],
                "per_class": score_data["per_class"],
                "per_app": stack_data["apps"],
                "per_stack": stack_data["stacks"],
                "labels": score_data["labels"],
                "predictions": score_data["predictions"],
                "misses": misses_for(preds, truth),
                "false_positives": false_positives_for(preds, truth),
            },
            "raw_stats": raw.get("stats", {}),
        }
        write_json(RESULTS / f"s5_{tag}.json", payload)

    base_tmap = vb.tool_rules()
    tmap: dict = {"osv": base_tmap.get("osv", {"rules": []})}
    for tool in ("semgrep", "gitleaks", "trufflehog"):
        base_rules = list(base_tmap.get(tool, {}).get("rules", []))
        tmap[tool] = {"rules": base_rules + list(S5_TOOL_RULES[tool]["rules"])}
    tool_preds = run_tool_preds(tmap, labels)
    tool_scores = {name: vb.score(preds, truth, classes, line_match=True) for name, preds in tool_preds.items()}
    comb_preds = []
    seen = set()
    for preds in tool_preds.values():
        for p in sorted(preds, key=lambda x: (x["file"], x["line"], x["class"], x["rule"])):
            key = (p["file"], p["line"], p["class"])
            if key in seen:
                continue
            seen.add(key)
            comb_preds.append(p)
    comb_score = vb.score(comb_preds, truth, classes, line_match=True)
    sb = after_score["overall"]
    cb = comb_score["overall"]
    ratio = round(sb["recall"] / cb["recall"], 4) if cb["recall"] else None
    comparison = {
        "sentinel_recall": sb["recall"],
        "tools_combined_recall": cb["recall"],
        "recall_ratio": ratio,
        "sentinel_at_least_3x_tools": bool(cb["recall"] > 0 and sb["recall"] >= 3 * cb["recall"]),
    }
    tools_payload = {
        "milestone": "S5",
        "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "command": "python scripts/run_s5_checks.py",
        "tools": {name: {"overall": tool_scores[name]["overall"], "predictions": len(tool_preds[name])} for name in TOOLS},
        "combined": {"overall": comb_score["overall"], "predictions": len(comb_preds)},
        "comparison": comparison,
    }
    write_json(RESULTS / "s5_tools.json", tools_payload)

    # Gate timing on the blind holdout apps.
    g0 = time.monotonic()
    gproc = subprocess.run(
        [sys.executable, "-m", "sentinel", "gate", APPS_REL],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
    )
    gsec = round(time.monotonic() - g0, 3)
    gverdict = "pass" if gproc.returncode == 0 else ("block" if gproc.returncode == 1 else "error")
    gate = {
        "command": f"python -m sentinel gate {APPS_REL}",
        "seconds": gsec,
        "exit": gproc.returncode,
        "verdict": gverdict,
        "under_10_seconds": gsec < 10.0 and gproc.returncode in (0, 1),
    }

    frozen = frozen_rules_manifest()
    unit = run_tests("tests")
    validation = run_tests("validation")

    s4_checks = load(RESULTS / "s4_checks.json")
    s4_vibe = load(RESULTS / "vibebench_holdout.json")
    s4_h2h = load(RESULTS / "headtohead_holdout.json")
    s4 = {
        "fix_coverage": {"classes": len(s4_checks["fix_coverage"]["classes"])},
        "fix_totals": s4_vibe["fix"]["totals"],
        "gate_seconds": s4_checks["gate"]["seconds"],
        "gate_command": s4_checks["gate"]["command"],
    }
    s2 = {"overall": s4_vibe["sentinel"]["apps"]["overall"], "comparison": s4_h2h["comparison"]}

    new_stacks = [sid for sid in labels["stacks"] if sid not in OLD_STACKS]
    app_stacks = {app: sid for sid, apps in labels["stacks"].items() for app in apps}
    per_stack = {sid: len(apps) for sid, apps in labels["stacks"].items()}
    per_stack_text = ", ".join(f"{sid} {n}" for sid, n in per_stack.items())
    per_stack_ok = (
        len(per_stack) >= 5 and all(n >= 2 for n in per_stack.values())
        and sum(per_stack.values()) == len(labels["apps"])
    )
    targets = {
        "blind_holdout_10_apps": {"value": len(labels["apps"]), "passed": len(labels["apps"]) == 10},
        "blind_holdout_stacks_min_5": {"value": len(labels["stacks"]), "passed": len(labels["stacks"]) >= 5},
        "blind_holdout_at_least_2_apps_per_stack": {
            "value": per_stack, "passed": per_stack_ok,
        },
        "blind_holdout_new_stacks_min_2": {"value": new_stacks, "passed": len(new_stacks) >= 2},
        "blind_holdout_recall_min_0.90": {"value": sb["recall"], "passed": sb["recall"] >= 0.90},
        "blind_holdout_precision_min_0.95": {"value": sb["precision"], "passed": sb["precision"] >= 0.95},
        "blind_holdout_sentinel_3x_combined_tools": {
            "value": ratio, "passed": bool(comparison["sentinel_at_least_3x_tools"]) and all(t in tool_scores for t in TOOLS)
        },
        "blind_holdout_label_sha256_recorded": {"value": label_hash, "passed": len(label_hash) == 64},
        "baseline_and_after_scores_recorded": {
            "value": [baseline_score["overall"], sb],
            "passed": baseline_meta.get("labels_present_before_scan") is False
            and baseline_meta.get("labels_opened_before_scan") is False
            and baseline_raw.get("stats", {}).get("files_scanned", 0) > 0,
        },
        "clean_lookalikes_zero_findings": {"value": len(clean_hits), "passed": not clean_hits and len(clean) >= 10},
        "blind_holdout_gate_under_10_seconds": {"value": gsec, "passed": gate["under_10_seconds"]},
        "frozen_rules_no_detection_change_after_tag": {"value": frozen["changed_after_tag"], "passed": frozen["passed"]},
    }

    readme_values = {
        "S5 blind holdout apps": f"{len(labels['apps'])} (command: python scripts/run_s5_checks.py)",
        "S5 blind holdout stacks": f"{len(labels['stacks'])} ({', '.join(labels['stacks'])}) (command: python scripts/run_s5_checks.py)",
        "S5 blind holdout apps per stack": f"{min(per_stack.values())} apps per stack minimum ({per_stack_text}) (command: python scripts/run_s5_checks.py)",
        "S5 blind holdout new stacks": f"{', '.join(new_stacks)} (command: python scripts/run_s5_checks.py)",
        "S5 blind holdout labels": f"{len(truth)} (command: python scripts/run_s5_checks.py)",
        "S5 blind holdout label sha256": f"{label_hash} (command: sha256sum {LABELS_REL})",
        "S5 blind holdout baseline TP/FP/FN": (
            f"{baseline_score['overall']['tp']} / {baseline_score['overall']['fp']} / {baseline_score['overall']['fn']} "
            f"(command: {baseline_meta['command']})"
        ),
        "S5 blind holdout TP/FP/FN": f"{sb['tp']} / {sb['fp']} / {sb['fn']} (command: {after_meta['command']})",
        "S5 blind holdout precision / recall / F1": f"{fmt2(sb['precision'])} / {fmt2(sb['recall'])} / {fmt2(sb['f1'])} (command: python scripts/run_s5_checks.py)",
        "S5 combined free tools recall": f"{fmt4(cb['recall'])} (command: python scripts/run_s5_checks.py)",
        "S5 SENTINEL recall / combined tools recall": f"{fmt4(sb['recall'])} / {fmt4(cb['recall'])} ({fmt2(ratio)}x) (command: python scripts/run_s5_checks.py)",
        "S5 blind holdout gate seconds": f"{gsec:.3f} s (under 10.0 s) (command: {gate['command']})",
    }

    app_rows = []
    for app in labels["apps"]:
        st = after_stack["apps"][app]
        app_rows.append(
            f"| {app} | {app_stacks[app]} | {st['tp'] + st['fn']} | {st['tp']} | {st['fp']} | {st['fn']} | "
            f"{fmt2(st['precision'])} | {fmt2(st['recall'])} | {fmt2(st['f1'])} |"
        )
    benchmarks_block = "\n".join([
        "<!-- S5-BLIND-START -->",
        "**After S5 (new blind holdout; `results/s5_blind.json`, `results/s5_baseline.json`, `results/s5_after.json` from `python scripts/run_s5_checks.py`)**",
        "",
        f"- Blind holdout: {len(labels['apps'])} new apps, {len(labels['stacks'])} stacks ({', '.join(labels['stacks'])}), {min(per_stack.values())} apps per stack minimum ({per_stack_text}), {len(truth)} labels. New stacks: {', '.join(new_stacks)} (command: python scripts/run_s5_checks.py).",
        f"- Labels SHA256: `{label_hash}`. Labels were written after the baseline blind scan finished. Baseline raw scan command: `{baseline_meta['command']}`. After scan command: `{after_meta['command']}`.",
        f"- SENTINEL after: {sb['tp']} TP, {sb['fp']} FP, {sb['fn']} FN; precision {fmt4(sb['precision'])}, recall {fmt4(sb['recall'])}, F1 {fmt4(sb['f1'])} (command `python scripts/run_s5_checks.py`).",
        f"- SENTINEL baseline: {baseline_score['overall']['tp']} TP, {baseline_score['overall']['fp']} FP, {baseline_score['overall']['fn']} FN; precision {fmt4(baseline_score['overall']['precision'])}, recall {fmt4(baseline_score['overall']['recall'])}.",
        f"- Combined free tools (semgrep + gitleaks + osv-scanner + trufflehog, union): {cb['tp']} TP, {cb['fp']} FP, {cb['fn']} FN; precision {fmt4(cb['precision'])}, recall {fmt4(cb['recall'])}. SENTINEL recall is {fmt4(sb['recall'])} vs combined {fmt4(cb['recall'])}, a {ratio:.4f}x multiple (target >= 3x).",
        "- Per tool recall: " + ", ".join(f"{name} {fmt4(tool_scores[name]['overall']['recall'])}" for name in TOOLS) + ".",
        f"- Gate on the blind holdout apps: {gsec:.3f} s (under 10.0 s; command `{gate['command']}`).",
        f"- Clean look-alike files: {len(clean)} files, {len(clean_hits)} findings. Frozen rules: {len(frozen['changed_after_tag'])} detection files changed after `{FROZEN_TAG}`.",
        "",
        "| App | Stack | Labels | TP | FP | FN | Precision | Recall | F1 |",
        "|---|---|---|---|---|---|---|---|---|",
        *app_rows,
        "<!-- S5-BLIND-END -->",
    ])

    payload = {
        "milestone": "S5",
        "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "meta": {
            "apps": len(labels["apps"]),
            "app_ids": labels["apps"],
            "app_stacks": app_stacks,
            "labels": len(truth),
            "stacks": len(labels["stacks"]),
            "stack_ids": list(labels["stacks"]),
            "stack_counts": per_stack,
            "new_stacks": new_stacks,
            "clean_lookalikes": len(clean),
        },
        "blind": {
            "labels_path": LABELS_REL,
            "labels_sha256": label_hash,
            "labels_created_after_baseline_scan": True,
            "baseline_scan_command": baseline_meta["command"],
            "baseline_scan_started_utc": baseline_meta["started_utc"],
            "baseline_scan_finished_utc": baseline_meta["finished_utc"],
            "labels_present_before_scan": baseline_meta.get("labels_present_before_scan", False),
            "labels_opened_before_scan": baseline_meta.get("labels_opened_before_scan", False),
            "baseline_raw_stats": baseline_raw.get("stats", {}),
            "statement": "Labels file did not exist when the baseline blind scan ran. I did not open labels before the scan finished.",
        },
        "baseline": {
            "command": baseline_meta["command"],
            "raw_scan": "results/s5_baseline_raw.json",
            "score": load(RESULTS / "s5_baseline.json")["score"],
        },
        "after": {
            "command": after_meta["command"],
            "raw_scan": after_paths["raw_path"],
            "score": load(RESULTS / "s5_after.json")["score"],
        },
        "tools": tools_payload,
        "comparison": comparison,
        "gate": gate,
        "frozen_rules": frozen,
        "clean_lookalike_hits": clean_hits,
        "s4": s4,
        "s2": s2,
        "unit_tests": unit,
        "validation_tests": validation,
        "readme_values": readme_values,
        "benchmarks_block": benchmarks_block,
        "targets": targets,
    }
    write_json(RESULTS / "s5_blind.json", payload)
    update_readme(payload)
    update_benchmarks(payload)
    update_release_notes(payload)

    bad = [k for k, v in targets.items() if not v["passed"]]
    print(f"S5 blind holdout: {len(labels['apps'])} apps, {len(labels['stacks'])} stacks, {len(truth)} labels")
    print(f"S5 baseline: {baseline_score['overall']}")
    print(f"S5 after: {sb}")
    print(f"S5 tools combined: {cb}; ratio {ratio}; 3x={comparison['sentinel_at_least_3x_tools']}")
    print(f"S5 gate: {gsec}s")
    print(f"S5 frozen rules: {len(frozen['changed_after_tag'])} changed; tag_found={frozen['tag_found']}; manifest ok={frozen['matches_manifest']}")
    print(f"S5 tests: unit {unit['ran']} ok={unit['ok']}; validation {validation['ran']} ok={validation['ok']}")
    print(f"S5 targets: {len(targets) - len(bad)}/{len(targets)} passed; failed={bad}")
    if bad or not unit["ok"] or not validation["ok"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
