#!/usr/bin/env python3
"""Read-only S6 gate audit of public owner repositories.

Clones the five owner repos shallow into a temp folder, runs
`python -m sentinel gate <path> --json` on each, writes raw JSON to
results/s6_owner_audit/ and the table to docs/OWNER-AUDIT.md.
Makes no change to the owner repos.
"""

from __future__ import annotations

import datetime
import json
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results" / "s6_owner_audit"
AUDIT_DOC = ROOT / "docs" / "OWNER-AUDIT.md"
CLONE_ROOT = Path("/tmp/sentinel-s6-owner-audit")
OWNER = "shreyas-tech7"
REPOS = ("agentqueue", "toolshape", "malicious-url-detector", "tracefault", "gatedmind")
SEVERITIES = ("critical", "high", "medium", "low")


def run_audit() -> dict:
    RESULTS.mkdir(parents=True, exist_ok=True)
    if CLONE_ROOT.exists():
        shutil.rmtree(CLONE_ROOT)
    CLONE_ROOT.mkdir(parents=True)
    rows: list[dict] = []
    for name in REPOS:
        repo = f"{OWNER}/{name}"
        clone_dir = CLONE_ROOT / name
        clone_cmd = f"git clone --depth 1 https://github.com/{repo}.git {clone_dir}"
        raw_rel = f"results/s6_owner_audit/{name}.json"
        gate_cmd = f"python -m sentinel gate {clone_dir} --json"
        started = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        clone = subprocess.run(["git", "clone", "--depth", "1", f"https://github.com/{repo}.git", str(clone_dir)],
                               capture_output=True, text=True, timeout=180)
        if clone.returncode != 0:
            err = (clone.stderr or clone.stdout).strip()[-400:]
            raw = {"repo": repo, "error": err, "clone_command": clone_cmd}
            (RESULTS / f"{name}.json").write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
            rows.append({
                "repo": repo, "seconds": None, "started_utc": started,
                "command": gate_cmd, "clone_command": clone_cmd, "exit_code": None,
                "verdict": "clone-error", "error": err, "raw_json": raw_rel,
                "severity": {}, "by_class": {}, "top_class": "", "top_files": [],
            })
            print(f"{repo}: clone failed: {err}")
            continue
        t0 = time.monotonic()
        proc = subprocess.run([sys.executable, "-m", "sentinel", "gate", str(clone_dir), "--json"],
                              cwd=ROOT, capture_output=True, text=True, timeout=300)
        seconds = round(time.monotonic() - t0, 3)
        finished = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            data = json.loads(proc.stdout)
            (RESULTS / f"{name}.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            findings = data.get("findings", [])
            sev_counter = Counter(str(f.get("severity", "low")) for f in findings)
            class_counter = Counter(str(f.get("vuln_class", "unknown")) for f in findings)
            file_counter = Counter(str(f.get("file", "unknown")) for f in findings)
            severity = {s: sev_counter.get(s, 0) for s in SEVERITIES}
            top_class = sorted(class_counter.items(), key=lambda kv: (-kv[1], kv[0]))[0][0] if class_counter else ""
            top_files = [[f, n] for f, n in sorted(file_counter.items(), key=lambda kv: (-kv[1], kv[0]))[:3]]
            rows.append({
                "repo": repo, "seconds": seconds, "started_utc": started, "finished_utc": finished,
                "command": gate_cmd, "clone_command": clone_cmd, "exit_code": proc.returncode,
                "verdict": data.get("verdict", ""), "error": "",
                "raw_json": raw_rel, "severity": severity,
                "by_class": dict(sorted(class_counter.items())),
                "top_class": top_class, "top_files": top_files,
            })
            print(f"{repo}: {seconds}s verdict={data.get('verdict')} total={len(findings)} top={top_class}")
        except json.JSONDecodeError as exc:
            err = f"bad gate JSON: {exc} {proc.stderr.strip()[-300:]}"
            raw = {"repo": repo, "error": err, "gate_command": gate_cmd, "exit_code": proc.returncode}
            (RESULTS / f"{name}.json").write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
            rows.append({
                "repo": repo, "seconds": seconds, "started_utc": started, "finished_utc": finished,
                "command": gate_cmd, "clone_command": clone_cmd, "exit_code": proc.returncode,
                "verdict": "gate-error", "error": err, "raw_json": raw_rel,
                "severity": {}, "by_class": {}, "top_class": "", "top_files": [],
            })
            print(f"{repo}: gate error: {err}")
    summary = {
        "milestone": "S6",
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "command": "python scripts/run_owner_audit.py",
        "owner": OWNER,
        "repos": list(REPOS),
        "rows": rows,
    }
    (RESULTS / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    write_doc(summary)
    return summary


def write_doc(summary: dict) -> None:
    lines = [
        "# Owner repository gate audit (S6)",
        "",
        "Read-only audit. No owner repo was changed.",
        "Command: `python scripts/run_owner_audit.py`.",
        f"Generated: {summary['generated_utc']}.",
        "Each row ran the gate command shown in the Command column on a shallow clone.",
        "",
        "| Repo | Seconds | Critical | High | Medium | Low | Total | Findings by class | Top class | Top 3 files | Command |",
        "|---|---:|---:|---:|---:|---:|---:|---|---|---|---|",
    ]
    for row in summary["rows"]:
        sev = row.get("severity") or {}
        total = sum(sev.values()) if sev else 0
        seconds = f"{row['seconds']:.3f}" if row.get("seconds") is not None else "error"
        top_files = ", ".join(f"{f} ({n})" for f, n in row.get("top_files", [])) or "-"
        by_class = ", ".join(f"{k}: {v}" for k, v in sorted((row.get("by_class") or {}).items())) or "-"
        if row.get("error"):
            top_files = f"error: {row['error'][:120]}"
        lines.append(
            f"| {row['repo']} | {seconds} | {sev.get('critical', 0)} | {sev.get('high', 0)} | "
            f"{sev.get('medium', 0)} | {sev.get('low', 0)} | {total} | {by_class} | {row.get('top_class') or '-'} | "
            f"{top_files} | `{row['command']}` |"
        )
    lines.extend([
        "",
        "Raw gate JSON: `results/s6_owner_audit/<repo>.json`. Summary: `results/s6_owner_audit/summary.json`.",
        "",
    ])
    AUDIT_DOC.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    summary = run_audit()
    print(f"S6 owner audit: {len(summary['rows'])} rows -> {AUDIT_DOC.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
