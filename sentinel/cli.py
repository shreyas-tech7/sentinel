"""Command-line interface: `sentinel scan|gate|fix|explain|mcp`.

Exit codes:
  scan    0 on success
  gate    0 pass, 1 blocked (any Critical or High finding), 2 error
  fix     0 all Critical/High fixed with passing proof tests, 1 otherwise, 2 error
  explain 0 found, 2 unknown id or error
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .gate import GateError, gate, summarize
from .scanner import scan_report
from .sarif import to_sarif

CLASSES = [
    "sql_injection", "xss", "command_injection", "path_traversal",
    "insecure_deserialization", "hardcoded_secrets", "ssrf",
]


def _table(report: dict) -> str:
    lines = []
    lines.append(f"SENTINEL {report['version']} — scanned {report['stats']['files_scanned']} files, "
                 f"{report['stats']['lines_scanned']} lines in {report['stats']['duration_seconds']}s")
    lines.append("")
    header = f"{'SEVERITY':<9} {'CLASS':<24} {'LOCATION':<46} RULE"
    lines.append(header)
    lines.append("-" * len(header))
    for f in report["findings"]:
        loc = f"{f['file']}:{f['line']}"
        lines.append(f"{f['severity'].upper():<9} {f['vuln_class']:<24} {loc:<46} {f['rule_id']}")
    lines.append("")
    lines.append(f"total findings: {len(report['findings'])}")
    for cls in CLASSES:
        n = report["findings_by_class"].get(cls, 0)
        if n:
            lines.append(f"  {cls:<24} {n}")
    return "\n".join(lines)


def _gate_text(result: dict) -> str:
    s = result["summary"]
    lines = [
        f"SENTINEL {result['version']} gate — {result['target']}",
        f"verdict: {result['verdict'].upper()} (exit {result['exit_code']})",
        f"summary: {s['critical']} critical, {s['high']} high, "
        f"{s['medium']} medium, {s['low']} low, {s['total']} total",
    ]
    if result.get("changed_only"):
        n = len(result.get("changed_files") or [])
        lines.append(f"changed-only against {result['changed_only']}: {n} file(s)")
    if result["blocking"]:
        lines.append("")
        header = f"{'SEVERITY':<9} {'CLASS':<24} {'LOCATION':<46} RULE"
        lines.append(header)
        lines.append("-" * len(header))
        for f in result["blocking"]:
            loc = f"{f['file']}:{f['line']}"
            lines.append(f"{f['severity'].upper():<9} {f['vuln_class']:<24} {loc:<46} {f['rule_id']}")
    return "\n".join(lines)


def _fix_text(result: dict, proof: bool) -> str:
    lines = [f"SENTINEL fix — {result['target']} (write={result['write']})"]
    for fix in result["fixes"]:
        lines.append(f"FIX {fix['class']} {fix['file']}:{fix['line']} — {fix['patch']}")
        if proof:
            p = fix["proof_test"]
            lines.append(f"  proof: before_flagged={p['before_flagged']} "
                         f"after_flagged={p['after_flagged']} pass={p['pass']}")
    for item in result["unfixed"]:
        lines.append(f"UNFIXED {item['class']} {item['file']}:{item['line']} — {item['reason']}")
    pt = result["proof_tests"]
    lines.append(f"fixes: {len(result['fixes'])}, unfixed: {len(result['unfixed'])}, "
                 f"proof {pt['passed']}/{pt['total']} ({pt['rate']}), "
                 f"new findings: {result['new_findings_count']}, "
                 f"remaining Critical/High: {len(result['remaining_critical_high'])}")
    lines.append(f"exit {result['exit_code']}")
    return "\n".join(lines)


def _explain_text(entry: dict) -> str:
    lines = [
        f"{entry.get('rule_id') or entry.get('id')} — {entry.get('title', '')}",
        f"class: {entry.get('class', '')}   severity: {entry.get('severity', '')}   cwe: {entry.get('cwe', '')}",
        f"why: {entry.get('why', '')}",
        f"fix: {entry.get('remediation', '')}",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="sentinel",
        description="SENTINEL static-analysis core — defensive security scanning for code you own.",
    )
    ap.add_argument("--version", action="version", version=f"sentinel {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a path for vulnerability classes")
    scan.add_argument("path", type=Path, help="file or directory to scan")
    scan.add_argument("--include", action="append", default=[],
                      help="glob(s) to restrict the scan (relative to PATH)")
    scan.add_argument("--json", dest="json_out", type=Path, help="write the full JSON report here")
    scan.add_argument("--table", action="store_true", help="print a human-readable table to stdout")
    scan.add_argument("--min-severity", choices=["critical", "high", "medium", "low"],
                      help="only report findings at or above this severity")

    gate_p = sub.add_parser("gate", help="pass or block on Critical/High findings (0 pass, 1 block, 2 error)")
    gate_p.add_argument("path", nargs="+", type=Path, metavar="PATH", help="file or directory to scan")
    gate_p.add_argument("--json", action="store_true", help="print the full JSON result to stdout")
    gate_p.add_argument("--sarif", type=Path, help="write a SARIF 2.1.0 report here")
    gate_p.add_argument("--changed-only", metavar="BASE", default=None,
                        help="only report findings in files changed against BASE (e.g. origin/main)")

    fix_p = sub.add_parser("fix", help="produce deterministic Critical/High fixes with proof tests")
    fix_p.add_argument("path", type=Path, help="file or directory to fix")
    fix_p.add_argument("--proof", action="store_true", help="show the fail-then-pass proof test per fix")
    fix_p.add_argument("--write", action="store_true", help="patch PATH in place (default: temp copy)")
    fix_p.add_argument("--json", action="store_true", help="print the full JSON result to stdout")

    exp_p = sub.add_parser("explain", help="explain a rule id, class id or V-class")
    exp_p.add_argument("id", help="rule id (SENT-VIBE-07), V-class (V07) or catalog id")
    exp_p.add_argument("--json", action="store_true", help="print JSON")

    sub.add_parser("mcp", help="run the MCP server over stdio (same as python -m sentinel.mcp)")

    hook_p = sub.add_parser("install-hook", help="install pre-commit wiring for the gate")
    hook_mode = hook_p.add_mutually_exclusive_group(required=True)
    hook_mode.add_argument("--pre-commit", action="store_true",
                           help="print the .pre-commit-config.yaml block with the pinned rev")
    hook_mode.add_argument("--plain", action="store_true",
                           help="write .git/hooks/pre-commit for staged files")

    args = ap.parse_args(argv)

    if args.command == "scan":
        report = scan_report(args.path, tuple(args.include))
        if args.min_severity:
            from .model import severity_at_least
            report["findings"] = [f for f in report["findings"]
                                  if severity_at_least(f["severity"], args.min_severity)]
            report["findings_by_class"] = {}
            for f in report["findings"]:
                report["findings_by_class"][f["vuln_class"]] = \
                    report["findings_by_class"].get(f["vuln_class"], 0) + 1
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if args.table or not args.json_out:
            print(_table(report))
        return 0

    if args.command == "gate":
        try:
            results = [gate(p, changed_only=args.changed_only) for p in args.path]
        except GateError as exc:
            print(f"sentinel gate error: {exc}", file=sys.stderr)
            return 2
        if len(results) == 1:
            result = results[0]
        else:
            findings = [f for r in results for f in r["findings"]]
            blocking = [f for r in results for f in r["blocking"]]
            changed_files = None
            if args.changed_only:
                changed_files = [p for r in results for p in (r.get("changed_files") or [])]
            result = {
                "tool": "sentinel",
                "version": __version__,
                "mode": "gate",
                "target": " ".join(str(p) for p in args.path),
                "changed_only": args.changed_only,
                "changed_files": changed_files,
                "verdict": "block" if blocking else "pass",
                "exit_code": 1 if blocking else 0,
                "summary": summarize(findings),
                "blocking": blocking,
                "findings": findings,
                "ignored_count": sum(int(r.get("ignored_count", 0)) for r in results),
                "stats": {
                    "files_scanned": sum(r["stats"].get("files_scanned", 0) for r in results),
                    "lines_scanned": sum(r["stats"].get("lines_scanned", 0) for r in results),
                    "findings": len(findings),
                    "skipped": [],
                    "duration_seconds": round(sum(r["stats"].get("duration_seconds", 0.0) for r in results), 3),
                    "scanner_version": __version__,
                },
            }
        if args.sarif:
            args.sarif.parent.mkdir(parents=True, exist_ok=True)
            args.sarif.write_text(json.dumps(to_sarif(result), indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(_gate_text(result))
        return int(result["exit_code"])

    if args.command == "fix":
        from .fix import FixError, run_fix
        if not args.path.exists():
            print(f"sentinel fix error: path not found: {args.path}", file=sys.stderr)
            return 2
        try:
            result = run_fix(args.path, write=args.write)
        except FixError as exc:
            print(f"sentinel fix error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(_fix_text(result, proof=args.proof))
        return int(result["exit_code"])

    if args.command == "explain":
        from .explain import explain
        entry = explain(args.id)
        if entry is None:
            print(f"sentinel explain error: unknown id: {args.id}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(entry, indent=2))
        else:
            print(_explain_text(entry))
        return 0

    if args.command == "mcp":
        from .mcp import main as mcp_main
        return mcp_main()

    if args.command == "install-hook":
        from .hooks import HookError, install_plain_hook, pre_commit_block
        if args.pre_commit:
            sys.stdout.write(pre_commit_block())
            return 0
        try:
            print(install_plain_hook())
        except HookError as exc:
            print(f"sentinel install-hook error: {exc}", file=sys.stderr)
            return 2
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
