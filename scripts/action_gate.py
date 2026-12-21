#!/usr/bin/env python3
"""Helper for the composite `action.yml` gate action.

Runs `sentinel.gate` on the checked-out pull request, writes JSON and SARIF,
appends a job summary, and (on private repos, when asked) posts a PR comment
through the GitHub REST API with the workflow token. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinel import __version__  # noqa: E402
from sentinel.gate import GateError, gate  # noqa: E402
from sentinel.sarif import to_sarif  # noqa: E402


def _rows(result: dict) -> list[str]:
    rows = ["| Severity | Class | Location | Rule |", "|---|---|---|---|"]
    for f in result.get("blocking", []):
        rows.append(f"| {f['severity']} | {f['vuln_class']} | `{f['file']}:{f['line']}` | `{f['rule_id']}` |")
    return rows


def build_summary(result: dict) -> str:
    s = result["summary"]
    lines = [
        f"## SENTINEL gate: {result['verdict'].upper()}",
        "",
        f"- Target: `{result['target']}`",
        f"- Findings: {s['total']} total, {s['critical']} critical, {s['high']} high, "
        f"{s['medium']} medium, {s['low']} low",
        f"- Exit code: {result['exit_code']} (0 pass, 1 blocked on Critical/High)",
    ]
    if result.get("changed_only"):
        lines.append(f"- Changed-only base: `{result['changed_only']}` "
                     f"({len(result.get('changed_files') or [])} file(s))")
    if result.get("blocking"):
        lines.append("")
        lines.extend(_rows(result))
    else:
        lines.append("")
        lines.append("No Critical or High findings.")
    lines.append("")
    lines.append("Fix every block before you merge. Run: `sentinel gate . --changed-only origin/main`.")
    return "\n".join(lines) + "\n"


def build_comment(result: dict) -> str:
    s = result["summary"]
    lines = [
        f"### SENTINEL gate: {result['verdict'].upper()}",
        "",
        f"Critical: **{s['critical']}**, High: **{s['high']}**, "
        f"Medium: {s['medium']}, Low: {s['low']} (total {s['total']}).",
    ]
    if result.get("blocking"):
        lines.append("")
        lines.extend(_rows(result))
        lines.append("")
        lines.append("Fix every block before you merge.")
    else:
        lines.append("")
        lines.append("No Critical or High findings.")
    return "\n".join(lines) + "\n"


def _pr_number() -> int | None:
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    if event_path and Path(event_path).is_file():
        try:
            event = json.loads(Path(event_path).read_text(encoding="utf-8"))
            pr = event.get("pull_request") or {}
            number = event.get("number") or pr.get("number") or (event.get("issue") or {}).get("number")
            if isinstance(number, int):
                return number
        except (OSError, json.JSONDecodeError):
            pass
    ref = os.environ.get("GITHUB_REF", "")
    if ref.startswith("refs/pull/"):
        parts = ref.split("/")
        if len(parts) > 2 and parts[2].isdigit():
            return int(parts[2])
    return None


def _find_comment_marker(token: str) -> tuple[bool, int | None]:
    """Return (lookup_ok, comment_id). lookup_ok=False means the list call failed."""
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    number = _pr_number()
    if not repo or number is None:
        return False, None
    url = f"https://api.github.com/repos/{repo}/issues/{number}/comments?per_page=100"
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "sentinel-gate-action",
    })
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            items = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, json.JSONDecodeError):
        return False, None
    marker = "<!-- sentinel-gate -->"
    for item in items:
        if marker in (item.get("body") or ""):
            return True, int(item["id"])
    return True, None


def post_comment(result: dict) -> bool:
    """Post or update the gate PR comment. Returns True on success."""
    token = os.environ.get("GITHUB_TOKEN", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    number = _pr_number()
    if not token or not repo or number is None:
        print("sentinel action: no token, repo or PR number; skipping PR comment", file=sys.stderr)
        return False
    body = "<!-- sentinel-gate -->\n" + build_comment(result)
    lookup_ok, existing = _find_comment_marker(token)
    if not lookup_ok:
        print("sentinel action: comment lookup failed; skipping PR comment to avoid a duplicate", file=sys.stderr)
        return False
    if existing is not None:
        url = f"https://api.github.com/repos/{repo}/issues/comments/{existing}"
        method = "PATCH"
    else:
        url = f"https://api.github.com/repos/{repo}/issues/{number}/comments"
        method = "POST"
    data = json.dumps({"body": body}).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json",
        "User-Agent": "sentinel-gate-action",
    })
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            resp.read()
        return True
    except (urllib.error.URLError, OSError) as exc:
        print(f"sentinel action: PR comment failed: {exc}", file=sys.stderr)
        return False


def _empty_sarif() -> dict:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "sentinel", "version": __version__, "rules": []}},
                  "results": []}],
    }


def _write(path: str, text: str) -> None:
    p = Path(path)
    if p.parent and str(p.parent) != "":
        p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--path", default=".")
    ap.add_argument("--base", default="")
    ap.add_argument("--json-out", default="")
    ap.add_argument("--sarif-out", default="")
    ap.add_argument("--summary-out", default=os.environ.get("GITHUB_STEP_SUMMARY", ""))
    ap.add_argument("--comment-out", default="")
    ap.add_argument("--post-comment", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="write files, never call the network")
    args = ap.parse_args(argv)

    try:
        result = gate(Path(args.path), changed_only=args.base or None)
    except GateError as exc:
        print(f"sentinel gate error: {exc}", file=sys.stderr)
        if args.sarif_out:
            _write(args.sarif_out, json.dumps(_empty_sarif(), indent=2) + "\n")
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
                fh.write("verdict=error\nexit_code=2\n")
        return 2

    if args.json_out:
        _write(args.json_out, json.dumps(result, indent=2) + "\n")
    if args.sarif_out:
        _write(args.sarif_out, json.dumps(to_sarif(result), indent=2) + "\n")
    summary = build_summary(result)
    if args.summary_out:
        with open(args.summary_out, "a", encoding="utf-8") as fh:
            fh.write(summary)
    if args.comment_out:
        _write(args.comment_out, build_comment(result))
    if args.post_comment:
        if args.dry_run:
            print("sentinel action: dry-run, PR comment not posted", file=sys.stderr)
        else:
            post_comment(result)
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
            fh.write(f"verdict={result['verdict']}\nexit_code={result['exit_code']}\n")
    sys.stdout.write(summary)
    return int(result["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
