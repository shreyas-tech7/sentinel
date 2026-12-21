"""Gate mode: pass or block on Critical/High findings, for agents and CI.

`gate(path)` is the Python API (`from sentinel import gate`) and the core of
`sentinel gate`. It reads code under the given path only and never edits it.
Exit contract for the CLI: 0 pass, 1 blocked (any Critical or High finding),
2 error (bad path, git failure).
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from . import __version__
from .scanner import scan_report

BLOCKING_SEVERITIES = ("critical", "high")
IGNORE_FILE = ".sentinelignore"


class GateError(RuntimeError):
    """Bad input or a failed git lookup; the CLI maps this to exit 2."""


def _git(args: list[str], cwd: Path) -> str:
    proc = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True,
                          encoding="utf-8", errors="surrogateescape")
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or "unknown error"
        raise GateError(f"git {' '.join(args)} failed: {detail}")
    return proc.stdout


def changed_files(path: Path, base: str) -> list[Path]:
    """Files under `path` changed against `base`, plus untracked files.

    Uses the git repository that contains `path`. Raises GateError when git
    fails (not a repository, unknown base ref).
    """
    root = path.resolve()
    start = root if root.is_dir() else root.parent
    if not start.exists():
        raise GateError(f"path not found: {path}")
    if not base or base.startswith("-"):
        raise GateError(f"invalid base ref: {base!r}")
    top = Path(_git(["rev-parse", "--show-toplevel"], start).strip())
    _git(["rev-parse", "--verify", "--quiet", f"{base}^{{commit}}"], top)
    names: set[str] = set()
    diff_out = _git(["-c", "core.quotepath=false", "diff", "--name-only", "-z",
                     "--diff-filter=ACMR", base, "--"], top)
    for name in diff_out.split("\0"):
        if name:
            names.add(name)
    untracked_out = _git(["-c", "core.quotepath=false", "ls-files", "-z",
                          "--others", "--exclude-standard"], top)
    for name in untracked_out.split("\0"):
        if name:
            names.add(name)
    out: list[Path] = []
    for name in sorted(names):
        candidate = (top / name).resolve()
        if root.is_dir():
            try:
                candidate.relative_to(root)
            except ValueError:
                continue
        elif candidate != root:
            continue
        if candidate.is_file():
            out.append(candidate)
    return out


def _finding_abs_path(root: Path, reported: str) -> Path:
    if root.is_dir():
        return (root / reported).resolve()
    return root.resolve()


def _ignore_base(root: Path) -> Path:
    return root if root.is_dir() else root.parent


def load_ignores(root: str | Path) -> set[tuple[str, int, str]]:
    """Read exact `path/to/file:line RULE_ID` entries from .sentinelignore.

    A line needs both a line number and a rule id. Malformed lines do nothing.
    """
    base = _ignore_base(Path(root))
    path = base / IGNORE_FILE
    if not path.is_file():
        return set()
    entries: set[tuple[str, int, str]] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            continue
        loc, rule = parts
        if ":" not in loc:
            continue
        rel, number = loc.rsplit(":", 1)
        if not number.isdigit() or not rel:
            continue
        rel = rel.replace("\\", "/")
        if rel.startswith("./"):
            rel = rel[2:]
        entries.add((rel, int(number), rule))
    return entries


def filter_ignores(root: str | Path, findings: list[dict]) -> tuple[list[dict], list[dict]]:
    entries = load_ignores(root)
    if not entries:
        return findings, []
    kept: list[dict] = []
    dropped: list[dict] = []
    for finding in findings:
        rel = str(finding.get("file", "")).replace("\\", "/")
        if rel.startswith("./"):
            rel = rel[2:]
        key = (rel, int(finding.get("line", 0)), str(finding.get("rule_id", "")))
        if key in entries:
            dropped.append(finding)
        else:
            kept.append(finding)
    return kept, dropped


def summarize(findings: list[dict]) -> dict:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = f.get("severity", "low")
        counts[sev] = counts.get(sev, 0) + 1
    blocking = counts["critical"] + counts["high"]
    return {
        "total": len(findings),
        "critical": counts["critical"],
        "high": counts["high"],
        "medium": counts["medium"],
        "low": counts["low"],
        "blocking": blocking,
    }


def gate(path: str | Path, changed_only: str | None = None) -> dict:
    """Run the gate on `path` and return the result dict.

    The verdict is `block` when at least one Critical or High finding exists,
    else `pass`. `exit_code` is 0 for pass and 1 for block.
    """
    root = Path(path)
    if not root.exists():
        raise GateError(f"path not found: {path}")

    changed: list[str] | None = None
    if changed_only:
        files = changed_files(root, changed_only)
        changed = [str(f) for f in files]
        if files:
            report = scan_report(root)
            keep = set(files)
            findings = [f for f in report["findings"]
                        if _finding_abs_path(root, f["file"]) in keep]
            stats = report["stats"]
        else:
            findings = []
            stats = {"files_scanned": 0, "lines_scanned": 0, "findings": 0,
                     "skipped": [], "duration_seconds": 0.0,
                     "scanner_version": __version__}
    else:
        report = scan_report(root)
        findings = report["findings"]
        stats = report["stats"]

    findings, ignored = filter_ignores(root, findings)
    summary = summarize(findings)
    blocking = [f for f in findings if f.get("severity") in BLOCKING_SEVERITIES]
    verdict = "block" if blocking else "pass"
    return {
        "tool": "sentinel",
        "version": __version__,
        "mode": "gate",
        "target": str(path),
        "changed_only": changed_only,
        "changed_files": changed,
        "verdict": verdict,
        "exit_code": 1 if blocking else 0,
        "summary": summary,
        "blocking": blocking,
        "findings": findings,
        "ignored_count": len(ignored),
        "stats": stats,
    }
