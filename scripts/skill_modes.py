#!/usr/bin/env python3
"""Deterministic executor for the SENTINEL v10 skill modes: gate, audit, fix.

The skill in `skill/SKILL.md` (version 10.0.0) defines three modes. This file
is the reference implementation the repo's own evals and M3 targets run:

  gate   Runs before code is written or merged (pre-commit, pre-merge, before
         an agent hands code to a user). Returns pass (no Critical or High
         finding) or block (at least one Critical or High finding).
  audit  Runs when the user asks for a security review. Returns the full
         finding list classified by the skill, with rule id, class, catalog id,
         severity and remediation link.
  fix    Runs when the user asks to fix findings. Fixes every Critical and High
         finding with a deterministic patch, runs a fail-then-pass proof test
         per fix (the vulnerable input is flagged before the patch and clean
         after it), and reports findings introduced by the fix (must be none).

The sentinel scanner (frozen at tag v10-rules-frozen) is the evidence source.
This executor turns raw scanner output into skill output: class names, catalog
ids, skill severities and remediation links come from the skill's catalog.
Standard library only; no network.

Usage:
  python3 scripts/skill_modes.py gate  PATH [--json OUT]
  python3 scripts/skill_modes.py audit PATH [--json OUT]
  python3 scripts/skill_modes.py fix   PATH [--write] [--json OUT]

Exit codes:
  gate   0 pass, 1 block
  audit  0 always (findings are in the output)
  fix    0 all Critical/High fixed and no new findings, 1 otherwise, 2 bad input
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "validation"))
from harness_guard import require_clean_names, require_count  # noqa: E402

SKILL_NAME = "security-audit"
SKILL_VERSION = "10.0.0"
SEVERITY_CRITICAL = ("V01", "V02", "V05", "V06", "V07", "V10")
SEVERITY_MEDIUM = ("V03", "V11", "V13")

CLASSES = json.loads((ROOT / "bench" / "vibe" / "classes.json").read_text(encoding="utf-8"))["classes"]
CLASS_BY_ID = {c["id"]: c for c in CLASSES}
CLASS_MAP = json.loads((ROOT / "bench" / "vibe" / "class_map.json").read_text(encoding="utf-8"))["sentinel_to_vibe"]


def skill_severity(cls: str) -> str:
    if cls in SEVERITY_CRITICAL:
        return "critical"
    if cls in SEVERITY_MEDIUM:
        return "medium"
    return "high"


def anchor(text: str) -> str:
    text = text.lower()
    text = re.sub(r"[^a-z0-9 -]", "", text)
    return text.replace(" ", "-")


def rel_path(target: Path, reported: str) -> str:
    """Stable path for a finding: relative to cwd when the target is inside it."""
    path = Path(reported)
    if not path.is_absolute():
        path = target / path
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def scan(target: Path) -> tuple[list[dict], dict]:
    """Run the frozen sentinel scanner on target; return (raw findings, stats)."""
    with tempfile.TemporaryDirectory() as td:
        report = Path(td) / "report.json"
        proc = subprocess.run(
            [sys.executable, "-m", "sentinel", "scan", str(target), "--json", str(report)],
            cwd=ROOT, capture_output=True, text=True, timeout=600,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"sentinel scan failed on {target}: {proc.stderr.strip()}")
        data = json.loads(report.read_text(encoding="utf-8"))
    findings = data.get("findings", [])
    stats = data.get("stats", {})
    require_count(int(stats.get("findings", -1)), len(findings), f"sentinel scan of {target}")
    require_clean_names([str(f.get("file", "")) for f in findings], f"sentinel scan of {target}")
    return findings, stats


def classify(raw_findings: list[dict], target: Path, stats: dict) -> list[dict]:
    out: list[dict] = []
    seen: set[tuple] = set()
    for f in raw_findings:
        raw_class = f.get("vuln_class", "")
        rule = f.get("rule_id", "")
        for cls in CLASS_MAP.get(raw_class, []):
            meta = CLASS_BY_ID[cls]
            key = (rel_path(target, f["file"]), int(f["line"]), cls, rule)
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "class": cls,
                "class_name": meta["name"],
                "catalog_id": meta["catalog_id"],
                "rule": rule,
                "severity": skill_severity(cls),
                "confidence": f.get("confidence", ""),
                "file": rel_path(target, f["file"]),
                "line": int(f["line"]),
                "cwe": f.get("cwe", ""),
                "message": f.get("message", ""),
                "snippet": f.get("snippet", ""),
                "remediation": f"skill/references/remediation-patterns.md#{anchor(meta['catalog_id'] + '')}",
                "proof_test": f"skill/proof-tests.md#{cls.lower()}-{anchor(meta['name'])}",
            })
    out.sort(key=lambda x: (x["file"], x["line"], x["class"], x["rule"]))
    return out


def counts(findings: list[dict]) -> dict:
    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    return {
        "total": len(findings),
        "critical": by_sev.get("critical", 0),
        "high": by_sev.get("high", 0),
        "medium": by_sev.get("medium", 0),
        "low": by_sev.get("low", 0),
    }


def run_audit(target: Path) -> dict:
    raw, stats = scan(target)
    findings = classify(raw, target, stats)
    return {
        "mode": "audit",
        "skill": SKILL_NAME,
        "skill_version": SKILL_VERSION,
        "target": target.as_posix(),
        "scanner": {"tool": "sentinel", "version": stats.get("scanner_version", "")},
        "files_scanned": int(stats.get("files_scanned", 0)),
        "summary": counts(findings),
        "findings": findings,
    }


def run_gate(target: Path) -> dict:
    audit = run_audit(target)
    blocking = [f for f in audit["findings"] if f["severity"] in ("critical", "high")]
    verdict = "block" if blocking else "pass"
    return {
        "mode": "gate",
        "skill": SKILL_NAME,
        "skill_version": SKILL_VERSION,
        "target": target.as_posix(),
        "verdict": verdict,
        "exit_code": 1 if blocking else 0,
        "blocking": blocking,
        "summary": audit["summary"],
        "findings": audit["findings"],
    }


# ── Fix mode ──────────────────────────────────────────────────────────

class FixError(RuntimeError):
    pass


def _fix_v14(text: str, finding: dict) -> tuple[str, str]:
    m = re.search(r"fixed in ([0-9][0-9A-Za-z.\-]*)", finding["message"])
    sm = re.search(r'"([^"]+)"\s*:\s*"([^"]+)"', finding["snippet"])
    if not m or not sm:
        raise FixError("cannot read the fixed version from the finding")
    pkg, old, new = sm.group(1), sm.group(2), m.group(1)
    pat = re.compile(r'("' + re.escape(pkg) + r'"\s*:\s*")' + re.escape(old) + r'(")')
    if not pat.search(text):
        raise FixError(f"dependency {pkg}@{old} not found in file")
    return pat.sub(lambda x: x.group(1) + new + x.group(2), text, count=1), f"bump {pkg} {old} -> {new}"


def _fix_v08(text: str, finding: dict) -> tuple[str, str]:
    pat = re.compile(
        r"const\s*\{\s*data\s*\}\s*=\s*await\s+supabase\.auth\.getSession\(\)\s*\n(\s*)if\s*\(!data\.session\)"
    )
    if not pat.search(text):
        raise FixError("getSession pattern not found")
    new = (
        "const { data: { user } } = await supabase.auth.getUser()\n"
        r"\1if (!user)"
    )
    return pat.sub(new, text, count=1), "replace auth.getSession() with auth.getUser() for the auth decision"


def _fix_v06(text: str, finding: dict) -> tuple[str, str]:
    if "auth.getUser(" in text:
        raise FixError("file already checks auth.getUser()")
    anchor_line = "const supabase = await createClient()"
    if anchor_line not in text:
        raise FixError("createClient() anchor not found")
    check = (
        anchor_line
        + "\n  const { data: { user } } = await supabase.auth.getUser()"
        + "\n  if (!user) throw new Error('Unauthorized')"
    )
    new = text.replace(anchor_line, check, 1)
    # A booking insert must name the owner the new policy checks.
    new = new.replace(
        "insert({\n    customer_name: customerName,",
        "insert({\n    customer_id: user.id,\n    customer_name: customerName,",
        1,
    )
    return new, "require auth.getUser() in the server action and record the owner id"


def _owner_column(table: str, text: str) -> tuple[str, str]:
    if re.search(r"create table public\." + re.escape(table) + r"\s*\([^;]*\buser_id\b", text, re.S):
        return "user_id", text
    m = re.search(r"(create table public\." + re.escape(table) + r"\s*\(\n)", text)
    if not m:
        raise FixError(f"table public.{table} not found")
    column = "customer_id" if table == "bookings" else "user_id"
    decl = f"  {column} uuid references auth.users (id) on delete cascade,\n"
    return column, text[: m.end()] + decl + text[m.end():]


def _fix_v02(text: str, finding: dict) -> tuple[str, str]:
    policy = re.compile(
        r'create policy "([^"]+)"\s+on public\.(\w+)\s+for\s+(insert|update)\b([^;]*);', re.S
    )
    changes = 0

    def rewrite(m: re.Match) -> str:
        nonlocal text, changes
        name, table, cmd, body = m.group(1), m.group(2), m.group(3), m.group(4)
        if "true" not in body and "with check" in body:
            return m.group(0)
        col, text = _owner_column(table, text)
        changes += 1
        if cmd == "insert":
            return (
                f'create policy "{name}" on public.{table} for insert\n'
                f"  to authenticated\n  with check (auth.uid() = {col});"
            )
        return (
            f'create policy "{name}" on public.{table} for update\n'
            f"  to authenticated\n  using (auth.uid() = {col})\n"
            f"  with check (auth.uid() = {col});"
        )

    new_text = policy.sub(rewrite, text)
    if not changes:
        raise FixError("no permissive write policy found")
    return new_text, f"scope {changes} write policy/policies to an auth.uid() owner check"


def _fix_v12(text: str, finding: dict) -> tuple[str, str]:
    changes = 0
    bucket = re.compile(r"(insert into storage\.buckets[^;]*?)\btrue\b", re.S)
    if bucket.search(text):
        text = bucket.sub(lambda m: m.group(1) + "false", text, count=1)
        changes += 1
    policy = re.compile(r'create policy "([^"]+)" on storage\.objects\s*\n\s*for select\b([^;]*);', re.S)

    def rewrite(m: re.Match) -> str:
        nonlocal changes
        name, body = m.group(1), m.group(2)
        if "auth.uid()" in body or "owner" in body:
            return m.group(0)
        um = re.search(r"using\s*\((.*)\)", body, re.S)
        if not um:
            return m.group(0)
        changes += 1
        return (
            f'create policy "{name}" on storage.objects\n'
            f"  for select to authenticated using ({um.group(1).strip()} and owner = auth.uid());"
        )

    text = policy.sub(rewrite, text)
    if not changes:
        raise FixError("no public bucket or broad storage.objects SELECT policy found")
    return text, "make the bucket private and scope the storage.objects SELECT policy to the owner"


def _fix_v07(text: str, finding: dict) -> tuple[str, str]:
    """Add an ownership pre-check inside the same function as the flagged insert."""
    inserts = list(re.finditer(
        r"await supabase(?:\.from\('(\w+)'\))?\.insert\(\{(.*?)\n\s*\}\)", text, re.S))
    if not inserts:
        raise FixError("tainted owner-key insert pattern not found")
    # Pick the insert on (or closest to) the flagged line.
    def line_of(off: int) -> int:
        return text.count("\n", 0, off) + 1
    m = min(inserts, key=lambda x: abs(line_of(x.start()) - finding["line"]))
    body = m.group(2)
    fields = [(fm.group(1), fm.group(2)) for fm in re.finditer(r"(\w+_id):\s*(\w+)", body)]
    tainted = [(k, v) for k, v in fields if v != "user" and v != "user.id"]
    if not tainted:
        raise FixError("no request-sourced owner key in the insert")
    key, var = tainted[0]
    parent = key[: -len("_id")]
    parent_table = parent if parent.endswith("s") else parent + "s"
    guard = (
        "  const { data: owned } = await supabase\n"
        f"    .from('{parent_table}')\n"
        "    .select('id')\n"
        f"    .eq('id', {var})\n"
        "    .eq('user_id', user.id)\n"
        "    .single()\n"
        "  if (!owned) throw new Error('Not found')\n\n"
    )
    line_start = text.rfind("\n", 0, m.start()) + 1
    if "const { data: owned }" in text:
        raise FixError("ownership guard already present")
    new_text = text[:line_start] + guard + text[line_start:]
    return new_text, f"verify the referenced {parent_table} row belongs to user.id before the insert"


FIXERS = {"V14": _fix_v14, "V08": _fix_v08, "V06": _fix_v06, "V02": _fix_v02, "V12": _fix_v12, "V07": _fix_v07}


def _proof_test(target: Path, rel_file: str, cls: str, before_text: str, after_text: str) -> dict:
    """Fail-then-pass: the same input is flagged before the patch and clean after it."""
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        path = base / rel_file
        path.parent.mkdir(parents=True, exist_ok=True)
        before_flagged = False
        after_flagged = False
        for phase, text in (("before", before_text), ("after", after_text)):
            path.write_text(text, encoding="utf-8")
            raw, stats = scan(base)
            flagged = any(cls in CLASS_MAP.get(f.get("vuln_class", ""), []) for f in raw)
            if phase == "before":
                before_flagged = flagged
            else:
                after_flagged = flagged
    return {"before_flagged": before_flagged, "after_flagged": after_flagged, "pass": before_flagged and not after_flagged}


def run_fix(target: Path, write: bool) -> dict:
    original_target = target.resolve()
    before = run_audit(original_target)
    tmpdir: str | None = None
    if write:
        work = original_target
    else:
        tmpdir = tempfile.mkdtemp(prefix="skill-fix-")
        work = Path(tmpdir) / "app"
        shutil.copytree(original_target, work)

    def rel_to(obj: Path, file_str: str) -> str:
        """Map a finding path (under original_target or work) to a path under work."""
        p = Path(file_str)
        for base in (work, original_target):
            try:
                return (work / p.relative_to(base)).as_posix()
            except ValueError:
                continue
        return (work / p).as_posix()

    def key(base: Path, f: dict) -> tuple:
        p = Path(f["file"])
        try:
            p = p.relative_to(base)
        except ValueError:
            pass
        return (p.as_posix(), f["class"], f["rule"])

    fixes: list[dict] = []
    unfixed: list[dict] = []
    attempted: set[tuple] = set()
    for finding in list(before["findings"]):
        if finding["severity"] not in ("critical", "high"):
            continue
        k = (finding["class"], finding["rule"], key(original_target, finding)[0])
        if k in attempted:
            continue
        attempted.add(k)
        cls = finding["class"]
        fixer = FIXERS.get(cls)
        abs_file = Path(rel_to(original_target, finding["file"]))
        if fixer is None or not abs_file.is_file():
            unfixed.append({"class": cls, "file": finding["file"], "line": finding["line"],
                            "reason": "no fixer for this class"})
            continue
        old_text = abs_file.read_text(encoding="utf-8")
        try:
            new_text, patch = fixer(old_text, finding)
        except FixError as exc:
            unfixed.append({"class": cls, "file": finding["file"], "line": finding["line"],
                            "reason": str(exc)})
            continue
        proof = _proof_test(work, key(work, {"file": abs_file.as_posix(), "class": cls, "rule": finding["rule"]})[0],
                            cls, old_text, new_text)
        abs_file.write_text(new_text, encoding="utf-8")
        fixes.append({
            "class": cls,
            "rule": finding["rule"],
            "file": key(original_target, finding)[0],
            "line": finding["line"],
            "patch": patch,
            "proof_test": proof,
        })

    after = run_audit(work)
    before_keys = {key(original_target, f) for f in before["findings"]}
    new_findings = [f for f in after["findings"] if key(work, f) not in before_keys]
    remaining = [f for f in after["findings"] if f["severity"] in ("critical", "high")]
    proof_pass = sum(1 for x in fixes if x["proof_test"]["pass"])
    result = {
        "mode": "fix",
        "skill": SKILL_NAME,
        "skill_version": SKILL_VERSION,
        "target": original_target.as_posix(),
        "write": bool(write),
        "before": {"summary": before["summary"], "findings": before["findings"]},
        "fixes": fixes,
        "unfixed": unfixed,
        "after": {"summary": after["summary"], "findings": after["findings"]},
        "new_findings": new_findings,
        "remaining_critical_high": remaining,
        "proof_tests": {"total": len(fixes), "passed": proof_pass,
                        "rate": round(proof_pass / len(fixes), 4) if fixes else 1.0},
        "all_critical_high_fixed": not remaining and not unfixed,
        "new_findings_count": len(new_findings),
    }
    result["exit_code"] = 0 if (result["all_critical_high_fixed"] and not new_findings
                                and result["proof_tests"]["passed"] == result["proof_tests"]["total"]) else 1
    if tmpdir:
        shutil.rmtree(tmpdir, ignore_errors=True)
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=("gate", "audit", "fix"))
    ap.add_argument("target", type=Path)
    ap.add_argument("--json", dest="json_out", type=Path, metavar="OUT")
    ap.add_argument("--write", action="store_true", help="fix mode: patch TARGET in place (default: work on a temp copy)")
    args = ap.parse_args(argv)
    if not args.target.exists():
        print(f"target not found: {args.target}", file=sys.stderr)
        return 2
    if args.mode == "gate":
        result = run_gate(args.target)
    elif args.mode == "audit":
        result = run_audit(args.target)
    else:
        result = run_fix(args.target, args.write)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k not in ("findings", "before", "after")}, indent=1, sort_keys=True))
    return int(result.get("exit_code", 0))


if __name__ == "__main__":
    raise SystemExit(main())
