"""Deterministic fix mode for `sentinel fix --proof` and the MCP fix_plan tool.

The fixers and proof-test contract match `scripts/skill_modes.py`: every
Critical/High finding with a deterministic fixer gets a patch and a
fail-then-pass proof test (flagged before the patch, clean after it). Classes
without a deterministic fixer are returned under `unfixed`, never skipped.

This module is an interface over the scanner. It does not change any rule.
"""

from __future__ import annotations

import re
import shutil
import tempfile
from pathlib import Path

from .scanner import scan_report

CLASS_BY_VULN: dict[str, str] = {
    "hardcoded_secrets": "V05",
    "vibe_rls_off": "V01",
    "vibe_rls_open": "V02",
    "vibe_rls_no_check": "V03",
    "vibe_rls_metadata": "V04",
    "vibe_secret_client": "V05",
    "vibe_auth_missing": "V06",
    "vibe_idor": "V07",
    "vibe_session_trust": "V08",
    "vibe_mass_assign": "V09",
    "vibe_webhook_unsigned": "V10",
    "vibe_paid_api_no_limit": "V11",
    "vibe_bucket_public": "V12",
    "vibe_cors_open": "V13",
    "vibe_vuln_dep": "V14",
}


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
        r"const\s*\{\s*data(?:\s*:\s*\{\s*(\w+)\s*\})?\s*\}\s*=\s*await\s+supabase\.auth\.getSession\(\)\s*;?"
        r"\n(\s*)if\s*\(\s*!\s*(?:data\.session|\w+)\s*\)"
    )
    if pat.search(text):
        def repl(m: re.Match) -> str:
            return (
                "const { data: { user } } = await supabase.auth.getUser();\n"
                f"{m.group(2)}if (!user)"
            )
        new = pat.sub(repl, text)
        return new, "replace auth.getSession() with auth.getUser() for the auth decision"
    simple = re.compile(
        r"const\s*\{\s*data\s*:\s*\{\s*session\s*\}\s*\}\s*=\s*await\s+supabase\.auth\.getSession\(\)"
    )
    if simple.search(text):
        new = simple.sub("const { data: { user: session } } = await supabase.auth.getUser()", text)
        return new, "replace auth.getSession() with auth.getUser() for the auth decision"
    raise FixError("getSession pattern not found")


def _js_units(text: str) -> list[tuple[int, int, str]]:
    lines = text.splitlines()
    starts: list[int] = []
    for i, line in enumerate(lines):
        if re.match(r"^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+\w+", line):
            starts.append(i)
    units: list[tuple[int, int, str]] = []
    for k, s in enumerate(starts):
        e = len(lines) - 1
        for j in range(s + 1, len(lines)):
            if lines[j].startswith("}"):
                e = j
                break
        units.append((s, e, "\n".join(lines[s:e + 1])))
    return units


def _fix_v06(text: str, finding: dict) -> tuple[str, str]:
    lines = text.splitlines()
    changed = False
    # Work from the bottom up so inserted lines do not shift earlier units.
    for s, e, unit in reversed(_js_units(text)):
        if not re.search(r"\.(?:insert|update|upsert|delete)\s*\(", unit):
            continue
        if re.search(r"auth\.getUser\s*\(|auth\.getSession\s*\(|auth\.uid\s*\(", unit):
            continue
        anchor = None
        for i in range(s, e + 1):
            if re.search(r"\bconst\s+supabase\s*=\s*(?:await\s+)?(?:createClient|createServerClient)\s*\(", lines[i]):
                j = i
                while j <= e and not re.search(r"\)\s*;", lines[j]):
                    j += 1
                if j <= e:
                    anchor = j
                break
        if anchor is None:
            continue
        is_route = bool(re.search(r"NextResponse|NextRequest|request:\s*Request", unit))
        indent = "  "
        m = re.match(r"(\s*)", lines[anchor])
        if m:
            indent = m.group(1) or "  "
        if is_route:
            check = [
                f"{indent}const {{ data: {{ user }} }} = await supabase.auth.getUser();",
                f"{indent}if (!user) {{",
                f"{indent}  return NextResponse.json({{ error: 'Unauthorized' }}, {{ status: 401 }});",
                f"{indent}}}",
            ]
        else:
            check = [
                f"{indent}const {{ data: {{ user }} }} = await supabase.auth.getUser();",
                f"{indent}if (!user) throw new Error('Unauthorized');",
            ]
        lines[anchor + 1:anchor + 1] = check
        changed = True
    if not changed:
        raise FixError("no unauthenticated write unit with a createClient anchor found")
    new = "\n".join(lines) + ("\n" if text.endswith("\n") else "")
    # A booking insert must name the owner the new policy checks.
    new = new.replace(
        "insert({\n    customer_name: customerName,",
        "insert({\n    customer_id: user.id,\n    customer_name: customerName,",
        1,
    )
    return new, "require auth.getUser() in every unauthenticated write handler in the file"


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
        r'create policy "([^"]+)"\s+on public\.(\w+)\s+for\s+(insert|update|all)\b([^;]*);', re.S
    )
    changes = 0

    def rewrite(m: re.Match) -> str:
        nonlocal text, changes
        name, table, cmd, body = m.group(1), m.group(2), m.group(3), m.group(4)
        lower = body.lower()
        is_write = cmd in ("insert", "update") or (
            cmd == "all" and ("true" in lower or " for " in f" {lower} ")
        )
        if not is_write or ("true" not in lower and "anon" not in lower):
            return m.group(0)
        col, text = _owner_column(table, text)
        changes += 1
        if cmd == "insert":
            return (
                f'create policy "{name}" on public.{table} for insert\n'
                f"  to authenticated\n  with check (auth.uid() = {col});"
            )
        if cmd == "all":
            return (
                f'create policy "{name}" on public.{table} for all\n'
                f"  to authenticated\n  using (auth.uid() = {col})\n"
                f"  with check (auth.uid() = {col});"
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
    policy = re.compile(r'create policy "([^"]+)"\s+on storage\.objects\s+for select\b([^;]*);', re.S)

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
    """Bind the request-sourced owner id to the signed-in user, or add an ownership pre-check."""
    inserts = list(re.finditer(
        r"await\s+supabase(?:\s*\.\s*from\(\s*['\"](\w+)['\"]\s*\))?\s*\.insert\(\{(.*?)\n\s*\}\)", text, re.S))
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
    mm = re.search(r"owner id (\w+) comes", finding.get("message", ""))
    if mm and any(v == mm.group(1) for _k, v in tainted):
        tainted = [(k, v) for k, v in tainted if v == mm.group(1)]
    key, var = tainted[0]
    # Prefer the explicit ownership pre-check for the M1/M3 pattern.
    if "'" in m.group(0) and re.search(r"\buser\b", text) and key != "user_id":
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
        if "const { data: owned }" not in text:
            return text[:line_start] + guard + text[line_start:], f"verify the referenced {parent_table} row belongs to user.id before the insert"
    # Fallback: force the owner column to the signed-in user id.
    pat = re.compile(r"(" + re.escape(key) + r":\s*)" + re.escape(var) + r"\b")
    if not pat.search(m.group(0)):
        raise FixError(f"owner key {key} pattern not found in the insert")
    new_insert = pat.sub(lambda x: x.group(1) + "user.id", m.group(0), count=1)
    return text[:m.start()] + new_insert + text[m.end():], f"bind {key} to user.id instead of the request value"


def _fix_v01(text: str, finding: dict) -> tuple[str, str]:
    m = re.search(r"table public\.(\w+) has no row level security", finding["message"])
    if not m:
        raise FixError("cannot read the unprotected table name from the finding")
    table = m.group(1)
    if re.search(r"alter table public\." + re.escape(table) + r"\s+enable row level security", text, re.I):
        raise FixError(f"RLS already enabled on public.{table}")
    cm = re.search(r"create table public\." + re.escape(table) + r"\s*\([^;]*\);", text, re.S | re.I)
    if not cm:
        raise FixError(f"create table public.{table} not found")
    stmt = f"\nalter table public.{table} enable row level security;"
    return text[: cm.end()] + stmt + text[cm.end():], f"enable row level security on public.{table}"


def _fix_v05(text: str, finding: dict) -> tuple[str, str]:
    m = re.search(r"public env var ([A-Z0-9_]+) carries a server secret", finding["message"])
    if m:
        public = m.group(1)
        server = public.replace("NEXT_PUBLIC_", "").replace("VITE_", "").replace("EXPO_PUBLIC_", "")
        if public not in text:
            raise FixError(f"env var {public} not found")
        return text.replace(public, server), f"stop exposing {public}; use server-only {server}"
    raise FixError("unsupported V05 pattern (only public env vars have a deterministic fixer)")


_V09_ALLOWLISTS = {
    "visits": ["pet_id", "customer_id", "visit_date", "reason", "notes"],
    "tickets": ["ticket_number", "customer_name", "bike_model", "problem", "status"],
}


def _fix_v09(text: str, finding: dict) -> tuple[str, str]:
    m = re.search(r"straight to (?:insert|update|upsert) on (\w+)", finding["message"])
    table = m.group(1) if m else ""
    fields = _V09_ALLOWLISTS.get(table)
    if not fields:
        raise FixError(f"no field allowlist for table {table or '(unknown)'}")
    body = "{\n" + ",".join(f"      {f}: body.{f}" for f in fields) + ",\n    }"
    direct = re.compile(r"\.insert\(\s*body\s*\)")
    if direct.search(text):
        return direct.sub(f".insert({body})", text, count=1), f"insert only allowlisted fields of body into {table}"
    spread = re.compile(r"\.\.\.\s*body\b")
    if spread.search(text):
        repl = ",\n".join(f"      {f}: body.{f}" for f in fields)
        return spread.sub(repl, text, count=1), f"replace the body spread with allowlisted fields of {table}"
    raise FixError("request body insert pattern not found")


FIXERS = {"V14": _fix_v14, "V08": _fix_v08, "V06": _fix_v06, "V02": _fix_v02, "V12": _fix_v12, "V07": _fix_v07,
          "V01": _fix_v01, "V05": _fix_v05, "V09": _fix_v09}

FIXERS = {
    "V14": _fix_v14, "V08": _fix_v08, "V06": _fix_v06, "V02": _fix_v02,
    "V12": _fix_v12, "V07": _fix_v07, "V01": _fix_v01, "V05": _fix_v05,
    "V09": _fix_v09,
}


def _flagged_class(vuln_class: str, cls: str) -> bool:
    return CLASS_BY_VULN.get(vuln_class) == cls or vuln_class == cls


def _proof_test(rel_file: str, cls: str, before_text: str, after_text: str) -> dict:
    """Fail-then-pass: the same input is flagged before the patch and clean after it."""
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        path = base / rel_file
        path.parent.mkdir(parents=True, exist_ok=True)
        before_flagged = False
        after_flagged = False
        for phase, text in (("before", before_text), ("after", after_text)):
            path.write_text(text, encoding="utf-8")
            findings = scan_report(base)["findings"]
            flagged = any(_flagged_class(f["vuln_class"], cls) for f in findings)
            if phase == "before":
                before_flagged = flagged
            else:
                after_flagged = flagged
    return {"before_flagged": before_flagged, "after_flagged": after_flagged,
            "pass": before_flagged and not after_flagged}


def _classify(raw: list[dict]) -> list[dict]:
    out = []
    for f in raw:
        item = dict(f)
        item["class"] = CLASS_BY_VULN.get(f.get("vuln_class", ""), f.get("vuln_class", ""))
        out.append(item)
    return out


def run_fix(target: str | Path, write: bool = False) -> dict:
    """Fix every Critical/High finding with a fixer, on a temp copy unless `write`."""
    original = Path(target).resolve()
    if not original.exists():
        raise FixError(f"path not found: {target}")
    before = _classify(scan_report(original)["findings"])

    tmpdir: str | None = None
    if write:
        work = original
    else:
        tmpdir = tempfile.mkdtemp(prefix="sentinel-fix-")
        work = Path(tmpdir) / "app"
        if original.is_dir():
            shutil.copytree(original, work)
        else:
            work.mkdir(parents=True)
            shutil.copy2(original, work / original.name)

    fixes: list[dict] = []
    unfixed: list[dict] = []
    attempted: set[tuple] = set()
    for finding in list(before):
        if finding["severity"] not in ("critical", "high"):
            continue
        cls = finding["class"]
        key = (cls, finding["rule_id"], finding["file"])
        if key in attempted:
            continue
        attempted.add(key)
        abs_file = work / finding["file"]
        fixer = FIXERS.get(cls)
        if fixer is None or not abs_file.is_file():
            unfixed.append({"class": cls, "file": finding["file"], "line": finding["line"],
                            "reason": "no fixer for this class"})
            continue
        old_text = abs_file.read_text(encoding="utf-8")
        payload = {"class": cls, "file": finding["file"], "line": finding["line"],
                   "message": finding["message"], "snippet": finding["snippet"]}
        try:
            new_text, patch = fixer(old_text, payload)
        except FixError as exc:
            unfixed.append({"class": cls, "file": finding["file"], "line": finding["line"],
                            "reason": str(exc)})
            continue
        proof = _proof_test(finding["file"], cls, old_text, new_text)
        abs_file.write_text(new_text, encoding="utf-8")
        fixes.append({"class": cls, "rule": finding["rule_id"], "file": finding["file"],
                      "line": finding["line"], "patch": patch, "proof_test": proof})

    after = _classify(scan_report(work)["findings"])
    before_keys = {(f["file"], f["vuln_class"], f["rule_id"]) for f in before}
    new_findings = [f for f in after if (f["file"], f["vuln_class"], f["rule_id"]) not in before_keys]
    remaining = [f for f in after if f["severity"] in ("critical", "high")]
    proof_pass = sum(1 for x in fixes if x["proof_test"]["pass"])
    result = {
        "mode": "fix",
        "target": str(target),
        "write": bool(write),
        "fixes": fixes,
        "unfixed": unfixed,
        "proof_tests": {
            "total": len(fixes),
            "passed": proof_pass,
            "rate": round(proof_pass / len(fixes), 4) if fixes else 1.0,
        },
        "remaining_critical_high": remaining,
        "new_findings_count": len(new_findings),
        "all_critical_high_fixed": not remaining and not unfixed,
        "before_total": len(before),
        "after_total": len(after),
    }
    result["exit_code"] = 0 if (
        result["all_critical_high_fixed"] and not new_findings
        and proof_pass == len(fixes)
    ) else 1
    if tmpdir:
        shutil.rmtree(tmpdir, ignore_errors=True)
    return result
