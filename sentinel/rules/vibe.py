"""SENT-VIBE-01 .. SENT-VIBE-14: the v10 vibe rule pack.

One rule per vibebench class V01 to V14 (Next.js App Router + Supabase).
Works on whole files and functions, using sentinel/vibe/*:

  sql_policy.py       V01 RLS off, V02 RLS open, V03 RLS no check, V04 user_metadata, V12 bucket public
  client_boundary.py  V05 secret in a public env var or a 'use client' file
  next_routes.py      V06 auth missing, V07 IDOR, V08 session trust, V09 mass assignment,
                      V10 webhook unsigned, V11 paid API without a limit, V13 CORS open
  deps.py             V14 vulnerable dependency pinned in package.json

These rules are kept in their own registry (VIBE_RULES). ALL_RULES still holds
the seven original scanner rules, so the old corpus and benchmark stay as they
were unless a vibe pattern genuinely matches.
"""

from __future__ import annotations

import re
from typing import Callable

from ..model import Finding
from ..taint import FileContext
from ..vibe import client_boundary, deps, next_routes as nr, sql_policy
from .base import Rule, make_finding

Detect = Callable[[FileContext], list[tuple[int, str]]]


def _noop(ctx: FileContext, i: int, line: str) -> Finding | None:
    return None


def _make(rule_id: str, vuln_class: str, cwe: str, severity: str, message: str,
          languages: tuple[str, ...], detect: Detect) -> Rule:
    holder: dict[str, Rule] = {}

    def file_check(ctx: FileContext) -> list[Finding]:
        out: list[Finding] = []
        for line0, detail in detect(ctx):
            line0 = max(0, min(line0, len(ctx.lines) - 1))
            out.append(make_finding(holder["rule"], ctx, line0, detail))
        return out

    rule = Rule(
        rule_id=rule_id, vuln_class=vuln_class, cwe=cwe, severity=severity,
        confidence="firm", message=message, languages=languages, check=_noop,
        file_check=file_check,
    )
    holder["rule"] = rule
    return rule


def _sql_detect(class_id: str, extra_js: bool = False) -> Detect:
    def detect(ctx: FileContext) -> list[tuple[int, str]]:
        out: list[tuple[int, str]] = []
        if ctx.language == "sql":
            for f in sql_policy.analyze(ctx.path, ctx.lines, ctx.rls_enabled):
                if f.class_id == class_id:
                    out.append((f.line, f.detail))
        if extra_js and ctx.language == "js":
            for i, line in enumerate(ctx.lines):
                if "user_metadata" in line and re.search(r"role|admin", line, re.IGNORECASE):
                    out.append((i, "server check trusts user_metadata for a role"))
        return out
    return detect


def _v05(ctx: FileContext) -> list[tuple[int, str]]:
    if ctx.language != "js":
        return []
    env_hit = client_boundary.find_public_secret_env(ctx)
    if env_hit is not None:
        line, name = env_hit
        return [(line, f"public env var {name} carries a server secret")]
    role_hit = client_boundary.find_service_role_outside_admin(ctx, nr.is_client_file(ctx))
    if role_hit is not None:
        return [(role_hit[0], role_hit[1])]
    return []


def _v06(ctx: FileContext) -> list[tuple[int, str]]:
    if ctx.language != "js" or nr.looks_like_webhook(ctx):
        return []  # webhook routes are covered by V10 (signature), not by a user session check
    out: list[tuple[int, str]] = []
    file_text = "\n".join(ctx.lines)
    file_admin = nr.has_admin_client(file_text)
    for unit in nr.find_units(ctx):
        if unit.kind not in ("route", "action", "edge"):
            continue
        text = nr.unit_text(ctx, unit)
        if nr.has_auth_check(text):
            continue
        if nr.SIGNATURE_CHECK.search(text):
            continue  # webhook verified by a signature, not a user session
        queries = nr.find_queries(ctx, unit)
        writes = [q for q in queries if q.op in ("insert", "update", "upsert", "delete")]
        admin = file_admin or nr.has_admin_client(text)
        if not writes and not (admin and queries):
            continue
        if admin and nr.ADMIN_CLIENT.search(text):
            line = nr.line_containing(ctx, unit.start, unit.end,
                                      r"createClient\s*\(|SERVICE_ROLE_KEY|createAdminClient\s*\(")
            if line is None:
                line = queries[0].start if queries else unit.start
            detail = "edge function uses the service role key with no auth check"
        elif writes:
            q = writes[0]
            line = q.op_line if q.op_line is not None else q.start
            detail = f"{unit.kind} {unit.name} performs a {q.op} on {q.table} with no auth check"
        else:
            line = queries[0].start
            detail = f"{unit.kind} {unit.name} reads {queries[0].table} with the service role and no auth check"
        out.append((line, detail))
        break
    return out


_OWNER_PREFIXES = {
    "user", "owner", "company", "customer", "lead", "workspace", "account",
    "organization", "organisation", "tenant", "client",
}
_OWNER_EQ = re.compile(r"\.eq\(\s*['\"]([A-Za-z_]\w*)['\"]\s*,\s*([A-Za-z_][\w.]*)\s*\)")
_ROW_EQ = _OWNER_EQ
_OBJ_FIELD = re.compile(r"([A-Za-z_]\w*_id)\s*:\s*([A-Za-z_][\w.]*)")
_USER_SCOPE = re.compile(
    r"\.eq\(\s*['\"](?:user_id|owner_id|customer_id|account_id)['\"]\s*,\s*(?:user\.id|user\?\.id)"
)


def _owner_column(col: str) -> bool:
    return col.endswith("_id") and col[:-3] in _OWNER_PREFIXES


def _request_vars(text: str) -> tuple[dict[str, tuple[str, int, bool]], list[str]]:
    """Request-derived variables in a unit: name -> (source, line offset, inline_body), plus direct tokens."""
    found: dict[str, tuple[str, int, bool]] = {}
    for m in re.finditer(r"\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*await\s+params\b", text):
        for part in m.group(1).split(","):
            name = part.split(":")[-1].strip().split("=")[0].strip()
            if re.fullmatch(r"[A-Za-z_]\w*", name):
                found[name] = ("params", text[:m.start()].count("\n"), False)
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*\(?\s*await\s+params\s*\)?\.\w+", text):
        found[m.group(1)] = ("params", text[:m.start()].count("\n"), False)
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*searchParams\.get\s*\(", text):
        found[m.group(1)] = ("search", text[:m.start()].count("\n"), False)
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*body\.([A-Za-z_]\w*)", text):
        found[m.group(1)] = ("body", text[:m.start()].count("\n"), True)
    for m in re.finditer(r"\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:await\s+)?(?:request\.json\(\)|body)\b", text):
        for part in m.group(1).split(","):
            name = part.split(":")[-1].strip().split("=")[0].strip()
            if re.fullmatch(r"[A-Za-z_]\w*", name):
                found.setdefault(name, ("body", text[:m.start()].count("\n"), False))
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:String\()?\s*formData\.get\s*\(\s*['\"]([^'\"]+)['\"]", text):
        found[m.group(1)] = ("form", text[:m.start()].count("\n"), False)
    return found, ["params.", "body."]


def _v07(ctx: FileContext) -> list[tuple[int, str]]:
    if ctx.language != "js":
        return []
    out: list[tuple[int, str]] = []
    for unit in nr.find_units(ctx):
        if unit.kind not in ("route", "action"):
            continue
        text = nr.unit_text(ctx, unit)
        rvars, _tokens = _request_vars(text)
        if not rvars:
            continue

        def tainted(value: str) -> bool:
            if value in rvars:
                return True
            return bool(re.fullmatch(r"(?:params|body)\.[A-Za-z_]\w*", value))

        # a lookup in this unit that scopes the request value to user.id is an ownership check
        owned_tokens: set[str] = set()
        for name in rvars:
            pat = re.compile(
                r"\.eq\(\s*['\"][A-Za-z_]\w*['\"]\s*,\s*" + re.escape(name) + r"\s*\)"
                r"[\s\S]{0,240}?\.eq\(\s*['\"](?:user_id|owner_id|customer_id)['\"]\s*,\s*user\.id"
            )
            if pat.search(text):
                owned_tokens.add(name)
        if re.search(
            r"\.eq\(\s*['\"][A-Za-z_]\w*['\"]\s*,\s*params\.[A-Za-z_]\w*\s*\)"
            r"[\s\S]{0,240}?\.eq\(\s*['\"](?:user_id|owner_id|customer_id)['\"]\s*,\s*user\.id",
            text,
        ):
            owned_tokens.add("params.*")
        if re.search(
            r"\.eq\(\s*['\"][A-Za-z_]\w*['\"]\s*,\s*body\.[A-Za-z_]\w*\s*\)"
            r"[\s\S]{0,240}?\.eq\(\s*['\"](?:user_id|owner_id|customer_id)['\"]\s*,\s*user\.id",
            text,
        ):
            owned_tokens.add("body.*")

        flagged = False
        for q in nr.find_queries(ctx, unit):
            chunk = q.text
            if _USER_SCOPE.search(chunk):
                continue
            hit: tuple[str, str, bool] | None = None   # (value token, source, inline)
            if q.op in ("insert", "upsert", "update"):
                arg = nr.query_write_arg(q)
                for m in _OBJ_FIELD.finditer(arg):
                    col, value = m.group(1), m.group(2)
                    if _owner_column(col) and tainted(value):
                        src = rvars.get(value, ("", 0, False))
                        hit = (value, src[0], src[2])
                        break
            if hit is None:
                for m in _OWNER_EQ.finditer(chunk):
                    col, value = m.group(1), m.group(2)
                    if _owner_column(col) and tainted(value):
                        src = rvars.get(value, ("", 0, False))
                        hit = (value, src[0], src[2])
                        break
            if hit is None:
                # S2: UPDATE/DELETE by request-sourced row id on a table with
                # an open UPDATE/ALL policy (or no RLS in the project) and no
                # owner filter in the statement. A table whose RLS denies
                # updates (no UPDATE policy) or scopes them to auth.uid() is
                # not flagged.
                if q.op in ("update", "delete") and q.table.lower() in {t.lower() for t in ctx.open_update_tables}:
                    table = q.table.lower()
                    row_keys = {"id", table + "_id"}
                    if table.endswith("s"):
                        row_keys.add(table[:-1] + "_id")
                    for m in _ROW_EQ.finditer(chunk):
                        col, value = m.group(1), m.group(2)
                        if col.lower() not in row_keys or not tainted(value):
                            continue
                        if value in owned_tokens or (value.startswith("params.") and "params.*" in owned_tokens) \
                                or (value.startswith("body.") and "body.*" in owned_tokens):
                            continue
                        owner_col = ctx.table_owner_columns.get(table, "user_id")
                        out.append((q.start, f"{q.op} on {q.table} filters by id from the request ({value}) "
                                              f"with no owner filter ({owner_col} = user.id)"))
                        flagged = True
                        break
                if flagged:
                    break
                continue
            value, source, inline_body = hit
            if value in owned_tokens or (value.startswith("params.") and "params.*" in owned_tokens) \
                    or (value.startswith("body.") and "body.*" in owned_tokens):
                continue
            if inline_body and source == "body":
                line = unit.start + rvars[value][1]
            else:
                line = q.start
            out.append((line, f"owner id {value} comes from the request and is not checked against the caller"))
            flagged = True
            break
        if flagged:
            break
    return out


def _v08(ctx: FileContext) -> list[tuple[int, str]]:
    if ctx.language != "js" or nr.is_client_file(ctx):
        return []
    out = []
    for i, line in enumerate(ctx.lines):
        if ".auth.getSession(" in line and not line.strip().startswith("//"):
            out.append((i, "server auth decision made from supabase.auth.getSession() instead of getUser()"))
    return out


def _v09(ctx: FileContext) -> list[tuple[int, str]]:
    if ctx.language != "js":
        return []
    text = "\n".join(ctx.lines)
    mass_vars = set(re.findall(r"\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*await\s+request\.json\s*\(", text))
    mass_vars |= set(re.findall(r"\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*Object\.fromEntries\(\s*formData\.entries\(\)\s*\)", text))
    if not mass_vars:
        return []
    out: list[tuple[int, str]] = []
    for unit in nr.find_units(ctx):
        for q in nr.find_queries(ctx, unit):
            if q.op not in ("insert", "update", "upsert"):
                continue
            arg = nr.query_write_arg(q)
            bare = arg.strip()
            bad = bare in mass_vars
            if not bad:
                for m in re.finditer(r"\.\.\.\s*([A-Za-z_]\w*)\b", arg):
                    if m.group(1) in mass_vars:
                        bad = True
                        break
            if bad:
                out.append((q.start, f"request body spread or object passed straight to {q.op} on {q.table}"))
    return out


def _v10(ctx: FileContext) -> list[tuple[int, str]]:
    if ctx.language != "js":
        return []
    if not nr.looks_like_webhook(ctx):
        return []
    if nr.SIGNATURE_CHECK.search("\n".join(ctx.lines)):
        return []
    for unit in nr.find_units(ctx):
        if unit.kind == "route" and unit.name == "POST":
            return [(unit.start, "webhook route reads the event with no signature verification")]
    return []


_PROVIDERS = (
    ("openai", r"\bfrom\s+['\"]openai['\"]|\brequire\(\s*['\"]openai['\"]", r"\.(?:chat\.completions|completions|responses)\.create\s*\("),
    ("anthropic", r"@anthropic-ai/sdk|['\"]anthropic['\"]", r"\.messages\.create\s*\("),
    ("resend", r"\bfrom\s+['\"]resend['\"]|\brequire\(\s*['\"]resend['\"]", r"\.emails\.send\s*\("),
    ("twilio", r"\bfrom\s+['\"]twilio['\"]|\brequire\(\s*['\"]twilio['\"]", r"\.messages\.create\s*\("),
)
_RATE_LIMIT = re.compile(r"(?i)(rate[-_ ]?limit|ratelimit|\b429\b|quota|MAX_CALLS|max_requests|throttle)")


def _v11(ctx: FileContext) -> list[tuple[int, str]]:
    if ctx.language != "js":
        return []
    file_text = "\n".join(ctx.lines)
    if _RATE_LIMIT.search(file_text):
        return []
    active = [(name, call) for name, imp, call in _PROVIDERS if re.search(imp, file_text)]
    if not active:
        return []
    out: list[tuple[int, str]] = []
    for i, line in enumerate(ctx.lines):
        for name, call in active:
            if re.search(call, line):
                out.append((i, f"{name} API call in a route with no rate limit or quota check"))
    return out


_CORS_WILDCARD = re.compile(r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"`]\*['\"`]")
_CORS_CREDS = re.compile(r"Access-Control-Allow-Credentials['\"]?\s*[:,]\s*['\"]true['\"]")


def _v13(ctx: FileContext) -> list[tuple[int, str]]:
    if ctx.language != "js":
        return []
    file_text = "\n".join(ctx.lines)
    if not _CORS_CREDS.search(file_text):
        return []
    for i, line in enumerate(ctx.lines):
        if _CORS_WILDCARD.search(line):
            return [(i, "Access-Control-Allow-Origin * with Access-Control-Allow-Credentials true")]
    return []


def _v14(ctx: FileContext) -> list[tuple[int, str]]:
    if ctx.language != "json":
        return []
    out: list[tuple[int, str]] = []
    for line, pinned, adv in deps.check_package(ctx):
        alias = f" ({', '.join(adv['aliases'])})" if adv.get("aliases") else ""
        out.append((line, f"{pinned} is affected by {adv['advisory_id']}{alias}; fixed in {adv['fixed']}"))
    return out


VIBE_RULES: list[Rule] = [
    _make("SENT-VIBE-01/RLS-OFF", "vibe_rls_off", "CWE-284", "high",
          "Supabase table in the public schema has no row level security", ("sql",),
          _sql_detect("V01")),
    _make("SENT-VIBE-02/RLS-OPEN", "vibe_rls_open", "CWE-284", "high",
          "RLS policy allows open write access (true check, or write for anon)", ("sql",),
          _sql_detect("V02")),
    _make("SENT-VIBE-03/RLS-NO-CHECK", "vibe_rls_no_check", "CWE-284", "medium",
          "INSERT/UPDATE RLS policy has no WITH CHECK clause", ("sql",),
          _sql_detect("V03")),
    _make("SENT-VIBE-04/RLS-METADATA", "vibe_rls_metadata", "CWE-285", "high",
          "Authorization trusts user_metadata, which the user can edit", ("sql", "js"),
          _sql_detect("V04", extra_js=True)),
    _make("SENT-VIBE-05/SECRET-CLIENT", "vibe_secret_client", "CWE-798", "high",
          "Server secret exposed through a public env var or a client component", ("js",),
          _v05),
    _make("SENT-VIBE-06/AUTH-MISSING", "vibe_auth_missing", "CWE-306", "high",
          "Route handler, server action or edge function touches user data with no auth check", ("js",),
          _v06),
    _make("SENT-VIBE-07/IDOR", "vibe_idor", "CWE-639", "high",
          "Owner id comes from the request and the query has no server-side ownership check", ("js",),
          _v07),
    _make("SENT-VIBE-08/SESSION-TRUST", "vibe_session_trust", "CWE-285", "high",
          "Server auth decision uses supabase.auth.getSession() instead of getUser()", ("js",),
          _v08),
    _make("SENT-VIBE-09/MASS-ASSIGN", "vibe_mass_assign", "CWE-915", "high",
          "Request body spread or object passed straight into insert/update", ("js",),
          _v09),
    _make("SENT-VIBE-10/WEBHOOK-UNSIGNED", "vibe_webhook_unsigned", "CWE-345", "high",
          "Stripe or GitHub webhook route has no signature verification", ("js",),
          _v10),
    _make("SENT-VIBE-11/PAID-API-NO-LIMIT", "vibe_paid_api_no_limit", "CWE-770", "medium",
          "Paid API route (OpenAI, Anthropic, Resend, Twilio) has no rate limit or quota", ("js",),
          _v11),
    _make("SENT-VIBE-12/BUCKET-PUBLIC", "vibe_bucket_public", "CWE-284", "high",
          "Storage bucket is public or storage.objects is broadly readable", ("sql",),
          _sql_detect("V12")),
    _make("SENT-VIBE-13/CORS-OPEN", "vibe_cors_open", "CWE-942", "high",
          "CORS wildcard origin combined with credentials", ("js",),
          _v13),
    _make("SENT-VIBE-14/VULN-DEP", "vibe_vuln_dep", "CWE-1395", "high",
          "Pinned dependency version is affected by a known advisory", ("json",),
          _v14),
]
