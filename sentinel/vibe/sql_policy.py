"""Supabase / PostgreSQL policy checks for the SENTINEL v10 vibe rule pack.

Works on SQL migration text: statements separated by `;` (dollar-quoted
function bodies and string literals respected) and the `create policy`
clauses (FOR, TO, USING, WITH CHECK).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

CREATE_TABLE = re.compile(
    r"\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?\"?([A-Za-z_]\w*)\"?",
    re.IGNORECASE,
)
ENABLE_RLS = re.compile(
    r"\balter\s+table\s+(?:only\s+)?(?:public\.)?\"?([A-Za-z_]\w*)\"?\s+enable\s+row\s+level\s+security",
    re.IGNORECASE,
)
CREATE_POLICY = re.compile(
    r"\bcreate\s+policy\s+\"?([^\"]+?)\"?\s+on\s+(?:([A-Za-z_]\w*)\.)?\"?([A-Za-z_]\w*)\"?",
    re.IGNORECASE,
)
FOR_CLAUSE = re.compile(r"\bfor\s+(select|insert|update|delete|all)\b", re.IGNORECASE)
TO_CLAUSE = re.compile(r"\bto\s+([A-Za-z_][\w,\s\"]*)", re.IGNORECASE)
WITH_CHECK = re.compile(r"\bwith\s+check\s*\(", re.IGNORECASE)
USING = re.compile(r"\busing\s*\(", re.IGNORECASE)


@dataclass
class Statement:
    start: int                       # 0-based first line
    lines: list[tuple[int, str]]     # (line index, text)
    text: str = ""

    def __post_init__(self) -> None:
        if not self.text:
            self.text = "\n".join(t for _, t in self.lines)

    def line_of(self, offset: int) -> int:
        pos = 0
        for idx, text in self.lines:
            seg = len(text) + 1
            if offset < pos + seg:
                return idx
            pos += seg
        return self.lines[-1][0] if self.lines else self.start


def split_statements(lines: list[str]) -> list[Statement]:
    """Split SQL text into ;-terminated statements, tracking dollar quotes."""
    out: list[Statement] = []
    cur: list[tuple[int, str]] = []
    in_dollar = False
    for i, raw in enumerate(lines):
        # strip -- comments outside of dollar bodies (naive: only when not in $$)
        text = raw
        if not in_dollar:
            q = False
            cleaned = []
            k = 0
            while k < len(text):
                ch = text[k]
                if ch == "'":
                    q = not q
                if not q and ch == "-" and k + 1 < len(text) and text[k + 1] == "-":
                    break
                cleaned.append(ch)
                k += 1
            text = "".join(cleaned)
        # walk chars to handle $$ and ';'
        buf = []
        k = 0
        q = False
        while k < len(text):
            ch = text[k]
            if text.startswith("$$", k):
                in_dollar = not in_dollar
                buf.append("$$")
                k += 2
                continue
            if ch == "'" and not in_dollar:
                q = not q
            if ch == ";" and not in_dollar and not q:
                buf.append(";")
                if cur or "".join(buf).strip() not in (";", ""):
                    cur.append((i, "".join(buf)))
                    st = Statement(cur[0][0], cur)
                    out.append(st)
                cur = []
                buf = []
                k += 1
                continue
            buf.append(ch)
            k += 1
        rest = "".join(buf)
        if rest.strip() or cur:
            cur.append((i, rest))
    if cur and "".join(t for _, t in cur).strip():
        out.append(Statement(cur[0][0], cur))
    return out


def _skip_ws(text: str, pos: int) -> int:
    while pos < len(text) and text[pos].isspace():
        pos += 1
    return pos


def _balanced(text: str, open_idx: int) -> tuple[str, int]:
    depth = 0
    for k in range(open_idx, len(text)):
        c = text[k]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:k], k + 1
    return text[open_idx + 1:], len(text)


def _norm_expr(expr: str | None) -> str:
    if expr is None:
        return ""
    e = re.sub(r"\s+", " ", expr).strip().lower()
    while e.startswith("(") and e.endswith(")"):
        e = e[1:-1].strip()
    return e


@dataclass
class Policy:
    name: str
    schema: str | None
    table: str
    cmd: str
    roles: list[str]
    using_expr: str | None
    check_expr: str | None
    stmt: Statement
    line: int = 0


def parse_policy(stmt: Statement) -> Policy | None:
    text = stmt.text
    m = CREATE_POLICY.search(text)
    if not m:
        return None
    name, schema, table = m.group(1), m.group(2), m.group(3)
    fm = FOR_CLAUSE.search(text, m.end())
    cmd = fm.group(1).lower() if fm else "all"
    tm = TO_CLAUSE.search(text, m.end())
    roles: list[str] = []
    if tm:
        # stop at the next keyword
        raw_roles = re.split(r"\b(?:using|with|for)\b", tm.group(1))[0]
        roles = [r.strip().strip('"').lower() for r in raw_roles.split(",") if r.strip()]
    using_expr = None
    um = USING.search(text, m.end())
    if um:
        using_expr, _ = _balanced(text, um.end() - 1)
    check_expr = None
    cm = WITH_CHECK.search(text, m.end())
    if cm:
        check_expr, _ = _balanced(text, cm.end() - 1)
    return Policy(name, schema, table, cmd, roles, using_expr, check_expr, stmt, stmt.start)


def enabled_rls_tables(text: str) -> set[str]:
    """Tables that this SQL text enables RLS on (for cross-file V01 checks)."""
    return {m.group(1).lower() for m in ENABLE_RLS.finditer(text)}


def created_tables(text: str) -> set[str]:
    """Tables created in this SQL text (for project-level V07 context)."""
    return {m.group(1).lower() for m in CREATE_TABLE.finditer(text)}


def open_update_tables(text: str) -> set[str]:
    """Tables with an open UPDATE or ALL RLS policy in this SQL text."""
    out: set[str] = set()
    for stmt in split_statements(text.splitlines()):
        pol = parse_policy(stmt)
        if pol is None or pol.cmd not in ("update", "all"):
            continue
        using_true = _norm_expr(pol.using_expr) == "true"
        check_true = _norm_expr(pol.check_expr) == "true"
        if using_true or check_true or "anon" in pol.roles:
            out.add(pol.table.lower())
    return out


_OWNER_COLUMN_ORDER = (
    "user_id", "owner_id", "customer_id", "account_id", "created_by", "uploaded_by", "staff_id",
)


def table_owner_columns(text: str) -> dict[str, str]:
    """Infer the owner column of each created table from its column list."""
    out: dict[str, str] = {}
    for m in re.finditer(
        r"\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?\"?([A-Za-z_]\w*)\"?\s*\((.*?)\)\s*;",
        text, re.IGNORECASE | re.DOTALL,
    ):
        body = m.group(2)
        cols = {
            c.lower() for c in re.findall(
                r"(?im)^\s*\"?([A-Za-z_]\w*)\"?\s+"
                r"(?:uuid|text|int|integer|bigint|boolean|timestamptz|timestamp|date|serial|bigserial|"
                r"jsonb|json|numeric|real|double|varchar|char|smallint)\b",
                body,
            )
        }
        for col in _OWNER_COLUMN_ORDER:
            if col in cols:
                out[m.group(1).lower()] = col
                break
    return out


def project_scope(rel_path: str) -> str:
    """Project root shared by app code and supabase/migrations in one app.

    Files without an app/supabase/src directory stand alone, so separate
    fixture folders never share SQL policy context.
    """
    parts = rel_path.replace("\\", "/").split("/")
    for marker in ("supabase", "app", "src"):
        if marker in parts:
            return "/".join(parts[:parts.index(marker)])
    return rel_path


def rls_scope(rel_path: str) -> str:
    """Migration files in one project share RLS state; other files stand alone.

    A table created in 0001_init.sql may get ENABLE ROW LEVEL SECURITY in
    0002_rls.sql. Fixtures in one directory are unrelated samples, so a file
    outside a migrations folder only sees its own ENABLE statements.
    """
    parts = rel_path.replace("\\", "/").split("/")
    if "migrations" in parts:
        return "/".join(parts[:parts.index("migrations") + 1])
    return rel_path


@dataclass
class SqlFinding:
    class_id: str
    line: int          # 0-based
    detail: str


@dataclass
class PolicyReport:
    findings: list[SqlFinding] = field(default_factory=list)


def analyze(text: str, lines: list[str], rls_enabled_elsewhere: set[str] | None = None) -> list[SqlFinding]:
    """Return SQL-layer findings for one file: V01, V02, V03, V04, V12."""
    stmts = split_statements(lines)
    findings: list[SqlFinding] = []
    enabled = {t.lower() for t in (rls_enabled_elsewhere or set())}
    created: list[tuple[str, int]] = []
    bucket_public_file = False

    for stmt in stmts:
        if not stmt.lines:
            continue
        body = stmt.text
        low = body.lower()
        cm = CREATE_TABLE.search(body)
        if cm and "create table" in low:
            created.append((cm.group(1).lower(), stmt.line_of(cm.start())))
        em = ENABLE_RLS.search(body)
        if em:
            enabled.add(em.group(1).lower())

    for stmt in stmts:
        if not stmt.lines:
            continue
        body = stmt.text
        low = body.lower()

        # V04: user_metadata trusted for roles
        if "user_metadata" in low:
            um = re.search(r"user_metadata\w*", body, re.IGNORECASE)
            if re.search(r"role|admin", low):
                findings.append(SqlFinding("V04", stmt.line_of(um.start()),
                                          "policy or check trusts user_metadata"))

        # V12: public storage bucket or broad storage.objects SELECT
        if re.search(r"\binsert\s+into\s+storage\.buckets\b", low):
            cols_m = re.search(r"storage\.buckets\s*\(([^)]*)\)", body, re.IGNORECASE)
            vals_m = re.search(r"\bvalues\s*\(([^)]*)\)", body, re.IGNORECASE)
            cols = [c.strip().strip('"').lower() for c in cols_m.group(1).split(",")] if cols_m else []
            vals = [v.strip().strip("'\"").lower() for v in vals_m.group(1).split(",")] if vals_m else []
            if vals_m and "public" in cols:
                idx = cols.index("public")
                if idx < len(vals) and vals[idx] == "true":
                    bucket_public_file = True
                    findings.append(SqlFinding("V12", stmt.line_of(vals_m.start()),
                                              "storage bucket created with public = true"))
        if re.search(r"\bupdate\s+storage\.buckets\b", low):
            if re.search(r"\bset\b[^;]*\bpublic\s*=\s*true\b", low):
                m = re.search(r"\bpublic\s*=\s*true\b", low)
                bucket_public_file = True
                findings.append(SqlFinding("V12", stmt.line_of(m.start()),
                                          "storage bucket set to public = true"))

        pol = parse_policy(stmt)
        if pol is None:
            continue
        on_storage = pol.schema == "storage" or pol.table == "objects" and "storage.objects" in low
        if on_storage:
            # broad SELECT on storage.objects: anon or unrestricted roles with no owner check
            if pol.cmd in ("select", "all") and not bucket_public_file:
                roles_public = any(r in ("anon", "public") for r in pol.roles) or not pol.roles
                expr = (pol.using_expr or "").lower()
                owner_scoped = "auth.uid()" in expr or "owner" in expr
                restricted_role = pol.roles == ["authenticated"]
                if roles_public and not owner_scoped and not restricted_role:
                    findings.append(SqlFinding("V12", pol.line,
                                              "broad SELECT policy on storage.objects"))
            continue

        using_true = _norm_expr(pol.using_expr) == "true"
        check_true = _norm_expr(pol.check_expr) == "true"
        write_cmd = pol.cmd in ("insert", "update", "delete", "all")
        anon_write = "anon" in pol.roles and write_cmd

        # V02: open write policy (USING/WITH CHECK true, or write access for anon)
        is_open = False
        if anon_write:
            is_open = True
        if pol.cmd in ("insert", "all") and check_true:
            is_open = True
        if pol.cmd in ("update", "all") and (using_true or check_true):
            is_open = True
        if is_open:
            findings.append(SqlFinding("V02", pol.line,
                                      f"policy \"{pol.name}\" grants open write access"))

        # V03: INSERT/UPDATE/ALL policy with no WITH CHECK clause. An open
        # policy can be both V02 (open write) and V03 (no WITH CHECK), e.g.
        # FOR UPDATE USING (true) with no WITH CHECK.
        if pol.cmd in ("insert", "update", "all") and pol.check_expr is None:
            findings.append(SqlFinding("V03", pol.line,
                                      f"policy \"{pol.name}\" has no WITH CHECK clause"))

    # V01: public tables created here with no ENABLE ROW LEVEL SECURITY
    reported_v01 = False
    for table, line in created:
        if table in enabled:
            continue
        if not reported_v01:
            findings.append(SqlFinding("V01", line, f"table public.{table} has no row level security"))
            reported_v01 = True

    # one V02 per file keeps the report on the first open policy (same fix)
    dedup: list[SqlFinding] = []
    seen_v02 = False
    seen_v12 = False
    for f in sorted(findings, key=lambda x: (x.line, x.class_id)):
        if f.class_id == "V02":
            if seen_v02:
                continue
            seen_v02 = True
        if f.class_id == "V12":
            if seen_v12:
                continue
            seen_v12 = True
        dedup.append(f)
    return dedup
