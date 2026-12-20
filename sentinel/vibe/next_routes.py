"""Next.js App Router structure helpers for the SENTINEL v10 vibe rule pack.

The vibe checks reason about whole files and whole functions ("units"): a route
handler, a server action, a page component, middleware, or a Deno edge
function. This module finds those units with a small brace matcher. It is not
a TypeScript parser; it is enough to bound the auth, IDOR and session checks
that the pack needs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..taint import FileContext

HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD")

_STR = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`")
_FUNC = re.compile(
    r"^\s*(export\s+)?(default\s+)?(async\s+)?function\s+([A-Za-z_]\w*)\s*\("
)
_ARROW = re.compile(
    r"^\s*(export\s+)?(?:const|let)\s+([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(?:async\s+)?\([^)]*\)\s*(?::[^=]+)?=>"
)

AUTH_CHECK = re.compile(
    r"\bauth\.(?:getUser|getSession)\s*\(|\brequire(?:User|Auth|Session)\b"
    r"|\bgetServerSession\s*\(|\bcurrentUser\s*\("
)
ADMIN_CLIENT = re.compile(r"SERVICE_ROLE_KEY|\bcreateAdminClient\b|\bauth\.admin\b")
SIGNATURE_CHECK = re.compile(
    r"constructEvent|createHmac|x-hub-signature|timingSafeEqual|verifySignature"
)
WEBHOOK_MARKERS = re.compile(
    r"\b(?:event\.type|payload\.action|pull_request|stripe-signature|x-hub-signature)\b"
)


def looks_like_webhook(ctx: FileContext) -> bool:
    return "webhook" in ctx.path.lower() or WEBHOOK_MARKERS.search("\n".join(ctx.lines)) is not None


@dataclass
class Unit:
    name: str
    kind: str          # route | action | page | middleware | edge | component | function
    start: int         # 0-based first line
    end: int           # 0-based last line (inclusive)
    exported: bool = False


def code_line(line: str) -> str:
    """Blank out string literals and trailing // comments for brace counting."""
    blanked = _STR.sub(lambda m: " " * len(m.group(0)), line)
    return blanked.split("//")[0].rstrip()


def first_directive(ctx: FileContext) -> str | None:
    for line in ctx.lines:
        s = line.strip()
        if not s or s.startswith(("//", "/*", "*")):
            continue
        m = re.match(r"""^['"](use client|use server)['"]\s*;?\s*$""", s)
        return m.group(1) if m else None
    return None


def is_client_file(ctx: FileContext) -> bool:
    return first_directive(ctx) == "use client"


def has_use_server(ctx: FileContext) -> bool:
    if first_directive(ctx) == "use server":
        return True
    return any(re.match(r"""^\s*['"]use server['"]\s*;?\s*$""", line) for line in ctx.lines)


def _find_body(code: list[str], li: int, col: int) -> tuple[int, int] | None:
    depth = 0
    seen = False
    for j in range(li, len(code)):
        line = code[j]
        c0 = col if j == li else 0
        for k in range(c0, len(line)):
            ch = line[k]
            if ch == "(":
                depth += 1
                seen = True
            elif ch == ")":
                depth -= 1
            elif ch == "{" and seen and depth == 0:
                return j, k
    return None


def _match_brace(code: list[str], j: int, k: int) -> int:
    depth = 0
    for jj in range(j, len(code)):
        line = code[jj]
        k0 = k if jj == j else 0
        for ch in line[k0:]:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return jj
    return len(code) - 1


def _classify(ctx: FileContext, name: str, exported: bool) -> str:
    path = ctx.path.replace("\\", "/")
    base = path.rsplit("/", 1)[-1].lower()
    if name == "middleware":
        return "middleware"
    if name in HTTP_METHODS:
        return "route"
    if base.startswith("route."):
        return "route"
    if has_use_server(ctx):
        return "action"
    if base.startswith(("page.", "layout.", "error.", "loading.", "not-found.")):
        return "page"
    return "component" if exported else "function"


def find_units(ctx: FileContext) -> list[Unit]:
    """Top-level function units in a TS/TSX file, plus Deno.serve edge units."""
    if ctx.language != "js":
        return []
    code = [code_line(line) for line in ctx.lines]
    units: list[Unit] = []
    i = 0
    while i < len(code):
        line = code[i]
        m = _FUNC.match(line)
        if m:
            body = _find_body(code, i, m.end() - 1)
            if body is not None:
                end = _match_brace(code, body[0], body[1])
                name = m.group(4)
                exported = bool(m.group(1) or m.group(2))
                units.append(Unit(name, _classify(ctx, name, exported), i, end, exported))
                i = max(i + 1, end + 1)
                continue
        a = _ARROW.match(line)
        if a:
            brace = line.find("{", a.end() - 2 if a.end() >= 2 else 0)
            if brace != -1:
                end = _match_brace(code, i, brace)
                name = a.group(2)
                units.append(Unit(name, _classify(ctx, name, bool(a.group(1))), i, end, bool(a.group(1))))
                i = max(i + 1, end + 1)
                continue
        if re.search(r"\bDeno\.serve\s*\(", line) and not is_client_file(ctx):
            units.append(Unit("Deno.serve", "edge", i, len(ctx.lines) - 1, True))
            break
        i += 1
    return units


def unit_text(ctx: FileContext, unit: Unit) -> str:
    return "\n".join(ctx.lines[unit.start:unit.end + 1])


def has_auth_check(text: str) -> bool:
    return AUTH_CHECK.search(text) is not None


def has_admin_client(text: str) -> bool:
    return ADMIN_CLIENT.search(text) is not None


# ---------------------------------------------------------------------------
# supabase query chains
# ---------------------------------------------------------------------------

_FROM = re.compile(r"\.from\(\s*['\"]([A-Za-z_]\w*)['\"]\s*\)")
_WRITE = re.compile(r"\.(insert|update|upsert|delete)\s*\(")


@dataclass
class Query:
    table: str
    start: int          # 0-based line of .from(...)
    op: str | None      # insert | update | upsert | delete | None
    op_line: int | None
    op_offset: int | None   # offset of the "(" after the op in text
    text: str


def call_arg(text: str, open_idx: int) -> str:
    """Text between the parenthesis at open_idx and its matching close."""
    depth = 0
    for k in range(open_idx, len(text)):
        c = text[k]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:k]
    return text[open_idx + 1:]


def find_queries(ctx: FileContext, unit: Unit) -> list[Query]:
    text = unit_text(ctx, unit)
    matches = list(_FROM.finditer(text))
    out: list[Query] = []
    for idx, m in enumerate(matches):
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        chunk = text[m.start():end]
        line = unit.start + text[:m.start()].count("\n")
        wm = _WRITE.search(chunk)
        op = None
        op_line = None
        op_offset = None
        if wm:
            op = wm.group(1)
            abs_pos = m.start() + wm.start()
            op_line = unit.start + text[:abs_pos].count("\n")
            op_offset = wm.end() - 1
        out.append(Query(m.group(1), line, op, op_line, op_offset, chunk))
    return out


def query_write_arg(query: Query) -> str:
    if query.op is None or query.op_offset is None:
        return ""
    return call_arg(query.text, query.op_offset).strip()


def line_of_offset(ctx: FileContext, unit: Unit, text: str, offset: int) -> int:
    return unit.start + text[:offset].count("\n")


def line_containing(ctx: FileContext, start: int, end: int, pattern: str | re.Pattern) -> int | None:
    rx = re.compile(pattern) if isinstance(pattern, str) else pattern
    for i in range(max(0, start), min(len(ctx.lines), end + 1)):
        if rx.search(ctx.lines[i]):
            return i
    return None
