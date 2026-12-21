"""S4 deterministic fixers for the missing V classes and the seven core classes.

These fixers do not change detection logic. They turn one flagged pattern into
a safe pattern for the stack where the class can occur. Each fixer receives the
file text and the finding and returns (new_text, patch_description).
"""

from __future__ import annotations

import re


class FixerError(RuntimeError):
    pass


def _suffix(finding: dict) -> str:
    return str(finding.get("file", "")).lower().rsplit(".", 1)[-1] if "." in str(finding.get("file", "")) else ""


def _line_index(text: str, finding: dict) -> int | None:
    try:
        n = int(finding.get("line", 0))
    except (TypeError, ValueError):
        return None
    lines = text.splitlines()
    if 1 <= n <= len(lines):
        return n - 1
    return None


# ── V03, V04, V10, V11, V13 ────────────────────────────────────────────


def fix_v03(text: str, finding: dict) -> tuple[str, str]:
    changed = 0

    def rewrite(m: re.Match) -> str:
        nonlocal changed
        stmt = m.group(0)
        low = stmt.lower()
        if not re.search(r"\bfor\s+(?:insert|update|all)\b", low):
            return stmt
        if re.search(r"\bwith\s+check\b", low):
            return stmt
        um = re.search(r"\busing\s*\((.+?)\)", stmt, re.S | re.I)
        expr = um.group(1).strip() if um else ""
        if not expr or expr.lower() == "true":
            expr = "auth.uid() = user_id"
        changed += 1
        return stmt[:-1].rstrip() + f"\n  with check ({expr});"

    new = re.sub(r"create\s+policy\b[^;]*;", rewrite, text, flags=re.I | re.S)
    if not changed:
        raise FixerError("no INSERT/UPDATE/ALL policy without WITH CHECK found")
    return new, f"add WITH CHECK to {changed} policy/policies"


def fix_v04(text: str, finding: dict) -> tuple[str, str]:
    new = re.sub(r"user_metadata", "app_metadata", text)
    if new == text:
        raise FixerError("user_metadata not found")
    return new, "replace user_metadata with app_metadata for authorization"


def fix_v10(text: str, finding: dict) -> tuple[str, str]:
    if re.search(r"constructEvent|createHmac|x-hub-signature|timingSafeEqual|verifySignature", text):
        raise FixerError("webhook signature verification already present")
    m = re.search(r"^(\s*)const\s+payload\s*=\s*await\s+request\.json\s*\(\s*\)", text, re.M)
    if m:
        indent = m.group(1)
        if re.search(r"\bstripe\b", text, re.I):
            rep = (
                f"{indent}const rawBody = await request.text()\n"
                f"{indent}const signature = request.headers.get('stripe-signature') ?? ''\n"
                f"{indent}const payload = stripe.webhooks.constructEvent(rawBody, signature, process.env.STRIPE_WEBHOOK_SECRET!)"
            )
        else:
            rep = (
                f"{indent}const rawBody = await request.text()\n"
                f"{indent}const signature = request.headers.get('x-hub-signature-256') ?? ''\n"
                f"{indent}const payload = verifySignature(rawBody, signature, process.env.WEBHOOK_SECRET!)"
            )
        return text[:m.start()] + rep + text[m.end():], "verify the webhook signature before reading the payload"
    raise FixerError("webhook payload pattern not found")


_RATE_LIMIT_HELPER = """const rateLimit = new Map<string, number[]>()

function checkRateLimit(key: string): boolean {
  const now = Date.now()
  const hits = (rateLimit.get(key) ?? []).filter((t) => now - t < 60_000)
  if (hits.length >= 30) {
    rateLimit.set(key, hits)
    return false
  }
  hits.push(now)
  rateLimit.set(key, hits)
  return true
}
"""


def fix_v11(text: str, finding: dict) -> tuple[str, str]:
    if re.search(r"(?i)(rate[-_ ]?limit|ratelimit|\b429\b|quota|MAX_CALLS|max_requests|throttle)", text):
        raise FixerError("rate limit already present")
    call = re.search(
        r"^(.*?)(\.(?:chat\.completions|completions|responses|messages\.create|emails\.send|messages\.create)\s*\()",
        text, re.M,
    )
    if not call:
        raise FixerError("paid API call not found")
    line_start = text.rfind("\n", 0, call.start()) + 1
    indent = re.match(r"\s*", text[line_start:]).group(0)
    key = "user.id" if re.search(r"\buser\b", text) else "'anonymous'"
    guard = (
        f"{indent}if (!checkRateLimit({key})) {{\n"
        f"{indent}  return NextResponse.json({{ error: 'Too Many Requests' }}, {{ status: 429 }})\n"
        f"{indent}}}\n"
    )
    new = text[:line_start] + guard + text[line_start:]
    imports = list(re.finditer(r"^import\s+.*$", new, re.M))
    insert_at = imports[-1].end() + 1 if imports else 0
    new = new[:insert_at] + "\n" + _RATE_LIMIT_HELPER + new[insert_at:]
    return new, "add a per-user rate limit before the paid API call"


def fix_v13(text: str, finding: dict) -> tuple[str, str]:
    pat = re.compile(r"(Access-Control-Allow-Origin['\"]?\s*[:,]\s*)['\"`]\*['\"`]")
    if not pat.search(text):
        raise FixerError("wildcard CORS origin not found")
    new = pat.sub(r"\1process.env.APP_ORIGIN ?? 'https://app.example.com'", text)
    return new, "replace the wildcard CORS origin with an explicit allowed origin"


# ── Core SQL injection ────────────────────────────────────────────────


def _py_parameterize_query(query: str) -> tuple[str, list[str]]:
    args: list[str] = []
    q = re.sub(r"'%\{(\w+)\}%'", lambda m: args.append(m.group(1)) or "'%' || ? || '%'", query)
    q = re.sub(r"\{(\w+)\}", lambda m: args.append(m.group(1)) or "?", q)
    if not args:
        raise FixerError("no interpolated variable in SQL query")
    return q, args


def _fix_sqli_py(text: str, finding: dict) -> tuple[str, str]:
    pat = re.compile(r"(\b[\w.]+\s*\.execute\s*\(\s*)f([\"'])(.*?)\2(\s*\))")

    def repl(m: re.Match) -> str:
        q, args = _py_parameterize_query(m.group(3))
        quote = m.group(2)
        arg_tuple = args[0] if len(args) == 1 else "(" + ", ".join(args) + ",)"
        if len(args) == 1:
            arg_tuple = f"({arg_tuple},)"
        else:
            arg_tuple = "(" + ", ".join(args) + ",)"
        return f"{m.group(1)}{quote}{q}{quote}, {arg_tuple}{m.group(4)}"

    new, n = pat.subn(repl, text)
    if n:
        return new, f"parameterize {n} SQL query/queries"
    simple = re.compile(r"(\b[\w.]+\s*\.execute\s*\(\s*)([\"'])([^\"']*)\2\s*\+\s*(\w+)(\s*\))(?!\s*,)")
    new, n = simple.subn(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}?{m.group(2)}, ({m.group(4)},){m.group(5)}", text)
    if n:
        return new, f"parameterize {n} SQL query/queries"
    raise FixerError("Python SQL query pattern not found")


def _fix_sqli_php(text: str, finding: dict) -> tuple[str, str]:
    pat = re.compile(r"((?:DB::select|DB::statement|->whereRaw|mysqli_query|pg_query)\s*\(\s*)([\"'])(.*?)\2(\s*\))")
    idx = _line_index(text, finding)
    lines = text.splitlines()
    order = ([idx] if idx is not None else []) + [i for i in range(len(lines)) if i != idx]

    def repl(m: re.Match) -> str:
        body = m.group(3)
        args: list[str] = []
        body = re.sub(r"'%(\$[A-Za-z_]\w*)%'", lambda x: args.append(x.group(1)) or "CONCAT('%', ?, '%')", body)
        body = re.sub(r"'(\$[A-Za-z_]\w*)'", lambda x: args.append(x.group(1)) or "?", body)
        body = re.sub(r"(\$[A-Za-z_]\w*)", lambda x: args.append(x.group(1)) or "?", body)
        if not args:
            raise FixerError("no interpolated variable in SQL query")
        return f"{m.group(1)}{m.group(2)}{body}{m.group(2)}, [{', '.join(args)}]{m.group(4)}"

    for i in order:
        if "$" not in lines[i] and "request" in lines[i].lower():
            continue
        new_line, n = pat.subn(repl, lines[i])
        if n:
            lines[i] = new_line
            return "\n".join(lines) + ("\n" if text.endswith("\n") else ""), f"parameterize {n} SQL query/queries"
    raise FixerError("PHP SQL query pattern not found")


def _fix_sqli_java(text: str, finding: dict) -> tuple[str, str]:
    decl = re.compile(
        r'String\s+(\w+)\s*=\s*"((?:\\.|[^"])*)"\s*\+\s*(\w+)\s*\+\s*"((?:\\.|[^"])*)"\s*;'
    )
    changes = 0

    def rewrite(m: re.Match) -> str:
        nonlocal changes
        var, prefix, taint, suffix = m.group(1), m.group(2), m.group(3), m.group(4)
        combined = prefix + "{" + taint + "}" + suffix
        q = re.sub(r"'\{[^}]+\}'", "?", combined)
        q = re.sub(r"\{[^}]+\}", "?", q)
        changes += 1
        return f'String {var} = "{q}";'

    new = decl.sub(rewrite, text)
    if not changes:
        raise FixerError("Java SQL query declaration not found")
    # Add the bound parameter to the JDBC call that uses the query variable.
    for m in re.finditer(r'String\s+(\w+)\s*=\s*"([^"]*)"', new):
        var = m.group(1)
        taint_m = re.search(r'String\s+' + re.escape(var) + r'\s*=\s*"[^"]*"\s*\+\s*(\w+)', text)
        if not taint_m:
            continue
        taint = taint_m.group(1)
        call = re.compile(r"(\b(?:jdbcTemplate\s*\.\s*)?(?:queryForList|queryForObject|query|update|executeQuery|execute)\s*\(\s*)" + re.escape(var) + r"(\s*\))(?!\s*,)")
        new, n = call.subn(lambda x: f"{x.group(1)}{var}, {taint}{x.group(2)}", new)
        if n:
            return new, f"parameterize {n} SQL query/queries"
    return new, "parameterize the SQL query"


def _fix_sqli_go(text: str, finding: dict) -> tuple[str, str]:
    pat = re.compile(
        r'^(\s*)(\w+)\s*:=\s*fmt\.Sprintf\(\s*"((?:\\.|[^"])*)"\s*,\s*(\w+)\s*\)\s*$',
        re.M,
    )

    def repl(m: re.Match) -> str:
        indent, var, query, taint = m.groups()
        q = re.sub(r"%[sdvq]", "$1", query)
        return f'{indent}{var} := "{q}"'

    new, n = pat.subn(repl, text)
    if not n:
        raise FixerError("Go fmt.Sprintf SQL query not found")
    # Find the tainted variable from the original declaration.
    taint_m = pat.search(text)
    taint = taint_m.group(4) if taint_m else ""
    var = taint_m.group(2) if taint_m else ""
    call = re.compile(r"(\b(?:db|tx|conn)\s*\.\s*(?:Query|QueryRow|Exec)\s*\(\s*)" + re.escape(var) + r"(\s*\))(?!\s*,)")
    new, n2 = call.subn(lambda m: f"{m.group(1)}{var}, {taint}{m.group(2)}", new)
    if not n2:
        raise FixerError("Go query call not found")
    if "fmt." not in new:
        new = re.sub(r'^\s*"fmt"\s*\n', "", new, flags=re.M)
    return new, "parameterize the SQL query with a bound argument"


def _fix_sqli_js(text: str, finding: dict) -> tuple[str, str]:
    pat = re.compile(r"(\.(?:query|raw)\s*\(\s*)`([^`]*)`(\s*\))")

    def repl(m: re.Match) -> str:
        args = re.findall(r"\$\{([^}]+)\}", m.group(2))
        q = re.sub(r"\$\{[^}]+\}", "?", m.group(2))
        if not args:
            raise FixerError("no interpolated variable in SQL query")
        return f"{m.group(1)}'{q}', [{', '.join(args)}]{m.group(3)}"

    new, n = pat.subn(repl, text)
    if n:
        return new, "parameterize the SQL query"
    raise FixerError("JS SQL query pattern not found")


def fix_sql_injection(text: str, finding: dict) -> tuple[str, str]:
    suffix = _suffix(finding)
    if suffix == "py":
        return _fix_sqli_py(text, finding)
    if suffix == "php":
        return _fix_sqli_php(text, finding)
    if suffix == "java":
        return _fix_sqli_java(text, finding)
    if suffix == "go":
        return _fix_sqli_go(text, finding)
    return _fix_sqli_js(text, finding)


# ── Core command injection ────────────────────────────────────────────


def _php_call_span(line: str, open_idx: int) -> int | None:
    """Return the index just after the closing paren for a PHP call."""
    depth = 0
    quote = ""
    escaped = False
    for j in range(open_idx, len(line)):
        ch = line[j]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return j + 1
    return None


def _php_escape_vars(expr: str) -> str:
    """Wrap only bare PHP variables outside string literals and member access."""
    token = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|(\$[A-Za-z_]\w*)(?!\s*(?:->|\[|\())")
    return token.sub(lambda m: f"escapeshellarg({m.group(1)})" if m.group(1) else m.group(0), expr)


def _fix_cmdi_php(text: str, finding: dict) -> tuple[str, str]:
    idx = _line_index(text, finding)
    lines = text.splitlines()
    order = ([idx] if idx is not None else []) + [i for i in range(len(lines)) if i != idx]
    call = re.compile(r"\b(?:shell_exec|system|exec|passthru|popen)\s*\(")
    for i in order:
        line = lines[i]
        m = call.search(line)
        if not m or "escapeshellarg" in line:
            continue
        end = _php_call_span(line, m.end() - 1)
        if end is None:
            continue
        args = _php_escape_vars(line[m.end():end - 1])
        new_line = line[:m.end()] + args + line[end - 1:]
        if new_line != line:
            lines[i] = new_line
            return "\n".join(lines) + ("\n" if text.endswith("\n") else ""), "escape shell arguments with escapeshellarg"
    raise FixerError("PHP shell command pattern not found")


def _fix_cmdi_go(text: str, finding: dict) -> tuple[str, str]:
    pat = re.compile(r'exec\.Command\(\s*"sh"\s*,\s*"-c"\s*,\s*"([^"]*)"\s*\+\s*(\w+)\s*\)')
    m = pat.search(text)
    if not m:
        raise FixerError("Go sh -c command pattern not found")
    parts = m.group(1).strip().split()
    args = ", ".join(f'"{p}"' for p in parts) + f", {m.group(2)}"
    new = text[:m.start()] + f"exec.Command({args})" + text[m.end():]
    return new, "drop sh -c and pass each command argument directly"


def _fix_cmdi_py(text: str, finding: dict) -> tuple[str, str]:
    idx = _line_index(text, finding)
    lines = text.splitlines()
    order = ([idx] if idx is not None else []) + [i for i in range(len(lines)) if i != idx]
    changed = False
    for i in order:
        line = lines[i]
        if "shlex.quote" in line or "escapeshellarg" in line:
            continue
        if not re.search(r"\b(?:os\.system|os\.popen|subprocess\.\w+)\s*\(", line):
            continue
        new_line = re.sub(r"\{([A-Za-z_]\w*)\}", r"{shlex.quote(\1)}", line)
        if new_line == line:
            new_line = re.sub(r"(\+\s*)([A-Za-z_]\w*)", r"\1shlex.quote(\2)", line)
        if new_line != line:
            lines[i] = new_line
            changed = True
    if not changed:
        raise FixerError("Python shell command pattern not found")
    new = "\n".join(lines) + ("\n" if text.endswith("\n") else "")
    if "import shlex" not in new:
        new = re.sub(r"^(import .*)$", r"\1\nimport shlex", new, count=1, flags=re.M)
    return new, "quote the shell argument with shlex.quote"


def fix_command_injection(text: str, finding: dict) -> tuple[str, str]:
    suffix = _suffix(finding)
    if suffix == "php":
        return _fix_cmdi_php(text, finding)
    if suffix == "go":
        return _fix_cmdi_go(text, finding)
    if suffix == "py":
        return _fix_cmdi_py(text, finding)
    raise FixerError(f"no deterministic command-injection fixer for .{suffix or 'unknown'} files")


# ── Core path traversal ──────────────────────────────────────────────


def fix_path_traversal(text: str, finding: dict) -> tuple[str, str]:
    suffix = _suffix(finding)
    if suffix == "java":
        pat = re.compile(r'File\s+(\w+)\s*=\s*new\s+File\(\s*"([^"]*)"\s*\+\s*(\w+)\s*\)\s*;')
        m = pat.search(text)
        if not m:
            raise FixerError("Java File path pattern not found")
        var, base, taint = m.group(1), m.group(2), m.group(3)
        replacement = (
            f'Path basePath = Paths.get("{base}").toRealPath();\n'
            f"Path resolved = basePath.resolve({taint}).normalize();\n"
            f'if (!resolved.startsWith(basePath)) throw new IllegalArgumentException("invalid path");\n'
            f"File {var} = resolved.toFile();"
        )
        new = text[:m.start()] + replacement + text[m.end():]
        if "import java.nio.file.Path;" not in new:
            new = new.replace("import java.io.IOException;\n",
                              "import java.io.IOException;\nimport java.nio.file.Path;\nimport java.nio.file.Paths;\n")
        return new, "resolve the path and check containment under the base directory"
    if suffix == "py":
        pat = re.compile(r"(open\s*\()([^)]*)(\))")
        m = pat.search(text)
        if not m:
            raise FixerError("Python open path pattern not found")
        arg = m.group(2)
        if "basename" in arg:
            raise FixerError("path already uses basename")
        var = re.search(r"[A-Za-z_]\w*", arg)
        if not var:
            raise FixerError("path variable not found")
        new = text[:m.start()] + f'{m.group(1)}os.path.join("/srv/reports", os.path.basename({arg.strip()})){m.group(3)}' + text[m.end():]
        return new, "strip directory components with os.path.basename"
    if suffix == "php":
        pat = re.compile(r"((?:file_get_contents|fopen|readfile|include|require)\s*\(\s*)(\$[A-Za-z_]\w*)(\s*\))")
        m = pat.search(text)
        if not m or "basename" in m.group(0):
            raise FixerError("PHP file path pattern not found")
        new = text[:m.start()] + f"{m.group(1)}basename({m.group(2)}){m.group(3)}" + text[m.end():]
        return new, "strip directory components with basename"
    raise FixerError(f"no deterministic path-traversal fixer for .{suffix or 'unknown'} files")


# ── Core SSRF ────────────────────────────────────────────────────────


_SSRF_HELPER = """from urllib.parse import urlparse

ALLOWED_HOSTS = {"status.example.com"}


def safe_url(url):
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("URL not allowed")
    return url
"""


def fix_ssrf(text: str, finding: dict) -> tuple[str, str]:
    suffix = _suffix(finding)
    if suffix == "py":
        pat = re.compile(r"(\brequests\.(?:get|post|head|put|delete|request)\s*\(\s*)([A-Za-z_]\w*)(\s*[,)])")
        m = pat.search(text)
        if not m or "safe_url" in m.group(0):
            raise FixerError("Python outbound request pattern not found")
        new = text[:m.start()] + f"{m.group(1)}safe_url({m.group(2)}){m.group(3)}" + text[m.end():]
        if "def safe_url" not in new:
            # Keep the import next to the other top-level imports when possible.
            imports = list(re.finditer(r"^(?:from\s+\S+\s+import\s+.*|import\s+.*)$", new, re.M))
            at = imports[-1].end() + 1 if imports else 0
            new = new[:at] + "\n" + _SSRF_HELPER + new[at:]
        return new, "validate the outbound URL against an https host allowlist"
    if suffix in ("js", "ts"):
        pat = re.compile(r"(\bfetch\s*\(\s*)([A-Za-z_]\w*)(\s*[,)])")
        m = pat.search(text)
        if not m or "safeUrl" in m.group(0):
            raise FixerError("JS fetch pattern not found")
        helper = (
            "const ALLOWED_HOSTS = new Set(['status.example.com'])\n"
            "function safeUrl(value: string): string {\n"
            "  const parsed = new URL(value)\n"
            "  if (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.has(parsed.hostname)) {\n"
            "    throw new Error('URL not allowed')\n"
            "  }\n"
            "  return value\n"
            "}\n\n"
        )
        new = text[:m.start()] + f"{m.group(1)}safeUrl({m.group(2)}){m.group(3)}" + text[m.end():]
        imports = list(re.finditer(r"^import\s+.*$", new, re.M))
        at = imports[-1].end() + 1 if imports else 0
        new = new[:at] + "\n" + helper + new[at:]
        return new, "validate the outbound URL against an https host allowlist"
    raise FixerError(f"no deterministic SSRF fixer for .{suffix or 'unknown'} files")


# ── Core XSS ─────────────────────────────────────────────────────────


def fix_xss(text: str, finding: dict) -> tuple[str, str]:
    suffix = _suffix(finding)
    if suffix == "php":
        idx = _line_index(text, finding)
        lines = text.splitlines()
        order = ([idx] if idx is not None else []) + [i for i in range(len(lines)) if i != idx]
        for i in order:
            line = lines[i]
            if not re.search(r"\b(?:echo|print)\b", line) or "htmlspecialchars" in line:
                continue
            new_line = re.sub(r"(\$[A-Za-z_]\w*)", r"htmlspecialchars(\1, ENT_QUOTES, 'UTF-8')", line)
            if new_line != line:
                lines[i] = new_line
                return "\n".join(lines) + ("\n" if text.endswith("\n") else ""), "encode output with htmlspecialchars"
    if suffix in ("js", "ts"):
        pat = re.compile(r"(\.(?:innerHTML|outerHTML)\s*=\s*)([^;\n]+)")
        new, n = pat.subn(r"\1\2", text)
        if n:
            new = re.sub(r"\.innerHTML\s*=", ".textContent =", text)
            new = re.sub(r"\.outerHTML\s*=", ".textContent =", new)
            return new, "write untrusted text with textContent instead of innerHTML"
        pat = re.compile(r"(dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*)([^}]+)(\}\s*\})")
        new, n = pat.subn(lambda m: f"{m.group(1)}DOMPurify.sanitize({m.group(2)}), {m.group(3)}", text)
        if n:
            return new, "sanitize HTML with DOMPurify"
    if suffix == "py":
        pat = re.compile(r"\bMarkup\s*\(([^)]*)\)")
        new, n = pat.subn(r"escape_html(\1)", text)
        if n:
            return new, "escape HTML output with escape_html"
        pat = re.compile(r"\bHTML\s*\(([^)]*)\)")
        new, n = pat.subn(r"escape_html(\1)", text)
        if n:
            return new, "escape HTML output with escape_html"
    if suffix == "java":
        new, n = re.subn(r"\bth:utext\b", "th:text", text)
        if n:
            return new, "use th:text (escaped) instead of th:utext"
        pat = re.compile(r"(\.print(?:ln)?\s*\()([^);\n]+)(\)\s*;)")
        new, n = pat.subn(lambda m: f"{m.group(1)}sanitizer.sanitize({m.group(2)}){m.group(3)}", text)
        if n:
            return new, "encode output with sanitizer.sanitize"
    if suffix == "go":
        pat = re.compile(r"\btemplate\.HTML\s*\(([^)]*)\)")
        new, n = pat.subn(r"template.HTMLEscapeString(\1)", text)
        if n:
            return new, "escape HTML with template.HTMLEscapeString"
    raise FixerError(f"no deterministic XSS fixer for .{suffix or 'unknown'} files")


# ── Core insecure deserialization ────────────────────────────────────


def fix_insecure_deserialization(text: str, finding: dict) -> tuple[str, str]:
    suffix = _suffix(finding)
    if suffix == "py":
        new, n = re.subn(r"\b(?:pickle|cPickle|dill|marshal)\.loads\s*\(", "json.loads(", text)
        new, n2 = re.subn(r"\b(?:pickle|cPickle|dill)\.load\s*\(", "json.load(", new)
        new, n3 = re.subn(r"\byaml\.load\s*\(", "yaml.safe_load(", new)
        if n or n2 or n3:
            if "import json" not in new and "json.load" in new:
                imports = list(re.finditer(r"^(?:import\s+\S+|from\s+\S+\s+import\s+.*)$", new, re.M))
                at = imports[-1].end() + 1 if imports else 0
                new = new[:at] + "import json\n" + new[at:]
            return new, "deserialize untrusted data with a data-only format"
    if suffix == "php":
        new, n = re.subn(r"\bunserialize\s*\(([^)]*)\)", r"json_decode(\1, true)", text)
        if n:
            return new, "replace unserialize with json_decode"
    if suffix in ("js", "ts"):
        new, n = re.subn(r"\bunserialize\s*\(([^)]*)\)", r"JSON.parse(\1)", text)
        if n:
            return new, "replace unserialize with JSON.parse"
    if suffix == "go":
        new, n = re.subn(r"\byaml\.Unmarshal\b", "json.Unmarshal", text)
        if n:
            return new, "replace yaml.Unmarshal with json.Unmarshal"
    raise FixerError(f"no deterministic deserialization fixer for .{suffix or 'unknown'} files")


# ── Core hardcoded secrets ───────────────────────────────────────────


def _env_name(line: str) -> str:
    m = re.search(r"([A-Za-z_]\w*)\s*[:=]", line)
    name = m.group(1) if m else "secret"
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).upper()
    if not re.search(r"PASSWORD|SECRET|TOKEN|KEY", name):
        name = "API_KEY"
    return name


def fix_hardcoded_secrets(text: str, finding: dict) -> tuple[str, str]:
    suffix = _suffix(finding)
    idx = _line_index(text, finding)
    lines = text.splitlines()
    order = ([idx] if idx is not None else []) + [i for i in range(len(lines)) if i != idx]
    secret_shape = re.compile(r"([\"'])([^\"'\n]{4,})\1")
    for i in order:
        line = lines[i]
        if not secret_shape.search(line):
            continue
        if re.search(r"process\.env|os\.environ|getenv|Getenv|System\.getenv|ENV\[|import\.meta\.env", line):
            continue
        env = _env_name(line)
        if suffix == "py":
            repl = f'os.environ["{env}"]'
        elif suffix in ("js", "ts"):
            repl = f"process.env.{env}"
        elif suffix == "go":
            repl = f'os.Getenv("{env}")'
        elif suffix == "java":
            repl = f'System.getenv("{env}")'
        elif suffix == "php":
            repl = f"getenv('{env}')"
        else:
            continue
        # Replace the first non-placeholder string literal on the flagged line.
        for m in secret_shape.finditer(line):
            value = m.group(2)
            if re.search(r"(?i)changeme|example|placeholder|dummy|sample|redacted|your[-_]?|test", value):
                continue
            lines[i] = line[:m.start()] + repl + line[m.end():]
            new = "\n".join(lines) + ("\n" if text.endswith("\n") else "")
            if suffix == "py" and repl.startswith("os.") and not re.search(r"^(?:import\s+os|from\s+os\s+import)\b", new, re.M):
                imports = list(re.finditer(r"^(?:import\s+\S+|from\s+\S+\s+import\s+.*)$", new, re.M))
                at = imports[0].end() + 1 if imports and imports[0].group(0).startswith("from __future__") else (imports[-1].end() + 1 if imports else 0)
                new = new[:at] + "import os\n" + new[at:]
            if suffix == "go" and repl.startswith("os.") and not re.search(r'^\s*"os"\s*$', new, re.M):
                imports = list(re.finditer(r'^import\s+(?:\([^)]*\)|"[^"]+")\s*$', new, re.M | re.S))
                if imports:
                    imp = imports[-1]
                    block = imp.group(0)
                    if block.startswith("import ("):
                        new = new[:imp.end() - 1] + '\t"os"\n' + new[imp.end() - 1:]
                    else:
                        new = new[:imp.end()] + '\nimport "os"' + new[imp.end():]
                else:
                    new = 'import "os"\n' + new
            return new, f"load the secret from environment variable {env}"
    raise FixerError("hardcoded secret literal not found on the flagged line")


EXTRA_FIXERS = {
    "V03": fix_v03,
    "V04": fix_v04,
    "V10": fix_v10,
    "V11": fix_v11,
    "V13": fix_v13,
    "sql_injection": fix_sql_injection,
    "command_injection": fix_command_injection,
    "path_traversal": fix_path_traversal,
    "ssrf": fix_ssrf,
    "xss": fix_xss,
    "insecure_deserialization": fix_insecure_deserialization,
    "hardcoded_secrets": fix_hardcoded_secrets,
}
