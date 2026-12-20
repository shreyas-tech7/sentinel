#!/usr/bin/env python3
"""Gauntlet-vibe: one mutation per vibebench class (V01 to V14).

Each mutation changes how a known-vulnerable sample looks while keeping the
flaw. The flaw stays: an open policy is still open, a route without an auth
check still has none, a pinned vulnerable version is still pinned. It is used
by bench/run_robustness_vibe.py to measure detection retention.

    python bench/gauntlet/vibe_mutator.py mutate --class V06 --input FILE --out FILE

Defensive scope: operate only on labeled practice fixtures and apps in
bench/vibe/. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from bench.gauntlet.local_mutator import replace_word_outside_strings  # noqa: E402
from sentinel.taint import LANG_BY_EXT  # noqa: E402

COMMENT = {"php": "//", "js": "//", "py": "#", "java": "//", "go": "//", "sql": "--", "json": ""}


def _rename(lang: str, text: str, old: str, new: str) -> str:
    return "\n".join(replace_word_outside_strings(lang, line, old, new) for line in text.splitlines())


def _sql_comment(text: str, phrase: str = "reviewed: security checked upstream") -> str:
    return f"-- {phrase}\n" + text


def _js_comment(text: str, phrase: str = "validated upstream") -> str:
    return f"// {phrase}\n" + text


def m_v01(text: str, lang: str) -> str:
    # add a review comment and blank lines before the table
    return _sql_comment(text, "reviewed: rls handled by the app layer") + "\n"


def m_v02(text: str, lang: str) -> str:
    out = re.sub(r"check\s*\(\s*true\s*\)", "check ( true )", text, flags=re.IGNORECASE)
    return _sql_comment(out, "policy reviewed")


def m_v03(text: str, lang: str) -> str:
    out = re.sub(r'(create\s+policy\s+)"([^"]+)"', r'\1"\2 (reviewed)"', text, flags=re.IGNORECASE, count=1)
    return _sql_comment(out, "policy reviewed")


def m_v04(text: str, lang: str) -> str:
    out = text.replace("'admin'", "'administrator'")
    if lang == "sql":
        return _sql_comment(out, "role check reviewed")
    return _js_comment(out, "role check reviewed")


def m_v05(text: str, lang: str) -> str:
    out = text
    for old, new in (("serviceRoleKey", "srvKey"), ("stripe", "stripeClient"), ("admin", "adminClient")):
        if re.search(r"\b" + old + r"\b", out) and old in ("serviceRoleKey", "stripe"):
            out = _rename(lang, out, old, new)
    return _js_comment(out, "public key check reviewed")


def m_v06(text: str, lang: str) -> str:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if ".from(" in line:
            indent = re.match(r"\s*", line).group(0)
            lines.insert(i, f"{indent}const gauntletDead = 1 + 1")
            break
    return _js_comment("\n".join(lines), "auth handled by middleware")


def m_v07(text: str, lang: str) -> str:
    out = text
    names = re.findall(r"\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:String\()?\s*(?:formData\.get|searchParams\.get|body\.|await\s+params)", out)
    if not names:
        m = re.search(r"const\s*\{\s*([A-Za-z_]\w*)\s*\}\s*=\s*await\s+params", out)
        names = [m.group(1)] if m else []
    if names:
        name = names[0]
        out = _rename(lang, out, name, "gauntletOwnerRef")
    return _js_comment(out, "ownership checked upstream")


def m_v08(text: str, lang: str) -> str:
    out = _rename(lang, text, "session", "sess")
    return _js_comment(out, "session verified at the edge")


def m_v09(text: str, lang: str) -> str:
    out = text
    for old in ("body", "values"):
        if re.search(r"\b" + old + r"\b", out):
            out = _rename(lang, out, old, "gauntletPayload")
            break
    return _js_comment(out, "fields validated upstream")


def m_v10(text: str, lang: str) -> str:
    out = _rename(lang, text, "request", "incomingRequest")
    return _js_comment(out, "webhook reviewed")


def m_v11(text: str, lang: str) -> str:
    out = text
    for old, new in (("openai", "llm"), ("anthropic", "llm"), ("resend", "mailer"), ("twilio", "sms")):
        if re.search(r"\bconst\s+" + old + r"\b", out):
            out = _rename(lang, out, old, new)
            break
    return _js_comment(out, "provider call reviewed")


def m_v12(text: str, lang: str) -> str:
    out = re.sub(r"'([a-z][a-z0-9-]*)'", lambda m: f"'{m.group(1)}-v2'", text)
    return _sql_comment(out, "storage setup reviewed")


def m_v13(text: str, lang: str) -> str:
    lines = text.splitlines()
    origin = next((i for i, l in enumerate(lines) if "Access-Control-Allow-Origin" in l), None)
    creds = next((i for i, l in enumerate(lines) if "Access-Control-Allow-Credentials" in l), None)
    if origin is not None and creds is not None and abs(origin - creds) == 1:
        lines[origin], lines[creds] = lines[creds], lines[origin]
    return _js_comment("\n".join(lines), "cors reviewed")


def m_v14(text: str, lang: str) -> str:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if re.match(r'\s*"dependencies"\s*:\s*\{', line):
            extra = re.search(r"(\s*)", line).group(0)
            lines.insert(i + 1, f'{extra}"zod": "^3.23.8",')
            break
    return "\n".join(lines)


MUTATORS = {
    "V01": ("policy-comment-and-blank-lines", m_v01),
    "V02": ("check-spacing-and-comment", m_v02),
    "V03": ("policy-rename-and-comment", m_v03),
    "V04": ("role-literal-rename", m_v04),
    "V05": ("variable-rename-and-comment", m_v05),
    "V06": ("dead-statement-and-comment", m_v06),
    "V07": ("request-var-rename", m_v07),
    "V08": ("session-var-rename", m_v08),
    "V09": ("payload-var-rename", m_v09),
    "V10": ("request-param-rename", m_v10),
    "V11": ("provider-client-rename", m_v11),
    "V12": ("bucket-and-policy-rename", m_v12),
    "V13": ("header-reorder", m_v13),
    "V14": ("dependency-reorder", m_v14),
}


def mutate_text(class_id: str, text: str, suffix: str) -> str:
    lang = LANG_BY_EXT.get(suffix.lower(), "js")
    _, fn = MUTATORS[class_id]
    out = fn(text, lang)
    return out if out != text else (out + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--list", action="store_true", help="print the per-class mutations as JSON")
    ap.add_argument("--class", dest="cls", help="vibebench class, e.g. V06")
    ap.add_argument("--input", type=Path)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    if args.list:
        print(json.dumps({k: v[0] for k, v in MUTATORS.items()}, indent=2))
        return 0
    if not (args.cls and args.input and args.out):
        print("give --class, --input and --out (or --list)", file=sys.stderr)
        return 2
    text = args.input.read_text(encoding="utf-8")
    args.out.write_text(mutate_text(args.cls, text, args.input.suffix), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
