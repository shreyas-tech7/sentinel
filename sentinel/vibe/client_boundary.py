"""Client/server boundary checks for the SENTINEL v10 vibe rule pack (V05)."""

from __future__ import annotations

import re

from ..taint import FileContext

PUBLIC_ENV = re.compile(r"\b(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC)_[A-Z0-9_]+\b")
SECRET_TOKEN = re.compile(
    r"(SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|PASSWD|TOKEN|CREDENTIAL|SIGNING|WEBHOOK)"
)
SERVICE_ROLE = re.compile(r"service[-_]?role", re.IGNORECASE)
ANON_ALLOWED = re.compile(r"ANON", re.IGNORECASE)


def public_env_secret_name(name: str) -> bool:
    """True when a public-prefixed env var carries a server secret."""
    return SECRET_TOKEN.search(name) is not None and not ANON_ALLOWED.search(name)


def find_public_secret_env(ctx: FileContext) -> tuple[int, str] | None:
    for i, line in enumerate(ctx.lines):
        for m in PUBLIC_ENV.finditer(line):
            if public_env_secret_name(m.group(0)):
                return i, m.group(0)
    return None


def find_service_role_outside_admin(ctx: FileContext, client_file: bool) -> tuple[int, str] | None:
    """Service role key or admin auth API in a 'use client' file."""
    if not client_file:
        return None
    for i, line in enumerate(ctx.lines):
        if PUBLIC_ENV.search(line):
            continue
        if SERVICE_ROLE.search(line):
            return i, "service role key referenced in a 'use client' file"
        if re.search(r"\bauth\.admin\b", line):
            return i, "supabase auth.admin used in a 'use client' file"
    return None
