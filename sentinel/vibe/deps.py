"""Dependency advisory checks for the SENTINEL v10 vibe rule pack (V14).

Reads sentinel/data/advisories.json (an offline snapshot of the named
advisories, refreshed from osv.dev by scripts/refresh_advisories.py) and checks
pinned versions in package.json files.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from ..taint import FileContext

DATA_FILE = Path(__file__).resolve().parent.parent / "data" / "advisories.json"

# package.json dependency lines for the packages the pack tracks
_DEP_LINE = re.compile(
    r'"((?:react-server-dom-[a-z]+)|next)"\s*:\s*"([^"]+)"'
)
_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")


@lru_cache(maxsize=1)
def load_advisories() -> dict:
    return json.loads(DATA_FILE.read_text(encoding="utf-8"))


def parse_version(spec: str) -> tuple[int, int, int] | None:
    spec = spec.strip().lstrip("^~=v ")
    m = _VERSION.match(spec)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def in_range(version: tuple[int, int, int], introduced: str | None, fixed: str | None) -> bool:
    if introduced:
        lo = parse_version(introduced)
        if lo is not None and version < lo:
            return False
    if fixed:
        hi = parse_version(fixed)
        if hi is not None and version >= hi:
            return False
    return True


def advisory_for(package: str, version: tuple[int, int, int]) -> dict | None:
    data = load_advisories()
    for adv in data.get("advisories", []):
        for affected in adv.get("affected", []):
            if affected.get("package") != package:
                continue
            for rng in affected.get("ranges", []):
                if in_range(version, rng.get("introduced"), rng.get("fixed")):
                    return {
                        "advisory_id": adv["id"],
                        "aliases": adv.get("aliases", []),
                        "fixed": rng.get("fixed"),
                    }
    return None


def is_package_json(ctx: FileContext) -> bool:
    base = ctx.path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base == "package.json" or base.endswith("package.json")


def check_package(ctx: FileContext) -> list[tuple[int, str, dict]]:
    """Return (line, package, advisory) for vulnerable pinned dependencies."""
    if not is_package_json(ctx):
        return []
    out: list[tuple[int, str, dict]] = []
    for i, line in enumerate(ctx.lines):
        for m in _DEP_LINE.finditer(line):
            pkg, spec = m.group(1), m.group(2)
            ver = parse_version(spec)
            if ver is None:
                continue
            adv = advisory_for(pkg, ver)
            if adv is not None:
                out.append((i, f"{pkg}@{spec}", adv))
    return out
