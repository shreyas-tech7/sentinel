"""Rule registry — the deterministic core of the Phase-3 adversarial scan."""

from __future__ import annotations

from .base import Rule
from . import sqli, xss, cmdi, path_traversal, deserialization, secrets, ssrf, vibe

# The seven original scanner rules. tests/test_rules.py pins this list at 7.
ALL_RULES: list[Rule] = [
    sqli.RULE,
    xss.RULE,
    cmdi.RULE,
    path_traversal.RULE,
    deserialization.RULE,
    secrets.RULE,
    ssrf.RULE,
]

# v10 M2 vibe rule pack: SENT-VIBE-01 .. SENT-VIBE-14 (one per vibebench class).
VIBE_RULES: list[Rule] = vibe.VIBE_RULES

VULN_CLASSES = sorted({r.vuln_class for r in ALL_RULES + VIBE_RULES})


def rules_for_language(lang: str) -> list[Rule]:
    return [r for r in ALL_RULES + VIBE_RULES if lang in r.languages]
