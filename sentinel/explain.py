"""Explain a rule or class, produce a fix plan, and list the checklist."""

from __future__ import annotations

from .rules import ALL_RULES, VIBE_RULES

VIBE_CLASSES: dict[str, dict] = {
    "V01": {"name": "RLS-OFF", "catalog_id": "SENT-AUTHZ-07", "flaw": "a public-schema table with no ENABLE ROW LEVEL SECURITY"},
    "V02": {"name": "RLS-OPEN", "catalog_id": "SENT-AUTHZ-07", "flaw": "a policy with USING (true) or WITH CHECK (true) for a write, or write access for anon"},
    "V03": {"name": "RLS-NO-CHECK", "catalog_id": "SENT-AUTHZ-07", "flaw": "an INSERT or UPDATE policy with no WITH CHECK"},
    "V04": {"name": "RLS-METADATA", "catalog_id": "SENT-AUTHZ-05", "flaw": "a policy or server check that trusts user_metadata for roles"},
    "V05": {"name": "SECRET-CLIENT", "catalog_id": "SENT-SECRET-01", "flaw": "a server secret in a NEXT_PUBLIC_, VITE_ or EXPO_PUBLIC_ var, or the service role key in a use client file"},
    "V06": {"name": "AUTH-MISSING", "catalog_id": "SENT-AUTHZ-04", "flaw": "a route handler, server action or edge function that reads or writes user data with no auth check"},
    "V07": {"name": "IDOR", "catalog_id": "SENT-AUTHZ-01", "flaw": "the owner id comes from the request and the query has no server-side ownership check"},
    "V08": {"name": "SESSION-TRUST", "catalog_id": "SENT-AUTHZ-05", "flaw": "supabase.auth.getSession() used for an auth decision on the server"},
    "V09": {"name": "MASS-ASSIGN", "catalog_id": "SENT-INJ-03", "flaw": "the request body spread into insert or update with no field allowlist"},
    "V10": {"name": "WEBHOOK-UNSIGNED", "catalog_id": "SENT-SECRET-04", "flaw": "a Stripe or GitHub webhook route with no signature check"},
    "V11": {"name": "PAID-API-NO-LIMIT", "catalog_id": "SENT-LLM-04", "flaw": "a route that calls a paid API with no rate limit or quota"},
    "V12": {"name": "BUCKET-PUBLIC", "catalog_id": "SENT-SECRET-03", "flaw": "a storage bucket with public true, or a broad SELECT policy on storage.objects"},
    "V13": {"name": "CORS-OPEN", "catalog_id": "SENT-SECRET-02", "flaw": "Access-Control-Allow-Origin * with credentials on a private route"},
    "V14": {"name": "VULN-DEP", "catalog_id": "SENT-SUPPLY-01", "flaw": "package.json pins a dependency to a version with a known advisory"},
}

RULES = list(ALL_RULES) + list(VIBE_RULES)


def _rule_entry(rule) -> dict:
    prefix = rule.rule_id.split("/")[0]
    vibe_id = None
    if rule.rule_id.startswith("SENT-VIBE-"):
        num = rule.rule_id.split("/")[0].rsplit("-", 1)[-1]
        vibe_id = f"V{num}"
    catalog = VIBE_CLASSES[vibe_id]["catalog_id"] if vibe_id in VIBE_CLASSES else prefix
    return {
        "id": prefix,
        "rule_id": rule.rule_id,
        "class": vibe_id or rule.vuln_class,
        "vuln_class": rule.vuln_class,
        "title": rule.message,
        "severity": rule.severity,
        "cwe": rule.cwe,
        "why": VIBE_CLASSES[vibe_id]["flaw"] if vibe_id in VIBE_CLASSES else rule.message,
        "catalog_id": catalog,
        "remediation": f"skill/references/remediation-patterns.md ({catalog})",
        "source": "sentinel/rules/vibe.py" if vibe_id else "sentinel/rules/",
    }


_INDEX: dict[str, object] = {}
for _rule in RULES:
    _prefix = _rule.rule_id.split("/")[0]
    _INDEX.setdefault(_rule.rule_id.upper(), _rule)
    _INDEX.setdefault(_prefix.upper(), _rule)
    _INDEX.setdefault(_rule.vuln_class.upper(), _rule)
    if _rule.rule_id.startswith("SENT-VIBE-"):
        _num = _prefix.rsplit("-", 1)[-1]
        _INDEX.setdefault(f"V{_num}", _rule)


def explain(identifier: str) -> dict | None:
    """Return an explanation dict for a rule id, rule prefix, vuln class or Vxx."""
    key = identifier.strip().upper()
    rule = _INDEX.get(key)
    if rule is not None:
        return _rule_entry(rule)
    # Catalog id (for example SENT-AUTHZ-07) can match one or more V classes.
    matches = [cid for cid, meta in VIBE_CLASSES.items() if meta["catalog_id"].upper() == key]
    if matches:
        cls = matches[0]
        meta = VIBE_CLASSES[cls]
        rules = [r for r in VIBE_RULES if r.rule_id.startswith(f"SENT-VIBE-{cls[1:]}-")]
        rule_entry = _rule_entry(rules[0]) if rules else {}
        return {
            "id": key,
            "kind": "class",
            "classes": matches,
            "class": cls,
            "title": meta["name"],
            "why": meta["flaw"],
            "catalog_id": meta["catalog_id"],
            "severity": rule_entry.get("severity", ""),
            "cwe": rule_entry.get("cwe", ""),
            "rule_id": rule_entry.get("rule_id", ""),
            "remediation": f"skill/references/remediation-patterns.md ({meta['catalog_id']})",
        }
    return None


def checklist() -> dict:
    """Return the checklist of covered classes and the gate command."""
    classes = []
    for cls, meta in VIBE_CLASSES.items():
        rule = _INDEX.get(cls)
        classes.append({
            "class": cls,
            "name": meta["name"],
            "catalog_id": meta["catalog_id"],
            "check": meta["flaw"],
            "severity": getattr(rule, "severity", ""),
        })
    core = [{
        "rule_id": r.rule_id,
        "class": r.vuln_class,
        "severity": r.severity,
        "cwe": r.cwe,
        "check": r.message,
    } for r in ALL_RULES]
    return {
        "command": "sentinel gate . --changed-only origin/main",
        "classes": classes,
        "core_rules": core,
    }
