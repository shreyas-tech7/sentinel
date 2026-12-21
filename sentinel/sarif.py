"""SARIF 2.1.0 output for `sentinel gate --sarif FILE`."""

from __future__ import annotations

import hashlib

from . import __version__

_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def to_sarif(report: dict) -> dict:
    """Convert a gate/scan report dict into a SARIF 2.1.0 document."""
    findings = report.get("findings", [])
    rules: list[dict] = []
    seen: set[str] = set()
    for f in findings:
        rid = f.get("rule_id", "")
        if rid in seen:
            continue
        seen.add(rid)
        rules.append({
            "id": rid,
            "name": f.get("vuln_class", ""),
            "shortDescription": {"text": f.get("message", "")},
            "fullDescription": {"text": f"{f.get('message', '')} ({f.get('cwe', '')})"},
            "defaultConfiguration": {"level": _LEVEL.get(f.get("severity", "low"), "warning")},
            "properties": {"cwe": f.get("cwe", ""), "severity": f.get("severity", "")},
        })

    results: list[dict] = []
    for f in findings:
        raw = f"{f.get('rule_id', '')}|{f.get('file', '')}|{f.get('line', 0)}|{f.get('message', '')}"
        fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        results.append({
            "ruleId": f.get("rule_id", ""),
            "level": _LEVEL.get(f.get("severity", "low"), "warning"),
            "message": {"text": f.get("message", "")},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.get("file", "")},
                    "region": {"startLine": int(f.get("line", 1))},
                }
            }],
            "partialFingerprints": {"sentinelFingerprint": fingerprint},
            "properties": {
                "severity": f.get("severity", ""),
                "confidence": f.get("confidence", ""),
                "vuln_class": f.get("vuln_class", ""),
                "cwe": f.get("cwe", ""),
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "sentinel",
                    "version": __version__,
                    "informationUri": "https://github.com/shreyas-tech7/sentinel",
                    "rules": rules,
                }
            },
            "results": results,
        }],
    }
