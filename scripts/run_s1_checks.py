#!/usr/bin/env python3
"""Run the S1 checks and write results/s1_checks.json.

Checks:
  - unit tests (`python -m unittest discover -s tests`)
  - validation tests (`python -m unittest discover -s validation`)
  - MCP smoke test over stdio (initialize, tools/list, tools/call on fixtures)
  - composite action fixture run: seeded vulnerable PR and clean PR
  - finish_check.py exit code
  - frozen rule counts (7 taint rules, 14 vibe rules)

Standard library only. Run from the repo root. After a test-count change, run it
once to refresh the JSON, update the README S1 block, then run it again so the
README/JSON equality test and finish_check run against the refreshed file.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

VULN_SQL = "create table public.notes (\n  id uuid primary key,\n  body text\n);\n"
CLEAN_PY = "def add(a, b):\n    return a + b\n"


def run_tests(suite: str) -> dict:
    proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", suite],
                          cwd=ROOT, capture_output=True, text=True, timeout=900)
    text = proc.stderr + proc.stdout
    m = re.search(r"Ran (\d+) tests?", text)
    ran = int(m.group(1)) if m else 0
    ok = proc.returncode == 0 and "OK" in text
    return {"ran": ran, "ok": ok, "exit": proc.returncode}


def mcp_smoke() -> dict:
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        bad = base / "bad"
        bad.mkdir()
        (bad / "bad.sql").write_text(VULN_SQL)
        clean = base / "clean"
        clean.mkdir()
        (clean / "clean.py").write_text(CLEAN_PY)
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                        "clientInfo": {"name": "s1-checks", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "gate", "arguments": {"path": str(bad)}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "gate", "arguments": {"path": str(clean)}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
             "params": {"name": "explain", "arguments": {"id": "V01"}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
             "params": {"name": "checklist", "arguments": {}}},
        ]
        proc = subprocess.run(
            [sys.executable, "-m", "sentinel.mcp"], cwd=ROOT,
            input="".join(json.dumps(m) + "\n" for m in messages),
            capture_output=True, text=True, timeout=180,
        )
        responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        by_id = {r["id"]: r for r in responses}
        tools = [t["name"] for t in by_id[2]["result"]["tools"]]
        gate_bad = json.loads(by_id[3]["result"]["content"][0]["text"])
        gate_clean = json.loads(by_id[4]["result"]["content"][0]["text"])
        passed = (
            proc.returncode == 0 and len(responses) == 6
            and by_id[1]["result"]["serverInfo"]["name"] == "sentinel"
            and tools == ["scan", "gate", "fix_plan", "explain", "checklist"]
            and gate_bad["verdict"] == "block" and not by_id[3]["result"]["isError"]
            and gate_clean["verdict"] == "pass"
            and len(json.loads(by_id[6]["result"]["content"][0]["text"])["classes"]) == 14
        )
        return {"passed": passed, "tools": tools,
                "seeded_verdict": gate_bad["verdict"], "clean_verdict": gate_clean["verdict"],
                "responses": len(responses)}


def action_fixture() -> dict:
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        seeded = base / "seeded"
        seeded.mkdir()
        (seeded / "bad.sql").write_text(VULN_SQL)
        clean = base / "clean"
        clean.mkdir()
        (clean / "clean.py").write_text(CLEAN_PY)
        results = {}
        for name, target in (("seeded", seeded), ("clean", clean)):
            out_dir = base / (name + "_out")
            out_dir.mkdir()
            json_out = out_dir / "gate.json"
            sarif_out = out_dir / "gate.sarif"
            summary = out_dir / "summary.md"
            gh_out = out_dir / "github_output"
            env = dict(os.environ)
            env["GITHUB_OUTPUT"] = str(gh_out)
            env["GITHUB_STEP_SUMMARY"] = str(summary)
            proc = subprocess.run(
                [sys.executable, "scripts/action_gate.py", "--path", str(target),
                 "--json-out", str(json_out), "--sarif-out", str(sarif_out),
                 "--summary-out", str(summary), "--post-comment", "--dry-run"],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=180,
            )
            data = json.loads(json_out.read_text())
            sarif = json.loads(sarif_out.read_text())
            results[name] = {
                "exit": proc.returncode,
                "verdict": data["verdict"],
                "blocking": data["summary"]["blocking"],
                "sarif_results": len(sarif["runs"][0]["results"]),
                "summary_verdict": "BLOCK" if "SENTINEL gate: BLOCK" in summary.read_text() else "PASS",
            }
        return {
            "seeded_exit": results["seeded"]["exit"],
            "seeded_verdict": results["seeded"]["verdict"],
            "seeded_blocking": results["seeded"]["blocking"],
            "seeded_sarif_results": results["seeded"]["sarif_results"],
            "clean_exit": results["clean"]["exit"],
            "clean_verdict": results["clean"]["verdict"],
            "clean_sarif_results": results["clean"]["sarif_results"],
        }


def main() -> int:
    from sentinel.rules import ALL_RULES, VIBE_RULES

    unit = run_tests("tests")
    validation = run_tests("validation")
    mcp = mcp_smoke()
    action = action_fixture()
    finish = subprocess.run([sys.executable, "scripts/finish_check.py"],
                            cwd=ROOT, capture_output=True, text=True, timeout=1200)
    finish_exit = finish.returncode
    data = {
        "milestone": "S1",
        "unit_tests": unit,
        "validation_tests": validation,
        "mcp_smoke": mcp,
        "action": action,
        "finish_check_exit": finish_exit,
        "rule_counts": {"taint_rules": len(ALL_RULES), "vibe_rules": len(VIBE_RULES)},
    }
    out = ROOT / "results" / "s1_checks.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(data, indent=2))
    ok = (unit["ok"] and validation["ok"] and mcp["passed"] and finish_exit == 0
          and action["seeded_exit"] == 1 and action["clean_exit"] == 0
          and action["seeded_verdict"] == "block" and action["clean_verdict"] == "pass")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
