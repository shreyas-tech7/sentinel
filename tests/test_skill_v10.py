#!/usr/bin/env python3
"""Evals and checks for the v10 skill: modes, proof tests, catalog coverage, M3 results."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "bench"))
import skill_modes as sm  # noqa: E402
import make_m3_results  # noqa: E402

EVALS = ROOT / "evals"
SKILL_MD = ROOT / "skill" / "SKILL.md"
PROOF_TESTS = ROOT / "skill" / "proof-tests.md"


def _write_files(base: Path, files: dict[str, str]) -> None:
    for name, content in files.items():
        path = base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class SkillDocumentTests(unittest.TestCase):
    def test_frontmatter_version_and_modes_are_documented(self):
        text = SKILL_MD.read_text(encoding="utf-8")
        self.assertIn('version: "10.0.0"', text)
        self.assertIn("Do not ask questions", text)
        for mode in ("### gate", "### audit", "### fix"):
            self.assertIn(mode, text)
        self.assertIn("Runs when:", text)
        self.assertIn("Returns:", text)

    def test_skill_package_check_passes(self):
        proc = subprocess.run([sys.executable, "scripts/check_skill_package.py"],
                              cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("version=10.0.0", proc.stdout)

    def test_v9_port_reasons_are_kept(self):
        text = SKILL_MD.read_text(encoding="utf-8")
        for needle in ("schema/finding.schema.json", "validation/harness_guard.py",
                       "scripts/check_encoding.py", "scripts/check_standards_currency.py",
                       "scripts/check_skill_package.py", "docs/FINDINGS_SCHEMA.md"):
            self.assertIn(needle, text)


class SkillModeEvalTests(unittest.TestCase):
    def test_eval_cases_cover_gate_audit_and_fix(self):
        cases = _load_jsonl(EVALS / "skill_modes.jsonl")
        self.assertGreaterEqual(len(cases), 6)
        self.assertEqual({c["mode"] for c in cases}, {"gate", "audit", "fix"})

    def test_eval_cases(self):
        for case in _load_jsonl(EVALS / "skill_modes.jsonl"):
            with self.subTest(case=case["id"]), tempfile.TemporaryDirectory() as td:
                base = Path(td)
                _write_files(base, case["files"])
                exp = case["expect"]
                if case["mode"] == "gate":
                    r = sm.run_gate(base)
                    self.assertEqual(r["mode"], "gate")
                    self.assertEqual(r["verdict"], exp["verdict"])
                    self.assertEqual(r["exit_code"], exp["exit_code"])
                    self.assertEqual([f["class"] for f in r["blocking"]], exp["classes"])
                elif case["mode"] == "audit":
                    r = sm.run_audit(base)
                    self.assertEqual(r["mode"], "audit")
                    self.assertEqual(r["skill_version"], "10.0.0")
                    self.assertEqual(sorted({f["class"] for f in r["findings"]}), sorted(exp["classes"]))
                    if exp["classes"]:
                        f = [x for x in r["findings"] if x["class"] == exp["classes"][0]][0]
                        self.assertEqual(f["catalog_id"], exp["catalog_id"])
                        self.assertTrue(f["rule"].startswith(exp["rule_prefix"]))
                        self.assertEqual(f["severity"], exp["severity"])
                        self.assertTrue(f["remediation"].startswith("skill/references/remediation-patterns.md#"))
                else:
                    r = sm.run_fix(base, write=True)
                    self.assertEqual(r["mode"], "fix")
                    self.assertEqual(sorted({x["class"] for x in r["fixes"]}), sorted(exp["fixed_classes"]))
                    self.assertEqual(r["proof_tests"]["rate"], exp["proof_rate"])
                    self.assertEqual(r["new_findings_count"], exp["new_findings"])
                    self.assertEqual(len(r["remaining_critical_high"]), exp["remaining_critical_high"])
                    self.assertEqual(r["exit_code"], 0)
                    for fix in r["fixes"]:
                        self.assertTrue(fix["proof_test"]["before_flagged"])
                        self.assertFalse(fix["proof_test"]["after_flagged"])


class ProofTestTests(unittest.TestCase):
    SECTIONS = re.split(r"^### (V\d\d) ", PROOF_TESTS.read_text(encoding="utf-8"), flags=re.M)[1:]

    def test_all_14_classes_have_a_proof_test(self):
        classes = [c["id"] for c in json.loads((ROOT / "bench" / "vibe" / "classes.json").read_text())["classes"]]
        found = self.SECTIONS[0::2]
        self.assertEqual(found, classes)
        for cls, body in zip(self.SECTIONS[0::2], self.SECTIONS[1::2]):
            with self.subTest(cls=cls):
                rule = re.search(r"Rule: `([^`]+)`", body).group(1)
                self.assertEqual(rule, f"SENT-VIBE-{cls[1:]}")
                for field in ("Input file:", "Expected finding:", "```"):
                    self.assertIn(field, body)

    def test_each_proof_test_input_is_flagged_with_its_rule(self):
        for cls, body in zip(self.SECTIONS[0::2], self.SECTIONS[1::2]):
            with self.subTest(cls=cls), tempfile.TemporaryDirectory() as td:
                rule = re.search(r"Rule: `([^`]+)`", body).group(1)
                filename = re.search(r"Input file: `([^`]+)`", body).group(1)
                code = re.search(r"```[a-z]*\n(.*?)\n```", body, re.S).group(1)
                base = Path(td)
                path = base / filename
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(code, encoding="utf-8")
                result = sm.run_audit(base)
                hits = [f for f in result["findings"] if f["class"] == cls and f["rule"].startswith(rule)]
                self.assertEqual(len(hits), 1, result["findings"])


class ClassCatalogCoverageTests(unittest.TestCase):
    def test_eval_catalog_matches_classes_json(self):
        expected = [{"class": c["id"], "name": c["name"], "catalog_id": c["catalog_id"]}
                    for c in json.loads((ROOT / "bench" / "vibe" / "classes.json").read_text())["classes"]]
        self.assertEqual(_load_jsonl(EVALS / "skill_catalog.jsonl"), expected)

    def test_every_class_maps_to_catalog_and_remediation(self):
        catalog = (ROOT / "skill" / "references" / "vulnerability-catalog.md").read_text(encoding="utf-8")
        remediation = (ROOT / "skill" / "references" / "remediation-patterns.md").read_text(encoding="utf-8")
        for row in _load_jsonl(EVALS / "skill_catalog.jsonl"):
            with self.subTest(cls=row["class"]):
                self.assertIn(row["catalog_id"], catalog)
                self.assertIn(row["catalog_id"], remediation)

    def test_every_class_has_a_skill_severity(self):
        for row in _load_jsonl(EVALS / "skill_catalog.jsonl"):
            self.assertIn(sm.skill_severity(row["class"]), ("critical", "high", "medium"))


class FindingsFlagTests(unittest.TestCase):
    def test_findings_flag_writes_stable_json_and_keeps_scoring_output(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "findings.json"
            plain = subprocess.run([sys.executable, "bench/run_vibebench.py", "--only", "apps"],
                                   cwd=ROOT, capture_output=True, text=True)
            flagged = subprocess.run([sys.executable, "bench/run_vibebench.py", "--only", "apps",
                                      "--findings", str(out)],
                                     cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(plain.returncode, 0, plain.stderr)
            self.assertEqual(flagged.returncode, 0, flagged.stderr)
            self.assertEqual(plain.stdout, flagged.stdout)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["format"], "sentinel-findings-v1")
            self.assertEqual(data["tool"], "sentinel")
            self.assertEqual(data["suites"], ["apps"])
            keys = [(f["file"], f["line"], f["class"], f["rule"], f["raw_class"]) for f in data["findings"]]
            self.assertEqual(keys, sorted(keys))
            self.assertGreater(len(keys), 0)
            for f in data["findings"]:
                self.assertEqual(set(f), {"file", "line", "class", "rule", "raw_class"})


class M3ResultsTests(unittest.TestCase):
    def test_m3_results_matches_result_files(self):
        need = ["m3_audit.json", "m3_fix.json", "m3_skill_scanners.json"]
        paths = [ROOT / "results" / n for n in need]
        if not all(p.exists() for p in paths):
            self.skipTest("M3 result files not present")
        text = make_m3_results.render(*[json.loads(p.read_text(encoding="utf-8")) for p in paths])
        current = (ROOT / "bench" / "M3-RESULTS.md").read_text(encoding="utf-8")
        self.assertEqual(current, text)

    def test_m3_targets_are_met_in_result_files(self):
        need = ["m3_audit.json", "m3_fix.json", "m3_skill_scanners.json"]
        paths = [ROOT / "results" / n for n in need]
        if not all(p.exists() for p in paths):
            self.skipTest("M3 result files not present")
        audit, fix, scanners = [json.loads(p.read_text(encoding="utf-8")) for p in paths]
        self.assertGreaterEqual(audit["score"]["overall"]["recall"], 0.90)
        self.assertGreaterEqual(audit["score"]["overall"]["precision"], 0.85)
        self.assertEqual(fix["totals"]["proof_pass_rate"], 1.0)
        self.assertEqual(fix["totals"]["new_findings_total"], 0)
        self.assertEqual(fix["totals"]["critical_high_before"], fix["totals"]["critical_high_fixed"])
        self.assertTrue(fix["totals"]["all_apps_passed"])
        self.assertEqual(scanners["skillspector"]["high_findings"], 0)
        self.assertEqual(scanners["skillspector"]["directory_scan"]["high_findings"], 0)
        self.assertEqual(scanners["skillspector"]["directory_scan"]["counts"]["high"], 0)
        self.assertTrue(scanners["skillspector"]["directory_scan"]["pass"])
        self.assertEqual(scanners["skill_scanner"]["high_findings"], 0)
        self.assertEqual(scanners["targets"]["skillspector_directory_zero_high"]["value"], 0)
        self.assertTrue(scanners["targets"]["skillspector_directory_zero_high"]["passed"])

    def test_sentinel_is_unchanged_against_frozen_tag(self):
        tag = "v10-rules-frozen"
        check = subprocess.run(["git", "rev-parse", "--verify", "refs/tags/" + tag],
                               cwd=ROOT, capture_output=True, text=True)
        if check.returncode != 0:
            self.skipTest("tag v10-rules-frozen not present")
        # S1 adds agent interfaces under sentinel/ (gate, CLI, MCP, API).
        # S2 unfreezes exactly the detection files needed for the two holdout
        # misses (V07 unscoped update-by-id context and V03 true USING with no
        # WITH CHECK). Everything else in the detection paths stays frozen.
        frozen_paths = ("sentinel/rules", "sentinel/taint.py", "sentinel/vibe",
                        "sentinel/scanner.py", "sentinel/model.py", "sentinel/data")
        diff = subprocess.run(["git", "diff", "--name-only", tag, "--", *frozen_paths],
                              cwd=ROOT, capture_output=True, text=True)
        changed = {line for line in diff.stdout.splitlines() if line.strip()}
        s2_allowed = {
            "sentinel/rules/vibe.py",
            "sentinel/vibe/sql_policy.py",
            "sentinel/taint.py",
            "sentinel/scanner.py",
        }
        # S3 extends stack coverage: SQL sink aliases/framework idioms for
        # Python, PHP/Laravel and Java/Spring, and plain-literal taint handling.
        s3_allowed = {"sentinel/rules/sqli.py"}
        self.assertEqual(set(), changed - s2_allowed - s3_allowed,
                         f"detection logic changed outside the S2/S3 scope against {tag}")

    def test_sentinel_is_frozen_against_v11_tag_when_present(self):
        tag = "v11-rules-frozen"
        check = subprocess.run(["git", "rev-parse", "--verify", "refs/tags/" + tag],
                               cwd=ROOT, capture_output=True, text=True)
        if check.returncode != 0:
            self.skipTest("tag v11-rules-frozen not present yet")
        frozen_paths = ("sentinel/rules", "sentinel/taint.py", "sentinel/vibe",
                        "sentinel/scanner.py", "sentinel/model.py", "sentinel/data")
        diff = subprocess.run(["git", "diff", "--name-only", tag, "--", *frozen_paths],
                              cwd=ROOT, capture_output=True, text=True)
        changed = {line for line in diff.stdout.splitlines() if line.strip()}
        self.assertEqual(set(), changed,
                         f"detection logic changed against frozen tag {tag}")


if __name__ == "__main__":
    unittest.main()
