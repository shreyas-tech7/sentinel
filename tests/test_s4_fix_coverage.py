"""S4 fix coverage, proof tests per class, and the proof-failure guard.

These tests are written before the new fixers so the proof cut is real:
they fail on the unfixed tree and pass after the fixer work.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
import skill_modes as sm  # noqa: E402
from sentinel import fix as sf  # noqa: E402
from sentinel.scanner import scan_path  # noqa: E402

PROOF_TESTS = ROOT / "skill" / "proof-tests.md"
STACK_APPS = ROOT / "bench" / "stacks" / "apps"

CORE_FIXTURES = {
    "sql_injection": (
        "app.py",
        'from flask import Flask, request\n\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    q = request.args.get("q", "")\n    cur.execute(f"SELECT id FROM tools WHERE name LIKE \'%{q}%\'")\n',
    ),
    "command_injection": (
        "web.php",
        "<?php\nRoute::get('/ping', function (Request $request) {\n    $host = $request->query('host');\n    $out = shell_exec('ping -c 1 ' . $host);\n    return response()->json(['output' => $out]);\n});\n",
    ),
    "path_traversal": (
        "ItemController.java",
        'package com.example;\nimport java.io.File;\nimport java.io.IOException;\nimport org.springframework.web.bind.annotation.GetMapping;\nimport org.springframework.web.bind.annotation.RequestParam;\nimport org.springframework.web.bind.annotation.RestController;\n@RestController\npublic class ItemController {\n    @GetMapping("/exports")\n    public String export(@RequestParam String fileName) throws IOException {\n        File file = new File("/srv/reports/" + fileName);\n        return file.getAbsolutePath();\n    }\n}\n',
    ),
    "ssrf": (
        "app.py",
        'import requests\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n@app.get("/status")\ndef status():\n    url = request.args.get("url", "https://status.example.com/health")\n    resp = requests.get(url, timeout=3)\n    return resp.text\n',
    ),
    "xss": (
        "page.php",
        "<?php\n$name = $_GET['name'];\necho $name;\n",
    ),
    "insecure_deserialization": (
        "load.py",
        "import pickle\nfrom flask import request\n\ndef load():\n    return pickle.loads(request.data)\n",
    ),
    "hardcoded_secrets": (
        "config.py",
        'from flask import Flask\napp = Flask(__name__)\napi_key = "live-secret-value-12345"\n',
    ),
}


def _proof_sections() -> dict[str, dict]:
    text = PROOF_TESTS.read_text(encoding="utf-8")
    parts = re.split(r"^### (V\d\d) ", text, flags=re.M)[1:]
    out = {}
    for cls, body in zip(parts[0::2], parts[1::2]):
        filename = re.search(r"Input file: `([^`]+)`", body).group(1)
        code = re.search(r"```[a-z]*\n(.*?)\n```", body, re.S).group(1) + "\n"
        out[cls] = {"file": filename, "code": code}
    return out


def _run_scan(root: Path) -> list:
    findings, _ = scan_path(root, ())
    return findings


class S4FixerCoverageTests(unittest.TestCase):
    def test_every_v_class_has_a_fixer_in_both_fix_modes(self):
        expected = {f"V{i:02d}" for i in range(1, 15)}
        self.assertEqual(expected - set(sm.FIXERS), set())
        self.assertEqual(expected - set(sf.FIXERS), set())

    def test_every_core_class_has_a_fixer_in_both_fix_modes(self):
        expected = set(sm.CORE_CLASS_META)
        self.assertEqual(expected, {c for c in expected if c in sm.FIXERS})
        self.assertEqual(expected, {c for c in expected if c in sf.FIXERS})

    def test_each_v_class_proof_fixture_fails_before_and_passes_after_fix(self):
        for cls, item in _proof_sections().items():
            with self.subTest(cls=cls), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                path = root / item["file"]
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(item["code"], encoding="utf-8")
                audit = sm.run_audit(root)
                hits = [f for f in audit["findings"] if f["class"] == cls]
                self.assertTrue(hits, f"{cls}: proof input not flagged")
                finding = hits[0]
                before = _run_scan(root)
                self.assertTrue(any(
                    sm._finding_matches_class(f.vuln_class, cls) for f in before
                ), f"{cls}: scanner does not flag the input")
                fixer = sm.FIXERS[cls]
                new_text, patch = fixer(item["code"], finding)
                self.assertNotEqual(new_text, item["code"])
                self.assertTrue(patch)
                proof = sm._proof_test(root, item["file"], cls, item["code"], new_text)
                self.assertTrue(proof["ran"], proof)
                self.assertTrue(proof["pass"], proof)

    def test_each_core_class_fixture_fails_before_and_passes_after_fix(self):
        for cls, (name, code) in CORE_FIXTURES.items():
            with self.subTest(cls=cls), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                path = root / name
                path.write_text(code, encoding="utf-8")
                audit = sm.run_audit(root)
                hits = [f for f in audit["findings"] if f["class"] == cls]
                self.assertTrue(hits, f"{cls}: fixture not flagged: {audit['findings']}")
                finding = hits[0]
                fixer = sm.FIXERS[cls]
                new_text, patch = fixer(code, finding)
                self.assertNotEqual(new_text, code)
                self.assertTrue(patch)
                proof = sm._proof_test(root, name, cls, code, new_text)
                self.assertTrue(proof["ran"], proof)
                self.assertTrue(proof["pass"], proof)

    def test_fix_output_is_valid_python_and_php_source(self):
        for cls in ("sql_injection", "ssrf", "insecure_deserialization", "hardcoded_secrets"):
            with self.subTest(cls=cls), tempfile.TemporaryDirectory() as td:
                name, code = CORE_FIXTURES[cls]
                root = Path(td)
                (root / name).write_text(code, encoding="utf-8")
                hits = [f for f in sm.run_audit(root)["findings"] if f["class"] == cls]
                self.assertTrue(hits)
                new_text, _patch = sm.FIXERS[cls](code, hits[0])
                compile(new_text, name, "exec")
        name, code = CORE_FIXTURES["command_injection"]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / name).write_text(code, encoding="utf-8")
            hits = [f for f in sm.run_audit(root)["findings"] if f["class"] == "command_injection"]
            self.assertTrue(hits)
            new_text, _patch = sm.FIXERS["command_injection"](code, hits[0])
        self.assertNotIn("escapeshellarg($out)", new_text)
        self.assertIn("$out = shell_exec('ping -c 1 ' . escapeshellarg($host))", new_text)
        self.assertNotRegex(new_text, r"escapeshellarg\([^)]*\)\s*=")

    def test_all_stack_apps_fix_every_core_finding_with_proof(self):
        for app in ("s3-01", "s3-02", "s3-03", "s3-04"):
            with self.subTest(app=app), tempfile.TemporaryDirectory() as td:
                dst = Path(td) / app
                shutil.copytree(STACK_APPS / app, dst)
                before = sm.run_audit(dst)
                before_ch = [f for f in before["findings"] if f["severity"] in ("critical", "high")]
                self.assertGreaterEqual(len(before_ch), 2, f"{app}: core findings are not classified")
                result = sm.run_fix(dst, write=True)
                self.assertEqual(0, result["exit_code"], result["unfixed"])
                self.assertEqual(len(result["fixes"]), len(before_ch))
                self.assertEqual(result["proof_tests"]["passed"], len(result["fixes"]))
                self.assertEqual(0, result["new_findings_count"])
                self.assertEqual([], result["remaining_critical_high"])
                self.assertTrue(all(f["proof_test"]["ran"] for f in result["fixes"]))
                self.assertTrue(all(f["proof_test"]["pass"] for f in result["fixes"]))

    def test_cli_fix_module_handles_core_stack_app(self):
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td) / "s3-02"
            shutil.copytree(STACK_APPS / "s3-02", dst)
            result = sf.run_fix(dst, write=True)
            self.assertEqual(0, result["exit_code"], result["unfixed"])
            self.assertEqual(2, len(result["fixes"]))
            self.assertEqual(2, result["proof_tests"]["passed"])
            self.assertEqual([], result["remaining_critical_high"])

    def test_fix_never_marks_fixed_when_proof_cannot_run(self):
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td) / "s3-01"
            shutil.copytree(STACK_APPS / "s3-01", dst)
            before_text = (dst / "app.py").read_text(encoding="utf-8")
            with mock.patch.object(sm, "_proof_test", side_effect=RuntimeError("scanner unavailable")):
                result = sm.run_fix(dst, write=True)
            self.assertEqual(1, result["exit_code"])
            self.assertEqual([], result["fixes"])
            self.assertEqual(2, len(result["unfixed"]))
            self.assertFalse(result["all_critical_high_fixed"])
            self.assertTrue(all("proof" in u["reason"] for u in result["unfixed"]))
            self.assertEqual(before_text, (dst / "app.py").read_text(encoding="utf-8"))
            self.assertEqual(2, len(result["remaining_critical_high"]))

    def test_fix_ignores_proof_result_that_did_not_run(self):
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td) / "s3-01"
            shutil.copytree(STACK_APPS / "s3-01", dst)
            before_text = (dst / "app.py").read_text(encoding="utf-8")
            with mock.patch.object(sm, "_proof_test", return_value={
                "ran": False, "pass": False, "error": "scan failed",
            }):
                result = sm.run_fix(dst, write=True)
            self.assertEqual([], result["fixes"])
            self.assertEqual(2, len(result["unfixed"]))
            self.assertEqual(before_text, (dst / "app.py").read_text(encoding="utf-8"))

    def test_cli_fix_module_guards_proof_failure(self):
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td) / "s3-01"
            shutil.copytree(STACK_APPS / "s3-01", dst)
            before_text = (dst / "app.py").read_text(encoding="utf-8")
            with mock.patch.object(sf, "_proof_test", side_effect=RuntimeError("scanner unavailable")):
                result = sf.run_fix(dst, write=True)
            self.assertEqual([], result["fixes"])
            self.assertEqual(2, len(result["unfixed"]))
            self.assertEqual(1, result["exit_code"])
            self.assertEqual(before_text, (dst / "app.py").read_text(encoding="utf-8"))

    def test_fix_touches_only_the_flagged_file_and_keeps_tests(self):
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td) / "s3-01"
            shutil.copytree(STACK_APPS / "s3-01", dst)
            test_file = dst / "tests" / "test_smoke.py"
            test_file.parent.mkdir()
            test_file.write_text("def test_ok():\n    assert True\n", encoding="utf-8")
            before = {p.relative_to(dst).as_posix(): p.read_text(encoding="utf-8")
                      for p in dst.rglob("*") if p.is_file()}
            result = sm.run_fix(dst, write=True)
            self.assertEqual(0, result["exit_code"], result["unfixed"])
            after = {p.relative_to(dst).as_posix(): p.read_text(encoding="utf-8")
                     for p in dst.rglob("*") if p.is_file()}
            self.assertTrue(test_file.is_file())
            self.assertEqual(before["tests/test_smoke.py"], after["tests/test_smoke.py"])
            changed = {k for k in before if before[k] != after.get(k)}
            self.assertEqual({"app.py"}, changed)
            self.assertTrue(result["fix_scope_ok"])

    def test_holdout_fix_covers_all_eight_apps_and_stacks(self):
        data = json.loads((ROOT / "results" / "vibebench_holdout.json").read_text(encoding="utf-8"))
        fx = data["fix"]
        self.assertEqual(8, fx["totals"]["apps"])
        self.assertTrue(fx["totals"]["all_apps_passed"])
        self.assertEqual(fx["totals"]["critical_high_before"], fx["totals"]["critical_high_fixed"])
        self.assertEqual(fx["totals"]["proof_tests_passed"], fx["totals"]["proof_tests_total"])
        self.assertEqual(0, fx["totals"]["new_findings_total"])
        self.assertEqual(set(data["meta"]["app_ids"]), set(fx["apps"]))
        for app, info in fx["apps"].items():
            self.assertTrue(info["critical_high_before"] >= 2, app)
            self.assertTrue(info["proof_tests_total"] == info["critical_high_before"], app)
            self.assertTrue(all(f["proof_test"]["pass"] for f in info["fixes"]), app)


if __name__ == "__main__":
    unittest.main()
