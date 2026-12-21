"""S3 stack coverage: new stacks, true positives and clean look-alikes."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from sentinel.scanner import scan_path
from sentinel.taint import build_context

REPO = Path(__file__).resolve().parent.parent
STACKS = REPO / "bench" / "stacks"
APPS = STACKS / "apps"

EXPECTED = {
    "s3-01": {
        "stack": "python-flask",
        "vulnerable": {"app.py": {"sql_injection", "ssrf"}},
        "clean": ["lookalike.py"],
    },
    "s3-02": {
        "stack": "php-laravel",
        "vulnerable": {"routes/web.php": {"sql_injection", "command_injection"}},
        "clean": ["app/Http/Controllers/SafeReportController.php"],
    },
    "s3-03": {
        "stack": "java-spring",
        "vulnerable": {
            "src/main/java/com/example/lostfound/ItemController.java": {
                "sql_injection",
                "path_traversal",
            }
        },
        "clean": ["src/main/java/com/example/lostfound/SafeItemController.java"],
    },
    "s3-04": {
        "stack": "go-nethttp",
        "vulnerable": {"main.go": {"sql_injection", "command_injection"}},
        "clean": ["safe_handlers.go"],
    },
}


def scan_app(app: str) -> list:
    findings, _ = scan_path(APPS / app, ())
    return findings


class TestS3StackApps(unittest.TestCase):
    def test_stack_registry_has_at_least_five_stacks(self):
        data = json.loads((STACKS / "stacks.json").read_text(encoding="utf-8"))
        stacks = data["stacks"]
        self.assertGreaterEqual(len(stacks), 5)
        ids = {s["id"] for s in stacks}
        self.assertIn("nextjs-supabase", ids)
        for stack in stacks:
            with self.subTest(stack=stack["id"]):
                self.assertTrue(stack["apps"])
                if stack["id"] != "nextjs-supabase":
                    self.assertGreaterEqual(len(stack["clean_lookalikes"]), 1)
                    for rel in stack["clean_lookalikes"]:
                        self.assertTrue((REPO / rel).is_file(), rel)
                        self.assertIn("/apps/", rel)

    def test_new_stack_apps_flag_true_positives(self):
        for app, spec in EXPECTED.items():
            findings = scan_app(app)
            for rel, classes in spec["vulnerable"].items():
                got = {f.vuln_class for f in findings if f.file == rel}
                for cls in classes:
                    with self.subTest(app=app, file=rel, cls=cls):
                        self.assertIn(cls, got, [(f.file, f.line, f.rule_id, f.vuln_class) for f in findings])

    def test_clean_lookalike_files_stay_clean(self):
        for app, spec in EXPECTED.items():
            findings = scan_app(app)
            for rel in spec["clean"]:
                with self.subTest(app=app, file=rel):
                    hits = [(f.line, f.rule_id, f.vuln_class, f.message)
                            for f in findings if f.file == rel]
                    self.assertEqual([], hits)


class TestS3RuleCoverage(unittest.TestCase):
    def test_python_cursor_alias_is_covered(self):
        from sentinel.rules import sqli
        vuln = ('q = request.args.get("q")\n'
                'cur = conn.cursor()\n'
                'cur.execute(f"SELECT * FROM tools WHERE name LIKE \'%{q}%\'")\n')
        ctx = build_context("app.py", "py", vuln)
        self.assertTrue(any(sqli.RULE.check(ctx, i, line) for i, line in enumerate(ctx.lines)))
        clean = ('status = request.args.get("status")\n'
                 'cur = conn.cursor()\n'
                 'cur.execute("SELECT * FROM tools WHERE status = ?", (status,))\n')
        ctx = build_context("lookalike.py", "py", clean)
        self.assertFalse(any(sqli.RULE.check(ctx, i, line) for i, line in enumerate(ctx.lines)))

    def test_php_laravel_source_and_db_select_sink_are_covered(self):
        from sentinel.rules import sqli
        vuln = ("<?php\n$term = $request->query('term');\n"
                "$rows = DB::select(\"SELECT id FROM screenings WHERE title LIKE '%$term%'\");\n")
        ctx = build_context("routes/web.php", "php", vuln)
        self.assertTrue(any(sqli.RULE.check(ctx, i, line) for i, line in enumerate(ctx.lines)))
        clean = ("<?php\n$term = $request->query('term');\n"
                 "$rows = DB::select('SELECT id FROM screenings WHERE title = ?', [$term]);\n")
        ctx = build_context("SafeReportController.php", "php", clean)
        self.assertFalse(any(sqli.RULE.check(ctx, i, line) for i, line in enumerate(ctx.lines)))

    def test_java_jdbc_template_sink_is_covered(self):
        from sentinel.rules import sqli
        vuln = ("@GetMapping(\"/items\")\n"
                "public List<Map<String, Object>> items(@RequestParam String status) {\n"
                "    String query = \"SELECT id FROM lost_items WHERE status = '\" + status + \"'\";\n"
                "    return jdbcTemplate.queryForList(query);\n}\n")
        ctx = build_context("ItemController.java", "java", vuln)
        self.assertTrue(any(sqli.RULE.check(ctx, i, line) for i, line in enumerate(ctx.lines)))
        clean = ("@GetMapping(\"/items\")\n"
                 "public List<Map<String, Object>> items(@RequestParam String status) {\n"
                 "    return jdbcTemplate.queryForList(\"SELECT id FROM lost_items WHERE status = ?\", status);\n}\n")
        ctx = build_context("SafeItemController.java", "java", clean)
        self.assertFalse(any(sqli.RULE.check(ctx, i, line) for i, line in enumerate(ctx.lines)))

    def test_plain_string_prose_does_not_propagate_taint(self):
        # A tainted variable named status must not taint "https://status.example.com/..."
        code = ('status = request.args.get("status")\n'
                'resp = requests.get("https://status.example.com/health", timeout=3)\n'
                'msg = f"checking {status}"\n')
        ctx = build_context("lookalike.py", "py", code)
        self.assertNotIn("resp", ctx.var_kinds)
        self.assertIn("msg", ctx.var_kinds)


class TestS3Results(unittest.TestCase):
    def test_s3_checks_meet_targets(self):
        checks = json.loads((REPO / "results" / "s3_checks.json").read_text(encoding="utf-8"))
        for name, target in checks["targets"].items():
            self.assertTrue(target["passed"], name)
        self.assertLess(checks["gate"]["max_seconds"], 10.0)
        self.assertTrue(checks["unit_tests"]["ok"], checks["unit_tests"])
        self.assertTrue(checks["validation_tests"]["ok"], checks["validation_tests"])
        self.assertEqual(0, checks["vibebench_dev_exit"])
        self.assertEqual(33, checks["baseline"]["vibebench_holdout_meta"]["labels"])
        self.assertGreaterEqual(checks["after"]["meta"]["stacks"], 5)
        self.assertGreaterEqual(checks["after"]["meta"]["apps"], 5)

    def test_holdout_per_stack_counts_and_clean_lookalikes(self):
        vibe = json.loads((REPO / "results" / "vibebench_holdout.json").read_text(encoding="utf-8"))
        ids = vibe["meta"]["stack_ids"]
        self.assertGreaterEqual(len(ids), 5)
        o = vibe["sentinel"]["apps"]["overall"]
        sums = {
            "tp": sum(vibe["stacks"][sid]["sentinel"]["overall"]["tp"] for sid in ids),
            "fp": sum(vibe["stacks"][sid]["sentinel"]["overall"]["fp"] for sid in ids),
            "fn": sum(vibe["stacks"][sid]["sentinel"]["overall"]["fn"] for sid in ids),
        }
        self.assertEqual({"tp": o["tp"], "fp": o["fp"], "fn": o["fn"]}, sums)
        self.assertGreaterEqual(o["recall"], 0.90)
        self.assertGreaterEqual(o["precision"], 0.95)
        self.assertEqual([], vibe["misses"])
        for spec in json.loads((STACKS / "stacks.json").read_text(encoding="utf-8"))["stacks"]:
            info = vibe["stacks"][spec["id"]]
            if spec["id"] != "nextjs-supabase":
                st = info["sentinel"]["overall"]
                self.assertGreaterEqual(st["tp"], 1, spec["id"])
                self.assertEqual(0, st["fn"], spec["id"])
                self.assertGreaterEqual(len(info["clean_lookalikes"]), 1, spec["id"])
                for entry in info["clean_lookalikes"]:
                    self.assertEqual([], entry["findings"], entry["file"])

    def test_readme_headline_has_one_stack_phrase(self):
        headline = (REPO / "README.md").read_text(encoding="utf-8").splitlines()[2]
        self.assertEqual(1, headline.count("across 5 stacks"), headline)
        self.assertNotIn("stacks across", headline)
        self.assertIn("; precision ", headline)

    def test_headtohead_four_tools_ratio_and_stack_labels(self):
        h2h = json.loads((REPO / "results" / "headtohead_holdout.json").read_text(encoding="utf-8"))
        for tool in ("semgrep", "gitleaks", "osv", "trufflehog"):
            self.assertIn(tool, h2h["tools"])
        self.assertGreaterEqual(h2h["comparison"]["recall_ratio"], 3.0)
        self.assertTrue(h2h["comparison"]["sentinel_at_least_3x_tools"])
        for sid in h2h["meta"]["stack_ids"]:
            for tool in ("semgrep", "gitleaks", "osv", "trufflehog"):
                self.assertIn(tool, h2h["stacks"][sid]["tools"])
        import subprocess
        proc = subprocess.run(["python3", "bench/stacks/build_agreed.py", "--check"], cwd=REPO,
                              capture_output=True, text=True)
        self.assertEqual(0, proc.returncode, proc.stdout + proc.stderr)
        for app in EXPECTED:
            data = json.loads((STACKS / "labels" / f"{app}.json").read_text(encoding="utf-8"))
            self.assertTrue(data["certified"])
            self.assertEqual("agreement", data["certified_by"])
            self.assertGreaterEqual(len(data["labels"]), 1)


if __name__ == "__main__":
    unittest.main()
