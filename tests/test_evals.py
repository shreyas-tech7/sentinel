"""evals/cases.jsonl: a corpus file and the exact set of classes SENTINEL must report for it."""

import json
import unittest
from pathlib import Path

from sentinel.scanner import scan_path

REPO = Path(__file__).resolve().parent.parent


class EvalCases(unittest.TestCase):
    def setUp(self):
        lines = (REPO / "evals" / "cases.jsonl").read_text().splitlines()
        self.cases = [json.loads(line) for line in lines if line.strip()]

    def test_case_count_and_ids(self):
        self.assertGreaterEqual(len(self.cases), 5)
        self.assertLessEqual(len(self.cases), 10)
        ids = [c["id"] for c in self.cases]
        self.assertEqual(len(ids), len(set(ids)))

    def test_each_case_reports_exactly_the_expected_classes(self):
        for case in self.cases:
            with self.subTest(case=case["id"]):
                findings, _ = scan_path(REPO / case["input"], ())
                got = {f.vuln_class for f in findings}
                self.assertEqual(set(case["expect_classes"]), got)


if __name__ == "__main__":
    unittest.main()
