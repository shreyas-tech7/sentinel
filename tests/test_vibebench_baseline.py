"""bench/vibe/BASELINE.md numbers must equal results/vibebench_baseline.json and
results/headtohead_baseline.json.
"""

import json
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
VIBE = REPO / "bench" / "vibe"
RESULTS = REPO / "results"
CLASSES = [f"V{n:02d}" for n in range(1, 15)]


def parse_tables(markdown: str) -> dict[str, dict]:
    """Parse every Markdown table under a '## heading' into {heading: {row_key: [cells]}}."""
    tables: dict[str, dict] = {}
    current = None
    header = None
    for line in markdown.splitlines():
        if line.startswith("## "):
            current = line[3:].strip()
            tables[current] = {}
            header = None
            continue
        if current is None or not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if set("".join(cells)) <= set("-: "):
            continue
        if header is None:
            header = cells
            continue
        tables[current][cells[0]] = cells
    return tables


def fmt2(v: float) -> str:
    return f"{v:.2f}"


class VibebenchBaseline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = json.loads((RESULTS / "vibebench_baseline.json").read_text(encoding="utf-8"))
        cls.h2h = json.loads((RESULTS / "headtohead_baseline.json").read_text(encoding="utf-8"))
        cls.md = (VIBE / "BASELINE.md").read_text(encoding="utf-8")
        cls.tables = parse_tables(cls.md)

    def _check_suite_table(self, heading: str, suite: dict, columns: list[str]):
        table = self.tables[heading]
        for c in CLASSES:
            m = suite["per_class"][c]
            row = table[c]
            expected = [c, str(m["n"]), str(m["tp"]), str(m["fp"]), str(m["fn"]),
                        fmt2(m["precision"]), fmt2(m["recall"]), fmt2(m["f1"])]
            with self.subTest(heading=heading, cls=c):
                self.assertEqual(expected, row[:len(columns)])
        o = suite["overall"]
        expected = ["total", str(suite["labels"]), str(o["tp"]), str(o["fp"]), str(o["fn"]),
                    fmt2(o["precision"]), fmt2(o["recall"]), fmt2(o["f1"])]
        with self.subTest(heading=heading, row="total"):
            self.assertEqual(expected, table["total"])

    def test_sentinel_fixtures_table_equals_json(self):
        self._check_suite_table("SENTINEL 4.1.0 on fixtures",
                                self.base["sentinel"]["fixtures"], ["class", "labels", "TP", "FP", "FN", "P", "R", "F1"])

    def test_sentinel_apps_table_equals_json(self):
        self._check_suite_table("SENTINEL 4.1.0 on apps",
                                self.base["sentinel"]["apps"], ["class", "labels", "TP", "FP", "FN", "P", "R", "F1"])

    def test_headtohead_recall_tables_equal_json(self):
        tools = ["sentinel"] + [t for t in ("semgrep", "gitleaks", "osv") if t in self.h2h["tools"]]
        for suite, heading in (("fixtures", "Head-to-head recall per class, fixtures"),
                               ("apps", "Head-to-head recall per class, apps")):
            table = self.tables[heading]
            for c in CLASSES:
                row = self.h2h["headtohead"][suite][c]
                expected = [c] + [fmt2(row.get(t, 0.0)) for t in tools]
                with self.subTest(heading=heading, cls=c):
                    self.assertEqual(expected, table[c])
            overall = self.h2h["headtohead"]["overall"][suite]
            expected = ["total"] + [fmt2(overall.get(t, 0.0)) for t in tools]
            with self.subTest(heading=heading, row="total"):
                self.assertEqual(expected, table["total"])

    def test_overall_table_equals_json(self):
        table = self.tables["Head-to-head overall"]
        tools = ["sentinel"] + [t for t in ("semgrep", "gitleaks", "osv") if t in self.h2h["tools"]]
        names = {"sentinel": "SENTINEL 4.1.0", "semgrep": "Semgrep", "gitleaks": "Gitleaks", "osv": "osv-scanner"}
        for t in tools:
            if t == "sentinel":
                fx = self.base["sentinel"]["fixtures"]["overall"]
                ap = self.base["sentinel"]["apps"]["overall"]
            else:
                fx = self.h2h["tools"][t]["fixtures"]["overall"]
                ap = self.h2h["tools"][t]["apps"]["overall"]
            expected = [names[t],
                        str(fx["tp"]), str(fx["fp"]), str(fx["fn"]),
                        fmt2(fx["precision"]), fmt2(fx["recall"]), fmt2(fx["f1"]),
                        str(ap["tp"]), str(ap["fp"]), str(ap["fn"]),
                        fmt2(ap["precision"]), fmt2(ap["recall"]), fmt2(ap["f1"])]
            with self.subTest(tool=t):
                self.assertEqual(expected, table[names[t]])

    def test_baseline_is_exact_rendering_of_json(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("make_baseline", VIBE / "make_baseline.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(mod.build_markdown(self.base, self.h2h), self.md)

    def test_no_number_in_baseline_missing_from_json_round_trip(self):
        # Every numeric cell in every table parses as a number.
        for heading, rows in self.tables.items():
            for key, cells in rows.items():
                for cell in cells[1:]:
                    with self.subTest(heading=heading, row=key, cell=cell):
                        self.assertRegex(cell, r"^-?\d+(\.\d+)?$")

    def test_sentinel_cannot_report_classes_score_zero_recall(self):
        cmap = self.base["meta"]["sentinel_to_vibe"]
        reportable = {c for classes in cmap.values() if classes for c in classes}
        fx = self.base["sentinel"]["fixtures"]["per_class"]
        for c in CLASSES:
            if c not in reportable:
                with self.subTest(cls=c):
                    self.assertEqual(0.0, fx[c]["recall"])
                    self.assertEqual(0.0, fx[c]["tp"])


if __name__ == "__main__":
    unittest.main()
