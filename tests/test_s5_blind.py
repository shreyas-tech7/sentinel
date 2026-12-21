"""S5 blind holdout structure, label hash, blind proof, scores and docs."""

from __future__ import annotations

import hashlib
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
BLIND = ROOT / "bench" / "s5_blind"
LABELS = BLIND / "labels" / "labels.json"
OLD_STACKS = {"nextjs-supabase", "python-flask", "php-laravel", "java-spring", "go-nethttp"}


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class S5BlindHoldoutTests(unittest.TestCase):
    def setUp(self) -> None:
        self.labels = load(LABELS)
        self.s5 = load(RESULTS / "s5_blind.json")
        self.base = load(RESULTS / "s5_baseline.json")
        self.after = load(RESULTS / "s5_after.json")
        self.tools = load(RESULTS / "s5_tools.json")
        self.base_meta = load(RESULTS / "s5_baseline_meta.json")

    def test_blind_holdout_has_10_apps_5_stacks_2_per_stack_and_2_new_stacks(self) -> None:
        self.assertEqual(self.s5["meta"]["apps"], 10)
        self.assertEqual(len(self.labels["apps"]), 10)
        self.assertEqual(len(set(self.labels["apps"])), 10)
        self.assertGreaterEqual(self.s5["meta"]["stacks"], 5)
        self.assertEqual(sum(len(v) for v in self.labels["stacks"].values()), 10)
        self.assertGreaterEqual(len(self.labels["stacks"]), 5)
        self.assertTrue(all(len(v) >= 2 for v in self.labels["stacks"].values()))
        self.assertEqual(self.s5["meta"]["stack_counts"], {k: len(v) for k, v in self.labels["stacks"].items()})
        self.assertGreaterEqual(len(self.s5["meta"]["new_stacks"]), 2)
        self.assertTrue(set(self.s5["meta"]["new_stacks"]).isdisjoint(OLD_STACKS))
        for app in self.labels["apps"]:
            self.assertTrue((BLIND / "apps" / app).is_dir(), app)
            self.assertTrue(any((BLIND / "apps" / app).rglob("*")), app)

    def test_labels_are_critical_high_and_have_clean_lookalikes(self) -> None:
        self.assertEqual(len(self.labels["labels"]), 28)
        self.assertGreaterEqual(len(self.labels["clean_lookalikes"]), 10)
        for rel in self.labels["clean_lookalikes"]:
            self.assertTrue((ROOT / rel).is_file(), rel)
        for item in self.labels["labels"]:
            p = ROOT / item["file"]
            self.assertTrue(p.is_file(), item["file"])
            lines = p.read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(lines), item["line"], item)
            self.assertLessEqual(item["line"], len(lines), item)
            self.assertIn(item["severity"], ("critical", "high"), item)
            self.assertTrue(item.get("catalog_id", "").startswith("SENT-"), item)
        clean_set = set(self.labels["clean_lookalikes"])
        self.assertEqual(len(clean_set), len(self.labels["clean_lookalikes"]))

    def test_label_hash_and_blind_baseline_proof(self) -> None:
        digest = hashlib.sha256(LABELS.read_bytes()).hexdigest()
        self.assertEqual(digest, self.s5["blind"]["labels_sha256"])
        self.assertEqual(digest, self.base["labels_sha256"])
        self.assertEqual(digest, self.after["labels_sha256"])
        self.assertTrue(self.labels["created_after_baseline_scan"])
        self.assertFalse(self.base_meta["labels_present_before_scan"])
        self.assertFalse(self.base_meta["labels_opened_before_scan"])
        self.assertEqual(self.s5["blind"]["labels_present_before_scan"], False)
        self.assertEqual(self.s5["blind"]["labels_opened_before_scan"], False)
        self.assertEqual(self.s5["blind"]["baseline_scan_command"], self.base_meta["command"])
        self.assertEqual(self.base["command"], self.base_meta["command"])
        self.assertIn("python -m sentinel scan bench/s5_blind/apps", self.after["command"])
        self.assertTrue((RESULTS / "s5_baseline_raw.json").is_file())
        self.assertTrue((RESULTS / "s5_after_raw.json").is_file())
        self.assertEqual(self.labels["baseline_scan_finished_utc"], self.base_meta["finished_utc"])
        self.assertFalse((BLIND / "apps" / "labels").exists())

    def test_scores_meet_targets_and_baseline_after_match(self) -> None:
        sb = self.base["score"]["overall"]
        sa = self.after["score"]["overall"]
        self.assertGreaterEqual(sa["recall"], 0.90)
        self.assertGreaterEqual(sa["precision"], 0.95)
        self.assertEqual(sa["tp"] + sa["fn"], len(self.labels["labels"]))
        self.assertEqual(sum(v["tp"] for v in self.after["score"]["per_stack"].values()), sa["tp"])
        self.assertEqual(sum(v["fp"] for v in self.after["score"]["per_stack"].values()), sa["fp"])
        self.assertEqual(sum(v["fn"] for v in self.after["score"]["per_stack"].values()), sa["fn"])
        self.assertEqual(sb["tp"] + sb["fn"], len(self.labels["labels"]))
        self.assertEqual(sb, sa)
        self.assertEqual(self.after["score"]["false_positives"], [])
        self.assertEqual(self.after["score"]["misses"], [])
        self.assertEqual(self.s5["clean_lookalike_hits"], [])

    def test_combined_free_tools_and_sentinel_multiple(self) -> None:
        self.assertEqual(set(self.tools["tools"]), {"semgrep", "gitleaks", "osv", "trufflehog"})
        n = len(self.labels["labels"])
        for name, info in self.tools["tools"].items():
            o = info["overall"]
            self.assertEqual(o["tp"] + o["fn"], n, name)
            self.assertGreaterEqual(info["predictions"], 0, name)
        comb = self.tools["combined"]["overall"]
        self.assertEqual(comb["tp"] + comb["fn"], n)
        sr = self.after["score"]["overall"]["recall"]
        cr = comb["recall"]
        self.assertGreater(cr, 0)
        self.assertGreaterEqual(sr, 3 * cr)
        self.assertTrue(self.tools["comparison"]["sentinel_at_least_3x_tools"])
        self.assertGreaterEqual(self.tools["comparison"]["recall_ratio"], 3.0)
        self.assertEqual(self.tools["comparison"], self.s5["comparison"])

    def test_gate_and_results_commands(self) -> None:
        self.assertLess(self.s5["gate"]["seconds"], 10.0)
        self.assertTrue(self.s5["gate"]["under_10_seconds"])
        self.assertIn("sentinel gate bench/s5_blind/apps", self.s5["gate"]["command"])
        self.assertTrue(self.base["command"])
        self.assertTrue(self.after["command"])
        self.assertTrue(all(v["passed"] for v in self.s5["targets"].values()))
        self.assertTrue(self.s5["unit_tests"]["ok"])
        self.assertTrue(self.s5["validation_tests"]["ok"])

    def test_s5_frozen_rules_and_detection_hashes(self) -> None:
        fr = self.s5["frozen_rules"]
        self.assertTrue(fr["passed"])
        self.assertEqual(fr["changed_after_tag"], [])
        manifest = load(RESULTS / "s4_frozen_rules.json")
        self.assertGreater(len(manifest["files"]), 0)
        for rel, digest in manifest["files"].items():
            self.assertEqual(hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_readme_benchmarks_release_and_finish_check(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        lines = {}
        for line in readme.splitlines():
            m = re.match(r"^- ([^:]+): (.*)$", line)
            if m:
                lines.setdefault(m.group(1), m.group(2))
        for key, want in self.s5["readme_values"].items():
            self.assertEqual(lines.get(key), want, key)
        bench = (ROOT / "BENCHMARKS.md").read_text(encoding="utf-8")
        self.assertIn("<!-- S5-BLIND-START -->", bench)
        self.assertIn("<!-- S5-BLIND-END -->", bench)
        block = bench.split("<!-- S5-BLIND-START -->", 1)[1].split("<!-- S5-BLIND-END -->", 1)[0]
        self.assertIn(self.s5["blind"]["labels_sha256"], block)
        self.assertIn("python scripts/run_s5_checks.py", block)
        self.assertIn("2 apps per stack", block)
        self.assertIn(self.s5["blind"]["baseline_scan_command"], block)
        self.assertIn("0 detection files changed after `v11-rules-frozen`", block)
        self.assertIn("0 findings", block)
        release = (ROOT / "docs" / "RELEASE-v11.md").read_text(encoding="utf-8")
        for heading in ("What v11 adds over v10", "S5 blind holdout", "Fix coverage",
                        "Gate time", "Known limits", "Upgrade steps"):
            self.assertIn("## " + heading, release)
        self.assertIn(self.s5["blind"]["labels_sha256"], release)
        self.assertIn("2 apps per stack", release)
        self.assertIn(f"{self.s5['meta']['apps']}-app S5 blind holdout", release)
        self.assertIn(self.s5["blind"]["baseline_scan_command"], release)
        self.assertIn(self.after["command"], release)
        for app in self.labels["apps"]:
            self.assertIn(app, release)
        fc = (ROOT / "scripts" / "finish_check_v11.py").read_text(encoding="utf-8")
        self.assertIn("S5 blind holdout", fc)
        self.assertIn("check_readme_s5", fc)
        self.assertTrue((ROOT / "scripts" / "run_s5_checks.py").is_file())


if __name__ == "__main__":
    unittest.main()
