"""Gauntlet-interface mutator tests."""

import json
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

from bench.gauntlet.local_mutator import (
    TECHNIQUE_FNS,
    mutate,
)
from sentinel.scanner import scan_path


class TestMutator(unittest.TestCase):
    SAMPLE = REPO / "bench/corpus/sql_injection/sqli_php_mysqli_01.php"

    def test_all_techniques_registered(self):
        for t in ("source-indirection", "source-indirection-2", "dead-interlude",
                  "identifier-rename", "comment-noise"):
            self.assertIn(t, TECHNIQUE_FNS)

    def test_manifest_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = mutate(self.SAMPLE, Path(tmp), 42,
                              ["source-indirection", "dead-interlude"])
            self.assertTrue(all(k in manifest[0] for k in
                                ("source", "variant", "technique", "seed",
                                 "sha256_source", "sha256_variant")))
            for record in manifest:
                self.assertTrue(Path(record["variant"]).exists())
            self.assertTrue((Path(tmp) / "manifest.json").exists())

    def test_deterministic(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            mutate(self.SAMPLE, Path(a), 42, ["identifier-rename", "comment-noise"])
            mutate(self.SAMPLE, Path(b), 42, ["identifier-rename", "comment-noise"])
            fa = sorted(p.read_bytes() for p in Path(a).glob("*.*") if p.suffix != ".json")
            fb = sorted(p.read_bytes() for p in Path(b).glob("*.*") if p.suffix != ".json")
            self.assertEqual(fa, fb)
        # A different seed changes the output. This was computed but never asserted before.
        with tempfile.TemporaryDirectory() as c, tempfile.TemporaryDirectory() as d:
            mutate(self.SAMPLE, Path(c), 42, ["comment-noise"])
            mutate(self.SAMPLE, Path(d), 43, ["comment-noise"])
            fc = sorted(p.read_bytes() for p in Path(c).glob("*comment-noise*") if p.suffix != ".json")
            fd = sorted(p.read_bytes() for p in Path(d).glob("*comment-noise*") if p.suffix != ".json")
            self.assertTrue(fc, "comment-noise produced no variant")
            self.assertNotEqual(fc, fd)

    def test_variant_differs_but_stays_detected(self):
        """Every produced variant must (a) differ from the source and (b) still
        carry at least one labeled class — the corpus defines intent."""
        gt = json.loads((REPO / "bench/groundtruth/corpus.json").read_text())
        techniques = ["source-indirection", "dead-interlude", "identifier-rename", "comment-noise"]
        with tempfile.TemporaryDirectory() as tmp:
            failures = []
            for rel, entry in gt["labels"].items():
                if not entry["classes"]:
                    continue
                src = REPO / "bench/corpus" / rel
                out = Path(tmp) / Path(rel).stem
                manifest = mutate(src, out, 42, techniques)
                for record in manifest:
                    vpath = Path(record["variant"])
                    self.assertNotEqual(vpath.read_bytes(), src.read_bytes(),
                                        f"{record['technique']} did not change {rel}")
                    vfindings, _ = scan_path(vpath, ())
                    got = {f.vuln_class for f in vfindings} & set(entry["classes"])
                    if not got:
                        # Documented miss (see BENCHMARKS.md): the NoSQL filter
                        # rule keys on direct request references; indirection
                        # that routes the request object through a temp evades it.
                        if rel.endswith("sqli_js_nosql_05.js") and "indirection" in record["technique"]:
                            continue
                        failures.append((rel, record["technique"]))
            self.assertEqual([], failures)


if __name__ == "__main__":
    unittest.main()
