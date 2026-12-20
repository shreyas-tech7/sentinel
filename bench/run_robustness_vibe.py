#!/usr/bin/env python3
"""Gauntlet-vibe robustness harness: mutated vibebench samples, scored.

For every labeled sample (the 42 vulnerable fixtures and the 19 certified app
labels) it applies the class mutation from bench/gauntlet/vibe_mutator.py,
scans the mutated copy with SENTINEL, and measures retention: how often the
labeled class is still reported. Deterministic and standard library only.

    python bench/run_robustness_vibe.py [--out results/robustness_vibe.json]
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from bench.gauntlet.vibe_mutator import MUTATORS, mutate_text  # noqa: E402
from sentinel import __version__  # noqa: E402
from sentinel.scanner import scan_path  # noqa: E402

VIBE = REPO_ROOT / "bench" / "vibe"
CLASSES = [f"V{n:02d}" for n in range(1, 15)]


def sentinel_class_map() -> dict[str, list[str]]:
    return json.loads((VIBE / "class_map.json").read_text(encoding="utf-8"))["sentinel_to_vibe"]


def scan_classes(path: Path, cmap: dict[str, list[str]]) -> set[str]:
    findings, _ = scan_path(path, ())
    found: set[str] = set()
    for f in findings:
        found.update(cmap.get(f.vuln_class, []))
    return found


def truth():
    """[(suite, class, repo-relative file, label line)] for fixtures and apps."""
    out = []
    fx = json.loads((VIBE / "labels" / "fixtures.json").read_text(encoding="utf-8"))
    for entry in fx["labels"]:
        for cls in entry["expected_classes"]:
            out.append(("fixtures", cls, entry["file"], entry.get("line")))
    for i in range(1, 9):
        app = f"app-{i:02d}"
        data = json.loads((VIBE / "labels" / f"{app}.json").read_text(encoding="utf-8"))
        for entry in data["labels"]:
            out.append(("apps", entry["class"], entry["file"], entry["line"]))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=REPO_ROOT / "results" / "robustness_vibe.json")
    args = ap.parse_args()

    cmap = sentinel_class_map()
    rows = []
    per_class = {c: {"baseline_detected": 0, "variants": 0, "detected": 0} for c in CLASSES}
    per_suite = {"fixtures": {"baseline_detected": 0, "variants": 0, "detected": 0},
                 "apps": {"baseline_detected": 0, "variants": 0, "detected": 0}}

    with tempfile.TemporaryDirectory() as td:
        for suite, cls, rel, label_line in truth():
            src = REPO_ROOT / rel
            text = src.read_text(encoding="utf-8")
            base_found = cls in scan_classes(src, cmap)
            technique = MUTATORS[cls][0]
            vdir = Path(td) / f"{cls}_{len(rows):03d}"
            vdir.mkdir()
            variant = vdir / src.name   # keep the basename: route.ts, package.json
            variant.write_text(mutate_text(cls, text, src.suffix), encoding="utf-8")
            detected = cls in scan_classes(variant, cmap)
            rows.append({
                "suite": suite, "class": cls, "file": rel, "label_line": label_line,
                "technique": technique, "baseline_detected": base_found, "detected": detected,
            })
            if base_found:
                per_class[cls]["baseline_detected"] += 1
                per_class[cls]["variants"] += 1
                per_class[cls]["detected"] += 1 if detected else 0
                per_suite[suite]["baseline_detected"] += 1
                per_suite[suite]["variants"] += 1
                per_suite[suite]["detected"] += 1 if detected else 0

    def ratio(d: int, n: int):
        return round(d / n, 4) if n else None

    classes_out = {}
    for c in CLASSES:
        m = per_class[c]
        classes_out[c] = {**m, "technique": MUTATORS[c][0],
                          "retention": ratio(m["detected"], m["variants"])}
    tb = sum(m["baseline_detected"] for m in per_class.values())
    tv = sum(m["variants"] for m in per_class.values())
    td_ = sum(m["detected"] for m in per_class.values())
    suites_out = {}
    for s, m in per_suite.items():
        suites_out[s] = {**m, "retention": ratio(m["detected"], m["variants"])}

    result = {
        "meta": {
            "benchmark": "vibebench",
            "kind": "gauntlet-vibe",
            "scanner_version": __version__,
            "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "generator": "bench/gauntlet/vibe_mutator.py (one mutation per class, deterministic)",
            "framing": "Defensive robustness: each mutation changes presentation, not the flaw.",
            "techniques": {c: MUTATORS[c][0] for c in CLASSES},
        },
        "overall": {"baseline_detected": tb, "variants": tv, "detected": td_,
                    "retention": ratio(td_, tv), "missed": tv - td_},
        "per_suite": suites_out,
        "per_class": classes_out,
        "per_file": rows,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    try:
        shown = args.out.resolve().relative_to(REPO_ROOT)
    except ValueError:
        shown = args.out
    print(f"Gauntlet-vibe retention: {result['overall']['retention']:.2%} "
          f"({td_}/{tv}); wrote {shown}")
    for c in CLASSES:
        m = classes_out[c]
        if m["variants"] and m["detected"] < m["variants"]:
            print(f"  {c}: {m['detected']}/{m['variants']} ({m['technique']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
