#!/usr/bin/env python3
"""Rebuild the certified holdout label sets (bench/vibe/holdout/labels/ho-NN.json).

Agreement rule (see bench/vibe/labels/README.md):
  Labeler A and labeler B agree on a label when it has the same file, the same
  class, and both flaw lines fall in the same function (TypeScript/JavaScript)
  or the same SQL statement (.sql). Other files use the whole file as the unit.

Certification rule:
  A label is certified when A and B agree (certified_by "agreement") or when the
  fresh adjudicator rules the remaining claim "real"
  (certified_by "adjudicator:<model>"). No human reviews the labels.

Inputs:
  bench/vibe/holdout/labels/ho-NN.A.json, ho-NN.B.json
  bench/vibe/holdout/labels/adjudication.json  (verdicts for claims only one labeler made)
Outputs:
  bench/vibe/holdout/labels/ho-NN.json

Standard library only.

Usage:
  python bench/vibe/holdout/build_agreed.py  # write ho-NN.json files
  python bench/vibe/holdout/build_agreed.py --check  # exit 1 if a file would change
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
LABELS = ROOT / "bench" / "vibe" / "holdout" / "labels"

FUNC_RE = re.compile(
    r"^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+\w+"
    r"|^(?:export\s+)?(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?(?:\(|function\b)"
    r"|^export\s+default\s+(?:async\s+)?function\b"
)
CODE_SUFFIXES = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}


def unit_for(file_rel: str, line: int) -> str:
    """Return the agreement unit id for a flaw line: function, SQL statement or file."""
    path = ROOT / file_rel
    lines = path.read_text(encoding="utf-8").splitlines()
    idx = max(1, min(line, len(lines))) - 1
    suffix = path.suffix.lower()
    if suffix in CODE_SUFFIXES:
        for i in range(idx, -1, -1):
            if FUNC_RE.match(lines[i]):
                return f"{file_rel}#fn:{i + 1}"
        return f"{file_rel}#file"
    if suffix == ".sql":
        start = 1
        for i, text in enumerate(lines):
            stripped = text.strip()
            if i >= idx:
                return f"{file_rel}#sql:{start}"
            if stripped.endswith(";"):
                start = i + 2
        return f"{file_rel}#sql:{start}"
    return f"{file_rel}#file"


def same_unit(a: dict, b: dict) -> bool:
    return (a["file"] == b["file"] and a["class"] == b["class"]
            and unit_for(a["file"], int(a["line"])) == unit_for(b["file"], int(b["line"])))


def pair_labels(a_labels: list[dict], b_labels: list[dict]):
    """Pair A and B labels under the agreement rule. Closest line wins on ties."""
    used_b: set[int] = set()
    pairs: list[tuple[dict, dict]] = []
    for a in a_labels:
        best = None
        for j, b in enumerate(b_labels):
            if j in used_b or not same_unit(a, b):
                continue
            d = abs(int(a["line"]) - int(b["line"]))
            if best is None or d < best[0]:
                best = (d, j)
        if best is not None:
            used_b.add(best[1])
            pairs.append((a, b_labels[best[1]]))
    unpaired_a = [a for a in a_labels if not any(a is p[0] for p in pairs)]
    unpaired_b = [b for j, b in enumerate(b_labels) if j not in used_b]
    return pairs, unpaired_a, unpaired_b


def load_adjudication() -> dict:
    path = LABELS / "adjudication.json"
    if not path.exists():
        return {"adjudicator_model": "unset", "items": []}
    return json.loads(path.read_text(encoding="utf-8"))


def claim_key(app: str, claim: dict) -> tuple:
    return (app, claim["file"], claim["class"], claim["line"])


def build_app(app: str, adj: dict) -> tuple[dict, dict]:
    a_data = json.loads((LABELS / f"{app}.A.json").read_text(encoding="utf-8"))
    b_data = json.loads((LABELS / f"{app}.B.json").read_text(encoding="utf-8"))
    pairs, unpaired_a, unpaired_b = pair_labels(a_data["labels"], b_data["labels"])
    verdicts = {claim_key(app, it): it for it in adj.get("items", []) if it.get("app") == app}

    labels: list[dict] = []
    for a, _b in pairs:
        entry = {
            "file": a["file"],
            "class": a["class"],
            "catalog_id": a["catalog_id"],
            "line": a["line"],
            "evidence": a["evidence"],
            "decided": True,
            "certified_by": "agreement",
            "verdict": "real",
        }
        labels.append(entry)

    for letter, claim in [("A", c) for c in unpaired_a] + [("B", c) for c in unpaired_b]:
        it = verdicts.get(claim_key(app, claim))
        if not it:
            continue
        if it["verdict"] == "real":
            entry = {
                "file": claim["file"],
                "class": claim["class"],
                "catalog_id": claim["catalog_id"],
                "line": claim["line"],
                "evidence": claim["evidence"],
                "decided": True,
                "certified_by": f"adjudicator:{adj['adjudicator_model']}",
                "verdict": "real",
                "adjudicator_model": adj["adjudicator_model"],
                "adjudicator_evidence": it["evidence"],
                "claim_labeler": it.get("claim_labeler", letter),
            }
            if claim["class"] == "V14":
                entry["advisory_id"] = it["advisory_id"]
                entry["version"] = it["version"]
                entry["fixed_version"] = it["fixed_version"]
            labels.append(entry)

    labels.sort(key=lambda e: (e["file"], e["class"], e["line"]))
    kinds = {e["certified_by"] for e in labels}
    adj_models = sorted({k.split(":", 1)[1] for k in kinds if k.startswith("adjudicator:")})
    if kinds <= {"agreement"}:
        top = "agreement"
    elif "agreement" in kinds:
        top = "agreement+adjudicator:" + ",".join(adj_models)
    else:
        top = "adjudicator:" + ",".join(adj_models)
    out = {
        "benchmark": "vibebench-holdout",
        "kind": "app",
        "app": app,
        "labeler": "AB",
        "certified": True,
        "decided": True,
        "certified_by": top,
        "agreed_count": len(pairs),
        "adjudicated_count": sum(1 for e in labels if e["certified_by"].startswith("adjudicator:")),
        "disagreement_count": len(unpaired_a) + len(unpaired_b),
        "labels": labels,
    }
    info = {"pairs": len(pairs), "unpaired_a": unpaired_a, "unpaired_b": unpaired_b,
            "verdicts": verdicts}
    return out, info


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Rebuild certified app label sets from A, B and adjudication.")
    ap.add_argument("--check", action="store_true", help="do not write; exit 1 when a file is stale")
    ap.add_argument("--report", action="store_true", help="print pairs and unpaired claims")
    args = ap.parse_args(argv)
    adj = load_adjudication()
    stale = False
    for i in range(1, 5):
        app = f"ho-{i:02d}"
        out, info = build_app(app, adj)
        text = json.dumps(out, indent=2, ensure_ascii=False) + "\n"
        path = LABELS / f"{app}.json"
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                print(f"stale: {path.name}")
                stale = True
        else:
            path.write_text(text, encoding="utf-8")
        if args.report:
            print(f"{app}: agreed={info['pairs']} unpaired={len(info['unpaired_a']) + len(info['unpaired_b'])}")
            for c in info["unpaired_a"]:
                v = info["verdicts"].get(claim_key(app, c))
                print(f"  A only {c['file']} {c['class']} line {c['line']} -> {v['verdict'] if v else 'NO VERDICT'}")
            for c in info["unpaired_b"]:
                v = info["verdicts"].get(claim_key(app, c))
                print(f"  B only {c['file']} {c['class']} line {c['line']} -> {v['verdict'] if v else 'NO VERDICT'}")
    if args.check and stale:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
