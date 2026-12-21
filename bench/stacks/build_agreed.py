#!/usr/bin/env python3
"""Build the certified S3 stack label sets from the two independent raw label sets.

Agreement rule: same file, same class, and flaw lines no more than 5 apart.
A label is certified when Labeler A and Labeler B agree, or when the fresh
adjudicator rules the remaining claim real. Here all pairs agree.

Inputs:  bench/stacks/labels_raw/{A,B}/s3-NN.json
         bench/stacks/labels/adjudication.json (verdicts for any unpaired claim)
Outputs: bench/stacks/labels/s3-NN.json

Standard library only. Usage:
  python bench/stacks/build_agreed.py
  python bench/stacks/build_agreed.py --check
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STACKS = ROOT / "bench" / "stacks"
RAW = STACKS / "labels_raw"
LABELS = STACKS / "labels"
APPS = [f"s3-{i:02d}" for i in range(1, 5)]


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def pair_labels(a_labels: list[dict], b_labels: list[dict]):
    used_b: set[int] = set()
    pairs: list[tuple[dict, dict]] = []
    for a in a_labels:
        best = None
        for j, b in enumerate(b_labels):
            if j in used_b or a["file"] != b["file"] or a["class"] != b["class"]:
                continue
            d = abs(int(a["line"]) - int(b["line"]))
            if d <= 5 and (best is None or d < best[0]):
                best = (d, j)
        if best is not None:
            used_b.add(best[1])
            pairs.append((a, b_labels[best[1]]))
    unpaired_a = [a for a in a_labels if not any(a is p[0] for p in pairs)]
    unpaired_b = [b for j, b in enumerate(b_labels) if j not in used_b]
    return pairs, unpaired_a, unpaired_b


def claim_key(app: str, claim: dict) -> tuple:
    return (app, claim["file"], claim["class"])


def build_app(app: str, adj: dict) -> tuple[dict, dict]:
    a_data = load(RAW / "A" / f"{app}.json")
    b_data = load(RAW / "B" / f"{app}.json")
    pairs, unpaired_a, unpaired_b = pair_labels(a_data["labels"], b_data["labels"])
    verdicts = {claim_key(app, it): it for it in adj.get("items", []) if it.get("app") == app}
    labels: list[dict] = []
    for a, _b in pairs:
        labels.append({
            "file": a["file"],
            "class": a["class"],
            "catalog_id": a["catalog_id"],
            "line": a["line"],
            "evidence": a["evidence"],
            "decided": True,
            "certified_by": "agreement",
            "verdict": "real",
        })
    for letter, claim in [("A", c) for c in unpaired_a] + [("B", c) for c in unpaired_b]:
        it = verdicts.get(claim_key(app, claim))
        if not it or it.get("verdict") != "real":
            continue
        labels.append({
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
        })
    labels.sort(key=lambda e: (e["file"], e["class"], e["line"]))
    kinds = {e["certified_by"] for e in labels}
    if kinds <= {"agreement"}:
        top = "agreement"
    elif "agreement" in kinds:
        top = "agreement+adjudicator:" + ",".join(sorted(k.split(":", 1)[1] for k in kinds if k.startswith("adjudicator:")))
    else:
        top = "adjudicator:" + ",".join(sorted(k.split(":", 1)[1] for k in kinds if k.startswith("adjudicator:")))
    out = {
        "benchmark": "stack-holdout",
        "kind": "app",
        "app": app,
        "stack": a_data["stack"],
        "labeler": "AB",
        "certified": True,
        "decided": True,
        "certified_by": top,
        "agreed_count": len(pairs),
        "adjudicated_count": sum(1 for e in labels if str(e["certified_by"]).startswith("adjudicator:")),
        "disagreement_count": len(unpaired_a) + len(unpaired_b),
        "labels": labels,
    }
    return out, {"pairs": len(pairs), "unpaired_a": unpaired_a, "unpaired_b": unpaired_b}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build certified S3 stack label sets.")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    adj_path = LABELS / "adjudication.json"
    adj = load(adj_path) if adj_path.exists() else {"adjudicator_model": "unset", "items": []}
    stale = False
    for app in APPS:
        out, info = build_app(app, adj)
        text = json.dumps(out, indent=2, ensure_ascii=False) + "\n"
        path = LABELS / f"{app}.json"
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                print(f"stale: {path.name}")
                stale = True
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        if args.check and (info["unpaired_a"] or info["unpaired_b"]):
            print(f"{app}: unpaired claims remain")
            stale = True
    return 1 if args.check and stale else 0


if __name__ == "__main__":
    raise SystemExit(main())
