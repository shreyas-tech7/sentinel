#!/usr/bin/env python3
"""Read the SENTINEL gate JSON report and set findings/blocked outputs."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

LEVELS = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def write_outputs(findings: int, blocked: bool) -> None:
    line = f"findings={findings}\nblocked={'true' if blocked else 'false'}\n"
    target = os.environ.get("GITHUB_OUTPUT")
    if target:
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(line)
    sys.stdout.write(line)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--report", required=True, type=Path)
    ap.add_argument("--fail-on", default="high", choices=sorted(LEVELS))
    ap.add_argument("--gate-exit", type=int, default=0)
    args = ap.parse_args(argv)

    if args.gate_exit == 2:
        print("sentinel action error: gate returned exit 2", file=sys.stderr)
        write_outputs(0, False)
        return 2
    try:
        data = json.loads(args.report.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"sentinel action error: cannot read report: {exc}", file=sys.stderr)
        write_outputs(0, False)
        return 2
    findings = data.get("findings", [])
    threshold = LEVELS[args.fail_on]
    blocked = any(LEVELS.get(str(f.get("severity", "low")), 0) >= threshold for f in findings)
    write_outputs(len(findings), blocked)
    return 1 if blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
