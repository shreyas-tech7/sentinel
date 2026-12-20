#!/usr/bin/env python3
"""Refresh sentinel/data/advisories.json from osv.dev.

Queries the OSV API (free, no key) for the advisories named in the V14 class
definition and writes the SEMVER ranges back to sentinel/data/advisories.json.

    python scripts/refresh_advisories.py           # fetch and write
    python scripts/refresh_advisories.py --check   # compare only, no write

Standard library only.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "sentinel" / "data" / "advisories.json"

# The two advisories named in bench/vibe/classes.json V14.
ADVISORY_IDS = ["GHSA-f82v-jwr5-mffw", "GHSA-fv66-9v8q-g76r"]
PACKAGES = ("next", "react-server-dom-webpack", "react-server-dom-turbopack", "react-server-dom-parcel")
API = "https://api.osv.dev/v1/vulns/{}"


def fetch(advisory_id: str) -> dict:
    req = urllib.request.Request(API.format(advisory_id), headers={"User-Agent": "sentinel-refresh-advisories"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def ranges_for(data: dict) -> list[dict]:
    affected: dict[str, list[dict]] = {}
    for item in data.get("affected", []):
        pkg = item.get("package", {})
        name = pkg.get("name")
        if pkg.get("ecosystem") != "npm" or name not in PACKAGES:
            continue
        for rng in item.get("ranges", []):
            if rng.get("type") != "SEMVER":
                continue
            introduced = None
            for event in rng.get("events", []):
                if "introduced" in event:
                    introduced = event["introduced"]
                elif "fixed" in event and introduced is not None:
                    affected.setdefault(name, []).append({"introduced": introduced, "fixed": event["fixed"]})
                    introduced = None
    def key(rng: dict) -> tuple:
        m = re.match(r"(\d+)\.(\d+)\.(\d+)", rng.get("introduced", ""))
        return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)
    return [{"package": name, "ranges": sorted(affected[name], key=key)}
            for name in PACKAGES if name in affected]


def build() -> dict:
    advisories = []
    for advisory_id in ADVISORY_IDS:
        data = fetch(advisory_id)
        advisories.append({
            "id": data.get("id", advisory_id),
            "aliases": data.get("aliases", []),
            "summary": data.get("summary", ""),
            "affected": ranges_for(data),
        })
    return {
        "note": (
            "Offline snapshot of the two advisories named in the vibebench V14 class definition. "
            "Refreshed from osv.dev by scripts/refresh_advisories.py (free API, no key). "
            "Other advisories on the same packages are outside the V14 rule scope; see bench/vibe/M2-RESULTS.md."
        ),
        "source": "https://api.osv.dev/v1/vulns/<id>",
        "refreshed": datetime.date.today().isoformat(),
        "advisories": advisories,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare with the stored file and exit nonzero on drift")
    args = ap.parse_args(argv)
    try:
        fresh = build()
    except Exception as exc:  # noqa: BLE001 - network or API failure
        print(f"refresh failed: {exc}", file=sys.stderr)
        return 1
    if args.check:
        stored = json.loads(OUT.read_text(encoding="utf-8"))
        a = json.dumps(stored.get("advisories"), sort_keys=True)
        b = json.dumps(fresh["advisories"], sort_keys=True)
        if a != b:
            print("advisories.json differs from osv.dev", file=sys.stderr)
            return 1
        print("advisories.json matches osv.dev")
        return 0
    OUT.write_text(json.dumps(fresh, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
