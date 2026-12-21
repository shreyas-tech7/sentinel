# SENTINEL gate action (S6)

This composite action installs SENTINEL from the action repo at the called ref, runs the gate, writes a JSON report, and exposes `findings` and `blocked` outputs. It fails only when findings meet the `fail-on` threshold.

```yaml
name: sentinel-gate
on: pull_request
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          fetch-depth: 0
      - id: sentinel
        uses: shreyas-tech7/sentinel/action@main   # pin a tag or commit SHA after release
        with:
          path: "."
          changed-only: "true"
          fail-on: "high"
          report: "sentinel-report.json"
      - run: |
          echo "Findings: ${{ steps.sentinel.outputs.findings }}"
          echo "Blocked: ${{ steps.sentinel.outputs.blocked }}"
```

Inputs: `path` (default `.`), `changed-only` (default `false`), `fail-on` (default `high`), `python-version` (default `3.11`), `version` (pip install target, default this repo at the called ref), `report` (default `sentinel-report.json`).

Outputs: `findings` (finding count) and `blocked` (`true` or `false`).

Exit behavior: exit 0 on pass, exit 1 when `blocked` is true, exit 2 on gate error.
