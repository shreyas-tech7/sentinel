# SENTINEL gate for agents and CI (S1)

The gate answers one question with an exit code: does this code have any
Critical or High finding from the covered rule set? It reads code under the path
it gets and never edits it.

## CLI

Install once (standard library only, Python 3.10+):

```bash
pip install -e .
sentinel gate path/to/code
```

`sentinel gate <path> [--json] [--sarif FILE] [--changed-only BASE]`

- Exit `0`: pass (no Critical or High finding).
- Exit `1`: block (at least one Critical or High finding).
- Exit `2`: error (missing path, git failure, unknown base ref).

`--json` prints the result object to stdout. `--sarif FILE` writes SARIF 2.1.0.
`--changed-only BASE` keeps findings only for files changed against `BASE`
(committed, staged, unstaged and untracked files inside the path).

Other commands:

```bash
sentinel scan path/to/code --table
sentinel fix path/to/code --proof [--write]
sentinel explain SENT-VIBE-07
python -m sentinel.mcp
```

- `fix --proof` applies deterministic fixes for Critical/High classes that have
  a fixer on a temp copy (or in place with `--write`). Each fix carries a
  fail-then-pass proof test: the input is flagged before the patch and clean
  after it. Classes without a fixer are listed under `unfixed` and the command
  exits `1`.
- `explain` accepts a rule id (`SENT-VIBE-07/IDOR`, `SENT-INJ-01/SQLI`), a
  V-class (`V07`) or a catalog id (`SENT-AUTHZ-01`).

## Python API

```python
from sentinel import gate

result = gate("path/to/code")
if result["verdict"] == "block":
    for finding in result["blocking"]:
        print(finding["rule_id"], finding["file"], finding["line"])
```

`gate(path, changed_only=None)` returns a dict with `verdict`, `exit_code`,
`summary`, `blocking`, `findings` and `stats`. It raises `sentinel.gate.GateError`
on bad input.

## MCP server over stdio

Start with `python -m sentinel.mcp`. It speaks JSON-RPC 2.0 line-delimited
messages: `initialize`, `notifications/initialized`, `ping`, `tools/list`,
`tools/call`.

| Tool | Arguments | Result |
|---|---|---|
| `scan` | `path`, optional `include` list | full scan report |
| `gate` | `path` | gate result (`verdict`, `exit_code`, `blocking`) |
| `fix_plan` | `path` | fixes, unfixed classes, proof test results; never writes |
| `explain` | `id` | rule or class explanation and fix pointer |
| `checklist` | none | 14 vibe classes, 7 core rules, gate command |

The server reads only inside the `path` argument it gets. It resolves the path
and rejects symlinks whose target is outside that path.

## GitHub Action

`action.yml` in the repo root is a composite action (Python only). Every
third-party action is pinned by commit SHA.

```yaml
name: sentinel-gate
on: pull_request
permissions:
  contents: read
  pull-requests: write   # private repos: PR comment. Public repos: security-events: write for SARIF.
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          fetch-depth: 0
      - uses: shreyas-tech7/sentinel@main   # placeholder: pin a tag or commit SHA after release
        with:
          path: "."
```

- On a pull request it defaults `--base` to `origin/<base branch>` and gates
  changed files only.
- Public repos (`github.event.repository.private == false`) upload the SARIF
  file to code scanning with `github/codeql-action/upload-sarif`.
- Private repos post a job summary and a PR comment (updated in place on later
  runs) through the GitHub REST API, because code scanning is paid there.

## Agent skill

The skill is named `sentinel`:

```bash
npx -y skills add shreyas-tech7/sentinel --skill sentinel
```

## Pre-commit hook

`.pre-commit-hooks.yaml` defines `sentinel-gate`; `.pre-commit-config.yaml`
wires it locally. Remote usage:

```yaml
repos:
  - repo: https://github.com/shreyas-tech7/sentinel
    rev: v10.0.0
    hooks:
      - id: sentinel-gate
```

AGENTS.md carries the snippet: "Before you open a PR, run
`sentinel gate . --changed-only origin/main`. Fix every block."

## Verify S1

```bash
python scripts/run_s1_checks.py   # writes results/s1_checks.json
python scripts/finish_check.py
```

See [../README.md](../README.md) for the headline numbers and
[../SCOPE.md](../SCOPE.md) / [../SECURITY.md](../SECURITY.md) for the rules.
