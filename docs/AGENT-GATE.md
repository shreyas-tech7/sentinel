# Agent gate brief (S6)

## Shortest prompt for an agent

Before you open a pull request, run `python -m sentinel gate . --changed-only origin/main` in the repository root. If the gate exits 1, read each blocked Critical or High finding and fix it before you commit, push or merge. The gate exits 0 when the change passes, 1 when it blocks and 2 on an input or git error. A block means a changed file has a Critical or High finding. If a finding is a false positive, add one exact line to `.sentinelignore`: `path/to/file:line RULE_ID` such as `app/queries.py:42 SENT-INJ-01/SQLI`. Give the exact file, line and rule name. A line without a rule name or without a line number does nothing. Re-run the gate after the change.

## Command

```bash
python -m sentinel gate . --changed-only origin/main
```

## Exit codes

- `0`: pass. No blocking findings.
- `1`: block. Fix every blocked Critical or High finding.
- `2`: error. Check the path and the git base ref.

## What a block means

The gate found a Critical or High finding in a changed file. Read the severity, class, file, line and rule id in the output. Fix the code and run the gate again. Do not merge a blocked change.

## Clear a false positive with .sentinelignore

Add one line to `.sentinelignore` at the repository root. The line needs the file and line, then the exact rule id:

```text
path/to/file.py:42 SENT-RULE/ID
```

The gate ignores only a finding with that exact file, line and rule id. It ignores nothing when the line or the rule is missing or wrong. Re-run the gate to confirm the finding is gone.

## Install the gate hook

Print the `.pre-commit-config.yaml` block:

```bash
python -m sentinel install-hook --pre-commit
```

Write a plain `.git/hooks/pre-commit` hook that gates staged files:

```bash
python -m sentinel install-hook --plain
```

The plain hook backs up an existing hook as `.pre-commit.sentinel-backup`.
