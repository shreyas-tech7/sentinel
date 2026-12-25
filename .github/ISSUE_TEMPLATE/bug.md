---
name: Report a bug
about: Report a wrong finding, a miss, a crash, or wrong output from SENTINEL
title: "[BUG] <short description>"
labels: bug, needs-triage
assignees: ''
---

<!--
Use this for a defect in the scanner, gate, fix mode, CLI, MCP server, action, or
docs. For a new detection rule or feature, use the feature or rule request template.
Run SENTINEL only on code you own or the pinned practice targets. Never paste a
real secret; replace it with a placeholder such as <REDACTED>.
-->

## What happened
<!-- The wrong result, the missed finding, the crash, or the wrong output. -->

## What you expected
<!-- What SENTINEL should have reported or done instead. -->

## Minimal reproduction
<!-- The smallest code sample or command that shows the problem. Redact real values. -->
```text
command:
output:
```

## Version and environment
- SENTINEL version (`python -m sentinel --version` or `sentinel.__version__`):
- Python version and OS:
- How you ran it: source tree / `pip install -e .` / action / pre-commit / MCP:

## Evidence
<!-- Logs, stack trace, JSON report, or links to the pinned benchmark target.
     If this is a benchmark miss, name the target, pinned commit, file, and class. -->

## Safety check
- [ ] The code I am scanning is mine, or one of the pinned practice targets.
- [ ] I removed real secrets, tokens, and personal data from this report.
- [ ] I searched existing issues and did not find a duplicate.

## Checklist
- [ ] I included a minimal reproduction or an exact command.
- [ ] I stated the expected result.
- [ ] This is defensive use only (find and fix, no live third-party target).
