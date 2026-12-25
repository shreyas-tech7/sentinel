---
name: Request a feature or a rule
about: Propose a new scanner rule, a detection improvement, a gate or CLI feature, or a docs change
title: "[REQUEST] <short description>"
labels: enhancement, needs-triage
assignees: ''
---

<!--
Use this for a new rule, a detection gap, a gate/CLI/docs feature, or a stack
playbook request. For a new vulnerability-catalog class use the
vulnerability-class template. For a stack playbook use the playbook template.
Keep the request defensive: find and fix only, never a live third-party target.
-->

## Request type
<!-- One of: scanner rule / detection improvement / gate or CLI / MCP / action /
     pre-commit / docs / stack playbook. -->

## Problem or gap
<!-- What is missing or wrong today? Why does it matter? -->

## Evidence
<!-- Benchmark miss, minimal code sample, test case, or a doc/command that fails.
     If this is a benchmark miss, name the target, pinned commit, file, class, and
     the command that produced the result. -->

## Proposed change
<!-- Describe the behavior you want. Keep it to one focused change. -->

## For a rule request only
- Vulnerable example (minimal):
- Safe counterpart (must stay clean):
- Expected class and catalog ID (if known):
- Languages affected:
- CWE / OWASP mapping (if known):

## False-positive risk
<!-- What safe code looks close to this shape? How should the rule avoid flagging it?
     Does the change affect the pinned benchmark targets? -->

## Safety check
- [ ] I searched existing issues and no existing rule or request covers this.
- [ ] The example uses fake or redacted values, not real credentials.
- [ ] This is framed defensively and does not name a live third-party target.

## Checklist
- [ ] The request is one focused change.
- [ ] I stated the evidence or reproducer.
- [ ] I can help write the fixture and test if the request is accepted.
