# SCOPE

What SENTINEL (the skill and the scanner) may do, what it must never do, and which steps need a human yes.

## May do

- Read source files the user owns, or the pinned practice targets, and report findings with fixes.
- Write a JSON or table report to a path the user gives.
- Generate code variants from the labeled corpus into a temporary folder, score them, then delete them.

## Must never do

- Scan, probe or send requests to a system the user does not own or is not authorized to test.
- Run, serve or deploy a practice target. Targets are read as files only.
- Edit the user's code on its own. It proposes fixes. The user applies them.
- Print a real secret it finds. Report the location and the rule, and mask the value.
- Weaponize a finding (build a working exploit for a third party system).

## Needs a human yes

| Step | Why |
|---|---|
| Scanning a repo the user did not name | Scope must come from the owner |
| Applying a proposed fix | Code changes are the owner's call |
| Fetching practice targets (`bench/fetch_targets.sh`) | It clones third party repos onto the machine |
| Publishing benchmark numbers | Every claim must be reproduced from results/ first |

## Proof

evals/cases.jsonl lists corpus files and the exact classes SENTINEL must report. tests/test_evals.py checks every case.
