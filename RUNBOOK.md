# RUNBOOK

## Start

There is no server. Run a scan: `python -m sentinel scan path/to/code --table`.
To use the skill, load skill/SKILL.md in Claude.

## Stop

A scan ends on its own. Press Ctrl+C to stop a long scan or a benchmark run.

## Deploy

- Release: update CHANGELOG.md and the version in sentinel/__init__.py, merge to main.
- The Netlify page sentinel-x-security is not built from this repo. It was uploaded by hand.

## Roll back

Revert the merge commit on main and push.

## Check health

- CI on main is green (repo checks, tests, lint, secret scan).
- `python -m unittest discover -s tests` passes.
- `python scripts/check_repo.py` prints OK.

## Rotate a key (owner steps)

This project uses no keys. CI uses only the built in GITHUB_TOKEN.

## Common errors

| Error | Cause | Fix |
|---|---|---|
| check_repo.py reports a dead link | A Markdown link or anchor moved | Fix the link, or the heading it points at |
| check_repo.py reports a secret shape | A credential shaped string outside the fixture paths | Remove it, or move a deliberate fake into bench/corpus or tests |
| gitleaks fails in CI | Same as above, or a new fixture path | Extend .gitleaks.toml only for deliberate fakes |
| Benchmark numbers differ | Practice targets not fetched at the pinned commits | Run `bash bench/fetch_targets.sh` again |
