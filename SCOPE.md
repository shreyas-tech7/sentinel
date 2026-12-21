# SCOPE

What SENTINEL is, what it covers and what it does not. Read this with
[skill/SKILL.md](skill/SKILL.md) (version 10.0.0) and [GOAL.md](GOAL.md).

## What this repo is

SENTINEL is a defensive security review skill named `sentinel` (`skill/`) plus a small reference scanner
(`sentinel/`, detection logic frozen at tag `v10-rules-frozen`) with agent interfaces added in S1
(`sentinel gate`, MCP server, composite action, Python API) and the harnesses that measure the skill on
vibebench: `bench/run_vibebench.py` and `scripts/skill_modes.py`.

The skill has three modes (see `skill/SKILL.md`):

- **gate** — runs before code is written, committed, merged or handed over. Returns `pass` or
  `block` and the blocking Critical/High findings.
- **audit** — runs for a security review request. Returns the classified findings.
- **fix** — runs when the user asks to fix findings. Fixes every Critical and High finding,
  with one fail-then-pass proof test per fix, and must introduce no new finding.

## What the skill covers

- The 14 vibe classes in `bench/vibe/classes.json` (V01..V14), each mapped to a catalog
  entry in `skill/references/vulnerability-catalog.md` and a remediation in
  `skill/references/remediation-patterns.md`: RLS off, RLS open, RLS missing WITH CHECK,
  RLS trusting user metadata, server secret in a public env var, missing auth, IDOR,
  session trust, mass assignment, unsigned webhooks, paid API with no limit, public storage
  bucket, open CORS with credentials, vulnerable Next.js / react-server-dom pins.
- One small proof test per class in `skill/proof-tests.md`: input, rule id, expected finding.
- The six-phase manual audit (inventory, trust boundaries, STRIDE, adversarial scan,
  regression audit, remediation) for any language, framework or artifact type, backed by
  the playbooks, catalog, remediation patterns and tooling references under `skill/references/`.
- Findings export contract: `schema/finding.schema.json` and `docs/FINDINGS_SCHEMA.md`.
- The repo's own quality gates: link/anchor check, schema smoke check, skill package check,
  encoding check, standards currency manifest, harness guards.

## What the skill does not cover

- Runtime testing, exploitation, fuzzing or live dynamic analysis of a running app.
- Reviewing code the user is not authorized to test or change.
- The Java Spring playbook, OWASP Benchmark scoring and archived v6..v9 corpora (skipped in
  docs/v9-port-plan.md).
- Fix mode for Critical/High classes without a deterministic fixer in
  `scripts/skill_modes.py`; those are returned under `unfixed` rather than silently skipped.
- A guarantee that an app is safe. Gate `pass` means no Critical or High finding from the
  covered classes; residual risk is always reported.

## Tools and environment

- **Agent interfaces (S1).** `sentinel gate`, `sentinel scan`, `sentinel fix --proof`,
  `sentinel explain`, the MCP server (`python -m sentinel.mcp`), the composite action and
  `from sentinel import gate` are standard-library Python only. The MCP server reads only inside
  the path it gets and rejects symlinks that escape it. The action scans only the checked-out
  repository. They keep the same rule: scan only code the owner has or the repo's labeled fixtures.
- **Free tools only.** Sentinel is in this repo; the baseline tools used for comparison
  (`semgrep`, `gitleaks`, `osv-scanner`) are free and open source. Skill scanner checks use
  the free open-source tools SkillSpector and cisco-ai-skill-scanner. No paid service is
  called by any mode.
- **Offline standard library only.** `sentinel/`, `scripts/skill_modes.py`, the eval tests,
  the benchmark scorers and the quality checks run on the Python standard library alone and
  make no network calls. The refresh scripts that read osv.dev are the only network-using
  helpers and are not part of gate, audit or fix. `scripts/skill_modes.py` runs the scanner
  offline with its bundled advisory snapshot.

## Scope of a run

- `gate`/`audit` read the target and never edit it; `fix` edits only when `--write` is passed.
- Never ask the user questions during a run: pick the safest default, state it under
  ASSUMPTIONS, and continue.
