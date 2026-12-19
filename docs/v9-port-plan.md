# v9 port plan (M3 candidates)

Source: branch `claude/sentinel-v9-silent-failure-guards` (tip `e3b8111`, SENTINEL v9.0.0).
Base: `main` at `a9f836e`. Nothing from that branch is ported in M1; this file lists what M3 could port.

The v9 branch sits on an older base. `git diff main origin/claude/sentinel-v9-silent-failure-guards` shows
it is missing the December 2026 cleanup files (`AGENTS.md`, `DECISIONS.md`, `PROJECT_CONTEXT.md`,
`.gitleaks.toml`, `bench/corpus/`, ...) and it edits `.github/workflows/ci.yml`, `README.md`,
`CHANGELOG.md`, `skill/references/vulnerability-catalog.md`, `skill/references/stack-playbooks.md` and
`skill/SKILL.md`. Those files conflict with main and must not be copied wholesale. Only the files listed
below are new on v9 and absent from main. Sizes are from `git show origin/claude/sentinel-v9-silent-failure-guards:<file> | wc -l / wc -c`.
No branch was deleted or changed.

## Candidate files

| file | lines | bytes | what it does | conflicts with main | decision | reason |
|---|---:|---:|---|---|---|---|
| `schema/finding.schema.json` | 159 | 7256 | JSON Schema (draft 2020-12) contract for exporting findings as JSON | none (new path) | **port** (M3) | Findings schema is in the M3 port list. Stdlib consumers only; no runtime dependency. |
| `docs/FINDINGS_SCHEMA.md` | 148 | 8566 | Documents the export schema and carries a worked example | none at this path; its relative links point at `../skill/SKILL.md` and `../schema/finding.schema.json`, both present after the port | **port** (M3, with the schema) | Needed so the contract has a human-readable spec; `scripts/check_repo.py` will gate its links and anchors. |
| `scripts/check_schema.py` | 131 | 4600 | Stdlib smoke check: schema is well formed and the worked example in the doc matches required fields and enums | none at this path; reads `schema/finding.schema.json` and `docs/FINDINGS_SCHEMA.md` | **port** (M3, with the schema) | Cheap CI guard, standard library only. |
| `validation/harness_guard.py` | 108 | 4281 | Loud guards that raise when a scorer scores fewer cases than were requested (zero matches, CRLF paths, missing parse results) | none (main has no `validation/` directory); imports are stdlib only | **port** (M3) | Harness guards are in the M3 port list; wrap `bench/run_vibebench.py` with them so an empty scan cannot score silently. |
| `validation/test_harness_guard.py` | 287 | 11381 | Unit tests for `harness_guard.py` | none; needs `validation/__init__.py` or sys.path handling for `unittest discover -s tests` | **port** (M3, with harness_guard) | Tests come with the guard. |
| `scripts/check_encoding.py` | 163 | 6759 | Flags mojibake, U+FFFD, invalid UTF-8 and misplaced BOM in tracked text; pure ASCII source | none at this path; scans the current tree, so it will cover the new vibebench files | **port** (M3) | Encoding check is in the M3 port list. |
| `validation/test_check_encoding.py` | 133 | 5405 | Unit tests for `check_encoding.py` | none; path assumes `scripts/check_encoding.py` | **port** (M3, with check_encoding) | Tests come with the checker. |
| `scripts/check_standards_currency.py` | 148 | 5575 | Compares the editions the catalog cites against `skill/references/standards-versions.md`; flags newer editions for human review | none at this path; reads `skill/references/vulnerability-catalog.md`, which differs between main and v9 | **port** (M3) | Standards-currency check is in the M3 port list. Re-run it against main's catalog after port; do not copy v9's catalog. |
| `skill/references/standards-versions.md` | 40 | 2917 | Manifest of standards editions the catalog is grounded in | none at this path; its "grounded in" versions were written for v9's catalog, not main's | **port** (M3, with the checker) | Required by `check_standards_currency.py`; re-verify every edition row against main's catalog before trusting a pass. |
| `scripts/check_skill_package.py` | 103 | 3413 | Checks `skill/SKILL.md` frontmatter rules (name `security-audit`, description under 1024 chars, no angle brackets, semver metadata) | none at this path; `skill/SKILL.md` is a conflicting modified file, so the checker must be run against main's version | **port** (M3) | Small stdlib guard that keeps the skill v10 edit from breaking the package contract. |
| `validation/score.py` | 212 | 7788 | OWASP Benchmark verdict scorer (TP/FP/FN/TN, precision/recall/F1) | none, but main does not have the Benchmark corpora it reads | **skip** | Targets OWASP Benchmark ground truth, not vibebench. `bench/run_vibebench.py` implements the vibebench scorer. |
| `validation/test_score.py` | 220 | 8793 | Tests for `validation/score.py` | none | **skip** | Goes with the skipped `score.py`. |
| `validation/serialize_findings.py` | 403 | 15316 | Serializes archived prose reports and corpora into the findings schema | none; depends on `examples/*-redacted.md` and `validation/data/juice-shop-*.json`, `sentinel-benchmark-*.json` which are not on main | **skip** (M3) | Large and tied to archived v6 to v9 corpora. M3 needs the contract, not the back-fill of old reports. |
| `validation/test_schema_conformance.py` | 289 | 12147 | Validates serialized findings with `jsonschema` (draft 2020-12) | none; requires pip package `jsonschema` and `validation/serialize_findings.py` | **skip** (M3) | Adds a non-stdlib test dependency and depends on the skipped serializer; does not fit "standard library only". |
| `skill/references/stack-playbooks/java-spring.md` | 91 | 7744 | Java Spring stack playbook | none at this path | **skip** | v10 targets Next.js + Supabase apps. Java playbooks are out of scope. |
| `validation/data/*.json`, `validation/data/*.csv` and other `validation/*.py` (comparator, juice shop scorer, sample benchmark, show_cases) | 60+ files | ~22000+ lines added | Archived v6 to v9 Benchmark and Juice Shop verdicts and helpers | none (new directory) | **skip** | Old OWASP Benchmark / Juice Shop evidence; not used by vibebench and adds nothing to M3. |

## Also on v9, not a file to copy

`origin/claude/sentinel-v9-silent-failure-guards:.github/workflows/ci.yml` adds steps that run
`check_standards_currency.py`, `check_schema.py`, `check_skill_package.py`, `check_encoding.py` and
`unittest discover -s validation`. It conflicts with main's CI. In M3, add the equivalent steps to main's
CI file after the scripts are ported; do not merge the v9 workflow file.

## Summary

- Port in M3: `schema/finding.schema.json`, `docs/FINDINGS_SCHEMA.md`, `scripts/check_schema.py`,
  `validation/harness_guard.py` + `validation/test_harness_guard.py`,
  `scripts/check_encoding.py` + `validation/test_check_encoding.py`,
  `scripts/check_standards_currency.py` + `skill/references/standards-versions.md`,
  `scripts/check_skill_package.py`.
- Skip: OWASP Benchmark scorer and its tests, findings serializer and its conformance test (needs
  `jsonschema`), Java Spring playbook, archived Benchmark/Juice Shop data, and the v9 CI file.
- Port nothing now. No branch was merged, deleted or closed.
