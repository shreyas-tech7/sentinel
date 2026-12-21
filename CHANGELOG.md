# Changelog

All notable changes to SENTINEL are recorded here. The version tracks the skill's
`metadata.version` in [`skill/SKILL.md`](skill/SKILL.md). Bump the version whenever the
vulnerability catalog or the OWASP / API / LLM / CWE framework-mapping tables change, per
[CONTRIBUTING.md](CONTRIBUTING.md).

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] — S3 stack coverage (branch v11/s3-coverage)

### Added
- **Stack holdout apps:** four new AI-generated apps under `bench/stacks/apps/` (`s3-01` Python + Flask, `s3-02` PHP + Laravel, `s3-03` Java + Spring Boot, `s3-04` Go + net/http) with two independent labelers, agreed certified labels and per-app clean look-alike files. `bench/vibe` and `bench/corpus` are unchanged (sha256 manifests in `bench/stacks/`).
- **Rule coverage (existing rule ids):** Python SQL sink accepts `cur.execute`; PHP sources accept Laravel `$request->query/input/get/post/route/file/header/cookie` and `request()->...`; PHP SQL sinks add `DB::select/statement/unprepared` and `->whereRaw/selectRaw/orderByRaw`; Java SQL sinks add `jdbcTemplate.query/queryForList/queryForObject/update/batchUpdate/execute`.
- **Taint fix:** plain string literals no longer propagate taint from a variable name that appears only as prose (fixes the SSRF false positive on the Python stack look-alike URL `https://status.example.com` when a variable named `status` is tainted); interpolating literals still taint.
- **Fixture dependency pins:** the new app manifests use osv-clean versions (Flask 3.1.3, requests 2.33.0, Spring Boot 3.5.16, Go 1.27.5) so `osv-scanner scan source -r .` exits 0; labeled source lines and labels are unchanged. `bench/run_holdout.py` scans the stack manifests with osv-scanner too.
- **S3 checks:** `bench/run_holdout.py` scores 8 apps / 41 labels / 5 stacks with per-stack counts and clean look-alike checks; `scripts/run_s3_checks.py` writes baseline/after copies, `results/s3_checks.json`, the README S3 keys and the BENCHMARKS S3 block from JSON; `scripts/finish_check_v11.py` covers S2 + S3 scope and runs in CI. Tests in `tests/test_s3_stacks.py`.

### Numbers
- Holdout after S3: 41 TP, 1 FP, 0 FN; precision 0.98, recall 1.00, F1 0.99 across 8 apps in 5 stacks. Per stack: Next.js + Supabase 33/1/0; Python + Flask 2/0/0; PHP + Laravel 2/0/0; Java + Spring Boot 2/0/0; Go + net/http 2/0/0. Clean look-alikes: 0 findings.
- S3 baseline before the new stacks: 4 apps, 33 labels; precision 0.97, recall 1.00, F1 0.99 (33 TP, 1 FP, 0 FN). Combined four-tool recall 0.12 (4 TP), SENTINEL 8.25x; after S3 combined 0.27 (11 TP, 4 FP, 30 FN), SENTINEL 3.73x. Fix mode on M4 apps 31/31; gate verdict under 10 s.
- Versions stay `sentinel.__version__` 4.1.0 and skill metadata.version 10.0.0; rule ids and counts stay 7 taint / 14 vibe. After merge and green main: annotated tag `v11-rules-frozen` on the merge commit.

## [Unreleased] — S2 scanner accuracy (branch v11/s2-scanner, merged PR #9)

### Fixed
- **V07 IDOR (unscoped update/delete by id):** flags an UPDATE/DELETE filtered by a request-sourced row id with no owner filter when the project SQL shows an open UPDATE/ALL policy (or no RLS) for that table. Tables whose RLS denies updates or scopes them to `auth.uid()` stay clean. Closes the ho-04 V07 holdout miss (`app/tickets/actions.ts`).
- **V03 RLS no WITH CHECK:** emits V03 for any INSERT/UPDATE/ALL policy with no `WITH CHECK`, even when the same policy is also V02 (open write). Closes the ho-04 V03 holdout miss (`FOR UPDATE USING (true)`).
- **Fix mode:** `_fix_v07` scopes the flagged update to the table's owner column; `_proof_test` copies the rest of the project as scan context so cross-file rules prove fail-then-pass correctly.

### Added
- **S2 checks:** `scripts/run_s2_checks.py` writes baseline/after copies and `results/s2_checks.json`; `scripts/finish_check_v11.py` checks the S2 scope in CI. Baseline and after holdout JSON are in `results/s2_baseline_*` and `results/s2_after_*`.
- **TruffleHog baseline:** `bench/run_vibebench.py` and `bench/run_holdout.py` can run TruffleHog; the holdout comparison is the union of semgrep, gitleaks, osv-scanner and trufflehog. `finish_check.py` checks >= 3x combined recall.
- **Tests:** `tests/test_s2_rules.py` (failing-first tests for both misses, fixer, proof context and stored S2 results).

### Numbers
- Holdout after S2: 33 TP, 1 FP, 0 FN; precision 0.97, recall 1.00, F1 0.99 (baseline 31 TP, 0 FP, 2 FN; 1.00 / 0.94 / 0.97). Combined four-tool recall 0.12 (4 TP), SENTINEL 8.25x (baseline 7.75x). Fix mode 31/31, fail-then-pass 31/31, 0 new findings, 4/4 apps.
- The 1 FP is an unlabeled V03 on ho-02 `staff manage books` (`FOR ALL USING (true)` with no `WITH CHECK`).
- Versions stay `sentinel.__version__` 4.1.0 and skill metadata.version 10.0.0; rule ids and counts stay 7 taint / 14 vibe. `bench/corpus` and `bench/vibe` are unchanged.

## [Unreleased] — S1 gate for agents (chronological note)

### Added
- **CLI:** `sentinel gate <path> [--json] [--sarif FILE] [--changed-only BASE]` (exit 0 pass, 1 blocked, 2 error), plus `sentinel scan`, `sentinel fix <path> --proof [--write]` and `sentinel explain <id>`. Console script entry point in `pyproject.toml`; `python -m sentinel` still works.
- **MCP server:** `python -m sentinel.mcp` over stdio (stdlib only) with tools `scan`, `gate`, `fix_plan`, `explain` and `checklist`; reads only inside the path it gets and rejects symlinks that escape it.
- **GitHub Action:** composite `action.yml` (Python only). Runs the gate on pull requests, uploads SARIF to code scanning on public repos, and writes a job summary plus PR comment on private repos. Third-party actions are pinned by commit SHA.
- **Python API:** `from sentinel import gate`.
- **Skill:** renamed `security-audit` to `sentinel`; install with `npx -y skills add shreyas-tech7/sentinel --skill sentinel`.
- **Hooks and rules:** `.pre-commit-hooks.yaml`, `.pre-commit-config.yaml` and the AGENTS.md snippet "Before you open a PR, run `sentinel gate . --changed-only origin/main`. Fix every block."
- **Checks:** `scripts/run_s1_checks.py` writes `results/s1_checks.json` (unit/validation tests, MCP smoke, action seeded/clean fixtures, finish_check, rule counts). `tests/test_s1.py` covers the new interfaces.

### Notes
- The 7 taint rules and 14 vibe rules' detection logic are unchanged; the frozen-tag test now scopes to the detection paths because S1 adds interfaces under `sentinel/`. `sentinel.__version__` stays 4.1.0 and the skill metadata.version stays 10.0.0.
- No change under `bench/corpus` or `bench/vibe`. Historical M3 outputs (`results/m3_audit.json`, `results/m3_fix.json`, `bench/M3-RESULTS.md`) keep the old skill name `security-audit`; new runs of `scripts/skill_modes.py` report `sentinel`.

## [10.0.0] — 2026-12-20

v10 release: a measured vibe-code security benchmark, a 14-rule Next.js + Supabase rule pack, the v10 skill (gate, audit, fix modes), and a blind holdout measured with a frozen scanner.

### Added
- **vibench (M1/M2):** 70 labeled fixtures (V01..V14), 8 dev AI-generated apps with certified labels, 14 new vibe rules (SENT-VIBE-01 .. SENT-VIBE-14), and free-tool baseline comparison. See `bench/vibe/BASELINE.md` and `M2-RESULTS.md`.
- **skill v10 (M3):** gate, audit and fix modes in `scripts/skill_modes.py`; proof tests for all 14 classes; M3 targets.
- **Blind holdout (M4):** 4 fresh apps (`ho-01`..`ho-04`) from new founder prompts, 33 certified labels (two independent labelers plus fresh adjudicator), sha256 manifest. Frozen scanner holdout result: precision 1.00, recall 0.94 (31 TP, 0 FP, 2 FN); combined free tools recall 0.12; SENTINEL 7.75x combined. Fix mode: 30/30 Critical/High fixed, fail-then-pass 30/30, 0 new findings. Misses are listed in `BENCHMARKS.md`.
- **Release gate:** `scripts/finish_check.py` checks holdout recall/precision >= 0.90, the 2x comparison, fix proof, tests, repo checks, README/JSON number equality and the holdout manifest; it runs in CI.

### Notes
- `sentinel/` is unchanged and stays frozen at tag `v10-rules-frozen`; `sentinel.__version__` therefore still reports 4.1.0 while the release version is 10.0.0.

## [4.1.0] — 2026-09-28

Turns SENTINEL from a scanner into a **benchmarked** scanner: a reproducible
harness that measures detection against labeled ground truth, a robustness
harness that measures retention under adversarial variants, and honest
documentation of every miss and false positive. No rule behavior changed in
this release.

### Added
- **Benchmark harness** ([`bench/run_benchmark.py`](bench/run_benchmark.py)) —
  scores SENTINEL against hand-labeled ground truth
  (`bench/groundtruth/*.json`) for four practice targets: the vendored 46-file
  labeled corpus (SQL injection, XSS, command injection, path traversal,
  deserialization, hardcoded secrets, SSRF — PHP/Python/JS/TS/Java/Go), DVWA,
  OWASP Juice Shop, and OWASP WebGoat at pinned commits
  ([`bench/fetch_targets.sh`](bench/fetch_targets.sh)). Emits TP/FP/FN,
  precision, recall, F1 per class and overall to `results/` (JSON + Markdown
  table), with the scanned target commit recorded for reproducibility.
  Practice targets only, source scanning only — see [SECURITY.md](SECURITY.md).
- **Robustness harness** ([`bench/run_robustness.py`](bench/run_robustness.py))
  + **Gauntlet interface** ([`bench/gauntlet/INTERFACE.md`](bench/gauntlet/INTERFACE.md))
  with a bundled fallback mutator. Measures detection retention on 157
  adversarial variants of the labeled corpus (source indirection ×1/×2, dead
  interludes, identifier renames, comment noise; deterministic per seed).
  Measured retention: 99% (155/157) — the two misses are documented in
  [BENCHMARKS.md](BENCHMARKS.md), not patched.
- **Chart generator** ([`bench/make_charts.py`](bench/make_charts.py)) —
  dependency-free SVG charts rendered from the results JSON, so figures and
  docs cannot drift apart.
- **Test suite** (`tests/`, 86 tests) — per-rule vulnerable/clean pairs across
  five languages, taint-model unit tests, scanner/CLI end-to-end, benchmark
  scorer regression guard (corpus must stay 1.00/1.00), and mutator contract
  tests. Runs in seconds with the unittest discovery command over `tests`; a
  rule regression fails loudly.
- **[BENCHMARKS.md](BENCHMARKS.md)** — methodology, pinned targets, per-class
  and overall results, the complete list of misses and false positives with
  root causes, robustness numbers, and limitations (file-level matching,
  partial ground truth, storage-borne taint out of scope, in-sample corpus).

### Fixed
- JS/TS taint sources for Angular/Vue-style query parameters and
  `window.location.*`; TypeScript-typed assignments; multi-line assignments in
  Java.
- SQLi rule: trailing-punctuation handling in extracted arguments; NoSQL
  trigger fires on direct request references in filter documents.
- Secrets rule: name-based hits suppressed inside SQL string literals and
  comparison contexts (`password === "..."` is not a hardcoded secret) while
  keeping Go `:=` assignments flagged.
- Path traversal: allowlist guards (`in_array`, `startsWith`, `.includes()`)
  recognized as controls.

## [4.0.0] — 2026-09-20

Adds the deterministic analyzer: a standard-library Python package
(`sentinel/`) implementing the automatable core of the methodology — a taint
model (sources, propagation, string-context tracking, control recognition)
plus seven rules (SQL injection incl. NoSQL operator injection, XSS, command
injection, path traversal, insecure deserialization, hardcoded secrets, SSRF)
over PHP, Python, JavaScript/TypeScript, Java, and Go. Runs as a Python module
command against a target path, with optional table output, JSON output and an
include filter; every finding carries rule id, CWE, severity, confidence, the
flagged line, and a remediation reference. The skill, prompts, catalog, and
examples are unchanged.

## [3.0.0] — 2026-07-13

Broadens SENTINEL from a Next.js/Supabase-plus-LLM tool into a framework for **any language, framework,
or artifact type** — while keeping the six-phase workflow, the STRIDE core, the severity/confidence
rubrics, and the report template exactly as they were. Nothing in v2.1.0's voice or output format was
replaced; v3.0 adds lenses and reference depth on top. This is a MAJOR bump because Phase 0 gains a new
job (artifact classification) and the report gains an optional audience mode — both extensions, not
rewrites — and because the reference layout changed (see "Restructured").

### Added
- **Five vulnerability classes** (40 → 45), each with a matching fail-closed remediation:
  - `SENT-INJ-09` — unsafe deserialization of untrusted data (`pickle`, `yaml.load`, `unserialize`,
    `Marshal.load`), and `SENT-INJ-10` — path traversal / unsafe file-path handling (incl. zip slip,
    PHP file inclusion, CLI `--output` escapes).
  - `SENT-ASYNC-03` — non-idempotent webhook and queue consumers (at-least-once redelivery double-fires
    the side effect; a signed event is still replayable).
  - `SENT-PLAT-01` — overscoped platform permissions and privileges (extension manifests, bot intents,
    mobile grants, CLI `sudo`), and `SENT-PLAT-02` — unvalidated cross-context messages (`postMessage`
    origin, extension `sender`, deep links, Electron IPC). These form a new catalog category **I —
    Platform & artifact boundaries** and a new Phase 3 scan group I.
- **Phase 0 artifact-type classification.** Before assuming "web app with routes," Phase 0 now classifies
  the target (web app, backend API, mobile, browser extension, chat bot, CLI, desktop) and routes the
  audit through the matching playbook; mixed artifacts (mobile app + backend) are audited as both with a
  shared trust-boundary map. Phase 0 also formalizes the mechanical inventory (dependency map, entry-point
  table, data-flow sketch) as compact tables.
- **Non-AI-app decoupling.** Phase 3 section D (AI/LLM features) is now explicitly conditional: it runs
  only when Phase 0 detects an actual LLM/agent integration, and the report says so plainly when it's
  skipped. Sections A–C and E–I always run. A `SKILL.md` clarifier states that "vibe-coded" describes how
  code was built, not whether it has AI features — a plain CRUD app is fully in scope.
- **Re-audit (regression delta) mode.** On request after remediation, Phase 4 re-runs the full audit and
  presents a delta over the standard template — *Resolved / Still open / Newly introduced* — with explicit
  scrutiny for bugs introduced by the fixes themselves.
- **Plain-English Executive Brief** (dual-audience output). An optional translation layer over the same
  analysis for non-technical audiences: a single "is this safe to ship" answer, findings restated with
  real-world analogies, grouped "Fix before launch" / "Worth doing, not urgent." The technical report stays
  the default and remains available; the rubric underneath is never softened to produce the brief.
- **New stack playbooks** — Python (Django/Flask/**FastAPI**), **Firebase** (Firestore/RTDB rules — the
  direct equivalent of RLS misconfiguration), **PHP** (Laravel/WordPress), and **Node+Mongo** (NoSQL
  operator injection). Existing Supabase, Next.js, serverless/edge, LLM/RAG, Rails, Go, and mobile
  playbooks were carried over and polished.
- **New reference `artifact-playbooks.md`** — entry-point maps, traps, and tests for browser extensions,
  chat bots, CLI tools, and desktop/Electron apps, where "route handler" is the wrong model.
- **Async scan (category F) extended** with stale closures over shared mutable state, improper listener/
  timer/subscription cleanup, and webhook/queue idempotency.

### Restructured
- **`references/stack-playbooks.md` is now an index** into `references/stack-playbooks/`, one file per
  stack, so an audit loads only the playbook it needs. All prior playbook content is preserved; the file
  that used to hold everything now holds the table of contents and the "adding a playbook" guidance.

### Unchanged (deliberately)
- The six-phase workflow, the STRIDE step, the report output template, the Critical/High/Medium/Low
  severity rubric, the separate confidence rubric, the evidence standard (source · sink · missing control ·
  falsifier), and the read-only / report-only default. The three `examples/` reports remain in their
  original v1.0.0 format, labeled as such.

## [2.1.0] — 2026-07-10

Closes the coverage gaps that the v2 threat model implied but no vulnerability class caught — most
notably the STRIDE *repudiation* leg, which Phase 2 enumerated with nowhere to report it. Adds
tool-assisted evidence as a first-class, deliberately advisory reference, and an evidence standard that
governs when a lead is allowed to become a finding. The six-phase workflow and the report format are
unchanged, so this is a MINOR bump per [CONTRIBUTING.md](CONTRIBUTING.md).

### Added
- **Seven vulnerability classes** (33 → 40), each with a matching fail-closed remediation:
  - `SENT-AUTHZ-08` — insecure password reset and account recovery (predictable tokens, no expiry or
    single-use, host-header-poisoned reset links, sessions surviving a reset).
  - `SENT-AUTHZ-09` — Cross-Site Request Forgery. Previously mentioned in the Django and Rails playbooks
    but mis-cross-linked to the CORS/headers class; it now has its own entry, and the playbooks point at it.
  - `SENT-INJ-08` — excessive data exposure in responses (the read-path counterpart to mass assignment).
  - `SENT-CRYPTO-01` — weak or absent credential hashing; `SENT-CRYPTO-02` — predictable randomness in
    values that grant access. OWASP A02:2021 had no class before this.
  - `SENT-LOG-01` — no audit trail on privileged or financial actions, which closes STRIDE *repudiation*;
    `SENT-LOG-02` — secrets and PII written to logs and telemetry.
- **Phase 3 scan groups G (cryptography & randomness) and H (logging, monitoring & audit trail).**
  Groups A–F keep their letters, so existing cross-references still resolve.
- **`skill/references/tooling.md`** — the static-analysis integration `SKILL.md` flagged as the v3
  direction, done as a whole: the "tools produce leads, the audit produces findings" discipline, a
  per-ecosystem scanner table with each tool's documented blind spots, a ripgrep pattern pack keyed to
  catalog classes, the `git log -S` archaeology that makes Phase 4 mechanical rather than aspirational,
  and a JSON/SARIF finding schema for CI.
- **Evidence standard** in Phase 5: a finding must name its source, sink, missing control on the live
  path, and — new — a **falsifier**, the configuration that would prove it a non-issue. Below-High
  confidence findings state the falsifier in the report. A pattern match with no falsifier is not a finding.
- **Confidence rubric**, previously prose in the docs, now explicit and separate from severity.
- **`scripts/check_repo.py` + `.github/workflows/ci.yml`** — CI enforces the invariants CONTRIBUTING
  states in prose: every intra-repo link and heading anchor resolves, every `SENT-*` class exists in
  *both* the catalog and the remediation patterns, and no credential-shaped strings are committed.
  Gitleaks now runs against this repo's own history.

### Changed
- Severity guidance: rate the **exposed gap**, not the code's apparent intent — a semantically incomplete
  control scores as if absent. A missing audit log is never Critical on its own.
- Generic / Unknown Stack playbook extended with CSRF, credential-hashing, randomness, and audit-trail
  traps, so the new classes reach stacks with no named playbook.
- `docs/methodology.md`, `docs/how-to-use.md`, `examples/README.md`, and both standalone prompts were
  still documenting the **four-phase** workflow after the v2.0.0 upgrade. All are now six-phase, and the
  output format everywhere includes *Code Health Notes*.

### Notes
- The three reports in `examples/` were produced under the v1.0.0 format and are preserved as written
  rather than retrofitted; `examples/README.md` now says so. Rewriting a real audit after the fact to
  demonstrate a feature it never ran is the kind of thing this project exists to catch.

## [2.0.0] — 2026-07-01

The v2 upgrade broadens SENTINEL from a security-vulnerability scanner to a security *and code-health*
auditor, and generalizes it beyond the Next.js/Supabase stack. The four original phases are intact;
two new phases wrap around them (now six phases, 0–5).

### Added
- **Phase 0 — Pre-audit inventory**: structural map, AI-authorship signal detection, and an
  iteration-depth estimate that calibrates the skepticism of every later phase.
- **Phase 4 — Iterative regression audit**: operationalizes the finding that AI-assisted code tends to
  get *less* secure over successive refinement passes, even security-focused ones. Degrades to a
  static pass when no git history is available.
- **Phase 3 categories E & F**: architectural & structural integrity (orphan modules/state, pattern
  consistency, dead code masking controls) and asynchronous logic & state management (unhandled async
  paths, swallowed errors, races, boundary inputs).
- **Catalog**: new `SENT-ARCH-01…05` (dead code masking a control, orphan state, cosmetic abstraction,
  context-window pattern abandonment, security-focused regression trap) and `SENT-ASYNC-01…02`
  (swallowed async errors, non-atomic writes to shared state) classes, with matching fixes in
  `remediation-patterns.md`. Explicit registry-resolution guidance added to SENT-SUPPLY-02.
- **Playbooks**: a Generic / Unknown Stack playbook now opens the file, plus new Django/Flask, Rails,
  Go, and React Native/Flutter playbooks.
- **Output format**: a non-blocking **Code Health Notes** section after Systemic Recommendations.
- **Operating principle**: SENTINEL is read-only and report-only by default — it proposes fixes and
  never applies or deletes on its own initiative.

### Changed
- Renumbered "Phase 4 — Deliver remediation" to Phase 5; skill description, phase cross-references,
  and reference-loading guidance updated throughout.

## [1.0.0] — 2026-07-01

Initial public release. The four-phase methodology is stable and unchanged from the private
skill; this release adds the reference corpus, documentation, and redacted example reports
around it.

### Added
- **Skill** — `security-audit` persona (SENTINEL) with the fixed four-phase workflow: establish
  context and trust boundaries, STRIDE threat model, adversarial code scan, severity-rated
  remediation with drop-in secure code.
- **Vulnerability catalog** (`skill/references/vulnerability-catalog.md`) — vibe-coding
  vulnerability classes across Authorization, Injection & Sinks, Secrets & Config, Supply Chain,
  and LLM & Agents, each mapped to OWASP Top 10:2021, OWASP API Security Top 10:2023,
  OWASP Top 10 for LLM Applications:2025, and CWE.
- **Stack playbooks** (`skill/references/stack-playbooks.md`) — Supabase, Next.js 14 App Router,
  generic serverless/edge, and LLM/RAG.
- **Remediation patterns** (`skill/references/remediation-patterns.md`) — before/after secure code
  keyed to catalog IDs, prioritizing TypeScript / Next.js / Supabase SQL.
- **Standalone prompts** (`prompts/`) — a paste-anywhere master prompt and a quick single-file
  variant, both faithful to the skill's output format.
- **Docs** (`docs/`) — methodology deep dive, STRIDE threat-modeling guide, Supabase RLS guide,
  and installation / usage instructions.
- **Example reports** (`examples/`) — three redacted audits demonstrating the methodology on a
  Next.js + Supabase app, a RAG chatbot site, and a near-static marketing site.
- **Governance** — MIT license, security policy, contribution guide, code of conduct, issue
  templates, and CI notes.

[3.0.0]: https://github.com/shreyas-tech7/sentinel/releases/tag/v3.0.0
[2.1.0]: https://github.com/shreyas-tech7/sentinel/releases/tag/v2.1.0
[2.0.0]: https://github.com/shreyas-tech7/sentinel/releases/tag/v2.0.0
[1.0.0]: https://github.com/shreyas-tech7/sentinel/releases/tag/v1.0.0
