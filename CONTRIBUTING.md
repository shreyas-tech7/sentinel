# Contributing to SENTINEL

Thanks for helping keep this useful. SENTINEL is a security *methodology* plus a reference corpus,
not a running service — so contributions are mostly knowledge: new vulnerability classes, sharper
detection guidance, better remediations, and additional stack playbooks. The bar is that every
addition be **defensible** (a technically literate reader should agree with it) and **defensive**
(oriented toward finding and fixing, never toward attacking systems you don't control).

Please read the [Code of Conduct](CODE_OF_CONDUCT.md) and the defensive-use terms in
[SECURITY.md](SECURITY.md) first.

## Setup (five commands)

Python 3.10 or newer, standard library only. No install step is needed to run from
the source tree.

```bash
git clone https://github.com/shreyas-tech7/sentinel.git
cd sentinel
pip install -e .                                  # optional: adds the `sentinel` command
python -m sentinel scan bench/corpus/sql_injection/sqli_php_mysqli_01.php --table
python -m unittest discover -s tests              # full unit suite
```

If only `python3` exists on your system, use `python3` in place of `python`.

## How to add one scanner rule (with fixtures)

One rule per pull request. Open a request issue first with the
[feature or rule request template](.github/ISSUE_TEMPLATE/feature-or-rule-request.md).
Do not tune a rule to a benchmark target. Write the fixture first, then make the
smallest rule change that catches the general shape and stays quiet on the safe
counterpart.

1. **Find the shape.** Read [`sentinel/rules/base.py`](sentinel/rules/base.py),
   [`sentinel/rules/__init__.py`](sentinel/rules/__init__.py),
   [`sentinel/taint.py`](sentinel/taint.py) and the closest existing rule file.
2. **Add the vulnerable fixture and its safe twin.** A rule needs two inputs:
   - a fixture under `bench/corpus/<class>/` that is vulnerable, plus a clean
     look-alike;
   - a label for the fixture in `bench/groundtruth/corpus.json` with the class
     in `classes` (and `[]` for the clean file);
   - unit tests in [`tests/test_rules.py`](tests/test_rules.py) that use the
     existing `check(rule, code, lang)` helper: one test that the vulnerable
     shape fires, one that the safe counterpart does not.

   The unit tests are the primary fixtures. The corpus file is the benchmark
   fixture and must stay consistent with its label. Adding a file under
   `bench/corpus/` also changes `bench/stacks/BENCH_CORPUS.sha256`; update that
   manifest only with the owner's agreement.
3. **Implement the rule.** Put it in `sentinel/rules/<class>.py` with the
   existing `Rule` shape: `rule_id`, `vuln_class`, `cwe`, `severity`,
   `confidence`, `message`, `languages`, `check`. Register a new core rule in
   `ALL_RULES` in `sentinel/rules/__init__.py`. Note that
   `tests/test_rules.py::TestRegistry` pins the core rule count at 7 and checks
   rule IDs against the catalog; update it only when the change is agreed.
   If the rule adds a new vulnerability class, add the catalog entry and its
   remediation together (see below).
4. **Check the evals.** `evals/cases.jsonl` is capped at 10 cases by
   `tests/test_evals.py`. If you add or replace a case, keep its expected
   classes exact.
5. **Run the checks.** Do not weaken any check to make a change pass:
   ```bash
   python -m unittest discover -s tests
   python scripts/check_repo.py
   python bench/run_benchmark.py --only corpus
   sentinel gate . --changed-only origin/main
   ```
   The corpus benchmark must stay at 39 TP / 0 FP / 0 FN. A detection change
   must not add false positives on the clean corpus files.
6. **Respect the rule freeze.** Detection files are frozen at tag
   `v11-rules-frozen`. A change to them needs an owner decision in
   `DECISIONS.md`, a full benchmark rerun, and the build manifests refreshed.
   Never edit `bench/vibe`, `bench/stacks/apps` or `bench/s5_blind` to make a
   result pass.

For real gaps to start from, see [docs/starter-issues.md](docs/starter-issues.md).

## How review works

1. Open one focused PR from a branch off `main`, fill
   [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md), and
   link the issue it closes.
2. CI runs on every PR ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):
   - **structure**: `check_repo.py` (links, anchors, catalog/remediation parity,
     secret shapes), `check_schema.py`, `check_skill_package.py`,
     `check_encoding.py`, `check_standards_currency.py`;
   - **tests**: validation tests, unit tests, `finish_check.py`,
     `finish_check_v11.py`, and `ruff check --isolated --select F sentinel
     scripts tests validation`;
   - **secret-scan**: gitleaks over the full history.
3. The owner reviews every line. Expect questions on the detection claim, the
   safe counterpart, false-positive risk, and the benchmark effect. A change
   that makes a number look better by removing a miss from the labels, skipping
   a test, or editing a manifest is rejected.
4. The owner may ask for a smaller PR, a failing-before/passing-after proof, or
   a rerun of the corpus benchmark.
5. **Merge rule:** squash merge by the owner only, after every check passes and
   the owner's judge review passes. Do not merge your own PR.

## AI help policy

AI help is allowed, but it is never invisible.

- **State it in the PR.** Every PR, including the owner's, must say whether AI
  help was used, which tool, and what part it helped with. Use the AI help
  section in the PR template. "No AI help" is a valid statement.
- **Review every line yourself.** The contributor who opens the PR must read
  and understand every line, including AI-written lines, and must be able to
  explain every line in review. If you cannot explain a line, remove it or ask
  for help before you open the PR.
- **Do not paste sensitive material.** Never send secrets, private code, or
  third-party data to an AI tool.
- **A false AI help statement blocks review.** If AI help is found later and
  was not stated, the owner closes the PR until it is corrected.

## Ground rules

- **The six-phase workflow in [`skill/SKILL.md`](skill/SKILL.md) is fixed.** Improve wording and
  fix errors, but do not restructure the methodology (inventory → orient → model → scan → regress → fix) or the output
  format without opening a discussion issue first — consistency across the skill, the standalone
  prompts, and the example reports depends on it.
- **The catalog is the single source of truth.** Docs and the README link to it; they must not
  duplicate its content. If you change a classification or ID, update it in the catalog and let the
  links carry it.
- **No secrets, ever.** Do not commit `.env*`, keys, tokens, or realistic-looking fake credentials.
  Example reports use obvious placeholders only. See the redaction policy in
  [`examples/README.md`](examples/README.md).
- **Voice:** understated, precise, senior-engineer. No hype, no emoji spam. Let the substance
  carry it.

## How to add a vulnerability class

A class is not complete until it exists in **both** the catalog and the remediation patterns, and
is reachable from the scan. Follow the existing template in
[`skill/references/vulnerability-catalog.md`](skill/references/vulnerability-catalog.md):

1. **Assign an ID** in the right category namespace: `SENT-AUTHZ-*`, `SENT-INJ-*`, `SENT-SECRET-*`,
   `SENT-SUPPLY-*`, `SENT-LLM-*`, `SENT-ARCH-*`, `SENT-ASYNC-*`, `SENT-CRYPTO-*`, or `SENT-LOG-*`.
   Use the next free number.
2. **Write the entry** with every field: name, category, *what it is*, *why AI/vibe-coding tends to
   skip it*, *what to look for* (concrete sinks, patterns, missing controls), *classification*
   (OWASP / API / LLM ID + CWE ID from a current edition), *severity tendency*, and a *cross-link*
   to the fix.
3. **Add the matching fix** to
   [`skill/references/remediation-patterns.md`](skill/references/remediation-patterns.md), keyed to
   the same ID, with before/after code that **fails closed**. Every Critical/High class must have a
   drop-in fix.
4. **Wire it into the scan** if it introduces a genuinely new check category — add a line under the
   relevant Phase 3 group in `SKILL.md` and reflect it in the condensed class list inside
   [`prompts/sentinel-master-prompt.md`](prompts/sentinel-master-prompt.md).
5. **Bump the version** (see below) if you touched classifications or the mapping tables.

Prefer proposing the class first via the
[vulnerability-class issue template](.github/ISSUE_TEMPLATE/vulnerability-class.md) so the ID and
scope can be agreed before you write the full entry.

## How to add a stack playbook

Each stack playbook is its own file under
[`skill/references/stack-playbooks/`](skill/references/stack-playbooks/); add a new file there and a row
to the index table in
[`skill/references/stack-playbooks.md`](skill/references/stack-playbooks.md). For an artifact type whose
entry points aren't routes (a browser extension, bot, CLI, or desktop app), add to
[`skill/references/artifact-playbooks.md`](skill/references/artifact-playbooks.md) instead, leading with
its entry-point map. Each playbook has four parts and nothing more:

- **Key** — the one-sentence mental model for how this stack does authorization and trust.
- **Trust model** — where the client/server boundary actually sits, and which keys/roles cross it.
- **Top traps** — the specific, recurring ways vibe-coded apps on this stack bleed, each cross-linked
  to a catalog ID.
- **How to test / verify** — concrete steps to prove a control holds (or doesn't), preferably with a
  command or query.

State plainly that the methodology generalizes; the playbook only encodes the sharp edges. Propose
via the [playbook issue template](.github/ISSUE_TEMPLATE/playbook.md).

## How to improve a remediation

Fixes must be idiomatic for the stack, drop-in, and fail closed (deny by default; an error must not
grant access). If you add a language, keep the *shape* of the fix identical so the general pattern
stays legible. Note any version-specific API (e.g. a Next.js or Supabase client method that changed
between versions).

## How to add a tool

Scanners live in [`skill/references/tooling.md`](skill/references/tooling.md), and they are **advisory by
design**: they generate leads for the Phase 3 scan and never write findings. Keep the existing shape —
what it catches, the exact invocation, the catalog IDs it maps to, and the field most tool documentation
omits: **what it systematically misses.** A tool whose blind spots are undocumented gets trusted past its
competence, which is worse than not running it at all.

Do not propose changes that have SENTINEL run a scanner and transcribe its output into the report. That
inverts the discipline the project exists to enforce — that a finding requires a traced data flow and a
named falsifier.

## Versioning convention

The project version is the skill's `metadata.version` in `skill/SKILL.md`, following
[SemVer](https://semver.org/):

- **PATCH** (`1.0.x`) — wording fixes, new remediation languages, clarifications that change no
  classification.
- **MINOR** (`1.x.0`) — new vulnerability classes or playbooks; **any change to the OWASP / API /
  LLM / CWE mapping tables** (including refreshing to a new edition).
- **MAJOR** (`x.0.0`) — a change to the six-phase workflow or the report output format.

Every version bump gets a [CHANGELOG.md](CHANGELOG.md) entry under a new heading.

## Submitting

1. Fork and branch from `main` (`feat/ssrf-catalog-entry`, `docs/rls-guide-fix`).
2. Keep the change focused — one class, one playbook, or one doc per pull request.
3. Run the repo's own checks before pushing:
   ```bash
   python -m unittest discover -s tests
   python -m unittest discover -s validation
   python scripts/check_repo.py   # links, anchors, class parity, secret shapes
   ruff check --isolated --select F sentinel scripts tests validation
   sentinel gate . --changed-only origin/main
   ```
   These are the same checks CI runs ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)). It will
   fail if you add a catalog class without a remediation, or vice versa — that invariant is enforced,
   not merely requested. Also confirm no `.env*` is staged.
4. Reference the issue you opened, fill in the tests you ran, state any AI help, and describe how
   you verified any code you added actually blocks the attack it claims to.

Thank you — careful, defensible contributions are what keep this credible.
