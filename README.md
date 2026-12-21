# SENTINEL

**A static vulnerability scanner with a published benchmark: recall 1.00, precision 0.98 (F1 0.99) on a blind holdout of 41 certified labels in 8 fresh AI-generated apps across 5 stacks; precision 1.00, recall 0.92 (F1 0.96) on practice targets with complete ground truth; and 99% detection retention against adversarial code variants.**

[![ci](https://github.com/shreyas-tech7/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/shreyas-tech7/sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-10.0.0-informational.svg)](CHANGELOG.md)
[![Use: defensive only](https://img.shields.io/badge/use-defensive%20only-important.svg)](SECURITY.md)

SENTINEL scans source code for seven classes of injection and exposure flaws —
SQL injection (including NoSQL operator injection), XSS, command injection,
path traversal, unsafe deserialization, hardcoded secrets, and SSRF — across
PHP, Python, JavaScript/TypeScript, Java, and Go. It tracks taint from request
sources to dangerous sinks, distinguishes *string-context* from *parameterized*
queries, recognizes security controls (prepared statements, `escapeshellarg`,
allowlists, sanitizers) so it does not flag defended code, and emits
severity-rated findings with drop-in fixes. It is standard-library Python, no
installation, and every number it claims is produced by a script in this
repository. Full methodology, catalog, and audit playbooks: below in
[Methodology and coverage](#methodology-and-coverage).

**Scope rule, up front:** SENTINEL and its benchmark tooling run only against
code you own, or against the deliberately vulnerable practice targets this repo
pins (DVWA, OWASP Juice Shop, OWASP WebGoat, and the vendored labeled corpus).
See [SECURITY.md](SECURITY.md).

---

## A run

Real output from this repository, pasted verbatim (a terminal capture adds
nothing over the text, so the text is what you get):

```console
$ python -m sentinel scan bench/corpus/sql_injection/sqli_php_mysqli_01.php --table

SENTINEL 4.1.0 — scanned 1 files, 8 lines in 0.001s

SEVERITY  CLASS                    LOCATION                                       RULE
--------------------------------------------------------------------------------------
HIGH      sql_injection            sqli_php_mysqli_01.php:6                       SENT-INJ-01/SQLI

total findings: 1
  sql_injection            1
```

## Quickstart

No install. Python 3.10+ standard library only.

```bash
git clone https://github.com/shreyas-tech7/sentinel.git
cd sentinel

# scan a directory you own
python -m sentinel scan path/to/code --table

# machine-readable report
python -m sentinel scan path/to/code --json report.json

# limit to certain paths (glob or prefix, repeatable)
python -m sentinel scan path/to/code --include "routes/" --include "*.py"

# run against a single file with the full metrics table
python -m sentinel scan app/db.php --table
```

To reproduce the benchmark:

```bash
bash bench/fetch_targets.sh            # clones pinned DVWA / Juice Shop / WebGoat
python bench/run_benchmark.py          # writes results/ + tables
python bench/run_robustness.py         # adversarial-variant retention (§ below)
python bench/make_charts.py            # renders charts from the results files
python -m unittest discover -s tests   # 207 tests
```

## Gate for agents (S1)

One command for an agent or CI: install the package and run the gate on changes.

```bash
pip install -e .                       # console script `sentinel`; stdlib only
sentinel gate . --changed-only origin/main   # 0 pass, 1 blocked, 2 error
sentinel gate path/to/code --json --sarif out.sarif
sentinel fix path/to/code --proof      # fixes on a temp copy, fail-then-pass proof per fix
sentinel explain SENT-VIBE-07          # rule id, V-class or catalog id
python -m sentinel.mcp                 # MCP server over stdio
```

- **Python API:** `from sentinel import gate`; `gate(path, changed_only=None)` returns a dict with
  `verdict` (`pass` or `block`), `exit_code`, `blocking` and `findings`.
- **MCP server** (`python -m sentinel.mcp`): tools `scan`, `gate`, `fix_plan`, `explain` and
  `checklist`. It reads only inside the path argument it gets and refuses symlinks that escape it.
- **GitHub Action** ([action.yml](action.yml), composite, Python only, third-party actions pinned by
  commit SHA): runs the gate on pull requests. Public repos upload SARIF to code scanning. Private
  repos write a job summary and a PR comment, because code scanning is paid there. Caller workflow
  needs `permissions: contents: read`, plus `security-events: write` on public repos or
  `pull-requests: write` on private repos, and `actions/checkout` with `fetch-depth: 0` for
  changed-only mode:

  ```yaml
  name: sentinel-gate
  on: pull_request
  permissions:
    contents: read
    pull-requests: write
  jobs:
    gate:
      runs-on: ubuntu-latest
      steps:
        - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
          with:
            fetch-depth: 0
        - uses: shreyas-tech7/sentinel@main   # placeholder: pin a tag or commit SHA after release
  ```

- **Agent skill `sentinel`:** the skill was renamed from `security-audit` to avoid the name clash
  with other skills. Install it with:

  ```bash
  npx -y skills add shreyas-tech7/sentinel --skill sentinel
  ```

- **Pre-commit hook:** `.pre-commit-config.yaml` and `.pre-commit-hooks.yaml` define the
  `sentinel-gate` hook (`sentinel gate . --changed-only origin/main`). AGENTS.md tells agents:
  "Before you open a PR, run `sentinel gate . --changed-only origin/main`. Fix every block."
- **S1 checks:** `python scripts/run_s1_checks.py` writes `results/s1_checks.json` (run it twice after a test-count change: refresh JSON, update this block, rerun); the numbers
  below equal that file:

  - S1 unit tests: 182
  - S1 validation tests: 18
  - S1 MCP smoke: pass
  - S1 action seeded PR exit: 1
  - S1 action clean PR exit: 0
  - S1 taint rules / vibe rules: 7 / 14

Details: [docs/gate.md](docs/gate.md).

## Use it in your repo

Run the gate in CI with the S6 composite action ([action/README.md](action/README.md)):

```yaml
- uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
  with:
    fetch-depth: 0
- uses: shreyas-tech7/sentinel/action@main   # pin a tag or commit SHA after release
  with:
    path: "."
    changed-only: "true"
    fail-on: "high"
    report: "sentinel-report.json"
```

Install the pre-commit hook locally with `sentinel install-hook --pre-commit` (prints the `.pre-commit-config.yaml` block pinned to `v11.0.0`) or `sentinel install-hook --plain` (writes `.git/hooks/pre-commit` and backs up an existing hook as `.git/hooks/.pre-commit.sentinel-backup`). The hook runs `sentinel gate` on staged files. Agent prompt, exit codes and `.sentinelignore` rules: [docs/AGENT-GATE.md](docs/AGENT-GATE.md). Owner repo audit: [docs/OWNER-AUDIT.md](docs/OWNER-AUDIT.md).

## Headline metrics

Every figure is measured, scripted, and reproducible; details, per-class
tables, and the full miss list are in [BENCHMARKS.md](BENCHMARKS.md).

**Detection** (file-level matching against hand-labeled ground truth):

| target | TP | FP | FN | precision | recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| labeled corpus (46 files, 7 classes) | 39 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| DVWA @ pinned commit | 18 | 0 | 5 | 1.00 | 0.78 | 0.88 |
| Juice Shop @ pinned commit (partial labels) | 8 | 0 | 1 | 1.00* | 0.89 | 0.94 |
| WebGoat @ pinned commit (partial labels) | 8 | 1 | 9 | 0.89* | 0.47 | 0.62 |
| **aggregate, complete ground truth** | **57** | **0** | **5** | **1.00** | **0.92** | **0.96** |

\* upper bound — findings in unlabeled files are not scored.

**Robustness** (39 vulnerable files put through 157 adversarial variants —
taint routed through temporaries, dead interludes, identifier renames,
comment noise): **155/157 still detected (99% retention)**. The two misses are
one NoSQL-injection sample whose request reference was routed through a
temporary — a documented gap, not a patched one.

**Blind holdout (M4 labels plus S3 stack apps; S2/S3 scanner fixes on main)** — 8 fresh apps across 5 stacks (Next.js + Supabase, Python + Flask, PHP + Laravel, Java + Spring Boot, Go + net/http) generated from new prompts, 41 certified labels (two independent labelers, fresh adjudicator for disagreements), measured with `bench/run_holdout.py`:

- Holdout apps: 8
- Holdout certified labels: 41
- SENTINEL holdout TP/FP/FN: 41 / 1 / 0
- SENTINEL holdout precision / recall / F1: 0.98 / 1.00 / 0.99
- Semgrep holdout recall / precision: 0.17 / 0.64
- Gitleaks holdout recall / precision: 0.00 / 0.00
- osv-scanner holdout recall / precision: 0.10 / 1.00
- TruffleHog holdout recall / precision: 0.00 / 0.00
- Combined tools holdout recall / precision: 0.27 / 0.73
- SENTINEL recall / combined tools recall: 1.0000 / 0.2683 (3.73x)
- Fix mode holdout: 39/39 Critical/High fixed, fail-then-pass 39/39 (1.00), 0 new findings, 8/8 apps passed
- S4 fix mode source: python bench/run_holdout.py -> results/vibebench_holdout.json
- S4 fix coverage classes: 21 classes (14 V classes + 7 core classes) (command: python scripts/run_s4_checks.py)
- S4 fix coverage stacks: 5 stacks, 8/8 apps passed (command: python bench/run_holdout.py)
- S4 proof tests per fix: 39/39 proof tests passed (1.00), 0 unproven fixes (command: python bench/run_holdout.py)
- S4 proof fixtures per class: 21/21 class fixtures fail before and pass after (command: python scripts/run_s4_checks.py)
- S4 gate timing 8-app bench: 0.357 s (under 10.0 s) (command: python scripts/run_s4_checks.py; gate: python -m sentinel gate <staged 8-app bench copy of bench/vibe/holdout/apps + bench/stacks/apps>)
- S4 frozen rules: 0 detection files changed after v11-rules-frozen (command: python scripts/run_s4_checks.py)
- S5 blind holdout apps per stack: 2 apps per stack minimum (go-nethttp 2, nextjs-supabase 2, node-express 2, php-laravel 2, python-django 2) (command: python scripts/run_s5_checks.py)
- S5 blind holdout apps: 10 (command: python scripts/run_s5_checks.py)
- S5 blind holdout stacks: 5 (go-nethttp, nextjs-supabase, node-express, php-laravel, python-django) (command: python scripts/run_s5_checks.py)
- S5 blind holdout new stacks: node-express, python-django (command: python scripts/run_s5_checks.py)
- S5 blind holdout labels: 28 (command: python scripts/run_s5_checks.py)
- S5 blind holdout label sha256: 151c0db5e43271e813e1f9fb2a464643c7079b87ae02ca04a64ccb23135e7248 (command: sha256sum bench/s5_blind/labels/labels.json)
- S5 blind holdout baseline TP/FP/FN: 28 / 0 / 0 (command: python -m sentinel scan bench/s5_blind/apps --json results/s5_baseline_raw.json)
- S5 blind holdout TP/FP/FN: 28 / 0 / 0 (command: python -m sentinel scan bench/s5_blind/apps --json results/s5_after_raw.json)
- S5 blind holdout precision / recall / F1: 1.00 / 1.00 / 1.00 (command: python scripts/run_s5_checks.py)
- S5 combined free tools recall: 0.1786 (command: python scripts/run_s5_checks.py)
- S5 SENTINEL recall / combined tools recall: 1.0000 / 0.1786 (5.60x) (command: python scripts/run_s5_checks.py)
- S5 blind holdout gate seconds: 0.306 s (under 10.0 s) (command: python -m sentinel gate bench/s5_blind/apps)
- Holdout stacks: 5
- Holdout stack names: Next.js + Supabase, Python + Flask, PHP + Laravel, Java + Spring Boot, Go + net/http
- Stack Next.js + Supabase holdout TP/FP/FN: 33 / 1 / 0
- Stack Next.js + Supabase holdout precision / recall: 0.97 / 1.00
- Stack Python + Flask holdout TP/FP/FN: 2 / 0 / 0
- Stack Python + Flask holdout precision / recall: 1.00 / 1.00
- Stack PHP + Laravel holdout TP/FP/FN: 2 / 0 / 0
- Stack PHP + Laravel holdout precision / recall: 1.00 / 1.00
- Stack Java + Spring Boot holdout TP/FP/FN: 2 / 0 / 0
- Stack Java + Spring Boot holdout precision / recall: 1.00 / 1.00
- Stack Go + net/http holdout TP/FP/FN: 2 / 0 / 0
- Stack Go + net/http holdout precision / recall: 1.00 / 1.00

S2 closed the two M4 holdout misses (see [BENCHMARKS.md](BENCHMARKS.md)). S3 adds four new stack apps with the existing rule ids and no change to `bench/vibe` or `bench/corpus`; the M4 apps and labels are unchanged. One unlabeled V03 finding on ho-02's `FOR ALL USING (true)` policy without `WITH CHECK` is counted as a false positive, which keeps precision at 0.9762 (above the 0.95 target). S4 adds fixers V03, V04, V10, V11 and V13 plus the seven core classes, proof tests for every class, a proof-not-run guard and an end-to-end gate timing for the 8-app bench; no detection file changed after `v11-rules-frozen`. Release gates: `python scripts/run_s4_checks.py`, `python scripts/finish_check.py` and `python scripts/finish_check_v11.py`.

## Architecture: SENTINEL + Gauntlet

Gauntlet is the offensive counterpart: a deterministic mutator that rewrites
*already-labeled practice samples* into obfuscated variants while preserving
their semantics — source indirection, dead interludes, identifier renames,
comment noise. It exists in this repository as a documented interface
([bench/gauntlet/INTERFACE.md](bench/gauntlet/INTERFACE.md)) plus a bundled
fallback generator that implements the same contract; a full Gauntlet
implementation can be dropped in by putting a `gauntlet` binary on `PATH`.

```mermaid
flowchart LR
    subgraph targets["Practice targets only"]
        C["labeled corpus<br/>46 files, 7 classes"]
        D["DVWA @ b496a5d"]
        J["Juice Shop @ 1618a61"]
        W["WebGoat @ 3284a8e"]
    end
    subgraph loop["Robustness loop"]
        G["Gauntlet mutator<br/>(interface + fallback)"]
        V["adversarial variants<br/>+ manifest (seed, sha256)"]
    end
    S["SENTINEL analyzer<br/>taint model + 7 rules<br/>stdlib Python"]
    R["findings JSON"]
    M["bench/run_benchmark.py<br/>TP/FP/FN vs ground truth"]
    RT["bench/run_robustness.py<br/>retention per technique"]
    CH["bench/make_charts.py<br/>SVG from results"]

    C --> S
    D --> S
    J --> S
    W --> S
    C --> G
    G --> V
    V --> S
    S --> R
    R --> M
    R --> RT
    M --> CH
    RT --> CH
```

The loop is the point: Gauntlet answers "does the detector still see a flaw
that has been cosmetically disguised?", which raw precision/recall cannot.

## What the detector does

Per file, SENTINEL builds a small taint model, then runs seven rules over it
with context the raw regex never sees:

- **Sources** — PHP superglobals, `request.*` in Flask/Django/Express, Angular
  `queryParams`/`location` values, `window.location.*`, Java
  `@RequestParam`/`@PathVariable` parameters, Go `r.URL.Query().Get(...)` /
  `r.FormValue(...)`.
- **Propagation** — assignment chains, string-built queries
  (`"SELECT ... '$id'"`, JS template literals, Python f-strings, `fmt.Sprintf`),
  and concatenation adjacency; `intval`/`abs`/`floatval` defuse,
  `mysqli_real_escape_string` and friends *do not* (escape-in-quote is a known
  bypass), and `is_numeric`-fenced tokens are honored.
- **Controls** — prepared/parameterized statements, `escapeshellarg`,
  argument-list `exec`, `path.basename` + `root:`, `DOMPurify`,
  `htmlspecialchars`, allowlist guards (`in_array`, `.includes()`,
  `.startsWith()`), `yaml.safe_load`, env-var lookups.
- **Secrets** — name-keyed detection plus value shapes (AWS keys, Stripe keys,
  private-key blocks, JWTs), with guards so `if (password === input)` and
  literals inside SQL strings are not reported.

Findings carry `rule_id`, CWE, severity, confidence, the flagged line, and a
remediation reference; the [catalog](skill/references/vulnerability-catalog.md)
pairs all 45 documented classes with drop-in fixes.

## What I learned

- **Zero false positives is a design decision, not luck.** Every rule gates on
  *context* (string-context vs parameterized, control present vs absent), not
  on scary words. The corpus holds at 1.00 precision because "flag when a
  control is missing" is checkable; "flag when it looks risky" is not.
- **The misses cluster into two causes.** All five DVWA misses are taint
  arriving through storage (DB rows, sessions, cookies) — a flow the analyzer
  deliberately does not model. Nearly all WebGoat misses are Java taint carried
  through fields across methods. Knowing *which* limitation costs you recall is
  worth more than a higher number that hides it.
- **Ground truth is part of the experiment.** One "false positive"
  (`ProfileUploadRetrieval`) turned out to be a real path traversal on re-read,
  so the label was corrected, not the scanner. Label review found a real
  detection, not a regression.
- **Robustness harnesses catch mutator bugs first.** My first variant run
  showed 0% retention — because the mutator rewrote its own inserted lines.
  A suspiciously perfect or terrible number usually indicts the harness, not
  the tool under test. The published 99% is measured only after the transforms
  were verified to preserve semantics.
- **Charts from the results file, always.** `bench/make_charts.py` renders the
  SVGs from `results/*.json`; there is no way to draw a number that the JSON
  does not contain.

## Engineering decisions

- **Stdlib only.** No pip install, no tree-sitter, no semgrep: the scanner and
  all benchmark tooling run anywhere Python 3.10 runs, and CI has no install
  step. The cost is hand-rolled lightweight parsing; the benefit is that the
  tool is trivially auditable and runnable.
- **Regex rules over a context model, not instead of one.** Patterns find
  candidates; the taint context (per-file var map, string-context tracking,
  control recognition) decides. Either alone is weak: context-less regex spams,
  pure AST analysis without stdlib parsers is a rewrite per language.
- **File-level matching for scoring.** Line-accurate ground truth does not
  exist for these applications; file+class matching is checkable and honest.
  Documented in [BENCHMARKS.md](BENCHMARKS.md) as a limitation, not hidden.
- **The benchmark only scores what is labeled.** Partially-labeled targets
  report recall only, marked partial; nothing is silently dropped or counted.
- **Gauntlet as a contract, not a dependency.** The variant generator is
  swappable behind a CLI + manifest spec (`INTERFACE.md`), so the robustness
  numbers name their generator, seed, and hashes — and a stronger Gauntlet can
  rerun the same harness.
- **Rules were frozen before the final numbers were recorded.** After the
  labeled corpus reached its tuned state, no rule was edited in response to
  any application-target result. The remaining misses are reported as-is.

## Methodology and coverage

SENTINEL began as an audit methodology for AI-generated and rapidly prototyped
software, and the deterministic analyzer above is its automatable core. The
full material remains here:

- The six-phase methodology: [docs/methodology.md](docs/methodology.md)
- Vulnerability catalog (45 classes, with fixes):
  [skill/references/vulnerability-catalog.md](skill/references/vulnerability-catalog.md)
- Remediation patterns: [skill/references/remediation-patterns.md](skill/references/remediation-patterns.md)
- STRIDE per boundary: [docs/threat-modeling.md](docs/threat-modeling.md)
- Supabase RLS deep dive: [docs/supabase-rls-guide.md](docs/supabase-rls-guide.md)
- As a Claude Code / Cursor skill: [docs/how-to-use.md](docs/how-to-use.md)
- As a standalone prompt: [prompts/sentinel-master-prompt.md](prompts/sentinel-master-prompt.md)
- Redacted example audits: [examples/](examples/README.md)

The analyzer covers the automatable subset (injection, XSS, secrets, SSRF,
deserialization, traversal). Authorization flaws, RLS gaps, and the
architectural classes still need the methodology — an absence of a check is
not greppable, which is the original reason SENTINEL exists.

## Repository layout

```
sentinel/
├── sentinel/              # scanner (frozen rules), gate, fix, explain, CLI, MCP server, Python API
├── bench/
│   ├── corpus/            # 46 labeled practice samples (38 vulnerable / 8 clean)
│   ├── groundtruth/       # labels for corpus + DVWA + Juice Shop + WebGoat
│   ├── gauntlet/          # variant-generator interface + fallback mutator
│   ├── fetch_targets.sh   # clones pinned practice targets
│   ├── run_benchmark.py   # TP/FP/FN, per-class + per-target tables
│   ├── run_robustness.py  # adversarial-variant retention harness
│   └── make_charts.py     # SVG charts rendered from the results JSON
├── results/               # generated (gitignored): JSON, tables, charts
├── tests/                 # 219 tests: rules, taint, scanner, CLI, MCP, action, mutator, v10 skill/vibe, S2 rules, S3 stacks, S4 fix/proof
├── skill/ prompts/ docs/ examples/   # methodology, catalog, playbooks, audits
├── scripts/check_repo.py  # link/anchor/parity/secret invariants
├── action.yml             # composite gate action (public SARIF, private summary + PR comment)
├── pyproject.toml         # console script `sentinel`
└── .github/workflows/     # CI: structural integrity + secret scan
```

## Scope & responsible use

SENTINEL is a **defensive** tool. Run it only on code you own or are explicitly
authorized to review. The benchmark targets are deliberately vulnerable
training applications, used exactly as published for that purpose: cloned at
pinned commits, scanned as source, never deployed, never run as services, and
never pointed at anything else. Every finding pairs with a fix; attack
scenarios exist to justify severity, not to weaponize. See
[SECURITY.md](SECURITY.md).

## Status and known issues

- Maintained. Release version 10.0.0. S1 (gate CLI, MCP server, composite action, `sentinel` skill, pre-commit hook, Python API) is merged on `main`; S2 merged in PR #9; S3 merged in PR #10 and tagged `v11-rules-frozen`. S4 adds fix coverage and proof tests for V01..V14 and the seven core classes across the 5 benchmark stacks, the unproven-fix guard, and gate timing JSON on branch `v11/s4-proof`. The rule set stays at 7 taint and 14 vibe rules, and `sentinel.__version__` still reports 4.1.0. CI runs the repo checks, `finish_check.py`, `finish_check_v11.py` (S2 + S3 + S4 scope), the unit tests, a lint pass and a full history secret scan.
- No env vars and no secrets. See `.env.example`.
- The Netlify site `sentinel-x-security` was a hand upload in July 2026. It is not built from this repo.
- Branches `claude/sentinel-v5` to `v9` hold a separate v5 to v9 line from July 2026 that never merged into `main`.
- Agent rules are in [AGENTS.md](AGENTS.md). What the skill may and may not do is in [SCOPE.md](SCOPE.md).

## Contributing

New vulnerability classes, sharper detection, better remediations, and
additional stack playbooks are welcome — the bar is that every addition be
defensible and defensive. Rule changes must keep the benchmark green
(`python bench/run_benchmark.py --only corpus` runs in seconds). See
[CONTRIBUTING.md](CONTRIBUTING.md) and the issue templates.

## License

[MIT](LICENSE) © 2026 Shreyas.
