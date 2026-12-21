# AGENTS.md

Every agent (Claude Code, Cowork, Codex, Hermes) reads this file before it does anything.
Confirm with this first line in your reply: "Read AGENTS.md (version <date>)."

AGENT-RULES START (version 2026-11-30)
These are stand-in rules. The agents-kit installer replaces everything between the
START and END lines with the current shared rules. Do not edit this block by hand.

1. Do not ask questions. If something is not clear, write your assumption and continue.
2. Do not stop until you have a deliverable result.
3. Use free tools and free tiers only. Do not spend money.
4. Skip any step that needs a key, a sign-in or a payment. List it under "Manual steps".
5. Never commit secrets. Keys go in .env (git ignored). List every key in .env.example.
6. Ask before you delete files, rewrite history or change anything you cannot undo.
7. Write the least code that works. Test each step before the next step.
8. Record each real choice (stack, service, data model) in DECISIONS.md.
9. Keep README.md and PROJECT_CONTEXT.md true when setup or commands change.
10. End with a plain recap: what works, what is left, Manual steps.
AGENT-RULES END

## Project notes

Put rules that are only for this project below this line. The installer keeps them.

- Read PROJECT_CONTEXT.md next, then SCOPE.md, SECURITY.md and DECISIONS.md.
- Defensive use only. Scan code the owner has, or the pinned practice targets. Never point any tool at a third party.
- Standard library Python only for the scanner. No new runtime dependencies.
- bench/corpus holds deliberate fake credentials and vulnerable samples. Never "fix" them. They are labeled test data.
- bench/vibe holds deliberate vulnerable samples and AI-generated apps. Never fix them. They are labeled test data.
- Every number in README.md and BENCHMARKS.md must come from a script in this repo.

- Before you open a PR, run `sentinel gate . --changed-only origin/main`. Fix every block.

### Commands

| Task | Command |
|---|---|
| Install | none (Python 3.10 or newer, standard library) |
| Run | `python -m sentinel scan path/to/code --table` |
| Gate | `sentinel gate . --changed-only origin/main` (or `python -m sentinel gate ...`) |
| MCP | `python -m sentinel.mcp` (stdio JSON-RPC) |
| Test | `python -m unittest discover -s tests` |
| S1 checks | `python scripts/run_s1_checks.py` (writes `results/s1_checks.json`) |
| S2 checks | `python scripts/run_s2_checks.py` (writes `results/s2_checks.json`) |
| S3 checks | `python scripts/run_s3_checks.py` (writes `results/s3_checks.json`, README S3 keys, BENCHMARKS S3 block) |
| Lint | `ruff check --isolated --select F sentinel scripts tests` |
| Repo checks | `python scripts/check_repo.py` (links, anchors, catalog parity, secret shapes) |
| Benchmark | `bash bench/fetch_targets.sh`, then `python bench/run_benchmark.py` and `python bench/run_robustness.py` |
| Build | none (no build step) |

### Folder map

| Path | What it holds |
|---|---|
| sentinel/ | The scanner (frozen detection logic) plus gate, fix, explain, SARIF, CLI, MCP server and Python API |
| skill/ | The Claude Skill (SKILL.md) and its reference catalog and playbooks |
| bench/ | Labeled corpus, ground truth, Gauntlet mutator, benchmark scripts; `bench/stacks/` holds S3 stack apps, labels and sha256 guards (`bench/vibe` and `bench/corpus` stay unchanged) |
| tests/ | unittest suite |
| evals/cases.jsonl | Corpus files and the classes SENTINEL must report, checked by tests/test_evals.py |
| scripts/check_repo.py | Repo invariants run in CI |
| scripts/action_gate.py | Helper behind the composite `action.yml` gate action |
| docs/ prompts/ examples/ | Methodology, prompts and sample audits |
| results/ | Generated benchmark output (only chart SVGs are committed) |
