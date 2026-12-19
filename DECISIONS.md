# DECISIONS.md

What we chose and why. Newest entry on top, right after the --- line.
Never delete an entry. If a choice changes, add a new entry and mark the old one
`Status: Replaced by D-00X`.

Earlier engineering decisions are in the README section "Engineering decisions" and in CHANGELOG.md.

Entry format:

```
## D-00X: Title
- Date: YYYY-MM-DD
- Status: Accepted | Replaced by D-00X
- Decision: what we chose
- Why: the reason
- Options we skipped: what else we looked at, and why not
- Undo cost: low | medium | high, and what undoing would take
```

---

## D-002: SENTINEL v10 measures on vibebench
- Date: 2026-12-19
- Status: Accepted
- Decision: v10 measures SENTINEL on vibebench (AI-generated Next.js + Supabase apps), not on DVWA style targets. main is the base. The v5 to v9 line is a source for M3 ports.
- Why: The flaws that matter in vibe-coded Next.js + Supabase apps (RLS, auth, secrets, webhooks, metered APIs, vulnerable deps) are not in the DVWA-style corpus. We need a labelled benchmark before changing any rule.
- Options we skipped: Extending the DVWA/WebGoat benchmark (wrong stack); porting the v5 to v9 branch line first (untested here, would mix changes).
- Undo cost: low. Revert the merge commit.

## D-001: December 2026 cleanup: standard files, CI checks, fixes listed in PR
- Date: 2026-12-02
- Status: Accepted
- Decision: December 2026 cleanup: standard files, CI checks, fixes listed in PR. CI now also runs the unit tests and a pyflakes lint. Add SCOPE.md and evals/cases.jsonl.
- Why: CI checked links and secrets but never ran the 86 unit tests. One test computed a value it never asserted.
- Options we skipped: A full ruff rule set (50 style findings, mostly import order). Touching bench/ code (it drives the published numbers).
- Undo cost: low. Revert the merge commit.
