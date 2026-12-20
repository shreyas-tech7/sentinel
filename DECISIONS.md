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

## D-004: M2 vibe rule pack in its own registry, scoped to the two named V14 advisories
- Date: 2026-12-20
- Status: Accepted
- Decision: The 14 new rules SENT-VIBE-01 .. SENT-VIBE-14 live in `sentinel/rules/vibe.py` as `VIBE_RULES`, next to the seven original rules in `ALL_RULES`; `rules_for_language()` returns both. Whole-file rules use a new `Rule.file_check` hook. The scanner now reads `.sql` and `.json` files. V14 uses an offline osv.dev snapshot (`sentinel/data/advisories.json`, refreshed by `scripts/refresh_advisories.py`) of the two advisories named in the V14 class definition: CVE-2025-29927 (next) and CVE-2025-55182 (react-server-dom-*). Rules see RLS enabled in a sibling migration of the same project (the `migrations` folder), not in other fixtures.
- Why: `tests/test_rules.py` pins `ALL_RULES` at 7; keeping the core list unchanged keeps the old corpus and that test intact. next 14.2.25 is clean for the two named advisories (`v14_clean_next_14_2_25` requires that), so the rule does not flag it; the app-06 V14 label rests on CVE-2025-57822 (fixed 14.2.32) and stays a recall miss (18/19 = 0.95, above the 0.80 target).
- Options we skipped: adding the 14 rules to `ALL_RULES` (breaks the pinned-7 test); flagging any advisory osv.dev reports on the pinned version (would flag clean fixtures and app-02, which pins next 14.2.25 with no V14 label); a per-app project index in the scanner (a `migrations` folder scope is enough for V01).
- Undo cost: low. Remove `sentinel/rules/vibe.py` and `sentinel/vibe/`, revert the scanner/taint/registry edits and `class_map.json`.

## D-003: vibebench app label agreement rule and adjudicator certification
- Date: 2026-12-19
- Status: Accepted
- Decision: Labeler A and B agree when the label has the same file, the same class, and the flaw lines fall in the same function (TypeScript/JavaScript) or the same SQL statement (.sql). Remaining single-labeler claims go to a fresh adjudicator chat (same Freebuff model family; no other family is available). V14 claims are checked on osv.dev with version, fixed version and advisory id. A label is certified when A and B agree or the adjudicator rules it real; no human reviews the labels. Labels carry `decided: true` and `certified_by`.
- Why: The M1 "line within 5" rule dropped real flaws (app-04 actions.ts V06 line 22 vs 8 in the same createBooking; app-06 resumes/route.ts V06 and jobs/route.ts V07). Ground truth of 13 agreed labels in 8 apps was too thin. The new rule gives 16 agreed labels and 3 adjudicated real labels (19 certified).
- Options we skipped: Keeping "line within 5" (drops same-function lines far apart in the function); human review (the owner does no manual steps); another model family for the adjudicator (Freebuff offers one family).
- Undo cost: low. Revert the `build_agreed.py` commit and the label files.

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
