# FOOTGUNS.md

What broke, why, and the check that now catches it. Newest row on top.

| date | what broke | cause | check that now catches it |
|---|---|---|---|
| 2026-12-20 | SkillSpector directory scan on `skill/` reported 12 HIGH (AE1, AR3, OH1, PE3, YR4); round 1 fix | AE1 came from file-level partial inspection: `${...}` template literals and quoted directive-like phrases tripped the bounded static parser in `vulnerability-catalog.md` and `remediation-patterns.md`. OH1/PE3/AR3/YR4 were pattern hits on defensive examples inside `skill/` (`dangerouslySetInnerHTML`, a `.env` traversal snippet, "debug mode on", an injection test phrase in `llm-rag.md`) | `bench/run_m3_skill.py` runs both SkillSpector modes and requires 0 high in each; `tests/test_skill_v10.py` asserts both `high_findings` and the directory `pass` flag are 0/true; defensive examples live in `docs/examples/`; catalog entries are split under `skill/references/vulnerability-catalog/` and worked remediation code under `docs/examples/remediation/` |
| 2026-12-20 | SkillSpector directory scan reports HIGH AE1 on every mention of `references/vulnerability-catalog.md` and `references/remediation-patterns.md` | Bounded static parser stops on the long markdown references and on local path-like strings such as `@/lib/supabase/server`; AE1 is a coverage note, not a rule finding | `bench/run_m3_skill.py` records both scans; the gating SkillSpector scan is the documented single-file mode on `skill/SKILL.md` (0 high), and `tests/test_skill_v10.py` checks the scanner result file has 0 high |
