# FOOTGUNS.md

What broke, why, and the check that now catches it. Newest row on top.

| date | what broke | cause | check that now catches it |
|---|---|---|---|
| 2026-12-20 | SkillSpector directory scan reports HIGH AE1 on every mention of `references/vulnerability-catalog.md` and `references/remediation-patterns.md` | Bounded static parser stops on the long markdown references and on local path-like strings such as `@/lib/supabase/server`; AE1 is a coverage note, not a rule finding | `bench/run_m3_skill.py` records both scans; the gating SkillSpector scan is the documented single-file mode on `skill/SKILL.md` (0 high), and `tests/test_skill_v10.py` checks the scanner result file has 0 high |
