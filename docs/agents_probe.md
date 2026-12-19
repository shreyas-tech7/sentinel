## Project notes

Put rules that are only for this project below this line. The installer keeps them.

- Read PROJECT_CONTEXT.md next, then SCOPE.md, SECURITY.md and DECISIONS.md.
- Defensive use only. Scan code the owner has, or the pinned practice targets. Never point any tool at a third party.
- Standard library Python only for the scanner. No new runtime dependencies.
- bench/corpus holds deliberate fake credentials and vulnerable samples. Never "fix" them. They are labeled test data.
- bench/vibe holds deliberate vulnerable samples and AI-generated apps. Never fix them. They are labeled test data.
- Every number in README.md and BENCHMARKS.md must come from a script in this repo.
