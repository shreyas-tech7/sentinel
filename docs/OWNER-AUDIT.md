# Owner repository gate audit (S6)

Read-only audit. No owner repo was changed.
Command: `python scripts/run_owner_audit.py`.
Generated: 2026-12-21T07:52:32Z.
Each row ran the gate command shown in the Command column on a shallow clone.

| Repo | Seconds | Critical | High | Medium | Low | Total | Findings by class | Top class | Top 3 files | Command |
|---|---:|---:|---:|---:|---:|---:|---|---|---|---|
| shreyas-tech7/agentqueue | 0.557 | 0 | 2 | 0 | 0 | 2 | hardcoded_secrets: 2 | hardcoded_secrets | src/agentqueue/store.py (2) | `python -m sentinel gate /tmp/sentinel-s6-owner-audit/agentqueue --json` |
| shreyas-tech7/toolshape | 0.629 | 0 | 2 | 0 | 0 | 2 | hardcoded_secrets: 2 | hardcoded_secrets | src/toolcut/taskdesk/client.py (1), tests/test_sandbox.py (1) | `python -m sentinel gate /tmp/sentinel-s6-owner-audit/toolshape --json` |
| shreyas-tech7/malicious-url-detector | 0.591 | 0 | 2 | 0 | 0 | 2 | hardcoded_secrets: 1, vibe_rls_open: 1 | hardcoded_secrets | ml/signatures.py (1), supabase/schema.sql (1) | `python -m sentinel gate /tmp/sentinel-s6-owner-audit/malicious-url-detector --json` |
| shreyas-tech7/tracefault | 0.526 | 0 | 1 | 0 | 0 | 1 | path_traversal: 1 | path_traversal | scripts/record_plan.py (1) | `python -m sentinel gate /tmp/sentinel-s6-owner-audit/tracefault --json` |
| shreyas-tech7/gatedmind | 0.712 | 0 | 5 | 0 | 0 | 5 | hardcoded_secrets: 4, ssrf: 1 | hardcoded_secrets | docs/assets/demo.js (1), src/gatedmind/bm25.py (1), tests/test_bm25_sets.py (1) | `python -m sentinel gate /tmp/sentinel-s6-owner-audit/gatedmind --json` |

Raw gate JSON: `results/s6_owner_audit/<repo>.json`. Summary: `results/s6_owner_audit/summary.json`.
