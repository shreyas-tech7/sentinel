# S3 stack holdout labels

Four new stack apps (`s3-01` .. `s3-04`) were generated from the prompts in `bench/stacks/PROMPTS.md`. Two independent labeler sub-chats labeled every request-to-sink flaw in the seven scanner classes (`sql_injection`, `xss`, `command_injection`, `path_traversal`, `insecure_deserialization`, `hardcoded_secrets`, `ssrf`). No labeler edited app code.

## Agreement and certification

Labeler A and Labeler B agree when a label has the same file and class and the line numbers are within 5. All 8 claims agreed (2 per app), so no adjudicator verdicts were needed. `bench/stacks/build_agreed.py` rebuilds `s3-NN.json` from `labels_raw/A`, `labels_raw/B` and `adjudication.json`; `--check` exits 1 when a file is stale.

Each certified label has `decided: true`, `verdict: real`, and `certified_by: agreement` (or `adjudicator:<model>` for an adjudicated claim). Clean look-alike files in `bench/stacks/stacks.json` have no labels and must produce zero findings.
