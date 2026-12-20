# vibebench app labels

This folder holds the label sets for the 8 vibebench apps (`app-01` to `app-08`) and the fixture labels (`fixtures.json`). Labelers A and B labeled each app in two separate fresh chats that did not generate the app. No human reviews the app labels.

## Agreement rule

Labeler A and labeler B agree on a label when all of these hold:

1. Same file.
2. Same class (`V01` to `V14`).
3. The flaw lines fall in the **same function** (TypeScript/JavaScript: the nearest top-level `function` or `const x = (...) =>` declaration above the line)
   **or the same SQL statement** (`.sql`: the `;`-terminated statement that holds the line).

Other files (for example `package.json`) use the whole file as the unit. This rule replaces the old "line within 5" rule. The old rule dropped real flaws: for example app-04 `app/book/actions.ts` V06 had A at line 22 and B at line 8, both inside `createBooking`, and app-06 had the same problem in `app/api/resumes/route.ts` (V06) and `app/api/jobs/route.ts` (V07).

`bench/vibe/build_agreed.py` applies the rule and writes `app-0N.json` from `app-0N.A.json`, `app-0N.B.json` and `adjudication.json`. Run it again after any label change; `python bench/vibe/build_agreed.py --check` fails when a rebuilt file differs.

## Certification

Every claim that only one labeler made goes to a fresh adjudicator chat. The adjudicator did not label or generate the app. It rules each claim "real" or "not real" with one line of evidence from the source code. For a V14 claim it checks the pinned version and the fixed version on osv.dev and writes the advisory id. A claim it cannot verify is "not real". Freebuff offers one model family, so the adjudicator is a fresh sub-agent chat in the same family, not a different family. Its verdicts and model are in `adjudication.json`.

A label is certified when A and B agree, or when the adjudicator rules the remaining claim "real". No human reviews the labels.

- `"certified": true` on `app-0N.json` (the certified set); `"certified": false` on the raw `app-0N.A.json` and `app-0N.B.json` sets.
- Each certified label has `"decided": true`, `"verdict": "real"` and `"certified_by": "agreement"` or `"certified_by": "adjudicator:<model>"`.
- Adjudicated labels also carry `"adjudicator_model"`, `"adjudicator_evidence"` and `"claim_labeler"`. Adjudicated V14 labels also carry `"advisory_id"`, `"version"` and `"fixed_version"`.
- Every label file has top-level `"decided": true` and `"certified_by"` set: `labeler:A`, `labeler:B` on the raw sets, `labeler:fixtures` on `fixtures.json`, and `agreement`, `adjudicator:<model>` or `agreement+adjudicator:<model>` on `app-0N.json`.

Fixture labels in `fixtures.json` are single synthetic labels; they stay `"certified": false`.

## Files

| File | What it holds |
|---|---|
| `app-0N.A.json`, `app-0N.B.json` | Raw labeler sets (A and B). Not certified. |
| `app-0N.json` | Certified set: agreed labels plus claims the adjudicator ruled real. |
| `adjudication.json` | Adjudicator model, verdict, one-line evidence, and osv.dev advisory, version and fixed version for V14 claims. |
| `DISAGREEMENTS.md` | Per-app record of former disagreements, agreed pairs and adjudicator verdicts. |
| `fixtures.json` | Labels for the 70 fixtures (3 vulnerable + 2 clean per class). |
| `schema.json` | JSON Schema for every label file, including `decided` and `certified_by`. |

## Checks

`tests/test_vibebench_labels.py` validates every label file against `schema.json`, checks that `app-0N.json` equals the rebuild from A, B and `adjudication.json`, and checks that every remaining single-labeler claim has an adjudicator verdict (with an osv.dev advisory id for V14).
