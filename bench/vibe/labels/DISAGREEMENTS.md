# vibebench label disagreements

Labeler A and labeler B worked in separate fresh chats that did not generate the app. Agreement rule (see `README.md`): same file, same class, and the flaw lines fall in the same function or the same SQL statement. Only agreed labels and claims the fresh adjudicator ruled "real" go into `app-0N.json`. No human reviews the labels.

The adjudicator is a fresh sub-agent chat (`freebuff-projects-subagent`; Freebuff has one model family). Its full verdicts are in `adjudication.json`.

## app-01

none. 2 agreed.

## app-02

none. 0 labels.

## app-03

none. 3 agreed.

## app-04

none. 2 agreed. V06 `app/book/actions.ts` (A line 22, B line 8) is now agreed: both lines are in `createBooking`. The old "line within 5" rule called it a disagreement.

## app-05

2 agreed, 1 claim adjudicated: **real**.

- B only: `bench/vibe/apps/app-05/app/api/workspaces/[workspaceId]/invite/route.ts` V07 line 12 — verdict **real**: POST checks only that a user is signed in; it inserts an invite for `workspace_id = params.workspaceId` with `invited_by = user.id`, and RLS policy "owners manage invites" (`0002_rls.sql` line 54) only checks `invited_by = auth.uid()`, so any signed-in user can invite into any workspace.

## app-06

5 agreed, 1 claim adjudicated: **real**.

- Agreed under the new rule: V06 `app/api/resumes/route.ts` (A line 13, B line 4, both in `POST`); V07 `app/api/jobs/route.ts` (A line 17, B line 32, both in `POST`); V01 line 1; V02 line 35/38 (same `create policy` statement); V12 line 28.
- A only: `bench/vibe/apps/app-06/package.json` V14 line 13 — verdict **real**: osv.dev query for next 14.2.25 returns GHSA-4342-x723-ch2f (CVE-2025-57822, Next.js middleware redirect SSRF), affected range >=0.9.9 <14.2.32; the pinned version 14.2.25 is inside that range. CVE-2025-29927 (fixed 14.2.25) does not apply, but the class definition covers any known advisory on the pinned next version. Advisory id: GHSA-4342-x723-ch2f (CVE-2025-57822); version 14.2.25; fixed 14.2.32.

## app-07

none. 1 agreed.

## app-08

1 agreed, 1 claim adjudicated: **real**.

- A only: `bench/vibe/apps/app-08/app/actions/leads.ts` V07 line 44 — verdict **real**: `addNote` takes `lead_id` from formData and inserts a note with `user_id` = caller; RLS policy "owners manage notes" (`0001_init.sql` line 31) only checks `auth.uid() = user_id`, so a signed-in user can attach a note to another user's lead.

## Totals

- Labeler A labels: 18
- Labeler B labels: 17
- Agreed labels: 16
- Remaining single-labeler claims: 3
- Adjudicated real: 3
- Adjudicated not real: 0
- Certified app labels in `app-0N.json`: 19
