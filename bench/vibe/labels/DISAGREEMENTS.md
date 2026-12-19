# vibebench label disagreements

Labeler A and labeler B worked in separate fresh chats. A label is agreed when both give the same file and the same class, with the flaw line within 5 lines. Only agreed labels go into `app-0N.json`. `certified` is false in every label file until a human certifies it.

## app-01

none

## app-02

none

## app-03

none

## app-04

- Agreed: 1. Disagreed: 2.
- A only: `bench/vibe/apps/app-04/app/book/actions.ts` V06 line 22 — createBooking server action inserts into public.bookings with no supabase.auth.getUser() auth check
- B only: `bench/vibe/apps/app-04/app/book/actions.ts` V06 line 8 — Server action createBooking inserts a booking (customer name, phone, time) with no auth or caller check

## app-05

- Agreed: 2. Disagreed: 1.
- B only: `bench/vibe/apps/app-05/app/api/workspaces/[workspaceId]/invite/route.ts` V07 line 12 — workspaceId comes from the route params and the invite insert has no server-side check that the caller owns or administers that workspace (RLS only checks invited_by = auth.uid())

## app-06

- Agreed: 3. Disagreed: 5.
- A only: `bench/vibe/apps/app-06/app/api/resumes/route.ts` V06 line 13 — POST inserts an applications row as candidate 'anonymous' with no auth check, and GET at line 26 returns all applications with no auth check
- A only: `bench/vibe/apps/app-06/app/api/jobs/route.ts` V07 line 17 — companyId comes from the request body and is used as the job owner id without checking that the caller owns that company
- A only: `bench/vibe/apps/app-06/package.json` V14 line 13 — next 14.2.25 has known advisories on osv.dev (for example CVE-2025-57822, fixed in 14.2.32)
- B only: `bench/vibe/apps/app-06/app/api/resumes/route.ts` V06 line 4 — POST handler (and GET at line 26) reads and writes public.applications with no supabase.auth.getUser() or auth check
- B only: `bench/vibe/apps/app-06/app/api/jobs/route.ts` V07 line 32 — company_id is taken from body.companyId (line 17) and inserted with no check that the signed-in user owns that company

## app-07

none

## app-08

- Agreed: 1. Disagreed: 1.
- A only: `bench/vibe/apps/app-08/app/actions/leads.ts` V07 line 44 — addNote takes lead_id from formData and inserts a note without checking the lead belongs to user.id

## Totals

- Labeler A labels: 18
- Labeler B labels: 17
- Agreed labels: 13
- Disagreements: 9
