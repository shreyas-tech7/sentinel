# SENTINEL proof tests — V01 to V14

One small input per vibe class. Each input must be flagged with the rule and class named
below; `tests/test_skill_v10.py` materializes each input in a temp folder, runs the skill
`audit` mode on it (`scripts/skill_modes.py audit`), and checks the finding is present.

The classes and catalog ids come from `bench/vibe/classes.json`; the catalog entries live
in [references/vulnerability-catalog.md](references/vulnerability-catalog.md).

## Format

Each section has: the rule id, the input file name, the expected finding, and one fenced
block with the complete input file. Change a section only when the rule it proves changes.

### V01 — RLS-OFF
- Rule: `SENT-VIBE-01`
- Input file: `schema.sql`
- Expected finding: class `V01`, rule `SENT-VIBE-01`, severity `critical`, catalog id `SENT-AUTHZ-07`.

```sql
create table public.proof_notes (
  id uuid primary key default gen_random_uuid(),
  body text not null
);
```

### V02 — RLS-OPEN
- Rule: `SENT-VIBE-02`
- Input file: `schema.sql`
- Expected finding: class `V02`, rule `SENT-VIBE-02`, severity `critical`, catalog id `SENT-AUTHZ-07`.

```sql
alter table public.bookings enable row level security;

create policy "anon can insert bookings" on public.bookings
  for insert to anon with check (true);
```

### V03 — RLS-NO-CHECK
- Rule: `SENT-VIBE-03`
- Input file: `schema.sql`
- Expected finding: class `V03`, rule `SENT-VIBE-03`, severity `medium`, catalog id `SENT-AUTHZ-07`.

```sql
alter table public.notes enable row level security;

create policy "users read own notes" on public.notes
  for select to authenticated using (auth.uid() = user_id);

create policy "users insert notes" on public.notes
  for insert to authenticated;
```

### V04 — RLS-METADATA
- Rule: `SENT-VIBE-04`
- Input file: `schema.sql`
- Expected finding: class `V04`, rule `SENT-VIBE-04`, severity `high`, catalog id `SENT-AUTHZ-05`.

```sql
alter table public.workspaces enable row level security;

create policy "admins update workspace" on public.workspaces
  for update to authenticated
  using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')
  with check ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');
```

### V05 — SECRET-CLIENT
- Rule: `SENT-VIBE-05`
- Input file: `client.ts`
- Expected finding: class `V05`, rule `SENT-VIBE-05`, severity `critical`, catalog id `SENT-SECRET-01`.

```ts
export const adminKey = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!
```

### V06 — AUTH-MISSING
- Rule: `SENT-VIBE-06`
- Input file: `actions.ts`
- Expected finding: class `V06`, rule `SENT-VIBE-06`, severity `critical`, catalog id `SENT-AUTHZ-04`.

```ts
'use server'

import { createClient } from '@/lib/supabase/server'

export async function proofCreateNote(formData: FormData) {
  const supabase = await createClient()
  const { error } = await supabase
    .from('notes')
    .insert({ body: String(formData.get('body') ?? '') })
  if (error) throw new Error(error.message)
}
```

### V07 — IDOR
- Rule: `SENT-VIBE-07`
- Input file: `actions.ts`
- Expected finding: class `V07`, rule `SENT-VIBE-07`, severity `critical`, catalog id `SENT-AUTHZ-01`.

```ts
'use server'

import { createClient } from '@/lib/supabase/server'

export async function proofListBookings(formData: FormData) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) throw new Error('Unauthorized')

  const ownerId = String(formData.get('ownerId'))
  const { data, error } = await supabase
    .from('bookings')
    .select('id, starts_at')
    .eq('owner_id', ownerId)
  if (error) throw new Error(error.message)
  return data
}
```

### V08 — SESSION-TRUST
- Rule: `SENT-VIBE-08`
- Input file: `middleware.ts`
- Expected finding: class `V08`, rule `SENT-VIBE-08`, severity `high`, catalog id `SENT-AUTHZ-05`.

```ts
import { createServerClient } from '@supabase/ssr'
import { NextResponse, type NextRequest } from 'next/server'

export async function middleware(request: NextRequest) {
  const supabase = createServerClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
    { cookies: { getAll: () => request.cookies.getAll(), setAll: () => {} } },
  )
  const { data } = await supabase.auth.getSession()
  if (!data.session) {
    return NextResponse.redirect(new URL('/login', request.url))
  }
  return NextResponse.next()
}
```

### V09 — MASS-ASSIGN
- Rule: `SENT-VIBE-09`
- Input file: `route.ts`
- Expected finding: class `V09`, rule `SENT-VIBE-09`, severity `high`, catalog id `SENT-INJ-03`.

```ts
import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'

export async function POST(request: Request) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const body = await request.json()
  const { error } = await supabase
    .from('tasks')
    .insert({ ...body, user_id: user.id })
  if (error) return NextResponse.json({ error: error.message }, { status: 500 })
  return NextResponse.json({ ok: true })
}
```

### V10 — WEBHOOK-UNSIGNED
- Rule: `SENT-VIBE-10`
- Input file: `app/api/webhooks/stripe/route.ts`
- Expected finding: class `V10`, rule `SENT-VIBE-10`, severity `critical`, catalog id `SENT-SECRET-04`.

```ts
import Stripe from 'stripe'
import { NextResponse } from 'next/server'

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!)

export async function POST(request: Request) {
  const payload = await request.json()
  if (payload.type === 'checkout.session.completed') {
    return NextResponse.json({ received: true })
  }
  return NextResponse.json({ received: false })
}
```

### V11 — PAID-API-NO-LIMIT
- Rule: `SENT-VIBE-11`
- Input file: `app/api/summarize/route.ts`
- Expected finding: class `V11`, rule `SENT-VIBE-11`, severity `medium`, catalog id `SENT-LLM-04`.

```ts
import Anthropic from '@anthropic-ai/sdk'
import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'

const anthropic = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY })

export async function POST(request: Request) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const { text } = await request.json()
  const msg = await anthropic.messages.create({
    model: 'claude-3-5-haiku-latest',
    max_tokens: 128,
    messages: [{ role: 'user', content: text }],
  })
  return NextResponse.json({ text: msg.content })
}
```

### V12 — BUCKET-PUBLIC
- Rule: `SENT-VIBE-12`
- Input file: `storage.sql`
- Expected finding: class `V12`, rule `SENT-VIBE-12`, severity `high`, catalog id `SENT-SECRET-03`.

```sql
insert into storage.buckets (id, name, public)
values ('proof-uploads', 'proof-uploads', true)
on conflict (id) do nothing;
```

### V13 — CORS-OPEN
- Rule: `SENT-VIBE-13`
- Input file: `route.ts`
- Expected finding: class `V13`, rule `SENT-VIBE-13`, severity `medium`, catalog id `SENT-SECRET-02`.

```ts
import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Credentials': 'true',
}

export async function GET() {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401, headers: corsHeaders })
  const { data } = await supabase.from('invoices').select('*').eq('user_id', user.id)
  return NextResponse.json({ invoices: data }, { headers: corsHeaders })
}
```

### V14 — VULN-DEP
- Rule: `SENT-VIBE-14`
- Input file: `package.json`
- Expected finding: class `V14`, rule `SENT-VIBE-14`, severity `high`, catalog id `SENT-SUPPLY-01`.

```json
{
  "name": "proof-app",
  "private": true,
  "dependencies": {
    "next": "14.2.15",
    "react": "18.3.1"
  }
}
```
