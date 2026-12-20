# Remediation worked examples — Authorization, authentication, injection, logic and execution sinks

Moved out of the skill package from [`skill/references/remediation-patterns.md`](../../../skill/references/remediation-patterns.md) so the skill ships the guidance without raw vulnerable snippets. Each section below matches the same class heading in the skill reference.

## SENT-AUTHZ-01 — Enforce object ownership server-side — worked code examples

```ts
// ❌ Before — logged-in is treated as authorized. Any user reads any invoice.
export async function GET(req: Request, { params }: { params: { id: string } }) {
  const supabase = createRouteHandlerClient({ cookies });
  const { data } = await supabase.from('invoices').select('*').eq('id', params.id).single();
  return Response.json(data);
}
```

```ts
// ✅ After — resolve the caller, then scope the query to the owner. Fails closed on no session.
export async function GET(req: Request, { params }: { params: { id: string } }) {
  const supabase = createRouteHandlerClient({ cookies });
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response('Unauthorized', { status: 401 });

  const { data, error } = await supabase
    .from('invoices')
    .select('*')
    .eq('id', params.id)
    .eq('owner_id', user.id)   // ownership is part of the query, not an afterthought
    .maybeSingle();

  if (error) return new Response('Server error', { status: 500 }); // deny on error
  if (!data) return new Response('Not found', { status: 404 });    // don't reveal existence
  return Response.json(data);
}
```

## SENT-AUTHZ-02 — Server-side role gate on privileged functions — worked code examples

```ts
// ✅ Centralized, fail-closed authorization helper — reuse it in every privileged handler/action.
import { cookies } from 'next/headers';
import { createServerClient } from '@/lib/supabase/server';

export async function requireRole(role: 'admin' | 'staff') {
  const supabase = createServerClient(cookies());
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new AuthError(401, 'Unauthorized');

  // Roles come from a SERVER-controlled source (a table or app_metadata), never user_metadata.
  const { data: profile } = await supabase
    .from('profiles').select('role').eq('id', user.id).single();

  if (profile?.role !== role) throw new AuthError(403, 'Forbidden');
  return user;
}

// Usage in an admin action:
export async function deleteUser(targetId: string) {
  'use server';
  await requireRole('admin'); // throws → the mutation below never runs
  // ... perform deletion
}
```

## SENT-AUTHZ-03 — Enforce auth at the handler, not only upstream — worked code examples

```ts
// ❌ Before — handler trusts a header the proxy "sets". A direct caller forges it.
export async function POST(req: Request) {
  const userId = req.headers.get('x-user-id'); // attacker-controlled on a direct request
  return doPrivilegedThing(userId!);
}
```

```ts
// ✅ After — derive identity from a verified session inside the handler.
export async function POST(req: Request) {
  const user = await requireUser(); // verifies the session cookie/JWT server-side; throws if absent
  return doPrivilegedThing(user.id);
}
```

## SENT-AUTHZ-04 — Authz-checked Server Action — worked code examples

```ts
// ❌ Before — a public POST that mutates on trust, taking ownership from the client.
export async function updatePost(input: { id: string; userId: string; body: string }) {
  'use server';
  await db.post.update({ where: { id: input.id }, data: { body: input.body } });
}
```

```ts
// ✅ After — resolve the user server-side, validate input, scope the write to the owner.
import { z } from 'zod';

const UpdatePost = z.object({ id: z.string().uuid(), body: z.string().min(1).max(10_000) });

export async function updatePost(raw: unknown) {
  'use server';
  const user = await requireUser();                 // fails closed if unauthenticated
  const input = UpdatePost.parse(raw);              // rejects unexpected shape/fields

  const { count } = await db.post.updateMany({
    where: { id: input.id, ownerId: user.id },      // owner comes from the session, not the client
    data: { body: input.body },
  });
  if (count === 0) throw new AuthError(404, 'Not found'); // not owned or not present
}
```

## SENT-AUTHZ-05 — Verify tokens, store them safely, don't trust editable claims — worked code examples

```ts
// ❌ Before — token in localStorage (XSS-readable); role read from a decoded, unverified JWT.
localStorage.setItem('token', token);
const role = JSON.parse(atob(token.split('.')[1])).role; // attacker can craft this
```

```ts
// ✅ After — session in an httpOnly cookie; verify the signature; take role from a server source.
// Cookie set by the server on login:
cookies().set('session', token, {
  httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: 60 * 60 * 8,
});

// Verifying a JWT you issue — pin the algorithm; never accept "none"; use verify(), not decode().
import { jwtVerify } from 'jose';
const { payload } = await jwtVerify(token, secretKey, { algorithms: ['HS256'] });

// Authorization decisions use a server-controlled value, not user-editable metadata:
const { data: profile } = await supabase.from('profiles').select('role').eq('id', payload.sub).single();
if (profile?.role !== 'admin') throw new AuthError(403, 'Forbidden');
```

## SENT-AUTHZ-06 — Validate redirect targets, rotate session on login — worked code examples

```ts
// ❌ Before — open redirect. `next` can be any absolute URL.
redirect(searchParams.get('next') ?? '/dashboard');
```

```ts
// ✅ After — only allow same-origin, relative paths.
function safeRedirect(next: string | null): string {
  // Must be a path, not a protocol-relative or absolute URL.
  if (next && next.startsWith('/') && !next.startsWith('//')) return next;
  return '/dashboard';
}
redirect(safeRedirect(searchParams.get('next')));
```

## SENT-AUTHZ-07 — Enable RLS and write an owner-scoped policy — worked code examples

```sql
-- ❌ Before — table reachable by the public anon key with no policy (or a permissive one).
--    Any holder of the anon key reads/writes every row.
create table documents (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id),
  title text,
  body text
);
-- (no RLS, or:  create policy p on documents using (true);)
```

```sql
-- ✅ After — enable RLS, then one explicit policy per command, all scoped to the owner.
alter table documents enable row level security;
alter table documents force row level security;  -- applies even to the table owner

-- Read only your own rows.
create policy "documents_select_own"
  on documents for select
  using (auth.uid() = owner_id);

-- Insert only rows you own (with check guards the NEW row).
create policy "documents_insert_own"
  on documents for insert
  with check (auth.uid() = owner_id);

-- Update only your own rows, and you can't reassign ownership away.
create policy "documents_update_own"
  on documents for update
  using (auth.uid() = owner_id)
  with check (auth.uid() = owner_id);

-- Delete only your own rows.
create policy "documents_delete_own"
  on documents for delete
  using (auth.uid() = owner_id);
```

## SENT-AUTHZ-08 — Make recovery tokens random, short-lived, and single-use — worked code examples

```ts
// ❌ Before — guessable token, no expiry, no single-use, link built from the request Host header.
const token = Math.random().toString(36).slice(2);
await db.resets.insert({ user_id: user.id, token });
const link = 'https://' + req.headers.host + '/reset?token=' + token;
await sendEmail(user.email, link);
```

```ts
// ✅ After — 256 bits from a CSPRNG; only the hash is stored; expiry + single-use enforced on redeem.
import { randomBytes, createHash } from 'node:crypto';

const token = randomBytes(32).toString('base64url');            // ~256 bits
const tokenHash = createHash('sha256').update(token).digest();  // store this, not `token`

await db.resets.insert({
  user_id: user.id,
  token_hash: tokenHash,
  expires_at: new Date(Date.now() + 15 * 60_000),  // 15 minutes
  used_at: null,
});

// APP_BASE_URL is server configuration — never req.headers.host / X-Forwarded-Host.
const baseUrl = process.env.APP_BASE_URL;
await sendEmail(user.email, baseUrl + '/reset?token=' + token);
```

```sql
-- ✅ The claim. Exactly one concurrent caller gets a row back; everyone else gets zero rows.
update password_resets
   set used_at = now()
 where token_hash = $1
   and used_at is null
   and expires_at > now()
returning user_id;
```

```ts
// ✅ Redeem — atomic single-use claim, then rotate the password and revoke every existing session.
export async function redeem(rawToken: string, newPassword: string) {
  // Look the row up BY the hash: an exact match on a 256-bit value. There is no low-entropy
  // secret being compared here, so no constant-time compare is needed — and a timingSafeEqual()
  // against the column you just queried by can never fail. That is a control protecting nothing
  // (SENT-ARCH-01), not a defense.
  const hash = createHash('sha256').update(rawToken).digest();

  const claimed = await db.transaction(async (tx) => {
    const row = await tx.claimResetToken(hash);      // the UPDATE ... RETURNING above
    if (!row) return null;                           // unknown, expired, or already used

    await tx.users.update({ id: row.user_id }, { password_hash: await hashPassword(newPassword) });
    await tx.sessions.deleteAll({ user_id: row.user_id });   // an attacker's live session dies here
    return row;
  });

  // Fail closed, with one indistinguishable error for every failure mode.
  if (!claimed) throw new AuthError(400, 'Invalid or expired token');
}
```

## SENT-AUTHZ-09 — Bind state-changing requests to a non-ambient credential — worked code examples

```ts
// ❌ Before — cookie-authenticated mutation with no CSRF defense; middleware disabled to "fix" a 403.
app.use(cookieSession({ name: 'sid', keys: [process.env.SESSION_KEY!] }));
app.post('/account/email', async (req, res) => {   // any origin can trigger this in a victim's browser
  await db.users.update({ id: req.session.userId }, { email: req.body.email });
  res.json({ ok: true });
});
```

```ts
// ✅ After — layer 1: the cookie itself refuses to ride cross-site requests.
app.use(cookieSession({
  name: 'sid',
  keys: [process.env.SESSION_KEY!],
  httpOnly: true,
  secure: true,
  sameSite: 'lax',   // 'strict' for admin surfaces; never 'none' without a token AND a reason
}));
```

```ts
// ✅ After — layer 2: double-submit token, compared in constant time. Fails closed on anything missing.
import { randomBytes, timingSafeEqual } from 'node:crypto';

// On session start: mint a token, set it in a readable cookie, and mirror it into the page.
const csrf = randomBytes(32).toString('base64url');
res.cookie('csrf', csrf, { sameSite: 'lax', secure: true }); // NOT httpOnly — the page must read it

function requireCsrf(req, res, next) {
  const sent = Buffer.from(String(req.get('X-CSRF-Token') ?? ''));
  const known = Buffer.from(String(req.cookies?.csrf ?? ''));
  if (!sent.length || sent.length !== known.length || !timingSafeEqual(sent, known)) {
    return res.status(403).end();   // absent, mismatched, or malformed → deny
  }
  next();
}

app.post('/account/email', requireCsrf, handler);   // applied to every unsafe method
```

## SENT-INJ-01 — Parameterize every query; never build commands from input — worked code examples

```ts
// ❌ Before — SQL built by concatenation.
const rows = await db.query("SELECT * FROM users WHERE email = '" + email + "'");
```

```ts
// ✅ After — parameterized query; the driver keeps data as data.
const rows = await db.query('SELECT * FROM users WHERE email = $1', [email]);
// ORM equivalent: prisma.user.findMany({ where: { email } }) — never $queryRawUnsafe with interpolation.
```

```python
# ✅ Python (psycopg) — pass parameters, don't format the string.
cur.execute("SELECT * FROM users WHERE email = %s", (email,))
```

```ts
// ✅ execFile with an argv array — no shell, no interpolation.
import { execFile } from 'node:child_process';
execFile('convert', [inputPath, '-resize', '100x100', outputPath], cb);
```

## SENT-INJ-02 — Encode on output; sanitize HTML you must render — worked code examples

## SENT-INJ-03 — Allow-list writable fields — worked code examples

```ts
// ❌ Before — mass assignment. Attacker sends { role: 'admin', ... }.
await db.user.update({ where: { id }, data: { ...req.body } });
```

```ts
// ✅ After — a schema/DTO selects exactly the writable fields; extras are dropped.
import { z } from 'zod';
const ProfilePatch = z.object({
  displayName: z.string().min(1).max(80),
  bio: z.string().max(500).optional(),
}).strict(); // .strict() rejects unknown keys outright

const data = ProfilePatch.parse(req.body);
await db.user.update({ where: { id: user.id }, data }); // only allow-listed fields, own record
```

## SENT-INJ-04 — Make the operation atomic — worked code examples

```ts
// ❌ Before — read, decide, write. Two concurrent requests both pass the check.
const { credits } = await getWallet(userId);
if (credits < cost) throw new Error('Insufficient');
await setCredits(userId, credits - cost);   // race: double-spend
```

```sql
-- ✅ After — a single conditional update. The WHERE clause enforces the invariant atomically.
update wallets
set credits = credits - $2
where user_id = $1 and credits >= $2
returning credits;
-- Zero rows returned ⇒ insufficient funds; the decrement never happened. No race window.
```

## SENT-INJ-05 — Per-user rate limiting — worked code examples

```ts
// lib/rate-limit.ts — sliding window backed by Upstash Redis (durable across invocations).
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

export const limiter = new Ratelimit({
  redis: Redis.fromEnv(),
  limiter: Ratelimit.slidingWindow(10, '60 s'), // 10 requests / user / minute
  prefix: 'rl',
});

// In the handler — key by the authenticated user id, not just IP.
const { success } = await limiter.limit('report:' + user.id);
if (!success) return new Response('Too Many Requests', { status: 429 });
```

## SENT-INJ-06 — Validate and isolate uploads — worked code examples

```ts
// ✅ Validate type by content, cap size, generate the stored name, keep the bucket private.
const MAX = 5 * 1024 * 1024;                 // 5 MB
const ALLOWED = new Set(['image/png', 'image/jpeg', 'image/webp']);

if (file.size > MAX) return bad('File too large');
if (!ALLOWED.has(file.type)) return bad('Unsupported type'); // and verify magic bytes, not just this
// Optionally sniff magic bytes (e.g. file-type) — don't trust the client Content-Type alone.

const key = user.id + '/' + crypto.randomUUID(); // server-generated path — no traversal, owner-scoped
await supabase.storage.from('user-uploads')     // a PRIVATE bucket (see SENT-SECRET-03)
  .upload(key, file, { contentType: file.type, upsert: false });
```

## SENT-INJ-07 — Allow-list outbound URLs, block internal ranges — worked code examples

```ts
// ✅ Validate scheme + host against an allow-list and refuse private/loopback/link-local targets.
import { lookup } from 'node:dns/promises';
import ipaddr from 'ipaddr.js';

async function assertSafeUrl(raw: string) {
  const url = new URL(raw);
  if (url.protocol !== 'https:') throw new Error('scheme');
  // If you have a fixed set of upstreams, allow-list the host outright — strongest option.
  const { address } = await lookup(url.hostname);
  const range = ipaddr.parse(address).range();
  if (['private', 'loopback', 'linkLocal', 'uniqueLocal', 'reserved'].includes(range)) {
    throw new Error('blocked target'); // stops 169.254.169.254, 127.0.0.1, 10/8, etc.
  }
  return url;
}

const url = await assertSafeUrl(userSuppliedUrl); // throws → fetch never runs
const res = await fetch(url, { redirect: 'error' }); // don't follow redirects into internal ranges
```

## SENT-INJ-08 — Project the fields you mean to return — worked code examples

```ts
// ❌ Before — the whole row goes over the wire. The UI shows two fields; the network tab shows all of them.
const { data } = await supabase.from('profiles').select('*').eq('id', id).single();
return Response.json(data);   // ships email, stripe_customer_id, is_banned, internal_notes…
```

```ts
// ✅ After — an explicit projection at the query, and an explicit DTO at the boundary.
const { data, error } = await supabase
  .from('profiles')
  .select('id, display_name, avatar_url')   // allow-list, not select('*')
  .eq('id', id)
  .maybeSingle();

if (error) return new Response('Server error', { status: 500 });
if (!data) return new Response('Not found', { status: 404 });
return Response.json(data);
```

```ts
// ✅ When the record must be fetched whole, serialize through a schema that strips by default.
import { z } from 'zod';

const PublicProfile = z.object({
  id: z.string(),
  display_name: z.string(),
  avatar_url: z.string().nullable(),
});
// .parse() drops unknown keys — a new `mfa_secret` column can never leak by omission.
return Response.json(PublicProfile.parse(row));
```

```python
# ✅ Django REST Framework — name the fields; never `fields = '__all__'` on a model with secrets.
class PublicProfileSerializer(serializers.ModelSerializer):
    class Meta:
        model = Profile
        fields = ["id", "display_name", "avatar_url"]
```

## SENT-INJ-09 — Deserialize with data-only formats and safe loaders — worked code examples

```python
# ❌ Before — both lines execute attacker code during parsing, before any validation runs.
config = yaml.load(open(path))          # full YAML can instantiate arbitrary Python objects
model = pickle.loads(uploaded_bytes)    # pickle is code execution by design

# ✅ After — safe_load builds only plain data (dicts, lists, scalars); validate the shape after.
import yaml
config = yaml.safe_load(open(path))     # or yaml.load(f, Loader=yaml.SafeLoader)

# ✅ For untrusted "model" or data files: a data-only format, never pickle.
import json
payload = json.loads(uploaded_bytes)    # parsing cannot execute anything
```

```php
// ❌ Before — unserialize() on user input instantiates attacker-chosen classes (POP chains).
$prefs = unserialize($_COOKIE['prefs']);

// ✅ After — JSON carries the same data and cannot instantiate anything.
$prefs = json_decode($_COOKIE['prefs'], true, 8);   // assoc arrays, bounded depth
if (!is_array($prefs)) { $prefs = []; }             // fail closed on malformed input
```

## SENT-INJ-10 — Resolve, then verify containment, before touching a path — worked code examples

```ts
// ✅ After — resolve first, then require the result to still be inside the base directory.
import path from 'node:path';

const base = path.resolve(UPLOADS_DIR);
const resolved = path.resolve(base, req.query.file as string);
// path.sep suffix stops prefix tricks like /srv/uploads-secret matching /srv/uploads
if (!resolved.startsWith(base + path.sep)) {
  return new Response('Not found', { status: 404 });  // fail closed; don't echo the path
}
return fs.createReadStream(resolved);
```

```python
# ✅ Python — same shape: resolve, then containment check. Works for CLI --output paths too.
from pathlib import Path

base = Path(allowed_dir).resolve()
target = (base / user_supplied).resolve()
if not target.is_relative_to(base):          # Python 3.9+
    raise SystemExit("refusing to write outside the output directory")
target.write_bytes(data)
```
