# Remediation worked examples — Architecture, async state and cryptography

Moved out of the skill package from [`skill/references/remediation-patterns.md`](../../../skill/references/remediation-patterns.md) so the skill ships the guidance without raw vulnerable snippets. Each section below matches the same class heading in the skill reference.

## SENT-ARCH-01 — Rewire or retire dead security controls — worked code examples

```ts
// ❌ Before — validateUpload() exists and is thorough… and nothing calls it.
//    A later iteration added handleUpload2 without the check; the router uses handleUpload2.
async function handleUpload(req)  { await validateUpload(req.file); return store(req.file); } // dead
async function handleUpload2(req) { return store(req.file); }                                  // live
```

```ts
// ✅ After — one path, and it runs the control. The duplicate is proposed for removal, not silently deleted.
async function handleUpload(req: Request) {
  await validateUpload(req.file);   // the control is on the only path
  return store(req.file);
}
// Report: "handleUpload2 (unvalidated duplicate) has no other callers — recommend deleting it so the
// unchecked path cannot be re-wired later. Confirm before removal."
```

## SENT-ARCH-02 — Tear down everything you set up — worked code examples

```tsx
// ❌ Before — subscribes on mount, never unsubscribes. Handlers stack up across remounts,
//    double-fire mutations, and keep receiving events after logout.
useEffect(() => {
  const channel = supabase.channel('orders').on('postgres_changes', cfg, handleOrder).subscribe();
}, []);
```

```tsx
// ✅ After — the effect returns its own teardown; the subscription's life matches the component's.
useEffect(() => {
  const channel = supabase.channel('orders').on('postgres_changes', cfg, handleOrder).subscribe();
  return () => { supabase.removeChannel(channel); };
}, []);
```

## SENT-ARCH-03 — Collapse the abstraction or make it enforce — worked code examples

```ts
// ❌ Before — an interface with one implementation whose "service" adds nothing.
interface IUserService { getUser(id: string): Promise<User>; }
class UserService implements IUserService {
  getUser(id: string) { return db.user.findUnique({ where: { id } }); } // no check — just forwarding
}
```

```ts
// ✅ After (option A — make it enforce): the layer becomes the authorization choke point.
class UserService {
  constructor(private caller: AuthedUser) {}
  async getUser(id: string) {
    if (this.caller.id !== id && this.caller.role !== 'admin') throw new AuthError(403, 'Forbidden');
    return db.user.findUnique({ where: { id } });
  }
}
// ✅ After (option B — collapse it): delete the interface, call the concrete query where an
// existing control (e.g. RLS, SENT-AUTHZ-07) already enforces access. Propose; don't auto-refactor.
```

## SENT-ARCH-04 — Re-apply the established pattern to the stragglers — worked code examples

```ts
// ❌ Before — early routes use the shared helper; a later-session route inlined a weaker check.
export async function GET() {                       // routes/invoices.ts (early, correct)
  const user = await requireUser();
  …
}
export async function GET(req) {                    // routes/reports.ts (late, drifted)
  const token = req.headers.get('authorization');   // unverified, nothing checks it
  …
}
```

```ts
// ✅ After — the straggler adopts the same helper; one enforcement pattern, greppable everywhere.
export async function GET() {                       // routes/reports.ts
  const user = await requireUser();                 // same fail-closed helper as every other route
  …
}
```

## SENT-ARCH-05 — Complete the half-present control — worked code examples

```ts
// ❌ Before — a "security improvement" pass added verification… without pinning the algorithm,
//    and the old raw query one function down was left untouched.
const payload = jwt.verify(token, secret);                       // accepts attacker-chosen alg
const rows = await db.query("SELECT * FROM notes WHERE q='" + q + "'"); // survived the "hardening" pass
```

```ts
// ✅ After — the control is semantically complete, and its siblings got the same treatment.
const { payload } = await jwtVerify(token, secretKey, { algorithms: ['HS256'] }); // pinned
const rows = await db.query('SELECT * FROM notes WHERE q = $1', [q]);             // no stragglers
```

## SENT-ASYNC-01 — Make every async failure loud — worked code examples

```ts
// ❌ Before — the error is logged and swallowed; the caller gets undefined and dereferences it.
async function getProfile(id: string) {
  try {
    return await db.profile.findUnique({ where: { id } });
  } catch (e) {
    console.log(e);        // the only witness
  }                        // implicit return undefined — reads as "no profile", not "DB down"
}
```

```ts
// ✅ After (option A — rethrow): let the error propagate to a boundary that turns it into a 500.
async function getProfile(id: string) {
  try {
    return await db.profile.findUnique({ where: { id } });
  } catch (e) {
    logger.error('getProfile failed', { id, e });
    throw e;               // the caller cannot mistake failure for absence
  }
}

// ✅ After (option B — typed result): make failure a value the compiler forces the caller to handle.
type Result<T> = { ok: true; value: T } | { ok: false; error: string };
```

## SENT-ASYNC-02 — Serialize writers to shared state — worked code examples

```ts
// ❌ Before — stale-response race: the slow first search overwrites the fast second one.
useEffect(() => {
  fetch('/api/search?q=' + query).then(r => r.json()).then(setResults);
}, [query]);
```

```ts
// ✅ After — cancel the in-flight request when a new one supersedes it.
useEffect(() => {
  const ctrl = new AbortController();
  fetch('/api/search?q=' + query, { signal: ctrl.signal })
    .then(r => r.json()).then(setResults)
    .catch(e => { if (e.name !== 'AbortError') throw e; });
  return () => ctrl.abort();
}, [query]);
```

```go
// ✅ Go — shared map behind a mutex; and run the race detector, don't just eyeball it.
var mu sync.Mutex
func (s *Store) Set(k, v string) { mu.Lock(); defer mu.Unlock(); s.m[k] = v }
// go test -race ./...
```

## SENT-ASYNC-03 — Record the event id atomically, before the side effect — worked code examples

```sql
-- One row per event the system has ever accepted. The primary key IS the idempotency control.
create table processed_events (
  event_id     text primary key,      -- the provider's event id (evt_..., message id, delivery id)
  processed_at timestamptz not null default now()
);
```

```ts
// ❌ Before — every delivery of evt_123 grants the credits again. Retries are normal, not hostile.
export async function POST(req: Request) {
  const event = verifySignature(await req.text(), req.headers); // SENT-SECRET-04 handled — not enough
  await grantCredits(event.data.userId, event.data.amount);     // fires once PER DELIVERY
  return new Response('ok');
}
```

```ts
// ✅ After — claim the event id first; exactly one delivery wins the insert, the rest exit early.
export async function POST(req: Request) {
  const event = verifySignature(await req.text(), req.headers);

  const { rowCount } = await db.query(
    // Atomic: two concurrent deliveries of the same event cannot both insert.
    // A SELECT-then-INSERT here would just re-open the race (SENT-INJ-04).
    'insert into processed_events (event_id) values ($1) on conflict do nothing',
    [event.id],
  );
  if (rowCount === 0) return new Response('duplicate delivery', { status: 200 }); // 200: stop retries

  await grantCredits(event.data.userId, event.data.amount);
  return new Response('ok');
}
```

## SENT-CRYPTO-01 — Hash credentials with a slow, salted KDF — worked code examples

```ts
// ❌ Before — a fast digest with no salt. A leaked table is a leaked password list.
const hash = crypto.createHash('sha256').update(password).digest('hex');
if (hash === user.password_hash) return signIn(user);   // and a timing-unsafe compare
```

```ts
// ✅ After — Argon2id (first choice), or bcrypt where Argon2 isn't available.
import argon2 from 'argon2';

// On registration / password change:
const password_hash = await argon2.hash(password, { type: argon2.argon2id });

// On login — argon2.verify is constant-time and reads the parameters from the stored string.
const ok = await argon2.verify(user.password_hash, password);
if (!ok) throw new AuthError(401, 'Invalid credentials');   // same error for unknown user
```

```python
# ✅ Python — let the framework do it. Django hashes with a KDF and transparently upgrades
#    old hashes on the next successful login.
from django.contrib.auth.hashers import make_password, check_password

password_hash = make_password(password)            # uses PASSWORD_HASHERS[0]
ok = check_password(password, user.password_hash)  # constant-time

# Django's default is PBKDF2, NOT Argon2 — installing argon2-cffi does not change it.
# You must put the Argon2 hasher first, in settings.py:
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",  # keep, so existing hashes still verify
]
```

## SENT-CRYPTO-02 — Mint security values from a CSPRNG — worked code examples

```ts
// ❌ Before — recoverable PRNG state; ~52 bits at best, and Math.random() is not seeded securely.
const token = Math.random().toString(36).slice(2);
const inviteCode = Date.now() + '-' + userId;
```

```ts
// ✅ After — one helper for every token, id, code, and nonce in the codebase.
import { randomBytes, randomInt, randomUUID } from 'node:crypto';

export const secureToken = (bytes = 32) => randomBytes(bytes).toString('base64url'); // 256 bits
export const secureId = () => randomUUID();                     // v4, CSPRNG-backed in Node
export const secureNumericCode = () => String(randomInt(0, 1_000_000)).padStart(6, '0');
```

```python
# ✅ Python — `secrets`, never `random`. `random` is a Mersenne Twister: fully predictable from output.
import secrets
token = secrets.token_urlsafe(32)
code = f"{secrets.randbelow(1_000_000):06d}"
```

```ts
// ✅ Browser / edge runtimes — Web Crypto, not Math.random(). getRandomValues fills bytes in
//    place and returns the array, so encode it before using it as a token string.
const bytes = crypto.getRandomValues(new Uint8Array(32));
const token = btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_');
```
