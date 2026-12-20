# SENTINEL Remediation Patterns

Secure, drop-in fixes keyed to the catalog IDs in
[`vulnerability-catalog.md`](vulnerability-catalog.md). Every Critical/High class has a fix here.
Patterns prioritize this repo's target stack — TypeScript / Next.js 14 App Router / Supabase (with SQL
for RLS) — and add another language where it clarifies the general principle.

**Two rules govern every pattern:**

1. **Fail closed.** The default outcome, and the outcome on any error or ambiguity, is *deny*. An
   exception must never leave a user authorized.
2. **Enforce server-side, at the lowest boundary that owns the data.** A client-side check is a UX
   affordance, not a control. Prefer the database (RLS) over the handler, and the handler over
   middleware.

Adapt these to the project's real schema and framework version; they are shapes, not copy-paste
guarantees.

---

## Authorization & authentication

### SENT-AUTHZ-01 — Enforce object ownership server-side

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-authz-01--enforce-object-ownership-server-side--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-authz-01--enforce-object-ownership-server-side--worked-code-examples).
Every object access must prove the caller may touch *that specific object*, on the server. The most
robust place is the database (see [SENT-AUTHZ-07](#sent-authz-07--enable-rls-and-write-an-owner-scoped-policy));
the handler-level check (worked code in [docs/examples/remediation/authz-inj.md#sent-authz-01--enforce-object-ownership-server-side--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-authz-01--enforce-object-ownership-server-side--worked-code-examples)) is the app-layer complement.

Return `404`, not `403`, for objects the caller may not see, so you don't leak that the id exists.

### SENT-AUTHZ-02 — Server-side role gate on privileged functions

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-authz-02--server-side-role-gate-on-privileged-functions--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-authz-02--server-side-role-gate-on-privileged-functions--worked-code-examples).
Gate the *operation* on the server. UI hiding is not a control.

### SENT-AUTHZ-03 — Enforce auth at the handler, not only upstream

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-authz-03--enforce-auth-at-the-handler-not-only-upstream--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-authz-03--enforce-auth-at-the-handler-not-only-upstream--worked-code-examples).
Middleware is defense-in-depth; the handler still checks. And never trust a header a client can forge.

Keep middleware auth as a first line, but ensure the `matcher` doesn't exclude sensitive paths, and
treat the handler check as the real boundary.

### SENT-AUTHZ-04 — Authz-checked Server Action

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-authz-04--authz-checked-server-action--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-authz-04--authz-checked-server-action--worked-code-examples).
Every Server Action is a public endpoint. Authenticate and authorize inside it, and never trust an
owner id from the client.

### SENT-AUTHZ-05 — Verify tokens, store them safely, don't trust editable claims

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-authz-05--verify-tokens-store-them-safely-dont-trust-editable-claims--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-authz-05--verify-tokens-store-them-safely-dont-trust-editable-claims--worked-code-examples).
With Supabase specifically: use `app_metadata` (server-set) not `user_metadata` (user-editable) for
roles, and prefer `supabase.auth.getUser()` (revalidates with the auth server) over trusting a decoded
session client-side.

### SENT-AUTHZ-06 — Validate redirect targets, rotate session on login

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-authz-06--validate-redirect-targets-rotate-session-on-login--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-authz-06--validate-redirect-targets-rotate-session-on-login--worked-code-examples).
For OAuth callbacks: validate the `state` parameter you issued, and rotate the session identifier on
successful login (issue a fresh session; never keep a pre-auth session id) to defeat fixation.

### SENT-AUTHZ-07 — Enable RLS and write an owner-scoped policy

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-authz-07--enable-rls-and-write-an-owner-scoped-policy--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-authz-07--enable-rls-and-write-an-owner-scoped-policy--worked-code-examples).
The flagship fix. Turn RLS on for every client-reachable table and write explicit, per-command policies.
This is the authorization boundary — see [../../docs/supabase-rls-guide.md](../../docs/supabase-rls-guide.md).

Notes: there is no implicit "allow" — with RLS on and no matching policy, the command is denied (fail
closed). Keep the `service_role` key server-only; it bypasses all of this. Verify with the two-account
test in the RLS guide.

### SENT-AUTHZ-08 — Make recovery tokens random, short-lived, and single-use

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-authz-08--make-recovery-tokens-random-short-lived-and-single-use--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-authz-08--make-recovery-tokens-random-short-lived-and-single-use--worked-code-examples).
Four properties, all required: CSPRNG entropy, a short expiry, one-time use, and a link built from a
**trusted** base URL. Store a hash of the token, not the token — a database read must not yield live
reset links.

Redeeming is where this fix is usually got wrong. `findOne(...)` to check `used_at`, then `update(...)` to
set it, is a **check-then-act race** ([SENT-INJ-04](#sent-inj-04--make-the-operation-atomic)): two
concurrent requests both read `used_at = null` and both redeem. Claim the token atomically instead — one
statement that both tests and consumes it.

Return the **same** response whether or not the email exists ("If that address has an account, we've sent
a link") so the endpoint doesn't enumerate users, and rate-limit it per address and per IP
([SENT-INJ-05](#sent-inj-05--per-user-rate-limiting)). Apply the identical shape to email-change and
MFA-disable flows, and notify the *old* address on both.

If your auth provider owns this flow (Supabase, Auth0, Clerk), do not rebuild it. Verify instead that the
provider's token TTL is short, that the redirect allow-list is configured, and that a reset revokes
existing sessions — the defaults are not always what you want.

### SENT-AUTHZ-09 — Bind state-changing requests to a non-ambient credential

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-authz-09--bind-state-changing-requests-to-a-non-ambient-credential--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-authz-09--bind-state-changing-requests-to-a-non-ambient-credential--worked-code-examples).
CSRF exists because cookies are attached automatically. The fix is to require, on every state-changing
request, something a cross-origin page cannot supply. Do both layers in the worked examples: `SameSite` is a strong default
that some flows must relax, and the token is the control that still holds when they do.

**Know what naive double-submit assumes.** It trusts that no attacker can write your `csrf` cookie — but a
compromised sibling subdomain, or any MITM on a plain-HTTP origin, can set a cookie for the parent domain.
Where that matters, bind the token to the session (`HMAC(session_id, server_secret)`, verified server-side)
or use a synchronizer token stored with the session. This is the *signed* double-submit pattern, and it is
what a framework's built-in gives you.

Rules that make this hold: never perform state changes on `GET`; apply the check to *every*
non-idempotent route, not just the ones that failed loudly; and if you validate `Origin`/`Referer`
instead, **deny when the header is absent** rather than falling through. Endpoints authenticated by a
bearer token in an `Authorization` header need none of this — that credential is not ambient. Prefer the
framework's built-in protection (Django's `CsrfViewMiddleware`, Rails' `protect_from_forgery`, Next.js
Server Actions' origin check) over a hand-rolled one; the bug in this class is almost always that someone
switched the built-in *off*.

---

## Injection, logic & execution sinks

### SENT-INJ-01 — Parameterize every query; never build commands from input

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-inj-01--parameterize-every-query-never-build-commands-from-input--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-inj-01--parameterize-every-query-never-build-commands-from-input--worked-code-examples).
For commands, avoid a shell entirely and pass an argument array; never build a command string:

Never pass untrusted input to `eval`, `new Function`, or a server-side template as template source.

### SENT-INJ-02 — Encode on output; sanitize HTML you must render

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-inj-02--encode-on-output-sanitize-html-you-must-render--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-inj-02--encode-on-output-sanitize-html-you-must-render--worked-code-examples).
Rely on the framework's automatic escaping; reach for raw-HTML sinks only with sanitization.
Render user or model content as text so the framework escapes it. If you must render rich HTML (for
example sanitized Markdown), pass it through a vetted sanitizer such as DOMPurify with an HTML
profile before it reaches the raw-HTML sink. The worked before/after code for the raw-HTML sink and
the sanitized version is in
[docs/examples/output-handling.md](../../docs/examples/output-handling.md#sent-inj-02--encode-on-output-sanitize-html-you-must-render).

Pair with a Content-Security-Policy ([SENT-SECRET-02](#sent-secret-02--lock-down-cors-add-security-headers-disable-debug))
as defense-in-depth. Encode for the *context* (HTML body vs attribute vs URL vs JS) — the framework
handles the common cases; the danger is the escape hatch.

### SENT-INJ-03 — Allow-list writable fields

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-inj-03--allow-list-writable-fields--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-inj-03--allow-list-writable-fields--worked-code-examples).
Bind only the fields the user may set; never spread untrusted input into a write.

Sensitive columns (`role`, `is_admin`, `credits`, `price`, `owner_id`) are never in the input schema —
they change only through dedicated, separately-authorized paths.

### SENT-INJ-04 — Make the operation atomic

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-inj-04--make-the-operation-atomic--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-inj-04--make-the-operation-atomic--worked-code-examples).
Collapse check-then-act into a single atomic statement or a transaction with the right guard.

For uniqueness/idempotency, let the database enforce it (a `unique` constraint or
`insert ... on conflict do nothing`) rather than a `SELECT` then `INSERT`. Use `SELECT ... FOR UPDATE`
inside a transaction when the logic can't be expressed as one statement.

### SENT-INJ-05 — Per-user rate limiting

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-inj-05--per-user-rate-limiting--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-inj-05--per-user-rate-limiting--worked-code-examples).
Throttle expensive/metered/auth operations with a **shared store** (works across serverless
invocations).

For login endpoints, additionally throttle by IP and account, and add backoff/lockout. In-memory
counters are not a control on serverless — each cold start resets them.

### SENT-INJ-06 — Validate and isolate uploads

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-inj-06--validate-and-isolate-uploads--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-inj-06--validate-and-isolate-uploads--worked-code-examples).
Serve back via short-lived signed URLs, never a public URL. Never store user-controlled filenames in
the path. Serve user files with `Content-Disposition: attachment` and a fixed content type so SVG/HTML
can't execute inline.

### SENT-INJ-07 — Allow-list outbound URLs, block internal ranges

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-inj-07--allow-list-outbound-urls-block-internal-ranges--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-inj-07--allow-list-outbound-urls-block-internal-ranges--worked-code-examples).
Beware DNS rebinding: for high-value cases, resolve once, validate, and connect to the validated IP.

### SENT-INJ-08 — Project the fields you mean to return

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-inj-08--project-the-fields-you-mean-to-return--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-inj-08--project-the-fields-you-mean-to-return--worked-code-examples).
The response shape is a security decision. Choose the fields explicitly, at the boundary, and let the type
system fail the build when a new sensitive column appears.

Allow-list, never deny-list: a deny-list (`delete user.password`) silently fails the day someone adds
`password_reset_token`. At the data layer, Postgres column privileges and an RLS-protected view give you
the same guarantee one level lower. For GraphQL, authorize per field — an unqueried field is still
queryable.

### SENT-INJ-09 — Deserialize with data-only formats and safe loaders

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-inj-09--deserialize-with-data-only-formats-and-safe-loaders--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-inj-09--deserialize-with-data-only-formats-and-safe-loaders--worked-code-examples).
Prefer a format that *cannot* construct objects (JSON); where the format is fixed, use its safe loader.

If a code-capable format is truly unavoidable (a trusted internal pipeline), sign the payload and
verify before deserializing — authenticity first, parsing second. "The file comes from our own
config" is not trust: anything another user, download, or repository can write is untrusted input.

### SENT-INJ-10 — Resolve, then verify containment, before touching a path

Worked before/after code examples: [docs/examples/remediation/authz-inj.md#sent-inj-10--resolve-then-verify-containment-before-touching-a-path--worked-code-examples](../../docs/examples/remediation/authz-inj.md#sent-inj-10--resolve-then-verify-containment-before-touching-a-path--worked-code-examples).
`join` builds a path; it does not confine one. Resolve to an absolute path, then check the prefix.

The vulnerable example — a join call that lets a `../` path escape the upload directory — is in
[docs/examples/path-traversal.md](../../docs/examples/path-traversal.md#sent-inj-10--resolve-then-verify-containment-before-touching-a-path).

Better still, remove the filename from the trust equation: store uploads under a server-generated id
(`uuid4()`) and keep the client's original name as display metadata only. For archive extraction,
apply the same containment check to every entry before writing (zip slip). PHP `include` with any
user-controlled segment should become a dispatch table — an allow-list of the includable names.

---

## Secrets, configuration & dependencies

### SENT-SECRET-01 — Keep secrets server-side

Worked before/after code examples: [docs/examples/remediation/secrets-llm.md#sent-secret-01--keep-secrets-server-side--worked-code-examples](../../docs/examples/remediation/secrets-llm.md#sent-secret-01--keep-secrets-server-side--worked-code-examples).
Rules: only truly-public values (publishable/anon keys, public URLs) get a `NEXT_PUBLIC_` prefix. Add
`import 'server-only'` to secret-holding modules so a client import fails at build. Rotate any secret
that ever reached the client or git history — removing it from code does not un-leak it.

### SENT-SECRET-02 — Lock down CORS, add security headers, disable debug

Worked before/after code examples: [docs/examples/remediation/secrets-llm.md#sent-secret-02--lock-down-cors-add-security-headers-disable-debug--worked-code-examples](../../docs/examples/remediation/secrets-llm.md#sent-secret-02--lock-down-cors-add-security-headers-disable-debug--worked-code-examples).
Turn off framework debug/verbose errors in production; return generic error messages and log details
server-side. A per-request nonce CSP is the strongest XSS mitigation — add it once inline scripts are
inventoried.

### SENT-SECRET-03 — Private buckets with scoped signed URLs

Worked before/after code examples: [docs/examples/remediation/secrets-llm.md#sent-secret-03--private-buckets-with-scoped-signed-urls--worked-code-examples](../../docs/examples/remediation/secrets-llm.md#sent-secret-03--private-buckets-with-scoped-signed-urls--worked-code-examples).
Add Storage RLS policies so even a direct API call is object-scoped. Storage objects are governed by
policies on `storage.objects` — scope by the owner segment of the path or an ownership table.

### SENT-SECRET-04 — Verify webhook signatures on the raw body

Worked before/after code examples: [docs/examples/remediation/secrets-llm.md#sent-secret-04--verify-webhook-signatures-on-the-raw-body--worked-code-examples](../../docs/examples/remediation/secrets-llm.md#sent-secret-04--verify-webhook-signatures-on-the-raw-body--worked-code-examples).
For providers without a helper, compute an HMAC over the raw body with the shared secret and compare
using a timing-safe comparison (`crypto.timingSafeEqual`). Enforce a timestamp tolerance to blunt
replay. In Next.js App Router, `req.text()` gives the raw body directly.

### SENT-SUPPLY-01 — Pin, lock, and audit dependencies

Worked before/after code examples: [docs/examples/remediation/secrets-llm.md#sent-supply-01--pin-lock-and-audit-dependencies--worked-code-examples](../../docs/examples/remediation/secrets-llm.md#sent-supply-01--pin-lock-and-audit-dependencies--worked-code-examples).
Prefer well-maintained packages on security-sensitive paths (auth, crypto, parsing). Enable Dependabot
or Renovate for tracked updates rather than floating ranges.

### SENT-SUPPLY-02 — Verify every package exists and is the one you meant

Worked before/after code examples: [docs/examples/remediation/secrets-llm.md#sent-supply-02--verify-every-package-exists-and-is-the-one-you-meant--worked-code-examples](../../docs/examples/remediation/secrets-llm.md#sent-supply-02--verify-every-package-exists-and-is-the-one-you-meant--worked-code-examples).
AI-suggested dependencies are guilty until proven real. Before installing anything a model proposed:

Red flags: the package doesn't resolve; it's days old with one maintainer; the name is a near-miss of a
popular package (`reqeusts`, `lodahs`); it has an unexpected postinstall script. When in doubt, use the
real, known package name from its official docs — not the model's recollection.

---

## AI / LLM features

### SENT-LLM-01 — Separate untrusted content from instructions

Worked before/after code examples: [docs/examples/remediation/secrets-llm.md#sent-llm-01--separate-untrusted-content-from-instructions--worked-code-examples](../../docs/examples/remediation/secrets-llm.md#sent-llm-01--separate-untrusted-content-from-instructions--worked-code-examples).
Keep developer instructions and untrusted content in distinct, clearly-delimited channels, and label
retrieved/user content as data.

Separation reduces but does not eliminate prompt injection — combine with least-privilege tools
([SENT-LLM-03](#sent-llm-03--least-privilege-tools-and-human-gates)) and treating output as untrusted
([SENT-LLM-02](#sent-llm-02--treat-model-output-as-untrusted-before-any-sink)). Do not rely on the
system prompt as the sole guard ([SENT-LLM-05](#sent-llm-05--keep-secrets-and-authz-out-of-the-prompt)).

### SENT-LLM-02 — Treat model output as untrusted before any sink

Worked before/after code examples: [docs/examples/remediation/secrets-llm.md#sent-llm-02--treat-model-output-as-untrusted-before-any-sink--worked-code-examples](../../docs/examples/remediation/secrets-llm.md#sent-llm-02--treat-model-output-as-untrusted-before-any-sink--worked-code-examples).
The vulnerable example — model output rendered as raw HTML and executed as generated SQL — is in
[docs/examples/output-handling.md](../../docs/examples/output-handling.md#sent-llm-02--treat-model-output-as-untrusted-before-any-sink).

Model output that becomes a URL the server fetches is an SSRF vector — apply
[SENT-INJ-07](#sent-inj-07--allow-list-outbound-urls-block-internal-ranges).

### SENT-LLM-03 — Least-privilege tools and human gates

Worked before/after code examples: [docs/examples/remediation/secrets-llm.md#sent-llm-03--least-privilege-tools-and-human-gates--worked-code-examples](../../docs/examples/remediation/secrets-llm.md#sent-llm-03--least-privilege-tools-and-human-gates--worked-code-examples).
Authenticate tool calls with a per-user, least-privilege credential — never a service-role/admin key.
Irreversible or costly actions (delete, pay, email, publish) return a confirmation request the human
approves, rather than executing autonomously.

### SENT-LLM-04 — Auth and per-user quota on metered model calls

Worked before/after code examples: [docs/examples/remediation/secrets-llm.md#sent-llm-04--auth-and-per-user-quota-on-metered-model-calls--worked-code-examples](../../docs/examples/remediation/secrets-llm.md#sent-llm-04--auth-and-per-user-quota-on-metered-model-calls--worked-code-examples).
Add a global spend ceiling / alerting at the provider or a gateway so a novel bypass still can't run up
an unbounded bill. This is the fix pattern for the most common real vibe-coding finding: an
unauthenticated `/api/generate` route.

### SENT-LLM-05 — Keep secrets and authz out of the prompt

Worked before/after code examples: [docs/examples/remediation/secrets-llm.md#sent-llm-05--keep-secrets-and-authz-out-of-the-prompt--worked-code-examples](../../docs/examples/remediation/secrets-llm.md#sent-llm-05--keep-secrets-and-authz-out-of-the-prompt--worked-code-examples).
A system prompt is not a security boundary: it can be extracted, and it cannot enforce access control.
Enforce authorization in the data layer *before* the model sees anything, and keep all credentials in
server code.

### SENT-LLM-06 — Row-scope the vector store and trust-tag retrieved content

Worked before/after code examples: [docs/examples/remediation/secrets-llm.md#sent-llm-06--row-scope-the-vector-store-and-trust-tag-retrieved-content--worked-code-examples](../../docs/examples/remediation/secrets-llm.md#sent-llm-06--row-scope-the-vector-store-and-trust-tag-retrieved-content--worked-code-examples).
Tag ingested documents with provenance/trust level; treat retrieved text as untrusted data in the
prompt ([SENT-LLM-01](#sent-llm-01--separate-untrusted-content-from-instructions)), and vet or quarantine
user/web-sourced content before it can be retrieved into context.

---

## Architecture & structure

These fixes touch structure, which makes them exactly the changes SENTINEL must **propose, never
apply unprompted** (see the read-only principle in [`../SKILL.md`](../SKILL.md)). A module that looks
dead may be load-bearing; present the evidence and the diff, and let the owner pull the trigger.

### SENT-ARCH-01 — Rewire or retire dead security controls

Worked before/after code examples: [docs/examples/remediation/arch-async-crypto.md#sent-arch-01--rewire-or-retire-dead-security-controls--worked-code-examples](../../docs/examples/remediation/arch-async-crypto.md#sent-arch-01--rewire-or-retire-dead-security-controls--worked-code-examples).
First determine which half is wrong: is the *control* dead (the live path should call it) or is the
*path* dead (the code should go)? When a dead path holds the only auth/validation, the fix is almost
always to wire the control into the live path — then retire the dead code as a separate, deliberate
change.

Prevention: a CI dead-code/unused-export check (`knip`, `ts-prune`, `vulture`, `deadcode`) turns this
class from an audit finding into a build failure.

### SENT-ARCH-02 — Tear down everything you set up

Worked before/after code examples: [docs/examples/remediation/arch-async-crypto.md#sent-arch-02--tear-down-everything-you-set-up--worked-code-examples](../../docs/examples/remediation/arch-async-crypto.md#sent-arch-02--tear-down-everything-you-set-up--worked-code-examples).
Every registration gets a symmetric teardown on the same lifecycle.

The same shape everywhere: `addEventListener`/`removeEventListener`, `setInterval`/`clearInterval`,
`watch`/`unwatch`, open/close. For orphan *state*, prefer deriving values over storing copies — one
source of truth can't disagree with itself — and give every read path either a guaranteed prior write
or an explicit guard.

### SENT-ARCH-03 — Collapse the abstraction or make it enforce

Worked before/after code examples: [docs/examples/remediation/arch-async-crypto.md#sent-arch-03--collapse-the-abstraction-or-make-it-enforce--worked-code-examples](../../docs/examples/remediation/arch-async-crypto.md#sent-arch-03--collapse-the-abstraction-or-make-it-enforce--worked-code-examples).
A layer earns its existence by *enforcing something*. Either give it a real invariant or propose
removing it so the next reader sees where checks actually live.

### SENT-ARCH-04 — Re-apply the established pattern to the stragglers

Worked before/after code examples: [docs/examples/remediation/arch-async-crypto.md#sent-arch-04--re-apply-the-established-pattern-to-the-stragglers--worked-code-examples](../../docs/examples/remediation/arch-async-crypto.md#sent-arch-04--re-apply-the-established-pattern-to-the-stragglers--worked-code-examples).
The fix is convergence: identify the project's *best* existing pattern and bring the abandoning files
up to it — never average the two styles.

Then make abandonment structurally hard: export the pattern from one module, lint for the raw
alternative (e.g. forbid direct `db.` access outside the data layer), and note the convention in the
repo's CLAUDE.md/CONTRIBUTING so future generations see it in context.

### SENT-ARCH-05 — Complete the half-present control

Worked before/after code examples: [docs/examples/remediation/arch-async-crypto.md#sent-arch-05--complete-the-half-present-control--worked-code-examples](../../docs/examples/remediation/arch-async-crypto.md#sent-arch-05--complete-the-half-present-control--worked-code-examples).
Audit the control against what it must actually guarantee, not against whether security-shaped code is
present. Finish every leg: pin the algorithm, cover every path, fail closed.

The discipline that closes this class: when adding any control, enumerate every sibling path that
needs the same control (grep for the sink, not the file you were asked to fix) and either cover them
or list them as explicit findings.

---

## Async logic & state

### SENT-ASYNC-01 — Make every async failure loud

Worked before/after code examples: [docs/examples/remediation/arch-async-crypto.md#sent-async-01--make-every-async-failure-loud--worked-code-examples](../../docs/examples/remediation/arch-async-crypto.md#sent-async-01--make-every-async-failure-loud--worked-code-examples).
A caller must be able to distinguish "succeeded" from "failed" without reading logs. Rethrow, return a
typed result, or fail the request — never a bare `undefined`.

Fail-closed corollary: a catch around an auth/validation call must **deny**, never default to
success. And every fire-and-forget promise gets a `.catch()` — an unhandled rejection is a swallowed
error with worse manners.

### SENT-ASYNC-02 — Serialize writers to shared state

Worked before/after code examples: [docs/examples/remediation/arch-async-crypto.md#sent-async-02--serialize-writers-to-shared-state--worked-code-examples](../../docs/examples/remediation/arch-async-crypto.md#sent-async-02--serialize-writers-to-shared-state--worked-code-examples).
Give every piece of shared state exactly one serialization mechanism: an atomic statement, a
transaction, a mutex, or a cancellation token — chosen at the layer that owns the state.

For re-firing handlers: disable the submit control while in flight *and* dedupe server-side with an
idempotency key — the client half is UX, the server half is the control. For database state, prefer
the atomic-statement patterns in [SENT-INJ-04](#sent-inj-04--make-the-operation-atomic); for
cross-process state, a transaction or advisory lock beats any in-process mutex.

### SENT-ASYNC-03 — Record the event id atomically, before the side effect

Worked before/after code examples: [docs/examples/remediation/arch-async-crypto.md#sent-async-03--record-the-event-id-atomically-before-the-side-effect--worked-code-examples](../../docs/examples/remediation/arch-async-crypto.md#sent-async-03--record-the-event-id-atomically-before-the-side-effect--worked-code-examples).
Let the database's unique constraint be the dedupe — an atomic insert, not a read-then-act check.

If the handler crashes *after* claiming the id but *before* the side effect, the event is lost — so
either do the claim and the side effect in one transaction, or claim-then-act and reconcile from the
provider's event log. For outbound calls, pass the same event id as the provider's idempotency key
(`stripe.charges.create(..., { idempotencyKey: event.id })`) so your retry can't double-charge either.
Queue consumers: same pattern, keyed on the message id, and ack only after the transaction commits.

---

## Cryptography & randomness

### SENT-CRYPTO-01 — Hash credentials with a slow, salted KDF

Worked before/after code examples: [docs/examples/remediation/arch-async-crypto.md#sent-crypto-01--hash-credentials-with-a-slow-salted-kdf--worked-code-examples](../../docs/examples/remediation/arch-async-crypto.md#sent-crypto-01--hash-credentials-with-a-slow-salted-kdf--worked-code-examples).
Use a password KDF — Argon2id, scrypt, or bcrypt — never a general-purpose digest. The library salts each
password and encodes its own parameters in the output string, so verification needs no separate salt
column and the work factor can be raised later without a migration.

Alongside the KDF: store API keys and recovery tokens **hashed** at rest (SHA-256 is correct there — the
input is already high-entropy, so slowness buys nothing); compare with a constant-time function; and
return an identical error for "unknown user" and "wrong password" so login doesn't enumerate accounts.

For non-password cryptography: AES-GCM (never ECB), a fresh random nonce per message, keys from a KMS or
`crypto.randomBytes` — never derived from a passphrase without a KDF, and never from `crypto.createCipher`.

The strongest version of this fix is to store no password at all: delegate to Supabase Auth, Auth0, Clerk,
or an OAuth provider, and this class stops applying.

### SENT-CRYPTO-02 — Mint security values from a CSPRNG

Worked before/after code examples: [docs/examples/remediation/arch-async-crypto.md#sent-crypto-02--mint-security-values-from-a-csprng--worked-code-examples](../../docs/examples/remediation/arch-async-crypto.md#sent-crypto-02--mint-security-values-from-a-csprng--worked-code-examples).
If a value grants access, it comes from a cryptographically secure source with at least 128 bits of
entropy. One helper, used everywhere, is the whole fix.

A short numeric code (a 6-digit MFA or email OTP) has only ~20 bits by construction — that is acceptable
*only* with a strict attempt limit, a short expiry, and single use. Entropy and rate limiting substitute
for each other; with neither, six digits fall in seconds
([SENT-INJ-05](#sent-inj-05--per-user-rate-limiting)).

---

## Logging, monitoring & audit trail

### SENT-LOG-01 — Write an append-only audit record for privileged actions

Worked before/after code examples: [docs/examples/remediation/log-plat.md#sent-log-01--write-an-append-only-audit-record-for-privileged-actions--worked-code-examples](../../docs/examples/remediation/log-plat.md#sent-log-01--write-an-append-only-audit-record-for-privileged-actions--worked-code-examples).
Log the action where it happens, in the same transaction as the change, into a store the actor cannot
rewrite. A record that can be deleted by the person it incriminates is not evidence.

Even then, the durable copy belongs somewhere the application's credentials cannot reach — a
write-only sink, an external log service, or an append-only stream. An audit log that the compromised
application can rewrite tells you only what the attacker wanted you to read.

Cover the events that matter: authentication (success *and* failure), role and permission change,
impersonation, deletion, export, refund, payout, credential rotation, and every LLM agent tool call with
its arguments ([SENT-LLM-03](#sent-llm-03--least-privilege-tools-and-human-gates)). Neutralize newlines in
any user-controlled value you write into a log line, or an attacker forges entries (CWE-117). Then alert
on the handful that should never happen quietly — a log nobody reads is a log nobody has.

### SENT-LOG-02 — Redact at the logger, not at the call site

Worked before/after code examples: [docs/examples/remediation/log-plat.md#sent-log-02--redact-at-the-logger-not-at-the-call-site--worked-code-examples](../../docs/examples/remediation/log-plat.md#sent-log-02--redact-at-the-logger-not-at-the-call-site--worked-code-examples).
Every call site is a place to forget. Put the redaction in the logger and the error reporter, so the
default is safe and a new `console.log(user)` cannot leak.

Log identifiers, not payloads: a `user_id` and a `request_id` reconstruct the story without copying the
data. Keep secrets out of URLs entirely — a token in a query string is written to every access log, proxy,
and `Referer` header by design. Set a retention limit on the sink, and disable session-replay capture on
password and payment fields.

**If a live secret has already been logged, the fix is rotation.** Deleting the log line does not
un-disclose it; treat it as
[SENT-SECRET-01](#sent-secret-01--keep-secrets-server-side).

---

## Platform & artifact boundaries

### SENT-PLAT-01 — Request the narrowest grant the feature needs

Worked before/after code examples: [docs/examples/remediation/log-plat.md#sent-plat-01--request-the-narrowest-grant-the-feature-needs--worked-code-examples](../../docs/examples/remediation/log-plat.md#sent-plat-01--request-the-narrowest-grant-the-feature-needs--worked-code-examples).
Work backwards from the feature list: every permission in the manifest must be traceable to a feature,
and everything else goes.

The same audit works on every artifact type: a Discord bot's invite URL carries its permission integer
— replace `permissions=8` (Administrator) with the computed sum of the specific permissions the
commands use, and enable only the gateway intents the handlers read. Mobile: delete every manifest
permission the code never exercises, and set `android:exported="false"` on components nothing external
invokes. CLI: if the tool touches only user-owned files, remove the `sudo` from the README — and if
one subcommand genuinely needs elevation, isolate that subcommand instead of elevating the whole tool.

### SENT-PLAT-02 — Verify the sender before acting on any message

Worked before/after code examples: [docs/examples/remediation/log-plat.md#sent-plat-02--verify-the-sender-before-acting-on-any-message--worked-code-examples](../../docs/examples/remediation/log-plat.md#sent-plat-02--verify-the-sender-before-acting-on-any-message--worked-code-examples).
Treat every message channel as an entry point: authenticate the sender, validate the payload, and
scope the reply.

Deep links and custom schemes get the same treatment: parse the URI, validate every parameter against
an allow-list, and re-authenticate before any sensitive screen or state change — the sender may be any
app on the device. Electron: keep `contextIsolation: true`, expose narrow, argument-validating
functions via `contextBridge`, and treat every `ipcMain.handle` argument as attacker-controlled.

---

## Adding a remediation

New fixes are keyed to a catalog ID, fail closed, and are idiomatic for the stack. Every Critical/High
class must have one. If you add a language, keep the shape identical so the general pattern stays
legible. See [CONTRIBUTING.md](../../CONTRIBUTING.md).
