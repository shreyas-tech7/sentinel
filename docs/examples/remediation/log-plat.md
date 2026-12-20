# Remediation worked examples — Logging, monitoring and platform boundaries

Moved out of the skill package from [`skill/references/remediation-patterns.md`](../../../skill/references/remediation-patterns.md) so the skill ships the guidance without raw vulnerable snippets. Each section below matches the same class heading in the skill reference.

## SENT-LOG-01 — Write an append-only audit record for privileged actions — worked code examples

```ts
// ❌ Before — no durable trace of who elevated whom.
await db.users.update({ id: targetId }, { role: 'admin' });
console.log('role changed');   // ephemeral, no actor, no target, no time
```

```ts
// ✅ After — the audit row and the mutation commit or fail together.
await db.transaction(async (tx) => {
  const before = await tx.users.findOne({ id: targetId });
  await tx.users.update({ id: targetId }, { role: 'admin' });
  await tx.auditLog.insert({
    actor_id: session.user.id,        // who
    action: 'user.role.grant',        // what
    target_type: 'user',
    target_id: targetId,              // to what
    before: { role: before.role },    // from
    after: { role: 'admin' },         // to
    ip: requestIp,
    request_id: requestId,
    created_at: new Date(),           // when
  });
});
```

```sql
-- ✅ Append-only at the data layer, and NOT client-writable.
--    A client that can INSERT can forge entries; a client that can UPDATE/DELETE can erase them.
alter table audit_log enable row level security;

-- Deliberately NOT 'force row level security' here. FORCE subjects the table OWNER to policies too,
-- and with no policy defined that denies the owner as well — including the SECURITY DEFINER writer
-- below, which runs as the owner. The result would be a fail-closed audit log that logs nothing.
-- Enable (not force) + revoked grants is the combination that denies clients and admits the server.

-- No policy for ANY command → with RLS on, every command is denied to anon and authenticated.
-- The grants are revoked as well, so the denial does not depend on RLS alone.
revoke all on audit_log from anon, authenticated;

-- If the write must originate from a client call, funnel it through a SECURITY DEFINER function
-- that stamps the actor itself rather than trusting a client-supplied actor_id.
create function log_action(p_action text, p_target_type text, p_target_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  insert into audit_log (actor_id, action, target_type, target_id, created_at)
  values (auth.uid(), p_action, p_target_type, p_target_id, now());  -- actor from the JWT, not the caller
end; $$;

revoke all on function log_action from public;
grant execute on function log_action to authenticated;
```

## SENT-LOG-02 — Redact at the logger, not at the call site — worked code examples

```ts
// ❌ Before — the token, the cookie, and the whole body land in the log sink and in Sentry.
console.log('request', { headers: req.headers, body: req.body });
Sentry.captureException(err);   // err carries the request, including Authorization
```

```ts
// ✅ After — one redacting logger, configured once. Pino redacts before serialization.
import pino from 'pino';

export const logger = pino({
  redact: {
    paths: [
      'req.headers.authorization', 'req.headers.cookie', 'headers.authorization',
      '*.password', '*.token', '*.access_token', '*.refresh_token', '*.api_key',
      '*.secret', '*.mfa_secret', '*.card', '*.ssn',
    ],
    censor: '[REDACTED]',
  },
});
```

```ts
// ✅ And scrub before anything leaves for a third-party sink.
Sentry.init({
  dsn: process.env.SENTRY_DSN,
  sendDefaultPii: false,
  beforeSend(event) {
    delete event.request?.cookies;
    if (event.request?.headers) delete event.request.headers.Authorization;
    return event;
  },
});
```

## SENT-PLAT-01 — Request the narrowest grant the feature needs — worked code examples

```jsonc
// ❌ Before — manifest.json: a "highlight prices on shop.example" extension holding the whole browser.
{
  "manifest_version": 3,
  "permissions": ["tabs", "cookies", "history", "webRequest", "storage"],
  "host_permissions": ["<all_urls>"]
}
```

```jsonc
// ✅ After — only what the feature uses: one host, storage for settings, activeTab for the click case.
{
  "manifest_version": 3,
  // "activeTab" grants the current tab only, only on user gesture — it replaces most "tabs" uses.
  "permissions": ["storage", "activeTab"],
  "host_permissions": ["https://shop.example/*"]
}
```

## SENT-PLAT-02 — Verify the sender before acting on any message — worked code examples

```ts
// ❌ Before — any page, iframe, or window with a reference can drive this handler.
window.addEventListener('message', (event) => {
  if (event.data.type === 'SAVE_TOKEN') saveToken(event.data.token);
});
```

```ts
// ✅ After — allow-list the origin first, validate the shape second, and never reply to '*'.
const TRUSTED_ORIGIN = 'https://app.example.com';

window.addEventListener('message', (event) => {
  if (event.origin !== TRUSTED_ORIGIN) return;          // the security check
  if (typeof event.data?.token !== 'string') return;    // then the shape check
  if (event.data.type === 'SAVE_TOKEN') saveToken(event.data.token);
});
// Replying: event.source.postMessage(reply, TRUSTED_ORIGIN) — an explicit target, never '*'.
```

```ts
// ✅ Extension service worker — trust only your own pages, not arbitrary senders.
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Messages relayed from content scripts carry the PAGE's intent — a hostile site can make its
  // content script say anything. Gate privileged work on sender.id (your extension's own UI pages).
  if (sender.id !== chrome.runtime.id || sender.tab) {
    sendResponse({ error: 'unauthorized sender' });
    return;
  }
  if (msg.type === 'GET_SESSION') sendResponse({ session: readSession() });
});
```
