# Path traversal example (moved from the skill references)

Worked vulnerable example for [SENT-INJ-10](../../skill/references/remediation-patterns.md#sent-inj-10--resolve-then-verify-containment-before-touching-a-path).
This snippet lives outside `skill/` so the skill package does not ship a traversal example; the
detection guidance and the fixed patterns stay in
[remediation-patterns.md](../../skill/references/remediation-patterns.md).

## SENT-INJ-10 — Resolve, then verify containment, before touching a path

```ts
// ❌ Before — ?file=../../.env walks out of the directory; join() doesn't stop it.
const filePath = path.join(UPLOADS_DIR, req.query.file as string);
return fs.createReadStream(filePath);
```

The fix is to resolve the path, then require the result to remain inside the base directory; see
the ✅ After examples in [remediation-patterns.md](../../skill/references/remediation-patterns.md#sent-inj-10--resolve-then-verify-containment-before-touching-a-path).
