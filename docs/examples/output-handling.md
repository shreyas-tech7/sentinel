# Output handling examples (moved from the skill references)

Worked before/after code for [SENT-INJ-02](../../skill/references/remediation-patterns.md#sent-inj-02--encode-on-output-sanitize-html-you-must-render)
and [SENT-LLM-02](../../skill/references/remediation-patterns.md#sent-llm-02--treat-model-output-as-untrusted-before-any-sink).
These snippets live outside `skill/` so the skill package does not ship raw sink examples; the
detection guidance and the fixed patterns stay in
[remediation-patterns.md](../../skill/references/remediation-patterns.md).

## SENT-INJ-02 — Encode on output; sanitize HTML you must render

Vulnerable:

```tsx
// ❌ Before — user/model content injected as raw HTML.
<div dangerouslySetInnerHTML={{ __html: comment.body }} />
```

Fixed:

```tsx
// ✅ After — render as text (auto-escaped), or sanitize if HTML is required.
<div>{comment.body}</div>

// If you must render rich HTML (e.g. sanitized Markdown):
import DOMPurify from 'isomorphic-dompurify';
const clean = DOMPurify.sanitize(renderedHtml, { USE_PROFILES: { html: true } });
<div dangerouslySetInnerHTML={{ __html: clean }} />
```

## SENT-LLM-02 — Treat model output as untrusted before any sink

Vulnerable:

```ts
// ❌ Before — model output rendered as raw HTML / executed as generated SQL.
<div dangerouslySetInnerHTML={{ __html: completion }} />
await db.query(modelGeneratedSql);
```

Fixed safe pattern: render as text, sanitize with DOMPurify if HTML is required, and never execute
model-generated SQL or commands directly. The fixed snippet stays in
[remediation-patterns.md](../../skill/references/remediation-patterns.md#sent-llm-02--treat-model-output-as-untrusted-before-any-sink).
