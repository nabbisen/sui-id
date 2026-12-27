# RFC 139 — handoffs

**Governing RFC:** [RFC 139](../../done/139-getting-started-leaves-its-warnings-elsewhere.md)
— Getting Started leaves its warnings in other documents. **Status: Implemented
(v0.101.0)**, closed 2026-12-27.

Documentation only. No code, no schema, no crate's public surface. The one code
defect the review found belongs to [RFC 107](../../done/107-cli-help-completeness.md)
and is a non-goal here.

**Updated 2026-12-24.** The dispatch below landed on 2026-10-15 (`d6563739`). [Assessed for closure](closure-assessment-2026-12-24.md): two steps and one picture were out of date. [Repaired](../144-legible-to-older-eyes/0.101.0-stage-4-accepted-2026-12-26.md) 2026-12-26; closed 2026-12-27, when `0.101.0` was published.

### Dispatched

- [`the-newcomers-path-2026-10-14.md`](the-newcomers-path-2026-10-14.md) —
  landed 2026-10-15. The five decisions D1–D5: one maturity
  statement with two pointers, prerequisites on both install commands, no
  instruction into a permission error, a worked first-client example to end the
  page, and the two screenshots. **D4 first** — it is the gap; the other four
  are corrections. The dispatch also carries an independent design review of
  RFC 107, which cannot be accepted until it has one.

### Background

The review that produced this RFC walked the documented path rather than
reading it — config generated, `setup` run, server started, `/admin/login` and
`/.well-known/openid-configuration` both `200`. Three of the findings were
confirmed that way. The full review is in `.git-exclude/reviewed/`.
