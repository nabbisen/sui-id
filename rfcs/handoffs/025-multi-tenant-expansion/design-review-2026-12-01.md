# RFC 025: the design review record, 2026-12-01

**RFC.** [`../../accepted/025-multi-tenant-expansion.md`](../../accepted/025-multi-tenant-expansion.md)
**Reviewer.** `@nabbisen`, the accountable owner. He did not author the refresh; the architect did.
**What was put to him.** RFC 025's refresh against the code as built (A1 of the
[three-themes plan](../009-sql-backends/three-themes-plan-2026-11-28.md)), and its four questions (§R7).
**Outcome.** Accepted, 2026-12-01: *"Accepted with you recommendation."*

**What the acceptance does not grant.**
- **Cycle T's own freeze exception.** The plan named it (§6, decision 3), and it is still not granted. Nothing in RFC 025
  is built until it is.
- **A2 and A4.** They are RFC 009's amendments, put up separately.

## The record, in his words, and what each changed

**The direction**, 2026-11-28: *"Yes. Multi-tenancy is required."*

**Question 1: how a request finds its tenant.**
- *"It is just an option. Consider carefully. Users, workflows, request pathways. It is very important design."* That
  produced [the addressing analysis](addressing-considered-2026-12-01.md).
- *"If you were to assign a tenant to each host, wouldn't that require defining a host server for every individual tenant?
  … For instance, Keycloak likely doesn't operate that way."* That exposed the analysis's unclear account of DNS, and its
  omission of Keycloak.
- *"`*.id.example.com` is not a single host on networking."* That corrected "a single wildcard entry" to many host names
  under one record, with its limits.
- *"What is the reason for insisting specifically on using a host name ? Or is it perhaps the case that you aren't actually
  that committed to it ?"* That separated the sound part of the argument (the browser's boundaries) from the unweighed
  part (who pays for it).
- *"That seemed to me to be an irresponsible abdication of the responsibility that an app should guarantee. Where are the
  boundaries of responsibility for the app?"* That produced **R6**: isolation is enforced by sui-id on the server, never by
  the address.
- *"I am afraid I do not understand what is considered insufficient or problematic about the Keycloak approach. Please
  conduct a broad survey …"* That produced [the survey](survey-identity-provider-multitenancy-2026-12-01.md), which found
  Keycloak's design standards-conformant, with documented costs only of scale and administration.
- *"When choosing a trust model, it is certainly desirable to have higher security. … However, if this makes
  multi-tenancy less usable for small businesses and individual developers, then it is partially putting the cart before
  the horse."* That produced **R8**, and the direction: tenants by path by default.
- *"Yes. Authorized. Proceed."* That authorized the direction, with **R7** (no tenant script or HTML) and a tenant's own host
  name as a later option.

**Question 2: the deployment's administration.** *"Accepted. However, the future plan should be recorded and
controlled."* That produced the ROADMAP's register of deferred decisions, and the control: T's contract of
deployment-level routes.

**Question 3: the master key.**
- *"Almost accepted. However, consider in terms of thread modeling and also long-term management life cycle."* That
  produced [the threat model and lifecycle](master-key-threats-and-lifecycle-2026-12-01.md), and five measures.
- *"Measurement first. Understood and accepted."* Each measure is measured before it is built.

**Question 4: isolation by construction.** *"Accepted. However, verify the design carefully."* The design was
[run on a prototype](isolation-by-construction-verified-2026-12-01.md), which found two gaps and closed them: an optional
reference carries its own tenant column, and `tenant_id` is guarded against change.

## Independence

`@nabbisen` reviewed a design he did not write, as RFC 000 requires. The architect wrote the refresh, the analyses and
this record. The survey was compiled by separate research passes, but on the architect's brief.
