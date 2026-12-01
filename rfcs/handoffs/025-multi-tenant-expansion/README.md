# RFC 025 — handoff

**RFC.** [`../../proposed/025-multi-tenant-expansion.md`](../../proposed/025-multi-tenant-expansion.md)
**Status.** **Proposed.** Required (`@nabbisen`, 2026-11-28). Refreshed 2026-12-01 as A1 of the
[three-themes plan](../009-sql-backends/three-themes-plan-2026-11-28.md), with four questions (its §R7). Questions 2 and 4
were accepted on 2026-12-01, each with an instruction. Question 3 was accepted the same day, measurement first. Question 1 is considered below, and is still open.
Nothing is built until the RFC is Accepted and cycle T's freeze exception is granted.

## Documents

| Document | Contents |
|---|---|
| [`addressing-considered-2026-12-01.md`](addressing-considered-2026-12-01.md) | **Question 1.** How a request finds its tenant: by host, by path, or either. Considered for end users, administrators, relying-party developers and operators, through each workflow and request pathway |
| [`master-key-threats-and-lifecycle-2026-12-01.md`](master-key-threats-and-lifecycle-2026-12-01.md) | **Question 3.** The master key under tenancy: a threat model, the lifecycle over years, and five measures proposed for T |
| [`isolation-by-construction-verified-2026-12-01.md`](isolation-by-construction-verified-2026-12-01.md) | **Question 4.** The tenant-inclusive foreign keys, verified on a prototype schema. Two gaps were found and closed: an optional reference needs its own tenant column, and `tenant_id` needs a guard |
