# RFC 025 — handoff

**RFC.** [`../../accepted/025-multi-tenant-expansion.md`](../../accepted/025-multi-tenant-expansion.md)
**Status.** **Accepted 2026-12-01** ([design review record](design-review-2026-12-01.md)). All four questions answered: tenants by
path by default (1), the command line only in T (2), one master key with five measures, measurement first (3), and
tenant-inclusive foreign keys with a guard (4). **Scheduled 2027-01-01**, in `0.107.0`, `0.114.0` and `0.115.0` ([the plan](../009-sql-backends/completion-schedule-2027-01-01.md)). Nothing is built yet.

## Documents

| Document | Contents |
|---|---|
| [`addressing-considered-2026-12-01.md`](addressing-considered-2026-12-01.md) | **Question 1.** How a request finds its tenant: by host, by path, or either. Considered for end users, administrators, relying-party developers and operators, through each workflow and request pathway |
| [`master-key-threats-and-lifecycle-2026-12-01.md`](master-key-threats-and-lifecycle-2026-12-01.md) | **Question 3.** The master key under tenancy: a threat model, the lifecycle over years, and five measures proposed for T |
| [`survey-identity-provider-multitenancy-2026-12-01.md`](survey-identity-provider-multitenancy-2026-12-01.md) | The survey of 25 identity-provider designs behind question 1 |
| [`design-review-2026-12-01.md`](design-review-2026-12-01.md) | The design review: every answer, in his words, and what each changed |
| [`isolation-by-construction-verified-2026-12-01.md`](isolation-by-construction-verified-2026-12-01.md) | **Question 4.** The tenant-inclusive foreign keys, verified on a prototype schema. Two gaps were found and closed: an optional reference needs its own tenant column, and `tenant_id` needs a guard |
