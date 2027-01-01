# RFC 009: handoff

**RFC.** [`../../accepted/009-sql-backends.md`](../../accepted/009-sql-backends.md)
**Status.** **Accepted 2026-11-28**, with stage 1's freeze exception (`@nabbisen`: *"Accepted."*). It moved to `accepted/` on 2026-12-01,
with its [design review record](design-review-2026-11-28.md), three days late.

## Documents

| Document | Contents |
|---|---|
| [`completion-schedule-2027-01-01.md`](completion-schedule-2027-01-01.md) | **The plan for storage, the embeddable module, multi-tenancy and every other open RFC**, release by release; why they had been left out, and what prevents it. **Accepted 2027-01-01** |
| [`store-interface-design-2027-01-01.md`](store-interface-design-2027-01-01.md) | **D-S: the store without a database driver in its interface**, RFC 009's amendment, and two changes to the plan. **Accepted 2027-01-02**, after a review that corrected five faults (§9) |
| [`0.104.0-store-layer-2027-01-01.md`](0.104.0-store-layer-2027-01-01.md) | **For the dev team, when `0.103.0` is released**: the whole store on a neutral layer |
| [`0.105.0-store-surface-2027-01-01.md`](0.105.0-store-surface-2027-01-01.md) | **Draft for the dev team**: the repositories become private. Not to be started yet |
| [`driver-measurement-part-4-2027-01-01.md`](driver-measurement-part-4-2027-01-01.md) | **A4, part 4.** The store's own tests on PostgreSQL, every statement on MariaDB, the cost of a neutral layer, exports and reports |
| [`three-themes-plan-2026-11-28.md`](three-themes-plan-2026-11-28.md) | **Tenancy, embedding and storage: one plan.** Why the three are designed together, the library candidates measured, the sequence, and its check against the owner's philosophy (§7). **Authorized 2026-11-28** (`@nabbisen`: *"The plan is authorized."*) |
| [`driver-measurement-part-1-2026-12-01.md`](driver-measurement-part-1-2026-12-01.md) | **A4, part 1.** The driver candidates measured by dependency resolution: SQLite stays on `rusqlite` (criteria 2 and 5); Diesel's PostgreSQL support links `libpq`. Part 2, criterion 1, runs on CI |
| [`driver-measurement-part-2-2026-12-02.md`](driver-measurement-part-2-2026-12-02.md) | **A4, part 2.** Rows 1-5 on six PostgreSQL candidates, on CI. Only the synchronous `postgres` client and Diesel keep row 1 by construction; Diesel links `libpq`. **Proposes RFC 009 §4's amendment: `rusqlite` and `postgres`** |
| [`driver-measurement-part-3-2026-12-02.md`](driver-measurement-part-3-2026-12-02.md) | **A4, part 3.** MariaDB: the synchronous `mysql` crate, and a synchronous facade over sqlx's asynchronous driver. Both keep row 1 by construction; rows 2-5 hold. Row 5 is injected by ending the session, a weaker failure than PostgreSQL's. One library did not remove the dialect |
| [`store-requirements-2026-12-02.md`](store-requirements-2026-12-02.md) | **Requirements first.** Enterprise provisioning, administration at scale and reporting are plausible future requirements (`@nabbisen`, 2026-12-02). What each asks of the store, what the store does today (one SQLite connection; one export that pages), and what A4 measures next |
