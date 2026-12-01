# What the store must be able to do: requirements first

**Written.** 2026-12-02, by the architect.
**Why.** `@nabbisen`: *"Structure should not be determined primarily by systems or architecture. Instead, business
requirements should come first."* The driver proposal of A4 parts [2](driver-measurement-part-2-2026-12-02.md) and
[3](driver-measurement-part-3-2026-12-02.md) was argued from the code as it is. This record states the requirements it must
serve instead, so that A4's decision, and stage 1's interface (cycle S), are made against them.

## §1: the requirements, as answered

Asked which of these could plausibly be sui-id's business requirements in the future, none of them in today's plans,
`@nabbisen` chose all three, on 2026-12-02: *"Enterprise provisioning, Administration at scale, Reporting and statistics"*.

| Requirement | What it asks of the store |
|---|---|
| **Enterprise provisioning** (SCIM: other systems create, update and search users through filter expressions, including bulk operations) | queries **built at run time from a filter expression**, safely and in every engine's dialect; bulk writes, each still audited |
| **Administration at scale** (searching users and the audit log by several criteria at once; large CSV exports and imports; retention purges) | multi-criteria queries built at run time; **large reads that stream**; large deletes |
| **Reporting and statistics** (sign-in, token and usage figures per tenant or period) | **aggregate queries over large tables**, running without stopping sign-ins |

**None of the three is scheduled.** Each needs its own RFC. This record only makes sure the store does not rule them out.

## §2: what the store does today, measured against them

- **One SQLite connection behind one lock** (`crates/sui-id-store/src/backend.rs:95-96`), in WAL mode (`db.rs:43`).
  - Every read and write waits for that one connection.
  - **A long export or report on SQLite would hold up every sign-in until it finished.**
  - WAL allows concurrent readers, but one connection cannot use them.
- **One query is built at run time**: the audit log page (`crates/sui-id-store/src/repos/audit.rs:370-398`), with at most six
  shapes. Everything else is fixed text.
- **One large read exists already, and it does not hold the connection: the audit CSV export.**
  - It streams every matching row by keyset paging: repeated short page queries from a cursor, each page sent as it is read
    (`crates/sui-id/src/http/handlers/admin/audit.rs:163-204`).
  - Each query returns one page, collected into memory and bounded by the page size (`crates/sui-id-store/src/repos/audit.rs:409-411`).
  - So no single query runs long, and sign-ins on the one SQLite connection wait at most one page.
  - **That pattern serves large exports and purges without any driver-level streaming.**

## §3: what this changes in A4

1. **The synchronous transaction body (row 1) is not in tension with these requirements.**
   - It governs write transactions: a Class-A body cannot wait on anything else while it holds the lock.
   - Exports, reports and searches are reads, and run outside such a body.
   - Large exports can use the keyset paging the audit CSV export already uses (§2), so no read needs to stay open long.
   - Bulk writes are many small audited writes, or one transaction doing only database work. Neither needs to wait on
     anything else inside it.
   - **Streaming large reads through the synchronous drivers is not yet measured.** It must be (§4).
2. **The query layer is decided by these requirements, not by today's queries.**
   - SCIM filters and multi-criteria searches are queries built from input at run time, in every dialect, safe against
     injection by construction. That is what a query builder is for.
   - **The withdrawn question is open again:** a builder (`sea-query`, a separately published 1.0 project) or one written
     for sui-id, over the synchronous drivers. The concern raised on 2026-12-02 is a criterion of that decision, not settled
     by it: *"To me, using only part of the internal structure of someone else's framework is questionable from a long-term
     operational and maintenance perspective."*
3. **Stage 1 (cycle S) must not freeze a single-connection store.**
   - A SQLite store that serves these requirements needs separate read connections, which WAL permits, beside the one
     writer.
   - Stage 1's interface must allow that, even if the pool is built later.

## §4: what A4 measures next (part 4), on CI

| Measure | Question |
|---|---|
| **A large export by keyset paging** (for example a million rows) through `rusqlite`, `postgres` and `mysql`, on the blocking pool, against one long streamed query | Does the existing paging pattern carry a large export at an acceptable time on every engine, so that no driver must stream within one query? |
| **An aggregate report beside sign-ins on SQLite**, today's single connection against a writer plus read connections in WAL | A report is one query and cannot be paged. How long does it hold up sign-ins today, and does a read pool remove that? |
| **A SCIM-shaped filter turned into SQL for PostgreSQL, MariaDB and SQLite**, through `sea-query`, and through a small builder written for sui-id | What each costs in code and dependencies; whether each is safe by construction; how each handles the three dialects |

Each result is reported with the decision it informs, before A4's amendment is put up.
