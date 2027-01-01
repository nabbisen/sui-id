# A4, part 4: can the store keep its SQL, and what would a neutral layer cost?

**Measured.** 2027-01-01, by the architect, on `0.102.0` (`6a8314bb`), with PostgreSQL 17, MariaDB 11 and the bundled SQLite.
**Prototype.** Branch [`proto/store-sql`](https://github.com/nabbisen/sui-id/tree/proto/store-sql), commit `7cadd3c7`. It is never merged. It contains shortcuts that a release must not have (§6).
**Used by.** The [store interface design](store-interface-design-2027-01-01.md).

## §1: the answer

- **The store can keep its SQL.** 1,077 of the store's 1,100 own tests pass on PostgreSQL. Among the other 23, one difference is known to lie in the product's SQL (§3).
- **A neutral layer with the driver's own shape converts the store almost mechanically.** On SQLite, 1,099 of the 1,100 tests pass on it. The last one compares an error's wording.
- **MariaDB needs its own text for more statements**, and another design for 12 indexes.

## §2: the statements

378 SQL statements stand in the store's production code; 326 are distinct. 17 of those are assembled at run time. The other 309 were each prepared on both servers.

| Server | Refused | Why |
|---|---|---|
| **PostgreSQL** | about 15 | `INSERT OR REPLACE` (6), `datetime('now')` (4), a parameter whose type it cannot deduce (3), SQLite's own catalogue (2) |
| **MariaDB** | about 23 | every `ON CONFLICT`; `UPDATE … RETURNING` (3); `datetime('now')`; a column named `key`. **It has no partial indexes, and the schema has 12** |

Preparing a statement shows that a server accepts it, not that its result is right. For PostgreSQL, §3 tests results. **For MariaDB, results are not tested yet.** That belongs to D-M.

## §3: the store's own tests, on PostgreSQL

Every test database was created on the server instead of in memory. The run created 1,427 of them.

| Run | Passed | Failed |
|---|---|---|
| the SQL as it is. The layer itself rewrites `INSERT OR REPLACE` and `datetime('now')` | 1,004 | 96 |
| the 96 again, after rewording two statements and answering SQLite's file-maintenance command in the layer | 73 | **23** |

| The 23 | Number |
|---|---|
| The test itself uses SQLite's language: a `PRAGMA`, a trigger, a blob literal, `datetime` | 8 |
| The test makes a commit fail through SQLite's own hook. PostgreSQL needs its own way, which part 2 found | 5 |
| **A real difference:** `INSERT OR REPLACE` also replaces a row that collides on *another* unique column. The usual translation does not. One statement: a new passkey ceremony for the same pending sign-in | 4 |
| The test plants an unreadable last audit record, and the layer did not report it. **Not examined** | 4 |
| The test reads SQLite's wording of a refused `CHECK` | 2 |

## §4: what the layer costs

| Question | Result |
|---|---|
| How much code changes? | One text replacement in 41 files left 24 compile errors, nearly all where the database is opened, migrated or backed up. The production store: 45 files |
| And outside the store? | 63 compile errors in 38 files, **all in tests** |
| How much slower is a read? | 2.45 µs against 2.10 µs for one row of 8 columns, in memory. A password check takes tens of thousands of µs |
| Are dates still written identically? | Yes, for 28 dates with 0 to 9 decimal places, before 1970 and up to the year 9999 |
| **Does the structural check still work?** | **No.** `audit-structure` recognizes a raw database handle by the name `rusqlite`. A raw `DELETE FROM users`, planted in a file that may not hold one, passed unnoticed |

## §5: the two measurements that were still open

**A large export**, 1,000,000 rows. Times are in milliseconds.

| | Pages of 500 | One query |
|---|---|---|
| SQLite | 800 | 700 |
| PostgreSQL | 585 | 510 |
| MariaDB | 2,103 | 859 |

Paging is good enough on all three, so **no driver needs to stream**. The server figures come from each server's own client, not from the Rust drivers.

**A report beside sign-ins**, on SQLite with 1,000,000 audit records. The report takes 0.3 s.

| | Longest wait of a sign-in's write |
|---|---|
| one shared connection, as today | **303 ms** |
| the report on its own read connection | under 1 ms |

So a read connection removes the wait. It is planned for `0.106.0`.

**The audit chain with four writers** on PostgreSQL, 6,000 records. Without a lock, **1,703 forks**. With a lock taken as the transaction's first step, none.

**Not measured: a query builder.** None of today's statements needs one. The design says when to ask again.

## §6: other findings

- **The `postgres` driver stops the program when it is used, or even dropped, on an asynchronous thread.** Everything that holds it must live on the blocking threads.
- **Text order.** sui-id compares dates as text. PostgreSQL's default order agreed with the byte order for the dates tried, and disagreed for names: `alice Alice bob Bob _svc` against `Alice Bob _svc alice bob`. MariaDB's binary order treats `bob` and `bob ` as equal. Each text column must state its order.
- **Two counts on the dashboard are wrong today.** They compare a date written with `T` against dates stored with a space:
  - *e-mail stuck for over an hour* counts any e-mail still queued from the same UTC day, even one second old;
  - *password resets not yet used* leaves out those that expire later the same UTC day.

  Neither protects anything. `0.104.0` corrects both.
- **The prototype's shortcuts:** it rewrites SQL while running, starts a thread for every PostgreSQL call, and adapts one test statement. None may be copied.
