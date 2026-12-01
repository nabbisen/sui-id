# The driver prototype (A4), part 2: the guarantees, measured on PostgreSQL

**Written.** 2026-12-02, by the architect, as A4 of the [three-themes plan](three-themes-plan-2026-11-28.md). It is
measurement, which needs no freeze exception.
**Follows** [part 1](driver-measurement-part-1-2026-12-01.md), which measured criteria 2, 4 and 5 by dependency resolution.
Part 1 kept SQLite on `rusqlite`, and left six PostgreSQL candidates.
**What it proposes.** RFC 009 §4's decision, as an amendment (§5). It is a proposal, put up for acceptance. Nothing is decided
by this record.

## §1: how it was measured

- **The prototype:** branch `proto/a4-driver`, directory `prototypes/a4-driver`. It is never merged.
  - **One crate per candidate**, all running the same SQL from one shared crate, so that only the driver differs.
  - **One workflow** on that branch only (`.github/workflows/a4-driver-prototype.yml`). It runs on CI against a
    `postgres:17` service.
  - **Nothing was compiled on the owner's machine.**
- **The runs:**

  | Run | Commit | What changed |
  |---|---|---|
  | `46672636940` | `6fe4543` | first run: five candidates measured; `diesel-async` failed to compile |
  | `46673246150` | `e8e1823` | `diesel-async` 0.10 takes native async closures (`AsyncFnOnce`), read from its source. **All six measured** |
  | `46673919566` | `0c2f3f0` | c4 also measured on tokio's blocking pool. All green |

- **The third run regenerated the lockfile**, to add tokio to c4's tests. The six drivers are pinned exactly, so only their
  transitive dependencies could differ from the second run.
- **Versions are pinned exactly**: sqlx 0.9.1, `tokio-postgres` 0.7.18, `postgres` 0.19.14, SeaORM 2.0.4, Diesel 2.4.0,
  `diesel-async` 0.10.0.
- **The candidates** are part 1's numbering:
  - c2: sqlx;
  - c3: `tokio-postgres`;
  - c4: `postgres`, the synchronous client;
  - c6: SeaORM;
  - c8: Diesel;
  - c9: `diesel-async`.

**What each row measures** (RFC 009 §2):

| Row | Guarantee | How it was measured |
|---|---|---|
| 1 | **The audit row commits with its effect, and the transaction body cannot wait on anything but the database** | **Synchronous candidates:** the body is today's shape, a synchronous closure over one transaction (`class_a`). A `probe_await` build puts an `.await` inside it, and **must fail to compile**. **Asynchronous candidates:** an append waits on a timer, which is not the database, inside the open transaction. If that compiles and runs, the driver does not prevent it |
| 2 | **The audit chain never forks** | 8 concurrent writers × 40 appends, the chain head locked with `SELECT … FOR UPDATE`, then a count of rows that share a predecessor. **Its mutation:** the same run without the lock, reading the newest row as sui-id does on SQLite. That run must show forks, or the test proves nothing |
| 3 | **Read-only transactions cannot write** | each driver's own read-only transaction, then an `INSERT` |
| 4 | **Lock before read** | the same `FOR UPDATE` mechanism as row 2, so row 2 measures it |
| 5 | **Rollback is proven, not assumed** | a `DEFERRABLE INITIALLY DEFERRED` constraint trigger that raises at `COMMIT`. This is a real commit failure, injected by the database itself, independent of the driver. The caller must see the error, and the effect must be gone |

## §2: results (run `46673246150`; c4's blocking-pool rows from `46673919566`)

| | c2 sqlx | c3 `tokio-postgres` | c4 `postgres` | c6 SeaORM | c8 Diesel | c9 `diesel-async` |
|---|---|---|---|---|---|---|
| **Row 1: body** | async | async | **synchronous** | async | **synchronous** | async closure |
| **Row 1: a wait on something else inside the transaction** | **compiles and runs** | **compiles and runs** | **does not compile** (`E0728`) | **compiles and runs** | **does not compile** (`E0728`) | **compiles and runs** |
| Row 2, locked: forks / rows | 0 / 320 | 0 / 320 | 0 / 320 | 0 / 320 | 0 / 320 | 0 / 320 |
| Row 2, **mutation** unlocked: forks | 160 | 180 | 146 | 185 | 181 | 166 |
| Row 3: write refused | `25006` | `25006` | `25006` | `25006` | `ReadOnlyTransaction` | `ReadOnlyTransaction` |
| Row 5: commit error reaches the caller / effect left | yes / 0 | yes / 0 | yes / 0 | yes / 0 | yes / 0 | yes / 0 |

**c4 on tokio's blocking pool** (run `46673919566`):
- The store runs `rusqlite` on `spawn_blocking` today (`crates/sui-id-store/src/backend.rs:167`).
- The synchronous client, run the same way under 8 concurrent writers, made **0 forks in 320 rows**.
- **Called directly on an async worker thread, it panicked**: it runs its own small runtime, which tokio refuses to start
  inside another.
- So the store must call it only through the blocking pool, as it already calls `rusqlite`. **Misuse fails loudly at the
  first call, not silently.**

## §3: what the results say

- **Rows 2 to 5 do not separate the candidates.** Each is SQL that every driver runs: a row lock, a read-only
  transaction, a deferred trigger. All six hold them. The unlocked mutation forked on every candidate, so the test can
  fail.
- **Row 1 separates them, and only row 1.**
  - Today the guarantee holds **by construction**: a Class-A body is a synchronous closure, so it cannot wait on a network
    call, a hash or a lock elsewhere while it holds the write lock (RFC 009 §2, row 1).
  - **Only the two synchronous candidates keep that.** For them, the compiler refuses the wait (`E0728`).
  - **On all four asynchronous candidates the wait compiles and runs.** No interface sui-id could put over an asynchronous
    transaction can exclude it, because its body must itself be asynchronous. The guarantee would rest on review, not on
    construction.
- **Combined with part 1:**

  | | c4 `postgres` | c8 Diesel |
  |---|---|---|
  | Criterion 1: rows 1-5 by construction | **yes** | **yes** |
  | Criterion 2: a SQLite fix waits only for `rusqlite` | yes | yes |
  | Criterion 3: no live database at build time | yes: nothing is checked at compile time | yes, only if `schema.rs` is written by hand; the prototype used `sql_query` |
  | Criterion 4: weight and supply chain | 67 crates, all Rust | 32 crates, **plus `libpq`, a C library**, through `pq-sys` |
  | Criterion 5: an embedder's coupling | semver only | semver, **plus `libpq` at the C level** |

## §4: SeaORM

- The plan records SeaORM as the tie-breaker **between ORMs**, from *"SeaORM was preferred to Diesel by me"*.
- **The tie-break is not reached.** SeaORM is asynchronous, and fails row 1 by construction (§2).
- The only ORM that meets criterion 1 is Diesel, and criterion 4 separates it from c4 (`libpq`).
- SeaORM also weighs 174 crates (part 1), against `postgres`'s 67.

## §5: the amendment proposed to RFC 009 §4

> **Decided** (proposed): **SQLite through `rusqlite`; PostgreSQL through the synchronous `postgres` client.** Both run on
> tokio's blocking pool, behind the store's own interface, and no driver type crosses it (§5, stage 1). The Class-A body
> stays a synchronous closure over one transaction on every backend, so RFC 009 §2's row 1 holds by construction everywhere.
>
> **Measured, not assumed.** A4, parts [1](driver-measurement-part-1-2026-12-01.md) and
> [2](driver-measurement-part-2-2026-12-02.md):
> - rows 1-5 on six candidates against PostgreSQL 17;
> - dependency resolution beside `rusqlite` 0.41.
>
> **What it requires:**
> - **The store calls the PostgreSQL client only from the blocking pool.** A direct call on an async thread panics, as
>   measured.
> - **The chain head is a locked row** (`FOR UPDATE`), not today's newest-row read, which forked under concurrency in every
>   run.
> - **TLS is required** (RFC 009 P3). The client is paired with a TLS connector, with the server certificate verified.
>   P3's measurement belongs to stage 3. The prototype ran without TLS on a private CI network.
>
> **Rejected, with the measurement:**
> - **sqlx, SeaORM, `tokio-postgres` and `diesel-async`:** asynchronous, row 1 not by construction;
> - **Diesel:** links `libpq`;
> - **putting SQLite behind any second driver:** criterion 2.

**This also settles what the plan's C4 asked of A4**: whether a transaction body is synchronous or asynchronous, and so the
shape of the interface stage 1 (cycle S) freezes. **Under this decision, it stays synchronous**, as today.

## §6: what part 2 did not measure

- **TLS** (P3) and certificate verification: stage 3.
- **Connection pooling and throughput.** The prototype opened a connection per worker. The store's pool, its size and the
  blocking-pool limits under load belong to stage 3's conformance and load runs.
- **MariaDB/MySQL** (RFC 009 stage 5). The decision covers PostgreSQL; MariaDB gets its own measurement on the same terms.
- **Row 6 and beyond** (`CHECK`s, migrations, sealed columns, the instance lease): stage 3's conformance suite.

## §7: addendum, 2026-12-02: the principles stated, and the proposal widened

**Asked and answered.** The proposal in §5 was put to `@nabbisen`. He questioned the reasoning first: *"In general,
synchronous architecture is worse than async in sui-id like services. Right ?"*, and *"Isn't it possible to run multiple
queries in a single transaction even if the connection to the DB service is asynchronous?"*
- **It is.** All four asynchronous candidates ran four statements in one transaction, atomically (rows 2 and 5).
- **The difference is narrower:** what the code may wait on *between* those statements, while the transaction holds its
  locks (row 1).
- **The server stays asynchronous.** Only the transaction body runs synchronously, on the blocking pool, as `rusqlite` does
  today.

**His statements, in his words.** *Corrected 2026-12-02:* the architect first recorded all three as "principles". The second
is an observation about queries, **not a project rule**. See the correction below.
- *"If there is a security item that can be protected by a format, then that should be adopted."* The transaction body is
  therefore synchronous: the compiler refuses a foreign wait (row 1).
- *"Services like sui-id should never run large queries. The only possible exception would be a bulk update of something
  by the system administrator. But it should also be a simple structure."* An observation, recorded as he made it.
- *"I am interested in the flexibility and scalability of database selection. In other words, this support is not intended
  to be limited to postgresql."* §5 named one PostgreSQL crate, which is too narrow.

**The proposal, widened** (replacing §5's first paragraph once measured):
- **On every engine, the store's transaction body is a synchronous closure on the blocking pool.**
- **Each engine's driver is synchronous, or is wrapped in a synchronous facade on that pool.** The `postgres` crate is that
  facade over `tokio-postgres`.
- **An engine is eligible** (RFC 009 §4a) only if such a driver exists, and rows 1-5 hold on it, measured.

**Measurement first.** Before any amendment, A4 continues on MariaDB (RFC 009 stage 5's engine):
- the synchronous `mysql` crate;
- a synchronous facade written over sqlx's asynchronous MySQL driver, to show the facade pattern works for an engine whose
  only Rust driver is asynchronous;
- row 5 on an engine without deferred constraints: the commit failure must be injected another way.

**Correction, 2026-12-02: requirements decide structure, not the reverse.** `@nabbisen`, in his words:

> No. Your direction is wrong. Structure should not be determined primarily by systems or architecture. Instead, business
> requirements should come first. In other words, the important thing is whether the app is likely to use large-scale
> queries in the future. Will I get what I want to say? It would be strange to record a general principle in a project that
> says ``execution of large-scale queries is prohibited with sui-id,'' and then let that dictate future business
> requirements.

- **The architect had argued from the code as it is**: almost every query fixed, one assembled at run time
  (`crates/sui-id-store/src/repos/audit.rs:370-398`, at most six shapes).
- **He had also turned an observation into a rule.**
- Neither may decide the driver or the query layer. **What decides them is the requirements sui-id is meant to meet,
  including future ones.** Those are being asked, not assumed.
- **No record states that sui-id prohibits large or dynamic queries.**
