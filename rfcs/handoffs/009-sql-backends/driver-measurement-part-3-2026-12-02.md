# The driver prototype (A4), part 3: MariaDB, and a synchronous facade over an asynchronous driver

**Written.** 2026-12-02, by the architect, as A4 of the [three-themes plan](three-themes-plan-2026-11-28.md).
**Why it exists.** `@nabbisen`: *"this support is not intended to be limited to postgresql."* [Part 2](driver-measurement-part-2-2026-12-02.md)
§7 widened the proposal to a rule for every engine:
- the transaction body is a synchronous closure on the blocking pool;
- each engine's driver is synchronous, or is wrapped in a synchronous facade.

Part 3 measures that rule on a second engine, MariaDB (RFC 009 stage 5), and measures the facade itself.
**Run.** `46764593455`, commit `2a5bc95`, branch `proto/a4-driver` (never merged). A `mariadb:11` service, on CI. Both jobs
green.

## §1: the candidates

| # | Candidate | What it tests |
|---|---|---|
| c10 | the synchronous `mysql` crate, 28.0.4, with `default-rust` (zlib through Rust, no C library) | a native synchronous driver for a second engine |
| c11 | **sqlx 0.9.1's asynchronous MySQL driver, behind a synchronous facade written for the prototype**: one current-thread runtime per connection, each statement driven to completion with `block_on`, the transaction body a synchronous closure | **whether an engine whose only Rust driver is asynchronous can still keep row 1 by construction** |

**The SQL differs from PostgreSQL's**, under the same library:
- `CONCAT` against `||`, which is a logical OR in MySQL;
- `?` placeholders against `$1`;
- a database as the schema;
- no deferred constraints.

The same guarantees, in a second dialect, are in the shared crate's `my` module.

## §2: results

| | c10 `mysql` | c11 sqlx behind the facade |
|---|---|---|
| **Row 1: a wait inside the transaction body** | **does not compile** (`E0728`) | **does not compile** (`E0728`) |
| Row 1: on tokio's blocking pool, 8 writers | 0 forks / 320 rows | 0 forks / 320 rows |
| Row 1: called directly on an async thread | not measured | **panicked** (the facade's runtime refuses to start inside another) |
| Row 2, locked: forks / rows | 0 / 320 | 0 / 320 |
| Row 2, **mutation** unlocked: forks | 185 | 211 |
| Row 3: write refused | `ERROR 1792 (25006)`, *"Cannot execute statement in a READ ONLY transaction"* | `1792`, code `25006`, the same message |
| Row 5: commit error reaches the caller / effect left | yes / 0 | yes / 0 |

## §3: what the results say

1. **The rule holds on a second engine.** Rows 1-5 hold on MariaDB exactly as on PostgreSQL, with the body a synchronous
   closure.
2. **A synchronous facade restores row 1 over an asynchronous driver.**
   - c11's driver is asynchronous, yet its transaction body refuses a wait at compile time, like c10's.
   - So an engine whose only Rust driver is asynchronous is not excluded. The facade is 75 lines, from `SyncConn` to the
     probe (`c11-sqlx-mysql-facade/src/lib.rs`). The `postgres` crate is the same pattern, maintained upstream.
   - Misuse fails loudly: called on an async thread, it panicked at the first call.
3. **Row 5 needs an engine-specific injection, and MariaDB's is weaker than PostgreSQL's.**
   - MariaDB has no deferred constraints. The prototype ended the session from a second connection, after the writes and
     before `COMMIT`.
   - The caller saw the failure (c10: *"server disconnected"*; c11: *"expected to read 4 bytes, got 0 bytes at EOF"*), and
     nothing was left.
   - **That proves the rollback, through a lost connection.** It is not a commit the server itself refused, as
     PostgreSQL's deferred trigger is.
   - RFC 009 row 5 asks for *"a per-backend way to make a real commit fail"*. Whether ending the session meets that is a
     question for stage 5, recorded here so it is not assumed.
4. **One library did not remove the dialect.** c2 (PostgreSQL) and c11 (MariaDB) both use sqlx, and needed different SQL
   for every statement, a different lock-and-read-only error, and a different row 5. Portability across engines comes from
   sui-id's own store interface and the conformance suite (RFC 009 §4a, §5), not from the driver library. A per-engine
   layer remains, whichever library sits under it.

## §4: open, for a decision

**How the per-engine layer is filled**, under the store interface and the rule above:
- **a native synchronous driver per engine** (`rusqlite`, `postgres`, `mysql`): the lightest, with dialect SQL written per
  engine;
- **one library under a synchronous facade** (sqlx for the networked engines; SQLite stays on `rusqlite`): one connection
  API, with dialect SQL still written per engine;
- **a SQL builder generating the dialects** (for example `sea-query`, which is SeaORM's builder, without its asynchronous
  layer), over synchronous drivers. **Not yet measured.**
