# The driver prototype (A4), part 1: what dependency resolution measures

**Written.** 2026-12-01, by the architect, as A4 of the [three-themes plan](three-themes-plan-2026-11-28.md). It is
measurement, which needs no freeze exception.
**What it decides.** Nothing yet. RFC 009 §4 decides the driver *"by prototype, against stated criteria"*, and records the
decision as an amendment. Part 1 measures the three criteria that dependency resolution can settle without compiling
anything. **Part 2** measures criterion 1, the guarantees, on compiled prototypes. That runs on CI, not on this machine.
**Method.**
- One empty crate per candidate, each beside sui-id's own `rusqlite` 0.41 (`bundled`, `hooks`).
- Each was resolved with `cargo generate-lockfile`, then inspected with `cargo tree`, `cargo metadata` and `cargo audit`
  (advisory database of 2026-12-01).
- **Nothing was compiled.** The versions are the latest each `cargo add` chose on 2026-12-01.

## §1: the candidates

RFC 009 §4 names three families. The plan's decision 4 adds SeaORM and Diesel, keeps "no ORM" as a candidate, and uses
a preference stated on 2026-11-28 as the tie-breaker between ORMs: *"SeaORM was preferred to Diesel by me"*.

| # | Candidate | SQLite through | PostgreSQL through |
|---|---|---|---|
| c0 | today (reference) | `rusqlite` 0.41.1 | — |
| c1 | sqlx for every backend | `sqlx` 0.9.1 | `sqlx` 0.9.1 |
| c2 | hybrid, sqlx | `rusqlite` | `sqlx` 0.9.1 |
| c3 | hybrid, native async | `rusqlite` | `tokio-postgres` 0.7.18, with `tokio-postgres-rustls` 0.14.0 |
| c4 | hybrid, native synchronous | `rusqlite` | `postgres` 0.19.14, the synchronous client |
| c5 | SeaORM for every backend | `sea-orm` 2.0.4 (over sqlx) | `sea-orm` 2.0.4 |
| c6 | hybrid, SeaORM | `rusqlite` | `sea-orm` 2.0.4 |
| c7 | Diesel for every backend | `diesel` 2.4.0 | `diesel` 2.4.0 |
| c8 | hybrid, Diesel | `rusqlite` | `diesel` 2.4.0 |
| c9 | hybrid, Diesel async | `rusqlite` | `diesel-async` 0.10.0 |

## §2: criterion 2, a SQLite security fix reaches a release without waiting for an intermediate crate

**Every candidate resolves beside `rusqlite`, with one `libsqlite3-sys`, 0.39.1.** `libsqlite3-sys` declares
`links = "sqlite3"`, so a build holds exactly one version of it. Whoever depends on it constrains everyone else.

**Who depends on it, measured with `cargo tree -i libsqlite3-sys`:**

| Candidates | Users of the SQLite binding |
|---|---|
| c0, c2, c3, c4, c6, c8, c9 | `rusqlite` only, **as today** |
| c1 | `rusqlite` **and** `sqlx-sqlite` |
| c5 | `rusqlite` **and** `sqlx-sqlite` |
| c7 | `rusqlite` **and** `diesel` |

**The declared ranges:**
- `rusqlite` 0.41.1 requires `libsqlite3-sys ^0.39.0`.
- `sqlx-sqlite` 0.9.1 requires `>=0.30.1, <0.41.0`.
- `diesel` 2.4.0 requires `>=0.17.2, <0.41.0`.
- `libsqlite3-sys` 0.40.0 is already published.

**So:**
- **Under c1, c5 and c7, a SQLite fix that needs `libsqlite3-sys` 0.41 waits for two releases**: `rusqlite`'s, and sqlx's or
  Diesel's ceiling raised.
- **Under the seven others, it waits for `rusqlite` alone**, as it does today. RUSTSEC-2026-0459's bump of `rusqlite` to
  0.41 is the precedent.
- **The ceiling is one release away.**

**Criterion 2 rules out putting SQLite behind a second driver.** SQLite stays on `rusqlite`, as RFC 009 §5's stage 1
already assumes. The hybrids remain.

## §3: criterion 3, the build needs no running database

This is not measurable by resolution. From each project's documentation, **to be confirmed in part 2**:
- **sqlx**'s checked macros (`query!`) read a live database or an offline cache at compile time. Its unchecked functions
  (`query`) do not.
- **SeaORM** checks nothing against a database at compile time.
- **Diesel** compiles against a `schema.rs`, which its command-line tool generates from a live database, or which can be
  written by hand.
- **`tokio-postgres` and `postgres`** check nothing at compile time.
- **A prototype that uses none of these checks passes criterion 3 under every candidate.** Part 2 confirms that no
  candidate forces one.

## §4: criterion 4, dependency weight and supply chain

Crates in the resolved normal-dependency graph, `rusqlite` included, measured with `cargo tree -e normal --prefix none`:

| Candidate | Crates | C libraries beyond SQLite | Advisories (`cargo audit`) |
|---|---|---|---|
| c0 today | 10 | — | none |
| c8 hybrid, Diesel | 32 | **`pq-sys`: links the system's `libpq`**, unless its bundled build is chosen | none |
| c4 hybrid, `postgres` | 67 | — | none |
| c3 hybrid, `tokio-postgres` | 82 | — | none |
| c9 hybrid, Diesel async | 83 | — | none |
| c2 hybrid, sqlx | 132 | — | none |
| c1 sqlx | 136 | — | none |
| c6 hybrid, SeaORM | 174 | — | `chrono` unmaintained (RUSTSEC-2026-0543), a warning |
| c5 SeaORM | 178 | — | the same |

- The counts include what `rusqlite` itself brings (10).
- **Diesel's PostgreSQL support links a C library**, `libpq`, through `pq-sys`. That is a second native dependency outside
  Cargo's supply chain, and a second place a security fix must arrive through.
- **The heaviest candidates are the ORMs**: SeaORM brings about 17 times today's graph.

## §5: criterion 5, an embedder's version coupling

- **SQLite.** Only the three candidates of §2 add a second user of the one `links = "sqlite3"` slot. Under the hybrids,
  an embedding host's coupling to sui-id's SQLite is what it is today: `rusqlite`'s.
- **PostgreSQL.** A Rust driver crate couples by semver only: a host on the same crate must agree on a compatible version.
  That is weaker than `links`, because Cargo can hold two semver-incompatible versions side by side. Diesel's `libpq`
  couples at the C level, as `links` does.

## §6: what part 1 settles, and what it leaves

**Settled by measurement:**
- **SQLite stays on `rusqlite`** (criteria 2 and 5). c1, c5 and c7 leave.
- **Diesel's PostgreSQL support costs a C library** (criterion 4). c8 carries it. c9 does not, because it uses
  `tokio-postgres` underneath.

**Left for part 2, criterion 1: do RFC 009 §2's rows 1 to 5 hold *by construction*?**
- The deciding row is **row 1: the audit row commits with its effect.** Today that rests on a **synchronous** closure
  over one transaction, which cannot `await` anything while it holds the lock.
- **Only c4 (`postgres`) and c8 (Diesel) offer a synchronous transaction API.** c2, c3, c6 and c9 are asynchronous. In
  them a transaction body can await anything (a network call, a hash) while it holds the transaction open, unless the
  store's own interface prevents it.
- **Part 2 builds row 1 to row 5 on each remaining candidate**: c2, c3, c4, c6, c8, c9. It runs on CI with a PostgreSQL
  service, and records whether each row holds by the driver's construction, by sui-id's interface, or not at all.
- **The owner's tie-breaker** (SeaORM between ORMs) applies only if two ORMs remain after criterion 1.

## §7: observed in passing, outside the driver question

**sui-id's own lockfile carries RUSTSEC-2026-0543: `chrono` 0.4.45 is unmaintained.**
- It is a warning, not a vulnerability.
- Under the 2026-09-05 decision in `.github/workflows/audit.yml`, unmaintained crates are reported, not blocking, so the
  `Security audit` lane stays green.
- sui-id uses `chrono` throughout.
- It is recorded here so that it is seen. Whether to replace `chrono` is a separate question, not part of A4.
