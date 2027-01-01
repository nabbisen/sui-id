# The path to completion of RFC 009 and RFC 025

**Written.** 2027-01-01, by the architect.
**Status.** **Proposed. Nothing here is accepted yet**, except cycle S as the content that follows `0.103.0` (`@nabbisen`, 2027-01-01: *"Yes."*).
**Asked for.** `@nabbisen`, 2027-01-01: *"Avoid doing things piecemeal to avoid making the same mistakes. Carefully outline the specific path to
completion of RFC 009 and RFC 025 as a schedule. Allows splitting the release into multiple parts to accomplish them all."*
**What it replaces, once accepted.** §4's Phase B table in the [three-themes plan](three-themes-plan-2026-11-28.md). The plan's order, its
requirements R1 to R5 and its corrections C1 to C5 stay.
**No dates.** The ROADMAP's rule is *No dated windows*. This schedule orders releases and names what opens and closes each one.

## §1: what "complete" means

Neither RFC could be closed correctly as it is written today:

| RFC | The gap | Proposed |
|---|---|---|
| **009** | its title and its original acceptance criteria name MariaDB/MySQL. Its closure prerequisites name PostgreSQL only. The plan puts MariaDB *later*, in no release | it closes when PostgreSQL **and** MariaDB are supported on the same terms as SQLite. MySQL: §6, decision 4 |
| **025** | it has **no closure prerequisites**. Its original acceptance criteria include *"Global-admin tenant access requires an audited assumption"*, which the refresh deferred | it closes when a second tenant can be created, used, suspended and removed; isolation is proved for every store operation with two tenants; and a server with one tenant shows nothing of it |

Both amendments are written with the designs of §4, for acceptance.

## §2: how large it is, measured on `0.102.0`

| What must change | Size |
|---|---|
| Places in the store that run SQL | 529, in 40 files. A simpler search, run on both, finds 429 at `0.94.0` and 528 at `0.102.0`: **waiting makes this larger** |
| Store files that name the SQLite driver | 44 of 58 |
| Commands that write with an audit record | 87 |
| Calls into the store from the rest of sui-id | about 417, in 67 files |
| Tables; `CHECK`s; foreign keys; partial indexes | 34; 92; 31; 12 |
| Test files that run their own SQL | 171, with 776 places |
| Addresses written out as text, each of which must become tenant-aware | 539, in 61 files |
| Cookie names | 17 |

The counts come from a text search, so they are sizes, not an inventory. Each building plan makes its own inventory, line by line.

**The nearest comparison** is the conversion of every write to an audited command (M2b). It was authorized as one piece of work, and took five
releases, `0.84.0` to `0.88.0`. Cycle S touches the same code, and its reads as well. So cycle S as one release was never realistic, and it is split.

## §3: the releases

**Every release is complete for its users:** nothing half-built can be reached, and each can be run for as long as somebody likes.

| Release | What is built | What an operator or a user notices | It is finished when |
|---|---|---|---|
| **`0.103.0`** | the scope that waits for the owner | that scope | — |
| **`0.104.0`** S, part 1 | the store's interface, which names no driver. Every operation takes a tenant, by type. Opening the store takes the liveness guard itself. Sign-in, sessions, tokens and the audit log move first, because they carry the hardest guarantees | nothing | a new check lists the files that still name the driver. The list can only get shorter |
| **`0.105.0`** S, part 2 | everything else moves: people, apps, federation, mail, settings, key rotation, backup | nothing | that list is empty, except for the SQLite module. **The store is no longer tied to SQLite** |
| **`0.106.0`** S, part 3 | every table gets the prefix `sui_id_`. Separate read connections, if the measurement in §4 supports them | only somebody who runs their own SQL: the release note lists every old and new name | the constraints before and after are compared by program. **Cycle S closes** |
| **`0.107.0`** T, part 1 | the database learns tenants: a tenant on every row that belongs to one, references that cannot cross tenants, and sealed values that record their tenant, key and format. Everything existing becomes the one default tenant | the upgrade seals every stored secret again. Its length is measured and stated first | the constraint proof, and its own test: a lost `CHECK` must fail it. Every sealed value opens after the upgrade |
| **`0.108.0`** T, part 2 | the running server learns tenants: addresses, issuer, signing keys, cookies, limits, settings, mail, audit chains. No command creates a second one yet | nothing. Every address, token and page of an existing server stays the same | a recorded set of the default tenant's responses is unchanged. Two tenants work in the tests |
| **`0.109.0`** T, part 3 | `sui-id tenant` commands: create, list, suspend, remove. The console names the tenant when there is more than one. The guide and the threat model | **several tenants can be used.** With one tenant, nothing | isolation is proved for every operation, from a generated list. **RFC 025 closes** |
| **`0.110.0`** U | PostgreSQL inside the store: its schema, the audit chain's lock, one running server per database, encrypted connections. It is **not compiled into the released program** | nothing | one suite of tests for the eleven guarantees passes on SQLite and on PostgreSQL, in CI |
| **`0.111.0`** V | the operator's side: `[storage]`, setup, backup, key rotation, the guide, and a command that moves a SQLite server to PostgreSQL (§6, decision 5) | **PostgreSQL can be used.** SQLite stays the default and needs nothing | a server moved with the command signs the same people in. A backup without the key file cannot be made unnoticed |
| **`0.112.0`** | MariaDB, on the same terms; and MySQL as §6, decision 4 says | **MariaDB can be used** | the same suite passes. **RFC 009 closes** |

**Why this order.**
- **S first:** tenancy and PostgreSQL both change every store operation. Without S, each would be rewritten twice.
- **Tenancy before PostgreSQL:** PostgreSQL then starts with tenants in its first schema, and no PostgreSQL server ever has to be migrated to them.
- **The prefix after the conversion:** the 776 places in tests then change once, against a store that already hides its SQL.
- **The database before the server in T:** the upgrade that cannot be undone ships alone, so a fault in it is not confused with a fault in routing.
- **PostgreSQL in two releases:** nobody can choose it before its backup and guide exist (C5).

**Going back.** `0.106.0`, `0.107.0` and any other release with a migration can be left only by restoring a backup, as today. Their notes say so first.

## §4: the designs, and when each must be ready

**The lapse this prevents:** cycle S waited for design work that nobody was waiting for visibly. So each design has a release it must precede.

**The rule: a design is accepted before the release in front of it ships.** If it is not, that release's scope says so, in its first paragraph.

| Design, by the architect | Contents | Accepted before this ships |
|---|---|---|
| **D-S** | the last three driver measurements, on CI; RFC 009's amendment on drivers and closing; the interface (A2), with the line-by-line inventory; the store boundary for embedding (A3), because both share one request context | `0.103.0` |
| **D-T1** | the schema with tenants; the format of sealed values; how long the upgrade and a key rotation take with many tenants and large tables, **measured first**, as decided on 2026-12-01; RFC 025's closure amendment | `0.105.0` |
| **D-T2** | addresses, cookies, limits, settings and the commands, followed through as each kind of user; the recorded set of responses | `0.106.0` |
| **D-U** | the eleven guarantees on PostgreSQL, each with its test; encrypted connections; the new boundary in the threat model | `0.108.0` |
| **D-V** | configuration, backup, rotation and the moving command, each walked through as an operator | `0.109.0` |
| **D-M** | MariaDB and MySQL measured against the same suite, including a commit the server itself refuses, which MariaDB could not show in the prototype | `0.110.0` |

Designs run beside the building of the release before. They need no exception from the freeze.

## §5: how it is kept from slipping again

1. **Nothing is put in front of it silently.** Every release scope opens with this table's position: the release, what it waits for, and how far behind it is.
2. **What may come between:** a security fix, or a defect that lets somebody in or locks somebody out. It ships as a patch release, or as the first stage of the release being built. It does not take a release's place.
3. **Everything else found waits** for `0.113.0`, or for the release that changes that code anyway.
4. **If a release proves too large, it is split, and everything after it moves by one number.** The order does not change, and the ROADMAP says why.
5. **A stage that finds the design wrong stops** and returns to the design. The next release does not start on a contradiction.

**What could still change it:**
| Risk | When it is known | Then |
|---|---|---|
| The driver measurements contradict the synchronous transaction body | D-S | the interface changes on paper, before any code |
| Sealing everything again takes too long on a large server | D-T1 | the upgrade is redesigned before `0.107.0` |
| CI becomes too slow: its longest job took 160 minutes for `0.102.0`, with one database | D-U | the other databases run the guarantee suite and the main journeys, not every test |
| MariaDB cannot meet one guarantee | D-M | it is refused by name, and RFC 009's closing goes back to the owner |

## §6: the decisions, all at once

| # | Decision | Recommended | What it costs |
|---|---|---|---|
| 1 | this schedule | accept it | other features wait |
| 2 | the freeze exceptions for tenancy, PostgreSQL and MariaDB | **all together.** Each cycle still starts only when its design is accepted | none beyond 3 |
| 3 | the rest of the production-readiness programme (M5 stage 3, M6, M7) | **after `0.112.0`, starting with `0.113.0`.** The threat model's last part and the real-environment trial then examine the finished product once | "ready for production" is said later. The alternative is after `0.109.0`: an earlier trial, on SQLite with tenants, repeated in part for the other databases |
| 4 | MySQL beside MariaDB | MariaDB is promised. MySQL is tested with the same suite, and supported if it passes. Otherwise it is refused by name | one more database in CI |
| 5 | moving an existing server from SQLite to PostgreSQL | sui-id offers a command that checks the result. A hand-made copy can lose a constraint without anybody noticing | part of `0.111.0` |

**Not part of this, and still recorded in the ROADMAP's register:** several sui-id servers on one database, a tenant's own host name, keys per tenant,
a web console for managing tenants, and the embeddable module. None is needed to close either RFC.

## §7: checked against both principles

- *"finally clean, safe and secure, and robust and sophisticated design"*: one interface, one suite of guarantees for every database, tenants kept apart by the
  database itself, and each claim made only by the release that proves it.
- *"APIs and UI/UX for users not to be confused or misunderstand are also very important"*: of nine releases, most change nothing that anybody sees, and say so. A small server never meets
  tenants or a database server. Nothing can be chosen before it can be backed up. Nobody's apps have to change.
