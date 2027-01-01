# D-S: the store without a database driver in its interface

**Designed.** 2027-01-01, by the architect, for `0.104.0` and `0.105.0` of the [accepted plan](completion-schedule-2027-01-01.md).
**Status.** **Accepted 2027-01-02**, on a condition that the architect had to check. `@nabbisen`: *"Review each of them carefully, from good perspective of long-term developement and maintenance, and with my fundamental philosophy. If passed, accepted."*
All four points of §7 passed. The review found five faults in the text, which are corrected here: **§9**. `0.104.0` starts when `0.103.0` is released.
**Rests on.** [Measurement part 4](driver-measurement-part-4-2027-01-01.md).
**Drafts for the dev team.** [`0.104.0`](0.104.0-store-layer-2027-01-01.md) and [`0.105.0`](0.105.0-store-surface-2027-01-01.md).

## §1: the design in one picture

| Level | What it is | Who may use it, after `0.105.0` |
|---|---|---|
| **Public** | audited commands; named reads; a closed list of writes that need no audit record | the server, and later the module |
| **Repositories** | today's SQL, in today's functions | the store only |
| **The layer** | connection, transaction, row, value and error, in sui-id's own types | the store only |
| **One engine per database** | the driver, the lock, the read-only transaction, the migrations | the layer only |

**The SQL stays text, in place.** The measurements show that it is already close to portable. The guarantees stay in the upper levels, written once. An engine supplies only what differs.

## §2: the layer

1. **The types have the driver's shape:** `Connection`, `Transaction`, `Statement`, `Row`, `Value`, `params!`, and the same method names. A reviewer can then see that a converted file changed only its types.
2. **SQL has one notation for parameters, `?1`, `?2`,** used by every statement today. An engine may translate the notation, and nothing else: to `$1` for PostgreSQL, and to `?` with the values put in order for MariaDB. Of 395 statement texts, 18 use a number twice and 11 use the numbers out of order, so the order is part of that engine's tests.
3. **`rusqlite` is named in one directory of production code,** `crates/sui-id-store/src/engine/sqlite/`. Backup's page copy and the database's settings move there.
4. **A transaction body stays a synchronous closure.** It still cannot wait for anything but the database.
5. **The caller states the kind of transaction:** read, write, or write with the lock first. SQLite keeps exactly today's kinds.
6. **An error keeps the driver's own text** and gains a kind: a broken constraint, busy, a missing table, or other. Nine repositories match SQLite's error code today, and the master-key check matches the message of a missing table. Both match the kind instead.
7. **Dates have one written form,** the one stored today. The layer writes it, so that no caller formats a date for a comparison.

### What PostgreSQL will need, and how the layer allows it

These are built in `0.108.0`. They are listed because the layer must not prevent them.

- **Every transaction that writes takes one lock first, whether it writes an audit record or not.** So there is one writer at a time, as on SQLite today, and what a transaction reads after that is current. This meets rows 2 and 4 of RFC 009 §2 in one place, without a list of special cases. The layer does it. No author of a command can forget it.
  - *Why not only the audited commands:* 36 of the registered writes have no audit record. Measured with such a write left out: while a command disables a person and deletes their rows, the other write still sees the person as active and adds one. **The row stays, for a disabled person.** With the lock, it does not.
  - *The isolation level is `READ COMMITTED`, stated by the layer and never taken from the server's settings.* At `REPEATABLE READ` the view is fixed before the lock is obtained. Measured: 3 forks in 2,001 records, with the lock taken first.
  - *What it costs:* writes wait for each other, as today. D-P measures how many sign-ins a second that allows. With tenants there can be one lock for each tenant; D-T1 decides it.
- **Statement text per engine** for the few statements that differ, beside the common text, chosen in the layer. Apart from the notation of parameters, text is never rewritten while running.
- **Separate read connections,** for `0.106.0`.

## §3: opening the database takes the guard

**Today** a running server holds a lock that a key rotation must obtain. The lock belongs to the *key file*, and each caller takes it. Two gaps follow:
- a server and a rotation that reach the same key through two paths hold two different locks;
- a program that opens the store directly holds none.

**From `0.104.0`** the store's own `open` takes a lock that belongs to the *database*, and holds it while any handle exists. A rotation asks for it exclusively, **and so does `restore`**, which replaces the database.
- **A rotation opens the database while it holds the lock exclusively.** A second request for the lock in the same program is refused (measured). So such a caller hands its lock to `open`, which then asks for none.
- **The lock file gets the owner of the database file.** Otherwise a command run once as `root` would leave a file that the server's own account cannot open. An existing file is opened for reading, which is enough to lock it.
- It is never deleted, and is not part of a backup.
- The key file's lock stays, so that an older program beside a newer one is still seen.
- Commands that run beside a server today still do.
- **If the lock cannot be tried** (the file system has none, or the file cannot be opened), the server starts as before and logs it. The key file's lock still protects it. Nobody is locked out by this release. **A rotation or a restore goes on too, but says it before it asks for *yes*:** sui-id could not check whether a server uses this database; stop it first.

Refusing a *second server* on the same database is a different change, because people would notice it. It belongs to D-P, with PostgreSQL's instance lease.

## §4: the public surface, `0.105.0`

The store's 33 repository modules have 374 functions. Counted by script:

| Used outside the store, in production | Number | Becomes |
|---|---|---|
| reads | 76 | named reads |
| helpers that touch no database | 22 | moved beside their types, or public as they are |
| **writes without an audit record** | **44** | see below |

For each write, one of four:
1. **Protocol state,** for example an authorization code, a pending sign-in or a queued e-mail (22): public, in a closed list, each with the row of `contracts/write-commands.toml` that explains it.
2. **Cleaning up** what has expired (12): public, as one *upkeep* group.
3. **Development mode's starting data** (3): functions that can give somebody a password or a second factor. Not reachable by an outside program.
4. **The other seven are decided one by one** in the draft: an audited command, or a narrower write that explains itself.

RFC 119's [list of security behaviours in the web layer](../119-embedding-contract/web-layer-security-behaviours-2027-01-01.md) says which reads and writes the web layer makes directly.

**The structural check changes in the same commit as the types.** Otherwise it reports success while seeing nothing (part 4, §4).

## §5: two changes to the accepted plan

| The plan says | The design proposes | Why |
|---|---|---|
| `0.104.0` converts sign-in, sessions, tokens and the audit log; `0.105.0` the rest | **`0.104.0` converts the whole store at once. `0.105.0` only makes it private** | One transaction calls functions of several repositories. Half a conversion needs both kinds of transaction side by side and a bridge between them. The whole was measured as small. No release moves |
| from `0.104.0` every operation takes a tenant by type | **the tenant arrives in `0.107.0`, with the column that it selects** | Until then nothing would read it. A wrong tenant would pass every test, and the code would suggest a separation that does not exist. It will travel in the database handle, which all 87 commands already receive, so **the calls are still changed only once**. **The handle with a tenant is a type of its own.** An operation on a tenant's data accepts no other, so a forgotten tenant does not compile, and is never silently the default one |

## §6: RFC 009's amendment, added to it on 2027-01-02

> **§4, decided.** One synchronous driver per database: `rusqlite` for SQLite, `postgres` for PostgreSQL, `mysql` for MariaDB. A transaction body then cannot wait for anything but the database, by construction (parts 2 and 3). The SQL stays text; statements that differ have one text per engine. **No query builder is adopted.** The question is asked again by the first RFC that builds searches from a caller's input, which is expected to be user provisioning.
>
> **Closure prerequisites, widened.** PostgreSQL **and** MariaDB are supported on the same terms as SQLite. MySQL is supported if it passes the same suite, and is otherwise refused by name.
>
> **Rows 2 and 4.** Every transaction that writes takes one lock first, at `READ COMMITTED`. Sites are not enumerated one by one.

`mysql` is confirmed or changed by D-M, which still has to test results, encryption of the connection, and a commit that the server itself refuses.

## §7: the four decisions, all accepted 2027-01-02

| # | Decision | Recommended | What it costs |
|---|---|---|---|
| 1 | the amendment of §6: a driver per database, no builder | yes | SQL that differs is written by hand, about 25 statements for MariaDB |
| 2 | the whole store converted in `0.104.0`, made private in `0.105.0` | yes | one large change to review. It is mostly the same replacement, and is delivered in separate commits |
| 3 | the tenant arrives in `0.107.0` | yes | `0.107.0` grows slightly |
| 4 | opening takes the guard as §3 says | yes | one small lock file beside the database |

## §8: checked against both principles

- *"finally clean, safe and secure, and robust and sophisticated design"*: the driver is named in one place. Every guarantee is written once. The check that protects the audit trail is proven by a planted fault and not assumed. No parameter pretends to separate tenants.
- *"APIs and UI/UX for users not to be confused or misunderstand are also very important"*: an operator notices only that two dashboard counts become right. Nobody is refused a start that works today. A developer finds commands, reads and upkeep by name, and cannot reach the rest by mistake.

**Walked through:** an upgrade from `0.102.0` and the way back (`0.104.0` has no migration, so the older program opens the same file); a command run beside a server; a rotation beside a server, with one key path and with two; a development start.

## §9: the review before acceptance, 2027-01-02

Each point was examined as a maintainer would meet it years later, and for the person it affects. The direction of all four holds. **Five faults were in the text**, and are corrected above.

| Point | Passed, because | Corrected |
|---|---|---|
| **1. A driver per database, no builder** | the number of places that differ is small and known, and one suite holds them together. A builder would be a second language to maintain. No caller's input reaches the text of a statement: 53 texts are assembled, from constants, numbers and parameter marks (read) | **The lock covers every write**, not only audited ones, and the isolation level is stated (§2, both measured). **The notation of parameters must be translated**, although the text said *never rewritten* |
| **2. The whole store at once** | a bridge between two kinds of transaction would be written only to be thrown away | **The draft's commits could not each compile**: the conversion stood in one commit, and the tests in a later one. Now the *name* changes first, in all 139 files. Tried: the whole workspace then compiles without one error. The change of *types* follows, and is small |
| **3. The tenant in `0.107.0`** | a parameter that nothing reads would claim a separation that does not exist | **The handle with a tenant is its own type.** Without that, a forgotten tenant would have meant the default tenant, silently |
| **4. Opening takes the guard** | every opener is protected without knowing it, a host program too | **A rotation would have refused itself; `restore` was forgotten; a lock file made by `root` would have shut the server's account out of the protection** (§3) |

**Left for later designs, by name:** sign-ins per second with one writer, and `unixepoch` in the dashboard's count (D-P); MariaDB's results (D-M); one lock for each tenant (D-T1).
