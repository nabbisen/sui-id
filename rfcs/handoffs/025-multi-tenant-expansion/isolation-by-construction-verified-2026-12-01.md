# Isolation by construction: the design, verified by prototype

**Written.** 2026-12-01, by the architect, at `@nabbisen`'s request on RFC 025's refresh, question 4: *"Accepted. However,
verify the design carefully."*
**How.** A prototype schema, in the shapes the refresh proposes (§R6), run on SQLite 3.54.1, the version sui-id bundles.
Each case was run, and its actual result is recorded. Two cases first read wrongly, and were isolated and rerun.
**Measured at** `4297435`.

## §1: what was verified

**The design.**
- Every table holding a tenant's data carries `tenant_id NOT NULL`.
- Each parent has `UNIQUE (tenant_id, id)`.
- Every reference names the tenant: `FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id)`.
- Per-tenant uniqueness is `UNIQUE (tenant_id, username)`.

**The prototype's tables.** Each stands for a shape measured in today's schema:

| Prototype | Stands for |
|---|---|
| `users`, `clients` | the two root tables (soft-deleted today: `crates/sui-id-store/src/repos/clients.rs:388`, and users likewise) |
| `user_consent` | a child of **two** parents (`0025`: `users` and `clients`) |
| `federation_provider` → `federation_link` | a **hard-deleted** parent with `ON DELETE CASCADE` (`crates/sui-id-store/src/repos/federation_provider.rs:429`) |
| `revoked_access_tokens` | an **optional** reference with `ON DELETE SET NULL` (`0005_revoked_access_tokens.sql:21-22`) |

## §2: results

| # | Case | Expected | Result |
|---|---|---|---|
| 1 | `alice` in tenant A and `alice` in tenant B | accepted | **accepted** |
| 2 | a second `alice` in tenant A | refused | **refused**: `UNIQUE … users.tenant_id, users.username` |
| 3 | a consent between A's user and A's app | accepted | **accepted** |
| 4 | a consent between A's user and B's app, the row saying A | refused | **refused**: foreign key |
| 5 | the same, the row saying B | refused | **refused**: foreign key |
| 6 | a federation link from A's user to B's provider | refused | **refused**: foreign key |
| 7 | a federation link from A's user to A's provider | accepted | **accepted** |
| 8b | move a user to tenant B while a row in A refers to them | refused | **refused**: foreign key |
| 9 | delete a provider with a link | the link deleted | **accepted**; links before 1, after 0 |
| 14 | **an optional reference sharing the row's `tenant_id`**: delete the referenced app | the reference cleared | **refused**: `NOT NULL constraint failed: revoked_naive.tenant_id` |
| 15 | **an optional reference with its own tenant column**: delete the referenced app | the reference cleared | **accepted**; the row keeps tenant A, and both reference columns become `NULL` |
| 12, 16 | that reference pointed at another tenant's app | refused | **refused**: `CHECK … = tenant_id` |
| 13 | that reference with a client but no tenant | refused | **refused**: `CHECK … IS NULL) = (… IS NULL)` |
| **8c** | **move a user to tenant B when nothing refers to them** | refused | **accepted**: the design as first written does not prevent it |
| 17 | the same, with a guard on `tenant_id` | refused | **refused**: `tenant_id never changes` |
| 18 | with the guard, change another column | accepted | **accepted** |
| 19 | with the guard, set `tenant_id` to its own value | accepted | **accepted** |
| 20 | delete a tenant that still has users | refused | **refused**: foreign key |

Two cases first read wrongly, and were isolated:
- **Case 8 first failed on the username's uniqueness**, before the foreign key was reached. 8b isolates the foreign key.
- **Case 9's success was first read as a refusal**, because it printed a count.

## §3: what the verification changed in the design

**Two gaps, each found by a case, each closed and re-run.**

1. **An optional reference must not share the row's `tenant_id`** (case 14).
   - With `ON DELETE SET NULL`, SQLite nulls **every** column of the foreign key, `tenant_id` included, and the row's
     `NOT NULL` refuses it. The parent then cannot be deleted at all.
   - **The rule:** an optional reference carries its own tenant column, with two checks:
     - both are null, or neither is;
     - when set, it equals the row's `tenant_id`.
   - Cases 12, 13, 15 and 16 hold it.
   - PostgreSQL 15 can null only named columns (`ON DELETE SET NULL (column)`), but SQLite cannot. **So the split form is
     the one used on every engine**: one form, one test.
   - **Measured today:** the only `SET NULL` references are `revoked_access_tokens`' two (`0005:21-22`), and both point at
     tables that are only soft-deleted. So the rule costs two columns, and guards a deletion that does not happen yet.
2. **A foreign key cannot stop a row that nothing refers to from changing tenant** (case 8c).
   - **The rule:** `tenant_id` never changes. It is enforced in the database, by a guard on each tenant table, which
     refuses an update that changes it (case 17), and nothing else (cases 18, 19).
   - A guard of this kind already exists (`0053`'s `RAISE(ABORT, …)`). PostgreSQL has the same construct.
   - **The guards are generated from the list of tenant tables**, not written one by one. A test then fails if any tenant
     table lacks its guard, and the mutation that removes one guard must make it fail.

**One consequence, made explicit:**
- **A tenant cannot be deleted while it has data** (case 20).
- **This is wanted.** Removing a tenant is an explicit, ordered command: suspend, then remove its rows in dependency order,
  each step audited in the deployment's chain. It is never one cascading delete from `tenants`, which a single mistaken
  statement could trigger.
- **The reference from `tenants` is therefore `NO ACTION`, never `CASCADE`.**

## §4: what remains to verify, and where

| What | Where it is verified |
|---|---|
| **Every one of the 15 child tables**, including `federation_mfa_pending`'s six-column composite key (`0047:155`) and `federation_webauthn_ceremony`'s (`0047:256-264`) | T's migration. The constraint set before and after is generated from the schema and compared (the plan's C1). Each difference must be named as intended |
| **The 14 tables with no foreign key today** (§R2): each is classified as tenant data or deployment data, and the tenant ones get `tenant_id` and the guard | T's dispatch, table by table |
| **Each per-tenant uniqueness** (username, email, external ID, scope names, provider slug) | T, with a two-tenant test for each |
| **Isolation per store operation** | T, with two tenants, over a list generated from the operations (C2) |
| **The same on PostgreSQL** | cycle U, under RFC 009's conformance suite |

## §5: the prototype, for repetition

Kept with this record: the schema and the cases, so that the review can rerun them.

```sql
PRAGMA foreign_keys = ON;
CREATE TABLE tenants (id TEXT PRIMARY KEY, host TEXT NOT NULL UNIQUE);
CREATE TABLE users (
  tenant_id TEXT NOT NULL REFERENCES tenants(id), id TEXT PRIMARY KEY, username TEXT NOT NULL,
  is_deleted INTEGER NOT NULL DEFAULT 0, UNIQUE (tenant_id, id), UNIQUE (tenant_id, username));
CREATE TABLE clients (tenant_id TEXT NOT NULL REFERENCES tenants(id), id TEXT PRIMARY KEY, UNIQUE (tenant_id, id));
CREATE TABLE user_consent (
  tenant_id TEXT NOT NULL, user_id TEXT NOT NULL, client_id TEXT NOT NULL, PRIMARY KEY (user_id, client_id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, client_id) REFERENCES clients(tenant_id, id) ON DELETE CASCADE);
CREATE TABLE federation_provider (
  tenant_id TEXT NOT NULL REFERENCES tenants(id), id TEXT PRIMARY KEY, slug TEXT NOT NULL,
  UNIQUE (tenant_id, id), UNIQUE (tenant_id, slug));
CREATE TABLE federation_link (
  tenant_id TEXT NOT NULL, user_id TEXT NOT NULL, provider_id TEXT NOT NULL, upstream_sub TEXT NOT NULL,
  PRIMARY KEY (user_id, provider_id), UNIQUE (provider_id, upstream_sub),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, provider_id) REFERENCES federation_provider(tenant_id, id) ON DELETE CASCADE);
-- the naive optional reference (case 14 shows it fails)
CREATE TABLE revoked_naive (
  tenant_id TEXT NOT NULL, jti TEXT PRIMARY KEY, revoked_by_client TEXT,
  FOREIGN KEY (tenant_id, revoked_by_client) REFERENCES clients(tenant_id, id) ON DELETE SET NULL);
-- the split optional reference (cases 12, 13, 15, 16)
CREATE TABLE revoked_split (
  tenant_id TEXT NOT NULL REFERENCES tenants(id), jti TEXT PRIMARY KEY,
  revoked_by_client_tenant TEXT, revoked_by_client TEXT,
  CHECK ((revoked_by_client IS NULL) = (revoked_by_client_tenant IS NULL)),
  CHECK (revoked_by_client_tenant IS NULL OR revoked_by_client_tenant = tenant_id),
  FOREIGN KEY (revoked_by_client_tenant, revoked_by_client) REFERENCES clients(tenant_id, id) ON DELETE SET NULL);
-- the guard (cases 17-19)
CREATE TRIGGER users_tenant_id_immutable BEFORE UPDATE OF tenant_id ON users
  WHEN NEW.tenant_id IS NOT OLD.tenant_id BEGIN SELECT RAISE(ABORT, 'tenant_id never changes'); END;
```

Seed: tenants `A` and `B`; users `ua` and `ub`, both named `alice`; apps `ca` and `cb`; providers `pa` and `pb`, both slugged
`google`. Every case ran with `PRAGMA foreign_keys = ON`. The first batch (cases 1-14) judged each result by its output, which
is how case 9 was misread. Every case from 8a on ran with `sqlite3 -bail`, and was judged by its exit status.
