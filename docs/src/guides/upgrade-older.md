# Upgrade notes for older versions

For a database last used by `0.89` or earlier. Read the notes of every version after
yours, then go on with the [upgrade guide](upgrade.md), which has the procedure and
the notes from `0.90.0` on.

**Check first if your version is one of these**, because the upgrade can stop:

| Your version | Run this check before you upgrade |
|---|---|
| Before `0.29.10` | [Yes-or-no columns that hold something else](#v02910-pre-flight-required-for-boolean-check-constraints) |
| Before `0.29.6` | [Two accounts with one email address](#v0296-pre-flight-check-required-if-duplicate-emails-exist) |
| `0.29.7` | [Do not use its migration](#v0298-bugfix-for-v0297-data-loss-on-upgrade) |

If you miss a check, that migration stops without changing anything, and sui-id does not start.
Correct the rows, or go back with the
[snapshot](upgrade.md#the-pre-migration-snapshot) it made at the start.

Command names are those of the time. Every old form still works, and prints its new name.

### v0.89.x

**Upgrading from `0.88.x` runs no migration, so no pre-migration snapshot
is taken.** Don't look for one.

**A new way to install: the static binary.** Verify it **before** running
it — the checksum and the build-provenance attestation — exactly as the
[Quick Start's own download
section](../getting-started/quick-start.md#download-the-binary-no-toolchain-needed)
does; that is not repeated here.

**A host with no CA bundle (e.g. `ca-certificates`) now starts, with one
warning, instead of crashing.** The warning means HIBP breach-checks, SMTP,
LDAPS and federation sign-in cannot verify TLS until that bundle is
installed — see the [Quick Start's runtime
requirement](../getting-started/quick-start.md#download-the-binary-no-toolchain-needed)
for what to install.

### v0.88.x

**Upgrading to `0.88.0` from a release with pending migrations takes the
automatic pre-migration snapshot first** (see [The pre-migration
snapshot](upgrade.md#the-pre-migration-snapshot)). If there is not enough free space beside
the database, the start now **refuses with exit code `1`, with nothing
changed**. Free some space and start again; start with `--no-backup` only
if you have taken a backup yourself.

**Run `sui-id upgrade preview` first** — it
now also predicts whether this snapshot will be taken and whether there
is room for it, before you start the new binary.

**Upgrading from `0.87.2` itself runs no migration, so no snapshot is
taken.** If you are upgrading from an older release, see below for
whether a migration (and therefore a snapshot) applies to your
starting version.

### v0.83.x

**New admin subaction** (now `sui-id admin registration-token
legacy-candidates [--config PATH]`; RFC 095). Read-only — it writes nothing. If any client ever self-registered
through RFC 7591 dynamic registration while your instance was running a
build between commits `48946f6` (2026-07-02) and `930513b` (2026-10-02),
run this command once after upgrading. A bug in that window discarded the
`registered_via` column on write, so such a client's row may still read
`admin` today even though it was never created by an operator.

**An empty result is not an all-clear.** The only admissible evidence is an
audit-log row recorded at registration time, and that row's write was
best-effort in the affected window — if it failed, the registration
succeeded anyway and left nothing to find. The command says this
explicitly every time it runs; it does not print a bare "0 candidates" the
way a clean report normally would. Before RFC 095 M3 is considered closed,
every candidate the command does find must be disabled, explicitly
accepted as legacy, or have its metadata corrected under a separate audit —
this command only lists; it decides nothing.

**New migration (`0049`): `token_endpoint_auth_method`, `grant_types`,
`response_types` on `clients` (RFC 095 M3 stage 4a).** Nullable, no
default — **no authentication behaviour changes in this release.**
Dynamic registration now stores what it already validated; an
administrator-created client, and every client row that predates this
migration, is left with all three unrecorded (not a guessed default) and
is marked "Auth method unrecorded" wherever the admin console already shows a
client's provenance. The migration logs how many existing rows it left
that way — check your startup log once after upgrading.

### v0.76.x

**New migrations (0033–0038).** All run automatically and are backwards-compatible
(`ADD COLUMN` with defaults, new tables):

| Migration | Table | What changed |
|---|---|---|
| 0033 | `server_settings` | `metrics_token_hash` column for Prometheus auth |
| 0034 | `users` | `source`, `external_stable_id` columns for LDAP shadow rows |
| 0035 | `clients` | `registered_via`, `logo_uri`, `homepage_uri`, `privacy_policy_uri`, `tos_uri` |
| 0036 | new: `scope_definition`, `client_registration_token` | Scope catalog (seeded) and RFC 7591 registration tokens |
| 0037 | new: `federation_provider` | Upstream OIDC IdP configurations (encrypted secrets) |
| 0038 | new: `federation_link` | Per-user upstream identity links |

**New routes.** If you run sui-id behind a strict allowlist firewall or WAF,
add these paths:

- `GET /metrics` — Prometheus metrics (only if `metrics_enabled = true`)
- `POST /oauth2/register` — RFC 7591 dynamic client registration
- `GET /auth/federated/{slug}/start` — Federation sign-in initiation
- `GET /auth/federated/callback` — Federation sign-in callback
- `GET /auth/federated/link` — Federation link-only flow

**New configuration sections.** Optional; existing deployments that do not
add them continue to work without change:

- `metrics_enabled` / `metrics_listen_addr` under `[server]` — enable Prometheus metrics endpoint
- `[[user_sources]]` — LDAP external user source
- `[[federation_providers]]` — upstream OIDC provider

**New CLI subcommands:**

- `sui-id admin rotate-metrics-token` — generate/rotate a Prometheus bearer token
- `sui-id admin issue-registration-token` — issue an RFC 7591 initial-access token

### v0.36.x

- Dangerous operations (user disable/delete, MFA reset, client delete,
  signing key delete) now require navigating to a confirmation screen
  rather than accepting a browser `confirm()` dialog.
- The admin console now shows operator action prompts when SMTP is
  unconfigured, HIBP is off, or `cookie_secure` is false.
- A `--dev` banner is displayed on every page when running in dev mode.

### v0.34.x

- Migration 0024 adds a `locale` column to `email_outbox`. This is a
  backwards-compatible schema change.
- Chinese Simplified (`zh`) locale is now supported.

### v0.33.x

- Migration 0023 adds the `email_outbox` table for async mail delivery.
  The outbox worker starts automatically; no configuration change is needed.

### v0.29.10: pre-flight required for boolean CHECK constraints

Migration 0022 adds `CHECK (col IN (0, 1))` constraints to five tables
(`users`, `credentials`, `clients`, `signing_keys`, `user_totp`) and the
`clients.confidential ↔ secret_hash` consistency CHECK.

Unlike migration 0021 (which was safe with no pre-flight requirement),
**migration 0022 will abort if any existing row has a boolean value outside
{0, 1}**. This is deliberate: rather than silently converting a bad value
(which could re-enable a disabled user), the migration fails so the operator
can review and correct the data manually.

Before you upgrade, get
[`preflight-0022.sql`](https://github.com/nabbisen/sui-id/blob/main/docs/operators/preflight-0022.sql) and run it
against the database:

```bash
sqlite3 /path/to/sui-id.db < preflight-0022.sql
```

All queries must return zero or empty results before upgrading.

**Safe evacuation approach.** Migration 0022 uses a new `FK_DISABLE_REQUIRED`
marker recognised by the migration runner. The runner sets
`PRAGMA foreign_keys = OFF` *before* starting the transaction, so the
`DROP TABLE` steps do not trigger `ON DELETE CASCADE` on child tables. After
`COMMIT`, the runner re-enables FK enforcement and runs
`PRAGMA foreign_key_check` to confirm integrity. This is the fix for the
v0.29.7 data-loss scenario.

**Additional improvements in migration 0022:**

- `users.user_uuid CHECK (length(user_uuid) = 36)` — prevents empty-string
  `user_uuid` at the DB layer. Migration 0022 backfills any remaining empty
  values automatically before the table rebuild.
- Non-partial `UNIQUE INDEX idx_users_user_uuid` — since all values are now
  guaranteed to be 36 chars, the `WHERE user_uuid <> ''` partial condition
  is no longer needed.
- `signing_keys.is_active CHECK (is_active IN (0, 1))` — completes the
  enforcement that the partial-unique index from migration 0021 began.
- `user_totp` rebuilt with STRICT mode preserved from migration 0003.

---

### v0.29.8: bugfix for v0.29.7 data-loss on upgrade

**If you deployed v0.29.7, do not run its migration 0021 against a production
database.** Migration 0021 in that release deletes all credentials, sessions,
refresh tokens, and MFA registrations for existing users (see root-cause analysis
in CHANGELOG). Instead:

1. Roll back to v0.29.6 (restore from backup if you already applied 0021)
2. Upgrade to v0.29.8 or any later version

v0.29.8 ships a corrected migration 0021. It is safe to apply to any database
at schema version 0020 (v0.29.6). No pre-flight checks are required beyond the
standard backup recommendation.

The migration adds:
- `idx_signing_keys_single_active` partial unique index (at most one active signing key)
- `consents` table redesign with proper FK constraints
- `idx_sessions_user_active_alive` index on sessions

Boolean CHECK constraints (`is_admin IN (0,1)`, etc.) and the `clients` confidential/
secret_hash consistency CHECK are **deferred** to a future release. They were removed
from this migration to fix the data-loss bug.

---

### v0.29.7: RETRACTED (data-loss bug)

Migration 0021 in v0.29.7 turned foreign keys off inside a transaction, where SQLite ignores
it. Rebuilding `users` then deleted every row that referred to it: `credentials`, `sessions`,
`refresh_tokens`, `user_totp`, and possibly passkeys and password-reset tokens.

---

### v0.29.6: pre-flight check required if duplicate emails exist

Migration `0020` adds a `UNIQUE INDEX` on `email_normalized`
(the lower-cased, trimmed form of each user's email). If any two
users share the same normalised email address (e.g. one registered as
`alice@example.com` and another as `Alice@EXAMPLE.COM`), the migration
will **fail with a `UNIQUE constraint failed` error** and sui-id will
refuse to start.

Run the following SQL against your database **before** upgrading to
check for duplicates:

```sql
-- Returns one row per normalised-email collision.
-- An empty result means you are safe to upgrade.
SELECT lower(trim(email)) AS email_normalized,
       count(*)            AS n,
       group_concat(id)    AS user_ids
FROM   users
WHERE  email IS NOT NULL
  AND  email <> ''
GROUP  BY lower(trim(email))
HAVING count(*) > 1;
```

If the query returns rows, resolve the conflicts before upgrading. The
typical resolution is to delete or merge the duplicate accounts through
the admin console while on the current version.

All other changes in 0.29.6 (migration `0019`: `auth_codes` FK
constraints and `refresh_tokens.token_hash`) are safe to apply without
any pre-flight check. The `auth_codes` table is rebuilt by the
migration; any rows outstanding at upgrade time are at most 60 seconds
old and can safely be discarded (users will be asked to log in again
for in-flight OIDC flows).
