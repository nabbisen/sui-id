# Operator's guide

> **Scope.** sui-id is a single-realm, first-party IdP. One flat
> namespace of users, one of clients, three human roles. For
> multi-tenant requirements see RFC 025. For the project's design
> philosophy see the Scope section in [README.md](https://github.com/nabbisen/sui-id/blob/main/README.md).

## Roles

sui-id has three human roles:

| Role | Admin UI | Mutations | Self-service (`/me/*`) |
|---|---|---|---|
| **admin** | Full read + write | Yes | Yes |
| **auditor** | Full read | No — every POST/DELETE returns 403 | Yes |
| **user** | None | — | Yes |

Admins change a user's role from the user-detail page ("Access role"
section). The last admin account cannot be demoted — the role-change
form refuses and shows an error.

An **auditor** sees users, clients, audit log, signing keys, and
settings in read-only form. All mutation controls (Add User, Edit,
Delete, Disable, Rotate, Save) are hidden. Auditors authenticate via
the same login flow as admins; they have their own `/me/*` self-service
pages.




This is a *reference* for the operational surface of sui-id —
configuration fields, the master key, the audit log, GC, and routine
tasks.

If you are setting sui-id up for the first time, read
[deployment.md](deployment.md) first; that guide walks the
chronological "what do I run, in what order" path from a fresh
server to a working production install.

If you are looking for how to point an application at sui-id, see
[the OIDC API reference](../reference/oidc-api.md).

## User–client relationship and the single-realm model

sui-id is a **single-realm IdP**: all users live in one namespace and all
clients share that namespace. There is no per-client user allowlist. When a
user authenticates with any client, they authenticate as themselves in the
one shared realm.

### What `allowed_scopes` controls

`allowed_scopes` is a space-separated list of OAuth scopes a client is
permitted to *request*. It does **not** restrict which users can authenticate
with a given client (all users can authenticate with any client by design).

| Scope | Claims returned | Typical use |
|---|---|---|
| `openid` | `sub`, `iss`, `aud`, `exp`, `iat` | Required for OIDC |
| `profile` | `name`, `preferred_username`, `locale` | User display name |
| `email` | `email`, `email_verified` | Email address |
| `offline_access` | (enables refresh tokens) | Long-lived access |

**New clients** default to `openid profile email`. Clients upgraded from
before v0.29.12 with an empty `allowed_scopes` retain "permit any" legacy
behaviour — review and restrict those clients. Such an app's edit page
says so above its scopes, and starts its boxes from the new-app default:
saving it sets exactly what is ticked.

### Common error: "scope X is not permitted for this client"

In the console, open **Applications → Apps**, select the app, and tick the
scope, or add it under *Additional scopes* if it is your own API's. The
error description includes the app's name and its current allowed list to
make this easy to find.

### How a redirect URI is matched

A sign-in request's `redirect_uri` must match one you registered for that
client, **exactly** — scheme, host, path, query string and the absence of a
fragment all compared as written. The one exception: a **public** client's
own loopback redirect (`http://localhost`, `127.0.0.1` or `::1`) may use a
different **port** each time, since native apps often pick an ephemeral one
(RFC 8252). A **confidential** client gets no such exception, even on
loopback.

For multi-tenant isolation (separate user namespaces per customer) see
RFC 025, which is the planned expansion path.

---

## Installing

sui-id is one binary. Build it from source:

```bash
git clone <repo-url> sui-id && cd sui-id
cargo build --release
install -m 0755 target/release/sui-id /usr/local/bin/sui-id
```

Or copy the binary from a release archive when one is published.

## Configuring

sui-id reads a single TOML file. Generate a starter:

```bash
sui-id init --production --output /etc/sui-id/sui-id.toml
```

Every field, with its type and default, is in
[the configuration reference](../reference/configuration.md).

## The master key

The master key is a 32-byte secret used to encrypt sensitive columns. sui-id
resolves it in this order:

1. `SUI_ID_MASTER_KEY` environment variable, base64-encoded.
2. The `key_file` path from config.
3. If neither is present **and the database has never been sealed**,
   sui-id generates a fresh key, writes it to the `key_file` path with
   permissions `0600`, and logs a warning.

**The key is not stored in the SQLite file.** This is the whole point of the
arrangement: an attacker who gets only the database file cannot decrypt
refresh tokens or signing-key material.

**Back the key up.** Without it, the encrypted columns are unrecoverable.
Keep at least one offline copy in your normal secrets store. Treat it the
same way you would treat a TLS private key.

**The key is checked at every start**, before the database is ready: a
small sealed value (the "sentinel") is checked against whatever key was
resolved above. Two refusals follow from this, both before anything is
migrated or written, and both naming the fingerprints involved — a short,
non-secret identifier, never the key itself:
- **A key that does not open the database refuses.** This is what a
  typo'd `SUI_ID_MASTER_KEY`, or a `key_file` restored from the wrong
  backup, looks like. Restore the correct key, or correct the
  environment variable.
- **A missing key over a database that holds sealed data refuses,
  instead of generating a new key over it.** A generated key would make
  every encrypted column permanently unreadable. Restore the `key_file`
  from your backup.

### Backing up and restoring when the key lives in `SUI_ID_MASTER_KEY`

`sui-id backup create` and `sui-id backup restore` (RFC 150 R0) treat a
key from `SUI_ID_MASTER_KEY` differently from one in the `key_file`. A
key file already exists on disk, in the clear, on every host that uses
one — a plain backup copying it changes nothing about where it lives.
An environment-origin key exists nowhere on disk; a plain backup would
be the first copy of it on disk, in the clear.

- **`backup create` with the key in the environment requires
  `--encrypt`.** With it, the backup's own passphrase-derived encryption
  protects the key the same way it protects everything else inside the
  tarball, and the manifest records that the key came from the
  environment. Without `--encrypt`, the command refuses outright,
  writing nothing, rather than put that key on disk in the clear.
  Backups made from a `key_file` are unchanged, and record that origin
  instead; `backup verify` shows which one a given backup is.
- **`backup restore` checks the key before writing anything.** It finds
  the key that will be in effect once the restore is done —
  `SUI_ID_MASTER_KEY`, if it is set, otherwise the key the backup itself
  carries — and, if the database being restored already has the
  sentinel (every database that has ever been started by `0.93.0` or
  later does, since that is the release migration `0052` added it in),
  checks that this key opens it. A mismatch refuses the whole restore,
  before the database or any key file is written, and names both
  fingerprints — never the key bytes — the same form the start-up
  refusal above uses. A backup from before the sentinel existed cannot
  be checked this way; restore says so, and the usual start-up check
  still catches a wrong key the first time sui-id runs against it.
- **Restore writes a key file only when one would actually be read.** A
  backup whose key came from the environment leaves no key file behind
  unless you pass `--key-to-file PATH` — for example, recovering onto a
  host where `SUI_ID_MASTER_KEY` has been lost. `--key-to-file` refuses
  to overwrite an existing file at `PATH`, the same as the database and
  the key file, unless `--force` is also given. Without the flag, and
  without the variable set on the restore target either, restore writes
  only the database, and tells you sui-id will not start there until
  `SUI_ID_MASTER_KEY` holds the key, naming its fingerprint. A backup
  whose key came from a `key_file`, restored while `SUI_ID_MASTER_KEY`
  is set on the target, also leaves no key file — one would sit there
  unread — and restore says so. Passing `--key-to-file` against that
  kind of backup is refused as meaningless: it already restores its key
  to a file by default.

### Rotating the master key

`sui-id admin master-key rotate` re-seals every encrypted column under a new
32-byte XChaCha20-Poly1305 master key. Since `0.94.0`, the whole protocol
— staging the new key, re-sealing, activating it, and custody of the old
one — is crash-safe end to end. A failure or power loss at any point
either changes nothing, or is finished or undone at the next start. If
what it left does not check out, sui-id refuses to start and changes
nothing, rather than guess (see "Recovering an interrupted rotation"
below). It also refuses outright, before touching anything, while
sui-id is already running against the same database — the server, or
any other sui-id command — not only while another rotation is: stop
the server first. Use it when:

- the existing key may have been exposed (laptop stolen, file leaked,
  contractor offboarded, etc);
- a periodic rotation policy says it's time;
- you've successfully restored from a backup whose key file you no
  longer trust.

**The CLI runs offline.** Stop the server before invoking it. Hot
rotation isn't supported — see the v0.26.0 CHANGELOG entry for the
rationale. Since `0.94.0`, forgetting is caught: sui-id refuses to
rotate while anything else has the database open, before it prints
anything else, and names the lock file (`<key_file>.rotation-lock`) in
the refusal. That file is permanent and empty, and exists beside every
key file from the first time anything touches it. Never remove it, even
while nothing is running: doing so while sui-id *is* running would
silently drop this guard for whatever is holding it. **The same lock
guards a restore** (below) — `backup restore` refuses for the same
reason, with the same file named in its own refusal.

**The one thing this guard cannot see is a sui-id older than `0.94.0`.**
Older versions take no lock. So upgrade every sui-id process that uses
this database (the server, and any scripts or timers that run `sui-id`
commands) before you rotate with `0.94.0` or later.

**Rotation refuses if the current key came from `SUI_ID_MASTER_KEY`**
(`0.91.0`). Rotation always writes the new key to the key *file* — if the
variable is still set when the server next starts, it takes priority
over the file (see resolution order above) and the server runs with the
*old* key, which no longer opens a database this command has already
re-sealed. Unset the variable and point `key_file` at a file holding the
current key before rotating here, or rotate the key wherever the
deployment system that sets the variable manages it.

**Every rotation requires an old-key custody choice.** Once the new key
is active, the old one is kept as a backup at a fixed path beside the
key file (`<key_file>.pre-rotation`) until you settle it — see "Custody
of the kept backup" below. Choose exactly one:

- `--retain-backup-until <RFC3339_INSTANT> --custody-reference <TEXT>`
  — keep the backup, under your own tracking reference, until that
  date (which must be in the future). Use this when something still
  needs it, e.g. a backup of the database taken before this rotation.
- `--discard-backup-once-verified --verification-reference <TEXT>`
  — state, right there, how you'll verify (or already verified) that
  the backup is safe to discard. The backup itself is left in place
  for you to remove afterwards with `backup remove`, once you've
  actually checked.

Neither flag is needed with `--check`, which only reports.

**A kept backup blocks the next rotation.** Rotation always writes the
backup to that one fixed path, so if the last rotation's backup (or a
stray staged key from an interrupted one) is still there, a new
rotation refuses outright, before touching anything:

```text
refusing to rotate: the last rotation's old key is still kept at
<key_file>.pre-rotation. It may be the only key that opens a copy of the
database taken before that rotation, so a new rotation never replaces
it. Settle it first: move it to its own custody location, remove it
with `sui-id admin master-key backup remove` once you have verified
nothing needs it, or, if it is kept until a date, renew that date with
`sui-id admin master-key backup renew`. Then rotate again.
```

**`sui-id admin master-key rotate --check`** reports whether a rotation
could start, without changing anything: it checks that the current key
comes from the key file (not `SUI_ID_MASTER_KEY`), that it opens the
sentinel, that no staged key, workspace, or kept backup is left over
from a previous attempt or a previous rotation, and that the key file
is a regular file, not a symlink — then exits 0 if all of those pass
and 1 if any fail. Alongside those lines it also reports the kept-backup
finding (see below) if one applies, whether or not that's also why the
check failed. It does not probe whether the filesystem itself supports
what rotation needs (that would mean writing a file, so it says so
instead); a real rotation checks that first, before anything else.

A typical run looks like:

```sh
# 1. Stop the running server.
systemctl stop sui-id

# 2. Take a fresh backup. Rotation is atomic, but having a backup
#    that pairs the OLD DB with the OLD key is the simplest fallback
#    if anything in the workflow goes wrong.
sui-id backup create --to backup-pre-rotation.tar --encrypt

# 3. Run the rotation. By default the CLI mints a fresh key. Here the
#    old key is verified against that backup and then discarded.
sui-id admin master-key rotate --discard-backup-once-verified \
    --verification-reference "checked against backup-pre-rotation.tar, 2026-11-25"

# 4. Confirm at the prompt: type `yes`. Skip the prompt with --yes
#    in scripts. The CLI prints a per-table count of re-sealed rows
#    on success.

# 5. Restart the server. It picks up the new key from the configured
#    key_file path automatically.
systemctl start sui-id
```

Or, to keep the old key around longer instead of verifying it up front:

```sh
sui-id admin master-key rotate --yes \
    --retain-backup-until 2027-06-01T00:00:00Z \
    --custody-reference "ops-team ticket 1234"
```

If you'd rather provide the new key yourself (e.g. derived from an
HSM, a key-management server, or a reproducible derivation):

```sh
# Prepare a base64-encoded 32-byte key in a file:
sui-id admin master-key rotate --new-key /secure/new-master.key \
    --discard-backup-once-verified --verification-reference "..."
```

After rotation:

- The old key is kept at `<key_file>.pre-rotation`, per the custody
  choice you made. It is **not** auto-deleted, and the command's own
  closing line says so and names the next step — see "Custody of the
  kept backup" below. Until you take it, the next rotation refuses.
- Three audit rows are appended, for three different facts:
  `admin.master_key.resealed`, inside the transaction that re-sealed
  the six tables, carrying a per-table row count; `admin.master_key.
  rotated`, once the whole protocol — re-seal, activation, and backup
  placement — has actually completed; and, later, whichever custody
  record follows from how you settle the backup (`admin.master_key.
  backup_removed` or `admin.master_key.backup_renewed`).
- The new key file is written with `0600` permissions on Unix.

**Sealed columns covered:** signing keys, refresh tokens, TOTP
secrets, TOTP recovery codes, WebAuthn passkeys, the SMTP
configuration password, the email outbox's recipient address and
payload, a pending settings change's payload, a federation provider's
client secret, a federation login attempt's PKCE verifier, a
federation MFA challenge's continuation state, and a federation
WebAuthn ceremony's state. The `password_reset_tokens` table holds
SHA-256 hashes (not encrypted) and is unaffected. Encrypted backup
tarballs are not re-keyed by this command — they have their own
passphrase and are the operator's to refresh as needed.

Rotation re-seals every row above, in one transaction, with one
exception: a federation provider's client secret is never touched by
rotation at all — it is re-sealed from its configured environment
variable the next time the server starts, under whichever key is then
current. A row that cannot be opened under the key rotation is
replacing behaves differently depending on which column it is in.
Signing keys, refresh tokens, TOTP secrets and recovery codes, WebAuthn
passkeys, the SMTP password, and the email outbox's two columns have
always been re-sealed by every rotation; a row there that does not
open is damage, and rotation refuses and changes nothing, the same as
a key file that does not match. A pending settings change and the
three federation sign-in tables are different: short-lived by design,
and (before `0.97.0`) never re-sealed by any earlier rotation at all —
a row there that does not open under the key being replaced was
already unreadable before this rotation ran, so rotation deletes it
instead of refusing, and reports how many it deleted.

Beyond that one-time cleanup, the server process that ran (or was
running during) the rotation keeps using the key it already has in
memory until it is restarted; only the next start reads the new key
file. A row that process writes after rotation but before its own
restart is still sealed under the old key: a pending SMTP password
change sealed that way stays under the old key until it is confirmed
or expires, and a federation provider's client secret until the next
start. A federated sign-in already in flight when a rotation lands
will fail outright instead — the row it is using was just re-sealed
under the new key by the rotation itself, which the still-running
process's old in-memory key can no longer open — and needs to be
retried from the start.

If the re-seal step fails for any reason (disk full, schema drift,
etc), the SQLite transaction rolls back and you can retry with the
same arguments — see "Recovering an interrupted rotation" below for
what a failure at any *later* point leaves, and what happens about it
automatically.

### Custody of the kept backup

Once a rotation completes, the old key stays at `<key_file>.pre-rotation`
until you settle it, one of two ways:

1. **`sui-id admin master-key backup remove --confirm-retired-or-reencrypted
   [--verification-reference TEXT]`.** Verifies that the file really is
   this backup (its name, its fingerprint against the rotation that
   created it, that it's a regular file with the expected owner and
   mode), unlinks it, and records when, and the OS account that ran the
   command. sui-id does not authenticate that account: it is whatever user
   the process ran as, recorded as `os_user`, not a verified identity.

   **`--confirm-retired-or-reencrypted` is about copies of the
   *database*, not the key file you're removing.** It states,
   explicitly, that every copy of the database made *before* the
   rotation that produced this old key — a filesystem snapshot, a
   copied `.sqlite` file — has either been retired or re-encrypted
   under the current (new) key. A `sui-id backup create` tarball is
   not one of these: it carries its own copy of the master key inside
   it ("Encrypted backups for off-host transport" below), so it stays
   readable with its own passphrase regardless of this command, and
   needs no action here. The confirmation flag is required.
   `--verification-reference` is required only if the backup was kept
   under `--retain-backup-until` (a `--discard-backup-once-verified`
   backup already carries the reference you gave at rotation time).
   **No secure-erasure claim**: this is an ordinary file removal, not a
   wipe — if the key file itself needs secure erasure, do that yourself
   before or instead of running this. Run against a backup that's
   already gone, it reports that and changes nothing.
2. **Move the file to wherever you actually keep it in custody**,
   outside the key file's own directory. No command is needed for this
   — sui-id only cares that the fixed path is empty before the next
   rotation. A later `backup remove` against that now-absent file
   reports "nothing to remove" and records nothing.

**`sui-id admin master-key backup renew --until <RFC3339_INSTANT>
--custody-reference <TEXT>`** moves a `--retain-backup-until` backup's
review date forward (the new date must be later than the current one)
and records the new custody reference. It only applies to that
disposition — a `--discard-backup-once-verified` backup has no review
date to move; renew refuses it.

### The kept-backup finding

A backup kept under `--retain-backup-until`, once its review date has
passed, raises a finding — repeatedly, at every start, until you renew
or remove it. sui-id never removes it for you. You'll see it:

- once, as a `WARN` in the server's log, at every start, naming the
  file, the review date, the custody reference, and the two commands
  above;
- beside `sui-id admin master-key rotate --check`'s own precondition
  lines (and, separately, a kept backup of either disposition already
  makes `--check` and a real rotation refuse outright, overdue or not
  — see "A kept backup blocks the next rotation" above).

A kept backup, overdue or not, is never read as a candidate key at
startup — only the configured key file is.

### Recovering an interrupted rotation

**What recovery does on its own, with no operator action.** At every
start, before the database is opened for normal use, sui-id looks for
a rotation that didn't finish:

- If the interruption was *before* the database was re-sealed, it
  verifies and removes whatever that attempt had staged (a workspace,
  a staged new key, an unpublished backup) and the service starts
  normally on the still-active old key. Nothing was changed in the
  database, so there's nothing to redo but run `sui-id admin master-key
  rotate` again when you're ready.
- If the interruption was *after* the database was re-sealed but
  before the new key was fully in place, sui-id finishes that last
  step itself — there is no partially-rotated state to leave the
  service in. You don't need to do anything; the next start simply
  completes.

**What it refuses, and why.** If what's left behind doesn't check out
against the rotation's own record — a file that should be a regular
file is a symlink, a fingerprint doesn't match, something expected is
missing or something unexpected is present — sui-id refuses to start
at all, rather than guess. This is the same fail-closed stance as a
corrupted master key (above): a wrong guess here could make a sealed
column permanently unreadable, so an inconsistency it cannot verify is
treated as untrustworthy, not as something to clean up anyway.

**What to do when it refuses.** The refusal names exactly what it
found and which check failed. Nothing has been changed by the refusal
itself, so there is no urgency: the database is unaffected, and remains
only as it was before this rotation attempt. **Do not remove or edit
the named files by hand** — the key file, the pre-rotation backup, the
staged next key, or the rotation workspace, whichever the message
names — since one of them may be exactly what's needed to recover.
Then:

1. **Find what produced it.** The message names the file and the check:
   a disk error, something else touching these files, or a filesystem
   that lost writes. Fix that first.
2. **If you need the service back before that is understood**, restore
   the backup you took before rotating ("A typical run", step 2). It pairs
   the database with the key that opens it:
   1. move the named rotation files aside, out of the key file's
      directory, and keep them;
   2. restore that backup;
   3. start sui-id.

   The database then opens with the old key, as it did before the
   rotation.
3. **Keep the moved files until you know what happened.** One of them may
   be the only copy of a key.

## Dev mode for local testing

If you're building a relying party (RP) and just want a working
OIDC provider for local development, sui-id has a `dev` command
that skips the setup wizard entirely:

```sh
sui-id dev
```

This:

- opens an in-memory SQLite database under a freshly-generated
  master key (data evaporates on shutdown);
- seeds an admin user, two test users, and one OIDC test
  client;
- prints all credentials to stderr in plaintext;
- listens on `127.0.0.1:8801`.

Point your RP at
`http://127.0.0.1:8801/.well-known/openid-configuration`. The
seed summary tells you the `client_id` (UUID) and
`client_secret` to use.

**Dev mode is not a production starting point.** It relaxes
operational knobs — `cookie_secure` is off, HIBP is off, the
password minimum is 8 characters instead of 12, and the database
is ephemeral. Account lockout stays active. PKCE S256-only,
AAD-bound column encryption, Argon2id and `redirect_uri` exact
match hold the same as in production.

### Customising the seed

Three sources, in priority order (highest first):

1. **TOML file** via `--seed PATH`. Full schema in
   `samples/dev-seed.toml`. Sections that aren't in the file
   fall back to defaults.
2. **CLI flag overrides**: `--admin-password STR`,
   `--client-secret STR`.
3. **Hardcoded defaults**: `admin / admin-admin-admin`,
   `alice / alice-alice-alice`, `bob / bob-bob-bob-bob`, plus
   one confidential test client with redirect URIs at
   `:3000`, `:5173`, `:8000` on localhost.

Example: SPA developer who wants a public (PKCE-only) client
on port 5173:

```sh
cat > /tmp/spa-seed.toml <<'TOML'
[admin]
username = "admin"
password = "admin-admin-admin"

[[client]]
name = "My SPA"
redirect_uris = ["http://localhost:5173/callback"]
public = true
allowed_scopes = "openid profile email"
TOML

sui-id dev --seed /tmp/spa-seed.toml
```

### Persisting dev state

`--db PATH` pins the database to a file. The file is
truncated on each restart (a fresh master key is generated, so
re-using the old SQLite file would just produce ciphertext
nobody can decrypt). If you want persistence across restarts,
you want a regular sui-id installation, not dev mode.

### Binding outside loopback

The default bind is `127.0.0.1:8801`. You can change it with
`--bind`:

```sh
sui-id dev --bind 0.0.0.0:8801
```

Any non-loopback bind requires explicit `yes` typed at the
prompt before sui-id will listen. This is a deliberate
guardrail: dev mode prints plaintext credentials at startup,
and accidentally binding to `0.0.0.0` from a Docker container
or shell-history search could expose them to a LAN. The
prompt is the operator's chance to confirm that's what they
meant.

## First run

There are two ways to initialize sui-id.

### Option A — Headless CLI (recommended for automation)

No browser required. Run `sui-id setup` before starting the server:

```sh
sui-id setup --config /etc/sui-id/sui-id.toml \
             --admin-username admin \
             --admin-email admin@example.com
```

A random 24-character password is generated and printed **once** to
stdout. Record it — it won't appear again.

```
============ INITIAL ADMIN CREDENTIALS ============
  username: admin
  password: SPGWoK2zlmLaU5uYYSyPirVw
===================================================

This password is shown only once. Change it after first
login at /me/security/password.
```

For scripted provisioning (Ansible, cloud-init, Docker), supply the
password via the `SUI_ID_ADMIN_PASSWORD` environment variable instead
— it does not appear on stdout in this case:

```sh
SUI_ID_ADMIN_PASSWORD="$(vault kv get -field=password secret/sui-id)" \
  sui-id setup --config /etc/sui-id/sui-id.toml --admin-username admin
```

There is **no `--admin-password` flag** — command-line arguments leak
into shell history and `ps` output.

After `setup` exits with code 0, start the server normally with
`sui-id --config ...`. The `/setup` wizard will redirect to `/admin/login`.

### Option B — Browser wizard

1. Start sui-id. It will print a setup token to stderr that looks like:

   ```
   =====================================================
     sui-id has not been initialized yet.
     Open  https://idp.example.com/setup
     Setup token (one-time, stays only in this process):
       <random base64 string>
   =====================================================
   ```

2. Open the `/setup` URL in a browser. The setup wizard runs in
   three steps (RFC 155's option C, `0.100.0`, shortened this from
   RFC 012's original five):

   - **Step 1 — welcome**: a brief description and a "begin" button.
   - **Step 2 — admin form**: paste the setup token, choose a
     username, optionally an email and display name, and pick a
     password (12 characters or more) entered twice.
   - **Step 3 — done**: confirmation that the admin account exists
     and the first signing key has been generated. The wizard logs
     you in automatically, but the admin console stays closed until
     the account holds two-factor authentication (RFC 155 D2) — the
     "2 段階認証を設定する" button lands you on `/me/security/overview`,
     the same account page every factor-less console request is sent
     to, to set it up.

   The wizard no longer asks for the server's default language or
   the password-breach check — every console account must hold
   two-factor authentication to use the admin console, and the
   wizard's administrator never has it yet, so neither setting
   belongs in the wizard any more. The done page names both: *Server
   default language* is under **System → General**, and *Password
   breach check* is under **Sign-in → Sign-in settings**, once
   you've set up two-factor authentication. Raising the password-
   breach check's mode saves immediately; lowering it asks for a
   confirmation and a fresh step-up first.

   The setup token only exists for the lifetime of this process —
   if you restart before finishing setup, you'll see a fresh token.

### Why there is no "encryption" step in the wizard

You may have seen IdP wizards that ask you to "set the master key
on first run". sui-id does not, on purpose. The master key is
**resolved before the HTTP server starts**:

- If `SUI_ID_MASTER_KEY` is set in the environment, that value
  is used.
- Otherwise sui-id reads `storage.key_file` from `sui-id.toml`.
  If the file does not exist, sui-id generates a new 32-byte key
  and writes it with permissions `0600` on first start; on
  subsequent starts the existing file is read.

By the time you reach `/setup` in a browser, the database is
already encrypted and the key is already loaded. There's nothing
left for a UI to do — surfacing one would invite operations that
the architecture doesn't support (mid-process key rotation
without restart) or actively undermine the security model
(advertising a key-manipulation interface from a process that
holds the key in memory). See [Threat model](https://github.com/nabbisen/sui-id/blob/main/docs/threat-model.md)
for the reasoning.

To rotate the master key, see
[Rotating the master key](#rotating-the-master-key) above: it runs
offline with `sui-id admin master-key rotate`.

## Email features

Since v0.22.0, sui-id can send a small set of transactional
emails:

- a **password-reset link** when a user submits the
  `/forgot-password` form;
- a **password-change notification** when any user (including
  the admin) changes their password via the self-service
  `/me/security/password` page, or via a `/reset-password` flow
  **completed from that same forgot-password link** — an
  administrator- or operator-issued link sends none (RFC 103 D7,
  next paragraph);
- an **email-verification link** when a user asks to verify their own
  address from `/me/security`, and an **email-change confirmation
  link** when a user, or an administrator on a user's behalf, requests
  a new address from the same page or from `/admin/users/{id}`. An
  account that already had an address also gets a notice there when a
  change is requested, and again once it is confirmed, so a change
  made by an administrator is still visible to the account holder (RFC
  101).

Email is **opt-in**. Until it's configured, the endpoints that
depend on it (`/forgot-password`, `/admin/settings/email/test`, and the
inbound email-related admin pages) behave as if the feature doesn't
exist (404 or no notification mail). Existing functionality is
unaffected.

`/reset-password` does **not** need email. It is where a user opens a
recovery link an administrator or the operator issued for them (see
[Dangerous operations](dangerous-operations.md#issuing-a-recovery-link) and
[Issuing a recovery link from the host](#issuing-a-recovery-link-from-the-host)),
and that must work on an instance with no SMTP configured. With email off no
forgot-password link can exist, so the page only ever redeems those.

**No mail for an administrator- or operator-issued link, at either end.**
Neither issuing one nor completing one sends anything — not the
password-change notification above, and nothing at issuance either. This
is deliberate (RFC 103 D7): the notice can only go to a proven address,
and until RFC 101's verified addresses land, an admin- or operator-issued
link proves none. Don't expect mail either way for these two origins. The
signed-in user does see a line about it on their own
[`/me/security/overview`](#the-account-page-recovery-line) once they sign
back in.

### Configuring SMTP

Configuration lives in the database, not in `sui-id.toml`. Sign
in as an admin and visit **System → Email**
(`/admin/settings/email`). The form asks for:

| Field          | Notes                                                                                  |
|----------------|----------------------------------------------------------------------------------------|
| `host`         | SMTP relay hostname.                                                                   |
| `port`         | 465 for implicit-TLS, 587 for STARTTLS. The two are the only modes we support.         |
| `tls_mode`     | `Implicit` (TLS from the start, port 465) or `STARTTLS` (plain greeting then upgrade). |
| `username`     | Optional; leave empty when the relay does not require authentication.                  |
| `password`     | Optional; sealed with the master key before storing. Empty value keeps the existing.   |
| `from_address` | The envelope and visible `From:` address.                                              |
| `from_name`    | Optional display name (e.g. "Acme Corp Identity").                                     |
| `base_url`     | Stored but no longer used for reset links (see below).                                 |

The reset link is built from the OIDC issuer URL (`server.issuer`), so
the issuer must be the origin users browse to. The link has the form
`<issuer>/reset-password#t=<token>`: the token is in the URL fragment,
which browsers never send, so it does not reach reverse-proxy access
logs or sui-id's own logs. A small same-origin script on
`/reset-password` moves the token into the form and removes it from the
address bar. The email also carries the token as text; without
JavaScript the page shows a field to paste it into. An old-style link
(`/reset-password?token=…`) is not processed; the page asks the user to
request a new link.

A reset only ever sets a password on a local account. A directory or
federated account whose address is submitted gets the same neutral
response as an unknown address, and no mail is sent.

Why DB-stored, not TOML? We picked the database so:

- Config changes apply without a restart.
- A `Test Connection` button can run a real EHLO/STARTTLS/AUTH
  dance against the relay and surface the result inline.
- Credentials live alongside the rest of the encrypted columns
  (sealed with the master key).
- Setting changes feed the audit chain (`auth.smtp_config.changed`).

The `Test Connection` button is your friend: SMTP delivery
problems are notoriously hard to debug post-hoc, and getting an
immediate `550 5.7.1 relay denied` or `auth failed` in the UI
saves a lot of time vs poring over logs.

### Operational model

Sends go through a **persistent outbox** (RFC 001, v0.33.0). When a
password change triggers a notification, the handler writes the
message to the `email_outbox` table and returns at once — the same
neutral 200 response whether or not delivery later succeeds, so the
endpoint reveals nothing about the account. A background worker
started with the server delivers queued mail over SMTP.

`/forgot-password` goes through one more hop first (RFC 124, v0.79.0):
the handler's only write is a durable record of the submitted address
in `forgot_password_requests`, unconditionally — it does not look the
address up before responding, so the response cannot leak whether an
account matched, by content or by timing. A second background worker,
`ForgotPasswordWorker`, claims each recorded request, does the actual
lookup and decides whether to mint a token, and — if it does — enqueues
the mail into the same `email_outbox` the paragraph above describes.

**`forgot_password_requests` holds, in plaintext, every address anyone
has submitted to the form — including addresses that match no
account.** That is a deliberate difference from the audit log, which
never records which address was tried for a non-match (`events.rs`'s
`PasswordResetRequested`, by design, so a probe can't derive
matched-vs-unmatched from the actor column): this table exists only to
make the request durable across a restart, not to retain it, and a row
is deleted the moment `ForgotPasswordWorker` finishes processing it.
**There is no pruning mechanism for this table.** If the worker is not
running — stopped, crashed, or never started — submitted addresses
accumulate here, in plaintext, instead of being deleted promptly. By
the time that matters, account recovery is already broken for every
caller, which is the larger problem; but an operator investigating a
table that is unexpectedly non-empty should read it as "the worker
isn't running," not as a leak in itself.

A failed delivery is retried after 30 seconds, 2 minutes, 10
minutes, 1 hour and 6 hours. After the fifth failed attempt the
message is marked `failed` and is not retried again.

To watch delivery, [Prometheus metrics](#prometheus-metrics) below
exports `sui_id_email_outbox_enqueued_total` and
`sui_id_email_outbox_failed_total`, the latter labelled by `reason`.
`reason` is one of two values: `transport`, a delivery attempt that
failed and was scheduled for retry (one of the first four, above),
and `permanent`, a row that will not be retried again, either because
it just used its fifth and final attempt or because it could not even
be opened (for example, a payload that fails to decrypt). A single
mail that never gets through therefore counts four `transport`
failures, one for each of its first four attempts, and then exactly
one `permanent` failure for its fifth and last -- five failures in
all, not five `permanent` ones. There is no queue-depth gauge: a
rising failed count is the signal.

Dev mode (`sui-id dev`) does not use the outbox; it sends directly and
does not retry.

### Token model

Reset tokens are 32 bytes from `OsRng`, base64url-encoded for
the URL. Only the SHA-256 hash hits the database; the plaintext
exists in the user's email and on their machine, never on the
server after issue.

- Tokens expire 30 minutes after issue.
- They're single-use: redemption sets `consumed_at` and replays
  collapse to `InvalidCredentials` (same response shape as a
  bogus token, so a probe can't tell them apart).
- A user can have at most 3 outstanding (unconsumed,
  unexpired) tokens at a time. Above the ceiling we silently
  stop issuing new ones — the response remains 200 so the
  endpoint still doesn't reveal account state.

### Disabling the feature

Set `enabled = 0` (or remove the row) in the
`/admin/settings/email` page. The four feature-gated endpoints
return 404 immediately; in-flight sessions are unaffected.

## Backup and restore

A working backup contains three things: a SQLite snapshot of the
database, a copy of the master key, and a small `MANIFEST.json`
that records what version produced it. sui-id bundles all three
into a single tarball:

```bash
sui-id backup create --to /var/backups/sui-id-$(date +%F).tar --config /etc/sui-id/sui-id.toml
```

The output file is created with mode `0600`. The SQLite snapshot
is produced via `VACUUM INTO`, which is safe to run while sui-id
is serving traffic — no need to stop the daemon for backups.

The manifest is human-readable JSON and contains:

- `format_version` — backup-file format version (currently 1).
- `sui_id_version` — the binary that produced the backup.
- `schema_version` — the database schema version at backup time.
- `created_at`, `hostname`, `issuer` — provenance.

`sui-id backup restore` reads this manifest before doing anything destructive.
A backup whose `format_version` or `schema_version` is **newer** than
the current binary supports is refused outright — the operator must
upgrade the binary first.

### Encrypted backups for off-host transport

The plain tarball above contains the master key inline. That's fine
for backups that never leave the host's trust boundary (a local
disk, a same-VPC backup volume). For backups that will travel —
cloud object storage, off-site media, email — wrap the tarball in
sui-id's encrypted envelope:

```bash
sui-id backup create --to /tmp/backup.tar.enc --encrypt \
                      --config /etc/sui-id/sui-id.toml
# Encryption passphrase: ******
# Encryption passphrase (again): ******
```

Or non-interactively for cron / scripts:

```bash
SUI_ID_BACKUP_PASSPHRASE='hunter2-correct-horse' \
  sui-id backup create --to /tmp/backup.tar.enc --encrypt \
                        --config /etc/sui-id/sui-id.toml
```

The envelope is XChaCha20-Poly1305 keyed by an Argon2id derivation
(64 MiB / 3 iterations / 1 thread) of the passphrase. The salt and
nonce are generated fresh per backup and stored in the file.

**Store the passphrase separately from the file.** A backup tarball
plus its passphrase, kept together, has the same security profile
as a plain backup. The whole point is that the two travel through
different channels.

### Verifying a backup

Before committing to a real restore — especially when migrating to
a new host — check the file is what you think it is:

```bash
sui-id backup verify --from /tmp/backup.tar.enc --decrypt
# Format version: 1
# sui-id version: 0.12.0
# Schema version: 5
# Created at:     2026-04-28T10:31:42Z
# Hostname:       old-host.example.com
# Issuer:         https://idp.example.com
# Encrypted:      true
# Tar size:       183808 bytes
# Database size:  180224 bytes
# Master key:     present
#
# ✓ SQLite integrity check passed
# ✓ Decrypted with provided passphrase
```

`backup verify` is read-only — it never touches the destination
storage paths and never produces any output file. Use it whenever
a backup has come in from outside; whenever you want to confirm
versions line up before an upgrade-and-migrate; or as a daily smoke
test from cron against the latest backup.

### Restoring

To restore, point `sui-id backup restore` at the tarball:

```bash
# plain backup
sui-id backup restore --from /var/backups/sui-id-2026-04-25.tar \
                       --config /etc/sui-id/sui-id.toml

# encrypted backup
sui-id backup restore --from /tmp/backup.tar.enc --decrypt \
                       --config /etc/sui-id/sui-id.toml
```

By default `backup restore` refuses to overwrite an existing database or
key file at the destination paths. Pass `--force` if you really mean
it (typically only when recovering onto a fresh host).

**Stop the server first.** Since `0.94.0`, `backup restore` takes the
same liveness lock a rotation does (see
[Rotating the master key](#rotating-the-master-key) above) and
refuses, before reading the source or prompting for a passphrase,
while anything else has the database open — the server, or any other
sui-id command. `--force` does not override this.

Backups produced by sui-id v0.12.x and earlier (no `MANIFEST.json`)
are still accepted by v0.13+ restore — the manifest checks are
skipped in that case. Upgrade-time recommendation: take a fresh
backup with the new binary, which will write the manifest.

### Migrating to a new host

The recommended migration sequence is:

1. **On the old host**: `sui-id backup create --to /tmp/migration.tar.enc --encrypt`
2. **Transfer the file** to the new host through whatever channel is
   most convenient. Send the passphrase through a different channel.
3. **On the new host**: install the same (or newer) sui-id version,
   prepare `/etc/sui-id/sui-id.toml`, then run
   `sui-id backup verify --from /tmp/migration.tar.enc --decrypt`
   to confirm the file is intact and the schema version matches what
   the new binary expects.
4. **Restore** with `sui-id backup restore --from /tmp/migration.tar.enc --decrypt`.
5. **Start the new sui-id**. Migrations run automatically on first
   boot if the new binary is a newer version than the old one.
6. **Cut DNS / load balancer** to the new host. The old refresh
   tokens, sessions, and signing keys all carry over, so end users
   don't notice the move.
7. **Stop the old host** and securely destroy the migration archive
   on both sides.

> **Be careful where the tarball ends up.** A plain backup contains
> the master key. An encrypted backup contains nothing useful
> without the passphrase, but anyone who has both has the master key.
> Treat backups the same way you treat the key file itself.

## Reverse proxying

sui-id binds plain HTTP and is intended to sit behind a reverse proxy that
terminates TLS. A minimal nginx fragment:

```nginx
server {
    listen 443 ssl http2;
    server_name idp.example.com;

    ssl_certificate     /etc/letsencrypt/live/idp.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/idp.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8801;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
```

When proxying, set `cookie_secure = true` in `[server]` so the session
cookie is only ever sent over HTTPS.

## Security headers

sui-id sets a fixed set of security-relevant response headers on
every response. These are not configurable — they are part of the
program's defended posture, not policy you should tune.

| Header | Value | What it does |
|---|---|---|
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'` | Restricts what the admin UI can load; `frame-ancestors 'none'` denies framing of every endpoint, including `/oauth2/authorize`. |
| `X-Frame-Options` | `DENY` | Belt-and-braces alongside `frame-ancestors` for older browsers. |
| `X-Content-Type-Options` | `nosniff` | Stops MIME-sniffing. |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Outbound navigation leaks only the origin, never the path/query. |
| `Permissions-Policy` | camera/geolocation/microphone/payment/USB all denied | Disables browser feature APIs sui-id has no use for. |
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains` | **Only when `cookie_secure = true`**. Two years, no `preload` (operators opt in to preload separately if they want it). |

`form-action 'self'` stays on purpose. Forms whose next step is an
application end on a page that continues by itself, because browsers
apply `form-action` to the redirects after a form, rather than
widening the directive (RFC 153).

If your reverse proxy adds these headers too, sui-id's middleware
will *not* overwrite anything the inner handler already set, but a
proxy that overwrites the response from sui-id wins. That's fine
provided the proxy's policy is at least as strict.

### CSP and the static scripts

The CSP allows `script-src 'self'` so the four hand-written scripts under
`/static/` load: `theme-init.js`, `copy.js`, `webauthn.js` and
`step-up-webauthn.js`. There are no inline scripts and no remote scripts. If you
deploy a custom admin theme that injects external scripts, you'll
need to relax the policy in your proxy — sui-id itself does not
support this.

## CORS

sui-id emits CORS headers on the routes that legitimately want
cross-origin browser access:

| Route | Policy |
|---|---|
| `/.well-known/openid-configuration` | `Access-Control-Allow-Origin: *` |
| `/.well-known/jwks.json` | `Access-Control-Allow-Origin: *` |
| `/oauth2/userinfo` | `Access-Control-Allow-Origin: *` |
| `/oauth2/token` | Origin allowlist computed at request time from registered `redirect_uris` |
| `/oauth2/introspect`, `/oauth2/revoke` | none — server-to-server |
| `/oauth2/authorize`, `/oauth2/logout` | none — top-level navigation |
| `/admin/*` | none — same-origin |

The token-endpoint allowlist matters for SPA relying parties: a
browser-resident OIDC client running on `https://app.example.com`
exchanges its authorization code via `fetch` from that origin. The
fetch is allowed if and only if the origin matches the scheme +
host + port of some registered `redirect_uri` on some active
client. Two consequences:

- A new SPA RP that hasn't yet been registered will get a CORS
  failure on the token exchange. **Register the redirect_uri for
  the SPA before you deploy it.**
- A registered desktop/mobile client whose redirect_uri uses a
  custom scheme (e.g. `app://callback`) won't appear in the
  allowlist; that's correct, because non-browser clients don't
  send `Origin` and don't need CORS to begin with.

If your proxy already handles CORS for these routes, sui-id's
middleware adds no headers when there is no `Origin` request
header. Your proxy's policy then wins.

## Logging

sui-id uses [`tracing`](https://docs.rs/tracing). Pick `format = "json"` if
you ship logs to a log aggregator that does its own structured-field
indexing; pick `format = "fmt"` for the development experience.

The log filter is a [`tracing-subscriber` env-filter expression](https://docs.rs/tracing-subscriber/latest/tracing_subscriber/filter/struct.EnvFilter.html).
The defaults emit `info` for the project crates and stay quiet about
upstream chatter.

The setup token is **not** written through the tracing pipeline. It only
goes to stderr so it cannot accidentally land in your log aggregator.

### Request correlation

Every HTTP request gets an `X-Request-Id` header. If the caller supplies
one (and it's reasonable — alphanumeric, dash, dot, underscore, up to 64
chars) it is kept and echoed back on the response; otherwise sui-id
generates a fresh UUIDv4. The id is attached to the `tracing` span that
wraps handler execution, so every log line emitted while handling that
request — including ones from inside use cases, repos, and middleware —
carries it automatically.

In a JSON log line the request id appears under `spans[].request_id`,
alongside the `method` and `path` fields:

```json
{
  "timestamp": "2026-04-28T10:31:42.123456Z",
  "level": "INFO",
  "fields": { "message": "request completed", "status": 200, "latency_ms": 4 },
  "target": "sui_id::request_id",
  "spans": [
    { "method": "POST", "path": "/oauth2/token",
      "request_id": "0c58b960-f963-4427-86f0-d4e16938d8aa",
      "name": "request" }
  ]
}
```

Every request produces at least two of these: a `request received`
line on entry and a `request completed` line on exit (with `status`
and `latency_ms`). Anything that happens in between — security
events, internal warnings — picks up the same request_id from the
ambient span.

To correlate across a reverse proxy, configure the proxy to
generate or forward an `X-Request-Id`. Caddy:

```
header_up X-Request-Id {http.request.uuid}
```

nginx:

```
proxy_set_header X-Request-Id $request_id;
```

### Security events

A small number of events are *security-relevant*. The `audit_log`
table is their record: none of them is written to the application log,
so query the table rather than filtering log output.

Canonical event names (these are the `action` values you query on; do
not expect them to be renamed without a deprecation cycle):

| Event | Meaning |
|---|---|
| `auth.login.success` | A sign-in that needs no second factor succeeded (a local password, or a directory password); session issued. Note: `evicted` (older sessions revoked to stay within the concurrent-session cap), and for a directory sign-in `source` and `stable_id`. |
| `auth.login.failure` | Password did not match, the user is unknown, or the account is disabled or locked. A known user's wrong password is counted toward a lockout. |
| `auth.login.password_ok_mfa_required` | Password accepted; user redirected to MFA challenge. |
| `auth.mfa.success` | A second factor completed the sign-in (TOTP, recovery code or passkey); session issued. Note: `method`, `evicted`. |
| `auth.mfa.failure` | TOTP code, recovery code or passkey assertion rejected at sign-in; `count` is the user's consecutive failures. |
| `auth.mfa.lockout` | Fifth consecutive wrong second factor; the account was locked. **Alert on this.** |
| `auth.lockout` | A failed sign-in that just triggered or extended an account lockout. **Alert on bursts of this.** |
| `auth.refresh.rotated` | A refresh token was successfully rotated (the normal, routine case). |
| `auth.refresh.theft_detected` | A revoked refresh token was replayed at the token endpoint. The whole rotation family was revoked. **Alert on this.** |
| `auth.sessions.bulk_revoke_self` | A user used "Sign out everywhere else" on `/me/security`. Note records how many sessions were swept. |
| `auth.password.changed_self` | A user changed their own password via `/me/security/password`. Note records how many sessions and refresh tokens were swept (zero if the user unchecked the box). |
| `mfa.admin_reset` | Every MFA factor was forcibly removed for a user: by an administrator on the web (actor set, `step_up=` says how they were authorized), or by the operator with `sui-id admin reset-mfa` (no actor, note `via=cli`). **Alert on this.** |
| `user.recovery_link.issued` | An administrator (web), or the operator (`via=cli`, no actor), issued an account-recovery link for a user. The note carries the reason, when the link expires, how many earlier links it invalidated, and `step_up=…`. Issuing a link invalidates the user's outstanding ones. **Alert on this.** |
| `admin.user.unlock` | An admin cleared an account lockout via `sui-id admin unlock-user`. |
| `auth.mfa.factor_added` | A user added a second factor (`method`: `totp`, `recovery_codes` or `webauthn`). |
| `webauthn.credential.delete` | A user deleted one of their passkeys. |
| `auth.step_up.success` | A step-up re-authentication succeeded on a signed-in session. Note: `method` (`totp` or `webauthn`) and `gate` (the page the step-up was for). |
| `auth.step_up.failure` | A step-up failed on a signed-in session (wrong code, failed passkey assertion, or — any gated action for an account with no second factor, not only adding a first one — a wrong password). Note: `count`, the run of consecutive failures on that session. |
| `auth.step_up.session_revoked` | Five consecutive step-up failures on one session; the session was revoked. **Alert on this.** |
| `user.disable`, `user.enable`, `user.delete`, `signing_key.rotate` | An administrator disabled, re-enabled or deleted a user, or rotated the signing key. The note ends with `step_up=…`; see [Reading `step_up=`](#reading-step_up). |

To query them:

```sql
-- Every admin-initiated MFA reset, newest first.
SELECT at, actor, action, target, result, note
FROM audit_log
WHERE action = 'mfa.admin_reset'
ORDER BY seq DESC;
```

### Reading `step_up=`

Six administrator actions record what authorized them, as a `step_up=` field at
the end of the audit row's note: disabling, re-enabling and deleting a user,
resetting a user's MFA, rotating the signing key, and issuing a recovery link.
The value is one of:

| Value | Meaning |
|---|---|
| `fresh:<method>:<seconds>` | The administrator re-authenticated with `<method>` (`totp`, `webauthn`, `password` — RFC 154 D1, a not-federated administrator with no second factor, satisfied by the sign-in itself within the window — or `federated` — RFC 154 stage 2 D4, a federated administrator with no second factor, satisfied by a confirmed fresh upstream sign-in) `<seconds>` seconds before the action committed. A step-up made before the method was tracked reads `fresh:unknown:<seconds>`. |
| `not_applicable:system_principal` | The operator ran `sui-id admin reset-mfa` or `sui-id admin issue-recovery-link` from the host. There is no session and no administrator; the row has no actor and `via=cli`. Only those two commands record this value. |

**Before RFC 154**, an administrator with no second factor recorded
`not_required:no_second_factor` here and passed the gate with no challenge
at all. That value no longer occurs for any administrator, federated or
not: one with no second factor now steps up with a first-factor proof
instead — a password for a local or directory administrator, or a
confirmed fresh upstream sign-in for a federated one (RFC 154 stage 2,
D4) — and records `fresh:password:<seconds>` or `fresh:federated:<seconds>`
like any other method. Issuing a recovery link still refuses an
administrator with no second factor outright rather than letting a
first-factor proof satisfy it — it never records `fresh:password:…` or
`fresh:federated:…`, before or after RFC 154. Rows written before RFC 154
still carry the old `not_required:no_second_factor` value and are not
rewritten.

The step-up is checked again as the action commits. If it lapsed between the
confirmation page and the commit, nothing is changed and the administrator is
sent back to re-authenticate.

To review these rows, and to find administrators acting with only a password
proof (no second factor):

```sql
SELECT at, actor, action, target, note
FROM audit_log
WHERE action IN ('user.disable', 'user.enable', 'user.delete',
                 'mfa.admin_reset', 'signing_key.rotate',
                 'user.recovery_link.issued')
ORDER BY seq DESC;

-- Only the actions taken by an account with no second factor. Before RFC
-- 154 these read 'step_up=not_required%'; a current row reads
-- 'step_up=fresh:password:%' (not federated) or 'step_up=fresh:federated:%'
-- (RFC 154 stage 2) instead.
SELECT at, actor, action, target, note
FROM audit_log
WHERE note LIKE '%step_up=not_required%'
   OR note LIKE '%step_up=fresh:password:%'
   OR note LIKE '%step_up=fresh:federated:%'
ORDER BY seq DESC;
```

A reason is free text, and it is **encoded** when the note is written (RFC 105):
every space, `=`, `%` and control character in a value is written as `%XX`, so a
reason such as `x step_up=fresh:totp:1` is stored as `x%20step_up%3Dfresh:totp:1`
and can neither imitate a field nor match a `LIKE '%step_up=…%'` query. The
[note format](../reference/audit-events.md#the-note-format) is described in the
event reference. To search for a reason, search for its encoded form, and use
`instr` rather than `LIKE`, because `%` is a wildcard in a `LIKE` pattern:

```sql
SELECT at, actor, action, target, note
FROM audit_log
WHERE instr(note, 'reason=lost%20authenticator') > 0;
```

**Rows written before this change carry the old form**: values were not encoded,
so a reason could imitate a field. Those rows are not rewritten. In one of them
the real fields are the *last* occurrence of each key, because every command wrote
its free text first, so read a historical note from the end, and treat a
`LIKE '%step_up=…%'` match on an old row as possibly a false positive.

The other dangerous actions (client disable, delete and secret rotation,
signing-key deletion, and the self-service MFA, passkey and session actions)
still write their row after the action, without a `step_up=` field. See
[Dangerous operations](dangerous-operations.md). What sui-id claims about all
of this is in the [threat model](https://github.com/nabbisen/sui-id/blob/main/docs/threat-model.md).

## Audit log integrity

Every audit row carries a `prev_hash` and a `hash`, where
`hash = SHA-256(prev_hash || canonical_bytes(row))` and
`prev_hash` is the previous row's `hash`. To rewrite or delete
row N you'd have to recompute every later row's hash.

**Corrected 2026-11-01. This passage used to say that recomputation
"never" avoids leaving a detectable mismatch, because the legitimate
code path was "the only thing that produces matching chains". That was
wrong, and it overstated your forensic position.** The hash is
`SHA-256(prev_hash || canonical_row_bytes)` — **no key, no secret, and
the algorithm is in the published source.** So the computation needs
nothing an attacker lacks: anyone who can write to the `audit_log`
table and bothers to run it can rewrite history and leave a chain that
verifies clean.

**What the chain really catches, which is still worth having.**
Tampering that does *not* recompute: a careless `UPDATE` or `DELETE`, a
partial restore, file-system corruption, a backup stitched from two
points in time. That is the overwhelming majority of real-world
database damage, and the chain turns it from invisible into loud. What
it does not do is resist someone who edits the table *and* reruns the
hash.

**So: a verified chain is evidence that nothing clumsy happened to this
database. It is not proof that nothing happened.** If you need the
stronger property, it has to be anchored somewhere the writer cannot
reach — an external append-only sink, or signing heads with a key the
database host does not hold. Neither exists today; external
timestamping remains a follow-up topic.

This is local tamper-evidence: it catches DB-only attackers (SQL
injection, misconfigured backups, file-system access) **who do not
recompute**, and not attackers who control the binary itself. For most
self-hosted IdP deployments that is the relevant attack model.

### What sui-id does on startup

On every startup sui-id walks the most recent 5,000 audit rows
newest-first and recomputes each row's hash. The result lands in
the structured log:

```json
{"level": "INFO", "fields": {"event": "audit-log hash chain verified", "checked": 5000, "legacy_unhashed": 0}}
```

If a row's stored hash disagrees with recomputation, the log
entry is at `ERROR` level with a `broken_at_seq` field:

```json
{"level": "ERROR", "fields": {"event": "audit-log hash-chain verification FAILED — tampering or DB corruption suspected", "broken_at_seq": 423}}
```

sui-id **does not refuse to start** on detection. Refusing would
turn a one-row corruption into a denial-of-service for the entire
IdP. The error is loud enough that an operator's monitoring
catches it; the action is for the operator to investigate.

### Setting up an alert

A SIEM or log shipper rule on the literal phrase "hash-chain
verification FAILED" (or the structured field
`broken_at_seq`) is the right place to fire. From the JSON log:

```bash
jq -c 'select(.fields.broken_at_seq) | {at: .timestamp, broken_at_seq: .fields.broken_at_seq}' \
   < sui-id.log
```

In a Loki / Grafana setup:

```logql
{job="sui-id"} | json | fields_broken_at_seq != ""
```

### Rows from before v0.17.0

Rows that pre-date this feature have empty `hash` and `prev_hash`
columns. The verifier counts them as `legacy_unhashed` and does
**not** flag them as tampering — they were never hashed in the
first place. Once you upgrade and the next audit event lands,
the chain begins from there.

If you want a fully hashed audit log going forward and you don't
need the historical entries, you can re-bootstrap by truncating
`audit_log` and restarting; new rows will form a clean chain
from row 1. Be aware this destroys investigation evidence — only
do it on a fresh deployment.

## When the audit log cannot be written

Signing in, completing a second factor, and stepping up each write an audit
event as part of the same database transaction as the change they make. If
that event cannot be written, the change is not made. While the audit log is
unwritable, nobody can start a new session or step up an existing one.
Sessions that already exist keep working. The
[threat model](https://github.com/nabbisen/sui-id/blob/main/docs/threat-model.md)
states the property and its limits; this section is what you will observe.

**What users see.** Every refusal looks like the ordinary failure for that
step, so the screen does not reveal the cause:

| Step | What the user sees |
|---|---|
| Password sign-in (local or directory) | The usual "Sign-in failed" login page, HTTP 401. |
| TOTP or recovery code at the sign-in challenge | The challenge page with its usual "code rejected" message, HTTP 401. The pending sign-in is kept, so a retry works once the log is writable. |
| Passkey at the sign-in challenge | A redirect back to the sign-in page (a pending destination is kept). |
| Federated (upstream) sign-in | A redirect to `/admin/login?fed_error=signin_failed`. |
| Step-up with a TOTP code | The step-up page with its "invalid code" message, HTTP 400. |
| Step-up with a passkey | A JSON `400` with `{"error":"step_up_failed"}`, which the page script shows as a failure. |
| Adding a factor, or an administrator action whose event is recorded atomically (see [Reading `step_up=`](#reading-step_up)) | An error page carrying a request ID. Nothing is changed. |

**What is not counted.** A correct password, second-factor code or passkey that
fails only because the log cannot be written is not counted as a wrong one, and
a wrong password during the outage is not counted either. Failure counters and
lockouts do not move, so the outage cannot lock accounts by itself.

**What you will see in the server log.** Each refusal is logged at error level
with the underlying cause and never with a password, code or session ID. Look
for these messages:

- `sign-in failed for a reason other than invalid credentials; returning the uniform failure response`
- `second-factor sign-in failed for a reason other than a wrong code; returning the uniform failure response`
- `passkey sign-in failed for a reason other than a rejected assertion; returning the uniform failure response`
- `federation: sign-in transaction failed; sign-in refused`
- `step-up verification failed for a reason other than a wrong code`
- `WebAuthn step-up failed for a reason other than a failed assertion`

A burst of these with the same cause (for example a constraint error from the
audit log, or a full disk) is the outage. Check the audit chain first: the
startup check described above reports a broken chain, and the admin panel shows
its status. Ordinary wrong passwords are *not* logged at error level, so these
lines are a reliable signal.

**Alert on.** In addition to the events above, alert on `auth.mfa.lockout` (a
fifth consecutive wrong second factor locked an account) and
`auth.step_up.session_revoked` (a session was signed out after five failed
step-ups). Both mean someone holding a password, or a session, is guessing.

## Systemd unit

```ini
[Unit]
Description=sui-id
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/sui-id --config /etc/sui-id/sui-id.toml
Restart=on-failure
User=sui-id
Group=sui-id
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/sui-id
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

## Signing key rotation

sui-id signs JWTs with one Ed25519 key, the *signer*. The bootstrap
key is created during setup; you can rotate it later from the admin
UI at `/admin/signing-keys`.

Which key signs is never stored — it is derived, every time, from
each key's own age (RFC 152 D5):

- **Signing**: the signer right now.
- **Publishing**: a newly rotated key, already in
  `/.well-known/jwks.json` but not yet five minutes old — relying
  parties need that long to fetch it before anything signs with it.
- **Retired**: an older key that has been superseded. It stays in
  JWKS so that tokens it already signed can still be verified during
  their remaining lifetime — the JWKS "grace window".

A rotation generates a fresh Ed25519 key pair, sealed under the
master key, and publishes it. For the next five minutes the previous
key keeps signing; after that, the new key takes over automatically
— no second step.

Once the longest-lived previously-issued tokens have expired (the
default is `tokens.access_lifetime_secs = 900` seconds for access tokens
and 14 days for refresh tokens, counted from when a key *stopped*
signing, not from rotation itself), you can delete the retired key
from the same page — sui-id refuses to delete the signer, or any key
not yet old enough to have taken over. Refresh tokens do not need to
grace-window the *signing* key because they are opaque, but if your
`refresh_lifetime_secs` is long, leaving the retired key in JWKS for
the same window is harmless.

A reasonable cadence is "rotate every quarter, delete keys older than
the longest token lifetime." There is no built-in scheduler today;
rotations are operator-initiated.

### When to rotate immediately

- The master key file may have been exposed.
- A backup tarball is missing or unaccounted for.
- An administrator account was compromised.

In any of those cases, rotate the signing key, then take additional
steps as appropriate (e.g. rotate the master key, force-re-issue
client secrets).

## Multi-factor authentication

sui-id supports two second factors: TOTP (RFC 6238 authenticator
app) and WebAuthn (passkeys / hardware authenticators). Either, both,
or neither can be active per user. They are user-driven from the
Profile page, not operator-driven from the user list.

- **TOTP** is set up by scanning a QR code or pasting a Base32
  secret. On confirmation the user gets eight single-use recovery
  codes; they are shown once.
- **Passkeys** are registered via the browser's
  `navigator.credentials.create()` API. The user can have many — a
  YubiKey, a phone-based platform authenticator, and a backup
  device, for instance. Each is named by the user.

Once the first factor is enabled, password-only login is no longer
sufficient: the user must also pass the second factor. If both are
enabled, either suffices at the challenge page.

Adding a second factor needs proof, through the same step-up page every other
sensitive action uses (RFC 154 D1). A user who already has one must pass a
fresh step-up first (a code or passkey). A user with none is asked for their
password there (a local password, or the directory password for an LDAP
account) — unless they signed in within the last five minutes, in which case
that sign-in already counts and nothing more is asked. Accounts that sign in
through an external identity provider cannot add a first factor here yet. A
wrong password counts as a step-up failure, and five in a row sign that session
out.

A wrong code on the step-up form is counted per session: each is an
`auth.step_up.failure` row with the running `count`, and the fifth in a row
revokes that session (`auth.step_up.session_revoked`). The step-up forms are
also limited per client address, to ten attempts a minute; above that the
server answers `429 Too Many Requests` with a `Retry-After` header. A recovery
code is never accepted on the step-up form. A sign-in completed with a recovery
code does not count as a fresh step-up, so the user is asked to step up before
a dangerous action.

The audit log records every relevant event: `auth.mfa.factor_added`,
`mfa.disable`, `webauthn.credential.delete`, `auth.step_up.success`, `auth.step_up.failure`,
`auth.step_up.session_revoked`, `auth.mfa.success`, `auth.mfa.failure`,
`auth.login.password_ok_mfa_required`, `auth.federation.mfa_required` (the
federated-sign-in equivalent of the previous event — no password is presented
on that path).

### Admin-initiated MFA reset

When a user has lost every second factor at once — authenticator
gone, recovery codes lost, every passkey broken — they cannot sign
in. Self-service recovery is impossible at that point.

From `/admin/users`, find the row, and use the **Reset MFA** button.
This deletes the user's TOTP enrolment (if any) and every registered
passkey. The user can then sign in with password alone and is free
to re-enrol whichever factors they want.

The reset is recorded as `mfa.admin_reset` in the audit log, with
the actor (the admin who performed it), the target (the user reset),
and a note describing exactly what was removed. **Review this
column periodically.** A reset is a privileged operation that
weakens the account; legitimate uses are recoverable user lockouts,
not routine maintenance.

The reset does **not** revoke the user's existing sessions or
refresh tokens. If you also want to force a re-login, follow up
with the Disable / Enable cycle from the same page — that revokes
sessions.

### A sole administrator who lost every factor

The web reset needs an administrator who can still sign in and pass a
step-up. If the only administrator has lost every second factor, no one
can use it. Recover from the host instead, with the same access you use
for backups (the config file and the master key):

1. Confirm who is asking. The command trusts whoever can run it on the
   host; it does not verify the person behind the account.
2. Run:

   ```sh
   sui-id admin user reset-mfa --username alice \
       --reason "lost every factor; ticket OPS-42" \
       --config /etc/sui-id/sui-id.toml
   ```

   It removes the user's TOTP enrolment and every passkey, and prints
   what it removed. The reason is required and is stored in the audit
   note. It refuses an unknown or deleted user, and changes nothing if
   the audit record cannot be written.
3. The administrator signs in with their password and enrols new
   factors straight away from `/me/security`.
4. Check the audit log. The event is `mfa.admin_reset` with no actor
   and `via=cli` in the note:

   ```sql
   SELECT at, target, note FROM audit_log
   WHERE action = 'mfa.admin_reset' AND note LIKE '%via=cli%'
   ORDER BY seq DESC;
   ```

As with the web reset, existing sessions are not revoked.

### Issuing a recovery link from the host

A user who has forgotten their password and has no verified email address
cannot use `/forgot-password`. An administrator can issue them a recovery
link from the admin panel (see
[Dangerous operations](dangerous-operations.md#issuing-a-recovery-link)), but
**not** for another administrator, and not when the only administrator is the
one who is locked out. For those, and as the last resort in general, issue the
link from the host, with the same access you use for backups (the config file
and the master key). It works for any local account, including the sole
administrator, and it works while the server is running.

1. Confirm who is asking, through a channel that authenticates the person.
   The command trusts whoever can run it on the host.
2. Run:

   ```sh
   sui-id admin user recovery-link --username alice \
       --reason "caller verified by call-back to the number on record; ticket 4711" \
       --config /etc/sui-id/sui-id.toml
   ```

   It prints the link and the token text on **stdout**, once. What it did, and
   any refusal, go to stderr; neither carries the token. Capture stdout somewhere
   only you can read, and do not paste it into a ticket. The link is
   single-use, expires in 30 minutes, and invalidates every earlier link for
   that user.
3. Give the link to the person, immediately, by the channel you verified them
   on. **Never to an address or number the requester supplied in the same
   request.** The link is the only control against someone talking their way to
   another person's account: nothing in sui-id can tell who is on the other end.
   If the link's fragment (the part after `#`) is lost in transit, they can
   paste the token text into the reset page.
4. They open the link and **choose their own password**; you never see it. They
   still pass their second factor at the next sign-in. If they have lost that
   too, follow with `sui-id admin user reset-mfa` (above).

The reason is required (at most 200 characters, no control characters) and is
stored in the audit note. Only local accounts are eligible: an unknown, disabled,
deleted, directory or federated user is refused, with a message and a non-zero
exit, and nothing changes. At most five links an hour can be issued this way; the
count is read from the database, so it holds across separate runs. It needs no
SMTP.

Check the audit log. The issuance is `user.recovery_link.issued` with no actor
and `via=cli` in the note; when the user completes it, `auth.password.reset_completed`
carries `origin=cli`:

```sql
SELECT at, target, note FROM audit_log
WHERE action = 'user.recovery_link.issued' AND note LIKE '%via=cli%'
ORDER BY seq DESC;

SELECT at, target, note FROM audit_log
WHERE action = 'auth.password.reset_completed' AND note = 'origin=cli'
ORDER BY seq DESC;
```

An issuance with no completion after 30 minutes is a link that was never used.

### The account-page recovery line

Neither issuing nor completing an administrator- or operator-issued link
sends any mail (see [Email features](#email-features) above). So the user
learns about it, other than from the handover itself, through their own
`/me/security/overview` page, which shows one line about their own
most recent recovery-link event — that a link was issued
for them (and by whom, generically: "an administrator" or "the host
operator", never a name), or that their password was last reset through
one (and through which origin — an emailed link, an administrator's, or
the operator's). It never shows a token, a reason, or an actor's identity.
A user with no such event sees nothing there. This is the only place in
the product a user sees this on their own, so if they say "I don't
remember resetting my password", this is where to point them, alongside
the audit log itself.

## WebAuthn / passkey requirements

WebAuthn imposes two requirements on the deployment:

- The browser must reach sui-id over **HTTPS**, except for
  `localhost` (which the spec excludes from the HTTPS rule for
  development convenience).
- The `server.issuer` URL's host part is the WebAuthn relying-party
  id. It must not change after users have registered passkeys; if
  it does, every passkey breaks. Treat the issuer URL as
  immutable from the moment the first user registers a passkey.

If you are deploying behind a reverse proxy, make sure the proxy
preserves the `Host` header sui-id sees as the issuer host. The
sample Caddy and nginx configs in
[`deployment.md`](deployment.md) get this right.

## Account lockout

After enough consecutive failed password attempts on an account,
sui-id locks the account temporarily — refusing further sign-in
attempts even with the correct password. The defence is per-user
and orthogonal to the per-IP rate limit on `/admin/login`: between
the two, an attacker can neither hammer one account from one host
nor spread an attack across many accounts from one host.

### The backoff curve

The first two failures cost an account nothing — every operator
fat-fingers a password sometimes. From the third onward the lock
window grows quickly:

| Consecutive failures | Lock window |
| -------------------- | ----------- |
| 1, 2                 | none        |
| 3                    | 30 seconds  |
| 4                    | 1 minute    |
| 5                    | 5 minutes   |
| 6                    | 30 minutes  |
| 7                    | 2 hours     |
| 8                    | 6 hours     |
| 9                    | 12 hours    |
| 10+                  | 24 hours    |

Each value is then capped by the `[security] max_lockout` setting.

A completed sign-in clears the counter and lifts any active lock. For an
account with a second factor, the sign-in completes when the second factor is
accepted, not when the password alone is verified.

**A credential change also clears the password lockout.** Completing a
password-reset link, or changing one's own password, clears the password
failure count and lifts the lock in the same transaction that writes the new
password — so a user is not refused, as "invalid credentials", for the
password they set seconds earlier. It clears **only the password lockout**: a
lock set by the second-factor lockout (below) is kept, and the second-factor
failure count is never touched, because a reset link proves nothing about the
second factor. The audit row (`auth.password.reset_completed` or
`auth.password.changed_self`) carries `lockout_cleared=<count>` when there was
something to clear, so an `auth.lockout` row followed by one of these reads as
what happened. Whoever completes the reset is told, in the response to that
completion and nowhere else, that the lock was cleared and, if a second-factor
lock is kept, the time it lifts; the sign-in form itself never says an account
is locked.

### Second-factor failures

Wrong TOTP codes, recovery codes and passkey assertions at the sign-in
challenge are counted separately, per user. Each is an `auth.mfa.failure` row
with the consecutive `count`. Because the count belongs to the user, starting a
new sign-in with the password does not reset it. The fifth consecutive wrong
second factor locks the account for the backoff window for five failures
(five minutes, subject to the cap below), removes every pending sign-in for that
user, and writes `auth.mfa.lockout` with `count` and `locked_for_secs`. A
completed sign-in clears the count.

### Configuring the cap

```toml
[security]
max_lockout = "24h"
```

Allowed values, picked from a fixed set so a typo can't put the
cap somewhere wild: `"15min"`, `"1h"`, `"4h"`, `"12h"`, `"24h"`,
`"48h"`. Default is `"24h"`. The 48-hour ceiling is deliberate —
locking past two days is more likely to lock out a real user
(post-vacation, post-weekend) than to deter an attacker, who has
long given up by then.

A lower cap (`"15min"` or `"1h"`) is reasonable for installs where
you'd rather risk a determined attacker getting more grinding
attempts per day than risk a real user being locked out overnight.
A higher cap (`"24h"` or `"48h"`) is the right choice for tighter
deployments where a real user reaching out to an admin is an
acceptable cost.

### Recovering a locked-out user

If a real user has been locked out — perhaps a typo storm, perhaps
they're back from vacation and don't remember the password — clear
the lock from the host:

```bash
sui-id admin user unlock --username alice --config /etc/sui-id/sui-id.toml
```

This resets the password-failure count and the second-factor failure count
to 0 and removes any active lock. The account is immediately ready for
sign-in: a wrong second-factor code straight after an unlock counts as the
first, not the sixth. The action is recorded in the audit log as
`admin.user.unlock`.

### What this looks like in the audit log

The relevant events:

| Event                  | Meaning                                           |
| ---------------------- | ------------------------------------------------- |
| `auth.login.failure`   | Wrong password (or unknown user, or disabled, or locked). The audit row's `note` says which. |
| `auth.mfa.failure`, `auth.mfa.lockout` | A wrong second factor, and the lockout it triggered (see above). |
| `auth.lockout`    | A failed attempt that *just* triggered or extended a lock. Includes the consecutive-failure count and the new window length in the note. |
| `admin.user.unlock`    | An admin cleared the lock via the CLI.            |
| `auth.password.reset_completed`, `auth.password.changed_self` | A credential change. With `lockout_cleared=<count>`, it also cleared that many counted password failures and any live password lock. |

A SIEM rule on `auth.lockout` rows in `audit_log` is a useful signal
that something is hammering an account.

### Timing-equivalence behaviour

To avoid leaking which accounts are locked, all of these branches
produce the same HTTP response (`401 Unauthorized`) and very close
to the same wall-clock time:

- The user does not exist.
- The user is disabled or deleted.
- The user is locked.
- The user exists, isn't locked, but the password is wrong.

The Argon2id hash verification (~80 ms) runs on every branch — on
the "user doesn't exist" and "user is locked" branches it's run
against a fixed dummy PHC string that never matches anything,
purely to keep timing equal to the real-verify path. A remote
observer cannot tell the cases apart.

## Self-service security (`/me/security`)

Every signed-in user — admin or not — has access to a self-service
security overview at `/me/security`. The page is intentionally
narrow in scope: it doesn't expose anything an admin couldn't
also see in `/admin/audit` or `/admin/users`, but it gives a user
the tools to notice unusual activity on their own account
without an operator having to be involved.

The page shows three sections:

- **Two-factor authentication summary.** Whether TOTP is on, how
  many passkeys are registered. Has a "Manage authenticators"
  button that goes to `/me/security/mfa` and
  `/me/security/passkeys`, where the actual enrollment / removal
  lives. (RFC 055 consolidated these onto `/me/security/*`;
  `/admin/profile` survives only as a GET redirect for old
  bookmarks and needs no admin privilege.)
- **Where you're signed in.** Every active session for this user,
  newest first, with the session that issued the request marked
  as "current". Every other row gets a "Revoke" button. Below
  the table, "Sign out everywhere else" sweeps every session
  except the current one.
- **Recent activity.** Up to 30 most recent audit events that
  either name this user as the actor (e.g. `auth.login.success`)
  or as the target (e.g. `mfa.admin_reset`, `auth.lockout`,
  `auth.refresh.theft_detected`). The user is told plainly: if
  you see something here you didn't do, change your password
  and sign out other sessions immediately.

### What ownership means here

The handler enforces ownership server-side: a user can only see
and revoke their *own* sessions. Attempting to revoke another
user's session — by guessing or scraping a session id — produces
the same redirect as revoking an unknown id, so there's no
oracle for distinguishing "session exists" from "session exists
but belongs to someone else". The e2e suite includes a regression
test (`me_security_cannot_revoke_someone_elses_session`) that
pins this behaviour.

### Self-service password change

Since v0.19.0, `/me/security/password` lets a signed-in user
change their own password without an admin reset. The form asks
for the current password, the new password, and a confirmation,
and offers a checkbox (default ON) to "sign out my other browsers
and apps" once the change is committed.

The flow is:

1. CSRF check.
2. Rate limit on the same `Login` bucket the sign-in form uses,
   keyed by client IP. Even though the caller already has a
   valid session, this prevents someone with a stolen cookie
   from grinding the `current_password` field at unbounded rate.
3. Confirmation match check.
4. Verify the supplied current password against the stored hash.
   On mismatch the change is refused with `InvalidCredentials` —
   the same error the regular login path raises.
5. Apply the new-password policy: at least the configured minimum
   (12 by default, raisable — see
   [Password minimum length](#password-minimum-length) — never below
   12, never above 128), at most 256. The current password is verified
   *before* the policy check, so the endpoint cannot be used to test
   whether a string would be an acceptable password through differing
   error messages.
6. Hash and persist.
7. If the "sign out other sessions" box is checked, revoke every
   other session for this user and revoke every active refresh
   token. The current session stays alive — otherwise the user
   would be bounced back to the login page the moment they save
   the form, which feels broken.
8. Append a `auth.password.changed_self` audit event recording
   how many sessions and refresh tokens were swept.
9. If the user has an email address on record, send a password-change
   notification to it (through the outbox; see
   [Operational model](#operational-model)). This is best-effort: a
   failure is logged and does not roll the change back.

The wrong-current-password branch deliberately **does not**
trigger the account lockout that the public sign-in form does.
Brute-forcing the current-password field requires a valid cookie
to begin with; raising lockouts here would let a user lock
themselves out by typo. The IP-keyed rate limit still applies.

There is no "must change password" flag. An earlier version of the
product stored one and documented it, but nothing ever read it, so it
was removed (RFC 115). A password an administrator did not choose is
now the only kind: accounts are created without one, and their holder
sets it through a recovery link.

### Password minimum length

An administrator can raise the minimum password length from *Sign-in
settings*, under *Sign-in* in the console's sidebar, between 12 and
128 characters inclusive — it can never be set below 12, and an
auditor sees the current value but no form to change it. The default
is 12.

This minimum applies to every **new** password — a reset, a
self-service change, an admin-issued recovery link — in whichever
language the page is shown in. It does not apply retroactively: a
password that already satisfies a lower, earlier minimum keeps
working, and is only held to the new minimum the next time it's
changed. Dev mode (`--dev`) always uses 8 regardless of this setting.

Raising it is recorded as a `settings.password_min_len.changed`
audit event naming the old and new values.

### Audit trail

The bulk-revoke action emits a `auth.sessions.bulk_revoke_self`
audit event recording how many sessions were swept. Single-row
revokes do not emit a dedicated event today; the `revoked_at`
column on the row is itself the durable record. If you need
finer-grained accounting, ship the `sessions` table to your SIEM
periodically alongside the audit log.

### What `/me/security` deliberately does **not** do

- Long-form session metadata (browser fingerprint, IP, user
  agent). The session table does not record IP or User-Agent
  today; we'd add it deliberately rather than as a side effect
  of building this page.
- Cross-account view. Admins do *not* get extra rows here — they
  see only their own sessions, like everyone else. The `/admin/`
  pages are the place for cross-account work.

### Things `/me/security/password` deliberately does **not** do

- Require re-MFA. Step-up authentication shipped in RFCs 058–060 and
  gates irreversible and system-wide actions; password change is
  deliberately exempt from it. The session is already MFA-elevated if
  the account requires MFA at sign-in.
- Block re-using the same password. The check would be cheap to add
  (verify-against-old-hash before upsert), but a reuse policy belongs
  with password history, which sui-id does not keep.

## Per-client scope policy

Every client registered on or after v0.6.0 declares an
`allowed_scopes` policy. Requests at `/oauth2/authorize` for scopes
outside the policy are rejected with `invalid_scope`. The default
for new clients is `openid profile email`. Empty means "permit any"
for backwards compatibility with clients registered before the
feature existed.

The policy is editable from `/admin/clients/{id}/edit`. Tightening
takes effect immediately; loosening too. There is no token-issuance
window for a previously-issued code to slip through with a now-
forbidden scope.


## External user sources — LDAP / Active Directory

Configure one or more `[[user_sources]]` blocks in `sui-id.toml` to authenticate
users against an LDAP directory. See [configuration reference](../reference/configuration.md)
for the full field list.

The login cascade is **local-first**: sui-id always checks the local `credentials`
table before consulting LDAP. If the local check returns `InvalidCredentials` *and*
the username is not found locally, the cascade continues to LDAP. A transport
failure from LDAP is logged and the cascade continues — it does not lock out
local-only accounts.

**Operational notes:**

- Users who first sign in via LDAP get a *shadow row* in the `users` table for
  sessions, MFA factors, and audit linkage. No local password is stored.
- An admin cannot reset the password of an LDAP-source user — the reset must
  happen in the upstream directory.
- Disable an LDAP user in the directory to prevent new sessions. Their existing
  sessions continue until they expire; use the admin panel to revoke them early.
- Service account must be read-only (search + bind). Write-back is not supported.

---

## Federated sign-in (upstream OIDC)

### 1. Configure a provider

Add a `[[federation_providers]]` block per upstream identity provider. See
the [configuration reference](../reference/configuration.md#federation_providers-rfc-004)
for every field and the rules startup enforces on each of them — a block
that fails one refuses to start, naming the provider and the field.

**Provision modes:**

- `link_only` (default) — an upstream identity with no existing local link
  is refused with a generic "local account link required" result, now shown
  to the user as a plain message on the login page (RFC 096-B1 stage 6e) —
  but **this release has no self-service linking**: the user cannot create
  that link themselves no matter what they do next. The only way a first
  link comes to exist is an administrator creating the `federation_link` row
  directly, or switching this provider to `provision_on_first_login`. A
  later design may restore self-service linking, with fresh local
  authentication, local MFA, CSRF, a single-use durable intent, and explicit
  approval — no date is set for that.
- `provision_on_first_login` — a local account is created automatically on the
  user's first successful federated sign-in (requires `email_verified = true`
  from the upstream; otherwise the sign-in is rejected). **`email` and
  `email_verified` must be in the ID token itself** — sui-id never calls the
  upstream's userinfo endpoint (RFC 096). Some providers send these only from
  userinfo by default; Duende IdentityServer is one, unless the client sets
  [`AlwaysIncludeUserClaimsInIdToken`](https://docs.duendesoftware.com/identityserver/fundamentals/claims-lifecycle/)
  (default `false`) to `true`.

**Which to choose.** The question is who should be able to create an
account.
- **`provision_on_first_login` admits everyone the upstream can verify.** A
  new user is created enabled, and signed in, on their first visit. That is
  right when the upstream's accounts are all yours, such as a single-tenant
  Microsoft Entra issuer, or when open sign-up is what you want. **With a
  public provider such as Google it means anyone with a Google account**, and
  sui-id has no way to limit it to one email domain.
- **`link_only` admits only users an administrator has linked.** In this
  release that means one database row per user, created directly, before
  that user's first sign-in. That does not scale past a handful of people.

So: if you would not let every account at that upstream sign up, use
`link_only`, and accept its cost. Otherwise `provision_on_first_login`.

Every provider is created disabled. The config file's `enabled` key has no
effect (a block that sets it true logs one warning per boot saying so) —
enabling happens only at **Federation providers** in the admin UI
(`/admin/federation-providers`), next.

### 2. Check and enable

A disabled provider's row offers **Check and enable**. Pressing it has
sui-id contact the upstream right then: fetch its discovery document,
fetch and validate its signing keys, and enable the provider only if
every check passes. Nothing is enabled if any check fails.

**Check only** runs the identical check without enabling anything
afterward — use it to confirm a provider is reachable and correctly
configured before committing to turn it on, or just to re-verify an
already-enabled provider's upstream is still healthy.

**The check is time-bounded.** It captures the provider's configuration
and the live discovery/JWKS data together; enabling (or "Check only"
reporting success) must happen within 10 minutes of that capture, or the
check is refused as stale and must be run again — this guards against
enabling a provider against upstream data that is no longer fresh by the
time you act on it.

### 3. What a refusal means

Every refusal names what to do next, as the admin UI itself shows it:

| Refusal | What it means |
|---|---|
| "This provider no longer exists. Reload the list." | Someone else deleted it. Reload the page. |
| "The provider could not be updated. Try again, and check the server log if it persists." | A storage-layer failure on check, enable, disable, or delete. Try again. |
| "This provider is already enabled. Disable it first to check it again." | You can only check a *disabled* provider. |
| "This provider is still enabled. Disable it first, then delete it." | **Delete** only. A provider must be disabled before it can be deleted. |
| "No `[[federation_providers]]` block names this provider. Add one, then restart sui-id." | The provider's block is gone from the config file. Restore it and restart before checking or enabling. |
| "This provider's trust policy has not been recorded yet. Restart sui-id, and check the server log if it persists." | An internal inconsistency — restart, and if it does not clear, check the log. |
| "The upstream identity provider could not be reached. Check this host's network, DNS, and CA certificates, then check the server log." | A network or TLS problem reaching the upstream, not a configuration mismatch. |
| "The upstream's discovery document was refused. Check the server log for the reason." | The upstream's own `/.well-known/openid-configuration` failed one of sui-id's validation rules; the server log has the specific reason. |
| "The upstream's signing keys were refused, or none of them is usable. Check the server log for the reason." | A problem with the upstream's JWKS; the server log has the specific reason. |
| "The upstream does not accept this provider's client authentication method. Check client_secret_env against the upstream's client registration." | The upstream's discovery document does not list the auth method this provider's configuration implies (confidential vs. public client). |
| "The upstream does not sign with any algorithm this provider accepts. Add one it supports to id_token_algs, then restart sui-id." | No overlap between `id_token_algs` and what the upstream's discovery document advertises. |
| "The provider changed while the check was running. Run the check again." | Someone edited the provider mid-check. Run the check again. |
| "The provider changed since the check. Run it again." | The provider changed between a successful check and enabling it. Run the check again. |
| "The check is more than 10 minutes old. Run it again." | The freshness window above expired. Run the check again. |
| "Your identity confirmation expired while the check ran. Confirm it again, then run the check again." | Your admin step-up confirmation lapsed mid-check. Re-confirm, then retry. |
| "A `[[federation_providers]]` block still names this provider. Remove it and restart sui-id first, or it would be created again on restart." | **Delete** only: the provider is still configured. Remove the block, restart, then delete. |

### 4. Change a provider

Editing a trust field — `issuer`, `client_id`, `client_secret_env`,
`scopes`, `provision_mode`, `allowed_origins`, or `id_token_algs` — in the
config file applies on the next restart, and **disables the provider**
until it is checked again (step 2); the server logs a warning naming the
provider and exactly which fields changed. `display_name` is not trust
policy: it is reconciled on every boot without disabling anything.
Reordering `scopes`, `id_token_algs` or `allowed_origins` is not a change
— they are compared by meaning, not by text.

### 5. Disable, remove from configuration, or delete

- **Disable** (the enabled provider's own row, admin UI) stops federated
  sign-in through it immediately — sign-ins in progress end, and linked
  users keep their links. Use this for a temporary pause; re-enabling
  needs a fresh check (step 2) either way.
- **Remove the `[[federation_providers]]` block from the config file**,
  then restart: sui-id disables the provider automatically, on the same
  boot, keeping its existing federation links. Use this to take a
  provider out of service from the configuration file alone, without the
  admin UI. It is also the required first step before deleting it.
- **Delete** (admin UI) permanently removes the provider row and cascades
  its federation links, and through them their pending MFA continuations
  — linked users themselves are kept. Delete requires the provider to be
  both disabled and unconfigured (no matching block). So remove its block
  and restart first, which also disables it; delete second. Disabling
  alone is not enough: a provider whose block remains would be created
  again on the next restart.

### 6. Unlink a user (from that user's own admin page)

An administrator can unlink one user from one federation provider. This
ends that user's ability to sign in through that provider; it does
**not** end any session already open through it, or any token already
issued to an application — sessions do not record how they were opened.
To end those, disable the user's account instead (also on that user's
page), which revokes both. **This cannot be undone in this release**:
there is no self-service or administrator action that re-links a user,
so the confirmation is marked irreversible. ("This link no longer
exists; reload the page." means someone else already unlinked it.)

### 7. Audit events

Every state change above writes an audit event — see the [audit-event
reference](../reference/audit-events.md)'s "Federation provider
configuration events" and "Federation events" sections for the complete
list, including which ones have no actor (startup reconciliation) and
which carry a step-up record (every administrator action above).

**Security notes:**

- The upstream access token is used only to fetch user claims and is then
  discarded — it is never persisted.
- Local MFA (TOTP / passkey) is always enforced after a federated sign-in. The
  upstream's own MFA assertion is never accepted as a substitute.
- Email collision protection: if a federated identity asserts an email that
  already belongs to a local user with no link to this provider, the sign-in
  is denied and an audit event `auth.federation.takeover_blocked` is emitted.

---

## Prometheus metrics

Enable the metrics endpoint in `[server]`:

```toml
[server]
metrics_enabled     = true
metrics_listen_addr = "127.0.0.1:9091"   # Restrict to internal interface.
```

With `metrics_listen_addr` set, point your scraper at that private
address, not the main listener -- `GET /metrics` on the main listener
answers 404 unconditionally, even with a valid token; it never falls back
there. Leave `metrics_listen_addr` empty to keep `/metrics` on the main
listener instead.

Issue or rotate the bearer token:

```sh
sui-id admin metrics-token rotate --config sui-id.toml
```

The endpoint `GET /metrics` accepts either an admin session cookie or
`Authorization: Bearer <token>`. No credential → 401. The token is stored
hashed; if you lose it, rotate a new one.

**What is exposed:** counters for sign-in attempts, passkey sign-ins, token
issuance and revocation, MFA enrolment, recovery-code use, forgot-password
requests, audit appends, and email outbox enqueues and failures; gauges for
active sessions and active and retired signing keys; histograms for HTTP
latency and Argon2id verification time. The catalogue is fixed in
`crates/sui-id-store/src/metrics.rs`. No user IDs, email addresses, client
IDs or IP addresses appear in metric labels.

---

## Dynamic client registration (RFC 7591)

Third-party applications can self-register via `POST /oauth2/register` using
an initial-access token:

```sh
sui-id admin registration-token issue --config sui-id.toml \
  --max-uses 1 --note "Acme Corp onboarding"
```

Dynamically-registered clients start **disabled**. An administrator must enable
them in the admin panel before they can obtain tokens. This is intentional —
operators review third-party registrations before granting access.

See the [OIDC API reference](../reference/oidc-api.md#dynamic-client-registration-rfc-7591)
for the request/response format.

---

## Auditing dependencies for known vulnerabilities

sui-id pins its dependency tree via `Cargo.lock`. New advisories
against pinned versions of those dependencies happen all the time,
and the only way to find out about them quickly is to scan the lock
file against the [RustSec advisory database](https://rustsec.org/).

The tool for this is [`cargo-audit`](https://crates.io/crates/cargo-audit):

```bash
cargo install --locked cargo-audit
cd /path/to/sui-id-source
cargo audit
```

The output flags two categories:

- **Vulnerabilities** — a published advisory whose `patched` versions
  do not include the version locked in `Cargo.lock`. These need
  attention. The fix is usually `cargo update -p <crate>` to pick up
  the patched version, then rebuild and redeploy. If the patched
  version requires a major-version bump that breaks downstream
  callers, consult the CHANGELOG before upgrading.
- **Warnings** — informational advisories: most commonly a
  dependency that has been **unmaintained**. Not directly
  exploitable; prompt to consider migrating off the crate over time.
  These do not need to block a deployment.

The upstream project runs the same scan in CI on every push and on a
weekly schedule, so contributors see results immediately. Operators
who build their own binary should run `cargo audit` as part of their
pre-deploy checklist — at minimum, before each upgrade.

If a freshly-disclosed CVE affects a dependency you're already
running and you cannot upgrade right away, the next-best step is to
isolate the deployment (firewall, IP allow-list) until the patched
build ships.

## Upgrading

For now, sui-id is pre-release: take a backup, replace the binary, and
restart. If a release ever requires a destructive migration, the
`CHANGELOG.md` entry will say so explicitly.

### v0.29.10 — pre-flight required for boolean CHECK constraints

Migration 0022 adds `CHECK (col IN (0, 1))` constraints to five tables
(`users`, `credentials`, `clients`, `signing_keys`, `user_totp`) and the
`clients.confidential ↔ secret_hash` consistency CHECK.

Unlike migration 0021 (which was safe with no pre-flight requirement),
**migration 0022 will abort if any existing row has a boolean value outside
{0, 1}**. This is deliberate: rather than silently converting a bad value
(which could re-enable a disabled user), the migration fails so the operator
can review and correct the data manually.

Run the pre-flight script before upgrading:

```bash
sqlite3 /path/to/sui-id.db < docs/operators/preflight-0022.sql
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

### v0.29.8 — bugfix for v0.29.7 data-loss on upgrade

**If you deployed v0.29.7, do not run its migration 0021 against a production
database.** Migration 0021 in that release deletes all credentials, sessions,
refresh tokens, and MFA registrations for existing users (see root-cause analysis
in CHANGELOG). Instead:

1. Roll back to v0.29.6 (restore from backup if you already applied 0021)
2. Upgrade directly to v0.29.8

v0.29.8 ships a corrected migration 0021. It is safe to apply to any database
at schema version 0020 (v0.29.6). No pre-flight checks are required beyond the
standard backup recommendation.

The migration adds:
- `idx_signing_keys_single_active` partial unique index (at most one active signing key)
- `consents` table redesign with proper FK constraints
- `idx_sessions_user_active_alive` index on sessions

Boolean CHECK constraints (`is_admin IN (0,1)`, etc.) and the `clients` confidential/
secret_hash consistency CHECK are **deferred** to a future release. They were removed
from this migration to fix the data-loss bug. The pre-flight SQL in
`docs/operators/preflight-0021.sql` remains useful for diagnostics but is no longer
a required step before upgrading.

---

### v0.29.7 — RETRACTED (data-loss bug)

> **Do not upgrade to v0.29.7.** See v0.29.8 for the fix.

Migration 0021 in v0.29.7 used `PRAGMA foreign_keys = OFF` inside a transaction.
SQLite treats this PRAGMA as a no-op in transaction context, so `DROP TABLE users`
triggered `ON DELETE CASCADE` on all child tables. The following tables were wiped:

- `credentials` (users could no longer log in)
- `sessions`
- `refresh_tokens`
- `user_totp` (MFA registrations lost)
- potentially `user_webauthn_credentials`, `password_reset_tokens`, and others

The pre-flight section below (for v0.29.7) is retained for reference but is no
longer relevant if you upgrade directly to v0.29.8.

---

### ~~v0.29.7~~ — pre-flight checks required for schema hardening (retracted)

Migration `0021` rebuilds five tables (`users`, `credentials`, `clients`,
`signing_keys`, `user_totp`) and adds CHECK constraints. If any existing
row violates a constraint (unusual boolean values, inconsistent
`confidential` / `secret_hash`, or multiple active signing keys), the
migration will **fail** and sui-id will refuse to start until the data is
repaired.

Run the pre-flight script before upgrading:

```bash
sqlite3 /path/to/sui-id.db < docs/operators/preflight-0021.sql
```

All queries must return empty or zero results. See the script at
`docs/operators/preflight-0021.sql` for repair instructions.

The `consents` table is dropped and rebuilt (no production data should
exist there yet; it has no consumers until RFC 008 lands).

The signing key rotation order is also reversed in this release: the
existing active key is retired *before* the new one is inserted (both
in one transaction). This is invisible to callers but means any manual
direct-SQL rotation done against a pre-0.29.7 instance may need to be
revised if you bypassed the admin UI.

---

### v0.29.6 — pre-flight check required if duplicate emails exist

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
the admin panel while on the current version.

All other changes in 0.29.6 (migration `0019`: `auth_codes` FK
constraints and `refresh_tokens.token_hash`) are safe to apply without
any pre-flight check. The `auth_codes` table is rebuilt by the
migration; any rows outstanding at upgrade time are at most 60 seconds
old and can safely be discarded (users will be asked to log in again
for in-flight OIDC flows).

## Further reading

- [the deployment guide](deployment.md) is a chronological install
  walkthrough — useful when setting sui-id up for the first time on
  a new host.
- [`docs/threat-model.md`](https://github.com/nabbisen/sui-id/blob/main/docs/threat-model.md) describes what sui-id defends
  against, what it does not, and what assumptions an operator must
  uphold for the design to work.
- [the OIDC API reference](../reference/oidc-api.md) is the corresponding
  guide for developers integrating an application against a sui-id
  instance.
