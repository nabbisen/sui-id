# Backup and restore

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

`backup verify` and `backup restore` run the same checks on the archive
(format, schema, the key's own form, the key against the database's own
sentinel, and a SQLite integrity check) — a damaged archive is refused
by both, with the same message, before `restore` would have written
anything. There is no way to make `restore` install a damaged database;
if `verify` reports a failed integrity check, the backup itself is not
usable — try an earlier one.

`verify` passing does not, by itself, guarantee `restore` will succeed:
`verify` never looks at the destination, so it cannot see a database
already there (`restore` refuses that without `--force`). It checks the
key in the archive, not a different one set in `SUI_ID_MASTER_KEY` when
you restore.

### Restoring

To restore, point `sui-id backup restore` at the tarball. Run it as the account
the service runs as (`sudo -u sui-id …` in the [deployment
guide](../deployment.md#9-backups)): restored files belong to whoever ran the
command, and the service cannot open files that belong to `root`.

```bash
# plain backup
sui-id backup restore --from /var/backups/sui-id-2026-04-25.tar \
                       --config /etc/sui-id/sui-id.toml

# encrypted backup
sui-id backup restore --from /tmp/backup.tar.enc --decrypt \
                       --config /etc/sui-id/sui-id.toml
```

By default `backup restore` refuses to overwrite an existing database or
key file at the destination paths. Pass `--force` to replace them —
the common case, since a host being restored onto almost always has a
database there already (a fresh host has nothing to overwrite, so
`--force` is not needed for that case specifically).

Restoring is staged and synced before anything existing is touched: the
new database and key are written and synced beside their targets first,
then the old database's `-wal`/`-shm`/`-journal` files are removed, then
the staged files are renamed into place. A failure before that removal
step changes nothing — the error says so. A failure during or after it
means the destination is partially replaced; the error says what to do:
run the same `backup restore` command again (with `--force`), which
resumes and completes it.

**Stop the server first.** Since `0.94.0`, `backup restore` takes the
same liveness lock a rotation does (see
[Rotating the master key](master-key.md#rotating-the-master-key)) and
refuses, before reading the source or prompting for a passphrase,
while anything else has the database open — the server, or any other
sui-id command. `--force` does not override this.

**Restoring right after a crash is safe.** If sui-id was killed (a
hard power loss, `kill -9`) rather than stopped cleanly, its database
directory can still hold a `-wal` file with writes SQLite has not yet
folded into the main file. `backup restore` removes the directory's
old `-wal`, `-shm` and `-journal` files before the restored database
takes their place, so that old log is never replayed onto the new
file. Restoring without `--force` over such a directory, with no
database file present but a `-wal`/`-shm`/`-journal` left over, is
refused rather than silently proceeding onto an unrelated log.

Backups produced by sui-id v0.12.x and earlier (no `MANIFEST.json`)
are still accepted by v0.13+ restore — the manifest checks (format and
schema version, as the manifest itself claims them) are skipped in
that case, since there is no manifest to claim anything. The database's
own recorded schema version, the key's own form, the key against the
database's own sentinel, and the SQLite integrity check are not
manifest checks and still run. Upgrade-time recommendation: take a
fresh backup with the new binary, which will write the manifest.

### Migrating to a new host

The recommended migration sequence is:

1. **Stop sui-id on the old host**, and do not start it there again.
   Anything it wrote after the backup in step 2, such as a new session
   or a renewed refresh token, would be missing on the new host. Sign-in
   is unavailable from here until step 7 is done.
2. **On the old host**: `sui-id backup create --to /tmp/migration.tar.enc --encrypt`
3. **Transfer the file** to the new host through whatever channel is
   most convenient. Send the passphrase through a different channel.
4. **On the new host**: install the same (or newer) sui-id version,
   prepare `/etc/sui-id/sui-id.toml`, then run
   `sui-id backup verify --from /tmp/migration.tar.enc --decrypt`
   to confirm the file is intact and the schema version matches what
   the new binary expects.
5. **Restore** with `sui-id backup restore --from /tmp/migration.tar.enc --decrypt`,
   run as the account the service runs as. Restored files belong to
   whoever ran the command, and nobody else can open them. The
   [deployment guide](../deployment.md#9-backups) shows the commands.
6. **Start the new sui-id**. Migrations run automatically on first
   boot if the new binary is a newer version than the old one.
7. **Cut DNS / load balancer** to the new host. The old refresh
   tokens, sessions, and signing keys all carry over, so nobody has to
   sign in again because of the move.
8. **Securely destroy the migration archive** on both sides.

> **Be careful where the tarball ends up.** A plain backup contains
> the master key. An encrypted backup contains nothing useful
> without the passphrase, but anyone who has both has the master key.
> Treat backups the same way you treat the key file itself.
