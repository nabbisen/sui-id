# The master key

The master key is a 32-byte secret that seals the secrets in the database. sui-id
looks for it in this order:

1. `SUI_ID_MASTER_KEY` environment variable, base64-encoded.
2. The `key_file` path from config.
3. If neither is present **and the database has never been sealed**,
   sui-id generates a fresh key, writes it to the `key_file` path with
   permissions `0600`, and logs a warning.

**The key is not stored in the SQLite file.** This is the whole point of the
arrangement: an attacker who gets only the database file cannot decrypt
refresh tokens or signing-key material.

**There is no page for it in the setup or in the console**, on purpose: the server needs the key before
it can show any page.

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

`sui-id backup create` and `sui-id backup restore` treat a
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
rotation isn't supported. Since `0.94.0`, forgetting is caught: sui-id refuses to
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
federation two-factor authentication challenge's continuation state, and a federation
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
