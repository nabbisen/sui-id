# RFC 106 — Backup restore fails closed

**Status.** Implemented (v0.101.0)
**Closure reviewed on.** 2026-12-27, on the architect's [closure assessment](../handoffs/106-backup-restore-hardening/closure-assessment-2026-12-27.md) and the [tests that followed it](../handoffs/108-client-confirm-screens/closure-tests-accepted-2026-12-27.md).
**Closure approved by.** `@nabbisen`, 2026-12-23, accepting this RFC with its closure prerequisites (*Approved by*, below).
**Closure evidence.** The [closure assessment](../handoffs/106-backup-restore-hardening/closure-assessment-2026-12-27.md), condition by condition, and the [record of the tests](../handoffs/108-client-confirm-screens/closure-tests-accepted-2026-12-27.md), which shows each open condition held. Released in `0.101.0`; the tests came after it and change no shipped code.
**Accepted on.** 2026-12-23
**Approved by.** `@nabbisen`, 2026-12-23, on the [`0.101.0` scope](../handoffs/108-client-confirm-screens/cycle-and-0.101.0-scope-2026-12-23.md) §7: *"Accepted as recommended. Verify carefully it matches my fundamental philosophy."*
**Independent design review.** [Design review record](../handoffs/106-backup-restore-hardening/design-review-2026-12-23.md): `@nabbisen`, who authored none of it, decided on the scope. The corrections made after the decision are the architect's own check, and are not independent of the author.
**Implementation owner.** The implementation role, through a dispatch for each stage.
**Security review.** Required. It decides what may replace the database and the master key.
**Design prerequisites.** None.
**Implementation prerequisites.** This RFC Accepted (2026-12-23), and a stage dispatch.
**Closure prerequisites.** Each row of §4 is held by a test that a named mutation makes fail. Released.
**Tracks.** Operational integrity. Found by the backup move's equivalence record (F1, F2, F3, F5, K23), and by the measurements of 2026-12-23.
**Touches.** `crates/sui-id-store/src/backup/`, `crates/sui-id/src/cli/`, `crates/sui-id/tests/e2e/backup_checks.rs`, `docs/src/guides/operators/backup-and-restore.md`, `docs/src/guides/deployment.md`.
**Accountable owner and approver.** `@nabbisen`.
**RFC author / architect.** The architect role.
**Handoff.** [`../handoffs/106-backup-restore-hardening/README.md`](../handoffs/106-backup-restore-hardening/README.md)

**In one sentence:** if `verify` passes, `restore` works; and when `restore` says it is done, the database is whole and on
disk.

## §1: what is already done

F1 (an archive with no manifest) was closed by RFC 112. F3's check of the master key was closed by RFC 150. This text
replaces the outline that stood here while the RFC was Proposed.

## §2: what is wrong in `0.100.0`

| | Defect | Evidence |
|---|---|---|
| **B1** | `verify` passes an archive that `restore` refuses | an archive in a newer format: `verify` exits 0 with a tick |
| **B2** | `restore` installs a damaged database that `verify` refuses | a damaged index page: `restore` exits 0 |
| **B3** | **`restore --force` after a crash corrupts the database it restores.** The old database's write-ahead log stays beside the new file, and SQLite applies it | the server was killed, then the backup restored. `restore` exits 0. The database is then *"malformed"*, and **the server starts on it**. Control: with the old log removed first, the same restore passes its integrity check |
| **B4** | a failed write to disk is ignored | read, not run: `sync_all().ok()` in `run_backup` and `write_atomic`; the directory is never synced |
| **B5** | a directory that cannot be created is reported as something else | *"creating temp file … Not a directory"* |
| **B6** | the envelope's magic check cannot be reached | read (K23) |

**B3 is the worst.** A crash is exactly when an operator restores.

## §3: the design

- **D1. One set of checks.** `verify` and `restore` call the same function: the format, the schema, the key's form, the
  key against the database's own sentinel, and SQLite's integrity check. Neither has a check of its own about the
  archive. Archives from before `0.13`, which have no manifest, still restore under RFC 112's rule.
  - What only `restore` can know stays there: whether files exist already, and a key given in the environment.
- **D2. Nothing is replaced until everything is checked and staged.** The new database and the new key are written beside
  their targets and synced first. Only then is anything replaced.
- **D3. The new database never meets the old one's log.** The old database's `-wal`, `-shm` and `-journal` files are
  removed after staging and before the new file takes its place.
  - Without `--force`, one of these files with no database beside it is refused, as an existing database is.
  - **Cost, stated:** a restore interrupted at that moment leaves the old database without its last writes. The operator
    had asked to replace it, and running the command again completes it. The error says so.
- **D4. "Done" means on disk.** A failed sync is an error, for the file and for its directory, when creating a backup and
  when restoring one.
- **D5.** A directory that cannot be created is named, with the system's reason.
- **D6.** The unreachable check is removed. `is_encrypted` is the one check.
- **D7. Every refusal says what was found, that nothing was changed, and what to do next.** For a damaged archive, that is
  to try an earlier backup. There is no option to install a damaged database.
  - **Cost, stated:** a person whose only backup is damaged can no longer have sui-id install it. The guide says that a
    plain archive is a tar file, so its database can be taken out and examined with SQLite's own tools.

## §4: what must be held

| | Condition |
|---|---|
| R1 | For each check in D1, an archive that fails only that check is refused by both commands, with the same message |
| R2 | A refused restore leaves every existing file byte for byte as it was |
| R3 | After a server is killed with writes still in its log, `restore --force` gives a database that passes the integrity check and holds the backup's rows. The test first shows that the log was not empty |
| R4 | With an injected failure of a file sync, or of a directory sync, both `backup create` and `restore` exit non-zero |
| R5 | A valid archive of each supported kind still restores: plain, encrypted, without a manifest, key in a file, key in the environment |
