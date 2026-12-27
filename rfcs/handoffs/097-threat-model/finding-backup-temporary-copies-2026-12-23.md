# Held: the temporary copies made by the backup commands can be read by other local users

**Written.** 2026-12-23, by the architect. **For** the implementation role.
**Release** `0.101.0`. **Held outside git** under `.github/SECURITY.md`. Nothing tracked names it until `0.101.0` is published.
**Whose turn it is:** the implementation role's, **with stage 2 of `0.101.0`** (RFC 106), as its own commit on that branch.

## §1: the finding

`tempfile_dir` (`crates/sui-id-store/src/backup/ops.rs:807`) creates its directory with the default mode, under the system's temporary directory. The
copies inside it get the default mode too. **Measured** by tracing the `0.100.0` code with umask `022`:

| Command | Directory | File |
|---|---|---|
| `backup create` | `0755` | `sui-id.sqlite`, a full copy of the live database, `0644` |
| `backup verify` | `0755`, twice | `schema-check.sqlite`, `verify.sqlite`, `0644` |
| `backup restore` | by reading: the same helper | `schema-check.sqlite`, `restore-key-check.sqlite` |

- For as long as the command runs, any local user can read the whole database: names, addresses, password hashes, sessions, the audit log. The
  master key is not in these copies, so sealed values stay sealed.
- With an encrypted archive, `verify` and `restore` write its database there **decrypted**.
- If the process is killed, the copy stays. After an ordinary failure an empty directory stays (measured, twice).
- **Who:** another local account on the host. No remote caller. The deployment guide's daily cron job makes the moment predictable.
- **First affected release:** `0.3.0` (`ddb504a6`), the first with backups.
- **Rating:** likelihood Low (a dedicated host has no such account), impact High: **Medium**.

## §2: the fix

1. The directory is created with mode `0700` **at creation** (`DirBuilderExt::mode`, and `create`, not `create_dir_all`, for the last part). Never by a later
   `chmod`. An existing directory is an error.
2. Files in it are created `0600`.
3. The directory is held by a value that removes it when dropped, so that every early return cleans up.

Stage 2 brings the staged copies together in one function, so do this commit after its commit 1.

## §3: tests

1. For each of the three commands, the directory's and files' modes **while they exist**. Take them inside the helper, or through stage 2's injection point,
   with the test's umask at `022`. A check afterwards proves nothing.
2. After a failure of each command, nothing is left in the temporary directory.

**Mutations:** the mode removed; the cleanup removed.

## §4: disclosure

- Commit, CHANGELOG, test names and comments state the mechanism only: *"Backup commands: temporary copies are created with mode 0600 in a directory
  with mode 0700"*. No *readable*, *other users*, *exposed* or *leak*.
- **Reread `git diff --cached` against this list before the first commit.** After a push there is no correction.

## §5: the return

To `.git-exclude/review-requests/0.101.0-held-backup-temporary-copies-<date>.md`.
