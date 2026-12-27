# Three findings: sui-id's exposure (fixed in `0.101.0`)

**Written.** 2026-12-27, by the architect.
**Status.** **Fixed in `0.101.0`**, published 2026-12-27 (UTC): the tag `0.101.0` at `be59a3a5`, publish run `52028492755`.
**Every release from `0.3.0` to `0.100.0` is affected by at least one of these: upgrade.**
**Disclosure.**
- Held outside the repository under `.github/SECURITY.md` until the fixes were published.
- `0.101.0`'s CHANGELOG and the fix commits described the mechanism only, with two slips. Test text on two pushed work branches named the effect of the first finding and the class of the third. Neither said who could cause it or how. The first text never reached `main`.
- Published here after `0.101.0`, with each finding and its dispatch: [1](finding-mail-refusal-text-2026-12-23.md), [2](finding-backup-temporary-copies-2026-12-23.md), [3](finding-access-log-query-2026-12-24.md).
- No GitHub security advisory was opened. `.github/SECURITY.md` does not issue one by default.

| | Releases | Who | Rated |
|---|---|---|---|
| [1. A mail server's refusal stops sui-id](#1-a-mail-servers-refusal-stops-sui-id) | `0.33.0` to `0.100.0`, with mail set up | the mail server, or someone on the path to it | Medium |
| [2. Backup commands' temporary copies can be read by other local accounts](#2-backup-commands-temporary-copies-can-be-read-by-other-local-accounts) | `0.3.0` to `0.100.0` | another account on the same host | Medium |
| [3. The access log records whole addresses](#3-the-access-log-records-whole-addresses) | `0.29.4` to `0.100.0`, with two settings changed | someone who can read the log | Low |

## 1. A mail server's refusal stops sui-id

When a mail server refuses a message, sui-id stores the reason, cut to 200 bytes. If the cut fell inside a character of more than one byte, the whole server process ended, not only the mail.

- **English text cannot cause it.** A refusal in Japanese, for example, can: measured, two of the three possible alignments ended the process.
- **It can repeat.** By reading, not run: the failed attempt was not counted, so a server started again could meet the same refusal and end again.
- **Who:** the mail server itself, even with nobody meaning harm, or someone on the path before encryption starts. Not a remote caller: an unusual address typed into a form is refused earlier, with English text.
- **What it affected:** availability only. No message, credential or account was exposed.
- **The fix:** the text is cut between characters. The attempt is counted, and the queue goes on.
- **If you cannot upgrade at once:** if sui-id stops soon after sending mail, turn mail off, or set the mail server to answer in English.

## 2. Backup commands' temporary copies can be read by other local accounts

`backup create`, `backup verify` and `backup restore` each write a temporary copy of the database under the system's temporary directory. The directory and the copy had the system's default modes, which usually let every local account read them while the command ran.

- **What the copy holds:** the whole database, with names, addresses, password hashes, sessions and the audit log. The master key is not in it, so the values sealed with that key stay sealed.
- **An encrypted backup did not help:** `verify` and `restore` wrote its database there decrypted.
- **A copy could stay behind** if the command was killed.
- **Who:** another account on the same host. Not a remote caller. On a host with no other accounts, nobody gains by it.
- **The fix:** the directory is created with mode `0700` and its files with `0600`, and both are removed on every exit that is not a kill.
- **What to do after upgrading, on a host that other people or services use:** look for copies left behind with `ls -ld ${TMPDIR:-/tmp}/sui-id-backup-*`, and remove them once no backup command is running. If you think an account read one, treat it as a copied database: end the sessions, and have people change their passwords.
- **If you cannot upgrade at once:** run the backup commands with `TMPDIR` set to a directory that only the `sui-id` account can open.

## 3. The access log records whole addresses

With `[log] access_log = true` **and** a filter that shows `tower_http` at debug level, each request's line held its whole address, with the part after `?`. That part can hold a value meant to be used once, such as the first-run setup token, or the code a federated sign-in comes back with.

- **Not in the default configuration.** Both settings have to be changed. `sui-id dev` turns the first on.
- **Who:** someone who can read that log. A setup token is no use after the first setup, and a code is used once, at once.
- **The fix:** the line holds the method, the path and the version. Nothing after `?` is written.
- **If you cannot upgrade at once:** leave `access_log` off, or keep `tower_http` out of the filter.

## How they were found and measured

- Found by the architect on 2026-12-23 (1 and 2) and 2026-12-24 (3), while preparing `0.101.0`'s stages.
- Each was measured on `0.100.0`'s code or a commit just after it: the first with the real queue and a local mail server, the second by tracing `backup create` and `backup verify`, the third with a marked request. `backup restore`, and the federated code in the third, were read and not run.
- The first affected releases were read from the tags, not run.
- Tests hold each fix, and undoing it makes them fail.
