# Changelog

All notable changes to sui-id will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

**Fixed:** nine admin-console controls that could not actually complete the action they offered;
three settings pages that offered an auditor a control they could never use; a passkey-registration
offer that could not work on an IP-address issuer is now refused with a plain error; a breach check
that could not run is now recorded as such; a stored SMTP error text is shortened at a character
boundary; an error page, the `X-Request-Id` header and the log now name the same request; the
sign-in page says when a form was not saved; `backup verify` and `backup restore` now run the same checks, in the same order, so a
backup that verifies also restores, and one that fails to verify is never installed; restoring
right after a crash no longer corrupts the restored database; a failed write or directory sync
during a backup or restore is now an error instead of being silently ignored; every refusal that
means the backup's own content cannot be trusted now says so in one form, for both commands; an
archive of a database that was never migrated is now refused by all three backup commands, rather
than verifying cleanly and letting a forced restore silently replace real data with nothing; a link
on an information or warning tint now clears AAA contrast in dark mode; several groups of controls
that sat under the 44px touch-target floor now meet it; the account page's tabs no longer show a
one-pixel scrollbar; the sign-in page's "Forgot your password?" link no longer 404s on a server
without mail; *Reset two-factor* is now offered to a person who holds only a passkey.
**Changed:** a signed-out visit to a bare `/` or an unauthenticated redirect now carries the page
you asked for back to you; "admin console" and "two-factor authentication" are each named the same
way everywhere; the 403 page and every unmatched or malformed request now answer truthfully for
who and what they are; a directory or federated sign-in without a second factor now lasts 12 hours,
not 24.
**Security:** backup commands' temporary copies are created with mode 0600 in a directory with
mode 0700.

### Fixed

- **Disabling or enabling a client from the admin console now works.** Its button has posted
  without the confirmation `clients_set_disabled` has required since `v0.45.0` (RFC 058/060); it
  now opens a confirm screen first, like every other dangerous operation (RFC 108 C1).
- **Client secret rotation has an admin-console control for the first time.** `v0.45.0`'s own
  confirm-screen requirement never shipped a button for the route. The app's edit page now has a
  *Rotate secret* control, through its own confirm screen (RFC 108 C1).
- **Rotating the signing key from the admin console now works.** Its form has posted without the
  confirmation `signing_keys_rotate` has required since `v0.45.0`; it now goes through the existing
  confirm screen (RFC 108 C2).
- **"Sign out all other sessions" works again.** An unread `current_session` field left the action
  showing an error, since `v0.95.0` (RFC 108 C3).
- **A stale step-up on "Sign out all other sessions" returns to the sessions tab**, not the
  overview tab, since `v0.98.0`'s typed `StepUpTarget` (RFC 154 F1/F7) named the wrong path for it
  (RFC 108 C3).
- **Four more settings could not actually be weakened from the admin console, since `v0.99.0`.**
  Turning off or raising the idle timeout, turning off or raising the concurrent session cap,
  lowering the minimum password length, and relaxing the breach check each end in a confirmation
  page whose form sends `_confirmed`; the four handlers read the field as `confirmed`, so the
  button that mattered always answered 400 (RFC 108 C9).
- **An auditor no longer sees a *Save* or *Send test email* control they could never use.** The
  *Basic*, *Security* and *Email* tabs offered one anyway, and each always answered 403 (RFC 108
  C9).
- **SMTP: a stored error text is shortened at a character boundary.**
- **Registering a passkey is refused with a plain error, not a server error, on an issuer whose
  origin is a bare IP address** — `webauthn-rs` itself rejects an IP relying-party id; sui-id now
  checks first, and the passkeys page stops offering the control where it can never work (RFC 108
  C7).
- **A breach check that could not run is recorded as such**, not folded into "checked, not
  breached": a non-2xx response from the breach-check service (a rate limit, an outage page) is no
  longer handed to the parser, and a password reset let through on the fail-open policy records
  `hibp=unavailable`, distinct from `hibp=warned`.
- **An error page, a JSON error, the `X-Request-Id` header and the log now name the same request.**
  The page showed an ID that was in no other place, and under load a log line could carry other
  requests' IDs as well, or none (RFC 109).
- **The sign-in page says when a form was not saved** because you were no longer signed in, and says
  that you are signed out after you end the session you are using (RFC 108).
- `redact_smtp_error`'s own doc comment claimed it stripped password- and token-shaped text from a
  stored SMTP error; it never has. The comment now says only what the function does (RFC 108
  commit 3).
- **`backup verify` and `backup restore` now run the same checks, in the same order**: format,
  schema, the key's own form, the key against the database's own sentinel, and a SQLite integrity
  check. Before, `verify` accepted an archive in a newer format that `restore` refused, and
  `restore` would install a damaged database that `verify` would have refused (RFC 106 D1).
  `verify` now also prints a tick for the key only once it has actually been checked against a
  sentinel, the same as `restore` already reported.
- **Restoring right after a crash no longer corrupts the restored database.** The destination
  directory's old `-wal`, `-shm` and `-journal` files are now removed before the restored database
  takes their place — before this fix, SQLite would replay the *old* database's unfinished writes
  onto the *new* one (RFC 106 D3). Without `--force`, one of these files with no database beside it
  is now also refused, rather than silently left for the next SQLite connection to apply.
- **A failed write or directory sync during `backup create` or `backup restore` is now an error.**
  Before, `sync_all()`'s result was discarded, and neither command ever synced the directory it
  wrote into — both could report success with data that was never durable. A partial file left by
  a failed `backup create` is now removed, so it does not block the next attempt; `backup create
  --to` with a bare file name (no directory part) now syncs the current directory too, rather than
  skipping that sync entirely; and a `restore` that staged a database before failing to stage the
  key now removes the database it already staged, rather than leaving it beside the destination
  (RFC 106 D4).
- **A directory that cannot be created during a backup or restore now names the directory and the
  system's own reason**, rather than surfacing as an unrelated "creating temp file" error naming
  the wrong path (RFC 106 D5).
- **The restore's own database and key file are refused as `--key-to-file`'s target even when it is
  spelled differently from either, and a configuration that names the same file for both is refused
  too, not only when `--key-to-file` is given** — before, the key was written over the restored
  database (RFC 106 commit 2, fix round 1 F1).
- **Every refusal that means the backup's own content cannot be trusted — a database that cannot be
  opened or read, a garbled key entry, an unreadable or failed integrity check, or an archive that is
  empty, cut off or malformed — now says so in one form, in both commands**: *"This backup is
  damaged: \<what was found>. Try an earlier backup."* Before, some of these (a corrupt database, in
  particular) surfaced as a bare SQLite error with no indication of what to do about it (RFC 106 D7,
  fix round 1 F5, fix round 2 G2).
- **A restore's refusal is no longer printed twice** — once as the message, once again under
  *Caused by* (RFC 106 fix round 1 F3).
- **An archive of a database that was never migrated — version 0, nothing in it to back up — is now
  refused by `backup create`, `backup verify` and `backup restore`.** Before, such an archive
  verified cleanly, and a forced restore of it silently replaced a real database with an empty one;
  a nightly backup job run against a database that failed to come up could keep "succeeding" while
  the retention policy deleted the last good backups underneath it (RFC 106 fix round 2 G1).
- Removed a check for a mismatched encrypted-envelope magic that could never be reached — the only
  caller already compares the same bytes beforehand (RFC 106 D6).
- **A link on the information or warning tint now clears AAA (7:1) contrast in dark mode.** The two
  tints darkened slightly; the link keeps its own colour (RFC 144).
- **Several groups of controls now meet the 44px touch-target floor**: the account menu, the account
  page's tabs, the dashboard's range tabs, the setup page's language buttons, *Getting started*'s
  list items, and a checkbox drawn with its label (RFC 144).
- **The account page's tabs no longer show a one-pixel scrollbar** (RFC 144).
- **The sign-in page's *Forgot your password?* link no longer leads to a 404 on a server without
  mail**, which is every new one. The link now shows only while mail is on; otherwise the page says
  *"Forgot your password? Ask an administrator for a recovery link,"* which works without mail (RFC
  108).
- ***Reset two-factor* is now offered to a person who holds only a passkey.** Their page asked
  only whether they had an authenticator app; a person who lost their only passkey, and held no
  TOTP, could not be helped from the console even though the reset itself already removes passkeys
  too (RFC 108).
- **`[log] format = "json"` now holds when `[log] file` is set.** Setting `file` silently turned JSON
  off, on standard output and in the file. A collector that reads JSON received plain text, and the
  alert the logging guide shows for a broken audit chain found nothing.
- **The plain-text log file holds no colour codes.** They sat between `request_id=` and its value, so
  a search of the file for one request found no line.
- The configuration reference named the log files `sui-id.YYYY-MM-DD.log` and said the log goes to
  standard error. The files are `sui-id.log.YYYY-MM-DD`, and the log goes to standard output.

### Security

- **Backup commands' temporary copies are created with mode 0600 in a directory with mode 0700.**

### Changed

- **A signed-out visit to an authenticated page returns you to it after you sign in**, through the
  same same-site check `next=` already uses elsewhere; a bare `/` with no session goes straight to
  the sign-in page, not through the console first (RFC 108 C5, C10).
- **Finishing a sign-in with no particular destination in mind lands you on your own home** — the
  console for an administrator or auditor, your account page otherwise — rather than defaulting
  toward the console regardless of whether your account can use it (RFC 108 C10).
- **The 403 page tells you the truth for your own account**: a plain refusal reads as a plain
  refusal, and only an auditor genuinely blocked from a write-only page reads that it's read-only
  access (RFC 108 C6).
- **An unmatched path, a disallowed method, or a malformed request to a protocol endpoint each
  answer in their own shape**: the three OAuth 2.0 endpoints (`/oauth2/token`, `/oauth2/revoke`,
  `/oauth2/introspect`) answer a malformed request with the RFC 6749 JSON error shape instead of a
  bare HTTP status; every other page-shaped 404/405/415/422 renders sui-id's own page, in your
  language (RFC 108 C8).
- **"Admin console" and "two-factor authentication" are each named one way, in every language.**
  Admin panel/console/screen in Japanese, and panel/console in English and Chinese, were three
  names for the same thing; two-step verification, 2段階認証 and 两步验证 were each a second name for
  two-factor authentication alongside the name already used everywhere else.
- **With `access_log` on, `tower-http`'s own line records `path`**, where it recorded `uri`.
- The operator's guide gains a *Session policy* page (idle timeout, concurrent session cap), linked
  from the configuration reference's existing note on where session policy is actually set.
- **A directory or federated sign-in without a second factor now lasts 12 hours, not 24.** Every
  sign-in now lasts the same 12 hours regardless of how you signed in; previously, the sign-in with
  *less* proof lasted longer. A session already open at the upgrade keeps the end it already had.

## [0.100.0] — 2026-12-22

**Added:** warnings before an administrator or auditor goes without two-factor authentication. **Changed:** a shorter
setup wizard. **Removed:** its language and breach-check steps. **Fixed:** confirmations, page languages, metrics, and
mail with SMTP off. **Security:** the admin console requires two-factor authentication; SMTP sessions are bounded.

### Added

- **Removing your last two-factor authentication method warns you first, if you hold an admin or auditor
  role**: disabling it, or deleting your only passkey, would close the admin console to you again until you
  set one up. The removal itself is never refused (RFC 155 D4).
- **Promoting an account into Admin or Auditor without two-factor authentication says so on the confirmation
  screen**, since the admin console stays closed to it until it sets one up itself (RFC 155 D8).

### Changed

- **The setup wizard asks only for the administrator account** (welcome → admin → done; was five steps,
  welcome → admin → default language → password breach check → done). The done page, and `sui-id setup`'s
  printout, name *Server default language* and *Password breach check* and say where to set them: *System →
  General* and *Sign-in → Sign-in settings*, once two-factor authentication is set up.
- **The setup wizard's done page sends the new administrator to set up two-factor authentication**, at
  `/me/security/overview`, rather than to the admin console directly. The console stays closed to an account
  with none, and the new administrator does not have one yet (RFC 155 D2).
- **The dashboard's warning about accounts with no two-factor authentication now counts auditors too**, not
  just administrators: "N administrator or auditor account(s) without two-factor authentication" (RFC 155 D8).
- **The operator's guide is seventeen pages, one task each**, under *Guides → Operators reference*, and its
  version-specific upgrade notes moved to the upgrade guide. A link to a section of `guides/operators.html` now
  opens the index page, which links to each task's page.

### Removed

- **The setup wizard's default-language and password-breach-check steps**, and the first-run window that gated
  them. `/setup/lang` and `/setup/hibp` are now unconditional redirects to the admin console pages that own
  those settings.
- **RFC 103 D6's own two-factor-authentication check on issuing a recovery link**, and its two refusal
  strings. The admin console's door now holds the same requirement for every administrator command (RFC
  155 D2).

### Fixed

- **The account page asks for confirmation before it signs out a session, signs out all other sessions, or
  disables the authenticator app.** The server's own Content-Security-Policy kept these dialogs from
  appearing: the authenticator app's since `0.17.0`, the other two since `0.18.0`.
- **The consent page, and the choose-account page `prompt=select_account` shows, followed the server's
  default language instead of the sign-in page's own order of account, browser, then server default.** The
  consent page had this since `0.39.0`, the choose-account page since `0.96.0`.
- **Most error pages were shown in Japanese since `0.40.0`, whatever the person's own language and the
  server's default.** They follow the order every other page follows: the account's language, then one
  chosen earlier in this browser, then the browser's preferred languages, then the server default.
- **Metrics that `/metrics` defined but never updated, since `0.76.0`, report what they name:** passkey
  sign-ins, token revocations, two-factor authentication enrolments, recovery-code use, forgot-password
  requests, failed email deliveries, active sessions, signing keys, HTTP latency and Argon2id verification
  time. The [monitoring guide](docs/src/guides/operators/monitoring.md) describes each.
- **The admin console's dashboard showed `0` active sessions, always, since `0.36.0`** — its query named a
  column the sessions table never had. It now counts sessions that are not revoked, expired, or idle past the
  idle timeout.
- **With outgoing mail not set up, a message is refused instead of queued**, and *Change email* is not
  offered.
- **The admin console and the setup wizard check that a new account's email address is shaped like one**,
  before it is written.
- **A breached password's refusal is now in the page's own language, and in the same words, wherever a
  password is set.**

### Security

- **An account that holds an admin or auditor role, and has no two-factor authentication, can no longer use
  the admin console.** Sign-in still succeeds, but every console page and command — local, directory, and
  federated alike — refuses until the account sets one up, landing it on its own account page instead (RFC
  155 D1/D2/D5).
- **Each SMTP session — for a send, or for the settings page's connection test — is bounded to 30 seconds.**
  A queued send that reaches the bound fails, and the outbox retries it the same as any other failed send.

## Older releases

| Version series | File |
|---|---|
| 0.90 to 0.99 | [docs/changelog/v0.90-v0.99.md](docs/changelog/v0.90-v0.99.md) |
| 0.80 to 0.89 | [docs/changelog/v0.80-v0.89.md](docs/changelog/v0.80-v0.89.md) |
| 0.70 to 0.79 | [docs/changelog/v0.70-v0.79.md](docs/changelog/v0.70-v0.79.md) |
| 0.60 to 0.69 | [docs/changelog/v0.60-v0.69.md](docs/changelog/v0.60-v0.69.md) |
| 0.50 to 0.59 | [docs/changelog/v0.50-v0.59.md](docs/changelog/v0.50-v0.59.md) |
| 0.40 to 0.49 | [docs/changelog/v0.40-v0.49.md](docs/changelog/v0.40-v0.49.md) |
| 0.30 to 0.39 | [docs/changelog/v0.30-v0.39.md](docs/changelog/v0.30-v0.39.md) |
| 0.20 to 0.29 | [docs/changelog/v0.20-v0.29.md](docs/changelog/v0.20-v0.29.md) |
| 0.10 to 0.19 | [docs/changelog/v0.10-v0.19.md](docs/changelog/v0.10-v0.19.md) |
| 0.1 to 0.9 | [docs/changelog/v0.1-v0.9.md](docs/changelog/v0.1-v0.9.md) |

[Unreleased]: https://github.com/nabbisen/sui-id/compare/0.100.0...HEAD
[0.100.0]: https://github.com/nabbisen/sui-id/compare/0.99.0...0.100.0
