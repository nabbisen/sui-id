# Changelog

All notable changes to sui-id will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.102.0] — 2026-12-31

**Added:** labels and names on every audit row. **Changed:** reliable outcomes everywhere, a
breach-check note on two more events, and the only sign-in-capable administrator always keeps the
role. **Fixed:** eight audit-log, dev-mode, setup, backup and mail-settings defects. **Security:**
console forms restricted to sui-id's own pages, the `__Host-` cookie prefix, app sign-out through
the browser, and a refused second sign-in step recorded with its account.

### Added

- **The audit log, the user detail page, and the dashboard's recent-events card show a
  human-readable label beside every event's code**, in your language, and name the account or app
  an event concerns, and who acted — including when either has been deleted since
  ([RFC 104](rfcs/done/104-audit-event-labels.md)).

### Changed

- **An audit row's outcome is always one of three words — Done, Refused, or Failed** (or, for a
  client asking whether a token is valid, its own two answers) — read the same way on every page
  that shows one, replacing each page's own guess at what a recorded result string meant. The
  retired spellings `fail` and `error` are no longer written; an old row recorded under either
  still reads correctly
  ([RFC 104](rfcs/done/104-audit-event-labels.md)).
- **A person's own activity list shows a label and an outcome, not the raw event code or its
  internal note** — the note stays an admin/auditor detail
  ([RFC 104](rfcs/done/104-audit-event-labels.md)).
- **What several events record in their `result` column has changed, to match what the row always
  meant:** `auth.login.failure` (a wrong password), `auth.lockout`, `auth.mfa.failure`,
  `auth.mfa.lockout`, `auth.step_up.failure`, `auth.step_up.session_revoked`, and
  `auth.refresh.theft_detected` now record `denied` where they recorded `ok`.
  `settings.pending_change.binding_failed`, `auth.password.reset_throttled`, and a refused request
  in `auth.email.change_requested`, `user.email_change_requested`, or
  `auth.email.verification_requested` now record `denied` where they recorded `failure`.
  `auth.federation.signin.upstream_failure` now records `failure` (it recorded `fail` or `denied`).
  `audit.chain.verification_failed` now records `failure` (it recorded `error`). **A tool that
  alerts or counts by event name needs no change** — only a tool reading the raw `result` value of
  one of these specific events does
  ([RFC 104](rfcs/done/104-audit-event-labels.md)).
- **`auth.password.changed_self` and `admin.setup.completed` can carry `hibp=warned`** (the
  password is in a known breach) **or `hibp=unavailable`** (the check could not run), as
  `auth.password.reset_completed` does. A row with neither means that the check found nothing, or
  that no check ran
  ([RFC 104](rfcs/done/104-audit-event-labels.md)).
- **A session's sign-in method is described in your language everywhere, not in raw English
  words** — `0.101.0` showed `fed` or `password + TOTP` on some pages. A session that signed in
  through a directory (LDAP) password is now also described as a directory sign-in whether or not
  it went on to add a second factor; previously, adding one made it read as a plain password
  sign-in instead
  ([RFC 104](rfcs/done/104-audit-event-labels.md)).
- **Every "Client" label and several related strings now say "App"**, in all three locales,
  matching the console's own page; the Japanese and Simplified Chinese federation-provider,
  two-step, and identity-provider labels now match their own pages' wording too
  ([RFC 104](rfcs/done/104-audit-event-labels.md)).
- **The idle timeout also applies when a signed-in person goes to an app.** After the limit they
  sign in again, and then arrive at the app
  ([RFC 097](rfcs/handoffs/097-threat-model/README.md)).
- **The only administrator who can sign in keeps the role.** An administrator who is disabled does
  not count as another one, and the page says what to do first
  ([RFC 071](rfcs/done/071-auditor-role.md)).
- **The language lists on the account page and on a user's page no longer offer Simplified
  Chinese, whose translation has not yet been reviewed by a native speaker. Anyone who chose it
  keeps it**
  ([RFC 097](rfcs/handoffs/097-threat-model/README.md)).

### Fixed

- **Typing an account's own identifier as the username on a failed sign-in could make that
  attempt appear on the account's own activity page**, as if it were the account's own row,
  repeatable by anyone who knew the identifier
  ([RFC 104](rfcs/done/104-audit-event-labels.md)).
- **The audit log's last page offered *Next*, which led to an empty page with no way back.**
  *Next* and *Previous* are now offered only when there are events in that direction
  ([RFC 104](rfcs/done/104-audit-event-labels.md)).
- **An audit log filter that matched nothing said "No audit events yet."**, as if nothing had ever
  been recorded. It now says "No audit events match."
  ([RFC 104](rfcs/done/104-audit-event-labels.md)).
- **`sui-id dev --db PATH` deleted whatever file was at `PATH`.** It now deletes only a file that
  `sui-id dev` made, and refuses any other. A file made by an earlier version is refused too:
  delete it once yourself.
- **When the last audit record could not be read, sui-id went on as if the audit log were empty**, and
  started a second chain without saying so. The change is now refused, and the server log says why.
- **About 4 in 10 setup links printed at first start did not work: the form refused them.** The
  one-time token could contain a `+`, which sui-id's own query-string parser read back as a space.
  The token is now lowercase hex, which cannot contain it. Opening the admin form with a missing or
  wrong token now says so immediately, instead of after the whole form has been filled in and
  submitted.
- **A backup's encryption passphrase was shown on screen while it was typed**, at a terminal, for
  `backup create --encrypt`, `backup verify --decrypt`, and `backup restore --decrypt`. It is no
  longer shown, and the prompt says so; piping the passphrase in, or setting
  `SUI_ID_BACKUP_PASSPHRASE`, still works as before.
- **Saving mail settings now asks you to confirm and prove who you are whenever the server, port,
  TLS mode, user name or password changes, or mail is switched off.** The sender's address and
  name, the Base URL, and switching mail back on still save at once. The confirmation page lists the
  server, encryption, user name, sender and whether mail is on, and says what happens to the stored
  password.

### Security

- **A form is accepted only from sui-id's own pages.** A form that another website sends is
  answered with a page that says so; links to sui-id work as before
  ([RFC 097](rfcs/handoffs/097-threat-model/README.md)).
- **With `cookie_secure = true`, every cookie carries the `__Host-` prefix.** Everybody signs in
  once more after the upgrade, and a reverse proxy must not change these cookies
  ([RFC 097](rfcs/handoffs/097-threat-model/README.md)).
- **An app signs a person out through that person's own browser.** The browser must be signed in
  as the person the ID token names; otherwise sui-id asks the person, or changes nothing
  ([Logout](docs/src/reference/oidc-api.md#logout),
  [RFC 097](rfcs/handoffs/097-threat-model/README.md)).
- **A refused second sign-in step after an identity provider is recorded with its account**, and
  is listed on that person's own page
  ([RFC 104](rfcs/done/104-audit-event-labels.md)).

## [0.101.0] — 2026-12-27

**Added:** a control to rotate an app's secret. **Changed:** every sign-in lasts 12 hours; clearer refusals. **Fixed:**
admin-console controls that could not work, backup and restore, the log file, and the deployment guide's backup and
rollback steps. **Security:** backup commands' temporary copies are created with mode 0600 in a directory with mode 0700.

### Added

- **An app's edit page has a *Rotate secret* control for the first time**, through its own
  confirm screen ([RFC 108](rfcs/handoffs/108-client-confirm-screens/README.md)).
- **The operator's guide gains a *Session policy* page**, covering the idle timeout and the
  concurrent session cap, linked from the configuration reference's note on where each is
  actually set.

### Changed

- **A signed-out visit to an authenticated page returns you to it after you sign in**, through the
  same same-site check `next=` already uses elsewhere; a bare `/` with no session goes straight to
  the sign-in page, not through the admin console first
  ([RFC 108](rfcs/handoffs/108-client-confirm-screens/README.md)).
- **Finishing a sign-in with no particular destination in mind lands you on your own home** — the
  admin console for an administrator or auditor, your account page otherwise
  ([RFC 108](rfcs/handoffs/108-client-confirm-screens/README.md)).
- **The 403 page tells you the truth for your own account**: a plain refusal reads as a plain
  refusal, and only an auditor genuinely blocked from a write-only page reads that it's read-only
  access ([RFC 108](rfcs/handoffs/108-client-confirm-screens/README.md)).
- **An unmatched path, a disallowed method, or a malformed request to a protocol endpoint each
  answer in their own shape**: the three OAuth 2.0 endpoints (`/oauth2/token`, `/oauth2/revoke`,
  `/oauth2/introspect`) answer a malformed request with the RFC 6749 JSON error shape instead of a
  bare HTTP status; every other page-shaped 404/405/415/422 renders sui-id's own page, in your
  language ([RFC 108](rfcs/handoffs/108-client-confirm-screens/README.md)).
- **The admin console and two-factor authentication are each named one way, in every language.**
  Admin panel/console/screen in Japanese, and panel/console in English and Chinese, were three
  names for the same thing; two-step verification, 2段階認証 and 两步验证 were each a second name for
  two-factor authentication alongside the name already used everywhere else.
- **With `access_log` on, `tower-http`'s own line records `path`**, where it recorded `uri`.
- **Every sign-in now lasts 12 hours, not up to 24** — previously, a directory or federated
  sign-in with no second factor lasted the longer window despite offering less proof. A session
  already open when you upgrade keeps the end it already had.

### Fixed

- **Disabling or enabling an app from the admin console now works.** Since 0.45.0 the server
  has refused it without a confirmation, and the page had no way to give one. It now opens a confirm screen
  ([RFC 108](rfcs/handoffs/108-client-confirm-screens/README.md)).
- **Rotating the signing key from the admin console now works.** It was
  refused since 0.45.0 for the same reason, and now opens its confirm screen
  ([RFC 108](rfcs/handoffs/108-client-confirm-screens/README.md)).
- ***Sign out all other sessions* works again, and a stale step-up for it returns you to the
  sessions tab, not the overview.** An unread field has left the action erroring since 0.95.0; a
  typed step-up target has sent its return trip to the wrong tab since 0.98.0
  ([RFC 108](rfcs/handoffs/108-client-confirm-screens/README.md)).
- **Four more settings could not actually be weakened from the admin console.** The idle timeout,
  the concurrent session cap and the minimum password length have answered 400 on their own
  confirmation page since 0.99.0; the breach check's page has done the same since 0.95.0 — each
  page's form sent one field name, and the handler read another
  ([RFC 108](rfcs/handoffs/108-client-confirm-screens/README.md)).
- **An auditor no longer sees a *Save* or *Send test email* control they could never use.** The
  *Basic*, *Security* and *Email* tabs offered one anyway, and each always answered 403
  ([RFC 108](rfcs/handoffs/108-client-confirm-screens/README.md)).
- **SMTP: a stored error text is shortened at a character boundary.**
- **Registering a passkey is refused with a plain error, not a server error, on an issuer whose
  origin is a bare IP address.** `webauthn-rs` itself rejects an IP relying-party id; sui-id now
  checks first, and the passkeys page stops offering the control where it can never work
  ([RFC 108](rfcs/handoffs/108-client-confirm-screens/README.md)).
- **A breach check that could not run is now recorded as such**, not folded into "checked, not
  breached": a non-2xx response from the breach-check service is no longer handed to the parser,
  and a password reset let through on the fail-open policy records that distinctly.
- **An error page, a JSON error, the `X-Request-Id` header and the log now name the same request.**
  Before, the page could show an ID that appeared nowhere else, and under load a log line could
  carry other requests' IDs, or none ([RFC 109](rfcs/handoffs/109-request-id-span/README.md)).
- **The sign-in page says when a form was not saved** because you were no longer signed in, and
  says that you are signed out after you end the session you are using
  ([RFC 108](rfcs/handoffs/108-client-confirm-screens/README.md)).
- **`backup verify` and `backup restore` now run the same checks, in the same order**: format,
  schema, the key's own form, the key against the database's own sentinel, and a SQLite integrity
  check. Before, `verify` accepted an archive in a format `restore` refused, and `restore` could
  install a database `verify` would have refused
  ([RFC 106](rfcs/handoffs/106-backup-restore-hardening/README.md)).
- **Restoring right after a crash no longer corrupts the restored database.** The destination's
  old `-wal`, `-shm` and `-journal` files are now removed before the restored database takes their
  place; SQLite would otherwise replay the old database's unfinished writes onto the new one
  ([RFC 106](rfcs/handoffs/106-backup-restore-hardening/README.md)).
- **`backup restore --key-to-file` no longer accepts the database's own path.** With `--force`, the key was
  written over the database that had just been restored; the command now refuses before it writes anything
  ([RFC 106](rfcs/handoffs/106-backup-restore-hardening/README.md)).
- **A failed write or directory sync during `backup create` or `backup restore` is now an error**,
  instead of being silently discarded — before, both commands could report success for data that
  was never made durable ([RFC 106](rfcs/handoffs/106-backup-restore-hardening/README.md)).
- **An archive of a database that was never migrated is now refused by all three backup
  commands**, rather than verifying cleanly and letting a forced restore silently replace real
  data with nothing ([RFC 106](rfcs/handoffs/106-backup-restore-hardening/README.md)).
- **Every refusal that means a backup's own content cannot be trusted now says so in one form, for
  both commands**: *"This backup is damaged: \<what was found>. Try an earlier backup."*
  ([RFC 106](rfcs/handoffs/106-backup-restore-hardening/README.md)).
- **The deployment guide's backup crontab lines are each one physical line now.** Cron does not
  join a line split with `\` the way a shell does, so those jobs never ran as written — the first
  failed with `backup requires --to PATH`. If you copied them, check that your backups actually
  exist.
- **The deployment guide's restore commands now say which account to use.** Run as `root`, as
  written before, they left a database and key the service could not open; they now run as the
  `sui-id` account, the same as every other backup command.
- **The deployment guide's rollback after a failed upgrade works.** As written it was refused, because the
  database is still there and `--force` was missing. It also put the old version back before restoring, which
  could leave a damaged database after a crash; it now restores first.
- **A link on the information or warning tint now clears AAA (7:1) contrast in dark mode.** The
  two tints darkened slightly; the link keeps its own colour
  ([RFC 144](rfcs/handoffs/144-legible-to-older-eyes/README.md)).
- **Several groups of controls now meet the 44px touch-target floor**: the account menu, the
  account page's tabs, the dashboard's range tabs, the setup page's language buttons, *Getting
  started*'s list items, and a checkbox drawn with its label
  ([RFC 144](rfcs/handoffs/144-legible-to-older-eyes/README.md)).
- **The account page's tabs no longer show a one-pixel scrollbar**
  ([RFC 144](rfcs/handoffs/144-legible-to-older-eyes/README.md)).
- **The sign-in page's *Forgot your password?* link no longer leads to a 404 on a server without
  mail**, which is every new one. It now shows only while mail is on; otherwise the page says
  *"Forgot your password? Ask an administrator for a recovery link,"* which works without mail
  ([RFC 108](rfcs/handoffs/108-client-confirm-screens/README.md)).
- ***Reset two-factor* is now offered to a person who holds only a passkey.** Their page asked
  only whether they had an authenticator app, so a person who lost their only passkey — and held
  no TOTP — could not be helped from the console, even though the reset itself already removes
  passkeys too ([RFC 108](rfcs/handoffs/108-client-confirm-screens/README.md)).
- **Setting `[log] file` no longer turns off JSON formatting.** Setting it made both
  standard output and the file plain text, whatever `format` said; both now follow `format`
  ([RFC 147](rfcs/handoffs/147-what-exists-can-be-found/README.md)).
- **The plain-text log file holds no colour codes.** They sat between `request_id=` and its value, so a search
  of the file for one request found nothing ([RFC 147](rfcs/handoffs/147-what-exists-can-be-found/README.md)).
- **The configuration reference names the log correctly.** The files are `sui-id.log.YYYY-MM-DD`, and the log
  goes to standard output; it said `sui-id.YYYY-MM-DD.log` and standard error.

### Security

- **Backup commands' temporary copies are created with mode 0600 in a directory with mode 0700.**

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

[Unreleased]: https://github.com/nabbisen/sui-id/compare/0.102.0...HEAD
[0.102.0]: https://github.com/nabbisen/sui-id/compare/0.101.0...0.102.0
[0.101.0]: https://github.com/nabbisen/sui-id/compare/0.100.0...0.101.0
[0.100.0]: https://github.com/nabbisen/sui-id/compare/0.99.0...0.100.0
