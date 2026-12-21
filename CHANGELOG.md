# Changelog

All notable changes to sui-id will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **An administrator or auditor account with no second factor can no longer use the admin console.** Sign-in
  still succeeds, but every console page and command — local, directory, and federated accounts alike —
  refuses until the account sets one up, landing it on its own account page instead (RFC 155 D1/D2/D5).

### Added

- **Removing your last remaining second factor warns you first, if you hold an admin or auditor role**:
  disabling it, or deleting your only passkey, would close the console to you again until you set one up.
  The removal itself is never refused (RFC 155 D4).
- **Promoting an account into Admin or Auditor without a second factor says so on the confirmation screen**,
  since the console stays closed to it until it sets one up itself (RFC 155 D8).

### Changed

- **The setup wizard asks only for the administrator account** (welcome → admin → done; was five steps,
  welcome → admin → default language → password breach check → done). The done page, and `sui-id setup`'s
  printout, name *Server default language* and *Password breach check* and say where to set them: *System →
  General* and *Sign-in → Sign-in settings*, once two-factor authentication is set up.
- **The setup wizard's done page sends the new administrator to set up two-factor authentication**, at
  `/me/security/overview`, not to the admin console directly — the console stays closed to a console account
  with no factor (RFC 155 D2), and the wizard's administrator never has it yet.
- **The dashboard's no-second-factor warning now counts auditors too**, not just administrators: "N
  administrator or auditor account(s) without two-factor authentication" (RFC 155 D8).
- **The operator's guide is seventeen pages, one task each**, under *Guides → Operators reference*, and its
  version-specific upgrade notes moved to the upgrade guide. A link to a section of `guides/operators.html` now
  opens the index page, which links to each task's page.

### Removed

- **The setup wizard's default-language and password-breach-check steps**, and the first-run window that gated
  them. `/setup/lang` and `/setup/hibp` are now unconditional redirects to the console pages that own those
  settings.
- **RFC 103 D6's own second-factor check on issuing a recovery link**, and its two refusal strings — the
  console door now holds the same requirement for every administrator command (RFC 155 D2), before an
  administrator command can run at all.

### Fixed

- **The "sign out this session" / "sign out all other sessions" confirmations, and the "disable authenticator
  app" confirmation, now actually appear.** The server's Content-Security-Policy (`script-src 'self'`, no
  `'unsafe-inline'`) blocks an inline `onsubmit` attribute the same way it blocks an inline `<script>` block.
  Ever since the policy first shipped, these forms submitted at once, with no confirmation dialog shown in a
  real browser.
- **The consent page, and the choose-account page that `prompt=select_account` shows, were shown in the
  server's default language, whatever the person's own.** They read the server default directly, instead of
  following the order the sign-in page follows: the account's own language, then a language chosen earlier in
  this browser, then the browser's preferred languages, then the server default. The consent page had this
  since `0.39.0`, and the choose-account page since `0.96.0`. Anyone whose language differs from the server
  default saw these two pages in the wrong language, partway through a sign-in that was otherwise in theirs.
- **Most error pages were shown in Japanese, whatever the person's own language and whatever the server's
  default.** They now follow the same order every other page follows: the account's own language, then a
  language chosen earlier in this browser, then the browser's preferred languages, then the server default.
  Since `0.40.0`.

## [0.99.0] — 2026-12-12

**Added:** a confirmation screen before lengthening the idle timeout, raising or removing the session cap, or
lowering the password minimum; a message after adding a passkey saying what happened; `/metrics` on its own
address when `metrics_listen_addr` is set; two more gates (G24, G25). **Changed:** a lapsed proof stops a save
for thirteen more gated actions; a client's save is complete or not made at all; `/oauth2/register` answers
429 past its limit; a timeout of `0` stops startup, naming the setting. **Security:** directory sign-in and an
empty password, an unknown directory username, and directory timeouts; client registration's token check and
rate limit; `/metrics` on its own address; thirteen more gated actions re-checking their proof. Not a 1.0
candidate; `0.100.0` follows.

### Added

- **A confirmation screen precedes lengthening the idle timeout, raising or removing the session cap, or
  lowering the password minimum**, naming what changes. Tightening any of them saves at once.
- **After adding a passkey, a message states what happened**: added; not added, because the confirmation
  expired; or refused.
- **`/metrics` is served on its own address** when `metrics_listen_addr` is set; the main listener answers
  404 for it.
- **G24 checks each analysed boundary's worksheet** against the claims it records.
- **G25 signs in through a real Chromium in three cases**, catching a redirect-chain regression no oneshot
  or unit test can see.

### Changed

- **A proof that lapses between opening a page and saving stops the save**, for the thirteen gated actions
  below.
- **A client's save is complete, or not made at all.** The messages about some fields being saved are gone.
- **`/oauth2/register` answers `429`, in the OAuth error format, past 10 requests a minute from one address.**
- **A `connect_timeout_secs` or `search_timeout_secs` of `0` stops startup**, naming the setting.

### Security

- **Directory sign-in refuses an empty password before any directory is asked.** For a directory user who has
  signed in before, it counts as a failed attempt, the same as a wrong password. The LDAP source never sends
  a simple bind with an empty password — RFC 4513 §5.1.2 names that an unauthenticated bind — whatever the
  directory would answer.
- **An unknown directory username takes the same steps as a known one with a wrong password**: one search
  and one bind.
- **`search_timeout_secs` bounds each directory bind and each whole search.** A timeout of `0`, for it or for
  `connect_timeout_secs`, stops startup.
- **`POST /oauth2/register` checks the registration token before it reads the request body or hashes a new
  client secret**, and is limited to 10 requests a minute per client address.
- **With `metrics_listen_addr` set, `/metrics` is served only on that address**, and the main listener answers
  404.
- **Thirteen more gated actions re-check the proof inside their own transaction and record what satisfied
  it**: disabling, enabling, or deleting a client, or rotating its secret; deleting a signing key; confirming
  two-factor enrolment or disabling it; regenerating recovery codes; registering or deleting a passkey;
  revoking every other session; applying a pending email-server change; and requesting an address change.
  Saving a client's edit page runs its three commands in one transaction: all three are saved, or none is,
  and each still records its own event. Lengthening the idle timeout, raising or removing the session cap,
  or lowering the password minimum asks for a fresh proof.

## [0.98.1] — 2026-12-09

**Added:** a read-only client page for administrators and auditors; a confirmation screen before a role change.
**Changed:** a role change, and creating or editing a client, now ask for a fresh proof; the setup wizard's language
and breach-check steps answer only the session that completed setup. **Security:** a role change and creating or
editing a client now ask for a fresh proof, re-checked and recorded with the action; the setup wizard's breach-check
step is bounded to its own session; `serde`, `serde_core` and `serde_derive` 1.0.230.

### Added

- **A read-only page for each client**, at `/admin/clients/{id}`, for administrators and auditors. *Edit* is on
  it, for administrators.
- **A confirmation screen before a role change**, showing the current role, the new one, and what the new one
  can do.

### Changed

- **An administrator is asked for a fresh proof before a role change, and before creating or editing a client**,
  once five minutes have passed since their last proof.
- **A client edit or creation whose proof lapses keeps the typed values**, and links to the proof page in a new
  tab, so confirming does not cost that typed work.
- **An auditor who opens a client's edit page is shown the read-only page instead.**
- **After saving, a client edit lands on that client's own page, not the list.**
- **The setup wizard's language and breach-check steps now answer only the session that completed setup**, for
  as long as that session lasts or until the breach-check choice is made. Outside that window they redirect to
  the console page where the setting lives (`/admin/settings/basic` or `/admin/settings/authentication`).

### Security

- **A role change, and creating or editing a client in the console, now ask for a fresh proof**, re-checked
  inside the action's own transaction, the same pattern already applied elsewhere; each records what satisfied
  it (RFC 156).
- **The breach-password check's setup-wizard exception is now bounded to the exact session that completed
  initial setup**, for the length of that one pass through the wizard.
- **Every authenticated write route is now classified** in `contracts/step-up-routes.toml`, checked by a test
  against the router and each handler, so an unclassified or misclassified route fails loudly.
- **`serde`, `serde_core` and `serde_derive` 1.0.230**, replacing 1.0.229, which was yanked. No advisory names
  either version.

## [0.98.0] — 2026-12-08

**Added:** a federated account with no second factor can add one, and change its address, after confirming at
its provider. **Changed:** an account with no second factor is now asked for a proof before a sensitive action
once five minutes have passed since sign-in — local: its password; directory: its directory password;
federated: one sign-in at its provider. **Fixed:** seven admin actions now return to their own page after
step-up. **Security:** no account passes a step-up gate on a session alone; `serde_json` 1.0.157.

### Added

- **A federated account with no second factor can now add one, start a
  passkey registration, or change its own email address.** All three
  used to refuse it outright (RFC 154 D5); they now gate through the
  shared step-up page like any other account, which offers it a button
  for each linked provider instead of a password field (RFC 154 D4).

### Changed

- **The step-up page now asks a local or directory account with no
  second factor for its password (a directory account's is checked by
  its directory)**, instead of letting the gated action through
  unchallenged. A sign-in itself already counts as this proof for five
  minutes, so most of the time nothing changes; once that window
  lapses, the gated action redirects to `/me/security/step-up` and
  shows a password form there rather than a TOTP code one. The page
  now also names the action a person is about to confirm (RFC 154 D1,
  D2, D3, D6).
- **Adding a second factor and starting an email change no longer ask
  for the password at the action itself.** Both used to; now, like
  every other gated action for an account with no second factor, they
  accept any proof from the last five minutes — a recent sign-in
  included, so an account that just signed in is not asked to type its
  password a second time. A password is still asked for when there is
  no such proof, through the shared step-up page rather than the
  action's own inline field (the RFC 102 B7 rate limit on a wrong
  guess still applies there).

### Fixed

- **Seven admin actions now return to where they meant to after
  stepping up**, instead of falling back to `/me/security`: disabling
  a user, deleting a user, resetting a user's MFA, deleting an OAuth
  client, and deleting a signing key each return to their own confirm
  page; disabling an OAuth client and rotating its secret, which have
  no confirm page of their own, return to the client list. All seven
  already meant to return there; the step-up redirect missed it. The
  return path is now a typed value the gate itself constructs, not a
  string a separate table has to recognise, so this class of mismatch
  cannot recur.
- **The step-up page's code hint claimed a recovery code was accepted
  there.** It never has been — recovery codes are for account
  recovery, not routine step-up. The hint no longer says so.

### Security

- **An account with no second factor no longer passes a step-up gate
  for free.** Before this release, an account that had never enrolled
  a second factor skipped every step-up challenge entirely — a stolen
  session alone was enough to disable another user, delete a client,
  rotate the signing key, or any other step-up-gated action, with no
  further proof asked. Every such account now proves itself before a
  gated action goes through: a password, for a local account; a
  directory rebind; or a sign-in at the provider, for a federated
  account (one button per linked provider, on the same step-up page).
  A proof counts only while the account can still produce it: a
  password or a provider sign-in stops counting the moment the
  account gains a second factor, a password stops counting once the
  account is linked to a provider, and a provider sign-in stops
  counting once it is unlinked, even inside the five-minute window.
  (RFC 154 D1–D4.)
- **`serde_json` 1.0.157**, for RUSTSEC-2026-0650: a crafted JSON body
  could make parsing exhaust the stack and abort the process, through
  the `raw_value` feature that `axum` enables. sui-id's parses of
  untrusted JSON are capped at 64 KiB, and whether that is enough to
  trigger it was not measured, so upgrade. RUSTSEC-2026-0649 is also
  fixed by this version, and is not reached — sui-id uses no
  `RawValue`.

## [0.97.1] — 2026-12-06

**Added:** an administrator can edit and rename a user (RFC 150); a person can verify and change their own email
address (RFC 101). **Changed:** a password-reset link now goes only to a verified address, and no existing address
is verified at the upgrade; `backup create` with the key in `SUI_ID_MASTER_KEY` now refuses without `--encrypt`, so
a script that ran it without that flag fails. **Fixed:** a sign-in, consent or account choice in a Chromium-based
browser now returns to the application (RFC 153). **Security:** OpenSSL 3.5.10 in the release binaries; `/metrics`
honouring an ended session (off by default); master-key rotation leaving five sealed columns under the old key.
**This is `0.97.0`'s content**: `0.97.0` was never published (see its entry below). The release check is also
fixed: it sent its test mail through password reset, which from this release goes only to a verified address.

### Added

- **An administrator can edit a user's display name and preferred
  language** from `/admin/users/{id}`: each changed field commits in
  its own transaction (`user.display_name_change`,
  `user.language_change`), and an unchanged one writes nothing. A
  directory (LDAP) user's name stays read-only — it is refreshed from
  the directory on every sign-in — but their language is still editable
  there (RFC 150 §1).
- **`sui-id backup restore --key-to-file PATH`**: writes an
  environment-origin backup's master key to `PATH` (mode `0600`),
  printing that the file holds it in the clear — for recovering onto a
  host that has lost `SUI_ID_MASTER_KEY` (RFC 150 R0).
- **An administrator can rename a user, and release a reserved name**
  from `/admin/users/{id}/rename` and `/admin/users/retired-names`: a
  rename retires the old name rather than freeing it, so a federated or
  directory first sign-in can never be handed it; taking back one's own
  retired name (undoing a mistaken rename) is the one exception to
  "a retired name must be released first." Both require a fresh
  step-up (`user.username_change`, `user.username_release`). A directory
  (LDAP) user's name is never offered for rename (RFC 150 §2).
- **A person can verify their own email address** from their account
  page: *Send verification link* mails a 24-hour link
  (`/verify-email#t=...`); opened while signed in as that account, it
  confirms the address (`auth.email.verified`). Refused, with no link
  sent, for a directory (LDAP) account, an account with no address, an
  already-verified address, or when the server cannot send mail. See
  the upgrade guide's `v0.97.x` notes (RFC 101 R3).
- **A person can change their own email address, and an administrator
  can start the change on a user's behalf**, from the account page
  (`/me/security/email/change`) and from `/admin/users/{id}/email-change`
  respectively: a confirmation link goes to the new address
  (`auth.email.change_requested` / `user.email_change_requested`), and a
  notice goes to the old one too, when the account had one. Confirming
  the link is always the account holder's own act, signed in, even when
  an administrator started the request (`auth.email.changed`), and
  revokes every outstanding password-reset and verification link for
  the account. A pending change can be cancelled before it is confirmed
  (`auth.email.change_cancelled` / `user.email_change_cancelled`). An
  address already in use by another account cannot be distinguished,
  from the requester's side, from an ordinary successful request.
  Starting the change oneself asks for a fresh step-up, or, for an
  account with no second factor to step up with, the current password
  (the same first-factor proof RFC 102 B7 uses to add one) — an
  account that signs in through an external identity provider and has
  no second factor cannot start the change itself this way; an
  administrator can still start it for that account. See the upgrade
  guide's `v0.97.x` notes (RFC 101 series 2, RFC 150 §3).

### Changed

- **`sui-id backup create` with the key in `SUI_ID_MASTER_KEY` now
  requires `--encrypt`**, and refuses, writing nothing, without it — a
  plain backup would put that key on disk in the clear. A backup made
  from a `key_file` is unaffected. The manifest records which kind of
  key a backup carries; `backup verify` shows it (RFC 150 R0).
- **`sui-id backup restore` now checks the key before writing
  anything.** It finds the key that will be in effect afterward —
  `SUI_ID_MASTER_KEY`, if set, otherwise the backup's own — and, when
  the restored database already carries RFC 100's sentinel, refuses on
  a mismatch, naming both fingerprints, never key bytes. A backup from
  before the sentinel existed cannot be checked this way; restore says
  so (RFC 150 R0).
- **Restore no longer writes a key file it would never use**: an
  environment-origin backup leaves no key file unless `--key-to-file`
  is given, and a key-file-origin backup restored while
  `SUI_ID_MASTER_KEY` is set leaves its key file unwritten too, since
  it would never be read (RFC 150 R0).
- **`backup restore --key-to-file PATH` now refuses to overwrite an
  existing file at `PATH`**, the same as it already refused to
  overwrite the database or the key file, unless `--force` is also
  given (RFC 150 R0 review).
- **`sui-id setup --admin-username`, and every CLI command naming a
  user by username (`admin user unlock`, `admin user reset-mfa`,
  `admin user recovery-link`), now trim the name**, matching every
  other entry point; `sui-id setup --admin-username " admin "` used to
  create a user literally named `" admin "` (RFC 150 §2).
- **A password-reset link is now sent only to a verified address**, from
  this release, with no transition period: every address existing
  before the upgrade starts out unverified. The forgot-password
  confirmation page says so, in the same words whether the address is
  unknown or simply not yet verified. See the upgrade guide's `v0.97.x`
  notes (RFC 101 §6.5).

### Fixed

- **Chromium-based browsers (Chrome, Edge, and others), and any other
  browser that applies `form-action` to the redirects following a
  form, could silently stop at sui-id's own page after signing in,
  consenting, or choosing an account, instead of returning to the
  application** —
  since `0.17.0`, when `form-action 'self'` (kept to protect every
  page that holds a password or a code) was first set. These browsers
  apply that directive to every redirect that follows a form
  submission, not just its first hop, so a 303 that eventually left
  sui-id's origin to reach the client's own address was blocked
  partway, with no error shown. A second attempt worked, because by
  then the person was already signed in and no form was involved in
  the retry — the symptom an administrator would recognise in their
  own support history. sui-id now answers these exits with a page
  that moves on by itself (and offers a link, for a browser or script
  that does not), which starts a new navigation the directive no
  longer restricts; `form-action 'self'` itself is unchanged
  (RFC 153).

### Security

- **The release binaries now build OpenSSL 3.5.10** (was 3.5.9). OpenSSL 3.5.10, published 2026-12-01, fixes 13
  vulnerabilities, all rated Low by OpenSSL. sui-id uses OpenSSL only to verify passkey signatures (through
  `webauthn-rs`); every TLS connection uses rustls. Twelve of the 13 are in features sui-id does not use: QUIC, DANE,
  TLS 1.3's Suite B option, AES-SIV, AES-GCM-SIV, and CMS/PKCS#7. The thirteenth (CVE-2026-107493) needs a caller that
  passes an existing certificate stack to `PEM_X509_INFO_read*`, which nothing in sui-id is known to do. The binaries
  attached to `0.95.0` and `0.96.0` carry 3.5.9.
- **`/metrics` honoured a session after it had ended.** Off by default
  (`server.metrics_enabled`); with it on, anyone still holding the
  cookie for a session that had been revoked or had expired, or that
  belonged to a since-disabled or deleted administrator or auditor,
  could still read the endpoint. It now resolves a session the same way
  every other admin page does. What it exposes is aggregate counters
  only — sign-in attempts, tokens issued and revoked, active sessions,
  outbox, signing keys, request durations — no credential or personal
  data. Every release from `0.76.0` through `0.96.0` is affected.
- **Master-key rotation left five sealed columns under the old key.**
  After a rotation, a pending SMTP password change stayed under the old
  key until it was confirmed or expired, and a federation client secret
  until the next start; federated sign-ins in flight across a rotation
  failed. Rotation, and the startup key check, now reseal and probe
  every registered sealed column from one registry, not six tables
  named by hand.

## [0.97.0] — 2026-12-05

> **Never published; superseded by 0.97.1.** Tagged 2026-12-05 at `9638b2d`. Its publish (run 47512561127) stopped
> at the release check, before any crate or the GitHub Release was published. The same changes ship as `0.97.1`,
> with the check fixed.

**Added:** an administrator can edit and rename a user (RFC 150); a person can verify and change their own email
address (RFC 101). **Changed:** a password-reset link now goes only to a verified address, and no existing address
is verified at the upgrade; `backup create` with the key in `SUI_ID_MASTER_KEY` now refuses without `--encrypt`, so
a script that ran it without that flag fails. **Fixed:** a sign-in, consent or account choice in a Chromium-based
browser now returns to the application (RFC 153). **Security:** OpenSSL 3.5.10 in the release binaries; `/metrics`
honouring an ended session (off by default); master-key rotation leaving five sealed columns under the old key.

### Added

- **An administrator can edit a user's display name and preferred
  language** from `/admin/users/{id}`: each changed field commits in
  its own transaction (`user.display_name_change`,
  `user.language_change`), and an unchanged one writes nothing. A
  directory (LDAP) user's name stays read-only — it is refreshed from
  the directory on every sign-in — but their language is still editable
  there (RFC 150 §1).
- **`sui-id backup restore --key-to-file PATH`**: writes an
  environment-origin backup's master key to `PATH` (mode `0600`),
  printing that the file holds it in the clear — for recovering onto a
  host that has lost `SUI_ID_MASTER_KEY` (RFC 150 R0).
- **An administrator can rename a user, and release a reserved name**
  from `/admin/users/{id}/rename` and `/admin/users/retired-names`: a
  rename retires the old name rather than freeing it, so a federated or
  directory first sign-in can never be handed it; taking back one's own
  retired name (undoing a mistaken rename) is the one exception to
  "a retired name must be released first." Both require a fresh
  step-up (`user.username_change`, `user.username_release`). A directory
  (LDAP) user's name is never offered for rename (RFC 150 §2).
- **A person can verify their own email address** from their account
  page: *Send verification link* mails a 24-hour link
  (`/verify-email#t=...`); opened while signed in as that account, it
  confirms the address (`auth.email.verified`). Refused, with no link
  sent, for a directory (LDAP) account, an account with no address, an
  already-verified address, or when the server cannot send mail. See
  the upgrade guide's `v0.97.x` notes (RFC 101 R3).
- **A person can change their own email address, and an administrator
  can start the change on a user's behalf**, from the account page
  (`/me/security/email/change`) and from `/admin/users/{id}/email-change`
  respectively: a confirmation link goes to the new address
  (`auth.email.change_requested` / `user.email_change_requested`), and a
  notice goes to the old one too, when the account had one. Confirming
  the link is always the account holder's own act, signed in, even when
  an administrator started the request (`auth.email.changed`), and
  revokes every outstanding password-reset and verification link for
  the account. A pending change can be cancelled before it is confirmed
  (`auth.email.change_cancelled` / `user.email_change_cancelled`). An
  address already in use by another account cannot be distinguished,
  from the requester's side, from an ordinary successful request.
  Starting the change oneself asks for a fresh step-up, or, for an
  account with no second factor to step up with, the current password
  (the same first-factor proof RFC 102 B7 uses to add one) — an
  account that signs in through an external identity provider and has
  no second factor cannot start the change itself this way; an
  administrator can still start it for that account. See the upgrade
  guide's `v0.97.x` notes (RFC 101 series 2, RFC 150 §3).

### Changed

- **`sui-id backup create` with the key in `SUI_ID_MASTER_KEY` now
  requires `--encrypt`**, and refuses, writing nothing, without it — a
  plain backup would put that key on disk in the clear. A backup made
  from a `key_file` is unaffected. The manifest records which kind of
  key a backup carries; `backup verify` shows it (RFC 150 R0).
- **`sui-id backup restore` now checks the key before writing
  anything.** It finds the key that will be in effect afterward —
  `SUI_ID_MASTER_KEY`, if set, otherwise the backup's own — and, when
  the restored database already carries RFC 100's sentinel, refuses on
  a mismatch, naming both fingerprints, never key bytes. A backup from
  before the sentinel existed cannot be checked this way; restore says
  so (RFC 150 R0).
- **Restore no longer writes a key file it would never use**: an
  environment-origin backup leaves no key file unless `--key-to-file`
  is given, and a key-file-origin backup restored while
  `SUI_ID_MASTER_KEY` is set leaves its key file unwritten too, since
  it would never be read (RFC 150 R0).
- **`backup restore --key-to-file PATH` now refuses to overwrite an
  existing file at `PATH`**, the same as it already refused to
  overwrite the database or the key file, unless `--force` is also
  given (RFC 150 R0 review).
- **`sui-id setup --admin-username`, and every CLI command naming a
  user by username (`admin user unlock`, `admin user reset-mfa`,
  `admin user recovery-link`), now trim the name**, matching every
  other entry point; `sui-id setup --admin-username " admin "` used to
  create a user literally named `" admin "` (RFC 150 §2).
- **A password-reset link is now sent only to a verified address**, from
  this release, with no transition period: every address existing
  before the upgrade starts out unverified. The forgot-password
  confirmation page says so, in the same words whether the address is
  unknown or simply not yet verified. See the upgrade guide's `v0.97.x`
  notes (RFC 101 §6.5).

### Fixed

- **Chromium-based browsers (Chrome, Edge, and others), and any other
  browser that applies `form-action` to the redirects following a
  form, could silently stop at sui-id's own page after signing in,
  consenting, or choosing an account, instead of returning to the
  application** —
  since `0.17.0`, when `form-action 'self'` (kept to protect every
  page that holds a password or a code) was first set. These browsers
  apply that directive to every redirect that follows a form
  submission, not just its first hop, so a 303 that eventually left
  sui-id's origin to reach the client's own address was blocked
  partway, with no error shown. A second attempt worked, because by
  then the person was already signed in and no form was involved in
  the retry — the symptom an administrator would recognise in their
  own support history. sui-id now answers these exits with a page
  that moves on by itself (and offers a link, for a browser or script
  that does not), which starts a new navigation the directive no
  longer restricts; `form-action 'self'` itself is unchanged
  (RFC 153).

### Security

- **The release binaries now build OpenSSL 3.5.10** (was 3.5.9). OpenSSL 3.5.10, published 2026-12-01, fixes 13
  vulnerabilities, all rated Low by OpenSSL. sui-id uses OpenSSL only to verify passkey signatures (through
  `webauthn-rs`); every TLS connection uses rustls. Twelve of the 13 are in features sui-id does not use: QUIC, DANE,
  TLS 1.3's Suite B option, AES-SIV, AES-GCM-SIV, and CMS/PKCS#7. The thirteenth (CVE-2026-107493) needs a caller that
  passes an existing certificate stack to `PEM_X509_INFO_read*`, which nothing in sui-id is known to do. The binaries
  attached to `0.95.0` and `0.96.0` carry 3.5.9.
- **`/metrics` honoured a session after it had ended.** Off by default
  (`server.metrics_enabled`); with it on, anyone still holding the
  cookie for a session that had been revoked or had expired, or that
  belonged to a since-disabled or deleted administrator or auditor,
  could still read the endpoint. It now resolves a session the same way
  every other admin page does. What it exposes is aggregate counters
  only — sign-in attempts, tokens issued and revoked, active sessions,
  outbox, signing keys, request durations — no credential or personal
  data. Every release from `0.76.0` through `0.96.0` is affected.
- **Master-key rotation left five sealed columns under the old key.**
  After a rotation, a pending SMTP password change stayed under the old
  key until it was confirmed or expired, and a federation client secret
  until the next start; federated sign-ins in flight across a rotation
  failed. Rotation, and the startup key check, now reseal and probe
  every registered sealed column from one registry, not six tables
  named by hand.

## [0.96.0] — 2026-12-01

**A relying party can now rely on `auth_time`, on `prompt` and `max_age` being honoured or refused, and on a
rotated signing key being published five minutes before it signs (RFC 152).** **Changed:** every ID token carries
`auth_time`; `prompt=login` and `max_age` send the user through sign-in again, and `prompt=none` answers with an
error instead of showing a page; `request`, `request_uri` and `claims` are refused where they were silently ignored;
a fresh-sign-in request now reaches a federated provider too, and a provider that does not confirm it is refused;
userinfo returns `preferred_username` and `name` only under the `profile` scope. **Added:** `prompt=consent`,
`prompt=select_account`, `id_token_hint` checked against whoever is signed in, and discovery's
`prompt_values_supported`, `claims_supported` and three `*_parameter_supported` fields. **Security:** `ed25519-dalek`
3.0 and `curve25519-dalek` 5.1 (RUSTSEC-2026-0620): the binaries attached to each GitHub Release since `0.89.0` are
built with stable Rust and do not contain the affected backend; a build from source with a nightly compiler, run on a
CPU with AVX-512 IFMA, does. **On upgrade:** every refresh token issued before it is revoked, so each user signs in
again once per app; and userinfo returns `preferred_username` and `name` only to an app whose granted scope includes
`profile`, which the app must request and the administrator must allow.

### Changed

- **Every ID token now carries `auth_time`**: when the user last
  presented a credential to sui-id, at sign-in or at a step-up. For a
  federated sign-in, it is the provider's own `auth_time` when it sends
  one, and otherwise the moment sui-id accepted its answer. An ID
  token from a refresh repeats the original `auth_time`, never a later
  one (RFC 152 D2).
- **An app's empty scope list no longer permits any scope.** At
  upgrade, each such app is given an explicit list: `openid`, then
  every other scope this deployment defines. The database then refuses
  an empty list (RFC 152 D9).
- **Refresh tokens issued before the upgrade are revoked**, because
  their sign-in time was never recorded. Each user signs in again once
  per app. Every authorization code is deleted too. A code is valid
  for 60 seconds, so at most a sign-in in progress during the upgrade
  is lost.
- **`prompt=login` and `max_age` now send the user through sign-in
  again**, and a new sign-in in a browser ends the session it
  replaces: one browser never holds two sessions. A request carrying
  `request`, `request_uri` or `claims` is refused with the
  specification's own error, where it was silently ignored before.
  `prompt=none` answers `login_required` or `consent_required`
  instead of showing a page (RFC 152 D1, D2, D3).
- **When a relying party asks for a fresh sign-in, a federated sign-in
  now asks the provider for one too** (`prompt=login`, `max_age=0`)
  and checks its `auth_time`. A provider that does not confirm it is
  refused, and the user can sign in another way (RFC 152 D2).
- **A rotated signing key is published in JWKS five minutes before it
  signs anything**, so relying parties have time to fetch it first.
  Only a retired key can be deleted: never the key that is signing,
  nor one waiting to sign (RFC 152 D5).
- **The userinfo response returns `preferred_username` and `name`
  only when the granted scope includes `profile`**, where they were
  previously returned whatever the scope (RFC 152 D4). `0.95.0`'s notes
  announced it. A relying party that shows names requests `profile`,
  and the administrator allows `profile` on that app's page.

### Added

- **`prompt=consent`** always shows the consent screen, even when the
  app's own policy would skip it.
- **`id_token_hint`** is checked against whoever is actually signed
  in, where it was previously accepted and ignored.
- **Discovery's `prompt_values_supported`**, generated from the one
  list `/oauth2/authorize` itself honours.
- **`prompt=select_account`** shows a choice between continuing with
  the signed-in account and signing in as someone else, before
  consent. Combined with `prompt=login`, *Continue* re-authenticates
  that same account (RFC 152 D3).
- **Discovery's `claims_supported`**, generated from every claim an ID
  token or the userinfo response can carry, and
  `claims_parameter_supported`, `request_parameter_supported`,
  `request_uri_parameter_supported` (all `false`) (RFC 152 D6).

### Security

- **`ed25519-dalek` 3.0, and with it `curve25519-dalek` 5.1** (RUSTSEC-2026-0620:
  a scalar multiplication arithmetic bug in `curve25519-dalek`'s AVX-512 backend,
  fixed in 5.1.0). sui-id signs ID tokens with Ed25519 through these crates.
  **The backend is compiled only by a nightly Rust compiler.** The binaries
  attached to each GitHub Release since `0.89.0` are built with stable Rust, so
  they do not contain it. A build from source with a nightly compiler, run on a
  CPU with AVX-512 IFMA, does: if you build sui-id that way, upgrade. Signatures
  are unchanged: a test now pins the signer to RFC 8032's test vector, and
  signing keys stored by earlier releases are read the same way.

## [0.95.0] — 2026-11-28

**The audit CSV export can no longer be forged, or made to run a formula, by text an unauthenticated visitor
controls** — every release from `0.36.0` through `0.94.0` is affected. **The console is rebuilt around what an
operator does** (RFC 149): apps, not clients, with one shared form; a grouped sidebar replacing the flat row and
*Settings*; the users, apps and audit-log lists page 50 at a time and say exactly what they show, with the audit
CSV streamed out in full; a 5-step getting-started path; and in-place help on nine sections. **Added:** the
password breach check can now be changed after setup, from *Sign-in settings*. **Fixed:** an unchecked
*Confidential client* box still created a confidential app, in every release through `0.94.0`; the audit log's own
count and its CSV export now match what the page shows; several language and narrow-viewport fixes. **Removed:**
the retired footer, the settings-tab strip and the dead `/me` page, with the types and strings only they used.

### Added

- **The password breach check can now be changed after setup**, from
  *Sign-in settings*. Raising it (`off` → `warn`, `off`/`warn` → `block`)
  saves immediately; lowering it asks for a confirmation screen and a
  fresh step-up first, and records the change with the old and new
  mode. An auditor sees the current mode and no form.

### Changed

- **No list says less than it is.** Users and apps page 50 at a time
  (`?page=N`), newest-created last, with Previous/Next links and a
  "Showing X–Y of Z" caption; a page past the end shows the last
  page. The audit log pages the same way, but by its own event
  sequence (`?before=`/`?after=`) rather than an offset, so new events
  arriving between page reads neither shift nor repeat a row; its
  filter is kept across pages. The audit log reads better too: five
  columns (its own copy button moved into the target cell), a sticky
  header, and no sideways scroll at 1280px; the filter form fits at
  375px with a 200% font. The dashboard's recent events, a user's
  recent activity, and `/me`'s own now say they show the newest N —
  the dashboard's also links to the full audit log.
- **The app pages say *app*, not *client*** — headings, buttons and
  empty states (*Add an app*, *Edit app*, *Delete app?*). The protocol's
  own terms (*client ID*, *client secret*, *confidential client*,
  *public client*) are unchanged, since they are a relying party's
  documentation's own words, not this console's.
- **The app form (register/edit a client) is one shared form now**,
  not two. Standard scopes (`openid`, `profile`, `email`,
  `offline_access`) are checkboxes generated from the same list
  discovery advertises — `openid` is always on and always saved, even
  if the submission omits it; anything else goes in a separate
  *Additional scopes* field, checked against RFC 6749 §3.3 syntax and
  refused if it names a standard scope exactly or comes within one
  typo of one (offering the standard name instead), with a stored
  pre-release near-miss shown the same way and held until corrected.
  Redirect and post-logout URIs are one input per URI, each with its
  own *Remove* and a shared *Add another* — this still works with
  JavaScript off, which only adds or removes a row server-side and
  saves nothing; with it on, `uri-rows.js` does the same thing in
  place. Every error names the field it is about, never a line
  number. `sui_id_core::admin::clients::CreateClientSpec` gained
  `homepage_uri`, `privacy_policy_uri` and `tos_uri`, previously
  edit-only; `sui_id_web::pages::AppFormData` replaced its three
  named scope-checkbox fields with one ordered list.
- **`client.create`'s audit record now carries `consent_policy`** —
  the policy chosen at creation, previously recorded only on a later
  edit.
- **An app whose scope list is empty is named on its edit page.** An
  empty list lets a request name any scope at all (apps from before
  v0.29.12 may still have one). The form says so above the scopes and
  starts from the new-app default, since saving it sets exactly what is
  ticked; before, an unrelated edit would have restricted the app
  silently.
- **The error a relying party receives for a scope its app does not
  allow** now points to the app's page in the console (*Applications →
  Apps*) instead of *Admin → Clients* and an *Allowed scopes* field,
  neither of which exists any more.
- **The dashboard's "Getting started" checklist is now a 5-step path**,
  each with its own status: protecting the administrator account,
  setting up email, and adding a first app are marked *Done* once
  they are; reviewing sign-in and session settings is always
  *Recommended*; adding a federation provider is *Optional* until one
  exists. The path folds to one line once the first three steps are
  done, is shown only to an administrator, and no longer prompts for
  SMTP twice — the standalone action item is suppressed while the
  path already names it.
- **Help, on request.** Nine sections of the console have a small `?`
  that opens, in place, at most three sentences and a *Learn more*
  link to the operator's guide; the signing-key rotation explanation
  that was always shown is now one of them. The copy buttons' hover-only
  tooltips are gone: no page carries a `title=` attribute any more.
- **The dashboard shows two more action items**: a kept pre-rotation
  master-key backup past its own review date (with that date and its
  custody reference, read fresh on every request so a `backup renew`
  or `backup remove` is reflected without a restart), and the count of
  federation providers that require review before they can be
  enabled.
- **Every console page now resolves its language the same way every
  other page already did**: the person's saved preference, then the
  `sui_id_lang` cookie, then the browser's `Accept-Language`, then the
  server's default. The console used a shorter chain of its own (the
  preference, then the server default), so one person could see the
  console in one language and their own pages in another. **If you
  relied on the server default to set the console's language**, a
  browser that asks for another supported language now wins; save a
  personal language (account menu → *Language*) to fix it.
- **A denied DNS answer's reason is now a short, understandable
  label** (for example *a private network address*, *a loopback
  address*) instead of the deny table's own English registry-row name,
  in every locale.
- **The console's navigation is a grouped sidebar**, not a flat row of
  links: *Overview*, *People*, *Applications*, *Sign-in*, *Security*
  and *System*, each with its own items, the current one marked. The
  settings pages are now found under their groups instead of a shared
  tab strip; each one's heading names it, with its group above in
  small text. The theme selector and *Language* moved into the account
  menu, which now holds *My account*, *Language*, the theme buttons
  and *Sign out* with both the console's chrome and the account
  chrome. The footer is removed; the version is now shown only inside
  the console, below the account menu. **Every URL still works** —
  nothing moved, only where it is found from. An operator's theme
  preference is set from the account menu, where their other personal
  settings are. A signed-out page (sign-in, setup, an error) no longer
  offers one: it follows the saved theme, or the device's.
- **For anyone building against `sui-id-store`:** `change_hibp_mode`
  takes a `HibpModeAuthority`. With `StrengthenOnly`, a change that would
  lower the stored mode is refused (`StoreError::Conflict`) inside the
  command's transaction, so no read made before it can turn a raise into
  an unconfirmed lowering.
- **For anyone building against `sui-id-web`:** a console page now names
  its place in the navigation as `Chrome::Console { username, item }`,
  so an admin page cannot render the console without one; the person's
  own pages, for someone who can read the console, use the new
  `Chrome::ConsolePersonal { username }`. `Shell`'s `current` property
  is removed.

### Fixed

- **The audit log's own count read as the total no matter how many
  entries actually matched** — it counted the (at most 200, then
  2,000 for the CSV) rows a query happened to return, not every
  matching row. It now counts with the same filter the page itself
  uses.
- **The audit CSV export stopped at 2,000 rows with nothing to say
  so.** It now exports every matching row, streamed a page at a time
  so memory stays flat regardless of how many rows match; its own
  first line states the filter and the time of export.
- **The dashboard no longer scrolls sideways at 375px wide.** The
  range tabs now wrap instead of forcing a 401px-wide row.
- **System → General's hint for the default language was false for
  the console**: it said the browser's `Accept-Language` came first,
  which the console ignored. It now states the one order every page
  uses.
- **Two texts were Japanese whatever the reader's language**: the
  dashboard's chart ranges, and System → Email's connection-test
  result. Both now follow the reader.
- **Four messages pointed to *Settings*, which the sidebar replaced**:
  the dashboard's SMTP warning now names *System → Email*; its
  `cookie_secure` warning names the configuration file, where that is
  set; the setup wizard's last step points to the dashboard. **The
  password-breach (HIBP) warning told administrators to enable it in
  the console, which nothing there can do**: the mode is chosen in the
  setup wizard and cannot yet be changed afterwards. The warning, and
  the operator's guide, now say so.
- **A page header's actions wrap** instead of pushing past the window
  at 375px with a 200% font.
- **At 375px with a 200% font**, the dashboard's summary cards and an
  open help block no longer widen the page; the help `?` is a 44px
  target.
- **The account menu's items show the keyboard focus ring.** A rule
  removed it, leaving only the hover tint to show where focus was.
- **At a large font size, the skip link no longer widens every page**
  (at 375px wide and 200% font, it was 484px wide).
- **`sui-id dev` claimed the password breach check was off, and it was
  not** — nothing ever wrote the setting, so it stayed at its ordinary
  default (`warn`), and dev mode made live breach-check requests.
  Seeding now turns it off, as the terminal banner and the Quick Start
  say. The console's dev banner no longer states it, since the mode can
  be changed afterwards on *Sign-in settings*.

- **An unchecked *Confidential client* box still created a confidential
  app**, in every release through `0.94.0`. A browser sends nothing for an
  unchecked box, and the form's handler read that absence as
  *confidential*, so a public client (a browser or mobile app, which keeps
  no secret) could not be created from the console. The app form now reads
  an unchecked box as public, and only a confidential app is given a
  secret. On an earlier release, dynamic client registration with
  `"token_endpoint_auth_method": "none"` creates a public client.

### Removed

- `sui-id-web`: `MeSecurityData`, `render_me_security` (the dead `/me`
  page nothing routed to), `SettingsTab` (the settings tab strip's
  own type, replaced by the sidebar naming the open page directly).
- `sui-id-i18n`: `footer_tagline`, `footer_a11y_group_label`,
  `a11y_keyboard`, `a11y_screen_reader`, `a11y_contrast`,
  `theme_toggle_light_title`, `theme_toggle_auto_title`,
  `theme_toggle_dark_title` (the retired footer); `settings_tab_security`,
  `settings_tab_authentication`, `settings_tabs_aria`,
  `settings_title_basic`, `settings_title_security`,
  `settings_title_authentication`, `settings_title_logs`,
  `settings_title_advanced`, `settings_email_page_title` (the retired
  settings tab strip and its shared page title);
  `signing_keys_rotate_explanation_1/2/3` (folded into the new
  rotation help text); the four `dashboard_getting_started_*` fields
  (replaced by the 5-step path's own set).
- `sui-id`: `resolve_admin_locale` (every console handler now takes
  `RequestLocale` instead).
- `sui-id-core`: `SparklineRange::label_ja` (the labels are
  translated strings now).

### Security

- **The audit CSV export quoted a value incorrectly, and never neutralised a
  formula.** A double quote inside a value was written as *three* quotes
  instead of two, breaking the field it was in and letting the rest of that
  value be read as further columns or a further row by any CSV reader.
  Separately, a value beginning with `=`, `+`, `-` or `@` was written as is;
  a spreadsheet evaluates such a value as a formula when the file is opened
  (CWE-1236) — one path is `=HYPERLINK("https://…", "…")`. **Anyone who can
  reach the sign-in page could plant this text, without authenticating**: a
  failed sign-in for an unknown username records the submitted username,
  exactly as typed, as that audit row's target. **Every release from
  `0.36.0` through `0.94.0` is affected.** An operator who upgrades should
  treat any audit CSV exported before this release with care: do not open
  one in a spreadsheet with formulas enabled, and do not trust its rows over
  the console's own audit log, whose hash chain this defect never touched.
  A double quote is now doubled (RFC 4180), and a value beginning with `=`,
  `+`, `-`, `@`, a tab, or a carriage return is now prefixed with `'`, so a
  spreadsheet shows it as text rather than evaluating it.

## [0.94.0] — 2026-11-26

**`admin master-key rotate` now requires an old-key custody choice** (retain
until a named date, or discard once verified). **A rotation, and for the first
time `backup restore`, now refuse outright while sui-id is running against the
same database.** New commands settle or renew a kept backup, and the
kept-backup finding is reported until one is. **Added:** the password
minimum can be raised from the *Authentication* tab, and the threat model's
inventory is now a checked contract (gate G24). **Fixed:** the
password-policy refusal is now in the page's own language and names the
actual minimum, not a fixed one; two inaccuracies in the OIDC reference are
corrected; the README states plainly where embedding stands. **Removed:**
the old `.bak.<timestamp>` key-file naming, replaced by one fixed name kept
under the custody choice above. **Security:** token introspection now
answers inactive for a disabled or deleted user's access token, agreeing
with `/oauth2/userinfo`.

### Added

- `admin master-key backup remove --confirm-retired-or-reencrypted
  [--verification-reference TEXT]` settles a kept pre-rotation backup
  by verifying it against its own rotation record and unlinking it —
  no secure-erasure claim, an ordinary file removal.
- `admin master-key backup renew --until <RFC3339_INSTANT>
  --custody-reference <TEXT>` moves a `--retain-backup-until` backup's
  review date forward.
- **The kept-backup finding**: a `--retain-backup-until` backup past
  its own review date is reported, repeatedly, at every start and
  beside `admin master-key rotate --check`'s own precondition lines,
  until it is renewed or removed. Never removed automatically.
- **The password minimum can be raised** from the *Authentication*
  settings tab (never below 12, never above 128; dev mode keeps 8
  regardless). Applies to every new password — a reset, a self-service
  change, an admin recovery link — never to passwords that already
  exist. Audited as `settings.password_min_len.changed`.
- **The threat model's inventory, as a contract**: `contracts/threat-model.toml`
  (RFC 097 stage 1) records every actor, asset and trust boundary. A
  new gate, **G24**, fails when an HTTP route, a database table, or a
  CLI command is in no boundary's inventory, derived fresh from
  `router.rs`, the migrations, and the CLI reference each run — never
  recalled from the contract itself.

### Changed

- **`admin master-key rotate` now requires an old-key custody choice**:
  `--retain-backup-until <RFC3339_INSTANT> --custody-reference <TEXT>`,
  or `--discard-backup-once-verified --verification-reference <TEXT>`.
  `--check` needs neither. Rotation is now journaled end to end: every
  step is recorded before it runs, and a crash part-way is completed or
  undone automatically, at the next start or rotation attempt.
- `docs/src/guides/operators.md`'s rotation section is rewritten for
  the above: the custody choice, the kept-backup finding, settling a
  backup, and what an interrupted rotation leaves — and now documents
  the whole protocol as crash-safe, replacing the earlier "not yet
  crash-safe" warning.

### Fixed

- **A rotation now refuses while sui-id is already running against the
  same database** — the server, or any other sui-id command, not only
  another rotation — instead of completing beside it and silently
  leaving later-written rows sealed under the key the rotation just
  replaced, unreadable after the next restart.
- **`backup restore` now refuses while sui-id is running against the
  same database, as a rotation does** — before reading the backup or
  prompting for a passphrase, naming the same lock file. Before, it
  would overwrite the database and key file whether or not the server
  had them open, and report nothing was wrong.
- **The password-policy refusal was always in English**, regardless of
  the page's own language, and always named the same length even where
  a different minimum actually applied (setup vs. dev mode vs. the
  configured minimum). Both the reset and self-service change pages
  now state the minimum that was actually checked against, in the
  page's own language.
- **The OIDC reference said two things that were not true.**
  - It said upstream ID tokens in federation were not verified
    against the upstream's JWKS. They are, since RFC 096-B1.
  - It said only that `prompt` and `max_age` were not enforced. It
    now says what that means for a relying party: they are ignored
    without an error, so a code returned to `prompt=login` is not
    evidence of a new sign-in, and no `auth_time` is issued.
    RFC 152 (Accepted) is to honour or refuse them.
- **The README and the introduction now say where embedding stands**:
  a contract for embedding sui-id (RFC 119) is accepted, but no
  embeddable module exists or is scheduled. Before, a prospective host
  read only that sui-id offers no plugin system.

### Removed

- The old `.bak.<timestamp>` naming for the archived key file, visible
  to an operator watching the directory during a rotation, is gone —
  the pre-rotation backup now has one fixed name,
  `<key_file>.pre-rotation`, kept under the operator's own custody
  choice above.

### Security

- **Token introspection reported a disabled or deleted user's unexpired
  access token as active**, while `/oauth2/userinfo` already refused
  it — the two endpoints disagreed about the same user at the same
  moment. A resource server that relies on introspection, rather than
  userinfo, kept accepting such a token for up to the access-token
  lifetime after an administrator disabled or deleted the account.
  Introspection now answers inactive for such a token, matching
  userinfo.

## [0.93.1] — 2026-11-23

**The master key is now checked at every start**: a key that cannot open
the existing database is refused, and so is a missing key file over
existing data, instead of a new key being generated over it. The command
line is grouped by task; every old form still works, and a usage error now
exits 2, not 1. `sui-id init` writes a starting configuration, and `sui-id
admin master-key rotate --check` says whether a rotation could start,
changing nothing. Destructive confirmations state their consequence in
full, with any count as its own figure, and a refused federation-provider
check says what failed and what to do. Startup recovery for a rotation
stopped during preparation is in place; rotation itself does not write
that preparation yet. **Fixed:** Google can now be enabled as a federation
provider (its DNS answer was larger than sui-id accepted), and the unlink
page says truthfully which sign-in methods remain. **Security:** an
account still linked to a federation provider could be given a local
password through an administrator-issued recovery link (RFC 103 T10);
issuing such a link, and signing in with such a password, are now refused.
Rotation also refuses a symlinked key file, and `url` 2.5.9
(RUSTSEC-2026-0592) and `cookie` 0.18.3 (RUSTSEC-2026-0594) are taken.
**This is `0.93.0`'s content**: `0.93.0` was never published in full (see
its entry below). Two release defects are also fixed: the `sui-id` crate
packages, and the release check no longer races its LDAP server's start.

### Added

- **`sui-id init` writes a commented configuration to start from**
  (`--production` for the production template), and never overwrites a
  file; `sui-id` run in a terminal with no configuration offers to create
  one.
- **`sui-id admin master-key rotate --check` reports whether a rotation
  could start, and changes nothing.**
- **Startup now recovers a key rotation that stopped during
  preparation**: it cleans the leftover workspace and continues on the
  active key, or refuses before starting and changes nothing. Nothing
  writes such a workspace yet, so no operator sees this until rotation
  itself uses the journal.

### Changed

- **The GitHub Release is titled with its version alone**, `0.93.1`, the
  same as its tag, not `sui-id 0.93.1`. GitHub already shows the
  repository's name beside it.
- **The command line is grouped by task** (`sui-id help` lists it on one
  screen); every earlier form still works, prints a one-line notice naming
  its new form, and keeps working until 1.0. **A usage error** (an unknown
  option, or a missing required value) **now exits with status 2**, the
  common convention, instead of 1; a script that tests for exactly 1 after a
  usage error should test for non-zero. The help overview now fits an
  80-column terminal, one line per command.
- **A destructive confirmation states its consequence in full, not a
  muted aside, with any count shown as its own prominent figure** (how
  many users lose a federation provider, how many signing keys retire);
  **a refused federation-provider check says what failed and what to
  do next**, instead of a generic "check the server log".

### Fixed

- **The `sui-id` crate could not be packaged**, so `0.93.0` never reached
  crates.io. `sui-id init --production` and `config sample --production`
  embed `sui-id.example.toml`, which lived at the repository root, outside
  the crate. The packaged crate could not compile. The file now lives in
  the crate (`crates/sui-id/sui-id.example.toml`), with a symlink at the
  repository root, and `cargo package -p sui-id` verifies.
- **The release check's LDAP server could be seeded before it had really
  started.** The OpenLDAP image bootstraps with a temporary server that
  it starts and then stops. The readiness probe could pass against that
  server, and the seed then hit the gap: this is what stopped `0.93.0`'s
  first publish attempt. The probe now waits for the image's own
  end-of-startup marker, then for the real server.
- **Federation with Google failed at Check and enable**: its signing-key
  host answers with 16 DNS addresses, and sui-id refused any answer with
  more than 8. The cap is now 32 in total, and every address in an
  answer is still checked before one is used.
- **Unlinking a federation provider said a user keeps their other
  sign-in methods, even when they had none.** It now names which remain
  (password, passkey, another provider, or a directory). If none does,
  it says so plainly, and offers what to do next: disable or delete the
  account, or, after unlinking, issue a recovery link.

### Security

- **`cookie` 0.18.3 (RUSTSEC-2026-0594)**: in 0.18.2, *private*
  (encrypted) cookies could repeat a nonce in a process that forks.
  sui-id is not affected: it enables no private cookies and never forks.
  It is updated so the release carries no known advisory.
- **`url` 2.5.9 (RUSTSEC-2026-0592)**: 2.5.8 could overflow its stack in
  `Url::origin()` on nested `blob:` URLs. sui-id calls it on a federation
  provider's endpoints only after requiring `https`, so an upstream
  could not reach it. Its other calls take the operator's own
  configuration.
- **sui-id now checks the master key at every start, and refuses a key
  that does not open the database instead of failing later at
  sign-in**; a missing key file over existing data is refused instead
  of being silently replaced by a new key, which would have made that
  data unreadable.
- **Rotation refuses a symlinked key file, and checks that the filesystem
  supports what it needs before it starts.**
- **An account still linked to a federation provider could be given a
  local password, which then worked without the provider.** An
  administrator could issue a recovery link to such a user; the user (or
  the administrator, as courier) set a password with it, and could sign
  in with that password even after the provider stopped vouching for
  them. RFC 103 forbids this (threat T10), and its check had lapsed:
  federated accounts are stored as local accounts, and the check looked
  only at that. A recovery link is now refused for any account with a
  federation link, both when it is issued and when it is used. Password
  sign-in refuses such an account too, which also closes any password
  this already produced. Issuing one needed an administrator with a
  fresh step-up and a second factor, and was audited; nothing outside
  that path could reach it. **If you issued a recovery link to a
  federated user before this release**, that user may hold a local
  password: the audit log records each issue
  (`user.recovery_link.issued`).

## [0.93.0] — 2026-11-23

> **Never published in full; superseded by 0.93.1.** Tagged 2026-11-23 at
> `c2dd902`. Its publish (run 45104786378) published `sui-id-shared`,
> `sui-id-i18n`, `sui-id-store`, `sui-id-core` and `sui-id-web` at 0.93.0.
> Then `sui-id` itself failed to package: it embedded a file from outside
> the crate. `sui-id` 0.93.0 and the GitHub Release were never published.
> The same changes ship as `0.93.1`, with that fixed.

**The master key is now checked at every start**: a key that cannot open
the existing database is refused, and so is a missing key file over
existing data, instead of a new key being generated over it. The command
line is grouped by task; every old form still works, and a usage error now
exits 2, not 1. `sui-id init` writes a starting configuration, and
`sui-id admin master-key rotate --check` says whether a rotation could
start, changing nothing. Destructive confirmations state their
consequence in full, with any count as its own figure, and a refused
federation-provider check says what failed and what to do. Startup recovery
for a rotation stopped during preparation is in place; rotation itself
does not write that preparation yet. **Fixed:** Google can now be enabled as a federation
provider (its DNS answer was larger than sui-id accepted), and the unlink
page says truthfully which sign-in methods remain. **Security:** an
account still linked to a federation provider could be given a local
password through an administrator-issued recovery link (RFC 103 T10);
issuing such a link, and signing in with such a password, are now
refused. Rotation also refuses a symlinked key file, and `url` is updated
to 2.5.9 (RUSTSEC-2026-0592).

### Added

- **`sui-id init` writes a commented configuration to start from**
  (`--production` for the production template), and never overwrites a
  file; `sui-id` run in a terminal with no configuration offers to create
  one.
- **`sui-id admin master-key rotate --check` reports whether a rotation
  could start, and changes nothing.**
- **Startup now recovers a key rotation that stopped during
  preparation**: it cleans the leftover workspace and continues on the
  active key, or refuses before starting and changes nothing. Nothing
  writes such a workspace yet, so no operator sees this until rotation
  itself uses the journal.

### Changed

- **The command line is grouped by task** (`sui-id help` lists it on one
  screen); every earlier form still works, prints a one-line notice naming
  its new form, and keeps working until 1.0. **A usage error** (an unknown
  option, or a missing required value) **now exits with status 2**, the
  common convention, instead of 1; a script that tests for exactly 1 after a
  usage error should test for non-zero. The help overview now fits an
  80-column terminal, one line per command.
- **A destructive confirmation states its consequence in full, not a
  muted aside, with any count shown as its own prominent figure** (how
  many users lose a federation provider, how many signing keys retire);
  **a refused federation-provider check says what failed and what to
  do next**, instead of a generic "check the server log".

### Fixed

- **Federation with Google failed at Check and enable**: its signing-key
  host answers with 16 DNS addresses, and sui-id refused any answer with
  more than 8. The cap is now 32 in total, and every address in an
  answer is still checked before one is used.
- **Unlinking a federation provider said a user keeps their other
  sign-in methods, even when they had none.** It now names which remain
  (password, passkey, another provider, or a directory). If none does,
  it says so plainly, and offers what to do next: disable or delete the
  account, or, after unlinking, issue a recovery link.

### Security

- **`url` 2.5.9 (RUSTSEC-2026-0592)**: 2.5.8 could overflow its stack in
  `Url::origin()` on nested `blob:` URLs. sui-id calls it on a federation
  provider's endpoints only after requiring `https`, so an upstream
  could not reach it. Its other calls take the operator's own
  configuration.
- **sui-id now checks the master key at every start, and refuses a key
  that does not open the database instead of failing later at
  sign-in**; a missing key file over existing data is refused instead
  of being silently replaced by a new key, which would have made that
  data unreadable.
- **Rotation refuses a symlinked key file, and checks that the filesystem
  supports what it needs before it starts.**
- **An account still linked to a federation provider could be given a
  local password, which then worked without the provider.** An
  administrator could issue a recovery link to such a user; the user (or
  the administrator, as courier) set a password with it, and could sign
  in with that password even after the provider stopped vouching for
  them. RFC 103 forbids this (threat T10), and its check had lapsed:
  federated accounts are stored as local accounts, and the check looked
  only at that. A recovery link is now refused for any account with a
  federation link, both when it is issued and when it is used. Password
  sign-in refuses such an account too, which also closes any password
  this already produced. Issuing one needed an administrator with a
  fresh step-up and a second factor, and was audited; nothing outside
  that path could reach it. **If you issued a recovery link to a
  federated user before this release**, that user may hold a local
  password: the audit log records each issue
  (`user.recovery_link.issued`).

## [0.92.0] — 2026-11-18

**The console is easier to read and to find things in**: AAA contrast in a
new palette, text that follows the browser's font size, 44px controls, the
account menu on every page, labelled main actions, a chosen option you can
see, and a password-match indicator as you type. Also fixed: a
missing `sui-id.toml` now says how to create one; destructive buttons'
labels in dark mode, and disabled fields, were below contrast; a user's
activity table and the *My account* pages showed their facts in the wrong
place or run together; people outside the console no longer see its
links on their own pages; and a federated refusal for a missing verified
email now says what happened, not what the provider never said. And a
crash-injection harness now checks master-key rotation against a simulated
power loss.

### Changed

- **The main action on the users, apps and signing-keys pages now says
  what it does** (previously an icon alone); **the federation providers
  and signing keys pages say how to fill an empty list**, instead of
  just naming it empty; and **creating an app now offers the same
  consent-policy choice editing already did**, instead of only being
  settable after creation.
- **`sui-id.example.toml` now names every configuration key the binary
  accepts**, including `user_sources`, `federation_providers`,
  `metrics_enabled`, `metrics_listen_addr` and `access_log`, which it
  previously omitted — set or commented with its default, same as every
  other key.
- **The console's colours move to a calmer slate palette, and every
  text reaches 7:1 contrast (WCAG AAA) in light and dark mode.** Status
  badges carry their meaning in a word and a border, not in coloured
  text. The interface honours the system's "increase contrast" setting.
- **Text follows your browser's font size, and is slightly larger by
  default.** Buttons and fields are at least 44 pixels tall. Hints stay
  visible while you type, instead of disappearing the moment you start.
  Your account menu, with sign-out, is on every page, set apart from
  the navigation. A confirmation's optional reason no longer says
  "disabling" when the action isn't one.
- **A chosen option is now clearly marked** — the setup wizard's language
  and password-security steps, and *My account*'s language setting —
  with a border and tint, not only the browser's own radio dot.
  **Password forms say whether the confirmation matches as you type**,
  on setup, password change, and password reset: "The passwords match."
  or "The passwords do not match yet." Nothing is sent anywhere; the
  comparison runs in the page.

### Fixed

- **A missing `sui-id.toml` now says how to create one**, instead of a
  bare "No such file or directory": where to find `--print-sample-config`,
  where the production template is, and the configuration reference,
  pinned to this binary's own release.
- **Destructive buttons' labels were unreadable in dark mode (2.78:1).**
- **A disabled form field's text was faint (2.34:1).** It was drawn at 38%
  opacity; it now uses the same explicit disabled colours as a disabled
  button.
- **A user's recent activity showed values under the wrong headings**: three
  column headings over six columns, so the actor's ID sat under *Action*.
  It now has the audit log's own headings.
- **The *My account* overview and MFA pages ran their facts together**
  ("Passkeys0Active sessions1"). Each now has its own labelled row.
- **A person who is not an administrator saw the console's links on their
  own *My account* pages** (Users, Settings and the rest), which then
  refused them. They now see their account menu alone; administrators and
  auditors keep the console.
- **A federated sign-in refused for want of a verified email now says what
  happened** (the identity provider sent no verified email) **and what to
  do** (contact the administrator), instead of claiming the provider
  reported the email unverified — which it may never have said anything
  about.

### Tests and CI

- **A crash-injection harness now checks master-key rotation against a
  simulated power loss, not only a killed process.** The two models
  disagree: a kill-only test passes a rotation with no syncs at all, which
  the power-loss model catches immediately. The harness holds today's
  rotation to the invariant that some file always holds the key the
  database is actually sealed under, at every point a crash could land,
  reproducing the design's own prototype against the real code.

## [0.91.1] — 2026-11-15

**Master-key rotation is now durable against a power loss, except
between its two renames, and refuses a key that came from
`SUI_ID_MASTER_KEY`.** The Kani proof harnesses in `authz.rs` are
removed, and `sui-id-store` loses `users::set_last_login` and gates
`signing_keys::insert_with_plaintext` behind `test-support`. Two flaky
tests are also fixed, and the release workflow no longer races crates.io's
download CDN. **This is `0.91.0`'s content**: `0.91.0` was never published in
full (see its entry below).

### Changed

- **The Kani proof harnesses in `authz.rs` are removed.** Nothing ran
  them, and the authorization tests already check the same five
  properties on every CI run. Those tests now also fail to build, or fail,
  if a role or action is added without being tested.

- **`sui-id-store` no longer exports `users::set_last_login`.** It had no
  callers anywhere in the workspace; `last_login_at` is written by the
  login-completion functions directly. `signing_keys::insert_with_plaintext`
  is now built only under `#[cfg(test)]` or the `test-support` feature —
  it inserted a signing key with its plaintext key material unsealed, a
  shape production code must never call; its five callers are all test
  code.

### Fixed

- **Rotating the master key now syncs the new key to disk, and its
  directory, before re-sealing, and makes the re-seal itself durable
  before the key files are renamed.** It also syncs the directory after
  each rename. Before, a power loss during or just after a rotation could
  leave the database sealed under a key that never reached the disk
  (from `0.87.1`, which moved the staging before the re-seal without
  syncing it). It could also roll the re-seal back after the new key file
  was already in place, since the database's write-ahead log was not
  checkpointed first. **One window remains until RFC 100 ships**: a
  failure or power loss between the two renames can leave nothing at the
  configured key path. Do not start sui-id until the staged key is moved
  there. The command's error and the operator guide's *Recovering a
  rotation that stopped partway* both say so.
- **`admin rotate-key` refuses when the key comes from
  `SUI_ID_MASTER_KEY`.** Before, it rotated the key file, which the server
  then ignored, so the next start used a key that no longer opened the
  database.

### Tests and CI

- **A pre-migration backup test no longer fails when the clock's second
  ticks over mid-test**, as it did once on CI. It predicted one snapshot
  name, and `open()` read the clock again. It now covers every second of a
  two-minute window. `sui-id-store` gains
  `backup::pre_migration_snapshot_path_at`, the same name for a given
  instant.
- **Tests no longer send `000000` as a TOTP code that must be wrong.** For
  one test's fixed secret it was the right code at 2026-11-14 22:20:30 UTC,
  and that test failed then. Nine sites now ask for a code that no accepted
  step takes.

- **The publish workflow waits for each crate to be downloadable before
  the next one.** `cargo publish` waits for the registry index, but the next
  crate's verification downloads from crates.io's CDN, which can still
  answer 404 for a crate published seconds before. `0.91.0`'s publish
  stopped on exactly that. A new step, `scripts/wait-for-crate-download.py`,
  polls the exact URL cargo fetches after each of the first five crates,
  and fails with that URL and its status if the CDN never answers.

## [0.91.0] — 2026-11-15

> **Never published in full; superseded by 0.91.1.** Tagged 2026-11-15 at
> `c5b95ee`. Its publish (run 43708004082) stopped after `sui-id-shared` and
> `sui-id-i18n` 0.91.0 reached crates.io: `sui-id-store`'s verification then
> got a cached 404 from crates.io's download CDN for the just-published
> `sui-id-shared`. The other four crates, and the GitHub Release, were never
> published. Rather than finish it from a long-lived workstation token, the
> same changes ship as `0.91.1`, through the workflow, with that race fixed.
> **Its changes are listed under 0.91.1.** Depend on `0.91.1`, not on the two
> stray `0.91.0` crates.

## [0.90.0] — 2026-11-14

**Federation providers are now administered from the admin UI, with a
"Sign in with …" button on the login page for each one enabled.**
Upgrading disables federated sign-in through every configured provider,
until an administrator checks and re-enables each one — read the
[upgrade guide's v0.90.x section](docs/src/guides/upgrade.md#v090x)
before upgrading. This release also corrects the documentation's claim
that a user created on their first federated sign-in starts disabled. They
never did, so review such users if you relied on it. And it updates
`rustix` for a security advisory.

### Added

- **A "Federation providers" page in the admin UI
  (`/admin/federation-providers`), the first place an administrator can
  act on everything the entries below describe.** It lists every
  configured upstream identity provider with its state (enabled or
  disabled), review status, when the check behind its current enablement ran, and whether it
  has any linked users. Auditors can view it; only administrators see
  its action buttons. A provider whose configuration block was removed
  says so in its row and offers no Enable button, since that action
  could only fail.
- **Check and enable.** From a disabled provider's row, an administrator
  can check it against its real upstream — discovery document and
  signing keys, re-validated fresh — and enable it only if every check
  passes.
- **Check only.** The same check, without enabling: useful for
  confirming a provider is reachable and correctly configured before
  committing to turning it on.
- **Disable.** An administrator can take a federation provider offline
  at any time: federated sign-in through it stops immediately, any
  sign-in already in progress ends, and its users keep their links.
- **The login page now offers each enabled federation provider as a
  "Sign in with …" button.** It never did before, though this is what
  RFC 004 described from the start: until now, federated sign-in could
  only be started by typing `/auth/federated/{slug}/start` directly into
  the browser. A disabled provider offers no button.
- **Delete a federation provider.** From its row on the Federation
  providers page, an administrator can delete a provider that is both
  disabled and no longer named by any `[[federation_providers]]` config
  block — the confirmation states exactly how many users' federated
  sign-in ends, and the delete cannot be undone. A provider that is
  still enabled, or still configured, cannot be deleted; the message
  says what to do first.
- **Unlink a user from a federation provider.** From a user's own admin
  page, an administrator can see every federation provider that user
  has signed in through and unlink any one of them. **An unlink cannot be
  undone in this release:** nothing in sui-id re-links a user, so the
  confirmation is marked irreversible. Unlinking also does not end the
  user's open sessions or the tokens already issued to applications,
  since sessions do not record how they were opened. The confirmation says
  so, and that disabling the account ends both.

### Changed

- **On upgrade, every configured federation ("Sign in with…") provider
  is disabled, and stays disabled until an administrator checks and
  re-enables it, at Federation providers in the admin UI (above).**
  Upgrading adds durable trust-policy tracking to each provider, and an
  existing provider's configuration was never recorded durably enough to
  safely re-validate it automatically — so instead of guessing, this
  release disables every provider on upgrade rather than risk one
  running with policy nobody re-checked. Any federated sign-in already
  in progress at the moment of upgrade (including a pending
  second-factor step) is ended, not left half-completed; linked accounts
  and the upstream identity links themselves are unaffected and need no
  action. The startup warning naming each affected provider points at
  the real page and what to press there. See the [upgrade
  guide](docs/src/guides/upgrade.md#v090x) for the full checklist.
- **A federation provider's configuration is now validated more
  strictly at startup, and some previously-accepted configuration files
  will now refuse to start.** Each of these is checked for every
  `[[federation_providers]]` block:
  - `issuer` must be a canonical, absolute HTTPS URL, with no userinfo,
    query string, or fragment (a provider's own issuer page without a
    path, e.g. `https://accounts.google.com`, is still accepted — only
    its own serialized value, with no normalization, ever was and still
    is authoritative); its host may not be an IP address, `localhost`,
    or a name ending `.localhost`, `.local`, `.internal`, or
    `.home.arpa`, nor one of those zones itself (`local`, `internal`,
    `home.arpa`). An identity provider reachable only on a private
    network is not supported in this release, and there is no
    configuration escape hatch. Renaming it does not help: sui-id also
    refuses a name that resolves to a private, loopback or link-local
    address when it connects.
  - `client_id` must be 1–512 UTF-8 bytes with no control characters.
  - `scopes` must be a unique combination of `openid`, `email` and
    `profile`, and must include `openid`.
  - `allowed_origins`, when set explicitly (not left to its default of
    "the issuer's origin alone"), must include the issuer's own origin,
    and each entry must be written in canonical form, with no duplicates:
    lowercase host, no path or trailing `/`, and no `:443`.
  - `provision_mode` must be exactly `link_only` or
    `provision_on_first_login`; an unrecognized value now refuses to
    start instead of silently being treated as `link_only`.
  - `slug` must be 1–64 characters of lowercase letters, digits and
    hyphens, as the configuration reference already said, and no two
    blocks may share one.
  - `id_token_algs` must be one to four of `RS256`, `PS256`, `ES256` and
    `EdDSA`; `none` and the `HS*` family are refused.
- **The `enabled` key in a `[[federation_providers]]` block no longer
  enables anything.** Enabling a federation provider is now an
  administrator's own action, at **Federation providers** in the admin
  UI (above); a block that still sets `enabled = true` logs one warning
  per boot saying so. The key is still accepted, for now.
- **Editing a federation provider's trust policy in the config file now
  applies, on the next boot — and disables the provider.** Previously,
  editing `issuer`, `client_id`, `client_secret_env`, `scopes` or
  `provision_mode` for an existing provider was warned about but never
  applied, `allowed_origins` alone was rewritten in place without
  disabling the provider, and `id_token_algs` was the one field that
  *did* apply immediately, with no review at all. Now, startup compares
  every one of these seven fields against the stored value and, if any
  differ, replaces the provider's complete trust policy and disables it
  until an administrator checks and re-enables it — the same
  disabled/`requires_review` state an upgrade already puts an existing
  provider into. Any federated sign-in already in progress for that
  provider is ended, the same as on upgrade. `display_name` is not trust
  policy and still applies without disabling anything.
- **Removing a `[[federation_providers]]` block from the config now
  disables that provider on the next boot, instead of leaving its old
  configuration in force forever.** Its existing federation links are
  kept; nothing is deleted. Restoring the block keeps the provider
  disabled until it is checked and re-enabled.

### Security

- **Correction: a federated user created by `provision_on_first_login` is
  enabled at once.** The configuration reference said such a user was created
  disabled, for an administrator to approve. That was never true. With a
  public provider such as Google, `provision_on_first_login` lets anyone with
  an account there sign up. If you chose it relying on that note, review the
  users it has created, and see the operator guide's *Which to choose*.
- **`rustix` 1.1.6**, closing RUSTSEC-2026-0486: its xattr functions marked
  unwritten bytes as initialized when given a zero-length buffer (unsound).
  sui-id reaches `rustix` only through its mail and temporary-file
  dependencies, and the project denies unsound advisories, so it is updated
  rather than allowed. The scheduled `Security audit` caught it on
  2026-11-11.

---

## Older releases

| Version series | File |
|---|---|
| 0.80 to 0.89 | [docs/changelog/v0.80-v0.89.md](docs/changelog/v0.80-v0.89.md) |
| 0.70 to 0.79 | [docs/changelog/v0.70-v0.79.md](docs/changelog/v0.70-v0.79.md) |
| 0.60 to 0.69 | [docs/changelog/v0.60-v0.69.md](docs/changelog/v0.60-v0.69.md) |
| 0.50 to 0.59 | [docs/changelog/v0.50-v0.59.md](docs/changelog/v0.50-v0.59.md) |
| 0.40 to 0.49 | [docs/changelog/v0.40-v0.49.md](docs/changelog/v0.40-v0.49.md) |
| 0.30 to 0.39 | [docs/changelog/v0.30-v0.39.md](docs/changelog/v0.30-v0.39.md) |
| 0.20 to 0.29 | [docs/changelog/v0.20-v0.29.md](docs/changelog/v0.20-v0.29.md) |
| 0.10 to 0.19 | [docs/changelog/v0.10-v0.19.md](docs/changelog/v0.10-v0.19.md) |
| 0.1 to 0.9 | [docs/changelog/v0.1-v0.9.md](docs/changelog/v0.1-v0.9.md) |

[Unreleased]: https://github.com/nabbisen/sui-id/compare/0.99.0...HEAD
[0.99.0]: https://github.com/nabbisen/sui-id/compare/0.98.1...0.99.0
[0.98.1]: https://github.com/nabbisen/sui-id/compare/0.98.0...0.98.1
[0.98.0]: https://github.com/nabbisen/sui-id/compare/0.97.1...0.98.0
[0.97.1]: https://github.com/nabbisen/sui-id/compare/0.97.0...0.97.1
[0.97.0]: https://github.com/nabbisen/sui-id/compare/0.96.0...0.97.0
[0.96.0]: https://github.com/nabbisen/sui-id/compare/0.95.0...0.96.0
[0.95.0]: https://github.com/nabbisen/sui-id/compare/0.94.0...0.95.0
[0.94.0]: https://github.com/nabbisen/sui-id/compare/0.93.1...0.94.0
[0.93.1]: https://github.com/nabbisen/sui-id/compare/0.93.0...0.93.1
[0.93.0]: https://github.com/nabbisen/sui-id/compare/0.92.0...0.93.0
[0.92.0]: https://github.com/nabbisen/sui-id/compare/0.91.1...0.92.0
[0.91.1]: https://github.com/nabbisen/sui-id/compare/0.91.0...0.91.1
[0.91.0]: https://github.com/nabbisen/sui-id/compare/0.90.0...0.91.0
[0.90.0]: https://github.com/nabbisen/sui-id/compare/0.89.0...0.90.0
