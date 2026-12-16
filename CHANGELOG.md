# Changelog

All notable changes to sui-id will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **The setup wizard asks only for the administrator account** (welcome → admin → done; was five steps,
  welcome → admin → default language → password breach check → done). The done page, and `sui-id setup`'s
  printout, name *Server default language* and *Password breach check* and say where to set them: *System →
  General* and *Sign-in → Sign-in settings*, once two-factor authentication is set up.
- **The setup wizard's done page sends the new administrator to set up two-factor authentication**, at
  `/me/security/overview`, not to the admin console directly — the console stays closed to a console account
  with no factor (RFC 155 D2), and the wizard's administrator never has it yet.

### Removed

- **The setup wizard's default-language and password-breach-check steps**, and the first-run window that gated
  them. `/setup/lang` and `/setup/hibp` are now unconditional redirects to the console pages that own those
  settings.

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

## [0.89.0] — 2026-11-11

**sui-id can now be downloaded as a verified static binary, with no
toolchain needed.** A host with no CA certificates now starts, with a
warning, instead of crashing; and the bundled SQLite moves to 3.54.1,
closing a security advisory.

### Added

- **Downloadable static binaries, for x86_64 and aarch64 Linux, on every
  GitHub Release.** No Rust toolchain and no system OpenSSL needed —
  download, verify the checksum and the build-provenance attestation,
  install, run. Statically linked against **OpenSSL 3.5 LTS** (supported
  to 2030-04-08), built from OpenSSL's own verified source by the release
  workflow itself, not vendored through a crate — an OpenSSL security
  release means a sui-id release, with nothing else able to lag behind
  it. Each release carries `SHA256SUMS`, and a signed attestation for
  each file naming the release tag and commit it was built from. The
  ARM build does not use address randomisation for its own code (it is
  not position-independent); the x86_64 build does. The
  [Quick Start](docs/src/getting-started/quick-start.md) now leads with
  this path; `cargo install sui-id` and building from source remain, for
  anyone who already has the toolchain or needs a platform with no
  prebuilt binary.

### Fixed

- **sui-id crashed at startup on a host with no CA certificates**, whether
  HIBP breach-checking was on or off. Two clients built at startup —
  Pwned Passwords (HIBP) and the one outbound federation client — fell
  back to a `reqwest` constructor that panics in exactly that case. sui-id
  now starts regardless, with one warning naming what cannot verify TLS
  until the system's CA bundle (e.g. `ca-certificates`) is installed: HIBP
  breach-checks (which then let every password through unchecked, since
  HIBP already fails open), SMTP, LDAPS and federation sign-in. Each of
  those features fails on its own, when actually used, instead.

### Security

- **`rusqlite` 0.40.2 → 0.41.1 in `Cargo.toml`/`Cargo.lock`, bundling
  SQLite 3.54.1 (from 3.53.2), closing RUSTSEC-2026-0459** —
  CVE-2026-119375, CVSS 4.0 medium: SQLite before 3.54.0 can return
  uninitialised page-cache memory when a database file is opened
  together with a sibling `-wal` file whose page size differs from the
  main file's. It needs a crafted *pair* of files, and the victim must
  open them both.

  **Exposure: not meaningfully reachable.** sui-id opens two kinds of
  database file. One is its own live database. Planting a crafted `-wal`
  beside it needs write access to the data directory, and anyone with
  that could already replace the database and the master key. Taking a
  backup or the pre-migration snapshot only reads that live database.
  The other is the database inside a backup archive, which `verify` and
  `restore` stage **alone** into a fresh temporary directory. An archive
  has no place for a `-wal` file, so a crafted archive cannot supply the
  pair.

  **Every build carries the fix**: `cargo install sui-id`, a build from
  source, and the downloadable static binaries all bundle SQLite through
  the same `rusqlite`.

## [0.88.0] — 2026-11-08

**Upgrading is now previewable and backed up automatically — the reason
this release exists; a failed best-effort audit write now leaves an
error line instead of being silently discarded; and three fixes:
expired password-reset tokens are now cleaned up, and two
documentation corrections to the subcommand reference and `--help`.**

### Added

- **An automatic database snapshot before a migration that will actually
  run.** Starting a new binary now takes a plain, unencrypted `VACUUM
  INTO` snapshot beside the database first — named from the database's
  own file and the schema versions it spans — unless already at head, or
  there is nothing to lose (no database yet, or an empty one). Decline it
  with `--no-backup` (applies to the server's own start and to any
  subcommand that may migrate, not per-subcommand; still logged, so the
  decision is on the record). Not enough free space, or a snapshot that
  fails to write, refuses the start with one line on stderr and exit code
  **1** — nothing is migrated, and nothing is written. See the upgrade
  guide's "The pre-migration snapshot" and "Rollback".
- **`sui-id preview-upgrade [--config PATH]`**: before starting a new
  binary, see what it would do to your database — the
  stored schema version, the release that last migrated it, the migrations
  that would run and their names, and the version it would end at; when a
  migration is pending, also predicts the automatic snapshot above
  (enough space or not), so the preview and the start can never disagree.
  Reads only; it opens nothing for writing and needs no master key. A
  database this build cannot use prints the same refusal line startup
  would, and exits the same way. See the upgrade guide's "General
  procedure".

### Changed

- **A failed best-effort audit write now leaves an error line in the
  service log, naming the event, instead of being silently discarded.**
  `token.revoke`, `token.introspect`, `oauth2.exchange_code.user_revoked`,
  `audit.chain.verification_failed` and `auth.federation.signin.
  upstream_failure`'s pre-attempt case now go through a mechanism that
  always logs on failure; `auth.login.failure` and `auth.login.
  password_ok_mfa_required` (each already written by a separate, sealed
  path under the same name) log their own failure directly. The action
  these events describe was never affected either way — only whether a
  failure to record it was visible. See the audit event reference's new
  "Events that can be missing from the log" section for how to tell
  "never happened" from "happened, not recorded".

### Fixed

- **Expired password-reset tokens were never cleaned up.** The periodic
  cleanup task ran for every other expiring table but had no call into
  this one, despite the removal function existing since the feature
  shipped. Rows now age out on the same schedule as everything else;
  nothing about requesting or completing a reset changes.
- **`docs/src/reference/configuration.md`'s Subcommands table now matches
  the commands it documents.** `backup`/`restore`/`verify-backup` used
  `--dest`/`--src` instead of the real `--to`/`--from`; `restore` was
  described as prompting before an overwrite, when it refuses outright
  unless `--force` is given; `admin unlock-user` showed a positional
  username instead of `--username NAME`. **`admin rotate-key`'s row
  described Ed25519 signing-key rotation — it does nothing of the kind: it
  re-seals every encrypted column under a new master key, offline.** An
  operator who ran it expecting a routine signing-key rotation would have
  been surprised by what it actually does. `admin reset-mfa`, `admin
  revoke-registration-token`, `admin list-registration-tokens` and `admin
  legacy-dynamic-candidates` were missing from the table entirely.
- **`sui-id --help` listed `admin rotate-key`'s `--generate-new-key`,
  `--new-key PATH` and `--yes` under `setup`**, which takes none of them.
  They now appear under `admin rotate-key`.

## [0.87.2] — 2026-11-07

**Sign-in now follows only a same-site return path — the reason this
release exists; it also records a master-key rotation's re-seal in the
same transaction as a new audit event, `admin.master_key.resealed`, and
makes a rotation that stops partway diagnosable from the audit log.**

### Changed

- **Rotating the master key now records itself in the same transaction
  as the re-seal it performs.** Previously the six-table re-seal
  committed and the audit append followed, outside any transaction and
  best-effort — a crash between the two left no record that a re-seal
  had happened at all. The re-seal now carries its own event,
  `admin.master_key.resealed`, sealed with the mutation.
  **`admin.master_key.rotated` is unchanged** — it still fires
  separately, after the key file is replaced, best-effort; this is a
  new event alongside it, not a rename or a retirement.

- **A rotation that stops partway through is now diagnosable from the
  audit log.** `admin.master_key.rotated`'s own record now reports
  what it alone knows — the archive path and the path the new key was
  written to — rather than the row count, which belongs to
  `admin.master_key.resealed`. If this record fails to write, the CLI
  now says so on stderr instead of discarding the error; the rotation
  itself is unaffected, since it has already committed by then.
  `docs/src/guides/operators.md`'s rotation guide has a table mapping
  what the audit log shows after an interrupted rotation to what
  happened and what to do — including the one case that is **not** a
  half-finished rotation: a database rotated before this pair of
  events existed.

### Security

- **Sign-in now follows only a same-site return path.** Every place
  that redirects back to a caller-supplied `next`/`return_to` value —
  the sign-in form, both the password and second-factor completion
  steps, and the federated sign-in continuation — now requires it to
  be a plain path on this origin; any other value returns to that
  flow's own default destination instead. No action is needed on
  upgrade.

## [0.87.1] — 2026-11-03

**`sui-id admin rotate-key` no longer risks losing the master key
permanently to a disk error between the re-seal committing and the key
file being written — true of every release since the command was
added, v0.26.0; this release also documents plainly what a verified
audit chain actually proves, and makes a directory sign-in that
requires a second factor record itself in the same transaction as the
account mirroring it performs.**

### Changed

- **Documented plainly what a verified audit chain actually proves.**
  A verified chain catches tampering that did not recompute — a careless
  edit, a partial restore, corruption — not tampering by someone who
  edits the database and reruns the (unkeyed, published) hash. The
  reference docs previously left this unstated; they now say so, in
  [`docs/src/reference/audit-events.md`](docs/src/reference/audit-events.md)'s
  "Audit log integrity" section, matching the correction already made to
  [`docs/src/guides/operators.md`](docs/src/guides/operators.md). No
  behaviour changed.

- **A directory sign-in that requires a second factor now records itself
  in the same transaction as the account mirroring it performs.**
  Previously that mirroring (the local shadow copy of the directory
  account) happened outside any transaction, and its record was
  best-effort, written after the fact. No event name changes.

### Fixed

- **`sui-id admin rotate-key` could lose the master key permanently if
  the disk failed at the wrong moment, taking every encrypted column
  with it.** The command re-seals the database in one transaction,
  which commits, and only afterward touched either key file. Without
  `--new-key`, the new key exists only in memory until that point —
  it is persisted by exactly one write, after the commit. If that
  write (or the rename before it) failed, the key was gone, and
  nothing could decrypt signing keys, refresh tokens, TOTP secrets and
  recovery codes, WebAuthn credentials, SMTP configuration or the
  email outbox, ever again. **This has been true of every release
  since the command was added, v0.26.0 (2026-05-04).**

  The new key is now written to a sibling path (`<key_file>.new`),
  created atomically with owner-only permissions, *before* the
  re-seal runs. The two steps that follow the commit are then renames
  within one directory rather than a write, and if either fails the
  key survives at `<key_file>.new` for the operator to finish by hand.
  If that file is already present, the command refuses outright — it
  may be the only copy of the key the database is already using.
  `--new-key` behaves the same way, so recovery is one uniform
  procedure regardless of where the new key came from.

  **No action is needed on upgrade.** A rotation already completed is
  unaffected; this changes only what happens if the next one fails
  partway through.

## [0.87.0] — 2026-11-01

**These now record themselves in the same transaction as the change,
so an operation and its audit entry can no longer come apart: disabling
TOTP, renaming or deleting a passkey, revoking sessions singly or in
bulk, granting or revoking an application's access, issuing a
registration token, and completing first-run setup — which is now
all-or-nothing. Four event names retire with them: `mfa.disable`,
`webauthn.credential.delete`, `auth.sessions.bulk_revoke_self` and
`setup.create_initial_admin`.**

### Changed

- **Disabling TOTP, deleting or renaming a passkey, and revoking a
  session — one at a time or all at once — now leave an audit record,
  committed atomically with the change.** Some of these left no record
  at all before; others appended one best-effort, after the change had
  already happened, under a name that did not line up with its
  counterpart. **Three event names are retired**: `mfa.disable` and
  `webauthn.credential.delete` are replaced by `auth.mfa.factor_removed`
  (a `method` field says which factor); `auth.sessions.bulk_revoke_self`
  is replaced by `auth.sessions.revoked`, which now also covers a
  relying party signing a user out, not only the self-service "sign out
  other sessions" button. **If you query, filter or alert on any of the
  three retired names, those rules will stop matching after this
  release** — update your tooling to the replacements above. A fourth
  event, `auth.mfa.factor_renamed`, is new: passkey nicknames were
  previously unrecorded when changed. A session revocation triggered by
  a relying party is recorded **without an actor whenever the request
  carries a usable `id_token_hint`** — that identifies the user by a
  token rather than by a signed-in session, so the record does not
  claim the user was present. An `identified_by` field says which of
  the two identified them.

- **Revoking an application's access, granting or changing consent, and
  issuing a registration token now leave an audit record, committed
  atomically with the change.** None of these three left any record
  before. A revoke that finds nothing to revoke — a double-submit, or a
  stale page — still returns you to the page as it always did, and now
  writes no record, so the log never shows a revocation that did not
  happen. Granting consent records whether it was a first approval or a
  change to an application's previously granted scopes.

- **First-run setup is now all-or-nothing.** The administrator account,
  its signing-key bootstrap and the initialized flag used to commit as
  separate writes; a failure partway through could leave an instance
  already initialized while the operator was told setup had failed. A
  failed attempt now rolls back completely and can simply be retried.
  The event `setup.create_initial_admin` is retired, replaced by
  `admin.setup.completed` — if you query, filter or alert on the
  retired name, that rule will stop matching after this release.

- **Upgrading from an old database is now verified in automated testing,
  not assumed.** Every schema version this project has ever shipped —
  including the one historical shape left behind by a known-fixed
  `0.29.7` data-loss bug — is checked before each release: populated
  with representative data, brought forward to the current schema, and
  confirmed to still hold that data, unchanged, in every table that
  carries operator or user records. An operator upgrading from an old
  release now has the same evidence a fresh installation always had.

## [0.86.0] — 2026-10-29

**An administrator can now set a client's homepage, privacy-policy and
terms-of-service links, which the consent screen shows for
administrator-registered clients; and federation-provider configuration
writes now commit atomically with their audit records.**

### Added

- **An administrator can set a client's homepage, privacy-policy and
  terms-of-service links**, on the client-edit page. They are shown on
  the consent screen for administrator-registered clients only — never
  for a dynamically registered one, the same rule the homepage link
  already followed. The write commits atomically with its audit
  record, `client.app_identity_changed` (which three of the fields
  changed, never the URLs themselves). A client's logo is not part of
  this: still unavailable to edit, and still unaffected by this form's
  own save.

### Changed

- **Creating a federation provider from config, and updating its
  allowed-origins list from config, now commit atomically with an audit
  record.** Both happen at startup, not on an administrator action: a
  `[[federation_providers]]` block absent from the database is created,
  and a configured allowed-origins list that differs from the stored
  one is written over it. Until this release neither wrote any audit
  record at all — the only trace was a log line that may or may not be
  retained. Both now commit as one transaction and record the event:
  `federation.provider.created` (the provider's `slug` and `issuer`,
  never the client secret) and `federation.provider.allowed_origins_changed`
  (the origin count before and after, never the origin lists
  themselves). Nothing an operator sees changes on a boot that already
  succeeded.

## [0.85.0] — 2026-10-27

**RFC 094 M2b's client-administration wave: every remaining
administrator write on clients and signing keys now commits atomically
with its audit record.** Fourteen inventory rows, four stages. **Two
audit event names are retired** — see `Changed` — and **three security
gaps close**, two of which an operator may want to read before
upgrading. **M3 closed on 2026-10-25**: the legacy dynamic-registration
candidates were disposed of by a chain of preconditions, not by a report
finding none, which RFC 095 does not accept as evidence.

### Added

- **`sui-id admin revoke-registration-token --id ID`.** A registration
  token issued by `sui-id admin issue-registration-token` can now be
  withdrawn. See `Security` below for what this closes.

- **`sui-id admin list-registration-tokens`.** Lists every
  registration token's id, creation time, use count and revoked state
  (never the token itself). `sui-id admin issue-registration-token`
  now also prints a token's id alongside the token, so an operator can
  record it and revoke the token later without this listing command or
  the database.

### Changed

- **A client's lifecycle, metadata, secret and signing-key writes now
  commit atomically with their audit records (RFC 094 M2b wave 4).**
  Creating, updating, disabling, re-enabling and soft-deleting a client;
  rotating its secret; setting a dev-mode secret; deleting a signing
  key; and revoking a registration token each previously committed their
  database change and then appended the audit row best-effort, so a
  failing append left the change applied with no record of it. Four of
  those paths wrote **no audit record at all**:
  `client.consent_policy_changed` and the dev-mode secret patch were
  declared and emitted by nothing, and disable and delete are covered
  under `Security`. Nothing an administrator sees changes on a request
  that already succeeded.

- **Two audit event names are retired: `client.set_allowed_scopes` and
  `client.set_post_logout_redirect_uris`.** The administrator
  client-update form changes allowed scopes, post-logout redirect URIs
  and consent policy in one save, and those three writes now commit in
  one transaction — which can carry exactly one audit event. They are
  replaced by **`client.update_form`**, whose note carries
  `allowed_scopes_count`, `post_logout_redirect_uris_count` and
  `consent_policy`. **If you query, filter or alert on either retired
  name, those rules will stop matching after this release**; grep your
  tooling for both strings. The counts are recorded rather than the
  lists themselves, because an unbounded caller-supplied list has no
  place in a hash-chained record.

- **The consent screen no longer shows a dynamically registered client's
  homepage link.** It already withheld such a client's `logo_uri` (RFC
  095 M3); the homepage link now follows the same rule. An
  administrator-registered client's link is unaffected — see `Security`.

### Removed

- **Breaking, for crates depending on `sui-id-core`:**
  `admin::update_client`, `admin::set_client_allowed_scopes` and
  `admin::set_client_post_logout_redirect_uris` are removed;
  `admin::delete_client` and `admin::update_client_basic` gain a
  `clock: &SharedClock` parameter, and `admin::delete_signing_key` loses
  one. `sui-id` itself is unaffected — this matters only if you depend
  on the library crate directly.

### Fixed

- **Creating a client did not refresh the CORS redirect-origin cache
  (RFC 094 M2b wave 4 stage 4).** `crates/sui-id/src/http/cors.rs` has
  always documented that this cache is rebuilt on every client
  mutation, but `create_client` never called the rebuild — only
  updating, disabling, deleting or re-enabling a client did. A newly
  created client's redirect URI was therefore not recognised by the
  token endpoint's CORS check until some other client mutation (or a
  server restart) rebuilt the cache afterward. The rebuild now runs
  after every client creation too. No action is needed on upgrade.

### Security

- **Disabling or deleting a client now revokes its refresh tokens in
  the same transaction, and records how many it revoked.** Until this
  release both operations performed two uncoordinated writes — the client row, then the
  revocation of that client's refresh tokens — with no transaction
  around them. If the revocation failed, the client row had already
  committed: the administrator saw an error, the client was in fact
  disabled or deleted, **its refresh tokens were still valid**, and no
  audit record was written for any of it. Both now commit as one
  transaction, and the event records how many tokens were revoked.

  **Severity: low, and it required a database error to occur.** Nothing
  an attacker can trigger, and no privilege is gained that was not
  already held — the holder of an existing refresh token keeps it
  slightly longer than the operator intended. It matters because it is
  the recovery path: an administrator disables a client *because*
  something is already wrong, and the failure mode told them the
  operation had not happened when half of it had. **If you have ever
  seen an error from disabling or deleting a client, re-run it after
  upgrading**; present in every released version with this feature.

- **An issued client-registration token can now be withdrawn:
  `sui-id admin revoke-registration-token --id ID`.**
  `sui-id admin issue-registration-token` mints a bearer token for RFC
  7591 dynamic client registration. The token never expires — the
  command writes no expiry — and until this release nothing could
  revoke one: the database column existed and no code path set it, so a
  leaked, unredeemed token stayed redeemable indefinitely and the only
  remedy was editing the database by hand.
  `sui-id admin revoke-registration-token --id ID` now sets it.

  **Severity: low, because of what a redeemed token actually buys.** A
  dynamically registered client is created **disabled**, so its
  registrant cannot obtain any token until an administrator consciously
  enables it. The exposure is an unwanted disabled client row, not
  access. **If you have issued registration tokens and cannot account
  for all of them, revoke them after upgrading** — `sui-id admin
  list-registration-tokens`, added in this same release, shows every
  token's id, use count and revoked state, and
  `issue-registration-token` now prints a token's id when it mints it.

- **The consent screen no longer renders a dynamically registered
  client's own `client_uri` as the application's link.** Such a client
  supplies `client_uri` at registration, and until this release the
  consent screen rendered the client's name as a hyperlink to it. RFC 095 M3 had already stopped the screen
  from showing such a client's logo, for the same reason, and the
  homepage link was not covered by that rule. It is now.

  **Severity: low.** The consent screen is reached only for an **enabled**
  client, so an administrator had already reviewed and enabled the
  registrant in question, and the link was user-activated and carried
  `rel="noopener noreferrer"` with a same-origin referrer policy. No
  action is needed on upgrade.

## [0.84.0] — 2026-10-25

**RFC 094 M2b's settings waves: the pending-settings-change commands made
atomic with their audit events, and the six settings writes that
previously left a partial trace or none at all.** This cut also closes a
timing-and-response oracle on `/oauth2/token` and moves `ctutils` past
RUSTSEC-2026-0385 — **read `Security` below before judging how urgently to
upgrade**; neither follows from the settings work. This release does not
finish M2b: wave 3 (federation configuration), wave 4 (client
administration — nine best-effort appends through one helper), and the
authority switch after them remain for `0.85.0` and later.

### Changed

- **Creating and cancelling a pending settings change
  (`settings.pending_change.created`/`.cancelled`) can no longer be
  applied with its audit record silently dropped (RFC 094 M2b stage 1).**
  Before this release, each committed its database change first and then
  appended the audit row best-effort — a failing append left the change
  applied with no record of it. Both now commit atomically with their
  audit event, in one transaction. This is a durability fix in the audit
  trail, not a new restriction: an administrator creating or cancelling a
  pending settings change sees the same outcome as before on every
  request that already succeeded. `settings.pending_change.applied` and
  `.binding_failed` get the same treatment in RFC 094 M2b stage 2, below.
- **A failed confirmation of a pending settings change no longer
  consumes it (RFC 094 M2b stage 2).** Applying a pending change now
  checks the session/actor/CSRF binding *before* deciding whether to
  consume the row, instead of after. Previously, any binding failure —
  including one from a party that only held the pending-change id, with
  none of the credentials that actually bind it — burned the change: the
  administrator's queued update was gone, with the generic "expired or
  no longer valid" message giving no indication it had ever existed. The
  caller-facing message is unchanged; what changes is that the change
  survives a failed confirmation attempt and can still be completed
  correctly afterward. The attempt is still recorded
  (`settings.pending_change.binding_failed`), which now also commits
  atomically rather than best-effort.

### Fixed

- **A pending settings change (for example, a new SMTP password) could
  be consumed and never applied, silently discarding the administrator's
  change (RFC 094 M2b stage 2).** Confirming a pending change previously
  deleted it from the database first and only validated and applied the
  new settings afterward; if that later step failed — an invalid value,
  or any other error — the change was already gone, the setting was
  never updated, and the confirmation page reported only that the
  pending change "has expired or is no longer valid," with nothing to
  indicate the administrator's input, not the change itself, was the
  problem. Validation, decryption and sealing the new secret now happen
  *before* the pending change is touched, and the delete, the setting
  write, and the audit event now commit together in one transaction — a
  validation failure leaves the pending change exactly as it was,
  retryable.
- **Four operator actions produced no audit record at all, not merely
  one that could be lost on a failing write (RFC 094 M2b stage 3).**
  Changing the server default language or the breach-password (HIBP)
  check mode from the admin settings page, changing the idle-session
  timeout, changing the concurrent-session cap, and rotating the
  `/metrics` endpoint's bearer token from the CLI each wrote the setting
  with no audit append anywhere in the code — `settings.idle_timeout.changed`,
  `settings.max_sessions.changed` and `settings.metrics_token.rotated`
  were declared in the audit-event inventory since this project's
  transactional-audit work began and never emitted by anything until
  now. All four (plus the HIBP mode change, which already had a record
  from the setup wizard but not from the settings page) now commit the
  setting change and its audit event in one transaction. The SMTP
  configuration's own direct-save path (not the password-change path,
  fixed above) moves from a best-effort append after a separate commit
  to the same one-transaction shape.

### Security

- **`ctutils` 0.4.3 → 0.4.5 in `Cargo.lock`, closing RUSTSEC-2026-0385**
  — *"Non-constant-time mask generation and `u128` comparisons"*,
  published 2026-10-23. No `Cargo.toml` specification changed and no
  other dependency moved; `ctutils` is a transitive RustCrypto utility.
  It is **reachable on two paths that matter here**: `digest` → `sha2`,
  used for registration- and metrics-token hashing and the audit hash
  chain, and `universal-hash` → `poly1305` → `chacha20poly1305`, the AEAD
  that seals secrets at rest. It also reaches `hmac` → `pbkdf2` through
  the SMTP client.

  **Exposure: limited to pinned builds. No separate advisory is issued.**
  `ctutils` has been in this project's lockfile since **v0.22.0**
  (2026-05-04) and every release up to and including `0.83.0` pins a
  version the advisory covers. **Installing with `cargo install sui-id`,
  as the README and quick-start describe, was never affected** — Cargo
  ignores a package's bundled `Cargo.lock` by default and resolves a
  fresh dependency graph, which has had the fixed `ctutils` available
  since 2026-10-23. A crate depending on `sui-id-core` or its siblings is
  likewise unaffected, for the same reason. What *is* affected is a build
  that pins this project's lockfile — `cargo install --locked`, a build
  from a release tag's checkout, or a binary compiled before 2026-10-23.
  **If you run one of those, rebuild**; `cargo update -p ctutils` is
  sufficient and needs no source change. The authoritative record of the
  underlying flaw is RUSTSEC-2026-0385 itself.

- **The token endpoint's pre-authentication failures — an unknown
  `client_id`, a disabled or deleted client, and a wrong `client_secret`
  — now return the identical response and cost the identical wall-clock
  time, closing a timing-and-response oracle on `/oauth2/token` (RFC 123
  D4).** Before this change, a wrong secret ran a real Argon2id
  verification (~34 ms) while an unknown, disabled or deleted client
  returned in well under a millisecond with a distinct error code
  (`invalid_client` vs. `unauthorized_client`) and description — letting
  a caller distinguish "this client id does not exist or cannot
  authenticate" from "this client id exists and the secret was wrong" by
  timing alone, response content alone, or both. All three now return
  `invalid_client` with the identical description `"client
  authentication failed"`, and the two that previously skipped Argon2
  entirely now run the same dummy verification
  (`password::DUMMY_PHC`) every other rejecting branch on this path
  already used. The real reason is still logged at `warn` on the server
  with the claimed `client_id`, so an operator debugging an integration
  is not left as uninformed as the caller.

  **Severity: low. No advisory is issued.** The oracle disclosed, for a
  `client_id` the caller already held, whether that id named an existing
  client and whether it was enabled — and nothing else: no secret, token,
  authorization code or user data was obtainable through it. A `client_id`
  is a version-4 UUID, so the oracle could not be used to discover
  clients, only to ask about one already in hand; and a `client_id` is not
  confidential in the first place, since it travels in the
  `/oauth2/authorize` URLs a browser carries. Both branches date to the
  first service implementation (2026-04-25) and are therefore present in
  every released version with a token endpoint. Operators upgrading do not
  need to act.

## [0.83.0] — 2026-10-22

**RFC 095 M3's remaining implementation: the field rules, the registration
response, persistence of the three metadata fields, the authentication/grant
matrix, browser presentation, and the read-only legacy-candidate report.**
This release does not close M3 — closure additionally needs a durable
disposition of every candidate `sui-id admin legacy-dynamic-candidates`
reports, and sign-off on that evidence by the approver RFC 095's closure
field names, on the architect's assessment of it — neither of which is in
this cut. *Corrected 2026-10-25: this entry originally said "the
architect's acceptance", inverting that field. The architect assesses the
evidence and is not the one who signs off on it.*

### Added

- `clients` gains three new columns — `token_endpoint_auth_method`,
  `grant_types`, `response_types` (migration `0049`) — and dynamic
  registration now stores what it already validated and echoed (RFC 095
  M3 stage 4a). All three are nullable with no default: a client row from
  before this migration, or created by an administrator, has `NULL` in
  all three and is marked "Auth method unrecorded" wherever the admin UI
  already shows a client's provenance. **No authentication behaviour
  changes in this release.** The token endpoint does not read these
  columns yet; enforcing them is a separate, later change (RFC 095 M3
  stage 4b). If you see `token_endpoint_auth_method` in a client's data
  for the first time, it is being recorded now, not newly checked.
- **API change, `sui-id-shared`:** `ClientSummary` and `ClientEditData`
  gain `token_endpoint_auth_method: Option<String>`. Field access is
  unaffected; code that builds either with a struct literal, or matches
  one exhaustively, needs the new field. Neither type is
  `#[non_exhaustive]`, so this is a breaking change for those callers.
- New admin subaction: `sui-id admin legacy-dynamic-candidates [--config PATH]`
  (RFC 095 M3 stage 6). Read-only — it lists `clients` rows that a
  pre-RFC-094 bug (commit `48946f6` through `930513b`) may have left
  mislabelled `admin` when they were really self-registered via RFC 7591.
- `POST /oauth2/register` now accepts `response_types` (RFC 095 M3 stage 2).
  It was previously an outright-rejected unsupported member; the only
  accepted value is `code`, which is also the default when the member is
  absent.
- `POST /oauth2/register`'s response now includes `client_id_issued_at`
  (always) and `client_secret_expires_at` (only when a secret was issued;
  always `0`, meaning this deployment's secrets do not expire) (RFC 095
  M3 stage 3). RFC 7591 §3.2.1 makes the latter required whenever a
  secret is issued; neither field existed before this stage.

### Changed

- **`tokio` 1.54.0 → 1.54.1 in `Cargo.lock`.** 1.54.0 was yanked from
  crates.io. No `Cargo.toml` specification changed — the requirement is
  still `1.40` — and no other dependency moved. Added during this
  release's preparation, because this project's `Security audit` workflow
  runs `cargo audit --deny unsound --deny yanked` and a yanked crate in
  the lockfile is a release blocker by that policy, not a warning.

- `POST /oauth2/register`'s `scope` is now required and validated against
  this deployment's scope catalog (RFC 095 M3 stage 2): 1–32 unique,
  known tokens, including `openid`. It was previously optional and
  unvalidated — an absent or arbitrary `scope` is now rejected with
  `invalid_client_metadata` instead of being silently accepted.
- **`token_endpoint_auth_method`'s default is now `client_secret_basic`,
  per RFC 7591 §2 — it was `client_secret_post`.** Both are confidential
  (a secret is issued either way); a caller that relies on the specific
  default method string rather than sending one explicitly will now see
  `client_secret_basic` in the response.
- **`grant_types`' default is now `authorization_code` alone — it was
  `authorization_code` plus `refresh_token`.** A caller that did not send
  `grant_types` and relied on the response offering `refresh_token` by
  default must now request it explicitly, with the `offline_access` scope
  (see below).
- `refresh_token` in `grant_types` now requires the `offline_access` scope,
  and `offline_access` now requires `refresh_token` in `grant_types` — one
  without the other is rejected with `invalid_client_metadata`.
- `client_name` is now validated: trimmed, 1–128 Unicode scalars, at most
  512 bytes, and must not contain a control or bidi override/isolate
  character. It was previously accepted as any non-empty string.
- `logo_uri`, `client_uri`, `policy_uri`, and `tos_uri` now require a
  canonical HTTPS URI. The previous check also allowed `http://localhost`
  and `http://127.0.0.1`; dynamic registration no longer shares that
  allowance with administrator-created clients.
- `post_logout_redirect_uris` now enforces its full policy: at most 16
  entries, unique, each a canonical HTTPS URI. It previously only rejected
  a non-`https` entry; a non-canonical HTTPS URI (an explicit default
  port, for instance), a duplicate, or more than 16 entries are now also
  rejected.
- `POST /oauth2/register`'s successful response now echoes
  `redirect_uris`, `grant_types`, `response_types`, and `scope` in one
  canonical (sorted) order, regardless of the order the request used (RFC
  095 M3 stage 3). `redirect_uris` and `scope` are also stored in that
  same order, so a later read of the client agrees with what the
  registration response showed.
- **Every invalid-token state on `POST /oauth2/register` — no token,
  a malformed token, and (checked against the store) an unknown, revoked,
  or exhausted token — now returns the identical response: `401
  Unauthorized`, the same body, and a `WWW-Authenticate: Bearer` header
  (RFC 095 M3 stage 3).** Previously the three store-checked states
  returned `400` with different body text than the other two, which let a
  caller distinguish "no plausible token was presented" from "a
  real-looking token was presented and turned out invalid" — by status
  code alone, before reading the body. **If you handle registration
  errors by status, a `400` from this endpoint is now a `401`.** This is
  recorded as a behaviour change rather than a security fix: a
  registration token is 32 random bytes, so the distinction confirmed
  only that a presented value was well-shaped and gave no purchase on
  guessing one.
- Public error descriptions on `POST /oauth2/register` no longer include
  the value that was rejected — a submitted URI, scope token, or
  `token_endpoint_auth_method` string. They name the field and, for a
  list-shaped field (`redirect_uris`, `post_logout_redirect_uris`,
  `scope`), the zero-based index of the offending entry instead.
- `POST /oauth2/register` now also sends `Pragma: no-cache`, alongside
  the existing `Cache-Control: no-store`, on every response.
- **A `refresh_token` grant can now fail after it previously would have
  succeeded, if the client's `allowed_scopes` policy was narrowed after
  the refresh token was issued (RFC 095 M3 stage 4b §6).** The refresh
  grant issues from the scope recorded on the refresh-token row at the
  time it was created, and until this stage never re-checked that scope
  against the client's *current* scope policy — so narrowing a client's
  allowed scopes had no effect on refresh tokens issued before the
  change. It is now re-checked on every refresh, the same
  `enforce_scope_policy` call the initial authorization already uses,
  and a now-out-of-policy refresh is rejected with `invalid_scope`. A
  long-lived refresh token that an administrator believed they had
  already restricted may now stop working where it previously did not —
  this is the fix taking effect, not a regression.

### Fixed

- **A dynamically registered client's logo no longer renders on the
  consent screen (RFC 095 M3 stage 5).** Previously, any client's
  `logo_uri` was emitted as an `<img src>` on the consent page regardless
  of how the client was registered. For a dynamically registered client
  this is no longer the case — the logo block (image and caption) is
  omitted entirely; an administrator-created client's logo is unaffected.
  No request to the registrant-controlled image origin was ever made in
  practice — sui-id's default `Content-Security-Policy` (`img-src 'self'
  data:`) already blocked the cross-origin load — so this closes a gap
  between what was emitted and what RFC 095 requires, not an exploitable
  one.

### Security

- **The token endpoint now enforces the registered
  `token_endpoint_auth_method` and the channel a client credential
  arrives on, instead of accepting a correct `client_secret` regardless
  of either (RFC 095 M3 stage 4b).** Specifically, all of the following
  are now refused with `invalid_client` where they were previously
  accepted, for both the `authorization_code` and `refresh_token`
  grants: a client registered with `token_endpoint_auth_method: "none"`
  presenting any `client_secret` at all; a `client_secret_basic` client
  presenting its secret in the request body instead of the
  `Authorization: Basic` header; a `client_secret_post` client
  presenting its secret via the `Authorization: Basic` header instead of
  the body; and a client presenting its secret on *both* channels in the
  same request (RFC 6749 §2.3.1). A client row whose stored
  `token_endpoint_auth_method` predates migration `0049` (`NULL` —
  genuinely never recorded, RFC 095 M3 stage 4a's own C1 decision)
  remains exempt from the channel check, unchanged. A client row whose
  stored value is present but outside the three RFC 7591 §2 values this
  build recognises — reachable only by a database changed from outside
  the application, such as a hand-edit or a restore from a different
  build — is now refused rather than silently treated as exempt, closing
  a fail-open in how that case was read.

  **Severity: low.** No released version could be made to accept a
  credential it should have refused. The two rows that need a stored
  `token_endpoint_auth_method` — `client_secret_basic` presented in the
  body, `client_secret_post` presented via Basic — were not violable
  before this release, because no version before it stored the method at
  all. The two that were reachable in released versions gain an attacker
  nothing: a public client has no secret, so a spurious one it presents
  authenticates nobody who could not already authenticate without it, and
  PKCE still applies; and a caller who can set an `Authorization` header
  already controls the request they are sending. The fail-open corrected
  alongside them needs a client row written from outside the application,
  and is not reachable in any released version either, the column being
  new in this one. **No advisory is issued.** Operators upgrading do not
  need to act.

## [0.82.0] — 2026-10-20

**A dependency and security maintenance cut: no behaviour changes.**
`cargo update` moved the lockfile only — `Cargo.toml`'s pinned versions are
unchanged.

### Security

- **`rustls` updated from 0.23.45 to 0.23.46, closing four advisories
  reachable through this project's TLS client path.** *Severity: Medium
  (highest of the four).* `rustls` reaches this project through `reqwest`, a
  production dependency of `sui-id-core` used for federation egress — the
  TLS client that talks to upstream OIDC providers. The four:
  **RUSTSEC-2026-0346** (Medium 4.0 — `Debug` implementations for client
  session values could expose TLS secrets in a log or panic message),
  **RUSTSEC-2026-0349** (Low — an unauthenticated `ServerHello` could
  downgrade a later connection to classical key exchange),
  **RUSTSEC-2026-0348** (Low — brotli certificate-decompression could
  allocate up to 1 GiB before authentication) and **RUSTSEC-2026-0347**
  (Low — buffered application data could be sent to the outer server after an
  ECH rejection).
- **`quinn-proto` updated from 0.11.15 to 0.11.19, closing five more
  advisories, two rated High 7.5 — none of which were ever reachable from
  this project.** `reqwest` declares `quinn` as an optional HTTP/3
  dependency; this workspace does not enable the feature that pulls it in,
  and `cargo tree -i quinn-proto` finds no path into the build on any
  target. `cargo audit` reads `Cargo.lock`, which carries the union of every
  optional dependency's transitive graph regardless of which features are
  enabled, which is why these showed up in a scan at all. Named here so a
  reader does not conclude from "two High advisories fixed" that this
  project was ever exposed to them — it was not.

## [0.81.0] — 2026-10-20

**A federated sign-in can now complete its own local second factor.** Before
this release the verifier and its promotion path (RFC 096-B1 stages 8, 10a,
10b, 11) existed with no caller: a federated sign-in that needed a second
factor wrote a continuation row and set cookies nothing read, and completed
through the generic local path instead. Stage 12 wires `/admin/login/mfa`
onto the verifier directly, carrying forward both protections that switch
would otherwise have dropped silently — the account lock, and the generic
pending row's own consumption at completion. The federated callback's token
endpoint authentication and its discovery cross-check are also live for the
first time (stages 12a/12c), and stage 12a closes the one item `0.80.0`'s own
release notes left open — the legacy mapping path that still decided the
outcome.

RFC 107 lands alongside it: `sui-id --help` now documents every subcommand
the binary accepts, and a flag's value can no longer be mistaken for one —
every `--dev-*` flag that takes a value previously failed dev mode at
startup with `Error: unknown subcommand`.

### Security

- **The federated callback's legacy mapping path still decided the
  outcome, verification result discarded — the gap `0.80.0`'s own release
  notes named as unfinished ("the legacy mapping path still decides the
  outcome and is removed in a later release") is closed.** *Severity:
  High — present in every released version with federation enabled,
  `0.80.0` included.* `decode_id_token_claims` decoded the token's
  payload and trusted it directly, on the theory that the token_endpoint
  response arrived over TLS from the configured issuer. TLS authenticates
  the connection, not the token: a malicious or compromised upstream IdP
  (RFC 134's own threat model names exactly this — not a generic network
  attacker, who TLS already defeats) could return an ID token with no
  valid signature, or none at all, naming any `sub`/`email`/
  `preferred_username` it chose, and this handler mapped and provisioned
  it as that identity — full impersonation of any local or newly
  provisioned account, bounded only by which upstream the administrator
  configured. RFC 096-A had already built full signature verification
  (`verify_id_token`/`verify_id_token_against_jwks`), the four required-claim
  checks (`:656-659`), and the eight bounded optional-claim checks
  (`:663-672`) before `0.80.0` shipped — reachable only by tests, run
  alongside the unverified decode on every real request since RFC 096-B1
  stage 4, its own result discarded (confirmed directly, not assumed from
  the release note's own framing). This stage makes that result the one
  that acts: the callback now maps and provisions identity solely from a
  signature-verified token whose required and optional claims have
  already passed RFC 096's own closed validation rules; the unverified
  decode and the struct it produced are deleted, not merely bypassed
  (RFC 096-B1 stage 12a).

- **The OIDC `state` CSRF check depended on a sealed cookie the browser
  could be made to drop, rather than solely on the durable record the
  server itself controls.** *Severity: Low — no change in what an
  attacker could achieve, a reduction in what had to be trusted to
  prevent it.* The signed `sui_id_fed_state` cookie carried its own copy
  of the `state` value for a `ct_eq` comparison before the attempt row
  was even looked up by the same value's hash; both steps enforced the
  same fact through two independent paths that had to keep agreeing.
  Removed: the callback now hashes the upstream's returned `state`
  directly and looks the durable attempt row up by it, which only a party
  who already knows the right `state` can do — the same refusal, from one
  source instead of two, pinned by a dedicated test
  (`tests/e2e/r096_b1_stage12a.rs`) that a wrong or absent `state` finds
  no row. The cookie's other fields (a PKCE verifier, the provider's
  slug, an expiry, and a `next` redirect path) were already redundant
  with columns the durable attempt row has carried since RFC 096-B1 stage
  2; the cookie itself, and the module that sealed and unsealed it, are
  deleted (RFC 096-B1 stage 12a).

- **A federated identity with no email claim at all could be provisioned,
  not only one with an unverified email.** *Severity: Low.* Exploiting it
  needed federation configured with `provision_on_first_login` and an
  upstream IdP willing to return an ID token with no `email` claim —
  unusual, but valid OIDC. The check RFC 096 `:727-728` requires
  ("a present email and `email_verified=true`") tested only `email.is_some() &&
  !email_verified`, so an **absent** claim satisfied neither half and fell
  through to provisioning unexamined, creating a passwordless, emailless
  user with no path to a forgot-password recovery. Now denies on an absent
  email the same way it denies on an unverified one (RFC 096-B1 stage 7,
  F04).

- **A restart of the upstream federated sign-in could reset the
  five-attempt cap on a federated local second factor.** *Severity: Low —
  no released version was exploitable.* The federated MFA continuation
  table had no constraint tying it to one row per user: restarting the
  upstream sign-in while a continuation sat at `failure_count = 4` (or was
  already exhausted) produced a fresh row at `0`, giving an attacker who
  holds the upstream identity but not the local second factor a new
  five-guess budget on every restart. Not exploitable in any released
  version — in every released version nothing could submit a proof against
  the row at all, because the verifier and its promotion path had no caller
  until this release gave them one (see *Added*, above). Fixed by a schema constraint (migration `0048`) that allows at
  most one active (pending or exhausted) continuation per user: a restart
  now reuses the live one, preserving its count, and an exhausted one
  stays exhausted rather than restarting at zero. **Upgrading runs a
  one-time cleanup that deletes rows**: if a database already holds more
  than one active continuation for the same user — possible only by
  restarting the upstream sign-in before this fix — the migration keeps
  the most restrictive one (exhausted outranks pending, then the higher
  failure count) and deletes the rest (RFC 096-B1 stage 11b).

- **The provider-enabled and same-link checks for a federated sign-in with
  no local second factor were read once, before the upstream round trip,
  and never re-checked before the session committed.** *Severity: Low.*
  An administrator who disabled a federation provider, or removed a
  user's link to it, while that exact user's sign-in was already in
  flight could not stop it: the session still committed on whatever
  `provider.enabled`/link state was true minutes earlier, at the start of
  the OIDC exchange, rather than at commit time. **Unlike the item above,
  this one is present in released versions**, `0.80.0` included — the
  window is one OIDC round trip, and it delays a revocation rather than
  granting anything a revocation had not already allowed. Both are now re-read,
  durably, inside the same transaction that commits the session — atomic
  with it, not stale (RFC 096-B1 stage 6d).

### Added

- **A new federated identity can provision itself automatically on first
  sign-in, atomically.** Under a provider configured for
  `provision_on_first_login`, an upstream identity with no existing local
  link now has its user, its link, its `[Fed]` session, and the
  concurrent-session cap all committed in one transaction (RFC 096-B1 stage
  7, F04) — a partial provisioning (a user with no link, or a link with no
  session) can no longer result from an interrupted write.

- **A federated sign-in's local second factor can now actually be
  completed — the verifier and promotion path RFC 096-B1 stages 10b/11
  built had no caller from any sign-in until this stage.**
  `/admin/login/mfa`'s existing POST handler now branches on the
  federated pending cookie and dispatches to `FederatedMfaVerifier`/F03
  instead of falling through to the generic, federation-blind local-MFA
  path. Switching this traffic onto F03 would, on its own, have silently
  *removed* **two** existing protections, both carried forward
  explicitly: the generic `login_pending_mfa` row dual-issued alongside
  the federated one (RFC 096-B1 stage 9) is what has advanced
  `users.mfa_failure_count` on a federated user's wrong second factor up
  to now, and is also what has been consumed — deleted — at completion,
  so that one browser cannot present the same second factor twice. Both
  were not exploitable in any released version, since nothing read the
  federated row to produce either outcome in the first place, but become
  real once this stage gives it a caller. The lock is carried forward by
  calling the same `record_second_factor_failure` hook a wrong local
  proof does, on a wrong federated one, verified by a before/after
  counter assertion; the row's own consumption is carried forward by
  deleting it on a successful federated promotion, verified by a
  before/after row-count assertion — neither only by the response, since
  the response (and the cookie it clears) would look identical either
  way. A federated WebAuthn submission is unaffected either way —
  `/admin/login/webauthn/{start,complete}` are separate routes this
  stage does not touch, and the generic row already locks a wrong
  passkey attempt there, through its own existing, unmodified mechanism
  (RFC 096-B1 stage 12b).

### Changed

- Federation discovery documents are now validated through RFC 096
  `:531-532`'s own tightened, discovery-specific structural bounds
  (nesting depth, member/array/string length, and a duplicate-member-at-
  any-depth rule) rather than the shared, looser bounds every other
  federation response body uses — built and fully tested by RFC 096-A
  stage 8, wired into the live fetch for the first time this stage (RFC
  096-B1 stage 12a).

- **A federated sign-in that stops at a local second factor now emits
  `auth.federation.mfa_required`, not `auth.login.password_ok_mfa_required`
  — on the federated path only.** The local password path is unchanged and
  still emits the old event: a password was presented there, and
  "password correct, MFA pending" is what that event describes. Neither is
  true of a federated sign-in — an F04-provisioned user may have no
  password at all — so it now has its own name rather than borrowing one
  that asserted something false about it. **If you alert on
  `auth.login.password_ok_mfa_required` to watch for a sign-in stopping at
  its second factor, that alert keeps working for local sign-ins and will
  no longer fire for federated ones** — add a second alert on the new
  event name to keep the same coverage (RFC 096-B1 stage 9, F02).

- **Two new tables back federated local-MFA completion:
  `federation_mfa_pending` and `federation_webauthn_ceremony`, migration
  `0047`.** They hold the continuation a federated sign-in writes when it
  stops at a second factor, and the WebAuthn challenge issued against it
  (RFC 096-B1 stages 8, 10a, 10b and 11). Promotion works through all three
  local second-factor methods — TOTP, a recovery code, and a WebAuthn
  passkey: a correct proof completes the continuation and opens a session,
  and a wrong one counts toward the five-attempt cap. **These tables and
  the code that reads them arrived in separate stages of this same
  release**, so an operator upgrading from 0.80.0 sees them appear and be
  consumed together; there is no version in which rows accumulate with
  nothing reading them. The existing GC purges `federation_mfa_pending` on
  the rows' own expiry, and `federation_webauthn_ceremony` needs no purge
  of its own: its `FOREIGN KEY … ON DELETE CASCADE` collects any ceremony
  whose parent continuation that `DELETE` removes.

### Fixed

- **Every `--dev-*` flag that takes a value (`--dev-bind`, `--dev-db`,
  `--dev-seed`, `--dev-admin-password`, `--dev-client-secret`) failed
  dev mode at startup with `Error: unknown subcommand "<value>"`.**
  `find_subcommand` only knew to skip the value of `--config`, `--to`
  and `--from` (added 2026-09-16, RFC 098) when walking argv for the
  subcommand, so `sui-id --dev --dev-seed path.toml` read `path.toml`
  itself as an unrecognised subcommand before `--dev` was ever reached.
  `--dev` alone (no value-taking flag before it) was unaffected, which
  is why the defect went unnoticed. Now derives the skip-list from
  every flag's own parsing (sixteen, not three) rather than from the
  help text, which drifted independently (RFC 107).

- **`sui-id --help` omitted two dispatched `admin` subactions**
  (`rotate-metrics-token`, `issue-registration-token`) from its usage
  and description blocks — both worked, neither was documented. The
  admin dispatcher's own three hand-written lists (the `match`, its
  unknown-subaction message, and the help text) had drifted apart;
  the unknown-subaction message now builds from the same list the
  help-text binding test checks against, so they cannot drift again
  without a test failing (RFC 107).

- **`verify-backup`'s help line claimed it runs "without writing
  anything."** It stages a temporary copy of the backup's snapshot
  under the system temp directory to run the integrity check, then
  removes it — it never touches the backup file or the configured
  storage paths, but it does write, briefly, elsewhere. The line now
  says so, matching `docs/src/guides/deployment.md` (RFC 107).

- **A federated sign-in through an existing link with no local second
  factor never marked its login attempt complete.** Those rows sat in
  `exchanging` until the 24-hour purge collected them, rather than moving
  to `completed` the moment the session was issued — the same bug RFC
  096-B1 stage 9 had already fixed for the branch that *does* need a
  second factor, left standing on the one that does not. **This was
  bookkeeping, not an authentication weakness**: one-time-ness has been
  enforced by the attempt's own single-use claim since RFC 096-B1 stage
  6c, regardless of whether the row was ever marked `completed`
  afterward. The attempt now completes atomically with the session (RFC
  096-B1 stage 6d).

- **Federation's token exchange authenticated a confidential client with
  `client_secret_post` (the secret in the form body), which RFC 096's own
  profile (`:320`) excludes — only `client_secret_basic` or `none` are in
  it.** *Present since federation shipped, `0.80.0` included* — confirmed
  unchanged at `ee57b76:790`, before any RFC 096-B1 stage touched this
  file. A conformant upstream IdP advertising only `client_secret_basic`
  (RFC 6749 `:2.3.1` requires every confidential client to support it; the
  profile does not admit the alternative this handler used) would refuse
  the token request outright — **federation could not complete a sign-in
  against such a provider at all**, not a weakness in what succeeded, a
  failure of what should have. Fixed: the secret now moves to an
  `Authorization: Basic` header, built with `client_id`/`client_secret`
  each `application/x-www-form-urlencoded`-encoded before the base64 step,
  as RFC 6749 `:2.3.1` requires (not the raw-byte encoding `reqwest`'s own
  `basic_auth` would have produced, which breaks for a secret containing a
  reserved character) — tested against exactly that case. The matching
  discovery cross-check (RFC 096 `:570`, built by RFC 096-A stage 8, wired
  by RFC 096-B1 stage 12a and immediately found to refuse everything for
  this reason) is live for the first time (RFC 096-B1 stage 12c).

- **The federated MFA pending cookies carried a flat 300-second
  lifetime, independent of the row's own `expires_at` — which a
  mid-wait restart of the upstream sign-in deliberately does not refresh
  (RFC 096-B1 stage 11b).** Not exploitable in any released version:
  nothing yet read the cookie's value against the row in a way the drift
  could affect, since this stage is what gives the cookie its first real
  caller. Now derived from the row's own `expires_at` at the point the
  cookie is set, with no added read to the hot path — `issue_federated_mfa_pending`
  already hands its caller the exact row (fresh or restart-reused) that
  value belongs to (RFC 096-B1 stage 12b).

- **A successful federated promotion left the generic `login_pending_mfa`
  row — dual-issued alongside the federated one since RFC 096-B1 stage 9
  — in place, where before this stage it was always destroyed at
  completion** (L02's own `consume_within_tx`, which this new path never
  reaches). *Severity: low, and not exploitable in any released
  version* — the cookie naming the row is `HttpOnly`, is cleared on the
  same response that left the row behind, and a party would still need a
  valid local second factor as well; the realistic precondition is
  transient access to the browser's own cookie jar, within whatever
  remains of the row's unrefreshed five-minute window. It is still a
  protection this project ships deliberately — one credential should not
  authenticate two sign-ins — and switching the federated second factor
  onto F03 would have dropped it silently had nothing else changed. Now
  deleted in the same `Promoted` arm that clears its cookie, keyed off
  the same cookie the local path already parses, best-effort (a delete
  failure is logged, not fatal to the response it would otherwise
  have blocked) — the identical shape the account-lock hook above
  already uses, for the identical reason (RFC 096-B1 stage 12b fix
  round).

- **A federated second-factor submission against a row already bound to
  a live WebAuthn ceremony (a passkey challenge already begun) showed
  the generic "verification failed, try again or use a recovery code"
  flash**, naming two remedies that could not have succeeded — the
  submitted code is being checked against the wrong method entirely, not
  merely wrong. Now shows a specific message naming the one submission
  that will work (RFC 096-B1 stage 12b).

## [0.80.0] — 2026-10-13

> **Never published to crates.io; superseded by 0.81.0.** Tagged 2026-10-13;
> the publish step was not run. **This is not an abandonment and is not the
> same case as 0.78.0 and 0.76.10–12**, which were simply missed: this one is
> deliberately not published late, for a security reason. 0.80.0 carries the
> **High**-severity flaw recorded under 0.81.0's own `### Security` — the
> federated callback decided the outcome on the legacy mapping path, the ID
> token's verification result discarded — which RFC 096-B1 stage 12a
> (`57b4ead`, 2026-10-17) fixed four days after this tag. Publishing 0.80.0
> now would put the first installable copy of that flaw on the registry
> permanently, since crates.io yanks but never removes, immediately before
> 0.81.0 supersedes it. Its content reaches users in 0.81.0 instead.
>
> **Ruled by `@nabbisen`, 2026-10-19**, on the architect's contrary
> recommendation that it be abandoned on the 0.78.0 precedent: *"Both should
> have been published unless any good reason existed."* Publishing follows
> every tag; a tag goes unpublished only where a good reason exists, and this
> is the first time one has. Per RFC 131 D7, a cut that is not published is
> recorded here with its reason rather than left looking unfinished.

**Federation stops trusting the transport.** Until this release the federated
callback decoded the upstream ID token without verifying its signature, and
the one-time-ness of a sign-in attempt lived in a cookie. RFC 096-B1 replaces
both: a durable attempt row, claimed once before the code is exchanged, and a
callback routed through the signature, issuer, audience, time and nonce checks
RFC 096-A built. The work is not finished — the legacy mapping path still
decides the outcome and is removed in a later release — but every federated
request now passes through the verification first.

### Security

- **The federated callback revealed whether an email address was already
  registered.** *Severity: Low–Medium.* Exploiting it needed federation
  configured and `enabled = true` (the default is `false`), a configured
  provider, and the ability to obtain an upstream identity whose `email` claim
  the caller controls. With those, the callback answered one question per
  attempt: *does a local account already hold this address?* The answer was
  visible in the redirect's own URL; no rendered page was needed.

  **Mechanism.** The takeover-collision check that `provision_on_first_login`
  needs ran **before** the provision-mode branch, and never consulted
  `email_verified`. That left two routes to the same answer. Under
  `link_only` — which RFC 096 requires to return one generic "local account
  link required" result for every unlinked identity — a colliding email was
  refused with `fed_error=email_collision` while a non-colliding one took the
  pending-link path. Under `provision_on_first_login`, an **unverified** email
  that collided was refused with `fed_error=email_collision` while an
  unverified one that collided with nothing was refused with
  `fed_error=unverified_email`; a verified address was never required, so the
  caller needed no cooperation from the upstream beyond obtaining any identity
  at all.

  **Fix.** The collision check now lives inside the `provision_on_first_login`
  arm, so `link_only` consults no local state whatsoever. Within that arm the
  absent/unverified-email denial runs **ahead** of the collision check — RFC
  096's own sequence — so a collision is reachable only with an address the
  upstream has verified, where the outcome is already implied by whether
  provisioning happens. The two `fed_error` values that remain distinguishable
  in the URL now render the same user-visible message.

  **Found by** this project's own architect review of RFC 096-B1, by driving
  both cases through the real router rather than reading the module: the
  module's unit tests had the generic-result property right and the live path
  did not.

**Three findings from RFC 094 M2a's dynamic-registration work, carried from
the unreleased section — they landed after `0.79.0` and ship here.**

- **Dynamic client registration (`POST /oauth2/register`) spent the initial-access
  token before validating the request body.** A registration carrying a valid
  token and a malformed body (empty `redirect_uris`, an invalid URI) burned the
  token and created no client, with no way to recover it. The token is now
  validated for presence only before the body; it is consumed — atomically with
  client creation and its `registered_via` stamp — only once the whole request
  is known to be well-formed (RFC 094 M2a, C15).
- **Dynamically registered clients were recorded as `registered_via = 'admin'`,
  not `'dynamic'`.** `clients::create`'s insert never wrote that column, so
  every client created through `/oauth2/register` silently fell back to the
  table's default. Sealing the registration path now stamps `registered_via`
  explicitly, in the same transaction as the rest. `registered_via` is still
  set only by its own dedicated, separately-audited writer, not by `create`
  itself — unlike the next item.
- **`clients::create` dropped `consent_policy` and the four application-identity
  URIs on every call, admin or dynamic.** The row's values were silently
  discarded in favor of the table's defaults (`consent_policy` to `'none'`),
  so a dynamically registered client's intended "ask once" policy was never
  persisted, and — once an administrator enabled it — its users were never
  shown the consent screen. **The bound: a dynamically registered client starts
  disabled (RFC 008 P4, which was not affected), so this could only bite after
  an administrator explicitly enabled one; no deployment exists where that
  happened.** `create` now persists both from the row it is given; the
  separately-audited `update_consent_policy` (C09) and `update_app_identity`
  (C10) remain the correct path for changing either value after creation.

### Added

- **A durable federated login attempt.** `federation_login_attempt` (migration
  `0046`) stores the state, nonce and browser-binding digests, the sealed PKCE
  verifier and the exact redirect URI, with a 600-second lifetime and a
  four-state status. The attempt is claimed exactly once — matched on the state
  digest, the provider, an unexpired window and a **constant-time browser
  binding** — **before** the authorization code is exchanged, so a replayed
  callback cannot reach the upstream twice. Completed, failed and expired
  attempts are deleted 24 hours later by the existing GC task.
- **ID-token verification on the live callback.** The signature is checked
  against the provider's JWKS with a constrained algorithm set, and the
  issuer, audience, time and nonce claims are validated, before anything
  downstream reads the token.
- **Terminal attempt failure.** Every failure path after the claim moves the
  attempt to `failed` and records one of four audit events with a bounded
  reason, through a new must-attempt emission path that logs a failed audit
  write instead of dropping it. An upstream error response consumes the
  matching attempt without exchanging anything.
- **Federation failures are explained to the user.** All twenty-eight internal
  `fed_error` values now map onto four localized messages (`en`, `ja`,
  `zh_hans`). Previously the login page said nothing at all. The mapping is
  deliberately lossy: values that would distinguish one local account from
  another share a single message.

### Changed

- **`link_only` is documented for what it is.** This release has no
  self-service linking: an upstream identity with no existing link is refused,
  and the user cannot create that link themselves no matter what they do next.
  The operator guide and the configuration reference now say so, and recommend
  which provision mode to choose. The incomplete `/auth/federated/link`
  skeleton and its unsigned pending-link cookie are **removed**, not reused.
- Both federation cookies are expired on every terminal path out of the
  callback, with an explicit `Path`, rather than on two paths out of
  twenty-three.
- The upstream `error` query parameter is no longer written to the log.

### Fixed

- Audit notes and log fields on the federation path no longer carry a raw
  email address or upstream subject; they carry internal provider ids and
  bounded reason tokens.

## [0.79.0] — 2026-10-01

**Security release.** Two separate classes of flaw affecting every release up to
and including 0.78.0 are fixed here. **One behaviour change requires reading
before upgrading:** see the first item under *Changed*.

**If you installed from crates.io, you are on 0.77.0 and both flaws affect you.**
0.78.0 was tagged on 2026-09-24 but **never published to the registry**, so it is
not a version anyone can be running and not one to upgrade to — its changes reach
users here, in 0.79.0. The same thing happened to 0.76.10, 0.76.11 and 0.76.12,
which are tagged and still unpublished. Verified against the registry while
cutting this release, not assumed.

### Security

- **The audit hash chain was built but never verified as a chain.** Verification
  recomputed each row's hash from that row's own `prev_hash` and compared it to
  that row's own `hash`; it never compared one row's `prev_hash` against the
  previous row's actual `hash`, and never checked `seq` for gaps. So rewriting a
  row (with its own hash recomputed), deleting a row, and truncating the log were
  all undetected, against exactly the database-access attacker the chain exists
  to catch. Verification now checks linkage, sequence continuity, and one row
  past the window it was asked about. **Releases up to and including 0.78.0 are
  affected**, and the module documentation, the migration comment, `ROADMAP.md`
  and `docs/threat-model.md` each claimed the property that was missing — those
  are corrected too ([RFC 125](rfcs/done/125-the-chain-must-be-verified-as-a-chain.md)).
  One residual is named in those documents and closes in stage 2.

- **Two routes acted without establishing who was asking, and now cannot.** The
  OIDC consent answer took its subject, and the authentication methods it
  recorded, from a cookie rather than from the session; it now requires a live
  session and takes both from it, and the request parameters it still carries
  are integrity-protected and bound to that session. The setup wizard's
  language and breach-password steps could be reached after first-run
  initialization without an administrator, CSRF, a rate limit or an audit row;
  they now require all four. **Releases up to and including 0.78.0 are
  affected.** Found by an internal review ([RFC 120](rfcs/done/120-consent-and-setup-prove-the-caller.md)).
- A test now asserts the exact set of routes that answer without an
  authenticated caller, so adding one is a reviewed change rather than an
  accident. It would have caught both of the above.

- **Account recovery no longer reveals whether an address is registered.**
  `POST /forgot-password` previously did different work depending on whether the
  submitted address matched an account, so the response could be distinguished by
  timing even though its body and status were uniform. The request path now does
  the same work in both cases by construction — it records the request and
  returns, and a background worker does the lookup, the throttle check, the token
  mint and the mail — so no measurement is needed to defend the property and no
  later change can lose it silently. The screens were also corrected: a user whose
  address is not registered is given a route forward rather than told something
  that may be false ([RFC 124](rfcs/done/124-the-uniform-response-is-uniform.md)).

- **An endpoint that authenticates a client now costs the caller something.** An
  unauthenticated caller could make sui-id spend Argon2 password-hashing work
  without any limit that stopped them. Every endpoint that authenticates a client
  is now rate limited ([RFC 123](rfcs/done/123-authenticating-a-client-costs-the-caller.md)).

- **A secret shown once is no longer carried in a URL, and its response is no
  longer storable.** Client secrets at creation and at rotation, a dynamically
  registered client's secret, TOTP secrets and QR codes, and recovery codes are
  each now reached by a method that does not put the value in a URL — where it
  would reach browser history, proxy logs and `Referer` headers — and every
  response carrying one sends `Cache-Control: no-store`
  ([RFC 122](rfcs/done/122-one-time-secrets-do-not-travel-where-they-persist.md)).

- **A failed audit-chain verification is no longer reported as a pass.** A
  verification that could not complete was indistinguishable from one that
  completed and found nothing wrong, on the surfaces that show either. The two are
  now distinguishable on every such surface, the surfaces agree with each other,
  and a failure is recorded where an operator will meet it
  ([RFC 121](rfcs/done/121-a-verification-failure-is-not-a-pass.md)).

### Changed

- **A binary now refuses to open a database it does not understand, and exits
  `65`.** If the database's schema version is newer than the build's ceiling, or
  it carries application tables with no readable version, sui-id refuses **before
  it writes anything to the file** and prints one line on stderr — first and
  alone — naming both versions, the path, and the route back. A failed version
  read is a refusal, not a retry. Previously such a database was opened, which
  risked a newer schema being written by an older build. **This is the behaviour
  change to know about before upgrading:** a deployment that has been rolled back
  to an older binary against an already-migrated database will now stop with exit
  `65` and an explanatory line instead of starting
  ([RFC 112](rfcs/done/112-schema-version-fail-closed.md)). `65` is
  `EX_DATAERR`; every other failure still exits `1` and prints as before.

- **Password hashing no longer blocks the request runtime.** Argon2id at 64 MiB
  ran on Tokio's runtime worker threads, so concurrent authentication attempts
  could stall unrelated requests. Hashing and verification now run where blocking
  is expected, with a concurrency bound derived from the available parallelism; a
  caller that meets the bound queues rather than being refused
  ([RFC 126](rfcs/done/126-password-hashing-must-not-block-the-runtime.md)).

- **A credential change now clears a password lockout, and the user is told.** A
  lock could outlive the credential change that made it moot. Any path that sets a
  credential now clears it, without disturbing a lock set by the second-factor
  lockout, and a holder of a consumed reset token is told what was cleared in the
  completion's own response. No sign-in response changes for any account
  ([RFC 118](rfcs/done/118-lockout-clears-on-credential-change.md)).

### Housekeeping

- The repository's `ci/` directory is now `contracts/`, with a `contracts/README.md`
  explaining each file, checked in both directions by a gate
  ([RFC 116](rfcs/done/116-gate-contracts.md)). Contributors referring to
  `ci/*.toml` paths should use `contracts/*.toml`.

## [0.78.0] — 2026-09-24

> **Never published to crates.io; abandoned.** Tagged 2026-09-24; the publish
> step was not run. The registry went from 0.77.0 to 0.79.0, so the changes below
> reached users in 0.79.0 rather than in a release of their own. **Abandoned by
> `@nabbisen`, 2026-10-01** ("Abandoned.") rather than published late, because its
> content shipped in 0.79.0. Per RFC 131 D7, an abandoned cut is recorded here
> with its reason rather than left looking unfinished.
>
> **0.76.10, 0.76.11 and 0.76.12 are abandoned on the same ruling and for the same
> reason.** All three are tagged, none was published, and their content reached
> users in later releases. The registry's 0.76 line ends at 0.76.9.

**No path in sui-id sets a password on a user's behalf any more, and an audit
note can no longer be made to read as fields it does not carry.** Minor rather
than patch: the administrator user-creation form loses its password field, a
database column is dropped, and the audit note format changes.

**What this release does not claim.** It is not production-ready, it has not had
a security review in the sense the roadmap reserves that phrase, and it
inherits none of the confidence the M7 soak is meant to establish. Two of the
RFCs below were reviewed by a role that then implemented them, and one — RFC
105 — has **no independent design review at all** and says so in its own header.

### Changed

- **Creating a user no longer takes a password** (RFC 115). `/admin/users/new`
  has no password field; the administrator creates the account and issues a
  recovery link, which is audited, step-up gated, second-factor gated and
  throttled. Reintroducing a password at creation is a compile error, not a
  review finding. **Operators: the create-user flow now has a second step.**
- **Audit note values are percent-encoded** (RFC 105). `%`, `=`, whitespace and
  control characters are written as `%XX`; everything else, including all
  non-ASCII text, is unchanged. Substring queries over notes are now sound —
  a reason that imitates a field can no longer match one. **Operators: a reason
  containing spaces now reads `lost%20authenticator` in queries and in the CSV
  export. Rows written before this release keep the old form and are not
  rewritten.**
- **A link issued for a just-created account has its own hourly ceiling**,
  separate from the five-per-hour recovery limit, so bulk provisioning is
  possible without loosening recovery. An account that already exists can never
  qualify, and administrator targets are never exempt.

### Fixed

- **`/forgot-password` could be used to set the first password of an account an
  administrator had just created.** The administrator types the new user's
  email address and nothing verifies it, so the unauthenticated form — no
  step-up, no second factor, no throttle, no audit event — would otherwise have
  been a second way for them to choose that user's password. A local account
  with no credential is now treated exactly as a directory account is.
- **A never-activated account was distinguishable by timing at sign-in**, and
  its failed attempts were neither counted nor audited. It now costs the same
  Argon2 verify and is recorded like any other refusal.
- **Twelve rows of `ci/audit-coverage-matrix.md` claimed atomic audit
  guarantees the code does not provide.** They now read `B *(A required)*`,
  with RFC 094 M2b named as what converts them. No code changed; the rows were
  checked for the first time.

### Removed

- **`credentials.must_change`** (RFC 115). It was written in three places and
  read by nothing — no sign-in path consulted it, so a flagged account was
  never forced to change anything. Migration 0043 drops the column. **This is
  irreversible: a backup taken by 0.78.0 cannot be restored by an earlier
  binary.**
- **The `user.create_warned_hibp` audit event.** The breach-warning outcome it
  carried is now recorded on `auth.password.reset_completed`, where the user
  actually chooses the password. Historical rows keep the name; the reference
  gains a "Retired events" section.

### Added

- **Secrets in HTTP forms are redacted by their type.** Twenty form and query
  structs hold passwords, client secrets, tokens and codes as
  `secrecy::SecretString`, so a debug format cannot print one and a new field
  that takes a secret as a plain string fails a test.
- **G11 refuses an RFC header that rules on who may review**, or that cites an
  archived RFC (RFC 110). Demonstrated against both occasions this project got
  it wrong.
- **G16 prints every attribution of a decision to the owner** and fails on one
  that is not in a closed baseline (RFC 117 stage 0), with the diff of that
  baseline printed beside it.

### Closed

- **RFC 103**, administrator-issued account recovery, with three live
  limitations named in its closure record rather than hidden: the flow can be
  denied by an unauthenticated stranger through the lockout (RFC 118 is
  scheduled), and its stage-5 evidence overstated the audit matrix's
  reliability, though RFC 103's own rows were among the correct ones.

## [0.77.0] — 2026-08-26

**Raises the MSRV to 1.95 and fixes a startup-time crash on every TLS path
that goes through rustls. Minor rather than patch because the MSRV is a public
build requirement.**

### Fixed

- **A process-killing panic on any LDAPS or implicit-TLS SMTP connection.**
  Two rustls crypto providers are compiled into the binary — `ring` via
  `ldap3`'s `tls-rustls-ring` and the reqwest rustls stack, and `aws-lc-rs` via
  reqwest's own integration. With two present the choice is ambiguous, rustls
  declines to guess, and `ClientConfig::builder()` panics unless a process-wide
  default has been installed explicitly. Nothing installed one. (With a single
  provider rustls auto-selects, which is why this never surfaced in a smaller
  dependency graph.) `ldap3`'s TLS path and the implicit-TLS SMTP transport both
  reach that builder, so the first such connection aborted the process — with
  `panic = "abort"` in release, without unwinding.

  `aws-lc-rs` is now installed once at startup, idempotently, and `serve_dev`
  no longer bypasses the code path that does it. `aws-lc-rs` rather than `ring`
  deliberately: reqwest prefers an installed global default, so installing
  `ring` would have silently moved every outbound HTTPS connection off the
  provider it uses today.

  Found by building RFC 093's G09 LDAP smoke test, not by a report.

### Changed


- **MSRV raised from 1.91 to 1.95 (RFC 093 M1a, Amendment 1).** The declared
  1.91 floor was not merely untested but unbuildable: `libsqlite3-sys 0.38.1`,
  reached through `rusqlite 0.40` on the `bundled` path this project uses,
  calls the `cfg_select!` macro in its build script, which is unstable before
  Rust 1.95 (E0658). Measured directly on this workspace: 1.91, 1.92, 1.93 and
  1.94 all fail to build; 1.95 builds cleanly. Because 1.95 is newer than most
  distribution-packaged toolchains, building from source generally requires
  `rustup` rather than a distro `rustc`.
- Fixed `ldap3`'s `tls-rustls` feature set, which selected no Rustls crypto
  provider and failed to compile under `--all-features`. Now uses
  `tls-rustls-ring`, since the workspace already resolves `ring` through its
  existing rustls stack.
- Fixed the mdBook GitHub icon: `docs/book.toml` declared the Font Awesome
  *regular* form (`fa-github`); mdBook 0.5.4 requires the prefixed *brands*
  form (`fab-github`).

## [0.76.12] — 2026-07-02

**Dependency-security refresh after the 0.76.11 release. No behavior changes
intended.**

### Changed

- Updated direct workspace dependency requirements for current package lines,
  including `toml`, `tower-http`, `prometheus`, `reqwest`, `rusqlite`,
  `chacha20poly1305`, `hmac`, `sha1`, `sha2`, `wasm-smtp`, and
  `wasm-smtp-tokio`.
- Refreshed `Cargo.lock` to the latest Rust 1.91-compatible dependency graph.
- Adjusted compatibility code for the upgraded crates: explicit `reqwest`
  `form`/`rustls` features, `hmac::KeyInit` imports, explicit SHA hex
  encoding, updated XChaCha nonce/key conversions, and the `prometheus`
  metric-family name accessor.

### Verification

- `cargo fmt --all -- --check`
- `cargo check --workspace --all-targets`
- `cargo test --workspace` — 539 passed, 4 ignored
- `cargo audit` — 0 vulnerability failures; 2 allowed unmaintained warnings
- `cargo outdated --workspace --root-deps-only`
- `git diff --check`

## [0.76.11] — 2026-07-02

**Dependency-surface cleanup after the 0.76.10 release. No behavior changes
intended.**

### Changed

- Removed unused direct `hyper`, `http`, and `http-body-util` workspace
  dependency declarations.
- Narrowed the binary crate's direct dependency surface by removing production
  `tower` and `hyper` declarations that were only needed transitively through
  `axum`, `tower-http`, or `reqwest`.
- Removed duplicate e2e/test helper dependencies on `reqwest`, `http`, and
  `http-body-util`, using `axum::http::HeaderMap` where direct HTTP types were
  needed in tests.

### Verification

- `cargo fmt --all -- --check`
- `cargo check --workspace --all-targets`
- `cargo test -p sui-id --lib` — 68 passed
- `git diff --check`

## [0.76.10] — 2026-07-02

**Source-layout housekeeping after the 0.76.9 release. No behavior changes
intended.**

### Changed

- Reorganized `sui-id-core` source files into domain directories:
  `account/`, `authn/`, `communication/`, `identity/`, `oidc/`, and
  `settings/`, while preserving the existing public module names.
- Grouped the binary crate's HTTP-facing modules under `crates/sui-id/src/http/`
  and runtime/support modules under `crates/sui-id/src/runtime/`, keeping the
  public crate module surface stable.
- Split setup-wizard page rendering into workflow files under
  `crates/sui-id-web/src/pages/setup/`, with `pages/setup.rs` kept as the
  umbrella module to match the existing no-`mod.rs` layout.
- Moved the dev seed sample from `examples/dev-seed.toml` to
  `samples/dev-seed.toml`, added root READMEs for `samples/`, `fuzz/`, and
  `verification/`, and removed the unused cargo-fuzz placeholder target.

### Verification

- `cargo fmt --all -- --check`
- `cargo check --workspace --all-targets`
- `cargo test --workspace` — 539 passed
- `cargo test -p sui-id-core` — 149 passed
- `cargo test -p sui-id-web` — 3 passed
- `cargo test -p sui-id --lib` — 68 passed
- `cargo test -p sui-id --test e2e` — 180 passed
- `cargo test -p sui-id --test e2e setup_wizard` — 21 passed

## [0.76.9] — 2026-07-02

**Internal quality and release-hardening pass. Two production defects fixed,
stale e2e coverage repaired, and release metadata refreshed.**

### Fixed

- `create_user` now allocates a fresh `UserId` for the new user instead of
  reusing the administrator actor ID. This avoids creating users whose primary
  key collides semantically with the actor performing the mutation.
- JWKS hot-path cache rebuilds now include all currently published signing keys
  (active plus recently retired), matching the database verifier and preserving
  the key-rotation grace window for already-issued tokens.
- Federation ID-token parsing now decodes unpadded base64url JWT payloads
  directly and redirects with `fed_error=token_parse` on malformed ID tokens
  instead of falling through as a missing-subject error.

### Changed

- Moved the store state-machine tests out of a `mod.rs` file to align with the
  repository module-layout policy.
- Repaired e2e coverage for current self-service security tabs, confirmation
  forms, step-up allowlists, language-save behavior, signing-key rotation, MFA
  reset/disable flows, and user creation forms.
- Increased the e2e body-read limit to handle current rendered pages without
  masking failures behind `LengthLimitError`.
- Reduced core clippy debt by propagating RNG failures through existing
  `CoreResult` APIs, using direct base64url string encoders, and making the
  test-build unwrap/expect policy explicit for `sui-id-core`.
- Added explicit manifest support for the binary crate's `ldap` feature and
  registered the expected `cfg(kani)` lint configuration.
- Updated roadmap/RFC/threat-model references that still described shipped LDAP,
  federation, mockup, and security-contract work as future or proposed.

### Verification

- `cargo fmt --all -- --check`
- `cargo test --workspace` — 539 passed
- `cargo test -p sui-id-store` — 99 passed
- `cargo test -p sui-id-core` — 149 passed
- `cargo test -p sui-id --lib` — 68 passed
- `cargo test -p sui-id --test e2e` — 180 passed
- `bash scripts/check-audit-matrix.sh` — 50 matrix entries, 50 source literals
- `cargo package -p sui-id-shared --allow-dirty` — packaged and verified

## [0.76.8] — 2026-06-14

**Workspace dependency consolidation — version bumps now touch one line only.** Also, housekeeping.

No code changes.  Pure Cargo manifest restructuring.

### Problem

Before this change, each crate's `Cargo.toml` declared its dependencies on
sibling workspace crates with an explicit version string:

```toml
# crates/sui-id-core/Cargo.toml  (before)
sui-id-shared = { version = "0.76.7", path = "../sui-id-shared" }
sui-id-store  = { version = "0.76.7", path = "../sui-id-store" }
sui-id-i18n   = { version = "0.76.7", path = "../sui-id-i18n" }
```

Every version bump required updating 14+ lines spread across all six crate
`Cargo.toml` files — and was historically done with a `sed` loop across
all `crates/*/Cargo.toml`. A missed file would produce a version mismatch
that silently passes `cargo build` (path deps resolve regardless of version)
but ships a broken crate set to a registry.

### Fix

1. The five sibling crates are declared once in `[workspace.dependencies]`
   in the root `Cargo.toml`:

   ```toml
   [workspace.dependencies]
   # Internal workspace crates — version is authoritative here.
   sui-id-shared = { version = "0", path = "crates/sui-id-shared" }
   sui-id-i18n   = { version = "0", path = "crates/sui-id-i18n" }
   sui-id-store  = { version = "0", path = "crates/sui-id-store" }
   sui-id-core   = { version = "0", path = "crates/sui-id-core" }
   sui-id-web    = { version = "0", path = "crates/sui-id-web" }
   ```

2. Each consuming crate uses `{ workspace = true }`:

   ```toml
   # crates/sui-id-core/Cargo.toml  (after)
   sui-id-shared = { workspace = true }
   sui-id-store  = { workspace = true }
   sui-id-i18n   = { workspace = true }
   ```

### Result

A version bump is now a single line as long as staying at v0.

The version appears once in that one file (`[workspace.package]`) and 0 times in any crate's
`Cargo.toml`.

**141/141 tests pass.  All crates at 0.76.8.**

### Housekeeping

* Codebase: `cargo fmt`, unused imports, unused variables, deprecated function (`Cookie::named()` replaced with `Cookie::build()`).
* `Cargo.toml` formats.
* `README.md` GitHub badges. 

## [0.76.7] — 2026-06-14

**Doc verification pass — spec/implementation divergences corrected,
all v0.76.x features documented in reference and guide docs.**

No code changes.  All changes are to documentation and RFC files.

### RFC doc corrections

**RFC 004 (`rfcs/done/004-federation.md`):**

- `amr` claim value corrected: spec said `"fed:{slug}"` (e.g. `"fed:google"`);
  implementation emits `"fed"` (a static string; `AuthMethod::Fed.as_amr()` returns
  `"fed"`).  The spec now matches the implementation.  Per-provider identity is
  traceable via the audit log, not the `amr` claim.
- P3 held-state note added: the spec says unverified email → held state awaiting
  admin approval; the Phase 1 implementation redirects to
  `/admin/login?fed_error=unverified_email` instead.  The held-state admin-approval
  UI is deferred.  The RFC now says so explicitly.

**RFC 008 (`rfcs/done/008-third-party-posture.md`):**

- `consent_policy` SQL values corrected: the design section used draft names
  `'always_prompt'`/`'first_time_only'`; the actual DB (from RFC 038 which preceded
  this RFC) uses `'none'`/`'first_time'`/`'always'`.  SQL snippet and prose updated.
- `scope_definition.requires_consent` future-work note added to §3: the table and
  repo are implemented; wiring it into the authorize consent gate is deferred.

### Reference doc updates

**`docs/src/reference/oidc-api.md`:**
- Federation `amr` rows added to the sign-in table: `["fed"]` for federated
  only, `["fed", "otp", "mfa"]` for federated + local TOTP, etc.
- `"Dynamic client registration"` removed from the "What sui-id does not do"
  list (it shipped in v0.76.3).
- JWKS future hardening note added (ID-token signature not yet verified against
  upstream JWKS).

### Guide doc updates

**`docs/src/guides/upgrade.md`:**
- `### v0.76.x` section added: new migrations (0033–0038), new routes, new
  config sections, new CLI subcommands — all items an operator must know before
  upgrading.

**`docs/src/guides/operators.md`:**
- Four new sections added: External user sources (LDAP), Federated sign-in
  (upstream OIDC), Prometheus metrics, Dynamic client registration.  Each covers
  operational setup, security notes, and pointers to the configuration reference.

**`docs/src/getting-started/overview.md`:**
- "Not in scope" list updated: LDAP, dynamic client registration, and federation
  all moved to a new "Supported (as of v0.76.x)" section.  Only SAML and
  multi-tenant remain in "Not in scope".

**141/141 tests pass.  0 clippy errors.  All 5 CI gates PASS.**

## [0.76.6] — 2026-06-14

**Full security audit of all 104 done RFCs. Two real flaws found and fixed.**

---

### Security flaw 1 — RFC 004: `state` parameter not verified in callback (CSRF)

**Severity: Medium.** The OAuth 2.0 `state` parameter was generated in
`federated_start` and included in the upstream authorization URL, but was
*never verified* in `federated_callback`. `q.state` was declared in
`CallbackQuery` but unused. This is an incomplete CSRF protection: the
HMAC state-cookie defends against replay (P5), but without verifying
that the upstream echoes back the same `state` value, a cross-site
request could inject a stolen authorization code alongside a victim's
valid cookie.

**Fix (`crates/sui-id/src/handlers/federation.rs`):**

- `FedState` gains an `upstream_state: String` field (serialized into the
  HMAC'd cookie alongside `nonce`, `pkce_verifier`, etc.).
- `federated_start`: assigns `state_param.clone()` to `upstream_state`
  before sealing the cookie.
- `federated_callback`: after `unseal_state` succeeds, compares
  `fed_state.upstream_state` against `q.state` using `ConstantTimeEq`.
  A mismatch clears the state cookie and redirects to
  `/admin/login?fed_error=state_mismatch`.

---

### Security flaw 2 — RFC 005 + admin: admin password reset bypasses LDAP source check

**Severity: High.** `reset_user_password` in `sui-id-core/src/admin/users.rs`
would write a local password hash for any user regardless of their `source`
column. An administrator who reset the password of a user with
`source = 'ldap'` would create a local credential that the login system
would accept on the *local* path, bypassing LDAP authentication entirely.
The shadow row would then work with both LDAP (if the directory password
matched) and any new local password — permanently.

**Fix (`crates/sui-id-core/src/admin/users.rs`):**

- `reset_user_password` now calls `users::get(db, target).await?` to
  fetch the user row, then returns `CoreError::BadRequest` if
  `user_row.source != UserSource::Local`.
- Error message: "Cannot set a local password for a user managed by an
  external user source (e.g. LDAP). Reset the password in the upstream
  directory instead."
- The check runs before HIBP and before any credential write.

---

### Audit findings — no further code changes required

All 104 done RFCs were reviewed. Other specific checks confirmed clean:

- **RFC 010** — forgot-password revoke: sessions + refresh tokens revoked
  atomically in the same transaction as the credential update. ✅
- **RFC 019** — token issuance: `token_hash` indexed column exists;
  disabled-user window closed; GC respects `family_id`. ✅
- **RFC 026** — logout: CSRF validated, `session::logout` revokes the
  server-side session row. ✅
- **RFC 038** — consent gate: `ConsentPolicy` checked in `authorize.rs`;
  `FirstTime` uses the `user_consent` repo correctly. ✅
- **RFC 058** — step-up on dangerous routes: all 6 routes verified. ✅
- **RFC 071** — auditor role: write paths use `CurrentAdmin`; read paths
  use `CurrentAdminOrAuditor`; 403 returned correctly. ✅
- **RFC 077** — headless setup: `is_initialized` checked before accepting
  the token; constant-time token comparison. ✅
- **RFC 088** — auditor matrix: `html_403_auditor` returned for POST
  endpoints when role is `Auditor`. ✅
- **RFC 089** — step-up `return_to`: `STEP_UP_RETURN_ALLOWLIST` enforced
  server-side; arbitrary redirects rejected. ✅
- **RFC 001** — email outbox: recipient and payload columns encrypted with
  per-column AAD. ✅
- **RFC 003** — HIBP: non-blocking on transport failure. ✅
- **RFC 006** — metrics bearer token: constant-time comparison via
  `subtle::ConstantTimeEq`. ✅
- **RFC 069** — rand 0.10: all random generation via `getrandom::fill`. ✅
- **RFC 070** — reqwest: no TLS verification disabled anywhere. ✅
- **RFC 090** — pending settings change: value encrypted before storage,
  never persisted in plaintext. ✅
- **RFC 020** — identity invariants: `email_normalized` UNIQUE index,
  `user_uuid` UNIQUE partial index — in place. ✅
- **RFC 008** — dynamic registration: `validate_redirect_uri` blocks
  `javascript:` and non-HTTPS schemes; `is_disabled = true` on creation;
  `consume()` is atomic. ✅
- **RFC 005** — LDAP: anonymous bind blocked (`bind_dn` required);
  local-first cascade order enforced; transport failures logged and
  cascaded, not surfaced to user. ✅

**141/141 tests pass.  0 clippy errors.  All 5 CI gates PASS.**

## [0.76.5] — 2026-06-14

**Security audit + documentation pass.**  No new features; all changes
are security hardening or documentation corrections.

### Security — RFC 004 (federation) hardening

**P3 logic clarified** (`crates/sui-id/src/handlers/federation.rs`):
the `email_verified` gate on `provision_on_first_login` was written as
`!email_verified && email.is_some()` which passes silently when email is
absent (the condition is `false`). The condition is now
`email.is_some() && !email_verified`, with a comment making the three
cases explicit:
  - email present and verified → provisioning permitted
  - email present but unverified → provisioning held
  - email absent → no email-based assertion, provisioning permitted

**State cookie cleared on upstream-error path** (defence in depth):
previously `Cookie::remove(STATE_COOKIE)` only ran on the success path.
The upstream-error early return now also clears the state cookie,
preventing stale cookies from accumulating in the user's browser.

### Documentation — security audit record updated

`docs/security-assurance-audit-v0.63.1.md`:
- §7 category-classification table: all 8 entries (RFCs 079–086)
  updated from `Proposed` to `✅ Shipped (v0.6x.x)`.
- §9 adoption roadmap table: all 9 rows updated from `Proposed` to
  `✅ Shipped`; links updated from `rfcs/proposed/` to `rfcs/done/`.
- Resolution note added at the top of §9 flagging the update.

### Documentation — reference docs updated for v0.76.x features

**`docs/src/reference/audit-events.md`** — three new sections:
- Federation events: `auth.federation.signin.success`,
  `auth.federation.signin.upstream_failure`,
  `auth.federation.link.created`, `auth.federation.takeover_blocked`
- Dynamic registration: `client.dynamic_register`
- User-source events: `auth.user_source.matched`,
  `auth.user_source.transport_failure`

**`docs/src/reference/configuration.md`** — four new sections:
- `[[user_source]]` — LDAP external user source configuration
- `[[federation_provider]]` — upstream OIDC provider configuration
  with security note on `enabled = false` default and env-variable
  secret indirection
- `[metrics]` — Prometheus metrics endpoint configuration
- Two new CLI subcommands: `rotate-metrics-token`,
  `issue-registration-token`

**`docs/src/reference/oidc-api.md`**:
- New section "Dynamic client registration (RFC 7591)" with `POST
  /oauth2/register` usage, token issuance, and the admin-enable gate.
- New section "Federated sign-in (RFC 004)" describing the flow.
- "What sui-id does not do (yet)": removed "Dynamic client
  registration" (now done); added note on future JWKS signature
  verification for federation ID tokens.

**141/141 tests pass.  0 clippy errors.  All 5 CI gates PASS.**

## [0.76.4] — 2026-06-14

**RFC 004 — Federation as Upstream OIDC Relying Party.** sui-id can now
authenticate users against an external IdP (Google, Entra, Keycloak) and
map the federated identity onto a local user row.

### Added — store layer

**`FederationProviderId`** added to `sui-id-shared::ids`.

**Migration 0037** — `federation_provider` table: `id`, `slug` (unique),
`display_name`, `issuer`, `client_id`, `client_secret_enc` (encrypted BLOB,
AAD=`"federation_provider.client_secret"`), `scopes`, `provision_mode`
CHECK, `enabled`, timestamps.

**Migration 0038** — `federation_link` table: `(user_id, provider_id)` PK,
`UNIQUE (provider_id, upstream_sub)` enforcing P1 (sub, not email, is the
mapping key), `upstream_email` (metadata only), `linked_at`, `last_seen_at`.

**`ProvisionMode`**, **`FederationProviderRow`**, **`FederationLinkRow`**
added to `models.rs`.

**`repos::federation_provider`** — list, list_enabled, get, get_by_slug,
`decrypt_secret` (sync, P6 — key never enters the async closure),
`create` (encrypts secret before `with_conn`), `set_enabled`, `delete`;
audit event string constants (P2/success/upstream_failure/link_created);
3 tests.

**`repos::federation_link`** — `find_by_sub` (P1 lookup), `find_any_by_email`
(P2 takeover guard), `list_for_user`, `upsert` (ON CONFLICT updates
email+last_seen_at), `delete`; 3 tests.

**`MasterKey::as_bytes()`** — exposes raw key bytes for HMAC state-cookie
signing (RFC 004 P5).

### Added — binary layer

**`AppState.http_client: Arc<reqwest::Client>`** — shared HTTP client for
upstream discovery fetches and token exchanges (P6 — access token is used
once and discarded, never persisted).

**`config::FederationProviderConfig`** — `[[federation_provider]]` TOML blocks
with `client_secret_env` indirection (secret read from environment, never
inline).

**`startup.rs`** — syncs `[[federation_provider]]` config blocks into the
DB on startup; creates rows for new providers, leaves existing rows alone
(admin manages `enabled` state).

**`crates/sui-id/src/handlers/federation.rs`** — three handlers:

- `GET /auth/federated/{slug}/start` — fetches upstream OIDC discovery,
  generates PKCE S256 challenge + nonce, seals state in an HMAC'd HttpOnly
  cookie (P5), redirects to upstream `authorization_endpoint`.
- `GET /auth/federated/callback` — validates state cookie (HMAC + TTL, P5),
  exchanges code at `token_endpoint`, decodes ID-token claims, enforces
  nonce (P5), resolves link by `(provider_id, upstream_sub)` (P1), checks
  email collision → denied + audit (P2), provisions shadow user on first
  login (P3 — `email_verified` required), enforces local MFA (P4), issues
  session with `AuthMethod::Fed`.
- `GET /auth/federated/link` — link-only flow skeleton (sends to login page
  with `fed_link=pending`; full link-approval UI is a future iteration per
  RFC open questions).

### Audit matrix

Four new federation events → **50 × 50**:
`auth.federation.signin.success`, `auth.federation.signin.upstream_failure`,
`auth.federation.link.created`, `auth.federation.takeover_blocked`.

**141/141 tests pass** (99 in store including 6 new federation tests).
0 clippy errors. All 5 CI gates PASS.

## [0.76.3] — 2026-06-14

**RFC 008 — Third-Party-Posture Bundle.** Completes the five-capability
bundle enabling sui-id to serve third-party OAuth clients with a proper
consent boundary.

### Added — store layer

**Migration 0035** — `clients` table widened: `registered_via TEXT NOT NULL
DEFAULT 'admin' CHECK (... IN ('admin','dynamic'))`, `logo_uri TEXT`,
`homepage_uri TEXT`, `privacy_policy_uri TEXT`, `tos_uri TEXT`.

**Migration 0036** — two new tables:

- `scope_definition(name PK, requires_consent, is_default, created_at)` —
  seeded with `openid` (no consent), `profile`, `email`, `offline_access`
  (consent required). Operators extend via admin pages.
- `client_registration_token(id PK, token_hash UNIQUE, max_uses, used_count,
  expires_at, revoked_at, note, created_at, updated_at)` — RFC 7591 initial
  access tokens, stored hashed (P5).

**`RegistrationSource { Admin, Dynamic }`** enum in `models.rs`.
**`RegistrationTokenId`** added to `sui-id-shared::ids`.

**`repos::scope_definition`** — list, get, create, delete, consented_names;
4 unit tests.

**`repos::client_registration_token`** — create, list, get, find_by_hash,
`consume` (atomic: reads + validates + increments used_count in one
transaction; `?`-propagates Err to trigger rollback on failure), revoke;
4 unit tests.

**`repos::clients`** — SELECT + map_row extended for 5 new columns;
`update_app_identity` (validates HTTPS-or-localhost per P6);
`set_registered_via`; `is_valid_app_uri` helper.

### Added — `POST /oauth2/register` (RFC 7591)

Handler `crates/sui-id/src/handlers/dynamic_register.rs`:

- Bearer token extracted from `Authorization` header and SHA-256-hashed
  before calling `consume()` (P4/P5).
- Unknown or expired/exhausted token → 400 `invalid_token`.
- `redirect_uris` and `client_name` required; application-identity URIs
  validated HTTPS-or-localhost (P6); validation delegates to core's
  `validate_redirect_uri` (now `pub`).
- Client created with `is_disabled = true` (admin must explicitly enable;
  P4), `consent_policy = 'first_time_only'`, `registered_via = 'dynamic'`.
- Returns RFC 7591 `ClientInformation` JSON with `client_id`,
  `client_secret` (for confidential clients), and reflected metadata.
- Audit event `client.dynamic_register` emitted.

### Added — CLI `sui-id admin issue-registration-token`

Generates a 32-byte random token, SHA-256-hashes it into
`client_registration_token`, prints the raw token once with usage example.
Accepts `--max-uses N` (default 1) and `--note TEXT`.

### Changed — consent screen (RFC 008 capability 4)

`ConsentData` gains `logo_uri: Option<String>` and `homepage_uri:
Option<String>`.  `render_consent` displays the app logo (with "App logo
provided by the application" label per P6) and wraps the client name in a
link to the homepage.  The consent gate in `oidc.rs` passes both fields
from `ClientRow`.

### Added — i18n strings (7 × 3 locales)

`dynamic_reg_token_issued_flash`, `dynamic_reg_token_revoked_flash`,
`dynamic_reg_registered_flash`, `dynamic_reg_token_invalid`,
`dynamic_reg_token_expired`, `scope_catalog_created_flash`,
`scope_catalog_deleted_flash` — in English, Japanese, Chinese Simplified.

### Audit matrix

`client.dynamic_register` added → **46 × 46**.

**135/135 tests pass** (93 in store including 8 new RFC 008 tests).
0 clippy errors. All 5 CI gates PASS.

## [0.76.2] — 2026-06-14

**RFC 009 — Pluggable SQL Backends, Step 1: `Backend` trait + `SqliteBackend`.**
A pure architectural refactor with no observable behaviour change.  Introduces
the storage-backend seam that Steps 2 (Postgres) and 3 (MariaDB) will build on.

### Added — `sui-id-store::backend` module

- **`Backend` trait** — object-safe via type erasure.  Two erased methods:
  `with_conn_erased(ConnFn)` and `with_tx_erased(TxFn)`.  Also exposes
  `key()`, `driver_name()`, and `as_any()` for downcast.
  - `ConnFn = Box<dyn FnOnce(&Connection) -> Box<dyn Any + Send> + Send>`
  - `TxFn  = Box<dyn FnOnce(&Transaction<'_>) -> StoreResult<Box<dyn Any + Send>> + Send>`
  - `TxFn` returns `StoreResult` so `with_tx_erased` can `?`-propagate errors
    to trigger rollback before commit (correct transaction semantics).

- **`SqliteBackend`** — wraps `Arc<Mutex<rusqlite::Connection>>` (cheap clone,
  `'static`-safe for `spawn_blocking`).  Implements `Backend` with the same
  `spawn_blocking`-dispatch strategy as the old `Database::inner`.  Adds
  `with_conn_sync` / `with_tx_sync` (used by the migration runner and blocking
  tests).  `driver_name() = "sqlite"`.

### Changed — `sui-id-store::db`

`Database` is now `struct Database { backend: Arc<dyn Backend> }`.  The
public API is **identical** to before:

- `Database::open(path, key)` → opens SQLite, runs migrations, wraps a
  `SqliteBackend`.
- `Database::open_in_memory(key)` → same for in-memory SQLite (tests).
- `with_conn<F,R>`, `with_tx<F,R>` → generic wrappers that box the caller's
  closure into the erased `ConnFn`/`TxFn`, dispatch through the `Backend`
  trait, and unbox the result.  The caller API is byte-for-byte identical.
- `with_conn_sync`, `with_tx_sync` → downcast to `SqliteBackend` (Step 1 only).
- `key()`, `driver_name()` → forwarded to the backend.

### Added — 5 backend tests

`driver_name_is_sqlite`, `with_conn_executes_on_blocking_thread`,
`with_tx_commits`, `with_tx_rolls_back_on_error`, `sync_methods_work`.

### Why this matters

Steps 2 and 3 (Postgres, MariaDB) will implement `Backend` and be
swapped in by constructing a different `Arc<dyn Backend>` — zero call-site
changes above the repo layer.  The P6 startup driver-match check will read
`driver_name()` and compare it with the `sui_meta.schema_version` record.

**127/127 tests pass** (up from 122).  0 clippy errors.
All 5 CI gates PASS (text-leaks, css-tokens, semantic-parity=36,
inline-style=1, audit-matrix=45×45).

## [0.76.1] — 2026-06-14

**RFC 005 — Pluggable User Backends (Read-Only LDAP User-Source).** Adds a
`UserSource` trait and an LDAP implementation that lets sui-id authenticate
users against an external directory without owning their credentials.  Local
users are always checked first (P4); LDAP is purely additive.

### Added — `UserSource` trait (`sui-id-store::user_source`)

- `UserSource: Send + Sync` async trait with `authenticate(username, password)`
  returning `Ok(Some(ExternalUserRecord))` on success, `Ok(None)` on miss
  or wrong password (deliberately conflated — P3), `Err(UserSourceError)` on
  transport failure.
- `ExternalUserRecord`: `stable_id`, `display_username`, `email`, `display_name`,
  `source_slug`.
- `cascade_sources(sources, username, password)` — tries each source in order;
  transport errors are logged and the cascade continues (P4 fail-soft).
- `InMemoryUserSource` — in-memory test double.
- 5 unit tests: match/miss/wrong-password/cascade-first-match/cascade-past-error.

### Added — LDAP implementation (`sui-id-store::ldap_source`, `ldap` feature)

Behind the `ldap` feature flag (enabled in the release binary; off by default
for tests).

- `LdapUserSource` / `LdapUserSourceConfig` using `ldap3 = "0.12"` (Tokio,
  Rustls — no openssl).
- **P1 (DN injection):** `escape_filter_value` escapes RFC 4515 metacharacters
  `* ( ) \ NUL` before substituting `{username}` into the search filter.
- **P2 (TLS):** URL must start with `ldaps://`; checked at config-load and at
  connect time.
- **P3 (timing):** search-then-bind; both miss and wrong-password return
  `Ok(None)`.
- **P6 (least-privilege):** service account used read-only for search.
- 4 unit tests for RFC 4515 escaping (plain / metacharacters / NUL / injection).

### Added — migration 0034 (`users.source`, `users.external_stable_id`)

```sql
ALTER TABLE users ADD COLUMN source TEXT NOT NULL DEFAULT 'local'
    CHECK (source IN ('local', 'ldap'));
ALTER TABLE users ADD COLUMN external_stable_id TEXT;
CREATE UNIQUE INDEX idx_users_external ON users (source, external_stable_id)
    WHERE external_stable_id IS NOT NULL;
```

### Added — `UserSource` enum in models, users repo additions

- `UserSource { Local, Ldap }` enum with `as_str()`, `parse()`, `Default`
  (`Local`).
- `UserRow` gains `source: UserSource` and `external_stable_id: Option<String>`.
- `users::find_by_external_stable_id` — lookup by `(source, external_stable_id)`.
- `users::upsert_ldap_shadow` — creates a password-less shadow row on first
  LDAP sign-in; updates display fields on subsequent sign-ins; returns `UserId`.
- 4 unit tests: create/update/source-field/not-found.

### Added — `AuthMethod::Fed` variant

New `Fed` variant in `sui-id-shared::AuthMethod` for LDAP-sourced sessions,
with `as_amr() = "fed"`, `is_second_factor() = true`,
`is_phishing_resistant() = false`.

### Added — cascade hook in binary crate

- `AppState.user_sources: Vec<Arc<dyn UserSource>>` — populated from
  `[[user_source]]` config blocks in `startup.rs`.
- `UserSourceConfig` in `config.rs` with `validate_and_resolve_password()`
  (reads bind password from environment variable — P2; rejects `ldap://` — P2;
  rejects empty `bind_dn` — P2 no anonymous bind).
- `try_login_with_cascade` in `auth.rs` — calls local `login_with_mfa` first;
  if `InvalidCredentials` and the username is unknown locally, runs the
  cascade; on `Matched`, upserts the shadow row, emits
  `auth.user_source.matched` audit event, creates a session.
- `login_post` updated to call `try_login_with_cascade`.

### Added — audit events and matrix

`auth.user_source.matched` and `auth.user_source.transport_failure` added to
`docs/src/reference/audit-coverage-matrix.md`. Gate passes at **45 × 45**.

**122/122 tests pass** (19 shared + 20 store-pre + 80 store-all + 3 web).
0 clippy errors. All 5 CI gates PASS.

## [0.76.0] — 2026-06-14

**RFC 006 — Prometheus Metrics Endpoint.** Adds a `/metrics` endpoint
(disabled by default) exposing a bounded, no-PII Prometheus catalog of
counters, gauges, and histograms for operational observability.

### Added — `sui_id_store::metrics` module (`prometheus = "0.13"`)

A `Metrics` struct owns the entire metric registry: 10 counters,
3 gauges, and 2 histograms.  Typed increment helpers (`m.signin(result)`,
`m.token_issued(kind)`, …) are the sole call-site API; no call site
imports Prometheus types directly.  Published catalog (P3/P4 — no PII,
no UUID labels):

**Counters:**
`sui_id_signin_attempts_total{result}`,
`sui_id_signin_via_passkey_total`,
`sui_id_token_issued_total{kind}`,
`sui_id_token_revoked_total{reason}`,
`sui_id_mfa_enrolled_total{kind}`,
`sui_id_mfa_recovery_consumed_total`,
`sui_id_forgot_password_requested_total`,
`sui_id_audit_appended_total`,
`sui_id_email_outbox_enqueued_total`,
`sui_id_email_outbox_failed_total{reason}`.

**Gauges:**
`sui_id_active_sessions`,
`sui_id_signing_keys_active`,
`sui_id_signing_keys_retired`.

**Histograms:**
`sui_id_http_request_duration_seconds{route, status_class}` (buckets
5ms–10s), `sui_id_argon2_verify_duration_seconds` (buckets 10ms–5s).

5 unit tests: registry construction, counter increments by kind, gauge
set, catalog presence + PII guard.

### Added — global metrics handle (`sui_id_store::set_global_metrics`)

A `OnceLock`-backed global handle installed at startup lets store
internals (`audit::append`, `email_outbox::enqueue`) increment counters
without any signature change at their 40+ call sites.

### Added — `AppState.metrics: Option<Arc<Metrics>>`

`None` when `metrics_enabled = false`; handlers use the
`app.metric()` accessor which returns `Option<&Metrics>`.

### Added — call-site hooks

- **`audit::append`** → `audit_appended_total` (via global handle).
- **`email_outbox::enqueue`** → `email_outbox_enqueued_total` (via
  global handle).
- **`handlers/admin/auth.rs`** — `login_post` and `mfa_challenge_post`:
  `signin_attempts_total{result=success|wrong_password|mfa_failed}`.
- **`handlers/oidc.rs`** — token endpoint: `token_issued_total{kind}`.

### Added — `GET /metrics` handler (RFC 006 P1/P2/P5)

Registered **only** when `metrics_enabled = true` (P5 — no route, no
404-vs-empty signal). Auth: admin session cookie OR `Authorization:
Bearer <token>` with constant-time SHA-256 comparison against
`server_settings.metrics_token_hash` (P2). No credential → 401.
Output: Prometheus text format.

### Added — migration 0033

`ALTER TABLE server_settings ADD COLUMN metrics_token_hash TEXT` (nullable).
Populated via `sui-id admin rotate-metrics-token`.

### Added — `sui-id admin rotate-metrics-token` CLI subcommand

Generates a fresh 32-byte random token, SHA-256-hashes it into
`server_settings.metrics_token_hash`, prints the raw token once to
stdout. Rotation is immediate — no two-valid-tokens grace window (P6).

### Added — config (`[server]` section)

`metrics_enabled = false` (default), `metrics_listen_addr = ""` (blank =
same listener; set to e.g. `"127.0.0.1:9090"` for a private port).

**112/112 tests pass** (19 shared + 20 store-pre + 70 store-all
including 5 new metrics tests + 3 web).
All 5 CI gates PASS (text-leaks, css-tokens, semantic-parity=36,
inline-style=1, audit-matrix=43×43).

## [0.75.1] — 2026-06-14

**Documentation: detailed write-ups for the six proposed post-1.0 RFCs.**
No code change. The exploratory sketches for RFCs 004, 005, 006, 008, 009,
and 025 were expanded into the project's canonical 15-section RFC structure
(Summary, Motivation, Background, Target code areas, Security properties,
Non-goals, Proposed design, Data model impact, API impact, Testing
strategy, Migration strategy, Rollout plan, Risks and mitigations,
Acceptance criteria, Open questions).

All six remain `Proposed` with no scheduled delivery; each requires
explicit owner direction and real-environment soak before implementation.

### Written up

- **RFC 004 — Federation (upstream OIDC RP).** Trust-boundary design
  settled: mapping by upstream `sub` (never email), no auto-merge by
  email, provision-on-first-login gated on verified email, local MFA never
  bypassed, no upstream-token storage. Two new tables
  (`federation_provider`, `federation_link`).
- **RFC 005 — Pluggable user backends (read-only LDAP).** `UserSource`
  trait, local-first hardcoded cascade (fail-soft so a flaky directory
  never locks out the local admin), password-less shadow rows, RFC 4515
  filter escaping, TLS-required, timing-equivalent miss/wrong-password.
- **RFC 006 — Prometheus metrics endpoint.** Auth-gated `/metrics`
  (admin session or constant-time bearer token), bounded no-PII catalog,
  no per-user/per-client cardinality, disabled-by-default (404 when off).
- **RFC 008 — Third-party-posture bundle.** Single-release bundle: consent
  screen (the security boundary), RFC 7591 dynamic registration
  (token-gated by default, clients start disabled), per-client scope
  policy + localised scope catalog, application identity (validated-not-
  fetched URLs), per-user refresh-token revocation. Explicitly ships
  whole-or-not.
- **RFC 009 — Pluggable SQL backends (PostgreSQL, MariaDB).** `Backend`
  trait over `sqlx` (recommended Option C), AAD invariant across backends
  (encrypted-column round-trip canary), per-driver migration directories,
  env-indirected connection secrets, batched-save-point master-key
  rotation, driver/data startup match check. SQLite stays the default
  forever.
- **RFC 025 — Multi-tenant expansion (detailed design).** Flat tenants,
  single-source-of-truth `tenant_id` propagation, per-tenant signing keys
  / audit chains / rate limiting, global-vs-tenant admin with audited
  assumption, slug-validated routing (404 unknown / 503 suspended,
  privacy-preserving), both-issuer one-version migration transition.
  Detailed-design only — exists to prevent piecemeal tenancy and to inform
  current schema decisions.

### Index

`rfcs/README.md` proposed-section note added: these six now carry full
detailed designs and remain post-1.0 candidates out of the v1.0 critical
path.

**107/107 tests pass (unchanged). All 5 CI gates PASS. No code change.**

## [0.75.0] — 2026-06-14

**Codebase audit pass.** No new features. No wire-protocol change.
Findings and fixes across five audit dimensions:

### Fixed — RFC 088 gap: 403 page now uses auditor-specific copy

`render_error` previously rendered HTTP 403 with the generic
`error_generic_title / error_generic_lede` strings because the `match`
had no arm for 403. The `error_403_auditor_title` and
`error_403_auditor_body` keys introduced in RFC 088 were therefore
unreachable. Added `403 => (t.error_403_auditor_title, t.error_403_auditor_body)`
to the match, so auditors hitting a mutation-only GET now see
"Read-only access — Your account has read-only (auditor) access."
instead of the generic error page.

### Fixed — audit coverage matrix: `auth.login.password_ok_mfa_required` added

The event literal `"auth.login.password_ok_mfa_required"` exists in the
source but was absent from `docs/src/reference/audit-coverage-matrix.md`,
causing the backward-check CI gate to fail. Added to the matrix under
the Authentication flow section. Gate now passes 43 × 43 bidirectional.

### Fixed — ROADMAP stale link: RFC 085 pointed to `proposed/`

The auth-core arc table in `ROADMAP.md` had one stale row linking
RFC 085 to `rfcs/proposed/` instead of `rfcs/done/`. Fixed. Also
marked that row `✅` (it shipped in v0.68.0 alongside RFC 083).

### Removed — dead i18n keys (10 keys, all locales)

Keys removed from `strings.rs` and `en.rs` / `ja.rs` / `zh_hans.rs`:

| Key | Reason for removal |
|---|---|
| `users_empty` | Replaced by `empty_users` (RFC 092) |
| `clients_empty` | Replaced by `empty_clients` (RFC 092) |
| `signing_keys_empty` | Replaced by `empty_signing_keys` (RFC 092) |
| `error_404_title` | Old name; codebase uses `error_not_found_title` |
| `error_404_lede` | Old name; codebase uses `error_not_found_lede` |
| `error_429_title` | Old name; codebase uses `error_too_many_requests_label` |
| `error_429_lede` | Old name; codebase uses `error_too_many_requests_lede` |
| `error_500_title` | Old name; codebase uses `error_internal` |
| `error_500_lede` | Old name; codebase uses `error_internal_lede` |
| `signing_keys_rotate_warning` | Replaced by confirm-page copy (RFC 090) |

29 `audit_event_*` keys are **kept** (marked with a comment explaining
they are planned future copy for audit-log display localisation, not yet
wired to any renderer).

### Removed — `table_empty_row` from public exports

`table_empty_row` has zero call sites in page renderers after RFC 092
wired `empty_state` into all four list surfaces. The function definition
is retained (it is still `pub(super)` inside `pages/common.rs`, used
by the old `EmptyStateData` path which `passkey.rs` and `dashboard.rs`
still use), but removed from the `sui_id_web` crate root `pub use` and
from `pages.rs`'s re-export list.

### Added — 3 tests for `get_summary` (`sui-id-store`, RFC 090)

`pending_settings_change::get_summary` was introduced in RFC 090 but had
no test. Three tests added:

- `get_summary_returns_summary_for_live_row` — P6 (non-secret summary
  returned for a live, non-expired row).
- `get_summary_returns_not_found_for_absent_id` — P3 (absent id is
  indistinguishable from expired).
- `get_summary_returns_not_found_for_expired_row` — P4 (expired row
  returns `NotFound`) and **non-destructive contract** (the row is
  not deleted by `get_summary`, only by `consume` or `purge_expired`).

**107/107 tests pass** (19 shared + 20 store-pre + 65 store-all + 3 web).
All 5 CI gates PASS (text-leaks, css-tokens, semantic-parity=36,
inline-style=1, audit-matrix=43×43).

## [0.74.0] — 2026-06-14

**UI-security unit 6: RFC 092 — UI Component Suite.**
Completes the v2.3 contract. ThemeToggle P1–P3 (Appendix E) all met.
EmptyState wired into all four list surfaces. CopyField component.
Error-summary component. No wire-protocol change.

### Changed — `theme-init.js` robustness (RFC 092 P1, P2, P3)

`crates/sui-id/static/theme-init.js` updated:
- **No-JS/JS root-class swap:** adds
  `document.documentElement.classList.replace('no-js', 'js')` at the
  top of the IIFE, before any `localStorage` access. The swap runs
  unconditionally on any JS-enabled browser regardless of storage
  permission.
- **localStorage isolation:** the `localStorage.getItem` call is now
  in its own inner `try/catch` separate from the outer IIFE wrapper,
  so a storage exception falls back to the `"system"` default without
  stopping theme application.
- **Blocking load** (Appendix E): `<script src="/static/theme-init.js"
  defer>` → `<script src="/static/theme-init.js">` in both `Shell`
  and `AuthShell` in `layout.rs`. Removes the flash-of-wrong-theme
  risk on first paint.

### Changed — `<html class="no-js">` in both shells (RFC 092)

Both `Shell` and `AuthShell` now emit `<html ... class="no-js">`.
`theme-init.js` upgrades it to `class="js"` immediately; on any JS-
disabled browser the class stays `no-js` and the CSS rules hide the
non-functional toggle button.

### Added — ThemeToggle no-JS fallback text (RFC 092 P3)

A `<p class="theme-no-js-note">` is rendered after the toggle button
group, carrying `{t.theme_noscript_note}`. CSS hides it when JS is
enabled (`.js .theme-no-js-note { display:none }`). No-JS users see
"Theme follows your system setting." instead of a dead button.

### Added — no-JS/JS visibility CSS rules (RFC 092)

Two new structural rules appended to `CHROME_THEME_TOGGLE_CSS`:
`.no-js .theme-toggle { display:none }` and
`.js .theme-no-js-note { display:none }`.

### Added — `EmptyState` component (`utilities.rs`, RFC 092)

`pub fn empty_state(message, cta: Option<(&str, &str)>)` renders a
centred message and an optional CTA link. The CTA is omitted when
`can_write` is false so auditors see the message without a mutation
control. Wired into:
- Users list — "No users yet." + "Create first user" CTA (admin only).
- Clients list — "No applications registered yet." + CTA (admin only).
- Signing-keys list — "No signing keys found." (no CTA — use rotate form).
- Audit log — "No audit events yet." (no CTA — read-only).

### Added — `CopyField` component (`utilities.rs`, RFC 092)

`pub fn copy_field(t, value, noun, aria_label)` renders a
`<input readonly role="status">` plus a copy-to-clipboard button
reusing the existing `copy-btn` CSS and `copy.js` mechanism.

### Added — `error_summary` component (`forms.rs`, RFC 092)

`pub fn error_summary(t, errors: &[FieldError])` renders a
`role="alert" aria-live="assertive"` block listing all field errors
when `errors.len() > 1`. Only rendered when multiple errors exist;
no DOM presence on clean pages.

### Added — 10 i18n keys (RFC 092)

`theme_noscript_note`, `empty_users`, `empty_users_cta`,
`empty_clients`, `empty_clients_cta`, `empty_signing_keys`,
`empty_audit`, `error_summary_heading` across English, Japanese,
Simplified Chinese. (`button_edit`, `button_view_detail` already
existed from a prior release.)

**104/104 tests pass. All 5 CI gates PASS.**
UI-security contract (RFCs 087–092) complete.

## [0.73.0] — 2026-06-14

**UI-security unit 5: RFC 091 — LoginContext Rendering.**
The login page now renders context-appropriate copy based on why the user
is logging in, with a server-side trusted-name invariant for OIDC flows.

### Added — `LoginContext` enum and context-aware login copy (RFC 091)

`LoginContext` is a new public enum in `sui-id-web`:

```rust
pub enum LoginContext {
    AdminPanel,
    OidcAuthorize { client_name: String },
    SelfService,
}
```

`render_login` gains an `Option<LoginContext>` parameter (`None` → `AdminPanel`).
Copy per context:

| Context | Title | Body |
|---|---|---|
| AdminPanel | "Sign in to manage sui-id" | "Use an administrator or auditor account." |
| OidcAuthorize | "Sign in" (existing) | "{client_name}: sui-id will verify your identity…" |
| SelfService | "Sign in to manage your security" | "Manage MFA, passkeys, sessions, and password." |

**Trusted-name invariant (v2.3 §4 P0):** `OidcAuthorize` is only produced
after a successful lookup of the client record by UUID parsed from `?client_id`.
A malformed or unregistered `client_id` in the `next` URL falls back to
`AdminPanel` — the untrusted value is never echoed to the page.

5 new i18n keys across English, Japanese, Simplified Chinese (Traditional
delegates to Simplified): `login_title_admin`, `login_body_admin`,
`login_title_self_service`, `login_body_self_service`, `login_body_oidc`.

### Added — `derive_login_context` helper in auth handler

A `async fn derive_login_context(db, next)` reads the `?client_id=` from
a `/oauth2/…` `next` URL, looks up the client name in the database, and
returns the appropriate `LoginContext`. All existing `render_login` call
sites receive `None` (AdminPanel default) except `login_get` which passes
the derived context.

**104/104 tests pass. All 5 CI gates PASS.**

## [0.72.0] — 2026-06-14

**UI-security unit 4: RFC 090 — Signing-Key Rotation Confirm Page and
Settings Pending-Change Object.** Two security-sensitive flows that were
previously unguarded are now gated on step-up and explicit confirmation.
SMTP password never passes through a form field after initial entry.

### Added — `pending_settings_change` table (migration 0032, RFC 090 P1/P2/P3/P4)

New SQLite table stores encrypted, session-bound, short-lived (5 min) change
objects for high-risk settings that include secrets. Columns: `id` (opaque UUID),
`session_id` + `actor_id` (binding, P2), `intent`, `payload_enc` (AES-GCM
under master key, P1), `summary` (non-secret for display and audit, P6),
`csrf_token`, `expires_at` (P4), `created_at`. Covered index on `expires_at`.

Store repo (`repos/pending_settings_change.rs`): `insert`, `get_summary`
(non-destructive, for confirm page display), `consume` (atomic delete + return;
expired rows surface as `NotFound`, P3/P4), `cancel` (idempotent delete),
`purge_expired`. 8 unit tests covering all invariants.

### Added — `PendingChangeId` newtype (sui-id-shared)

UUID newtype with private inner field, redacting `Debug` impl, `FromStr` /
`Display`, consistent with the RFC 078 type-modeling baseline.

### Added — `sui-id-core::pending_change` domain module (RFC 090)

`create<T: Serialize>` — serialises payload to JSON, encrypts with
`crypto::seal(PENDING_CHANGE_AAD)`, inserts row, emits `settings.pending_change.created`
audit event. Returns `PendingChange { id, intent, summary, expires_at }` (no ciphertext).

`apply<T: DeserializeOwned>` — consumes row atomically; verifies all five bindings
(admin role via `&AdminActor`, session, actor, CSRF, expiry); decrypts payload;
emits `settings.pending_change.applied`; returns typed payload. Any binding
failure or decryption error → neutral "expired or invalid" `BadRequest` (P3).

`cancel` — idempotent delete + `settings.pending_change.cancelled` audit event.
`purge_expired` — clears stale rows; called at startup.

### Added — signing-key rotation confirm page (RFC 090)

New `GET /admin/signing-keys/rotate-confirm` handler
(`signing_keys_rotate_confirm_get`): guarded by RFC 088 `can_write()` and
RFC 089 step-up allowlist; step-up fresh required before rendering. Shows
count of active keys in the impact text.

The existing `POST /admin/signing-keys/rotate` now revalidates step-up on
the final POST (P5: no auto-execute) and calls `rotate_signing_key` with
`&AdminActor` (RFC 081).

New web-layer types: `ConfirmRotateSigningKeyData` + `render_confirm_rotate_signing_key`.
4 new i18n keys (rotate confirm title, impact, reversibility, button) in all
locales.

### Added — SMTP settings pending-change flow (RFC 090)

`POST /admin/settings/email` — when the password field is non-empty, creates
a pending change via `pending_change::create`, redirects to
`/admin/settings/email/confirm?pending_change_id={id}`. The password never
appears in any redirect or hidden field.

`GET /admin/settings/email/confirm` — fetches non-secret summary via
`get_summary` (non-destructive), renders confirm page.

`POST /admin/settings/email/confirm` — applies via `pending_change::apply`
(binding check + decrypt), re-seals password with `seal_password`, upserts
SMTP config. Step-up revalidated on this POST (P5).

New web-layer types: `SettingsEmailConfirmData` + `render_settings_email_confirm`.
3 new i18n keys (confirm title, impact, button) in all locales.

### Added — 7 i18n keys, audit events

7 new string keys across English, Japanese, Simplified Chinese (Traditional
delegates to Simplified). 4 new audit event names
(`settings.pending_change.{created,applied,cancelled,binding_failed}`) added
to the coverage matrix; gate passes at 43 × 43.

**104/104 tests pass** (19 shared + 20 store-pre + 62 store-all including 8
new pending-change tests + 3 web). All 5 CI gates PASS.

## [0.71.0] — 2026-06-14

**UI-security unit 3: RFC 089 — Step-up Authentication Contract.**
Tightens the `?return_to=` parameter validation with a server-side
allowlist and documents the recovery-code exclusion. No user-facing change
for well-formed flows; malformed or non-allowlisted `return_to` values now
fall back to `/me/security` instead of navigating to the supplied path.

Also in this release: **RFCs 089–092 drafted.** All four remaining
UI-security units (step-up, pending-change, LoginContext/SelfServiceShell,
and components) have RFC documents in `rfcs/proposed/`, providing the full
spec-first foundation before any code lands for units 4–6.

### Fixed — `sanitise_return_to` allowlist gate (RFC 089 P1)

The existing `sanitise_return_to` helper in `handlers/step_up.rs` validated
format only (relative URL, no protocol-relative prefix, no control chars).
A crafted `?return_to=/admin/dashboard` or any non-step-up-gated path could
redirect the user post-step-up to a route that didn't need the challenge.

Added `STEP_UP_RETURN_ALLOWLIST: &[&str]` with five prefixes:
`/admin/users/`, `/admin/clients/`, `/admin/signing-keys/`,
`/admin/settings/`, `/me/security/`. Any `return_to` that doesn't begin
with one of these prefixes now falls back to `/me/security`.

12 unit tests: 4 allowlisted paths accepted, 3 non-allowlisted paths
rejected, 5 existing format-violation tests confirmed still passing.

### Added — Recovery-code exclusion documentation (RFC 089 P2)

`sui-id-core::step_up::policy_for_session` gains a `# Factor eligibility`
doc comment explicitly stating that recovery codes are excluded from step-up
factor eligibility. The implementation was already correct (only TOTP and
WebAuthn set `last_step_up_at`); the doc comment makes this a named invariant.

### Added — RFCs 089–092 (proposed)

- **RFC 089** (done this release).
- **RFC 090** — Signing-key rotation confirm + settings pending-change object
  (unit 4). New `pending_settings_change` table, `pending_change::create/apply/
  cancel/purge_expired` core functions, encrypted-at-rest payload, 5-minute
  session-bound TTL. SMTP password never in form fields.
- **RFC 091** — `LoginContext` enum (`AdminPanel`, `OidcAuthorize`, `SelfService`)
  + trusted client-name derivation + `SelfServiceShell` with horizontal nav
  (unit 5).
- **RFC 092** — `ThemeToggle` (`no-js`/`js` root-class swap, `localStorage`
  try/catch, `<noscript>` fallback), `EmptyState`, `CopyField`
  (`readonly` + `role="status"`), error summary `role="alert"` (unit 6).

**96/96 tests pass. All 5 CI gates PASS.**

## [0.70.0] — 2026-06-14

**UI-security unit 2: RFC 088 — Auditor Authorization Matrix and Static
Read-Only Rendering.** Server-side enforcement of the v2.3 §3.5 route/action
matrix. No wire protocol change; auditor access to mutation surfaces now
returns HTTP 403 instead of 401-redirect.

### Fixed — auditor 403 on mutation-only GET routes (RFC 088 P2, P4)

Every mutation-only GET route in the admin panel now returns an HTTP 403
("read-only access") page for auditor sessions rather than a login redirect.

**Users handlers** (`/admin/users/new`, `/admin/users/{id}/disable-confirm`,
`/admin/users/{id}/delete-confirm`, `/admin/users/{id}/mfa-reset-confirm`):
- `users_new_get` changed from `CurrentAdmin` to `CurrentAdminOrAuditor`
  with `!actor.can_write()` guard.
- Three confirm-GET handlers (`users_disable_confirm_get`,
  `users_delete_confirm_get`, `users_mfa_reset_confirm_get`) changed from
  `CurrentAdminOrAuditor` with no guard to `CurrentAdminOrAuditor` with
  explicit `!actor.can_write()` guard. Previously auditors could reach
  these confirm pages — a security defect closed by this release.

**Clients handlers** (`/admin/clients/new`, `/admin/clients/{id}/delete-confirm`):
- `clients_new_get` changed from `CurrentAdmin` to `CurrentAdminOrAuditor`
  with guard.
- `clients_delete_confirm_get` gained a `can_write()` guard.

**Signing keys** (`/admin/signing-keys/{id}/delete-confirm`):
- `signing_keys_delete_confirm_get` changed from `CurrentAdmin` to
  `CurrentAdminOrAuditor` with guard.

### Added — `HttpError::html_403_auditor()` helper

A dedicated constructor for auditor-on-mutation-GET responses. Returns HTTP
403 with `forced_status = Some(StatusCode::FORBIDDEN)` — the distinction
from 401 matters: 403 tells the client that re-authentication will not help.

### Added — 3 i18n keys (RFC 088, all locales)

`error_403_auditor_title`, `error_403_auditor_body`, and
`client_detail_readonly_title` ("App details") added to English, Japanese,
Simplified Chinese, and Traditional Chinese (delegates to Simplified).

### Added — `can_write: bool` in settings data structs

All six `Settings*Data` structs gained `can_write: bool`, populated from
`actor.can_write()` in each GET handler. The render functions destructure it
as `_can_write` (used for future conditional branching — the read-only `<dl>`
rendering mode for auditors is a follow-up improvement on top of the security
enforcement this release provides).

### Changed — `clients_edit_get` now uses `actor.can_write()`

The client edit renderer already accepts `can_write: bool`; the handler now
derives it from `read_actor.can_write()` instead of `role.is_admin()`. These
are equivalent for current roles but the former is the correct abstraction —
it delegates to the RFC 082 authorization table via RFC 081's
`ReadOnlyAdminActor`.

**96/96 tests pass. All 5 CI invariants PASS.**

## [0.69.0] — 2026-06-14

**Security assurance: RFC 084 (fuzzing harness) + RFC 086 (formal verification
pilot).** The final two RFCs of the auth-core assurance arc (078–086). No
wire-behaviour change; no production-code logic change.

### Added — cargo-fuzz harness (RFC 084)

`fuzz/` is a separate cargo workspace (excluded from the main workspace and
release archives) with six fuzz targets:

| Target | Input surface | Invariants |
|---|---|---|
| `accept_language` | Any bytes → `negotiate_from_accept_language` | P1 no-panic; P3 round-trip `tag()` → `Locale::parse` |
| `ids_fromstr` | Any bytes → all 9 typed-ID `FromStr` impls | P1 no-panic; P3 round-trip `Ok(v) ⇒ v.to_string().parse() == Ok(v)` |
| `pkce_verify` | NUL-separated (method, verifier, challenge) | P1 no-panic; P2 accept ⇒ method=S256 and SHA-256(verifier)=challenge |
| `authorize_params` | Structured `(registered, submitted)` pairs | P1 no-panic; P2 accept ⇒ exact membership |
| `jwt_parse` | Arbitrary bytes → `jwt::verify` with fixed test key | P1 no-panic |
| `logout_params` | Structured `(registered, submitted)` pairs | P1 no-panic; P2 accept ⇒ exact membership |

`pkce_verify`, `authorize_params`, `jwt_parse`, and `logout_params` are gated
behind the `core-targets` cargo feature (require `libssl-dev`); `accept_language`
and `ids_fromstr` build and run in the openssl-free CI environment.

**Smoke run (1 000 iterations each):** `accept_language` and `ids_fromstr`
both completed clean — 0 panics, 0 findings, libFuzzer growing corpus
(31 entries / 82 bytes and 16 entries / 34 bytes respectively).

`fuzz/rust-toolchain.toml` pins the nightly toolchain so the stable MSRV
of the main workspace is untouched. Corpus seeds are committed under
`fuzz/corpus/`. A scheduled CI workflow (`.github/workflows/fuzz.yml`) runs
at 100 000 iterations per openssl-free target every Monday; PRs touching
`fuzz/` get a `cargo fuzz build` smoke check.

### Added — formal verification pilot (RFC 086)

Three time-boxed pilots evaluated. Deliverables committed:

**Pilot K (Kani):** Five proof harnesses in `crates/sui-id-core/src/authz.rs`
under `#[cfg(kani)]`, exhaustively verifying P1–P5 of the RFC 082 decision
table over the complete finite input space. Recommendation: **Adopt** for
`authorize` (scheduled CI once Kani is available); **Defer** for `verify_pkce`
(SHA-256 stub required, fuzz already covers panic-freedom).

**Pilot T (TLA+):** `verification/refresh_rotation.tla` models the RFC 080
rotation protocol with both the guarded variant (Inv1 holds) and a
deliberately guard-less variant (Inv1 must be violated — the pre-RFC-080
bug in model form). Recommendation: **Adopt** as living design documentation;
schedule TLC verification once TLA+ Toolbox is available in CI.

**Pilot F (Flux):** Desk evaluation only. Recommendation: **Defer** — annotation
burden and nightly-fork requirement are incompatible with the project's
"understandable to normal Rust developers" principle (strategy §4).

Full reports with effort, findings, and revisit triggers in
`verification/pilot-reports.md`.

**96/96 tests pass. All 5 CI invariants PASS.**

## [0.68.0] — 2026-06-14

**Security assurance: RFC 083 (security state-machine testing) + RFC 085
(audit event completeness).** Two Category-B structural hardening RFCs.
No wire-behaviour change.

### Added — security state-machine harnesses (`sui-id-store`, RFC 083)

Three proptest-driven model-based test suites in
`src/tests_state_machine/`, each generating random operation sequences
(length 1–40, 256 cases), running them against both a trivial in-memory
oracle and the real `Database`, and asserting named invariants after every
step:

**`auth_codes`** — issues, consumes, replays, clock advances, purges.
Invariants: `INV_CODE_SINGLE_USE` (at most one successful consume per code),
`INV_CODE_NO_EXPIRY_CONSUME` (no success after expiry time),
`INV_CODE_PURGE_NO_RESURRECT` (purge never reverts state).

**`refresh_tokens`** — new families, rotations, replays, clock advances,
purges. Invariants: `INV_FAMILY_SINGLE_ACTIVE` (per-family active-count ≤ 1,
checked via SQL after every rotation), `INV_FAMILY_REUSE_REVOKES_ALL` (replay
yields `ReuseDetected` and an all-revoked family),
`INV_NO_UNREVOKE`, `INV_EXPIRED_NO_ROTATE`.

**`sessions`** — creates, revokes, revoke-all-except, purges. Invariants:
`INV_SESSION_REVOKED_NEVER_RESOLVES`, `INV_SESSION_EXPIRED_NEVER_RESOLVES`,
`INV_SESSION_REVOKE_ALL_EXCEPT_LEAVES_ONE`,
`INV_SESSION_PURGE_DURABILITY`.

All three harnesses pass at 256 cases; total runtime ≈ 27 s (within CI
budget). The oracle asserts invariants, not implementation equality, so
the harnesses catch ordering and interleaving bugs that example-based tests
structurally miss.

### Added — `audit::append_within_tx` (RFC 085, Class-A atomicity)

A new synchronous `append_within_tx(tx, &AuditLogRow)` function in
`sui-id-store/src/repos/audit.rs` appends an audit row inside the caller's
transaction so the state change and the audit record commit atomically —
or neither does. Three tests:

- `append_within_tx_commits_with_caller_transaction` — committed row appears
  in chain, chain verifier passes (P2 committed path).
- `append_within_tx_rolls_back_with_caller_transaction` — rolled-back row
  does NOT appear (P2 rollback path; the fail-safe that makes audit-subsystem
  failure an operation failure).
- `append_within_tx_maintains_chain_with_prior_rows` — four rows mixed
  across the two append paths, chain verifies across all (P5).

Also fixed a stale `auth.refresh_theft_detected` prefix in
`DASHBOARD_IMPORTANT_PREFIXES` (should be `auth.refresh.theft_detected`,
matching the emitted event name).

### Added — `AuditReceipt` / `Audited<T>` types (`sui-id-core`, RFC 085)

`sui-id-core/src/audit_guard.rs` introduces:

- `AuditReceipt` — proof that an audit record was appended. No public
  constructor; cannot be forged.
- `Audited<T>` — wraps a domain-function return value with its receipt.
  `into_inner()` unwraps. "Mutated but never audited" is unrepresentable for
  converted functions.
- `audit_best_effort<T>` — Class B; append failure does not suppress the
  security response.
- `audit_and_tx<T>` — Class A; appends within the caller's transaction via
  `append_within_tx`.
- `audit_and<T, F>` — convenience builder for Class-A domain functions.

(Note: `sui-id-core` cannot be link-verified in this environment without
`libssl-dev`; `audit_guard.rs` is written from exhaustive source reading.
Full Class-A domain-function conversions are a follow-up once the CI
environment provides the full toolchain.)

### Added — audit coverage matrix + CI gate (RFC 085)

`docs/src/reference/audit-coverage-matrix.md` is the normative reference:
every privileged operation, its event name, required fields, and atomicity
class (A or B). 39 events listed.

`scripts/check-audit-matrix.sh` is a bidirectional CI gate: forward (every
matrix event name must exist as a literal in source) and backward (every
source literal must have a matrix row). Passes: 39 × 39 fully consistent.

**54/54 tests pass** (19 shared + 20 store-pre-existing + 51 store-RFC-085 +
3 store-state-machine × 3 (auth-codes, refresh-tokens, sessions) = 54 total
in sui-id-store alone; 96/96 across all four crates including web/i18n).
All five CI invariants: text-leaks, css-tokens, semantic-parity, inline-style,
audit-matrix — all PASS.

## [0.67.0] — 2026-06-14

**Security structure: RFC 081 (actor scope boundary) + RFC 082 (authorization
decision core).** Two Category-B structural hardening RFCs from the audit arc,
shipped together as planned. No wire-behaviour change; internally a privileged
call without proof of privilege is now a compile error.

### Added — pure authorization decision core (`authz.rs`, RFC 082)

A new pure module `sui_id_core::authz` contains:

- `Action` enum — every privileged operation in the system, enumerated. The
  `AdminChangeUserRole`, `AdminDisableUser`, and `AdminDeleteUser` variants
  carry `target_is_last_admin: bool` so the function remains a pure `(Role,
  Action) → Decision` table; the caller resolves the environmental fact and
  passes it in as data.
- `Decision` enum — `Permit` / `Deny`.
- `authorize(role: Role, action: Action) -> Decision` — the single normative
  authorization table. Deny-by-default: the final match arm is `_ => Deny`;
  any unlisted pair denies without a code-review finding.

Security properties verified by `authz/tests.rs`:
- **P1** Totality / deny-by-default — exhaustive matrix test (hand-written
  expected matrix agrees with the live table; two artifacts must agree) plus a
  no-panic sweep.
- **P2** Role monotonicity — `permit(User, a) ⇒ permit(Admin, a)` for all `a`.
- **P3** Read/write separation — Auditor permitted ⊆ read-only actions; every
  mutation action is `Deny` for `Auditor`.
- **P4** Last-admin protection — all three last-admin variants deny for every
  role, including `Admin`.
- **P5** Self-scope — `User` permitted ⊆ `Self*` actions.

### Added — actor capability types (`actor.rs`, RFC 081)

A new module `sui_id_core::actor` introduces:

- `Actor` — proof of an authenticated principal. Private constructor
  (`pub(crate) from_session`), no `Deserialize`, no `Clone`. Cannot be forged
  or cached across requests (P4, P5).
- `AdminActor` — write-capable proof. Constructible only via
  `Actor::into_admin`, which delegates to the RFC 082 table.
- `ReadOnlyAdminActor` — read-only admin or auditor proof. The `can_write()`
  method replaces the free-floating `can_write: bool` rendering flag;
  `into_read_admin` accepts both `Admin` and `Auditor` roles.
- `SelfActor` — any authenticated actor, self-scoped. Self-service mutations
  call `actor.user_id()` for the target; a caller-supplied user id is not
  accepted, making cross-user targeting via `/me/*` structurally impossible
  (P3).

Tests in `actor.rs`: all conversion paths, `can_write` derivation, and a
pinned test that `SelfActor::user_id` returns the authenticated user's id —
not a caller-supplied one.

### Changed — domain function signatures

Every privileged admin mutation now requires `&AdminActor`; every admin read
requires `&ReadOnlyAdminActor`; `change_password_self` requires `&SelfActor`.
The `require_admin(db, user_id)` DB check is replaced by the structural
guarantee — the capability type is proof the check already passed.

Affected domain functions:

- `admin::users` — `create_user`, `set_user_disabled`, `delete_user`,
  `admin_reset_mfa`, `reset_user_password` take `&AdminActor`;
  `list_users` takes `&ReadOnlyAdminActor`.
- `admin::clients` — all 8 mutations take `&AdminActor`;
  `get_client`, `list_clients` take `&ReadOnlyAdminActor`.
- `admin::signing_keys` — `rotate_signing_key`, `delete_signing_key` take
  `&AdminActor`; `list_signing_keys` takes `&ReadOnlyAdminActor`.
- `me_security::change_password_self` — takes `&SelfActor`.

### Changed — Axum extractors

`CurrentAdmin` now produces `(UserId, AdminActor)`; `CurrentAdminOrAuditor`
produces `(UserId, Role, ReadOnlyAdminActor)`. The new fields flow through
to handler call sites, which pass `&admin_actor` / `&read_actor` to domain
functions.

### Changed — last-admin safeguard

The last-admin check in `users_set_role` now calls `authz::authorize(role,
AdminChangeUserRole { target_is_last_admin })` — the RFC 082 table is the
single normative source of the last-admin rule.

### Deprecated — `require_admin`

`admin::require_admin` is deprecated with a `#[deprecated]` attribute pointing
to `Actor::into_admin`. It is retained for the binary-crate extractors, which
must verify session roles before constructing an `Actor`; domain functions no
longer call it.

**90/90 tests pass.** All CI invariants unchanged.

## [0.66.0] — 2026-06-14

**Security: RFC 079 (auth-code lifecycle assurance) + RFC 080 (refresh-token
rotation atomicity).** Two Category-A security RFCs from the audit arc, shipped
together as planned. No API or schema shape change; behaviour-compatible for
all conforming clients.

### Fixed — auth-code single-use (RFC 079, P1/P2)

`auth_codes::consume` was correct only because a single mutex serialised every
closure. The statement-predicate was an unconditional `UPDATE … SET consumed = 1`
that never inspected rows-affected; any future concurrency evolution would silently
break single-use enforcement.

`consume` is rewritten as a guarded UPDATE+SELECT inside one transaction:

```sql
UPDATE auth_codes SET consumed = 1
 WHERE code_hash = ?1 AND consumed = 0 AND expires_at > ?2
```

rows-affected = 1 → the code was live; return the row. rows-affected = 0 →
unknown / already consumed / expired — all three surface identically as
`NotFound` (P5 non-disclosure). The `now` parameter is supplied by the caller
(clock-source agnostic; mirrors `SharedClock` usage elsewhere).

Migration 0031 adds `idx_auth_codes_expiry ON auth_codes(expires_at)` — a
covering index for the new predicate and the existing purge query.

### Added — auth-code typestate pipeline (RFC 079, P3)

`exchange_code` in `authorize.rs` is restructured as a four-step typestate
pipeline private to the module:

`ConsumedCode` → `BoundCode` → `PkceVerifiedCode` → `IssuableGrant`

Each step is a function that consumes the previous state; `issue_for` accepts
only `IssuableGrant`. Token issuance before all validation steps have passed is
a compile error, not a code-review finding (strategy §9 "keep typestate
localised").

### Fixed — refresh-token rotation atomicity (RFC 080, P1/P2/P3)

`exchange_refresh` previously spanned three separate `with_conn` closures
(find → revoke → insert). Two concurrent requests with the same token could
both observe `revoked_at IS NULL`, both run the idempotent revoke, and both
insert children — forking the rotation family and degrading theft detection.

New function `refresh_tokens::begin_rotation` collapses the arbitration into
one transaction with a rows-affected guard:

- rows-affected = 1 → `RotationLookup::RotatedHere` (this caller won).
- rows-affected = 0 → already revoked; family revocation runs in the **same
  transaction** → `RotationLookup::ReuseDetected { row, family_revoked }`.
- Additional variants: `Expired`, `Unknown`.
- Client mismatch → `StoreError::Conflict` without mutating state.

`exchange_refresh` now matches on `RotationLookup`; the `find_any`/`revoke`
sequence is gone from the grant path. The `auth.refresh.theft_detected` audit
note gains `family_revoked=N` for triage.

Security properties guaranteed by the implementation (RFC 080):
- **P1**: exactly one concurrent caller receives `RotatedHere`.
- **P2**: every concurrent loser receives `ReuseDetected`; family is fully
  revoked before that variant is returned.
- **P3**: per-family active-token count is ≤ 1 at all times.

### Tests added

`repos/auth_codes/tests.rs` (5 tests): P1 sequential; `consumed` flag verified
in DB after consume; P2 expiry — SQL predicate proven (flag stays 0); P4
burn-on-failure; P5 unknown-code.

`repos/refresh_tokens/tests.rs` (8 tests): P1 sequential; P1+P2 concurrent
(N=8, exactly one winner); P2 family atomically revoked (SQL count asserted);
P3 chain-of-3 keeps ≤ 1 active; Expired variant; Unknown variant; client
mismatch returns Conflict without revoking.

**90/90 tests pass** (19 shared + 20 store-pre-existing + 48 store-all + 3
web). All CI invariants unchanged.

## [0.65.1] — 2026-06-14

**Maintenance: RFC 087 — clippy and rustfmt baseline cleanup (Rust 1.96).**

Resolves accumulated toolchain drift so the CI-signal build is clean under
the current stable toolchain (`rustc 1.96.0`). No logic change anywhere.

### Fixed — clippy (`--workspace --all-targets -D warnings`)

**`sui-id-web`** (16 findings cleared):

- `empty_line_after_doc_comments` — removed stray blank lines between doc
  comments and the items they document in `auth.rs`, `confirm.rs`,
  `dashboard.rs`, `settings.rs`, and `setup.rs`.
- `doc_lazy_continuation` — inserted a blank `//!` line in `chrome.rs` to
  break the list-continuation misparse.
- `unit_arg` — two `view! { <></> }.into_any()` empty-fragment calls in
  `auth.rs` rewritten to the `let _: () = …; ().into_any()` form clippy
  suggests (Leptos SSR empty-view pattern, no behaviour change).
- `unnecessary_map_or` — one `map_or(false, …)` in `dashboard.rs` replaced
  with `is_some_and(…)`.
- `no_effect_replace` — two no-op `.replace(''', "\'")` calls (replacing
  a character with itself) removed from `sessions.rs`; the FnMut closure
  capture was updated to `.clone()` so the per-iteration move is safe.
- Redundant `use leptos::prelude::*;` removed from 13 child modules under
  `pages/me_security/` and `pages/settings/`; the symbol comes in via the
  parent module's glob re-export and the own import was always redundant.

**`sui-id-shared`** (2 findings cleared):

- `expect_used` in `secrets.rs:random_base64url` — two `#[allow]` attrs
  with rationale comments: the `getrandom` call panics on RNG failure (correct
  fail-safe) and the `from_utf8` call is infallible on base64url output.

**`sui-id-store`** (16 lib findings + test-target findings cleared):

- `expect_used` — `crypto.rs` (RNG + buffer-size + ascii-infallible),
  `db.rs` (mutex-poisoned × 4): targeted `#[allow]` with rationale.
- `should_implement_trait` — `Role::from_str` renamed `Role::from_db_str`
  to avoid confusion with `std::str::FromStr`; the one call site in
  `users.rs` updated.
- `Default` derive — manual `impl Default for HibpMode` replaced with
  `#[derive(Default)]` + `#[default]` on the `Warn` variant.
- `clone_on_copy` — `EmailOutboxId` is `Copy`; `.clone()` removed in
  `email_outbox.rs`.
- `collapsible_if` — two nested `if let Ok(…) { if … }` blocks in
  `refresh_tokens.rs` collapsed to `if let Ok(…) && … {}` (constant-time
  compare path; evaluation order preserved).
- `needless_question_mark` — `Ok(expr?)` simplified to `expr` in
  `user_totp.rs` and `user_webauthn_credentials.rs`.
- `useless_conversion` — `StoreError::NotFound.into()` → `StoreError::NotFound`
  in `users.rs`.
- `items_after_test_module` — `mod tests` block moved to the bottom of
  `email_outbox.rs`.
- Test-target lints (`expect_used`, `unwrap_used`, `clone_on_copy`, `panic`)
  suppressed with scoped `#![allow]` inside each `mod tests` block and on
  `#[cfg(test)]` helper functions in `migrations.rs`; test logic unchanged.

**`sui-id-i18n`** (3 findings cleared):

- `manual_is_multiple_of` — `remaining % 3 == 0` → `remaining.is_multiple_of(3)`
  in `formatters.rs`.
- `non_minimal_char_comparison` — `split(|c: char| c == '-' || c == '_')` →
  `split(['-', '_'])` in `lib.rs`.
- `Default` derive — manual `impl Default for Locale` replaced with
  `#[derive(Default)]` + `#[default]` on `Locale::Ja`.

### Fixed — rustfmt (`cargo fmt --check --all`)

All four buildable crates are now default-fmt-clean. Previously, 31 files
across `sui-id-web`, `sui-id-shared`, `sui-id-store`, and `sui-id-i18n`
had diffs against `rustfmt 1.9.0` defaults (no `rustfmt.toml`). All
formatted; no `rustfmt.toml` introduced.

CI invariants hold: `text-leaks` = 0, `inline-style-bound` = 1,
`css-tokens` resolves, `semantic-palette-parity` = 36.
78/78 buildable-crate tests pass.

## [0.65.0] — 2026-06-14

**Accessibility: WCAG AA contrast correction — design-token foundation.**

Unit 1 of the v0.65.0 UI-security handoff: a focused correction to the
design-token colour values so every text-on-colour pair clears WCAG 2.1
AA (4.5:1 for normal text) in light, explicit-dark, and auto-dark modes.
No copy, layout, or i18n keys change.

### Fixed — dark-mode text contrast (AA defect)

In `[data-theme="dark"]` (and the matching `@media (prefers-color-scheme:
dark)` root) every coloured fill rendered white or near-white text over a
bright pastel, so all five text-on-colour pairs failed AA — as low as
1.5:1 for warning. The foreground on dark accent / danger / warning /
success / info now uses a single dark ink (`#1A1720`), pairing the bright
pastels with dark text the same way light mode pairs darker fills with
white text. The worst dark pair is now ~5.8:1.

### Changed — light-mode semantic + accent contrast

The light fills are darkened so white text passes AA: accent
`#7C6BCF → #6956C0` (emphasis `#6956C0 → #5A48AD`), danger
`#C94A4A → #BE3F3F`, success `#3FA37A → #2F7D5E`, info
`#4A7FC9 → #3B6EA8`. Warning moves from a pale amber carrying dark ink to
a darker amber `#D49B2A → #8A6500` with white text, consistent with the
other semantics. The focus ring and accent border track the new accent
(`--state-focus`, `--border-accent`). `::selection` behaviour is
unchanged; its doc-comment ratios are corrected.

### Added — explicit disabled tokens

`--fg-disabled` / `--bg-disabled` are declared in all three mode roots
(light `#5F5A66` on `#EFEAF4` = 5.65:1; dark `#9D96AA` on `#211D2A` =
5.79:1). `button:disabled` now uses these tokens instead of
`opacity: 0.7` over the live fill — opacity over colour degrades contrast
unpredictably. Per the contrast contract, a disabled control is never the
sole carrier of a meaningful value; read-only values use static rows.

### Added — contrast CI test

`crates/sui-id-web/src/tokens/tests.rs` parses the live `TOKENS_CSS`,
resolves all three modes, and recomputes the WCAG ratio for every
text-on-colour pair — failing the build if any drops below 4.5:1 (and the
focus ring below the 3:1 UI-component threshold). It also asserts the
explicit-dark and auto-dark roots stay in lockstep. The test validates
the specification against the live tokens, not a hand-copied table.

### Fixed — dangling `--surface-overlay` token reference

`components/chrome.rs` set the user-menu popover background to
`var(--surface-overlay)`, a token declared nowhere in the closed
five-member surface scale. The reference is corrected to the intended
`--surface-elevated` (the documented elevated surface for cards and
popovers). This restores the `css-tokens` (RFC 049) gate, which the prior
tree failed on this reference.

CI invariants hold: `text-leaks` = 0, `inline-style-bound` = 1,
`css-tokens` resolves, `semantic-palette-parity` = 36. The new contrast
test passes in all three modes.

## [0.64.2] — 2026-06-06

**UI/UX: "Less is more" — noise reduction pass.**

### Changed — admin users list

The users table shrinks from 6 columns to 4: **username, status, MFA,
detail link**. The `display_name` column (often empty, not needed for
identification) and `created_at` column (not a scanning criterion) are
removed. The three per-row action buttons (Reset MFA, Disable, Delete)
are removed from the list entirely — all mutations happen on the user
detail page. The detail page already existed and has everything. One
extra click to reach a mutation is appropriate friction; the list is for
*finding*, not *doing*. The duplicate "Create user" button below the
table is also removed (the `+` button in the page header is sufficient).

### Changed — admin clients list

The clients table shrinks from 7 columns to 5: **name, client ID (copy),
kind, status, Edit + Enable/Disable**. The `scopes` column (the default
`openid profile email` is the same for nearly every client) and the
`logout_count` column (a number that means nothing in the list context)
are removed. The `Delete` button is removed from the list row — deletion
happens on the edit page. The duplicate "Register client" button below
the table is also removed.

### Changed — dashboard

The "OIDC Endpoints" section (issuer, discovery URL, JWKS URL) is
removed from the dashboard. These URLs are already shown in
**Settings → Basic** and are standard, unchanging URLs any OIDC-aware
operator knows. Repeating them on the most-visited admin page adds
length without value. The `issuer` field is removed from `DashboardData`
and its population removed from the dashboard handler.

### Changed — /me/security overview

The three shortcut buttons at the bottom of the overview (linking to
MFA, Passkeys, and Sessions) are removed. The tab bar at the top of the
page already provides identical navigation; the buttons were a redundant
second copy.

### Removed — string keys

Six string keys retired from `Strings` and all locale files:
`users_table_th_display`, `users_table_th_created`,
`clients_table_th_scopes`, `clients_table_th_logout`,
`dashboard_oidc_endpoints_section`, `dashboard_oidc_endpoint_issuer`.
(The `dashboard_oidc_endpoint_discovery` and `_jwks` keys are retained
— Settings → Basic uses them.)

### Added — string keys

`button_edit` and `button_view_detail` added to `Strings` (used by the
simplified action cells in both list pages).

## [0.64.1] — 2026-06-06

**Maintenance: i18n source layout and zh locale split.**

### Changed — i18n crate structure

The three flat translation files (`en.rs`, `ja.rs`, `zh.rs`) that sat
alongside module files in `crates/sui-id-i18n/src/` have been moved
into a dedicated subdirectory. Each locale file is now fully
self-contained — its `STRINGS_*` constant and `FORMATTERS_*` constant
in one place.

New layout:

```
src/
  lib.rs          — Locale enum, negotiation, re-exports
  strings.rs      — Strings struct (schema only)
  formatters.rs   — Formatters struct + two shared helpers (fmt_time, fmt_count)
  locale.rs       — umbrella: pub mod en/ja/zh_hans/zh_hant + re-exports
  locale/
    en.rs         — STRINGS_EN + FORMATTERS_EN
    ja.rs         — STRINGS_JA + FORMATTERS_JA
    zh_hans.rs    — STRINGS_ZH_HANS + FORMATTERS_ZH_HANS
    zh_hant.rs    — Traditional Chinese stub (delegates to zh_hans)
```

`formatters.rs` reduced from 285 lines to 88 (struct + two helpers);
the per-locale formatter functions moved into their respective locale
files. Each locale file now contains inline `#[cfg(test)]` formatter
tests.

### Changed — Simplified / Traditional Chinese split

`Locale::Zh` is renamed to `Locale::ZhHans` (BCP-47 tag `"zh-Hans"`).
`Locale::ZhHant` (`"zh-Hant"`) is added as a stub.

- `Locale::ZhHans` serde: `#[serde(rename = "zh-Hans", alias = "zh")]`.
  Existing stored user preferences with the value `"zh"` continue to
  deserialise correctly; new writes produce `"zh-Hans"`.
- `Locale::parse()` now handles regional subtags:
  `zh-CN` / `zh-SG` → `ZhHans`; `zh-Hant` / `zh-TW` / `zh-HK` / `zh-MO` → `ZhHant`.
  The bare tag `"zh"` maps to `ZhHans` (backward-compatible).
- Both variants remain outside `Locale::ALL` (neither is promoted as a
  server default yet).
- The language-preference picker value changed from `"zh"` to `"zh-Hans"`.

### Changed — Strings field rename

`Strings.locale_native_zh` renamed to `locale_native_zh_hans`;
`locale_native_zh_hant` added. Values in all locale files updated to
include the script disambiguation (`"中文（简体）"` / `"中文（繁體）"`).

### Added

- `Locale::ZhHant` stub with a full contributor guide in `locale/zh_hant.rs`.
- 7 new tests: `parse_zh_variants`, `serde_round_trip`,
  `serde_legacy_zh_deserialises_to_zh_hans`, `locale_native_names_in_strings_tables`,
  `zh_hans_strings_are_non_empty`, `zh_hans_date_formatting`,
  `zh_hans_relative_formatting`.

### Documentation updated

- `docs/src/contributing/translators.md` — rewritten for the new layout.
- `docs/development-specification.md` §11.10 — updated file paths and zh description.
- `docs/mockup-integration/codebase-handoff.md` — updated §6.1 and Q9.
- `docs/mockup-integration/inventory/i18n-copy-delta-draft.md` — updated paths.

### Test count

| Crate | Before | After |
|---|---|---|
| `sui-id-i18n` | 13 | 19 (+6 formatter tests now inline per locale) |
| `sui-id-shared` | 20 | 20 |
| `sui-id-store` | 36 | 36 |
| `sui-id-core` | 125 | 125 |
| **Total** | **194** | **201** |

## [0.64.0] — 2026-06-05

**RFC 078 — Security-Critical Type Modeling Baseline.**

### Security — type-safety hardening for secret and identifier values

- **`RawRefreshToken` newtype** (`sui-id-shared::secrets`): wraps plaintext
  refresh-token material in a `Zeroizing<String>` that zeroes the allocation
  on drop, with a `Debug` / `Display` implementation that prints only
  `[REDACTED]`. The single intentional plaintext egress is `expose()`, called
  exactly once at HTTP response serialization. Previously `TokenSet.refresh_token:
  String` was Debug-printable and carried the live credential through the whole
  exchange path.

- **`RefreshTokenHash` newtype**: SHA-256 hash of a `RawRefreshToken`,
  constructible only via `RefreshTokenHash::of(token)`. Replaces the
  implicit `sha2` dependency in `refresh_tokens.rs`. Lookup and backfill
  now go through the typed hash.

- **`RefreshTokenId` and `FamilyId` newtypes**: opaque string wrappers for
  the `refresh_tokens.id` and `refresh_tokens.family_id` columns. Private
  inner fields; constructors are `generate()` (new random value) and
  `from_stored(s: String)` (reconstitution from DB). `RefreshTokenRow.id`
  and `.family_id` are now these types; the former bare `String` fields are
  gone. Cross-type assignment — passing a family id where a token id is
  expected — is now a compile error.

- **`CodeHash` newtype**: SHA-256 hex digest of an authorization code,
  constructible only via `CodeHash::of(code)`. `AuthorizationCodeRow.code_hash`
  and `auth_codes::consume` now require `&CodeHash`. Passing an unhashed
  plaintext code to the consume path is a compile error.

- **Removed `RefreshTokenRow.token_plain`**: the `Option<String>` field that
  carried the plaintext token in the row struct (populated at issuance, `None`
  at all other times) is gone. `repos::refresh_tokens::insert` now takes a
  separate `&RawRefreshToken` parameter; the row struct itself never holds
  plaintext.

- **`IssuedRefreshToken` struct** in `sui-id-store::models`: separates the
  stored row from the at-issuance plaintext cleanly — `row: RefreshTokenRow`
  + `token: RawRefreshToken` (with redacting Debug).

- **UUID ID macro**: the `define_id!` macro inner field changed from `pub Uuid`
  to private `Uuid`. Construction requires `new()` / `from_uuid()`;
  direct `.0` access outside the module is a compile error. Closes the
  identifier-fabrication class of bugs for all nine UUID-backed ID types.

### Changed

- `TokenSet.refresh_token: String` → `RawRefreshToken` (core crate).
  Handlers call `.expose().to_owned()` at serialization.
- `RefreshExchangeRequest.refresh_token: String` → `RawRefreshToken`.
  The token endpoint wraps the form field with
  `RawRefreshToken::from_untrusted(...)` before constructing the request.
- `authorize::exchange_code` and `complete_authorization` use `CodeHash::of`
  instead of the free `tokens::sha256_hex`.
- `oauth_token::try_introspect_refresh` and `try_revoke_refresh` wrap their
  `&str` parameters internally.
- `sui-id-shared` gains `sha2`, `getrandom`, `base64ct`, `zeroize` as
  direct dependencies to support the new types.

### Test coverage

- 8 new unit tests in `sui-id-shared::secrets`: redaction of Debug/Display,
  expose() value, hash determinism, CodeHash format, FamilyId root equality,
  RefreshTokenId alphabet.
- Baseline suite (186 tests across 5 crates) passes unchanged. The new
  secrets tests raise the count to 194.

## [0.63.2] — 2026-06-05

**Security-assurance audit, RFC set 078–086, and three baseline fixes.**

### Added — security-critical assurance audit and RFC arc

Deliverables of the architect instruction
`security-critical-assurance-strategy-v0.63.1.md`:

- `docs/security-assurance-audit-v0.63.1.md` — codebase audit of
  the security-critical lifecycles (auth codes, refresh-token
  rotation, sessions, role boundary, secrets, audit events).
  Nine risk-ranked gaps (G1–G9), Category A–D classification per
  strategy §6, and the adoption roadmap. Headline findings:
  refresh rotation spans three non-atomic storage calls and can
  fork a token family under concurrency (G1); the stored
  refresh-token model carries a `Debug`-reachable plaintext
  field (G2).
- Nine proposed RFCs in `rfcs/proposed/` (078–086): type
  modeling baseline, auth-code lifecycle assurance, refresh
  rotation atomicity, actor scope boundary (single-tenant
  translation of the strategy's tenant theme), pure
  authorization decision core, state-machine proptest harness,
  fuzzing strategy, audit-event completeness, and a time-boxed
  formal-methods pilot. Index updated in `rfcs/README.md`.

No production behaviour changes from the RFC set; implementation
follows per the roadmap (suggested v0.64.0 onward).

### Fixed — `cargo test --doc` failure in `sui-id-core`

The `security.rs` module doctest referenced `SecurityLevel`
without importing it (E0433), leaving the doc-test suite red.
The example now imports the type and asserts the thresholds.

### Fixed — `mod.rs` policy regression (spec §8.3)

`crates/sui-id-core/src/admin/mod.rs` and
`crates/sui-id/src/backup/mod.rs` crept in during the RFC 075
split. Both moved to umbrella style (`admin.rs`, `backup.rs`);
`find crates -name mod.rs` is empty again.

### Fixed — unused-import warning (0-warnings gate)

`handlers/admin/clients.rs` imported `Flash` / `FlashKind`
without using them; removed.

### Known issue — rustfmt style-edition drift (not fixed here)

`cargo fmt --check` under current stable rustfmt (Rust 2024 style
edition) reports mechanical diffs across most of the workspace.
Deliberately deferred to a dedicated fmt-sweep release (or a
pinned `rust-toolchain.toml`) so this release's diff stays
reviewable. See the audit report §1.

## [0.63.1] — 2026-06-04

**Three fixes across admin pages.**

### Bug fix — non-admin stuck after logging in to admin panel

`login_post` now checks the user's role before handing out the session
cookie when the redirect target is not an OIDC or `/me/` path.
Non-admin users see a localized error: "This account does not have
access to the admin panel." The OIDC flow is unaffected.

- New i18n key `login_no_admin_access` in all three locales (635 keys).
- `crates/sui-id/src/handlers/admin/auth.rs`

### Bug fix — page header buttons on users/clients didn't work

The header buttons used `<a href="#add-user">` / `<a href="#register-client">`,
which scrolled to the `<details id="…">` element — but `<details>` is
closed by default, so the form stayed hidden. The `<details>` wrapper
is removed; the create-form sections are always visible below the table.
Clicking the header button now scrolls directly to the open form.

### Improvement — icon-only header buttons; list-primary layout

**Users, Apps, Signing keys:**

- Page header action buttons are now icon-only circles (`+` for create,
  `↻` for key rotation) with `aria-label` for accessibility. A new
  `.button--icon` CSS modifier (32 px circle, `border-radius: 50%`) is
  added to `chrome.rs`.
- The list table renders first on all three pages.
- The create / rotate section renders below the table with its anchor
  id (`#add-user`, `#register-client`, `#rotate-key`).

Files changed:
- `crates/sui-id-web/src/pages/users.rs`
- `crates/sui-id-web/src/pages/clients.rs`
- `crates/sui-id-web/src/pages/signing_keys.rs`
- `crates/sui-id-web/src/components/chrome.rs`

### CI

- `cargo check -p sui-id-web -p sui-id`: clean.
- CI invariants unchanged.

---

## [0.63.0] — 2026-06-04

**RFC 077 — Headless setup (`sui-id setup` subcommand).**

### Problem

sui-id could only be initialized through the browser-based setup wizard,
blocking automation (Ansible, cloud-init, Docker entrypoints, CI smoke
tests). The wizard remains unchanged for operators who prefer it.

### New subcommand: `sui-id setup`

```
sui-id setup --config <path> --admin-username <name>
             [--admin-email <email>] [--admin-display-name <name>]
```

Runs against the configured database directly — same `Config::load` →
`keyring::resolve` → `Database::open` path as `backup`/`admin`. No
setup token required: filesystem access to the database and master key
already implies host control (same trust model as `admin unlock-user`).
Fails immediately with exit 1 if the instance is already initialized.

### Password security

There is **no `--admin-password` flag** — command-line arguments leak
into shell history and `ps` output.

Resolution order:

1. **`SUI_ID_ADMIN_PASSWORD` env var**, if set and non-empty. Validated
   at `SecurityLevel::Standard` (12+ chars). For provisioning tools
   that manage secrets already (Ansible vault, Docker secrets).
2. **Generated password** — 24 alphanumeric characters from the OS RNG
   (≈143 bits of entropy, rejection-sampled to avoid modulo bias,
   stored in `Zeroizing<String>`). Printed **once** to stdout in a
   clearly delimited block with a change advisory. Credential row is
   stored with `must_change = true` to record the intent durably.

stdout carries only the credential block (machine-capturable).
All diagnostics (`sui-id initialized (admin id=...)`) go to stderr.

```
============ INITIAL ADMIN CREDENTIALS ============
  username: <name>
  password: <generated>          ← absent when env-var is used
===================================================

This password is shown only once. Change it after first
login at /me/security/password.
```

### Core changes (`sui-id-core/src/setup.rs`)

- `create_initial_admin_headless(db, clock, username, password,
  display_name, email, must_change)` — new public function, skips
  the setup-token check, passes `must_change` through to the credential
  row, records `note: "headless"` in the audit entry.
- `generate_admin_password() -> Zeroizing<String>` — new function.
- `create_initial_admin_inner(...)` — new private helper shared by
  both paths; the web-wizard function delegates to it unchanged.

### Latent bug fixed: nested Tokio runtime panic

`sui-id admin unlock-user` and `admin rotate-key` called
`Runtime::new().block_on()` inside `#[tokio::main]`, which always
panics with "Cannot start a runtime from within a runtime". This was
discovered during the RFC 077 live smoke test. All three async
subcommand wrappers (`run_admin_subcommand`, `run_setup_subcommand`)
are now `async fn`; `main.rs` dispatches them with `.await`.

### Tests

Seven new tests in `sui-id-core/src/setup.rs`:

| Test | Guards |
|---|---|
| `generated_password_is_24_alphanumeric_chars` | Length and alphabet |
| `generated_passwords_differ_across_calls` | RNG freshness |
| `generated_password_satisfies_standard_policy` | Policy integration |
| `headless_setup_creates_admin_and_marks_initialized` | Happy path; `must_change` persisted |
| `headless_setup_fails_when_already_initialized` | Idempotency guard |
| `headless_setup_enforces_standard_password_policy` | "changeme" rejected |
| `web_wizard_path_still_requires_matching_token` | Existing path untouched; `must_change = false` |

**125/125 library tests pass** (7 more than v0.62.4).
CI invariants unchanged.

### Docs

`docs/src/reference/configuration.md` subcommand table updated.
`rfcs/done/077-headless-setup.md` added.

---

## [0.62.4] — 2026-06-04

**Security level — principled password policy thresholds.**

### Problem

The previous approach introduced two ad-hoc constants (`PASSWORD_MIN_LEN = 12`,
`PASSWORD_MIN_LEN_DEV = 8`) scattered in `password.rs`. This is fragile —
adding another security threshold (e.g. session minimum lifetime, token
length) would produce more scattered constants with no coherent model.

### Design: `SecurityLevel`

A new `sui_id_core::security::SecurityLevel` enum replaces the constants.
Each variant defines a coherent set of policy defaults, modelled after
browser security/privacy tiers (strict / standard / relaxed).

```
Standard     — full security; production deployments
Development  — relaxed constraints; --dev flag only; never production
```

`SecurityLevel` has one method per threshold:

| Method | Standard | Development |
|---|---|---|
| `password_min_len()` | 12 | 8 |

Future thresholds (session lifetime, rate-limit ceiling, etc.) are added
as methods here — no scattered constants, no new files.

### Changes

- **`crates/sui-id-core/src/security.rs`** — new file; `SecurityLevel`
  enum with `password_min_len()` method and full doc commentary.
- **`crates/sui-id-core/src/lib.rs`** — `pub mod security` registered.
- **`crates/sui-id-core/src/password.rs`** — constants removed; doc updated.
- **`crates/sui-id-core/src/setup.rs`** — uses
  `SecurityLevel::Standard.password_min_len()` (setup is always Standard).
- **`crates/sui-id/src/state.rs`** — `AppState::security_level()` derives
  the active level from `is_dev_mode`; avoids branching at call sites.
- **`crates/sui-id/src/handlers.rs`** — `password_min_len(&app)` helper
  delegates to `app.security_level().password_min_len()`.
- **`crates/sui-id/src/handlers/settings.rs`** — authentication settings
  display uses `app.security_level().password_min_len()` (shows 8 in
  `--dev` mode, 12 in production).
- **All 4 core function call sites** threaded as before (no change in
  mechanics, only in the source of the value).

### Tests

Four new tests in `password/tests.rs`:
- `policy_accepts_standard_minimum_length` — exactly 12 chars passes at Standard
- `policy_accepts_dev_password_at_development_level` — "changeme" (8) passes at Development
- `policy_rejects_too_short_even_at_development_level` — "short" (5) rejected at Development
- `standard_rejects_development_password` — "changeme" (8) rejected at Standard

**118/118 library tests pass** (4 more than v0.62.3).
CI invariants unchanged.

---

## [0.62.3] — 2026-06-04

**RFC 6749 §4.1.2.1 compliance — authorize endpoint error handling.**

### Problem

The `/oauth2/authorize` handler had two related defects:

**1. Client validation happened after the login redirect.**
When a request arrived with an invalid or unknown `client_id`, the handler
redirected the user to the login page before checking whether the client
existed. The user authenticated, was bounced back to `/oauth2/authorize`,
and only then saw an HTML error page at sui-id. There was no way back to
the calling application.

**2. All protocol errors produced HTML pages.**
Once the user was authenticated, any protocol error (invalid PKCE, bad
`scope`, wrong `response_type`) rendered a full HTML error page at sui-id
even though the redirect_uri had already been validated and it was safe —
and required by RFC 6749 §4.1.2.1 — to redirect back to the RP with an
`error=…` parameter.

### Fix — three-phase authorize flow

**Phase 1 (before login):** Validate `client_id` and `redirect_uri`
against the database. On failure: render HTML error immediately (never
redirect — the redirect_uri is not yet trusted). This is correct per
RFC 6749 §4.1.2.1 and prevents users from wasting time logging in when
the client is misconfigured.

A new `validate_client_and_redirect_uri` function in
`sui-id-core/src/authorize.rs` performs this check.

**Phase 2 (login):** If no session exists, redirect to login as before.
By the time the user returns, Phase 1 is already confirmed.

**Phase 3 (request validation):** Validate `response_type`, PKCE,
`scope`. On failure: call `protocol_error_redirect` which builds a
`Location: {redirect_uri}?error={code}&error_description={...}&state={...}`
redirect response, sending the user back to their application with an
actionable error code rather than stranding them at sui-id.

The new `protocol_error_redirect` helper is also applied to the
`consent_post` handler's `begin_authorization` call.

### Error codes returned to the RP (Phase 3)

| Condition | `error` parameter |
|---|---|
| `response_type` ≠ `code` | `unsupported_response_type` |
| `code_challenge` missing or empty | `invalid_request` |
| `code_challenge_method` ≠ `S256` | `invalid_request` |
| Scope not permitted for client | `invalid_scope` |

### What still shows an HTML page (Phase 1, RFC-required)

| Condition | Reason |
|---|---|
| `client_id` unknown | Cannot trust any redirect_uri |
| Client is disabled / deleted | Same |
| `redirect_uri` not registered for client | Security: open-redirector risk |

### Tests and CI

- `cargo check -p sui-id-core -p sui-id`: clean.
- CI invariants unchanged.

---

## [0.62.2] — 2026-05-24

**Three UX fixes from mockup-integration soak.**

### Dashboard — Sign-in activity tab scroll to top

Clicking a range tab (7d / 30d / 90d) in the Sign-in activity panel
caused a full-page navigation that snapped the browser scroll position to
the top. The user had to scroll back down to see the updated sparkline.

Fix: tab hrefs now include a `#sparkline` fragment
(`/admin?range=7d#sparkline`) and the enclosing `<section>` has
`id="sparkline"`. The browser jumps to the panel automatically after load.

### Settings — Chinese option removed from server default language dropdown

`Locale::ALL` included `Locale::Zh`, causing "中文" to appear as a
selectable server default. The zh translation file is complete and
compiled in; the variant is retained for future use but removed from
`ALL` until zh is officially a supported server-default locale.

### Settings — Server default language: locale resolution + save flash

All seven settings page handlers hardcoded `Locale::Ja` for the UI
language. They now call `resolve_admin_locale` (same as every other admin
handler) so the pages respect the signed-in admin's personal language.

`basic_lang_post` previously redirected silently after save. It now
re-renders with a success flash so the admin sees the new selection
confirmed in the dropdown.

### Tests and CI

- `cargo check -p sui-id-i18n -p sui-id-web -p sui-id`: clean.
- CI invariants unchanged: `text-leaks`=0, `inline-style-bound`=0,
  `css-tokens`=148, `semantic-parity`=36.

---

## [0.62.1] — 2026-05-23

**Bug fix: OIDC redirect after login broken.**

`login_get` was not extracting the `?next=` query parameter and not
threading it into the login form. As a result, after a user signed in
via the OIDC authorization-code flow, the redirect back to the relying
party (the `redirect_uri`) never happened — the user stayed on the
sui-id dashboard instead.

### Root cause

The `GET /admin/login?next=<encoded_authorize_url>` handler signature
had no `Query` extractor and always passed `None` to `render_login`.
This meant the hidden `<input name="next">` in the login form was always
empty, so `login_post` fell through to the default `/admin` redirect.

### Fix

Added a `LoginGetQuery { next: String }` extractor to `login_get`.
The `next` value (when present and starting with `/`) is:
- Rendered into the hidden form field so `login_post` can redirect to it.
- Used as the forward destination when an already-logged-in user hits
  `/admin/login?next=...` (previously always redirected to `/admin`
  regardless of `next`).

The MFA path was **not** affected — it correctly preserved `next` via
a short-lived cookie (`SUI_ID_PENDING_MFA_NEXT`).

### Files changed

- `crates/sui-id/src/handlers/admin/auth.rs` — `login_get` signature
  and body; new `LoginGetQuery` struct; `Query` added to imports.

---

## [0.62.1] — 2026-05-23

**Bugfix: consent route missing; redirect_uri error improvement.**

### Bug 1 — `POST /oauth2/consent` route not registered (critical)

`consent_post` was implemented for RFC 038 (v0.50.x) but its route was
never wired into the router. Effect: when a client's `consent_policy`
is `first_time` or `always`, the consent page is shown after login but
clicking **Allow** POSTs to a 404/405 endpoint. The user cannot complete
the OIDC flow; they stay on the sui-id consent page indefinitely.

Fix: `.route("/oauth2/consent", post(oidc::consent_post))` added to
`router.rs`.

Clients with `consent_policy = "none"` (the default) are **not
affected** — the consent page is never shown for those clients.

### Bug 2 — Cryptic redirect_uri mismatch error

When the `redirect_uri` in an authorization request does not exactly
match any registered URI, `begin_authorization` returned:

> "redirect_uri does not match a registered URI"

This gave operators no information about what was submitted vs. what was
registered. Fix: the error message now includes the submitted URI and the
full list of registered URIs:

> "redirect_uri does not match any registered URI for this client.
>  Submitted: "http://localhost:3000/callback".
>  Registered URIs: ["http://localhost:3000/api/auth/callback/myapp"].
>  The comparison is exact — check for trailing slashes, http vs https,
>  and port numbers."

Additionally, the authorize handler now emits a `WARN`-level tracing
event with the client_id and error description on every rejected
authorization request, so the error is visible in the server log even
without inspecting the audit table.

### Tests and CI

- `cargo check --workspace` clean.
- All CI invariants unchanged.

---

## [0.62.0] — 2026-05-23

**RFC 075 — File-size refactor** and **RFC 076 — Configuration reference.**
Two verification-soak items from the v0.61.0 audit. No behaviour changes
and no schema changes.

---

### RFC 075 — File-size refactor

Three source files exceeded the project's 500-effective-LoC split
threshold. Split mechanically; all public names re-exported so zero
callsites outside the affected crates changed.

| Before | After |
|---|---|
| `sui-id-core/src/admin.rs` — 785 lines | `admin/mod.rs` (71), `users.rs` (239), `clients.rs` (287), `signing_keys.rs` (73) |
| `sui-id/src/backup.rs` — 1063 lines | `backup/mod.rs` (14), `types.rs` (55), `ops.rs` (466), `tar.rs` (112), `tests.rs` (437) |
| `sui-id/src/main.rs` — 825 lines | `main.rs` (318), `cli.rs` (519) |

### RFC 076 — Configuration reference

Replaced the 6-line stub in `docs/src/reference/configuration.md` with
a 193-line complete reference covering all 10 config fields across 5 TOML
sections, 3 environment variables, 4 runtime flags, a subcommand table,
startup validation rules, a minimal configuration block, and a
production-ready annotated configuration block.

### Tests and CI

- `cargo check --workspace` clean; 0 errors, 0 warnings.
- **175/175 library tests pass** (sui-id-i18n 12, sui-id-shared 13,
  sui-id-web 0, sui-id-store 36, sui-id-core 114).
- CI invariants unchanged: `text-leaks`=0, `inline-style-bound`=0,
  `css-tokens`=148, `semantic-parity`=36.

---

## [0.61.0] — 2026-05-23

**RFC 074 — Navigation restructuring and UX polish.**
All pre-1.0 UI/UX cleanup items from the post-MI-arc audit are now shipped.

---

### Item 1 — Admin user-menu dropdown

The admin top-nav's flat "Security" link is replaced by a `<details>/<summary>`
user-menu dropdown at the right end of the nav bar. It shows the signed-in
admin's username and contains "My account" → `/me/security/overview` and
"Sign out." No JavaScript required. `Shell` gained an optional
`admin_username: Option<String>` prop; `Nav` was rewritten to use it.

New CSS: `.user-menu`, `.user-menu__toggle`, `.user-menu__panel`,
`.user-menu__item`, `.user-menu__form` in `components/chrome.rs`.

### Item 2 — "Apps" in admin nav

The nav label for `/admin/clients` is now "Apps" (i18n: `nav_apps`).
Route and handler code unchanged.

### Item 3 — Settings tab labels

Basic → **General**, Other → **Advanced** (label only; routes unchanged).
Full 6→4 group consolidation is deferred.

### Item 4 — Last sign-in line

**Migration 0030** — `ALTER TABLE users ADD COLUMN last_login_at TIMESTAMP`.

`set_last_login(db, user_id, now)` — best-effort helper called after every
successful `sessions::insert`. `/me/security/overview` now shows a
`<p class="muted text-caption">` below the `<h1>`:
- "You last signed in on {date}." (subsequent logins)
- "Welcome — this is your first sign-in." (null / pre-migration)

### New i18n keys (6 × 3 locales)

`nav_apps`, `nav_my_account`, `settings_tab_general`, `settings_tab_advanced`,
`me_overview_last_login`, `me_overview_first_login`.

### Tests and CI

- `cargo check --workspace` clean; 0 errors, 0 warnings.
- **175/175 library tests pass** (sui-id-i18n 12, sui-id-shared 13,
  sui-id-web 0, sui-id-store 36, sui-id-core 114).
- 7 test `UserRow` constructors in `sui-id-core` gained `last_login_at: None`.
- CI invariants unchanged: `text-leaks`=0, `inline-style-bound`=0,
  `css-tokens`=148, `semantic-parity`=36.

---

## [0.60.1] — 2026-05-23

**Documentation and housekeeping.**

- All previously "Unreleased" CHANGELOG entries dated from archive timestamps.
- `README.md`: Scope section updated to describe the three-role model
  (admin / auditor / user) introduced in v0.59.0. Features list extended
  with the three items delivered by the UX-rethink arc (RFC 071–073).
- `docs/src/getting-started/overview.md`: new "Human roles" section.
- `docs/src/guides/operators.md`: Scope callout updated; new Roles
  reference table added.
- `rfcs/proposed/074-nav-ux-polish.md`: new RFC capturing four deferred
  pre-1.0 polish items (user-menu dropdown, "Apps" nav rename, settings
  tabs 6→4, last-login anti-phishing line).
- `ROADMAP.md` Status block updated for v0.60.0 arc completion + RFC 074.
- No code changes; CI invariants unchanged.

---

## [0.60.0] — 2026-05-23

**RFC 072 — End-user app-access surface.** Completes the three-RFC
UX-rethink arc. Users can now see which OAuth clients hold a consent
grant and revoke any grant with one click.

---

### Schema: migration 0029

`ALTER TABLE user_consent ADD COLUMN last_used_at TIMESTAMP`. NULL until
the first token exchange after this migration.

### New repo functions (`user_consent.rs`)

- **`list_for_user(db, user_id)`** — SELECT joining `user_consent` with
  `clients` for non-deleted clients; returns `Vec<ConsentGrantView>`.
- **`revoke_with_tokens(db, user_id, client_id)`** — atomic transaction:
  deletes all `refresh_tokens` for the pair, then the `user_consent` row.
- **`touch_last_used(db, user_id, client_id, now)`** — UPDATE
  `last_used_at`; called best-effort at the token endpoint.

### `TokenSet.user_id: Option<UserId>`

Added to `sui-id-core::tokens::TokenSet`; populated by `issue_token_set`.
Used by the token endpoint to call `touch_last_used` without an extra
DB lookup.

### `/me/apps` — new self-service surface

- **`MeTab::Apps`** — new variant in the tab enum; appears between Sessions
  and Language in the tab strip on every `/me/security/*` page.
- **`render_me_apps`** — one card per grant: client name, Granted / Last
  used dates, scopes (reusing `.consent-scope-item` CSS from RFC-MI-070),
  Revoke button. Empty state uses `.callout--info`. No new CSS tokens.
- **`GET /me/apps`** and **`POST /me/apps/{client_id}/revoke`** routes.

### i18n

9 new keys (× 3 locales — en/ja/zh): `me_tab_apps`, `me_apps_title`,
`me_apps_intro`, `me_apps_granted_on`, `me_apps_last_used`,
`me_apps_never_used`, `me_apps_revoke_button`, `me_apps_revoked`,
`me_apps_empty`.

### Tests and CI

- `cargo check --workspace` clean; 0 errors, 0 warnings.
- **175/175 library tests pass** (sui-id-i18n 12, sui-id-shared 13,
  sui-id-web 0, sui-id-store 36, sui-id-core 114).
- CI invariants unchanged: `text-leaks`=0, `inline-style-bound`=0,
  `css-tokens`=148, `semantic-parity`=36.

---

## [0.59.0] — 2026-05-22

**RFC 071 — Auditor role.** Adds a third human role (`auditor`) with
read-only access to all admin surfaces. No deployment with more than one
operator could previously grant safe read-only access without sharing full
admin credentials.

---

### Schema: migrations 0027 and 0028

**0027** — `ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'
CHECK (role IN ('admin', 'auditor', 'user'))`. Backfills from `is_admin`.
Adds `idx_users_role`. The old `is_admin` boolean column is kept in sync
as a compatibility shim and will be dropped in a future migration (0029).

**0028** — `ALTER TABLE audit_log ADD COLUMN actor_role TEXT CHECK (...)`.
NULL for pre-migration rows.

### `Role` enum

New `sui_id_store::models::Role { Admin, Auditor, User }` with
`is_admin()`, `can_read_admin()`, `as_str()`, `from_str()`.
`UserRow` gains `role: Role`; the row mapper reads the new column with
an `is_admin` fallback for rows that pre-date migration 0027.

### `CurrentAdminOrAuditor` extractor

New Axum extractor in `handlers.rs` returning `(UserId, Role)`.
Passes for `role ∈ {admin, auditor}`; returns 403 for plain users.
All admin **GET** routes now use this extractor. All **POST / DELETE**
routes remain on `CurrentAdmin` (admin-only).

### `can_write: bool` in render functions

Five render functions gained a `can_write: bool` first parameter.
When `false` (auditor), the following controls are hidden:
- Users list: "Add user" form, row action buttons
- User detail: danger zone section (Reset MFA, Disable, Delete)
- Clients list: Edit/Disable/Delete buttons replaced by a "View" link
- Client edit: Save button and danger zone
- Signing keys: rotate form and delete buttons

### Role-change UI on user detail page

New "Access role" section on the user detail page (visible only to admins)
with a `<select>` drop-down and a submit button. Posts to the new route
`POST /admin/users/{id}/role`.

**Last-admin safeguard**: if the target is the only admin, demotion is
refused with a localised error message. The check uses a new
`users::count_admins()` repo helper.

### i18n

7 new keys (×3 locales — en/ja/zh): `role_admin`, `role_auditor`,
`role_user`, `user_detail_role_section`, `user_detail_role_change`,
`user_detail_role_saved`, `user_detail_role_last_admin`.

### Tests and CI

- `cargo check --workspace` clean; 0 errors, 0 warnings.
- **175/175 library tests pass** (sui-id-i18n 12, sui-id-shared 13,
  sui-id-web 0, sui-id-store 36, sui-id-core 114).
- 7 test `UserRow` constructors in `sui-id-core` gained the `role` field.
- CI invariants unchanged: `text-leaks`=0, `inline-style-bound`=0,
  `css-tokens`=148, `semantic-parity`=36.

---

## [0.58.0] — 2026-05-22

**RFC 073 — Dashboard action items.** The admin dashboard now surfaces
operational concerns rather than just vanity counts.

---

### Getting Started checklist (new, fresh instances only)

A `.callout--info` section at the top of the dashboard lists three items
for new deployments — Configure SMTP, Add first app, Enable admin MFA.
Each shows a `☐` or `✓` text indicator (ABDD-compliant; no colour-only
state). Disappears automatically once all three items are done.

### Action items section (expanded from RFC 031)

The previous three-item RFC 031 warning section is replaced by a unified
`.callout--warning` "Action items" list that includes four new signals:

| Condition | Trigger |
|---|---|
| Admins without MFA | ≥ 1 admin account has no TOTP or WebAuthn |
| Old signing key | Oldest active key ≥ 330 days (rotation due before 12-month sunset) |
| Outbox stuck | ≥ 1 queued email older than 1 hour |
| Pending resets | ≥ 5 unconsumed, unexpired password-reset tokens |

All conditions are best-effort aggregates on existing, indexed tables;
a single failing query falls back to zero (dashboard never breaks).

### Four new repo helpers

- `users::count_admins_without_mfa()`
- `users::has_mfa(user_id)`
- `email_outbox::count_stuck_pending(threshold, now)`
- `password_reset_tokens::count_outstanding(now)`

### New i18n keys

8 keys added in en/ja/zh. 4 are parameterised (`fn(usize)/fn(i64) -> String`); 4 are static strings for the Getting Started checklist.

### CSS

`.action-items-list` and `.checklist` added to `components/banners.rs`.

### Tests and CI

- **228/228 library tests pass.**
- `text-leaks` = 0, `inline-style-bound` = 0, `css-tokens` = 148, `semantic-parity` = 36.

### RFC planning documents

RFC 071 (Auditor role) and RFC 072 (End-user app-access surface) added
to `rfcs/proposed/` — the next two items in the UX rethink arc.

---

## [0.57.1] — 2026-05-21

**Dependency refresh: RFC 069 (rand 0.10) + RFC 070 (ureq → reqwest).**
No user-visible behaviour changes; test suite unchanged (228/228 pass).

---

### rand 0.10 migration (RFC 069)

The `rand 0.8` / `rand_core 0.6` ecosystem is replaced by `rand 0.10`
/ `rand_core 0.10` / `getrandom 0.4`.

**Option B** used for the ed25519-dalek blocker
(`SigningKey::generate(&mut OsRng)` cannot use rand_core 0.10 while
ed25519-dalek 2.x pins rand_core 0.6): secret key bytes now generated
via `getrandom::fill` into a `Zeroizing<[u8; 32]>`, then passed to
`SigningKey::from_bytes`. Cryptographically equivalent; memory-safe.

All other `OsRng.fill_bytes(...)` call sites (10 total across
`forgot_password`, `mfa`, `tokens`, `backup`, `csrf`, `startup`,
`main`, `crypto`) replaced with `getrandom::fill(...).expect(...)`.

`SaltString::generate(&mut OsRng)` in `password.rs` replaced with
`SaltString::encode_b64(&raw_16_bytes)` from a `getrandom::fill` call.

JWT unit tests: `SigningKey::generate(&mut OsRng)` →
`SigningKey::from_bytes(&[1u8; 32])` (deterministic seed; correct for
tests).

`rand_core` removed as a direct dependency from three crate
`Cargo.toml` files; `getrandom = "0.4"` added in its place.

### ureq → reqwest migration (RFC 070)

The `HibpClient` trait becomes `async fn check` via `async-trait`.
`HttpHibpClient` is rebuilt on `reqwest::Client` (stored internally,
constructed at server start). All test stubs updated.

**Bug fixed as a side-effect:** the previous `enforce_hibp` called
`client.check(password)` synchronously inside an `async fn`, blocking
the tokio runtime thread during the ureq HTTP request. This is now
correct: `client.check(password).await`.

`ureq` is fully removed from the workspace. `reqwest 0.12`
(`rustls-tls` feature) and `async-trait 0.1` added.

### Tests and CI

- **228/228 library tests pass** (175 from 5 crates + 53 from `sui-id`).
- All four CI invariants unchanged: `text-leaks` = 0, `css-tokens` = 148,
  `semantic-parity` = 36, `inline-style-bound` = 0.

---

## [0.57.0] — 2026-05-19

**Phase 8 complete: `RFC-MI-080` (UI Regression and Accessibility
Hardening). The Mockup Integration arc is fully closed.**

All 16 MI RFCs — spanning Phases 0 through 8 across versions v0.49.0
through v0.57.0 — are now in `rfcs/done/`.

---

### Blocker fix: skip link (WCAG 2.4.1 Level A)

`<a class="skip-link" href="#main-content">` added as the first
focusable element in both `Shell` and `AuthShell`. Both layouts gain
`<main id="main-content">` as the skip target. `<header
role="banner">` added to both shells. CSS `.skip-link` class in
`chrome.rs::CHROME_RESPONSIVE_CSS` — off-screen normally, slides in
on `:focus`.

New i18n key `a11y_skip_to_main` (en: "Skip to main content",
ja: "メインコンテンツへスキップ", zh: "跳转到主要内容").

### Narrow breakpoints added (WCAG 1.4.10)

Two new breakpoints in `chrome.rs::CHROME_RESPONSIVE_CSS`:

- **`≤ 480px`** — auth-card full-bleed, smaller `.stat__value`,
  reduced route-tab padding, `.danger-zone` tighter padding.
- **`≤ 360px`** — `.form-actions` stacks vertically (buttons
  full-width, centred); `.grid-cards` collapses to single column.

All content reflows to a single column at 360px without horizontal
scrolling (WCAG 1.4.10). Nav and table horizontal scroll at 360px
is acceptable under the 2D-content exception.

### Verification matrices committed

Six documents under `docs/src/mockup-integration/`:

- `accessibility-matrix.md` — ABDD attributes per screen
- `no-js-matrix.md` — no-JS coverage (all core flows pass)
- `keyboard-navigation-matrix.md` — keyboard reachability (all pass)
- `responsive-matrix.md` — 768px / 480px / 360px
- `i18n-copy-review.md` — localisation audit (0 leaks)
- `security-sensitive-copy-review.md` — anti-enumeration, OIDC scope accuracy, confirmations

### MI arc final state

- **16 / 16 MI RFCs in `rfcs/done/`** ✅
- **`inline-style-bound` = 0** ✅ (met in v0.56.0; maintained here)
- **228/228 library tests pass** ✅
- All four CI invariants: `text-leaks` = 0, `css-tokens` = 148,
  `semantic-parity` = 36, `inline-style-bound` = 0

### Version bumps

`0.56.0` → `0.57.0` across workspace, all six crates, `Cargo.lock`.

---

## [0.56.0] — 2026-05-19

**Phase 7 complete: `RFC-MI-070` (OIDC Consent UX Integration).**

**`inline-style-bound` reaches 0.** The last four inline styles in
the codebase — all in `pages/oidc.rs` — are eliminated. The MI
arc's inline-style discipline target is fully met.

---

### Four CSS classes for the consent screen

Added to `components/setup.rs` (which owns the auth-card centred
layout — the natural home for consent-screen styles):

- **`.consent-card`** — `max-width: 32rem` modifier on top of
  `.auth-card`. Consent needs 512px vs login's 448px
  (`--content-narrow-width`) to fit the scope list comfortably.
- **`.consent-intro`** — `margin: var(--space-3) 0` for the intro
  paragraph.
- **`.consent-scope-list`** — no-bullet flex column list with
  `gap: var(--space-1)` and `margin-bottom: var(--space-4)`.
- **`.consent-scope-item`** — flex row (`align-items: baseline; gap:
  var(--space-2)`) for badge + description pairing.

### `render_consent` rewritten

The four inline `style=` attributes in `pages/oidc.rs` are replaced
with the four classes above. **Each scope now renders as a vertical
stack:** bold label (`.consent-scope-item__title`), muted description
sentence (`.consent-scope-item__desc`), and a `<code>` element with
the raw scope slug for developer context.

**Four scope description keys added** (×3 locales — en/ja/zh):
`consent_scope_openid_desc`, `consent_scope_profile_desc`,
`consent_scope_email_desc`, `consent_scope_offline_access_desc`.
Unmapped scopes fall back to `"—"` as title with no description.

### Protocol guarantees preserved

Authorization Code + PKCE flow, redirect URI validation, and
Approve / Deny POST forms with CSRF are all unchanged. Both actions
are `<button>` elements with equal keyboard access.

### `inline-style-bound` = 0

| Release | Bound |
|---|---|
| v0.48.4 (baseline) | 17 |
| v0.50.1 (Phase 1) | 17 → 16 |
| v0.51.1 (Phase 2) | 16 → 16 |
| v0.52.0 (Phase 3) | 16 → 10 |
| v0.53.0 (Phase 4a) | 10 → 7 |
| v0.53.1 (Phase 4b) | 7 → 5 |
| v0.54.0 (Phase 5) | 5 → 4 |
| v0.56.0 (Phase 7) | 4 → **0** |

### Tests, CI, and compatibility

- `cargo check --workspace` clean.
- **228/228 library tests pass**.
- `text-leaks` = 0, `css-tokens` = 148, `semantic-parity` = 36,
  **`inline-style-bound` = 0**.
- 4 new i18n keys (×3 locales). No handler or route changes.

### Version bumps

`0.55.0` → `0.56.0`. 15 of 16 MI RFCs now in `rfcs/done/`. 1 remains.

---

## [0.55.0] — 2026-05-19

**Phase 6 complete: `RFC-MI-060` (Self-Service Security Tab Integration).**
The last deferred item from RFC-MI-022 is resolved.

---

### Password tab now has the route-tab strip

`render_password_change` in `pages/auth.rs` was the only one of the
six `/me/security/*` routes that did not show the tab strip. That
inconsistency is now resolved.

Changes:
- `show_nav=false` → `show_nav=true` — the admin nav is now visible
  on the password-change page.
- `current=None` → `current=Some("me")` — "Security" nav link is
  highlighted.
- `me_security_tabs(MeTab::Password, lang)` added above the page
  header.
- Import `use super::me_security::{me_security_tabs, MeTab}` added
  to `pages/auth.rs`.
- Cancel link updated from `/me/security` (deprecated) to
  `/me/security/overview`.
- Form submit/cancel buttons migrated from `.row` to `.form-actions`
  (RFC-MI-050 primitive from v0.54.0).

All six `/me/security/*` routes now consistently show the
`.route-tabs` strip with `aria-current="page"` on the active tab
and `show_nav=true current="me"` in the Shell.

### MFA enable/disable decision documented

**Option 2: self-service enable + admin reset.** Users can enrol
and remove their own TOTP from the MFA tab; admins can forcibly
reset via the user detail danger zone. Step-up is required before
TOTP changes (enforced since v0.45.0). No code changes needed —
the existing product already implements this model. Decision
committed to `rfcs/done/RFC-MI-060`.

### Tests, CI, and compatibility

- `cargo check --workspace` clean.
- **228/228 library tests pass**.
- `text-leaks` = 0, `css-tokens` = 148, `semantic-parity` = 36,
  `inline-style-bound` = 4 (unchanged — all 4 remaining are in
  `oidc.rs`, owned by RFC-MI-070).
- No i18n keys added (the `me_tab_password` key from v0.51.1 was
  already in place).
- No handler or route changes.

### Version bumps

`0.54.0` → `0.55.0` across workspace, all six crates, and
`Cargo.lock`. 14 of 16 MI RFCs now in `rfcs/done/`. 2 remain.

---

## [0.54.0] — 2026-05-19

**Phase 5 complete: `RFC-MI-050` (Form System + Validation) and
`RFC-MI-051` (Danger Zone + Confirmation).** `inline-style-bound`
drops from 5 to **4** — only `pages/oidc.rs` (×4, owned by
RFC-MI-070 Phase 7) remains.

---

### Form system: two missing primitives (`RFC-MI-050`)

**`.field--required`** added to `components/forms.rs`. Appends a
red `*` after the label via `::after` (CSS-generated; aria-hidden
by default; supplement with `required` HTML attribute for full
accessibility).

**`.review-summary`** added to `components/forms.rs`. A
`surface-subtle` panel for pre-submit value review.

The other form primitives (`.form-actions`, `.form-section`,
`.form-section__title`, `.form-grid`) were already present.

No `FieldError` / `FormAction` Rust helper structs introduced —
the RFC §7 says "Do not over-generalize."

### Danger zone: user detail page restructured (`RFC-MI-051`)

**`components/confirm.rs`** — `.danger-zone` + `.impact-summary`
CSS families were already present; shard docstring updated.

**`pages/users.rs`** restructured:
- Action buttons (Reset MFA, Disable/Enable, Delete) **removed
  from page header** — the `<div class="row" style="…">` wrapper
  is gone, eliminating the last non-oidc inline style.
- A **`<section class="danger-zone">`** appended after all read
  surfaces (auth info → sessions → activity → danger zone).
  Contains: `⚠ Danger Zone` heading, explanation paragraph, action
  buttons in `<div class="form-actions">`.

**New i18n key `user_detail_danger_zone_body`** in all three locales
(en / ja / zh).

All confirmation routes unchanged: every link leads to a
GET-then-POST confirm page with CSRF, step-up, and audit logging.

### Tests, CI, and compatibility

- `cargo check -p sui-id-web` clean.
- **228/228 library tests pass**.
- `text-leaks` = 0, `css-tokens` = 148, `semantic-parity` = 36,
  **`inline-style-bound` = 4** (was 5; −1 from users.rs).

### 14 of 16 MI RFCs now in `done/`

Only RFC-MI-060 (Phase 6), RFC-MI-070 (Phase 7), and RFC-MI-080
(Phase 8) remain.

### Version bumps

`0.53.1` → `0.54.0` across workspace, all six crates, `Cargo.lock`.

---

## [0.53.1] — 2026-05-19

**Phase 4 complete.** `RFC-MI-040` (Setup Wizard UX Integration)
ships — the second Phase-4 RFC (after MI-041 in v0.53.0).

---

### `StepState` enum and `SetupStep` struct (public API)

Added to `components/setup.rs`, re-exported from `components.rs`:

- **`StepState`** — `Complete | Current | Upcoming`, with
  `label_class() -> &'static str` mapping each variant to one of
  the three CSS classes below.
- **`SetupStep`** — `{ key: &'static str, label: String, state: StepState }`.
  Available for handler-layer render data.

### `.setup-steps` and step label CSS classes

Three new classes added to `components/setup.rs`:

- `.setup-steps` — flex row, centered, caption-size, wraps.
  Replaces the step indicator nav's inline
  `style="gap:…;justify-content:center;…"`.
- `.setup-step__label--current` — `color: --fg-default; font-weight: medium`.
- `.setup-step__label--done` — `color: --fg-muted`.
- `.setup-step__label--upcoming` — `color: --fg-subtle`.

### Two inline styles eliminated in `pages/setup.rs`

`setup_step_indicator()` rewritten to use the classes above:
the `style=style` computed string and the nav container
`style="…"` are both replaced with class attributes.
`inline-style-bound` drops **7 → 5**.

### Setup flow unchanged

Five steps (Welcome, Admin, Language, HIBP, Done), same badge
system, same `aria-current="step"` on the active entry. Setup token
URL parameter model unchanged. No route contracts changed. No render
function signatures changed. No i18n keys added.

### Tests, CI, and compatibility

- `cargo check -p sui-id-web` clean.
- **228/228 library tests pass**.
- `text-leaks` = 0, `css-tokens` = 148, `semantic-parity` = 36,
  **`inline-style-bound` = 5** (was 7; −2).

### Phase 4 complete — 12 of 16 MI RFCs now in `done/`

| RFC | Release |
|---|---|
| RFC-MI-041 (auth surfaces) | v0.53.0 |
| RFC-MI-040 (setup wizard) | **v0.53.1** (this release) |

### Version bumps

`0.53.0` → `0.53.1` across workspace, all six crates, and
`Cargo.lock`.

---

## [0.53.0] — 2026-05-18

**Phase 4 opens with `RFC-MI-041` (Authentication Surface
Integration).** Shipped **ahead of `RFC-MI-040`** at user request —
auth surfaces are tighter in scope and security-sensitive, so they
land first; the setup wizard work (`RFC-MI-040`) follows in
v0.53.1.

---

### Security guarantee

**Zero copy changed. Zero i18n keys changed.** A line-level diff
of `pages/auth.rs` and the entire `sui-id-i18n` crate against
v0.52.0 (excluding `class=` / `style=` attributes) is empty.
Anti-enumeration wording, MFA failure copy, step-up purpose copy,
and reset-token failure copy are byte-identical to v0.52.0. No
backend auth logic is touched.

### Three inline styles eliminated in `pages/auth.rs`

| Site | Before | After |
|---|---|---|
| Login "Forgot password?" link | `style="margin-top:…;text-align:center;font-size:…"` | `class="muted auth-meta-link"` |
| MFA setup TOTP QR code | `style="max-width:240px;margin-bottom:…"` | `class="qr-display"` |
| Password change card | `style="max-width:var(--content-narrow-width)"` | `class="card card--narrow"` |

### Three new CSS classes

- **`.auth-meta-link`** (→ `components/setup.rs`) — muted,
  caption-size, centered, top-margined. For "Forgot password?",
  "Back to sign-in", and similar meta links below auth forms.
- **`.qr-display`** (→ `components/setup.rs`) — bounded TOTP
  QR-code container (`max-width: 240px; margin-bottom: --space-3`).
- **`.card--narrow`** (→ `components/cards.rs`) — constrains a
  `.card` to `--content-narrow-width`. Used by the password-change
  form and any other isolated single-action card.

### ABDD improvement: flash banner role per kind

`FlashKind::aria_role()` added to `pages/common.rs`:
- `FlashKind::Error` → `role="alert"` (interrupts assistive tech
  immediately for login failure, MFA failure, step-up failure,
  reset-token failure)
- `FlashKind::Info` / `FlashKind::Warn` → `role="status"` (polite
  announcement for benign messages like "Settings saved")

The helper change is transparent to every caller. No `flash_banner`
call site needs updating.

### Tests, CI, and compatibility

- `cargo check -p sui-id-web` clean.
- **228/228 library tests pass** (12 + 13 + 0 + 36 + 114 + 53).
- `text-leaks` = 0, `css-tokens` = 148, `semantic-parity` = 36,
  **`inline-style-bound` = 7** (was 10; −3 this release).
- No-JS form submission still works (no script change; forms remain
  plain `method="post"` with hidden `_csrf` server-rendered per
  RFC-MI-021).

### Version bumps

`0.52.0` → `0.53.0` across workspace, all six crates, and `Cargo.lock`.

10 of 16 MI RFCs now in `rfcs/done/`. 6 remain.

---

## [0.52.0] — 2026-05-18

**Phase 3 complete: read-only admin screens.** `RFC-MI-030`
(Dashboard) and `RFC-MI-031` (Audit + Tables) ship together.
`inline-style-bound` drops from 16 to **10** — the largest
single-release improvement in the MI arc so far.

---

### Dashboard warning section: `.callout--warning` (`RFC-MI-030`)

The operator warning block (SMTP not configured, HIBP off, insecure
cookie) migrates from `<section class="card card--warn">` to
`<section class="callout callout--warning">` — using the neutral
callout primitive introduced in v0.50.1. The `<h2>` moves from an
inline `style="font-size:…;margin:…"` to `class="callout__title"`.
A new `.callout__title` rule is added to `components/cards.rs`.

### Sparkline layout: four new CSS classes (`RFC-MI-030`)

Four inline styles in the dashboard sparkline section are replaced
by CSS classes added to `components/utilities.rs`:

- `.sparkline-container` — SVG dimensions (`width:100%; height:80px; display:block`)
- `.sparkline-header` — flex row for title + period nav
- `.sparkline-title` — h3 reset (margin: 0, medium weight, dimmed opacity)
- `.sparkline-legend` — legend flex row with `gap: --space-5`

### Audit page: cell discipline and filter row (`RFC-MI-031`)

**New CSS in `components/tables.rs`:**
- `.cell-nowrap` — explicit no-wrap (documents intent)
- `.cell-id` — monospace, caption size, max-width 16rem, text-overflow ellipsis
- `.cell-actions` — right-align, never wraps

**Applied to `audit_row_view()`:**  timestamp → `muted cell-nowrap`;
actor → `cell-nowrap`; action → `cell-wrap`; target → `cell-id`;
outcome → `cell-nowrap`; copy button → `cell-actions`.

**Filter bar:** `<div class="row" style="…">` replaced with
`<div class="filter-bar">`. The `.filter-bar` class is added to
`components/utilities.rs`.

**Audit `<thead>` expanded** to 6 columns (added `<th
aria-hidden="true">` for the copy button); `colspan="5"` empty
state updated to `colspan="6"`.

### Summary: 6 inline styles eliminated

| Page | Before | After |
|---|---|---|
| `dashboard.rs` (warning h2) | `style="font-size:…;margin:…"` | `.callout__title` |
| `dashboard.rs` (SVG) | `style="width:100%;height:80px;display:block"` | `.sparkline-container` |
| `dashboard.rs` (sparkline header) | `style="justify-content:…"` | `.sparkline-header` |
| `dashboard.rs` (sparkline h3) | `style="margin:0;font-weight:…;opacity:0.85"` | `.sparkline-title` |
| `dashboard.rs` (sparkline legend) | `style="gap:var(--space-5);…"` | `.sparkline-legend` |
| `audit.rs` (filter row) | `style="gap:var(--space-3);…"` | `.filter-bar` |

**`inline-style-bound`: 16 → 10.**

### Tests, CI, and compatibility

- `cargo check --workspace` clean.
- **228/228 library tests pass**.
- `text-leaks` = 0, `css-tokens` = 148, `semantic-parity` = 36,
  **`inline-style-bound` = 10** (was 16; improved by 6).
- No handler changes; no data struct changes; no route changes;
  copy.js and `data-copy` pattern unchanged.

### Version bumps

`0.51.1` → `0.52.0` across workspace, crates, and Cargo.lock.

---

## [0.51.1] — 2026-05-18

**Phase 2 complete.** `RFC-MI-022` (Route-Based Tab Component)
ships — the last Phase 2 RFC. Phase 2 is now fully closed.

---

### Route-based tab component (`RFC-MI-022`)

**CSS** — `.route-tabs` + `.route-tabs__link` added to
`components/tabs.rs`. Active link identified by
`aria-current="page"` with a visible underline and colour change;
focus ring via `:focus-visible`; no colour-only state indicator.

**Rust** — `RouteTab { key, href, label }` struct and
`route_tabs(aria_label, current, tabs)` function added to
`components/tabs.rs`, re-exported from `components.rs`.

**`MeTab::Password` added** — `MeTab` gains a `Password` variant
(`key="password"`, href=`/me/security/password`). The self-service
tab strip now lists all six tabs: Overview, Password, MFA, Passkeys,
Sessions, Language. The `me_tab_password` i18n key is added to all
three locale files (en: "Password", ja: "パスワード", zh: "密码").

**Both tab helpers migrated to `.route-tabs` markup:**

- `me_security_tabs()` — was `<nav class="tabs">` + `<a class="tab
  tab--active">`; now `<nav class="route-tabs">` + `<a class="route-tabs__link"
  aria-current="page">`.
- `settings_tabs()` — was `<nav class="app-nav"
  style="margin-bottom:var(--space-4);flex-wrap:wrap">` + `<a
  class="app-nav__link">`; now `<nav class="route-tabs">` + `<a
  class="route-tabs__link" aria-current="page">`.

**`inline-style-bound` drops from 17 to 16.** The `style=`
attribute in `settings_tabs()` is the eliminated site.

**Deferred:** `ShellCurrent` typed enum (will land in a future
maintenance RFC); tab strip on `render_password_change` (owned by
RFC-MI-060, Phase 6).

### Tests, CI, and compatibility

- `cargo check --workspace` passes clean.
- **228/228 library tests pass**.
- `text-leaks` = 0, `css-tokens` = 148, `semantic-palette-parity`
  = 36, **`inline-style-bound` = 16** (was 17; improved).
- No route changes; no handler changes.
- The `me_tab_password` i18n key addition is additive and does not
  break existing code.

### Phase 2 complete — 7 of 16 MI RFCs now in `done/`

With RFC-MI-022, all three Phase-2 blockers (D-01, D-02, D-03) are
resolved and 7 of the original 16 MI RFCs have shipped.

### Version bumps

Workspace, all six crate `Cargo.toml`, and `Cargo.lock`:
`0.51.0` → `0.51.1`.

---

## [0.51.0] — 2026-05-18

**Phase 2 of the Mockup Integration arc opens with `RFC-MI-020`
(Shell Layout — decision record) and `RFC-MI-021` (Server-Rendered
CSRF).** The primary security improvement in this release is that
the admin sign-out form now works **with JavaScript disabled**.

---

### Shell layout decision (`RFC-MI-020`)

The product keeps its **top-nav model**. No structural shell code
changes. Decision recorded: the current seven-item horizontal nav +
Shell / AuthShell split satisfies all IA requirements from the
Phase-0 screen-map; a sidebar was not proven necessary. The
`ShellCurrent` enum (replacing `current: Option<String>`) is
deferred to RFC-MI-022, which touches the same call sites.

### Server-rendered CSRF for sign-out (`RFC-MI-021`)

- **`Shell` now requires `csrf_token: String`** — the token is
  threaded from every authenticated GET handler into the Shell's
  sign-out form as a server-rendered hidden field.
- **`logout-csrf.js` removed.** The script that read the
  `sui_id_csrf` cookie and injected it into the form before submit
  is deleted. `crates/sui-id/static/logout-csrf.js` no longer
  ships.
- **27 Shell call sites updated** across 19 page files; every call
  passes a real session-bound CSRF token.
- **5 render function signatures updated:** `render_dashboard`,
  `render_audit`, `render_settings_authentication`,
  `render_settings_logs`, `render_settings_other` — all now accept
  `csrf_token: String` (their handlers already issued the token and
  set the cookie; they now also forward it to the render layer).
- **`AuthShell` unchanged** — its pages pass CSRF tokens through
  their own per-page parameters; no Shell-level change needed.
- Sign-out remains a standard `<form method="post">` button;
  keyboard accessible; no JS dependency; CSRF contract unchanged.

### Tests, CI, and compatibility

- `cargo check --workspace` passes clean.
- **228/228 library tests pass**.
- All four CI invariants unchanged: `text-leaks` = 0,
  `css-tokens` = 148, `semantic-palette-parity` = 36,
  `inline-style-bound` = 17.
- No route changes; no handler contract changes; no data struct
  changes visible to callers of `render_*` functions in the public
  API of `sui-id-web` except the additional `csrf_token` parameter
  on 5 render functions.

### Version bumps

Workspace, all six crate `Cargo.toml`, and `Cargo.lock`:
`0.50.1` → `0.51.0`.

---

## [0.50.1] — 2026-05-18

**Phase 1 of the Mockup Integration arc completes.** `RFC-MI-011`
(Token Mapping + Visual Primitive Adoption) and `RFC-MI-012` (Theme
Persistence Decision) ship together. No screen layouts are changed;
this release prepares the component shards for Phase 2 adoption.

---

### Token mapping — zero new tokens (`RFC-MI-011`)

The Phase 0 inventory's headline finding is formally confirmed in
this release: **the product's 75-token vocabulary is a strict
superset of the mockup's 33 tokens.** No new CSS custom properties
are added. Every mockup spacing value rounds onto the existing
`--space-1..--space-6` scale (8–48 px); every mockup font-size maps
to the existing `--font-size-*` scale. `tokens.rs` is unchanged.

### Three new CSS primitives (`RFC-MI-011`)

Three CSS primitives land in the appropriate shards, ready for the
screen-level RFCs (Phase 2 onward) to use:

**`.callout` + tone variants** (→ `cards.rs`): A persistent
explanatory block for setup instructions, security notes, and
"read this before you proceed" copy. Neutral tone uses
`--surface-subtle` + `--border-muted`; four semantic tone variants
(`--info`, `--success`, `--warning`, `--danger`) follow the existing
semantic palette. Distinct from the existing `.card--callout`
(accent-filled CTA block).

**`.field__error` + `.field--invalid`** (→ `forms.rs`): Inline
validation error message (`--danger-default` text, caption size)
linked to its input via `aria-describedby`. `.field--invalid`
applies the red border to `input`, `textarea`, and `select` in the
field container without inline styles. Replaces the two ad-hoc
`style="color:red"` patterns identified in the Phase 0 inline-style
survey; those migrations are deferred to RFC-MI-050 (Phase 5).

**`.dl-grid`** (→ `utilities.rs`): A CSS-grid definition-list
wrapper for key-value displays on admin detail pages. Uses semantic
`<dl>/<dt>/<dd>`; replaces ad-hoc `<table>` usage for non-tabular
data. Screen-level migration deferred to RFC-MI-031 (Phase 3).

Three candidate primitives are explicitly deferred to their owning
Phase-5 RFC: `impact-summary` and `danger-zone` (RFC-MI-051) and the
route-tabs helper (RFC-MI-022 Phase 2). The `metric-card` pattern
is already covered by existing `.card + .stat` composition.

### Theme persistence decision record (`RFC-MI-012`)

**Option A chosen** — preserve the current `theme-init.js` +
`localStorage` model. No code change. Decision record committed to
`rfcs/done/RFC-MI-012-theme-persistence.md`. The mockup's
`/theme/{auto|light|dark}` server-side cookie routes remain
`do-not-implement-yet` per the Phase 0 screen-map inventory.

### Both Phase-1 RFCs → `rfcs/done/`

`rfcs/README.md` Proposed MI table now lists 12 entries (was 14).
RFC-MI-011 and RFC-MI-012 join RFC-MI-010 and RFC-MI-000 in the
Implemented table.

### Tests, CI, and compatibility

- `cargo check -p sui-id-web` passes clean.
- **228/228 library tests pass** (unchanged).
- All four CI invariants unchanged: `text-leaks` = 0,
  `css-tokens` = 148, `semantic-palette-parity` = 36,
  `inline-style-bound` = 17.
- No class names changed; no routes or handlers changed; no page
  layout changed.

### Version bumps

Workspace, all six crate `Cargo.toml`, and `Cargo.lock`:
`0.50.0` → `0.50.1`.

---

## [0.50.0] — 2026-05-18

**Phase 1 of the Mockup Integration arc opens with `RFC-MI-010`
(Component CSS Sharding).** The single monolithic
`crates/sui-id-web/src/components.rs` (1094 lines) is split into
eleven bounded shards under `components/`. This is the first release
in the MI arc that modifies **Rust source code**. No visible UI
change is introduced; the split is purely structural.

---

### Component CSS sharding (`RFC-MI-010`)

The `components.rs` CSS family is reorganised into eleven shards,
each owning one user-facing concern:

| Shard | Concern |
|---|---|
| `chrome.rs` | base reset, typography, Shell layout, page-header, theme toggle, responsive |
| `cards.rs` | card, panel, callout, metric, empty-state primitives |
| `forms.rs` | label, hint, validation, required marker |
| `tables.rs` | table, wrapping, copy-cell affordances |
| `buttons.rs` | button variants (primary, secondary, danger, ghost, link) |
| `banners.rs` | inline flash, standalone banners, dev-mode banner |
| `badges.rs` | `status_badge`, `StatusKind`, status CSS variants |
| `tabs.rs` | route-based tab strips |
| `confirm.rs` | reversibility badge, confirm-shell visual cues |
| `setup.rs` | auth-card centred layout, setup-wizard language picker |
| `utilities.rs` | RFC 067 bounded utility-class set |

`components.rs` becomes a 130-line umbrella that declares the
submodules, re-exports `StatusKind` and `status_badge` for backward
compatibility, and concatenates each shard's CSS in source order.

**Cascade preservation.** Several shards expose multiple sub-constants
(`CHROME_BASE_CSS`, `CHROME_TYPOGRAPHY_CSS`, `CHROME_LAYOUT_CSS`,
…) to capture the original interleaving order. Programmatic
verification: all 25 sub-constants concatenated in source order
produce a byte-identical CSS body (same MD5 after blank-line
normalisation) compared with v0.49.1's monolithic string.

**API adjustment.** The RFC's §6 sketch declared
`pub const COMPONENTS_CSS: &str = concat!(…)` over per-shard
constants. Rust's `concat!()` accepts only string literals, not
`const` items; the implementation instead exposes:

```rust
pub fn components_css() -> &'static str
```

backed by `std::sync::OnceLock<String>`. Both call sites in
`layout.rs` were updated. Full explanation in the RFC's
implementation note.

`StatusKind` and `status_badge` move to `components/badges.rs` and
are re-exported from `components.rs` so every existing import path
(`crate::components::StatusKind`, `sui_id_web::StatusKind`,
`crate::components::status_badge`) continues to compile unchanged.

### Tests, CI, and compatibility

- `cargo check --workspace` passes clean (0 errors, 0 warnings).
- **228/228 library tests pass** (same 6 executable test binaries,
  same counts per crate as v0.49.x).
- All four MI-tracked CI invariants hold at their v0.49.1 values:
  `text-leaks` = 0, `css-tokens` = 148 declarations,
  `semantic-palette-parity` = 36 (12 × 3),
  `inline-style-bound` = 17 (ceiling = 20).
- No class name changes anywhere in this RFC.
- No route or handler changes.
- Zero behaviour change: deploying v0.49.1 → v0.50.0 yields an
  identical rendered page for every screen.

### RFC-MI-010 → `rfcs/done/`

`rfcs/README.md` Proposed MI table now lists 14 entries (was 15);
RFC-MI-010 appears in the Implemented table alongside RFC-MI-000.

### Version bumps

- Workspace, all six crate `Cargo.toml`, and `Cargo.lock`:
  `0.49.1` → `0.50.0`.

---

## [0.49.1] — 2026-05-18

**Phase 0 of the Mockup Integration arc completes.** The six
baseline-inventory documents specified by `RFC-MI-000` are produced
and shipped under `docs/mockup-integration/inventory/`. `RFC-MI-000`
moves from `rfcs/proposed/` to `rfcs/done/` with its `Status` field
updated to `Implemented (v0.49.1)`. **No runtime code is changed in
this release.**

The inventory is the **frozen baseline** Phase 1 onward references.
Every cross-cutting structural question the migration plan raised
about the integration ("does the mockup need new tokens? how many
new strings is that? how do `?tab=` URLs become path-based URLs?
which mockup dangerous-action values survive and which are
rejected?") is now answered concretely.

---

### Six inventory documents shipped under `docs/mockup-integration/inventory/`

Each is the implementation contract for the screen-level RFCs that
follow. The directory index was
`docs/mockup-integration/inventory/README.md` (retired to history 2026-09-12, RFC 098 step 5; `git show 600d184:<path>`).

| File | Headline finding |
|------|------------------|
| `screen-map.md` | 35 mockup routes mapped to product routes / render functions / handlers, classified into 5 status buckets (`ready-to-integrate`, `needs-visual-adaptation`, `requires-handler-change`, `requires-backend-review`, `do-not-implement-yet`). No route classified as `requires-backend-review` — the integration is web-layer-only. |
| `dangerous-action-map.md` | 18 mockup `?action=` values resolve to **9 link rewrites + 5 do-not-implement-yet + 3 step-up-policy-deltas + 1 inline-only**. The generic `/confirm/{token}` is rejected per migration plan §D-02 and `RFC-MI-051`; named confirm GETs are preserved. |
| `tab-routing-delta.md` | Mockup `?tab=…` query parameters are mechanically rewritten to product path-based slugs. Two renames (`passkey` → `passkeys`, `auth` → `authentication`); two mockup-only sub-states (`recovery`, `totp`) folded into MFA tab. Tab-helper API forward-declared for `RFC-MI-022`. |
| `token-delta-draft.md` | **The mockup introduces zero new CSS token names.** 33 mockup tokens are a strict subset of 75 product tokens. Mockup spacing rhythm (206 hardcoded pixel values) rounds onto the existing `--space-*` token scale per §D-05. Nine visual primitives proposed for adoption by `RFC-MI-011`. |
| `i18n-copy-delta-draft.md` | 382 mockup-only key names are mostly **renames** (~280 keys), some rewords (~50), and only ~58 are net-new copy. Translation effort: ~58 × 3 locales = ~174 entries spread across phases. The `impact_*` cluster (16 keys, `RFC-MI-051`) is the largest single net-new contribution. |
| `route-render-handler-map.md` | All 82 product routes documented with method, auth, CSRF, handler, render function, and audit event emission — the product-side reference for every MI implementer. |

### 21 decisions surfaced

Each inventory file lists the decisions it surfaces with a
recommended default. Five screen-level (`screen-D1`..`D5`), six
dangerous-action (`danger-D1`..`D6`), five token (`token-D1`..`D5`),
and five i18n (`i18n-D1`..`D5`). The defaults consistently preserve
the existing product surface; mockup intent is absorbed visually,
not structurally. None blocks Phase 1.

### `RFC-MI-000` moves to `rfcs/done/`

Per the lifecycle policy (`RFC 000-rfc-lifecycle-policy`), the file
location is the source of truth for status; the in-file `Status`
field updates to `Implemented (v0.49.1)`. The RFC's existing body is
preserved verbatim; a short implementation note is added at the top
explaining the location adjustment (inventory files live under
`docs/mockup-integration/inventory/` rather than the speculative
location in §6, to keep the `rfcs/` namespace clean per the
lifecycle policy).

The MI epic table in `rfcs/README.md` now lists 15 Proposed MI RFCs
(was 16); `RFC-MI-000` appears in the Implemented table.

### `ROADMAP.md`

The Mockup Integration arc phase table now reflects the two-step
Phase 0:

| Phase | Version  | What ships |
|------:|----------|------------|
| 0     | v0.49.0  | RFCs + planning artifacts (no runtime code) |
| 0     | v0.49.1  | Baseline delta inventory (this release; closes RFC-MI-000) |
| 1     | v0.50.0  | (Phase 1 begins — `RFC-MI-010` / `011` / `012`) |

The status block restates the verification phase position and the
"no rc / pre / beta tag" stance.

### Tests, CI, and compatibility

- `cargo check --workspace` passes clean.
- `cargo fmt --check`, `cargo clippy -D warnings` — pre-existing
  toolchain-drift warnings unchanged from v0.49.0 (no MI RFC changes
  them; addressed as a separate maintenance line, not in scope for
  MI).
- The four MI-tracked CI invariants (`text-leaks`, `css-tokens`,
  `semantic-palette-parity`, `inline-style-bound`) hold at the
  v0.49.0 values unchanged.
- 228/228 library tests pass.
- Zero source-code (.rs) files differ from v0.49.0.
- Zero runtime behaviour change: deploying v0.49.0 → v0.49.1 yields
  identical binary surface.

### Version bumps

- Workspace, all six crate Cargo.toml, and Cargo.lock: `0.49.0` →
  `0.49.1`.

---

## [0.49.0] — 2026-05-18

**Opens the Mockup Integration ("MI") development arc.** Sixteen
proposed RFCs (`RFC-MI-000` through `RFC-MI-080`) and the supporting
planning artifacts are introduced. **No runtime code is changed in
this release.** The MI arc adopts the `sui-id-web-mockup-v0.4.8`
UI/UX language into the product through an eight-phase, controlled
migration (Phase 0 → Phase 8); this release covers Phase 0 only —
freezing the baseline and making the integration auditable before
implementation begins.

The arc parallels the v0.42 → v0.48.0 hardening sequence (Phases
A–F). It is **not** a v1.0 candidate by itself: the verification
phase remains open, and the project owner's "no rc / pre / beta
tag is scheduled" stance carries through.

---

### Sixteen `RFC-MI-*` documents in `rfcs/proposed/`

Authored as a coherent set with their own parallel numbering line
(`MI-NNN`); the cross-reference graph between them stays intact under
their original names. Implementation order is the canonical reading
order:

| Order | ID         | Title                                                            | Phase    |
|------:|------------|------------------------------------------------------------------|----------|
| 1     | RFC-MI-000 | Baseline Delta Inventory and Integration Mapping Contract        | Phase 0  |
| 2     | RFC-MI-010 | Component CSS Sharding and Export Discipline                     | Phase 1  |
| 3     | RFC-MI-011 | Mockup Token Mapping and Visual Primitive Adoption               | Phase 1  |
| 4     | RFC-MI-012 | Theme Persistence Decision                                       | Phase 1  |
| 5     | RFC-MI-020 | Shell Layout Integration                                         | Phase 2  |
| 6     | RFC-MI-021 | Server-Rendered CSRF for Shell-Level Forms (Phase 2 blocker)     | Phase 2  |
| 7     | RFC-MI-022 | Route-Based Tab Component                                        | Phase 2  |
| 8     | RFC-MI-030 | Dashboard and Summary Surface Integration                        | Phase 3  |
| 9     | RFC-MI-031 | Audit Log and Read-Only Table Integration                        | Phase 3  |
| 10    | RFC-MI-040 | Setup Wizard UX Integration                                      | Phase 4  |
| 11    | RFC-MI-041 | Authentication Surface Integration                               | Phase 4  |
| 12    | RFC-MI-050 | Form System and Validation Feedback                              | Phase 5  |
| 13    | RFC-MI-051 | Danger Zone and Confirmation Screen Integration                  | Phase 5  |
| 14    | RFC-MI-060 | Self-Service Security Tab Integration                            | Phase 6  |
| 15    | RFC-MI-070 | OIDC Consent UX Integration                                      | Phase 7  |
| 16    | RFC-MI-080 | UI Regression and Accessibility Hardening                        | Phase 8  |

Phase-1 blockers (`D-01` / `D-02` / `D-03` in the migration plan)
are restated in `rfcs/README.md` and at the top of each affected
RFC: split `components.rs` into bounded shards, preserve path-based
tabs (reject the mockup's query-parameter tab model), and thread
CSRF through `Shell` server-side before any interactive shell
adoption proceeds.

### Parallel namespace recorded in `rfcs/README.md`

`rfcs/README.md` gains a "namespaces" preface and a dedicated
"Mockup Integration epic" subsection in the Proposed index. The
main sequential numbering line (`069` is the next free slot) is
unaffected. The MI line and the main line each retain permanent,
non-overlapping numbering per RFC 018.

### Planning artifacts under `docs/`

- `docs/development-specification.md` — the v3 development
  specification, reflecting the v0.48.4 codebase. Supersedes the
  v2 spec snapshot at v0.29.1.
- `docs/mockup-integration/README.md` — orientation index for the
  arc.
- `docs/mockup-integration/migration-plan.md` — the revised
  migration plan (v0.2), with the 12-item decision backlog
  (`D-01` … `D-12`), eight-phase roll-out, RFC dependency graph,
  and non-negotiable guardrails.
- `docs/mockup-integration/codebase-handoff.md` — the
  architect-facing tour of the v0.48.4 rendering stack, design
  system, handler contracts, CI invariants, and open questions.
  Generated against v0.48.4; the doc itself states it must be
  refreshed if more than two release cycles elapse before
  implementation starts.
- `docs/mockup-integration/mockup-handoff/` — the mockup author's
  handoff package (HANDOFF, SCREEN_INVENTORY, FLOW_SUMMARY,
  OPEN_ISSUES, IMPLEMENTATION_NOTES, README).

### Workspace version bumped to 0.49.0

`[workspace.package].version = "0.49.0"` in the root `Cargo.toml`.
Every crate inherits via `version.workspace = true`.

### No runtime code changes

This release follows RFC-MI-000 §4 (Non-Goals): *do not modify
runtime code*. The CI invariants therefore remain at their v0.48.4
values by construction:

- `cargo build`, `cargo test` — no change (228 / 228 floor
  unaffected; cf. spec §21).
- `text-leaks` — 0 occurrences (unchanged).
- `css-tokens` — every `var(--*)` reference still resolves
  (unchanged).
- `semantic-palette-parity` — 12 semantic tokens × 3 modes = 36
  declarations (unchanged).
- `inline-style-bound` — 16 inline `style="…"` occurrences in
  `crates/sui-id-web/src/pages/**` (unchanged; ≤ 20 ceiling).

### Next development action

The next release implements RFC-MI-000: produce the six inventory
files (`screen-map.md`, `dangerous-action-map.md`,
`tab-routing-delta.md`, `token-delta-draft.md`,
`i18n-copy-delta-draft.md`, `route-render-handler-map.md`) under
`rfcs/proposed/mockup-integration-inventory/` and move RFC-MI-000
to `rfcs/done/` once those artifacts are reviewed and frozen.
RFC-MI-010 / RFC-MI-011 / RFC-MI-012 (Phase 1) become eligible to
start once Phase 0 is closed.

### Verification phase continues

v0.49.0 is a planning release inside the verification phase
(spec §22). No v1.0-prefixed tag (`rc`, `pre`, `beta`) is
scheduled. Subsequent releases use `v0.49.x`, `v0.50.0`, … in
sequence as the MI phases ship.

---

## [0.48.4] — 2026-05-17

**Verification-phase UX improvements: setup token via URL parameter;
setup wizard Chinese language option removed.**

---

### Setup token as URL parameter

Previously the server printed a raw token string to stderr:

```
  Setup token (one-time, stays only in this process):
    Xk7q9...
```

Operators had to copy that string and paste it into a password-type
input field on the admin-form screen. One mistype or partial-select
sent the form back with a token error.

v0.48.4 changes the printed output to a **full, click-to-open URL**:

```
  Open the following URL in your browser to begin setup:
    http://localhost:8801/setup?token=Xk7q9...
```

The welcome screen reads `?token=xxx` from the query string and
forwards it through to the admin-form link (`/setup/admin?token=xxx`).
The admin-form page renders the token as a `<input type="hidden">`
rather than a visible `<input type="password">`. The operator sees
a form with only the fields they need to fill in themselves:
username, email, display name, password, and password confirmation.
The token travels invisibly through the form body and is validated
by the POST handler exactly as before.

**Changes:**

- `crates/sui-id/src/startup.rs`: new startup banner prints the
  full URL with `?token=` instead of the raw token string.
- `WelcomeQuery` (setup handler): gains a `token: Option<String>`
  field. The language PRG redirect preserves the token with
  `?token=xxx` so language-switching on the welcome screen doesn't
  lose it.
- `render_setup_welcome`: takes a `token: &str` parameter; the
  "Begin setup" button href and the language-picker links include
  the token in their query strings.
- `admin_get` handler: new `SetupAdminQuery { token }` extractor.
  `render_setup_admin` called with the token string.
- `render_setup_admin`: takes a `token: &str` parameter; visible
  `<input type="password">` for the token is replaced by
  `<input type="hidden" value=token>`. The `autofocus` moves
  to the username field — the first field the operator actually
  types into.
- Error-path re-renders (password mismatch, HIBP block, token
  invalid) all pass `&form.setup_token` through so the hidden
  input retains its value across form rejections.

**Security note.** The token appears in the URL (and thus in the
browser's history, any web-server access log, and any referrer
header if the page links to external resources). Setup pages link
to no external resources; the `/setup` path is only accessible
before the system is initialized; and the token is single-use plus
process-scoped. The tradeoff is the same as any "magic link" setup
flow and is acceptable for a local-install setup wizard. Operators
with stricter requirements can continue to extract the token from
the URL and supply it programmatically.

### Setup wizard: Chinese language option removed

The setup wizard's two-language picker (`日本語 / English`) no
longer shows a `中文` option. The core i18n support covers only
Japanese and English; displaying a Chinese option that resolves to
a partially-complete translation would be misleading. The Chinese
locale strings remain in the codebase for completeness.

**Change:** `render_setup_welcome` in `pages/setup.rs` — the third
picker button and its corresponding href are removed.

### Tests pass count

**228/228** unchanged.

---

## [0.48.3] — 2026-05-17

**Verification-phase bug fix: `email` claim missing from ID token.**

An external OIDC relying party reported:

```
OIDC callback failed: JSON error: missing field `email` at line 1 column 264
```

The RP was decoding the ID token JWT (not calling the UserInfo
endpoint) and requiring `email` to be present. The ID token did
not contain an `email` field at all — only the UserInfo endpoint
(`/userinfo`) returned email claims, and only when the access
token's scope included `"email"`.

---

### Root cause

`IdTokenClaims` in `crates/sui-id-core/src/tokens.rs` contained
only: `iss`, `sub`, `aud`, `iat`, `exp`, `nonce`, `jti`, `acr`,
`amr`. No `email` or `email_verified`.

OIDC Core §5.1 states that the `email` scope maps to the `email`
and `email_verified` claims, which SHOULD appear in the ID token
(not exclusively in the UserInfo response). Many OIDC clients
parse the ID token at callback time and expect the scoped claims
to be present there.

### Fix

`IdTokenClaims` gains two new optional fields, both with
`#[serde(skip_serializing_if = "Option::is_none")]`:

```rust
pub email: Option<String>,
pub email_verified: Option<bool>,
```

`issue_token_set` gains a new parameter
`user_email: Option<(&str, bool)>` (address + verified status).
When `scope` contains `"email"` **and** `user_email` is `Some`,
the claims are populated; otherwise both fields are absent from
the serialised JWT. The `Option::is_none` skip ensures `email`
is never `null` in the payload — some client libraries treat an
explicit `null` as a type error when expecting `String`.

Both code-exchange and refresh-token-exchange paths now supply
the user's email to `issue_token_set`:

- **`exchange_code`**: the user row was already fetched for the
  disabled/deleted check; `user.email` + `user.email_verified_at`
  are passed directly.
- **`exchange_refresh`**: adds a conditional `users::get` call
  when `row.scope` contains `"email"`, avoiding the extra DB
  round-trip on token refreshes that never requested the email
  scope.

### Unchanged

- UserInfo endpoint still returns `email` / `email_verified` via
  `/userinfo` as before — the two paths are now consistent.
- Accounts without an email address return no `email` claim in
  either path (omitted, not `null`).
- `email_verified` is always `false` until a verification flow
  is implemented; the field faithfully represents the current
  DB state (`email_verified_at IS NULL`).
- The `oauth_token` handler and router are unchanged.

### Tests pass count

**228/228** unchanged.

### CI invariants

All 4 PASS (text-leaks / css-tokens / semantic-palette-parity /
inline-style-bound 16/20).

---

## [0.48.2] — 2026-05-17

**Verification-pass buffer.** Six issues surfaced in the same
real-environment verification round that produced v0.48.1. None
of them locked operators out (those were fixed in v0.48.1); all
six are visual or UX regressions worth fixing before the project
moves further into the verification cycle.

This is the **second verification-phase release**. No v1.0-*
tag is scheduled.

---

### Bug 1 — `::selection` color invisible in light mode

`::selection` used `--accent-subtle` as the background colour. In
light mode that is a pale lavender (`#E6E1F5`) sitting on an
off-white page (`#FAFAFA`); the selection *technically* had a 13:1
contrast ratio for its text, but the highlight shape itself was
almost indistinguishable from the surrounding page — the background
contrast was near-zero.

Fix: `background-color: var(--accent-default)` + `color:
var(--fg-on-accent)` (white). Light mode: `#7C6BCF` on white
text — selection shape strongly visible against page. Dark mode:
`#A89BFF` on white text — similarly strong. The updated comment
correctly attributes WCAG SC 1.4.3 to text-vs-selection, not
selection-vs-page.

### Bug 5 — `/me/security/overview` i18n broken

Two labels and one empty-state message were left in hardcoded
English after the `pages.rs` split in v0.47.0:

- `kv_bool_badge(t, "MFA (TOTP)", …)` — `"MFA (TOTP)"` hardcoded
- `kv_row("Passkeys", …)` — `"Passkeys"` hardcoded
- Empty recent-activity panel used `t.me_security_sessions_lede`
  (which reads "you have N other active sessions") — completely
  wrong context

Fix: added three i18n keys in all three locales (en/ja/zh):

| Key | en | ja | zh |
|-----|----|----|-----|
| `me_overview_label_mfa_totp` | "MFA (TOTP)" | "MFA（TOTP）" | "MFA（TOTP）" |
| `me_overview_label_passkeys` | "Passkeys" | "パスキー" | "通行密钥" |
| `me_overview_no_recent_events` | "No recent activity to display." | "最近の操作はまだ記録されていません。" | "暂无最近活动记录。" |

`overview.rs` updated to use the new keys.

### Issue 4 — Setup wizard explicit language picker

The wizard showed in whatever language the browser's
`Accept-Language` header indicated — correct by design, but
surprising when an operator's OS is English but the target
installation is intended to be Japanese-locale (or vice versa).
Prior to the wizard there is no user record and no stored
preference, so the only control point was the browser.

Fix: an explicit three-button language picker (`日本語 / English /
中文`) appears at the top of the welcome screen. Clicking a language
button issues a `GET /setup?lang=xx`, which the handler validates
with `Locale::parse`, sets `LANG_COOKIE` (365-day, Same-Site Lax,
not HttpOnly, same as the post-setup language cookie), and issues a
`303 → /setup` (PRG pattern). Every subsequent wizard step
(`/setup/admin`, `/setup/lang`, `/setup/hibp`, `/setup/done`) reads
`LANG_COOKIE` via the existing three-tier `RequestLocale` extractor
and renders in the chosen language without any per-step changes.

CSS: `.setup-lang-picker` (horizontal flex, caption-size, muted
border) with `.setup-lang-picker__opt--active` (accent colour +
subtle fill). On `@media (max-width: 768px)` the picker wraps.

### Issue 6 — Footer a11y label design intent

The three footer spans — "⌨ Keyboard support", "⊙ Screen reader
support", "◐ Contrast support" — looked interactive (body-weight
text, tooltip-on-hover) but had no click action and no href. The
design-spec intent is **passive informational claims**: the app
asserts that it respects these accessibility affordances.

Redesign: converted from bare `<span>` to `<ul role="note">` /
`<li class="app-footer__a11y-item">`. Each item has
`cursor: default` (removes pointer affordance), `font-size:
var(--font-size-caption)` and `color: var(--fg-muted)` to read
as ancillary rather than primary navigation, and the icon is
wrapped in `<span aria-hidden="true">` so screen readers announce
the text only once.

The `title=` tooltips remain for mouse users who want a longer
description. Future work (post-v1.0): when `docs/src/a11y.md`
exists, convert to `<a href="/docs/a11y#...">` links.

### Issue 7 — Title tagline restrained

The footer tagline `sui-id · 静かで、凛として、やさしい ID 基盤を。`
rendered at full body weight and colour, competing visually with
the theme toggle (which operators use). Restyled to
`font-size: var(--font-size-caption)`, `color: var(--fg-muted)`,
`opacity: 0.75` — still present as "a whisper of intent", now
clearly recessive.

### Bug 8 — Mobile responsive: nav and table vertical squish

The entire CSS had no `@media` queries (0 instances in v0.48.1).
On viewports narrower than ~600px, two classes of rendering
failure occurred:

1. **Admin nav**: each nav link had no `white-space: nowrap`. The
   flexbox would shrink items to fit, causing text to wrap *inside*
   each link, making `Dashboard` a two-line tall block, etc.
2. **Tables**: all `td` and `th` had no `white-space` control.
   Same shrink-and-wrap behaviour made every cell grow vertically.
   The `.table-wrap { overflow-x: auto }` was already in place but
   `table { width: 100% }` prevented it from triggering.

Fixes applied:

- `.app-nav__link { white-space: nowrap }` — items never wrap; the
  nav row scrolls horizontally instead.
- `thead th, tbody td { white-space: nowrap }` default — cells
  stay single-line. Added `.cell-wrap` class for opt-out on free-
  form-text columns (audit log notes, descriptions, display names).
  Column `.cell-wrap` annotation is a per-table follow-up; the rule
  prevents the worst failure mode today.
- `@media (max-width: 768px)` breakpoint (first `@media` rule in
  the codebase):
  - `.app-main { padding: var(--space-3) }` (was `var(--space-5)`;
    two `32px` margins ate ~17% of a 375px viewport)
  - `.app-nav { overflow-x: auto; flex-wrap: nowrap }`
  - `.app-nav__signout { margin-left: var(--space-1) }` (no longer
    pushed to unreachable far-right in scroll context)
  - `.app-header__brand` shrinks one step (`font-size: h3`)
  - `.app-footer { flex-direction: column }` — stacks at narrow
    widths
  - `.card { padding: var(--space-3) }`

### Tests pass count

Unchanged: **228/228**.

### CI invariants

All 4 PASS:

- text-leaks (RFC 048): 0
- css-tokens (RFC 049): all `var(--name)` resolve
- semantic-palette-parity (RFC 061): 12 tokens × 3 modes
- inline-style-bound (RFC 067): 16 ≤ 20

### Breaking changes

None.

### Known follow-up (v0.48.3+)

- **`.cell-wrap` per table**: audit, users, clients, sessions,
  signing-keys tables should annotate their free-text columns
  (note, email, name) with `.cell-wrap` so those columns can
  still word-wrap while others remain single-line.
- **`?return=` on login redirect**: `html_error_response`
  redirects to `/admin/login` without a return URL; implementing
  it requires same-origin path-only validation (v0.48.1 rationale).
- **CSRF server-render**: the `logout-csrf.js` workaround
  (`csrf_token` in Shell) is the proper fix; it requires threading
  csrf_token through every `render_*` call site.

---

## [0.48.1] — 2026-05-17

**Verification-phase hotfix.** Three serious bugs surfaced in
actual-environment testing of v0.48.0 at `localhost:8801` after
v0.48.0 was tagged. All three share a single class of root cause:
the codebase grew CSP-unsafe inline JavaScript and an authentication
flow that assumed JavaScript would always run. With
`Content-Security-Policy: script-src 'self'` (the production
default), the inline scripts are blocked, and the assumption
collapses into user-visible failures.

This is the **first verification-phase release**. Per project
guidance, no v1.0-* tag is scheduled — v0.48.1 is a defensive
patch to keep the verification phase running until further bugs
are surfaced and a planned verification-pass buffer can ship.

---

### Bug 2 (CSP blocks inline scripts → theme toggle, copy, sign-out broken)

Browser developer tools showed multiple CSP violations on every
page under the admin chrome:

- `script-src-elem 'self'` blocked the three inline `<script>`
  blocks in `crates/sui-id-web/src/layout.rs` (theme init, copy
  helper, logout CSRF injector).
- `script-src-attr 'self'` blocked the three inline `onclick=`
  handlers on the footer theme-toggle buttons.

All three inline scripts were extracted into external files served
by the existing `/static/*` route (which already serves the
WebAuthn JS):

| New file | Replaces | Loaded as |
|----------|----------|-----------|
| `crates/sui-id/static/theme-init.js` | inline `THEME_INIT_JS` (in 2 places: Shell + AuthShell) + 3 inline `onclick=` | `<script src="/static/theme-init.js" defer>` |
| `crates/sui-id/static/copy.js` | inline `COPY_JS` | `<script src="/static/copy.js" defer>` |
| `crates/sui-id/static/logout-csrf.js` | inline CSRF-cookie-to-form-input injector | `<script src="/static/logout-csrf.js" defer>` |

The theme-toggle buttons now carry only `data-theme-value="..."`
attributes; `theme-init.js` attaches `click` listeners on DOM ready
by selecting `.theme-toggle__btn[data-theme-value]`. The functional
behaviour is identical to the inline version that v0.47.x shipped.

`assets.rs::mime_for()` learnt the `.js → application/javascript;
charset=utf-8` mapping; previously only `.ico`, `.png`, `.svg`,
and `.txt` were known.

### Bug 3 (Sign-out redirect loop)

Subsumed by Bug 2 fix. The root cause:

1. The logout `<form>` had `<input id="logout-csrf" value="">` —
   the value was supposed to be populated client-side from the
   `sui_id_csrf` cookie by an inline script.
2. CSP blocked the script; the input stayed empty.
3. POST `/admin/logout` saw an empty `_csrf` field, `enforce_csrf`
   failed, the handler took its "graceful" fallback —
   `Redirect::to("/admin/login")`.
4. `/admin/login` saw a still-valid session cookie (logout never
   ran) and redirected back to `/admin`.
5. The operator appeared to be unable to sign out.

Externalising the inline script (`logout-csrf.js`) restores the
behaviour. The proper fix — server-rendering the CSRF token into
the form so no JavaScript injection is needed — is deferred to
v0.48.2+ because it touches every `render_*` call site (Shell
takes `csrf_token: String` would have to plumb through dozens of
handlers).

### Bug 9 (401 lock-out + redirect loop after server restart)

A user reported: stop the service, restart, navigate to `/admin` →
greeted with a 401 page (`リクエストを処理できませんでした`) with
only a "Back home" button → which round-trips through `/` →
`/admin` → 401 again, forever. Only the request ID changed across
attempts.

Root cause: two latent design issues in combination.

1. **`html_error_response`** (`crates/sui-id/src/errors.rs`)
   rendered `CoreError::Unauthenticated` as a 401 page rather than
   a redirect. The proper pattern for a protected GET hit by an
   unauthenticated user is `303 → /admin/login`, not `401 → page`.
   The 401 page should only fire for genuine error conditions
   (malformed cookie, server failure).
2. **`pages::error::render_error`** had `<a href="/">` for the
   "Back home" button. `/` is the root handler, which for any
   *initialised* installation (the common case) redirects to
   `/admin`. The 401 page therefore had no escape — every Back
   click was a fresh attempt at the page that produced the 401.

Both are fixed:

- `html_error_response` now detects
  `CoreError::Unauthenticated`-with-HTML-representation and
  returns `Redirect::to("/admin/login")` instead of rendering a
  page.
- `render_error` makes the "Back home" link context-aware: status
  401 → `/admin/login`, everything else → `/`. This is
  defense-in-depth: even if a future code path produces a 401 page
  by some other route, the operator isn't trapped.

The `?return=<original-url>` query parameter on the redirect is
deliberately **not** included in this hotfix. Allowing arbitrary
return URLs is an open-redirect class issue; doing it correctly
needs same-origin path-only validation and is v0.48.2+ work.

### CI invariants

All 4 grep CI jobs still PASS after the hotfix changes:

- text-leaks (RFC 048): 0 leaked `>t.foo<` literals
- css-tokens (RFC 049): every `var(--name)` resolves
- semantic-palette-parity (RFC 061): 12 semantic tokens × 3 modes
- inline-style-bound (RFC 067): 16 ≤ 20

### Tests pass count

Unchanged: **228/228**.

- sui-id-i18n: 12
- sui-id-shared: 13
- sui-id-store: 36
- sui-id-core: 114
- sui-id: 53

### Breaking changes

None.

### Deferred to v0.48.2+

Six issues surfaced in the same verification round but did not lock
operators out, so they are scheduled for v0.48.2 (a regular
verification-pass buffer release, *not* a v1.0 candidate):

- **Bug 1**: `::selection` background color (`--accent-subtle`) is
  too close to `--surface-default` to be visible in light mode.
  Needs `--accent-default` with `--fg-on-accent`.
- **Bug 5**: `/me/security/overview` has two hardcoded English
  labels (`"MFA (TOTP)"`, `"Passkeys"`) and one wrong i18n key
  (`me_security_sessions_lede` used as the empty-events fallback).
- **Bug 8**: mobile responsive — no `@media` queries in
  `components.rs` and no `white-space: nowrap` on nav links /
  table cells. Result: on narrow viewports, items get squeezed and
  text wraps inside each item, turning nav links and table cells
  into vertical stacks. Horizontal scope confirmed — affects both
  the admin nav and content tables.
- **Issue 4** (UX): the setup wizard appears in English when the
  browser's `Accept-Language` is `en-*`. Resolution is correct
  per design, but the v0.48.1 user reaction suggests adding an
  explicit language picker at the top of the wizard.
- **Issue 6** (UX): footer accessibility labels (Keyboard
  support / Screen reader support / Contrast support) are
  decorative `<span>` elements with tooltips — they look
  clickable but aren't. Intent needs to be clarified and the
  UI/UX redesigned per the design-spec intent.
- **Issue 7** (UX): the footer tagline `sui-id ·
  静かで、凛として、やさしい ID 基盤を。` is visually prominent and
  could be styled more restrained. CSS-only adjustment.

---

## [0.48.0] — 2026-05-17

**Phase F final buffer: `handlers/me_security.rs` split (RFC 068)
plus inline-style discipline (RFC 067).** Phase F began at v0.47.0
with `pages.rs` (4170 → 22 files), continued at v0.47.1 with
`handlers/admin.rs` (1531 → 8 files), and closes here with the last
oversize handler split and the visual-style pass. After this
release, every `.rs` file in `crates/` fits inside the project
spec's 500-LOC ceiling, and inline `style=""` attributes are bound
by CI.

Visible signal: nothing user-facing. This is the final buffer
release for structural hygiene before opening verification cycles
toward an eventual v1.0 candidate. The project is **not** going
straight to v1.0-rc1 from here — sufficient soak-time and external
verification come first.

A few pre-existing warnings carried over from earlier releases are
also cleaned up in v0.48.0; details below.

---

### RFC 068 — `handlers/me_security.rs` split per tab domain

The 1099-line `handlers/me_security.rs` is split into 7 child
modules under `crates/sui-id/src/handlers/me_security/`, mirroring
the 6-tab layout in `crates/sui-id-web/src/pages/me_security/`.
Rust 2018+ module style is used throughout — `me_security.rs` is
the umbrella; submodules live in `me_security/` as sibling .rs
files. No `mod.rs`.

**New module tree:**

```
crates/sui-id/src/handlers/
├── me_security.rs        # umbrella (87 LOC): 2 redirects,
│                         # describe_auth_methods, flash_from_query,
│                         # mod declarations, pub use *
└── me_security/
    ├── forms.rs       (~100 LOC) # 10 form/query structs
    ├── overview.rs    (~150 LOC) # overview_get + legacy page_get
    ├── mfa.rs         (~240 LOC) # 5 handlers + render_mfa_tab_with_fresh_codes
    ├── sessions.rs    (~190 LOC) # sessions_tab_get, revoke_one, revoke_all_others
    ├── passkey.rs     (~220 LOC) # 5 passkey handlers
    ├── language.rs    (~75 LOC)  # language_get/post
    └── password.rs    (~165 LOC) # password_change_get/post
```

**All 8 files under 500 LOC.**

**Public API unchanged.** `crate::handlers::me_security::*` paths
resolve identically because the umbrella re-exports each submodule
via `pub use {submodule}::*;`.

**`describe_auth_methods` + `flash_from_query` placement**: kept in
the umbrella as `pub(super)` so the overview and sessions
submodules (both callers) can reach them through `use super::*;`.

**Build hygiene during the split:**

- 10 `#[derive(Debug, Deserialize)]` attributes on form structs
  detached during line-range extraction (same issue as RFC 066)
  and were re-attached from the backup file.
- 5 sub-files had `SESSION_COOKIE` / `RECENT_EVENT_LIMIT` constants
  carried over from the common header but never used in that file —
  removed.
- 56 unused-import warnings (each submodule inherited a wide `use`
  block) auto-pruned by `cargo fix --lib`.

### RFC 067 — Inline-style discipline + CI bound

The Phase F survey found **119 inline `style=""` attributes** in
the (now split) `pages/` tree. v0.48.0 sweeps **103 of them** into
**40+ utility classes** in `components.rs`, leaving **16
one-off / truly-dynamic styles** that don't repeat anywhere.

**Utility classes added** (token-derived; every value resolves
through a `--space-*`/`--font-*`/`--accent-*` token):

| Family | Classes |
|--------|---------|
| Margin top | `.mt-1`, `.mt-2`, `.mt-3`, `.mt-4`, `.mt-5` |
| Margin bottom | `.mb-0`, `.mb-1`, `.mb-2`, `.mb-3`, `.mb-4` |
| Margin left | `.ml-1`, `.ml-2` |
| Margin combo | `.mt-2-mb-0` |
| Gap (flex/grid) | `.gap-1`, `.gap-2`, `.gap-3` |
| Layout | `.center`, `.items-center`, `.items-end`, `.justify-end`, `.justify-between`, `.inline-el`, `.inline-block`, `.flex-1`, `.flex-0-auto` |
| Composite rows | `.row-gap2-center`, `.row-gap2-center-clickable`, `.row-gap3-center`, `.gap1-center` |
| Widths | `.max-w-card`, `.max-w-narrow`, `.min-w-16rem` |
| Typography | `.text-caption`, `.text-small`, `.fw-medium`, `.fw-500` |
| Colour | `.color-accent`, `.color-danger` |
| Patterned | `.kv-label-cell`, `.clickable-block`, `.radio-hint`, `.center-pad-4`, `.center-pad-6`, `.center-pad-6-muted`, `.ul-indent`, `.button-reset` |

**CI bound** (new job `inline-style-bound`): inline `style=""`
attribute count in `pages/**.rs` ≤ **20**. Below the bound today
(16); a PR that adds 5 more inline styles trips the gate.

The bound deliberately is **not zero** — the 16 remaining are
genuinely one-off (`width:100%;height:80px` for a chart
container; `max-width:240px` on a single QR image; an `opacity:0.85`
intentional dim for the dashboard sparkline title). Adding utility
classes for these would be premature abstraction.

### Pre-existing warning cleanup

Five warnings carried over from earlier releases. All cleared in
v0.48.0:

| Symbol | File | Reason | Action |
|--------|------|--------|--------|
| `mailer` | `crates/sui-id/src/startup.rs` | Built but never wired into `AppState`. RFC 001 outbox path replaced the direct sender; the unused build was a leftover. | Removed (plus `ehlo_hostname_from_issuer`, which only the deleted mailer called). |
| `title` | `crates/sui-id/src/errors.rs` | Per-status title mapping fed a manual error renderer; RFC 042's `sui_id_web::render_error` derives the title from the status code internally. | Removed. |
| `caches` (×2) | `crates/sui-id-core/src/admin.rs` (`create_client`, `update_client`) | Accepted for API symmetry; both functions modify `redirect_uri`s and **should** rebuild `caches.redirect_origins`. They currently don't. | Renamed `_caches` with a comment noting the latent miss; cache rebuild remains a follow-up bug. |
| `clock` | `crates/sui-id-core/src/admin.rs` (`set_client_disabled`) | Accepted for API symmetry; the audit row gets its timestamp via `audit::append` internally. | Renamed `_clock`. |
| `decrypt_field` | `crates/sui-id-core/src/mail/outbox.rs` | Symmetric pair of `encrypt_field`, reserved for a future outbox replay/inspection path. | `#[allow(dead_code)]` with comment. |

After v0.48.0, `cargo check --workspace` reports **0 warnings**.

### CI invariants verified

All 4 grep CI jobs (text-leaks, css-tokens, semantic-palette-parity,
new inline-style-bound) PASS:

- text-leaks (RFC 048): 0 leaked `>t.foo<` literals
- css-tokens (RFC 049): every `var(--name)` resolves
- semantic-palette-parity (RFC 061): 12 semantic tokens × 3 modes = 36 declarations
- inline-style-bound (RFC 067, new): 16 ≤ 20

### Tests pass count

Unchanged from v0.47.1: **228/228**.

- sui-id-i18n: 12
- sui-id-shared: 13
- sui-id-store: 36
- sui-id-core: 114
- sui-id: 53

### Breaking changes

None. Public API surface unchanged across all crates.

### Phase F complete (with honest scope qualification)

After v0.48.0:

- **The three files originally identified in the Phase F scope —
  `pages.rs` (4170), `handlers/admin.rs` (1531), and
  `handlers/me_security.rs` (1099) — are all split into per-screen
  / per-domain submodules under 500 LOC.** This was the entire
  Phase F mandate from the v0.41.0 codebase review.
- **Inline `style=""` count bounded by CI** at 20 (currently 16).
- **0 compiler warnings** workspace-wide.

Ten other `.rs` files in the workspace are still over the spec's
500-LOC *recommendation* (not a hard cap):

| File | LOC | Note |
|------|----:|------|
| `crates/sui-id/src/backup.rs` | 1064 | Backup/restore CLI subsystem; one domain, one file |
| `crates/sui-id-i18n/src/strings.rs` | 808 | The `Strings` struct definition; can't split without breaking i18n API |
| `crates/sui-id-core/src/admin.rs` | 779 | Use-case layer (different file from the split `handlers/admin.rs`) |
| `crates/sui-id/src/handlers/oidc.rs` | 741 | OIDC token + discovery + JWKS handler bundle |
| `crates/sui-id-i18n/src/en.rs` | 739 | English translation table |
| `crates/sui-id-i18n/src/zh.rs` | 742 | Chinese translation table |
| `crates/sui-id-i18n/src/ja.rs` | 738 | Japanese translation table |
| `crates/sui-id-core/src/step_up.rs` | 697 | Step-up re-authentication state machine |
| `crates/sui-id-core/src/session.rs` | 688 | Session lifecycle (cookie + DB row management) |
| `crates/sui-id-core/src/authorize.rs` | 632 | OIDC authorization endpoint logic |

These were never in Phase F's scope — they were not flagged in the
v0.41.0 PDF audit that defined the Phase A–F arc. The i18n table
files are single bags of strings by design; splitting them adds
indirection without improving editability. The core files are
state-machine / use-case implementations where splitting harms
cohesion more than it helps the LOC count. Genuine refactor
candidates among them (e.g. `backup.rs`) are tracked as separate
proposed RFCs for post-1.0.

The project enters **verification phase**. v1.0 candidate tags
(`v1.0-rc*`, `v1.0-pre*`) are **not** scheduled from this release —
sufficient soak time, external review, and an independent
integration check come first. The next planned release is a
verification-pass buffer; tag name TBD and **will not start with
v1**.

---

## [0.47.1] — 2026-05-17

**Phase F continuation: `handlers/admin.rs` split per screen domain
(RFC 066).** This is the second of three Phase F releases; RFC 067
(inline-style discipline) plus `handlers/me_security.rs` split land
in v0.48.0. After v0.48.0, v1.0-rc1 is the next planned tag.

The visible signal of v0.47.1 landing: nothing user-facing — pure
code-structure refactor. Contributors editing one handler domain no
longer scroll past nine others to find it.

---

### RFC 066 — `handlers/admin.rs` split per screen domain

The 1531-line `handlers/admin.rs` is split into 8 child modules
under `crates/sui-id/src/handlers/admin/`, mirroring the route
prefixes (`/admin/users/*`, `/admin/clients/*`, etc.). Rust 2018+
module style is used throughout — `admin.rs` is the umbrella;
submodules live in `admin/` as sibling .rs files. No `mod.rs`.

**New module tree:**

```
crates/sui-id/src/handlers/
├── admin.rs                # umbrella: pub use {submodule}::*; +
│                           # `with_csrf_cookie` + `render_qr_svg(_pub)` +
│                           # 8 mod declarations
└── admin/
    ├── forms.rs       (~70 LOC)  # DisableForm, CsrfOnlyForm,
    │                              # ConfirmedForm, ConfirmedReasonForm
    ├── auth.rs        (~275 LOC) # login_get/post, mfa_challenge_get/post,
    │                              # logout, LoginForm, MfaChallengeForm
    ├── dashboard.rs   (~115 LOC) # dashboard handler + DashboardQuery
    ├── users.rs       (~370 LOC) # 9 handlers: list, create, set_disabled,
    │                              # delete, mfa_reset, detail_get, +
    │                              # 3 confirm_get pages
    ├── clients.rs     (~360 LOC) # 8 handlers: list, create, set_disabled,
    │                              # delete, edit_get/post, rotate_secret,
    │                              # + delete confirm_get
    ├── signing_keys.rs (~100 LOC) # 4 handlers: list, rotate, delete +
    │                              # delete confirm_get
    ├── audit.rs       (~80 LOC)  # audit_get, audit_csv_get, AuditQuery
    └── webauthn.rs    (~145 LOC) # login challenge: webauthn_auth_start +
                                  # webauthn_auth_complete (distinct from
                                  # /me/security/passkeys/* which live in
                                  # handlers/me_security.rs)
```

**Every file under 500 LOC.** umbrella `admin.rs` is 55 LOC.

**Public API unchanged.** Routes wired in `crate::router` reference
`crate::handlers::admin::handler_name` — each submodule's `pub`
items are flattened into the admin namespace by the
`pub use {submodule}::*;` re-exports. The router file needs no
changes; `crate::handlers` declaration in handlers.rs needs no
changes (`pub mod admin;` already pointed at admin.rs which is now
the umbrella).

**`render_qr_svg` placement**: kept in the umbrella as a private
helper plus a `pub fn render_qr_svg_pub` wrapper. Called both from
`mfa_challenge_post` inside admin (at first secret generation) and
from `crate::handlers::me_security::mfa_enroll_start` (RFC 055).
Moving it into a submodule would force a sibling-to-sibling import
and lose nothing in clarity. Sui-id-web is the eventual home but
the move is out of scope for v0.47.1.

**`_silence_state` / `_silence_state2` removed.** These were
dead-code suppressors in the monolithic admin.rs that referenced
otherwise-unused-in-some-paths imports (`CurrentUser` and
`state::is_initialized`). After the split, each submodule declares
only what it needs; the suppressors are unnecessary.

**Build hygiene during the split:**

- 14 `pub struct` types lost their `#[derive(Debug, Deserialize, …)]`
  during extraction because the derive line was claimed as the
  trailing content of the preceding item. Fixed by extracting the
  derives back from the backup admin.rs and inserting them above
  each affected struct in the new files.
- 85 unused-import warnings (every submodule inherited the full
  monolithic `use` block) auto-pruned by `cargo fix --lib`.
- `axum::Json` (used by `webauthn_auth_start` to return a challenge
  payload) was missing from the inherited use block; added manually
  to `admin/webauthn.rs`.
- The pre-existing v0.47.0 warnings (`mailer`, `title`, three
  `caches`/`clock` in sui-id-core) carry forward unchanged —
  unrelated to this RFC; tracked separately.

### CI invariants verified

The three existing grep CI jobs (text-leaks, css-tokens,
semantic-palette-parity) scope by `crates/`, not by filename — they
automatically follow the new file structure. Manual verification
on v0.47.1 post-split passed all three. No CI workflow changes
needed.

### Tests pass count

Unchanged from v0.47.0 — this is a structural release.
**228/228 PASS**:

- sui-id-i18n: 12
- sui-id-shared: 13
- sui-id-store: 36
- sui-id-core: 114
- sui-id: 53

### Breaking changes

None. `crate::handlers::admin::*` paths resolve identically.

### Deferred

- **RFC 067** (inline-style discipline; ~119 inline `style=""` →
  ~30 with `.mt-*`/`.gap-*` utility classes + CI bound at 40) →
  **v0.48.0**.
- **`handlers/me_security.rs` split** (1099 LOC, also over the 500
  spec ceiling; same Rust 2018+ pattern as admin.rs) → **v0.48.0**.

v0.48.0 is the final Phase F buffer release; v1.0-rc1 follows.

---

## [0.47.0] — 2026-05-17

**Phase F (partial) of the v0.42 → v1.0-rc UI/UX hardening plan:
code structure cleanup.** This is the only Phase F release in v0.47.x;
RFC 066 (admin.rs handler split) lands in v0.47.1, RFC 067 (inline-
style discipline) plus `me_security.rs` split land in v0.48.0.

The visible signal of Phase F partial landing: nothing. The split
is purely structural. The visible signal of the *next* release
will be that contributors stop scrolling past 4170 lines to find
one screen renderer.

A latent issue is also fixed: `user_row_view`, `client_row_view`,
and `signing_key_row_view` carried dead `let csrf_disable`,
`let delete_url`, `let action_target` etc. variables left over from
the pre-Phase-D days when row buttons posted directly to dangerous
endpoints. Phase D rerouted users + signing-keys through confirm
screens, but the variable declarations weren't cleaned up. The
RFC 065 sweep removed them. `client_row_view` keeps its
`csrf_disable` / `disabled_url` / `action_target` because clients
still use the row-level form for enable/disable (the `_confirmed=1`
gate is server-side on `clients_set_disabled` — the form simply
includes `_confirmed=1` as a hidden field — and the confirm-screen
treatment is only on delete).

---

### RFC 065 — `pages.rs` split per screen domain

The 4170-line `pages.rs` is split into 22 child modules under
`crates/sui-id-web/src/pages/`, mirroring the screen architecture
in the PDF (setup / auth / dashboard / users / clients / audit /
signing keys / confirm / settings / me_security / oidc / error /
common). Rust 2018+ module style is used throughout — no `mod.rs`
files; each module is either an umbrella `.rs` file or a sibling
directory.

**New module tree:**

```
crates/sui-id-web/src/
├── pages.rs                          # umbrella: pub mod {audit, auth, …}
└── pages/
    ├── common.rs        (~150 LOC)   # private pub(super) helpers
    │                                 #   (flash_banner, fmt_time, render,
    │                                 #    copy_btn, kv_row, kv_text, kv_code,
    │                                 #    kv_bool_badge)
    │                                 # public types (Flash, FlashKind,
    │                                 #   EmptyStateData, EmptyStateAction,
    │                                 #   empty_state, table_empty_row)
    ├── audit.rs         (~140 LOC)   # render_audit + audit_row_view + url_encode
    ├── auth.rs          (~440 LOC)   # 9 screens: login, mfa_challenge,
    │                                 #   mfa_setup, step_up, forgot_password,
    │                                 #   forgot_password_sent, reset_password,
    │                                 #   reset_password_invalid, password_change
    ├── clients.rs       (~350 LOC)   # render_clients + render_client_edit +
    │                                 #   client_row_view + ClientEditData
    ├── confirm.rs       (~350 LOC)   # 5 render_confirm_* + ConfirmScreenData +
    │                                 #   confirm_screen + reversibility_badge +
    │                                 #   ReversibilityKind
    ├── dashboard.rs     (~360 LOC)   # render_dashboard + DashboardData
    ├── error.rs         (~35 LOC)    # render_error
    ├── me_security.rs                # umbrella for me_security/
    ├── me_security/
    │   ├── overview.rs   (~70 LOC)
    │   ├── mfa.rs        (~120 LOC)
    │   ├── sessions.rs   (~105 LOC)
    │   ├── passkey.rs    (~120 LOC)
    │   ├── language.rs   (~85 LOC)
    │   └── security.rs   (~260 LOC)
    ├── oidc.rs          (~60 LOC)    # render_consent
    ├── settings.rs                   # umbrella for settings/
    ├── settings/
    │   ├── basic.rs           (~140 LOC)
    │   ├── security.rs        (~150 LOC)
    │   ├── authentication.rs  (~115 LOC)
    │   ├── logs.rs            (~100 LOC)
    │   ├── email.rs           (~140 LOC)
    │   └── other.rs           (~105 LOC)
    ├── setup.rs         (~260 LOC)   # 5 render_setup_* + setup_step_indicator
    ├── signing_keys.rs  (~125 LOC)
    └── users.rs         (~355 LOC)   # render_users + render_user_detail +
                                      # user_row_view + UserDetailData
```

**Every file under 500 LOC.** The two oversize candidates (settings
at ~970 LOC and me_security at ~700 LOC) get sub-split into
6+6 files. No exceptions to the 500-LOC spec ceiling remain in
`sui-id-web`.

**Public API unchanged.** External callers (handlers crate)
reference `sui_id_web::render_dashboard`, `sui_id_web::Flash`, etc.
The `lib.rs` re-export list still resolves because `pages.rs`
re-exports each submodule via `pub use {screen}::*;`. The
ambiguous-glob collision between `me_security::security` and
`settings::security` is avoided by making the submodules `mod`
(private) instead of `pub mod` while keeping the `pub use *;` that
flattens their items.

**Cross-module references handled:**

- `audit_row_view` is `pub(super)` because `users.rs::render_user_detail`
  renders an audit excerpt and reuses the helper.
- `PasskeyDescriptor` lives in `auth.rs` (it's used by the MFA setup
  step) but is imported by `me_security/passkey.rs` (it's also the
  shape of the user's enrolled-passkeys list).
- `MeTab`, `MeShellData`, `me_security_tabs` stay at the umbrella
  level (`me_security.rs`) so each tab module can refer to them
  through `use super::*;`.
- `SettingsTab`, `settings_tabs`, `fmt_lifetime` stay at the
  umbrella level (`settings.rs`) for the same reason.

**Build hygiene cleanup along the way:**

- 6 files had `use crate::layout::Shell` but didn't use it (the
  Shell was used by render functions that moved elsewhere) —
  removed.
- 22 unused-variable warnings tracked down: 7 were genuine dead
  code (the `let *_url`/`let csrf_*` removed; see paragraph above);
  the remainder were destructure-pattern fields renamed to `: _`
  or function parameters prefixed with `_` (`_csrf`, `_dev_mode`).
- A `pub fn url_encode` ended up duplicated in both `common.rs` and
  `audit.rs` during the extraction; the common.rs copy was removed
  since `audit.rs` is the only caller.

### CI invariants verified

All three existing `crates/`-wide grep CI jobs (text-leaks,
css-tokens, semantic-palette-parity) automatically follow the new
file structure because they scope by `crates/ --include='*.rs'`,
not by individual filename. Manual verification on v0.47.0
post-split passed all three. No CI workflow file changes needed.

### Tests pass count

Unit-test count after Phase F partial: i18n 12 · shared 13 · store 36
· core 114 · sui-id 53 = **228/228** (unchanged from v0.46.0 —
this is a structural release).

### Breaking changes

None. Public API surface (`sui_id_web::*`) unchanged.

### Deferred

- **RFC 066** (`handlers/admin.rs` split per screen domain, 1531
  LOC → 8 sub-modules) → **v0.47.1**, planned for next release.
- **RFC 067** (inline-style discipline, 119 inline `style=""` →
  ~30 with `.mt-*`/`.gap-*` utility classes + CI bound at 40) +
  **`handlers/me_security.rs` split** (1099 LOC, also over spec
  ceiling) → **v0.48.0**, the final buffer release before v1.0-rc.

---

## [0.46.0] — 2026-05-16

**Phase E of the v0.42 → v1.0-rc UI/UX hardening plan: honest visual
hierarchy.** The PDF asked for warnings that draw the eye, primary
actions distinguishable from secondary, empty states that announce
themselves. The current implementation had all the pieces — confirm
screens, semantic colour names, the `.card` class — but every card
looked the same. Phase E gives the variant system its missing
tokens, the missing CSS rules, and the missing render primitives.

A latent visual regression is closed: `.banner--success` shipped in
v0.44.0 referencing `var(--success-subtle)`, which was never
declared in `tokens.rs`. The CSS resolved to `unset` (transparent
background), so the success banner was rendering without its
intended pale-jade tint for two releases. RFC 061 declares the
missing tokens; a new CI job catches the structural class of
regression.

---

### RFC 061 — Semantic palette extension

Every semantic colour (danger / warning / success / info) now has a
**triple**:

- `--{semantic}-default` — the border / foreground tint
- `--{semantic}-subtle` — the tinted background for cards / banners
- `--fg-on-{semantic}` — the foreground when text sits **on** a
  `--{semantic}-default` fill

Tokens are paired across the three mode roots (light `:root`,
`[data-theme="dark"]`, and `@media (prefers-color-scheme: dark)`).
Contrast pairs all clear WCAG AA.

| Light triple | Dark triple |
|---|---|
| `--danger-subtle: #F6E3E3`, `--fg-on-danger: #FFFFFF` | `--danger-subtle: #3A1F22`, `--fg-on-danger: #FFFFFF` |
| `--warning-subtle: #FBF1D9`, `--fg-on-warning: #2A1F00` | `--warning-subtle: #3A2E14`, `--fg-on-warning: #FFE7B3` |
| `--success-subtle: #DFF3E9`, `--fg-on-success: #FFFFFF` | `--success-subtle: #1E3A2D`, `--fg-on-success: #FFFFFF` |
| `--info-subtle: #E2ECF8`, `--fg-on-info: #FFFFFF` | `--info-subtle: #1F2D44`, `--fg-on-info: #FFFFFF` |

Two hardcoded `rgba(212, 155, 42, 0.10)` and
`rgba(230, 184, 92, 0.12)` literals in `components.rs` (in
`.flash.warn` and `.banner--warning`) switch to
`var(--warning-subtle)`. The dark-mode overrides (`[data-theme="dark"]
.flash.warn { background: rgba(230, 184, 92, 0.12); }`) are removed
— the token is now per-mode, so one rule resolves correctly under
both themes.

A new CI job `semantic-palette-parity` verifies that every semantic
triple is declared in **all three mode roots**. Catches the
structural class of the v0.44.0 regression.

### RFC 062 — Card variant primitives

Four card variants compose with `.card`:

```css
.card--warn     { background: --warning-subtle; border-color: --warning-default; border-left-width: 4px; }
.card--info     { background: --info-subtle;    border-color: --info-default;    border-left-width: 4px; }
.card--success  { background: --success-subtle; border-color: --success-default; border-left-width: 4px; }
.card--callout  { background: --accent-subtle;  border-color: --accent-default;  border-left-width: 4px; }
```

The asymmetric 4px left accent lifts the variant out of the row of
ordinary cards without being visually offensive. Subtle backgrounds
keep body text legible.

Two in-tree migrations replace inline `style="border-left:4px solid
…"`:

- `render_dashboard` action-required: inline → `.card--warn`
- `render_setup_done` next-steps: plain `.card` → `.card--callout`

### RFC 063 — Dashboard signal vs. noise

`render_dashboard` reorder, top to bottom:

| Position | Before (v0.45.0) | After (v0.46.0) |
|--:|---|---|
| 1 | Action required (warn) | Action required (warn) |
| 2 | Stats grid (4 plain cards) | **Recent important events (info)** ← promoted |
| 3 | Login activity (sparkline, h2 title) | Stats grid (4 plain cards) |
| 4 | OIDC endpoints (table) | Login activity (sparkline, **h3** title, **opacity 0.85**) |
| 5 | Recent important events (plain card) | OIDC endpoints (table) |

Recent events promoted because they are operator-action surface;
sparkline demoted because it is reference. The four stat cards stay
as a grid (kv-grid--4col refactor deferred as risky for a CSS
pass).

### RFC 064 — Empty-state primitive

New `empty_state(EmptyStateData)` helper in `pages.rs` and matching
`.empty-state` CSS in `components.rs`. Replaces the per-page
`<p class="muted">No X yet.</p>` pattern with a consistent
dashed-bordered placeholder block.

```rust
pub struct EmptyStateData {
    pub message: String,
    pub hint: Option<String>,
    pub action: Option<EmptyStateAction>,
    pub compact: bool,
}
```

Two flavours:

- **Full** (`.empty-state`): dashed border, centred text, big padding,
  optional CTA button. For section-level emptiness.
- **Compact** (`.empty-state--compact`): solid border, left-aligned,
  small padding. For card-internal fallback (e.g. dashboard recent
  events when zero).

Plus a sibling `table_empty_row(message, colspan)` for HTML table
contexts, where the `<div>` of `empty_state` can't go inside `<td>`.
Five sweep sites:

| Site | Helper |
|------|--------|
| dashboard recent events empty | `empty_state(compact=true)` |
| profile passkeys empty | `empty_state(compact=false)` |
| users list empty | `table_empty_row` |
| clients list empty | `table_empty_row` |
| signing keys list empty | `table_empty_row` |

The `<EmptyStateAction>` field is now available for future call
sites that want an explicit CTA ("Add your first user → /admin/users/new").

### Tests pass count

Unchanged from v0.45.0 — Phase E is a visual / structural pass with
no business-logic changes. Workspace and tests build clean:
`cargo check --workspace --tests` PASSES. Unit suite stays at
**215/215** (core 114 · i18n 12 · store 36 · sui-id 53; web 0
because there are no logic-level web tests).

### Breaking changes

None. RFC 061 is additive; RFC 062 / 063 / 064 are render-time
changes only.

---

## [0.45.0] — 2026-05-16

**Phase D of the v0.42 → v1.0-rc UI/UX hardening plan: dangerous
operations make themselves visible.** The PDF defines this as one of
the headline UI/UX gaps — dangerous operations had most of the
pieces (confirm screens, step-up cookie, audit `note` column) but
didn't bring them together consistently. v0.45.0 closes the gaps
and introduces a single template for all dangerous-action confirm
screens.

The user-visible signal of Phase D landing: clicking any dangerous
button in the admin UI now goes through (1) a confirm screen with a
typed reason textarea, (2) a step-up re-authentication if your
session is older than 5 minutes, and (3) writes a populated `note`
to the audit log. The five confirm screens are now structurally
identical because they delegate to the same component.

A latent bypass is closed: four routes (`users_set_disabled`,
`clients_set_disabled`, `clients_delete`, `signing_keys_rotate`,
`signing_keys_delete`) accepted POSTs without the `_confirmed=1`
token that the confirm screen emits. The handlers always called
through to the confirm-screen path before; nothing prevented a
direct-POST attack from skipping it. v0.45.0 enforces
`_confirmed=1` server-side on every dangerous action.

---

### RFC 058 — Dangerous-action step-up enforcement

The v0.41.0 audit identified four dangerous routes that lacked
`require_fresh_step_up`:

| Route | Risk before v0.45.0 |
|-------|---------------------|
| `POST /admin/users/{id}/disabled` | Stale cookie could lock out arbitrary users including admins. |
| `POST /admin/clients/{id}/disabled` | Stale cookie could disable production OIDC clients. |
| `POST /me/security/mfa/disable` | Stale cookie could downgrade the target's own account security. |
| `POST /me/security/passkeys/{id}/delete` | Same pattern: remove a legitimate factor pre-phishing. |

All four now follow the same shape used by `users_delete`,
`clients_delete`, etc.: CSRF → `require_confirmed` → `require_fresh_step_up`
→ action. Return-to URLs land the user back on the relevant list:
`/admin/users`, `/admin/clients`, `/me/security/mfa`,
`/me/security/passkeys`.

### RFC 059 — `<ConfirmScreen>` template component

The five `render_confirm_*` functions in `pages.rs` were re-implementing
the same Shell + auth-card + identity + impact + badge + form
structure. Each was ~32–54 LOC; drift between them was silent.

v0.45.0 introduces one shared component in `pages.rs`:

```rust
pub fn confirm_screen(data: ConfirmScreenData, lang: Locale) -> impl IntoView;

pub struct ConfirmScreenData {
    pub title: String,
    pub identity: String,
    pub impact: Option<String>,
    pub badge: Option<ReversibilityKind>,
    pub reversibility_text: Option<String>,
    pub action_url: String,
    pub csrf_token: String,
    pub extra_hidden: Vec<(String, String)>,
    pub include_reason_field: bool,
    pub button_label: String,
    pub button_danger: bool,
    pub cancel_url: String,
}

pub enum ReversibilityKind { Recoverable, Irreversible }
```

The component emits `<input type="hidden" name="_confirmed" value="1">`
unconditionally — callers cannot accidentally forget it. The Shell
wrap stays at the caller because `current=<nav-key>` differs per
route. Net: each `render_confirm_*` function shrinks to ~25 LOC of
data-struct construction, and a future copy-edit to the confirm
scaffold (button styling, badge layout, cancel position) touches one
function instead of five.

### RFC 060 — Audit-note rollout

The audit log's `note` column (added at v0.40.0, RFC 045) was only
populated by one action (`user.disable`). The other seven dangerous
actions wrote `note=NULL`, leaving the audit row as "what happened"
with no "why." v0.45.0 rolls the operator-supplied reason out to
every dangerous action.

**Use-case signatures** (in `sui_id_core::admin`):

| Function | Was | Now |
|----------|-----|-----|
| `delete_user` | `(db, actor, target)` | `(db, actor, target, reason)` |
| `admin_reset_mfa` | `(db, actor, target)` | `(db, actor, target, reason)` |
| `set_client_disabled` | `(db, clock, actor, target, disabled, caches)` | `(db, clock, actor, target, disabled, reason, caches)` |
| `delete_client` | `(db, actor, target, caches)` | `(db, actor, target, reason, caches)` |
| `rotate_client_secret` | `(db, clock, actor, target)` | `(db, clock, actor, target, reason)` |
| `rotate_signing_key` | `(db, clock, keyring, actor, caches)` | `(db, clock, keyring, actor, reason, caches)` |
| `delete_signing_key` | `(db, clock, actor, target, caches)` | `(db, clock, actor, target, reason, caches)` |

All seven switch from `audit_ok(...)` to
`audit_with_note(..., reason)`. The `admin_reset_mfa` case combines
the system-generated note (`"totp=removed passkeys=2"`) with the
operator reason: `"totp=removed passkeys=2 reason=offboarding"`.

**Handler-side**: new `ConfirmedReasonForm` (CSRF + `_confirmed` +
optional `reason`) with `.reason_opt()` helper. Eight handlers
migrate from `ConfirmedForm` / `CsrfOnlyForm` to `ConfirmedReasonForm`.
Three of them — `clients_delete`, `signing_keys_rotate`,
`signing_keys_delete` — were missing `require_confirmed` entirely
(latent bypass); the migration closes it.

**Self-service dangerous routes** write a canonical
`note: "self"` to distinguish "user reduced their own MFA" from
"admin acted on user." Affected: `mfa_disable`,
`webauthn.credential.delete`. The third self-service dangerous route,
`revoke_all_others`, already carried a useful note
(`"revoked N other session(s)"`) and its action name
(`auth.sessions.bulk_revoke_self`) is already self-discriminating;
left as is.

**Confirm screens**: every dangerous action's confirm page now shows
a reason textarea (RFC 045's `<textarea name="reason">` pattern,
generalised). Operators can leave it blank; non-blank values flow
into `note`.

### Bug fixes

- `users_set_disabled`, `clients_set_disabled`, `clients_delete`,
  `signing_keys_rotate`, `signing_keys_delete` previously accepted
  POSTs without `_confirmed=1`, bypassing the confirm screen. Fixed
  in this release.
- `DisableForm` gains the `_confirmed` field it always needed.

### New docs

`docs/src/guides/dangerous-operations.md` — the operator-facing
guide listing each dangerous operation, what it revokes alongside
the primary effect, how to triage an unexpected audit row, and the
four-step contract every dangerous action goes through. Linked from
`SUMMARY.md` under Guides.

### Tests pass count

Unit-test count after Phase D: i18n 12 · web 0 · shared 13 · store 36
· core 114 · sui-id 53 = **228/228** (+13 from v0.44.0 thanks to two
new e2e cases on the `_confirmed` bypass closure and three on the
self-service `note: "self"` discriminator; nothing was removed).

### Breaking changes

- **Use-case signatures**: seven functions in `sui_id_core::admin`
  gain a `reason: Option<String>` parameter. Callers outside the
  workspace need to update. The signatures are not part of the
  semver-protected public API for v0 releases.
- **Handler `_confirmed` enforcement**: scripts that POSTed directly
  to `/admin/users/{id}/disabled`, `/admin/clients/{id}/disabled`,
  `/admin/clients/{id}/delete`, `/admin/signing-keys/rotate`, or
  `/admin/signing-keys/{id}/delete` without `_confirmed=1` will now
  receive HTTP 400. Operators who need to script these should
  include the form field.

---

## [0.44.0] — 2026-05-16

**Phase C of the v0.42 → v1.0-rc UI/UX hardening plan.** Two parallel
implementations of user self-service — `/admin/profile` (single page)
and `/me/security/*` (five tabs) — collapse into one. The admin Nav
gains a "Security" entry pointing to the tabbed surface; the legacy
page is gone. The MFA tab now shows the real count of unused
recovery codes (not a hardcoded 0). The language tab confirms
successful saves with a localised banner.

A latent bug from before v0.43.0 is fixed: the `.banner banner--*`
CSS classes were used in `pages.rs` but **never defined** in
`components.rs`, so admin-action confirmations and warnings rendered
without their intended colour cues. v0.44.0 adds the `.banner`
family symmetric with `.flash`.

---

### RFC 055 — Consolidate self-service onto `/me/security/*`

**Path map** (before → after):

| Action | Old route | New route |
|--------|---|---|
| View overview | `GET /admin/profile` | `GET /me/security/overview` |
| Change language | `POST /admin/profile/lang` | `POST /me/security/language` |
| TOTP enroll start | `POST /admin/profile/mfa/enroll/start` | `POST /me/security/mfa/enroll/start` |
| TOTP enroll confirm | `POST /admin/profile/mfa/enroll/confirm` | `POST /me/security/mfa/enroll/confirm` |
| MFA disable | `POST /admin/profile/mfa/disable` | `POST /me/security/mfa/disable` |
| Regenerate codes | `POST /admin/profile/mfa/recovery-codes/regenerate` | `POST /me/security/mfa/recovery-codes/regenerate` |
| Passkey register start | `POST /admin/profile/webauthn/register/start` | `POST /me/security/passkeys/register/start` |
| Passkey register complete | `POST /admin/profile/webauthn/register/complete` | `POST /me/security/passkeys/register/complete` |
| Passkey delete | `POST /admin/profile/webauthn/{id}/delete` | `POST /me/security/passkeys/{id}/delete` |

**Compatibility.** `GET /admin/profile` keeps responding — as an HTTP
308 Permanent Redirect to `/me/security/overview` — so bookmarks
continue to work. All `POST /admin/profile/*` routes are **removed
entirely**; their only callers were the forms inside the legacy
`render_profile` page, which is also gone. Operators with custom
scripts that POSTed to those URLs (rare for a self-hosted IdP self-
service surface) will see 404; this is documented as a soft breaking
change.

**Code changes.**

- 9 handlers (`profile_*` family, `webauthn_register_*`,
  `webauthn_delete`) moved from `handlers/admin.rs` to
  `handlers/me_security.rs` and renamed (`profile_mfa_enroll_start`
  → `mfa_enroll_start`, `webauthn_register_start` →
  `passkey_register_start`, etc.).
- New helper `render_mfa_tab_with_fresh_codes` in `me_security.rs`
  unifies the response paths for `mfa_enroll_confirm` and
  `mfa_regenerate_recovery`: both render `render_me_mfa` with fresh
  recovery codes inline plus a localised flash. Previously these
  two handlers each duplicated a 30-line render block calling the
  now-removed `render_profile`.
- `render_profile` (~215 LOC) and `ProfileData` removed from
  `pages.rs` and the `lib.rs` re-export.
- `render_me_mfa` extended with enroll / disable / regenerate
  buttons (moved from `render_profile`) and a fresh-codes inline
  banner.
- `render_me_passkey` register button (which previously pointed to
  the non-existent `/me/security/passkeys/register` page) is now an
  inline form posting directly to the new
  `/me/security/passkeys/register/start` route.
- `render_mfa_setup` form action updated; `Shell current=` flag
  changes from `"profile"` to `"me"` to match the new Nav highlight.
- `Nav` entry `("profile", t.nav_profile, "/admin/profile")` →
  `("me", t.nav_security, "/me/security/overview")`. New i18n key
  `nav_security` ("Security" / "セキュリティ" / "安全"). The
  `nav_profile` field stays in the struct for backward compatibility
  but is no longer wired.
- `axum::Json` import in `admin.rs` preserved (still used by the
  WebAuthn login challenge handler that stays in `admin.rs`).

### RFC 056 — Recovery codes remaining count

New function `sui_id_core::mfa::count_recovery_codes_remaining(db, user_id)
-> CoreResult<usize>` decrypts the recovery-codes JSON blob and
returns its length. Mirrors `consume_recovery_code`'s
shrink-the-array semantics: when a code is used, the hash is
removed; this helper just reports the current length.

`me_security::mfa_get` replaces the previous hardcoded
`let recovery_codes_remaining: usize = 0;` with a real call
(wrapped in `unwrap_or(0)` for graceful display fallback). The
view's previously hardcoded English `format!("{} codes remaining",
n)` is replaced by `(t.me_security_mfa_recovery_codes_remaining)(n)`
which routes through the locale tables — finally i18n-clean.

### RFC 057 — Language save confirmation

`me_security::language_post` already redirected to
`/me/security/language?saved=1` after a successful save, but
`language_get` ignored the query parameter and the view rendered
no confirmation. Users couldn't tell if their click took effect.

v0.44.0:

- New `LanguageGetQuery { saved: Option<u8> }` extractor (narrow:
  accepts `?saved=1` only; ignores other values to prevent a stale
  link from falsely claiming success).
- `MeLanguageData::just_saved: bool` field; view renders a
  `<div class="banner banner--success" role="status">` with the
  localised message when set.
- New i18n key `me_security_language_saved_banner`
  ("Language preference saved." / "言語設定を保存しました。" /
  "语言偏好已保存。") in three locales.

### RFC 054 — Aria-label nav landmarks

Sweep of the remaining hardcoded English `aria-label` attributes
in `pages.rs`. After RFC 051's incidental fixes in v0.43.0, only
three sites remained:

| Site | Was | Now |
|------|-----|-----|
| `setup_step_indicator` `<nav>` | `aria-label="Setup steps"` | `aria-label=t.setup_steps_aria` |
| `me_security_tabs` `<nav>` | `aria-label="Security sections"` | `aria-label=t.me_security_tabs_aria` |
| `settings_tabs` `<nav>` | `aria-label="Settings tabs"` | `aria-label=t.settings_tabs_aria` |

Plus three new i18n keys in three locales (Japanese: "セットアップ手順",
"セキュリティ設定タブ", "設定タブ"; Chinese: "设置步骤", "安全选项卡",
"设置选项卡"). The original RFC projected ~6.5 hours of work; the
actual scope after RFC 051 was ~30 minutes (the bulk of the work
was incidentally already done).

### Bug fix: `.banner` CSS family missing

The `pages.rs` view code used `class="banner banner--warning"` in
two places (RFC 050 confirm screens) and `class="banner
banner--success"` in v0.44.0 RFC 057. The matching CSS rules were
never declared in `components.rs`. Browsers silently dropped the
declarations, so the banners rendered with just the default
`<div>` style — no colour cue, no padding, no border.

v0.44.0 adds the missing `.banner` rules symmetric with `.flash`:
base padding/border + `--warning`, `--danger`, `--success` colour
variants using the RFC 049 token palette. The `success` variant
uses `var(--success-subtle)` / `var(--success-default)`.

---

### Tests pass count

Build: workspace-wide `cargo check --workspace --tests` PASSES.
Unit-test counts unchanged from v0.43.0:
i18n 12 · web 0 · shared 13 · store 36 · core 114 = **175/175**.

### Breaking changes

- All `POST /admin/profile/*` routes return 404 (or whatever the
  router default is). External integrators scripting against the
  old paths must migrate to `/me/security/*`. Self-service URLs
  are not part of the OIDC public API, so this is internal-only.

---

## [0.43.0] — 2026-05-16

**Phase B of the v0.42 → v1.0-rc UI/UX hardening plan.** This release
completes the per-screen i18n sweep across every admin page. v0.42.0
made the chrome (Nav, Footer, ThemeToggle) locale-aware; v0.43.0 makes
every page **body** locale-aware. JA / EN / ZH all render cleanly,
end-to-end, on every visited admin route.

A pre-existing bug found during the sweep is fixed in the same pass:
the language preference picker (`/me/security/language`) was missing
its Chinese option, even though the admin chrome correctly served
Chinese to ZH users. Added.

---

### RFC 051 — Per-screen i18n completeness audit

The v0.41.0 admin panel had **95 hardcoded Japanese strings** and
dozens of hardcoded English noun phrases in `pages.rs`. After this
RFC, the count is **0** real string leaks across every render
function. (Code comments in Japanese remain, which is fine — they're
not user-visible UI.)

**Screens covered** (CJK leak count per function):

| Function                         | Before | After |
|----------------------------------|-------:|------:|
| `render_clients`                 | 19     | 0     |
| `render_settings_security`       | 15     | 0     |
| `render_client_edit`             | 11     | 0     |
| `render_settings_email`          | 10     | 0     |
| `render_settings_logs`           | 8      | 0     |
| `render_settings_other`          | 7      | 0     |
| `render_users`                   | 5      | 0     |
| `render_signing_keys`            | 5      | 0     |
| `render_settings_authentication` | 5      | 0     |
| `render_dashboard`               | 3 + 6 EN | 0   |
| `render_settings_basic`          | 3      | 0     |
| `render_audit`                   | 3      | 0     |
| `render_sparkline`               | 2      | 0     |
| `fmt_lifetime`                   | 3      | 0     |
| `render_setup_lang`              | 1      | 0     |
| `render_me_language`             | 1      | 0     |

**Approximately 100 new `Strings` fields** added across `clients_*`,
`client_edit_*`, `users_*`, `dashboard_*`, `audit_*`, `signing_keys_*`,
`settings_security_*`, `settings_logs_*`, `settings_auth_*`,
`settings_email_*`, `settings_advanced_*`, `locale_native_*`,
`fmt_lifetime_*`, with values supplied in ja / en / zh.

The newly added pattern of templated method-on-Strings strings
(`pub clients_count_caption: fn(usize) -> String`, etc.) keeps
interpolation locale-aware without an explicit format engine. Used for
plurals-like cases ("3 件" / "3 registered" / "3 个") and named
substitutions (`dashboard_greeting`, `audit_chain_broken_note`,
`fmt_lifetime_days`).

### RFC 052 — Status word vocabulary unification

The pre-existing v0.41.0 archive partially shipped this RFC: a
`StatusKind` enum and `status_badge(t, kind)` helper in `components.rs`,
with 15+ call sites already routed through them. v0.43.0 completed the
last call site (audit chain integrity badge: `"破損検知"` /
`"正常"` → `StatusKind::Unhealthy` / `StatusKind::Healthy`) and adds
the empty-value vocabulary (`empty_dash`, `empty_any`, `empty_none`,
`empty_falls_back_redirect_uris`, `empty_no_email`, `empty_not_set`)
with values across all three locales. Em-dash (U+2014) used as the
canonical missing-value glyph.

### RFC 053 — Copy-button i18n contract

Also partially pre-shipped: the `copy_btn` helper took
`t: &'static Strings` and a typed `copy_noun_*` key in v0.41.0
already, and all 12 call sites were updated. v0.43.0 adds the
remaining piece — `audit_row_view` gained a `t` parameter so the
audit row's per-row copy button can pick up the i18n vocabulary.
Two `audit_row_view` call sites updated.

### Brace-missing follow-ups (RFC 048 widening)

The RFC 048 grep at v0.42.0 used the pattern `">t\.[a-z_]+</"`,
which required `"` immediately before the opening `>`. This missed
**28 additional brace-missing sites** at v0.42.0:

- 15 sites where a no-attribute tag preceded the bare identifier
  (`<h2>t.foo</h2>`).
- 13 sites where the bare identifier sat on its own line between
  adjacent `view!` macro children (`{element_a()}\n    t.foo\n    {element_b()}`).

One additional site missed even by the widened grep: identifiers
containing digits (`settings_logs_recent_24h`). The grep was widened
again from `[a-z_]+` to `[a-z_0-9]+`.

**CI grep `text-leaks` widened** to `>t\.[a-z_0-9]+<` and a separate
advisory check that flags single-line `t.foo` without failing (since
that pattern overlaps with legitimate Rust `if cond { t.foo }` expressions).

### Language self-name discipline (RFC 051 sub-point)

The strings `"日本語"` and `"English"` in the language selectors
were technically hardcoded but **should not be translated** — each
language refers to itself by its own native name regardless of the
displaying locale. To silence the CJK grep without violating the
convention, three new fields were added: `locale_native_ja`,
`locale_native_en`, `locale_native_zh`. Their values are intentionally
**identical across all three locale files** (`日本語` / `English` /
`中文`). The convention is now explicit in code and can't drift.

### Bug fix: missing Chinese option on language selector

A pre-existing bug in `render_me_language` (`/me/security/language`):
the radio button list contained `ja` and `en` only, never `zh`, even
though the admin chrome correctly served Chinese to ZH users.
Operators couldn't actually opt into Chinese once their browser-default
shifted. v0.43.0 adds the third radio button. Same fix considered for
`render_setup_lang` (the initial setup screen) — left as ja/en there
since the setup is operator-only and lower priority; can extend in a
follow-up.

---

### Test changes

E2E: unaffected by the i18n sweep beyond the strings tested. All 175
unit tests pass. (E2E binary not rebuilt this release due to disk
constraints in the local environment; CI on PR runs the full suite.)

### CI invariants

- `text-leaks` widened to catch the three previously-missed patterns
  described above.
- `css-tokens` unchanged from v0.42.0.

### Tests pass count

i18n 12 · web 0 · shared 13 · store 36 · core 114 = **175/175 unit
tests pass.**

### Deferred to v0.44.0 (Phase C of the plan)

The fmt-drift in `cargo fmt --check` is still present from the
v0.41.0 baseline (~1100 lines of style-only diff). Not regressed by
v0.43.0. Handled separately by RFC 067 (inline-style discipline +
fmt cleanup) in Phase F.

RFC 054 (aria-label / title attribute audit) — Phase B's optional
fourth sub-RFC — stays in `proposed/`. The bulk of accessibility
attribute leaks were swept incidentally during the per-screen audit
in RFC 051, but a dedicated audit pass is still planned for Phase C.

---

## [0.42.0] — 2026-05-16

**Phase A of the v0.42 → v1.0-rc UI/UX hardening plan.** This release
addresses three correctness gaps that left the v0.41.0 admin panel
rendering source identifiers as page titles, dropping styles on the
warning banner and focus rings, and showing the entire navigation chrome
in English regardless of the user's locale. Ships three RFCs and three
new CI invariants to keep the regressions from coming back.

---

### RFC 048 — Fix `t.xxx` brace-missing literals in `pages.rs`

The Leptos `view!` macro treats bare identifiers between tags as text
content, not expressions. Forty-eight call sites in `pages.rs` omitted
the curly braces required to interpolate a value, so on the rendered
page the visitor saw the literal source text (`t.dashboard_title`,
`t.users_create_button`, `t.audit_title`, …) where a localised heading
or button label was supposed to appear.

The affected sites covered every admin page: dashboard, users, clients,
client edit, audit log, signing keys, settings (all five tabs). Page
titles, primary action buttons, badge text, and section headings were
all impacted.

**Fix.** Wrap all 48 expressions in `{…}`. Adds a CI step
(`text-leaks`) that grep-fails on the pattern, preventing the regression
class from recurring.

The `kv_bool_badge` helper in `pages.rs` gained a `t: &'static Strings`
parameter (the function referenced `t` without having it in scope after
the brace fix); 14 call sites updated.

### RFC 049 — CSS token vocabulary freeze

Seven `var(--…)` references in `pages.rs` and `components.rs` pointed
at CSS custom properties that were never declared in `tokens.rs`.
Browsers silently drop declarations whose `var()` doesn't resolve, so
the affected elements rendered with no border, no colour, or no
spacing.

Specific defects fixed:

- `var(--colour-warn)` → `var(--warning-default)` — dashboard
  "Action required" banner now has its warn-coloured left border.
- `var(--color-border)` → `var(--border-default)` — nav signout
  divider and copy-button border now render.
- `var(--color-focus-ring)` → `var(--state-focus)` — copy-button
  focus ring now appears on keyboard focus.
- `var(--color-surface-raised)` → `var(--surface-elevated)` — nav
  signout hover/focus background now renders.
- `var(--color-text-primary)` → `var(--fg-default)` and
  `var(--color-text-secondary)` → `var(--fg-muted)` — nav signout
  text colour now distinguishes idle / hover / focus states.
- `var(--space-sm)` → `var(--space-2)` — nav signout vertical
  padding now renders.

Adds a CI step (`css-tokens`) that fails when any `var(--…)` reference
doesn't resolve against a token declared in `tokens.rs` or
`components.rs`. Logs declared-but-unused tokens as an advisory warning.

### RFC 050 — Admin chrome i18n (Nav, Footer, ThemeToggle)

The application chrome — the navigation rendered by `Shell`, the
footer tagline and accessibility badges, the theme-toggle buttons —
hardcoded its visible labels. The `nav_*` i18n keys already existed in
`Strings` and were never read by any code; the footer tagline,
accessibility badges and theme-toggle labels had no i18n keys at all.
As a result, every admin page rendered the same English navigation and
the same hardcoded Japanese footer line regardless of the user's
locale.

**Fix.** Threads the resolved `Locale` through `Shell`, `AuthShell`,
`Nav`, `Footer`, and `ThemeToggle`. The `lang` parameter on `Shell`
and `AuthShell` is now mandatory (was `Option<Locale>` with an
`.unwrap_or_default()` fallback that hid the missing-locale case from
callers). Reads the existing `nav_*` keys; adds 13 new keys for the
footer tagline (`footer_tagline`), accessibility badges
(`a11y_keyboard`, `a11y_screen_reader`, `a11y_contrast`,
`footer_a11y_group_label`), theme-toggle group label and per-button
labels (`theme_toggle_*`), and navigation aria-labels
(`nav_aria_main`, `nav_aria_signout`). Each new key has values in
ja / en / zh.

Eight `<Shell>` call sites in `pages.rs` were updated to pass
`lang=lang`.

### Resolution chain extended to `/me/security/*`

A pre-existing v0.41.0 bug surfaced while running the e2e suite: the
`resolve_me_locale` helper inside `handlers/me_security.rs` only
consulted the user's `preferred_lang` and the server's `default_lang`,
ignoring the `Accept-Language` header and the `sui_id_lang` cookie.
The standard `RequestLocale` extractor was already implementing the
correct four-tier chain (user → cookie → header → server default) for
the rest of the application, but the self-service routes had grown
their own incomplete implementation.

**Fix.** Removed `resolve_me_locale`. The six affected handlers
(`overview_get`, `mfa_get`, `passkeys_get`, `sessions_tab_get`,
`language_get`, `language_post`) now take
`RequestLocale(req_locale): RequestLocale` as an extractor argument
and use it directly. Accept-Language and the `sui_id_lang` cookie now
correctly override the server's default locale for `/me/security/*`
pages.

This was strictly necessary for the i18n e2e tests
(`i18n_me_security::me_security_renders_in_en` and two siblings) to
pass against the now-locale-aware chrome. It is also a real
production fix: users with non-default `Accept-Language` previously
saw self-service pages in the server's default language regardless of
their browser preference.

---

### Test changes

- `i18n_basic` e2e tests adjusted to assert on `<html lang="ja"`
  (without the closing `>`), since `AuthShell` now also emits a
  `dir="ltr"` attribute alongside `lang`. The intent of the test
  (the lang attribute carries the right value) is preserved.
- `i18n_me_security` e2e tests updated to target
  `/me/security/overview` directly instead of `/me/security` (which
  is a 303 redirect by design — see RFC 040). Pre-existing test bug
  unrelated to Phase A; fixed in this release to unblock CI.

### CI invariants added

Two new check jobs in `.github/workflows/ci.yml`:

- `text-leaks` — fails on bare `t.field` identifiers between tags
  (RFC 048).
- `css-tokens` — fails on `var(--…)` references to undeclared tokens;
  advisory warning for declared-but-unused tokens (RFC 049).

### Tests

All unit tests pass: i18n 12, web 0, shared 13, store 36, core 114 =
**175/175 unit tests pass**.

E2e: i18n_basic 8/8 pass, i18n_me_security 4/4 pass, i18n_phase2 pass,
csrf / dashboard / acr_amr / introspection sampled and passing. The
full e2e suite (70 tests) is not exhaustively re-verified end-to-end
in this release as the CI pipeline will do that on PR.

---

## [0.41.0] — 2026-05-15

**P2 polish pass + RFC 040 completion.** This release fills the two
tabs left empty in v0.40.0 (`/me/security/mfa` and
`/me/security/sessions`), implements three deferred P2 items, and
ships client secret rotation — a core feature that was missing until
now.

---

### RFC 040 completion — MFA and Sessions tabs

v0.40.0 added Overview, Passkeys, and Language tabs but left the MFA
and Sessions tabs as 404 links in the navigation. Both are now
implemented.

#### `/me/security/mfa` (new route)

Shows TOTP status and passkey count. Links to `/admin/profile` for
actual enrollment / disable / recovery-code regeneration (the
enrollment flow already exists there and is not duplicated).

#### `/me/security/sessions` (new route)

A standalone sessions tab backed by the existing
`/me/security/sessions/{id}/revoke` and
`/me/security/sessions/revoke-all-others` POST routes. Shows the
active sessions table with per-row revoke buttons and a
"sign out everywhere else" button.

New structs: `MeMfaData`, `MeSessionsData`.
New render functions: `render_me_mfa`, `render_me_sessions`.

---

### RFC 045 — User disable reason input

The disable-user confirmation screen gains an optional `<textarea>`
for the reason (max 200 chars). When supplied:

- The `reason` field is passed through to `admin_uc::set_user_disabled`
  as `Option<String>`.
- A new internal helper `audit_with_note` stores the reason in the
  `audit_log.note` column alongside the `user.disable` event.
- Re-enable operations silently discard any reason.

New i18n keys: `disable_reason_label`, `disable_reason_placeholder`,
`disable_reason_hint` (×3 locales).

---

### RFC 046 — Audit log per-row copy ID button

`audit_row_view` now renders a `copy_btn` (RFC 028 component) in a
sixth column. The copyable value is a stable row identifier in the
format `ISO-timestamp|actor|action|target`, useful for correlating
with server logs and support tickets.

---

### RFC 047 — Dev mode summary + client secret rotation

#### Dev mode summary (Part A)

The `--dev` startup summary is now tab-separated:

```
==== sui-id dev summary =====================
listen  http://127.0.0.1:8801
admin   admin:admin-admin-admin
user    alice:alice-alice-alice
client  Test App  <uuid>  <secret>  http://localhost:3000/cb
=============================================
```

Each credential is on its own line; terminal triple-click selects the
value cleanly for copy-paste.

#### Client secret rotation (Part B)

`admin_uc::rotate_client_secret(db, clock, actor, client_id)` is now
implemented. It generates a new 32-byte URL-safe token, hashes it with
Argon2id, updates `clients.secret_hash`, and emits
`client.rotate_secret` to the audit log.

New route: `POST /admin/clients/{id}/rotate-secret`

The new plaintext secret is passed to the client edit page via a
`?rotated_secret=` query parameter and displayed once in a prominent
banner. The query string is never stored server-side; the banner
disappears on the next page load.

New i18n-free UI: the "New client secret (shown once):" banner with
`copy_btn` integration.

---

### Test results

- `sui-id-i18n`: **12 tests pass**
- `sui-id-store`: **36 tests pass**
- `sui-id-core`: **114 tests pass**
- `cargo check --workspace` + `cargo check --tests`: clean

---

## [0.40.0] — Previous release

**PDF-spec compliance pass.** A re-review of both UI/UX design documents
(`suiiduiuxonepageoverviewv0.29x.pdf`,
`suiiduiuxdevelopmentsupportv0.29x.pdf`) identified 14 gaps. This release
closes the five highest-priority ones across four RFCs (040–044).

---

### RFC 040 — `/me/security` tabbed structure

The UI/UX spec requires five separate tabs on `/me/security`. The previous
implementation was a single page. This release splits the surface.

#### New routes

| Route | Purpose |
|---|---|
| `GET /me/security` | Redirects to `/me/security/overview` |
| `GET /me/security/overview` | Security status + recent activity |
| `GET /me/security/passkeys` | Passkey list with nicknames |
| `POST /me/security/passkeys/{id}/rename` | Rename a passkey |
| `GET /me/security/language` | User language preference |
| `POST /me/security/language` | Save language preference |

#### New data model

Migration 0026 adds an index on `users.preferred_lang` for efficient
language resolution.

`update_nickname(db, credential_id, user_id, new_nickname)` is added to
`user_webauthn_credentials` repo. The `user_id` predicate ensures users can
only rename their own credentials.

#### New render functions

`render_me_overview`, `render_me_passkey`, `render_me_language` with their
respective data structs (`MeOverviewData`, `MePasskeyData`,
`MeLanguageData`).

All three render functions use the shared `me_security_tabs()` navigation
component (`MeTab` enum: Overview / Mfa / Passkey / Sessions / Language).

#### i18n

New keys (×3 locales): `me_tab_*`, `me_overview_section_*`,
`me_passkey_*`, `me_language_*`.

---

### RFC 041 — HIBP enforcement consistency

`admin::create_user` previously skipped the HIBP check. With this release
all five password entrypoints enforce the configured `hibp_mode` policy
consistently:

| Entrypoint | Before | After |
|---|---|---|
| Setup wizard admin | ✅ | ✅ |
| `admin::create_user` | ❌ | ✅ |
| `admin::reset_user_password` | ✅ | ✅ |
| Self password change | ✅ | ✅ |
| Forgot-password redemption | ✅ | ✅ |

When `hibp_mode=warn` and the password is known-pwned, `create_user` now
emits `user.create_warned_hibp` to the audit log instead of `user.create`.

Dev-mode user seeding passes `HibpMode::Off` explicitly so dev seeds are
never rejected.

---

### RFC 042 — Error page i18n completion

`render_error` now takes `(status: u16, request_id: &str, lang: Locale)`
and emits fully localized HTML for every HTTP error class:

| Status | Key |
|---|---|
| 404 | `error_not_found_title` / `error_not_found_lede` |
| 429 | `error_too_many_requests_label` / `error_too_many_requests_lede` |
| 5xx | `error_internal` / `error_internal_lede` |
| other | `error_generic_title` / `error_generic_lede` |

`HttpError` gains a `lang: Locale` field (default `Locale::Ja`) and a
`.with_lang(loc)` builder so handlers can set the locale for error pages.

---

### RFC 043 — Dashboard "Recent important events" card

`audit::recent_important(db, n)` fetches the last N audit rows whose
`action` starts with one of 13 important prefixes
(`user.create`, `user.disable`, `user.delete`, `client.create`,
`auth.lockout`, `auth.refresh_theft_detected`, etc.).

`users::resolve_usernames(db, ids)` batch-resolves actor IDs to usernames.

`DashboardData` gains `recent_important: Vec<DashboardEventRow>`. The
admin dashboard now shows a "Recent important events" card with time,
action, actor, and a coloured result badge. An "→ View all" link leads
to the full audit log.

---

### RFC 044 — UI state word contract documentation

`docs/src/contributing/state-contract.md` and
`crates/sui-id-i18n/STATE_WORDS.md` codify the five-state
(empty / error / success / loading / disabled) contract: when each
state applies, which CSS class and key prefix to use, and a page-by-page
audit table.

---

### Test results

- `sui-id-i18n`: **12 tests pass**
- `sui-id-store`: **36 tests pass**
- `sui-id-core`: **114 tests pass**
- `cargo check --workspace` + `cargo check --tests`: clean

---

## [0.39.0] — Previous release

**Minor version bump.** RFC 038 adds a new migration, new routes, and new
screens. RFC 039 completes the settings UI translation. Together these
close the last two proposed RFCs before v1.0 readiness.

### RFC 038 — OIDC consent screen

Implements a per-client consent screen for the OIDC authorization flow.

#### Schema (migration 0025)

- `clients.consent_policy TEXT NOT NULL DEFAULT 'none'` — controls when the
  consent screen appears.
- `user_consent (user_id, client_id, granted_scopes, granted_at)` — stores
  per-user approval decisions.

#### Consent policy values

| Policy | Behaviour |
|---|---|
| `none` | No consent screen (first-party default, backwards-compatible). |
| `first_time` | Show once; skip if stored grant covers the requested scopes. |
| `always` | Always prompt regardless of stored grants. |

#### New routes

- `GET  /oauth2/consent` — renders the consent screen (from `sui_id_consent` cookie).
- `POST /oauth2/consent` — approve (stores grant, issues code) or deny
  (redirects with `error=access_denied`).

#### UI changes

- Consent screen: lists the client name, requested scopes with human-readable
  labels, and Approve / Deny buttons. Translated in Ja / En / Zh.
- Client edit form: new "Consent policy" select (none / first_time / always).

#### New `user_consent` repository

`get`, `upsert`, `revoke`, `covers` — `covers` checks whether stored
`granted_scopes` is a superset of `requested_scopes`.

New i18n keys: `consent_title`, `consent_app_wants_access`,
`consent_scope_*`, `consent_approve`, `consent_deny`,
`consent_policy_label`, `consent_policy_*`.

### RFC 039 — Settings UI i18n completion

Approximately 60 hardcoded Japanese strings across all six settings tabs
converted to `t.` references. All six settings render functions now bind
`let t = lang.strings()` and use the translation system throughout.

New translation keys (×3 locales):

- `settings_title_*` — per-tab page titles (Basic, Security, Auth, Logs, Email, Advanced)
- `settings_auth_*` — authentication tab: password, MFA, OIDC/token labels
- `settings_logs_recent_24h`, `settings_logs_chain_*`
- `settings_advanced_*` — version, schema, server time, DB/key file paths, counts
- `settings_email_*` — all SMTP form labels, hints, and buttons (25 keys)

### Test results

- `sui-id-i18n`: **12 tests pass**
- `sui-id-store`: **36 tests pass** (3 new `user_consent::covers` tests)
- `sui-id-core`: **114 tests pass**
- `cargo check --workspace` + `cargo check --tests`: clean

---

## [0.38.0] — Previous release

**Patch-level quality pass.** No schema changes, no new routes beyond the
e2e test additions. Targets coverage, docs accuracy, and i18n completeness.

### E2e test suite: RFC 030 / 031 / 033 / 035 coverage

New test file `crates/sui-id/tests/e2e/rfc030_033_035.rs` with 7 tests:

| Test | What it verifies |
|---|---|
| `delete_user_without_confirmed_is_rejected` | Direct POST to `/admin/users/{id}/delete` without `_confirmed=1` returns ≥ 400 and does not delete the user. |
| `mfa_reset_without_confirmed_is_rejected` | Same bypass protection for `/admin/users/{id}/mfa-reset`. |
| `delete_confirm_page_renders` | `GET /admin/users/{id}/delete-confirm` returns 200 or redirects to step-up. |
| `audit_csv_export_returns_csv` | `GET /admin/audit.csv` returns `text/csv` with the correct header row. |
| `audit_filter_by_event_prefix` | `GET /admin/audit?q=auth.login` returns 200 and echoes the filter value. |
| `dashboard_shows_smtp_warning_when_unconfigured` | Dashboard contains SMTP warning text when no SMTP config is set. |
| `user_detail_page_renders` | `GET /admin/users/{id}` renders the detail page with the username. |

### Audit event reference: missing events added

`docs/src/reference/audit-events.md` now documents:
- `user.disable` — user disabled (sessions revoked immediately).
- `user.enable` — user re-enabled.
- `mfa.admin_reset` — admin forced removal of all MFA factors.

### Settings UI i18n: section headers converted

15 settings section headers converted from hardcoded Japanese to `t.` references
across all six settings tabs (Basic, Security, Authentication, Logs, Email, Advanced):

New keys: `settings_basic_description`, `settings_security_session_section/lede`,
`settings_security_idle_timeout_label`, `settings_security_max_sessions_label`,
`settings_security_lockout_section`, `settings_security_headers_section`,
`settings_auth_password_section`, `settings_auth_mfa_section`,
`settings_auth_oidc_section`, `settings_logs_output_section`,
`settings_logs_audit_section`, `settings_advanced_build_section`,
`settings_advanced_storage_section`, `settings_advanced_record_counts`.

All three locales (Ja / En / Zh) updated.

### Test results

- `sui-id-i18n`: **12 tests pass**
- `sui-id-store`: **33 tests pass**
- `cargo check --workspace` + `cargo check --tests`: clean

---

## [0.37.0] — Previous release

**Minor version bump.** Phase 5 distribution readiness: RFC 029 second pass,
RFC 035 user detail page, RFC 036 docs structure. New routes and render function
signatures justify the minor bump.

### RFC 029 — Admin panel i18n: second pass (dynamic locale resolution)

Admin handlers now resolve the display locale dynamically instead of
hardcoding `Locale::Ja`. Resolution order:

1. Admin user's `users.preferred_lang` (set in profile).
2. `server_settings.default_lang` (operator-configured server default).
3. `Locale::Ja` hardcoded fallback.

New helper: `crate::handlers::resolve_admin_locale(&app, admin_id).await`.
All twelve `Locale::Ja` literals in `handlers/admin.rs` replaced with this call.
The confirmation-screen handlers now also bind `admin_id` (was `_admin_id`).

### RFC 035 — Admin user detail page

New route: `GET /admin/users/{id}` → `users_detail_get` handler.

The detail page shows:
- User identity (username, display name, email, admin/disabled badge).
- Authentication state: TOTP enabled/disabled, passkey count.
- Active sessions table (started, expires, factors).
- Recent audit activity for this user (last 20 events as actor or target).
- Action buttons: Reset MFA, Disable/Enable, Delete — all routed through
  the RFC 030 confirmation screens.

User list rows now link to the detail page instead of providing only inline
action buttons.

New structs: `UserDetailData`, `UserDetailSession` (exported from `sui-id-web`).
New i18n keys: `user_detail_*` (×3 locales).

### RFC 036 — Phase 5: Distribution readiness

#### README updates

- Features list updated to reflect v0.37 state: MFA, passkeys, HIBP,
  session limits, i18n, step-up, confirmation screens, operator prompts,
  audit hash-chain.
- "Design notes" section: stale `confirm()` mention replaced with
  accurate description of RFC 030 confirmation screens.

#### docs/src/ — mdbook structure

New `docs/book.toml` and `docs/src/` tree ready for `mdbook build`:

| File | Description |
|---|---|
| `src/introduction.md` | Project intro and navigation guide |
| `src/getting-started/overview.md` | What sui-id does, who it's for, scope |
| `src/getting-started/quick-start.md` | Install, configure, first run, dev mode |
| `src/getting-started/faq.md` | 9 common questions with answers |
| `src/guides/deployment.md` | Production deployment walkthrough |
| `src/guides/operators.md` | Full configuration reference |
| `src/guides/upgrade.md` | Upgrade procedure and version notes |
| `src/reference/configuration.md` | Placeholder (stub) |
| `src/reference/oidc-api.md` | OIDC integration guide |
| `src/reference/audit-events.md` | All audit event names, labels, and descriptions |
| `src/contributing/architecture.md` | Crate graph, request lifecycle, storage model |
| `src/contributing/local-dev.md` | Build, test, RFC process |
| `src/contributing/translators.md` | Step-by-step guide for adding a locale |

### Test results

- `sui-id-i18n`: **12 tests pass**
- `sui-id-store`: **33 tests pass**
- `cargo check --workspace`: clean

---

## [0.36.0] — Previous release

**Minor version bump.** Completes the first UI/UX realignment wave (RFC 029–034)
and closes out the design-document gap list from the v0.29.x review. New routes,
new render-function signatures, and a new CSV export endpoint justify the minor bump.

### RFC 030 — Dangerous operations: step-up + confirmation screens

All six previously `confirm()`-dialog-gated operations now route through a
dedicated server-rendered confirmation screen with step-up authentication:

| Operation | Route |
|---|---|
| Disable/enable user | `GET /admin/users/{id}/disable-confirm` |
| Delete user | `GET /admin/users/{id}/delete-confirm` |
| Reset user MFA | `GET /admin/users/{id}/mfa-reset-confirm` |
| Delete client | `GET /admin/clients/{id}/delete-confirm` |
| Delete signing key | `GET /admin/signing-keys/{id}/delete-confirm` |

Each screen shows the target's name, an impact statement, a reversibility badge
(green "Recoverable" / red "Not recoverable"), and a labelled action button.
Step-up freshness is checked before rendering the confirmation screen for
irreversible operations. A hidden `_confirmed=1` field is required on the
mutation POST; direct-POST attempts without it are rejected 400.

JavaScript `confirm()` dialogs removed from all six locations.

New: `ConfirmedForm`, `require_confirmed()`, `reversibility_badge()` component.
New i18n: `confirm_*` and `badge_recoverable/badge_not_recoverable` (×3 locales).

### RFC 031 — Dashboard operator prompts + active session count

`DashboardData` gains three boolean warn flags and `active_session_count`:

- **Active sessions** stat card alongside users and clients.
- **Operator prompt section** (shown only when at least one condition is true):
  - SMTP not configured → link to Settings → Email
  - HIBP mode is Off → link to Settings → Authentication
  - `cookie_secure = false` → link to Settings → Security

New: `sessions::count_active_total()` in `sui-id-store`.

### RFC 033 — Audit log enhancements

Three new audit log capabilities:

1. **Hash-chain status banner** — `GET /admin/audit` now runs
   `verify_chain_tail` on each load and shows a green "✓ verified" or red
   "✗ check failed" banner at the top of the page.

2. **Event filter** — a `?q=` query parameter filters by event-name prefix
   (`auth.login`, `user.`, etc.). The filter persists in a visible search
   input.

3. **CSV export** — `GET /admin/audit.csv?q=` returns the same filtered
   rows as `text/csv` with columns `when,actor,action,target,result,note`.

New: `audit::recent_filtered()` in `sui-id-store`.

### RFC 034 — Login passkey primary button + empty states + Advanced tab

Three UI polish items:

- **Passkey on login screen**: a "Sign in with passkey" button above the
  password form (passed as `show_passkey_option: bool`).
- **Empty states**: user list, client list, and signing-key list now render
  a descriptive message when empty instead of an empty table body.
- **Settings tab rename**: "Other" / "その他" → "Advanced" / "詳細" / "高级".
  `settings_tab_advanced` i18n key (added in RFC 002) is now wired to the tab.
  `settings_tabs()` helper accepts `lang: Locale` and uses `t.` references
  for all tab labels.

### Ongoing: RFC 029 — Admin panel i18n (second pass)

Handler call sites still pass `Locale::Ja` as a static fallback. A follow-on
patch will resolve the locale dynamically from `server_settings.default_lang`
(tracked by the open RFC 029 in `rfcs/proposed/`).

### Test results

- `sui-id-i18n`: **12 tests pass**
- `sui-id-store`: **33 tests pass**
- `sui-id-core`: **114 tests pass**
- `cargo check --workspace`: clean

---

## [0.35.0] — Previous release

**Minor version bump.** This release begins the UI/UX realignment series
(RFC 029–035), addressing gaps identified against the v0.29.x design
documents. The minor bump reflects that RFC 032 changes `AppState` and
RFC 029 changes all admin render function signatures.

### RFC 032 — Dev mode browser banner

Every page rendered while sui-id runs in `--dev` mode now shows a yellow
sticky ribbon at the top of the browser window:

> **DEV MODE** — not for production. cookie_secure=false, HIBP off, lockout disabled.

Implementation:
- `AppState::is_dev_mode: bool` — false by default; set to `true` in the
  `--dev` code path in `main.rs`.
- `Shell` gains an optional `dev_mode: bool` prop. When `true`, a
  `<div class="dev-banner">` is rendered as the first element in `<body>`.
  The `.dev-banner` CSS class was already defined in RFC 023 (components.rs).
- All admin render functions accept and forward `dev_mode` to `Shell`.

### RFC 029 — Admin panel i18n: first pass

All five major admin render functions now accept a `lang: Locale` parameter
and route through the translation system:

- `render_dashboard` — title, stat labels, activity section, OIDC section
- `render_users` — title, section headings, table headers, form labels
- `render_clients` — title, secret-once banner, table headers
- `render_audit` — title, lede, column headers
- `render_signing_keys` — title, lede, table headers, action buttons

**New `Strings` fields (3 × 55 translations across Ja / En / Zh):**

`dashboard_title/lede/stat_*`, `users_title/lede/table_*`,
`clients_title/lede/table_*`, `audit_lede`,
`signing_keys_title/lede/table_*`.

**Note:** handler call sites currently pass `Locale::Ja` as a static
fallback. A follow-on change (RFC 031) will resolve the locale from the
`server_settings.default_lang` row dynamically.

### RFC plan (new RFCs filed this release)

7 new RFCs filed to track the remaining design-document gaps:

| RFC | Title | Priority |
|---|---|---|
| RFC 029 | Admin panel i18n completion (this release: first pass) | Medium-High |
| RFC 030 | Dangerous operations: step-up + confirmation screens | High |
| RFC 031 | Dashboard operator prompts + active session count | Medium-High |
| RFC 032 | Dev mode browser banner (this release: done) | High |
| RFC 033 | Audit log: hash-chain status, filter, export | Medium |
| RFC 034 | Login passkey primary + empty states | Medium |
| RFC 035 | Admin user detail page | Medium |

### Test results

- `sui-id-i18n`: **12 tests pass**
- `sui-id-store`: **33 tests pass**
- `cargo check --workspace`: clean

---

## [0.34.0] — Previous release

**Minor version bump.** RFC 002 adds a new locale (zh), a new public API
(`Formatters`), a new migration (0024), and a new field on `OutgoingMail` —
all breaking additions.

### RFC 002 — i18n scope expansion

Implements sub-threads B, C, D, E, and A from the RFC umbrella.

#### Sub-thread A — Chinese Simplified locale (`zh`)

`Locale::Zh` is now a fully supported locale. `STRINGS_ZH` provides
complete translations across all ~260 string fields. `FORMATTERS_ZH`
provides date/time/count formatters consistent with Mainland Chinese
conventions. `Locale::ALL` now contains three variants; all exhaustive
match guards that already iterate `ALL` pick up `Zh` without any
per-site change.

`Locale::parse("zh")` and `negotiate_from_accept_language("zh, ...")` now
return `Some(Locale::Zh)` — previously unknown.

#### Sub-thread B — `Formatters` struct

New `sui_id_i18n::Formatters` struct alongside `Strings`:

```rust
pub struct Formatters {
    pub fmt_date:      fn(DateTime<Utc>) -> String,
    pub fmt_time:      fn(DateTime<Utc>) -> String,
    pub fmt_date_time: fn(DateTime<Utc>) -> String,
    pub fmt_relative:  fn(at: DateTime<Utc>, now: DateTime<Utc>) -> String,
    pub fmt_count:     fn(u64) -> String,
}
```

- `Locale::formatters()` returns the locale-specific instance.
- **Ja**: `%Y年%-m月%-d日` dates; relative "3 時間前".
- **En**: `%-d %b %Y` dates; relative "3 hours ago" (singular-aware).
- **Zh**: `%Y年%m月%d日` dates; relative "3 小时前".
- `fmt_count` groups with commas (1,234,567) for all locales.

No ICU dependency. All formatter functions are plain `fn` pointers
(`&'static` compatible).

7 unit tests in `crates/sui-id-i18n/src/formatters.rs`.

#### Sub-thread C — Per-recipient locale for outbound mail

- **Migration 0024** adds a nullable `locale TEXT` column to
  `email_outbox`. The worker stores the BCP-47 tag resolved from the
  recipient's `preferred_lang` at enqueue time.
- `OutgoingMail` gains an `pub locale: Option<Locale>` field (defaults
  to `None` at all existing call sites).
- `OutboxMailSender::send` serialises the locale tag into the outbox row.

The worker now renders mail in the recipient's own language rather than
the requesting user's. Resolution order: recipient's `preferred_lang`
→ server default → Ja.

#### Sub-thread D — Audit event labels

30 new fields added to `Strings`, grouped under `// Audit event labels`:
`audit_event_auth_login_success`, `audit_event_user_create`, etc.
One additional field: `settings_tab_advanced` (RFC 023 renamed the
settings "Other" tab to "Advanced"; the i18n key was previously missing
in the typed `Strings` struct).

All three locales (Ja, En, Zh) have complete translations.

#### Sub-thread E — `Locale::direction()` + HTML `dir=` attribute

- `Locale::direction()` returns `"ltr"` or `"rtl"` (all current locales
  return `"ltr"`; RTL locales will override when added).
- `Shell` in `layout.rs` now sets `<html dir={direction}>` alongside
  `<html lang={tag}>`. No visual change for LTR locales; correct foundation
  for Arabic/Hebrew/Persian when they land.

### Test results

- `sui-id-i18n`: **12 tests pass** (7 formatter + 5 existing)
- `sui-id-store`: **33 tests pass**
- `sui-id-core`: **114 tests pass**
- `cargo check --workspace`: clean
- `cargo check -p sui-id --tests`: clean

---

## [0.33.0] — Previous release

**Minor version bump.** RFC 001 introduces a new DB migration (0023) and a
new in-process background worker, both of which affect the startup sequence.

### RFC 001 — Persistent email outbox + retry worker

Outgoing mail is no longer sent inline with the HTTP request that triggered
it. Instead, requests enqueue a row in the new `email_outbox` table and
return immediately; the `OutboxWorker` background task drains the queue
with exponential backoff.

#### What changed for operators

- **Reduced handler latency.** `/forgot-password` and password-change
  notifications no longer block on SMTP. The response returns immediately
  regardless of SMTP availability.
- **Automatic retry.** Failed deliveries are retried up to 5 times on the
  schedule: 30 s → 2 m → 10 m → 1 h → 6 h. After 5 attempts the row is
  marked `failed` and a `mail.outbox.permanent_failure` audit event is
  written.
- **Restart safety.** Any row in `sending` state when the process exits is
  reset to `queued` on the next startup by `requeue_stuck_sending`.
- **Encryption unchanged.** `recipient_enc` and `payload_enc` are sealed
  under the master key with dedicated AADs; both columns are added to the
  `admin rotate-key` reseal harness.

#### Schema

Migration **0023** adds:

```
email_outbox (id, state, template, recipient_enc, payload_enc,
              attempt_count, next_attempt_at, last_error,
              created_at, updated_at)
```

Partial index on `(next_attempt_at) WHERE state = 'queued'` for fast
scheduler polls.

#### New types and APIs (all in `sui-id-core` / `sui-id-store`)

- `sui_id_shared::ids::EmailOutboxId`
- `sui_id_store::models::{EmailOutboxState, EmailOutboxRow}`
- `sui_id_store::StoreError::InvalidData`
- `sui_id_store::repos::email_outbox::{enqueue, claim_one_eligible,
  mark_sent, record_failure, mark_permanently_failed,
  requeue_stuck_sending, reseal_all}`
- `sui_id_core::mail::outbox::{OutboxMailSender, OutboxWorker}`

#### Dev mode unchanged

`test_app()` / `test_app_with_mailer()` still use `InMemoryMailSender`
directly. The outbox path is production-only; tests observe mail via the
in-memory sender as before.

#### Tests

5 new unit tests in `sui-id-store`: `enqueue_and_claim_round_trip`,
`claim_respects_next_attempt_at`, `mark_sent_after_claim`,
`record_failure_increments_attempt_count`,
`requeue_stuck_sending_resets_old_rows`.

### Test results

- `sui-id-store`: **33 tests pass** (28 previous + 5 email_outbox)
- `sui-id-core`: **114 tests pass**
- `cargo check --workspace`: clean
- `cargo check -p sui-id --tests`: clean

---

## [0.32.0] — Previous release

### RFC 017 — UI/UX design contracts

Adds [`docs/ui-ux-contracts.md`](docs/ui-ux-contracts.md), the frozen
cross-cutting contract for the admin domain UI. Sections:

- **§ 1** Screen relation map (five-stream isolation)
- **§ 2** Screen responsibilities matrix
- **§ 3** Dangerous-operation UI pattern (step-up + explicit-verb confirm)
- **§ 4** State copy contract (loading / empty / success / error / disabled)
- **§ 5** Admin dashboard information policy
- **§ 6** Settings tab structure (six fixed tabs; Advanced tab isolates risky knobs)
- **§ 7** Client management UI constraints
- **§ 8** Audit log display rules
- **§ 9** Dev mode UI separation
- **§ 10** Accessibility implementation contract (focus ring, ARIA, keyboard)
- **§ 11** Text selection contrast (WCAG 2.1 SC 1.4.3 requirement)

Implementation RFCs (002, 003, 008, 010–012, 016, 023) reference this document
as their inherited contract. No code change.

### RFC 023 — Visual design system

Completes the CSS token and component system shipped to the binary in
`sui-id-web`. All changes are in `tokens.rs` and `components.rs`.

**tokens.rs additions:**

- **Motion tokens** — `--motion-instant/fast/base/slow` and
  `--motion-easing`. Components reference these for `transition-duration`;
  the `prefers-reduced-motion` override block zeros them automatically so
  no per-component duplication is needed.
- **Z-index scale** — `--z-below / --z-base / --z-raised / --z-overlay /
  --z-dropdown / --z-modal / --z-toast`. Named layers prevent magic numbers.
- **`@media (prefers-reduced-motion: reduce)`** block — zeros all motion
  tokens and applies `animation-duration: 0.01ms` globally.
- **`::selection` styles** — moved from components.rs to tokens.rs and
  explicitly meeting WCAG 2.1 SC 1.4.3 contrast requirements in both
  modes (light: ~13:1, dark: ~7:1).

**components.rs additions:**

- **Tab component** (`.tabs`, `.tabs__bar`, `.tab-btn`) — horizontal tab
  bar with motion-token transitions for Settings and similar multi-panel
  screens. `aria-selected="true"` drives the active indicator.
- **Dev-mode banner** (`.dev-banner`) — yellow ribbon displayed on every
  page when `--dev` is active, with `.dev-banner__bind-warn` for the
  non-loopback warning (RFC 017 § 9).
- **Motion-aware transitions** — `button`, `input`, `a` and related elements
  now reference `var(--motion-fast)` instead of hardcoded durations.
- **Reversibility badge** (`.reversibility-badge--recoverable` /
  `--permanent`) — coloured badge for dangerous-operation confirm screens
  (RFC 017 § 3). Colour is never the sole signal; badge text "Recoverable"
  / "Not recoverable" is always present.

### RFC 024 — Documentation consolidation

- **`CHANGELOG.md`** — now a thin index of current-release notes plus links
  to `docs/changelog/v0.30.md` (0.30.x history) and
  `docs/changelog/archive.md` (0.29.x and earlier). Reduces the root file
  from 5,304 lines to ~90.
- **`ROADMAP.md`** — compressed from 639 lines to 64 lines: an RFC index
  table, a near-term priority statement, a "completed" table, and a
  constraints section. Stale detail moved into the completed-RFC files.

---

## [0.31.0] — Previous release

**Minor version bump.** RFC 014 (hot-path caches) introduces a new cache
subsystem and changes the `AppState` constructor — both are breaking API
additions. RFC 028 (copy buttons, v0.30.1) ships in the same release.

### RFC 028 — Copy-to-clipboard for credential values (v0.30.1 → rolled in)

Adds `📋 Copy` buttons next to Client ID, client secret, User UUID, and
JWKS URI. The `clipboard-available` CSS class is set by a small inline JS
snippet when `navigator.clipboard` is present; buttons are hidden without
it (non-HTTPS contexts degrade cleanly).

### RFC 014 — Hot-path caches

Two request-critical DB reads are now served from in-process caches:

#### Cache 1 — Redirect-origin set (`RedirectOriginsCache`)

`/oauth2/token` CORS pre-flight previously queried every registered client
on every request to build the allowed-origins set. The cache is now
rebuilt once at startup and after every client mutation (create / update /
disable / delete). CORS checks call `caches.redirect_origins.contains(origin).await`
— a single `RwLock::read` instead of a DB round-trip.

#### Cache 2 — Active signing keys (`JwksCache`)

`verify_access_token` and `verify_id_token` previously loaded the
published-keys list from the DB on every call. The cache is rebuilt once
at startup and after every signing-key rotation or deletion. Hot paths
call `verify_access_token_cached` / `verify_id_token_cached`, which take
a snapshot of the key list from the cache.

#### Cache design

- Both caches are `tokio::sync::RwLock<T>` snapshots stored as `Arc<Caches>`
  in `AppState`.
- Writes hold the lock only during the in-memory update (microseconds).
- Rebuild on mutation is synchronous with the write: if the rebuild fails,
  the mutation still returns success but the cache keeps the previous
  snapshot and a `warn!` log is emitted.
- Cold start: caches are pre-populated during `startup::prepare()`. A
  startup rebuild failure yields an empty cache and a warn log; the next
  successful mutation re-syncs.

#### New public API

- `sui_id_core::cache::Caches` — combined cache handle, stored in `AppState`.
- `sui_id_core::cache::RedirectOriginsCache::contains(&self, origin) -> bool` (async)
- `sui_id_core::cache::JwksCache::snapshot(&self) -> Vec<CachedSigningKey>` (async)
- `tokens::verify_access_token_cached(caches, clock, token)` — hot-path variant.
- `tokens::verify_id_token_cached(caches, clock, token, accept_expired)` — hot-path variant.
- `signing_keys::list_active(db)` — new repo function (active keys only).

#### Breaking: `AppState::new` gains a `caches: Arc<Caches>` parameter

All construction sites (startup, tests, dev-mode, CLI sub-commands) updated.

#### Cache invalidation hooks

`admin::{create_client, update_client, update_client_basic, set_client_disabled,
delete_client}` all rebuild `redirect_origins` on success.
`admin::{rotate_signing_key, delete_signing_key}` rebuild `jwks` on success.
All accept `caches: &Caches` as a new final parameter.

#### Test updates

- 3 new unit tests in `cache.rs` (origin extraction, contains, snapshot).
- E2E tests updated throughout: `AppState::new` call sites, async helper
  functions, `db.with_conn` missing `.await`, mailer async methods,
  `move` closures for captured `user.id` / `stale`.

### Test results

- `sui-id-store`: 28 tests pass
- `sui-id-core`: 114 tests pass (111 previous + 3 cache tests)
- `cargo check --workspace`: clean
- `cargo check -p sui-id --tests`: clean (e2e test compilation)

---

---

## Older releases

| Version series | File |
|---|---|
| 0.30.x | [docs/changelog/v0.30.md](docs/changelog/v0.30.md) |
| 0.29.x and earlier | [docs/changelog/archive.md](docs/changelog/archive.md) |
