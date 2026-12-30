# Upgrade guide

## General procedure

1. **Back up** before upgrading:
   ```bash
   sui-id backup create --config sui-id.toml --to sui-id-pre-upgrade.tar
   ```
   Do not use `cp`: the database runs in WAL mode, so a copy of the
   `.sqlite` file can miss committed data.

2. **Stop** the running instance (SIGTERM; sui-id finishes in-flight requests
   before exiting).

3. **Replace** the binary with the new version.

4. **Preview**, with the new binary, before starting it:
   ```bash
   sui-id upgrade preview --config sui-id.toml
   ```
   Read which migrations it lists, and confirm it reports `Nothing was
   changed.` It opens nothing for writing, needs no master key, and prints
   the same refusal line startup would if the database is not one this
   build can use, so you learn that here rather than from a service that
   will not start.

5. **Start** the new binary. Migrations run automatically on startup. If a
   migration will actually run, starting also takes an automatic snapshot
   of the database first (RFC 142 stage 5) — see "The pre-migration
   snapshot" below. Check stderr for any migration errors.

6. **Verify** — open the admin console and confirm the version shown in
   System → About this server.

## Migration behaviour

sui-id runs database migrations forward-only on startup. There is no
`down` migration. The schema version is recorded in the database, and each
migration runs once.

**You can upgrade straight to the current release from any earlier
one.** No upgrade has to pass through an intermediate version first,
however far behind you are — skip as many releases as you like in one
step. Before every release, a database populated at every schema version
this project has ever shipped is brought forward to that release and
checked to still hold its data, unchanged.

What that covers is the records the database keeps for you: accounts and
their two-factor authentication enrolments, credentials, clients, signing keys, scope
definitions, server and SMTP settings, consents, federation providers
and links, and revoked tokens. Short-lived state — an authorization code
or a WebAuthn ceremony in flight — is not covered, and some upgrades
discard it. Configuration-file keys and CLI flags can also change
between releases; the `CHANGELOG` records those, and is worth reading
before upgrading across more than one or two of them.

## Version-specific notes

### v0.102.x

**What else you may notice:**

- The audit log, the user detail page, and the dashboard's recent-events card now show a
  label beside every event's code, and the account or app it concerns, in your language.
- A person's own activity list shows a label and an outcome only — no event code, no note.
- An audit row's `result` is now always `ok`, `denied`, or `failure` (`token.introspect` keeps
  `active`/`inactive`). The retired spellings `fail` and `error` are no longer written; a row
  recorded under either before this release still reads correctly — nothing is rewritten.
- **If you alert or count by the raw `result` value** (not by event name) **for any of these
  events, check your query:** `auth.login.failure`, `auth.lockout`, `auth.mfa.failure`,
  `auth.mfa.lockout`, `auth.step_up.failure`, `auth.step_up.session_revoked`, and
  `auth.refresh.theft_detected` now record `denied` where they recorded `ok`;
  `settings.pending_change.binding_failed`, `auth.password.reset_throttled`, and a refused
  `auth.email.change_requested`/`user.email_change_requested`/`auth.email.verification_requested`
  now record `denied` where they recorded `failure`; `auth.federation.signin.upstream_failure` now
  records `failure` (it recorded `fail` or `denied`); `audit.chain.verification_failed` now
  records `failure` (it recorded `error`). A query or alert keyed on the event name alone needs no
  change.
- `auth.password.changed_self` now carries `hibp=warned` or `hibp=unavailable` when a breach check
  applied, the same note `auth.password.reset_completed` already carries.
- A session's sign-in method is described in your language everywhere now, not in raw English
  words (`0.101.0` showed `fed` or `password + TOTP` on some pages). A session that signed in
  through a directory (LDAP) password and then added a second factor now also correctly reads as
  a directory sign-in wherever a session's method is described, rather than a plain password one.
- The audit log offers *Next* and *Previous* only when there are events in that direction. A filter
  that matches nothing now says "No audit events match." instead of "No audit events yet."
- **If you run with `cookie_secure = true`:** every cookie sui-id sets now carries the
  `__Host-` prefix. Everybody signs in once more right after the upgrade; a form left open
  across the upgrade is not saved, and the sign-in page says so. A reverse proxy that adds a
  `Domain` attribute to sui-id's cookies, or rewrites their path or name, must stop doing
  so — with it in place, nobody can sign in. A script or integration that reads one of
  sui-id's cookies by name needs its new, prefixed name.
- A `POST` to a console form is now refused, as a cross-site request, when it comes from a
  page on another host that embeds or links to one of sui-id's own forms.
- **Dev mode only:** `sui-id dev --db PATH` used to delete any pre-existing file at `PATH`
  without checking it first. It now refuses and leaves the file alone unless `dev` itself made
  it (an empty file is still accepted). If you pointed `--db` at a file you did not create with
  `dev`, choose another path or delete it yourself before restarting.
- A failure to read the audit log's own hash chain used to be silently treated as an empty
  log; it is now refused, with its own message (see
  [When the audit log cannot be written](operators/logging-and-audit.md#when-the-audit-log-cannot-be-written)).
  You would only see this if the database was already corrupt.
- The language lists on the account page and on a user's page no longer offer Simplified
  Chinese, whose translation has not yet been reviewed by a native speaker. Anyone who chose
  it keeps it.
- Signing a person out now needs their own browser: an app that sends no ID token to
  `/oauth2/logout` is asked to confirm first, rather than being signed out at once.
- **If your app calls `/oauth2/logout` from its own server, or in a hidden frame, instead of
  sending the person's browser there, it no longer ends their session.** Send the browser to
  the address instead, as the integrator's guide has always said to.

There is no migration.

### v0.101.x

See the [`0.101.0` CHANGELOG
entry](https://github.com/nabbisen/sui-id/blob/0.101.0/CHANGELOG.md#01010--2026-12-27).

1. **If you copied the backup crontab from the deployment guide, check that
   your backups exist.** The guide split each line with `\`. Cron does not join
   lines, so those jobs never made a backup. List what is there, with dates:
   ```bash
   sudo -u sui-id ls -l /var/backups/sui-id
   ```
   If there is no recent file, copy the jobs again from the [corrected
   section](deployment.md#9-backups), and make a backup by hand before you upgrade.
2. **After the upgrade, run `backup verify` on your newest backup.** It checks
   more than it did, so a backup that passed before can fail now:
   ```bash
   sudo -u sui-id sui-id backup verify --from <newest-backup-file>
   ```
   Add `--decrypt` for an encrypted one. If it fails, that file cannot be
   restored: make a new backup now, and verify that one.
3. **If `[log] file` is set together with `format = "json"`, standard output
   and the file are both JSON now.** Before, setting `file` made both of them
   plain text. Anything that reads either as plain text, such as a `grep` or a
   log shipper, needs to change with it.
4. **If you have to go back to `0.100.0`, restore the backup first and replace
   the binary second.** See [Rollback](#rollback).

**What else you may notice:**

- Every sign-in now lasts 12 hours, including a directory or federated one
  with no second factor, which previously lasted 24. A session already open
  when you upgrade keeps the end it already had.
- The three OAuth 2.0 endpoints (`/oauth2/token`, `/oauth2/revoke`,
  `/oauth2/introspect`) answer a malformed request with a JSON error body
  instead of a bare HTTP status.
- Disabling or enabling an app, rotating its secret, and rotating the
  signing key each go through a confirm screen now.

There is no migration.

### v0.100.x

See the [`0.100.0` CHANGELOG
entry](https://github.com/nabbisen/sui-id/blob/0.100.0/CHANGELOG.md#01000--2026-12-22).

**Every admin or auditor account needs two-factor authentication to use the
admin console.** On the version you are upgrading from, *Overview →
Dashboard* warns about an administrator account with none, but not an
auditor account: check *Users* instead, where the *MFA* column shows `Off`
for an account with none; open any such account's own page and check its
*Access role* — an account whose role is *Auditor* needs two-factor
authentication too. Such an account can still sign in after upgrading, but
every console page and command — local, directory, and federated alike —
refuses it, landing it on its own account page to set up two-factor
authentication first. Ask the account's holder to set it up, on their own
account page, before or immediately after upgrading, so they are not locked
out of the admin console.

**The setup wizard asks only for the administrator account** (welcome →
admin → done). The server's default language and its HIBP breach-password
check moved out of the wizard; set them under *System → General* and
*Sign-in → Sign-in settings* after setup, once two-factor authentication is
set up. The wizard's done page, and `sui-id setup`'s printout, send the new
administrator to set up two-factor authentication rather than to the admin
console directly — the console stays closed to that account too, until it
does.

**What else you may notice:**

- Several `/metrics` counters and gauges, and the admin console's dashboard
  active-session count, start reporting what they name; an alert built on
  one of them can start to fire. See the
  [monitoring guide](operators/monitoring.md).
- Error pages follow the account's own language (or a browser preference)
  rather than Japanese, whatever the server's default.
- A message is refused instead of queued when outgoing mail is not set up.

Migration `0064` drops `server_settings.first_run_session_id`, the column
migration `0063` added for the setup-wizard steps this release removes; it
held no data of yours, only in-flight wizard state. There is nothing to do
about it.

### v0.99.x

See the [`0.99.0` CHANGELOG
entry](https://github.com/nabbisen/sui-id/blob/0.99.0/CHANGELOG.md#0990--2026-12-12).

**`/metrics` with `metrics_listen_addr` set.** If your config sets both
`metrics_enabled = true` and a non-empty `metrics_listen_addr`, `/metrics`
is served only on that address; the main listener answers 404, even with a
valid token. Point your scraper at `metrics_listen_addr`.
`metrics_listen_addr` must be an `IP:port` (not a hostname) and must not
overlap `listen_addr`; a value that is not an `IP:port`, or that overlaps
`listen_addr`, stops startup (`config check` and `serve` both exit 1,
naming the setting).

**`[[user_sources]]` timeouts must be at least 1.** A `connect_timeout_secs`
or `search_timeout_secs` of `0` stops startup (`config check` and `serve`
both exit 1, naming the setting).

**`/oauth2/register` is rate-limited**, 10 requests a minute per client
address, the same as sign-in.

**A fresh proof is required before lengthening the idle timeout, raising or
removing the session cap, or lowering the password minimum**, through a
confirmation screen that names what changes; tightening any of them saves
at once. For the thirteen gated actions the CHANGELOG lists (client,
signing-key, two-factor, passkey, session, email-server and address
changes), a proof that lapses between opening the page and saving stops
the save. A client's edit page saves all three of its parts together or
none of them, so the *"some fields were saved"* messages are gone.

### v0.98.x

See the [`0.98.1` CHANGELOG
entry](https://github.com/nabbisen/sui-id/blob/0.98.1/CHANGELOG.md#0981--2026-12-09).

**An administrator is now asked for a fresh proof before changing a user's
role, and before creating or editing a client in the console**, once five
minutes have passed since their last proof — the same step-up page every
other gated action already uses. If a proof lapses partway through creating
or saving a client, the form keeps everything already typed and offers a
link to the proof page in a new tab, so confirming does not cost that typed
work; most other gated actions still redirect instead. Saving a client's edit
now lands on that client's own page, not the list. An auditor who opens a
client's edit page now sees the client's read-only page instead.

**The migration** (`0063_rfc156_first_run_session.sql`) adds one nullable
column, `first_run_session_id`, to `server_settings` — an `ADD COLUMN`, not
a rebuild. On an upgraded deployment this column starts `NULL`, so the
setup wizard's language and breach-check steps redirect to the console page
where each setting lives (`/admin/settings/basic` and
`/admin/settings/authentication`) from their first request after the
upgrade.

See the [`0.98.0` CHANGELOG
entry](https://github.com/nabbisen/sui-id/blob/0.98.0/CHANGELOG.md#0980--2026-12-08).

**An account with no second factor is now asked to step up with a
first-factor proof before a sensitive action, where it previously went
through unchallenged.** If your administrators or users do not have a
second factor enrolled, the next time one of them disables or deletes
a user, deletes an OAuth client, deletes a signing key, or performs any
other step-up-gated action more than five minutes after signing in,
they will see the step-up page ask for a proof instead of proceeding
immediately: a password, for a local or directory account; one button
per linked identity provider, for a federated account (signed in
through an external identity provider) — clicking it sends them to
that provider once, the same way signing in does, and brings them back
already stepped up. Enrolling a second factor (from Account →
Security) does not remove this step — an account with a second factor
is still stepped up, now with that factor instead. It changes what the
step-up page asks for, not whether it asks.

**The migration** (`0062_rfc154_federated_step_up_attempt.sql`) rebuilds
`federation_login_attempt` to add the columns a step-up re-authentication
needs. Existing rows are kept, carried over as `sign_in` attempts; no
table references this one by foreign key, so the rebuild needs no
foreign-key handling; and a sign-in already in progress at the upgrade
is unaffected — every column it had keeps its value.

### v0.97.x

See the [`0.97.1` CHANGELOG
entry](https://github.com/nabbisen/sui-id/blob/0.97.1/CHANGELOG.md#0971--2026-12-06).

**From this release, a password-reset link is sent only to a verified
address.** No existing address is verified yet — nothing before this
release ever set that — so until a person verifies theirs, from their
account page, reset by email does not reach them; your
administrator-issued recovery link (RFC 103) is the way back in during
that window. Verifying needs mail too: a server without SMTP configured
has no reset by email either way, verified or not. Once an address is
verified, `email_verified` is `true` for it, so an application that
requires that claim starts admitting that person. Directory (LDAP)
accounts are unaffected — they never received reset links, and their
address is the directory's, never something sui-id verifies.

**If you back up or restore with the master key in `SUI_ID_MASTER_KEY`
rather than a key file:** `backup create` now requires `--encrypt` in
that case, and `backup restore` checks the key that will be in effect
against the restored database's own sentinel before writing anything,
refusing on a mismatch. See the [CLI reference](../reference/cli.md#backup-restore)
and the [operator's guide](operators/master-key.md#backing-up-and-restoring-when-the-key-lives-in-sui_id_master_key).

**You, or an administrator, can now change the email address on an
account.** From **Account → Security**, request a new address; a
confirmation link goes to it, and (when the account had an address
already) a notice goes to the old one too, so a change you didn't make
is visible there. The address does not move until the link is
confirmed, and confirming is always your own act, signed in, even when
an administrator started the request on your behalf. An administrator
starts the same flow from a user's own page, for correcting an
address on the person's behalf — a mistyped one, say — which the
person then confirms (directory accounts are excluded, the same as
verification). Confirming revokes any outstanding password-reset or
verification link for the account — each was issued for an address the
account no longer has, or is about to not have. Starting the change
yourself asks you to step up if you have a second factor, or, if you
don't, to re-enter your current password first — an account that
signs in through an external identity provider and has no second
factor cannot start it this way at all (an administrator can still
start it on that account's behalf).

**Three migrations, `0059`, `0060` and `0061`.** `0059` creates
`retired_usernames`, which starts empty: a name released from a
renamed-away or deleted user's row. `0060` adds one column to `users`,
`email_verified_address`, and creates `email_verification_tokens`, also
starting empty. `0061` creates `email_change_requests`, also starting
empty. None touches existing data.

**If you have rotated the master key before:** rotations made before
`0.97.0` never touched five columns — a pending settings change, a
federation provider's client secret, and three federation sign-in
tables — so each can still hold a row sealed under an older key than
your database's current one. The first rotation you run on `0.97.0`
re-seals a row written since your last rotation normally, same as any
other column; a row written before your last rotation is still sealed
under the key that rotation replaced, so nothing could open it, and this
first rotation deletes it instead — each of the three
federation sign-in tables and the pending settings change is naturally
short-lived, so nothing is lost that any caller could still act on.
The federation provider's client secret is handled differently:
rotation never touches it at all; restart the server after rotating,
and it re-seals itself from its configured environment variable. See
the [operator's guide](operators/master-key.md#rotating-the-master-key).

**If a sign-in, consent, or account-selection form ever appeared to
go nowhere, in a browser that applies `form-action` to the redirects
after a form (Chromium-based browsers among them):** that is fixed.
Those browsers apply sui-id's `form-action 'self'` header to the
entire redirect chain following a form submission, not just its first
hop, and so silently stopped a chain that was on its way to the
client application's own address. Nothing to configure: the exits
affected now answer with a brief "Continuing to {application}" page
that moves on by itself, with a visible link for a browser that does
not; `form-action 'self'` itself is unchanged. See the [operator's
guide](operators/http-hardening.md#security-headers).

### v0.96.x

See the [`0.96.0` CHANGELOG
entry](https://github.com/nabbisen/sui-id/blob/0.96.0/CHANGELOG.md#0960--2026-12-01).

**Three migrations, `0056`, `0057` and `0058`.** The first start of the new
version runs all three. `0056` stores a sign-in time on every session, code
and refresh token, and ends the empty scope list's old meaning. `0057`
adds where that sign-in time came from, backfilled from each
session's own recorded factors. `0058` drops `is_active` and `rotated_at`
from `signing_keys`: which key signs is derived from each key's own age
from now on, never stored, so there is nothing to backfill. Before
upgrading, see what `0056` will change:

```sql
-- Apps with no scope in their list; each will be given an explicit one:
SELECT id, name FROM clients WHERE trim(allowed_scopes, ' ' || char(9, 10, 13)) = '';
-- Refresh tokens that will be revoked, because no sign-in time was recorded:
SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NULL;
```

**For the operator:**

- each app with an empty list is given `openid`, then every other
  scope this deployment defines, by name. That is wider than a new
  app's default (`profile` and `email`), so that no relying party that
  worked before is refused. Narrow it on the app's page if it should
  allow less;
- each such app gets one audit record, `client.scope_list.made_explicit`,
  naming the list it was given;
- every refresh token active before the upgrade is revoked, and every
  authorization code is deleted. One audit record,
  `auth.tokens.ended_at_upgrade`, gives both counts.

**For a relying party's developer:**

- the first refresh after the upgrade gets `invalid_grant`. Send the
  user through a normal sign-in, as for any revoked refresh token;
- from then on, every ID token carries `auth_time`: when the user last
  presented a credential to sui-id. For a federated sign-in, it is the
  provider's own `auth_time` when it sends one, and otherwise the
  moment sui-id accepted its answer. A refresh repeats the original
  value, never a later one;
- a scope the app's page does not list is refused with `invalid_scope`,
  as before. What changes is that no app is left with an empty list
  that accepted any scope.

**Also in `0.96.x`, for a relying party's developer (RFC 152 D1-D3):**

- `prompt=login` always sends the user through sign-in again, even if
  their session is already fresh. `max_age=N` does the same once
  `N` seconds have passed since they last signed in; `max_age=0` does
  it on every request. Either way, the ID token that follows carries
  an `auth_time` at or after the moment the request was made.
- `prompt=none` never shows a page: no session is `login_required`;
  a fresh sign-in `prompt=login`/`max_age` needs but doesn't have is
  also `login_required`; consent the app's policy would otherwise
  show is `consent_required`.
- `prompt=consent` shows the consent screen unconditionally, even
  under a policy that would otherwise skip it.
- `id_token_hint` is verified and checked against whoever actually
  signs in: a token that doesn't verify is `invalid_request`; one
  for a different user is `login_required`. It is never itself used
  to sign anyone in.
- `request` and `request_uri` are refused with `request_not_supported`
  and `request_uri_not_supported`; `claims` is refused with
  `invalid_request`. All three were silently ignored before.
- signing in again in the same browser ends whatever session that
  browser held, under any account — never two sessions at once.
- **A federated sign-in can now satisfy `prompt=login` and `max_age`**
  (RFC 152 D2): sui-id asks the provider for a fresh sign-in
  (`prompt=login`, `max_age=0`) and checks the `auth_time` it sends
  back. A provider that ignores the request, or sends no `auth_time`
  at all, cannot satisfy it — its users must sign in another way when
  a relying party asks for a fresh one.
- **`prompt=select_account`** shows a choice between continuing with
  the signed-in account and signing in as someone else, before
  consent (RFC 152 D3). Combined with `prompt=login`, *Continue*
  re-authenticates that same account rather than minting a plain
  confirmation; a different account signing in instead is shown the
  choice again, for the new account.
- **`/oauth2/userinfo` returns `preferred_username` and `name` only
  when the granted scope includes `profile`** (RFC 152 D4), as
  `0.95.0`'s notes announced. If your app shows a name, request
  `profile`. **The sui-id administrator must also allow `profile` on
  your app's page**: a scope the app does not allow is refused with
  `invalid_scope`.
- **Discovery gains `claims_supported`** (every claim an ID token or
  userinfo can carry) and three `*_parameter_supported` fields, all
  `false` (RFC 152 D6).

**For the operator, on `0.96.x`:**

- **Allow `profile` on each app that shows a name** (RFC 152 D4).
  `preferred_username` and `name` now come from userinfo only under
  `profile`. A relying party that adds `profile` to its request is
  refused until the app's page allows it. The console does not show
  what scopes an app requests at runtime, so ask each app's
  maintainer which of them show names.
- **Check each federation provider** (RFC 152 D2). When a relying
  party asks for a fresh sign-in, sui-id now asks the provider for one
  (`prompt=login`, `max_age=0`), and needs `auth_time` in its ID token
  to confirm it. A provider that ignores the request, or sends no
  `auth_time`, still works for ordinary sign-ins. Its users cannot meet
  a fresh-sign-in request through it, and are asked to sign in another
  way. To check a provider, read its documentation, or sign in through
  it with `prompt=login` added and look for `auth_time` in the ID token.
- **Rotating a signing key no longer makes it sign at once** (RFC 152
  D5). The new key is published in JWKS immediately and starts signing
  five minutes later, so relying parties have time to fetch it. The
  current key keeps signing until then. Only a retired key can be
  deleted. The signing-keys page shows each key's state, and deleting
  a retired key first says until when the tokens it signed may still
  be valid.

### v0.95.x

**No migration, and no configuration change.** The database's schema is
the same as `0.94.0`'s.

**The audit CSV export is fixed.** Treat any audit CSV exported before
this release with care: do not open one in a spreadsheet with formulas
enabled, and do not trust its rows over the console's own audit log. See
the [`0.95.0` CHANGELOG
entry](https://github.com/nabbisen/sui-id/blob/0.95.0/CHANGELOG.md#0950--2026-11-28).

**The console is rebuilt** (RFC 149). What moved:

- the grouped sidebar replaces the flat row and *Settings*;
- *apps*, not *clients*;
- lists page 50 at a time;
- the breach check can be changed on *Sign-in settings*.

**The *Confidential client* box now works.** An app created with the box
unchecked is public. **An app created on an earlier release with the box
unchecked is confidential**, because the box did not work then, and an
app's type cannot be changed afterwards. Its type shows in the *Type*
column of *Applications → Apps*. If one there was meant to be public,
create a new app with the box unchecked, move the relying party to it,
then disable the old one.

**Planned for `0.96.0`, so that relying parties can prepare:**

- userinfo will return `name` and `preferred_username` only when the
  access token's scope includes `profile`;
- two people act on it: the relying party's developer requests `profile`
  if the app shows names, and the sui-id administrator allows `profile`
  on that app's page.

### v0.94.x

**Three migrations run**: `0053`, `0054` and `0055`. Starting takes an
automatic pre-migration snapshot first, beside the database file (see
"The pre-migration snapshot" below).

**`admin master-key rotate` now requires an old-key custody choice.**
Without `--retain-backup-until <RFC3339_INSTANT> --custody-reference
<TEXT>` or `--discard-backup-once-verified --verification-reference
<TEXT>`, it is a usage error (exit 2):

> refusing to rotate: no old-key custody choice was given -- every
> rotation requires one
>
> The operator must choose exactly one of:
>   --retain-backup-until \<RFC3339_INSTANT\> --custody-reference \<TEXT\>
>   --discard-backup-once-verified --verification-reference \<TEXT\>

**A script that rotates the master key must add one of those two
flag pairs**, or it will start failing on this version.

**A rotation, and now a restore, refuse while sui-id is running
against the same database** — the server, or any other sui-id
command — naming `<key_file>.rotation-lock`:

> Error: refusing to rotate: sui-id is running -- the server, or
> another sui-id command -- and has this database open
> (`<key_file>.rotation-lock`). Stop it, then rotate.

> Error: refusing to restore: sui-id is running -- the server, or
> another sui-id command -- and has this database open
> (`<key_file>.rotation-lock`). Stop it, then restore.

- **Stop the server first**, for either command.
- **Never delete `<key_file>.rotation-lock`.** It is permanent and
  empty; removing it while sui-id is running would silently drop this
  guard.
- **Upgrade every sui-id process that uses this database before
  rotating or restoring with `0.94.0` or later** — the server, and any
  script or timer that runs `sui-id` commands. A version older than
  `0.94.0` takes no lock, so a rotation or a restore cannot see that it
  is running.

**New commands**: `admin master-key backup remove
--confirm-retired-or-reencrypted` settles a kept pre-rotation backup
and removes it; `admin master-key backup renew --until <INSTANT>
--custody-reference <TEXT>` moves one's review date forward. A
`--retain-backup-until` backup past its review date is reported at
every start and beside `rotate --check`, until renewed or removed.

**No action needed:**
- **The password minimum** is a setting now (*Authentication* tab). It
  stays 12 after the upgrade until an administrator raises it.
- **Token introspection** now answers inactive for a disabled or
  deleted user's unexpired access token, matching `/oauth2/userinfo` —
  see the `0.94.0` CHANGELOG's *Security* entry. Anyone running a
  resource server that relies on introspection should read it.

**Configuration**: unchanged since `0.93.1` — no `Config` field was
added, removed, or retyped.

**For anyone building against the crates** (measured by diffing every
`pub` item under each crate's `src/` between the `0.93.1` tag and this
release). At least:
- `sui-id`'s `KeyFileOps` trait gained a required `lock_shared`
  method, and `LockGuard` dropped its lifetime parameter (now
  `Send + Sync`, boxed, with no lifetime tied to the adapter that
  created it) — an external implementation of either must be updated.
- `sui_id_core::errors::CoreError` gained `PasswordTooShort`/
  `PasswordTooLong`, replacing a `BadRequest(String)` the password
  policy used to return.
- `sui_id_i18n::Strings` changed the type of three existing fields
  (`reset_password_new_hint`, `password_change_new_hint`,
  `setup_admin_password_hint`) from `&'static str` to
  `fn(usize) -> String`, and gained five new fields — a struct literal
  built against the old shape will not compile.
- `sui_id_store::StoreError` gained `PasswordMinLenOutOfRange`.
- `sui_id_web::SettingsAuthenticationData` gained four new fields.
- Beyond those five: `sui-id`'s and `sui_id_store`'s own master-key
  rotation types were renamed and reshaped as RFC 100 landed
  (`RotateKeyFilesError` → `RotateError`, `BackupDisposition` moved to
  `sui_id_store::master_key_rotation::RotationDisposition`,
  `RotateReport`'s type alias removed in favour of a `RotateOutcome`
  struct, among others) — anyone building against the rotation API
  directly should diff `crates/sui-id/src/runtime/key_adapter.rs` and
  `crates/sui-id-store/src/commands.rs`'s rotation items between the
  two tags rather than rely on this summary for that surface.

### v0.93.x

**One migration runs, `0052_master_key_sentinel`.** Starting takes an
automatic pre-migration snapshot first, beside the database file (see
"The pre-migration snapshot" below).

**The master key is now checked at every start.** A key that does not
open the existing database is refused:

> the master key in `<path>` (fingerprint `<fp>`) does not open this
> database, whose sentinel was written under fingerprint `<fp>`;
> restore the matching key file, or set SUI_ID_MASTER_KEY to it.

and so is a missing key file over existing data, instead of a new key
being generated:

> no master key file at `<path>`, but this database holds data sealed
> under a master key (fingerprint `<fp>`). Generating a new key would
> make it unreadable. Restore the key file.

The first start after upgrading writes the sentinel. An operator who
has kept the right key file notices nothing; one who hasn't is refused
at start, which is the point.

**The command line is grouped by task** (RFC 148); every earlier form
still works and prints a one-line notice naming its new form — for
example `restore` → `backup restore`, `admin unlock-user` → `admin user
unlock`, `admin issue-recovery-link` → `admin user recovery-link`.
**A usage error (an unknown option, or a missing required value) now
exits with status 2, not 1** — a script that tells a usage error from a
real failure by the exit code must change to test for 2. `sui-id init`
writes a starting configuration (`--production` for the production
template).

**No configuration change.**

**Federation.** A federation provider whose DNS answer carries more
than 8 addresses, up to 32, now passes *Check and enable*. Google's
signing-key host answers with 16.
**A recovery link is now refused for a user linked to a federation
provider, and password sign-in refuses such a user** (RFC 103 T10). If
you issued a recovery link to a federated user before this release,
check the audit log for `user.recovery_link.issued`: that user may hold
a local password.

For anyone building against the crates:

- `sui-id-i18n`: `Strings::confirm_delete_federation_provider_impact`
  is replaced by `confirm_delete_federation_provider_impact_zero` and
  `_suffix`; many fields were added (a federation refusal's own
  sentence, and the unlink page's sign-in-method and follow-up text).
- `sui-id-store`: `RecoveryTarget` gained `has_federation_link`;
  `RecoveryRefusal` gained `TargetFederated`.
- `sui-id-web`: `ConfirmScreenData` gained `impact_count` and
  `impact_link` (new `CountedImpact`/`ImpactLink` types).
- `sui-id`: `PreflightError` and `CheckAndEnableError` are no longer
  `Copy`, `Clone`, `PartialEq` or `Eq` (their new variants carry
  non-comparable payloads); `KeyFileOps` gained `create_dir`,
  `list_dir` and `remove_dir`; `KeyFileMetadata` is no longer `Copy`
  (it gained `is_dir` and `symlink_target`).

### v0.92.x

**No migration and no configuration change.** Upgrading from `0.91.x`
runs no migration, so no pre-migration snapshot is taken. `sui-id.example.toml`
gained comments naming keys that already existed; no key was added, renamed
or removed.

**The console looks different**: a new palette, larger text that follows
the browser's font size, the account menu (with sign-out) on every page.

For anyone building against the crates:

- `sui-id-web`: `Shell` takes `nav: Chrome` in place of `show_nav` and
  `admin_username`; `MeShellData` carries `role` in place of `is_admin`.
- `sui-id-core`: `CreateClientSpec` has a required `consent_policy`.
- `sui-id`: `CurrentAdmin` and `CurrentAdminOrAuditor` carry the username.

### v0.91.x

**No migration and no configuration change.** Upgrading from `0.90.x`
runs no migration, so no pre-migration snapshot is taken.

**`sui-id admin rotate-key` now refuses when the current key came from
`SUI_ID_MASTER_KEY`** — see the operator guide's [*Rotating the master
key*](operators/master-key.md#rotating-the-master-key).

**Rotation is now durable against a power loss, except between its two
renames** — see the operator guide's [*Recovering an interrupted
rotation*](operators/master-key.md#recovering-an-interrupted-rotation),
which says what to do and what not to do.

**`sui-id-store`'s public API loses `users::set_last_login`, and
`signing_keys::insert_with_plaintext` now needs the `test-support`
feature.** Relevant only if you build against the crate directly, not
through the `sui-id` binary.

### v0.90.x

**Federated sign-in through every configured provider stops on upgrade,
until an administrator checks and re-enables each one.** Users keep
their accounts and their federation links — nothing is deleted. Password
and passkey sign-in are unaffected.

**Why:** an earlier release had no durable way to prove a provider's
configuration had actually been checked against its upstream. Existing
provider rows lack enough durable evidence to infer their endpoint
origins, algorithm policy, authentication method, or a safe preflight
(RFC 096), so this release disables every provider on upgrade rather
than trust a configuration nobody has re-verified.

**Two migrations run** (`0050`, `0051`) from `0.89.x`, so starting the new
binary **takes the automatic pre-migration snapshot** first — see "The
pre-migration snapshot" below for where it lands, its name and mode, and
that it is never deleted automatically. Going back to `0.89.x` means
restoring that snapshot, exactly as "Rollback" below describes.

**Before upgrading**, check every `[[federation_providers]]` block
against the stricter rules startup now enforces — see the [configuration
reference](../reference/configuration.md#federation_providers-rfc-004)
and the [operator guide's "Configure a
provider"](operators/external-identity.md#federated-sign-in-upstream-oidc). A
block that fails one of them stops sui-id from starting; the refusal
names the provider and the field. **Run the new binary's `sui-id upgrade preview --config sui-id.toml`
first** (General procedure, step 4): it loads the configuration with these
rules without starting the server or writing to the database, so a block
that would refuse to start is reported now, by provider and field.

**After upgrading**, for each provider: open **Federation providers** in
the admin console (`/admin/federation-providers`), then press **Check and
enable**. If it is refused, the message on the page names the next
step — see the operator guide's ["What a refusal
means"](operators/external-identity.md#federated-sign-in-upstream-oidc) for the
complete list.

**What else changed for an operator**, each covered in the operator
guide:
- Editing a trust field (`issuer`, `client_id`, `client_secret_env`,
  `scopes`, `provision_mode`, `allowed_origins`, or `id_token_algs`) in
  the config file now applies on the next restart, and disables the
  provider until it is checked again.
- Removing a `[[federation_providers]]` block from the config now
  disables the provider, keeping its existing links, instead of leaving
  it as it was.
- The login page now shows a "Sign in with …" button for each enabled
  provider — it never did before, even though this is what RFC 004
  described from the start.
- An administrator can now delete a provider (once it is disabled and no
  longer configured), and unlink one user from one provider.

### v0.89.x

**Upgrading from `0.88.x` runs no migration, so no pre-migration snapshot
is taken.** Don't look for one.

**A new way to install: the static binary.** Verify it **before** running
it — the checksum and the build-provenance attestation — exactly as the
[Quick Start's own download
section](../getting-started/quick-start.md#download-the-binary-no-toolchain-needed)
does; that is not repeated here.

**A host with no CA bundle (e.g. `ca-certificates`) now starts, with one
warning, instead of crashing.** The warning means HIBP breach-checks, SMTP,
LDAPS and federation sign-in cannot verify TLS until that bundle is
installed — see the [Quick Start's runtime
requirement](../getting-started/quick-start.md#download-the-binary-no-toolchain-needed)
for what to install.

### v0.88.x

**Upgrading to `0.88.0` from a release with pending migrations takes the
automatic pre-migration snapshot first** — see "The pre-migration
snapshot" above for where it lands, its name and mode, and that it is
never deleted automatically. If there is not enough free space beside
the database, the start now **refuses with exit code `1`, with nothing
changed**. Free some space and start again; start with `--no-backup` only
if you have taken a backup yourself (General procedure, step 1).

**Run `sui-id upgrade preview` first** (General procedure, step 4) — it
now also predicts whether this snapshot will be taken and whether there
is room for it, before you start the new binary.

**Upgrading from `0.87.2` itself runs no migration, so no snapshot is
taken.** If you are upgrading from an older release, see below for
whether a migration (and therefore a snapshot) applies to your
starting version.

### v0.83.x

**New admin subaction** (now `sui-id admin registration-token
legacy-candidates [--config PATH]`; RFC 095). Read-only — it writes nothing. If any client ever self-registered
through RFC 7591 dynamic registration while your instance was running a
build between commits `48946f6` (2026-07-02) and `930513b` (2026-10-02),
run this command once after upgrading. A bug in that window discarded the
`registered_via` column on write, so such a client's row may still read
`admin` today even though it was never created by an operator.

**An empty result is not an all-clear.** The only admissible evidence is an
audit-log row recorded at registration time, and that row's write was
best-effort in the affected window — if it failed, the registration
succeeded anyway and left nothing to find. The command says this
explicitly every time it runs; it does not print a bare "0 candidates" the
way a clean report normally would. Before RFC 095 M3 is considered closed,
every candidate the command does find must be disabled, explicitly
accepted as legacy, or have its metadata corrected under a separate audit —
this command only lists; it decides nothing.

**New migration (`0049`): `token_endpoint_auth_method`, `grant_types`,
`response_types` on `clients` (RFC 095 M3 stage 4a).** Nullable, no
default — **no authentication behaviour changes in this release.**
Dynamic registration now stores what it already validated; an
administrator-created client, and every client row that predates this
migration, is left with all three unrecorded (not a guessed default) and
is marked "Auth method unrecorded" wherever the admin console already shows a
client's provenance. The migration logs how many existing rows it left
that way — check your startup log once after upgrading.

### v0.76.x

**New migrations (0033–0038).** All run automatically and are backwards-compatible
(`ADD COLUMN` with defaults, new tables):

| Migration | Table | What changed |
|---|---|---|
| 0033 | `server_settings` | `metrics_token_hash` column for Prometheus auth |
| 0034 | `users` | `source`, `external_stable_id` columns for LDAP shadow rows |
| 0035 | `clients` | `registered_via`, `logo_uri`, `homepage_uri`, `privacy_policy_uri`, `tos_uri` |
| 0036 | new: `scope_definition`, `client_registration_token` | Scope catalog (seeded) and RFC 7591 registration tokens |
| 0037 | new: `federation_provider` | Upstream OIDC IdP configurations (encrypted secrets) |
| 0038 | new: `federation_link` | Per-user upstream identity links |

**New routes.** If you run sui-id behind a strict allowlist firewall or WAF,
add these paths:

- `GET /metrics` — Prometheus metrics (only if `metrics_enabled = true`)
- `POST /oauth2/register` — RFC 7591 dynamic client registration
- `GET /auth/federated/{slug}/start` — Federation sign-in initiation
- `GET /auth/federated/callback` — Federation sign-in callback
- `GET /auth/federated/link` — Federation link-only flow

**New configuration sections.** Optional; existing deployments that do not
add them continue to work without change:

- `metrics_enabled` / `metrics_listen_addr` under `[server]` — enable Prometheus metrics endpoint
- `[[user_sources]]` — LDAP external user source
- `[[federation_providers]]` — upstream OIDC provider

**New CLI subcommands:**

- `sui-id admin rotate-metrics-token` — generate/rotate a Prometheus bearer token
- `sui-id admin issue-registration-token` — issue an RFC 7591 initial-access token

### v0.36.x

- Dangerous operations (user disable/delete, MFA reset, client delete,
  signing key delete) now require navigating to a confirmation screen
  rather than accepting a browser `confirm()` dialog.
- The admin console now shows operator action prompts when SMTP is
  unconfigured, HIBP is off, or `cookie_secure` is false.
- A `--dev` banner is displayed on every page when running in dev mode.

### v0.34.x

- Migration 0024 adds a `locale` column to `email_outbox`. This is a
  backwards-compatible schema change.
- Chinese Simplified (`zh`) locale is now supported.

### v0.33.x

- Migration 0023 adds the `email_outbox` table for async mail delivery.
  The outbox worker starts automatically; no configuration change is needed.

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
revised if you bypassed the admin console.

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
the admin console while on the current version.

All other changes in 0.29.6 (migration `0019`: `auth_codes` FK
constraints and `refresh_tokens.token_hash`) are safe to apply without
any pre-flight check. The `auth_codes` table is rebuilt by the
migration; any rows outstanding at upgrade time are at most 60 seconds
old and can safely be discarded (users will be asked to log in again
for in-flight OIDC flows).


## The pre-migration snapshot

Starting a binary that will actually run a migration (`upgrade preview`
reports `Pending`, not already at head, and not a fresh database) first
takes an automatic, plain `VACUUM INTO` snapshot beside the database,
named from the database's own file name and the versions it spans, for
example `sui-id.sqlite.pre-upgrade-schema-44-to-49-20261108T091500Z.sqlite`.
It is mode `0600`, never world-readable. Decline it with `--no-backup`
(still logged, so the decision is on the record).

**It is not encrypted, and that is not a new exposure**: it holds exactly
what the live database file already holds — the encrypted columns stay
sealed under the master key, which is never in it. Unlike `sui-id backup`
(step 1 above), it needs no passphrase and no key-file copy; a restore
needs only `sqlite3` and the file itself. It is never deleted
automatically — once the upgrade is verified (step 6), it is safe to
delete.

## Rollback

If a bad release is deployed, roll back to the pre-upgrade state with
either the step-1 backup or the automatic pre-migration snapshot above.
Either one takes the database back to the moment before the migration ran.
**Everything written after the new binary started is lost**: sign-ins and
sessions, users or applications created, settings changed, audit entries.
Roll back as soon as you know you need to.

1. Stop the new binary.
2. Restore the pre-upgrade state, **before you put the previous binary back**,
   as the account the service runs as. Either:
   - the step-1 backup, with the new binary (a version before `0.101.0` can
     leave a damaged database when the server had crashed): `sui-id backup restore --config sui-id.toml --from
     sui-id-pre-upgrade.tar --force`; or
   - the automatic snapshot: replace the database file with it (and
     remove any `-wal`/`-shm` file beside the live database first — the
     snapshot is a complete file, not a diff). The snapshot belongs to the
     user that ran the binary that took it, so if that was not the service
     user (an `admin` command run as root, for example), give it the
     database's usual owner before starting.
3. Start the previous binary.

An older binary **refuses to start** against a database that a newer binary has
migrated. It reads the recorded schema version before it touches the file, and
stops if that version is newer than it understands; **nothing is written to the
database** when it does. The recovery is to run the newer binary again, or to
restore the pre-upgrade backup, as above.

What the refusal looks like: one line on stderr, first and alone (`sui-id:
refusing to run: the database at … is at schema version 44, but this sui-id
0.78.0 understands up to 43 …`), naming the path, both versions and, when the
database recorded it, the release that migrated it, and exit code **65**.
The release is recorded since sui-id 0.79.0 (RFC 112); a database no build
from before that has migrated since shows no release name, both here and in
`upgrade preview`'s own output.
Nothing is written to the database. There is no override flag. A schema version
that cannot be read, or that is missing from a database that has tables, is
refused the same way. The full text, the exit codes and the systemd setting
(`RestartPreventExitStatus=65`) are in the
[deployment guide](deployment.md#11-upgrades).

**One binary version per database at a time**: the check is made when a binary
opens the database, so a newer binary migrating while an older one is already
running is not detected by the older one. Stop the old instance first.
