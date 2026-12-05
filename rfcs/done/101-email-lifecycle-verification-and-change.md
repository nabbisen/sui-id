# RFC 101 — Email lifecycle: verification and change

**Status.** Implemented (v0.97.1; `0.97.0` was tagged and never published)
**Closure reviewed on.** 2026-12-05, on the architect's [closure assessment](../handoffs/149-the-console-follows-the-operator/closure-assessment-0.97.0-2026-12-05.md).
**Closure approved by.** `@nabbisen`, 2026-11-26, authorizing the cycle plan's scoping (`f0107e1`), which closes it once cycle R's stages
have landed: *"Authorized."* Cycle R became `0.97.0` on 2026-11-28; R7 was added to it by the D4 amendment of
2026-12-05.
**Closure evidence.** The [closure assessment](../handoffs/149-the-console-follows-the-operator/closure-assessment-0.97.0-2026-12-05.md), condition by condition, each with the tests that hold it
and a mutation that makes them fail. Landed in R3, series 2 (`d7c3f05`) and R7 (`deaaa61`).
**Accepted on.** 2026-11-16
**Approved by.** `@nabbisen`, 2026-11-16: *"All accepted."*
**Security review.** Required
**Design prerequisites.** None. This RFC picks up a deferral recorded in migration
`0020_user_identity_invariants.sql` §2, which added `email_verified_at` and stated
it would stay NULL "for every user until an email-verification flow ships (a
future RFC)".
**Implementation prerequisites.** RFC 103 (administrator-issued account recovery,
Accepted 2026-09-17) Implemented — owner ruling 2026-09-16, see the §6.3 correction. RFC 094 M2a
foundation Implemented — every
mutation defined here is Class-A and must land on the sealed runner, not beside
it. RFC 094's `U11` inventory row is the placeholder for the change command.
**Amended.** 2026-12-01, approved by `@nabbisen`: *"Amend: account holder only (Recommended)"*, on the architect's
finding F1 of `0.97.0`'s [scope](../handoffs/149-the-console-follows-the-operator/cycle-r-and-0.97.0-scope-2026-12-01.md). **D1**: a verification or change link takes effect only in a session
signed in as the account it was issued for.
2026-12-05, approved by `@nabbisen`: *"Same proof as adding a factor (Recommended)"* and *"R7, before 0.97.0
(Recommended)"*, on the architect's [measurement of 2026-12-04](../handoffs/101-email-lifecycle-verification-and-change/email-change-without-a-second-factor-2026-12-04.md). **D4**: a self-service change request takes the
first-factor proof RFC 102 B7 takes for adding a second factor. Built as `0.97.0`'s R7.
**Closure prerequisites.** A user can verify an address, change it, and the OIDC
`email_verified` claim reflects reality; recovery cannot be redirected by session
compromise alone; every mutation here is atomic with its audit event.
**Tracks.** Account recovery integrity. Not a ROADMAP milestone item — new scope
approved by `@nabbisen` on 2026-09-09 while scoping RFC 094's Wave C.
**Touches.** `crates/sui-id-store/src/repos/users.rs`, a new verification-token
repo, `crates/sui-id-core/src/account/`, `crates/sui-id/src/http/handlers/`,
`crates/sui-id-core/src/oidc/authorize.rs`.
**Independent design review.** [Design review record, 2026-11-16](../handoffs/101-email-lifecycle-verification-and-change/design-review-2026-11-16.md). By `@nabbisen`, who did not author it.
**Handoff.** [`../handoffs/101-email-lifecycle-verification-and-change/README.md`](../handoffs/101-email-lifecycle-verification-and-change/README.md)
**Accountable owner and approver.** `@nabbisen`.
**RFC author / architect.** High-capability model, requirements-architect role.

## Summary

A user's email address is set once, at account creation, and can never change.
Nothing verifies it. It is simultaneously the password-recovery channel and the
source of the OIDC `email_verified` claim.

This RFC defines the missing lifecycle: **verify**, **change**, **re-verify**.

## Why this is a security RFC and not a feature request

Three consequences follow from the current state, and the third is the one that
makes this security-sensitive rather than merely incomplete.

**1. Recovery can be permanently misdirected and never corrected.** A typo at
creation, or a user leaving the domain that hosts their address, leaves password
recovery pointing somewhere the user does not control. No self-service path and
no admin path can fix it — `users::update_email` exists in the repository layer
with zero production callers.

**2. An address the account never proved it owns is a recovery channel.** Nothing
has ever set `email_verified_at`; verified at time of writing across the whole
workspace. The address is whatever was typed at creation.

**3. Address reuse transfers recovery.** Corporate domains change hands and
consumer providers recycle addresses. Whoever later controls a stale address
inherits the ability to request and complete a password reset for that account.
This needs no compromise of sui-id at all.

The OIDC consequence is real but secondary: `email_verified` is emitted `false`
for every user, so a relying party that requires a verified email rejects every
sui-id identity. Migration 0020 chose that deliberately — reporting `false`
honestly rather than omitting the claim — and it was the right call. This RFC is
what makes the claim able to be `true`.

## Design

### D1 — Verification is proof of control, and nothing else counts

`email_verified_at` is set only by consuming a single-use token delivered **to the
address being verified**. It is never set by an admin, never set at creation,
never inferred.

An admin can *set* an address (as today) but cannot mark it verified. Separating
who may change an address from what proves it is the whole point: an operator
typo must not produce a verified address.

**Amended 2026-12-01: the link proves the account holder, not only the address.**
A token consumed by whoever opens it proves control of the address. It does not
prove that the address is the account holder's: the holder of a mistyped address
could open the link, and then receive the account's password reset (§6.5). So
**a verification or change link takes effect only in a session signed in as the
account it was issued for.** Opened anywhere else, its page asks that person to
sign in first, and the link stays valid until it expires. *Verified* then means
that the account holder showed control of the address, which is what recovery
and a relying party's `email_verified` both need.

### D2 — A change is a new address in a pending state, not a mutation of the live one

Changing an address must not replace the live one until the new address is
proven. Until then the account keeps its current address, and recovery keeps
working through it.

The pending change carries: the target address, a single-use token hashed at rest,
an expiry, and the initiating actor.

### D3 — Both addresses are told

Confirmation goes to the **new** address; a notification goes to the **old** one.
The new-address confirmation is what authorises the change. The old-address
notice is what lets a legitimate owner notice a change they did not initiate,
which is the only defence against an attacker who already holds a live session.

### D4 — Session compromise must not be sufficient

An attacker with a valid session should not be able to move the recovery channel
to an address they control. Confirmation at the new address raises the bar to
"also controls the target address", and the old-address notice gives the owner a
window to react.

**Settled 2026-09-10 (owner).** An email change is a **dangerous action under
RFC 058**, which defines the category as *"actions that meaningfully reduce the
security or availability of a principal"*. Moving the recovery address does
exactly that — and arguably more than anything in RFC 058's enumerated list:
disabling MFA weakens a control, while moving the recovery address converts
temporary session access into permanent account control.

**RFC 058 attaches three obligations to that category, not one.** All three apply
here:

1. **A confirm screen** explaining what happens and what is reversible
   (RFC 030 / RFC 040). For this action the screen must say which address the
   confirmation will be sent to and that the current address remains in effect
   until it is confirmed — the reversibility fact a user needs to judge the
   change.
2. **Step-up immediately before the action** (RFC 020 / RFC 021):
   `require_fresh_step_up`, within `STEP_UP_FRESHNESS_SECS` (300s). The same gate
   already guarding MFA disable and passkey removal, whose call site gives the
   reason verbatim: *"post-compromise attacker moves. Step-up is required."*
3. **An audit row with `note` populated** (RFC 045 pattern, RFC 060 rollout). This
   constrains §6.2 below: the events this RFC defines are not free to carry an
   empty note, and the note must be designed rather than left to the
   implementation.

*Correction, 2026-09-10.* The first version of this settlement specified only
obligation 2. It was reached by reading the code — the `require_fresh_step_up`
call sites and their `// RFC 058:` comments — rather than RFC 058 itself, so it
inherited exactly what the code makes visible at a call site and missed the two
obligations that are not visible there. The owner caught the method before the
gap. Answering a design question from the code ratifies whatever the code happens
to implement; the specification is what says whether that is the whole
requirement.

**Amended 2026-12-05: step-up alone is no proof for an account without a second factor.**
Obligation 2's `require_fresh_step_up` asks nothing of an account that has no second factor: `policy_for_session`
(`crates/sui-id-core/src/authn/step_up.rs`) allows it at once, on the reasoning that a password re-prompt is the same
factor under the same theft model. That reasoning does not hold against a session alone, which does not carry the
password. So **a self-service change request takes the proof RFC 102 B7 takes for adding a second factor**
(`require_first_factor_for_email_change`, sharing B7's decision in `crates/sui-id/src/http/handlers.rs`):
- **with a second factor:** a fresh step-up, as obligation 2 says;
- **without one, a local account:** the current password, entered on the confirm screen;
- **without one, an account with a federation link:** refused, because upstream re-authentication does not exist yet.
  The page says so in one sentence, instead of showing a form, and says that an administrator can start the change.

A wrong password counts as a step-up failure (RFC 102's L06), and the request takes the step-up rate-limit bucket.
The administrator's route is unchanged. So is the confirmation step: it needs a session signed in as the account (D1),
which whoever made the request already holds, so a second gate there would add nothing. The gate at the request is the
one that counts. Built as `0.97.0`'s R7 (`deaaa61`).

### D5 — Every mutation here is Class-A under RFC 094

Setting a pending change, consuming a verification token, and changing the live
address are durable security mutations. Each commits atomically with its audit
event on RFC 094's Class-A runner. RFC 094's `U11` row is the placeholder for the
change command; verification and pending-change consumption need rows of their own,
added to `command-inventory.md` when this RFC is accepted.

Event names follow the existing convention — `user.*` for administrative action on
a user, `auth.*` for authentication-flow events. Exact names are §6.2.

### D6 — Tokens follow the password-reset precedent

Single-use, expiring, hashed at rest, invalidated on consumption, and invalidated
when a competing change is initiated. `password_reset_tokens` is the existing
shape and there is no reason to invent a second one.

### D7 — An email change invalidates outstanding password-reset tokens

*Required by [RFC 103](../done/103-administrator-issued-account-recovery.md)
D3, recorded here 2026-09-17 because the email-change command (inventory `U11`)
arrives with this RFC and not with RFC 103.*

The command that changes an address revokes every outstanding
`password_reset_tokens` row for that user, in its own transaction. A reset link
mailed to the **old** address must not outlive the address: after a change, that
mailbox may belong to someone else, which is the reuse threat §2 exists to close.
RFC 103's stage 3 adds the same invalidation to U09, U10, U02 and U04, and marks
this one as this RFC's.

## Security considerations

**Recovery during a pending change.** The live address stays authoritative until
confirmation, so a pending change never weakens recovery — it cannot be used to
strand a user.

**Verification does not expire here.** Once verified, an address stays verified
until it changes. Periodic re-verification is out of scope; if it is ever wanted
it is its own RFC.

**Rate limiting.** Verification and change requests are email-sending endpoints
reachable by an authenticated user, and are abusable as a spam relay against a
third party. They need the same throttling the forgot-password flow already has.

**Enumeration.** Requesting a change to an address already in use must not reveal
that it is in use. The forgot-password flow already establishes the pattern of
responding identically regardless.

## Open questions

**§6.1 — Does an email change require re-authentication? Settled 2026-09-10
(owner).** Yes: an email change is a dangerous action under RFC 058, carrying all
three of its obligations — confirm screen, step-up immediately before, and an
audit row with `note` populated. The ruling and its reasoning are recorded under
D4 above, and amended there on 2026-12-05 for an account without a second factor. *This entry still read "`@nabbisen`'s call" until 2026-09-16; the
decision had been recorded in D4 but not here.*

**§6.2 — Exact event names and their note content.** Now constrained by RFC 058's
third obligation: each event here must carry a populated `note`, so the note's
content is part of this question rather than an implementation detail. Proposed: `user.email_change_requested`,
`user.email_changed`, `auth.email.verified`. The first two are administrative-shape
events on a user; the third is an authentication-flow proof. Wants a second reader
against the namespace split recorded in `audit-coverage-matrix.md`.

**Settled for verification, 2026-12-03** (`@nabbisen`: *"auth.email.* (Recommended)"*), on the architect's reading of the
namespace split: an administrator acting on a user is `user.*`; the person's own sign-in and reset flow is `auth.*`, where
the reset events are `auth.password.reset_requested`, `auth.password.reset_email_sent` and
`auth.password.reset_completed`. Verifying one's own address is the person's own action, so:
`auth.email.verification_requested`, `auth.email.verification_email_sent`, `auth.email.verification_email_failed` and
`auth.email.verified`. Each carries a populated note (RFC 058): the token's id, or on a refused request the
count of links still outstanding. Never the address.

**Settled for change, 2026-12-03** (`@nabbisen`: *"Split by who acts (Recommended)"*), by the same split:
- **the person's own request:** `auth.email.change_requested`, `auth.email.change_cancelled`;
- **an administrator's request:** `user.email_change_requested`, `user.email_change_cancelled`;
- **confirmation, which is always the person's own act** (D1's amendment): `auth.email.changed`;
- **mail, Class B:** `auth.email.change_email_sent` and `auth.email.change_email_failed` (the new address);
  `auth.email.change_notice_sent` and `auth.email.change_notice_failed` (the old one).

Each carries a populated note naming the pending change's id. Never an address.

**§6.3 — Admin-initiated change. Settled 2026-09-10 (owner).** Permitted, and it
grants an admin no capability they lack.

An admin can already set any user's password directly —
`reset_user_password(…, new_password: &str)` takes the value — so full account
takeover by an admin is available today in one step. "Admin redirects recovery,
then resets the password" is strictly weaker than that. Refusing admin-initiated
change would therefore protect nothing.

**But it is not the recovery mechanism, and should not be described as one.** The
scenario that motivates this RFC — a user who has lost *both* password and email
access — is already solved by admin password reset, which involves no email at
all. An admin-set address is **unverified** (D1, without exception), so it does
not restore a recovery channel; it records a corrected address that the user then
proves.

> **Correction, 2026-09-16 (architect).** The premise above is false in
> production. `reset_user_password` exists in `sui-id-core` and as a Class-A store
> command, but **no route and no CLI subcommand reaches it** (RFC 098 dispatch 14).
> An admin cannot set another user's password today. The §6.3 conclusion still
> holds, for a different reason: an admin-set address is unverified, and the
> §6.4/§6.5 ruling lets only a verified address receive a reset. The ruling's
> "nobody is stranded" rests on admin password reset **being reachable**. Until
> it is, a user with no verified address and a forgotten password has no way back
> in. **Ruled 2026-09-16 (`@nabbisen`): build it**, with the web version's security
> risk addressed. It is designed as
> [RFC 103](../done/103-administrator-issued-account-recovery.md): an administrator issues a
> single-use recovery link and never sets or sees a password. RFC 103 is an
> implementation prerequisite of this RFC.

**A support path is structurally guaranteed to exist.** RFC 094's `U05` last-admin
guard rejects any demotion that would leave zero admins, in-transaction and proven
under concurrency. So "no one to manage users" is not a reachable state, and the
recovery-of-last-resort question does not arise.

**§6.5 — Must password reset require a *verified* address? Settled 2026-09-16
(owner) — see the ruling after §6.4.** Raised 2026-09-10 by
the §6.1/§6.3 answers, not present in the original draft. §2's third consequence —
address reuse transferring recovery — is only fully closed if recovery requires a
proven address. Requiring it strands every existing user, since none is verified;
not requiring it leaves the motivating threat open for anyone who never verifies.
This is §6.4's question and this one meeting: whatever is decided for the existing
population determines whether this can be required, and when. **Coupled, and both
are the owner's.**

**§6.4 — Existing users. Settled 2026-09-16 (owner) — see the ruling below.** Every
current address is unverified. Whether existing users are prompted, required, or
left alone until they change something.

**Ruling on §6.4 and §6.5 together — settled 2026-09-16 (owner).** `@nabbisen`
accepted the architect's proposal, under the standing principle of a finally clean,
safe and secure, robust and sophisticated design:

- **§6.5 — yes, from the day verification ships, with no transition period.** Password
  reset sends a link only to a verified address. A transition period was rejected: it
  is the motivating threat left open with a deadline someone must remember to end,
  and ending it would need a second migration and review.
- **§6.4 — existing users are prompted, never blocked.** Every existing address starts
  unverified. A signed-in user is asked to verify and can do so at any time; sign-in
  never depends on it. Blocking sign-in was rejected: a lockout pushes operators
  toward workarounds that weaken the system.
- **Nobody is stranded.** A user who cannot sign in and has no verified address
  recovers through admin password reset (§6.3), and an admin always exists (RFC 094
  `U05` last-admin guard).
- **No enumeration.** The forgot-password response is identical whether the account
  exists, and whether its address is verified.

## Refresh, 2026-11-16: measured against the code as it now stands

This RFC was written in September 2026. Since then, federated sign-up
(RFC 096) and the Class-A seam (RFC 094, closed in `0.88.0`) have shipped,
and RFC 150 now depends on this RFC for an administrator's email change.
Measured on `ddcf4b0`:

- **Still true: nothing verifies an address.** `email_verified_at` exists
  (migration 0020), but nothing writes a value. Setup, an administrator's
  user creation, and federated sign-up all create a user with
  `email_verified_at: None` (`crates/sui-id-core/src/setup.rs:171`,
  `crates/sui-id-core/src/identity/admin/users.rs:51`,
  `crates/sui-id/src/http/handlers/federation.rs:1384`). So **every
  `email_verified` claim sui-id issues is `false`.**
- **Federated users too, even though their upstream vouched.** Federated
  provisioning requires the upstream's `email_verified = true`, then records
  the address as unverified. That is **D1 applied correctly**: *"verification
  is proof of control, and nothing else counts"*. An upstream's claim is not
  proof that this user controls this address *here*. The refresh records it
  because it is surprising, not because it is wrong.
- **Still true: an address can never change.** `users::update_email`
  (`crates/sui-id-store/src/repos/users.rs:577`) writes an address directly,
  with no verification and no record, and **only tests call it**. This RFC's
  build must not use it.
- **New since this RFC: a directory (LDAP) user's email is not this RFC's.**
  `upsert_ldap_shadow` (`users.rs:920`) refreshes it from the directory on
  every sign-in. Verify, change and re-verify apply to local and federated
  users. A directory user's address is changed in the directory, and is
  shown as such (RFC 150 §1a).
- **D5 is now available.** RFC 094's Class-A seam exists, and every mutation
  here uses it.
- **§6.3 has a consumer now.** RFC 150 (an administrator edits a user) starts
  this RFC's administrator-initiated change from the user's page, and writes
  no email of its own.

**Nothing in the design changes.** D1–D7, and the settled answers in §6,
stand as written.

## Alternatives rejected

**Admin-settable verified flag.** Would let an operator typo produce a verified
address and defeat D1's entire purpose.

**Change without confirmation at the new address.** Makes session compromise
sufficient to move the recovery channel — the specific outcome D4 exists to
prevent.

**Bolting this onto RFC 094's Wave C.** The conversion waves convert existing
behaviour. This is new behaviour with its own threat model, and smuggling it into
a conversion would give it none of the review it needs.
