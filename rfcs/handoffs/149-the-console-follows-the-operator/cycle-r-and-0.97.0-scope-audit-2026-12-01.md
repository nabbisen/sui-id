# `0.97.0`'s scope: the four answered questions, audited

**Written.** 2026-12-01, by the architect, at `@nabbisen`'s request: *"I got worried. We must re-review the direction and
suggestions around [the scope]. … Audit them carefully with consideration as well."*
**Audits** [`cycle-r-and-0.97.0-scope-2026-12-01.md`](cycle-r-and-0.97.0-scope-2026-12-01.md), §4's four answers, and the
architect's own requirements (F2, F4, F5).
**Measured at** `352677d`.
**Why.** The same day, the architect proposed a username rule before stating the requirement or the current rules
([record](../150-an-administrator-can-edit-a-user/sign-in-names-requirement-and-current-state-2026-12-01.md)). The four
answers were given on findings written the same way, so each is re-checked here:
1. the problem it solves;
2. whether its premise holds in the code;
3. whether the fix is right, and what it does that was not stated;
4. what is still open.

## Summary

| Finding | Premise | Direction | What the audit changes |
|---|---|---|---|
| **F1**, the verification link | **holds, and is worse than stated** | **stands** | a stronger example; no change to the amendment |
| **F3**, the username apps see | **holds** | **stands** | three more consequences the rename's confirmation must state |
| **F6**, restore and an environment key | **holds** | **stands, refined** | the check reuses RFC 100's sentinel, applies to every restore, and the no-key case is specified |
| **F7**, `require_auth_time` | **overstated** | **proposed: withdraw from `0.97.0`** | asked again (§F7) |
| F2, F4, F5 (the architect's) | hold | stand | none |

## F1: a verification link takes effect only for the signed-in account holder

**The problem.** RFC 101 D1's own aim: *"an operator typo must not produce a verified address"*.

**The premise, re-measured: it holds, and the risk was understated.**
- **A stronger path than the scope gave.** R5 lets an administrator start a change to a new address. If they mistype it,
  the confirmation goes to the mistyped address. Under D1 as first written, **its holder confirms it, with no action by the
  user at all**. The account's recovery address is then theirs.
- **The holder can learn the sign-in name.** The reset email greets the person by display name, or by **username** when no
  display name is set (`crates/sui-id-core/src/account/forgot_password.rs:238-241`). With the address verified, a reset
  request reaches them. The email can tell them the name, and the link sets the password.
- **Relying parties.** A verified address is sent as `email_verified: true`. An app that links accounts by verified email
  gives the holder the person's account there too.

**The fix, re-checked.**
- Binding the link to a session signed in as the account defeats every path above. The holder of a mistyped address cannot
  sign in as the person.
- **Costs, stated.** The person may have to sign in on the device where they read their email. A person who cannot sign in
  at all recovers as before, through the administrator's recovery link (`crates/sui-id/src/http/router.rs:181`).
- **No conflict with the rest of RFC 101.** D3 (both addresses are told) and D4 (step-up, a confirmation screen, an audit
  note) are unchanged. D4's bar *"also controls the target address"* becomes *"also controls the target address and can
  sign in as the person"*.

**Verdict.** It stands. The amendment's text (RFC 101 D1, *Amended 2026-12-01*) is accurate as written.

## F3: applications see the username

**The problem.** RFC 150 stated a false fact, and a rename built on it would surprise people.

**The premise, re-measured: it holds.**
- `0.95.0`'s userinfo returned `preferred_username: Some(row.username)` for every scope (`oidc.rs:663` at that tag).
- `0.96.0` returns it under `profile` (`oidc.rs:1082`).
- The ID token does not carry it.

**What the correction did not state: a rename is seen in three more places.**
1. **The person's authenticator app** labels its entry `issuer:username`. The label is fixed when the code is scanned
   (`crates/sui-id-core/src/authn/totp.rs:107`, from `crates/sui-id-core/src/authn/mfa.rs:86`).
2. **The person's passkeys** store the username as the account's name on the device, at registration
   (`crates/sui-id-core/src/authn/webauthn.rs:123`).
   - Both keep showing the **old** name after a rename.
   - **Both keep working.** A code is checked against the secret, and a passkey against its handle (`user_uuid`), not
     against the name.
3. **The person's own sign-in.** From the rename on, the old name is reserved and reaches no account. If they type it, they
   get the same answer as for a wrong password. **Nothing tells them the new name**: RFC 150 sends no message on a rename.

**The fix, extended.** The rename's confirmation states all of it, for the administrator to act on:
- apps given `profile` receive the new name;
- the old name stops working at once, so **tell the person their new sign-in name**;
- authenticator apps and passkeys go on showing the old name, and still work.

This follows the approved direction (*"Correct it (Recommended)"*: the confirmation says what changes). It adds no
mechanism. **Not proposed:** an email to the person on a rename. It would be a new message, and RFC 101 has not yet made any
address verified. It is recorded as a possible later step.

**Verdict.** It stands, with the confirmation's text extended. RFC 150 §2's correction is accurate as written.

## F6: restore and a key from `SUI_ID_MASTER_KEY`

**The problem.** The 2026-11-27 ruling: an environment key goes into a backup only when it is encrypted, so that *"it never
writes an environment secret to disk in plain text"*. That ruling covered only backup.

**The premise, re-measured: it holds.**
- `SUI_ID_MASTER_KEY` takes precedence over the key file, and both hold the key as base64 (`crates/sui-id/src/runtime/keyring.rs:1-11`, `:69`).
- Backup reads only the key file (`crates/sui-id-store/src/backup/ops.rs:100-117`). Restore writes it (`ops.rs:211-221`).

**What the scope missed.**
1. **A safeguard already exists.** Every start, and every command that opens the database, checks the key against a sealed
   sentinel, and fails closed on a wrong or missing key. It never generates a new key for a database that has been sealed
   (`crates/sui-id-store/src/master_key_check.rs:1-9`, RFC 100). So a restored database **cannot** run under the wrong key.
   The restore-time check adds only an earlier, clearer failure, before anything is overwritten.
2. **The same mismatch exists for any backup.** The environment variable takes precedence. So restoring a backup whose key
   came from a file, on a host with a different `SUI_ID_MASTER_KEY` set, writes a key file that is never used.

**The fix, refined.**
- **Before writing anything, every restore opens the backup's sentinel with the key that will be in effect**: the
  environment's if it is set, otherwise the backup's own. On a mismatch it refuses, naming both fingerprints, never key
  bytes (RFC 100's own form).
- A key that came from the environment is written to a file **only** with `--key-to-file PATH`, with a warning that the file
  holds the key in the clear.
- **With no `SUI_ID_MASTER_KEY` set and no `--key-to-file`**, restore writes the database, and says that sui-id will not
  start until `SUI_ID_MASTER_KEY` is set to the key with the fingerprint it names. The sentinel enforces that.
- The backup's manifest records where its key came from.

**Verdict.** The direction stands (*"Check it; file only if asked (Recommended)"*). The check reuses RFC 100's sentinel,
covers every restore, and the no-key case is specified.

## F7: `require_auth_time` at registration

**The premise, re-measured: overstated.**
- The scope said the refusal *"says the opposite of the truth"*. **It does not.** The refusal reads *"unsupported client
  metadata member: require_auth_time"* (`crates/sui-id/src/http/dynamic_registration_validation.rs:93`). That is accurate:
  sui-id does not accept that member. A reader may infer that `auth_time` is not promised, but nothing says so. The
  discovery document and the reference say every ID token carries it.
- **What the scope did not state.** The refused list is RFC 095's contract, written as one (*"a member legitimately added to
  a future stage moves out of this list"*, `dynamic_registration_validation.rs:98-105`). Members have moved out of it only
  inside RFC 095's own stages: stage 2 moved `response_types`
  ([stage 3](../095-dynamic-client-registration/stage3-the-registration-response-2026-10-21.md), line 76). RFC 095 is in
  `done/`, and RFC 000 offers no amendment of an implemented RFC, only supersession.
- **No relying party has asked for it.**

**So the change has a small benefit, no stated need, and no design home.** Built in series 1, it would change an implemented
RFC's contract outside any RFC.

**Withdrawn 2026-12-01** (`@nabbisen`: *"Yes. Agreed."*). Recorded, with `default_max_age`, as a candidate for a registration
RFC.

**Proposed: withdraw F7 from `0.97.0`.** Record it, with `default_max_age`, as a candidate for a registration RFC, if a
relying party asks or the registration contract is next revisited. This reverses the answer *"Accept it in series 1
(Recommended)"*, which was given on the overstated premise. So it is asked again.

## F2, F4 and F5: the architect's requirements, re-checked

- **F2** (a verification belongs to the address): the premise holds. The directory refresh writes the address without
  touching `email_verified_at` (`crates/sui-id-store/src/repos/users.rs:1092-1098`). With F1 the two are complementary: F1
  decides who may verify, and F2 makes the verification lapse when the address changes.
- **F4** (the forgot-password text): the premise holds (`crates/sui-id-i18n/src/locale/en.rs:332`). The recovery link the new
  text names exists (`router.rs:181`).
- **F5** (where a user is asked): the premise holds. No user page shows the address (`/me/security/*`; the only `email` there
  is the scope's name, `crates/sui-id-web/src/pages/me_security/apps.rs:58`).

## What changes in `0.97.0`'s scope

- **Series 1** is R0, R1 and R2. F7 is withdrawn.
- **R0** carries F6 as refined above.
- **R2** carries:
  - F3's extended confirmation;
  - the sign-in names record's requirement: **one comparison, shared by sign-in, uniqueness and reservation**.
- **R3 and series 2** are unchanged. F1, F2, F4 and F5 stand as written.

## Each item checked against the fundamental philosophy

`@nabbisen`, 2026-12-01: *"Well, veryfy carefully each of them matches my fundamental philosophy."* The two halves:
1. *"finally clean, safe and secure, and robust and sophisticated design"*;
2. *"APIs and UI/UX for users not to be confused or misunderstand"*.

Each item was checked against both halves. Where the check needed the code, it was measured. **Six requirements came out of
the check.** They refine each item within its approved direction, and decide nothing new. Each is marked **(new)** and
goes into its stage's dispatch.

### F1, a link takes effect only for the signed-in account holder

- **Half 1, safe and secure.** It closes the mistyped-address takeover, and the takeover at a relying party. **The check
  found two ways it could still go wrong:**
  - **(new) Opening the link changes nothing; only a confirmation does.** Mail scanners and link previews fetch the links in
    an email. The page a link opens states what will be confirmed, and only submitting it, with the form's CSRF token,
    consumes the token. Password reset already works this way (`reset_password_get` shows, `reset_password_post` consumes,
    `crates/sui-id/src/http/handlers/forgot_password.rs:135`, `:171`).
  - **(new) The token travels as the reset token does**: in the URL's fragment, which browsers never send to a server, with a
    field to paste it into for a browser without scripts (`crates/sui-id-core/src/account/forgot_password.rs:213-218`;
    RFC 103 D10, under RFC 122). **It is never carried through sign-in's `next`**, which would put a one-time secret in a
    URL the server logs and the browser keeps. A person who is not signed in is asked to sign in, then to open the link
    again.
- **Half 1, clean and robust.** One rule covers all three links (verify, a user's change, an administrator's change).
  Sign-in already returns to `/me/…` pages (`crates/sui-id/src/http/handlers/admin/auth.rs:128`).
- **Half 2.**
  - The page says what confirming does: *"This confirms that `<address>` is yours. Password reset links will be sent
    here."*
  - **(new) Signed in as someone else**, the page says: *"This link was issued for a different account. Sign out, then
    sign in as the account it was sent for."* It does not name that account, which would tell the wrong person whose
    address it is.
- **Residue, stated.** The person may have to sign in where they read their email, and may have to open the link twice.
  That is the price of *verified* meaning the account holder.

### F2, a verification belongs to the address

- **Half 1.** True by construction: no writer has to remember anything. The comparison uses the normalised address
  (`crates/sui-id-shared/src/lib.rs:28`), so a change of case alone does not lapse it.
- **Half 2.** An address shows as *verified* only while it is the one that was proved. Nothing can make it look verified
  when it is not.
- **Residue.** None.

### F3, a rename's confirmation says what changes

- **Half 2.** Every consequence a person or an administrator would otherwise meet unprepared is stated.
- **(new) The confirmation follows RFC 149 §3's layers**, so the page stays quiet:
  - always shown, because each prevents a mistake:
    - the old name stops working now; tell the person their new sign-in name;
    - apps given `profile` will receive the new name;
  - on request (the **?** control): authenticator apps and passkeys go on showing the old name, and still work.
- **Half 1.** No mechanism is added. The sign-in names record's requirement holds: **one comparison, shared by sign-in,
  uniqueness and reservation**, so the three cannot disagree.
- **Residue, stated.** Nothing tells the person directly (§F3). Exact comparison keeps `alice` and `Alice` distinct. That is
  the separate question the sign-in names record leaves open.

### F4, the forgot-password text

- **Half 2.** **(new) It keeps both causes.** A person who mistyped a verified address must still be told to check it. So
  the text names both, identically for every request: *"If nothing arrives, check the address you entered. A link is sent
  only to a verified address. If you have not verified yours, ask your administrator for a recovery link."*
- **Half 1.** It reveals nothing about any account, as RFC 101 §6.5 requires.
- **Residue.** None.

### F5, where a person is asked to verify

- **Half 2.**
  - **(new) With email off, verification is not offered.** Every page that offers *Send verification link* follows the
    forgot-password page's gate (`crates/sui-id/src/http/handlers/forgot_password.rs:50-56`). With email off it shows
    nothing to press, and says that email is off.
  - **The administrator sees each person's state.** RFC 150 §3 already puts the address and its verification state on the
    user's page.
- **Half 1.** No page is added to the authorization flow RFC 152 has just settled. Under `prompt=none`, a page there would
  break its rule.
- **Residue, stated.** Most people never visit their own pages. On the day `0.97.0` is installed, a person learns the rule
  when they need a reset, from F4's text, and the administrator's recovery link is the way back. That is the 2026-09-16
  ruling's consequence (*no transition period*), and the upgrade note says it first.

### F6, restore and a key from the environment

- **Half 1.**
  - Safe and secure: an environment key reaches a disk in the clear only when the operator asks, by name
    (`--key-to-file`).
  - Clean and robust: the check reuses RFC 100's sentinel instead of adding a mechanism, covers every restore, and runs
    before anything is overwritten.
- **Half 2.**
  - Each refusal names both fingerprints, never key bytes, and says what to do.
  - The no-key case says, at restore time, that sui-id will not start until the key with the named fingerprint is set.
- **Residue.** An operator who keeps their key only in a secret store still makes an encrypted backup, with a passphrase to
  keep. That is the 2026-11-27 ruling (*"Include it only encrypted"*), unchanged.

### F7, withdrawn

- **Half 1.** No implemented RFC's contract changes outside an RFC.
- **Half 2.** The refusal stays accurate. The discovery document and the reference state that every ID token carries
  `auth_time`.

### Delivery: three dispatches

- **Half 1.** R3 changes recovery for everyone, and is reviewed alone before anything builds on it. Series 2's one
  accepted risk (a fault in R4 reworks R5) is named.
- **Half 2.** Nothing reaches a user until `0.97.0` is released whole.

### Verdict

**Every item meets both halves, with the six requirements marked (new).** Two are security fixes the check found in F1's
mechanism: a link that only a confirmation consumes, and a token that never travels through `next`. The rest are
refinements of what a person reads.

The residues are stated, not hidden:
- F1's extra sign-in;
- F3's unnotified person, and the open question of case;
- F5's people who learn the rule only when they need it.

Each is written down where the stage that causes it is dispatched, so it is never discovered later.
