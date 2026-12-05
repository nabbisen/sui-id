# `0.97.0`, cycle R: the scope, measured

> ## Whose turn it is: **the architect's**, on what follows cycle R. **Cycle R is released, as `0.97.1`**, on 2026-12-06 (tag at `fc0f020`, publish run `47576201528`). `0.97.0` was tagged at `9638b2d` and never published ([why](release-0.97.1-instead-of-0.97.0-2026-12-05.md)). Closure: [assessment](closure-assessment-0.97.0-2026-12-05.md). Before that: the [release preparation](release-0.97.0-preparation-2026-12-05.md), after the [closure assessment](closure-assessment-0.97.0-2026-12-05.md). **R7 landed 2026-12-05** (`deaaa61`), after one fix round: [RFC 101](../../done/101-email-lifecycle-verification-and-change.md) D4, amended the same day. **R6 landed 2026-12-04** (`8fe2351`), after one fix round. **Series 2 (R4, R5) landed 2026-12-04** (`d7c3f05`; [its dispatch](../101-email-lifecycle-verification-and-change/0.97.0-series-2-change-an-address-2026-12-03.md)), after two fix rounds. **R6** ([RFC 153](../../done/153-the-browser-returns-to-the-application.md); [its dispatch](../153-the-browser-returns-to-the-application/0.97.0-r6-the-browser-returns-2026-12-04.md), 2026-12-04), added to `0.97.0` on planeter's report. **R3 landed 2026-12-03**, after one fix round. **Series 1 landed 2026-12-02** (`b55c9ff`): R0, R1 and R2, after one fix round.

**Written.** 2026-12-01, by the architect, at `@nabbisen`'s request: *"Scope 0.97 carefully with my fundamental philosophy
kept in mind."*
**Measured at** `cef0e25`, the tip of `main` after `0.96.0`'s release records.
**Authority.** [The cycle plan](cycle-q-and-0.95.0-2026-11-26.md), §3, authorized 2026-11-26. Cycle R became `0.97.0` on
2026-11-28. This document changes nothing that plan settled. It records what measuring the plan against today's code
found, and the four questions it raises (§4).

## §1: what `0.97.0` is

**Cycle R, as authorized**: RFC 150 (an administrator edits a user) and RFC 101 (an email address is verified and changed),
in stages R0 to R5, then the release preparation. It closes both RFCs. **Nothing else is added**, except what §4 asks.

## §2: what measurement found

Each finding is checked against both halves of the philosophy: (1) *"finally clean, safe and secure, and robust and
sophisticated design"*; (2) *"APIs and UI/UX for users not to be confused or misunderstand"*.

### F1. RFC 101's verification link can be used by whoever receives it (half 1). Proposed: amend D1 (Q1)

RFC 101 D1 says *"an operator typo must not produce a verified address"*. Its mechanism does not deliver that. A token sent
to the address, consumed by whoever opens the link, proves control of the address. **It does not prove that the address is
the account holder's.** For example:
1. an administrator types `alice@exampel.com`;
2. Alice asks for a verification link from her account page, and it goes to that address;
3. its holder opens it, and the address becomes verified;
4. from R3, password reset sends a link only to a verified address. **The holder asks for one, and takes the account.**

The same verified address also reaches relying parties as `email_verified: true`. A relying party that links accounts by
verified email, against RFC 152 D8's R4, then gives the holder Alice's account there too.

**Proposed: a verification or change link takes effect only in a session signed in as the account it was issued for.**
Opened anywhere else, its page asks that person to sign in first, and the link keeps working until it expires. Then
*verified* means what recovery needs: **the account holder showed they control the address.**
- **Cost:** the user opens the link where they can sign in. Most do so on the device they asked from.
- **Half 2:** the page says what confirming does: *"This confirms that `<address>` is yours. Password reset links will be
  sent here."*
- **Mutation:** consume the token without the session check, and the test that opens the link as another account, and
  signed out, must fail.

### F2. A verification belongs to the address, not to the row (half 1). The architect's requirement on R3

- `email_verified_at` is one timestamp on the user's row (migration `0020`).
- Measured: the directory refresh rewrites `users.email` and leaves `email_verified_at` as it was
  (`crates/sui-id-store/src/repos/users.rs:1092-1098`). Directory users are outside RFC 101, so nothing is wrong today. But
  **any later write of the address carries the old address's verification onto the new one**, unless every writer
  remembers to clear it.
- **Required in R3:** store the address that was verified beside the time. `email_verified` is true only while that address
  equals the current one. Then no write path can make a new address verified, by construction, and none has to remember.
- **Mutation:** an address write that keeps the old verification must leave the claim `false`.

### F3. RFC 150 says applications never see the username. They do (both halves). Proposed: correct it (Q2)

- RFC 150 §2: *"Applications never see the username … no `preferred_username` claim is issued."*
- **Measured, false.** Userinfo returns the username as `preferred_username`. In `0.92.0` it did so whatever the scope
  (`crates/sui-id/src/http/handlers/oidc.rs:663` at that tag). Since `0.96.0` it does so under `profile`
  (`oidc.rs:1082`, RFC 152 D4).
- **So a rename reaches every app given `profile`.** And a released name, given to someone else, is the old person's
  account at any app that keys accounts on `preferred_username`, against D8's R4.
- **Proposed:**
  - the rename's confirmation says that apps which receive the username will receive the new one;
  - the release's confirmation says that an app which keys accounts on the username would treat the next holder as the
    old one;
  - RFC 150 §2 is corrected to the measured fact, and §5's case for reserving names gains this, its strongest reason.

### F4. The forgot-password page would mislead every unverified user (half 2). The architect's requirement on R3

- Today, after a request, it says: *"If nothing arrives within a few minutes, the address you entered may not be the one
  registered to an account"* (`crates/sui-id-i18n/src/locale/en.rs:332`).
- From R3, the likeliest reason nothing arrives is that the address is unverified. The page would send the user to re-check
  an address that is right.
- **Required in R3:** the page states the rule, identically for everyone. For example: *"A link is sent only to a verified
  address. If you have not verified yours, ask your administrator for a recovery link."*
  - The same text for every request, so it reveals nothing about any account (RFC 101 §6.5, *no enumeration*).

### F5. Where a user is asked to verify (half 2). The architect's scoping. Object if it should differ

- The only pages that are a user's own are `/me/security/*` (`crates/sui-id/src/http/router.rs:354-457`). **None shows
  the email address.**
- R3 adds the address to the overview, with its state and *Send verification link*. R4's change is there too.
- **Most users of an identity provider never visit it.** So on the day `0.97.0` is installed, a user learns the rule when
  they need a reset, from F4's text. The administrator's recovery link (RFC 103) is the way back. This is the consequence
  of the 2026-09-16 ruling (*no transition period*). **The upgrade note says it first**, as the plan requires.
- **Not proposed for `0.97.0`: a prompt inside the sign-in flow.** It would add a page to the authorization flow RFC 152
  has just settled, and must never appear under `prompt=none`. It can be weighed after `0.97.0`, on how many users have
  verified.

### F6. R0 decides backup and not restore (both halves). Proposed: restore checks the key, writes it only when asked (Q3)

- Measured:
  - a backup reads the key only from the key file. With `SUI_ID_MASTER_KEY` set and no file, it fails with *key file
    missing* (`crates/sui-id-store/src/backup/ops.rs:100-117`);
  - restore writes the key file (`ops.rs:211-221`).
- The 2026-11-27 ruling includes an environment key only in an encrypted backup, so that **an environment secret is never
  written to disk in plain text.** Restore, unchanged, would write exactly that.
- **Proposed:**
  - by default, restore **does not write** a key that came from the environment. It checks that the current
    `SUI_ID_MASTER_KEY` is the backup's key, says so, and refuses on a mismatch before writing anything. A database
    restored under the wrong key cannot be read;
  - `--key-to-file PATH` writes it, for an operator who has lost the environment, saying the file holds the key in the
    clear;
  - the backup's manifest records where its key came from.

### F7. Registration refuses `require_auth_time`, which every ID token now meets (half 2). Proposed: accept it (Q4)

- Dynamic registration refuses it (`crates/sui-id/src/http/dynamic_registration_validation.rs:130`), though every ID token
  has carried `auth_time` since `0.96.0`. A developer reads that refusal as *"sui-id cannot promise `auth_time`"*, the
  opposite of the truth.
- **Proposed:** accept it, and return `require_auth_time: true` in the registration response, so the client sees what it
  gets. One small item in series 1.
- `default_max_age` stays refused. Honouring it would mean storing a per-app value and applying it to every request, which
  is a feature.

## §3: delivery: three dispatches, under the 2026-11-30 rule

`@nabbisen`, 2026-11-30: *"One series, one review (Recommended)"*. One by one only where a stage builds on another's
unreviewed storage or security logic.

| Dispatch | Stages | Why grouped so |
|---|---|---|
| **Series 1** | R0, R1, R2 (and F7, if Q4 says so) | None builds on another's security logic. R2's migration (the retired names) is its own |
| **R3, alone** | Verification | It changes password reset for every user, and lays the token, the mail and the session check that R4 and R5 reuse. It is reviewed before anything builds on it |
| **Series 2** | R4, R5 | R5 is R4's lifecycle, started from the administrator's page: an entry point, not a mechanism. **The risk, named:** a fault in R4 found in review reworks R5 too. Accepted, because R5 is thin |
| **Preparation** | `0.97.0` | — |

**Four reviews instead of seven.** R3's dispatch also carries:
- RFC 101 §6.2's event names, measured against the namespace split, for `@nabbisen` to settle there (the plan's question 4);
- RFC 152 D8's R5 row (*"every user, today"*), updated in the same stage;
- the upgrade note's first paragraph (F5).

## §4: the questions

**Answered 2026-12-01**, by `@nabbisen`, each as proposed: *"Amend: account holder only (Recommended)"*, *"Correct it
(Recommended)"*, *"Check it; file only if asked (Recommended)"*, *"Accept it in series 1 (Recommended)"*. RFC 101 D1 and
RFC 150 §2 carry the amendment and the correction.

1. **F1: may RFC 101 be amended so a link takes effect only for the signed-in account holder?** Proposed: yes.
2. **F3: may RFC 150 §2 be corrected, and the two confirmations say what apps see?** Proposed: yes.
3. **F6: restore checks an environment key and writes it only with `--key-to-file`?** Proposed: yes.
4. **F7: accept `require_auth_time` in series 1?** Proposed: yes. **Withdrawn 2026-12-01 on the [audit](cycle-r-and-0.97.0-scope-audit-2026-12-01.md)**: its premise
   was overstated, and it has no design home in an implemented RFC.

## §5: not in `0.97.0`, and why

- **A second factor for federated users.** It is a new capability under the feature freeze, and needs its own RFC and
  exception. Still open, as recorded at RFC 152's closure.
- **`default_max_age` at registration** (F7).
- **A prompt in the sign-in flow** (F5).
- **A directory user's `email_verified`** stays `false`. Under D1 a directory's word is not proof here (RFC 101's refresh). A
  relying party that requires a verified email still refuses directory users. Recorded so it is not taken for a bug.
- **Adding a federation provider from the console**: after M7, as the ROADMAP says.

## §6: beside `0.97.0`, the architect's Phase A, which is late

- The [three-themes plan](../009-sql-backends/three-themes-plan-2026-11-28.md) says Phase A *"starts once Q5 has landed:
  A1 first, with A4 beside it"*. Q5 landed in `0.95.0`. **Phase A has not started. That is the architect's lapse.**
- Cycle S follows R directly (its §6, decision 1), and needs A1, A2 and A4 accepted. **Unless Phase A starts now, S cannot
  start when `0.97.0` ships.**
- So, beside series 1, the architect:
  1. moves RFC 009 to `accepted/` with its records. It was accepted on 2026-11-28 and still reads *Proposed*;
  2. writes A1, RFC 025's refresh;
  3. runs A4, the driver prototype, as measurement. Its builds run on CI, not on this machine.
- **The freeze trade is unchanged.** Every Phase B cycle delays M6 and M7 by its own length.

## §7: the scope checked against the philosophy

- **Half 1.** F1 closes a takeover path in a design not yet built. F2 makes *verified* true by construction rather than
  by every writer's care. F6 keeps a ruling's reason true on the way back in. R3 is reviewed alone because it changes
  recovery for everyone.
- **Half 2.** F3 and F4 remove two statements a person would act on wrongly: one in an RFC, one on a page. F7 removes a
  refusal that says the opposite of the truth. F5 names the day-one consequence before anyone meets it.
- **What it does not claim.** Nothing in `0.97.0` makes a directory user's address verified, or prompts a user who never
  visits their own pages. Both are stated (F5, §5) rather than left to be discovered.
