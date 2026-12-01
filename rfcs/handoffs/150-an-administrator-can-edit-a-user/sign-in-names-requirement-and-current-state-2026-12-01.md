# Sign-in names: the requirement and the current state

**Written.** 2026-12-01, by the architect, at `@nabbisen`'s request: *"Do not take a hasty way. Consider carefully with time
needed. What is the requirement ? The purpose or the problem to be solved ? What is the currency ? The current rules and
formats ?"*
**Measured at** `7f0ff5d`. Every statement about the code cites the line it was read from.
**Why it exists.** While scoping `0.97.0`'s rename stage, the architect proposed comparing usernames without case. The
proposal came before the requirement and the current rules had been set out. This record sets them out first.

## §1: the requirement, from the project's records

**What was asked.** `@nabbisen`, 2026-11-15, using the console: *"Unable to edit or add users in user management."* RFC 150
answers that: an administrator edits a user's display name and language, and an email address changes only through RFC 101.

**Where rename came from.** The architect proposed it (RFC 150 §5, question 1). `@nabbisen` asked, 2026-11-16: *"Partially
agreed. However, it brings limitation: Removed names can not be used in the future. Never once registered. Is it for
security ?"* After the architect's answer: *"Proceed."* Then, on keeping old names: *"Agreed."* (option D: reserved, and
released only deliberately, one name at a time).

**The problems the rename stage solves**, as RFC 150 states them:

| # | Problem | How |
|---|---|---|
| P1 | A mistyped name can only be fixed by creating a second account | rename the account |
| P2 | A person whose name changes loses nothing but the name | rename the account; sessions continue, being bound to the ID |
| P3 | A name once used could be given to someone else. Sign-in finds the account by name, and a wrong password counts toward **that** account's lockout (`crates/sui-id-store/src/repos/users.rs:378`), so an old login or a password manager still holding the name locks the new person out. References to the name outside sui-id (tickets, access lists, log searches) would point at someone else | every old and deleted name stays reserved, and is released only by an administrator's deliberate action |

**What it is not.** None of P1–P3 is about identifying a person. **sui-id identifies an account by its ID** (§2). A name is
what a person types to sign in, what an operator types at the command line, and a label people read.

**Whether names should ignore case is not a requirement anyone has stated.** No report, RFC or ruling asks for it. The
architect raised it while designing P3's check. §3 considers it.

## §2: the current state, measured

### The identifiers a user has

| Identifier | Format | Set | Ever changes | Used for |
|---|---|---|---|---|
| `users.id` | UUID version 4, random (`crates/sui-id-shared/src/ids.rs:22`) | at creation | never | **the account's identity**: sessions, the audit log's actor, the console's URLs (`/admin/users/{id}`, `crates/sui-id/src/http/router.rs:161`), and the OIDC `sub` (`crates/sui-id-core/src/oidc/tokens.rs:175`, userinfo `crates/sui-id/src/http/handlers/oidc.rs:1089`) |
| `users.user_uuid` | UUID version 4 | at creation | never | the passkey (WebAuthn) user handle only (migration `0004`) |
| `users.username` | free text (below) | at creation | **never: no rename exists** | the sign-in lookup; the operator's command line; `preferred_username` under `profile` (`oidc.rs:1082`); the label a passkey prompt shows (`crates/sui-id-core/src/authn/webauthn.rs:123`) |
| `users.display_name` | optional free text | at creation | not editable yet (RFC 150 §1) | userinfo's `name` under `profile` |
| `users.email` | optional; also stored trimmed and lowercased as `email_normalized` (`crates/sui-id-shared/src/lib.rs:28`) | at creation | never (RFC 101) | password reset; the `email` claim |

### The rules a username follows today

- **Format: none, beyond "not empty".** No length limit, character set or case rule
  (`crates/sui-id-core/src/identity/admin/users.rs:31`, `crates/sui-id-core/src/setup.rs:148`).
- **Uniqueness: exact.** `username TEXT NOT NULL UNIQUE` (migration `0022`, line 60), with SQLite's default byte-by-byte
  comparison. No migration declares another collation. A deleted user's row keeps its name, so the name stays taken.
- **Sign-in: exact, after trimming spaces at both ends** (`crates/sui-id/src/http/handlers/admin/auth.rs:579`, then
  `crates/sui-id-store/src/repos/users.rs:173`).
- **The operator's command line** finds an account by the exact name: unlocking, resetting a second factor, issuing a
  recovery link (`crates/sui-id/src/cli/handlers.rs:301`, `crates/sui-id-core/src/account/recovery_link.rs:121`,
  `crates/sui-id-core/src/identity/admin/users.rs:263`).

### How each kind of user gets a name

| Path | The name | Collision |
|---|---|---|
| Setup in the browser | as typed, trimmed (`crates/sui-id/src/http/handlers/setup.rs:278`) | refused (`setup.rs:219`) |
| Setup on the command line | as typed, **not trimmed** (`crates/sui-id/src/cli/handlers.rs:887-890`) | refused |
| An administrator, in the console | as typed, trimmed (`crates/sui-id/src/http/handlers/admin/users.rs:175`) | refused (`identity/admin/users.rs:76`) |
| Federation, first sign-in | from the provider's `preferred_username`, keeping only letters, digits, `-`, `_` and `.`, at most 32 characters; else the verified email's local part; else the first 16 characters of the provider's `sub` (`crates/sui-id/src/http/federation_identity.rs:23-49`) | `alice2`, `alice3`… up to 1000, then `alice-<uuid>` (`federation_identity.rs:52-69`) |
| A directory (LDAP) user, first sign-in | the directory's own form of the name (`admin/auth.rs:281`) | the same numbering (`admin/auth.rs:506`) |

A directory user is found again **by the directory's stable ID, not by name** (`users.rs:1078`).

### How sign-in chooses an account (`crates/sui-id/src/http/handlers/admin/auth.rs:236-299`)

1. Look the typed name up locally, exactly.
2. If it is a directory user's row, ask the directory.
3. Otherwise, try the local password.
4. Only if **no local account has that exact name**, and a directory is configured, ask the directory, which compares by its
   own rules.

### What follows, measured and not yet judged

- **C1.** `alice` and `Alice` can be two accounts. A person who types a different case from the one they were given gets
  the same answer as for a wrong password.
- **C2.** A directory user's name in sui-id can differ from what they type: the directory's capitalisation, or `alice2`
  after a collision. They still sign in, because the row is found by the stable ID.
- **C3.** A local account created with exactly the name a directory user types makes that directory user unable to sign
  in. Step 3 answers first, and their attempts count toward the local account's lockout.
- **C4.** A name may hold inner spaces, any script, and any length. Only the browser paths trim it. A name created by
  command-line setup with a space at either end can never be typed at sign-in, which trims.

## §3: what this means, considered

1. **Identity is already the ID, and nothing proposed for `0.97.0` changes that.** The rename stage changes a label. Every
   session, audit record and `sub` keeps pointing at the same ID.
2. **The rename stage's measured harm (P3's lockout) is fully prevented by an exact comparison.** Sign-in is exact, so an
   old login typing `alice` can only ever reach an account named exactly `alice`. Reserving the exact name stops it. The
   case question bears only on P3's second half, references outside sui-id, and only for tools that ignore case.
3. **So the rename stage needs no new name rule.** It needs one thing for robustness: **one comparison, used by sign-in,
   uniqueness and reservation alike**, so that the three can never disagree, and any later rule changes all three at once.
4. **The case question is part of a wider one that is real, but separate: a sign-in name has no rules** (C1, C4), and local
   and directory names can collide (C2, C3). Deciding what a sign-in name is (its characters, length, case, and how local,
   federated and directory names coexist) deserves its own consideration. It should not ride inside the rename stage.
5. **The architect's earlier proposal is withdrawn.** It answered a question no one had asked, before the requirement was
   stated. The wider question is recorded here for `@nabbisen` to schedule or not.
