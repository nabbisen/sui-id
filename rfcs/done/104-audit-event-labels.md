# RFC 104 — Audit event labels shown, and bound to the registered events

**Status.** Implemented (v0.102.0)
**Closure reviewed on.** 2026-12-31, on the architect's [closure check](../handoffs/104-audit-event-labels/closure-check-2026-12-31.md): every rule in it, with its code and its test. The first check left it open; the second, after the repairs, closed it.
**Closure approved by.** `@nabbisen`, 2026-12-28, accepting this RFC with its closure prerequisites (*Approved by*, below).
**Closure evidence.** The [second check](../handoffs/104-audit-event-labels/closure-check-2026-12-31.md), its second check, rule by rule. It is the architect's own check, and the architect wrote this RFC. Released in `0.102.0`.
**Accepted on.** 2026-12-28
**Approved by.** `@nabbisen`, 2026-12-28: *"Yes. Accepted. Verify carefully it matches my fundamental philosophy."*
**Amended.** 2026-12-28, by the architect, in that check: D1's wording rule names both readers, D3 gains the *Done or Refused* declaration, and D5's exclusion happens in the query. Each makes an accepted sentence true ([record](../handoffs/104-audit-event-labels/design-review-2026-12-28.md)).
**Security review.** Required
**Design prerequisites.** None.
**Implementation prerequisites.** This RFC Accepted.
**Closure prerequisites.** Every registered event has a label in every locale in `Locale::ALL` and a declared outcome and target kind, and a test fails when one is missing; no page shows a refusal or a failure as a success, for new rows or old; no note reaches a person's own page; each rule in §D1 to §D9 is held by a test that a planted fault makes fail.
**Tracks.** Audit legibility.
**Touches.** `crates/sui-id-store/src/registry.rs`, `crates/sui-id-store/src/commands.rs`, `crates/sui-id-store/src/repos/audit.rs`, `crates/sui-id-core/src/events.rs`, `crates/sui-id-i18n/`, the audit, dashboard, user detail and account overview pages, `contracts/audit-coverage-matrix.md`, `docs/ui-ux-contracts.md`, `docs/src/reference/audit-events.md`.
**Independent design review.** [Design review record, 2026-12-28](../handoffs/104-audit-event-labels/design-review-2026-12-28.md). By `@nabbisen`, who did not author this RFC.
**Accountable owner and approver.** `@nabbisen`.
**RFC author / architect.** High-capability model, requirements-architect role.
**Handoff.** [`../handoffs/104-audit-event-labels/README.md`](../handoffs/104-audit-event-labels/README.md)

*Rewritten 2026-12-28 for the [accepted scope of `0.102.0`](../handoffs/104-audit-event-labels/cycle-and-0.102.0-scope-2026-12-27.md). The September text covered labels only. The title is kept, because other records link to it.*

## Summary

Whoever opens the audit log can tell what happened, to whom, and whether it failed.

## What is wrong today

Measured on the released `0.101.0`; the scope's §1 has the page.

1. A wrong password, a wrong code and a lockout read **ok**, in green. *ok* means that the record was made.
2. One failure has five spellings: `ok`, `denied`, `fail`, `failure`, `error`. The pages colour three of them as failures. `failure`, which refused e-mail changes and failed mail record, is shown in neutral grey.
3. Actors and targets are identifiers. The dashboard says that someone was locked out, and not who.
4. Actions are codes in every language, also on a person's own page. Labels exist for 22 of the registered events, and no page reads them.
5. The [UI contract](../../docs/ui-ux-contracts.md) §8 already promises a translated label beside the code.
6. The settings page says that the breach check in *Warn* mode "records a match in the audit log". When a person changes their own password, it records nothing.

## Decision

### D1. Each event has a label, and the label and the outcome read as one true statement

- Every registered event has a label in every locale. So does every *retired* event listed in `audit-events.md`, because upgraded installations still hold those rows. An action in neither list shows its code alone.
- **The pair is what a person reads.** "Account locked: Refused" would say that the lock was refused. So a label names the attempt that was refused, and then what followed:

| Event | Label | Outcome |
|---|---|---|
| `auth.login.failure` | Sign-in | Refused |
| `auth.lockout` | Sign-in; account now locked | Refused |
| `auth.mfa.failure` | Second sign-in step | Refused |
| `auth.refresh.theft_detected` | Reuse of an old app sign-in; app signed out | Refused |
| `auth.password.reset_email_failed` | Sending a password reset email | Failed |
| `user.disable` | User disabled | Done |

- **An event that a person can see on their own page is worded for that person**, and an administrator reads the same words. "Refresh token" is not one of them. An event that only administrators see uses the words of the console's own pages.

  The [handoff](../handoffs/104-audit-event-labels/README.md) lists the pair for every event.
- A test binds the labels to the registered and retired events, both ways, and to the *Label* column of `audit-events.md`.

### D2. Three outcomes

| Shown | Meaning | Recorded |
|---|---|---|
| **Done** | it happened | `ok` |
| **Refused** | sui-id did not allow it | `denied` |
| **Failed** | sui-id tried, and could not | `failure` |

`token.introspect` keeps `active` and `inactive`, which are answers and not failures. The words are translated. Colour is never the only sign.

### D3. The event decides its outcome, once

Each event declares, where it is registered, that it is always *Done*, always *Refused*, always *Failed*, or *Done or Refused*. (`token.introspect` declares its two answers.) The declaration has no default, so a new event cannot be added without one. A writer of an *always* event cannot record another outcome.

The pages take the outcome of an *always* event from the declaration, and of the others from the row, where anything but `ok` reads *Refused*. So a wrong password recorded by an older release also reads *Refused*, and so does an e-mail change that an older release refused and recorded as `failure`. **No old row is changed:** the chain covers it.

**One exception is deliberate, and stays.** An e-mail change to an address that another account holds is recorded as `ok`, so that the person asking cannot learn that the address is taken. Its note tells the administrator.

### D4. What new rows record

| Events | Until now | From `0.102.0` |
|---|---|---|
| `auth.login.failure` (wrong password), `auth.lockout`, `auth.mfa.failure`, `auth.mfa.lockout`, `auth.step_up.failure`, `auth.step_up.session_revoked`, `auth.refresh.theft_detected` | `ok` | `denied` |
| `settings.pending_change.binding_failed`, `auth.password.reset_throttled`, and refused requests in `auth.email.change_requested`, `user.email_change_requested` and `auth.email.verification_requested` | `failure` | `denied` |
| `auth.federation.signin.upstream_failure` | `fail` or `denied` | `failure` |
| `audit.chain.verification_failed` | `error` | `failure` |

The CHANGELOG and the upgrade notes carry this table, and say that a tool counting by event name needs no change.

### D5. People and apps are named, and never wrongly

- Each event declares what its target is: an account, an app, a provider, a signing key, or something else. Only then is an identifier looked up. The identifier stays on the page, and copyable.
- The name shown is the current one. A deleted account shows its name and the word *deleted*. An identifier that finds nothing is shown as it is.
- **A name that someone typed is shown as typed text, never as an account.** For a sign-in refused before any credential check, the target is whatever was typed. Measured: typing an account's identifier as the user name makes a row that looks like that account's own, and it appears on that person's page. Both stop. The person's page leaves such rows out in its query, before its limit of ten, so that they cannot push real ones off. The counted refusal carries `count=` in its note and the other does not, which also tells old rows apart.

### D6. The note is shown to administrators and auditors only

It appears under the action, on the audit log and on the user detail page, exactly as recorded. No column is added: RFC 149 measured that a sixth makes the page scroll sideways. The same two roles already read it in the CSV export.

**It never appears on a person's own page.** It can hold an administrator's reason for disabling them, and the fact that D3's exception hides.

This amends §8 of the UI contract, which says "Failures show the result code, not the reason". That rule and the operator's guide, which sends the reader to the note, cannot both stand.

### D7. A person's own page

Label and outcome, in their language, without the code. A refused sign-in that was not theirs then reads *Sign-in: Refused*, where today it reads *ok*.

### D8. The dashboard card

It names whom an event concerns as well as who acted. A lockout after wrong second-factor codes joins the card; today only a lockout after wrong passwords is there.

### D9. The breach check is recorded wherever a password is chosen

`auth.password.changed_self` carries `hibp=warned` and `hibp=unavailable`, with the meanings they have for a password reset.

## Unchanged

The filter (by code), the row identifier that is copied, the CSV columns, the chain and its verification.

## Not in it

New filters, search by person, alerts, and telling a person that the password they just chose is in a known breach. Those are new capabilities, and the feature freeze stands.

## Alternatives rejected

- **Correct only the pages.** The export would still say `ok` for a refused sign-in, in the one place that machines read.
- **Rewrite old rows.** It would break the chain.
- **One word for refused and failed.** An administrator does something different for each: one is a person or an attacker, the other is a mail server.
- **Look up every identifier in every table.** It would name whoever a stranger typed.

## Against both principles

- *"finally clean, safe and secure, and robust and sophisticated design"*: one declaration, read by every page, and no event without it; the record is untouched; D5 and D6 keep the page from misattributing and from telling a person what they must not learn.
- *"APIs and UI/UX for users not to be confused or misunderstand are also very important"*: each row is one true statement in the reader's language, and the export agrees with the page.
