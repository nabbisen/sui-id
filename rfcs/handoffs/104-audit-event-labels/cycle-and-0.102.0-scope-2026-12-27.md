# `0.102.0`: proposed scope

**Status.** **Accepted** 2026-12-28 by `@nabbisen`, both questions as recommended: *"Yes. Accepted. Verify carefully each of them matches my fundamental philosophy."* The verification is §7. RFC 104's rewritten text was accepted the same day; stage 1 is [dispatched](README.md).

**In one sentence:** whoever opens the audit log can tell what happened, to whom, and whether it failed.

## §1: what a person reads today

Measured on the released `0.101.0`, with `sui-id dev`: one wrong password, one sign-in for a name that does not exist, a second wrong password, and one wrong authenticator code. The *Audit log* page, newest first, identifiers shortened here:

| Actor | Action | Target | Outcome |
|---|---|---|---|
| `9e881b8c-…` | `auth.mfa.failure` | `9e881b8c-…` | **ok**, green |
| - | `auth.lockout` | `e6342fc5-…` | **ok**, green |
| - | `auth.login.failure` | `e6342fc5-…` | **ok**, green |
| - | `auth.login.failure` | `nobody-here` | **denied**, red |
| - | `auth.login.failure` | `e6342fc5-…` | **ok**, green |

1. **A failure is shown as a success.** A wrong password, a wrong code and a locked account each read *ok*, in green. In the code, *ok* means that the record was made (`U22Event::result`, in `commands.rs`). No reader can know that. The project's own [event matrix](../../../contracts/audit-coverage-matrix.md) says *denied* is for security events.
2. **One event has two outcomes.** The same `auth.login.failure` is *denied* for a name that does not exist and *ok* for one that does.
3. **Nobody is named.** Actor and target are 36-character identifiers. The dashboard's card names an actor, but for a lockout it shows *ok* and no name: it says that someone was locked out, and not who.
4. **The reason is missing.** The operator's guide says that the row's note tells why a sign-in failed. The page has no note. Only the CSV export has it.
5. **Every action is a code, in every language.** Of 106 registered events, 22 have a translated label, and no page shows one. Six more labels name events that this release does not write. *(Corrected 2026-12-28: this said 105, then 102, which is the number one gate compares; and that the six do not exist. Three are retired events, which older logs still hold.)*
6. **An ordinary user reads the same codes** on their own account page: `auth.login.success`, `user.create`.

**What it costs.** An administrator who suspects that someone is guessing passwords opens this page and sees a column of green. The events themselves are recorded, in order and protected by the chain. What fails is telling a person what they mean. It lets nobody do what they should not, so it can be written here.

## §2: stage 1: the audit log says what happened (RFC 104, widened)

RFC 104 is **Proposed**. It covers only item 5. If §6 is accepted, I rewrite it first, and nothing is built until that text is reviewed and accepted.

- **Each event has a label in every language,** with its code beside it, since operators search and alert on the code. A test binds the labels to the registered events, both ways. This is RFC 104 as it stands.
- **The outcome is that of the thing that happened.** A refused sign-in, a wrong code and a lockout are not shown as *ok*. What each event means is decided once, beside its registration, so that a new event cannot be added without it. The word is translated, and colour is never the only sign.
- **People and apps are named,** with the identifier still there to copy. A deleted account, or a name that never existed, is shown as what it is.
- **The note is on the page.**
- **The dashboard and a person's own page read from the same source,** so that they cannot say something else.

**Old records are never changed:** the chain protects them. The page shows their meaning from the event, so a failure recorded by an older release also reads as a failure.

**Not in it:** new filters, searching by person, alerts. Those are new capabilities, and the feature freeze stands.

## §3: stage 2: M5's last three worksheets (RFC 097)

`browser-application`, `operator-cli` and `database-writer`: the three boundaries of twelve that the threat model has not analysed. They waited for `0.101.0`, which is out. `database-writer` covers the audit record, so it follows stage 1. This work is documents and tests; a defect it finds is handled as before.

M5's own stage 3 (how the boundaries combine, failure and rollback) follows in the next cycle.

**Added 2026-12-29: stage 3**, [two fixes](../097-threat-model/0.102.0-stage-3-two-fixes-2026-12-29.md) that stage 2 found: `dev --db` deletes only what `dev` made, and a failed read of the last audit record refuses the change.

## §4: small truths, carried with stage 1

- **The message for a database this sui-id cannot use** names `sui-id restore`, the form from before `0.93.0`. It works, and prints a note about the new name. An operator reads this message on a bad day: it should give the current form.
- **`audit.yml`'s comment** does not name `chrono`, which its lane now reports.

## §5: what stays out, and why

| Item | Why not now |
|---|---|
| **Replacing `chrono`**, which is no longer maintained | 255 source files use it, and no vulnerability is known. It needs its own measurement and its own cycle. It stays in the register, with its trigger |
| **File modes for the database** | RFC 099, after M5 |
| **Storage and tenancy** | the order stands |
| **Logo upload** (RFC 140, stage 2) | the feature freeze |
| **Smaller leftovers**: what a person's own password change records about the breach check; the method recorded for a directory sign-in; the form sweep of `/setup` | not measured yet. The first two concern what the audit log says, so I check them while rewriting RFC 104, and bring you what I find |

## §6: two questions for the owner

**Q1. Is this the scope:** stage 1, then stage 2, with §4? *Recommended: yes.*

**Q2. From `0.102.0`, should a failure also be recorded as one, and not only shown as one?**

| | The page | The CSV export, and tools that read it | Cost |
|---|---|---|---|
| **A. Only shown** | right, for old and new records | still says *ok* for a failed sign-in | the export and the page disagree |
| **B. Recorded and shown** (*recommended*) | right, for old and new records | right for new records. Older ones keep *ok* | a tool that counts `auth.login.failure` with *ok* must change. The CHANGELOG and the upgrade notes say so |

B is what the event matrix already promises. A would leave the contradiction in the one place that machines read.

## Checked against both principles

- *"finally clean, safe and secure, and robust and sophisticated design"*: one definition of what an event means, read by every page; no event without it; the record and its chain untouched.
- *"APIs and UI/UX for users not to be confused or misunderstand are also very important"*: this is what the release is for. The person who needs the audit log most is reading it in the middle of an incident.

## §7: verified against both principles, 2026-12-28

Each item was followed to the last person who reads the result, on the released `0.101.0` and in its code. The aim of each stands. Built as written here, five details would have harmed someone, and the [rewritten RFC 104](../../accepted/104-audit-event-labels.md) corrects them.

| Item | As written here | What following it showed | Now |
|---|---|---|---|
| The note is on the page | every page | on a person's own page it would show an administrator's reason, and that an e-mail address belongs to someone else | administrators and auditors only (D6) |
| People are named | look up the identifier | someone can type another person's identifier as a user name, and the page would accuse that person | typed text is never an account (D5) |
| The outcome is that of the event | *Refused* beside the existing labels | "Account locked: Refused" says the opposite | the label and the outcome are written as a pair (D1) |
| A failure is recorded as one | for every failure | an e-mail change to a taken address must stay `ok`, or the person asking learns that it is taken | kept, and named as the exception (D3) |
| Labels for registered events | only those | upgraded logs hold retired events | retired events have labels too (D1) |

**The other items hold as written.**
- *Stage 2* changes documents and tests only.
- *The restore line:* both forms were run, and both restore. The refusal gives the current one.
- *`audit.yml`'s comment* says that the lane's warnings come from build-time crates that nobody here can remove. `chrono` is a direct dependency, so the sentence is no longer true.

**The two leftovers §5 promised to check:**
- *The breach check* contradicts the settings page, which says that a match is recorded. It joins RFC 104 (D9).
- *The sign-in method:* session lists show `fed`, in every language, for a directory account and for an identity provider alike, and the user detail page shows `recoverycode`. The recorded method is right and stays. The words join §4: translated, and a directory is called a directory.

## §8: what was added after the scope was accepted

- *Stage 3*, two fixes that stage 2 found, and the language lists: accepted 2026-12-30.
- *Stage 4*, sign-out by an application, and *stage 5*, two small fixes: accepted 2026-12-31.

Stages 2 to 5 landed on `main` on 2026-12-31.
