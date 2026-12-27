# Held: a mail relay's non-English refusal stops the server. Finding and fix dispatch

**Written.** 2026-12-23, by the architect. **For** the implementation role.
**Release** `0.101.0`. **Held outside git** under `.github/SECURITY.md`: it describes what released versions do. Nothing tracked
names the effect until `0.101.0` is published.
**Whose turn it is:** the implementation role's. **They can start now**, as one separate commit on the stage 1 branch.

## §1: the finding

`redact_smtp_error` (`crates/sui-id-core/src/communication/mail/outbox.rs:301`) cuts the relay's text with `&cleaned[..200]`. That is a
byte position. When it falls inside a multi-byte character, Rust panics. Release builds use `panic = "abort"` (`Cargo.toml:260`), so
**the whole server process ends**, not only the mail worker.

**Measured at `107b7ee3`** with the real queue, worker and SMTP client, built with `panic=abort`, against a local relay that refuses
in its greeting:

| Refusal text | Result |
|---|---|
| English | keeps running, retry recorded |
| Japanese, cut between characters | keeps running |
| Japanese, cut inside a character (the other two alignments) | **exit 134, core dumped** |

**By reading, not run:** the attempt is not counted, because the panic comes before `record_failure`. The row stays `sending`. A
start more than 60 seconds later puts it back in the queue, and the same refusal ends the process again.

- **First affected release:** `0.33.0` (`f9c05172`, 2026-06-05).
- **Who can cause it:** the relay, or someone on the path before encryption starts. If a relay normally answers in a non-English
  language, an ordinary refusal is enough, with nobody meaning harm. A person cannot do it by typing a non-ASCII address: the
  mail library refuses that first, with its own English text.
- **Rating:** likelihood Medium, impact Medium: **Medium**.

## §2: the fix

`&cleaned[..cleaned.floor_char_boundary(200)]`. Prototyped: all three alignments keep running and record the retry.

## §3: tests, in the sibling test file

1. `redact_smtp_error` with multi-byte text at each of the three alignments: no panic, at most 200 bytes before the `…`.
2. The worker, with a stand-in relay that refuses in Japanese at each alignment: the row returns to `queued` with one attempt
   counted, and the worker goes on to the next row.

**Mutation:** restore `[..200]`. Both must fail. Report the lines.

## §4: disclosure

- Commit message and CHANGELOG state the mechanism only: *"SMTP: a stored error text is shortened at a character boundary"*.
  No *crash*, *stops* or *panic* in the commit, the CHANGELOG, a test's name or a comment.
- At the publish, the architect adds the effect to the exposure note.

## §5: the return

To `.git-exclude/review-requests/0.101.0-held-mail-refusal-text-<date>.md`: the commit, each assertion quoted, and the
mutation's failure lines.
