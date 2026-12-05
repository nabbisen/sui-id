# `0.97.1` instead of `0.97.0`: the release check sent its mail through password reset

> ## Whose turn it is: **the implementation role's.** Start now, from the tip of `main` (`cd6a800` or later; `0.97.0` is tagged at `9638b2d`, two commits back).
> Return it as **one commit on `stage/release-0.97.1`, pushed, with `CI` dispatched on it and the release check
> rehearsed on it** (§F). **No full matrix, no `cargo clean` of the workspace, and no cold build on this machine.**
> **Finish with the main tree on `main`.**

**Dispatched.** 2026-12-05, by the architect.
**What happened.**
- `@nabbisen` gave the go-ahead for `0.97.0`. The signed tag `0.97.0` is at `9638b2d`, after Level B on that commit
  (`CI` `47497630100`, 29 of 29; `Security audit` `47497632631`, 2 of 2).
- Its publish, `publish.yml` run `47512561127`, **stopped at the release check** (*LDAP + SMTP check*, RFC 143
  condition 1): *"the forgot-password send never produced the 'outbox: mail sent' log line"*.
- **Nothing was published**: the six crates, the attestation and the Release all come after that job, and were
  skipped. crates.io still has `0.96.0` of every crate.

**Why.** The check creates its administrator with an address (`.github/workflows/release-artifacts.yml:613`), then
asks `/forgot-password` to mail it (`:633`–`:638`) and waits for `outbox: mail sent`. Since RFC 101 R3, in this release,
a reset link goes only to a **verified** address, and that address is not verified. The binary did the right thing; the
check still assumed the old rule. No CI job runs this check (it runs only in a publish or a rehearsal), so nothing saw it
before the tag.

**Why a new version.** A publish runs the workflow files of the tag it is dispatched on. The fix is a new commit, so it
needs a new tag. A pushed tag is not moved. `docs/src/contributing/release-process.md` finishes a stopped publish
either by publishing it late or by a patch release that supersedes it. Publishing late cannot work here, so
**`0.97.1` supersedes `0.97.0`**, as `0.93.1` superseded `0.93.0`.

**Do not touch** `rfcs/`, `ROADMAP.md` or `contracts/owner-attribution-baseline.txt`. The release records are the
architect's.

## A: the check sends a verification link instead

In `.github/workflows/release-artifacts.yml`'s `ldap-smtp-check` job:
- Replace the `/forgot-password` step (`:633`–`:638`) with **a verification link requested by the signed-in
  administrator**: read `_csrf` from `GET /me/security` with the same cookie jar (`$JAR`), then
  `POST /me/security/email/verification` with it (`crates/sui-id/src/http/router.rs:419`). That mails the same
  unverified address, which is exactly what the route is for.
- Keep both assertions: `outbox: mail sent` in the log, and Mailpit's `"total":[1-9]`. Reword the error message
  (`:671`) to name the verification send.
- Add a comment over the new step saying why it is not `/forgot-password`: since `0.97.0`, a reset link goes only to
  a verified address, and the check's administrator has none.
- **Check first that this send logs `outbox: mail sent`.** `email_verification::request` calls `mailer.send`
  (`crates/sui-id-core/src/account/email_verification.rs:227`), as forgot-password does
  (`forgot_password.rs:297`). Confirm that both reach the outbox worker that logs the line
  (`crates/sui-id-core/src/communication/mail/outbox.rs:250`), and say how in the return. If they do not, stop and say
  so. Do not weaken the assertion.

## B: the version bump

The six sites in `Cargo.toml`, `0.97.0` → `0.97.1`, and `Cargo.lock` refreshed. Only the six members and `xtask` move.
**Do not change the Quick Start's `VERSION=`.**

## C: the CHANGELOG

Follow `0.93.1`'s entry and `0.93.0`'s note (`CHANGELOG.md`, `## [0.93.1]` and `## [0.93.0]`).
- **`## [0.97.1] — <today>`**, above `## [0.97.0]`, under a new, empty `## [Unreleased]`:
  - `0.97.0`'s summary paragraph, then one more sentence: *"**This is `0.97.0`'s content**: `0.97.0` was never
    published (see its entry below). The release check is also fixed: it sent its test mail through password reset,
    which from this release goes only to a verified address."*
  - `0.97.0`'s entries, copied unchanged. **No *Fixed* bullet for the check**: no published release had the defect.
- **`## [0.97.0] — 2026-12-05`** keeps its summary and entries. Under its heading, add the note:
  > **Never published; superseded by 0.97.1.** Tagged 2026-12-05 at `9638b2d`. Its publish (run 47512561127) stopped
  > at the release check, before any crate or the GitHub Release was published. The same changes ship as `0.97.1`,
  > with the check fixed.
- Render both. Each must exit 0:
  `python3.14 scripts/extract-changelog-section.py --changelog CHANGELOG.md --version 0.97.1 --repo nabbisen/sui-id
  --ref main --root .`, and the same with `--version 0.97.0`.
- Run `python3.14 scripts/check-published-versions.py --root .` and quote it. It should now accept `0.97.0` as
  superseded. If it does not, say what it reports, and do not change the script.

## D: the upgrade note

`### v0.97.x` stays. Its CHANGELOG link becomes `https://github.com/nabbisen/sui-id/blob/0.97.1/CHANGELOG.md#0971--<today>`.
Check the anchor as before.

## E: what you must not do

- No push to `main`. No tag, no publish, and no `workflow_dispatch` of `publish.yml`.
- No Level B claim.

## F: how to verify

**On this machine**, each under `nice -n 19`, with `CARGO_BUILD_JOBS=8`:
- `cargo fmt --all --check`;
- G10b, G11, G14, G15, G16 and A3.4 (`scripts/check-gate-inputs.sh --all --policy contracts/gate-inputs.toml`), and the
  two fixture scripts in `scripts/tests/`. **A3.4 matters here**, because §A edits a workflow;
- §C's two extractions and `check-published-versions.py`;
- `cargo package --workspace --exclude xtask --allow-dirty`: all six package and verify.

**On GitHub**, after you commit and `git push origin stage/release-0.97.1`:
1. **the rehearsal**: `gh workflow run release-artifacts.yml --ref stage/release-0.97.1`. Every job must succeed,
   none skipped. A rehearsal builds, checks and attests, and publishes nothing (the `announce` job's own summary). Quote the `ldap-smtp-check` job's lines
   with `user-source cascade matched` and `outbox: mail sent`, and Mailpit's total;
2. `gh workflow run ci.yml --ref stage/release-0.97.1`: every job succeeded, none skipped.

## G: what to return

`.git-exclude/review-requests/release-0.97.1-preparation-<date>.md`, with:
- the commit's hash, the baseline, and `git log --oneline <baseline>..stage/release-0.97.1`;
- §A's diff, and how you confirmed that the verification send reaches the outbox worker;
- the version sites and the `Cargo.lock` diff;
- the two rendered summaries, the `0.97.0` note as written, and `check-published-versions.py`'s output;
- the upgrade note's link, with the anchor checked;
- `cargo package`'s count lines;
- the rehearsal's run id, its jobs, and the quoted lines;
- the CI run id, with its job count and none skipped.

**Then the architect** reviews it, fast-forwards `main`, runs Level B on that exact commit, and asks `@nabbisen` for the
go-ahead to tag and publish `0.97.1`.
