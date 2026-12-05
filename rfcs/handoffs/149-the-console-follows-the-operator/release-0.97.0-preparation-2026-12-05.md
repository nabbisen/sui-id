# `0.97.0`: release preparation

> ## Whose turn it is: **the implementation role's.** Start now, from the tip of `main`.
> Return it as **one commit on `stage/release-0.97.0`, pushed, with `CI` dispatched on it** (§H). **No full matrix,
> no `cargo clean` of the workspace, and no cold build on this machine.** **Finish with the main tree on `main`.**

**Dispatched.** 2026-12-05, by the architect.
**What it releases.** Cycle R: RFC 150 (series 1), RFC 101 (R3, series 2, R7) and RFC 153 (R6)
([closure assessment](closure-assessment-0.97.0-2026-12-05.md)).
**Checklist.** `docs/src/contributing/release-process.md`.
**Step 0** (the advisory lane): `Security audit` run `47477375027` passed, 2 of 2, on `deaaa61`. `main` has moved
since only by `1bc052c`, which changes documents only. The architect re-runs the audit at Level B.

**Baseline.** The tip of `main` when you start. **Record `git log -1`.**

**Do not touch** `rfcs/`, `ROADMAP.md` or `contracts/owner-attribution-baseline.txt`. The release records are the
architect's.

## A: the version bump

- The six sites in `Cargo.toml`: `version`, and the five internal crates. Each goes from `0.96.0` to `0.97.0`.
- Let cargo refresh `Cargo.lock`, and confirm that only the six workspace members and `xtask` moved.
- **Do not change the Quick Start's `VERSION=`.** The architect changes it at the cut.

## B: the two pinned documents

Apply `contracts/doc-authority.toml`'s rule (`scripts/check-doc-authority.py`) to the pins in
`docs/development-specification.md` and `docs/threat-model.md`. This is a minor bump. Show the arithmetic for each, and
change a pin only if the rule requires it.

## C: the CHANGELOG

- Rename `## [Unreleased]` to `## [0.97.0] — <today>`, and put a new, empty `## [Unreleased]` above it.
- **Keep every entry as it is, except one.** The *Fixed* entry opens *"A Chromium-based browser (Chrome, Edge, and
  others), and others that apply `form-action` …"*. "and others" appears twice. Make it read: *"Chromium-based browsers
  (Chrome, Edge, and others), and any other browser that applies `form-action` to the redirects following a form, could
  silently stop …"*, and adjust only the verbs that agreement requires.
- **The one-line summary** under the heading names every subsection: today *Added*, *Changed*, *Fixed* and
  **Security**.
  - Its first clause says what people can now do: an administrator can edit and rename a user (RFC 150); a person can
    verify and change their own email address (RFC 101).
  - **It names the two things an upgrade does to people and operators**:
    - a password-reset link now goes only to a verified address, and no existing address is verified at the upgrade;
    - `backup create` with the key in `SUI_ID_MASTER_KEY` now refuses without `--encrypt`, so a script that ran it
      without that flag fails.
  - The *Fixed* clause: a sign-in, consent or account choice in a Chromium-based browser now returns to the
    application (RFC 153).
  - The *Security* clause names all three entries: OpenSSL 3.5.10 in the release binaries; `/metrics` honouring an ended
    session (off by default); master-key rotation leaving five sealed columns under the old key. **State each as its
    entry does. Do not widen or narrow it.**
- Render the Release body, and quote it. It must exit 0:
  `python3.14 scripts/extract-changelog-section.py --changelog CHANGELOG.md --version 0.97.0 --repo nabbisen/sui-id --ref
  main --root .`

## D: the upgrade note

In `docs/src/guides/upgrade.md`, `### v0.97.x (unreleased)` becomes `### v0.97.x`.
- **The migrations paragraph.** Check each sentence against `crates/sui-id-store/src/migrations/0059_*.sql`,
  `0060_rfc101_email_verification.sql` and `0061_rfc101_email_change.sql`. Name the columns `0060` adds to `users`.
  Correct anything the files do not say.
- **Link the CHANGELOG entry** at the anchor GitHub generates for `## [0.97.0] — <today>`: `#0970--<today>`, with a
  **double** hyphen. Check it.
- **Read the whole section once, top to bottom, as an operator would.** Several stages wrote into it. Remove any sentence a
  later stage made untrue, and any repetition, and say in the return what you removed. Two things to check by name:
  - the paragraph on changing an address was extended twice, in R7 and its fix round. Read it as one paragraph;
  - the form-action paragraph says *"Nothing to configure"*. Confirm it against `docs/src/guides/operators.md`'s
    *Security headers* section, which it links.

## E: the one code change

`crates/sui-id/tests/e2e/webauthn_softauth.rs` hand-rolls `base64url_nopad`. `base64ct` is already a dependency of
`sui-id` (`crates/sui-id/Cargo.toml`, both the normal and the dev section), and `sui-id-core` uses
`base64ct::Base64UrlUnpadded::encode_string` (`crates/sui-id-core/src/authn/mfa.rs:438`).
- Replace the hand-rolled encoder with it. Delete `base64url_nopad`.
- Run `e2e::r153_r6_continue_page::e4_passkey_sign_in_to_an_oauth2_next_walks_to_the_client`, and every test that uses
  the soft authenticator (`grep -rln webauthn_softauth crates/sui-id/tests`). Each must pass.
- **No mutation is asked.** The server decodes these fields with `base64urlsafedata` 0.5.5, which accepts URL-safe and
  standard base64, padded or not (its `src/lib.rs:105`). So a wrong-but-valid base64 variant cannot fail a test, and
  this change is hygiene only: one encoder in the codebase instead of two.

## F: packaging, every crate

After the bump, run `cargo package --workspace --exclude xtask --allow-dirty`. All six must package and verify. Include
the count line of each.

## G: what you must not do

- No push to `main`. No tag, no publish, and no `workflow_dispatch` on `main`.
- No Level B claim.

## H: how to verify

**On this machine**, each under `nice -n 19`, with `CARGO_BUILD_JOBS=8` and `RUST_TEST_THREADS=8`:
- `cargo fmt --all --check`;
- G07 and G07b's clippy commands, counting `^error`, because of §E;
- the structural gates by their `[gates]` commands: G10b, G11, G13, G14, G15, G16, G20, G21, G23 and G24, plus A3.4
  (`scripts/check-gate-inputs.sh --all --policy contracts/gate-inputs.toml`) and the two fixture scripts in
  `scripts/tests/`;
- the Release-body extraction of §C;
- `cargo package` of §F.

**On CI**:
1. commit;
2. `git push origin stage/release-0.97.0`;
3. `gh workflow run ci.yml --ref stage/release-0.97.0`;
4. watch the run by its id.

It must finish with every job succeeded and none skipped.

## I: what to return

`.git-exclude/review-requests/release-0.97.0-preparation-<date>.md`, with:
- the commit's hash, the baseline, and `git log --oneline <baseline>..stage/release-0.97.0`;
- the version sites and the `Cargo.lock` diff;
- the pinned-document arithmetic;
- the summary line, the corrected *Fixed* opening, and the rendered Release body;
- the upgrade note's `### v0.97.x` section as written, the anchor checked, and what was removed or corrected;
- §E's diff, and the tests run with their counts;
- `cargo package`'s count lines;
- the CI run id, and its job count with none skipped.

**Then the architect** reviews it, fast-forwards `main`, runs Level B on that exact commit (`CI` and `Security audit`,
both by `workflow_dispatch`), and asks `@nabbisen` for the go-ahead to tag and publish.
