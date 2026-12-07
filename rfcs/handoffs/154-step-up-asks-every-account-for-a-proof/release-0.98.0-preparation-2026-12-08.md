# `0.98.0`: release preparation

> ## Whose turn it is: **the implementation role's.** Start now, on `main`, in this project's own tree.
> Return it as **one commit on `main`, pushed**. CI runs on the push. Rehearse the release check on it (§H).
> **No full matrix, no `cargo clean` of the workspace, and no cold build on this machine.**

**Dispatched.** 2026-12-08, by the architect.
**What it releases.**
- RFC 154 ([closure assessment](closure-assessment-0.98.0-2026-12-08.md)): every account proves a factor before a
  step-up-gated action.
- `serde_json` 1.0.157 (`c554751`), for RUSTSEC-2026-0650.

**Checklist.** `docs/src/contributing/release-process.md`.
**Step 0** (the advisory lane): `Security audit` run `47931693499` on `83562d5` **failed**. It denied RUSTSEC-2026-0650
and -0649 on `serde_json` 1.0.154. `c554751` bumps it to 1.0.157 (`Cargo.lock` only), and `Security audit` run
`47933219162` on `c554751` passed, 2 of 2. The architect re-runs the audit at Level B.

**Baseline.** The tip of `main` when you start. **Record `git log -1`.**

**Do not touch** `rfcs/`, `ROADMAP.md` or `contracts/owner-attribution-baseline.txt`. The release records are the
architect's.

## A: the version bump

- The six sites in `Cargo.toml`: `version`, and the five internal crates. Each goes from `0.97.1` to `0.98.0`.
- Let cargo refresh `Cargo.lock`, and confirm that only the six workspace members and `xtask` moved. **`serde_json`
  must stay at 1.0.157.**
- **Do not change the Quick Start's `VERSION=`.** The architect changes it at the cut.

## A2: the rehearsal renders what the publish will

ROADMAP's follow-up *"A rehearsal cannot render release notes on a release-prep branch"* falls due here.
- After §C, `## [Unreleased]` is empty.
- `release-artifacts.yml`'s *Render the release notes* step renders `Unreleased` on every rehearsal, so §H's rehearsal
  would fail. Run `47522666858` failed this way at `0.97.1`.

**The rule.** On a rehearsal (any ref that is not a tag):
- render `Unreleased` while it has content;
- once it is empty, render the section for the version in `Cargo.toml`'s `[workspace.package]`, which is what the
  publish will render.

A real publish is unchanged: it still renders the tag's own section. Decide emptiness explicitly. Do not fall back
when the script fails: it exits 1 for a broken link too, and a fallback would hide one.

In that step's `else` branch, replace `version="Unreleased"` with the logic below. The architect ran it on the real
tree, which picks `Unreleased`, and on a copy prepared as §C will leave it, which picks `0.98.0`; extraction exits 0
there, where `Unreleased` exits 1.

```sh
unreleased_lines=$(awk '/^## \[Unreleased\]/{f=1;next} f&&/^## \[/{exit} f&&NF{n++} END{print n+0}' CHANGELOG.md)
if [ "$unreleased_lines" -gt 0 ]; then
  version="Unreleased"
else
  version=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version *= *"\([^"]*\)".*/\1/p' Cargo.toml)
fi
```

Then:
- Update the step's comment, which says *"Unreleased" on a rehearsal*.
- Update the rehearsal wording in `docs/src/contributing/release-process.md`, if it says the same.
- §H's rehearsal is the test: its summary must read `### Release notes (version: 0.98.0)`.

## B: the two pinned documents

Apply `contracts/doc-authority.toml`'s rule (`scripts/check-doc-authority.py`) to the pins in
`docs/development-specification.md` and `docs/threat-model.md`. This is a minor bump. Show the arithmetic for each,
and change a pin only if the rule requires it.

## C: the CHANGELOG

Rename `## [Unreleased]` to `## [0.98.0] — <today>`, and put a new, empty `## [Unreleased]` above it. Then these
edits, and no others.

**C1. No stage narrative, and correct citations.** A reader upgrading from `0.97.1` never saw a stage.
- *Added*: *"(RFC 154 D6)"* after *"refuse it outright"* is the wrong decision; the refusal is what D5 removes. Make
  it *"(RFC 154 D5)"*. The closing *"(RFC 154 stage 2, D4)"* becomes *"(RFC 154 D4)"*.
- *Changed*, first entry: *"(RFC 154 stage 1, D1/D2/D3/D6)"* becomes *"(RFC 154 D1, D2, D3, D6)"*. *"for its
  password"* leaves out the directory account's rebind. Say *"for its password (a directory account's is checked by
  its directory)"*, or equivalent.
- *Fixed*, first entry: delete the sentence from *"All seven already intended …"* to *"… never had)."*. Replace it
  with: *"All seven already meant to return there; the step-up redirect missed it."* Keep the closing sentence about
  the typed return path.

**C2. The downgrade sentence states the rule.** In *Security*, replace *"None of these proofs satisfies an account
that has* since *gained a second factor, or been unlinked, even within the five-minute freshness window, closing a
downgrade path the naive fix would have left open."* with:
*"A proof counts only while the account can still produce it: a password or a provider sign-in stops counting the
moment the account gains a second factor, a password stops counting once the account is linked to a provider, and a
provider sign-in stops counting once it is unlinked, even inside the five-minute window."*

**C3. A second *Security* entry: `serde_json`.** Add it after the RFC 154 entry. Its substance:
- `serde_json` 1.0.157, for **RUSTSEC-2026-0650**: a crafted JSON body could make parsing exhaust the stack and abort
  the process, through the `raw_value` feature that `axum` enables;
- sui-id's parses of untrusted JSON are capped at 64 KiB, and whether that is enough to trigger it was not measured,
  so upgrade;
- **RUSTSEC-2026-0649** is also fixed by this version, and is not reached (sui-id uses no `RawValue`).

Do not name an endpoint.

**C4. The one-line summary** under the heading names every subsection: *Added*, *Changed*, *Fixed* and **Security**.
- First clause: what people can now do. A federated account with no second factor can add one, and change its
  address, after confirming at its provider.
- **It names what an upgrade does to people**: an account with no second factor is now asked for a proof before a
  sensitive action once five minutes have passed since sign-in.
  - local: its password;
  - directory: its directory password;
  - federated: one sign-in at its provider.
- The *Fixed* clause: seven admin actions now return to their own page after step-up.
- The *Security* clause names both entries, each as its entry states it: no account passes a step-up gate on a
  session alone; `serde_json` 1.0.157. **Do not widen or narrow either.**

**C5. Render the Release body, and quote it.** It must exit 0:
`python3.14 scripts/extract-changelog-section.py --changelog CHANGELOG.md --version 0.98.0 --repo nabbisen/sui-id
--ref main --root .`

## D: the upgrade note

In `docs/src/guides/upgrade.md`'s `### v0.98.x`:
- **Replace** *"See the `[Unreleased]` section of `CHANGELOG.md` (not yet tagged)."* with a link to the CHANGELOG
  entry. The anchor GitHub generates for `## [0.98.0] — <today>` is `#0980--<today>`, with a **double** hyphen. Check
  it.
- **The last sentence is false.** *"Enrolling a second factor … removes this extra step"*: an account with a second
  factor is still stepped up, with that factor. Say what is true. Enrolling one changes the proof the page asks for to
  that factor, and the step stays.
- **Add the migration.** `0062_rfc154_federated_step_up_attempt.sql` rebuilds `federation_login_attempt`. Check each
  sentence you write against the file:
  - existing rows are kept, as `sign_in`;
  - nothing references the table, so the rebuild needs no foreign-key handling;
  - a sign-in in progress at the upgrade is unaffected.
- **Read the section once, top to bottom, as an operator would.** Remove any repetition. Say in the return what you
  changed.

## E: one test name

`an_expired_attempt_with_the_starting_session_says_not_completed`
(`crates/sui-id/tests/e2e/r154_stage2_federated_step_up.rs`) forces a failed claim with a wrong browser binding, not
with expiry. Rename it to what it does: `a_failed_claim_with_the_starting_session_says_not_completed`. Fix its doc
comment to match. Change nothing else in it, and run it.

## F: packaging, every crate

After the bump, run `cargo package --workspace --exclude xtask --allow-dirty`. All six must package and verify.
Include the count line of each.

## G: what you must not do

- No tag, no publish, and no `workflow_dispatch` of `publish.yml`.
- No Level B claim.

## H: how to verify

**On this machine**, each under `nice -n 19`, with `CARGO_BUILD_JOBS=8` and `RUST_TEST_THREADS=8`:
- `cargo fmt --all --check`;
- G07 and G07b's clippy commands, counting `^error`;
- the structural gates by their `[gates]` commands: G10b, G11, G13, G14, G15, G16, G20, G21, G23 and G24, plus A3.4
  (`scripts/check-gate-inputs.sh --all --policy contracts/gate-inputs.toml`) and the two fixture scripts in
  `scripts/tests/`. **A3.4 matters here**, because §A2 edits a workflow;
- `cargo audit --deny unsound --deny yanked`: it exits 0;
- the Release-body extraction of §C5;
- `cargo package` of §F.

**On GitHub**, after you commit and push to `main`:
1. **CI** runs on the push. Every job must succeed, none skipped.
2. **The rehearsal**: `gh workflow run release-artifacts.yml --ref main`, after CI has finished, so it builds the same
   commit. Every job must succeed, none skipped. It builds, checks and attests, and publishes nothing. Quote the
   `ldap-smtp-check` job's lines with `user-source cascade matched` and `outbox: mail sent`, and Mailpit's total.
   Quote the notes job's `### Release notes (version: …)` line (§A2).

## I: what to return

`.git-exclude/review-requests/release-0.98.0-preparation-<date>.md`, with:
- the commit's hash, the baseline, and `git log --oneline <baseline>..main`;
- the version sites and the `Cargo.lock` diff;
- §A2's diff;
- the pinned-document arithmetic;
- the summary line, every edited entry as written, and the rendered Release body;
- the upgrade note's `### v0.98.x` section as written, the anchor checked, and what you changed;
- §E's rename, and the test run;
- `cargo audit`'s last line, and `cargo package`'s count lines;
- the CI run id, its job count, and none skipped;
- the rehearsal's run id, its jobs, and the quoted lines.

**Then the architect** reviews it, runs Level B on that exact commit (`CI` and `Security audit`, both by
`workflow_dispatch`), and asks `@nabbisen` for the go-ahead to tag and publish.
