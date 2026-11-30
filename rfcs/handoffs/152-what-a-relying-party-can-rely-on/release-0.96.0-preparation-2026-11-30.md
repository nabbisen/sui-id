# `0.96.0`: release preparation

> ## Whose turn it is: **the implementation role's.** Start now, from the tip of `main`.
> Return it as **one commit on `stage/release-0.96.0`, pushed, with `CI` dispatched on it** (§G). **No full matrix,
> no `cargo clean`, and no cold build on this machine.** **Finish with the main tree on `main`.**

**Dispatched.** 2026-11-30, by the architect.
**What it releases.** RFC 152, complete: Q6a, Q6, Q6b, and the Q6c–Q8 series
([closure assessment](closure-assessment-0.96.0-2026-11-30.md)).
**Checklist.** `docs/src/contributing/release-process.md`.
**Step 0** (the advisory lane, read before the preparation):
- `Security audit` run `46426154435`, on `main` at `782d823`, **failed**: RUSTSEC-2026-0620, published 2026-11-29, in
  `curve25519-dalek` 4.1.3, reached through `ed25519-dalek` 2.2.
- **Fixed before this dispatch** by `ed25519-dalek` 3.0, with `curve25519-dalek` 5.1.0 (`f1a9ea4`, on `main`). That
  commit carries an RFC 8032 known-answer test, and the CHANGELOG's *Security* entry with the exact exposure.
- The audit on it is green: `Security audit` `46427805572` (2 of 2), with CI `46427800469` (29 of 29), on `f1a9ea4`.

**Baseline.** The tip of `main` when you start. **Record `git log -1`.**

**Do not touch** `rfcs/`, `ROADMAP.md` or `contracts/owner-attribution-baseline.txt`. The release records are the
architect's.

## A: the version bump

- The six sites in `Cargo.toml`: `version`, and the five internal crates. Each goes from `0.95.0` to `0.96.0`.
- Let cargo refresh `Cargo.lock`, and confirm that only the six workspace members and `xtask` moved.
- **Do not change the Quick Start's `VERSION=`.** The architect changes it at the cut.

## B: the two pinned documents

Apply `contracts/doc-authority.toml`'s rule (`scripts/check-doc-authority.py`) to the pins in
`docs/development-specification.md` and `docs/threat-model.md`. This is a minor bump. Show the arithmetic for each, and
change a pin only if the rule requires it.

## C: the CHANGELOG

- Rename `## [Unreleased]` to `## [0.96.0] — <today>`, and put a new, empty `## [Unreleased]` above it.
- **Keep every entry as it is.**
- **The one-line summary** under the heading names every subsection: today *Changed*, *Added* and **Security**.
  - Its first clause says what a relying party can now rely on (RFC 152).
  - The *Security* clause states the exposure as the entry does: only a source build with a nightly compiler, on a CPU
    with AVX-512 IFMA, contained the affected backend. Do not widen or narrow it.
  - **It also names the two things an upgrade does to people**:
    - every refresh token issued before it is revoked, so each user signs in once per app;
    - userinfo returns `preferred_username` and `name` only under `profile`.
- Render the Release body, and quote it. It must exit 0:
  `python3.14 scripts/extract-changelog-section.py --changelog CHANGELOG.md --version 0.96.0 --repo nabbisen/sui-id --ref
  main --root .`

## D: the upgrade note

In `docs/src/guides/upgrade.md`, `### v0.96.x (unreleased)` becomes `### v0.96.x`.
- **Three migrations, not two.** It says *"Two migrations, `0056` and `0057`"*, but Q7 added **`0058`**, which drops
  `is_active` and `rotated_at` from `signing_keys`. Say what each of the three does, in one sentence each.
- **Keep the two preview queries** before the migrations run. They are the operator's only look before an
  irreversible change.
- **Link the CHANGELOG entry** at the anchor GitHub generates for `## [0.96.0] — <today>`: `#0960--<today>`, with a
  **double** hyphen. Check it.
- **Read the whole section once, top to bottom, as an operator would.** Five stages wrote into it. Remove any sentence
  that a later stage made untrue, and any repetition, and say in the return what you removed.
  - The section was found spliced once already, in the series' review.

## E: packaging, every crate

After the bump, run `cargo package --workspace --exclude xtask --allow-dirty`. All six must package and verify. Include
the count line of each.

## F: what you must not do

- No push to `main`. No tag, no publish, and no `workflow_dispatch` on `main`.
- No Level B claim.

## G: how to verify

**On this machine**, each under `nice -n 19`, with `CARGO_BUILD_JOBS=8` and `RUST_TEST_THREADS=8`:
- `cargo fmt --all --check`;
- the structural gates by their `[gates]` commands: G10b, G11, G13, G14, G15, G16, G21, and G23;
- the Release-body extraction of §C;
- `cargo package` of §E.

**On CI**:
1. commit;
2. `git push origin stage/release-0.96.0`;
3. `gh workflow run ci.yml --ref stage/release-0.96.0`;
4. watch the run by its id.

It must finish with every job succeeded and none skipped.

## H: what to return

`.git-exclude/review-requests/release-0.96.0-preparation-<date>.md`, with:
- the commit's hash, and `git log --oneline <baseline>..stage/release-0.96.0`;
- the version sites and the `Cargo.lock` diff;
- the pinned-document arithmetic;
- the summary line, and the rendered Release body;
- the upgrade note's `### v0.96.x` section as written, the anchor checked, and what was removed;
- `cargo package`'s count lines;
- the CI run id, and its job count with none skipped.

**Then the architect** reviews it, fast-forwards `main`, runs Level B on that exact commit (`CI` and `Security audit`,
both by `workflow_dispatch`), and asks `@nabbisen` for the go-ahead to tag and publish.
