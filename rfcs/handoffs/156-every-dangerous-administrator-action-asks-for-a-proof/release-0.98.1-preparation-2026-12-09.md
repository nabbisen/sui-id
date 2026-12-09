# `0.98.1`: release preparation

> **Published 2026-12-09, after `0.98.1`, with the [exposure note](exposure-2026-12-09.md).** Held outside the repository
> until then (`.github/SECURITY.md`). It is kept as written: its *Whose turn* lines are historical, and its
> `.git-exclude/` paths name where it was held.

> **HELD.** It prepares a held security release. It moves into
> `rfcs/handoffs/156-every-dangerous-administrator-action-asks-for-a-proof/` after the release is published.
> ## Whose turn it is: **the implementation role's.** Start now, on `main`, in this project's own tree.
> Return it as **one more commit on `main`, on top of `1a0cec6`. Commit it locally and do not push.** The architect
> pushes both commits together, then runs CI, the rehearsal and Level B.
> **No full matrix, no `cargo clean` of the workspace, and no cold build on this machine.**

**Dispatched.** 2026-12-09, by the architect.

**What it releases.**
- RFC 156 (`1a0cec6`, unpushed): role changes and creating or editing a client in the console ask for a fresh proof; the
  setup wizard's breach-check step is bounded to the session that completed setup.
- `serde`, `serde_core` and `serde_derive` 1.0.230 (§A).

**Checklist.** `docs/src/contributing/release-process.md`.

**Step 0** (the advisory lane): the architect ran `cargo audit --deny unsound --deny yanked` on `1a0cec6`
(`Cargo.lock` is unchanged since `d9cc7c4`). It **failed**: `serde`, `serde_core` and `serde_derive` 1.0.229 are
**yanked**. Upstream released 1.0.230 on 2026-12-08, whose notes say it synchronizes serde's `rust-version` with
serde_derive's (serde-rs/serde#3140) and removes an `#[automatically_derived]` attribute on inherent impls (#3133).
No advisory names either version. The only other output is two allowed `unmaintained` warnings (`chrono`, `paste`),
the same as at `0.98.0`.

**Baseline.** `1a0cec6`. **Record `git log -1`.**

**Do not touch** `rfcs/`, `ROADMAP.md` or `contracts/owner-attribution-baseline.txt`. The release records are the
architect's.

**The wording rule.** Everything you write that is tracked (the CHANGELOG, the upgrade note, the commit message) is
**mechanism only**:
- say what the release does, never what was possible before it;
- never name a route or an action as having been open;
- never use *bypass*, *exploit*, *attack*, *stolen*, *vulnerab-* or *hole*.

## A: the version bump, and serde

- **The version.** The six sites in `Cargo.toml`: `version`, and the five internal crates. Each goes from `0.98.0` to
  `0.98.1`.
- **serde.** Run `cargo update -p serde -p serde_core -p serde_derive`, which locks the three to 1.0.230. The architect
  ran the dry run, which said: *"Locking 3 packages to highest Rust 1.95 compatible versions"*.
- **The `Cargo.lock` check.** Confirm that only the six workspace members, `xtask` and those three moved, and that
  `serde_json` stays at 1.0.157.
- **The Quick Start.** **Do not change its `VERSION=`.** The architect changes it at the cut.

## B: the two pinned documents

Apply `contracts/doc-authority.toml`'s rule (`scripts/check-doc-authority.py`) to the pins in
`docs/development-specification.md` and `docs/threat-model.md`. This is a patch bump. Show the arithmetic for each,
and change a pin only if the rule requires it.

## C: the CHANGELOG

Rename the empty `## [Unreleased]` to `## [0.98.1] — <today>`, put a new, empty `## [Unreleased]` above it, and write
the entries. Read `git show 1a0cec6` and RFC 156 (`rfcs/accepted/156-…`) for the substance, and check each sentence
against the code.

**C1. *Security*, first entry (RFC 156).** Its substance, in this order:
- changing a user's role, in every direction, and creating or editing a client in the console now ask for a fresh
  proof. Each is re-checked inside the action's own transaction, and its audit event records what satisfied it;
- the setup wizard's language and breach-check steps answer only the session that completed setup, until the
  breach-check choice is made or that session ends. Outside that session they redirect to the console page where the
  setting lives;
- every authenticated write route is classified in `contracts/step-up-routes.toml`, which a test checks against the
  router.

**C2. *Security*, second entry:** `serde`, `serde_core` and `serde_derive` 1.0.230, replacing the yanked 1.0.229.
State it as a dependency update. Do not call it a vulnerability fix: no advisory names it.

**C3. *Added*.**
- A read-only page for each client, `/admin/clients/{id}`, for administrators and auditors. *Edit* is on it, for
  administrators.
- A confirmation screen before a role change, which shows the current role, the new one and what the new one can do.

**C4. *Changed*: what an upgrade does to people.**
- An administrator is asked for a fresh proof before a role change, and before creating or editing a client, once five
  minutes have passed since their last proof.
- A client edit or creation whose proof lapses keeps the typed values, and links to the proof page in a new tab.
- An auditor who opens a client's edit page is shown the read-only page.
- After saving, a client edit lands on that client's page, not the list.

No *Fixed* section: nothing here was a bug in a shipped release (the corrections in the review rounds were never
released).

**C5. The one-line summary** under the heading names every subsection: *Added*, *Changed* and **Security**. **Do not
widen or narrow** the Security clause beyond what C1 and C2 state: it is role and client changes, and the setup wizard's
breach-check step, not *"every administrator action"*.

**C6. Render the Release body, and quote it.** It must exit 0:
`python3.14 scripts/extract-changelog-section.py --changelog CHANGELOG.md --version 0.98.1 --repo nabbisen/sui-id
--ref main --root .`

## D: the upgrade note

In `docs/src/guides/upgrade.md`'s `### v0.98.x`, add a `0.98.1` part:
- **The CHANGELOG link.** The anchor GitHub generates for `## [0.98.1] — <today>` is `#0981--<today>`, with a
  **double** hyphen. Check it.
- **The migration.** `0063_rfc156_first_run_session.sql` adds one nullable column to `server_settings`. Check each
  sentence you write against the file:
  - it is an `ADD COLUMN`, not a rebuild;
  - on an upgraded deployment the column is `NULL`, so the setup wizard's steps redirect to the console from the first
    request.
- **What an administrator will notice.** C4's first, second and fourth points, in an operator's words.
- **Read the section once, top to bottom, as an operator would.** Say in the return what you changed.

## E: packaging, every crate

After the bump, run `cargo package --workspace --exclude xtask --allow-dirty`. All six must package and verify.
Include the count line of each.

## F: what you must not do

- No push, no tag, no publish, and no `workflow_dispatch` of any workflow.
- No Level B claim.
- No amendment of `1a0cec6`. The preparation is its own commit.

## G: how to verify, on this machine

Run each under `nice -n 19`, with `CARGO_BUILD_JOBS=8` and `RUST_TEST_THREADS=8`:
- `cargo fmt --all --check`;
- G07 and G07b's clippy commands, counting `^error`;
- the structural gates by their `[gates]` commands: G10b, G11, G13, G14, G15, G16, G18, G20, G21, G23 and G24, plus
  A3.4 (`scripts/check-gate-inputs.sh --all --policy contracts/gate-inputs.toml`) and the two fixture scripts in
  `scripts/tests/`;
- `cargo audit --deny unsound --deny yanked`, which must exit 0;
- `sui-id --test e2e` in full, and `sui-id-store --lib`, after the serde update;
- the Release-body extraction of §C6;
- `cargo package` of §E.

**Then grep your own diff** for the words in the wording rule, and quote the empty result.

## H: what to return

`.git-exclude/review-requests/release-0.98.1-preparation-<date>.md`, with:
- the commit's hash, the baseline, and `git log --oneline origin/main..main` (two commits);
- the version sites and the `Cargo.lock` diff;
- the pinned-document arithmetic;
- the summary line, every entry as written, and the rendered Release body;
- the upgrade note's `0.98.1` part as written, the anchor checked, and what you changed;
- `cargo audit`'s last line, and `cargo package`'s count lines;
- the test and gate results, and the wording grep.

**Then the architect** reviews it, pushes both commits, runs CI, the rehearsal (`release-artifacts.yml`) and Level B
on that exact commit, and asks `@nabbisen` for the go-ahead to tag and publish.
