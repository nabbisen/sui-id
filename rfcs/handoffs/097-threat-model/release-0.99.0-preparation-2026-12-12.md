# `0.99.0`: release preparation

> **Published 2026-12-13**, after `0.99.0` (see the [exposure note](exposure-0.99.0-2026-12-12.md)). Held outside the
> repository until then under `.github/SECURITY.md`; the text below is as it was, and its `.git-exclude/` paths name
> the files' held locations.

> **HELD.** This prepares a release that carries held fixes. It moves into `rfcs/handoffs/` after the release is
> published.
> ## Whose turn it is: **the implementation role's.** Start now, in this project's own tree.
> Return it as **one more commit on `stage/0.99.0-stage-2`, on top of `92b4e541`. Commit locally and do not push.**
> `main` stays at `3dc84327` until the release: the architect pushes nothing to it in the meantime.
> **No full matrix, no `cargo clean` of the workspace, and no cold build on this machine.**

**Dispatched.** 2026-12-12, by the architect.

**Scope.** `@nabbisen`, 2026-12-12: *"Yes."* `0.99.0` ships the finished work. RFC 155 and the rest of M5 move to
`0.100.0`.

**What it releases.** Everything on `main` since the `0.98.1` tag, plus the two held commits:
- stage 1 of `0.99.0`'s scope (`d30b613e` … `a4556799`, then the follow-up `8741a259`, `fb7c62ea`).
  [Dispatch](../154-step-up-asks-every-account-for-a-proof/0.99.0-stage-1-every-gated-action-records-its-proof-2026-12-09.md),
  §1 says it in the user's words;
- the browser smoke job, G25 (`0a65c6d7`, `036b5a37`, `9dc30b15`);
- M5 stage 2 part 1: G24 checks a worksheet's claims; `metrics` analysed (`6cac8ea5`, `b1dfd47c`, `eef1bf11`);
- `/metrics` on `metrics_listen_addr` when it is set (`bc8a8b56`, `18d1c942`);
- `1f2b21b5` (directory binds) and `92b4e541` (client registration), **held**.

**Checklist.** `docs/src/contributing/release-process.md`.

**Step 0** (the advisory lane): `Security audit` on `main` at `3dc84327`, dispatched by the architect: run
`48977778983`, **success**, both jobs (`cargo audit` and `openssl freshness`). `Cargo.lock` is unchanged since `0.98.1`;
a local `cargo audit --deny unsound --deny yanked` also exits 0, with the two allowed `unmaintained` warnings (`chrono`,
`paste`). **No dependency moves in this release.**

**Baseline.** `92b4e541`. **Record `git log -1`.**

**Do not touch** `rfcs/`, `ROADMAP.md` or `contracts/owner-attribution-baseline.txt`. The release records are the
architect's.

## The wording rule

Everything tracked that you write (the CHANGELOG, the upgrade note and the commit message) describes **mechanism only**:
- say what this release does. Never say what was possible before it, or that a setting or check did not work;
- no *no longer*, *now refuses*, *previously*, *used to*, *rather than* comparing with an earlier version, *bypass*,
  *exploit*, *attack*, *vulnerab-*, *hole*, *unauthenticated access*, *finding*, `H1`…`H4`, `M1`;
- *"An unauthenticated bind"* is allowed only as the RFC 4513 term, naming what the LDAP source does not send.

## A: the version

The six sites in `Cargo.toml`: `version`, and the five internal crates, each from `0.98.1` to `0.99.0`. Confirm that
`Cargo.lock` moves only the six workspace members and `xtask`. **Do not change the Quick Start's `VERSION=`.** The
architect changes it at the cut.

## B: the two pinned documents

Apply `contracts/doc-authority.toml`'s rule (`scripts/check-doc-authority.py`) to the pins in
`docs/development-specification.md` and `docs/threat-model.md`. This is a minor bump. Show the arithmetic for each, and
change a pin only if the rule requires it.

## C: the CHANGELOG

Rename the empty `## [Unreleased]` to `## [0.99.0] — <today>`, put a new, empty `## [Unreleased]` above it, and write the
entries. Read each commit above for the substance, and check every sentence against the code.

**C1. *Security*.** Six entries, in this order. These are the facts each must carry:
1. **Directory sign-in and an empty password.** Directory sign-in refuses an empty password before any directory is
   asked; for a directory user who has signed in before, it counts as a failed attempt, as a wrong password does. The
   LDAP source never sends a simple bind with an empty password (RFC 4513 §5.1.2 calls that an unauthenticated bind),
   whatever the directory would answer.
2. **An unknown directory username** takes the same steps as a known one with a wrong password: one search and one bind.
3. **`search_timeout_secs`** bounds each directory bind and each whole search. A timeout of `0`, for it or for
   `connect_timeout_secs`, stops startup.
4. **`POST /oauth2/register`** checks the registration token before it reads the request body or hashes a new client
   secret, and is limited to 10 requests a minute per client address.
5. **With `metrics_listen_addr` set**, `/metrics` is served only on that address, and the main listener answers 404.
6. **Stage 1.** Thirteen more gated actions re-check the proof inside their own transaction and record what satisfied it
   (name them as the stage-1 dispatch's §2 table does, in words: disabling, enabling or deleting a client, …).
   Saving a client's edit page runs its three commands (C02, C03 and C10, from `clients_edit_post`) in one transaction:
   all three are saved, or none is, and each still records its own event. Lengthening the idle
   timeout, raising or removing the session cap, or lowering the password minimum asks for a fresh proof.

**C2. *Added*.**
- A confirmation screen before lengthening the idle timeout, raising or removing the session cap, or lowering the
  password minimum: it says what changes. Tightening any of them saves at once.
- After adding a passkey, a message says what happened: added, not added because the confirmation expired, or refused.
  Check the three outcomes against `a1d8f348` and `74926e65`.
- `/metrics` on its own address when `metrics_listen_addr` is set (with §C1's 5, in operator's words).

**C3. *Changed*: what an upgrade does to people.**
- A proof that lapses between opening a page and saving stops the save, for the thirteen actions of C1.6.
- A client's save is complete or not made at all. The *"some fields were saved"* messages are gone.
- `/oauth2/register` answers 429, in the OAuth error format, past 10 requests a minute from one address.
- A `connect_timeout_secs` or `search_timeout_secs` of `0` stops startup, naming the setting.

**C4. Contributors.** The CHANGELOG has recorded gates before (`G24`, `G11`, `G16`). Record, in one entry each, in the
section where earlier gates went: G24 checks each analysed boundary's worksheet; G25 signs in through a real Chromium in
three cases.

No *Fixed* section unless a sentence you write describes a bug in a shipped release that is not a C1 entry. If you
find one, ask in the return rather than add it.

**C5. The one-line summary** under the heading names every subsection: *Added*, *Changed* and **Security**. Its Security
clause names all six: directory sign-in, client registration, `/metrics`, and the gated actions. It ends with:
*"Not a 1.0 candidate; `0.100.0` follows."*

**C6. Render the Release body, and quote it.** It must exit 0:
`python3.14 scripts/extract-changelog-section.py --changelog CHANGELOG.md --version 0.99.0 --repo nabbisen/sui-id
--ref main --root .`

## D: the upgrade note

`docs/src/guides/upgrade.md`'s `### v0.99.x` already has three paragraphs: `/metrics`, the timeouts and the registration
limit.
- **The CHANGELOG link** first, as `### v0.98.x` does. The anchor for `## [0.99.0] — <today>` is `#0990--<today>`, with a
  **double** hyphen. Check it.
- **The timeout and registration paragraphs say *now*.** Remove the word: say what this version does.
- **Add what an administrator will notice from stage 1**: the confirmation screen and its fresh proof for the three
  settings; a lapsed proof stopping a save; client saves complete or not made.
- **No migration** is in this release. Confirm it: `git diff 0.98.1 -- crates/sui-id-store/migrations` is empty.
- **Read the section once, top to bottom, as an operator would.** Say in the return what you changed.

## E: packaging, every crate

After the bump, `cargo package --workspace --exclude xtask --allow-dirty`. All six must package and verify. Include the
count line of each.

## F: what you must not do

- No push, no tag, no publish, and no `workflow_dispatch` of any workflow.
- No Level B claim.
- No amendment of `1f2b21b5` or `92b4e541`. The preparation is its own commit.

## G: how to verify, on this machine

Each under `nice -n 19`, with `CARGO_BUILD_JOBS=8` and `RUST_TEST_THREADS=8`:
- `cargo +stable fmt --all --check`;
- G07 and G07b's clippy commands, with and without `--features ldap`, counting `^error`;
- the structural gates by their `[gates]` commands: G10b, G11, G13, G14, G15, G16, G18, G20, G21, G23 and G24, plus
  A3.4 (`scripts/check-gate-inputs.sh --all --policy contracts/gate-inputs.toml`) and the two fixture scripts in
  `scripts/tests/`;
- `cargo audit --deny unsound --deny yanked` (copy the remaining flags from `.github/workflows/audit.yml`'s `Run cargo
  audit` step), which must exit 0;
- `r120_`, `r122_`, `r147_` and `o2b_docs_` after the docs edit;
- the Release-body extraction of §C6, and `cargo package` of §E.

**Then grep your own diff** for the words in the wording rule, and quote the empty result. Read every sentence too: a
comparison clause can describe an earlier version without any listed word.

## H: what to return

`.git-exclude/review-requests/release-0.99.0-preparation-<date>.md`, with:
- the commit's hash, the baseline, and `git log --oneline main..stage/0.99.0-stage-2` (three commits);
- the version sites and the `Cargo.lock` diff;
- the pinned-document arithmetic;
- the summary line, every entry as written, and the rendered Release body;
- the upgrade note's `v0.99.x` section as written, the anchor checked, and what you changed;
- `cargo audit`'s last line, and `cargo package`'s count lines;
- the test and gate results, and the wording grep.

**Then the architect** reviews it, builds the musl release binary here and runs `release-artifacts.yml`'s LDAP + SMTP
steps with podman on that exact commit (`@nabbisen`, 2026-12-12: *"Locally, no push (Recommended)"*), and asks
`@nabbisen` for the go-ahead to push, tag and publish.
