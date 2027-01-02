# Publishing to crates.io

This document captures the order and the commands used to publish sui-id's
crates. It exists for the maintainers' benefit; users do not need it.

## Crate dependency graph

| Crate | Internal dependencies |
|---|---|
| `sui-id-shared` | *none* |
| `sui-id-i18n` | *none* |
| `sui-id-store` | `sui-id-shared` |
| `sui-id-core` | `sui-id-shared`, `sui-id-store`, `sui-id-i18n` |
| `sui-id-web` | `sui-id-shared`, `sui-id-store`, `sui-id-i18n` |
| `sui-id` | all five |

```
sui-id-shared ──┬── sui-id-store ──┬── sui-id-core ──┐
                │                  │                 │
sui-id-i18n ────┴──────────────────┴── sui-id-web ───┴── sui-id
```

`sui-id` (the binary crate) is what users install with `cargo install sui-id`.
The **five** `sui-id-*` library crates are implementation detail; they are
published because the binary depends on them, not because they are intended
as a public library API.

## How a release is published

**From `0.87.0` onward the publish is a workflow, not a command anyone
runs** — `.github/workflows/publish.yml` (RFC 141). Nobody holds a
crates.io token: the workflow mints a short-lived one per crate through
Trusted Publishing (OIDC). The manual loop below is still correct, and
is the fallback while Trusted-Publishing-only mode is off; it is not
the normal path.

**Trigger.** `workflow_dispatch`, with the version tag as its one input
(`0.87.0`, no leading `v`). **Not** a tag push: pushing a tag must not
by itself be authority to publish, so the two are kept separate.

**Dispatched against the tag itself, not `main`**: `gh workflow run
publish.yml --ref 0.87.0 -f tag=0.87.0`, or, in the GitHub UI, "Use
workflow from" set to the tag, not the default branch. `verify` refuses
otherwise (below). This is what makes the build-provenance attestation
(RFC 143 stage 2 part C) correct: an attestation records the commit
the *run* started on, and a run dispatched from `main` while naming a
different tag as a string input would attest the wrong commit —
correct only as long as `main` had not moved past the tag since, which
is not something to depend on.

**What runs, in order:**

1. **`audit` — a fresh `Security audit` scan of this exact commit**
   (0.103.0 stage 1 Part C). Runs `.github/workflows/audit.yml` itself,
   as a `workflow_call`: a reusable-workflow run checks out the same
   commit this run was dispatched against, so this is always a scan of
   the commit being published, never a lookup that could name a stale
   run or find none at all for a commit nothing had ever pushed (the
   gap the earlier, API-lookup-based check had). `verify` below
   `needs:` this job, so Level B is not even checked until a fresh scan
   of this commit has already concluded `success`.
2. **`verify` — Level B and release identity.**
   `scripts/check-publish-preconditions.py` checks four independent
   conditions and reports all of them rather than stopping at the
   first: this run was itself dispatched against the tag (its own ref
   type, ref name and commit all match); the tag is **annotated** and
   its commit is an ancestor of
   `main`; the six `Cargo.toml` version fields equal the tag; and the most
   recent `CI` run of event `workflow_dispatch` **on that exact
   commit** concluded `success` with **0 skipped**. (A fifth condition,
   a `Security audit` run on the same commit, was checked here via a
   GitHub API lookup until 0.103.0 stage 1 Part C; it is now the
   `audit` job above, which this job `needs:`.) It distinguishes
   *refused* (exit 1) from *could not be checked* (exit 2) — "verified
   and it says no" and "the network failed" must never read the same
   to whoever is watching the job. A separate step
   (`scripts/check-priorities.py`, Part D) then checks the same tagged
   commit's `ROADMAP.md`, "The owner's priorities" table. Once a
   release is inside the priorities programme's active range, its own
   `ROADMAP.md` must already show the table moved on past it, as that
   table's own heading explains.
3. **`build-artifacts` — builds, checks and attests the static release
   binaries** (RFC 143 stage 2), calling `release-artifacts.yml` as a
   reusable workflow on the exact commit `verify` vouched for. A build
   failure here costs nothing: nothing has been published yet.
4. **The `release` environment — no approval pause, by decision.** The
   `publish` job runs in the `release` environment, which **has no required
   reviewer**: `@nabbisen`, 2026-11-08: *"Denied. It is for release stability and treated as a future improvement, for the configuration harms productivity now."*
   So `publish` starts as soon as `verify` and `build-artifacts` pass. **The
   human decision is the dispatch itself**: whoever runs `gh workflow run
   publish.yml --ref <tag> -f tag=<tag>` is approving the release, and should
   do it only after the step 5 reading below. A required reviewer remains the
   intended shape (RFC 141 §2), deferred as a future improvement.
5. **Six publishes**, written as six named steps in the order below,
   each preceded by its own token mint. `cargo publish` waits for the
   crate to reach the **index** before returning, but **not** for the
   download CDN that the next crate's verification fetches from. So after
   each of the first five, `scripts/wait-for-crate-download.py` polls the
   exact URL cargo will fetch, until it answers. It never sleeps a fixed
   time, and fails with the URL and status if the CDN never answers.
   *(Added in `0.91.1`, after `0.91.0`'s publish stopped on a cached 404 for
   a crate published seconds before.)*
6. **A partial-publish report, on failure**, naming exactly which
   crates already reached the registry. That is the state `cargo yank`
   cannot undo and the one a retry must not repeat — retry from the
   next crate, never from the first. Also says, now, that no GitHub
   Release was created. **The workflow cannot itself resume from the
   next crate**: a re-run starts again at `sui-id-shared`, which then
   already exists. So a stopped publish is finished one of two ways:
   - **by the manual loop below**, from the next crate, which needs the
     workstation token while Trusted-Publishing-only mode is off;
   - **or by a patch release that supersedes it**, published whole through
     the workflow, with the stopped version recorded in `CHANGELOG.md` as
     *never published in full; superseded* (as `0.91.0` was, by `0.91.1`).
7. **`github-release` — creates the Release** (RFC 143 stage 3), after
   `publish` succeeds, in the `release` environment, with `contents:
   write` and nothing else. Downloads the artifacts `build-artifacts`
   already attested (re-checking `sha256sum -c SHA256SUMS` before
   attaching them), **refuses if a Release for the tag already exists**
   (never overwrites), creates it with `--verify-tag` (so it cannot
   create the tag itself) and the already-rendered notes, then confirms
   the Release lists exactly the three expected assets with matching
   digests. **If this job fails**, all six crates are already
   published, and its failure report says which of two cases it is.
   **No Release was created:** re-run only this job (nothing depends
   on it, and the earlier jobs' artifacts carry over); the report gives
   the manual `gh release create` command as a fallback. **A Release
   was created but failed the check after it:** do not re-run, since
   the job refuses an existing Release. Inspect its assets against
   `SHA256SUMS`, and if they are wrong, delete the Release (not the
   tag) before re-running.

**After the run, look at the Release page**: exactly three assets
(`sui-id-x86_64-unknown-linux-musl`, `sui-id-aarch64-unknown-linux-musl`,
`SHA256SUMS`) and the version's notes. `github-release` has already
checked the asset list and each digest, so this confirms that it ran
and that the notes read as intended. It is not a second check.

**What is still a person's**, and deliberately: the tag itself, the
judgement that a commit is ready, and the step 0 and step 5 readings of
the `Security audit` lane below. This workflow automates the mechanical
step, not the decision.

**Two repository-side configurations make it work, and are the
maintainer's own** — neither can be performed by anything in this
repository:

- **Six per-crate Trusted Publishing configurations on crates.io**, one
  for each crate in the list below, each naming this repository, the
  workflow filename `publish.yml` and the environment `release`.
- **The `release` GitHub Environment.** It exists, and Trusted Publishing
  names it, so it must not be renamed or removed. **It has no required
  reviewer**, by the decision quoted in step 4. If one is added later, add it
  before a dispatch, never during one: a job that names an environment picks
  up its protection rules when the job starts.

**Only after a first successful workflow publish**: enable
Trusted-Publishing-only on all six crates and revoke the workstation
API token. In that order — so a failure of the new path falls back to
the old one instead of locking the project out of its own registry.

## Publication order

This is the order the workflow's six steps follow, and the order to
follow by hand if the fallback is ever needed.

Publish strictly bottom-up. Each `cargo publish` step both uploads the
crate *and* updates the local crates.io index, so the next step can find
its dependency.

```bash
# 1. Foundation: shared types (no internal deps)
cargo publish -p sui-id-shared

# 2. Foundation: i18n (no internal deps)
cargo publish -p sui-id-i18n

# 3. Storage: depends on sui-id-shared
cargo publish -p sui-id-store

# 4. Domain logic: depends on sui-id-shared, sui-id-store, sui-id-i18n
cargo publish -p sui-id-core

# 5. UI: depends on sui-id-shared, sui-id-store, sui-id-i18n
cargo publish -p sui-id-web

# 6. Binary crate: depends on all five
cargo publish -p sui-id
```

**Dry-run each step before the real one.** `cargo publish --dry-run -p <crate>`
catches a manifest or dependency-resolution problem while it is still free. A
publish cannot be undone — `cargo yank` marks a version unusable for new
dependents but does not remove it.

**Check what the registry actually has before starting, and again after
publishing (RFC 131 D7).** The published version is not necessarily the
newest tag: on 2026-08-26 the registry held **0.76.9** while the repository
carried signed tags through **0.76.12**, and that gap sat undetected for
three months — the checklist described it as a caution about *how to verify
the registry*, not as the open defect it was. **0.78.0 repeated it.**

```bash
python3.14 scripts/check-published-versions.py --root .
```

This is the detector, run as a required step — not on a schedule. A cron in
this repo already failed eight consecutive weeks unnoticed
(`.github/workflows/fuzz.yml:3-5`), and the publish gap exists *because
nobody was looking*; a mechanism that depends on someone looking cannot be
its own fix. It is not a `[gates]` lane either: it needs a live network call
to crates.io (with an explicit `User-Agent` — without one the API returns a
policy error for *every* crate, which reads as "not published" and is not),
and `[gates]` stays offline and deterministic.

Run it **before** starting (confirms the previous release is fully out, or
is recorded in `CHANGELOG.md` as abandoned) and **after** the publish loop
below (confirms this one reached the registry too). A version it finds
tagged-but-unpublished is either published late or recorded as abandoned in
`CHANGELOG.md` with a reason — never left looking unfinished.

After step 6, `cargo install sui-id` works for end users.

## Writing the CHANGELOG entry

`CHANGELOG.md` follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/). These rules apply from
`0.100.0` on: the [cut plan](https://github.com/nabbisen/sui-id/blob/main/rfcs/handoffs/155-every-console-account-holds-a-second-factor/cycle-and-0.100.0-cut-plan-2026-12-16.md) §4, which `@nabbisen` accepted on 2026-12-16 (*"The recommendations of yours
are accepted."*).

- **The reader is someone who runs sui-id, or signs in to it.** Write what changed for them, not how it was built.
- **One bullet per notable change**, in at most two sentences. The RFC and its handoff hold the detail, and a bullet
  may link to them.
- **The six types, in this order, each only when it has an entry:** *Added*, *Changed*, *Deprecated*, *Removed*,
  *Fixed*, *Security*. *Fixed* means a shipped release had the bug.
- **A summary paragraph of at most three lines**, under the version heading, that names every subsection present.
- **Gates, tests and CI** get an entry only when a contributor has to act on them: one line under *Changed*.
- **Every version has a date, and a link reference at the foot of the file**, comparing it with the version before it:
  `[0.100.0]: https://github.com/nabbisen/sui-id/compare/0.99.0...0.100.0`. `[Unreleased]` compares the newest tag
  with `HEAD`.
- **A yanked version's heading gains `[YANKED]`**, as in `## [0.100.0] — 2026-12-20 [YANKED]`. Its text is otherwise
  left alone.
- **Published text is not rewritten.** Its GitHub Release body already quotes it word for word. A wrong statement
  gets a dated correction under it.
- **Older versions move, unchanged,** to `docs/changelog/`, one file for each ten minor versions: `v0.40-v0.49.md`
  holds `0.40.0` to `0.49.x`. The *Older releases* table at the foot names each file. `CHANGELOG.md` keeps
  `[Unreleased]` and the current ten. The preparation of the first release of the next ten (`0.100.0`) moves the
  previous ten out, together with their link references, into a new file.

## Pre-publish checklist

RFC 131 D2/D4: a release cut is one of the three claims that requires
**Level B** — every gate in `contracts/gate-inputs.toml`'s `[gates]` table,
green on the exact commit being tagged. Obtain it by dispatching the CI
workflow manually (`workflow_dispatch`) on that commit and confirming the
`CI` run — not some other run on the same commit; check the job count
against `[gates]`, not just that *a* run reports success. RFC 130 D7 makes
`workflow_dispatch` reliable: it always runs the complete matrix, regardless
of what changed.

This document does not restate those commands — a restatement drifts from
the gate it imitates, which is exactly how a release checklist's bare
`cargo fmt` passed locally while `cargo +stable fmt --all -- --check` failed
in CI. `scripts/check-gate-inputs.sh` (A3.4) asserts that this file contains
no such restatement.

**The full matrix runs on CI, not on a contributor's machine.** Decided
2026-11-28 by `@nabbisen`, after a preparation's local matrix kept the owner's
machine hot for a long time: *"The CPU heat should be perhaps respected as well
as the badget."* The choice was *"CI runs it (Recommended)"*. So:

- **A stage or a preparation is pushed to a short-lived branch,
  `stage/<name>`, and `CI` is dispatched there** (`gh workflow run ci.yml
  --ref stage/<name>`). A `workflow_dispatch` run always runs the complete
  matrix (RFC 130 D7). Its run id is the return's evidence. GitHub's runners
  are free for this public repository, and two such runs never share a port.
- **On the contributor's machine, only the stage's own checks run**: format,
  lints, and the tests the stage adds or changes. They run at low priority on
  a quarter of the cores: `nice -n 19`, with `CARGO_BUILD_JOBS` and
  `RUST_TEST_THREADS` set to a quarter of `nproc`.
- **`main` is fast-forwarded to the reviewed commit**, so its history stays
  linear and the commit Level B later runs on is the one CI already passed.
  The branch is then deleted.
- **A fix held under `.github/SECURITY.md` cannot be pushed**, so it is the
  one case that runs `scripts/local-matrix.sh` locally, under the same
  limits. The script derives its own complete set of checks from
  `.github/workflows/ci.yml`, so it cannot go stale the way a hand-enumerated
  "run these N things" list already has (twice). It is not Level B. No local
  run is.

**In a local run, `--changed` skips the eleven Rust-build-and-test lanes
(G01-G09b) when they cannot be affected**, by the same rule CI's own `changes` job applies to a
push — reading `.github/workflows/ci.yml`'s own `needs.changes.outputs.rust`
condition, not a hand-picked subset. Every other check always runs. **A
release preparation runs the full matrix, not `--changed`**: a preparation
bumps `Cargo.toml` and refreshes `Cargo.lock` as its own first step, so
`--changed` would select every lane anyway — running the full matrix removes
any doubt that it did. A return may cite a `--changed` run whenever it quotes
the scope line the run printed: for a change that touches the Rust scope,
`--changed` *is* the complete matrix; for a docs-only change, the scope line
states exactly what was not run.

### Step 0: read the advisory lane before the preparation starts

**Read `Security audit` on `main` before writing a single line of the
preparation**, and treat a denied advisory as a blocker on *starting*, not on
tagging. Step 5 below still requires the lane green on the exact commit being
tagged (since 0.103.0 stage 1 Part C, `publish.yml` enforces that half
automatically, by running `audit.yml` itself before `verify`); this is an
earlier, cheaper reading of the same lane, and both are needed. They answer
different questions. The late one asks *may this commit ship*. The early one
asks *what does this release contain* — because a dependency fix found at
step 0 belongs in the release being prepared, with its own `CHANGELOG` entry,
while the same fix found at step 5 arrives after the version is bumped, the
`CHANGELOG` is promoted and the package is built, and invalidates all three.

A local `cargo audit` is not a substitute. The lane's invocation carries flags
a bare local run does not (`.github/workflows/audit.yml`, the `Run cargo audit`
step) and fails on classes a bare run reports as a warning and exits 0 on — a
yanked transitive crate among them, which is how `0.83.0`'s preparation reached
step 5 believing the lane was clean. **Anyone asked to run this check locally
must be told to copy the flags from that step**, not to run `cargo audit`. The
reliable form is to dispatch the workflow (`gh workflow run audit.yml --ref
main`) and read its result, as step 5 does.

**Also at step 0, before writing a single line**: run
`scripts/check-priorities.py --release <the version being prepared>` (Part D,
0.103.0 stage 1). It reads `ROADMAP.md`'s "The owner's priorities" table the
same way `verify` does on the tagged commit, but early enough to matter —
finding out *before* the preparation starts that the version under
consideration is inside the priorities programme's active range and does not
yet carry the stage the table expects is a scoping question, the same shape as
step 0's advisory reading above: it changes what the preparation should
contain, not merely whether the finished commit may ship.

Level B covers compilation, tests and lints; it does not cover packaging.
Before tagging, in addition to Level B on the commit being tagged:

1. **Every publishable crate packages and verifies**:
   `cargo package --workspace --exclude xtask --allow-dirty`. Cargo packages
   the workspace's members against each other through a temporary local
   registry, so this works before any of them is on the index. Packaging
   only `sui-id-shared` is not enough: `0.93.0` passed that check, and its
   `sui-id` crate then failed to package mid-publish, because it embedded a
   file from outside the crate.
2. The version field in the workspace `[workspace.package]` has been bumped
   and `Cargo.lock` has been refreshed. Internal workspace crate dependencies
   are centralized in root `[workspace.dependencies]`. **The Quick Start's
   own `VERSION=` line** (`docs/src/getting-started/quick-start.md`, the
   download section) **is bumped to match** — nothing checks that it
   agrees with the tag, so a missed bump here is silent until an operator
   downloads a stale version with no warning that it is not current.
3. `CHANGELOG.md` has an entry for the new version, written to
   [the rules below](#writing-the-changelog-entry), and a link reference for
   it at the foot of the file.
4. The git working tree is clean (no `--allow-dirty` for the actual publish).
5. **The `Security audit` workflow is green on the exact commit being
   tagged**, or every finding it reports is recorded with a reachability
   assessment and a decision. Dispatch it on that commit
   (`gh workflow run audit.yml --ref <ref>`) and read the result; the
   workflow's own header already anticipates this — *"Manually via the
   Actions tab if a release is being prepared."*

   **Added 2026-10-20, after `0.81.0` was tagged and published on `ef52e4f`
   with this lane red** and had been since at least 2026-10-14. Level B covers
   the `CI` workflow's gates; `Security audit` is a separate workflow and is
   deliberately **not** in `[gates]`, so the release could satisfy RFC 131 D2
   in full and still ship on a commit whose advisory scan was failing. Same
   shape as the publish gap D7 exists for, and the same fix: bind the check to
   the moment attention is already there.

   **Since 0.103.0 stage 1 Part C, `publish.yml` also runs `audit.yml`
   itself**, as a `workflow_call` job its own `verify` job `needs:` — a
   fresh scan of the exact commit the workflow was dispatched against,
   automatically, on every publish. A denied advisory now stops the
   workflow before `verify` even runs, not merely a reading this step
   asks a person to perform. This step is not therefore redundant: it
   is still the **early** look at that automatic gate, before the
   dispatch that starts minting tokens — reading the result here, before
   dispatching `publish.yml`, costs nothing and catches a denied
   advisory before a partial publish is even possible, rather than after.

   **This is a release-time step and nothing else.** It is **not** a `[gates]`
   lane, **not** part of Level B, and **not** evidence any RFC, dispatch,
   implementation round or review is required to produce. Step 0 above is the
   other half of it: this reading licenses the tag, that one shapes the
   release. A check that exists
   for the release gate must not be paid for at every stage — that cost lands
   on every round and buys nothing until a cut. The lane keeps its existing
   push/PR/weekly triggers, which are free; this adds one reading of it, once,
   at the cut.

   Reading it is not the same as blocking on it. An advisory with no reachable
   path into the built artifact is recorded and does not stop a release — the
   lockfile carries the union of optional dependencies, so `cargo audit` can
   report a crate the feature resolver never builds.

**The `openssl freshness` job, in the same `Security audit` workflow,
is read the same way** (RFC 143 stage 5 part D). `cargo audit` cannot
see an OpenSSL vulnerability in the static build's OpenSSL at all — the
static build takes OpenSSL's own source directly now, not a crate
`cargo audit` has a dependency graph for — so this job reads OpenSSL
itself: its own tags, for whether `contracts/openssl.toml`'s pinned
patch is still the newest in its series, and its own published
Series/End-of-Life list, for whether that series is still supported at
all. It is deliberately **not** a check against `openssl-src` or any
other crate's version numbers — that was the first form of this check
(RFC 143 stage 2 part D), and it failed exactly because the crate it
compared against had itself stopped following OpenSSL's patch
releases: the check compared a stale value with an equally stale one
and reported "current" (recorded in full in
[`the-vendored-openssl-is-out-of-support-2026-11-09.md`](https://github.com/nabbisen/sui-id/blob/main/rfcs/handoffs/143-installation-without-a-toolchain/the-vendored-openssl-is-out-of-support-2026-11-09.md)).
A failure here is a security-maintenance release, the same category
the freeze already admits: **when OpenSSL ships a security patch
release, sui-id cuts one too** — bump `contracts/openssl.toml`'s
`openssl_version` and `sha256` by the pinning procedure below, and
nothing else, unless something else is also due.

**The pinning procedure** (RFC 143 stage 5 part A). `contracts/
openssl.toml` is the one place this is written:

1. Find the new release at <https://openssl-library.org/source/> and
   download its `.tar.gz`, `.tar.gz.asc` (PGP signature) and
   `.tar.gz.sha256`.
2. **Verify the PGP signature once**, against OpenSSL's own published
   signing key (the same page names its current fingerprint and links
   `pubkeys.asc`): `gpg --import pubkeys.asc`, confirm the imported
   key's fingerprint matches the one the page states — by eye, since
   that published fingerprint is the trust anchor, not the key
   server — then `gpg --verify openssl-X.Y.Z.tar.gz.asc
   openssl-X.Y.Z.tar.gz` and confirm `Good signature` against that
   exact fingerprint.
3. Confirm the downloaded `.sha256` file's hash matches what you
   computed yourself (`sha256sum openssl-X.Y.Z.tar.gz`) — belt and
   braces over a single source.
4. Update `series`, `openssl_version` and `sha256` in `contracts/
   openssl.toml` together, in one commit. `url_template` changes only
   if OpenSSL's own release-asset naming does.

## Yanking

**Yanking needs a token, and the publish workflow cannot supply one.** A
Trusted-Publishing token is fixed at `publish-update` scope (RFC 3691), so
it cannot yank. **Keep one API token for this, scoped to `yank` and
`unyank` and nothing else** — not a broad or legacy one. So scoped, it
cannot publish (the workflow owns that) and cannot change crate owners,
which are the two powers that would make a standing credential worth
worrying about.

**This is deliberately a person's job, not a workflow's.** Publishing is
routine and mechanical, so it is automated. Yanking is a judgement made
once, in a crisis, and keeping a person in it is the point.

If a published version turns out to be broken:

```bash
cargo yank sui-id --version 0.1.0
```

Run this for every crate in the affected version, in the *reverse* of the
publish order.

Then mark that version's `CHANGELOG.md` heading `[YANKED]`
([Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/)).

**A yank is not a withdrawal.** It stops *new* dependents resolving that
version and leaves every existing lockfile working, so it is a brake, not
an undo. A released version cannot be removed.

## Why path + version dual-spec

crates.io rejects packages whose dependencies use `path` only — the
registry has no way to resolve a local path. We carry both:

```toml
sui-id-shared = { version = "0.77.0", path = "crates/sui-id-shared" }
```

Inside the workspace, cargo prefers `path`; in a published package, cargo
strips the `path` and falls back to the `version` from the registry. This
is the canonical way to publish a multi-crate workspace.

**Pin the version to the current release. Do not write `version = "0"`.**
`^0` means `>=0.0.0, <1.0.0` — every 0.x ever published is a candidate, and
cargo will backtrack into ancient ones when a constraint conflicts.

Found during the 0.77.0 release: all five internal dependencies carried
`version = "0"`, and packaging `sui-id-core` resolved `sui-id-store` back to
**v0.2.0**, which wants `rusqlite ^0.32` → `libsqlite3-sys ^0.30`, while
`sui-id-core` needs `rusqlite 0.40.1` → `libsqlite3-sys 0.38.1`. Both link the
native `sqlite3` library and cargo permits only one:

```
package `libsqlite3-sys` links to the native library `sqlite3`,
but it conflicts with a previous package which links to `sqlite3`
```

A `--dry-run` caught it before anything was published. The looseness also lets
a *consumer* resolve mismatched internal crate versions, so this is not only a
packaging concern.

Bump these five specs with the workspace version at each release.
