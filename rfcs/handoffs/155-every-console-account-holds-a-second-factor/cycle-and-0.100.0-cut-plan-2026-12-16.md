# `0.100.0`: the cut, with three housekeeping tasks

**Proposed.** 2026-12-16, by the architect, after `@nabbisen` raised three tasks for the next release cut, the same day:

> At the next release cut, it may be a good idea to:
>
> - Do housekeeping `ROADMAP.md`. A plan needs to be clear and organized with the latest status and situation, as well
>   as the history up to that point.
> - Do housekeeping `CHANGELOG.md`. It tends to become bloated. https://keepachangelog.com/en/1.1.0/ may be helpful.
> - Audit the documentation. Are they modular and organized ? Does it reflect the latest situation ? Is they kept
>   without any stale, old, or wrong statements ? To proceed on it, we may be able to ask dev team to help.

**Status.** Accepted, 2026-12-16. `@nabbisen`: *"The recommendations of yours are accepted."* This record reads it as
Q1 to Q4 of §6, each as recommended, because the plan is what the reply answered. The first-run question in the handoff
README was also open at the time. Because answering it amends an Accepted RFC, it is recorded only once he confirms it
by name (RFC 133 D1).

**Done the same day:** §4, `CHANGELOG.md` (§7); §3, `ROADMAP.md` (§8).

**Done 2026-12-20:** the `CHANGELOG.md` archive, one file for each ten minor versions (§9).

## §1: what is there (measured at `e8d8a199`)

**`ROADMAP.md`: 1523 lines.**
- 13 lines are over 2000 characters each. Each is one table cell that holds a release's whole narrative: dispatches,
  fix rounds, run ids and corrections. Row `I` (`:965`) is one example.
- A reader cannot find the current state without reading the history. The status section (`## Status`, `:1452`)
  comes after five sections of completed arcs.
- **Gates read it:**
  - G10b checks its links;
  - G18 has a record for it (`contracts/contract-paths.toml:63`, *"both a dated ledger and a forward plan"*);
  - G11's message cites its §S1 (`scripts/check-rfc-integrity.py:181`);
  - G16's baseline holds 110 owner attributions keyed to its path.

**`CHANGELOG.md`: 9133 lines, 110 versions** (`0.31.0` to `0.99.0`).
- It already declares Keep a Changelog 1.1.0 (`:5`), and it already sends `0.30.x` and earlier to `docs/changelog/`.
- Measured against that standard:
  - **No link references.** Every heading is bracketed (`## [0.99.0]`), and no `[0.99.0]: https://…` line exists.
  - **Ten versions have no date** (`— Previous release`, `0.31.0` to `0.40.0`).
  - **Entries are long.** `0.90.0` to `0.99.0` take 1340 lines, and `0.31.0` to `0.89.x` take about 7800.
- **The release workflow reads it.** `scripts/extract-changelog-section.py` copies one version's section into the
  GitHub Release body. A published release's entry is therefore already quoted elsewhere, word for word.

**The documentation.**
- **The book, `docs/src/`:** 19 pages, in getting-started, guides, reference and contributing.
- **Outside the book, in `docs/`:**
  - `development-specification.md`, 1175 lines;
  - `threat-model.md`, 1432 lines, owned by M5;
  - `ui-ux-contracts.md`, 354 lines;
  - `security-assurance-audit-v0.63.1.md`, a dated report.
- **Elsewhere:** `README.md`, each crate's `README.md`, and `.github/SECURITY.md`.
- **Already known to be wrong or inconsistent:**
  - one second factor goes by five names in the English strings (*MFA* 70, *two-factor* 12, *second factor* 6,
    *two-step* 4, *multi-factor* 1);
  - the storage text assumes SQLite, though other databases are expected (`@nabbisen`, 2026-11-25);
  - the operator guide names metrics that are never updated (nine remain);
  - every *"admin console"* sentence that RFC 155 makes false.

## §2: the order of the cut

1. **RFC 155's series lands.** It waits on the first-run question in this handoff's README.
2. **The documentation audit**, by the implementation role, as one series (§5). It comes after RFC 155, because RFC 155
   changes more of the documentation than anything else in the release, and because the roles share one working tree.
3. **`ROADMAP.md` and `CHANGELOG.md`**, by the architect (§3, §4), alongside the audit. The files do not overlap with
   the audit's.
4. **The release preparation**, dispatched as before (version, `CHANGELOG` section, packaging), carrying the items
   already queued for `0.100.0`:
   - the mechanism-only *Security* entry for the SMTP session bound;
   - the release check's next/session assertion;
   - the nine unwired metrics;
   - two code comments.
5. **Tag and publish**, with `@nabbisen`'s go-ahead.

**Moves out of `0.100.0`:** M5's last three worksheets (`browser-application`, `database-writer`, `operator-cli`) and
stage 3. They go to the next cycle. The release then carries one change for operators, RFC 155, and documentation
that is true for it.

## §3: `ROADMAP.md`

**Recommended: two files.** `ROADMAP.md` holds the plan. A history file keeps everything up to the cut, unchanged.
- **`ROADMAP.md`, the plan**, in this order:
  1. **Now:** the current release, the next one and its scope, and whose turn it is.
  2. **Next:** the scoped and proposed releases, one row each, with a link to its record.
  3. **Open items:** one line each, with the record that holds the detail.
  4. **Standing rules that live here:** §S1, with S1a and S1c under the same headings, because G11 and many records
     cite them.
  5. **Constraints and non-goals.**
  6. **History:** one line per release (version, date, what it delivered, a link), newest first.
- **`docs/roadmap-history.md`, the history:** today's `ROADMAP.md`, frozen word for word at the cut, under one dated
  heading. Nothing in it is reworded. The owner's quotes stay exact, and every link into it still resolves.
- **Gates:**
  - G18 gets a second record, for the history file;
  - G16's 110 baseline lines move to the new path (they are his words, so they stay baselined);
  - G10b and G14 check every anchor that moved, and each link into a moved section is updated.
- **The alternative:** one file, reorganized, with the history condensed at its foot. Condensing the history rewrites
  it, so the record would then differ from what was decided at the time.

## §4: `CHANGELOG.md`

**Recommended: move, don't rewrite. Then a style rule for every entry from `0.100.0` on.**
- **Past entries.**
  - **Moved, not rewritten.** `0.31.0` to `0.89.x` move unchanged to a new `docs/changelog/v0.31-v0.89.md`, which the
    existing index table names. `CHANGELOG.md` keeps `[Unreleased]` and `0.90.0` onward.
  - **Released text stays as published,** because its GitHub Release body already quotes it word for word. A wrong
    statement in a released entry gets a dated correction under it, never a silent edit.
- **What Keep a Changelog 1.1.0 asks for that is missing:**
  - link references for every version still in the file;
  - a date for each of the ten `Previous release` headings, taken from the tag;
  - `[YANKED]` on any version yanked from crates.io. That has to be measured against the registry; it is not known.
- **Entries from `0.100.0` on:**
  - written for the people who run sui-id and sign in to it;
  - one bullet per notable change, in at most two sentences;
  - the six types in the standard's order (*Added, Changed, Deprecated, Removed, Fixed, Security*);
  - a summary paragraph of at most three lines that still names every subsection (the project's existing rule);
  - gates, tests and CI only when a contributor has to act on them, as one line under *Changed*. The RFC and its
    handoff hold the rest.
  - The rule goes into `docs/src/contributing/release-process.md`, which the preparation dispatch already follows.
- **The alternative:** condense the old entries too. That edits published text, and it costs the most for the least
  gain, since the move already takes them out of view.

## §5: the documentation audit

**Recommended: one series dispatch to the implementation role, after RFC 155. The architect writes the method and
reviews the result.**
- **Scope:**
  - the book (`docs/src/`);
  - `development-specification.md`, `ui-ux-contracts.md` and `security-assurance-audit-v0.63.1.md`;
  - `README.md`, each crate's `README.md`, and `.github/SECURITY.md`.
- **Out of scope:**
  - `rfcs/` (records);
  - released `CHANGELOG` text (§4);
  - `threat-model.md`, which M5 owns. Its links are checked only.
- **Four questions, for each page:**
  1. **Modular:** one purpose, and one kind of reader, per page. Each fact has one authoritative page
     (`contracts/doc-authority.toml`), and other pages link to it rather than repeat it.
  2. **Current:** every claim is true at the audit commit. The evidence is the code line it rests on, cited as
     `file:line`.
  3. **No stale, old or wrong statements:** each one is deleted or corrected, with the line that shows it was false.
  4. **One word for one thing, in the product's own words:** *two-factor authentication* and *admin console*, as RFC
     155 D8 fixes them.
- **Commits, one per area:**
  1. getting-started and `README.md`, walked as a newcomer from an empty directory;
  2. guides;
  3. reference, where each page's test twin is updated with it (for example `security-surfaces.md` and
     `r120_routes.rs`);
  4. contributing and `development-specification.md`;
  5. the dated report and the crate READMEs.
- **The return:** a table of findings (page and line, claim, evidence, action), and the gates.
- **The review:** the architect samples claims against the code, and walks the getting-started path again.

## §6: the questions for `@nabbisen`

| | Question | Recommended | The alternative |
|---|---|---|---|
| Q1 | What `0.100.0` carries | RFC 155, the three tasks, and the queued preparation items. M5's last three worksheets and stage 3 move to the next cycle | keep M5 in `0.100.0` too, which delays the cut |
| Q2 | `ROADMAP.md` | the plan in `ROADMAP.md`; today's file frozen as `docs/roadmap-history.md` (§3) | one file, reorganized, with the history condensed |
| Q3 | `CHANGELOG.md` | `0.31.0` to `0.89.x` moved unchanged to the archive; the standard's missing parts added; a style rule from `0.100.0` (§4) | condense the old entries as well |
| Q4 | The documentation audit | one series by the implementation role after RFC 155, with the method of §5, reviewed by the architect | the architect audits alone, which is slower; or the audit after `0.100.0` |

*"As recommended"* answers all four.

## §7: `CHANGELOG.md`, done 2026-12-16

- **Moved.** `0.31.0` to `0.89.0` (95 sections) went unchanged to `docs/changelog/v0.31-v0.89.md`, and 14
  repository-relative links were rewritten to resolve from there. `CHANGELOG.md` went from 9133 to 1417 lines.
- **Link references** were added for `[Unreleased]` and `0.90.0` to `0.99.0`.
- **No version is yanked.** All six crates were checked on crates.io (146 versions of `sui-id`).
- **The ten undated headings are not dated.** §4 said to take the date from the tag, but that was wrong:
  - all ten tags were created on 2026-06-05;
  - crates.io shows them published on 2026-06-04 or 2026-06-06, after `0.41.0`'s recorded date of 2026-05-15;
  - `0.35.0` has no tag and was never published.

  The archive's header says so instead of guessing.
- **The style rule** is in `docs/src/contributing/release-process.md` (*Writing the CHANGELOG entry*), together with
  checklist item 3 and the yanking step.
- **Two readers of the old file were found by their tests, and fixed:**
  - `check-published-versions.py` reads abandoned and superseded versions from `docs/changelog/` as well, because
    `0.76.10` to `0.80.0`'s records moved;
  - the extractor's real-file test now uses `0.92.0` instead of the moved `0.88.0`.
- **G18** has a record for `docs/changelog`, the same ledger as `CHANGELOG.md`.
- **G16:** the three attributions that moved with the text keep their baseline lines, under the new path.

## §8: `ROADMAP.md`, done 2026-12-16

- **The history.** `docs/roadmap-history.md` is the old file, word for word, under one dated heading. Its 164
  repository-relative links were rewritten to resolve from `docs/`.
- **The plan.** `ROADMAP.md` went from 1523 to 686 lines, in §3's order:
  1. *Now*, with whose turn it is;
  2. *Next*;
  3. the programme's outcomes, with the milestones one row each;
  4. the open RFCs;
  5. the register of deferred items;
  6. the rules;
  7. constraints;
  8. history.
- **The length that remains is §S1 to §S3**, about 400 lines. They are kept word for word, because they are rulings
  that G11 and the records cite. Making them shorter would rewrite rulings.
- **The deferred register** keeps its open rows word for word. The five rows that were closed or are now scheduled
  are named, with where they went, and are in the history as they stood.
- **One deviation from §3.** The history has one line per release *cycle*, not per release. Each patch release and
  each superseded release is named on its cycle's line, so every version since `0.78.0` appears.
- **Gates:**
  - G18 has a record for the history file;
  - G10b checks every link in both files;
  - G16's baseline moved the 90 attributions that went with the text.

## §9: the `CHANGELOG.md` archive in tens, done 2026-12-20

Raised by `@nabbisen`, 2026-12-20:

> As to the archives of `CHANGELOG.md`, it may be easier to follow up if it is separated by unit; for example, 0.40
> ... 0.49, 0.50 ... 0.59. If the division is difficult under the current circumstances, we will postpone it.

It was not difficult. Every reader of `docs/changelog/` reads the whole directory: `check-published-versions.py` reads
each `*.md` in it, and G18's record is the directory. Only the *Older releases* table and three G16 baseline lines named
a file.

- **Split.** The three archive files (`archive.md`, `v0.30.md` and `v0.31-v0.89.md`) became nine, `v0.1-v0.9.md` to
  `v0.80-v0.89.md`. The 148 sections were cut only at version headings and moved byte for byte. A script compared
  every section, in order, with the old files before they were deleted.
- **Only the headers are new.** Each says where its sections came from. The notes on undated and repeated headings
  stay with the versions they describe (`0.29.x`, `0.30.0`, `0.31.0` to `0.40.0`).
- **The *Older releases* table** in `CHANGELOG.md` names the nine files.
- **The rule** in `docs/src/contributing/release-process.md`: one file for each ten minor versions. `CHANGELOG.md` keeps
  `[Unreleased]` and the current ten.
- **G16:** the three attributions that moved keep their baseline lines, under the new paths.
- **Old links:** a link to one of the three old paths on `main` no longer resolves. A link pinned to a tag or a commit
  still does. No redirect file was left, so the directory holds only the nine.
- **Next, at the `0.100.0` preparation:** `0.90.0` to `0.99.0` move to `docs/changelog/v0.90-v0.99.md` with their link
  references, and the table gains a row. This is one of the preparation items in `ROADMAP.md`.
