#!/usr/bin/env python3.14
"""Part D: does the release being published respect the order in
ROADMAP.md's "## The owner's priorities" table?

That table (ROADMAP.md, "## The owner's priorities") is the one place
`@nabbisen` states the order sui-id's priorities run in -- "**Only the
owner changes the order or removes a row**" is the table's own rule.
Each row names a `Releases` range and a `Next release`: "the next one
that carries a stage of the priority. **A release moves it on before
it is published**" (the table's own wording) -- so by the time a
release is tagged, the row for the priority it just carried should
already point past it, at whatever comes next in that priority's own
sequence. A row whose `Next release` has not moved on means either
this release did not carry the stage it was supposed to, or the table
was never updated to record that it did.

The check, for `--release X`:

  1. Parse every row between the table's header and the next `##`
     heading. Priority numbers must be sequential starting at 1, with
     no gaps -- the mechanical trace of "only the owner removes a
     row": a row deleted from the middle breaks the sequence.
  2. Find the first row, in table order, whose `Next release` cell is
     non-empty and not `` `done` `` (a row that priority's own
     governing RFC has closed, per the dispatch's own table: "`done`,
     with a link to an RFC in `rfcs/done/`" -- the link itself is not
     re-verified here; G11/G14 already hold RFC and link integrity)
     ("the first unfinished one" -- every other row either precedes it
     or is already done). If every row is done, there is nothing to
     check: exit 0.
  3. If `X` is *before* that row's own `Releases` range even starts,
     `X` precedes the priorities programme entirely (sui-id's own
     `0.103.0` is exactly this case, ahead of priority 1's `0.104.0`)
     -- exit 0, nothing to check.
  4. Otherwise `X` is inside the programme's active range, so the first
     unfinished row's `Next release` must already name something
     **strictly after** `X` -- proof that preparing `X` moved the
     pointer on, as the table's own rule requires. If `Next release` is
     `X` itself or earlier, refuse (exit 1): either `X` does not carry
     the stage the table says it should, or the table was never
     advanced to say it did.

Exit 0 = the release respects the table (or nothing in it applies to
it yet). Exit 1 = it does not. Exit 2 = ROADMAP.md, or the table
inside it, could not be read or parsed at all -- a missing file, a
missing heading, a non-sequential priority column, an unparseable
version -- distinct from a refusal, because "could not verify" and
"verified and it says no" must never read the same to whoever is
watching this.

Wired into `publish.yml`'s `verify` job and into "step 0" of a release
preparation (`docs/src/contributing/release-process.md`).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

HEADING_RE = re.compile(r"^##\s+The owner's priorities\s*$", re.MULTILINE)
NEXT_HEADING_RE = re.compile(r"^##\s+", re.MULTILINE)
VERSION_RE = re.compile(r"`(\d+\.\d+\.\d+)`")
PRIORITY_CELL_RE = re.compile(r"^\*\*(\d+)\*\*$")
DONE_RE = re.compile(r"^`done`")


class UnreadableTableError(Exception):
    """ROADMAP.md, or the priorities table inside it, could not be read
    or parsed at all -- always exit 2, never folded into a refusal."""


class PriorityRow:
    def __init__(self, number: int, releases_cell: str, next_release_cell: str, line: int) -> None:
        self.number = number
        self.line = line
        self.releases_versions = [semver_key(v) for v in VERSION_RE.findall(releases_cell)]
        if not self.releases_versions:
            raise UnreadableTableError(
                f"priority {number} (ROADMAP.md:{line}): Releases cell has no "
                f"backticked version at all: {releases_cell!r}"
            )
        next_release_cell = next_release_cell.strip()
        self.next_release: str | None = None
        if next_release_cell and not DONE_RE.match(next_release_cell):
            m = VERSION_RE.fullmatch(next_release_cell)
            if not m:
                raise UnreadableTableError(
                    f"priority {number} (ROADMAP.md:{line}): Next release cell is "
                    f"not exactly one backticked version: {next_release_cell!r}"
                )
            self.next_release = m.group(1)
            if semver_key(self.next_release) < min(self.releases_versions):
                raise UnreadableTableError(
                    f"priority {number} (ROADMAP.md:{line}): Next release "
                    f"{self.next_release!r} is before its own Releases range even "
                    f"starts ({releases_cell!r}) -- the row contradicts itself"
                )

    @property
    def range_start(self) -> tuple[int, int, int]:
        return min(self.releases_versions)


def semver_key(v: str) -> tuple[int, int, int]:
    major, minor, patch = (int(p) for p in v.split("."))
    return (major, minor, patch)


def extract_table(text: str) -> str:
    m = HEADING_RE.search(text)
    if not m:
        raise UnreadableTableError("no \"## The owner's priorities\" heading found in ROADMAP.md")
    rest = text[m.end() :]
    end = NEXT_HEADING_RE.search(rest)
    return rest[: end.start()] if end else rest


def parse_priorities(text: str) -> list[PriorityRow]:
    table = extract_table(text)
    rows: list[PriorityRow] = []
    for lineno, line in enumerate(table.splitlines(), start=1):
        line = line.strip()
        if not line.startswith("|") or not line.endswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) != 5:
            continue
        m = PRIORITY_CELL_RE.match(cells[0])
        if not m:
            continue
        rows.append(PriorityRow(int(m.group(1)), cells[2], cells[3], lineno))

    if not rows:
        raise UnreadableTableError("the priorities table has no row matching a bare **N** priority cell")

    expected = list(range(1, len(rows) + 1))
    actual = [r.number for r in rows]
    if actual != expected:
        raise UnreadableTableError(
            f"priority numbers are {actual}, not sequential from 1 ({expected}) -- "
            f"a row was removed, reordered, or duplicated"
        )
    return rows


def check(release: str, rows: list[PriorityRow]) -> list[str]:
    release_key = semver_key(release)

    first_unfinished = next((r for r in rows if r.next_release is not None), None)
    if first_unfinished is None:
        return []

    if release_key < first_unfinished.range_start:
        return []

    next_key = semver_key(first_unfinished.next_release)  # type: ignore[arg-type]
    if next_key <= release_key:
        return [
            f"priority {first_unfinished.number} (ROADMAP.md:{first_unfinished.line}) "
            f"still names {first_unfinished.next_release!r} as its Next release, but "
            f"{release!r} is being published -- either this release does not carry "
            f"the stage the table says it should, or the table was never moved on to "
            f"record that it did (\"A release moves it on before it is published\")"
        ]
    return []


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--release", required=True)
    parser.add_argument("--roadmap", default="ROADMAP.md")
    args = parser.parse_args(argv)

    try:
        semver_key(args.release)
    except ValueError as exc:
        print(f"check-priorities: --release {args.release!r} is not MAJOR.MINOR.PATCH: {exc}", file=sys.stderr)
        return 2

    try:
        text = Path(args.roadmap).read_text(encoding="utf-8")
        rows = parse_priorities(text)
    except (OSError, UnreadableTableError) as exc:
        print(f"check-priorities: could not verify: {exc}", file=sys.stderr)
        return 2

    refusals = check(args.release, rows)
    if refusals:
        for r in refusals:
            print(f"check-priorities: {r}", file=sys.stderr)
        return 1

    print(f"check-priorities: {args.release} respects the priorities table")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
