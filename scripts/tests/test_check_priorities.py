"""Part D self-tests for scripts/check-priorities.py.

Run as: python3.14 -m unittest scripts.tests.test_check_priorities

No network and no real ROADMAP.md needed for most cases: a small
fixture table, written to a tempfile, is used throughout -- the same
shape every other `contracts`/`scripts` self-test in this project uses
for a file it parses rather than calls out to.
"""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "check-priorities.py"

spec = importlib.util.spec_from_file_location("check_priorities", SCRIPT_PATH)
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)  # type: ignore[union-attr]


def table(rows: str) -> str:
    return f"""# Roadmap

## The owner's priorities

**In this order**, `@nabbisen`: *"Storage, then the rest."*

| | Priority | Releases | Next release | Next step |
|---|---|---|---|---|
{rows}

## Now

Some other section entirely, not part of the table above.
"""


THREE_ROWS = table(
    "| **1** | Storage | `0.104.0` to `0.110.0` | `0.104.0` | a |\n"
    "| **2** | Embeddable | `0.111.0` to `0.113.0` | `0.111.0` | b |\n"
    "| **3** | Multi-tenancy | `0.107.0` (db), `0.114.0` and `0.115.0` | `0.107.0` | c |"
)


def run(text: str, release: str) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ROADMAP.md"
        path.write_text(text, encoding="utf-8")
        return cp.main(["--release", release, "--roadmap", str(path)])


class PreProgramme(unittest.TestCase):
    def test_a_release_before_the_first_priority_s_range_passes(self) -> None:
        self.assertEqual(run(THREE_ROWS, "0.103.0"), 0)

    def test_a_release_exactly_at_the_first_priority_s_range_start_is_checked(self) -> None:
        # 0.104.0 is *inside* the range (the table's own Next release is
        # still 0.104.0, unmoved), so this is not the pre-programme case.
        self.assertEqual(run(THREE_ROWS, "0.104.0"), 1)


class NextReleaseAgreement(unittest.TestCase):
    def test_next_release_unmoved_and_equal_to_the_release_is_refused(self) -> None:
        self.assertEqual(run(THREE_ROWS, "0.104.0"), 1)

    def test_next_release_unmoved_and_before_the_release_is_refused(self) -> None:
        # Publishing a release further along than Next release still
        # means the table was never moved on for whatever carried the
        # intervening stage(s).
        self.assertEqual(run(THREE_ROWS, "0.106.0"), 1)

    def test_next_release_moved_strictly_past_the_release_passes(self) -> None:
        moved_on = table(
            "| **1** | Storage | `0.104.0` to `0.110.0` | `0.105.0` | a |\n"
            "| **2** | Embeddable | `0.111.0` to `0.113.0` | `0.111.0` | b |\n"
            "| **3** | Multi-tenancy | `0.107.0` (db), `0.114.0` and `0.115.0` | `0.107.0` | c |"
        )
        self.assertEqual(run(moved_on, "0.104.0"), 0)

    def test_an_empty_next_release_cell_means_that_row_is_done(self) -> None:
        first_done = table(
            "| **1** | Storage |  `0.104.0` to `0.110.0` |  | a |\n"
            "| **2** | Embeddable | `0.111.0` to `0.113.0` | `0.111.0` | b |\n"
            "| **3** | Multi-tenancy | `0.107.0` (db), `0.114.0` and `0.115.0` | `0.107.0` | c |"
        )
        # The first unfinished row is now priority 2; 0.104.0 (inside
        # priority 1's now-done range) is no longer checked against it.
        self.assertEqual(run(first_done, "0.104.0"), 0)
        # 0.111.0 is inside priority 2's own range and its Next release
        # is still unmoved -- refused.
        self.assertEqual(run(first_done, "0.111.0"), 1)

    def test_every_row_done_passes_any_release(self) -> None:
        all_done = table(
            "| **1** | Storage |  `0.104.0` to `0.110.0` |  | a |\n"
            "| **2** | Embeddable | `0.111.0` to `0.113.0` |  | b |\n"
            "| **3** | Multi-tenancy | `0.107.0` (db), `0.114.0` and `0.115.0` |  | c |"
        )
        self.assertEqual(run(all_done, "9.9.9"), 0)

    def test_a_literal_done_cell_with_an_rfc_link_means_that_row_is_done(self) -> None:
        # The dispatch's own table names this exact cell shape as a
        # pass: "`done`, with a link to an RFC in `rfcs/done/`".
        first_done = table(
            "| **1** | Storage | `0.104.0` to `0.110.0` |"
            " `done`, [RFC 009](rfcs/done/009-sql-backends.md) | a |\n"
            "| **2** | Embeddable | `0.111.0` to `0.113.0` | `0.111.0` | b |\n"
            "| **3** | Multi-tenancy | `0.107.0` (db), `0.114.0` and `0.115.0` | `0.107.0` | c |"
        )
        self.assertEqual(run(first_done, "0.104.0"), 0)
        self.assertEqual(run(first_done, "0.111.0"), 1)

    def test_a_bare_literal_done_cell_means_that_row_is_done(self) -> None:
        first_done = table(
            "| **1** | Storage | `0.104.0` to `0.110.0` | `done` | a |\n"
            "| **2** | Embeddable | `0.111.0` to `0.113.0` | `0.111.0` | b |\n"
            "| **3** | Multi-tenancy | `0.107.0` (db), `0.114.0` and `0.115.0` | `0.107.0` | c |"
        )
        self.assertEqual(run(first_done, "0.104.0"), 0)


class MalformedTable(unittest.TestCase):
    """Each is the mechanical trace of a specific way the table could
    be tampered with -- a deleted row, a priority pushed later without
    the owner's sign-off, or a garbled cell -- and each must be exit 2
    (could not verify), not exit 1 (a refusal), since this script
    cannot itself confirm *why* the table disagrees with itself."""

    def test_a_deleted_middle_row_breaks_sequential_numbering(self) -> None:
        gap = table(
            "| **1** | Storage | `0.104.0` to `0.110.0` | `0.104.0` | a |\n"
            "| **3** | Multi-tenancy | `0.107.0` (db), `0.114.0` and `0.115.0` | `0.107.0` | c |"
        )
        self.assertEqual(run(gap, "0.103.0"), 2)

    def test_a_next_release_before_its_own_range_start_is_unreadable(self) -> None:
        # "current release" (or any release earlier than the row's own
        # Releases range) in the Next release cell: internally
        # contradictory on its own, regardless of which release is
        # being checked -- caught even for a release that would
        # otherwise take the pre-programme exit (0.103.0, before
        # priority 1's own `0.104.0` start).
        contradictory = table(
            "| **1** | Storage | `0.104.0` to `0.110.0` | `0.103.0` | a |\n"
            "| **2** | Embeddable | `0.111.0` to `0.113.0` | `0.111.0` | b |\n"
            "| **3** | Multi-tenancy | `0.107.0` (db), `0.114.0` and `0.115.0` | `0.107.0` | c |"
        )
        self.assertEqual(run(contradictory, "0.103.0"), 2)

    def test_a_non_version_next_release_cell_is_unreadable(self) -> None:
        garbled = table(
            "| **1** | Storage | `0.104.0` to `0.110.0` | later | a |\n"
            "| **2** | Embeddable | `0.111.0` to `0.113.0` | `0.111.0` | b |\n"
            "| **3** | Multi-tenancy | `0.107.0` (db), `0.114.0` and `0.115.0` | `0.107.0` | c |"
        )
        self.assertEqual(run(garbled, "0.103.0"), 2)

    def test_a_releases_cell_with_no_version_at_all_is_unreadable(self) -> None:
        garbled = table(
            "| **1** | Storage | soon | `0.104.0` | a |\n"
            "| **2** | Embeddable | `0.111.0` to `0.113.0` | `0.111.0` | b |\n"
            "| **3** | Multi-tenancy | `0.107.0` (db), `0.114.0` and `0.115.0` | `0.107.0` | c |"
        )
        self.assertEqual(run(garbled, "0.103.0"), 2)

    def test_a_missing_heading_is_unreadable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ROADMAP.md"
            path.write_text("# Roadmap\n\nNo priorities table here.\n", encoding="utf-8")
            self.assertEqual(cp.main(["--release", "0.103.0", "--roadmap", str(path)]), 2)

    def test_a_missing_file_is_unreadable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(
                cp.main(["--release", "0.103.0", "--roadmap", str(Path(tmp) / "missing.md")]), 2
            )

    def test_a_malformed_release_argument_is_unreadable(self) -> None:
        self.assertEqual(run(THREE_ROWS, "latest"), 2)


class RealRoadmap(unittest.TestCase):
    """The real ROADMAP.md, as it stands on this branch: 0.103.0 is the
    release this stage is preparing, and it precedes priority 1's own
    `0.104.0` start, so it must pass."""

    def test_the_real_roadmap_accepts_0_103_0(self) -> None:
        roadmap = REPO_ROOT / "ROADMAP.md"
        self.assertEqual(cp.main(["--release", "0.103.0", "--roadmap", str(roadmap)]), 0)


if __name__ == "__main__":
    unittest.main()
