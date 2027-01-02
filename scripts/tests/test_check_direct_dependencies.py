"""0.103.0 stage 1 Part C item 2 self-tests for
scripts/check-direct-dependencies.py.

Run as: python3.14 -m unittest scripts.tests.test_check_direct_dependencies

No network: `registry_max_version` is mocked throughout, the same
shape `test_check_openssl_freshness.py`'s own `fetch_tags`/
`fetch_series_table` mocks already use.
"""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "check-direct-dependencies.py"

spec = importlib.util.spec_from_file_location("check_direct_dependencies", SCRIPT_PATH)
cdd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cdd)  # type: ignore[union-attr]


def write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")


CONTRACT = """
version = 1

[[decision]]
crate = "mail-builder"
pinned_version = "0.5"
newest_at_recording = "2.1.0"
recorded = "2027-01-02"
reason = "test fixture"
look_again_when = "never, it's a test"
"""

CARGO_TOML_MATCHING = """
[workspace.dependencies]
mail-builder = "0.5"
"""

CARGO_TOML_MOVED_ON = """
[workspace.dependencies]
mail-builder = "2"
"""

CARGO_TOML_TABLE_FORM = """
[workspace.dependencies]
mail-builder = { version = "0.5", default-features = false }
"""

CARGO_TOML_REMOVED = """
[workspace.dependencies]
other-crate = "1.0"
"""


class Fixtures(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.contract = self.root / "dependency-decisions.toml"
        self.cargo_toml = self.root / "Cargo.toml"
        write(self.contract, CONTRACT)

    def run_main(self, cargo_toml_text: str, registry_max_version: str | Exception) -> int:
        write(self.cargo_toml, cargo_toml_text)
        side_effect = None
        return_value = None
        if isinstance(registry_max_version, Exception):
            side_effect = registry_max_version
        else:
            return_value = registry_max_version
        with mock.patch.object(
            cdd, "registry_max_version", side_effect=side_effect, return_value=return_value
        ):
            return cdd.main(
                ["--contract", str(self.contract), "--cargo-toml", str(self.cargo_toml)]
            )


class PinnedVersionAgreement(Fixtures):
    """The decision's own `pinned_version` must still match what
    Cargo.toml actually pins -- checked with no network access."""

    def test_a_matching_pin_is_accepted(self) -> None:
        code = self.run_main(CARGO_TOML_MATCHING, "2.1.0")
        self.assertEqual(code, 0)

    def test_a_table_form_pin_is_read_the_same_as_a_bare_string(self) -> None:
        code = self.run_main(CARGO_TOML_TABLE_FORM, "2.1.0")
        self.assertEqual(code, 0)

    def test_a_pin_that_moved_on_is_refused(self) -> None:
        code = self.run_main(CARGO_TOML_MOVED_ON, "2.1.0")
        self.assertEqual(code, 1)

    def test_a_crate_no_longer_in_workspace_dependencies_is_refused(self) -> None:
        code = self.run_main(CARGO_TOML_REMOVED, "2.1.0")
        self.assertEqual(code, 1)

    def test_a_stale_pin_is_refused_without_ever_querying_the_registry(self) -> None:
        # The registry lookup is mocked to raise -- if it were called,
        # this test would fail with that exception escaping `main`,
        # not with assertEqual. A pin that has already moved on is
        # refused locally; there is nothing crates.io could tell this
        # check that would change that.
        code = self.run_main(CARGO_TOML_MOVED_ON, cdd.UnreadableSourceError("must not be called"))
        self.assertEqual(code, 1)


class RegistryFreshness(Fixtures):
    """Once the local pin agrees, the registry is asked fresh, never
    from a cache or from the contract's own recorded value."""

    def test_an_unchanged_registry_version_is_accepted_with_no_note(self) -> None:
        code = self.run_main(CARGO_TOML_MATCHING, "2.1.0")
        self.assertEqual(code, 0)

    def test_a_newer_registry_version_is_noted_but_still_accepted(self) -> None:
        # A newer release upstream does not by itself invalidate the
        # reason a gap was left open -- it is printed, not refused.
        code = self.run_main(CARGO_TOML_MATCHING, "2.2.0")
        self.assertEqual(code, 0)

    def test_an_unreachable_registry_is_exit_two_not_one(self) -> None:
        code = self.run_main(CARGO_TOML_MATCHING, cdd.UnreadableSourceError("network down"))
        self.assertEqual(code, 2, "could not verify must be exit 2, distinct from a refusal")


class UnreadableInputs(unittest.TestCase):
    def test_an_unreadable_contract_is_exit_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cargo_toml = Path(tmp) / "Cargo.toml"
            write(cargo_toml, CARGO_TOML_MATCHING)
            code = cdd.main(
                ["--contract", str(Path(tmp) / "missing.toml"), "--cargo-toml", str(cargo_toml)]
            )
        self.assertEqual(code, 2)

    def test_an_unreadable_cargo_toml_is_exit_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            contract = Path(tmp) / "dependency-decisions.toml"
            write(contract, CONTRACT)
            code = cdd.main(
                ["--contract", str(contract), "--cargo-toml", str(Path(tmp) / "missing.toml")]
            )
        self.assertEqual(code, 2)

    def test_no_decisions_recorded_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            contract = Path(tmp) / "dependency-decisions.toml"
            cargo_toml = Path(tmp) / "Cargo.toml"
            write(contract, "version = 1\n")
            write(cargo_toml, CARGO_TOML_MATCHING)
            code = cdd.main(["--contract", str(contract), "--cargo-toml", str(cargo_toml)])
        self.assertEqual(code, 0)


class RealRepository(unittest.TestCase):
    """The real contracts/dependency-decisions.toml against the real
    root Cargo.toml, with the registry call mocked to the contract's
    own recorded `newest_at_recording` -- this is a regression test for
    the contract and Cargo.toml drifting apart, not a network check."""

    def test_the_real_repository_passes(self) -> None:
        contract_path = REPO_ROOT / "contracts" / "dependency-decisions.toml"
        cargo_toml_path = REPO_ROOT / "Cargo.toml"
        import tomllib

        with contract_path.open("rb") as fh:
            contract = tomllib.load(fh)
        decisions = contract.get("decision", [])

        def fake_registry_max_version(crate: str, timeout: float) -> str:
            for d in decisions:
                if d["crate"] == crate:
                    return d["newest_at_recording"]
            raise AssertionError(f"no fixture for {crate}")

        with mock.patch.object(cdd, "registry_max_version", side_effect=fake_registry_max_version):
            code = cdd.main(
                ["--contract", str(contract_path), "--cargo-toml", str(cargo_toml_path)]
            )
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
