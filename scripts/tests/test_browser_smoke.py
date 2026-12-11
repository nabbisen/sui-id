"""RFC 153 S8 (G25) self-tests for scripts/browser-smoke.py.

Run as: python3.14 -m unittest scripts.tests.test_browser_smoke

Covers only the parts that need no browser and no `sui-id` binary: the
dev summary's client-id parser, chromedriver resolution (RFC 153 S3.1
item 1's three sources and its exit-2 fallthrough), and the fixed
table of the three RFC 153 S8 cases. The full walk through a real
browser is exercised by G25 itself, not by this module -- see the
architect's own mutation table (RFC 153 S2.3) for that evidence.
"""

from __future__ import annotations

import importlib.util
import os
import stat
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "browser-smoke.py"

spec = importlib.util.spec_from_file_location("browser_smoke", SCRIPT_PATH)
bs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bs)  # type: ignore[union-attr]


def make_executable(path: Path) -> str:
    path.write_text("#!/bin/sh\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


class ParseClientId(unittest.TestCase):
    def test_the_real_dev_summary_shape_is_found(self) -> None:
        log = (
            "==== sui-id dev summary =============================\n"
            "listen\thttp://127.0.0.1:12345\n"
            "user\tsmoke:smoke-smoke-smoke\n"
            "client\tSmoke application\tb43378e6-7903-4464-939a-32f46ff08162\t(public)\thttp://x/callback\n"
            "=====================================================\n"
        )
        self.assertEqual(
            bs.parse_client_id(log), "b43378e6-7903-4464-939a-32f46ff08162"
        )

    def test_a_log_with_no_client_line_yet_gives_none(self) -> None:
        log = "listen\thttp://127.0.0.1:12345\nuser\tsmoke:smoke-smoke-smoke\n"
        self.assertIsNone(bs.parse_client_id(log))

    def test_an_empty_log_gives_none(self) -> None:
        self.assertIsNone(bs.parse_client_id(""))


class ResolveDriver(unittest.TestCase):
    def test_explicit_driver_wins_when_executable(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            exe = make_executable(Path(d) / "chromedriver")
            self.assertEqual(bs.resolve_driver(exe, {}), exe)

    def test_falls_through_to_chromewebdriver_when_explicit_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            exe = make_executable(Path(d) / "chromedriver")
            got = bs.resolve_driver("/does/not/exist", {"CHROMEWEBDRIVER": d})
            self.assertEqual(got, exe)

    def test_falls_through_to_path_when_neither_explicit_nor_env_resolves(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            exe = make_executable(Path(d) / "chromedriver")
            old_path = os.environ.get("PATH", "")
            try:
                os.environ["PATH"] = d + os.pathsep + old_path
                got = bs.resolve_driver(None, dict(os.environ))
            finally:
                os.environ["PATH"] = old_path
            self.assertEqual(got, exe)

    def test_exits_2_naming_all_three_when_none_resolves(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            bs.resolve_driver(
                "/does/not/exist", {"CHROMEWEBDRIVER": "/also/does/not/exist", "PATH": "/empty"}
            )
        self.assertEqual(ctx.exception.code, 2)


class Cases(unittest.TestCase):
    def test_the_three_rfc_153_s8_cases(self) -> None:
        self.assertEqual(
            bs.CASES,
            (
                ("e1", False, "approve"),
                ("e6", True, "approve"),
                ("e5", True, "deny"),
            ),
        )


if __name__ == "__main__":
    unittest.main()
