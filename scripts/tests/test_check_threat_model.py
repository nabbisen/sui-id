"""RFC 097 (G24) self-tests for scripts/check-threat-model.py.

Run as: python3.14 -m unittest scripts.tests.test_check_threat_model

Each test builds a throwaway tree with a minimal contract, router, migration
set and CLI reference (not the real ones, in the style of
scripts/tests/test_check_inline_tests.py), then runs the real script as a
subprocess. The real tree is checked once, at the end, the same way every
other gate's test suite pins "the committed tree satisfies the gate it is
registered under".
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CHECKER = REPO_ROOT / "scripts" / "check-threat-model.py"

_spec = importlib.util.spec_from_file_location("check_threat_model", CHECKER)
check_threat_model = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_threat_model)

ROUTER_REL = "crates/sui-id/src/http/router.rs"
MIGRATIONS_REL = "crates/sui-id-store/src/migrations"
CLI_DOC_REL = "docs/src/reference/cli.md"
CONTRACT_REL = "contracts/threat-model.toml"

BASE_ROUTER = """\
use axum::Router;
use axum::routing::{get, post};

pub fn build_router() -> Router {
    Router::new()
        .route("/", get(index))
        .route("/widgets", get(list_widgets).post(create_widget))
}
"""

BASE_CLI_DOC = """\
# CLI reference

## Getting started

### `sui-id init` {#init}

### `sui-id serve` {#serve}
"""

BASE_MIGRATION_0001 = """\
CREATE TABLE IF NOT EXISTS widgets (
    id TEXT PRIMARY KEY
);
"""

BASE_CONTRACT = textwrap.dedent(
    """\
    schema_version = 2

    [[actor]]
    id = "visitor"
    name = "Unauthenticated visitor"

    [[asset]]
    id = "widget-data"
    name = "Widget rows"
    classification = "integrity"
    stores = ["widgets"]

    [[boundary]]
    id = "web"
    name = "Browser boundary"
    owner = "RFC 1"
    status = "inventoried"
    entry_points = ["GET /", "GET /widgets", "POST /widgets", "cli: sui-id init", "cli: sui-id serve"]
    outbound = []
    stores = ["widgets"]
    """
)


def make_tree(
    root: Path,
    *,
    contract: str = BASE_CONTRACT,
    router: str = BASE_ROUTER,
    migrations: dict[str, str] | None = None,
    cli_doc: str = BASE_CLI_DOC,
) -> None:
    (root / CONTRACT_REL).parent.mkdir(parents=True, exist_ok=True)
    (root / CONTRACT_REL).write_text(contract, encoding="utf-8")
    (root / ROUTER_REL).parent.mkdir(parents=True, exist_ok=True)
    (root / ROUTER_REL).write_text(router, encoding="utf-8")
    (root / MIGRATIONS_REL).mkdir(parents=True, exist_ok=True)
    for name, sql in (migrations or {"0001_widgets.sql": BASE_MIGRATION_0001}).items():
        (root / MIGRATIONS_REL / name).write_text(sql, encoding="utf-8")
    (root / CLI_DOC_REL).parent.mkdir(parents=True, exist_ok=True)
    (root / CLI_DOC_REL).write_text(cli_doc, encoding="utf-8")


def run(root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECKER), "--root", str(root)],
        capture_output=True,
        text=True,
    )


class CheckThreatModel(unittest.TestCase):
    def test_a_minimal_consistent_tree_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_tree(root)
            r = run(root)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("all conditions satisfied", r.stdout)

    # ── 1: duplicate id; a control's boundary does not resolve ──────────

    def test_a_duplicate_boundary_id_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[boundary]]
                id = "web"
                name = "A second boundary reusing the same id"
                owner = "RFC 1"
                status = "inventoried"
                entry_points = []
                outbound = []
                stores = []
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("duplicate boundary id: 'web'", r.stderr)

    def test_a_controls_boundary_that_does_not_resolve_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c1"
                boundary = "no-such-boundary"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["record:README.md"]
                """
            )
            make_tree(root, contract=contract)
            (root / "README.md").write_text("x", encoding="utf-8")
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("control 'c1': boundary 'no-such-boundary' does not resolve", r.stderr)

    # ── 2: analysed vs inventoried ───────────────────────────────────────

    def test_an_analysed_boundary_without_a_control_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT.replace('status = "inventoried"', 'status = "analysed"')
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("boundary 'web' is 'analysed' but has no control", r.stderr)

    def test_an_inventoried_boundary_passes_and_is_listed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_tree(root)
            r = run(root)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("inventoried boundaries: web", r.stdout)

    def test_an_analysed_boundary_with_a_control_and_full_stride_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stride_lines = "\n".join(
                'stride.S = { threat = "an attacker reads widgets", controls = ["c1"] }'
                if letter == "S"
                else f'stride.{letter} = {{ not_applicable = "read-only, nothing to {letter}" }}'
                for letter in "STRIDE"
            )
            contract = BASE_CONTRACT.replace('status = "inventoried"', 'status = "analysed"').replace(
                'stores = ["widgets"]\n',
                f'stores = ["widgets"]\n{stride_lines}\n',
            ) + textwrap.dedent(
                """
                [[control]]
                id = "c1"
                boundary = "web"
                stride = ["S"]
                claim = "widgets require a session"
                keys_on = ["session"]
                evidence = ["record:README.md"]
                """
            )
            (root / "README.md").write_text("x", encoding="utf-8")
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    # ── 3: evidence forms ────────────────────────────────────────────────

    def test_evidence_forms_each_resolve_or_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rfcs_dir = root / "rfcs" / "accepted"
            rfcs_dir.mkdir(parents=True)
            (rfcs_dir / "1-widgets.md").write_text("# RFC 1 — Widgets\n\n## Scope\n", encoding="utf-8")
            (root / "README.md").write_text("a run record", encoding="utf-8")
            crate_src = root / "crates" / "demo" / "src"
            crate_src.mkdir(parents=True)
            (crate_src / "lib.rs").write_text(
                "pub fn validate_widget(x: u32) -> bool { x > 0 }\n"
                "#[test]\nfn a_real_test() { assert!(validate_widget(1)); }\n",
                encoding="utf-8",
            )
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c-rfc"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["rfc:1#scope"]

                [[control]]
                id = "c-bad-rfc"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["rfc:999#nope"]

                [[control]]
                id = "c-test"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["test:demo::a_real_test"]

                [[control]]
                id = "c-bad-test"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["test:demo::no_such_test"]

                [[control]]
                id = "c-code"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["code:crates/demo/src/lib.rs::validate_widget"]

                [[control]]
                id = "c-bad-code"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["code:crates/demo/src/lib.rs::no_such_symbol"]

                [[control]]
                id = "c-record"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["record:README.md"]

                [[control]]
                id = "c-bad-record"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["record:no-such-file.md"]

                [[control]]
                id = "c-run"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["run:123456"]
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertNotIn("c-rfc", r.stderr)
            self.assertIn("c-bad-rfc", r.stderr)
            self.assertNotIn("c-test", r.stderr)
            self.assertIn("c-bad-test", r.stderr)
            self.assertNotIn("c-code", r.stderr)
            self.assertIn("c-bad-code", r.stderr)
            self.assertNotIn("c-record", r.stderr)
            self.assertIn("c-bad-record", r.stderr)
            self.assertNotIn("c-run", r.stderr)

    def test_a_control_with_only_rfc_evidence_is_listed_as_unevidenced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rfcs_dir = root / "rfcs" / "accepted"
            rfcs_dir.mkdir(parents=True)
            (rfcs_dir / "1-widgets.md").write_text("# RFC 1\n", encoding="utf-8")
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "design-only"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["rfc:1"]
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("unevidenced controls: design-only", r.stdout)

    # ── 4: residual accepted_by / accepted_words pairing ─────────────────

    def test_a_residual_with_accepted_by_and_no_accepted_words_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[residual]]
                id = "r1"
                boundary = "web"
                risk = "..."
                rating = "low"
                accepted_by = "someone"
                accepted_words = ""
                revisit_when = "never"
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("residual 'r1': accepted_by and accepted_words must both be set", r.stderr)

    def test_a_residual_with_accepted_words_and_no_accepted_by_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[residual]]
                id = "r1"
                boundary = "web"
                risk = "..."
                rating = "low"
                accepted_by = ""
                accepted_words = "Accepted."
                revisit_when = "never"
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("residual 'r1': accepted_by and accepted_words must both be set", r.stderr)

    def test_a_pending_residual_with_neither_passes_and_is_listed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[residual]]
                id = "r1"
                boundary = "web"
                risk = "..."
                likelihood = "low"
                impact = "low"
                rating = "low"
                accepted_by = ""
                accepted_words = ""
                revisit_when = "never"
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("pending residuals: r1", r.stdout)

    # ── 5: route derived from router.rs, not recalled from the contract ──

    def test_a_route_added_to_the_router_and_not_the_contract_fails_naming_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            router = BASE_ROUTER.replace(
                '.route("/widgets", get(list_widgets).post(create_widget))',
                '.route("/widgets", get(list_widgets).post(create_widget))\n'
                '        .route("/gadgets", get(list_gadgets))',
            )
            make_tree(root, router=router)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("route 'GET /gadgets' is in no boundary's entry_points", r.stderr)

    def test_an_entry_point_naming_a_route_the_router_does_not_have_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT.replace(
                'entry_points = ["GET /", "GET /widgets", "POST /widgets", "cli: sui-id init", "cli: sui-id serve"]',
                'entry_points = ["GET /", "GET /widgets", "POST /widgets", "GET /ghost", '
                '"cli: sui-id init", "cli: sui-id serve"]',
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("entry_points names route 'GET /ghost', which router.rs does not have", r.stderr)

    # ── 6: migrations -- CREATE and DROP both handled ────────────────────

    def test_a_table_created_and_not_in_the_contract_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            migrations = {
                "0001_widgets.sql": BASE_MIGRATION_0001,
                "0002_gizmos.sql": "CREATE TABLE gizmos (id TEXT PRIMARY KEY);\n",
            }
            make_tree(root, migrations=migrations)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("table 'gizmos' is in no boundary's stores", r.stderr)

    def test_a_table_created_then_dropped_is_not_required_in_the_contract(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            migrations = {
                "0001_widgets.sql": BASE_MIGRATION_0001,
                "0002_gizmos.sql": "CREATE TABLE gizmos (id TEXT PRIMARY KEY);\nDROP TABLE gizmos;\n",
            }
            make_tree(root, migrations=migrations)
            r = run(root)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a_renamed_table_is_tracked_under_its_new_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            migrations = {
                "0001_widgets.sql": BASE_MIGRATION_0001,
                "0002_rename.sql": (
                    "CREATE TABLE _widgets_new (id TEXT PRIMARY KEY);\n"
                    "DROP TABLE widgets;\n"
                    "ALTER TABLE _widgets_new RENAME TO widgets;\n"
                ),
            }
            make_tree(root, migrations=migrations)
            r = run(root)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    # ── 7: a CLI heading added and not in the contract fails ─────────────

    def test_a_cli_heading_added_and_not_in_the_contract_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli_doc = BASE_CLI_DOC + "\n### `sui-id widgets list` {#widgets-list}\n"
            make_tree(root, cli_doc=cli_doc)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn(
                "CLI command 'sui-id widgets list' is in no boundary's entry_points "
                "(as 'cli: sui-id widgets list')",
                r.stderr,
            )

    # ── 8: an unparseable .route( line fails, naming file and line ───────

    def test_an_unparseable_route_call_fails_naming_file_and_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            router = BASE_ROUTER.replace(
                '.route("/widgets", get(list_widgets).post(create_widget))',
                '.route("/widgets", get(list_widgets).post(create_widget))\n'
                "        .route(no_string_literal_here)",
            )
            make_tree(root, router=router)
            r = run(root)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn(f"{ROUTER_REL}:", r.stderr)
            self.assertIn("no path string literal", r.stderr)

    # ── P6 review: the table list is the schema SQLite builds ────────────

    def test_a_table_created_after_a_block_comment_is_still_counted(self) -> None:
        # A leading /* ... */ is SQL SQLite accepts, and a text parser keyed
        # on "^CREATE TABLE" would skip the statement silently.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_tree(
                root,
                migrations={
                    "0001_widgets.sql": BASE_MIGRATION_0001,
                    "0002_sprockets.sql": "/* why sprockets */ CREATE TABLE sprockets (id TEXT PRIMARY KEY);\n",
                },
            )
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("sprockets", r.stderr)

    def test_a_migration_sqlite_rejects_fails_closed_naming_the_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_tree(
                root,
                migrations={
                    "0001_widgets.sql": BASE_MIGRATION_0001,
                    "0002_broken.sql": "CREATE TABLE (no name here);\n",
                },
            )
            r = run(root)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn("0002_broken.sql", r.stderr)

    # ── P6 review: a routing call the parser does not read is refused ────

    def test_a_fallback_route_is_refused_until_the_gate_reads_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            router = BASE_ROUTER.replace(
                '.route("/widgets", get(list_widgets).post(create_widget))',
                '.route("/widgets", get(list_widgets).post(create_widget))\n'
                "        .fallback(not_found)",
            )
            make_tree(root, router=router)
            r = run(root)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn(".fallback(", r.stderr)
            self.assertIn(f"{ROUTER_REL}:", r.stderr)

    # ── schema_version (§3 item 1) ───────────────────────────────────────

    def test_schema_version_1_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT.replace("schema_version = 2", "schema_version = 1")
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn("schema_version must be 2, got 1", r.stderr)

    # ── a control's own fields (§3 item 2) ───────────────────────────────

    def test_a_control_with_no_claim_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c1"
                boundary = "web"
                stride = ["S"]
                keys_on = ["x"]
                evidence = ["record:README.md"]
                """
            )
            (root / "README.md").write_text("x", encoding="utf-8")
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("control 'c1' has no claim", r.stderr)

    def test_a_control_with_an_invalid_stride_letter_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c1"
                boundary = "web"
                stride = ["Z"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["record:README.md"]
                """
            )
            (root / "README.md").write_text("x", encoding="utf-8")
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("control 'c1': stride must be a non-empty list", r.stderr)

    def test_a_control_with_no_keys_on_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c1"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = []
                evidence = ["record:README.md"]
                """
            )
            (root / "README.md").write_text("x", encoding="utf-8")
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("control 'c1' has no keys_on", r.stderr)

    # ── evidenced iff test:/record:/run: (§3 item 3) ─────────────────────

    def test_a_control_with_only_code_evidence_is_listed_as_unevidenced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate_src = root / "crates" / "demo" / "src"
            crate_src.mkdir(parents=True)
            (crate_src / "lib.rs").write_text("pub fn f(x: u32) -> bool { x > 0 }\n", encoding="utf-8")
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "code-only"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["code:crates/demo/src/lib.rs::f"]
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("unevidenced controls: code-only", r.stdout)

    # ── an analysed boundary's STRIDE row shape (§3 item 4) ──────────────

    @staticmethod
    def _six_rows(overrides: dict[str, str]) -> str:
        lines = []
        for letter in ("S", "T", "R", "I", "D", "E"):
            if letter in overrides:
                lines.append(f"stride.{letter} = {overrides[letter]}")
            else:
                lines.append(f'stride.{letter} = {{ not_applicable = "nothing to {letter}" }}')
        return "\n".join(lines)

    def _analysed_contract(self, row_overrides: dict[str, str], extra: str = "") -> str:
        contract = BASE_CONTRACT.replace('status = "inventoried"', 'status = "analysed"').replace(
            'stores = ["widgets"]\n',
            f'stores = ["widgets"]\n{self._six_rows(row_overrides)}\n',
        )
        return contract + extra

    def test_a_stride_row_with_both_threat_and_not_applicable_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = self._analysed_contract(
                {"S": '{ threat = "x", not_applicable = "y", controls = ["c1"] }'},
                textwrap.dedent(
                    """
                    [[control]]
                    id = "c1"
                    boundary = "web"
                    stride = ["S"]
                    claim = "..."
                    keys_on = ["x"]
                    evidence = ["record:README.md"]
                    """
                ),
            )
            (root / "README.md").write_text("x", encoding="utf-8")
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("row 'S': both 'threat' and 'not_applicable' are set", r.stderr)

    def test_a_stride_row_with_neither_threat_nor_not_applicable_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = self._analysed_contract({"S": "{ controls = [] }"})
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("row 'S': neither 'threat' nor 'not_applicable' is set", r.stderr)

    def test_a_not_applicable_row_with_an_extra_key_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = self._analysed_contract({"S": '{ not_applicable = "y", controls = [] }'})
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("row 'S': 'not_applicable' row has extra key(s)", r.stderr)

    def test_a_threat_row_naming_no_control_and_no_residual_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = self._analysed_contract({"S": '{ threat = "x" }'})
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("row 'S': a threat row names no control and no residual", r.stderr)

    def test_a_threat_row_naming_a_control_from_another_boundary_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = self._analysed_contract(
                {"S": '{ threat = "x", controls = ["elsewhere"] }'},
                textwrap.dedent(
                    """
                    [[boundary]]
                    id = "other"
                    name = "Another boundary"
                    owner = "RFC 1"
                    status = "inventoried"
                    entry_points = []
                    outbound = []
                    stores = []

                    [[control]]
                    id = "elsewhere"
                    boundary = "other"
                    stride = ["S"]
                    claim = "..."
                    keys_on = ["x"]
                    evidence = ["record:README.md"]
                    """
                ),
            )
            (root / "README.md").write_text("x", encoding="utf-8")
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn(
                "row 'S': control 'elsewhere' does not exist or does not belong to this boundary", r.stderr
            )

    def test_a_control_naming_a_stride_letter_the_row_does_not_name_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = self._analysed_contract(
                {"S": '{ threat = "x", controls = ["c1"] }'},
                textwrap.dedent(
                    """
                    [[control]]
                    id = "c1"
                    boundary = "web"
                    stride = ["S", "T"]
                    claim = "..."
                    keys_on = ["x"]
                    evidence = ["record:README.md"]
                    """
                ),
            )
            (root / "README.md").write_text("x", encoding="utf-8")
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("control 'c1': lists 'T' in its own stride but boundary 'web' row 'T' does not name it", r.stderr)

    def test_a_row_naming_a_control_not_in_its_own_stride_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = self._analysed_contract(
                {"S": '{ threat = "x", controls = ["c1"] }'},
                textwrap.dedent(
                    """
                    [[control]]
                    id = "c1"
                    boundary = "web"
                    stride = ["T"]
                    claim = "..."
                    keys_on = ["x"]
                    evidence = ["record:README.md"]
                    """
                ),
            )
            (root / "README.md").write_text("x", encoding="utf-8")
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("control 'c1': named in boundary 'web' row 'S' but 'S' is not in its own stride", r.stderr)

    def test_a_residual_not_named_by_any_row_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = self._analysed_contract(
                {"S": '{ threat = "x", controls = ["c1"] }'},
                textwrap.dedent(
                    """
                    [[control]]
                    id = "c1"
                    boundary = "web"
                    stride = ["S"]
                    claim = "..."
                    keys_on = ["x"]
                    evidence = ["record:README.md"]

                    [[residual]]
                    id = "orphan"
                    boundary = "web"
                    risk = "..."
                    likelihood = "low"
                    impact = "low"
                    rating = "low"
                    accepted_by = ""
                    accepted_words = ""
                    revisit_when = "never"
                    """
                ),
            )
            (root / "README.md").write_text("x", encoding="utf-8")
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("residual 'orphan': not named by any STRIDE row of its own boundary 'web'", r.stderr)

    def test_a_threat_row_with_all_unevidenced_controls_and_no_residual_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rfcs_dir = root / "rfcs" / "accepted"
            rfcs_dir.mkdir(parents=True)
            (rfcs_dir / "1-widgets.md").write_text("# RFC 1\n", encoding="utf-8")
            contract = self._analysed_contract(
                {"S": '{ threat = "x", controls = ["c1"] }'},
                textwrap.dedent(
                    """
                    [[control]]
                    id = "c1"
                    boundary = "web"
                    stride = ["S"]
                    claim = "..."
                    keys_on = ["x"]
                    evidence = ["rfc:1"]
                    """
                ),
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn(
                "row 'S': all named controls are unevidenced; must also name a residual", r.stderr
            )

    # ── residual fields and the rating arithmetic (§3 item 5) ────────────

    def test_a_residual_with_an_invalid_likelihood_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[residual]]
                id = "r1"
                boundary = "web"
                risk = "..."
                likelihood = "extreme"
                impact = "low"
                rating = "high"
                accepted_by = ""
                accepted_words = ""
                revisit_when = "never"
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("residual 'r1': likelihood must be one of", r.stderr)

    def test_a_residual_rating_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[residual]]
                id = "r1"
                boundary = "web"
                risk = "..."
                likelihood = "high"
                impact = "high"
                rating = "low"
                accepted_by = ""
                accepted_words = ""
                revisit_when = "never"
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn(
                "residual 'r1': rating 'low' does not match the computed 'high'", r.stderr
            )

    def test_low_and_low_computes_to_low(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[residual]]
                id = "r1"
                boundary = "web"
                risk = "..."
                likelihood = "low"
                impact = "low"
                rating = "low"
                accepted_by = ""
                accepted_words = ""
                revisit_when = "never"
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_high_likelihood_low_impact_computes_to_high_not_lowered(self) -> None:
        # The dispatch's own flagged rubric quirk (§2.4/§6): the lowering
        # rule only fires at low+low or low+medium, so high+low stays high
        # -- "the higher of the two" gives High to an unauthenticated read
        # of system information (likelihood High, impact Low).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[residual]]
                id = "r1"
                boundary = "web"
                risk = "..."
                likelihood = "high"
                impact = "low"
                rating = "high"
                accepted_by = ""
                accepted_words = ""
                revisit_when = "never"
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    # ── test: link resolution by module path, not file path (§3 item 6) ──

    def test_a_path_renamed_module_resolves_by_its_declared_name_not_its_file_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate_src = root / "crates" / "demo" / "src"
            crate_src.mkdir(parents=True)
            (crate_src / "lib.rs").write_text(
                '#[path = "inner.rs"]\nmod renamed;\n', encoding="utf-8"
            )
            (crate_src / "inner.rs").write_text(
                "#[test]\nfn t() {}\n", encoding="utf-8"
            )
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c-right-name"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["test:demo::renamed::t"]

                [[control]]
                id = "c-file-path"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["test:demo::inner::t"]
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertNotIn("c-right-name", r.stderr)
            self.assertIn("c-file-path", r.stderr)
            self.assertIn("test:demo::inner::t: no such module", r.stderr)

    def test_a_name_that_exists_in_two_modules_resolves_only_under_each_real_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate_src = root / "crates" / "demo" / "src"
            crate_src.mkdir(parents=True)
            (crate_src / "lib.rs").write_text("mod a;\nmod b;\n", encoding="utf-8")
            (crate_src / "a.rs").write_text("#[test]\nfn dup() {}\n", encoding="utf-8")
            (crate_src / "b.rs").write_text("#[test]\nfn dup() {}\n", encoding="utf-8")
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c-a"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["test:demo::a::dup"]

                [[control]]
                id = "c-b"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["test:demo::b::dup"]

                [[control]]
                id = "c-wrong"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["test:demo::c::dup"]
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertNotIn("c-a", r.stderr)
            self.assertNotIn("c-b", r.stderr)
            self.assertIn("c-wrong", r.stderr)
            self.assertIn("test:demo::c::dup: no such module", r.stderr)

    def test_a_test_nested_one_level_deeper_than_cited_does_not_resolve(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate_src = root / "crates" / "demo" / "src"
            crate_src.mkdir(parents=True)
            (crate_src / "lib.rs").write_text(
                "mod outer {\n    mod inner {\n        #[test]\n        fn t() {}\n    }\n}\n",
                encoding="utf-8",
            )
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c-too-shallow"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["test:demo::outer::t"]

                [[control]]
                id = "c-right-depth"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["test:demo::outer::inner::t"]
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("c-too-shallow", r.stderr)
            self.assertNotIn("c-right-depth", r.stderr)

    # ── asset/boundary cross-check ────────────────────────────────────────

    def test_an_asset_store_not_in_any_boundary_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT.replace(
                'stores = ["widgets"]\n\n[[boundary]]',
                'stores = ["widgets", "ghost-store"]\n\n[[boundary]]',
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("asset 'widget-data': stores entry 'ghost-store' is in no boundary's stores", r.stderr)

    # ── fix round 2026-12-12, F5: one fixture per surviving rule, message ──
    # asserted (not just exit 1) — .git-exclude/tasks/architect/mutate-g24-
    # rules.py named these 20 lines as the ones whose own failures.append/
    # return f"..." could be deleted with the 45-test suite still green.

    def test_a_test_link_naming_a_nonexistent_crate_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c-no-crate"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["test:nonexistent_crate::some_test"]
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("crate 'nonexistent_crate' does not exist", r.stderr)

    def test_a_test_link_resolving_in_two_roots_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate_src = root / "crates" / "demo" / "src"
            crate_src.mkdir(parents=True)
            (crate_src / "lib.rs").write_text("mod dup {}\n", encoding="utf-8")
            tests_dir = root / "crates" / "demo" / "tests"
            tests_dir.mkdir(parents=True)
            (tests_dir / "dup.rs").write_text("fn placeholder() {}\n", encoding="utf-8")
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c-ambiguous"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["test:demo::dup::t"]
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("resolves in more than one root", r.stderr)

    def test_an_rfc_link_with_an_anchor_that_does_not_exist_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rfcs_dir = root / "rfcs" / "accepted"
            rfcs_dir.mkdir(parents=True)
            (rfcs_dir / "1-widgets.md").write_text("# RFC 1\n\n## Scope\n", encoding="utf-8")
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c-bad-anchor"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["rfc:1#no-such-anchor"]
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("anchor not found in", r.stderr)

    def test_a_malformed_test_link_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c-malformed-test"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["test:onlyonepart"]
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("expected <crate>::<path>::<name>", r.stderr)

    def test_a_malformed_code_link_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c-malformed-code"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["code:some/path/nocolon"]
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("expected <path>::<symbol>", r.stderr)

    def test_an_evidence_link_of_an_unknown_form_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c-unknown-form"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = ["ftp:something"]
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("not one of", r.stderr)

    def test_a_row_with_no_id_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[actor]]
                name = "Nameless"
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("a actor row has no id", r.stderr)

    def test_a_residuals_boundary_that_does_not_resolve_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[residual]]
                id = "r1"
                boundary = "no-such-boundary"
                risk = "..."
                likelihood = "low"
                impact = "low"
                rating = "low"
                accepted_by = ""
                accepted_words = ""
                revisit_when = "..."
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("residual 'r1': boundary 'no-such-boundary' does not resolve", r.stderr)

    def test_a_boundary_with_no_owner_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[boundary]]
                id = "no-owner"
                name = "No owner"
                status = "inventoried"
                entry_points = []
                outbound = []
                stores = []
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("boundary 'no-owner' has no owner", r.stderr)

    def test_a_control_with_an_empty_stride_list_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c-no-stride"
                boundary = "web"
                stride = []
                claim = "..."
                keys_on = ["x"]
                evidence = ["record:README.md"]
                """
            )
            (root / "README.md").write_text("x", encoding="utf-8")
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("control 'c-no-stride' has no stride", r.stderr)

    def test_a_control_with_an_empty_evidence_list_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c-no-evidence"
                boundary = "web"
                stride = ["S"]
                claim = "..."
                keys_on = ["x"]
                evidence = []
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("control 'c-no-evidence' has no evidence link at all", r.stderr)

    def test_a_boundary_with_an_invalid_status_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[boundary]]
                id = "bad-status"
                name = "..."
                owner = "RFC 1"
                status = "bogus"
                entry_points = []
                outbound = []
                stores = []
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("boundary 'bad-status': status must be 'inventoried' or 'analysed', got 'bogus'", r.stderr)

    def test_an_analysed_boundary_missing_a_stride_row_entirely_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT.replace('status = "inventoried"', 'status = "analysed"').replace(
                'stores = ["widgets"]\n',
                'stores = ["widgets"]\n'
                'stride.S = { not_applicable = "n/a" }\n'
                'stride.R = { not_applicable = "n/a" }\n'
                'stride.I = { not_applicable = "n/a" }\n'
                'stride.D = { not_applicable = "n/a" }\n'
                'stride.E = { not_applicable = "n/a" }\n',
                # 'T' is omitted entirely -- distinct from an empty dict.
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("boundary 'web' is 'analysed' but its STRIDE row 'T' is not filled", r.stderr)

    def test_an_empty_stride_row_dict_is_not_filled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = self._analysed_contract({"S": "{}"})
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("boundary 'web' is 'analysed' but its STRIDE row 'S' is not filled", r.stderr)

    def test_a_not_applicable_rows_reason_cannot_be_blank(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = self._analysed_contract({"S": '{ not_applicable = "   " }'})
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("row 'S': 'not_applicable' is empty", r.stderr)

    def test_a_threat_rows_text_cannot_be_blank(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = self._analysed_contract(
                {"S": '{ threat = "   ", controls = ["c1"] }'},
                textwrap.dedent(
                    """
                    [[control]]
                    id = "c1"
                    boundary = "web"
                    stride = ["S"]
                    claim = "..."
                    keys_on = ["x"]
                    evidence = ["record:README.md"]
                    """
                ),
            )
            (root / "README.md").write_text("x", encoding="utf-8")
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("row 'S': 'threat' is empty", r.stderr)

    def test_a_threat_row_with_an_unexpected_key_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = self._analysed_contract(
                {"S": '{ threat = "x", controls = ["c1"], bogus = "y" }'},
                textwrap.dedent(
                    """
                    [[control]]
                    id = "c1"
                    boundary = "web"
                    stride = ["S"]
                    claim = "..."
                    keys_on = ["x"]
                    evidence = ["record:README.md"]
                    """
                ),
            )
            (root / "README.md").write_text("x", encoding="utf-8")
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("row 'S': unexpected key(s) ['bogus']", r.stderr)

    def test_a_row_naming_a_residual_that_does_not_exist_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = self._analysed_contract({"S": '{ threat = "x", residuals = ["no-such-residual"] }'})
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn(
                "row 'S': residual 'no-such-residual' does not exist or does not belong to this boundary", r.stderr
            )

    def test_a_residual_with_no_risk_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[residual]]
                id = "r-no-risk"
                boundary = "web"
                likelihood = "low"
                impact = "low"
                rating = "low"
                accepted_by = ""
                accepted_words = ""
                revisit_when = "something"
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("residual 'r-no-risk' has no risk", r.stderr)

    def test_a_residual_with_no_revisit_when_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[residual]]
                id = "r-no-revisit"
                boundary = "web"
                risk = "something"
                likelihood = "low"
                impact = "low"
                rating = "low"
                accepted_by = ""
                accepted_words = ""
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("residual 'r-no-revisit' has no revisit_when", r.stderr)

    def test_a_residual_with_an_invalid_impact_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[residual]]
                id = "r-bad-impact"
                boundary = "web"
                risk = "something"
                likelihood = "low"
                impact = "extreme"
                rating = "low"
                accepted_by = ""
                accepted_words = ""
                revisit_when = "something"
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("residual 'r-bad-impact': impact must be one of", r.stderr)
            self.assertIn("got 'extreme'", r.stderr)

    # ── fix round 2026-12-12, F6: blank/stray values, and the row-shape ──
    # message naming what was found and what is wanted.

    def test_a_seventh_stride_letter_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT.replace('status = "inventoried"', 'status = "analysed"').replace(
                'stores = ["widgets"]\n',
                'stores = ["widgets"]\n'
                'stride.S = { not_applicable = "n/a" }\n'
                'stride.T = { not_applicable = "n/a" }\n'
                'stride.R = { not_applicable = "n/a" }\n'
                'stride.I = { not_applicable = "n/a" }\n'
                'stride.D = { not_applicable = "n/a" }\n'
                'stride.E = { not_applicable = "n/a" }\n'
                'stride.Q = { not_applicable = "n/a" }\n',
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("boundary 'web': stride has unknown key(s) ['Q']", r.stderr)

    def test_a_stride_row_that_is_a_string_names_the_wrong_shape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT.replace('status = "inventoried"', 'status = "analysed"').replace(
                'stores = ["widgets"]\n',
                'stores = ["widgets"]\n'
                'stride.S = "no-such-control"\n'
                'stride.T = { not_applicable = "n/a" }\n'
                'stride.R = { not_applicable = "n/a" }\n'
                'stride.I = { not_applicable = "n/a" }\n'
                'stride.D = { not_applicable = "n/a" }\n'
                'stride.E = { not_applicable = "n/a" }\n',
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("row 'S': must be an inline table, got 'no-such-control'", r.stderr)
            self.assertNotIn("row 'S' is not filled", r.stderr)

    def test_a_blank_claim_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c-blank-claim"
                boundary = "web"
                stride = ["S"]
                claim = "   "
                keys_on = ["x"]
                evidence = ["record:README.md"]
                """
            )
            (root / "README.md").write_text("x", encoding="utf-8")
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("control 'c-blank-claim' has no claim", r.stderr)

    def test_a_blank_keys_on_entry_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[control]]
                id = "c-blank-keys-on"
                boundary = "web"
                stride = ["S"]
                claim = "x"
                keys_on = [""]
                evidence = ["record:README.md"]
                """
            )
            (root / "README.md").write_text("x", encoding="utf-8")
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("control 'c-blank-keys-on': keys_on entries must be non-empty", r.stderr)

    def test_a_blank_risk_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[residual]]
                id = "r-blank-risk"
                boundary = "web"
                risk = "   "
                likelihood = "low"
                impact = "low"
                rating = "low"
                accepted_by = ""
                accepted_words = ""
                revisit_when = "x"
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("residual 'r-blank-risk' has no risk", r.stderr)

    def test_a_blank_revisit_when_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = BASE_CONTRACT + textwrap.dedent(
                """
                [[residual]]
                id = "r-blank-revisit"
                boundary = "web"
                risk = "x"
                likelihood = "low"
                impact = "low"
                rating = "low"
                accepted_by = ""
                accepted_words = ""
                revisit_when = "   "
                """
            )
            make_tree(root, contract=contract)
            r = run(root)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("residual 'r-blank-revisit' has no revisit_when", r.stderr)

    # ── the real tree ──────────────────────────────────────────────────────

    def test_a_real_tree_passes(self) -> None:
        r = subprocess.run(
            [sys.executable, str(CHECKER), "--root", str(REPO_ROOT)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_the_resolver_example_resolves_by_module_path_not_directory_path(self) -> None:
        # §3 item 6, on the real tree: the method's own corrected example
        # (rfcs/handoffs/097-threat-model/method-2026-11-23.md, §3 item 6
        # of this stage's dispatch) resolves by the module path cargo
        # test prints; the pre-correction directory-path form does not;
        # and a name duplicated across three real modules (§2.2) resolves
        # under each of them, but not under an unrelated fourth module
        # that also carries that same bare name nowhere.
        resolve = check_threat_model.resolve_test_link
        self.assertIsNone(
            resolve(
                REPO_ROOT,
                "sui-id",
                "resolver::tests",
                "a_mixed_answer_rejects_the_whole_answer_not_just_the_bad_address",
            )
        )
        self.assertIsNotNone(
            resolve(
                REPO_ROOT,
                "sui-id",
                "runtime::resolver::tests",
                "a_mixed_answer_rejects_the_whole_answer_not_just_the_bad_address",
            )
        )
        for module in ("consent_state::tests", "reauth_state::tests", "select_account_state::tests"):
            self.assertIsNone(
                resolve(REPO_ROOT, "sui-id", module, "a_changed_payload_or_tag_does_not_open"),
                f"{module} should resolve",
            )
        self.assertIsNotNone(
            resolve(REPO_ROOT, "sui-id", "resolver::tests", "a_changed_payload_or_tag_does_not_open")
        )




if __name__ == "__main__":
    unittest.main()
