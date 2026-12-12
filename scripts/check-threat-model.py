#!/usr/bin/env python3.14
"""RFC 097 (G24): the threat-model inventory and STRIDE-worksheet contract,
and the three lists that keep it complete.

Checks `contracts/threat-model.toml` (the method's own schema,
rfcs/handoffs/097-threat-model/method-2026-11-23.md §2-4, hardened by this
stage's own dispatch, rfcs/handoffs/097-threat-model/0.99.0-m5-stage-2-
seven-worksheets-2026-12-11.md §3):

  1. `schema_version` must be 2.
  2. every id is unique, within its own kind (`actor`, `asset`, `boundary`,
     `control`, `residual`);
  3. every reference resolves: a control's `boundary`, a residual's
     `boundary`;
  4. every boundary has an `owner`;
  5. an `analysed` boundary has at least one control and a filled STRIDE
     row; an `inventoried` boundary needs neither, and is listed in the
     summary, same as a pending residual;
  6. a control's `id`, `boundary`, `claim`, `stride`, `keys_on` and
     `evidence` are all present and non-empty (`stride` a list of letters
     from `S T R I D E`; `keys_on` a non-empty list of attribute names);
  7. a control's evidence is **evidenced** when at least one link is
     `test:`, `record:` or `run:` -- a `code:` or `rfc:` link shows where a
     control is and why it exists, not that it works, so a control with
     only those is listed as unevidenced, never failed;
  8. an `analysed` boundary's STRIDE row, for each of the six letters, is
     an inline table of exactly one of two shapes: `{ not_applicable =
     "…" }` (string non-empty, no other key), or `{ threat = "…", controls
     = […], residuals = […] }` (string non-empty; naming at least one
     control or residual; every named id exists and belongs to this
     boundary). A control is named in row X exactly when X is one of its
     own `stride` letters -- checked both directions. Every residual of
     the boundary must be named by at least one row. A threat row whose
     named controls are all unevidenced must also name a residual (an
     unevidenced control is a finding, not a control, and this rule puts
     that finding into the contract rather than letting it pass silently);
  9. every evidence link resolves (the four offline-checked forms below --
     `run:` is recorded as cited, never checked offline);
  10. a residual's `risk` and `revisit_when` are non-empty; its
      `likelihood` and `impact` are each `high`, `medium` or `low`; its
      stored `rating` equals the one the rubric computes from them (the
      higher of the two, lowered one step when both are low or one is low
      and the other medium -- low has no step below it, so low-and-low
      stays low; method §4, resolved at Low × Low by this stage's dispatch
      §2.4);
  11. a residual marked `accepted_by` carries `accepted_words`, and the
      reverse: one without the other is a failure, not a pending state.

| Form | Means | Checked by |
|---|---|---|
| `rfc:NNN#anchor` | a section of an RFC | the file exists in `rfcs/`, and the anchor's heading exists |
| `test:<crate>::<path>::<name>` | a named test, by its module path | walks the real module tree (below); resolves to exactly one `fn <name>` carrying a test attribute, in exactly one root |
| `code:<path>::<symbol>` | a function or type | the path exists, and the symbol is defined in it |
| `record:<path>` | a run record, review or assessment | the file exists |
| `run:<ci-run-id>` | a CI run | recorded as cited; not checked offline |

**A `test:` link's path is the module path `cargo test -p <crate> --lib
-- --list` (or `--bin <name>`, or `--test <target>`) prints, never the
directory path a `#[path]` attribute may place the file at** (this
stage's dispatch §2.3). Resolution walks the module tree from each
crate's `src/lib.rs`, `src/main.rs`, and each integration-test target's
root file (from the crate's `Cargo.toml` `[[test]]` table, or a
top-level `tests/<target>.rs`); follows `mod x;` (honouring `#[path]`,
always resolved relative to the *declaring file's own* directory, never
a computed one) and inline `mod x { … }`; ignores `cfg`, so a module
under `#[cfg(test)]` is still followed. It fails when the path names no
module, the module has no direct `fn <name>` carrying a test attribute
(an attribute whose own path -- before any `(...)` -- ends in `test`),
or the path resolves in more than one root. Unit-test links
(`<crate>::<path>::<name>`) try every crate root in turn and refuse more
than one match; integration-test links (`<crate>::<target>::<path>::
<name>`) use only the named target's own root file.

Then derives three lists from the source of truth, never from the
contract, and checks every entry the contract names against them, and
every entry in them against the contract (RFC 097 P6 dispatch §2 -- "a
guard must generate the list it guards"):

  - every HTTP route in `crates/sui-id/src/http/router.rs` belongs to
    some boundary's `entry_points`, as `"METHOD /path"`;
  - every table that exists after every migration in
    `crates/sui-id-store/src/migrations/*.sql` runs, in order, belongs
    to some boundary's `stores`;
  - every CLI leaf command in `docs/src/reference/cli.md`'s `###`
    headings belongs to some boundary's `entry_points`, as
    `"cli: sui-id <words>"`.

And one more cross-check: every asset's `stores` entry is in some
boundary's own `stores` -- the same completeness gap, read from the
asset side.

**This is a textual/structural scan, a proxy for the migrations, routes
and Rust module tree, not a database connection or a compiled parser.**
A route built through a helper that doesn't call `.route(` literally, a
table created by Rust code rather than SQL, a `mod` keyword or a test
attribute appearing inside a comment or string literal, would not be
seen correctly; see this stage's own review-request package for what
was checked before relying on this.

Exit 0 = pass. Exit 1 = any violation, each on stderr, prefixed
`check-threat-model:`. Exit 2 = a required file could not be read, the
schema version is wrong, or a line could not be parsed (fail closed,
never skipped).
"""

from __future__ import annotations

import argparse
import re
import sqlite3
import sys
import tomllib
from pathlib import Path

CONTRACT = "contracts/threat-model.toml"
ROUTER = "crates/sui-id/src/http/router.rs"
MIGRATIONS_DIR = "crates/sui-id-store/src/migrations"
CLI_DOC = "docs/src/reference/cli.md"
SCHEMA_VERSION = 2

STRIDE_LETTERS = ("S", "T", "R", "I", "D", "E")
EVIDENCE_FORMS = ("rfc:", "test:", "code:", "record:", "run:")
EVIDENCING_FORMS = ("test:", "record:", "run:")
LIKELIHOOD_IMPACT_WORDS = ("high", "medium", "low")
RANK = {"low": 0, "medium": 1, "high": 2}
WORD = {0: "low", 1: "medium", 2: "high"}


class GateFailure(Exception):
    """A clean, reported failure (exit 1). Distinct from a parse failure
    the caller treats as exit 2."""


class ParseFailure(Exception):
    """A line or statement this scan cannot read (exit 2, fail closed)."""


# ── the risk rubric (§3 item 10, dispatch §2.4) ──────────────────────────


def compute_rating(likelihood: str, impact: str) -> str:
    """The method §4 rule: the higher of the two, lowered one step if both
    are low, or one is low and the other medium. Low has no step below
    it, so low-and-low stays low (this stage's dispatch §2.4, the
    architect's reading, proposed to the owner before stage 4)."""
    low_rank = RANK[likelihood]
    imp_rank = RANK[impact]
    higher = max(low_rank, imp_rank)
    lower_one = (low_rank == 0 and imp_rank == 0) or ({low_rank, imp_rank} == {0, 1})
    if lower_one:
        higher = max(higher - 1, 0)
    return WORD[higher]


# ── route extraction (RFC 097 P6 dispatch §2, check 1) ──────────────────

METHOD_RE = re.compile(r"\b(get|post|put|delete|patch|head|options|trace)\s*\(")
STRING_LITERAL_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


UNREAD_ROUTING_RE = re.compile(
    r"\.(route_service|nest|nest_service|fallback|fallback_service|method_not_allowed_fallback)\s*\("
)


def _balanced_route_args(text: str) -> list[tuple[int, str]]:
    """Every `.route(...)` call's argument text, paren-balanced (parens
    inside a string literal don't count), paired with the 1-indexed line
    its `.route(` starts on."""
    out: list[tuple[int, str]] = []
    for m in re.finditer(r"\.route\s*\(", text):
        start = m.end() - 1
        line_no = text.count("\n", 0, start) + 1
        depth = 0
        i = start
        in_str = False
        closed = False
        while i < len(text):
            c = text[i]
            if in_str:
                if c == "\\":
                    i += 1
                elif c == '"':
                    in_str = False
            else:
                if c == '"':
                    in_str = True
                elif c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        out.append((line_no, text[start + 1 : i]))
                        closed = True
                        break
            i += 1
        if not closed:
            raise ParseFailure(f"{ROUTER}:{line_no}: unterminated .route( call")
    return out


def derive_routes(root: Path) -> set[str]:
    path = root / ROUTER
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ParseFailure(f"cannot read {ROUTER}: {exc}") from exc

    # P6 review: a routing call this parser does not read would add entry
    # points it never sees -- `.fallback(` answers every unmatched path.
    # Fail closed on each, so the gate is taught before one is used.
    for um in UNREAD_ROUTING_RE.finditer(text):
        line_no = text.count("\n", 0, um.start()) + 1
        raise ParseFailure(
            f"{ROUTER}:{line_no}: .{um.group(1)}( adds routes this gate does not read; "
            "teach derive_routes to read it before using it"
        )

    routes: set[str] = set()
    for line_no, arg in _balanced_route_args(text):
        sm = STRING_LITERAL_RE.search(arg)
        if not sm:
            raise ParseFailure(f"{ROUTER}:{line_no}: .route( call has no path string literal")
        path_str = sm.group(1)
        rest = arg[sm.end() :]
        methods = sorted(set(METHOD_RE.findall(rest)))
        if not methods:
            raise ParseFailure(f"{ROUTER}:{line_no}: .route( call for {path_str!r} names no HTTP method")
        for method in methods:
            routes.add(f"{method.upper()} {path_str}")
    return routes


# ── table extraction (check 2) ───────────────────────────────────────────

def derive_tables(root: Path) -> set[str]:
    """The tables the migrations leave, read from the schema they build.

    P6 review: every migration runs, in order, against an in-memory SQLite
    database, and the answer is `sqlite_master`, not a second parser of SQL.
    A statement written any way SQLite accepts (a leading block comment, a
    quoted or differently cased name) is counted exactly as SQLite counts
    it. Temporary tables live in `temp`, not `main`, so they are not
    counted. Any migration SQLite rejects fails closed, naming the file.
    """
    mig_dir = root / MIGRATIONS_DIR
    files = sorted(mig_dir.glob("*.sql"))
    if not files:
        raise ParseFailure(f"{MIGRATIONS_DIR} has no .sql files")
    conn = sqlite3.connect(":memory:")
    try:
        for f in files:
            try:
                text = f.read_text(encoding="utf-8")
            except OSError as exc:
                raise ParseFailure(f"cannot read {f}: {exc}") from exc
            try:
                conn.executescript(text)
            except sqlite3.Error as exc:
                raise ParseFailure(f"{f}: SQLite rejected this migration: {exc}") from exc
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'"
        ).fetchall()
    finally:
        conn.close()
    return {r[0] for r in rows}


# ── CLI command extraction (check 3) ─────────────────────────────────────

CLI_HEADING_RE = re.compile(r"^### `([^`]+)`")


def derive_cli_commands(root: Path) -> set[str]:
    path = root / CLI_DOC
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ParseFailure(f"cannot read {CLI_DOC}: {exc}") from exc
    commands: set[str] = set()
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.startswith("### "):
            continue
        m = CLI_HEADING_RE.match(line)
        if not m:
            raise ParseFailure(f"{CLI_DOC}:{line_no}: leaf heading does not match '### `<command>`'")
        commands.add(m.group(1))
    if not commands:
        raise ParseFailure(f"{CLI_DOC} has no '### `...`' leaf headings")
    return commands


# ── the contract's own structural checks ─────────────────────────────────


def _rfc_file(root: Path, number_and_rest: str) -> Path | None:
    """`number_and_rest` is `rfc:NNN#anchor`'s path portion. Resolves NNN
    to exactly one rfcs/{proposed,accepted,done,archive}/NNN-*.md."""
    number = number_and_rest.split("#", 1)[0]
    matches: list[Path] = []
    for sub in ("proposed", "accepted", "done", "archive"):
        matches.extend((root / "rfcs" / sub).glob(f"{number}-*.md"))
    if len(matches) == 1:
        return matches[0]
    return None


def _heading_exists(path: Path, anchor: str) -> bool:
    text = path.read_text(encoding="utf-8")
    slug_re = re.compile(r"^#{1,6}\s+(.*)$", re.MULTILINE)
    for m in slug_re.finditer(text):
        heading = m.group(1).strip()
        slug = re.sub(r"[^a-z0-9\- ]", "", heading.lower()).strip().replace(" ", "-")
        slug = re.sub(r"-+", "-", slug)
        if slug == anchor:
            return True
    return False


def _code_symbol_exists(root: Path, rel_path: str, symbol: str) -> bool:
    p = root / rel_path
    if not p.is_file():
        return False
    text = p.read_text(encoding="utf-8")
    pattern = re.compile(
        r"\b(fn|struct|enum|trait|type|const|static)\s+" + re.escape(symbol) + r"\b"
    )
    return bool(pattern.search(text))


# ── Rust module-tree walking, for `test:` links (§3 item 9, dispatch §2.3) ─


_MODIFIER_RE = re.compile(r'(?:pub(?:\([^()]*\))?|async|unsafe|const|extern(?:\s+"[^"]*")?)\Z')


def _preceding_attrs(text: str, pos: int) -> list[str]:
    """The inner text of every `#[...]` attribute immediately preceding
    `text[pos]` -- the `fn` or `mod` keyword itself -- walking backward
    over whitespace, `pub`/`pub(...)`, and the fn modifiers `async`,
    `unsafe`, `const` and `extern "..."` (in any order, as Rust allows),
    nearest first in the returned order reversed to source order. An
    attribute body is assumed to carry no literal `[` or `]` of its own
    -- true of every attribute this codebase uses (`test`, `tokio::test`,
    `path = "..."`, `cfg(test)`, `allow(...)`)."""
    attrs: list[str] = []
    i = pos
    while True:
        while i > 0 and text[i - 1] in " \t\r\n":
            i -= 1
        prefix = text[:i]
        m = re.search(r"#\s*\[([^\[\]]*)\]\Z", prefix)
        if m:
            attrs.append(m.group(1))
            i = m.start()
            continue
        m = _MODIFIER_RE.search(prefix)
        if m:
            i = m.start()
            continue
        break
    attrs.reverse()
    return attrs


def _attr_path_ends_in_test(attr_body: str) -> bool:
    """`attr_body` is the text inside `#[...]`. True when its own path
    (before any `(...)` arguments) ends in `test` as the last `::`
    segment -- `test`, `tokio::test`: true; `cfg(test)`: false, since
    `test` there is `cfg`'s *argument*, not its path."""
    path = attr_body.split("(", 1)[0].strip()
    segments = [s.strip() for s in path.split("::")]
    return bool(segments) and segments[-1] == "test"


_MOD_ITEM_RE = re.compile(r"\bmod\s+([A-Za-z_][A-Za-z0-9_]*)\s*([;{])")
_FN_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[(<]")


def _balanced_brace_end(text: str, open_brace_pos: int, end: int) -> int:
    """Index just past the `}` matching the `{` at `open_brace_pos`
    (parens/braces inside a string literal don't count), or `end` if it
    never closes within `[open_brace_pos, end)`."""
    depth = 0
    j = open_brace_pos
    in_str = False
    while j < end:
        c = text[j]
        if in_str:
            if c == "\\":
                j += 1
            elif c == '"':
                in_str = False
        else:
            if c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return j + 1
        j += 1
    return end


def _find_mod_items(text: str, start: int, end: int) -> list[dict]:
    """Every `mod <name>` item whose keyword lies directly within
    `[start, end)` of `text` -- never one nested inside another mod item
    found at this same level, which is skipped over whole."""
    items: list[dict] = []
    pos = start
    while pos < end:
        m = _MOD_ITEM_RE.search(text, pos, end)
        if not m:
            break
        name = m.group(1)
        attrs = _preceding_attrs(text, m.start())
        path_attr = None
        for a in attrs:
            pm = re.search(r'path\s*=\s*"((?:[^"\\]|\\.)*)"', a)
            if pm:
                path_attr = pm.group(1)
        if m.group(2) == ";":
            items.append({"name": name, "kind": "file", "body_span": None, "path_attr": path_attr})
            pos = m.end()
        else:
            close = _balanced_brace_end(text, m.end() - 1, end)
            items.append({"name": name, "kind": "inline", "body_span": (m.end(), close - 1), "path_attr": path_attr})
            pos = close
    return items


def _module_has_test_fn(text: str, start: int, end: int, name: str) -> bool:
    """True when `[start, end)` directly (not inside a nested mod)
    contains `fn <name>` carrying a test attribute."""
    pos = start
    while pos < end:
        mod_m = _MOD_ITEM_RE.search(text, pos, end)
        fn_m = _FN_RE.search(text, pos, end)
        if fn_m and (not mod_m or fn_m.start() < mod_m.start()):
            if fn_m.group(1) == name:
                attrs = _preceding_attrs(text, fn_m.start())
                if any(_attr_path_ends_in_test(a) for a in attrs):
                    return True
            pos = fn_m.end()
            continue
        if mod_m:
            if mod_m.group(2) == ";":
                pos = mod_m.end()
            else:
                pos = _balanced_brace_end(text, mod_m.end() - 1, end)
            continue
        break
    return False


def _default_child_dir(declaring_file: Path) -> Path:
    if declaring_file.name in ("lib.rs", "main.rs", "mod.rs"):
        return declaring_file.parent
    return declaring_file.parent / declaring_file.stem


def _resolve_module_path(
    declaring_file: Path, text: str, span: tuple[int, int], segments: list[str]
) -> tuple[Path, str, tuple[int, int]] | None:
    """Descends `segments` (a dot-less, already `::`-split module path)
    from `span` of `text` (read from `declaring_file`). Returns the
    resolved (file, text, span) of the final module, or None."""
    if not segments:
        return (declaring_file, text, span)
    name, *rest = segments
    for item in _find_mod_items(text, span[0], span[1]):
        if item["name"] != name:
            continue
        if item["kind"] == "inline":
            return _resolve_module_path(declaring_file, text, item["body_span"], rest)
        if item["path_attr"] is not None:
            child_file = declaring_file.parent / item["path_attr"]
        else:
            base = _default_child_dir(declaring_file)
            child_file = next(
                (c for c in (base / f"{name}.rs", base / name / "mod.rs") if c.is_file()),
                None,
            )
        if child_file is None or not child_file.is_file():
            return None
        try:
            child_text = child_file.read_text(encoding="utf-8")
        except OSError:
            return None
        return _resolve_module_path(child_file, child_text, (0, len(child_text)), rest)
    return None


def _crate_test_targets(crate_dir: Path) -> dict[str, str]:
    """Integration-test target name -> path, relative to `crate_dir`:
    from the crate's own `Cargo.toml` `[[test]]` table, falling back to
    any `tests/<name>.rs` found on disk and not already declared."""
    targets: dict[str, str] = {}
    cargo_toml = crate_dir / "Cargo.toml"
    if cargo_toml.is_file():
        try:
            manifest = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            manifest = {}
        for t in manifest.get("test", []):
            tname, tpath = t.get("name"), t.get("path")
            if tname and tpath:
                targets[tname] = tpath
    tests_dir = crate_dir / "tests"
    if tests_dir.is_dir():
        for rs in tests_dir.glob("*.rs"):
            targets.setdefault(rs.stem, f"tests/{rs.name}")
    return targets


def resolve_test_link(root: Path, crate: str, qualified_path: str, name: str) -> str | None:
    """Returns None if `test:<crate>::<qualified_path>::<name>` resolves
    to exactly one test, or a failure reason string."""
    full = f"test:{crate}::{qualified_path}::{name}" if qualified_path else f"test:{crate}::{name}"
    crate_dir = root / "crates" / crate
    if not crate_dir.is_dir():
        return f"{full}: crate {crate!r} does not exist"

    segments = qualified_path.split("::") if qualified_path else []
    found: list[tuple[Path, str, tuple[int, int]]] = []

    for root_name in ("lib.rs", "main.rs"):
        root_file = crate_dir / "src" / root_name
        if not root_file.is_file():
            continue
        text = root_file.read_text(encoding="utf-8")
        resolved = _resolve_module_path(root_file, text, (0, len(text)), segments)
        if resolved is not None:
            found.append(resolved)

    if segments:
        target_name, *rest = segments
        targets = _crate_test_targets(crate_dir)
        target_path = targets.get(target_name)
        if target_path is not None:
            target_file = crate_dir / target_path
            if target_file.is_file():
                text = target_file.read_text(encoding="utf-8")
                resolved = _resolve_module_path(target_file, text, (0, len(text)), rest)
                if resolved is not None:
                    found.append(resolved)

    if len(found) > 1:
        return f"{full}: resolves in more than one root"
    if len(found) == 0:
        return f"{full}: no such module"
    _, mod_text, mod_span = found[0]
    if not _module_has_test_fn(mod_text, mod_span[0], mod_span[1], name):
        return f"{full}: no `fn {name}` carrying a test attribute in that module"
    return None


def check_evidence_link(root: Path, link: str) -> str | None:
    """Returns None if the link resolves, or a failure reason string."""
    if link.startswith("rfc:"):
        rest = link[len("rfc:") :]
        number, _, anchor = rest.partition("#")
        rfc_path = _rfc_file(root, rest)
        if rfc_path is None:
            return f"rfc:{number} does not resolve to exactly one rfcs/*/NNN-*.md"
        if anchor and not _heading_exists(rfc_path, anchor):
            return f"rfc:{rest}: anchor not found in {rfc_path}"
        return None
    if link.startswith("test:"):
        rest = link[len("test:") :]
        parts = rest.split("::")
        if len(parts) < 2:
            return f"test:{rest}: expected <crate>::<path>::<name>"
        crate = parts[0]
        name = parts[-1]
        qualified_path = "::".join(parts[1:-1])
        return resolve_test_link(root, crate, qualified_path, name)
    if link.startswith("code:"):
        rest = link[len("code:") :]
        rel_path, sep, symbol = rest.partition("::")
        if not sep:
            return f"code:{rest}: expected <path>::<symbol>"
        if not _code_symbol_exists(root, rel_path, symbol):
            return f"code:{rest}: symbol not found"
        return None
    if link.startswith("record:"):
        rel_path = link[len("record:") :]
        if not (root / rel_path).is_file():
            return f"record:{rel_path}: file does not exist"
        return None
    if link.startswith("run:"):
        return None  # recorded as cited; never checked offline (method §3)
    return f"{link}: not one of {', '.join(EVIDENCE_FORMS)}"


def check_contract(root: Path, contract: dict) -> list[str]:
    failures: list[str] = []

    actors = contract.get("actor", [])
    assets = contract.get("asset", [])
    boundaries = contract.get("boundary", [])
    controls = contract.get("control", [])
    residuals = contract.get("residual", [])

    # 2. every id unique, within its own kind.
    for kind, rows in (
        ("actor", actors),
        ("asset", assets),
        ("boundary", boundaries),
        ("control", controls),
        ("residual", residuals),
    ):
        seen: set[str] = set()
        for row in rows:
            rid = row.get("id")
            if not rid:
                failures.append(f"a {kind} row has no id")
                continue
            if rid in seen:
                failures.append(f"duplicate {kind} id: {rid!r}")
            seen.add(rid)

    boundary_ids = {b["id"] for b in boundaries if "id" in b}

    # 3. references resolve.
    for c in controls:
        b = c.get("boundary")
        if b not in boundary_ids:
            failures.append(f"control {c.get('id', '?')!r}: boundary {b!r} does not resolve")
    for r in residuals:
        b = r.get("boundary")
        if b not in boundary_ids:
            failures.append(f"residual {r.get('id', '?')!r}: boundary {b!r} does not resolve")

    # 4. every boundary has an owner.
    for b in boundaries:
        if not b.get("owner"):
            failures.append(f"boundary {b.get('id', '?')!r} has no owner")

    # 6. a control's fields: id (checked above), boundary (checked
    #    above), claim, stride, keys_on, evidence.
    for c in controls:
        cid = c.get("id", "?")
        if not str(c.get("claim") or "").strip():
            failures.append(f"control {cid!r} has no claim")
        stride = c.get("stride")
        if not stride:
            failures.append(f"control {cid!r} has no stride")
        elif not isinstance(stride, list) or not all(s in STRIDE_LETTERS for s in stride):
            failures.append(f"control {cid!r}: stride must be a non-empty list of {STRIDE_LETTERS}, got {stride!r}")
        keys_on = c.get("keys_on")
        if not keys_on or not isinstance(keys_on, list):
            failures.append(f"control {cid!r} has no keys_on (a non-empty list)")
        elif not all(str(k).strip() for k in keys_on):
            failures.append(f"control {cid!r}: keys_on entries must be non-empty")

    # 7. evidenced iff at least one test:/record:/run: link; 9. every
    #    evidence link resolves.
    unevidenced: list[str] = []
    for c in controls:
        cid = c.get("id", "?")
        evidence = c.get("evidence", [])
        if not evidence:
            failures.append(f"control {cid!r} has no evidence link at all")
            continue
        if not any(e.startswith(EVIDENCING_FORMS) for e in evidence):
            unevidenced.append(cid)
        for link in evidence:
            reason = check_evidence_link(root, link)
            if reason is not None:
                failures.append(f"control {cid!r}: evidence link does not resolve: {reason}")

    # 5/8. analysed vs inventoried, and an analysed boundary's STRIDE rows.
    controls_by_boundary: dict[str, list[dict]] = {}
    for c in controls:
        controls_by_boundary.setdefault(c.get("boundary", ""), []).append(c)
    residuals_by_boundary: dict[str, list[dict]] = {}
    for r in residuals:
        residuals_by_boundary.setdefault(r.get("boundary", ""), []).append(r)

    inventoried: list[str] = []
    analysed: list[str] = []
    for b in boundaries:
        bid = b.get("id", "?")
        status = b.get("status")
        if status not in ("inventoried", "analysed"):
            failures.append(f"boundary {bid!r}: status must be 'inventoried' or 'analysed', got {status!r}")
            continue
        if status == "inventoried":
            inventoried.append(bid)
            continue
        analysed.append(bid)
        own_controls = controls_by_boundary.get(bid, [])
        own_control_ids = {c["id"] for c in own_controls if "id" in c}
        own_residuals = residuals_by_boundary.get(bid, [])
        own_residual_ids = {r["id"] for r in own_residuals if "id" in r}
        if not own_controls:
            failures.append(f"boundary {bid!r} is 'analysed' but has no control")

        stride = b.get("stride", {})
        if isinstance(stride, dict):
            stray = set(stride.keys()) - set(STRIDE_LETTERS)
            if stray:
                failures.append(f"boundary {bid!r}: stride has unknown key(s) {sorted(stray)}")
        residual_named_by_a_row: set[str] = set()
        for letter in STRIDE_LETTERS:
            row = stride.get(letter)
            if row is None:
                failures.append(f"boundary {bid!r} is 'analysed' but its STRIDE row {letter!r} is not filled")
                continue
            if not isinstance(row, dict):
                failures.append(f"boundary {bid!r} row {letter!r}: must be an inline table, got {row!r}")
                continue
            if not row:
                failures.append(f"boundary {bid!r} is 'analysed' but its STRIDE row {letter!r} is not filled")
                continue
            has_na = "not_applicable" in row
            has_threat = "threat" in row
            if has_na and has_threat:
                failures.append(f"boundary {bid!r} row {letter!r}: both 'threat' and 'not_applicable' are set")
                continue
            if not has_na and not has_threat:
                failures.append(f"boundary {bid!r} row {letter!r}: neither 'threat' nor 'not_applicable' is set")
                continue
            if has_na:
                if not str(row.get("not_applicable", "")).strip():
                    failures.append(f"boundary {bid!r} row {letter!r}: 'not_applicable' is empty")
                extra = set(row.keys()) - {"not_applicable"}
                if extra:
                    failures.append(f"boundary {bid!r} row {letter!r}: 'not_applicable' row has extra key(s) {sorted(extra)}")
                continue
            # a threat row.
            if not str(row.get("threat", "")).strip():
                failures.append(f"boundary {bid!r} row {letter!r}: 'threat' is empty")
            extra = set(row.keys()) - {"threat", "controls", "residuals"}
            if extra:
                failures.append(f"boundary {bid!r} row {letter!r}: unexpected key(s) {sorted(extra)}")
            row_controls = row.get("controls", [])
            row_residuals = row.get("residuals", [])
            if not row_controls and not row_residuals:
                failures.append(f"boundary {bid!r} row {letter!r}: a threat row names no control and no residual")
            all_unevidenced = True
            for ctrl_id in row_controls:
                if ctrl_id not in own_control_ids:
                    failures.append(
                        f"boundary {bid!r} row {letter!r}: control {ctrl_id!r} does not exist or does not belong to this boundary"
                    )
                    continue
                if ctrl_id not in unevidenced:
                    all_unevidenced = False
            if row_controls and all_unevidenced and not row_residuals:
                failures.append(
                    f"boundary {bid!r} row {letter!r}: all named controls are unevidenced; must also name a residual"
                )
            for res_id in row_residuals:
                if res_id not in own_residual_ids:
                    failures.append(
                        f"boundary {bid!r} row {letter!r}: residual {res_id!r} does not exist or does not belong to this boundary"
                    )
                else:
                    residual_named_by_a_row.add(res_id)

        # row/control agreement, both directions.
        for c in own_controls:
            cid = c.get("id", "?")
            c_stride = set(c.get("stride") or [])
            for letter in STRIDE_LETTERS:
                row = stride.get(letter)
                row_names_it = isinstance(row, dict) and cid in row.get("controls", [])
                in_stride = letter in c_stride
                if row_names_it and not in_stride:
                    failures.append(
                        f"control {cid!r}: named in boundary {bid!r} row {letter!r} but {letter!r} is not in its own stride"
                    )
                if in_stride and not row_names_it:
                    failures.append(
                        f"control {cid!r}: lists {letter!r} in its own stride but boundary {bid!r} row {letter!r} does not name it"
                    )

        # every residual of the boundary named by at least one row.
        for res_id in own_residual_ids - residual_named_by_a_row:
            failures.append(f"residual {res_id!r}: not named by any STRIDE row of its own boundary {bid!r}")

    # 10. residual fields, and the rating arithmetic; 11. accepted pairing.
    pending: list[str] = []
    for r in residuals:
        rid = r.get("id", "?")
        if not str(r.get("risk") or "").strip():
            failures.append(f"residual {rid!r} has no risk")
        if not str(r.get("revisit_when") or "").strip():
            failures.append(f"residual {rid!r} has no revisit_when")
        likelihood = r.get("likelihood")
        impact = r.get("impact")
        if likelihood not in LIKELIHOOD_IMPACT_WORDS:
            failures.append(f"residual {rid!r}: likelihood must be one of {LIKELIHOOD_IMPACT_WORDS}, got {likelihood!r}")
        if impact not in LIKELIHOOD_IMPACT_WORDS:
            failures.append(f"residual {rid!r}: impact must be one of {LIKELIHOOD_IMPACT_WORDS}, got {impact!r}")
        if likelihood in LIKELIHOOD_IMPACT_WORDS and impact in LIKELIHOOD_IMPACT_WORDS:
            expected = compute_rating(likelihood, impact)
            if r.get("rating") != expected:
                failures.append(
                    f"residual {rid!r}: rating {r.get('rating')!r} does not match the computed {expected!r} "
                    f"from likelihood={likelihood!r}, impact={impact!r}"
                )
        accepted_by = r.get("accepted_by", "")
        accepted_words = r.get("accepted_words", "")
        if bool(accepted_by) != bool(accepted_words):
            failures.append(
                f"residual {rid!r}: accepted_by and accepted_words must both be set or both empty"
            )
        elif not accepted_by:
            pending.append(rid)

    summary = (
        f"boundaries: {len(boundaries)} ({len(analysed)} analysed, {len(inventoried)} inventoried); "
        f"controls: {len(controls)} ({len(unevidenced)} unevidenced); "
        f"residuals: {len(residuals)} ({len(pending)} pending)"
    )
    print(f"check-threat-model: {summary}")
    if inventoried:
        print(f"check-threat-model: inventoried boundaries: {', '.join(sorted(inventoried))}")
    if unevidenced:
        print(f"check-threat-model: unevidenced controls: {', '.join(sorted(unevidenced))}")
    if pending:
        print(f"check-threat-model: pending residuals: {', '.join(sorted(pending))}")

    return failures


# ── the three derived-list checks, plus the asset/boundary cross-check ──


def check_derived_lists(root: Path, contract: dict) -> list[str]:
    failures: list[str] = []
    boundaries = contract.get("boundary", [])
    assets = contract.get("asset", [])

    declared_entry_points: set[str] = set()
    declared_stores: set[str] = set()
    for b in boundaries:
        declared_entry_points.update(b.get("entry_points", []))
        declared_stores.update(b.get("stores", []))

    real_routes = derive_routes(root)
    for route in sorted(real_routes):
        if route not in declared_entry_points:
            failures.append(f"route {route!r} is in no boundary's entry_points")
    for ep in sorted(declared_entry_points):
        if ep.startswith("cli: "):
            continue
        method_and_path = ep
        if method_and_path not in real_routes:
            failures.append(f"entry_points names route {ep!r}, which router.rs does not have")
    print(f"check-threat-model: {len(real_routes)} route(s) derived from {ROUTER}")

    real_tables = derive_tables(root)
    for table in sorted(real_tables):
        if table not in declared_stores:
            failures.append(f"table {table!r} is in no boundary's stores")
    for store in sorted(declared_stores):
        if store.startswith("file:") or store.startswith("env:"):
            continue
        if store not in real_tables:
            failures.append(f"stores names table {store!r}, which does not exist after the migrations run")
    print(f"check-threat-model: {len(real_tables)} table(s) derived from {MIGRATIONS_DIR}")

    real_cli = derive_cli_commands(root)
    for cmd in sorted(real_cli):
        wanted = f"cli: {cmd}"
        if wanted not in declared_entry_points:
            failures.append(f"CLI command {cmd!r} is in no boundary's entry_points (as {wanted!r})")
    for ep in sorted(declared_entry_points):
        if not ep.startswith("cli: "):
            continue
        cmd = ep[len("cli: ") :]
        if cmd not in real_cli:
            failures.append(f"entry_points names CLI command {ep!r}, which {CLI_DOC} does not have")
    print(f"check-threat-model: {len(real_cli)} CLI command(s) derived from {CLI_DOC}")

    for a in assets:
        for store in a.get("stores", []):
            if store not in declared_stores:
                failures.append(
                    f"asset {a.get('id', '?')!r}: stores entry {store!r} is in no boundary's stores"
                )

    return failures


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--contract", default=CONTRACT)
    args = parser.parse_args(argv)
    root = Path(args.root)

    try:
        contract = tomllib.loads((root / args.contract).read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        print(f"check-threat-model: cannot read {args.contract}: {exc}", file=sys.stderr)
        return 2
    if contract.get("schema_version") != SCHEMA_VERSION:
        print(
            f"check-threat-model: {args.contract}: schema_version must be {SCHEMA_VERSION}, "
            f"got {contract.get('schema_version')!r}",
            file=sys.stderr,
        )
        return 2

    failures: list[str] = []
    try:
        failures.extend(check_contract(root, contract))
        failures.extend(check_derived_lists(root, contract))
    except ParseFailure as exc:
        print(f"check-threat-model: {exc}", file=sys.stderr)
        return 2

    if failures:
        for line in failures:
            print(f"check-threat-model: {line}", file=sys.stderr)
        print(f"check-threat-model: failed with {len(failures)} violation(s)", file=sys.stderr)
        return 1

    print("check-threat-model: all conditions satisfied")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
