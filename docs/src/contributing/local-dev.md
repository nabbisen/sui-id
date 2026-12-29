# Local development

## Prerequisites

- Rust 1.95 or newer (the workspace sets `rust-version = "1.95"`)
- `build-essential`, `pkg-config` and `libssl-dev`, on Debian and Ubuntu

Install Rust via [rustup](https://rustup.rs/):

```bash
rustup install 1.95
rustup default 1.95
```

## Build

```bash
cargo build
```

[Architecture](architecture.md) says what each crate holds.

## Run in dev mode

```bash
cargo run -- dev
```

Open `http://127.0.0.1:8801/admin/login`, and sign in with what it printed: the
administrator's password, and a code from the printed authenticator secret. See
[Dev mode](../getting-started/dev-mode.md).

## Tests

Run all unit tests:

```bash
cargo test --workspace --lib
```

Run end-to-end tests (slower):

```bash
cargo test --test e2e
```

> **Note:** if the build runs out of memory while linking, set `CARGO_BUILD_JOBS=1`.

Run a single test module:

```bash
cargo test -p sui-id-core --lib password
cargo test -p sui-id-store --lib audit
```

## Static analysis

Run it the way CI does, rather than a narrower local approximation that can
pass while the gate fails:

```bash
bash scripts/ci-gate.sh G07   # clippy, all-features
bash scripts/ci-gate.sh G08   # fmt
```

## Documentation

Build the mdbook documentation:

```bash
cargo install --locked mdbook
cd docs
mdbook build
mdbook serve   # serves at http://localhost:3000
```

## Project layout

```
crates/                # The six crates of the product
crates/sui-id/static/  # Files built into the binary: icons and scripts
xtask/                 # Checks that read the source
contracts/             # What the CI gates compare against
scripts/               # The gates themselves
docs/src/              # These pages
docs/                  # Threat model, specification, older changelogs
rfcs/                  # Designs, by state, and handoffs/ for the work on them
samples/               # Example files for dev mode
fuzz/, verification/   # Fuzz targets, and the formal models
```

## Adding a new admin page

1. Add a page module under `crates/sui-id-web/src/pages/` with a
   `pub fn render_…(…) -> String`. There is no fixed signature; model it on an
   existing page. `crates/sui-id-web/src/pages/audit.rs` is a compact one:
   `render_audit` takes the page data, the flash, the CSRF token, `dev_mode`
   and the locale, and builds its view inside `render(move || …)`.
2. Export in `crates/sui-id-web/src/lib.rs`.
3. Add a route in `crates/sui-id/src/http/router.rs`.
4. Write the handler under `crates/sui-id/src/http/handlers/admin/`.
5. Take the `RequestLocale` extractor in the handler, and pass its locale to the page.

## RFC process

Significant changes follow the RFC workflow:

1. Create `rfcs/proposed/<number>-<slug>.md` describing the problem, approach,
   test plan, staged prerequisites, and `Security review: Required` or a
   named-approved reason why it is not required.
2. Review the design. Record approval metadata and move it to
   `rfcs/accepted/` only when it is design-approved. Accepted is necessary but
   not sufficient to begin coding.
3. Implement only from `accepted/`, after every implementation prerequisite
   has repository-visible passing evidence.
4. Move the file to `rfcs/done/` with its shipped version when the code lands;
   security-sensitive RFCs also record independent closure approval and its
   durable evidence reference in `Closure reviewed on`, `Closure approved by`,
   and `Closure evidence` metadata.

RFC numbers are sequential. Browse `rfcs/done/` for examples of the format.
The full lifecycle, approval-independence rule, and dependency semantics are
defined by [RFC 000](https://github.com/nabbisen/sui-id/blob/main/rfcs/done/000-rfc-lifecycle-policy.md).
