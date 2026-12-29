# Auditing dependencies

For those who build sui-id themselves. If you use the downloaded binary, upgrade when a
release says it fixes a dependency; there is nothing to run.

The build uses the exact versions in `Cargo.lock`. New problems in them are published all the
time, in the [RustSec advisory database](https://rustsec.org/). Check the version you are about to
build, before each upgrade:

```bash
cargo install --locked cargo-audit
cd /path/to/sui-id-source
cargo audit
```

- **Vulnerabilities** have a fixed version. `cargo update -p <crate>` usually
  takes it; build and deploy again. If you cannot do that yet, limit who can reach
  the server until you can.
- **Warnings** are mostly about crates that nobody maintains any more. They do not
  have to stop a deployment.

The project runs the same check every week, and whenever its dependencies change.
