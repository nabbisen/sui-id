# Installing and configuring

## Installing

sui-id is one binary. Build it from source:

```bash
git clone <repo-url> sui-id && cd sui-id
cargo build --release
install -m 0755 target/release/sui-id /usr/local/bin/sui-id
```

Or copy the binary from a release archive when one is published.

## Configuring

sui-id reads a single TOML file. Generate a starter:

```bash
sui-id init --production --output /etc/sui-id/sui-id.toml
```

Every field, with its type and default, is in
[the configuration reference](../../reference/configuration.md).

