# Quick start

From nothing to a first sign-in and a first connected app. To look around
first, without setting anything up, use [dev mode](dev-mode.md).

Pre-1.0, under active development, not yet recommended for production — see
the [FAQ](faq.md#is-sui-id-production-ready) for what that does and does not
mean.

**This page describes `main`**, which can be ahead of the latest release. For the release you
install, read its own copy, at its tag: `https://github.com/nabbisen/sui-id/tree/<version>/docs`.
A command named here may not exist in an older release.

## Install

### Download the binary (no toolchain needed)

Every GitHub Release carries a statically-linked binary for x86_64 and
aarch64 Linux, with `SHA256SUMS` and a build-provenance attestation. It
needs no compiler, no Rust toolchain and no system OpenSSL. The one thing
it needs at runtime is below.

1. **Choose your architecture:**

   ```bash
   ARCH=$(uname -m)   # x86_64 or aarch64
   ```

   Anything else has no prebuilt binary: use [Build from source](#build-from-source).

2. **Download the binary and `SHA256SUMS`:**

   ```bash
   VERSION=0.101.0   # the current release -- see https://github.com/nabbisen/sui-id/releases
   curl -fLO "https://github.com/nabbisen/sui-id/releases/download/$VERSION/sui-id-${ARCH}-unknown-linux-musl"
   curl -fLO "https://github.com/nabbisen/sui-id/releases/download/$VERSION/SHA256SUMS"
   ```

3. **Verify before running.** There are two checks, and they prove
   different things.

   **The checksum** proves the download matches the file published beside
   it. It says nothing about who built that file. `SHA256SUMS` lists both
   architectures and you downloaded one, so a plain `sha256sum -c
   SHA256SUMS` would fail on the file you don't have. This form checks
   only yours, and works with both GNU and BusyBox (Alpine) `sha256sum`:

   ```bash
   grep " sui-id-${ARCH}-unknown-linux-musl\$" SHA256SUMS | sha256sum -c -
   ```

   **The provenance** proves the file was built by this repository's own
   release workflow, from that release's tag — nothing a checksum alone
   can say:

   ```bash
   gh attestation verify "sui-id-${ARCH}-unknown-linux-musl" \
     --repo nabbisen/sui-id --source-ref "refs/tags/$VERSION"
   ```

   This needs the [`gh` CLI](https://cli.github.com/), **v2.68.0 or
   newer** (an older one reports `unknown flag: --source-ref`), **signed
   in** with `gh auth login` or `GH_TOKEN`, even though the attestation is
   public. **Keep `--source-ref`.** The same bytes, built again from
   another commit, carry a second attestation, and both are true. Without
   `--source-ref`, a pass says only that this repository's workflow built
   the file at some point, not that it is release `$VERSION`.

   **If either check fails: do not run the binary.** Report it through
   [a private security advisory](https://github.com/nabbisen/sui-id/security/advisories/new).

4. **Run it:**

   ```bash
   sudo install -m 0755 "sui-id-${ARCH}-unknown-linux-musl" /usr/local/bin/sui-id
   ```

   Then continue at [Configure](#configure) below — `sui-id` now runs the
   same way regardless of how it got onto this machine.

**The ARM build does not use address randomisation for its own code** (it
is not position-independent); the x86_64 build does. Rust's `aarch64` musl
target does not support static position-independent executables yet.

**The one runtime requirement**: the system's CA bundle (`ca-certificates`
on Debian/Ubuntu, and the equivalent elsewhere). Without it sui-id still
starts, with one warning, but the password breach check, mail, LDAP and
sign-in through other providers do not work until that bundle is installed.

### Build from source

You need Rust 1.95 or newer. Most distributions package an older one, so use
[`rustup`](https://rustup.rs/). On Debian and Ubuntu, the build also needs the packages
`build-essential pkg-config libssl-dev`. A binary built this way uses the system's
OpenSSL 3 (`libssl.so.3`) when it runs.

```bash
cargo install sui-id
```

Or from a clone of the repository; the binary is then `target/release/sui-id`:

```bash
git clone https://github.com/nabbisen/sui-id
cd sui-id
cargo build --release
```

## Configure

```bash
sui-id init
```

This writes `sui-id.toml` in the current directory, ready for a trial on this machine: sui-id
listens on `127.0.0.1:8801` and answers at `http://127.0.0.1:8801`. The database and the master key
will be made beside it. You can start with it unchanged.

For a real server there is `sui-id init --production`, and the
[deployment guide](../guides/deployment.md) says what to change in it.
**Choose the address people will use, `issuer`, before real people sign in:** changing it later breaks every
passkey and every app's connection.

## First run

```bash
sui-id serve --config sui-id.toml
```

The first start does two things:

1. It creates the master key, `sui-id.key`, readable only by you.
   **Back this file up now.** Without it, the encrypted parts of the database cannot be read.
2. It prints a link, `http://127.0.0.1:8801/setup?token=…`. Open it in a browser.

![The setup wizard's welcome step](../assets/screenshot-setup.png)

The setup page asks for one thing: your administrator account. The link works until that is done; if you
lose it, restart the server and it prints a new one.

**Then set up a second factor**, an authenticator app or a passkey. The last setup page leads
you there. The admin console stays closed to an administrator without one.

**Without a browser**, stop the server and run this instead. It prints a random password, once:

```sh
sui-id setup --config sui-id.toml --admin-username admin
```

Start the server again, sign in at `/admin/login`, and set up the second factor.

The server's language is under *System → General*, and the check of new passwords against
known breaches under *Sign-in → Sign-in settings*.

## Register your first client

A running server is not yet a connected application. An application you connect is
an **app** in the console, and a *client* in the OpenID Connect documents.

1. Open the admin console (`/admin`) and go to *Applications → Apps*.
2. Choose **Add an app**. Give it a name and at least one redirect URI: `https://…`, or
   `http://localhost:<port>/…` while you develop.
3. Leave **Confidential client** ticked if the application runs on a server that can keep a secret. Untick
   it for an application that runs in a browser or on somebody's device. This cannot be changed later.
4. Choose **Register**.

The next page shows the **client ID** and, for a confidential app, the **client
secret**. The secret is shown only this once. If you lose it, you can make a new one.

Your application needs four values: the **issuer** (`issuer` in
`sui-id.toml`), the **client ID**, the **client secret** if there is one, and the **redirect
URI** you registered. Most OIDC libraries find the rest themselves, from
`<issuer>/.well-known/openid-configuration`. The
[OIDC API reference](../reference/oidc-api.md) has every endpoint, and the checks your
application must make.

## Next

- [Deployment guide](../guides/deployment.md): a real server, with HTTPS, backups and a service.
- [Operator's guide](../guides/operators.md): what to do when somebody cannot sign in, and everything
  else that comes up later.
