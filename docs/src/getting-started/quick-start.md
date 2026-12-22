# Quick start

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
   VERSION=0.100.0   # the current release -- see https://github.com/nabbisen/sui-id/releases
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
starts, with one warning, but HIBP breach-checks, SMTP, LDAPS and
federation sign-in cannot verify TLS until that bundle is installed.

### Build from source

You need Rust 1.95 (MSRV) — newer than most distribution-packaged
toolchains, so use [`rustup`](https://rustup.rs/) rather than your
distro's `rustc` — and the build packages `build-essential pkg-config
libssl-dev` (`libssl.so.3` is also needed at runtime). See the
[Deployment guide](../guides/deployment.md) for the full package list.

```bash
cargo install sui-id
```

Or build from source:

```bash
git clone https://github.com/nabbisen/sui-id
cd sui-id
cargo build --release
```

## Configure

Generate a starter config:

```bash
sui-id config sample > sui-id.toml
```

Edit at minimum:

```toml
[server]
listen_addr = "127.0.0.1:8801"
issuer      = "https://id.example.com"   # must be reachable by clients
```

Leave `[storage]` alone for now — the sample config's own defaults
(`./sui-id.sqlite`, `./sui-id.key`, both in the current directory) work as
they are. The [Deployment guide](../guides/deployment.md) has the system
paths (`/var/lib/sui-id/…`, `/etc/sui-id/…`) for when you run this as a
service under a dedicated user who owns them.

## First run

```bash
sui-id --config sui-id.toml
```

On first run sui-id:

1. Creates a 32-byte master key at `key_file` with permissions `0600`.
   **Back this file up immediately.** Without it, encrypted columns cannot be read.
2. Prints a one-time **setup token** to stderr.
3. Waits at the setup wizard (`/setup`).

**Option A — headless CLI (no browser needed):**

Stop the server (Ctrl-C), then run:

```sh
sui-id setup --config ./sui-id.toml --admin-username admin
```

A random password is printed once to stdout. Then restart the server.

**Option B — browser wizard:**

Open the setup URL printed to stderr at startup
(`<issuer>/setup?token=…`). The setup token travels in that URL,
so there is nothing to type. The wizard then runs in this order:

![The setup wizard's welcome step](../assets/screenshot-setup.png)

1. **Welcome** — a landing page.
2. **Admin account** — create the first administrator.
3. **Done** — a link to set up two-factor authentication.

The server's default language and its HIBP breach-password check are no
longer part of the wizard; set them later under *System → General* and
*Sign-in → Sign-in settings*.

After setup (either option), sign in and set up two-factor authentication
at `/me/security/overview` — the admin console refuses an administrator or
auditor account with no second factor, so it is not reachable until then.

## Try it locally (dev mode)

For rapid local testing, dev mode starts without a setup wizard and seeds
demo data:

```bash
sui-id dev
```

Dev mode:
- Binds to `127.0.0.1:8801` by default.
- Seeds an admin (`admin`), two users (`alice`, `bob`) and one OIDC client from
  hardcoded defaults. No seed file is read automatically; `--seed PATH` is
  the flag for one. `sui-id dev --help` lists the others: `--bind`, `--db`,
  `--admin-password` and `--client-secret`.
- The seeded admin already holds an authenticator app (TOTP) — every
  admin or auditor account needs a second factor to use the console
  (`0.100.0`), and dev mode's whole point is a console reachable without
  clicking through enrolment first. Its secret, and an `otpauth://` URI
  built from it, print at startup alongside the admin and user passwords.
  The secret is public, the same as the `admin-admin-admin` default
  password — never reuse it outside dev mode.
- Disables `cookie_secure` and HIBP checking. Account lockout stays active.
- Shows a **yellow banner** on every admin page as a reminder.

**Never use `--dev` in production.**

## OIDC endpoints

| Endpoint | URL |
|---|---|
| Discovery | `/.well-known/openid-configuration` |
| JWKS | `/.well-known/jwks.json` |
| Authorization | `/oauth2/authorize` |
| Token | `/oauth2/token` |
| Userinfo | `/oauth2/userinfo` |
| Revocation | `/oauth2/revoke` |
| Introspection | `/oauth2/introspect` |
| End session | `/oauth2/logout` |

For full integration details see the [OIDC API reference](../reference/oidc-api.md).

## Register your first client

A running server is not yet a connected application. Register one client so
you have something to point your app at.

1. Sign in to the admin console (`/admin`) and go to **Clients**.
2. Under **Register a new client**, fill in an application name and at least
   one redirect URI (`https://...`, or `http://localhost:<port>/...` for
   local development). Check **Confidential client** if your app is a
   server that can hold a secret; leave it unchecked for a browser-only or
   native app.
3. Click **Register**.

sui-id shows the new client's **Client ID** and, for a confidential client,
a **client secret** — shown only once. Save both now; the secret cannot be
retrieved later, only reissued.

Your application needs four values to connect: the **issuer** (`issuer` in
your config), the **Client ID**, the **client secret** (confidential clients
only), and the **redirect URI** you just registered. Point your OIDC client
library at the issuer for discovery, and see the
[OIDC API reference](../reference/oidc-api.md) for the rest — allowed
scopes, dynamic registration, and completing the authorization code flow.
