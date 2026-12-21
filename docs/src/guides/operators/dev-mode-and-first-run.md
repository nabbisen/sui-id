# Dev mode and first run

## Dev mode for local testing

If you're building a relying party (RP) and just want a working
OIDC provider for local development, sui-id has a `dev` command
that skips the setup wizard entirely:

```sh
sui-id dev
```

This:

- opens an in-memory SQLite database under a freshly-generated
  master key (data evaporates on shutdown);
- seeds an admin user, two test users, and one OIDC test
  client;
- prints all credentials to stderr in plaintext;
- listens on `127.0.0.1:8801`.

Point your RP at
`http://127.0.0.1:8801/.well-known/openid-configuration`. The
seed summary tells you the `client_id` (UUID) and
`client_secret` to use.

**Dev mode is not a production starting point.** It relaxes
operational knobs — `cookie_secure` is off, HIBP is off, the
password minimum is 8 characters instead of 12, and the database
is ephemeral. Account lockout stays active. PKCE S256-only,
AAD-bound column encryption, Argon2id and `redirect_uri` exact
match hold the same as in production.

### Customising the seed

Three sources, in priority order (highest first):

1. **TOML file** via `--seed PATH`. Full schema in
   `samples/dev-seed.toml`. Sections that aren't in the file
   fall back to defaults.
2. **CLI flag overrides**: `--admin-password STR`,
   `--client-secret STR`.
3. **Hardcoded defaults**: `admin / admin-admin-admin`,
   `alice / alice-alice-alice`, `bob / bob-bob-bob-bob`, plus
   one confidential test client with redirect URIs at
   `:3000`, `:5173`, `:8000` on localhost.

Example: SPA developer who wants a public (PKCE-only) client
on port 5173:

```sh
cat > /tmp/spa-seed.toml <<'TOML'
[admin]
username = "admin"
password = "admin-admin-admin"

[[client]]
name = "My SPA"
redirect_uris = ["http://localhost:5173/callback"]
public = true
allowed_scopes = "openid profile email"
TOML

sui-id dev --seed /tmp/spa-seed.toml
```

### Persisting dev state

`--db PATH` pins the database to a file. The file is
truncated on each restart (a fresh master key is generated, so
re-using the old SQLite file would just produce ciphertext
nobody can decrypt). If you want persistence across restarts,
you want a regular sui-id installation, not dev mode.

### Binding outside loopback

The default bind is `127.0.0.1:8801`. You can change it with
`--bind`:

```sh
sui-id dev --bind 0.0.0.0:8801
```

Any non-loopback bind requires explicit `yes` typed at the
prompt before sui-id will listen. This is a deliberate
guardrail: dev mode prints plaintext credentials at startup,
and accidentally binding to `0.0.0.0` from a Docker container
or shell-history search could expose them to a LAN. The
prompt is the operator's chance to confirm that's what they
meant.

## First run

There are two ways to initialize sui-id.

### Option A — Headless CLI (recommended for automation)

No browser required. Run `sui-id setup` before starting the server:

```sh
sui-id setup --config /etc/sui-id/sui-id.toml \
             --admin-username admin \
             --admin-email admin@example.com
```

A random 24-character password is generated and printed **once** to
stdout. Record it — it won't appear again.

```
============ INITIAL ADMIN CREDENTIALS ============
  username: admin
  password: SPGWoK2zlmLaU5uYYSyPirVw
===================================================

This password is shown only once. Change it after first
login at /me/security/password.
```

For scripted provisioning (Ansible, cloud-init, Docker), supply the
password via the `SUI_ID_ADMIN_PASSWORD` environment variable instead
— it does not appear on stdout in this case:

```sh
SUI_ID_ADMIN_PASSWORD="$(vault kv get -field=password secret/sui-id)" \
  sui-id setup --config /etc/sui-id/sui-id.toml --admin-username admin
```

There is **no `--admin-password` flag** — command-line arguments leak
into shell history and `ps` output.

After `setup` exits with code 0, start the server normally with
`sui-id --config ...`. The `/setup` wizard will redirect to `/admin/login`.

### Option B — Browser wizard

1. Start sui-id. It will print a setup token to stderr that looks like:

   ```
   =====================================================
     sui-id has not been initialized yet.
     Open  https://idp.example.com/setup
     Setup token (one-time, stays only in this process):
       <random base64 string>
   =====================================================
   ```

2. Open the `/setup` URL in a browser. The setup wizard runs in
   three steps (RFC 155's option C, `0.100.0`, shortened this from
   RFC 012's original five):

   - **Step 1 — welcome**: a brief description and a "begin" button.
   - **Step 2 — admin form**: paste the setup token, choose a
     username, optionally an email and display name, and pick a
     password (12 characters or more) entered twice.
   - **Step 3 — done**: confirmation that the admin account exists
     and the first signing key has been generated. The wizard logs
     you in automatically, but the admin console stays closed until
     the account holds two-factor authentication (RFC 155 D2) — the
     "2 段階認証を設定する" button lands you on `/me/security/overview`,
     the same account page every factor-less console request is sent
     to, to set it up.

   The wizard no longer asks for the server's default language or
   the password-breach check — every console account must hold
   two-factor authentication to use the admin console, and the
   wizard's administrator never has it yet, so neither setting
   belongs in the wizard any more. The done page names both: *Server
   default language* is under **System → General**, and *Password
   breach check* is under **Sign-in → Sign-in settings**, once
   you've set up two-factor authentication. Raising the password-
   breach check's mode saves immediately; lowering it asks for a
   confirmation and a fresh step-up first.

   The setup token only exists for the lifetime of this process —
   if you restart before finishing setup, you'll see a fresh token.

### Why there is no "encryption" step in the wizard

You may have seen IdP wizards that ask you to "set the master key
on first run". sui-id does not, on purpose. The master key is
**resolved before the HTTP server starts**:

- If `SUI_ID_MASTER_KEY` is set in the environment, that value
  is used.
- Otherwise sui-id reads `storage.key_file` from `sui-id.toml`.
  If the file does not exist, sui-id generates a new 32-byte key
  and writes it with permissions `0600` on first start; on
  subsequent starts the existing file is read.

By the time you reach `/setup` in a browser, the database is
already encrypted and the key is already loaded. There's nothing
left for a UI to do — surfacing one would invite operations that
the architecture doesn't support (mid-process key rotation
without restart) or actively undermine the security model
(advertising a key-manipulation interface from a process that
holds the key in memory). See [Threat model](https://github.com/nabbisen/sui-id/blob/main/docs/threat-model.md)
for the reasoning.

To rotate the master key, see
[Rotating the master key](master-key.md#rotating-the-master-key): it runs
offline with `sui-id admin master-key rotate`.

