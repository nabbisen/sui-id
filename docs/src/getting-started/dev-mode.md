# Dev mode

Dev mode is for building an application against sui-id on your own machine. One
command gives you a working OIDC provider, with users and an app ready to use:

```sh
sui-id dev
```

It listens on `127.0.0.1:8801`, keeps its data in memory, and forgets everything
when it stops. At the start it prints every credential in plain text:

| Account | Password |
|---|---|
| `admin` (administrator) | `admin-admin-admin` |
| `alice` | `alice-alice-alice` |
| `bob` | `bob-bob-bob-bob` |

- **The administrator already has an authenticator app**, because the console needs a
  second factor. Its secret and an `otpauth://` link are printed too. The secret is the same
  for everybody who runs dev mode, so never use it anywhere else.
- **One confidential app** is registered, with the secret `test-secret` and the redirect
  URIs `http://localhost:3000/callback`, `:5173/callback` and `:8000/callback`. Its
  client ID is new at each start: copy it from the output.

Point your application at
`http://127.0.0.1:8801/.well-known/openid-configuration`.

## Never use it for real

Dev mode turns off the `Secure` cookie flag and the password breach check, and accepts passwords of
8 characters instead of 12. A banner on every console page says so. The rest is the same as in
production: PKCE, exact redirect URIs, password hashing, encryption and account
lockout. For anything you want to keep, follow the
[Quick start](quick-start.md) instead.

## Change what it starts with

A TOML file gives it your own users and apps:

```sh
cat > spa-seed.toml <<'TOML'
[[client]]
name           = "My SPA"
redirect_uris  = ["http://localhost:5173/callback"]
public         = true
allowed_scopes = "openid profile email"
TOML

sui-id dev --seed spa-seed.toml
```

A section you leave out keeps its default. Every field is explained in
[`samples/dev-seed.toml`](https://github.com/nabbisen/sui-id/blob/main/samples/dev-seed.toml).

`--admin-password` sets the administrator's password, and `--client-secret` the first app's
secret. Each wins over the file.

## Keep the database file

`--db PATH` writes the database to a file, so that you can look into it with other tools. It is not
a way to keep data: **each start replaces the file**. Only a file that `sui-id dev` made, or an empty one, is
replaced. With any other file, `dev` stops and leaves it alone.

## Listen on another address

```sh
sui-id dev --bind 0.0.0.0:8801
```

An address outside this machine is accepted only after you type `yes`: the
credentials above are public, and anybody who can reach the address can use them.
