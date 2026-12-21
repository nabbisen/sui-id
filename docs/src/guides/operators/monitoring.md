# Prometheus metrics

## Prometheus metrics

Enable the metrics endpoint in `[server]`:

```toml
[server]
metrics_enabled     = true
metrics_listen_addr = "127.0.0.1:9091"   # Restrict to internal interface.
```

With `metrics_listen_addr` set, point your scraper at that private
address, not the main listener -- `GET /metrics` on the main listener
answers 404 unconditionally, even with a valid token; it never falls back
there. Leave `metrics_listen_addr` empty to keep `/metrics` on the main
listener instead.

Issue or rotate the bearer token:

```sh
sui-id admin metrics-token rotate --config sui-id.toml
```

The endpoint `GET /metrics` accepts either an admin session cookie or
`Authorization: Bearer <token>`. No credential → 401. The token is stored
hashed; if you lose it, rotate a new one.

**What is exposed:** counters for sign-in attempts, passkey sign-ins, token
issuance and revocation, two-factor authentication enrolment, recovery-code use, forgot-password
requests, audit appends, and email outbox enqueues and failures; gauges for
active sessions and active and retired signing keys; histograms for HTTP
latency and Argon2id verification time. The catalogue is fixed in
`crates/sui-id-store/src/metrics.rs`. No user IDs, email addresses, client
IDs or IP addresses appear in metric labels.

A few counters and gauges are worth reading precisely, not just by name:

- The two gauges, active sessions and active/retired signing keys, are
  computed fresh from the database on every scrape -- there is no
  background task keeping them warm between scrapes, and a database error
  on either leaves it at its last-known value (0 before the first
  successful scrape) without failing the rest of the response.
- `sui_id_token_revoked_total` counts **tokens**, not revocation events --
  revoking a family of five refresh tokens in one call adds five, not one.
  Its `reason` label is exactly one of `logout`, `admin`,
  `theft_detected`, or `expired_gc`. Three real revocations fit none of
  these four, and are deliberately **not** counted here -- none of them
  gets a label value of its own today:
  - completing a password reset, from the forgot-password email or from
    an administrator's recovery link, revokes all of the account's
    sessions and refresh tokens, as part of the reset, not of signing out;
  - revoking an application's access from your own account page revokes
    whatever refresh tokens that application was holding;
  - a client revoking its own token via `POST /oauth2/revoke` (RFC 7009).
- `sui_id_forgot_password_requested_total` counts every accepted
  `/forgot-password` submission, whether or not the address turns out to
  belong to a real account -- by design, so the counter itself can never
  be used to enumerate which addresses are registered.

---
