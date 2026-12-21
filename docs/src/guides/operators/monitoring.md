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

---

