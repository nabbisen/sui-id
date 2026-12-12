# Held: `metrics_listen_addr` has no effect (2026-12-12)

> **Published 2026-12-13**, after `0.99.0` (see the [exposure note](exposure-0.99.0-2026-12-12.md)). Held outside the
> repository until then under `.github/SECURITY.md`; the text below is as it was, and its `.git-exclude/` paths name
> the files' held locations.

> **Held outside git** (`.github/SECURITY.md`; the project's rule for unfixed findings). Unfixed, and in every release
> since `0.76.0`. **No tracked file, commit message or public text may name the mechanism until the fix ships.**
> **Decided 2026-12-12** by `@nabbisen`: *"Yes."*, to the question *"Should I dispatch building `metrics_listen_addr` for
> `0.99.0`, as recommended?"* That is §4's option 1. **Dispatched:**
> `.git-exclude/staging/0.99.0-held-metrics-listener-dispatch-2026-12-12.md`.

**Found.** 2026-12-12, by the architect, while reviewing M5 stage 2 part 1 (the `metrics` worksheet).

## §1: the defect

An operator sets `[server] metrics_listen_addr = "127.0.0.1:9091"` to keep `/metrics` off the public listener. Nothing
reads the setting. `/metrics` stays on the public listener, and nothing listens on the private address.

The documentation recommends it as a protection:
- `docs/src/reference/configuration.md:36`: *"A private address such as `"127.0.0.1:9091"` is strongly recommended in
  production."*
- `docs/src/reference/configuration.md:360`: *"Only reachable from localhost / monitoring agent."*
- `docs/src/guides/operators.md:2135`: *"Restrict to internal interface."*
- RFC 006, *Risks*: the private listener is part of the mitigation for information disclosure.

## §2: measured, on a server built from `6387d6d3`

The branch has no product change against `main`. Config: `listen_addr = "127.0.0.1:18801"`, `metrics_enabled = true`,
`metrics_listen_addr = "127.0.0.1:18091"`.

| Check | Result |
|---|---|
| `sui-id config check` | `c.toml is valid.`, exit 0 |
| `GET /metrics` on the main listener | 401 (mounted) |
| `GET /metrics` on `127.0.0.1:18091` | connection refused |
| `ss -ltnp` | one listener, `127.0.0.1:18801` |
| startup log | `metrics enabled`, with no warning |

In the source, `metrics_listen_addr` appears only in `runtime/config.rs` (the field and its default),
`cli/handlers/templates.rs` (the template) and tests. No code binds it.

## §3: what it costs

- **Not an authentication bypass.** The public route still requires an administrator or auditor session, or the bearer
  token.
- **The operator believes in a network barrier that is not there.** A leaked scrape token works from the internet, where
  the operator expects it to work only from the internal network. Anyone can also see that metrics are enabled (401, not
  404).
- **Who is affected:** deployments with `metrics_enabled = true` and a non-empty `metrics_listen_addr`.

## §4: the decision, and the recommendation

1. **Recommended: build it, in `0.99.0`.** RFC 006 is accepted and specifies it (rollout step 3), so no new design is
   needed. The rules:
   - set and non-empty: `/metrics` is served **only** there, and the main listener answers 404;
   - an address that does not parse, equals the main listener, or cannot be bound **stops startup**, and `config check`
     reports what it can. It never falls back to the public listener;
   - the startup log names the address that serves `/metrics`.
2. **The alternative: refuse a non-empty value** at startup until it is built. Smaller, but an upgrade stops a
   deployment whose operator did what the documentation recommends.

**Why not a patch release of its own:** the credential check holds, so this alone gives no one the metrics.

**When it ships:** a `Security` entry in `CHANGELOG.md` that tells affected operators the setting did nothing before this
version, and to rotate the token if its secrecy relied on the network. Then this file moves to `rfcs/handoffs/`.
