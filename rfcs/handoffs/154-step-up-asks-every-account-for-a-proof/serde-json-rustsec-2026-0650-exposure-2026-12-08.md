# serde_json RUSTSEC-2026-0650 and -0649: sui-id's exposure (fixed in `0.98.0`)

**Written.** 2026-12-08, by the architect.
**Status.** **Fixed in `0.98.0`**, released and published 2026-12-08: `serde_json` 1.0.157, from `c554751`.
**`0.97.1` and earlier are affected: upgrade.**
**Disclosure.**
- Held outside the repository under `.github/SECURITY.md` until the fix was published, because it names how a released
  version is reached.
- `0.98.0`'s CHANGELOG *Security* entry gave the gist without naming the endpoint.
- Published here after `0.98.0`, `@nabbisen`, 2026-12-08: *"Yes. Authorized."*, on the architect's question whether
  to publish now or hold it for a few weeks.

## Found

The Step 0 advisory lane before `0.98.0`'s preparation: `Security audit` run `47931693499` on `83562d5`, failed.
`cargo audit` denied two advisories on `serde_json` 1.0.154. Both are fixed in `>=1.0.157`.
- **RUSTSEC-2026-0650.** Deserializing a `Value` with `serde_json`'s `raw_value` feature on can overflow the stack.
  An object keyed `"$serde_json::private::RawValue"` makes the parser re-parse its string with a fresh 128-level
  recursion limit, without bound. A stack overflow aborts the whole process. Upstream issue serde-rs/json#1383; fixed
  by PR #1384; issued 2026-12-07.
- **RUSTSEC-2026-0649.** Deserializing a `RawValue` from a `Map` skips validation. **Not reached**: sui-id has no
  `RawValue` anywhere in `crates/`.

The yanked `pin-project-lite 0.2.17` warning in the same log comes from installing `cargo-audit` (its own lockfile).
sui-id's `Cargo.lock` already has 0.2.19.

## Is `raw_value` on in sui-id?

**Yes.** `axum` 0.8.9 enables `serde_json/raw_value` (`cargo tree -e features -i serde_json`). Features are unified,
so every `Value` parse in sui-id goes through the affected visitor.

## Where untrusted bytes become a `Value`

| Site | Who controls the bytes | Cap before the parse |
|---|---|---|
| `POST /oauth2/register` → `dynamic_registration_validation::parse_envelope` → `Map<String, Value>` | **anyone**: the route is always mounted, and the handler checks only the bearer token's *format* before parsing (the token is compared later, in the transaction) | `MAX_ENVELOPE_BYTES`, 64 KiB |
| `response_bounds::read_bounded_json` (discovery, token response, userinfo), `jwks::parse_jwks`, `discovery.rs:434`, `id_token.rs:529` (the ID token payload) | a configured upstream provider, hostile or compromised (RFC 096's threat model) | 64 KiB |
| `admin/webauthn.rs:61`, `me_security/passkey.rs:145` (`challenge_json`) | sui-id itself | — (not untrusted) |

**Not measured: whether 64 KiB reaches a stack overflow on a tokio worker (2 MiB).** The upstream reporter aborted a
stock axum `Json<Value>` route with about 127 KB (100 layers). The per-layer cost depends on how many nested arrays
each layer spends. Treat `/oauth2/register` as a plausible **unauthenticated remote process abort** on `0.97.1` and
earlier. The architect did not build a payload to settle it: the fix is the same either way.

## Fixed

`c554751` on `main`: `Cargo.lock` only, `serde_json` 1.0.154 → 1.0.157. `cargo check --workspace --all-targets
--locked` passes. A local `cargo audit --deny unsound --deny yanked` exits 0, with two allowed warnings (`chrono` and
`paste`, unmaintained). It shipped in `0.98.0`: tag at `d9cc7c4`, publish run `48021525524`.

**The CHANGELOG** (`0.98.0`, *Security*) states it without naming the endpoint:
- `serde_json` 1.0.157, for RUSTSEC-2026-0650;
- the parse sites are capped at 64 KiB, and whether that suffices was not measured;
- RUSTSEC-2026-0649 is not reached.

## Left for later

- **`chrono` is unmaintained** (RUSTSEC-2026-0543, on the allow list). sui-id uses it throughout. Recorded as a ROADMAP
  follow-up row.
- **A depth cap of our own** before any untrusted `Value` parse would not depend on `serde_json`'s limit. That is a
  defence-in-depth proposal, not needed for this fix.
