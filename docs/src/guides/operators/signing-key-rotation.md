# Signing key rotation

## Signing key rotation

sui-id signs JWTs with one Ed25519 key, the *signer*. The bootstrap
key is created during setup; you can rotate it later from the admin
console at `/admin/signing-keys`.

Which key signs is never stored — it is derived, every time, from
each key's own age (RFC 152 D5):

- **Signing**: the signer right now.
- **Publishing**: a newly rotated key, already in
  `/.well-known/jwks.json` but not yet five minutes old — relying
  parties need that long to fetch it before anything signs with it.
- **Retired**: an older key that has been superseded. It stays in
  JWKS so that tokens it already signed can still be verified during
  their remaining lifetime — the JWKS "grace window".

A rotation generates a fresh Ed25519 key pair, sealed under the
master key, and publishes it. For the next five minutes the previous
key keeps signing; after that, the new key takes over automatically
— no second step.

Once the longest-lived previously-issued tokens have expired (the
default is `tokens.access_lifetime_secs = 900` seconds for access tokens
and 14 days for refresh tokens, counted from when a key *stopped*
signing, not from rotation itself), you can delete the retired key
from the same page — sui-id refuses to delete the signer, or any key
not yet old enough to have taken over. Refresh tokens do not need to
grace-window the *signing* key because they are opaque, but if your
`refresh_lifetime_secs` is long, leaving the retired key in JWKS for
the same window is harmless.

A reasonable cadence is "rotate every quarter, delete keys older than
the longest token lifetime." There is no built-in scheduler today;
rotations are operator-initiated.

### When to rotate immediately

- The master key file may have been exposed.
- A backup tarball is missing or unaccounted for.
- An administrator account was compromised.

In any of those cases, rotate the signing key, then take additional
steps as appropriate (e.g. rotate the master key, force-re-issue
client secrets).

