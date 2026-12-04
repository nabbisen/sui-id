# RFC 153 — handoff

**RFC.** [`../../accepted/153-the-browser-returns-to-the-application.md`](../../accepted/153-the-browser-returns-to-the-application.md)

**Status.**
- **Accepted 2026-12-04.** `@nabbisen`: *"All your recommendations are accepted."*
- Reported by the planeter team the same day.
- Built as `0.97.0`'s **R6**.

**R6 dispatched 2026-12-04:**
[`0.97.0-r6-the-browser-returns-2026-12-04.md`](0.97.0-r6-the-browser-returns-2026-12-04.md).

**R6 landed 2026-12-04** (`8fe2351`, CI `47342959914`), after one fix round. It found an eighth exit, E6b, now in the
RFC's §3. It also added the suite's first end-to-end passkey sign-in, a software authenticator in
`crates/sui-id/tests/e2e/webauthn_softauth.rs`.
