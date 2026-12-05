# RFC 153 — handoff

**RFC.** [`../../done/153-the-browser-returns-to-the-application.md`](../../done/153-the-browser-returns-to-the-application.md)

**Status.**
- **Implemented, released in `0.97.1` on 2026-12-06** (tag at `fc0f020`, publish run `47576201528`; [closure assessment](../149-the-console-follows-the-operator/closure-assessment-0.97.0-2026-12-05.md)).
- **Accepted 2026-12-04.** `@nabbisen`: *"All your recommendations are accepted."*
- Reported by the planeter team the same day.
- Built as `0.97.0`'s **R6**.

**R6 dispatched 2026-12-04:**
[`0.97.0-r6-the-browser-returns-2026-12-04.md`](0.97.0-r6-the-browser-returns-2026-12-04.md).

**R6 landed 2026-12-04** (`8fe2351`, CI `47342959914`), after one fix round. It found an eighth exit, E6b, now in the
RFC's §3. It also added the suite's first end-to-end passkey sign-in, a software authenticator in
`crates/sui-id/tests/e2e/webauthn_softauth.rs`.
