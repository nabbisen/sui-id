# RFC 108 — Every control sui-id offers can succeed

**Status.** Implemented (v0.101.0)
**Closure reviewed on.** 2026-12-27, on the architect's [closure assessment](../handoffs/108-client-confirm-screens/closure-assessment-2026-12-27.md) and the [tests that followed it](../handoffs/108-client-confirm-screens/closure-tests-accepted-2026-12-27.md).
**Closure approved by.** `@nabbisen`, 2026-12-23, accepting this RFC with its closure prerequisites (*Approved by*, below).
**Closure evidence.** The [closure assessment](../handoffs/108-client-confirm-screens/closure-assessment-2026-12-27.md), condition by condition, and the [record of the tests](../handoffs/108-client-confirm-screens/closure-tests-accepted-2026-12-27.md), which shows each open condition held. Released in `0.101.0`; the tests came after it and change no shipped code.
**Accepted on.** 2026-12-23
**Approved by.** `@nabbisen`, 2026-12-23, on the [`0.101.0` scope](../handoffs/108-client-confirm-screens/cycle-and-0.101.0-scope-2026-12-23.md) §7: *"Accepted as recommended. Verify carefully it matches my fundamental philosophy."*
**Independent design review.** [Design review record](../handoffs/108-client-confirm-screens/design-review-2026-12-23.md): `@nabbisen`, who authored none of it, decided on the scope. The corrections made after the decision are the architect's own check, and are not independent of the author.
**Implementation owner.** The implementation role, through a dispatch for each stage.
**Security review.** Required. It touches dangerous operations, sign-in redirects and the protocol endpoints' refusals.
**Design prerequisites.** None.
**Implementation prerequisites.** This RFC Accepted (2026-12-23), and the stage 1 dispatch.
**Closure prerequisites.** Each row of §4 is held by a test that a named mutation makes fail. Released.
**Tracks.** The dangerous-operation contract (RFCs 030 and 059). Widened 2026-12-23 from *Confirm screens for client disable and secret rotation; the secret leaves the URL*, whose second half RFC 122 did.
**Touches.** `crates/sui-id/src/http/`, `crates/sui-id-web/src/pages/`, `crates/sui-id-i18n/`, `crates/sui-id/tests/e2e/`, `contracts/step-up-routes.toml`, `docs/src/guides/dangerous-operations.md`, `docs/src/reference/security-surfaces.md`.
**Accountable owner and approver.** `@nabbisen`.
**RFC author / architect.** The architect role.
**Handoff.** [`../handoffs/108-client-confirm-screens/README.md`](../handoffs/108-client-confirm-screens/README.md)

**In one sentence:** no page offers something that cannot work, and each action says what it did.

The measurements are in the [scope](../handoffs/108-client-confirm-screens/cycle-and-0.101.0-scope-2026-12-23.md) §1, §2
and §8. This text replaces the outline that stood here while the RFC was Proposed.

## §3: the design

- **C1. Disable, Enable and Rotate client secret each have a confirmation page**, reached from a control on the screen.
  Each page names the app, says what stops working, and says whether it can be undone.
  - *Disable* revokes the app's refresh tokens. *Enable* does not bring them back, so people sign in again. Both pages say it.
  - *Enable* shows the app's redirect addresses, because a self-registered app chose its own.
  - *Rotate client secret* is offered only for an app that has a secret. The core already refuses the others. The page
    says that the old secret stops working at once.
  - After a fresh proof, the person returns to **that** confirmation page. Today they return to the list, and must find
    the app again.
  - The *Enable* and *Disable* labels are fixed English in the code. They join the translated strings.
- **C2. *Rotate signing key* leads to its existing confirmation page.**
- **C3. *Sign out all other sessions* works.** The unread `current_session` field is removed. After a fresh proof, the
  person returns to the page that has the button. Today that is another page.
- **C4. An action says what it did.** The account pages redirect with `?msg=`, and nothing reads it: a second redirect
  drops it. Signing out one session, signing out the others, *there were no others*, and changing a password each show
  their result, from a closed set of values. An unknown value shows nothing.
- **C5. A signed-out person who opens a page returns to it after signing in**, through the existing same-site check. Only
  a page that was opened is carried, never a form that was sent. No address whose query holds a token is carried.
- **C6. A refusal is true for its reader.** The 403 page tells everyone *"Your account has read-only (auditor) access."*
  An ordinary user gets it as well. It must say what is true for that person, and link to a page they can use.
- **C7. *Register passkey* is not offered where it cannot work.** When the issuer is an IP address, the page says that
  passkeys need a host name, and points to the authenticator app.
- **C8. A page answers as a page, and a protocol endpoint in its protocol.**
  - An unknown address, and a form that cannot be read, get sui-id's error page, in the person's language.
  - `/oauth2/token`, `/oauth2/revoke` and `/oauth2/introspect` answer a request that cannot be read with 400 and
    `{"error":"invalid_request"}`. Today they send 422 or 415, in plain text.
- **C9. The guard.** A test signs in as an administrator, an auditor and an ordinary user, and walks every page each can
  reach. It submits every form as rendered, filling only what a person would type or choose. Any answer of 400 or above
  fails it.
  - A route that serves a page and was not reached is on a list, each with its reason. A new page on neither fails the test.

- **C10. A person who asked for no page lands on their own home.** Decided 2026-12-23 as option A (scope §9).
  - **Home** is the admin console for a role that can read it, and the person's own account page for everyone else. One
    function decides it from the role as it is now. If the role cannot be read, home is the account page.
  - **Every way of signing in without a destination goes straight there:** password, directory, authenticator code, recovery code,
    passkey, and an outside provider. So does opening the sign-in page, or `/`, while signed in.
  - **`/`, when signed out, leads to the sign-in page with no destination.** If it led to `/admin`, C5 would turn the bare
    address into a request for the console, and the person would be refused again.
  - **The sign-in page speaks to whoever is reading it.** With no page asked for, it says *Sign in*, and does not say *Use
    an administrator or auditor account*. It keeps the same words after a wrong password, a refusal and a sign-out. Today
    each of those three falls back to the administrators' words, even for a person signing in to their own page.
  - **Asking for an admin page is still refused** for an ordinary user, before anything is written (RFC 102 A7). The
    refusal links to signing in to their own account.
  - An address that the same-site check refuses counts as no page asked for.

## §4: what must be held

| | Condition |
|---|---|
| R1 | For C1, C2 and C3: from the rendered page's own link or form, through the fresh proof, to the committed change and its audit event |
| R2 | The confirmation token and the fresh proof are still required on every one of those routes |
| R3 | An app without a secret is not offered rotation |
| R4 | Each result in C4 is seen on the page the person lands on; an unknown value shows nothing |
| R5 | An address on another site is never carried by C5, in each form the existing check refuses |
| R6 | Each kind of person gets a true 403 page, whose link works for them |
| R7 | With an IP-address issuer no passkey registration is offered; with a host name it is |
| R8 | The three protocol endpoints answer a missing field, a repeated field and a wrong content type in JSON |
| R9 | The guard fails when one hidden field is removed, when one button points at a route that needs confirmation, and when a page is added that it cannot reach |
| R10 | With no destination, an ordinary user reaches their own account page, and an administrator and an auditor reach the console, by each way of signing in that C10 names |
| R11 | An ordinary user who asks for `/admin`, or for any page under it, is refused, with no session, no success event and no new directory account |
| R12 | The sign-in page's words are the same before and after a wrong password, and after a sign-out they name no role |
