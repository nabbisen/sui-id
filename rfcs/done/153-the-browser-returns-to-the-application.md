# RFC 153 — The browser returns to the application after a form

**Status.** Implemented (v0.97.1; `0.97.0` was tagged and never published)
**Closure reviewed on.** 2026-12-05, on the architect's [closure assessment](../handoffs/149-the-console-follows-the-operator/closure-assessment-0.97.0-2026-12-05.md).
**Closure approved by.** `@nabbisen`, 2026-12-04, accepting this RFC with its closure prerequisites: *"All your recommendations are
accepted."*
**Closure evidence.** The [closure assessment](../handoffs/149-the-console-follows-the-operator/closure-assessment-0.97.0-2026-12-05.md), condition by condition, each with the tests that hold it
and a mutation that makes them fail. Landed in R6 (`8fe2351`); released in `0.97.1`.
**Accepted on.** 2026-12-04
**Approved by.** `@nabbisen`, 2026-12-04: *"All your recommendations are accepted."*, on the architect's analysis of the
same day. The three recommendations: approach B, the continue page (§4); a stage in `0.97.0`; a browser smoke job in CI
as a follow-up (§8).
**Reported by.** The planeter team, 2026-12-04, measured against `0.96.0` (`4ec647e`) in headless Chromium 158.
**Security review.** Required. The change touches how every sign-in for an application ends, and it keeps a security
header unchanged on purpose.
**Design prerequisites.** None.
**Implementation prerequisites.** This RFC Accepted. Built as `0.97.0`'s R6
([dispatch](../handoffs/153-the-browser-returns-to-the-application/0.97.0-r6-the-browser-returns-2026-12-04.md)).
**Tracks.** None: a defect repair, reported by a relying party's team, carried by `0.97.0` beside cycle R.
**Touches.** `crates/sui-id/src/http/handlers/admin/auth.rs`, `crates/sui-id/src/http/handlers/admin/webauthn.rs`,
`crates/sui-id/src/http/handlers/oidc.rs`, `crates/sui-id/src/http/security_headers.rs` (a test only),
`crates/sui-id-web/src/pages/`, `crates/sui-id-i18n/src/locale/*.rs`, `.github/workflows/` (the dispatch's §3.5),
`scripts/browser-smoke.py` (2026-12-11).
**Independent design review.** [The analysis, 2026-12-04](../handoffs/153-the-browser-returns-to-the-application/analysis-2026-12-04.md),
reviewed by `@nabbisen`, who did not author it.
**Accountable owner and approver.** `@nabbisen`.
**RFC author / architect.** High-capability model, requirements-architect role.
**Handoff.** [`../handoffs/153-the-browser-returns-to-the-application/README.md`](../handoffs/153-the-browser-returns-to-the-application/README.md)
**Corrected.** 2026-12-04, by the architect, on the implementation role's re-derivation in R6: §3 missed a third exit
of `consent_post` (E6b, below). D2 covers it unchanged, so no decision changes.
**Amendment summary (2026-12-11).** Added §Gate Matrix lane owned by RFC 153, with one row: G25, §8's browser
smoke job. It changes no decision, requirement or closure condition.
**Closure prerequisites.** Each of §3's exits (eight, with E6b) ends in the continue page. Each is tested by a walk of its redirect
chain that fails under that exit's own mutation (§6). `form-action 'self'` is unchanged and guarded by a test. Released.

## §1: the problem

Every sui-id response carries `Content-Security-Policy: … form-action 'self'`
(`crates/sui-id/src/http/security_headers.rs:75`). The directive has been there since `d364528` (2026-04-30), first
released in `0.17.0`.

A browser applies `form-action` to a form submission **and to every redirect that follows it**, using the policy of the
page that held the form (CSP Level 3 §6.4.1.1; the HTML standard re-runs the check on each redirect of a navigation
that began as a form submission). sui-id's sign-in ends in such a chain:

`POST /admin/login` → 303 `/oauth2/authorize` → 303 the application's `redirect_uri`

The last hop leaves sui-id's origin. Chromium-based browsers stop the navigation there with no error page. WebKit does
the same for same-frame forms, by its source and a public report (not measured here). Firefox does not enforce this yet: Bugzilla 1417822 holds an attached patch.

The person stays on sui-id's page. A second attempt works, because they are signed in by then and no form is involved.
A person who **declines** on the consent page is stranded the same way, so the application never learns the answer.

No test saw it. Every test client follows redirects without applying CSP, and planeter's first measurement missed it for
the same reason.

## §2: requirements

1. **Every first sign-in returns to the application, in every major engine.** That covers password, passkey, TOTP (local
   and after a federated sign-in), consent approve and deny, account selection, and re-authentication.
2. **Every redirect URI sui-id accepts works:** `https` on any origin, and `http` on numeric loopback, IPv4 or IPv6, with
   any port (RFC 8252 §7.3; `crates/sui-id-core/src/oidc/authorize.rs`, `redirect_uri_matches`). It also works when the
   application's callback redirects onward to another origin.
3. **`form-action 'self'` keeps protecting the pages that hold a password or a code.**
4. **No new route, no new open redirect, and no authorization code in a sui-id URL.**
5. **The person is never left on a dead end.** It works without JavaScript and is accessible.
6. **A test fails when any of this regresses, without a browser.**
7. **No storage and no migration.**

## §3: the exits

At `9b6dd61`, these are the form handlers whose response can lead the browser to another origin. Each answers with a 303
today.

| # | Form | Handler | Exit | Destination |
|---|---|---|---|---|
| E1 | password sign-in | `admin/auth.rs`, `login_post` | `:577` | `next`, after `same_site_return_path` |
| E2 | TOTP | `admin/auth.rs`, `mfa_challenge_post` | `:788` | the pending `next` cookie |
| E3 | TOTP after a federated sign-in | `admin/auth.rs`, `mfa_challenge_post_federated` | `:950` | the pending `next` cookie |
| E4 | passkey sign-in (`static/webauthn.js` submits a form) | `admin/webauthn.rs`, `webauthn_auth_complete` | `:202` | `next` |
| E5 | consent, decline | `oidc.rs`, `consent_post` | `:1341` | the client's redirect URI with `error=access_denied` |
| E6 | consent, approve | `oidc.rs`, `consent_post` | `:1408` | the client's redirect URI with the code |
| E6b | consent, approve, refused by `begin_authorization` (for example, a scope narrowed after the screen was shown) | `oidc.rs`, `consent_post` | the `begin_authorization` error branch | the client's redirect URI with the protocol error |
| E7 | account selection, continue | `oidc.rs`, `select_account_post` | `:1564` | `/oauth2/authorize?…` with the chosen marker |

**Not affected:**
- Every other exit of these handlers goes to a sui-id page that renders: `/admin/login`, `/admin/login/mfa`, and the
  re-authentication branch of account selection.
- Step-up returns only to `/admin/…` and `/me/security/…` (`step_up.rs`, `STEP_UP_RETURN_ALLOWLIST`).
- A federated sign-in completes in a GET callback, not a form.
- RP-initiated logout is a GET.
- `response_mode=form_post` is not implemented.

E1 to E4 reach the application only when the destination is under `/oauth2/`. A sign-in for the console or the account
pages stays on sui-id's origin.

## §4: decisions

**D1. `form-action 'self'` stays, unchanged, on every response.** It is the layer that stops injected markup, such as a
dangling `<form>`, from sending a password or a code to another origin. The fix must not cost the simple case that
protection.

**D2. A form exit that is, or can lead to, another origin answers `200` with the continue page, never a redirect.**
"Can lead to" means one of two things:
- the destination is the client's redirect URI (E5, E6);
- the destination is a sui-id path under `/oauth2/` (E1 to E4, E7).

Every other destination keeps its 303, so a console sign-in is unchanged. The choice is made by **one function**, which
every exit in §3 calls. No exit decides for itself.

**D3. The continue page:**
- a `Refresh: 0;url=DEST` response header;
- a visible link to DEST, so the person can still continue if the browser does not refresh;
- `Cache-Control: no-store`;
- no script.

Its heading names the application by its registered name, "Continuing to {name}". When no registered client can be
named, it says "Continuing to the application". The delay is always 0: an instant redirect is WCAG technique G110, and a
timed refresh would be failure F41.

**D4. DEST is what the handler computes today, unchanged.** The page takes no input of its own and adds no validation.
It is a response, not a route. The value that today goes into `Location` goes into `Refresh` and the link instead.
What a repeated POST does is unchanged too: the consent state is not single-use by RFC 120's design
(`crates/sui-id/src/http/consent_state.rs`, "Not enforced: single use"), and R6 neither relies on nor changes that.

**D5. The code travels only in that `no-store` response (E6).** E6 and E5 do not go back through `/oauth2/authorize`:
under `prompt=consent` (`oidc.rs:493`), re-entering would show the consent page again, in a loop. E1 to E4 and E7 do go
through `/oauth2/authorize`, which receives the same request it receives today. RFC 152's freshness and selection logic
is therefore untouched.

## §5: evidence

Measured in a local headless Chromium 158.0.8127.107 on 2026-12-04, with a provider, an application and a second
application origin on loopback. Each case passes when the target server receives the navigation.

| Shape | Reached |
|---|---|
| `'self'`; POST → 303 own `/authorize` → 303 application (today's) | **no**, whatever CSP the 303s carry |
| `'self'` + the application's origin, the same chain | yes |
| … and the application's callback then 302s to its other origin | **callback yes, onward no** |
| `'self' http://[::1]:PORT` | **no**: the source is dropped as invalid; CSP's grammar cannot write an IPv6 host |
| `'self'`; POST → 200 with `Refresh: 0;url=/authorize` → 303 application | yes |
| `'self'`; POST → 200 with `<meta http-equiv="refresh">` (in `<head>` or `<body>`) → application, onward too | yes |
| no `form-action` at all | yes |

The probe also read `history.length`, but it was 1 in every case, so it says nothing about the Back button.

## §6: tests

1. **The browser's rule, without a browser.** For each exit E1 to E7:
   - Send the POST.
   - Follow every `Location` by hand with the session's cookies, asserting that **every hop stays on sui-id's origin**.
     That is what `form-action 'self'` enforces.
   - Assert the chain ends in a 200 whose `Refresh` and link equal the expected destination.
   - Then request that destination as a fresh navigation, and assert it reaches the client's redirect URI with a code
     or an error.

   Reverting any one exit to its 303 must fail its own test.
2. **The chooser**, both sides:
   - an `/oauth2/` destination gives the page;
   - `/admin` and `/me/security` keep the 303.

   Each side fails under the mutation that inverts it.
3. **The header:** the CSP's `form-action` directive is exactly `'self'`. Deleting or widening it fails.
4. **The page:**
   - `no-store` is set.
   - The header and the link are exact.
   - A name is shown only for a registered client. An unknown `client_id` in `next` gives the unnamed heading, and its
     raw value is never shown.

## §7: alternatives, and why not

- **Add the client's origin to `form-action` per request** (planeter's idea). It fails §2.2 twice, by measurement: IPv6
  loopback, and callbacks that redirect onward. It also has three costs:
  - it builds a header from request input;
  - it repeats `/oauth2/authorize`'s redirect URI decision on four pages;
  - it widens the policy on the page that holds the password, to an origin sui-id does not control.
- **Remove `form-action`.** This is what most identity providers ship (Keycloak, Zitadel, Dex, Google, Okta, Entra ID,
  Auth0). It gives up D1.
- **Remove it on the sign-in and consent pages only.** That removes it exactly where it matters.
- **`form-action 'self' https:` or `*`.** Equivalent to removing it, while still reading as protected.
- **A script-only redirect.** A person without JavaScript is stuck, and it needs a new script file. The `Refresh`
  header with a link covers both cases.

The continue page is the shape GitHub described adopting for its OAuth consent, for this reason ("GitHub's CSP
journey", 2016). RFC 9700 §4.12 names non-HTTP
redirection as acceptable for an authorization server.

## §8: out of scope, and follow-ups

- **A browser smoke job in CI.** One headless-Chromium sign-in from a second origin, the only check that sees what a
  browser sees. Accepted as a follow-up, recorded in `ROADMAP.md`'s follow-up table. It is not part of R6.
- **`response_mode=form_post`.** If it is ever implemented, it is a form submitted to the client's origin by design, and
  it needs its own decision under D1.
- **Firefox.** It will enforce once its patch lands. Nothing here depends on whether it does.

## §9: security considerations

- **No new route.** The page is the body of an existing handler's response, so there is no new parameter to abuse and
  no new open redirect.
- **The header value.** The `Refresh` value is today's `Location` value. Header construction refuses CR and LF as
  before. A value that cannot be a header gives the existing HTML error page.
- **The code.** A code in a `no-store` 200 body over TLS has the same exposure as a code in a 303's `Location`. It is
  not placed in any sui-id URL, so it reaches no history entry or access log of sui-id's.
- **Referrer.** Unchanged. The application receives only sui-id's origin (`Referrer-Policy:
  strict-origin-when-cross-origin`).
- **Framing.** Unchanged (`frame-ancestors 'none'`, `X-Frame-Options: DENY`). The page cannot be staged in a frame.

## Gate Matrix lane owned by RFC 153

Registered through the multi-source lane registry (RFC 094 R10), as RFC
098, 116, 117, 134 and 137 do. The heading above is the recorded source
heading and is matched by plain equality; do not rename it without
changing the manifest in the same commit. Column layout mirrors RFC
093's table so one parser reads both. Added 2026-12-11, a follow-up to
§8.

| ID | Toolchain | Features | Blocking command / assertion |
|---|---|---|---|
| G25 | stable + Python 3.14 | default | `cargo +stable build -p sui-id --bin sui-id --locked` and `python3.14 scripts/browser-smoke.py --bin target/debug/sui-id` |
