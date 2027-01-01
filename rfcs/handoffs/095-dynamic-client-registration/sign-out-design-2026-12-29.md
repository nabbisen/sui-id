# Sign-out asked for by an app or a link: the design, and how to build it

> **Published 2027-01-01, after `0.102.0` fixed it.** Until then it was kept outside git. The text below is as it was written; the [exposure note](../097-threat-model/exposure-0.102.0-2027-01-01.md) says what is true now.

**Private. Nothing here goes into git before `0.102.0` is published.** By the architect, 2026-12-29.
**Status.** **Accepted by `@nabbisen` on 2026-12-29**, with its departures from RFC 095 (§5). **For** the implementation role: §8 says how to build it. **Start when stage 3 is returned**; do not wait for its review.

## 1. The rule

**sui-id signs a person out only when the request comes from their own browser, and either the app proves that it is theirs or the person agrees.**

| The browser has a session | The request | What happens |
|---|---|---|
| yes | an ID token of this same person, expired or not | signed out at once; back to the app |
| yes | no ID token, or one that is forged, another person's, or another app's than `client_id` | **one page asks**; nothing has changed yet |
| no | any | nothing to end; back to the app if its address is registered, else *"You are signed out."* |

**The return address:**
- it must be registered for the app, exactly, and the app must be enabled;
- an app that an administrator added keeps today's fallback to its sign-in addresses, and may be named by `client_id` alone;
- an app that registered itself has no fallback, and needs its ID token (RFC 095's rules 8 and 9);
- after a forged token, or one that disagrees with `client_id`: no return;
- a refused address is logged, with the app and the reason. Today nothing is.

## 2. What the person reads

> **Sign out of sui-id?**
> Notes asked sui-id to sign you out. You are signed in as alice. This signs you out on all your devices.
> [Sign out] · Stay signed in

- The first sentence appears only when the app is known.
- The person's name matters: with someone else's token, the browser may hold another account.
- *Sign out* is a POST to its own address, with the CSRF check. It goes on through the continue page (RFC 153), because a browser blocks a form that redirects to another website.
- *Stay signed in* goes to sui-id's own start page.
- The last page says *"You are signed out."*, which is true in every case that reaches it, in the person's language. Today it says so even when nothing was ended, and in English only.

## 3. Measured on a prototype, in Chromium over HTTPS and by direct requests

| Who | Today | With the design |
|---|---|---|
| person signs out from an app that sends its ID token (15 minutes old or more) | out, back at the app | **the same, no extra page** |
| app that sends only `client_id` | out, back at the app | one page, then out and back at the app |
| link on another website | **signed out everywhere** | the page; still signed in |
| anybody holding an old ID token, without the browser | **signed out everywhere** | nothing happens |
| alice's token in a browser where bob is signed in | alice is signed out, bob's cookie is cleared | the page names bob; nothing has changed |
| forged token | falls back to the cookie: signed out | the page |
| wrong CSRF token on the page | - | 403, still signed in |
| nobody signed in, the app asks | back at the app | the same |

Seven existing tests change. Each asserts the old behaviour: sign-out by token without the browser's session, by the cookie alone, or by `client_id` alone.

## 4. What it costs, and what it does not do

- An app that sends no ID token gets one extra page. The specification requires it (RP-Initiated Logout 1.0, §2).
- **An app that calls the address from its server, or in a hidden frame, no longer ends the session.** The guide has always said to *send the user there*. The upgrade notes must say it.
- An app that a person has used can still sign them out with a link, by its ID token. That is the feature.
- **What is ended stays as today: every session of the person, on every device, and every app's refresh tokens.** The guide says *"the user's sui-id session"*, which is not what happens. The page and the guide will say what does.
  Ending only this browser's sign-in is better, and is **not** for `0.102.0`: an app's token does not record which session it came from, and matching by sign-in time fails after a renewed proof. It needs a column in two tables. I propose it for the next cycle.
- The specification also asks for POST. sui-id answers 405, as today. Next cycle, with the above.

## 5. Where it departs from RFC 095

| RFC 095 | Here | Why |
|---|---|---|
| an expired token is good for 5 minutes | good as long as this person has a session in this browser | tokens last 15 minutes by default: most sign-outs would stop at sui-id. The specification says to accept them |
| the RFC feared an old token as a lasting way to redirect | the address must be registered by the app, and `/oauth2/authorize` returns to registered addresses already | no gain |
| after agreeing, no return to the app | returns, by the same check | the person came from the app |
| these rules for self-registered apps | the sign-out rule for every app | the weakness is not only theirs |
| the token-origin list compares a generation on each request | it leaves out disabled apps | their token requests are refused already, so a stale entry gives nobody anything |

After the release, RFC 095 gets a dated amendment, and the exposure note names the releases.

## 6. With it, in the same part
- The origin list leaves out disabled apps.
- `sui-id dev` fills its caches at start, as `serve` does. Today a developer who tries sign-out there sees *"You have been signed out"*, and is not.
- The audit row always names the person, because their session is now always present. The entry for sign-out by token alone goes from the code, the contracts and the reference.

## 7. Checked against both principles
- *"finally clean, safe and secure, and robust and sophisticated design"*: one rule, decided in one function that both the page and the button use. A sign-out needs the person's own browser. What the standard requires, sui-id does.
- *"APIs and UI/UX for users not to be confused or misunderstand are also very important"*: the usual sign-out has no new step. Nobody is signed out by surprise. The page says who, by whom, and how far, before anything happens; the last page is true; an app developer finds the reason in the log.

**Not run:** Firefox, Safari, and an app that registered itself.

## 8. To build

**Branch.** `0.102.0-stage-4`, from the head of `0.102.0-stage-3`. **Do not push it before it is finished**: the diff shows the weakness. Push once, then run CI. Commit messages, comments and tests say what the code does (*"An app's sign-out needs the person's own browser"*), never what was wrong. Do not write "held".

### 8.1 The code
- **One function decides** (`oidc.rs`): from the request and the browser's session to one of *end and go*, *ask*, or *nothing to end*, with the return address and the app's name. `GET /oauth2/logout` and the button both use it. It reads the session through the ordinary cookie jar, not by hand.
- **The button:** `POST /oauth2/logout/confirm`. It carries the request's own parameters in hidden fields and **decides the return address again** from them; it never takes a ready address from the form. It leaves through `continue_or_redirect`. If the session ended meanwhile, it answers as for nobody signed in, without a CSRF error.
- The page and every answer of these two addresses: `Cache-Control: no-store`.
- The session cookie is cleared only when the session was ended or was no longer valid. Today a request that ends nothing clears it too.
- **The audit row** names the person as the actor, always. `revoke_all_sessions_for_user_unattributed` and `SessionsIdentifiedBy::IdTokenHint` have no caller left: remove them. New rows keep `identified_by=session`. Old rows keep `id_token_hint`, and the reference must still explain it.
- `RedirectOriginsCache::rebuild` leaves out disabled apps. Enabling an app must bring its origin back.
- `serve_dev` builds its caches as `startup.rs` does.

### 8.2 The words
New strings, in all three locales, with the terms the console already uses for *sign out* and *app*:

| Where | English |
|---|---|
| title and heading | Sign out of sui-id? |
| only when the app is known | {app} asked sui-id to sign you out. |
| always | You are signed in as {name}. |
| always | This signs you out on all your devices. |
| button, link | Sign out · Stay signed in |

{name} is what the account menu shows. The last page is an ordinary page of the console's design, with the existing `signed_out_flash` and a link to sign in.

### 8.3 What describes it
`oidc-api.md` (the *Logout* section and *For a complete logout*: every session on every device, and every app's refresh tokens; an app must send the person's browser, with its ID token, which may have expired), `security-surfaces.md` (it has a test), `audit-events.md`, `write-commands.toml`, `audit-coverage-matrix.md`, `step-up-routes.toml` if its test asks for the new address, `r120_routes.rs` (the new address, with its reason), the comments in `session.rs` and `commands.rs`, and a control in `browser-application` for each rule of §1, each with its fault.

Upgrade notes for `0.102.x`: an app that sends no ID token gets one question first; an app that calls the address from its server or a hidden frame must send the browser instead. The CHANGELOG line and the exposure note are mine.

### 8.4 Tests, each turned red by its fault, planted alone

| Property | The fault, as an edit |
|---|---|
| this person's ID token, expired, with their session: ended, and back at the registered address with `state` | refuse an expired token |
| the ID token without the session cookie ends nothing: the person's sessions and refresh tokens still work | end the sessions of the token's `sub` |
| the ID token in another person's browser: the page names **that** person, and neither is signed out | compare only that a token is present |
| no token, a forged token, and a token that disagrees with `client_id`: the page, and nothing has changed | treat the cookie alone as agreement |
| the button without its CSRF token: 403, still signed in | delete the check |
| the button goes back to the app through the continue page; an address changed in the form is refused | take the address from the form unchecked |
| nobody signed in: back to a registered address, else the last page | always show the last page |
| an app that registered itself: no fallback, and no return without its token | treat it as one an administrator added |
| a disabled app: no return, and its name is not shown | skip the check |
| a refused address is in the log, with the app and the reason, and without the token | delete the line; log the whole request |
| the page and the last page in each locale | render English |
| all of it with `cookie_secure = true`, through the shim of fix round 1 | delete the `cookie_prefix` layer |
| a disabled app's origin gets no CORS header, and gets it again when enabled | remove the new condition |
| in `dev`, a sign-out with an ID token works | put back `Caches::new()` |

The seven tests that assert the old behaviour (`logout_jwks.rs`: 3, `scope_logout.rs`: 2, `host_cookie_prefix_flow.rs`: 1, `r120_routes.rs`: 1) are changed to the new rule, not deleted. Say in the return what each asserted and what it asserts now. The token issued before `auth_time` existed must still identify its person.

**In a real browser, over HTTPS** (the command is in fix round 1, §1): the app's own sign-out; a link from another website; an app without a token, with the button pressed. Each to its last page.

### 8.5 The return
To `.git-exclude/review-requests/held-sign-out-<date>.md`: the faults and their results, the browser run, the ten gates, `fmt`, both clippy commands, the store, core and end-to-end tests, and one CI run on the head.
