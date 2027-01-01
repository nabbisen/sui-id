# Held: forms from other websites, and planted cookies: the fix

> **Published 2027-01-01, after `0.102.0` fixed it.** Until then it was kept outside git. The text below is as it was written; the [exposure note](exposure-0.102.0-2027-01-01.md) says what is true now.

**Private. Nothing here goes into git before `0.102.0` is published.** By the architect, 2026-12-29. **For** the implementation role.
**Status.** The owner approved the fix (both measures) on 2026-12-29. The check of the sign-in cookie, asked for in that approval, widened the second measure (§2).
**Where.** On `0.102.0-stage-2`, **after** the `database-writer` and `operator-cli` worksheets and **before** `browser-application`, which then describes the fixed code.
**Do not push the branch before `browser-application` is done:** the diff shows the weakness. Push once, then run CI. This replaces "pushed" in the public dispatch.
The first measurements are in `0.102.0-m5-stage-2-part-5-held-2026-12-29.md`, beside this file.

## 1. What is wrong, measured in Chromium over HTTPS on `49ceeef2`

| What another website does | Which website can | Today | With the fix |
|---|---|---|---|
| posts a form with a planted CSRF pair | a sibling host (`other.example.org` beside `id.example.org`) | accepted, as the signed-in person | 403 |
| plants its own session cookie | a sibling host | the person continues **as someone else** | the person stays who they are |
| posts its own user name and password to `/admin/login` | **any website** | the person is signed in **as someone else** | 403 |

Working in someone else's account, a person may add their passkey or e-mail address to it, or sign in to apps as that account.

## 2. The fix

**A. Refuse a POST that the browser says came from another website.**
- One layer for the whole router. A POST with a `Sec-Fetch-Site` header other than `same-origin` or `none` is refused with 403, before its handler runs. No header: it goes on, as today.
- **Exempt, because apps call them from their own pages:** `/oauth2/token`, `/oauth2/register`, `/oauth2/introspect`, `/oauth2/revoke`, `/oauth2/userinfo`. Keep this list in one place, with the reason. Every other POST is covered, also one added later.
- The refusal is an ordinary error page in the person's language, so the layer sits inside `error_locale`. One new string in each locale. English: *"This form was sent from another website, so sui-id did nothing with it. If you meant to do this, open sui-id and do it there."*
- Log one warning, with the path and never the query. No audit row: anybody could fill the log.

**B. When `cookie_secure = true`, every cookie crosses the edge under a name that no other host can set.**
- One layer, outside every reader of cookies:
  - **in:** `__Host-sui_id_x` becomes `sui_id_x`; a plain `sui_id_x` is dropped; other cookies pass;
  - **out:** `sui_id_x` becomes `__Host-sui_id_x`, with `Path=/`, `Secure`, and no `Domain`.
- Handlers keep the plain names. A rename at each place would miss one: `/oauth2/logout` parses the header by hand, and three files have their own copy of the session cookie's name.
- **All of them, not only the CSRF cookie:** protecting that one alone leaves the second row of §1 open. Four are set with a narrower path today (consent, account choice, and two of federation's). The prefix needs `Path=/`, so those four are then sent with every request. Check that clearing each still works.
- With `cookie_secure = false`, nothing changes. The prefix needs `Secure`.

**Also:** correct `csrf.rs`'s module text. It says *synchronizer token*; it is a double submit, not tied to the session. Say what each layer now holds.

**Not chosen:** tying the CSRF token to the session. A form left open while the person signs in again works today, and would be refused.

The prototype is `0.102.0-m5-stage-2-part-5-held-prototype.patch.txt`: a sketch, with switches from the environment. Do not copy it.

## 3. The legitimate users, followed to the last page

| Who | What happens | Measured |
|---|---|---|
| administrator, password and second factor | works | yes |
| person signing in for an app, then signing out | works | yes, up to the "Continuing to" page. **The consent page was not reached** |
| person with a form open over a new sign-in | works | yes |
| an app's page calling `/oauth2/token` | gets its answer | yes |
| **everybody, once, after the upgrade** | signs in again. An open form lands on *"You were not signed in, so what you sent was not saved. Sign in, then do it again."* | yes |
| console behind a proxy, or by a second name | works: no host name is compared | no: test it |
| a proxy that adds `Domain` to cookies, or changes their path | the browser refuses the cookie, and **nobody can sign in** | no: it follows from the prefix's rules. The upgrade notes must say it |
| a portal on another host with its own sui-id sign-in form | refused | as in §1. The upgrade notes must say it |
| plain HTTP | B does nothing, and Chromium sent no label to a named host, so A does nothing | yes. HTTPS is already required in production |

## 4. Tests, each turned red by its fault, planted alone

| Property | The fault, as an edit |
|---|---|
| every POST in the router except the five is refused with `cross-site` and with `same-site`; **the list comes from the router** | delete the layer; add `/admin/login` to the exempt list |
| an unknown label is refused; `same-origin`, `none` and no header pass | compare with `cross-site` only; refuse when the header is absent |
| the five still answer with `cross-site` | delete `/oauth2/token` from the exempt list |
| the refusal page is in the reader's language, in every locale | return plain text |
| a refused sign-in sets no cookie and writes no session | move the check behind the handler |
| with `cookie_secure`, every cookie sui-id sets has the prefix, `Secure`, `Path=/` and no `Domain` | skip one name; leave the path as it was |
| with `cookie_secure`, a plain `sui_id_session` is not a session, also beside the real one, in either order | let the plain name through |
| `/oauth2/logout` identifies the person by the prefixed cookie | move the layer inside the router's handlers |
| with `cookie_secure = false`, names and paths are as today | rename always |

**With `cookie_secure = true`, drive each flow once, to its last page:** setup, sign-in with a code and with a passkey, consent, account choice, sign-in through an identity provider with and without a second factor, step-up of each kind, and `/metrics` with a session on its own listener. The suite runs almost entirely with it off today.
**In a real browser, over HTTPS:** the three rows of §1, and one ordinary sign-in with consent.

## 5. Words, and the return

- **Nothing public names the weakness** in commit messages, comments, test names or documents. Say what the code does: *console forms are accepted only from sui-id's own pages*; *cookies use the `__Host-` prefix*.
- `docs/src/guides/operators/http-hardening.md` and `configuration.md`: what `cookie_secure` now does, and that a proxy must not rewrite sui-id's cookies.
- The upgrade notes for `0.102.x`: sign in once more; the two proxy and portal rows of §3; a script that reads the cookie by name. The CHANGELOG line and the exposure note are mine.
- `release-artifacts.yml` greps `sui_id_session=` with `cookie_secure = false`: it stays right.
- Two commits, A then B, each green by itself. Return this part separately, to `.git-exclude/review-requests/held-foreign-pages-and-planted-cookies-<date>.md`, with the table of faults, the flows and the browser run. You may go on to `browser-application` without waiting for my review.

## 6. Checked against both principles

- *"finally clean, safe and secure, and robust and sophisticated design"*: two rules, each in one place, that also cover the next form and the next cookie. An unknown label is refused.
- *"APIs and UI/UX for users not to be confused or misunderstand are also very important"*: nobody works in another person's account without knowing. A refused person reads what happened and what to do. The cost is one sign-in after the upgrade, met by a sentence that exists. Apps change nothing.
