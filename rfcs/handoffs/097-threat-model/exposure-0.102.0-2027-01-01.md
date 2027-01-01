# Six findings: sui-id's exposure (fixed in `0.102.0`)

**Written.** 2027-01-01, by the architect.
**Status.** **Fixed in `0.102.0`**, published 2027-01-01 (UTC): the tag `0.102.0` at `0850eed6`, publish run `53132369996`.
**Every release from `0.1.0` to `0.101.0` is affected by at least one of these: upgrade.**
**Disclosure.**
- Held outside the repository under `.github/SECURITY.md` until the fixes were published.
- `0.102.0`'s CHANGELOG, its upgrade notes and the fix commits say what sui-id does now, not what was wrong.
- No GitHub security advisory was opened. `.github/SECURITY.md` does not issue one by default.

| | Releases | Who | Rated |
|---|---|---|---|
| [1. Another website can sign you in as somebody else](#1-another-website-can-sign-you-in-as-somebody-else) | `0.1.0` to `0.101.0` | any website that the person opens; for two of the three ways, one on a neighbouring host name | Medium |
| [2. Somebody else can sign you out everywhere](#2-somebody-else-can-sign-you-out-everywhere) | `0.2.0` to `0.101.0` | any website that the person opens, or somebody who holds an old ID token | Medium |
| [3. The idle timeout does not hold for apps](#3-the-idle-timeout-does-not-hold-for-apps) | `0.25.0` to `0.101.0`, with the idle timeout on | somebody at a computer that a person left | Low |
| [4. The last working administrator can give up the role](#4-the-last-working-administrator-can-give-up-the-role) | `0.59.0` to `0.101.0` | that administrator, by mistake | Low |
| [5. Refused second factors name nobody](#5-refused-second-factors-name-nobody) | `0.81.0` to `0.101.0`, with a federation provider | somebody who already controls the person's account at the provider | Low |
| [6. The mail server can be changed without a fresh proof](#6-the-mail-server-can-be-changed-without-a-fresh-proof) | `0.22.0` to `0.101.0`, with outgoing mail set up | somebody at an administrator's open session | Medium |

## 1. Another website can sign you in as somebody else

Three ways, each measured in Chromium over HTTPS:

- **Any website** could post its own user name and password to the sign-in form. The person's browser was then signed in to *that* account.
- **A website on a neighbouring host name** (`other.example.org` beside `id.example.org`) could set sui-id's session cookie, with the same result.
- **The same neighbour** could set the cookie that protects sui-id's forms, and then post a form as the person who is signed in.

What it costs: a person who does not notice may add a passkey or an address to somebody else's account, or use an app as that account. With the third way, a form is sent in the person's name. From `0.99.0`, a dangerous administrator action still asked for a fresh proof.

- **The fix:** sui-id refuses a form when the browser says that another website sent it. With `cookie_secure = true`, every cookie has the `__Host-` prefix, which no other host can set.
- **What is left:** a browser that does not send the `Sec-Fetch-Site` header is not refused by the first rule. With `cookie_secure = false`, which is not for production, the second does nothing.
- **If you cannot upgrade at once:** do not run anything that you do not trust on a host name beside sui-id's. There is no setting that closes the first way.

## 2. Somebody else can sign you out everywhere

`/oauth2/logout` ended every session of a person, and every app's refresh tokens, when a browser that was signed in opened its address, or when anybody sent an ID token of that person, however old, from anywhere.

- **What it affected:** availability only. Nobody could sign in or read anything through it.
- **The fix:** a sign-out needs the person's own browser, and either the app's ID token for that same person, or the person's own answer on a page.
- **If you cannot upgrade at once:** there is no setting for it.

## 3. The idle timeout does not hold for apps

With an idle timeout set, sui-id's own pages asked for a new sign-in after the limit. Going to an app did not: a session idle for longer still got a code and an ID token. Measured with a limit of 60 seconds, three hours later.

- **Not in the default configuration:** the idle timeout is off until an administrator sets it. The session's full lifetime always held.
- **The fix:** one function decides whether a session is good, and both paths use it.
- **If you cannot upgrade at once:** sign out on shared computers instead of relying on the timeout.

## 4. The last working administrator can give up the role

sui-id refuses to take the role from the last administrator. It also counted administrators who were disabled. With only disabled ones left beside them, the one who could sign in was allowed to give up the role, and then nobody could use the console.

- **The fix:** another administrator counts only if they are neither deleted nor disabled.
- **If you cannot upgrade at once:** before you change your own role, check that another administrator can sign in.

## 5. Refused second factors name nobody

A person who signs in through an identity provider and holds a second factor in sui-id has five attempts at it. **The limit held.** But the audit log did not say whose account a refused attempt was for, and the fifth, which ends the sign-in, was not recorded at all.

- **What it cost:** an administrator could not see whose account was being tried, and the person's own page showed nothing.
- **The fix:** each refusal is recorded with its account, the fifth too, and the person sees them. Records made before the upgrade stay as they are.
- **If you cannot upgrade at once:** in the audit log, look for `auth.federation.mfa_rejected` without a target. Four within one sign-in may mean that a fifth followed.

## 6. The mail server can be changed without a fresh proof

Saving the mail settings asked for a fresh proof of identity only when a new password was typed. With the password field left empty, the server, its port, its encryption and the user name were saved at once, and the stored password was kept. sui-id then logged in to the **new** server with the **stored** password, and sent it the password-reset links.

- **What it cost:** somebody who has an administrator's open session, but not their authenticator, could learn the mail account's password, and ask for a reset link for another account and receive it. A second factor on that account still held.
- **What it needed:** an administrator session. No other person, and no other website, could do it.
- **The fix:** a change of the server, port, encryption, user name or password, and switching mail off, waits for a confirmation and a fresh proof. The page lists what will be saved, and says when the stored password will be sent.
- **After the upgrade:** in the audit log, look at `auth.smtp_config.changed`. If a change there is not yours, change the mail account's password at your mail provider, set the right server again, and check who asked for password resets since.
- **If you cannot upgrade at once:** sign out of the console when you leave it. There is no setting for it.

## How they were found and measured

- Found by the architect between 2026-12-28 and 2026-12-31, while verifying `0.102.0`'s scope, in the threat model's worksheets, in a review that compared the requirements with the code, and in an audit of the documentation.
- Each was measured on `0.101.0`'s code, or on a commit just after it: the first two in a real browser over HTTPS.
- The first affected releases were read from the tags, not run.
- Tests hold each fix, and undoing it makes them fail.

**The working notes,** published with this note: [forms and cookies](fix-foreign-pages-and-planted-cookies-2026-12-29.md) (1),
[sign-out](../095-dynamic-client-registration/sign-out-design-2026-12-29.md) (2), and
[refused second factors](finding-federated-second-factor-audit-2026-12-28.md) (5).
