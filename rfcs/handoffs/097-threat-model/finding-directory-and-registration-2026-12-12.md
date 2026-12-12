# Held: four findings from M5 stage 2 part 2, and the fix (2026-12-12)

> **Published 2026-12-13**, after `0.99.0` (see the [exposure note](exposure-0.99.0-2026-12-12.md)). Held outside the
> repository until then under `.github/SECURITY.md`; the text below is as it was, except sentences about approving a push,
> reworded for the attribution check (G16). Its `.git-exclude/` paths name the files' held locations.

> ## Whose turn it is: **the implementation role's**, on §4. They can start now; it comes before M5 part 2's fix round.
> **Decided 2026-12-12** by `@nabbisen`: *"Yes."*, to *"Should the dev team build the fixes for these four problems now,
> with `0.99.0` cut down to the finished work plus these fixes, and RFC 155 and the rest of M5 moved to `0.100.0`?"*
> **Held outside git** (`.github/SECURITY.md`). Unfixed, and in the released `0.98.1`. No tracked file, commit message,
> branch name, test name or public text names any of this until the release that fixes it is published.
> **Nothing of the fix is pushed** before the release preparation says so: for H1, the fix's own diff shows the hole.

**Found.** 2026-12-12, by the architect, reviewing M5 stage 2 part 2 (`f1467057`, local only).

## §1: the findings

| # | Finding | Who can use it | Weight |
|---|---|---|---|
| **H1** | **A directory user can be signed in with an empty password.** | anyone who knows a directory username, when the directory answers such a bind with success | **an authentication bypass** |
| **H2** | `POST /oauth2/register` hashes a new client secret with Argon2 **before** it looks at the registration token, and has no rate limit. | anyone, with no credential | denial of service; it shares its hashing slots with sign-in |
| **H3** | `search_timeout_secs` has no effect. A directory that accepts the connection and then never answers holds the sign-in open. | a failing or hostile directory | availability |
| **H4** | On a **first** directory sign-in, an unknown name costs one search, and a known name costs a search and a bind. | anyone who can time sign-in | tells directory usernames apart; low |

## §2: the evidence

### H1

- `login_post` (`crates/sui-id/src/http/handlers/admin/auth.rs`) does not check for an empty password. It passes through
  `try_login_with_cascade` to `cascade_sources` (first sign-in) or `directory_sign_in` (returning user), then to
  `LdapUserSource::user_bind`, which sends `simple_bind(dn, "")` and accepts `rc == 0`.
- A simple bind with a name and an empty password is LDAP's *unauthenticated* bind (RFC 4513 §5.1.2). A directory may
  answer it with success without checking anything.
- **The code already knows this.** `rebind_directory_user` (`http/handlers.rs`), the step-up path, returns *wrong
  password* when the password is empty. The sign-in path never got the same check.
- **Measured**, with a temporary test (removed; the tree is clean). The test's directory stand-in answers an empty
  password with success:

  | Case | As shipped | With the prototype |
  |---|---|---|
  | first sign-in, empty password | **303, a session** | 401, none |
  | returning user, empty password | **303, a session** | 401, none |
  | the right password afterwards | not reached: the test stopped at the line above | a session |

- **What I did not measure:** a real directory. Microsoft's protocol specification says `DenyUnauthenticatedBind`
  defaults to 0, *no restriction*, so a default Active Directory should be assumed to accept. I believe OpenLDAP refuses
  by default, and I have not checked it. ApacheDS documents that it refuses.
- **Who is affected:** deployments with a `[[user_sources]]` LDAP block, on a build with the `ldap` feature. The
  GitHub Release binaries are built with it. `ldap_source.rs` first shipped in `0.76.1`.
- **What an attacker gets:** that user's session. If an administrator promoted the user, that includes the console. A
  disabled or locked account is still refused.
- **What an operator can do today:** make the directory refuse unauthenticated binds (Active Directory:
  `DenyUnauthenticatedBind=1` in `msDS-Other-Settings`, from Windows Server 2019).

### H2

`dynamic_register` calls `hash_password` for a confidential client, then `register_client_dynamically`, which is the
first thing to look the token up. Measured over 40 requests each, with a well-formed token that does not exist, on a
**debug** build (a release build is faster; the ratio is the point):

| `token_endpoint_auth_method` | Per request | Answer |
|---|---|---|
| `none` | 1.2 ms | 401 |
| `client_secret_basic` | **675 ms** | 401 |

Each hash takes 64 MiB and one slot of the process-wide limit, which is twice the cores and at most 16. Password sign-in
takes its slots from the same limit. The route is always mounted, and the deployment needs no registration token for this
to work. RFC 123 closed the same class on `/oauth2/introspect` and `/oauth2/revoke`.

### H3

`search_timeout_secs` is parsed, documented (*"LDAP search/bind timeout"*) and copied into `LdapUserSourceConfig`. No
code reads it there. `connect_timeout_secs` is used. `ldap3` waits without limit unless `with_timeout` is called. Read
from the source, not run.

### H4

`LdapUserSource::authenticate` returns on a search miss without a bind. `authenticate_stable_id`, for a returning user,
makes a decoy bind. The file's own comment claims timing equivalence for both. Read from the source, not timed.

## §3: the decision (answered: the recommendation)

**Recommended:**
1. **Fix H1 to H4 now**, ahead of everything else.
2. **Release `0.99.0` as soon as they are reviewed**, with what is ready: stage 1, the `/metrics` listener and these
   fixes. RFC 155 and the rest of M5 move to `0.100.0`. A separate patch release is not simpler: a release is cut from
   `main`, and `main` already holds `0.99.0`'s stage 1.

**The alternative** is to keep `0.99.0`'s full scope. That leaves H1 in the released version until RFC 155 is designed,
decided and built.

## §4: the dispatch

Branch `stage/0.99.0-stage-2` (a neutral name; keep it), from `main`'s tip, **local only**. The H1 prototype is
`.git-exclude/staging/0.99.0-held-directory-sign-in-prototype-2026-12-12.patch`; it has no tests.

1. **H1, in two places**, so that neither depends on the other:
   - `LdapUserSource::user_bind` returns `Ok(false)` for an empty password and sends nothing. Every LDAP bind with a
     user's password goes through it.
   - The sign-in path refuses an empty password before it asks any source. The caller gets the uniform 401. A
     returning user's failure is counted exactly as a wrong password is.
   - Tests: a stand-in directory that accepts empty passwords, for a first and for a returning sign-in. Each asserts no
     session, and the second asserts the failure count. Each fails without the handler's check.
   - `user_bind`'s own rule needs a test that does not need a live directory: move the decision into a function that
     can be called without a connection.
2. **H2:**
   - Look the token up, read-only, before hashing. An unusable token gets the same 401 as today. Consumption stays in
     the Class-A transaction, so a token spent in between is still refused there.
   - Add a per-IP limit to the route, refused in the OAuth error format.
   - Tests: an unknown token with a confidential body costs a small fraction of one `hash_password` measured in the
     same test; the limit answers 429; a token spent between lookup and commit still creates no client.
3. **H3:** apply `search_timeout_secs` to each search and bind. `ldap3`'s `with_timeout` covers **one** operation only,
   so one helper must set it every time. A timeout is `UserSourceError::Transport`, so the cascade continues. Propose
   how to test it without a live directory.
4. **H4:** a miss in `authenticate` makes the same decoy bind as `authenticate_stable_id`. With an empty password, both
   skip it.
5. **Run the release rehearsal's LDAP check before the tag.** CI does not run it, and H1, H3 and H4 change that path.
6. **`CHANGELOG.md` stays with the architect.** Commit messages describe the new behaviour only.

**Return** to `.git-exclude/review-requests/0.99.0-held-directory-and-registration-<date>.md`: the local hash, a mutation
for each rule, the named tests with `--list`, `fmt`, clippy with and without `--features ldap`, and the gates. No push.

**Owner, 2026-12-12**, on how the release check runs before the tag: *"Locally, no push (Recommended)"*. The architect
builds the musl release binary here and runs `release-artifacts.yml`'s LDAP + SMTP steps with podman, on the final
release-preparation commit, before asking to push.
