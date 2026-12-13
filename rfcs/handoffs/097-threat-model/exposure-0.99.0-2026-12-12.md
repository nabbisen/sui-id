# Directory sign-in, client registration and `/metrics`: sui-id's exposure (fixed in `0.99.0`)

**Written.** 2026-12-12, by the architect.
**Status.** **Fixed in `0.99.0`**, tagged 2026-12-12 and published 2026-12-13: the tag `0.99.0` at `c2688277`, publish run
`48990449892`.
**`0.98.1` and earlier are affected: upgrade.** Each finding below names the first release that has it.
**Disclosure.**
- Held outside the repository under `.github/SECURITY.md` until the fix was published, because it names what released
  versions allow.
- `0.99.0`'s CHANGELOG *Security* entries and the fix commits (`1f2b21b5`, `92b4e541`, `bc8a8b56`) described the
  mechanism only.
- Published here after `0.99.0`, with the [findings](finding-directory-and-registration-2026-12-12.md) ([`/metrics`](finding-metrics-listen-addr-2026-12-12.md)), the dispatches and the reviews.
- H1 has a GitHub security advisory, [`GHSA-mhvf-wg38-xfhx`](https://github.com/nabbisen/sui-id/security/advisories/GHSA-mhvf-wg38-xfhx),
  published 2026-12-14 (High, CVSS 3.1 7.4, CWE-287). It covers `sui-id` `>= 0.76.9, < 0.99.0` and `sui-id-store`
  `>= 0.76.1, < 0.99.0`. No CVE was requested: the owner judged the advisory enough.

## Found

2026-12-12, by the architect, reviewing M5 stage 2 (the STRIDE worksheets): M1 in part 1's `metrics` worksheet, H1 to H4
in part 2's `ldap` and `dynamic-registration` worksheets.

| # | What | First release | Who can use it | Weight |
|---|---|---|---|---|
| **H1** | A directory user could be signed in with an **empty password**, when the directory answers an LDAP unauthenticated bind (RFC 4513 §5.1.2) with success. | `0.76.9` | anyone who knows a directory username | **authentication bypass**, conditional on the directory |
| **H2** | `POST /oauth2/register` hashed a new client secret with Argon2 before looking at the registration token, with no rate limit. | `0.80.0` | anyone, with no credential | denial of service: it shares its hashing slots with sign-in |
| **H3** | `search_timeout_secs` had no effect. A directory that accepted the connection and never answered held the sign-in open. | `0.76.9` | a failing or hostile directory | availability |
| **H4** | On a first directory sign-in, an unknown username cost one search; a known one cost a search and a bind. | `0.76.9` | anyone who can time sign-in | tells directory usernames apart; low |
| **M1** | `metrics_listen_addr` had no effect: `/metrics` stayed on the main listener, behind its usual authentication, and nothing listened on the private address. | `0.76.0` | anyone who can reach the main listener | the documented isolation was absent; `/metrics` still required a session or the bearer token |

### H1, in detail

- **Who is affected:** a deployment with a `[[user_sources]]` LDAP block, on a build with the `ldap` feature:
  - **The GitHub Release binaries** are built with it, from `0.89.0`.
  - **A build from source** with `--features ldap` is affected, from `0.76.9`.
  - **`0.76.1` to `0.76.8` are not affected.** The directory code is in `sui-id-store` from `0.76.1`, but the `sui-id`
    crate had no `ldap` feature until `0.76.9`, so its startup ignored every `[[user_sources]]` block, with a warning.
  - **Correction, 2026-12-13:** this note first gave `0.76.1` as the first release for H1, H3 and H4, from the date the
    code shipped. Measured since: `git show 0.76.1:crates/sui-id/Cargo.toml` has no `ldap` feature, and the release
    workflow passes `--features ldap` from `0.89.0`.
- **Whether a directory accepts it:**
  - **OpenLDAP refuses by default.** Measured 2026-12-12 on `osixia/openldap` (the release check's pinned image):
    *"unwilling to perform (53): unauthenticated bind (DN with no password) disallowed"*. It accepts once `olcAllows`
    includes `bind_anon_dn`.
  - **Active Directory:** Microsoft's protocol specification gives `DenyUnauthenticatedBind` a default of 0, no
    restriction. Not measured here.
  - **ApacheDS** documents that it refuses.
- **Measured on the fix:** against OpenLDAP with `bind_anon_dn`, `0.99.0` answers an empty password with 401 and no
  session, for a first and for a returning sign-in, and counts the returning user's failure. The right password still
  signs in.
- **What an attacker got:** that user's session. If an administrator had promoted the user, that included the console.
  A disabled or locked account was still refused.
- **If you cannot upgrade at once:** make the directory refuse unauthenticated binds (Active Directory:
  `DenyUnauthenticatedBind=1` in `msDS-Other-Settings`, from Windows Server 2019; OpenLDAP: remove `bind_anon_dn` from
  `olcAllows`).

## Fixed in `0.99.0`

- **H1.** Two independent refusals: the sign-in path refuses an empty password before it asks any source, counted as a
  wrong password for a returning user; and the LDAP source's `user_bind` never sends a bind with an empty password.
- **H2.** The token is looked up, read-only, before the body is parsed or a secret hashed. (Corrected 2026-12-13: this
  said *"before the body is read"*. The handler's `Bytes` extractor has already read the body by then, up to axum's
  default limit.) The transaction still makes
  the authoritative check. The route is limited to 10 requests a minute per client address.
- **H3.** `search_timeout_secs` bounds each bind and each whole search. A value of `0`, for it or for
  `connect_timeout_secs`, stops startup.
- **H4.** A search miss makes the same decoy bind a returning user's miss already made.
- **M1.** With `metrics_listen_addr` set, `/metrics` is served only there, and the main listener answers 404.

Each has tests that fail without it; the reviews record a mutation for each rule. Before the tag: `CI` `48986125675` (30 of 30, `workflow_dispatch`, 0 skipped) and
`Security audit` `48986083118` on `c2688277`, and the release check's LDAP + SMTP steps run locally on the musl release
binary of `c2688277` (`@nabbisen`, 2026-12-12: *"Locally, no push (Recommended)"*).

## Left for later

- The release check's own script signs in to `/admin/login` without `next`, so it confirms the directory matched but
  not that a session was made. One line, in `0.100.0`.
- M5 stage 2 part 2's fix round, and the `ldap` and `dynamic-registration` worksheets: `0.100.0`.
