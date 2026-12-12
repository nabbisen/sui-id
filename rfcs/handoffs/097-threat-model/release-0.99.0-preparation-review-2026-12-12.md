# Review (held): `0.99.0` release preparation, and the local release check

> **Published 2026-12-13**, after `0.99.0` (see the [exposure note](exposure-0.99.0-2026-12-12.md)). Held outside the
> repository until then under `.github/SECURITY.md`; the text below is as it was, and its `.git-exclude/` paths name
> the files' held locations.

**Request.** `.git-exclude/review-requests/release-0.99.0-preparation-2026-12-12.md`
**Dispatch.** `.git-exclude/staging/0.99.0-release-preparation-2026-12-12.md`
**Branch.** `stage/0.99.0-stage-2`, local only, on `main` at `3dc84327`:

```
c2688277 docs(upgrade): name every kind of page where a lapsed proof stops the save   (the architect's)
f15d88c4 release: prepare 0.99.0
92b4e541 register: check the token first; limit per address.
1f2b21b5 ldap: bounds and refusals for directory binds
```

**Verdict: accepted.** One sentence corrected by the architect (`c2688277`). The release check passes locally on
`c2688277`. Next: `@nabbisen`'s go-ahead to push, tag and publish.

## The preparation

| Item | Result |
|---|---|
| A | Six version sites; `Cargo.lock` moves the six members and `xtask` only. |
| B | Both pins carry a staleness banner; G15 passes. No pin changed. |
| C | The six Security entries carry the dispatch's facts and nothing more. The thirteen actions are listed (counted: 13). The summary line names Added, Changed and Security, and ends *"Not a 1.0 candidate; `0.100.0` follows."* |
| D | The anchor `#0990--2026-12-12` follows `0.98.1`'s pattern. *now* removed. |
| E | Six crates packaged and verified. |
| Wording | The only hits in the release's diff are code comments in the held commits, describing `ldap3`'s behaviour or a test's bound. None in `f15d88c4` or `c2688277`. |

**Corrected by the architect (`c2688277`).** The upgrade note said a lapsed proof stops the save on *"a settings or client
page"*. The thirteen actions also include signing keys, two-factor, passkeys, sessions, the email server and an address
change. The note now names them. G10b and G15 pass, and so do `r120`, `r122`, `r147_` and `o2b_docs_` (38 tests).

Not re-run here: G07/G07b, the full gate list, `cargo package`. The dev team's results are above; CI runs Level B on
`main` before the tag.

## The release check, local (`@nabbisen`, 2026-12-12: *"Locally, no push (Recommended)"*)

**Build.** `git archive c2688277`, built in `messense/rust-musl-cross:x86_64-musl` (already on this machine), the
workflow's own steps:
- OpenSSL 3.5.10 from the tarball at `contracts/openssl.toml`'s URL (download approved by `@nabbisen`, 2026-12-12: *"Yes, download it"*), SHA-256 `OK`
  against the pin; configured with the workflow's exact flags, with the image's `x86_64-unknown-linux-musl-gcc` for
  `musl-gcc`;
- `cargo build --release --locked --offline -p sui-id --features ldap --target x86_64-unknown-linux-musl`: finished in
  2 min 05 s, with **rustc 1.96.1** (CI uses current stable);
- the binary: `static-pie linked`, `ldd`: statically linked, exactly one embedded `OpenSSL 3.5.10 1 Dec 2026`. SHA-256
  `cd2b2d1508a52c16ff5c8efc373d6b5f54846359ac8a925e9ba5f3925e162c20`.

**Run.** `.git-exclude/tasks/architect/rehearse-ldap-smtp-check.sh`: `ldap-smtp-check`'s steps with `podman`, the same
pinned OpenLDAP, Mailpit and Debian images, the same config and `check.sh`. Two deviations, both to avoid a download:
the CA is mounted as Debian's bundle instead of `apt-get install ca-certificates`, and `fedora:latest`'s `curl` stands
in for `curlimages/curl`.

| Assertion | Result |
|---|---|
| `user-source cascade matched` | 2 |
| `outbox: mail sent` | 1 |
| Mailpit `total` | 1 |
| **RESULT** | **PASS** |
| added: `alice`, right password, `next=/me/security` | 303 to `/me/security` |
| added: `alice`, empty password | 401 |

The two added lines are not in the workflow. Its `check.sh` posts without `next`, so its sign-in matches the cascade but
gets the admin page's refusal, and the job still passes. That is `0.100.0`'s, as one line in the workflow.

## Next

`@nabbisen`'s go-ahead, then: fast-forward `main` to `c2688277` and push; CI on `main` (Level B); tag `0.99.0` on that
commit, which runs `release-artifacts.yml` and the six publishes; verify the download from the exact URL cargo fetches;
then the records: the Quick Start's `VERSION=`, `ROADMAP.md`, and the held files moved to `rfcs/handoffs/`.
