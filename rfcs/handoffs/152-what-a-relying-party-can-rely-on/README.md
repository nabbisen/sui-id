# RFC 152 — handoff

**RFC.** [`../../done/152-what-a-relying-party-can-rely-on.md`](../../done/152-what-a-relying-party-can-rely-on.md)
**Status.** **Implemented, released in `0.96.0` on 2026-12-01** (tag at `4ec647e`, publish run `46613633811`; [closure assessment](closure-assessment-0.96.0-2026-11-30.md)). **Accepted 2026-11-26** ([design review record](design-review-2026-11-26.md)). Its stages are
**Q6a** (the sign-in time stored and carried, and D9), Q6 (D1, D2's `max_age`, D3 but `select_account`), **Q6b**
(federated freshness, D2), **Q6c** (`select_account`), Q7 (D5) and Q8 (D4, D6–D8) of [the plan](../149-the-console-follows-the-operator/cycle-q-and-0.95.0-2026-11-26.md). The plan's
Q6 was split on 2026-11-28, once measured: the stored half and the request half are separate risks.
**Q6a dispatched 2026-11-28**: [`0.96.0-q6a-the-sign-in-time-is-carried-2026-11-28.md`](0.96.0-q6a-the-sign-in-time-is-carried-2026-11-28.md). **Q6a landed 2026-11-29** (`2790d98`, CI `46195774615`): `sessions.authenticated_at`, `auth_time` in every ID token, and D9's migration with its `CHECK`. **Q6 dispatched 2026-11-29**: [`0.96.0-q6-the-request-is-honoured-or-refused-2026-11-29.md`](0.96.0-q6-the-request-is-honoured-or-refused-2026-11-29.md). It first fixes a regression Q6a left: a presented ID token from before the upgrade no longer decoded. **Q6 landed 2026-11-29** (`30d4654`, CI `46264898909`): D1, `max_age` and `prompt` (`none`, `login`, `consent`). The review fixed a `prompt=login` bypass at second granularity, and a session-revoked record that named the wrong person on an account switch. **Q6b dispatched 2026-11-30**: [`0.96.0-q6b-a-federated-sign-in-proves-it-is-new-2026-11-30.md`](0.96.0-q6b-a-federated-sign-in-proves-it-is-new-2026-11-30.md). A session now records where its sign-in time came from, so only a checked credential or a provider's confirmed fresh sign-in meets a fresh requirement. **Q6b landed 2026-11-30** (`3662e7e`, CI `46345200115`). The review added end-to-end tests through the real callback: with the callback ignoring its freshness decision, every federation test had passed. **Q6c, Q7 and Q8 dispatched 2026-11-30, as one series**: [`0.96.0-q6c-q7-q8-the-series-2026-11-30.md`](0.96.0-q6c-q7-q8-the-series-2026-11-30.md). **The series landed 2026-11-30** (`0410934`, CI `46418020803`). **RFC 152's build is complete**: [closure assessment](closure-assessment-0.96.0-2026-11-30.md). It moves to `done/` with `0.96.0`'s release records. **`0.96.0`'s preparation dispatched 2026-11-30**: [`release-0.96.0-preparation-2026-11-30.md`](release-0.96.0-preparation-2026-11-30.md). Step 0 found RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3), fixed first by `ed25519-dalek` 3.0 (`f1a9ea4`).
Tokens issued before the upgrade have no knowable sign-in time, and are revoked by its migration (`@nabbisen`, 2026-11-28:
*"Revoke them (Recommended)"*).
**They ship in `0.96.0`**, since `0.95.0` was cut after RFC 149 on 2026-11-28. **Amended 2026-11-28**: its open questions
are resolved, and D9 is added ([considered](open-questions-considered-2026-11-28.md)). **Amended 2026-11-26** with D8: what a relying party must do for sui-id's guarantees to reach its users.

## Documents

| Document | Contents |
|---|---|
| [`design-review-2026-11-26.md`](design-review-2026-11-26.md) | The acceptance record, and the three questions it left open |
| [`open-questions-considered-2026-11-28.md`](open-questions-considered-2026-11-28.md) | **The three questions, and a fourth, re-measured against the philosophy.** One proposal is corrected: federated sign-in would have let `auth_time` overstate a sign-in. Decided 2026-11-28, each as recommended |
| [`2026-11-25-introspection-active-after-disable.md`](2026-11-25-introspection-active-after-disable.md) | A finding of the same measurement, held under SECURITY.md until fixed |
| [`0.94.0-p8-introspection-agrees-with-userinfo-2026-11-25.md`](0.94.0-p8-introspection-agrees-with-userinfo-2026-11-25.md) | Its fix, `0.94.0` P8, landed `31106bf` |

## What exists

The RFC. Its findings were measured at `648e2ae`, answering a relying party's questions. The OIDC reference already says
what is true today: `prompt` and `max_age` are ignored and no `auth_time` is issued, and `email_verified` is always `false`.
