# RFC 140: closure, assessed 2026-12-24

**Written.** By the architect, on `main` at `d67299ba`. The architect wrote the RFC, so this is not independent.
**Outcome.** RFC 140 stays in `accepted/`. **Stage 2, the logo by upload, is not built**, and §7 says the RFC closes only when both stages are done.

| Condition | Held by | Mutation (run for this record) |
|---|---|---|
| An administrator can set the three links | `r140_stage1_app_identity::clients_edit_post_updates_app_identity_and_is_audited` | not run again |
| They show for an administrator's app, and for no other: **the page** | `pages::oidc::tests::an_admin_clients_…` and `a_dynamic_clients_…` | each link, each way, six in all: caught |
| The same: **the values reach the page** | nothing | the handler passes no link at all: **all 1118 end-to-end tests pass** |
| The logo is built, or recorded as declined | — | not built |

The second gap is a test only: [closure repairs](../144-legible-to-older-eyes/0.101.0-closure-repairs-2026-12-24.md), part C.

## Stage 2 waits for the feature freeze

An upload is a new capability, and the ROADMAP freezes new features until the programme's milestones pass. No exception was granted for this one, and no cycle has held it since it was unblocked on 2026-10-30.
The ROADMAP now says so, instead of leaving it unsaid.

Nobody is misled meanwhile. No form offers a logo, and an app that registers itself with one has it stored and never shown. When stage 2 is built, the caption *"App logo provided by the application"*
goes with it: it is in English only, and for a logo that the administrator uploaded it would be untrue.
