# Confirm screens for client disable and secret rotation; stop putting the secret in a URL

> **Implemented (v0.101.0), closed 2026-12-27.** Accepted 2026-12-23, and re-specified. The specification is now [the RFC](../../done/108-client-confirm-screens.md). Where the text below differs, the
> RFC holds; the text below is the package as written in September. Defect 2 was fixed by RFC 122.

| `0.101.0` record | What it is |
|---|---|
| [**Closure assessed**](closure-assessment-2026-12-27.md) | no defect; eight of the twelve conditions needed more tests; closed 2026-12-27 |
| [Closure tests](closure-tests-2026-12-27.md) | the dispatch for RFCs 106, 108 and 109; [accepted and landed](closure-tests-accepted-2026-12-27.md) 2026-12-27 |
| [**Released**](0.101.0-released-2026-12-27.md) | the runs, the checks after the publish, and what is left |
| [Release preparation](0.101.0-preparation-2026-12-26.md) | the version, the CHANGELOG, the upgrade notes and the rollback steps; landed 2026-12-27 |
| [Release preparation, fix round 1](0.101.0-preparation-fix-round-1-2026-12-26.md) | the review, and a patch for five documents; returned 2026-12-27 |
| [Release preparation, landed](0.101.0-preparation-landing-2026-12-27.md) | what the landing added, and what is checked before the tag |
| [Two dead ends found after stage 1](../144-legible-to-older-eyes/0.101.0-closure-repairs-2026-12-24.md) (part B) | `0.101.0` stage 4; [landed](../144-legible-to-older-eyes/0.101.0-stage-4-accepted-2026-12-26.md) 2026-12-26 |
| Stage 1 | **landed 2026-12-23 as `152b8e8a`** |
| [The sign-in page says when a form was not saved](0.101.0-not-saved-notice-2026-12-24.md) | landed 2026-12-26, with `0.101.0` stage 3 |
| [Stage 1 check, one test left](0.101.0-stage-1-check-3-2026-12-23.md) | returned and checked 2026-12-23 |
| [Stage 1 check, fix round 2](0.101.0-stage-1-check-2-2026-12-23.md) | returned and checked 2026-12-23 |
| [Stage 1 check, fix round 1](0.101.0-stage-1-check-2026-12-23.md) | returned and checked 2026-12-23 |
| [Stage 1 dispatch](0.101.0-stage-1-dispatch-2026-12-23.md) | what stage 1 asked for |
| [Scope](cycle-and-0.101.0-scope-2026-12-23.md) | what was decided, the check after it (§8), and where an ordinary user lands (§9, §10) |
| [Design review record](design-review-2026-12-23.md) | who reviewed RFCs 106, 108 and 109, and what changed |
| [Evidence](evidence-0.101.0/README.md) | the scripts behind the measurements |

**Authorized by.** [`ROADMAP.md`](../../../ROADMAP.md) §Non-RFC work packages. Owner
authorization, 2026-09-16. This package implements a contract the shipped
RFCs 030 and 059 already set out: every dangerous operation has a confirm
screen.
**Implementer.** Mid-capability model. **Baseline.** `9f6acdb` or later.

## The defects

Measured by reading at `9f6acdb`.

1. **No confirm screen.** Eight dangerous operations exist, and six have a
   `…-confirm` GET route and a `render_confirm_*` page. Client disable
   (`POST /admin/clients/{id}/disabled`) and client secret rotation
   (`POST /admin/clients/{id}/rotate-secret`) require `_confirmed=1` and a fresh
   step-up, but no confirm screen exists. The form posts directly.
2. **The rotated secret travels in a redirect URL.**
   `clients_rotate_secret_post` (`crates/sui-id/src/http/handlers/admin/clients.rs`)
   redirects to `/admin/clients/{id}/edit?rotated_secret=<secret>`. The secret
   then lands in browser history, in any proxy or server access log that records
   URLs, and in `Referer` if the edit page loads any resource.

3. **Neither operation can be reached from the admin panel** (added 2026-09-16,
   RFC 098 dispatch 15, measured live):
   - The client list's Disable / Enable button posts only `_csrf` and `disabled`
     (`crates/sui-id-web/src/pages/clients.rs:49-52`). The handler requires
     `_confirmed=1`, so the button always gets 400. A dynamically registered
     client starts disabled (`dynamic_register.rs:204`) and cannot be enabled
     from the panel.
   - The client edit page has no rotate-secret control. Rotation is reachable
     only by a hand-built POST.
   - No test exercises either route.

## Required

- **Confirm screens.** Add `GET /admin/clients/{id}/disable-confirm` and
  `GET /admin/clients/{id}/rotate-secret-confirm`, built on `ConfirmScreenData`
  like the existing six:
  - identity-of-target line, blast radius, reversibility, optional reason, cancel;
  - the same step-up placement as `clients_delete_confirm_get`;
  - every existing entry point to the two POSTs now goes through them;
  - i18n in en, ja and zh_hans.
- **Reachable from the panel.** The client list's Disable / Enable control and a
  new Rotate secret control on the edit page both lead to their confirm screens.
  An end-to-end test drives each one from the rendered page's own links and
  forms (not a hand-built request) through to the committed change and its audit
  event.
- **No secret in a URL.** The POST response renders the new secret directly,
  shown once, with `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.
  Remove the `rotated_secret` query parameter from the edit handler entirely, so
  no URL can display a secret. Apply the same rule to the client-*creation* page
  if it carries its secret in a URL; report either way.
- `docs/src/guides/dangerous-operations.md`: all eight operations have a confirm
  screen. Revert dispatch 15's interim wording.

## Evidence

- Rendered HTML for both confirm screens, in en and ja.
- A test that the rotate-secret POST response contains the secret, has no
  `Location` header, and carries both headers.
- A test that `GET /admin/clients/{id}/edit?rotated_secret=x` does not render
  `x`.
- A route-table test: every `POST` in the dangerous-operation set has a matching
  `…-confirm` GET.
- G12 (UI invariants, text leaks). fmt, both clippy scopes, `cargo test
  --workspace` count before and after, MSRV 1.95.
