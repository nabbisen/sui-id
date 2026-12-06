# RFC 154: design review record, 2026-12-06

**Reviewer and approver.** `@nabbisen`. He authored neither the RFC nor its revision.
**Not independent of.** The revision in between is the architect's own second review of the architect's own RFC.
The implementation role has not seen the RFC and took no part.
**Reviewed.** RFC 154 as proposed (`a01769c`), then as revised (`194a5b0`).

## Round 1: the proposal (`a01769c`)

The architect asked for a decision on D1 to D3, D4 and D5, D6, and D7. The answers, verbatim:
- D1 to D3: *"Does your proposal match my fundamental philosophy, especially on safety and security ?"*
- D4 and D5: *"Review them carefully with my fundamental philosophy."*
- D6: *"Review them carefully with my fundamental philosophy."*
- D7: *"0.98.0, two stages (Recommended)"*

Nothing but D7 was decided.

## The architect's second review

The review checked D1 to D6 against both halves of the project's principle: safe and secure, and impossible to
misunderstand. Each finding was measured on `main` before it went into the RFC:

| Finding | Measured in | Became |
|---|---|---|
| The step-up page's hint offers a recovery code, which step-up refuses and L06 counts | `crates/sui-id-i18n/src/locale/{en,ja,zh_hans}.rs`, `step_up_code_hint`; rendered by `crates/sui-id-web/src/pages/auth.rs` | §2; §3.7; §5.3; §6 |
| Seven gates return to `/me/security` after step-up instead of their own page | `sanitise_return_to`'s prefix match against an allowlist whose entries all end in `/`; seven call sites pass `/admin/users`, `/admin/clients` or `/admin/signing-keys`; every runtime-built return path has the `/` | §2; §5.3; §6 |
| The page names neither the action nor the reason | `step_up_lede` | §3.7; D1 |
| D4 let a re-authentication started with a stolen cookie be finished by the real person | D4 as proposed bound the attempt to a session, but did not say the callback must arrive with that session's cookie | D4; §6; §9 |
| D4 counted a provider's refusal by L06, revoking an innocent person's session at the fifth | L06 exists to bound guessing at a secret sui-id checks (RFC 102 N1); D4 checks none | D4; §6 |
| D2 and D6 replace "at the action" with "within five minutes" for adding a first factor and changing the address, and the proposal did not say so | `require_factor_addition_proof`, `require_first_factor_for_email_change` | D2's trade-off |
| A stolen cookie **and** password still pass every gate | §9 | §8: a second factor for administrators, recommended as the next RFC |

## Round 2: the revision (`194a5b0`)

The answers, verbatim:
- D1 to D3: *"Accept (Recommended)"*
- D4 and D5: *"Accept both (Recommended)"*
- D6: *"Fold into one gate (Recommended)"*
- Administrators' second factor: *"Next RFC, after 154 (Recommended)"*

With round 1's D7, every recommendation is accepted as written. RFC 154 moved to `accepted/` the same day.
