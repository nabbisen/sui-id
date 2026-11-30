# RFC 152: closure at `0.96.0`

**Written.** 2026-11-30, by the architect, after the series landed at `0410934`.
**Authority.** The cycle plan, as authorized on 2026-11-26 at `f0107e1`, closes RFC 152 once its stages have landed.
Its stages were re-scoped to `0.96.0` (2026-11-28) and split once measured (Q6a, Q6, Q6b, and the Q6c–Q8 series), all
recorded in [the plan](../149-the-console-follows-the-operator/cycle-q-and-0.95.0-2026-11-26.md).
**When.** The RFC moves to `done/` with `0.96.0`'s release records, as RFC 148, 149 and 151 did at `0.95.0`.

**Not independent.** The architect wrote every dispatch and reviewed every return. This record matches each closure
condition to the test that holds it, and to the mutation that showed the test can fail. It decides nothing beyond what
the plan authorized.

## The conditions

| Condition (RFC 152 header) | Held by | Mutation, caught | Landed |
|---|---|---|---|
| **Every parameter that states a requirement is honoured or refused, never silently ignored** | `e2e::r152_q6_prompt_reauth::request_request_uri_and_claims_each_redirect_their_own_error`; `unknown_prompt_and_bad_max_age_are_invalid_request`; `id_token_hint_checks_the_sub_against_whoever_is_signed_in`; `prompt_none_never_shows_a_page`; `prompt_consent_shows_consent_under_policy_none`; `e2e::r152_q6c_select_account::c1…c8`; discovery's `prompt_values_supported` generated from the parser's list (`discovery_prompt_values_supported_equals_the_honoured_list`) | each of `request`, `request_uri` and `claims` ignored; the `sub` check removed; the consent guard removed; a page under `none`; c2, c4 and c6 in the series review | Q6 `30d4654`, series `0410934` |
| **`max_age` and `prompt=login` force a new sign-in, and the ID token says when** | `prompt_login_forces_one_fresh_sign_in_then_never_loops`; `max_age_compares_with_or_equal_never_strictly_greater`; `max_age_zero_always_demands_a_fresh_sign_in_and_is_satisfied_on_return`; `a_sign_in_earlier_in_the_same_second_does_not_satisfy_the_marker`; `a_marker_that_does_not_verify_or_match_or_has_expired_is_ignored`; and `auth_time` in every ID token: `e2e::r152_q6a_sign_in_time::*` | `prompt` ignored; `>=` for `>`; `0` as absent; whole-second comparison; marker expiry and binding; `auth_time` re-stamped at refresh; the consent path using `now` | Q6a `2790d98`, Q6 `30d4654` |
| **Userinfo returns profile claims only under `profile`** | `e2e::user_identity_invariants::userinfo_returns_profile_claims_when_scope_profile`; `userinfo_omits_profile_claims_without_profile_scope` | the scope check forced true | series `0410934` |
| **A signing-key rotation cannot fail a sign-in at a relying party that caches the JWKS as sui-id tells it to** | `repos::signing_keys::tests::a_jwks_cached_as_sui_id_says_verifies_every_token_signed_while_it_is_fresh`, the property itself (below); `k1`–`k8`; `e2e::sec_headers::jwks_cache_control_max_age_matches_jwks_max_age_secs`; `e2e::logout_jwks::signing_key_rotation_publishes_both_keys_in_jwks` | the signing threshold 60 s short: *"a token signed at +1246s is signed by a key created at +1000s, absent from the JWKS fetched at +952s and still fresh"*; `<` for `<=` (k4); the header hard-coded | series `0410934`; the property with this record |
| **Each of these is tested, with a mutation** | as above | as above | — |
| **The reference states D8's obligations, each with what breaks** | `docs/src/reference/oidc-api.md`, *What your relying party must do*: R1–R7, opening *"sui-id cannot enforce any of these"*. Each row's claim about sui-id was checked against the code (series return). R1 was re-checked in review: U02 disables and revokes sessions and refresh tokens in one transaction | — (documentation) | series `0410934` |
| **From the second amendment: a federated sign-in never makes `auth_time` newer than a credential it can show** | `sessions.authenticated_by`, where only `credential` and `provider_confirmed` meet a fresh requirement (`meets_a_fresh_requirement`, tested over all four); `e2e::r152_q6b_federated_freshness::a_fresh_request_a_provider_does_not_confirm_is_refused_on_both_paths` and `a_fresh_request_a_provider_confirms_is_recorded_as_confirmed`, through the real callback; `test7_a_provider_unreported_session_after_t_does_not_meet_the_marker`; the session insert's guard, never later than `created_at` (`a_session_signed_in_after_it_was_created_is_refused_at_insert`) | the callback ignoring its decision, on each path; `provider_reported` admitted; the guard disabled | Q6a `2790d98`, Q6b `3662e7e` |
| **From the second amendment: no app keeps an empty scope list (D9)** | migration `0056` (`migration_0056_converts_scope_lists_ends_old_tokens_and_backfills_sign_in_time`, including a tab-only list); the `CHECK` (`the_check_refuses_an_empty_or_whitespace_allowed_scopes_after_0056`); `enforce_scope_policy`'s empty branch gone (`scope_policy_tests`) | the Rust step removed; spaces-only emptiness; the `CHECK` removed; the empty branch put back | Q6a `2790d98` |

## The property added with this record

**The rotation condition was held only in pieces**:
- the chooser's unit tests;
- the header equal to the constant;
- one end-to-end rotation.

No single test stated the condition itself. **Now one does**:
- a relying party that fetched the JWKS at `f` may use it until `f + JWKS_MAX_AGE_SECS`;
- every token signed in that window must be signed by a key created at or before `f`.

It is checked over four rotation schedules, one with two rotations inside a single cache lifetime, at every 7 s of fetch
and sign time. With the signing threshold 60 s short, it fails, and names the token and the key.

## What RFC 152 leaves, recorded so it is not lost

- **Front- and back-channel logout**, **`acr_values` as an essential claim**, and **email verification (RFC 101, cycle R)**
  are outside it, as the RFC's own *What this RFC does not do* says.
- **Whether a federated user may enrol a second factor**, now that upstream re-authentication exists (B7's
  `FirstFactorProof::Unavailable`), is open. It is a separate decision, not yet taken.
- **Dynamic registration still refuses `require_auth_time`**, though every ID token now carries `auth_time`. Accepting it
  is a small change outside RFC 152.

## Outcome

Every condition is held by a test that a named mutation makes fail. RFC 152 moves to `done/` as **Implemented
(v0.96.0)** with the release records.
