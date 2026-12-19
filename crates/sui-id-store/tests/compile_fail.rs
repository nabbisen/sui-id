//! RFC 094 Stage 1 negative proofs, run via `trybuild`.
//!
//! Both fixtures assert a type-level "cannot happen" claim from the RFC.
//! A runtime test cannot prove these — the whole point is that the wrong
//! code never compiles. Each fixture is a standalone program; `trybuild`
//! invokes `rustc` on it and asserts it fails, comparing the diagnostic
//! against a pinned `.stderr` sibling.
//!
//! Split into two `#[test]` functions (rather than one glob) purely so a
//! failure names which fixture broke without reading the panic body.
//!
//! Neither fixture is gated to a specific rustc version. The
//! `secret_cannot_become_attribute` fixture previously asserted
//! `SecretBox<String>: Into<String>`, whose diagnostic enumerated std's
//! `From<T>` blanket impls and proved sensitive to both rustc version
//! (wording) and enabled Cargo features (`url::Url` gained an entry under
//! `--all-features`) — see `.git-exclude/reviewed/`
//! `094-m2a-stage1-hosted-ci-trybuild-mismatch-2026-09-03.md`. It now
//! asserts `SecretBox<String>: AttributeValue` against the sealed,
//! closed-set trait in `registry.rs`, whose only implementors are defined
//! in this crate. Checked directly rather than assumed stable: run against
//! rustc 1.95.0, 1.97.1 and 1.98.0, default and `--all-features`, all four
//! combinations pass unchanged against the current `.stderr` — closing the
//! implementor set removed the feature sensitivity by construction, and
//! the wording sensitivity turned out to be specific to std's blanket
//! `From<T>` diagnostic formatting, which this bound no longer goes
//! through.
//!
//! rustc 1.100 found one more sensitivity: the note for a bound on a
//! *foreign* function or method now also prints its enclosing `impl`
//! header. So `secret_cannot_become_attribute` and
//! `event_cannot_bind_to_wrong_command` ask through a bound on their own
//! fixture function instead, whose note prints identically on 1.95 and
//! 1.100, default and `--all-features` (0.90.0 preparation review). The
//! second fixture's old shape, an orphan-rule impl, also could not fail;
//! its own header says why.

#[test]
fn compile_fail_protocol_cannot_construct_audited() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/protocol_cannot_construct_audited.rs");
}

#[test]
fn compile_fail_secret_cannot_become_attribute() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/secret_cannot_become_attribute.rs");
}

/// RFC 094 Stage 2: `AuthorizedCommandContext` gating per command. See
/// `registry.rs`'s `SystemPrincipalPermitted`.
///
/// Unlike the two fixtures above, this one *is* gated — checked directly,
/// not assumed: E0599's wording changed between rustc 1.95 and 1.96 (`` the
/// associated function or constant `for_system_actor` exists `` vs `` the
/// function or associated item `for_system_actor` exists ``, and similarly
/// in the "cannot be called" clause). 1.96 already carries the new
/// wording, and every later toolchain tested (1.97.1, 1.98.0) matches it,
/// so `since(1.96)` isn't chasing a moving target — it's the one real
/// boundary. Below it, this test is `#[ignore]`d entirely (trybuild has no
/// "check failure, skip the message" mode), so the MSRV lanes don't
/// re-verify this specific gate — but the gate itself is an ordinary
/// trait-bound restriction on an `impl` block, whose *existence* doesn't
/// depend on rustc version, only the wording of the error naming it does.
#[rustversion::attr(before(1.96), ignore)]
#[test]
fn compile_fail_system_principal_forbidden_cannot_use_system_actor() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/system_principal_forbidden_cannot_use_system_actor.rs");
}

/// RFC 094 Stage 2 item 3: "use an event enum for the wrong `C`". Ungated
/// — E0117 (orphan rules) is the same across every toolchain tested
/// (1.95.0, 1.96.1, 1.97.1, 1.98.0), unlike either E0599 fixture below.
#[test]
fn compile_fail_event_cannot_bind_to_wrong_command() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/event_cannot_bind_to_wrong_command.rs");
}

/// RFC 094 Stage 2 item 3: "provide an arbitrary event kind".
///
/// Gated the same way and for the same reason as the `for_system_actor`
/// fixture above: E0599's wording for a missing enum variant also changed
/// between rustc 1.95 and 1.96 (`` no variant or associated item named ``
/// vs `` no variant, associated function, or constant named ``) — checked
/// directly on 1.95/1.96/1.97.1/1.98.0, not assumed from the other E0599
/// fixture's drift.
#[rustversion::attr(before(1.96), ignore)]
#[test]
fn compile_fail_arbitrary_event_kind_does_not_exist() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/arbitrary_event_kind_does_not_exist.rs");
}

/// The finding that blocked the user-administration wave (2026-09-08):
/// U01's `system_principal: forbidden;` is load-bearing now, not
/// provisional. Same mechanism as `compile_fail_system_principal_
/// forbidden_cannot_use_system_actor` above, against a real admin
/// command rather than a proof-only stub — gated the same way, for the
/// same reason (E0599 wording).
#[rustversion::attr(before(1.96), ignore)]
#[test]
fn compile_fail_admin_command_forbidden_cannot_use_system_actor() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/admin_command_forbidden_cannot_use_system_actor.rs");
}

/// RFC 096-B1 stage 6b: the replacement for the runtime
/// `every_descriptor_is_atomic_class` test (removed in the same change).
/// Same E0599-wording-drift family as `arbitrary_event_kind_does_not_
/// exist` above, gated the same way for the same reason.
#[rustversion::attr(before(1.96), ignore)]
#[test]
fn compile_fail_audit_class_must_attempt_does_not_exist() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/audit_class_must_attempt_does_not_exist.rs");
}

/// RFC 102 A4: no session without its audit event. Nothing outside
/// `sui-id-store` can name the raw session insert: `insert_within_tx` is
/// `pub(crate)` (E0603, private function), and `insert` is `pub(crate)` and
/// compiled only for the store's own tests (E0425, configured out). Ungated:
/// checked directly on rustc 1.95.0 and 1.98.1, where the pinned `.stderr`
/// matches unchanged.
#[test]
fn compile_fail_session_insert_is_private() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/session_insert_is_private.rs");
}

/// RFC 102 stage 7: K01 is forbidden the system principal. Gated for the
/// same E0599 wording reason as the U01 fixture above.
#[rustversion::attr(before(1.96), ignore)]
#[test]
fn compile_fail_k01_forbidden_cannot_use_system_actor() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/k01_forbidden_cannot_use_system_actor.rs");
}

/// RFC 102 B4: a session-bound gated command cannot record
/// `not_applicable`, because its evidence type has no such form. Gated for
/// the E0599 wording drift noted on `arbitrary_event_kind_does_not_exist`.
#[rustversion::attr(before(1.96), ignore)]
#[test]
fn compile_fail_session_evidence_has_no_not_applicable() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/session_evidence_has_no_not_applicable.rs");
}

/// RFC 102 B6: no freshness without its audit event. Nothing outside
/// `sui-id-store` can name the raw step-up touch or the method setter: both
/// are `pub(crate)` (E0603, private function). Ungated, like
/// `session_insert_is_private`, which raises the same error code: E0603's
/// wording is the same on every toolchain the fixture was checked on (see the
/// stage 9 review request for the versions).
#[test]
fn compile_fail_step_up_touch_is_private() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/step_up_touch_is_private.rs");
}

/// RFC 096-B1 stage 0: see the fixture's own comment. Raises E0599, same
/// family as the two gated fixtures above — checked directly, not assumed;
/// see this test's `#[rustversion::attr]` (or its absence) for what that
/// check found.
#[test]
fn compile_fail_write_cannot_be_expressed_through_read_conn() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/write_cannot_be_expressed_through_read_conn.rs");
}

/// RFC 096-B1 stage 0: see the fixture's own comment. Raises E0451, same
/// family and same reason as `identity_capability_cannot_be_constructed_
/// directly.rs` in `sui-id`.
#[test]
fn compile_fail_read_conn_cannot_be_constructed_directly() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/read_conn_cannot_be_constructed_directly.rs");
}

/// RFC 096-B1 stage 0 / RFC 094's 2026-08-26 amendment: see the fixture's
/// own comment.
#[test]
fn compile_fail_rusqlite_functions_feature_must_stay_off() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/rusqlite_functions_feature_must_stay_off.rs");
}

/// RFC 096-B1 stage 0 / RFC 094's 2026-08-26 amendment: see the fixture's
/// own comment.
#[test]
fn compile_fail_rusqlite_vtab_feature_must_stay_off() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/rusqlite_vtab_feature_must_stay_off.rs");
}

/// RFC 096-B1 stage 0 / RFC 094's 2026-08-26 amendment: see the fixture's
/// own comment.
#[test]
fn compile_fail_rusqlite_load_extension_feature_must_stay_off() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/rusqlite_load_extension_feature_must_stay_off.rs");
}

// `compile_fail_initial_admin_created_is_private` (RFC 156 D1) tested
// `InitialAdminCreated::new`'s `pub(crate)` constructor. RFC 155's
// option C (`0.100.0`) removed the type along with S12 and the
// first-run window it proved -- deleted with it, not rewritten: there
// is no successor type to guard.

/// RFC 155 D2/Q2 (the stop-report answer, 2026-12-15, §3): see the
/// fixture's own comment. The negative twin of
/// `compile_fail_admin_command_forbidden_cannot_use_system_actor` above,
/// for `for_actor_on`/`SelfServiceCommand` instead of
/// `for_system_actor`/`SystemPrincipalPermitted`.
///
/// Gated the same way and for the same reason as
/// `compile_fail_system_principal_forbidden_cannot_use_system_actor`
/// above (`:50-64`): E0599's wording crosses the 1.95/1.96 boundary, and
/// this fixture's pinned `.stderr` holds the 1.96 wording.
#[rustversion::attr(before(1.96), ignore)]
#[test]
fn compile_fail_for_actor_on_requires_self_service_command() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/for_actor_on_requires_self_service_command.rs");
}
