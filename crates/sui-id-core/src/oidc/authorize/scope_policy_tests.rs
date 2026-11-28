// RFC 152 D9 (Q6a), test 12: an empty `allowed` now refuses every scope,
// never permits one. The mutation this guards against is putting the old
// early-return back.
use super::enforce_scope_policy;

#[test]
fn an_empty_allowed_list_refuses_every_requested_scope() {
    let err = enforce_scope_policy("", "openid", "some-app")
        .expect_err("an empty allowed list must refuse, not permit");
    assert!(
        matches!(
            err,
            crate::errors::CoreError::Protocol {
                code: crate::errors::ProtocolError::InvalidScope,
                ..
            }
        ),
        "expected invalid_scope, got {err:?}"
    );
}

#[test]
fn a_whitespace_only_allowed_list_also_refuses() {
    let err = enforce_scope_policy("   ", "openid", "some-app")
        .expect_err("a whitespace-only allowed list must refuse too");
    assert!(matches!(
        err,
        crate::errors::CoreError::Protocol {
            code: crate::errors::ProtocolError::InvalidScope,
            ..
        }
    ));
}

#[test]
fn a_defined_non_empty_list_still_permits_what_it_names() {
    enforce_scope_policy("openid profile", "openid", "some-app")
        .expect("a requested scope present in the allowed list must be permitted");
}
