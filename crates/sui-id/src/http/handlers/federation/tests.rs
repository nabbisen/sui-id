use super::*;
use base64ct::Encoding;

/// The census (dispatch item 1), each value checked against the
/// bucket this package's review package states for it -- not assumed
/// from the bucket's own doc comment, which could drift from
/// `classify`'s real `match` without this failing.
#[test]
fn every_known_value_classifies_as_declared() {
    let retry = [
        "upstream",
        "state_mismatch",
        "attempt_not_found",
        "replay",
        "expired",
        "clock_regression",
        "tamper_detected",
        "superseded",
        "binding_mismatch",
        "attempt_claim_failed",
        "token_exchange",
        "token_parse",
        "missing_id_token",
        "signature_invalid",
        "nonce_mismatch",
        "identity_claims_invalid",
        "time_claims_invalid",
        "optional_claims_invalid",
        "token_endpoint_auth_method",
    ];
    for v in retry {
        assert_eq!(FedErrorBucket::classify(v), FedErrorBucket::Retry, "{v}");
    }
    let contact_admin = [
        "disabled",
        "config_drift",
        "no_usable_policy",
        "discovery_origin",
        "signin_failed",
    ];
    for v in contact_admin {
        assert_eq!(
            FedErrorBucket::classify(v),
            FedErrorBucket::ContactAdmin,
            "{v}"
        );
    }
    let link_required = ["email_collision", "link_required"];
    for v in link_required {
        assert_eq!(
            FedErrorBucket::classify(v),
            FedErrorBucket::LinkRequired,
            "{v}"
        );
    }
    assert_eq!(
        FedErrorBucket::classify("unverified_email"),
        FedErrorBucket::UnverifiedEmail
    );
    assert_eq!(
        FedErrorBucket::classify("not_confirmed_fresh"),
        FedErrorBucket::NotConfirmedFresh
    );
}

/// The census above is a hand-written list, which is how
/// `no_usable_policy` (RFC 096-B2 S2a) first reached the generic Retry
/// bucket unnoticed. Every `fed_error=` value this handler can redirect
/// with must appear in that census, so a new one fails here until it is
/// classified on purpose.
#[test]
fn every_fed_error_the_handler_emits_is_in_the_census() {
    let source = include_str!("../federation.rs");
    let census = include_str!("tests.rs");
    let mut found = 0;
    // String literals only (a leading quote), so a doc comment's example
    // is not read as an emitted value. `claim_fed_error`'s dynamic values
    // are listed in the census by hand.
    let needle = "\"/admin/login?fed_error=";
    for (i, _) in source.match_indices(needle) {
        let rest = &source[i + needle.len()..];
        let value: String = rest
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || *c == '_')
            .collect();
        if value.is_empty() {
            continue;
        }
        found += 1;
        assert!(
            census.contains(&format!("\"{value}\"")),
            "fed_error={value} is emitted by the handler but is not in the census"
        );
    }
    assert!(
        found > 10,
        "the scan found only {found} values; is it reading the handler?"
    );
}

/// RFC 096 `:699-701`/`:707-708`'s own oracle concern, as a direct
/// equality — not merely that both are *some* bucket, but the *same*
/// one, so the rendered message cannot distinguish them.
#[test]
fn email_collision_and_link_required_render_the_same_message() {
    assert_eq!(
        FedErrorBucket::classify("email_collision"),
        FedErrorBucket::classify("link_required")
    );
}

/// Dispatch item 3: an unrecognised value gets the generic message,
/// never its own treatment and never one of the other three.
#[test]
fn an_unrecognised_value_is_the_generic_message() {
    assert_eq!(
        FedErrorBucket::classify("not-a-real-fed-error-value"),
        FedErrorBucket::Retry
    );
    assert_eq!(FedErrorBucket::classify(""), FedErrorBucket::Retry);
}

/// `fed_error_message` never reflects its input: the returned
/// `Flash::text` is always one of the four fixed, localized strings,
/// never a copy of (or containing) the caller-supplied value, even a
/// markup-shaped one.
#[test]
fn the_returned_flash_never_contains_the_input_value() {
    let t = sui_id_i18n::Locale::En.strings();
    let payload = "<script>alert(document.cookie)</script>";
    let flash = fed_error_message(payload, t);
    assert!(!flash.text.contains(payload));
    assert!(!flash.text.contains("<script"));
}

/// RFC 152 D2 (Q6b), test 12: `not_confirmed_fresh` shows its own
/// message, in each language -- never falling through to `Retry`'s.
#[test]
fn not_confirmed_fresh_shows_its_own_message_in_each_language() {
    for locale in [
        sui_id_i18n::Locale::En,
        sui_id_i18n::Locale::Ja,
        sui_id_i18n::Locale::ZhHans,
    ] {
        let t = locale.strings();
        let flash = fed_error_message("not_confirmed_fresh", t);
        assert_eq!(flash.text, t.login_fed_not_confirmed_fresh, "{locale:?}");
        assert_ne!(
            flash.text, t.login_fed_retry,
            "must not fall through to Retry's message: {locale:?}"
        );
    }
}

fn decode_form_urlencoded(s: &str) -> String {
    percent_encoding::percent_decode_str(&s.replace('+', " "))
        .decode_utf8()
        .expect("valid utf8")
        .into_owned()
}

/// RFC 096-B1 stage 12c, RFC 6749 `:2.3.1`: `client_id`/`client_secret`
/// must be `application/x-www-form-urlencoded` *before* the colon join
/// and the base64 step -- not a plain HTTP Basic auth encode of the raw
/// bytes. Both `client_id` and `secret` here carry a `:` themselves (the
/// exact separator character), a `&`, a `=`, and a space -- a value
/// skipping the pre-encoding step would either corrupt on decode or,
/// worse, make the credential ambiguous at the colon split. This is the
/// test the module doc names: nothing here would catch a wrong
/// implementation if either value only ever held unreserved characters.
#[test]
fn basic_auth_header_form_urlencodes_before_base64_with_reserved_characters() {
    let client_id = "client:with/reserved chars";
    let secret = "secret&with=reserved%chars:too";

    let header = basic_auth_header(client_id, secret);
    assert!(
        header.starts_with("Basic "),
        "must be an RFC 7617 Basic auth value: {header}"
    );

    let b64 = &header["Basic ".len()..];
    let decoded_bytes = base64ct::Base64::decode_vec(b64).expect("valid standard base64");
    let decoded = String::from_utf8(decoded_bytes).expect("utf8 credentials");

    // Every `:` in either original value must have been percent-encoded
    // (`%3A`) before the join -- only the one separator this function adds
    // itself may remain literal. Skipping the pre-encoding step would
    // leave `client_id`'s and `secret`'s own `:` characters as extra,
    // ambiguous separators.
    assert_eq!(
        decoded.matches(':').count(),
        1,
        "exactly one literal `:` (the separator); every other `:` in \
         client_id/secret must be percent-encoded. Got: {decoded:?}"
    );

    let (user, pass) = decoded.split_once(':').expect("one separator");
    assert_eq!(decode_form_urlencoded(user), client_id);
    assert_eq!(decode_form_urlencoded(pass), secret);
}

// ── RFC 152 D2 (Q6b) §3: resolve_federated_sign_in_time ────────────────

fn at(secs: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(secs, 0).expect("in range")
}

/// Test 3: fresh asked, the provider's `auth_time` is after `sent` --
/// confirmed, and `authenticated_at` is the provider's own value (still
/// at or after `sent`, and at or before `accepted`).
#[test]
fn fresh_requested_and_confirmed_takes_the_providers_own_auth_time() {
    let got = resolve_federated_sign_in_time(Some(at(1_000)), Some(at(1_005)), at(1_010));
    assert_eq!(
        got,
        Some((
            at(1_005),
            sui_id_store::models::SignInTimeSource::ProviderConfirmed
        ))
    );
}

/// Test 4: fresh asked, the provider sends no `auth_time` at all --
/// refused.
#[test]
fn fresh_requested_and_no_auth_time_at_all_is_refused() {
    let got = resolve_federated_sign_in_time(Some(at(1_000)), None, at(1_010));
    assert_eq!(got, None);
}

/// Test 5: the skew tolerance, both sides of its boundary. At
/// `sent - 61s`: refused. At exactly `sent - 59s` (well inside 60s): confirmed, and
/// `authenticated_at` is `sent` itself (`max(sent, auth_time)`, since the
/// provider's own value reads earlier than `sent` only because its clock
/// runs behind, never because the sign-in truly happened before sui-id
/// asked for it).
#[test]
fn skew_is_tolerated_up_to_60_seconds_behind_sent() {
    let sent = at(10_000);
    assert_eq!(
        resolve_federated_sign_in_time(Some(sent), Some(at(10_000 - 61)), at(10_010)),
        None,
        "61s behind sent must be refused"
    );
    assert_eq!(
        resolve_federated_sign_in_time(Some(sent), Some(at(10_000 - 59)), at(10_010)),
        Some((
            sent,
            sui_id_store::models::SignInTimeSource::ProviderConfirmed
        )),
        "59s behind sent must still confirm, and authenticated_at must be sent itself"
    );
}

/// Test 6: no fresh request. With `auth_time`, `provider_reported` and
/// `authenticated_at = min(auth_time, accepted)`; without one,
/// `provider_unreported` and `accepted` itself.
#[test]
fn no_fresh_request_follows_whatever_auth_time_the_provider_sent() {
    assert_eq!(
        resolve_federated_sign_in_time(None, Some(at(500)), at(1_000)),
        Some((
            at(500),
            sui_id_store::models::SignInTimeSource::ProviderReported
        ))
    );
    // auth_time later than accepted is still clamped to accepted.
    assert_eq!(
        resolve_federated_sign_in_time(None, Some(at(2_000)), at(1_000)),
        Some((
            at(1_000),
            sui_id_store::models::SignInTimeSource::ProviderReported
        ))
    );
    assert_eq!(
        resolve_federated_sign_in_time(None, None, at(1_000)),
        Some((
            at(1_000),
            sui_id_store::models::SignInTimeSource::ProviderUnreported
        ))
    );
}
