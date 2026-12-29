//! RFC 097 stage 2 fix round 1, item 2: every state-changing admin POST
//! checks the CSRF double-submit token, found from the router's own
//! source (as `form_origin_check` does for the cross-site layer), not
//! from a hand-kept list that could silently go stale.
//!
//! `enforce_csrf` is not a middleware (unlike `cross_site_post`): each
//! handler calls it by hand, after its own `Form<T>` extraction, so a
//! generic HTTP sweep would need a valid body for each of this router's
//! distinct form shapes. What is checked here instead, and is enough to
//! catch the fault that prompted it ("discard the result of
//! `enforce_csrf` in `language_post`"): every non-exempt handler's own
//! source calls `enforce_csrf(` and propagates its `Result` with `?` --
//! not merely calls it and ignores what it returns. `csrf.rs`'s own
//! unit tests already prove `check_token`'s comparison logic; the
//! per-route runtime behaviour (missing/mismatched token -> 403,
//! correct token -> through) is covered where it already existed
//! before this file, named next to each exemption below so the gap
//! (no dedicated runtime 403 case for every one of the ~60 routes) is
//! stated, not hidden.

use std::collections::BTreeMap;
use std::path::PathBuf;

/// `(path, reason)`. Read before adding to this list -- each reason is
/// why the form that reaches this route has no `sui_id_csrf` cookie to
/// present in the first place, not an oversight.
const EXEMPT_POST_PATHS: &[(&str, &str)] = &[
    (
        "/oauth2/token",
        "an OAuth client authenticates itself (RFC 123); it is never the browser that submitted an admin page",
    ),
    (
        "/oauth2/register",
        "RFC 7591 dynamic client registration; no admin session or cookie exists at all",
    ),
    (
        "/oauth2/introspect",
        "a resource server's own bearer-authenticated call, not a browser form",
    ),
    (
        "/oauth2/revoke",
        "a client's own authenticated call (RFC 080), not a browser form",
    ),
    (
        "/oauth2/userinfo",
        "a bearer-token GET-shaped call that this router also accepts as POST (OIDC Core 5.3.1), not a form",
    ),
    (
        "/admin/login",
        "the form that sets the first `sui_id_csrf` cookie; nothing could have presented it back yet. `cross_site_post` and the account-keyed lockout (R11) are its own defences",
    ),
    (
        "/setup/admin",
        "first-run, before any admin page (and so any CSRF cookie) has ever been rendered; `setup::admin_post` has its own one-time setup-token gate instead",
    ),
    (
        "/setup/hibp",
        "same first-run wizard step as /setup/admin, same reason",
    ),
    (
        "/setup/lang",
        "same first-run wizard step as /setup/admin, same reason",
    ),
];

/// The handler function's own source, from its signature's opening `(`
/// to the matching close of its body `{...}` -- reusing
/// [`crate::r120_routes::balanced`] (parens) to skip the parameter
/// list and return type, then the same string-aware depth count for
/// braces.
fn body_of(handler_path: &str, files: &BTreeMap<PathBuf, String>) -> String {
    let segs: Vec<&str> = handler_path.split("::").collect();
    let name = *segs.last().expect("handler name");
    let hint = if segs.len() >= 2 {
        Some(segs[segs.len() - 2])
    } else {
        None
    };
    let needle = format!("pub async fn {name}(");
    let mut hits: Vec<(&PathBuf, usize)> = Vec::new();
    for (p, text) in files {
        let mut from = 0usize;
        while let Some(j) = text[from..].find(&needle) {
            let pos = from + j;
            from = pos + needle.len();
            hits.push((p, pos));
        }
    }
    if hits.len() > 1 {
        let hint = hint.unwrap_or("");
        hits.retain(|(p, _)| {
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let parent = p
                .parent()
                .and_then(|d| d.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("");
            stem == hint || parent == hint
        });
    }
    assert_eq!(
        hits.len(),
        1,
        "handler `{handler_path}` must resolve to exactly one function, found {hits:?}"
    );
    let (p, pos) = hits[0];
    let text = &files[p];
    let (_params, after_params) = crate::r120_routes::balanced(text, pos + needle.len() - 1);
    let open_brace = text[after_params..].find('{').expect("fn body") + after_params;
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut i = open_brace;
    while i < bytes.len() {
        let c = bytes[i];
        if in_str {
            if c == b'\\' {
                i += 1;
            } else if c == b'"' {
                in_str = false;
            }
        } else {
            match c {
                b'"' => in_str = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return text[open_brace..=i].to_owned();
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    panic!("unbalanced braces in {handler_path}");
}

/// `true` when `body` calls `enforce_csrf(` and does something with the
/// `Result` other than ignore it: propagates it with `?` (every ordinary
/// handler), or branches on `.is_err()` (`admin::logout` and
/// `admin::webauthn_auth_complete`, each by design: a stale CSRF token
/// on these two redirects the operator back to sign-in rather than
/// showing a 403 page -- still refused, still nothing done, just not
/// through the `?`-to-403 shape every other handler uses). What this
/// rules out is exactly the planted fault ("discard the result of
/// `enforce_csrf` in `language_post`"): `let _ = enforce_csrf(...)`,
/// `enforce_csrf(...).ok()`, or any other call whose outcome never
/// reaches a branch or an early return -- which a bare substring search
/// for `"enforce_csrf("` would miss.
fn calls_and_propagates_enforce_csrf(body: &str) -> bool {
    let bytes = body.as_bytes();
    let mut from = 0usize;
    while let Some(j) = body[from..].find("enforce_csrf(") {
        let call_start = from + j;
        let open = call_start + "enforce_csrf".len();
        from = open + 1;
        let (_args, after) = crate::r120_routes::balanced(body, open);
        let mut k = after;
        while k < bytes.len() && (bytes[k] as char).is_whitespace() {
            k += 1;
        }
        if bytes.get(k) == Some(&b'?') {
            return true;
        }
        if body[k..].starts_with(".is_err()") {
            return true;
        }
    }
    false
}

#[test]
fn every_non_exempt_post_handler_calls_and_propagates_enforce_csrf() {
    let mut files = Vec::new();
    crate::r120_routes::rust_files(&crate::r120_routes::src("http"), &mut files);
    let files: BTreeMap<PathBuf, String> = files
        .into_iter()
        .map(|p| {
            let text = std::fs::read_to_string(&p).expect("read");
            (p, crate::r120_routes::strip_line_comments(&text))
        })
        .collect();

    let post_routes: Vec<(String, String)> = crate::r120_routes::routes()
        .into_iter()
        .filter(|(method, _, _)| method == "POST")
        .map(|(_, path, handler)| (path, handler))
        .collect();
    assert!(
        post_routes.len() > 20,
        "sanity: well over 20 POST routes expected, got {}",
        post_routes.len()
    );

    let exempt: BTreeMap<&str, &str> = EXEMPT_POST_PATHS.iter().copied().collect();
    let mut missing = Vec::new();
    let mut wrongly_exempt = Vec::new();
    for (path, handler) in &post_routes {
        let body = body_of(handler, &files);
        let checked = calls_and_propagates_enforce_csrf(&body);
        if exempt.contains_key(path.as_str()) {
            if checked {
                wrongly_exempt.push(path.clone());
            }
        } else if !checked {
            missing.push(format!("{path} ({handler})"));
        }
    }
    assert!(
        missing.is_empty(),
        "non-exempt POST routes with no `enforce_csrf(...)?`: {missing:#?}"
    );
    assert!(
        wrongly_exempt.is_empty(),
        "listed as exempt but actually checks CSRF -- drop from EXEMPT_POST_PATHS: {wrongly_exempt:#?}"
    );

    // Every exemption in the router must still be a real POST route --
    // catches a stale entry after a route is renamed or removed.
    let post_paths: std::collections::BTreeSet<&str> =
        post_routes.iter().map(|(p, _)| p.as_str()).collect();
    for (path, _) in EXEMPT_POST_PATHS {
        assert!(
            post_paths.contains(path),
            "exempt path {path} is not a POST route in the router any more"
        );
    }
}
