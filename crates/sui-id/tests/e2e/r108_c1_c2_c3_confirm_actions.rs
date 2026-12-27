//! RFC 108 closure, R1 and R2: C1's *Disable*/*Enable* confirm pages
//! for an app, and the confirmation token on all three C1/C2 routes
//! (disable, rotate client secret, rotate signing key). The fresh
//! proof on the same routes is held by `r156_routes.rs`.
//!
//! R1 is driven through the rendered page's own form, not a
//! hand-built body -- the same category of bug the `0.101.0`
//! CHANGELOG itself records elsewhere ("each page's form sent one
//! field name, and the handler read another") would pass a
//! hand-built POST while still breaking the real control.

use super::common::*;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use sui_id::{AppState, build_router};
use tower::ServiceExt;

struct R {
    status: StatusCode,
    body: String,
}

async fn send(state: &AppState, method: Method, uri: &str, session: &str, form: Option<&str>) -> R {
    let csrf = form
        .and_then(|f| f.split('&').find_map(|p| p.strip_prefix("_csrf=")))
        .unwrap_or("");
    let mut req = Request::builder().method(method).uri(uri).header(
        header::COOKIE,
        format!("sui_id_session={session}; sui_id_csrf={csrf}"),
    );
    if form.is_some() {
        req = req.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    }
    let resp = build_router(state.clone())
        .oneshot(req.body(Body::from(form.unwrap_or("").to_owned())).unwrap())
        .await
        .unwrap();
    R {
        status: resp.status(),
        body: String::from_utf8_lossy(&read_body(resp.into_body()).await).into_owned(),
    }
}
async fn get(state: &AppState, uri: &str, session: &str) -> R {
    send(state, Method::GET, uri, session, None).await
}

fn attr(tag: &str, n: &str) -> Option<String> {
    let k = format!(" {n}=\"");
    let i = tag.find(&k)? + k.len();
    Some(tag[i..i + tag[i..].find('"')?].to_owned())
}

/// The one form on a confirmation page whose action is `action`,
/// filled exactly as a browser would send it -- every `<input>`
/// inside the form, by its own rendered `name`/`value`, never a
/// field named by the test instead of by the page.
fn form_body(html: &str, action: &str) -> String {
    let i = html
        .match_indices("<form")
        .map(|(i, _)| i)
        .find(|i| {
            attr(&html[*i..*i + html[*i..].find('>').unwrap()], "action").as_deref() == Some(action)
        })
        .unwrap_or_else(|| panic!("no form for {action}: {html}"));
    let f = &html[i..i + html[i..].find("</form>").unwrap()];
    f.match_indices("<input")
        .filter_map(|(i, _)| {
            let t = &f[i..i + f[i..].find('>').unwrap()];
            Some(format!(
                "{}={}",
                attr(t, "name")?,
                urlencode(&attr(t, "value").unwrap_or_default())
            ))
        })
        .collect::<Vec<_>>()
        .join("&")
}

async fn text(state: &AppState, sql: String) -> String {
    state
        .db
        .with_conn(move |c| {
            Ok(
                c.query_row(&sql, [], |r| r.get::<_, rusqlite::types::Value>(0))
                    .map(|v| format!("{v:?}"))?,
            )
        })
        .await
        .unwrap()
}
async fn events(state: &AppState, a: &str) -> String {
    text(
        state,
        format!("SELECT COUNT(*) FROM audit_log WHERE action='{a}'"),
    )
    .await
}

/// R1: from the apps list's own link, through the rendered
/// confirm page's own form, *Disable* and then *Enable* really
/// change the app and record `client.disable`/`client.enable`.
#[tokio::test]
async fn disable_then_enable_through_the_rendered_page_changes_the_app_and_logs_it() {
    let state = test_app();
    let s = complete_setup_and_login(&state).await;
    refresh_step_up(&state, &s).await;
    let (id, _) = create_client(&state, &s).await;
    for (link, page, action, want, event) in [
        (
            "disable-confirm",
            "disable-confirm",
            "disabled",
            "Integer(1)",
            "client.disable",
        ),
        (
            "enable-confirm",
            "enable-confirm",
            "disabled",
            "Integer(0)",
            "client.enable",
        ),
    ] {
        let list = get(&state, "/admin/clients", &s).await.body;
        assert!(
            list.contains(&format!("/admin/clients/{id}/{link}")),
            "the list offers {link}"
        );
        let p = get(&state, &format!("/admin/clients/{id}/{page}"), &s).await;
        let act = format!("/admin/clients/{id}/{action}");
        let b = form_body(&p.body, &act);
        let before = events(&state, event).await;
        let r = send(&state, Method::POST, &act, &s, Some(&b)).await;
        assert!(r.status.is_redirection(), "{page} {} {}", r.status, r.body);
        assert_eq!(
            text(
                &state,
                format!("SELECT is_disabled FROM clients WHERE id='{id}'")
            )
            .await,
            want,
            "{page}: the change"
        );
        assert_ne!(
            events(&state, event).await,
            before,
            "{page}: the event {event}"
        );
    }
}

/// R2: without `_confirmed`, each of disable, rotate-secret and
/// rotate-signing-key answers 400, and neither the row nor the
/// audit log changes. Covers both directions of the first
/// (disabling and enabling).
#[tokio::test]
async fn no_confirmation_token_changes_nothing() {
    let state = test_app();
    let s = complete_setup_and_login(&state).await;
    refresh_step_up(&state, &s).await;
    let (id, _) = create_client(&state, &s).await;
    let csrf = fetch_csrf(&state, &s).await;
    let mut bad = vec![];
    for (path, extra) in [
        (format!("/admin/clients/{id}/disabled"), "&disabled=true"),
        (format!("/admin/clients/{id}/disabled"), "&disabled=false"),
        (format!("/admin/clients/{id}/rotate-secret"), ""),
        ("/admin/signing-keys/rotate".to_owned(), ""),
    ] {
        let before_row = text(
            &state,
            format!("SELECT is_disabled FROM clients WHERE id='{id}'"),
        )
        .await;
        let before_events = text(&state, "SELECT COUNT(*) FROM audit_log".into()).await;
        let r = send(
            &state,
            Method::POST,
            &path,
            &s,
            Some(&format!("_csrf={csrf}{extra}")),
        )
        .await;
        let after_row = text(
            &state,
            format!("SELECT is_disabled FROM clients WHERE id='{id}'"),
        )
        .await;
        let after_events = text(&state, "SELECT COUNT(*) FROM audit_log".into()).await;
        if r.status != StatusCode::BAD_REQUEST
            || after_row != before_row
            || after_events != before_events
        {
            bad.push(format!(
                "{path}{extra}: status={} row {before_row}->{after_row} events {before_events}->{after_events}",
                r.status
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}
