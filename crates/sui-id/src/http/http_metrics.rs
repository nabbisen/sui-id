//! `sui_id_http_request_duration_seconds` (RFC 006 A2).
//!
//! `route` is axum's own matched-route template (`/admin/users/{id}`,
//! never the raw path, P4) — available because this middleware is
//! mounted on the `Router` itself (`with_common_layers`), not inside a
//! single route's method router; axum records `MatchedPath` in the
//! request's extensions only once routing has picked a handler, and a
//! layer applied at the `Router` level runs after that. A request that
//! matches no route (a 404) carries no `MatchedPath` at all, so it is
//! labelled with the one constant `UNMATCHED_ROUTE` instead of the raw,
//! unbounded-cardinality path.

use axum::extract::{MatchedPath, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use std::time::Instant;

use crate::AppState;

const UNMATCHED_ROUTE: &str = "unmatched";

pub async fn middleware(State(app): State<AppState>, req: Request, next: Next) -> Response {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned());
    let started = Instant::now();
    let resp = next.run(req).await;
    if let Some(m) = app.metric() {
        let route = route.as_deref().unwrap_or(UNMATCHED_ROUTE);
        let status_class = match resp.status().as_u16() {
            100..=199 => "1xx",
            200..=299 => "2xx",
            300..=399 => "3xx",
            400..=499 => "4xx",
            _ => "5xx",
        };
        m.observe_http(route, status_class, started.elapsed().as_secs_f64());
    }
    resp
}
