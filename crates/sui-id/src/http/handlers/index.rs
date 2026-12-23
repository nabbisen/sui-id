//! Root path handler. Decides where to send a fresh visitor.

use crate::errors::HttpError;
use crate::handlers::AppStateExt;
use axum::Json;
use axum::response::{IntoResponse, Redirect};
use axum_extra::extract::cookie::CookieJar;
use serde::Serialize;
use std::str::FromStr;
use sui_id_core::errors::CoreError;
use sui_id_core::session;
use sui_id_shared::ids::SessionId;
use sui_id_store::repos::state;

const SESSION_COOKIE: &str = "sui_id_session";

/// RFC 108 C5/C10: `/` decides home directly, by role, the same as every
/// sign-in ending -- it never bounces through `/admin` first. A signed-out
/// visitor lands on the sign-in page itself, not on a page that will only
/// refuse them.
pub async fn root(
    state_ext: AppStateExt,
    jar: CookieJar,
) -> Result<axum::response::Response, HttpError> {
    let axum::extract::State(app) = state_ext;
    let initialized =
        state::is_initialized(&app.db).map_err(|e| HttpError::html(CoreError::from(e)))?;
    if !initialized {
        return Ok(Redirect::to("/setup").into_response());
    }
    let uid = match jar
        .get(SESSION_COOKIE)
        .and_then(|c| SessionId::from_str(c.value()).ok())
    {
        Some(sid) => session::resolve(&app.db, &app.clock, sid).await.ok(),
        None => None,
    };
    let target = match uid {
        Some(uid) => {
            let role = sui_id_store::repos::users::get(&app.db, uid)
                .await
                .map(|u| u.role)
                .unwrap_or(sui_id_store::models::Role::User);
            crate::handlers::federation::post_signin_target(None, role)
        }
        None => "/admin/login".to_owned(),
    };
    Ok(Redirect::to(&target).into_response())
}

/// Health-check endpoint. Returns a small JSON document and 200 OK as long
/// as the database is reachable. Suitable for liveness/readiness probes.
///
/// Crucially, this endpoint does *not* leak whether the server is in the
/// uninitialized state, who is logged in, or how many users exist — only
/// that the process is alive and the database accepts a query.
pub async fn healthz(state_ext: AppStateExt) -> Result<axum::response::Response, HttpError> {
    let axum::extract::State(app) = state_ext;
    // Touch the database with a trivial query so we surface storage problems.
    app.db
        .with_read(|conn| {
            let _: i64 = conn.prepare("SELECT 1")?.query_row([], |r| r.get(0))?;
            Ok(())
        })
        .await
        .map_err(|e| HttpError::api(CoreError::from(e)))?;
    Ok(Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
    .into_response())
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub version: &'static str,
}
