//! RFC 042 §2: render an HTML error page in the person's own language.
//!
//! A handler that resolved no language returns an error page marked
//! [`ErrorPageToLocalize`]. This layer, which still holds the request's
//! language headers, resolves the language the way every page does and
//! renders the page again. Responses without the mark pass untouched.

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, header};
use axum::middleware::Next;
use axum::response::Response;

use crate::AppState;
use crate::errors::ErrorPageToLocalize;

pub async fn middleware(State(app): State<AppState>, req: Request, next: Next) -> Response {
    // Keep only what the language order reads: the cookies (session and
    // language) and `Accept-Language`.
    let mut headers = HeaderMap::new();
    for name in [header::COOKIE, header::ACCEPT_LANGUAGE] {
        for value in req.headers().get_all(&name) {
            headers.append(name.clone(), value.clone());
        }
    }
    let mut resp = next.run(req).await;
    if let Some(mark) = resp.extensions_mut().remove::<ErrorPageToLocalize>() {
        let lang = crate::handlers::resolve_request_locale(&app, &headers).await;
        *resp.body_mut() = Body::from(sui_id_web::render_error(
            mark.status,
            &mark.request_id,
            lang,
        ));
        resp.headers_mut().remove(header::CONTENT_LENGTH);
    }
    resp
}
