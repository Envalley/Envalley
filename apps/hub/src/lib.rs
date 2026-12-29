//! HTTP answers describe this process and its store at successful startup.

use axum::{
    Json, Router,
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Serialize;

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub store_id: String,
    pub run_id: String,
}

pub fn router(status: Status) -> Router {
    Router::new()
        .route(
            "/api/status",
            get(move || async move { ([(header::CACHE_CONTROL, "no-store")], Json(status)) })
                .fallback(|| async {
                    (
                        [(header::ALLOW, "GET, HEAD")],
                        api_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"),
                    )
                }),
        )
        .fallback(|uri: Uri| async move {
            if uri.path() == "/api" || uri.path().starts_with("/api/") {
                api_error(StatusCode::NOT_FOUND, "not_found")
            } else {
                StatusCode::NOT_FOUND.into_response()
            }
        })
}

fn api_error(status: StatusCode, code: &'static str) -> Response {
    #[derive(Serialize)]
    struct Error {
        error: &'static str,
    }
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(Error { error: code }),
    )
        .into_response()
}
