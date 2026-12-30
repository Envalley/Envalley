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
    let mut routes = Router::new()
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
        .route(
            "/",
            web(
                "text/html; charset=utf-8",
                "no-store",
                include_bytes!("../../web/dist/index.html"),
            ),
        )
        .fallback(|uri: Uri| async move {
            if uri.path() == "/api" || uri.path().starts_with("/api/") {
                api_error(StatusCode::NOT_FOUND, "not_found")
            } else {
                StatusCode::NOT_FOUND.into_response()
            }
        });
    for asset in ASSETS {
        routes = routes.route(
            asset.path,
            web(
                asset.mime,
                "public, max-age=31536000, immutable",
                asset.bytes,
            ),
        );
    }
    routes
}

struct Asset {
    path: &'static str,
    mime: &'static str,
    bytes: &'static [u8],
}

static ASSETS: &[Asset] = include!(concat!(env!("OUT_DIR"), "/assets.rs"));

fn web(
    mime: &'static str,
    cache: &'static str,
    bytes: &'static [u8],
) -> axum::routing::MethodRouter {
    get(move || async move {
        (
            [(header::CONTENT_TYPE, mime), (header::CACHE_CONTROL, cache)],
            bytes,
        )
    })
    .fallback(|| async {
        (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, HEAD")],
        )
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
