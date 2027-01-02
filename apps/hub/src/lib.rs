//! Embedded Web client and authoritative access service for one installation.

mod access;
mod audit;
mod files;
mod http;
pub mod input;
mod security;
mod server;
mod sites;
pub mod store;
pub mod targets;

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;

// Only the test executable can stop at these points inside the real transactions.
#[cfg(test)]
fn pause_at(stage: &str) {
    use std::{
        env,
        io::{self, Read},
    };
    if env::var("HUB_STORE_PAUSE").as_deref() == Ok(stage) {
        println!("{stage}");
        io::stdin().read_exact(&mut [0]).unwrap();
    }
}

// A blocked diagnostics pipe must not hold up the owner or its unwinding.
fn alert(message: &'static str) {
    use std::{
        io::Write,
        sync::{OnceLock, mpsc},
    };

    static ALERTS: OnceLock<mpsc::SyncSender<&'static str>> = OnceLock::new();
    let alerts = ALERTS.get_or_init(|| {
        let (send, recv) = mpsc::sync_channel(1);
        let _ = std::thread::Builder::new().spawn(move || {
            while let Ok(message) = recv.recv() {
                let _ = writeln!(std::io::stderr(), "{message}");
            }
        });
        send
    });
    let _ = alerts.try_send(message);
}

/// Install once at the process boundary, before starting any worker.
/// Panic payloads can contain request data and must not reach diagnostics.
pub fn install_panic_handler() {
    std::panic::set_hook(Box::new(|_| alert("envalley-hub: Internal error")));
}

/// Decode a strict UTF-8 JSON object without accepting positional arrays.
pub(crate) fn json_object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    let text = std::str::from_utf8(bytes).ok()?;
    if text.trim_ascii_start().as_bytes().first() != Some(&b'{') {
        return None;
    }
    serde_json::from_str(text).ok()
}

/// An omitted field is distinct from an explicit `null`.
pub(crate) fn present<'de, D: serde::Deserializer<'de>, T: serde::Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// Derived structs accept positional arrays too. Nested objects must be JSON
/// maps, retaining duplicate-field detection.
pub(crate) fn object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: serde::Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    deserializer.deserialize_map(Object(std::marker::PhantomData))
}

pub use access::{Hub, TargetControl};
pub use server::serve;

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

pub fn router(hub: &Hub) -> Router {
    let status = hub.status().clone();
    let mut routes = http::routes(hub)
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
            [
                (header::CONTENT_TYPE, mime),
                (header::CACHE_CONTROL, cache),
                (header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'"),
                (header::REFERRER_POLICY, "no-referrer"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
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
