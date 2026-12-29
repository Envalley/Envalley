use app_hub::{Status, router};
use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
};
use serde_json::{Value, json};
use tower::ServiceExt;

fn example() -> Value {
    serde_json::from_str(include_str!("../../../fixtures/status.json")).unwrap()
}

async fn request(method: &str, path: &str, expected: StatusCode) -> (HeaderMap, Vec<u8>) {
    let status = Status {
        store_id: "0123456789abcdef0123456789abcdef".into(),
        run_id: "fedcba9876543210fedcba9876543210".into(),
    };
    let response = router(status)
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::ACCEPT, "text/html")
                .header(header::ORIGIN, "http://localhost:9000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), expected, "{method} {path}");
    let (parts, body) = response.into_parts();
    assert!(
        !parts
            .headers
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );
    if expected == StatusCode::METHOD_NOT_ALLOWED {
        assert_eq!(parts.headers[header::ALLOW], "GET, HEAD");
    }
    (
        parts.headers,
        to_bytes(body, usize::MAX).await.unwrap().to_vec(),
    )
}

#[tokio::test]
async fn api_responses_are_json_and_never_cached() {
    for (method, path, code, body) in [
        ("GET", "/api/status", StatusCode::OK, example()),
        ("GET", "/api/status?foo", StatusCode::OK, example()),
        (
            "GET",
            "/api",
            StatusCode::NOT_FOUND,
            json!({"error":"not_found"}),
        ),
        (
            "GET",
            "/api/",
            StatusCode::NOT_FOUND,
            json!({"error":"not_found"}),
        ),
        (
            "GET",
            "/api/status/",
            StatusCode::NOT_FOUND,
            json!({"error":"not_found"}),
        ),
        (
            "POST",
            "/api/missing",
            StatusCode::NOT_FOUND,
            json!({"error":"not_found"}),
        ),
        (
            "POST",
            "/api/status",
            StatusCode::METHOD_NOT_ALLOWED,
            json!({"error":"method_not_allowed"}),
        ),
        (
            "OPTIONS",
            "/api/status",
            StatusCode::METHOD_NOT_ALLOWED,
            json!({"error":"method_not_allowed"}),
        ),
    ] {
        let (headers, bytes) = request(method, path, code).await;
        assert_eq!(headers[header::CONTENT_TYPE], "application/json");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), body);
        if method == "GET" {
            let (head, bytes) = request("HEAD", path, code).await;
            assert_eq!(head, headers);
            assert!(bytes.is_empty());
        }
    }
}
