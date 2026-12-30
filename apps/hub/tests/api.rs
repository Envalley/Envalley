use std::{fs, os::unix::fs::symlink};

use app_hub::{Hub, Status, router, store::Store};
use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
};
use serde_json::{Value, json};
use tower::ServiceExt;

fn example() -> Value {
    serde_json::from_str(include_str!("../../../fixtures/status.json")).unwrap()
}

fn installation() -> (tempfile::TempDir, Hub) {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("store");
    let mut password = [0; 32];
    getrandom::fill(&mut password).unwrap();
    Store::init(&dir, "admin", &format!("{password:x?}")).unwrap();
    let hub = Hub::start(Store::open(&dir).unwrap(), "http://localhost:9000").unwrap();
    (root, hub)
}

#[test]
fn status_wire_format() {
    let status = Status {
        store_id: "0123456789abcdef0123456789abcdef".into(),
        run_id: "fedcba9876543210fedcba9876543210".into(),
    };
    assert_eq!(serde_json::to_value(status).unwrap(), example());
}

async fn request(
    hub: &Hub,
    method: &str,
    path: &str,
    expected: StatusCode,
) -> (HeaderMap, Vec<u8>) {
    let response = router(hub)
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
    if expected == StatusCode::METHOD_NOT_ALLOWED
        && (path == "/api/status" || !path.starts_with("/api/"))
    {
        assert_eq!(parts.headers[header::ALLOW], "GET, HEAD");
    }
    (
        parts.headers,
        to_bytes(body, usize::MAX).await.unwrap().to_vec(),
    )
}

#[tokio::test]
async fn api_responses_are_json_and_never_cached() {
    let (_root, hub) = installation();
    for (method, path, code, body) in [
        (
            "GET",
            "/api/status",
            StatusCode::OK,
            serde_json::to_value(hub.status()).unwrap(),
        ),
        (
            "GET",
            "/api/status?foo",
            StatusCode::OK,
            serde_json::to_value(hub.status()).unwrap(),
        ),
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
        let (headers, bytes) = request(&hub, method, path, code).await;
        assert_eq!(headers[header::CONTENT_TYPE], "application/json");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), body);
        if method == "GET" {
            let (head, bytes) = request(&hub, "HEAD", path, code).await;
            assert_eq!(head, headers);
            assert!(bytes.is_empty());
        }
    }
}

#[path = "../build/assets.rs"]
mod assets;

#[tokio::test]
async fn embedded_page_and_assets_match_the_web_build_byte_for_byte() {
    let (_root, hub) = installation();
    let root = std::path::Path::new("../web/dist");
    let mut entries: Vec<_> = root
        .read_dir()
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    entries.sort();
    assert_eq!(entries, ["assets", "index.html"]);
    let html = fs::read_to_string(root.join("index.html")).unwrap();
    let mut files = vec![("/".to_owned(), "text/html; charset=utf-8")];
    for entry in fs::read_dir(root.join("assets")).unwrap() {
        let path = entry.unwrap().path();
        let url = format!("/assets/{}", path.file_name().unwrap().to_str().unwrap());
        let mime = match path.extension().unwrap().to_str().unwrap() {
            "js" => "text/javascript",
            "css" => "text/css",
            _ => panic!("unexpected asset {url}"),
        };
        assert!(html.contains(&url), "{url}");
        files.push((url, mime));
    }
    assert!(files.iter().any(|(_, mime)| *mime == "text/javascript"));
    assert!(files.iter().any(|(_, mime)| *mime == "text/css"));
    for (url, mime) in files {
        let (headers, bytes) = request(&hub, "GET", &format!("{url}?v=1"), StatusCode::OK).await;
        assert_eq!(headers[header::CONTENT_TYPE], mime);
        assert_eq!(
            headers[header::CONTENT_SECURITY_POLICY],
            "frame-ancestors 'none'"
        );
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        let (path, cache) = if url == "/" {
            ("index.html", "no-store")
        } else {
            (&url[1..], "public, max-age=31536000, immutable")
        };
        assert_eq!(headers[header::CACHE_CONTROL], cache);
        let expected = fs::read(root.join(path)).unwrap();
        assert!(
            bytes == expected,
            "embedded asset {path} mismatch (got {} bytes, expected {} bytes)",
            bytes.len(),
            expected.len()
        );
        let (head, bytes) = request(&hub, "HEAD", &url, StatusCode::OK).await;
        assert_eq!(head, headers);
        assert!(bytes.is_empty());
        request(&hub, "POST", &url, StatusCode::METHOD_NOT_ALLOWED).await;
    }
}

#[tokio::test]
async fn web_paths_are_exact_with_no_disk_or_shell_fallback() {
    let (_root, hub) = installation();
    for url in [
        "/index.html",
        "/other",
        "/assets/missing.js",
        "/assets/",
        "/Cargo.toml",
        "/assets/../index.html",
        "/.local-data/hub.sqlite3",
        "/src/main.tsx",
    ] {
        let (headers, bytes) = request(&hub, "GET", url, StatusCode::NOT_FOUND).await;
        assert!(bytes.is_empty());
        let (head, bytes) = request(&hub, "HEAD", url, StatusCode::NOT_FOUND).await;
        assert_eq!(headers, head);
        assert!(bytes.is_empty());
    }
}

const SCRIPT: &str = "<script src='/assets/index-12345678.js'></script>";
const STYLES: &str = "<link href='/assets/index-abcdefgh.css' rel='stylesheet'>";

fn web_bundle() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("assets")).unwrap();
    fs::write(root.join("assets/index-12345678.js"), "example").unwrap();
    fs::write(root.join("assets/index-abcdefgh.css"), "body {}").unwrap();
    fs::write(root.join("index.html"), format!("{SCRIPT}\n{STYLES}")).unwrap();
    assert_eq!(assets::collect(root).unwrap().len(), 2);
    dir
}

#[test]
fn embedding_requires_the_entry_and_both_resource_types() {
    let dir = web_bundle();
    let root = dir.path();
    let entry = root.join("index.html");
    fs::remove_file(&entry).unwrap();
    assert!(assets::collect(root).unwrap_err().contains("index.html"));
    for (only, missing) in [
        (SCRIPT, "index-abcdefgh.css"),
        (STYLES, "index-12345678.js"),
    ] {
        let path = root.join("assets").join(missing);
        let contents = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&entry, only).unwrap();
        assert_eq!(
            assets::collect(root).unwrap_err(),
            "index.html must reference JavaScript and CSS"
        );
        fs::write(path, contents).unwrap();
    }
    fs::write(&entry, format!("{SCRIPT}\n{STYLES}")).unwrap();
    fs::remove_file(root.join("assets/index-abcdefgh.css")).unwrap();
    let error = assets::collect(root).unwrap_err();
    assert!(
        error.starts_with("Cannot inspect ") && error.contains("index-abcdefgh.css"),
        "{error}"
    );
}

#[test]
fn embedding_rejects_forbidden_links_on_a_complete_page() {
    let dir = web_bundle();
    let root = dir.path();
    for (url, reason) in [
        ("/assets/../index.html", "Invalid Web asset name"),
        (
            "https://example.org/index-12345678.js",
            "Expected a local Web asset",
        ),
        ("/assets/index-12345678.map", "Unexpected Web resource"),
    ] {
        if url.ends_with(".map") {
            fs::write(root.join(&url[1..]), "{}").unwrap();
        }
        let html = format!("{SCRIPT}\n{STYLES}\n<script src='{url}'></script>");
        fs::write(root.join("index.html"), html).unwrap();
        assert_eq!(
            assets::collect(root).unwrap_err(),
            format!("{reason}: {url}")
        );
    }
}

#[test]
fn embedding_rejects_unlinked_files_in_both_output_directories() {
    let dir = web_bundle();
    let root = dir.path();
    let public = root.join("mark.svg");
    fs::write(&public, "<svg/>").unwrap();
    assert!(assets::collect(root).unwrap_err().contains("mark.svg"));
    fs::remove_file(public).unwrap();

    fs::write(
        root.join("assets/index-12345678.js"),
        "import('./extra-87654321.js')",
    )
    .unwrap();
    fs::write(root.join("assets/extra-87654321.js"), "export default 1").unwrap();
    let error = assets::collect(root).unwrap_err();
    assert!(error.contains("not linked from index.html"), "{error}");
}

#[test]
fn embedding_requires_nonempty_regular_files_without_links() {
    let dir = web_bundle();
    let root = dir.path();
    let js = root.join("assets/index-12345678.js");
    let css = root.join("assets/index-abcdefgh.css");
    for file in [&root.join("index.html"), &css, &js] {
        let alias = root.join("alias");
        fs::hard_link(file, &alias).unwrap();
        let error = assets::collect(root).unwrap_err();
        assert!(error.contains("one link"), "{error}");
        fs::remove_file(alias).unwrap();
    }
    fs::write(&js, "").unwrap();
    assert!(assets::collect(root).unwrap_err().contains("nonempty"));
    fs::remove_file(&js).unwrap();
    assert!(
        assets::collect(root)
            .unwrap_err()
            .contains("Cannot inspect")
    );
    symlink(&css, &js).unwrap();
    assert!(assets::collect(root).unwrap_err().contains("regular file"));
}
