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

#[path = "../build/assets.rs"]
mod assets;

#[tokio::test]
async fn embedded_page_and_assets_match_the_web_build_byte_for_byte() {
    let root = std::path::Path::new("../web/dist");
    let mut entries: Vec<_> = root
        .read_dir()
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    entries.sort();
    assert_eq!(entries, ["assets", "index.html"]);
    let html = std::fs::read_to_string(root.join("index.html")).unwrap();
    let mut files = vec![("/".to_owned(), "text/html; charset=utf-8")];
    for entry in std::fs::read_dir(root.join("assets")).unwrap() {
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
        let (headers, bytes) = request("GET", &format!("{url}?v=1"), StatusCode::OK).await;
        assert_eq!(headers[header::CONTENT_TYPE], mime);
        let (path, cache) = if url == "/" {
            ("index.html", "no-store")
        } else {
            (&url[1..], "public, max-age=31536000, immutable")
        };
        assert_eq!(headers[header::CACHE_CONTROL], cache);
        assert_eq!(bytes, std::fs::read(root.join(path)).unwrap());
        let (head, bytes) = request("HEAD", &url, StatusCode::OK).await;
        assert_eq!(head, headers);
        assert!(bytes.is_empty());
        request("POST", &url, StatusCode::METHOD_NOT_ALLOWED).await;
    }
}

#[tokio::test]
async fn web_paths_are_exact_with_no_disk_or_shell_fallback() {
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
        let (headers, bytes) = request("GET", url, StatusCode::NOT_FOUND).await;
        assert!(bytes.is_empty());
        let (head, bytes) = request("HEAD", url, StatusCode::NOT_FOUND).await;
        assert_eq!(headers, head);
        assert!(bytes.is_empty());
    }
}

#[test]
fn only_complete_local_resources_can_be_embedded() {
    use std::{fs, os::unix::fs::symlink};

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let index = root.join("index.html");
    let js = root.join("assets/index-12345678.js");
    let css = root.join("assets/index-abcdefgh.css");
    let script = "<script src='/assets/index-12345678.js'></script>";
    let styles = "<link href='/assets/index-abcdefgh.css' rel='stylesheet'>";
    let html = format!("{script}\n{styles}");
    fs::create_dir(root.join("assets")).unwrap();
    fs::write(&js, "example").unwrap();
    fs::write(&css, "body {}").unwrap();
    assert!(assets::collect(root).is_err());
    fs::write(&index, &html).unwrap();
    assert_eq!(assets::collect(root).unwrap().len(), 2);

    for (only, missing) in [(script, &css), (styles, &js)] {
        let contents = fs::read(missing).unwrap();
        fs::remove_file(missing).unwrap();
        fs::write(&index, only).unwrap();
        assert_eq!(
            assets::collect(root).unwrap_err(),
            "index.html must reference JavaScript and CSS"
        );
        fs::write(missing, contents).unwrap();
    }
    fs::write(&index, &html).unwrap();
    let public = root.join("mark.svg");
    fs::write(&public, "<svg/>").unwrap();
    let error = assets::collect(root).unwrap_err();
    assert!(error.contains("mark.svg"), "{error}");
    fs::remove_file(public).unwrap();

    let extra = root.join("assets/extra-87654321.js");
    fs::write(&js, "import('./extra-87654321.js')").unwrap();
    fs::write(&extra, "export default 1").unwrap();
    let error = assets::collect(root).unwrap_err();
    assert!(error.contains("not linked from index.html"), "{error}");
    fs::remove_file(extra).unwrap();
    fs::write(&js, "example").unwrap();

    fs::write(
        &index,
        html.replace("index-abcdefgh.css", "index-87654321.css"),
    )
    .unwrap();
    let error = assets::collect(root).unwrap_err();
    assert!(
        error.starts_with("Cannot inspect ") && error.contains("index-87654321.css"),
        "{error}"
    );
    for bad in [
        html.replace("index-12345678.js", "../index.html"),
        html.replace("/assets/", "https://example.org/"),
        html.replace("index-12345678.js", "index-12345678.js.map"),
    ] {
        fs::write(&index, bad).unwrap();
        assert!(assets::collect(root).is_err());
    }
    fs::write(&index, &html).unwrap();
    for file in [&index, &css, &js] {
        let alias = root.join("alias");
        fs::hard_link(file, &alias).unwrap();
        let error = assets::collect(root).unwrap_err();
        assert!(error.contains("one link"), "{error}");
        fs::remove_file(alias).unwrap();
    }
    fs::write(&js, "").unwrap();
    assert!(assets::collect(root).is_err());
    fs::remove_file(&js).unwrap();
    assert!(assets::collect(root).is_err());
    symlink(&css, &js).unwrap();
    assert!(assets::collect(root).is_err());
}
