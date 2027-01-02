//! Exercise the real router, owner and SQLite store with independent HTTP clients.

use crate::{Hub, router, store::Store};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, header},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

mod browser;
mod credentials;
mod files;
mod passwords;
mod recovery;
mod sites;
mod spaces;
mod streams;

const ORIGIN: &str = "http://localhost:9000";
const CSRF: &str = "x-csrf-token";
const MARKER: &str = "x-envalley-request";
const STORE: &str = "x-envalley-store";

fn is_bearer_route(path: &str) -> bool {
    let segs: Vec<_> = path.split('/').collect();
    matches!(
        segs.as_slice(),
        ["", "api", "me"]
            | ["", "api", "spaces"]
            | ["", "api", "spaces", _]
            | ["", "api", "spaces", _, "sites"]
            | ["", "api", "spaces", _, "sites", _, "validate"]
            | [
                "",
                "api",
                "spaces",
                _,
                "environments",
                _,
                "files",
                "probe" | "list" | "read"
            ]
    )
}

fn secret() -> String {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).unwrap();
    URL_SAFE_NO_PAD.encode(bytes)
}

fn check_secret(value: &str) {
    assert!(
        URL_SAFE_NO_PAD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == 32)
    );
}

fn field<'a>(item: &'a Value, key: &str) -> &'a str {
    item[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing string field {key}"))
}

fn id(item: &Value) -> &str {
    let id = field(item, "id");
    assert!(
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    id
}

fn fields(item: &Value, keys: &[&str]) {
    assert_eq!(item.as_object().unwrap().len(), keys.len());
    for key in keys {
        assert!(item.get(key).is_some(), "missing field {key}");
    }
}

struct Installation {
    root: TempDir,
    password: String,
}

impl Installation {
    fn new() -> Self {
        Self::with_login("Admin")
    }

    fn with_login(login: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let password = secret();
        Store::init(&root.path().join("data"), login, &password).unwrap();
        Self { root, password }
    }

    fn start(&self) -> Hub {
        let store = Store::open(&self.root.path().join("data")).unwrap();
        Hub::start(store, ORIGIN).unwrap()
    }

    fn read_only(&self) -> Connection {
        Connection::open_with_flags(
            self.root.path().join("data/hub.sqlite3"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap()
    }
}

#[derive(Clone)]
struct Client {
    app: Router,
    store_id: String,
    cookie_name: String,
    headers: HeaderMap,
}

impl Client {
    fn new(hub: &Hub) -> Self {
        Self {
            app: router(hub),
            store_id: hub.status().store_id.clone(),
            cookie_name: format!("__Host-envalley-{}", hub.status().store_id),
            headers: HeaderMap::new(),
        }
    }

    fn bearer(&self, token: &str) -> Self {
        check_secret(token);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        Self {
            headers,
            ..self.clone()
        }
    }

    fn request(&self, method: &str, path: &str, data: Value) -> Request<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api{path}"))
            .header(header::HOST, "localhost:9000");
        request.headers_mut().unwrap().extend(self.headers.clone());
        if !matches!(method, "GET" | "HEAD") {
            request = request.header(header::ORIGIN, ORIGIN).header(MARKER, "1");
        }
        if method == "POST"
            && matches!(
                path.split('?').next(),
                Some("/session" | "/invitations/accept")
            )
        {
            request = request.header(STORE, self.store_id.as_str());
        }
        let request = request.extension(crate::server::ConnGate::new());
        if data.is_null() {
            request.body(Body::empty()).unwrap()
        } else {
            request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(data.to_string()))
                .unwrap()
        }
    }

    // Only the method, path and status are safe diagnostics. Keep credentials,
    // query strings and response bodies out of assertion failure output.
    async fn send(&self, request: Request<Body>, status: u16) -> (HeaderMap, Value) {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let response = self.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), status, "{method} {path}");
        let (parts, body) = response.into_parts();
        let headers = parts.headers;
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
        if status == 401 {
            let challenge = if is_bearer_route(&path) {
                "Bearer"
            } else {
                "Session realm=\"Envalley\""
            };
            assert_eq!(
                headers[header::WWW_AUTHENTICATE],
                challenge,
                "{method} {path}"
            );
        }
        let changes_cookie = matches!(
            (method.as_str(), path.as_str(), status),
            ("POST", "/api/session", 200)
                | ("DELETE", "/api/session", 204)
                | ("PUT", "/api/me/password", 204)
        );
        assert_eq!(
            headers.get_all(header::SET_COOKIE).iter().count(),
            usize::from(changes_cookie)
        );
        if status != 204 {
            assert_eq!(headers[header::CONTENT_TYPE], "application/json");
        }
        let bytes = to_bytes(body, usize::MAX).await.unwrap();
        let value = if status == 204 || method == "HEAD" {
            assert!(bytes.is_empty());
            Value::Null
        } else {
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            if status >= 400 {
                fields(&value, &["error"]);
                let code = field(&value, "error");
                let known = match status {
                    400 => matches!(
                        code,
                        "invalid_request" | "invalid_invitation" | "ambiguous_credentials"
                    ),
                    401 => matches!(code, "unauthenticated" | "invalid_credentials"),
                    403 => matches!(
                        code,
                        "forbidden" | "stale_session" | "invalid_password" | "path_forbidden"
                    ),
                    404 => matches!(code, "not_found" | "path_not_found"),
                    405 => code == "method_not_allowed",
                    409 => matches!(
                        code,
                        "conflict"
                            | "session_active"
                            | "stale_access"
                            | "account_exists"
                            | "login_reserved"
                            | "already_member"
                            | "release_changed"
                            | "key_unavailable"
                            | "stale_target"
                            | "source_changed"
                    ),
                    413 => code == "payload_too_large",
                    415 => code == "unsupported_media_type",
                    422 => matches!(code, "unsupported_path" | "directory_too_large"),
                    429 => code == "rate_limited",
                    502 => code == "source_failed",
                    503 => matches!(code, "unavailable" | "files_unavailable"),
                    504 => code == "source_timeout",
                    _ => false,
                };
                assert!(known, "unexpected error code for {method} {path}");
            }
            value
        };
        (headers, value)
    }

    async fn call(&self, method: &str, path: &str, data: Value, status: u16) -> Value {
        self.send(self.request(method, path, data), status).await.1
    }

    async fn get(&self, path: &str) -> Value {
        self.call("GET", path, Value::Null, 200).await
    }

    async fn create(&self, path: &str, data: Value) -> Value {
        self.call("POST", path, data, 201).await
    }

    async fn delete(&self, path: &str) {
        self.call("DELETE", path, Value::Null, 204).await;
    }

    async fn login(&self, login: &str, password: &str) -> Self {
        let request = self.request(
            "POST",
            "/session",
            json!({ "login": login, "password": password }),
        );
        let (headers, snapshot) = self.send(request, 200).await;
        fields(
            &snapshot,
            &[
                "storeId",
                "actorId",
                "login",
                "isAdmin",
                "csrfToken",
                "expiresAt",
            ],
        );
        assert!(snapshot["storeId"] == self.store_id);
        assert!(snapshot["login"] == login.to_ascii_lowercase());
        assert!(field(&snapshot, "expiresAt").ends_with('Z'));
        let csrf = field(&snapshot, "csrfToken");
        check_secret(csrf);
        let cookie = self.check_cookie(&headers, false);
        let mut client = self.clone();
        client
            .headers
            .insert(header::COOKIE, cookie.parse().unwrap());
        assert!(client.get("/session").await == snapshot);
        client.headers.insert(CSRF, csrf.parse().unwrap());
        assert!(client.get("/me").await == json!({"actorId":snapshot["actorId"],"kind":"human"}));
        client
    }

    fn check_cookie<'a>(&self, headers: &'a HeaderMap, cleared: bool) -> &'a str {
        let mut fields = headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .map(str::trim);
        let cookie = fields.next().unwrap();
        let attrs = fields.collect::<Vec<_>>();
        let (name, value) = cookie.split_once('=').unwrap();
        assert!(name == self.cookie_name);
        for attr in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"] {
            assert!(attrs.contains(&attr), "missing cookie attribute {attr}");
        }
        assert!(
            !attrs
                .iter()
                .any(|a| a.to_ascii_lowercase().starts_with("domain="))
        );
        let age: u64 = attrs
            .iter()
            .find_map(|s| s.strip_prefix("Max-Age="))
            .unwrap()
            .parse()
            .unwrap();
        if cleared {
            assert_eq!(age, 0);
        } else {
            assert!((1..=43200).contains(&age));
            check_secret(value);
        }
        cookie
    }

    async fn team(&self, name: &str) -> String {
        let space = self.create("/admin/spaces", json!({ "name": name })).await;
        fields(&space, &["id", "kind", "name"]);
        assert!(space["kind"] == "shared" && space["name"] == name.trim());
        id(&space).to_owned()
    }

    async fn access(&self, team: &str) -> Value {
        let record = self.get(&format!("/admin/spaces/{team}/access")).await;
        fields(
            &record,
            &["revision", "members", "invitations", "automations"],
        );
        for member in record["members"].as_array().unwrap() {
            fields(member, &["membershipId", "actorId", "login"]);
        }
        record
    }

    async fn invite(&self, team: &str, login: &str, revision: u64) -> Value {
        let invitation = self
            .create(
                &format!("/admin/spaces/{team}/invitations"),
                json!({ "login": login, "revision": revision }),
            )
            .await;
        fields(&invitation, &["id", "login", "expiresAt", "inviteUrl"]);
        assert!(invitation["login"] == login.to_ascii_lowercase());
        assert!(field(&invitation, "expiresAt").ends_with('Z'));
        check_secret(invite_code(&invitation));
        invitation
    }

    async fn issue(&self, space: &Value, name: &str) -> Value {
        let token = self
            .create(
                "/me/tokens",
                json!({
                    "name": name, "spaceId": id(space), "membershipId": space["membershipId"]
                }),
            )
            .await;
        fields(&token, &["id", "name", "spaceId", "createdAt", "token"]);
        assert!(token["spaceId"] == id(space) && token["name"] == name.trim());
        assert!(field(&token, "createdAt").ends_with('Z'));
        check_secret(field(&token, "token"));
        token
    }
}

fn invite_code(invitation: &Value) -> &str {
    field(invitation, "inviteUrl")
        .strip_prefix(&format!("{ORIGIN}/#invite="))
        .unwrap()
}

use super::{
    clock::{Clock, Time},
    contract::Credentials,
};
use crate::security::Purpose;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

struct Manual(Arc<Mutex<Time>>);

impl Manual {
    fn advance(&self, utc: i64, boot: u64) {
        let mut now = self.0.lock().unwrap();
        now.utc += utc;
        now.boot += Duration::from_secs(boot);
    }
}

impl Installation {
    fn timed(&self) -> (Hub, Manual) {
        let clock = Manual(Arc::new(Mutex::new(Time {
            utc: crate::security::now(),
            boot: Duration::ZERO,
        })));
        let store = Store::open(&self.root.path().join("data")).unwrap();
        let hub = Hub::start_at(
            store,
            ORIGIN,
            Clock {
                controlled: Some(clock.0.clone()),
            },
        )
        .unwrap();
        (hub, clock)
    }
}

impl Client {
    fn credentials(&self) -> Credentials {
        if let Some(bearer) = self.headers.get(header::AUTHORIZATION) {
            let value = bearer.to_str().unwrap().strip_prefix("Bearer ").unwrap();
            Credentials::Bearer {
                personal: Purpose::Personal.digest(value).unwrap(),
                automation: Purpose::Automation.digest(value).unwrap(),
            }
        } else {
            Credentials::Browser {
                session: self.headers.get(header::COOKIE).map(|h| {
                    Purpose::Session
                        .digest(h.to_str().unwrap().split_once('=').unwrap().1)
                        .unwrap()
                }),
                csrf: self
                    .headers
                    .get(CSRF)
                    .map(|h| h.to_str().unwrap().to_owned()),
            }
        }
    }
}

pub(super) struct Pause {
    ready: tokio::sync::oneshot::Sender<()>,
    resume: std::sync::mpsc::Receiver<()>,
}

impl Pause {
    pub(super) fn wait(self) {
        self.ready.send(()).unwrap();
        self.resume.recv_timeout(Duration::from_secs(10)).unwrap();
    }
}

async fn paused(
    hub: &Hub,
    client: &Client,
    method: &str,
    path: &str,
    data: Value,
    status: u16,
) -> (std::sync::mpsc::Sender<()>, tokio::task::JoinHandle<Value>) {
    let (release, resume) = std::sync::mpsc::channel();
    let (ready, point) = tokio::sync::oneshot::channel();
    hub.access
        .pauses
        .lock()
        .unwrap()
        .push_back(Pause { ready, resume });
    let request = client.request(method, path, data);
    let client = client.clone();
    let task = tokio::spawn(async move { client.send(request, status).await.1 });
    tokio::time::timeout(Duration::from_secs(5), point)
        .await
        .unwrap()
        .unwrap();
    (release, task)
}
