use std::collections::BTreeSet;

use super::*;

#[tokio::test]
async fn each_private_route_advertises_its_methods_and_challenges_anonymous_reads() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    for (path, allowed) in [
        ("/session", "GET HEAD POST DELETE"),
        ("/me", "GET HEAD"),
        ("/me/password", "PUT"),
        ("/me/tokens", "GET HEAD POST"),
        ("/me/tokens/id", "DELETE"),
        ("/me/ssh-keys", "GET HEAD POST"),
        ("/me/ssh-keys/id", "DELETE"),
        ("/spaces", "GET HEAD"),
        ("/spaces/id", "GET HEAD"),
        ("/spaces/id/sites", "GET HEAD"),
        ("/spaces/id/sites/id/validate", "POST"),
        ("/admin/spaces", "GET HEAD POST"),
        ("/admin/spaces/id/access", "GET HEAD"),
        ("/admin/spaces/id/members", "POST"),
        ("/admin/spaces/id/members/id", "DELETE"),
        ("/admin/spaces/id/invitations", "POST"),
        ("/admin/spaces/id/invitations/id", "DELETE"),
        ("/admin/spaces/id/automations", "POST"),
        ("/admin/spaces/id/automations/id", "DELETE"),
        ("/invitations/accept", "POST"),
    ] {
        let path = &path.replace("/id", "/0123456789abcdef0123456789abcdef");
        let options = visitor.request("OPTIONS", path, Value::Null);
        let (headers, _) = visitor.send(options, 405).await;
        let actual: BTreeSet<_> = headers[header::ALLOW]
            .to_str()
            .unwrap()
            .split(',')
            .map(str::trim)
            .collect();
        assert_eq!(actual, allowed.split_whitespace().collect(), "{path}");
        if actual.contains("GET") {
            assert!(
                visitor.call("GET", path, Value::Null, 401).await["error"] == "unauthenticated"
            );
            visitor.call("HEAD", path, Value::Null, 401).await;
        }
    }
    hub.shutdown().await.unwrap();
}

struct Interrupted;

impl hyper::body::Body for Interrupted {
    type Data = hyper::body::Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::io::Result<hyper::body::Frame<Self::Data>>>> {
        std::task::Poll::Ready(Some(Err(std::io::ErrorKind::UnexpectedEof.into())))
    }
}

#[tokio::test]
async fn invalid_json_is_rejected_before_changing_state() {
    let store = Installation::new();
    let hub = store.start();
    let admin = Client::new(&hub).login("admin", &store.password).await;
    let path = "/admin/spaces";
    let create = || admin.request("POST", path, json!({"name":"Example"}));
    for raw in [
        r#"{"name":"one","name":"two"}"#,
        r#"{"name":"one","isAdmin":true}"#,
        r#"{"name":true}"#,
        r#"{"name":"one"} {}"#,
        r#"["one"]"#,
        "{}",
        "{",
    ] {
        let mut req = create();
        *req.body_mut() = Body::from(raw);
        assert!(admin.send(req, 400).await.1["error"] == "invalid_request");
    }
    for name in ["  ", "bad\nname", &"é".repeat(81)] {
        admin.call("POST", path, json!({"name":name}), 400).await;
    }
    let mut req = create();
    req.headers_mut()
        .insert(header::CONTENT_TYPE, "text/plain".parse().unwrap());
    admin.send(req, 415).await;
    let mut req = create();
    req.headers_mut().remove(header::CONTENT_TYPE);
    admin.send(req, 415).await;
    let padded = |size| {
        let mut req = create();
        *req.body_mut() = Body::from(format!("{:size$}", r#"{"name":"one"}"#));
        req
    };
    admin.send(padded(16 * 1024 + 1), 413).await;
    for method in ["GET", "HEAD", "DELETE"] {
        let mut req = admin.request(method, "/session", Value::Null);
        *req.body_mut() = Body::from(vec![0; 16 * 1024 + 1]);
        admin.send(req, 413).await;
    }
    let mut broken = create();
    *broken.body_mut() = Body::new(Interrupted);
    admin.send(broken, 400).await;
    assert!(admin.get(path).await == json!({"items":[]}));
    admin.send(padded(16 * 1024), 201).await;
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn guest_writes_require_one_matching_store_before_reading_the_body() {
    let previous = Installation::new();
    let old_hub = previous.start();
    let stale = Client::new(&old_hub);
    old_hub.shutdown().await.unwrap();

    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    assert!(stale.store_id != visitor.store_id);
    let admin = visitor.login("admin", &store.password).await;
    let team = admin.team("Example").await;
    let invitation = admin.invite(&team, "member", 1).await;
    let before = admin.access(&team).await;
    let password = secret();
    let accept = json!({"token":invite_code(&invitation),"password":password});
    for (path, data) in [
        (
            "/session",
            json!({"login":"admin","password":store.password}),
        ),
        ("/invitations/accept", accept.clone()),
    ] {
        let make = || visitor.request("POST", path, data.clone());
        let mut missing = make();
        missing.headers_mut().remove(STORE);
        let mut duplicate = make();
        let expected = duplicate.headers()[STORE].clone();
        duplicate.headers_mut().append(STORE, expected);
        let mut combined = make();
        let ids = format!("{}, {}", visitor.store_id, stale.store_id);
        combined.headers_mut().insert(STORE, ids.parse().unwrap());
        let mut malformed = make();
        malformed
            .headers_mut()
            .insert(STORE, header::HeaderValue::from_bytes(b"\x80").unwrap());
        let wrong = stale.request("POST", path, data.clone());
        let mut broken = stale.request("POST", &format!("{path}?a=1"), data);
        *broken.body_mut() = Body::new(Interrupted);
        for req in [missing, duplicate, combined, malformed, wrong, broken] {
            assert!(visitor.send(req, 403).await.1["error"] == "forbidden");
        }
    }
    assert!(admin.access(&team).await == before);
    assert_eq!(
        hub.access
            .call(false, |owner| Ok(owner.sessions.len()))
            .await,
        Ok(1)
    );
    let accepted = visitor.create("/invitations/accept", accept).await;
    assert!(accepted["login"] == "member" && accepted["spaceId"] == team);
    visitor.login("member", &password).await;
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn origin_host_and_browser_marker_are_each_required_before_mutations() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let admin = visitor.login("admin", &store.password).await;
    let team = admin.team("Example").await;
    let link = admin.invite(&team, "member", 1).await;
    let before = admin.access(&team).await;
    for (client, method, path, body) in [
        (
            &visitor,
            "POST",
            "/session",
            json!({"login":"admin","password":store.password}),
        ),
        (
            &visitor,
            "POST",
            "/invitations/accept",
            json!({"token":invite_code(&link),"password":secret()}),
        ),
        (&admin, "POST", "/admin/spaces", json!({"name":"Another"})),
        (&admin, "DELETE", "/session", Value::Null),
    ] {
        for (name, value) in [
            ("host", "localhost:9001"),
            ("origin", "http://localhost:9001"),
            ("origin", "null"),
            (MARKER, "0"),
        ] {
            let make = || client.request(method, path, body.clone());
            let mut absent = make();
            absent.headers_mut().remove(name);
            let mut wrong = make();
            wrong.headers_mut().insert(name, value.parse().unwrap());
            let mut duplicate = make();
            let original = duplicate.headers()[name].clone();
            duplicate.headers_mut().append(name, original);
            for req in [absent, wrong, duplicate] {
                assert!(client.send(req, 403).await.1["error"] == "forbidden");
            }
        }
    }
    assert!(admin.access(&team).await == before);
    assert_eq!(
        admin.get("/admin/spaces").await["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    for method in ["GET", "HEAD"] {
        for path in ["/session", "/spaces", "/me/tokens"] {
            let mut req = admin.request(method, path, Value::Null);
            req.headers_mut()
                .insert(header::ORIGIN, "http://localhost:9001".parse().unwrap());
            admin.send(req, 403).await;
        }
    }
    hub.shutdown().await.unwrap();
    let db = store.read_only();
    for action in ["sign_in", "accept_invitation", "create_team", "sign_out"] {
        let denied: i64 = db
            .query_one(
                "SELECT sum(CASE WHEN suppressed=0 THEN 1 ELSE suppressed END)
             FROM access_events WHERE action=? AND initiator='anonymous' AND reason='forbidden'",
                [action],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(denied, 12, "{action}");
    }
}

#[tokio::test]
async fn csrf_binds_private_reads_and_changes_to_one_session_even_for_the_same_actor() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let first = visitor.login("Admin", &store.password).await;
    let second = visitor.login("admin", &store.password).await;
    assert!(first.headers[CSRF] != second.headers[CSRF]);
    assert!(first.headers[header::COOKIE] != second.headers[header::COOKIE]);
    for (method, path) in [
        ("GET", "/me/tokens"),
        ("HEAD", "/spaces"),
        ("DELETE", "/session"),
    ] {
        let make = || first.request(method, path, Value::Null);
        let mut absent = make();
        absent.headers_mut().remove(CSRF);
        let mut stale = make();
        stale
            .headers_mut()
            .insert(CSRF, second.headers[CSRF].clone());
        let mut duplicate = make();
        duplicate
            .headers_mut()
            .append(CSRF, first.headers[CSRF].clone());
        for req in [absent, stale, duplicate] {
            let (_, error) = first.send(req, 403).await;
            assert!(method == "HEAD" || error["error"] == "stale_session");
        }
    }
    assert!(
        first
            .call(
                "POST",
                "/session",
                json!({"login":"admin","password":store.password}),
                409,
            )
            .await["error"]
            == "session_active"
    );
    first.get("/me/tokens").await;
    let logout = first.request("DELETE", "/session", Value::Null);
    let (headers, _) = first.send(logout, 204).await;
    first.check_cookie(&headers, true);
    for endpoint in ["/session", "/me", "/spaces", "/me/tokens"] {
        first.call("GET", endpoint, Value::Null, 401).await;
        second.get(endpoint).await;
    }
    hub.shutdown().await.unwrap();
}
