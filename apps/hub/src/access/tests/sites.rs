use super::*;
use std::{
    fs::{self, DirBuilder, Permissions},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener, UnixStream},
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(2);

async fn info(listener: &UnixListener) -> UnixStream {
    timeout(LIMIT, async {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(conn.read_u8().await.unwrap());
        }
        assert!(bytes.starts_with(b"GET /v1.53/info HTTP/1.1\r\n"));
        conn
    })
    .await
    .unwrap()
}

async fn answer(conn: &mut UnixStream, engine: &str) {
    let body = json!({"ID":engine,"OSType":"linux","Architecture":"x86_64","NCPU":2,
        "MemTotal":2147483648u64,"CpuCfsPeriod":true,"CpuCfsQuota":true,
        "MemoryLimit":true,"Name":"synthetic-private-marker"})
    .to_string();
    conn.write_all(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
}

async fn complete_info(engine: &UnixListener, name: &str) {
    let mut socket = info(engine).await;
    answer(&mut socket, name).await;
    assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
}

async fn register(store: &Installation, space: &str, profile: &str) -> (String, UnixListener) {
    let dir = store.root.path().join("data");
    let socket = store.root.path().join(profile);
    let listener = UnixListener::bind(&socket).unwrap();
    let files = dir.join("connections").join(profile);
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&files)
        .unwrap();
    let file = files.join("connection.json");
    fs::write(
        &file,
        json!({"transport":"unix","socket":socket,"guestRouteProvided":true,
        "expectedEngineId":profile})
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
    let body = json!({"spaceId":space,"profile":profile,"name":"Build","placement":"external"})
        .to_string();
    let (result, ()) = tokio::join!(Store::register_site(&dir, body.as_bytes()), async {
        answer(&mut info(&listener).await, profile).await
    });
    result.unwrap();
    let id = store
        .read_only()
        .query_one("SELECT id FROM sites WHERE profile=?", [profile], |row| {
            row.get(0)
        })
        .unwrap();
    (id, listener)
}

#[tokio::test]
async fn shutdown_cancels_engine_io_even_without_another_server_poll() {
    let store = Installation::new();
    let dir = store.root.path().join("data");
    let space: String = store
        .read_only()
        .query_one("SELECT id FROM spaces", [], |row| row.get(0))
        .unwrap();
    let (_, engine) = register(&store, &space, "engine").await;
    for mode in ["shutdown", "lost", "dropped", "startup_error"] {
        let hub = store.start();
        let access = hub.access.clone();
        let mut conn = info(&engine).await;
        let closed = async {
            let n = timeout(LIMIT, conn.read(&mut [0])).await.unwrap().unwrap();
            assert_eq!(n, 0);
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        if mode == "shutdown" {
            hub.stop();
            closed.await;
            assert!(Store::open(&dir).is_err());
            hub.shutdown().await.unwrap();
        } else {
            let server = crate::serve(listener, router(&hub), hub, std::future::pending(), || {
                if mode == "startup_error" {
                    anyhow::bail!("startup failed")
                }
                Ok(())
            });
            let mut server = Box::pin(server);
            if mode == "startup_error" {
                assert!(server.await.is_err());
                closed.await;
            } else {
                tokio::select! {
                    biased;
                    result=&mut server=>panic!("unexpected server exit: {result:?}"),
                    _=tokio::task::yield_now()=>{},
                }
                if mode == "lost" {
                    let result = access
                        .call(false, |_| -> super::super::contract::Result<()> {
                            panic!("simulate owner loss")
                        })
                        .await;
                    assert!(result.is_err());
                    closed.await;
                    assert!(Store::open(&dir).is_err());
                    assert!(server.await.is_err());
                } else {
                    drop(server);
                    closed.await;
                }
            }
        }
        Store::open(&dir).unwrap();
    }
    let count: i64 = store
        .read_only()
        .query_one("SELECT count(*) FROM access_events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);
}

fn validation(list: &Value) -> Value {
    let mut body =
        json!({"releaseId":list["release"]["releaseId"],"presetId":null,"parameters":{}});
    if let Some(id) = list.get("membershipId") {
        body["membershipId"] = id.clone()
    }
    body
}

#[tokio::test]
async fn validation_checks_exact_scope_and_current_membership_without_polling() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let admin = visitor.login("admin", &store.password).await;
    let team = admin.team("Studio").await;
    let personal = id(&admin.get("/spaces").await["items"][0]).to_owned();
    let invite = admin.invite(&team, "member", 1).await;
    let password = secret();
    visitor
        .create(
            "/invitations/accept",
            json!({"token":invite_code(&invite),"password":password}),
        )
        .await;
    let automation = admin
        .create(
            &format!("/admin/spaces/{team}/automations"),
            json!({"name":"Job","revision":3}),
        )
        .await;
    hub.shutdown().await.unwrap();

    let (a, first) = register(&store, &team, "first").await;
    let (b, second) = register(&store, &team, "second").await;
    let (p, private) = register(&store, &personal, "private").await;
    let (mut hub, clock) = store.timed();
    // Complete one cycle on two sites and freeze the third while pending.
    // The test clock controls freshness, not the collector's I/O deadlines.
    timeout(LIMIT, async {
        let mut hanging = info(&second).await;
        complete_info(&first, "first").await;
        complete_info(&private, "private").await;
        hub.freeze_sites();
        assert_eq!(hanging.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();

    let visitor = Client::new(&hub);
    let admin = visitor.login("admin", &store.password).await;
    let member = visitor.login("member", &password).await;
    let token = member
        .issue(&member.get(&format!("/spaces/{team}")).await, "check")
        .await;
    let client = visitor.bearer(field(&token, "token"));
    let machine = visitor.bearer(field(&automation, "token"));
    let list = format!("/spaces/{team}/sites");
    let path = format!("{list}/{a}/validate");
    let mine = format!("/spaces/{personal}/sites");
    let other = format!("{mine}/{p}/validate");
    let hidden = format!("{list}/{p}/validate");
    let absent = format!("{list}/{}/validate", "a".repeat(32));
    let mine_list = admin.get(&mine).await;
    assert_eq!(mine_list["items"][0]["id"], p);
    visitor
        .call("POST", &path, validation(&mine_list), 401)
        .await;
    let mut expected = vec![a.as_str(), b.as_str()];
    expected.sort();
    for (actor, browser) in [
        (&admin, true),
        (&member, true),
        (&client, false),
        (&machine, false),
    ] {
        let data = actor.get(&list).await;
        assert_eq!(data.get("membershipId").is_some(), browser);
        assert!(data["spaceId"] == team && data["runId"] == hub.status().run_id);
        let items = data["items"].as_array().unwrap();
        assert_eq!(items.iter().map(id).collect::<Vec<_>>(), expected);
        assert!(!data.to_string().contains("synthetic-private-marker"));
        assert!(!data.to_string().contains(&p));
        let body = validation(&data);
        actor.call("HEAD", &list, Value::Null, 200).await;
        let success = actor.call("POST", &path, body.clone(), 200).await;
        assert_eq!(success["compatible"], true);
        assert_eq!(success["sequence"], 1);
        assert_eq!(success["membershipId"], data["membershipId"]);
        let pending = actor
            .call("POST", &format!("{list}/{b}/validate"), body.clone(), 200)
            .await;
        assert!(pending["compatible"] == false && pending["blockers"] == json!(["pending"]));
        for target in [&hidden, &absent] {
            let mut invalid = body.clone();
            invalid["releaseId"] = json!(format!("sha256:{}", "e".repeat(64)));
            assert_eq!(
                actor.call("POST", target, invalid, 404).await,
                json!({"error":"not_found"})
            );
        }
    }
    for actor in [&member, &client, &machine] {
        actor.call("GET", &mine, Value::Null, 404).await;
        actor
            .call("POST", &other, validation(&mine_list), 404)
            .await;
    }
    client
        .call(
            "POST",
            &format!("{mine}/{}/validate", "a".repeat(32)),
            validation(&client.get(&list).await),
            404,
        )
        .await;
    client
        .call(
            "GET",
            &format!("/spaces/{}/sites", "c".repeat(32)),
            Value::Null,
            404,
        )
        .await;
    client
        .call(
            "POST",
            &format!(
                "/spaces/{}/sites/{}/validate",
                "c".repeat(32),
                "a".repeat(32)
            ),
            validation(&client.get(&list).await),
            404,
        )
        .await;
    client
        .call(
            "POST",
            "/spaces/not-hex/sites/not-hex/validate",
            validation(&client.get(&list).await),
            404,
        )
        .await;
    let old = member.get(&list).await;
    let body = validation(&old);
    let validation_api = validation(&client.get(&list).await);
    for marker in ["origin", MARKER] {
        let mut req = client.request("POST", &path, validation_api.clone());
        req.headers_mut().remove(marker);
        client.send(req, 403).await;
    }
    let mut req = member.request("POST", &path, body.clone());
    req.headers_mut().remove(CSRF);
    assert_eq!(member.send(req, 403).await.1["error"], "stale_session");
    let mut mixed = member.request("POST", &path, body.clone());
    mixed.headers_mut().insert(
        header::AUTHORIZATION,
        client.headers[header::AUTHORIZATION].clone(),
    );
    assert_eq!(
        member.send(mixed, 400).await.1["error"],
        "ambiguous_credentials"
    );
    member
        .call("POST", &path, validation_api.clone(), 400)
        .await;
    for bad_id in ["wrong".to_owned(), "A".repeat(32)] {
        let mut malformed = body.clone();
        malformed["membershipId"] = json!(bad_id);
        assert_eq!(
            member.call("POST", &path, malformed, 400).await["error"],
            "invalid_request"
        );
    }
    client.call("POST", &path, body.clone(), 400).await;
    // Changes in the public clock do not refresh old observations.
    clock.advance(-100, 45);
    let stale = member.call("POST", &path, body.clone(), 200).await;
    assert!(
        stale["compatible"] == false
            && stale["sequence"] == 1
            && stale["blockers"] == json!(["stale"])
    );
    let items = member.get(&list).await;
    let card = items["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| id(item) == a)
        .unwrap();
    assert_eq!(card["state"], "stale");
    assert_eq!(card["snapshot"]["ageMs"], 45000);
    let membership = field(&old, "membershipId");
    let members = format!("/admin/spaces/{team}/members");
    timeout(LIMIT, admin.delete(&format!("{members}/{membership}")))
        .await
        .unwrap();
    member.call("GET", &list, Value::Null, 404).await;
    client.call("GET", &list, Value::Null, 401).await;
    client
        .call("POST", &path, validation_api.clone(), 401)
        .await;
    machine.get(&list).await;
    admin
        .create(&members, json!({"login":"member","revision":5}))
        .await;
    member.call("POST", &path, body, 404).await;
    let new = member.get(&list).await;
    assert_ne!(new["membershipId"], membership);
    member.call("POST", &path, validation(&new), 200).await;
    let own = admin.get(&list).await;
    admin
        .delete(&format!("{members}/{}", field(&own, "membershipId")))
        .await;
    admin.call("GET", &list, Value::Null, 404).await;
    admin.call("POST", &path, validation(&own), 404).await;
    machine.get(&list).await;
    for listener in [&first, &second, &private] {
        assert!(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }
    hub.shutdown().await.unwrap();
    let db = store.read_only();
    for (kind, grant_id) in [
        ("session", membership),
        ("token", membership),
        ("automation", id(&automation)),
    ] {
        assert!(
            db.prepare(
                "SELECT 1 FROM access_events WHERE action='list_sites' AND result='allowed'
                 AND credential_kind=?1 AND space_id=?2 AND target_id=?2 AND grant_id=?3"
            )
            .unwrap()
            .exists([kind, team.as_str(), grant_id])
            .unwrap(),
            "allowed list_sites audit row for {kind}"
        );
    }
    assert!(
        db.prepare(
            "SELECT 1 FROM access_events WHERE action='validate_site' AND result='allowed'
        AND space_id=? AND target_id=? AND grant_id=?"
        )
        .unwrap()
        .exists([&team, &a, membership])
        .unwrap()
    );
    assert!(
        !db.prepare(
            "SELECT 1 FROM access_events WHERE action='validate_site' AND space_id=? AND target_id=?"
        )
        .unwrap()
        .exists([&team, &p])
        .unwrap()
    );
    // Cross-space list_sites denials attribute the verified target space with grant_id IS NULL
    // for session, personal token, and automation bearer alike.
    for kind in ["session", "token", "automation"] {
        let count: i64 = db
            .query_one(
                "SELECT count(*) FROM access_events WHERE action='list_sites' AND result='denied'
                 AND reason='not_found' AND credential_kind=?1 AND space_id=?2 AND target_id=?2
                 AND grant_id IS NULL",
                [kind, personal.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1, "cross-space list_sites denial for {kind}");
    }
    // Cross-space and wrong-parent validate_site denials attribute the authoritative (personal, p)
    // target with grant_id IS NULL (admin wrong-parent=1, member cross+wrong=2, token=2, automation=2).
    for (kind, expected) in [("session", 3), ("token", 2), ("automation", 2)] {
        let count: i64 = db
            .query_one(
                "SELECT count(*) FROM access_events WHERE action='validate_site' AND result='denied'
                 AND reason='not_found' AND credential_kind=?1 AND space_id=?2 AND target_id=?3
                 AND grant_id IS NULL",
                [kind, personal.as_str(), p.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, expected, "foreign validate_site denial for {kind}");
    }
    // Absent site in an existing space clears bearer grant_id and records the verified space_id.
    for (target_space, kind, expected) in [
        (team.as_str(), "session", 2),
        (team.as_str(), "token", 1),
        (team.as_str(), "automation", 1),
        (personal.as_str(), "token", 1),
    ] {
        let count: i64 = db
            .query_one(
                "SELECT count(*) FROM access_events WHERE action='validate_site' AND result='denied'
                 AND reason='not_found' AND credential_kind=?1 AND space_id=?2
                 AND target_id IS NULL AND grant_id IS NULL",
                [kind, target_space],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            count, expected,
            "absent site denial in {target_space} for {kind}"
        );
    }
    // Stale session membershipId denial attributes verified (team, a) with grant_id IS NULL.
    let stale_membership: i64 = db
        .query_one(
            "SELECT count(*) FROM access_events WHERE action='validate_site' AND result='denied'
             AND reason='not_found' AND credential_kind='session' AND space_id=?1 AND target_id=?2
             AND grant_id IS NULL",
            [team.as_str(), a.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    // Stale membershipId after readmission + admin validating after removal = 2.
    assert_eq!(stale_membership, 2);
    // Missing/malformed session membershipId (3: missing, "wrong", uppercase hex) and
    // forbidden bearer membershipId (1) attribute verified (team, a) with grant_id IS NULL.
    for (kind, expected) in [("session", 3), ("token", 1)] {
        let bad_membership: i64 = db
            .query_one(
                "SELECT count(*) FROM access_events WHERE action='validate_site' AND result='denied'
                 AND reason='invalid_request' AND credential_kind=?1 AND space_id=?2 AND target_id=?3
                 AND grant_id IS NULL",
                [kind, team.as_str(), a.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            bad_membership, expected,
            "bad membershipId denial for {kind}"
        );
    }
    // Non-existent and non-hex path IDs never enter access_events.
    let unverified: i64 = db
        .query_one(
            "SELECT count(*) FROM access_events
             WHERE space_id IN (?1, 'not-hex') OR target_id IN (?1, ?2, 'not-hex')",
            ["c".repeat(32), "a".repeat(32)],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(unverified, 0);
    drop(db);
    let (ok, text) = Store::inspect(&store.root.path().join("data")).unwrap();
    assert!(ok && !text.contains("synthetic-private-marker"));
}

#[tokio::test]
async fn strict_validation_requests_and_audit_outcomes() {
    let store = Installation::new();
    let space: String = store
        .read_only()
        .query_one("SELECT id FROM spaces", [], |row| row.get(0))
        .unwrap();
    let (site, engine) = register(&store, &space, "engine").await;
    let (mut hub, _clock) = store.timed();
    timeout(LIMIT, complete_info(&engine, "engine"))
        .await
        .unwrap();
    hub.freeze_sites();
    let admin = Client::new(&hub).login("admin", &store.password).await;
    let list = format!("/spaces/{space}/sites");
    let path = format!("{list}/{site}/validate");
    let data = admin.get(&list).await;
    let mut body = validation(&data);
    for (preset, parameters, cpu, memory) in [
        (Value::Null, json!({}), 1, 1024),
        (json!("development"), json!({}), 2, 2048),
        (json!("development"), json!({"cpu":1}), 1, 2048),
        (Value::Null, json!({"memoryMiB":512}), 1, 512),
        (
            json!("development"),
            json!({"cpu":4,"memoryMiB":4096}),
            4,
            4096,
        ),
    ] {
        body["presetId"] = preset;
        body["parameters"] = parameters;
        let result = admin.call("POST", &path, body.clone(), 200).await;
        assert_eq!(result["effective"], json!({"cpu":cpu,"memoryMiB":memory}));
        assert_eq!(result["compatible"], cpu <= 2);
        if cpu > 2 {
            assert_eq!(
                result["blockers"],
                json!(["cpuExceedsTotal", "memoryExceedsTotal"])
            )
        }
    }
    let good = validation(&data);
    for parameters in [
        json!({"cpu":null}),
        json!({"cpu":0}),
        json!({"cpu":"2"}),
        json!({"cpu":1.0}),
        json!({"cpu":true}),
        json!({"cpu":3}),
        json!({"memoryMiB":123}),
        json!({"network":"host"}),
        json!({"image":"changed"}),
        json!({"Cpu":1}),
        json!({"cpu":u64::MAX}),
        json!([1, 1024]),
        json!([]),
        Value::Null,
    ] {
        let mut body = good.clone();
        body["parameters"] = parameters;
        admin.call("POST", &path, body, 400).await;
    }
    for (field, value) in [
        ("spaceId", json!(space)),
        ("siteId", json!(site)),
        ("releaseId", json!("wrong")),
        ("presetId", json!("Development")),
        ("membershipId", Value::Null),
        ("compatible", json!(true)),
    ] {
        let mut body = good.clone();
        body[field] = value;
        admin.call("POST", &path, body, 400).await;
    }
    for field in ["releaseId", "membershipId", "presetId", "parameters"] {
        let mut body = good.clone();
        body.as_object_mut().unwrap().remove(field);
        admin.call("POST", &path, body, 400).await;
    }
    let mut old = good.clone();
    old["releaseId"] = json!(format!("sha256:{}", "f".repeat(64)));
    assert_eq!(
        admin.call("POST", &path, old, 409).await["error"],
        "release_changed"
    );
    let raw = good.to_string();
    for invalid in [
        raw.replacen('{', r#"{"presetId":null,"#, 1),
        raw.replace("{}", r#"{"cpu":1,"cpu":1}"#),
        raw.replace("{}", r#"{"cpu":1e300}"#),
        json!([good["releaseId"], null, {}, good["membershipId"]]).to_string(),
    ] {
        let mut req = admin.request("POST", &path, good.clone());
        *req.body_mut() = Body::from(invalid);
        admin.send(req, 400).await;
    }
    let mut req = admin.request("POST", &path, good.clone());
    *req.body_mut() = Body::from(" ".repeat(16385));
    admin.send(req, 413).await;
    let mut req = admin.request("POST", &path, good.clone());
    req.headers_mut().remove(header::CONTENT_TYPE);
    admin.send(req, 415).await;
    hub.access
        .call(false, |owner| {
            owner.db.pragma_update(None, "query_only", true)?;
            Ok(())
        })
        .await
        .unwrap();
    admin.call("GET", &list, Value::Null, 503).await;
    admin.call("POST", &path, good.clone(), 503).await;
    admin
        .call(
            "POST",
            &format!("{list}/{}/validate", "b".repeat(32)),
            good.clone(),
            404,
        )
        .await;
    hub.access
        .call(false, |owner| {
            owner.db.pragma_update(None, "query_only", false)?;
            owner.lose_commit_result = true;
            Ok(())
        })
        .await
        .unwrap();
    admin.call("POST", &path, good, 503).await;
    hub.shutdown().await.unwrap();
    let db = store.read_only();
    assert!(
        db.prepare(
            "SELECT 1 FROM access_events WHERE action='validate_site' AND result='denied'
             AND reason='release_changed' AND space_id=?1 AND target_id=?2 AND grant_id=?3"
        )
        .unwrap()
        .exists([space.as_str(), site.as_str(), field(&data, "membershipId")])
        .unwrap()
    );
    drop(db);
    assert!(Store::inspect(&store.root.path().join("data")).unwrap().0);
}

#[tokio::test]
async fn swapped_engine_and_tampered_profile_fingerprint_never_rebind_or_leak() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let admin = visitor.login("admin", &store.password).await;
    let team = admin.team("Studio").await;
    hub.shutdown().await.unwrap();

    let (swapped_id, swapped_engine) = register(&store, &team, "alpha").await;
    let (healthy_id, healthy_engine) = register(&store, &team, "beta").await;

    // Case 1: Live Engine swap (alpha replies with a different ID and altered fields).
    let (mut hub, _) = store.timed();
    timeout(LIMIT, async {
        complete_info(&healthy_engine, "beta").await;
        let mut conn = info(&swapped_engine).await;
        let body = json!({
            "ID":"replacement-engine",
            "OSType":"linux",
            "Architecture":"x86_64",
            "NCPU":16,
            "MemTotal":17179869184u64,
            "CpuCfsPeriod":true,
            "CpuCfsQuota":true,
            "MemoryLimit":true,
            "Name":"leaked-replacement-marker"
        })
        .to_string();
        conn.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        assert_eq!(conn.read(&mut [0]).await.unwrap(), 0);
        hub.freeze_sites();
    })
    .await
    .unwrap();

    let admin = Client::new(&hub).login("admin", &store.password).await;
    let list_path = format!("/spaces/{team}/sites");
    let data = admin.get(&list_path).await;
    assert!(!data.to_string().contains("leaked-replacement-marker"));
    assert!(!data.to_string().contains("replacement-engine"));
    let items = data["items"].as_array().unwrap();
    let alpha = items.iter().find(|item| id(item) == swapped_id).unwrap();
    let beta = items.iter().find(|item| id(item) == healthy_id).unwrap();
    assert_eq!(alpha["state"], "unverified");
    assert_eq!(alpha["blockers"], json!(["unverified"]));
    assert!(alpha["snapshot"].is_null());
    assert_eq!(beta["state"], "online");
    let check = admin
        .call(
            "POST",
            &format!("{list_path}/{swapped_id}/validate"),
            validation(&data),
            200,
        )
        .await;
    assert_eq!(check["compatible"], false);
    assert_eq!(check["blockers"], json!(["unverified"]));
    hub.shutdown().await.unwrap();

    // Case 2: Restart after editing connection.json's expectedEngineId to match
    // the replacement Engine. DB engine_fingerprint must reject the tampered
    // profile without connecting to alpha's socket while beta stays online.
    let profile_file = store
        .root
        .path()
        .join("data/connections/alpha/connection.json");
    let raw = fs::read_to_string(&profile_file).unwrap();
    fs::write(
        &profile_file,
        raw.replace("\"alpha\"", "\"replacement-engine\""),
    )
    .unwrap();
    fs::set_permissions(&profile_file, Permissions::from_mode(0o600)).unwrap();

    let (mut hub, _) = store.timed();
    timeout(LIMIT, async {
        complete_info(&healthy_engine, "beta").await;
        hub.freeze_sites();
    })
    .await
    .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), swapped_engine.accept())
            .await
            .is_err()
    );
    let admin = Client::new(&hub).login("admin", &store.password).await;
    let data = admin.get(&list_path).await;
    let items = data["items"].as_array().unwrap();
    let alpha = items.iter().find(|item| id(item) == swapped_id).unwrap();
    let beta = items.iter().find(|item| id(item) == healthy_id).unwrap();
    assert_eq!(alpha["state"], "unverified");
    assert_eq!(alpha["blockers"], json!(["unverified"]));
    assert!(alpha["snapshot"].is_null());
    assert_eq!(beta["state"], "online");
    let check = admin
        .call(
            "POST",
            &format!("{list_path}/{swapped_id}/validate"),
            validation(&data),
            200,
        )
        .await;
    assert_eq!(check["compatible"], false);
    assert_eq!(check["blockers"], json!(["unverified"]));
    hub.shutdown().await.unwrap();
}
