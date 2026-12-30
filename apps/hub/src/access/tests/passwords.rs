use super::*;

fn login(name: &str, password: &str) -> Value {
    json!({"login":name,"password":password})
}

fn change(current: &str, new: &str) -> Value {
    json!({"currentPassword":current,"newPassword":new})
}

async fn limited(client: &Client, method: &str, path: &str, data: Value, seconds: u64) {
    let (headers, _) = client.send(client.request(method, path, data), 429).await;
    assert_eq!(headers[header::RETRY_AFTER], seconds.to_string());
}

#[tokio::test]
async fn stale_password_results_cannot_change_or_create_a_session() {
    let store = Installation::new();
    let (hub, time) = store.timed();
    let visitor = Client::new(&hub);
    let first = visitor.login("admin", &store.password).await;
    time.advance(60, 60);
    let other = visitor.login("admin", &store.password).await;
    let new = secret();
    let form = change(&store.password, &new);
    let (resume, stale) = paused(&hub, &first, "PUT", "/me/password", form.clone(), 401).await;
    time.advance(43140, 43140);
    resume.send(()).unwrap();
    stale.await.unwrap();
    other.get("/session").await;
    let (resume, stale) = paused(&hub, &other, "PUT", "/me/password", form.clone(), 401).await;
    let fresh = visitor.login("admin", &store.password).await;
    other.delete("/session").await;
    resume.send(()).unwrap();
    stale.await.unwrap();
    fresh.get("/session").await;
    let (resume, stale) = paused(
        &hub,
        &visitor,
        "POST",
        "/session",
        login("admin", &store.password),
        401,
    )
    .await;
    fresh.call("PUT", "/me/password", form, 204).await;
    resume.send(()).unwrap();
    assert!(stale.await.unwrap()["error"] == "invalid_credentials");
    assert_eq!(
        hub.access
            .call(false, |owner| Ok(owner.sessions.len()))
            .await,
        Ok(0)
    );
    visitor.login("admin", &new).await;
    hub.shutdown().await.unwrap();
    assert_eq!(
        store
            .read_stopped()
            .query_one("SELECT revision FROM accounts", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        2
    );
}

#[tokio::test]
async fn abandoned_requests_do_not_release_the_computation_slots() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let user = visitor.login("admin", &store.password).await;
    let personal = user.get("/spaces").await["items"][0].clone();
    let token = user.issue(&personal, "example").await;
    let other = visitor.login("admin", &store.password).await;
    let (free_one, one) = paused(
        &hub,
        &visitor,
        "POST",
        "/session",
        login("unknown", &secret()),
        401,
    )
    .await;
    let (free_two, two) = paused(
        &hub,
        &visitor,
        "POST",
        "/session",
        login("admin", &store.password),
        200,
    )
    .await;
    for task in [one, two] {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
    assert_eq!(hub.access.computations.available_permits(), 0);
    limited(
        &visitor,
        "POST",
        "/session",
        login("admin", &store.password),
        1,
    )
    .await;
    user.delete(&format!("/me/tokens/{}", id(&token))).await;
    other.delete("/session").await;
    other.call("GET", "/session", Value::Null, 401).await;
    user.get("/session").await;
    free_one.send(()).unwrap();
    drop(hub.access.computations.acquire().await.unwrap());
    visitor.login("admin", &store.password).await;
    free_two.send(()).unwrap();
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn admission_limits_use_sliding_windows_and_restart_cleanly() {
    let store = Installation::new();
    let (hub, time) = store.timed();
    let visitor = Client::new(&hub);
    let user = visitor.login("Admin", &store.password).await;
    time.advance(30, 30);
    for _ in 0..9 {
        visitor
            .call("POST", "/session", login("aDMiN", &secret()), 401)
            .await;
    }
    time.advance(29, 29);
    limited(
        &visitor,
        "POST",
        "/session",
        login("admin", &store.password),
        1,
    )
    .await;
    time.advance(2, 2);
    visitor.login("ADMIN", &store.password).await;
    limited(&visitor, "POST", "/session", login("Admin", &secret()), 29).await;
    for _ in 0..10 {
        user.call("PUT", "/me/password", change(&secret(), &secret()), 403)
            .await;
    }
    limited(
        &user,
        "PUT",
        "/me/password",
        change(&store.password, &secret()),
        60,
    )
    .await;
    time.advance(60, 60);
    user.call("PUT", "/me/password", change(&secret(), &secret()), 403)
        .await;
    let invalid = || json!({"token":secret(),"password":secret()});
    // Invalid invitations also consume a shared slot, without scheduling Argon.
    for _ in 0..50 {
        visitor
            .call("POST", "/invitations/accept", invalid(), 400)
            .await;
    }
    for i in 0..10 {
        visitor
            .call(
                "POST",
                "/session",
                login(&format!("account{i}"), &secret()),
                401,
            )
            .await;
    }
    limited(&visitor, "POST", "/invitations/accept", invalid(), 60).await;
    limited(
        &visitor,
        "POST",
        "/session",
        login("admin", &store.password),
        60,
    )
    .await;
    hub.shutdown().await.unwrap();
    let hub = store.start();
    Client::new(&hub).login("admin", &store.password).await;
    hub.shutdown().await.unwrap();
    let db = store.read_stopped();
    let suppressed:i64=db.query_one(
        "SELECT sum(suppressed) FROM access_events WHERE initiator='anonymous' AND reason='invalid_invitation'",[],|r|r.get(0)
    ).unwrap();
    assert_eq!(suppressed, 49);
}

#[tokio::test]
async fn invitation_is_consumed_only_once_and_rechecked_after_computation() {
    let store = Installation::new();
    let (hub, time) = store.timed();
    let visitor = Client::new(&hub);
    let mut admin = visitor.login("admin", &store.password).await;
    let team = admin.team("Team").await;
    let accept = "/invitations/accept";
    let password = secret();
    let payload = |invite: &Value| json!({"token":invite_code(invite),"password":password});
    let first = admin.invite(&team, "member", 1).await;
    let (resume, delayed) = paused(&hub, &visitor, "POST", accept, payload(&first), 400).await;
    admin
        .delete(&format!("/admin/spaces/{team}/invitations/{}", id(&first)))
        .await;
    resume.send(()).unwrap();
    assert!(delayed.await.unwrap()["error"] == "invalid_invitation");
    let second = admin.invite(&team, "member", 3).await;
    let (resume, delayed) = paused(&hub, &visitor, "POST", accept, payload(&second), 400).await;
    time.advance(86400, 86400);
    admin = visitor.login("admin", &store.password).await;
    assert_eq!(admin.access(&team).await["invitations"], json!([]));
    let live = admin.invite(&team, "member", 4).await;
    resume.send(()).unwrap();
    assert!(delayed.await.unwrap()["error"] == "invalid_invitation");
    let (resume, delayed) = paused(&hub, &visitor, "POST", accept, payload(&live), 400).await;
    let (winner, accepted) = paused(&hub, &visitor, "POST", accept, payload(&live), 201).await;
    winner.send(()).unwrap();
    let account = accepted.await.unwrap();
    resume.send(()).unwrap();
    assert!(delayed.await.unwrap()["error"] == "invalid_invitation");
    let member = visitor.login("member", &password).await;
    assert_eq!(member.get("/me").await["actorId"], account["actorId"]);
    assert_eq!(admin.access(&team).await["revision"], 6);
    hub.shutdown().await.unwrap();
    let db = store.read_stopped();
    let counts=db.query_one("SELECT (SELECT count(*) FROM accounts),(SELECT count(*) FROM memberships),
        (SELECT count(*) FROM invitations WHERE outcome='accepted'),(SELECT count(*) FROM invitations WHERE outcome IS NULL)",
        [],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?,r.get::<_,i64>(3)?))).unwrap();
    assert_eq!(counts, (2, 4, 1, 0));
}
