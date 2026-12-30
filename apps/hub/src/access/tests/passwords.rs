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
async fn malformed_passwords_are_rejected_before_taking_a_worker_slot() {
    let name = "a".repeat(15);
    let store = Installation::with_login(&name);
    let hub = store.start();
    let visitor = Client::new(&hub);
    let user = visitor.login(&name, &store.password).await;
    let busy = hub.access.computations.try_acquire_many(2).unwrap();
    let new = secret();
    for raw in [
        "",
        "1234567890123e\u{301}",
        &"é".repeat(257),
        "123456789012345\0",
        "123456789012345\r",
        "123456789012345\n",
    ] {
        for account in [name.as_str(), "unknown"] {
            let error = visitor
                .call("POST", "/session", login(account, raw), 400)
                .await;
            assert!(error["error"] == "invalid_request");
        }
        let error = user
            .call("PUT", "/me/password", change(raw, &new), 400)
            .await;
        assert!(error["error"] == "invalid_request");
    }
    drop(busy);
    // The creation rules for repetition and login equality do not change
    // the response to a well-formed but incorrect password.
    let error = visitor
        .call("POST", "/session", login(&name, &name), 401)
        .await;
    assert!(error["error"] == "invalid_credentials");
    let error = user
        .call("PUT", "/me/password", change(&name, &new), 403)
        .await;
    assert!(error["error"] == "invalid_password");
    user.get("/session").await;
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn session_date_and_deadline_follow_the_same_clock_after_rollback() {
    let store = Installation::new();
    let (hub, time) = store.timed();
    let start = time.0.lock().unwrap().utc;
    let member = Client::new(&hub).login("admin", &store.password).await;
    time.advance(36_000, 36_000);
    member.get("/session").await;
    time.advance(-36_000, 0);
    let (headers, snapshot) = member
        .send(member.request("GET", "/session", Value::Null), 200)
        .await;
    let date = httpdate::parse_http_date(headers[header::DATE].to_str().unwrap()).unwrap();
    assert_eq!(
        date,
        std::time::UNIX_EPOCH + Duration::from_secs(start as u64)
    );
    assert_eq!(
        snapshot["expiresAt"],
        crate::security::timestamp(start + 7_200).unwrap()
    );
    time.advance(0, 7_200);
    member.call("GET", "/session", Value::Null, 401).await;
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn damaged_member_record_is_unavailable_instead_of_a_password_mismatch() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let admin = visitor.login("admin", &store.password).await;
    let team = admin.team("Team").await;
    let invite = admin.invite(&team, "member", 1).await;
    let password = secret();
    let account = visitor
        .create(
            "/invitations/accept",
            json!({"token":invite_code(&invite),"password":password}),
        )
        .await;
    let member = visitor.login("member", &password).await;
    let wrong = visitor
        .call("POST", "/session", login("member", &secret()), 401)
        .await;
    assert!(wrong["error"] == "invalid_credentials");
    let wrong = member
        .call("PUT", "/me/password", change(&secret(), &secret()), 403)
        .await;
    assert!(wrong["error"] == "invalid_password");

    // Keep a syntactically valid PHC, but change its work factor.
    let changed = hub
        .access
        .call(false, |owner| {
            Ok(owner.db.execute(
                "UPDATE accounts SET phc = replace(phc, 'm=19456', 'm=64') WHERE login='member'",
                [],
            )?)
        })
        .await
        .unwrap();
    assert_eq!(changed, 1);
    member
        .call("PUT", "/me/password", change(&password, &secret()), 503)
        .await;
    member.get("/session").await;
    hub.shutdown().await.unwrap();

    let hub = store.start();
    Client::new(&hub)
        .call("POST", "/session", login("member", &password), 503)
        .await;
    assert_eq!(
        hub.access
            .call(false, |owner| Ok(owner.sessions.len()))
            .await,
        Ok(0)
    );
    hub.shutdown().await.unwrap();

    let db = store.read_only();
    let actor = field(&account, "actorId");
    for (action, initiator, reason) in [
        ("sign_in", "anonymous", "invalid_credentials"),
        ("sign_in", "anonymous", "unavailable"),
        ("change_password", actor, "invalid_password"),
        ("change_password", actor, "unavailable"),
    ] {
        let count: i64 = db
            .query_one(
                "SELECT count(*) FROM access_events WHERE action=? AND initiator=?
             AND result='denied' AND reason=?",
                [action, initiator, reason],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1, "{action} {reason}");
    }
    let revision: i64 = db
        .query_one(
            "SELECT revision FROM accounts WHERE actor_id=?",
            [actor],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(revision, 1);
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
            .read_only()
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
        assert!(matches!(task.await, Err(error) if error.is_cancelled()));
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
    for _ in 0..8 {
        visitor
            .call("POST", "/session", login("aDMiN", &secret()), 401)
            .await;
    }
    // A worker refusal must leave the last free slot available. Once the
    // retry runs, a full window takes precedence over worker pressure.
    let busy = hub.access.computations.try_acquire_many(2).unwrap();
    limited(&visitor, "POST", "/session", login("admin", &secret()), 1).await;
    drop(busy);
    visitor
        .call("POST", "/session", login("admin", &secret()), 401)
        .await;
    time.advance(1, 1);
    let busy = hub.access.computations.try_acquire_many(2).unwrap();
    limited(&visitor, "POST", "/session", login("admin", &secret()), 29).await;
    drop(busy);
    time.advance(28, 28);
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
    for _ in 0..9 {
        user.call("PUT", "/me/password", change(&secret(), &secret()), 403)
            .await;
    }
    let busy = hub.access.computations.try_acquire_many(2).unwrap();
    limited(
        &user,
        "PUT",
        "/me/password",
        change(&secret(), &secret()),
        1,
    )
    .await;
    drop(busy);
    time.advance(1, 1);
    user.call("PUT", "/me/password", change(&secret(), &secret()), 403)
        .await;
    limited(
        &user,
        "PUT",
        "/me/password",
        change(&store.password, &secret()),
        59,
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
    for i in 0..9 {
        visitor
            .call(
                "POST",
                "/session",
                login(&format!("account{i}"), &secret()),
                401,
            )
            .await;
    }
    let team = user.team("Team").await;
    let invite = user.invite(&team, "member", 1).await;
    let payload = json!({"token":invite_code(&invite),"password":secret()});
    let busy = hub.access.computations.try_acquire_many(2).unwrap();
    limited(&visitor, "POST", "/invitations/accept", payload.clone(), 1).await;
    limited(&visitor, "POST", "/session", login("unknown", &secret()), 1).await;
    drop(busy);
    time.advance(1, 1);
    visitor.create("/invitations/accept", payload).await;
    limited(&visitor, "POST", "/invitations/accept", invalid(), 59).await;
    limited(
        &visitor,
        "POST",
        "/session",
        login("admin", &store.password),
        59,
    )
    .await;
    hub.shutdown().await.unwrap();
    let hub = store.start();
    Client::new(&hub).login("admin", &store.password).await;
    hub.shutdown().await.unwrap();
    let db = store.read_only();
    let suppressed:i64=db.query_one(
        "SELECT sum(suppressed) FROM access_events WHERE initiator='anonymous' AND reason='invalid_invitation'",[],|r|r.get(0)
    ).unwrap();
    assert_eq!(suppressed, 49);
}

#[tokio::test]
async fn retry_after_covers_both_the_shared_window_and_the_requested_login() {
    let store = Installation::new();
    let (hub, time) = store.timed();
    let visitor = Client::new(&hub);
    for _ in 0..50 {
        visitor
            .call(
                "POST",
                "/invitations/accept",
                json!({"token":secret(),"password":secret()}),
                400,
            )
            .await;
    }
    time.advance(30, 30);
    for _ in 0..10 {
        visitor
            .call("POST", "/session", login("Admin", &secret()), 401)
            .await;
    }
    time.advance(29, 29);
    limited(
        &visitor,
        "POST",
        "/session",
        login("admin", &store.password),
        31,
    )
    .await;
    limited(&visitor, "POST", "/session", login("other", &secret()), 1).await;
    time.advance(1, 1);
    visitor
        .call("POST", "/session", login("other", &secret()), 401)
        .await;
    limited(
        &visitor,
        "POST",
        "/session",
        login("admin", &store.password),
        30,
    )
    .await;
    time.advance(30, 30);
    visitor.login("admin", &store.password).await;
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn invitation_expiring_during_computation_is_rejected_without_reissue() {
    let store = Installation::new();
    let (hub, time) = store.timed();
    let visitor = Client::new(&hub);
    let admin = visitor.login("admin", &store.password).await;
    let team = admin.team("Team").await;
    let invite = admin.invite(&team, "member", 1).await;
    let data = json!({"token":invite_code(&invite),"password":secret()});
    let (resume, delayed) = paused(&hub, &visitor, "POST", "/invitations/accept", data, 400).await;
    time.advance(86400, 86400);
    resume.send(()).unwrap();
    assert!(delayed.await.unwrap()["error"] == "invalid_invitation");
    hub.shutdown().await.unwrap();
    let unchanged: bool = store
        .read_only()
        .query_one(
            "SELECT revision=2 AND (SELECT count(*) FROM accounts)=1
                AND (SELECT count(*) FROM memberships)=2
                AND (SELECT outcome IS NULL FROM invitations WHERE id=?2)
         FROM spaces WHERE id=?1",
            [team.as_str(), id(&invite)],
            |r| r.get(0),
        )
        .unwrap();
    assert!(unchanged);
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
    let db = store.read_only();
    let counts=db.query_one("SELECT (SELECT count(*) FROM accounts),(SELECT count(*) FROM memberships),
        (SELECT count(*) FROM invitations WHERE outcome='accepted'),(SELECT count(*) FROM invitations WHERE outcome IS NULL)",
        [],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?,r.get::<_,i64>(3)?))).unwrap();
    assert_eq!(counts, (2, 4, 1, 0));
    // Every rejected attempt on a recognized invitation keeps its own credential_id and space_id.
    for invite_id in [id(&first), id(&second), id(&live)] {
        assert!(
            db.prepare(
                "SELECT 1 FROM access_events WHERE action='accept_invitation'
                 AND result='denied' AND reason='invalid_invitation'
                 AND credential_kind='invitation' AND credential_id=?1 AND space_id=?2",
            )
            .unwrap()
            .exists([invite_id, team.as_str()])
            .unwrap()
        );
    }
}

#[tokio::test]
async fn lost_audit_commit_acknowledgement_never_records_a_second_decision() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let user = visitor.login("admin", &store.password).await;
    let before: i64 = hub
        .access
        .call(false, |owner| {
            owner.lose_commit_result = true;
            Ok(owner
                .db
                .query_one("SELECT max(sequence) FROM access_events", [], |row| {
                    row.get(0)
                })?)
        })
        .await
        .unwrap();

    user.call("GET", "/me", Value::Null, 503).await;
    visitor
        .call("POST", "/session", login("admin", &store.password), 503)
        .await;
    hub.access
        .call(false, move |owner| {
            owner.lose_commit_result = false;
            assert_eq!(owner.sessions.len(), 1);
            let mut query = owner.db.prepare(
                "SELECT action,result FROM access_events WHERE sequence > ? ORDER BY sequence",
            )?;
            let outcomes = query
                .query_map([before], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(
                outcomes,
                [
                    ("get_actor".to_owned(), "allowed".to_owned()),
                    ("sign_in".to_owned(), "allowed".to_owned())
                ]
            );
            Ok(())
        })
        .await
        .unwrap();
    user.get("/session").await;
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn invalid_new_passwords_do_not_consume_rate_limit_quota() {
    let admin_login = "administrator-long";
    let member_login = "member-long-login";
    let store = Installation::with_login(admin_login);
    let (hub, time) = store.timed();
    let visitor = Client::new(&hub);
    let admin = visitor.login(admin_login, &store.password).await;
    let team = admin.team("Team").await;
    let invite = admin.invite(&team, member_login, 1).await;
    let code = invite_code(&invite);

    // Exhaust 9 of 10 password-change attempts, then send bad new passwords
    // including a >=15-char ASCII case-variant of the actor's login.
    for _ in 0..9 {
        admin
            .call("PUT", "/me/password", change(&secret(), &secret()), 403)
            .await;
    }
    for bad in ["short", "Administrator-Long", &"a".repeat(20)] {
        assert!(
            admin
                .call("PUT", "/me/password", change(&store.password, bad), 400)
                .await["error"]
                == "invalid_request"
        );
    }
    // The 10th valid attempt still fits in the minute window.
    admin
        .call("PUT", "/me/password", change(&secret(), &secret()), 403)
        .await;
    limited(
        &admin,
        "PUT",
        "/me/password",
        change(&secret(), &secret()),
        60,
    )
    .await;

    // Exhaust 59 of 60 global login/accept attempts via invalid invitations (no Argon2 cost).
    time.advance(61, 61);
    for _ in 0..59 {
        assert!(
            visitor
                .call(
                    "POST",
                    "/invitations/accept",
                    json!({"token": secret(), "password": secret()}),
                    400,
                )
                .await["error"]
                == "invalid_invitation"
        );
    }
    for bad in ["short", "Member-Long-Login", &"b".repeat(20)] {
        assert!(
            visitor
                .call(
                    "POST",
                    "/invitations/accept",
                    json!({"token": code, "password": bad}),
                    400,
                )
                .await["error"]
                == "invalid_request"
        );
    }
    // The 60th slot is still free for the corrected acceptance.
    visitor
        .create(
            "/invitations/accept",
            json!({"token": code, "password": secret()}),
        )
        .await;
    limited(
        &visitor,
        "POST",
        "/session",
        login("after60", &secret()),
        60,
    )
    .await;
    hub.shutdown().await.unwrap();
}

#[test]
fn expiry_remaining_tracks_both_clocks_and_sticks_at_zero() {
    use super::super::clock::{Clock, Expiry, LIFETIME, Time};

    let state = Arc::new(std::sync::Mutex::new(Time {
        utc: 1_700_000_000,
        boot: Duration::from_secs(100),
    }));
    let clock = Clock {
        controlled: Some(state.clone()),
    };
    let expiry = Expiry::new(&clock);
    assert_eq!(expiry.remaining(), LIFETIME - 1);
    {
        let mut t = state.lock().unwrap();
        t.utc += 300;
        t.boot += Duration::from_secs(300);
    }
    assert_eq!(expiry.remaining(), LIFETIME - 301);
    // Turning wall clock back cannot extend past elapsed CLOCK_BOOTTIME.
    state.lock().unwrap().utc -= 10_000;
    assert_eq!(expiry.remaining(), LIFETIME - 300);
    // Reaching CLOCK_BOOTTIME expires permanently even if clocks step back.
    state.lock().unwrap().boot += Duration::from_secs(LIFETIME - 300);
    assert_eq!(expiry.remaining(), 0);
    state.lock().unwrap().boot -= Duration::from_secs(500);
    assert_eq!(expiry.remaining(), 0);
}

#[tokio::test]
async fn failed_audit_rollback_of_password_change_keeps_sessions_alive() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let first = visitor.login("admin", &store.password).await;
    let second = visitor.login("admin", &store.password).await;
    hub.access
        .call(false, |owner| {
            owner.db.execute_batch(
                "CREATE TEMP TRIGGER block_audit BEFORE INSERT ON access_events
                 BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    first
        .call(
            "PUT",
            "/me/password",
            change(&store.password, &secret()),
            503,
        )
        .await;
    hub.access
        .call(false, |owner| {
            owner.db.execute_batch("DROP TRIGGER block_audit;")?;
            Ok(())
        })
        .await
        .unwrap();
    first.get("/session").await;
    second.get("/session").await;
    hub.shutdown().await.unwrap();
}
