use russh::keys::{HashAlg, PrivateKey, ssh_key::private::Ed25519Keypair};

use super::*;

fn public_key() -> (String, String) {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let pair = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let key = pair.public_key();
    (
        key.to_openssh().unwrap(),
        key.fingerprint(HashAlg::Sha256).to_string(),
    )
}

#[tokio::test]
async fn password_change_preserves_personal_credentials_but_operator_reset_revokes_them() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    for login in ["unknown", "admin"] {
        let wrong = json!({"login":login, "password":secret()});
        assert!(
            visitor.call("POST", "/session", wrong, 401).await["error"] == "invalid_credentials"
        );
    }
    let admin = visitor.login("ADMIN", &store.password).await;
    let other = visitor.login("admin", &store.password).await;
    let actor = admin.get("/me").await;
    let personal = &admin.get("/spaces").await["items"][0];
    let token = admin.issue(personal, "personal").await;
    let key = admin
        .create("/me/ssh-keys", json!({"publicKey":public_key().0}))
        .await;
    let team = admin.team("Shared").await;
    let invite = admin.invite(&team, "member", 1).await;
    let machine = admin
        .create(
            &format!("/admin/spaces/{team}/automations"),
            json!({"name":"build","revision":2}),
        )
        .await;

    let password = format!(" {} café ", secret());
    let wrong = json!({"currentPassword":secret(),"newPassword":password});
    assert!(admin.call("PUT", "/me/password", wrong, 403).await["error"] == "invalid_password");
    other.get("/session").await;
    let update =
        json!({"currentPassword":store.password, "newPassword":password.replace('é', "e\u{301}")});
    let (headers, _) = admin
        .send(admin.request("PUT", "/me/password", update), 204)
        .await;
    admin.check_cookie(&headers, true);
    for session in [admin, other] {
        session.call("GET", "/session", Value::Null, 401).await;
    }
    for old in [store.password.as_str(), password.trim()] {
        visitor
            .call(
                "POST",
                "/session",
                json!({"login":"admin","password":old}),
                401,
            )
            .await;
    }
    let changed = visitor.login("admin", &password).await;
    assert!(visitor.bearer(field(&token, "token")).get("/me").await == actor);
    assert!(changed.get("/me/ssh-keys").await == json!({"items":[key]}));
    assert!(changed.access(&team).await["invitations"][0]["id"] == id(&invite));
    hub.shutdown().await.unwrap();

    let replacement = secret();
    Store::reset_password(&store.root.path().join("data"), "admin", &replacement).unwrap();
    let hub = store.start();
    let visitor = Client::new(&hub);
    visitor
        .call(
            "POST",
            "/session",
            json!({"login":"admin","password":password}),
            401,
        )
        .await;
    let reset = visitor.login("admin", &replacement).await;
    assert!(reset.get("/me").await == actor);
    for path in ["/me/tokens", "/me/ssh-keys"] {
        assert!(reset.get(path).await == json!({"items":[]}));
    }
    visitor
        .bearer(field(&token, "token"))
        .call("GET", "/me", Value::Null, 401)
        .await;
    let accept = json!({"token":invite_code(&invite),"password":secret()});
    assert!(
        visitor
            .call("POST", "/invitations/accept", accept, 400)
            .await["error"]
            == "invalid_invitation"
    );
    let machine_actor = visitor.bearer(field(&machine, "token")).get("/me").await;
    assert!(machine_actor == json!({"actorId":machine["actorId"],"kind":"automation"}));
    assert!(reset.get(&format!("/spaces/{team}")).await["id"] == team);
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn bearer_and_session_are_distinct_and_ambiguous_credentials_are_rejected() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let admin = visitor.login("admin", &store.password).await;
    let personal = &admin.get("/spaces").await["items"][0];
    let token = admin.issue(personal, "cli").await;
    let secret = field(&token, "token");
    let bearer = visitor.bearer(secret);
    let actor = admin.get("/me").await;
    assert!(bearer.get("/me").await == actor);

    let authorization = bearer.headers[header::AUTHORIZATION].clone();
    let cookie = admin.headers[header::COOKIE].clone();
    let mut both = admin.request("GET", "/me", Value::Null);
    both.headers_mut()
        .insert(header::AUTHORIZATION, authorization.clone());
    let mut two_bearers = bearer.request("GET", "/me", Value::Null);
    two_bearers
        .headers_mut()
        .append(header::AUTHORIZATION, authorization);
    let mut two_cookies = admin.request("GET", "/me", Value::Null);
    two_cookies
        .headers_mut()
        .append(header::COOKIE, cookie.clone());
    for req in [both, two_bearers, two_cookies] {
        assert!(visitor.send(req, 400).await.1["error"] == "ambiguous_credentials");
    }

    let cookie_secret = cookie.to_str().unwrap().split_once('=').unwrap().1;
    visitor
        .bearer(cookie_secret)
        .call("GET", "/me", Value::Null, 401)
        .await;
    let mut misplaced = admin.request("GET", "/me", Value::Null);
    misplaced.headers_mut().insert(
        header::COOKIE,
        format!("{}={secret}", visitor.cookie_name).parse().unwrap(),
    );
    visitor.send(misplaced, 401).await;
    visitor
        .call(
            "GET",
            &format!("/me?access_token={secret}"),
            Value::Null,
            401,
        )
        .await;
    let mut unrelated = bearer.request("GET", "/me", Value::Null);
    unrelated
        .headers_mut()
        .insert(header::COOKIE, "unrelated=value".parse().unwrap());
    assert!(visitor.send(unrelated, 200).await.1 == actor);

    for path in ["/session", "/admin/spaces", "/me/tokens", "/me/ssh-keys"] {
        bearer.call("GET", path, Value::Null, 403).await;
    }
    let issue =
        json!({"name":"extra", "spaceId":id(personal), "membershipId":personal["membershipId"]});
    bearer.call("POST", "/me/tokens", issue, 403).await;
    let remove = format!("/me/tokens/{}", id(&token));
    bearer.call("DELETE", &remove, Value::Null, 403).await;
    assert!(bearer.get("/me").await == actor);
    let sibling = admin.issue(personal, "another").await;
    admin.delete(&remove).await;
    for method in ["GET", "HEAD"] {
        bearer.call(method, "/me", Value::Null, 401).await;
    }
    let listed = admin.get("/me/tokens").await;
    assert_eq!(listed["items"].as_array().unwrap().len(), 1);
    assert!(id(&listed["items"][0]) == id(&sibling));
    assert!(admin.get("/me").await == actor);
    admin.delete("/session").await;
    assert!(visitor.bearer(field(&sibling, "token")).get("/me").await == actor);
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn ssh_registrations_are_personal_unique_by_key_and_revoked_by_id() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let admin = visitor.login("admin", &store.password).await;
    let team = admin.team("Shared").await;
    let invite = admin.invite(&team, "member", 1).await;
    let password = secret();
    visitor
        .create(
            "/invitations/accept",
            json!({"token":invite_code(&invite),"password":password}),
        )
        .await;
    let member = visitor.login("member", &password).await;

    let path = "/me/ssh-keys";
    let (key, fingerprint) = public_key();
    let (other, _) = public_key();
    for invalid in [
        format!("restrict {key}"),
        format!("{key}\n{other}"),
        "ssh-ed25519 invalid".to_owned(),
    ] {
        member
            .call("POST", path, json!({"publicKey":invalid}), 400)
            .await;
    }
    let one = member
        .create(path, json!({"publicKey":format!("{key} first")}))
        .await;
    fields(&one, &["id", "fingerprint", "createdAt"]);
    assert!(one["fingerprint"] == fingerprint);
    for client in [&member, &admin] {
        let repeat = json!({"publicKey":format!("{key} different")});
        assert!(client.call("POST", path, repeat, 409).await["error"] == "key_unavailable");
    }
    let two = member.create(path, json!({"publicKey":other})).await;
    let remove = format!("{path}/{}", id(&one));
    admin.call("DELETE", &remove, Value::Null, 404).await;
    assert!(admin.get(path).await == json!({"items":[]}));
    let mut keys = [&one, &two];
    keys.sort_by_key(|&key| id(key));
    assert!(member.get(path).await == json!({"items":keys}));
    member.delete(&remove).await;
    assert!(member.get(path).await == json!({"items":[two]}));
    let replacement = member.create(path, json!({"publicKey":key})).await;
    assert!(id(&one) != id(&replacement) && replacement["fingerprint"] == fingerprint);
    member.call("DELETE", &remove, Value::Null, 404).await;
    assert_eq!(member.get(path).await["items"].as_array().unwrap().len(), 2);
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn token_requests_distinguish_malformed_ids_from_unavailable_grants() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let admin = visitor.login("admin", &store.password).await;
    let team = admin.team("Studio").await;
    let space = admin.get(&format!("/spaces/{team}")).await;
    let request = json!({"name":"build", "spaceId":team, "membershipId":space["membershipId"]});
    for field in ["spaceId", "membershipId"] {
        let mut data = request.clone();
        for malformed in ["", "xyz", &"A".repeat(32), &format!("{team}\n")] {
            data[field] = json!(malformed);
            admin.call("POST", "/me/tokens", data.clone(), 400).await;
        }
        data[field] = json!(crate::security::id());
        admin.call("POST", "/me/tokens", data, 404).await;
    }
    assert!(admin.get("/me/tokens").await["items"] == json!([]));
    let token = admin.issue(&space, "build").await;
    let bearer = visitor.bearer(field(&token, "token"));
    admin.delete(&format!("/me/tokens/{}", id(&token))).await;
    let invite = admin.invite(&team, "new", 1).await;
    let payload = json!({"token":invite_code(&invite),"password":secret()});
    bearer
        .call("POST", "/invitations/accept", payload.clone(), 401)
        .await;
    visitor
        .call("POST", "/invitations/accept", payload, 201)
        .await;
    hub.shutdown().await.unwrap();
}
