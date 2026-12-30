use super::*;

#[tokio::test]
async fn invitations_reserve_one_login_and_can_be_canceled_or_used_only_once() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let admin = visitor.login("admin", &store.password).await;
    let team = admin.team("  Build  ").await;
    admin
        .call("POST", "/admin/spaces", json!({"name":"Build"}), 409)
        .await;
    let other = admin.team("Ops").await;
    let path = format!("/admin/spaces/{team}/invitations");
    let other_path = format!("/admin/spaces/{other}/invitations");
    let accept = "/invitations/accept";

    let canceled = admin.invite(&team, "New.User", 1).await;
    let original = admin.access(&team).await;
    assert!(original["revision"] == 2);
    assert!(
        original["invitations"]
            == json!([{
                "id":id(&canceled), "login":"new.user", "expiresAt":canceled["expiresAt"]
            }])
    );
    let stale = json!({"login":"other","revision":1});
    assert!(admin.call("POST", &path, stale, 409).await["error"] == "stale_access");
    for (login, code) in [("ADMIN", "account_exists"), ("new.USER", "login_reserved")] {
        let request = json!({"login":login,"revision":1});
        assert!(admin.call("POST", &other_path, request, 409).await["error"] == code);
    }
    admin
        .call(
            "DELETE",
            &format!("{other_path}/{}", id(&canceled)),
            Value::Null,
            404,
        )
        .await;
    assert!(admin.access(&other).await["revision"] == 1);
    assert!(admin.access(&team).await == original);
    admin.delete(&format!("{path}/{}", id(&canceled))).await;
    let current = admin.invite(&team, "new.user", 3).await;
    assert!(id(&current) != id(&canceled));
    let code = invite_code(&current);
    visitor
        .bearer(code)
        .call("GET", "/me", Value::Null, 401)
        .await;
    let password = secret();
    for invalid in [invite_code(&canceled), &secret()] {
        let data = json!({"token":invalid,"password":password});
        assert!(visitor.call("POST", accept, data, 400).await["error"] == "invalid_invitation");
    }
    let body = json!({"token":code,"password":password});
    assert!(admin.call("POST", accept, body.clone(), 409).await["error"] == "session_active");
    visitor
        .call(
            "POST",
            accept,
            json!({"token":code,"password":&password[..10]}),
            400,
        )
        .await;
    let accepted = visitor.create(accept, body.clone()).await;
    fields(&accepted, &["actorId", "login", "spaceId"]);
    assert!(accepted["login"] == "new.user" && accepted["spaceId"] == team);
    assert!(visitor.call("POST", accept, body, 400).await["error"] == "invalid_invitation");
    let member = visitor.login("New.User", &password).await;
    assert!(member.get("/me").await == json!({"actorId":accepted["actorId"],"kind":"human"}));
    check_personal_access_and_administration(&admin, &member, &team).await;
    let after = admin.access(&team).await;
    assert!(after["invitations"] == json!([]) && after["revision"] == 5);
    assert_eq!(after["members"].as_array().unwrap().len(), 2);
    hub.shutdown().await.unwrap();

    let db = store.read_only();
    for (record, outcome) in [(&canceled, "cancelled"), (&current, "accepted")] {
        let matches: bool = db
            .query_one(
                "SELECT outcome = ?2 FROM invitations WHERE id = ?1",
                [id(record), outcome],
                |row| row.get(0),
            )
            .unwrap();
        assert!(matches);
    }
}

async fn check_personal_access_and_administration(admin: &Client, member: &Client, team: &str) {
    let list = member.get("/spaces").await;
    let [personal, shared] = list["items"].as_array().unwrap().as_slice() else {
        panic!("expected personal and one team")
    };
    assert!(id(shared) == team);
    let admin_personal = &admin.get("/spaces").await["items"][0];
    for (client, hidden) in [(admin, personal), (member, admin_personal)] {
        let path = format!("/spaces/{}", id(hidden));
        assert!(client.call("GET", &path, Value::Null, 404).await == json!({"error":"not_found"}));
        client.call("HEAD", &path, Value::Null, 404).await;
    }
    let private = admin.issue(admin_personal, "owner").await;
    let administrator_api = admin.bearer(field(&private, "token"));
    assert!(
        administrator_api
            .get(&format!("/spaces/{}", id(admin_personal)))
            .await["kind"]
            == "personal"
    );
    for client in [member, &administrator_api] {
        client.call("GET", "/admin/spaces", Value::Null, 403).await;
        client
            .call(
                "GET",
                &format!("/admin/spaces/{team}/access"),
                Value::Null,
                403,
            )
            .await;
        client
            .call("POST", "/admin/spaces", json!({"name":"Unexpected"}), 403)
            .await;
        client
            .call(
                "DELETE",
                &format!(
                    "/admin/spaces/{team}/members/{}",
                    field(shared, "membershipId")
                ),
                Value::Null,
                403,
            )
            .await;
    }
    let hidden = format!("/admin/spaces/{}", id(personal));
    admin
        .call("GET", &format!("{hidden}/access"), Value::Null, 404)
        .await;
    admin
        .call(
            "POST",
            &format!("{hidden}/members"),
            json!({"login":"admin","revision":1}),
            404,
        )
        .await;
}

#[tokio::test]
async fn membership_and_tokens_are_bound_to_the_exact_space_and_grant_across_restarts() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let admin = visitor.login("admin", &store.password).await;
    let first = admin.team("Zulu").await;
    let second = admin.team("Alpha").await;
    let invite = admin.invite(&first, "member", 1).await;
    let password = secret();
    visitor
        .create(
            "/invitations/accept",
            json!({"token":invite_code(&invite),"password":password}),
        )
        .await;
    let member = visitor.login("member", &password).await;
    let actor = member.get("/me").await;
    assert_eq!(
        member.get("/session").await["isAdmin"].as_bool(),
        Some(false)
    );
    let members = format!("/admin/spaces/{first}/members");
    let second_members = format!("/admin/spaces/{second}/members");
    admin
        .call(
            "POST",
            &second_members,
            json!({"login":"unknown","revision":1}),
            404,
        )
        .await;
    let existing = admin
        .create(&second_members, json!({"login":"Member","revision":1}))
        .await;
    assert!(existing["actorId"] == actor["actorId"]);
    let duplicate = json!({"login":"member","revision":2});
    assert!(admin.call("POST", &second_members, duplicate, 409).await["error"] == "already_member");

    let list = member.get("/spaces").await;
    let spaces = list["items"].as_array().unwrap();
    let [personal, alpha, zulu] = spaces.as_slice() else {
        panic!("expected personal and two teams")
    };
    assert!(personal["kind"] == "personal" && personal["name"] == "Personal");
    assert!(id(alpha) == second && id(zulu) == first);
    assert!(alpha["membershipId"] == existing["membershipId"]);
    let first_path = format!("/spaces/{first}");
    let second_path = format!("/spaces/{second}");
    assert!(member.get(&first_path).await == *zulu);
    let admin_team = admin.get(&first_path).await;
    assert!(admin_team["membershipId"] != zulu["membershipId"]);

    let first_token = member.issue(zulu, "sync").await;
    let second_token = member.issue(alpha, "sync").await;
    let first_api = visitor.bearer(field(&first_token, "token"));
    let second_api = visitor.bearer(field(&second_token, "token"));
    assert!(first_api.get("/me").await == actor && second_api.get("/me").await == actor);
    let summary = json!({"id":first, "kind":"shared", "name":"Zulu"});
    assert!(first_api.get("/spaces").await == json!({"items":[summary]}));
    assert!(first_api.get(&first_path).await == summary);
    first_api.call("HEAD", &first_path, Value::Null, 200).await;
    first_api.call("GET", &second_path, Value::Null, 404).await;
    assert!(second_api.get(&second_path).await["id"] == second);
    assert!(member.get(&second_path).await == *alpha);
    let issue = json!({"name":"sync","spaceId":first,"membershipId":zulu["membershipId"]});
    member.call("POST", "/me/tokens", issue.clone(), 409).await;
    admin
        .call(
            "DELETE",
            &format!("/me/tokens/{}", id(&first_token)),
            Value::Null,
            404,
        )
        .await;
    for wrong in [alpha, &admin_team] {
        let swapped = json!({"name":"extra","spaceId":first,"membershipId":wrong["membershipId"]});
        member.call("POST", "/me/tokens", swapped, 404).await;
    }

    let before = admin.access(&first).await;
    let other = admin.access(&second).await;
    let mismatched = format!("{members}/{}", field(alpha, "membershipId"));
    assert!(admin.call("DELETE", &mismatched, Value::Null, 404).await["error"] == "not_found");
    assert!(admin.access(&first).await == before && admin.access(&second).await == other);
    let old = format!("{members}/{}", field(zulu, "membershipId"));
    admin.delete(&old).await;
    let stale = json!({"login":"member", "revision":before["revision"]});
    assert!(admin.call("POST", &members, stale, 409).await["error"] == "stale_access");
    let removed = admin.access(&first).await;
    assert!(removed["revision"] == 4 && removed["members"].as_array().unwrap().len() == 1);
    member.call("GET", &first_path, Value::Null, 404).await;
    first_api.call("GET", "/me", Value::Null, 401).await;
    assert!(second_api.get("/me").await == actor);
    let active = member.get("/me/tokens").await;
    assert_eq!(active["items"].as_array().unwrap().len(), 1);
    fields(&active["items"][0], &["id", "name", "spaceId", "createdAt"]);
    assert!(id(&active["items"][0]) == id(&second_token));

    let added = admin
        .create(&members, json!({"login":"member","revision":4}))
        .await;
    assert!(added["membershipId"] != zulu["membershipId"]);
    admin.call("DELETE", &old, Value::Null, 404).await;
    first_api.call("GET", "/me", Value::Null, 401).await;
    member.call("POST", "/me/tokens", issue, 404).await;
    assert!(member.get("/me/tokens").await == active);
    let rejoined = member.get(&first_path).await;
    assert!(rejoined["membershipId"] == added["membershipId"]);
    let fresh = member.issue(&rejoined, "sync").await;
    assert!(id(&fresh) != id(&first_token));
    hub.shutdown().await.unwrap();

    // The failed stale requests left no third membership or token.
    {
        let db = store.read_only();
        let denied: i64 = db
            .query_one(
                "SELECT count(*) FROM access_events WHERE action='read_space' AND result='denied'
            AND credential_id=?1 AND target_id=?2 AND space_id=?2 AND grant_id IS NULL",
                [id(&first_token), &second],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(denied, 1);
        // The two earlier mismatches cannot account for this denial. Only
        // the request with the old membership followed the new grant.
        let stale_denied: bool = db
            .query_one(
                "SELECT initiator=?1 AND subject_id=?1 AND space_id=?2
                    AND reason='not_found' AND grant_id IS NULL
                 FROM access_events WHERE action='issue_token' AND result='denied'
                    AND sequence > (SELECT sequence FROM access_events
                        WHERE action='add_member' AND result='allowed' AND target_id=?3)",
                [
                    field(&actor, "actorId"),
                    first.as_str(),
                    field(&added, "membershipId"),
                ],
                |row| row.get(0),
            )
            .unwrap();
        assert!(stale_denied);
        for (table, old, current) in [
            (
                "memberships",
                field(zulu, "membershipId"),
                field(&added, "membershipId"),
            ),
            ("tokens", id(&first_token), id(&fresh)),
        ] {
            let sql = format!(
                "SELECT count(*) = 2 AND sum(id = ?3 AND revoked_at IS NOT NULL) = 1
                AND sum(id = ?4 AND revoked_at IS NULL) = 1 FROM {table}
                WHERE space_id = ?1 AND actor_id = ?2"
            );
            let exact: bool = db
                .query_one(
                    &sql,
                    [first.as_str(), field(&actor, "actorId"), old, current],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(exact);
        }
    }

    let hub = store.start();
    let restarted = Client::new(&hub);
    restarted
        .send(member.request("GET", "/session", Value::Null), 401)
        .await;
    restarted
        .send(first_api.request("GET", &first_path, Value::Null), 401)
        .await;
    restarted
        .send(second_api.request("GET", &second_path, Value::Null), 200)
        .await;
    assert!(restarted.bearer(field(&fresh, "token")).get("/me").await == actor);
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn the_last_member_can_leave_without_stranding_management_or_automation() {
    let store = Installation::new();
    let hub = store.start();
    let visitor = Client::new(&hub);
    let admin = visitor.login("admin", &store.password).await;
    let team = admin.team("Build").await;
    let other = admin.team("Other").await;
    let path = format!("/spaces/{team}");
    let team_space = admin.get(&path).await;
    let personal = admin.issue(&team_space, "build").await;
    let automations = format!("/admin/spaces/{team}/automations");
    let members = format!("/admin/spaces/{team}/members");
    let issue = json!({"name":"build","revision":1});
    let machine = admin.create(&automations, issue.clone()).await;
    fields(
        &machine,
        &["id", "actorId", "name", "spaceId", "createdAt", "token"],
    );
    assert!(machine["spaceId"] == team && machine["actorId"] != admin.get("/me").await["actorId"]);
    let api = visitor.bearer(field(&machine, "token"));
    let actor = json!({"actorId":machine["actorId"],"kind":"automation"});
    assert!(api.get("/me").await == actor);
    api.call(
        "POST",
        &automations,
        json!({"name":"new","revision":2}),
        403,
    )
    .await;
    api.call("GET", &format!("/spaces/{other}"), Value::Null, 404)
        .await;
    assert!(admin.call("POST", &automations, issue, 409).await["error"] == "stale_access");
    admin
        .call(
            "POST",
            &automations,
            json!({"name":"build","revision":2}),
            409,
        )
        .await;
    let before = admin.access(&team).await;
    fields(
        &before["automations"][0],
        &["id", "actorId", "name", "spaceId", "createdAt"],
    );
    let actor_id = field(&machine, "actorId");
    let mismatched = format!("/admin/spaces/{other}/automations/{actor_id}");
    admin.call("DELETE", &mismatched, Value::Null, 404).await;
    admin
        .call(
            "DELETE",
            &format!("{automations}/{}", id(&machine)),
            Value::Null,
            404,
        )
        .await;
    assert!(admin.access(&team).await == before && admin.access(&other).await["revision"] == 1);

    admin
        .delete(&format!("{members}/{}", field(&team_space, "membershipId")))
        .await;
    assert!(admin.access(&team).await["members"] == json!([]));
    let managed = admin.get("/admin/spaces").await;
    let items = managed["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|s| s["kind"] == "shared") && items.iter().any(|s| id(s) == team));
    admin.call("GET", &path, Value::Null, 404).await;
    visitor
        .bearer(field(&personal, "token"))
        .call("GET", "/me", Value::Null, 401)
        .await;
    assert!(api.get("/me").await == actor);
    let summary = api.get(&path).await;
    assert!(summary == json!({"id":team,"kind":"shared","name":"Build"}));
    assert!(api.get("/spaces").await == json!({"items":[summary]}));
    let restored = admin
        .create(&members, json!({"login":"admin","revision":3}))
        .await;
    assert!(restored["membershipId"] != team_space["membershipId"]);
    let remove = format!("{automations}/{actor_id}");
    admin.delete(&remove).await;
    api.call("GET", &path, Value::Null, 401).await;
    assert!(admin.get(&path).await["membershipId"] == restored["membershipId"]);
    assert!(admin.access(&team).await["automations"] == json!([]));
    let next = admin
        .create(&automations, json!({"name":"build","revision":5}))
        .await;
    assert!(next["actorId"] != actor_id && id(&next) != id(&machine));
    admin.call("DELETE", &remove, Value::Null, 404).await;
    visitor.bearer(field(&next, "token")).get(&path).await;
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn the_web_access_fixture_matches_a_real_team() {
    let store = Installation::with_login("north");
    let (hub, time) = store.timed();
    time.0.lock().unwrap().utc = 1_893_456_000; // 2030-01-01T00:00:00Z
    let visitor = Client::new(&hub);
    let north = visitor.login("north", &store.password).await;
    let first = north.team("First").await;
    let invitation = north.invite(&first, "south", 1).await;
    visitor
        .create(
            "/invitations/accept",
            json!({
                "token":invite_code(&invitation), "password":secret()
            }),
        )
        .await;
    let team = north.team("Second").await;
    let person = north.get("/me").await;
    let space = north.get(&format!("/spaces/{team}")).await;
    let south = north
        .create(
            &format!("/admin/spaces/{team}/members"),
            json!({"login":"south", "revision":1}),
        )
        .await;
    let east = north.invite(&team, "east", 2).await;
    time.advance(3600, 3600);
    let build = north
        .create(
            &format!("/admin/spaces/{team}/automations"),
            json!({"name":"Build", "revision":3}),
        )
        .await;

    // Replace only generated IDs, using the independent responses that issued them.
    let mut expected: Value =
        serde_json::from_str(include_str!("../../../../../fixtures/access.json")).unwrap();
    expected["members"][0]["actorId"] = person["actorId"].clone();
    expected["members"][0]["membershipId"] = space["membershipId"].clone();
    for key in ["actorId", "membershipId"] {
        expected["members"][1][key] = south[key].clone();
    }
    expected["invitations"][0]["id"] = east["id"].clone();
    for key in ["id", "actorId"] {
        expected["automations"][0][key] = build[key].clone();
    }
    expected["automations"][0]["spaceId"] = team.clone().into();
    let mut actual = north.access(&team).await;
    actual["members"]
        .as_array_mut()
        .unwrap()
        .sort_by(|a, b| field(a, "login").cmp(field(b, "login")));
    assert!(actual == expected);
    // Revision bounds match schema/OpenAPI (1..=9007199254740991) -> 400; valid mismatch -> 409.
    for (route, payload) in [
        (
            format!("/admin/spaces/{team}/members"),
            json!({"login": "west"}),
        ),
        (
            format!("/admin/spaces/{team}/invitations"),
            json!({"login": "west"}),
        ),
        (
            format!("/admin/spaces/{team}/automations"),
            json!({"name": "CI"}),
        ),
    ] {
        for bad_rev in [0_i64, 9_007_199_254_740_992_i64] {
            let mut body = payload.clone();
            body["revision"] = json!(bad_rev);
            let error = north.call("POST", &route, body, 400).await;
            assert_eq!(error["error"], "invalid_request");
        }
        let mut stale = payload;
        stale["revision"] = json!(999_i64);
        let conflict = north.call("POST", &route, stale, 409).await;
        assert_eq!(conflict["error"], "stale_access");
    }

    hub.shutdown().await.unwrap();
}
