//! Stop the actual owner during the last transaction, before the HTTP reply.
use std::{
    env,
    io::{Write, stdin},
    os::unix::process::ExitStatusExt,
    path::Path,
    process::Command,
};

use rustix::process::Signal;

use super::*;
use crate::support::Process;

async fn child_request(operation: &str) {
    let store = Store::open(Path::new("data")).unwrap();
    let hub = Hub::start(store, ORIGIN).unwrap();
    let mut input = stdin().lines().map(Result::unwrap);
    let password = input.next().unwrap();
    let user = Client::new(&hub).login("admin", &password).await;
    match operation {
        "change_password" => {
            let new = input.next().unwrap();
            let body = json!({"currentPassword":password, "newPassword":new});
            user.call("PUT", "/me/password", body, 204).await;
        }
        "remove_member" => user.delete(&input.next().unwrap()).await,
        _ => unreachable!(),
    }
    panic!("Missed transaction boundary")
}

fn interrupt(store: &Installation, operation: &str, data: &str, stage: &str) {
    let mut child = Process::spawn(
        Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "access::tests::recovery::online_changes_survive_only_with_their_event",
                "--nocapture",
            ])
            .env("HUB_STORE_PAUSE", stage)
            .env("HUB_TEST_OPERATION", operation)
            .current_dir(store.root.path()),
    );
    let pipe = child.child.stdin.as_mut().unwrap();
    writeln!(pipe, "{}\n{data}", store.password).unwrap();
    child.after(stage);
    assert!(Store::open(&store.root.path().join("data")).is_err());
    child.signal(Signal::KILL);
    assert_eq!(child.wait().signal(), Some(9));
}

#[tokio::test]
async fn online_changes_survive_only_with_their_event() {
    if let Ok(operation) = env::var("HUB_TEST_OPERATION") {
        return child_request(&operation).await;
    }
    for (stage, committed) in [("Before commit", false), ("Committed", true)] {
        check_password(stage, committed).await;
        check_removal(stage, committed).await;
    }
}

async fn check_password(stage: &str, committed: bool) {
    let store = Installation::new();
    let new = secret();
    interrupt(&store, "change_password", &new, stage);
    let (revision, events): (u32, u32) = store
        .read_only()
        .query_one(
            "SELECT revision, (SELECT count(*) FROM access_events WHERE action='change_password'
             AND result='allowed' AND initiator=actor_id AND subject_id=actor_id)
         FROM accounts WHERE login='admin'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (revision, events),
        (1 + u32::from(committed), u32::from(committed))
    );
    let hub = store.start();
    assert!(
        hub.access
            .call(false, |owner| Ok(owner.sessions.is_empty()))
            .await
            .unwrap()
    );
    let visitor = Client::new(&hub);
    let (valid, invalid) = if committed {
        (&new, &store.password)
    } else {
        (&store.password, &new)
    };
    visitor
        .call(
            "POST",
            "/session",
            json!({"login":"admin","password":invalid}),
            401,
        )
        .await;
    visitor.login("admin", valid).await;
    hub.shutdown().await.unwrap();
}

async fn check_removal(stage: &str, committed: bool) {
    let store = Installation::new();
    let hub = store.start();
    let admin = Client::new(&hub).login("admin", &store.password).await;
    let team = admin.team("Team").await;
    let space = admin.get(&format!("/spaces/{team}")).await;
    let membership = field(&space, "membershipId");
    let token = admin.issue(&space, "local").await;
    let machine = admin
        .create(
            &format!("/admin/spaces/{team}/automations"),
            json!({"name":"build", "revision":1}),
        )
        .await;
    hub.shutdown().await.unwrap();

    let path = format!("/admin/spaces/{team}/members/{membership}");
    interrupt(&store, "remove_member", &path, stage);
    let state: (bool, bool, u32) = store
        .read_only()
        .query_one(
            "SELECT m.revoked_at IS NOT NULL, t.revoked_at IS NOT NULL,
            (SELECT count(*) FROM access_events WHERE action='remove_member'
               AND target_id=m.id AND subject_id=m.actor_id AND result='allowed')
         FROM memberships m JOIN tokens t ON t.membership_id=m.id WHERE m.id=?",
            [membership],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(state, (committed, committed, u32::from(committed)));

    let hub = store.start();
    let visitor = Client::new(&hub);
    let path = format!("/spaces/{team}");
    visitor
        .bearer(field(&token, "token"))
        .call("GET", &path, Value::Null, if committed { 401 } else { 200 })
        .await;
    visitor.bearer(field(&machine, "token")).get(&path).await;
    let admin = visitor.login("admin", &store.password).await;
    admin
        .call("GET", &path, Value::Null, if committed { 404 } else { 200 })
        .await;
    assert!(admin.access(&team).await["revision"] == if committed { 3 } else { 2 });
    hub.shutdown().await.unwrap();
}
