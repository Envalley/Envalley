use super::*;
use serde_json::json;
use std::os::unix::net::{UnixListener, UnixStream};

fn profile(dir: &Path, name: &str, socket: &Path, engine: &str) -> PathBuf {
    let path = dir.join("connections").join(name);
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&path)
        .unwrap();
    let file = path.join("connection.json");
    fs::write(
        &file,
        json!({
            "transport":"unix", "socket":socket, "expectedEngineId":engine,
            "guestRouteProvided":true
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
    file
}

fn registration(space: &str, profile: &str) -> String {
    json!({"spaceId":space,"profile":profile,"name":"Build","placement":"external"}).to_string()
}

fn register(dir: &Path, input: &str) -> Process {
    run(
        hub().arg("register-site").arg(dir).stderr(Stdio::piped()),
        input,
    )
}

fn lookup(dir: &Path, space: &str, profile: &str, code: i32) -> String {
    let input = json!({"spaceId":space,"profile":profile}).to_string();
    let mut child = run(hub().arg("inspect").arg(dir).arg("--site"), &input);
    assert_eq!(child.wait().code(), Some(code));
    let lines = child.stdout.iter().collect::<Vec<_>>();
    assert_eq!(lines.len(), 1);
    lines[0].clone()
}

fn accept(listener: &UnixListener) -> UnixStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut conn = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5))
            }
            Err(e) => panic!("missing local Engine request: {e}"),
        }
    };
    conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        conn.read_exact(&mut b).unwrap();
        request.push(b[0]);
    }
    assert!(request.starts_with(b"GET /v1.53/info HTTP/1.1\r\n"));
    conn
}

fn reply(mut conn: UnixStream, body: impl AsRef<[u8]>) {
    let body = body.as_ref();
    write!(
        conn,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    conn.write_all(body).unwrap();
}

fn spaces(dir: &Path) -> (String, String) {
    let db = Connection::open(dir.join("hub.sqlite3")).unwrap();
    let personal: String = db
        .query_one("SELECT id FROM spaces", [], |r| r.get(0))
        .unwrap();
    let other = "b".repeat(32);
    db.execute(
        "INSERT INTO spaces(id,kind,name) VALUES(?,'shared','Studio')",
        [&other],
    )
    .unwrap();
    (personal, other)
}

#[test]
fn registration_is_exclusive_and_reconcilable_without_the_profile_or_engine() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    init(&dir);
    let (a, b) = spaces(&dir);
    let path = root.path().join("socket");
    let listener = UnixListener::bind(&path).unwrap();
    let file = profile(&dir, "one", &path, "Opaque:Id");
    let request = registration(&a, "one");
    let mut first = register(&dir, &request);
    let socket = accept(&listener);
    assert_failure(register(&dir, &request), "Store already in use");
    let filter = json!({"spaceId":a,"profile":"one"}).to_string();
    assert_failure(
        run(
            hub()
                .arg("inspect")
                .arg(&dir)
                .arg("--site")
                .stderr(Stdio::piped()),
            &filter,
        ),
        "Store already in use",
    );
    reply(socket, r#"{"ID":"Opaque:Id","Name":"unpublished-marker"}"#);
    assert!(first.wait().success());
    let line = first.stdout.iter().next().unwrap();
    assert_eq!(lookup(&dir, &a, "one", 0), line);
    assert!(line.starts_with("Site id=") && line.ends_with(&format!(" space_id={a}")));
    assert_failure(register(&dir, &request), "Registration not permitted");

    let second = root.path().join("second");
    let alias = UnixListener::bind(&second).unwrap();
    profile(&dir, "two", &second, "Opaque:Id");
    drop(listener);
    for space in [&a, &b] {
        let dup = register(&dir, &registration(space, "two"));
        reply(accept(&alias), r#"{"ID":"Opaque:Id"}"#);
        assert_failure(dup, "Registration not permitted");
    }
    assert_eq!(lookup(&dir, &b, "one", 0), "not_registered");
    assert_eq!(lookup(&dir, &a, "two", 0), "not_registered");

    // A second binding in the same space with the same display name
    // commits even if the caller loses the report.
    profile(&dir, "three", &second, "opaque:id");
    let (_reader, writer) = support::full_pipe();
    let mut lost = Process::spawn_with_io(
        hub().arg("register-site").arg(&dir).stderr(Stdio::piped()),
        stdin(&registration(&a, "three")),
        writer,
    );
    reply(accept(&alias), r#"{"ID":"opaque:id"}"#);
    assert_eq!(lost.wait().code(), Some(1));
    let recovered = lookup(&dir, &a, "three", 0);
    assert!(recovered.starts_with("Site id=") && recovered != line);
    fs::remove_file(file).unwrap();
    let db = Connection::open(dir.join("hub.sqlite3")).unwrap();
    db.execute_batch("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<101)
        INSERT INTO access_events(id,created_at,history_id,initiator,action,result,reason)
        SELECT lower(hex(randomblob(16))), unixepoch(), history_id,'anonymous','get_actor','denied','unauthenticated' FROM hub_metadata,n").unwrap();
    let count: i64 = db
        .query_one("SELECT count(*) FROM sites", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);
    drop(db);
    let report = inspect(&dir, 0);
    assert!(report.contains(&line) && report.contains(&recovered));
    assert!(!report.contains("unpublished-marker") && !report.contains("Opaque:Id"));
    assert_eq!(lookup(&dir, &a, "one", 0), line);
    assert_eq!(lookup(&dir, &a, "three", 0), recovered);
    let mut server = serve(&dir);
    status(server.address());
    assert_failure(register(&dir, &request), "Store already in use");
    server.signal(Signal::TERM);
    assert!(server.wait().success());
    assert_eq!(lookup(&dir, &a, "one", 0), line);

    for (n, corruption) in [
        format!("UPDATE sites SET space_id='{b}' WHERE profile='one'"),
        "DELETE FROM access_events WHERE action='register_site' AND result='allowed'".into(),
        "DELETE FROM sites WHERE profile='one'".into(),
        "INSERT INTO access_events(id,created_at,history_id,initiator,action,space_id,target_id,result,reason)
         SELECT lower(hex(randomblob(16))),created_at,history_id,initiator,action,space_id,target_id,result,reason FROM access_events WHERE action='register_site' AND result='allowed'".into(),
        "UPDATE access_events SET initiator='anonymous' WHERE action='register_site' AND result='allowed'".into(),
        "UPDATE access_events SET reason='ok' WHERE action='register_site' AND result='denied'".into(),
        "UPDATE access_events SET reason='release_changed' WHERE action='register_site' AND result='denied'".into(),
        "UPDATE sites SET name='bad'||char(10)".into(),
    ].into_iter().enumerate() {
        let copy = copy_store(&dir,&format!("corrupt-{n}"));
        Connection::open(copy.join("hub.sqlite3")).unwrap().execute_batch(&corruption).unwrap();
        let db_path = copy.join("hub.sqlite3");
        let before = fs::read(&db_path).unwrap();
        assert_eq!(lookup(&copy,&a,"one",2),"inspection only");
        assert!(!inspect(&copy,2).lines().any(|l| l.starts_with("Site ")));
        fail(hub().arg("serve").arg(&copy), "Cannot open store");
        assert_failure(register(&copy,&request),"");
        assert!(fs::read(db_path).unwrap() == before);
    }
}

#[test]
fn invalid_local_requests_and_unverified_info_do_not_register() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    init(&dir);
    let (space, _) = spaces(&dir);
    let path = root.path().join("socket");
    let listener = UnixListener::bind(&path).unwrap();
    let file = profile(&dir, "builder", &path, "engine");
    let request = registration(&space, "builder");
    for invalid in [
        request.replace("external", "managed"),
        request.replace("builder", "../other"),
        request.replace("builder", "Builder"),
        request.replace("Build", "bad\\nname"),
        request.replace("Build", " "),
        request.replacen('{', r#"{"profile":"builder","#, 1),
        request.replacen('{', r#"{"other":null,"#, 1),
        request.replace(r#""placement":"external","#, ""),
        format!(r#"["{space}","Build","builder","external"]"#),
    ] {
        assert_failure(register(&dir, &invalid), "Invalid registration request");
    }
    assert_failure(
        register(&dir, &registration(&"c".repeat(32), "builder")),
        "Registration not permitted",
    );
    let good = fs::read_to_string(&file).unwrap();
    let reject = || assert_failure(register(&dir, &request), "Cannot verify");
    for bad in [
        good.replace("unix", "http"),
        good.replace("engine", " engine"),
        good.replace("engine", ""),
        good.replace("engine", "bad\\u0000id"),
        good.replacen('{', r#"{"origin":null,"#, 1),
        good.replacen('{', r#"{"unknown":true,"#, 1),
        good.replacen('{', r#"{"statsContainerId":"short","#, 1),
        good.replacen('{', r#"{"socket":"relative","#, 1),
        good.replacen('{', r#"{"guestRouteProvided":false,"#, 1),
        format!("{good}{}", " ".repeat(16384)),
    ] {
        fs::write(&file, bad).unwrap();
        reject();
    }
    fs::write(&file, &good).unwrap();
    fs::set_permissions(&file, Permissions::from_mode(0o644)).unwrap();
    reject();
    fs::set_permissions(&file, Permissions::from_mode(0o600)).unwrap();
    let link = root.path().join("link");
    fs::hard_link(&file, &link).unwrap();
    reject();
    fs::remove_file(&link).unwrap();
    fs::rename(&file, &link).unwrap();
    symlink(&link, &file).unwrap();
    reject();
    fs::remove_file(&file).unwrap();
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &file,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .unwrap();
    reject();
    fs::remove_file(&file).unwrap();
    fs::rename(&link, &file).unwrap();
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    for bad in [
        br#"{"ID":"wrong"}"#.as_slice(),
        br#"{"ID":"engine","ID":"engine"}"#,
        br#"["engine"]"#,
        br#"{"id":"engine"}"#,
        b"{",
        b"{\"ID\":\"engine\",\"Name\":\"\xff\"}",
    ] {
        let child = register(&dir, &request);
        reply(accept(&listener), bad);
        assert_failure(child, "Cannot verify");
    }
    let child = register(&dir, &request);
    accept(&listener)
        .write_all(b"HTTP/1.1 302 Found\r\nLocation: /v1.53/info\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    assert_failure(child, "Cannot verify");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let report = inspect(&dir, 0);
    assert!(!report.contains("builder") && !report.contains("wrong"));
    assert!(!report.lines().any(|l| l.starts_with("Site ")));
    assert!(report.contains("action=register_site result=denied"));
    assert_eq!(lookup(&dir, &space, "builder", 0), "not_registered");
}
