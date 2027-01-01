#[path = "lifecycle/sites.rs"]
mod sites;
mod support;

use std::{
    collections::HashSet,
    fs::{self, DirBuilder, File, Permissions},
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use argon2::{Argon2, PasswordHash, PasswordVerifier};
use rusqlite::{Connection, OpenFlags, types::Value};
use rustix::process::Signal;
use support::{Process, status};
use tempfile::tempdir;

const HUB: &str = env!("CARGO_BIN_EXE_app-hub");

fn hub() -> Command {
    let mut cmd = Command::new(HUB);
    cmd.env_remove("HOST")
        .env_remove("ENVALLEY_PUBLIC_ORIGIN")
        .env("PORT", "0");
    cmd
}

fn credentials(login: &str) -> String {
    format!("{login}\nSynthetic input for {login}\nSynthetic input for {login}\n")
}

fn stdin(data: &str) -> io::PipeReader {
    let (reader, mut writer) = io::pipe().unwrap();
    writer.write_all(data.as_bytes()).unwrap();
    reader
}

fn run(cmd: &mut Command, input: &str) -> Process {
    Process::spawn_with_io(cmd, stdin(input), Stdio::piped())
}

fn fail(cmd: &mut Command, reason: &str) {
    assert_failure(run(cmd.stderr(Stdio::piped()), ""), reason);
}

fn reset_fails(dir: &Path, reason: &str) {
    let reset = run(
        hub()
            .arg("reset-password")
            .arg(dir)
            .arg("admin")
            .stderr(Stdio::piped()),
        "New synthetic input\nNew synthetic input\n",
    );
    assert_failure(reset, reason);
}

fn assert_failure(mut process: Process, reason: &str) {
    let code = process.wait();
    let mut error = String::new();
    process
        .child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut error)
        .unwrap();
    assert_eq!(code.code(), Some(1));
    assert!(error.contains(reason), "Expected error containing {reason}");
    assert!(!error.contains("synthetic input") && !error.contains("Synthetic input"));
    assert!(process.stdout.iter().next().is_none());
}

fn inspect(dir: &Path, code: i32) -> String {
    let mut proc = Process::spawn(hub().arg("inspect").arg(dir));
    assert_eq!(proc.wait().code(), Some(code));
    let output = proc.stdout.iter().collect::<Vec<_>>().join("\n");
    assert_eq!(output.contains("inspection only"), code == 2);
    output
}

fn init(dir: &Path) {
    let mut init = run(hub().arg("init").arg(dir), &credentials("Admin"));
    assert!(init.wait().success());
    let lines = init.stdout.iter().collect::<Vec<_>>().join("\n");
    assert!(lines.contains("Initialized") && lines.contains("Run envalley-hub serve DIR"));
}

fn copy_store(source: &Path, name: &str) -> PathBuf {
    let dir = source.with_file_name(name);
    DirBuilder::new().mode(0o700).create(&dir).unwrap();
    for file in ["hub.sqlite3", "installation.json"] {
        fs::copy(source.join(file), dir.join(file)).unwrap();
    }
    dir
}

fn serve(dir: &Path) -> Process {
    Process::spawn(hub().arg("serve").arg(dir))
}

fn reject_twice(dir: &Path, reason: &str, check: impl Fn()) {
    for _ in 0..2 {
        fail(hub().arg("serve").arg(dir), reason);
        check();
    }
}

fn read_id(dir: &Path) -> String {
    // Let SQLite clean up idle journal files before the sidecar link checks.
    let db =
        Connection::open_with_flags(dir.join("hub.sqlite3"), OpenFlags::SQLITE_OPEN_READ_WRITE)
            .unwrap();
    db.query_one(
        "SELECT store_id FROM hub_metadata WHERE id = 1",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

#[test]
fn init_has_one_winner_and_never_replaces_a_directory() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    // Keep the last line unterminated until both processes are running.
    let contender = |login: &str| {
        let mut p = Process::spawn(hub().arg("init").arg(&dir).stderr(Stdio::piped()));
        p.child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(credentials(login).trim_end().as_bytes())
            .unwrap();
        p
    };
    let mut first = contender("First");
    let mut second = contender("Second");
    assert!(!dir.try_exists().unwrap());
    for contender in [&mut first, &mut second] {
        contender
            .child
            .stdin
            .take()
            .unwrap()
            .write_all(b"\n")
            .unwrap();
    }

    let (loser, winner) = if first.wait().success() {
        (second, "First")
    } else {
        assert!(second.wait().success());
        (first, "Second")
    };
    assert_failure(loser, "Cannot create data directory");
    {
        let db = Connection::open(dir.join("hub.sqlite3")).unwrap();
        let (login, phc): (String, String) = db
            .query_one(
                "SELECT login, phc FROM accounts a
             JOIN spaces s ON s.owner_id = a.actor_id
             JOIN memberships m ON m.actor_id = a.actor_id AND m.space_id = s.id
             JOIN hub_metadata h ON h.admin_actor_id = a.actor_id
             WHERE s.kind = 'personal' AND m.revoked_at IS NULL",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(login, winner.to_lowercase());
        assert!(
            Argon2::default()
                .verify_password(
                    format!("Synthetic input for {winner}").as_bytes(),
                    &PasswordHash::new(&phc).unwrap(),
                )
                .is_ok()
        );
        let count: u32 = db
            .query_one("SELECT count(*) FROM actors", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }
    for file in ["installation.json", "hub.sqlite3"] {
        assert_eq!(fs::metadata(dir.join(file)).unwrap().mode() & 0o777, 0o600);
    }
    assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
    let id = read_id(&dir);
    let reject_init = |path: &Path| {
        assert_failure(
            run(
                hub().arg("init").arg(path).stderr(Stdio::piped()),
                &credentials("Other"),
            ),
            "run inspect before retrying",
        )
    };
    reject_init(&dir);
    assert_eq!(id, read_id(&dir));

    let empty = root.path().join("empty");
    fs::create_dir(&empty).unwrap();
    let link = root.path().join("link");
    symlink(&empty, &link).unwrap();
    for path in [
        empty.clone(),
        link,
        dir.join("hub.sqlite3"),
        root.path().join("absent/new"),
    ] {
        reject_init(&path);
    }
    assert!(empty.read_dir().unwrap().next().is_none());
    init(&root.path().join("another"));
    assert_ne!(id, read_id(&root.path().join("another")));
}

// The child cannot print its assigned port while stdout is blocked. Match
// only its own listening socket, without reserving and releasing a test port.
fn child_listener(pid: u32) -> Option<SocketAddr> {
    let process = PathBuf::from(format!("/proc/{pid}"));
    let descriptors: HashSet<_> = fs::read_dir(process.join("fd"))
        .unwrap()
        .flatten()
        .filter_map(|entry| fs::read_link(entry.path()).ok())
        .collect();
    let sockets = fs::read_to_string(process.join("net/tcp")).unwrap();
    for row in sockets.lines().skip(1) {
        let fields: Vec<_> = row.split_ascii_whitespace().collect();
        if fields[3] == "0A" && descriptors.contains(Path::new(&format!("socket:[{}]", fields[9])))
        {
            let (host, port) = fields[1].split_once(':').unwrap();
            let address = Ipv4Addr::from(u32::from_str_radix(host, 16).unwrap().to_ne_bytes());
            assert_eq!(address, Ipv4Addr::LOCALHOST);
            return Some((address, u16::from_str_radix(port, 16).unwrap()).into());
        }
    }
    None
}

#[test]
fn a_full_output_pipe_cannot_hold_up_init_serving_or_shutdown() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    let (_reader, writer) = support::full_pipe();

    let run = |action: &str| {
        Process::spawn_with_io(
            hub()
                .arg(action)
                .arg(&dir)
                .stderr(writer.try_clone().unwrap()),
            stdin(&credentials("Admin")),
            writer.try_clone().unwrap(),
        )
        .wait()
        .code()
    };
    assert_eq!(run("init"), Some(0));
    // The operator cannot rely on an incomplete inspection report.
    assert_eq!(run("inspect"), Some(1));
    let mut owner = serve(&dir);
    let addr = owner.address();
    let pair = status(addr);
    assert_eq!(run("serve"), Some(1));
    assert_eq!(status(addr), pair);
    owner.signal(Signal::TERM);
    assert!(owner.wait().success());
    for stop in [Signal::INT, Signal::TERM] {
        let mut server = Process::spawn_with_io(
            hub().arg("serve").arg(&dir),
            Stdio::null(),
            writer.try_clone().unwrap(),
        );
        let start = Instant::now();
        let address = loop {
            assert!(server.child.try_wait().unwrap().is_none());
            if let Some(address) = child_listener(server.child.id()) {
                break address;
            }
            assert!(start.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(5));
        };
        let current = status(address);
        assert_eq!(current["storeId"], pair["storeId"]);
        assert_ne!(current["runId"], pair["runId"]);
        server.signal(stop);
        assert!(server.wait().success());
        assert!(inspect(&dir, 0).contains("Consistent installation"));
    }
}

#[test]
fn restarts_preserve_one_id_and_exclude_competitors_even_when_idle() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    let alias = root.path().join("alias");
    init(&dir);
    symlink(&dir, &alias).unwrap();
    let id = read_id(&dir);
    let mut runs = HashSet::new();
    for stop in [
        Signal::INT,
        Signal::KILL,
        Signal::TERM,
        Signal::KILL,
        Signal::TERM,
    ] {
        let mut owner = serve(&dir);
        let addr = owner.address();
        assert_eq!(
            owner.after("Open "),
            format!("http://localhost:{}/", addr.port())
        );
        let pair = status(addr);
        assert_eq!(pair["storeId"], id);
        assert!(runs.insert(pair["runId"].clone()));
        for path in [dir.clone(), dir.join("."), alias.clone()] {
            fail(hub().arg("serve").arg(&path), "Store already in use");
            fail(hub().arg("inspect").arg(&path), "Store already in use");
            reset_fails(&path, "Store already in use");
            assert_eq!(status(addr), pair);
        }
        owner.signal(stop);
        let exit = owner.wait();
        if stop == Signal::KILL {
            assert_eq!(exit.signal(), Some(9));
        } else {
            assert!(exit.success());
            assert_eq!(read_id(&dir), id);
        }
    }
}

#[test]
fn bad_arguments_and_bind_failures_are_distinct_and_release_the_lock() {
    let root = tempdir().unwrap();
    let dir = root.path().join("data");
    init(&dir);
    for args in [
        &[][..],
        &["init"],
        &["serve", ""],
        &["run", "."],
        &["serve", ".", "extra"],
        &["init", ".", "extra"],
        &["inspect", ".", "extra"],
        &["reset-password", "."],
        &["reset-password", ".", "admin", "extra"],
    ] {
        fail(hub().args(args), "Usage:");
    }
    for host in ["", "localhost"] {
        fail(
            hub().arg("serve").arg(&dir).env("HOST", host),
            "Set HOST to an IP address",
        );
    }
    for port in ["", "-1", "+1", "65536", "xyz"] {
        fail(
            hub().arg("serve").arg(&dir).env("PORT", port),
            "Set PORT to a decimal number in 0..65535",
        );
    }
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    fail(
        hub()
            .arg("serve")
            .arg(&dir)
            .env("PORT", busy.local_addr().unwrap().port().to_string()),
        "Cannot bind",
    );
    let mut server = serve(&dir);
    status(server.address());
    server.signal(Signal::TERM);
    assert!(server.wait().success());
}

#[test]
fn only_an_explicit_canonical_origin_can_replace_the_local_address() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    init(&dir);
    for host in ["0.0.0.0", "127.0.0.2"] {
        fail(
            hub().arg("serve").arg(&dir).env("HOST", host),
            "ENVALLEY_PUBLIC_ORIGIN",
        );
    }
    for origin in [
        "http://hub.example.org",
        "https://hub.example.org/path",
        "https://hub.example.org?query",
        "https://hub.example.org#fragment",
        "https://demo@hub.example.org",
    ] {
        fail(
            hub()
                .arg("serve")
                .arg(&dir)
                .env("ENVALLEY_PUBLIC_ORIGIN", origin),
            "canonical HTTPS",
        );
    }
    let mut hub = Process::spawn(
        hub()
            .arg("serve")
            .arg(&dir)
            .env("ENVALLEY_PUBLIC_ORIGIN", "https://hub.example.org"),
    );
    status(hub.address());
    assert_eq!(hub.after("Open "), "https://hub.example.org/");
    hub.signal(Signal::TERM);
    assert!(hub.wait().success());
}

#[test]
fn incomplete_or_invalid_input_never_creates_a_directory() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    for (input, message) in [
        ("", "Incomplete input line"),
        ("admin\n", "Incomplete input line"),
        (
            "admin\nSynthetic input one\nSynthetic input one",
            "Incomplete input line",
        ),
        (
            "admin\nSynthetic input one\nSynthetic input two\n",
            "Passwords do not match",
        ),
        ("admin\nshort\nshort\n", "15"),
        ("admin\naaaaaaaaaaaaaaaa\naaaaaaaaaaaaaaaa\n", "15"),
        (
            "!invalid\nSynthetic input one\nSynthetic input one\n",
            "ASCII",
        ),
        ("admin\nSynthetic input \0\nSynthetic input \0\n", "15"),
        (&"z".repeat(4096), "Input line too long"),
    ] {
        assert_failure(
            run(hub().arg("init").arg(&dir).stderr(Stdio::piped()), input),
            message,
        );
        assert!(!dir.exists());
    }
}

#[test]
fn private_stdin_preserves_spaces_and_normalizes_login_and_password() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    let mut created = run(
        hub().arg("init").arg(&dir),
        "AdMiN\r\n Synthetic input e\u{301} \r\n Synthetic input é \r\n",
    );
    assert!(created.wait().success());
    let original = inspect(&dir, 0);
    assert!(!original.contains("Synthetic input") && !original.contains("admin\n"));
    let check = |expected: &str, version: u32| {
        let db = Connection::open(dir.join("hub.sqlite3")).unwrap();
        let (phc, revision): (String, u32) = db
            .query_one(
                "SELECT phc, revision FROM accounts WHERE login='admin'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(revision, version);
        assert!(
            Argon2::default()
                .verify_password(expected.as_bytes(), &PasswordHash::new(&phc).unwrap())
                .is_ok()
        );
    };
    check(" Synthetic input é ", 1);
    let command = |login: &str, input: &str| {
        run(
            hub()
                .arg("reset-password")
                .arg(&dir)
                .arg(login)
                .stderr(Stdio::piped()),
            input,
        )
    };
    let pair = "New synthetic input\nNew synthetic input\n";
    assert_failure(command("missing", pair), "existing account");
    assert_failure(command("admin", pair.trim_end()), "Incomplete input line");
    assert_eq!(inspect(&dir, 0), original);
    assert_failure(
        command("admin", " New synthetic input\nNew synthetic input\n"),
        "Passwords do not match",
    );
    assert!(
        command(
            "ADMIN",
            "New synthetic input é\nNew synthetic input e\u{301}\n"
        )
        .wait()
        .success(),
        "password reset with NFC-equivalent confirmation failed",
    );
    check("New synthetic input é", 2);
    let changed = inspect(&dir, 0);
    assert!(changed.contains("reset_password") && changed.contains("local_operator"));
}

#[test]
fn missing_invalid_and_read_only_stores_are_not_repaired() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    reject_twice(&dir, "Cannot resolve", || assert!(!dir.exists()));
    init(&dir);
    let db = dir.join("hub.sqlite3");
    let id = read_id(&dir);
    fs::rename(&db, root.path().join("held")).unwrap();
    reject_twice(&dir, "Cannot find hub.sqlite3", || assert!(!db.exists()));
    reset_fails(&dir, "Cannot find hub.sqlite3");
    assert!(inspect(&dir, 2).contains(&id));
    assert!(!db.exists());

    let bytes = b"something other than SQLite";
    fs::write(&db, bytes).unwrap();
    fs::set_permissions(&db, Permissions::from_mode(0o600)).unwrap();
    let unchanged = || assert!(fs::read(&db).unwrap() == bytes, "database bytes changed");
    reject_twice(&db, "Expected a data directory", unchanged);
    reject_twice(&dir, "Cannot read hub.sqlite3", unchanged);
    reset_fails(&dir, "Cannot read hub.sqlite3");
    assert!(inspect(&dir, 2).contains(&id));
    unchanged();

    let valid = root.path().join("valid");
    init(&valid);
    let id = read_id(&valid);
    fs::set_permissions(valid.join("hub.sqlite3"), Permissions::from_mode(0o400)).unwrap();
    reject_twice(&valid, "read-only", || assert_eq!(read_id(&valid), id));
    reset_fails(&valid, "read-only");
    assert!(inspect(&valid, 0).contains(&id));
}

#[test]
fn no_indirection_through_database_or_sqlite_sidecars() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    init(&dir);
    let id = read_id(&dir);
    let db = dir.join("hub.sqlite3");
    let original = root.path().join("held");
    fs::rename(&db, &original).unwrap();
    let reject = || {
        fail(
            hub().arg("serve").arg(&dir),
            "without symbolic or hard links",
        );
        reset_fails(&dir, "without symbolic or hard links");
        assert!(inspect(&dir, 2).contains(&id));
    };
    symlink(&original, &db).unwrap();
    reject();
    fs::remove_file(&db).unwrap();
    fs::hard_link(&original, &db).unwrap();
    assert_eq!(fs::metadata(&db).unwrap().nlink(), 2);
    reject();
    fs::remove_file(original).unwrap();

    let marker = root.path().join("marker");
    fs::write(&marker, "unchanged").unwrap();
    for name in ["hub.sqlite3-wal", "hub.sqlite3-shm", "hub.sqlite3-journal"] {
        let link = dir.join(name);
        symlink(&marker, &link).unwrap();
        reject();
        fs::remove_file(&link).unwrap();
        fs::hard_link(&marker, &link).unwrap();
        reject();
        fs::remove_file(link).unwrap();
        assert_eq!(fs::read_to_string(&marker).unwrap(), "unchanged");
    }
    assert_eq!(read_id(&dir), id);
}

fn rows(db: &Connection, sql: &str) -> Vec<Vec<Value>> {
    let mut statement = db.prepare(sql).unwrap();
    let count = statement.column_count();
    statement
        .query_map([], |row| (0..count).map(|i| row.get(i)).collect())
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn reject_unchanged(dir: &Path, reason: &str, data: &[&str]) {
    let snapshot = || {
        let db =
            Connection::open_with_flags(dir.join("hub.sqlite3"), OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        [
            "PRAGMA journal_mode",
            "SELECT type, name, sql FROM sqlite_schema ORDER BY name",
        ]
        .into_iter()
        .chain(data.iter().copied())
        .map(|sql| rows(&db, sql))
        .collect::<Vec<_>>()
    };
    let before = snapshot();
    reject_twice(dir, reason, || assert!(snapshot() == before));
    reset_fails(dir, reason);
    assert!(snapshot() == before);
    inspect(dir, 2);
    assert!(snapshot() == before);
}

#[test]
fn initialized_metadata_rejects_another_key() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    init(&dir);
    let id = read_id(&dir);
    let db = Connection::open(dir.join("hub.sqlite3")).unwrap();
    let error = db.execute("UPDATE hub_metadata SET id=2", []).unwrap_err();
    assert_eq!(
        error.sqlite_error().unwrap().extended_code.get(),
        rusqlite::ffi::SQLITE_CONSTRAINT_CHECK
    );
    assert_eq!(read_id(&dir), id);
}

#[test]
fn metadata_column_contract() {
    // Every schema returns the same valid row. Only the column declarations differ.
    let root = tempdir().unwrap();
    let source = root.path().join("source");
    init(&source);
    let id = read_id(&source);
    let generated = format!("store_id TEXT GENERATED ALWAYS AS ('{id}') STORED NOT NULL");
    for (index, (current, changed)) in [
        ("id INTEGER PRIMARY KEY", "id INTEGER"),
        ("id INTEGER PRIMARY KEY", "id INT PRIMARY KEY"),
        ("store_id TEXT NOT NULL", "store_id TEXT"),
        ("store_id TEXT NOT NULL", "store_id ANY NOT NULL"),
        ("store_id TEXT NOT NULL", generated.as_str()),
        (
            "admin_actor_id TEXT NOT NULL REFERENCES accounts(actor_id)",
            "admin_actor_id TEXT NOT NULL",
        ),
        ("CHECK(id = 1)", "CHECK(id > 0)"),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = copy_store(&source, &index.to_string());
        let db = Connection::open(dir.join("hub.sqlite3")).unwrap();
        let create: String = db
            .query_one(
                "SELECT sql FROM sqlite_schema WHERE name='hub_metadata'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(create.contains(current));
        let altered = create.replace(current, changed);
        let columns = if changed == generated {
            "id, history_id, admin_actor_id"
        } else {
            "id, store_id, history_id, admin_actor_id"
        };
        db.execute_batch(&format!(
            "ALTER TABLE hub_metadata RENAME TO original;
             {altered};
             INSERT INTO hub_metadata ({columns}) SELECT {columns} FROM original;
             DROP TABLE original",
        ))
        .unwrap();
        drop(db);
        assert_eq!(read_id(&dir), id);
        reject_unchanged(
            &dir,
            "Unexpected database schema",
            &["SELECT * FROM hub_metadata"],
        );
    }
}

#[test]
fn unsuitable_sqlite_data_never_triggers_repairs() {
    let root = tempdir().unwrap();
    let source = root.path().join("source");
    init(&source);
    for (index, (change, reason)) in [
        ("PRAGMA journal_mode=DELETE", "Expected WAL"),
        ("DELETE FROM hub_metadata", "Expected one hub_metadata row"),
        ("UPDATE hub_metadata SET store_id='gggggggggggggggggggggggggggggggg'", "Invalid hub_metadata"),
        ("UPDATE hub_metadata SET store_id='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'", "Invalid hub_metadata"),
        ("UPDATE hub_metadata SET store_id='ab'", "Invalid hub_metadata"),
        ("UPDATE hub_metadata SET id=2", "Invalid hub_metadata key"),
        ("INSERT INTO hub_metadata SELECT 2,store_id,history_id,admin_actor_id FROM hub_metadata",
         "Expected one hub_metadata row"),
        ("ALTER TABLE hub_metadata RENAME TO original;
          CREATE VIEW hub_metadata AS SELECT * FROM original", "Unexpected database schema"),
        ("ALTER TABLE hub_metadata ADD COLUMN unexpected TEXT", "Unexpected database schema"),
        ("DROP INDEX active_members", "Unexpected database schema"),
        ("UPDATE accounts SET phc = 'invalid'", "Invalid administrator account"),
        ("DELETE FROM accounts", "Cannot verify the initial administrator"),
        ("DELETE FROM access_events", "Cannot verify the initial administrator"),
        ("UPDATE memberships SET actor_id=lower(hex(randomblob(16)))", "Broken database reference"),
        ("DELETE FROM memberships", "Inconsistent access records"),
        ("UPDATE memberships SET revoked_at=unixepoch()", "Inconsistent access records"),
    ].into_iter().enumerate() {
        let dir = copy_store(&source, &index.to_string());
        let path = dir.join("hub.sqlite3");
        Connection::open(&path).unwrap().execute_batch(&format!(
            "PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON; {change}"
        )).unwrap();
        reject_unchanged(&dir, reason, &[
            "SELECT * FROM hub_metadata ORDER BY id", "SELECT * FROM accounts",
            "SELECT * FROM memberships", "SELECT * FROM access_events",
        ]);
        if change == "PRAGMA journal_mode=DELETE" {
            let report = inspect(&dir,2);
            let (_, details) = report.split_once("inspection only: Expected WAL").unwrap();
            assert!(details.contains("Membership") && details.contains("action=initialize"));
        }
    }
}

#[test]
fn a_saved_schema_snapshot_cannot_hide_a_third_column() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    init(&dir);
    Connection::open(dir.join("hub.sqlite3"))
        .unwrap()
        .execute_batch(
            "CREATE TABLE pragma_table_list AS SELECT * FROM pragma_table_list;
             ALTER TABLE hub_metadata ADD COLUMN unexpected TEXT;
             UPDATE hub_metadata SET unexpected = 'preserve this value'",
        )
        .unwrap();
    reject_unchanged(
        &dir,
        "Unexpected database schema",
        &[
            "SELECT * FROM hub_metadata ORDER BY id",
            "SELECT * FROM pragma_table_list ORDER BY schema, name",
        ],
    );
}

#[test]
fn foreign_and_old_databases_keep_their_schema_journal_mode_and_rows() {
    let root = tempdir().unwrap();
    let source = root.path().join("source");
    init(&source);
    let id = read_id(&source);
    for (name, sql, query) in [
        (
            "other",
            "CREATE TABLE example(value TEXT);
                   INSERT INTO example VALUES ('leave me here')"
                .to_owned(),
            "SELECT * FROM example",
        ),
        (
            "old",
            format!(
                "CREATE TABLE hub_metadata (
                     id INTEGER PRIMARY KEY CHECK(id = 1), store_id TEXT NOT NULL);
                 INSERT INTO hub_metadata VALUES (1, '{id}')"
            ),
            "SELECT * FROM hub_metadata",
        ),
    ] {
        let dir = copy_store(&source, name);
        let path = dir.join("hub.sqlite3");
        File::create(&path).unwrap();
        Connection::open(&path)
            .unwrap()
            .execute_batch(&format!("PRAGMA journal_mode=WAL; {sql}"))
            .unwrap();
        reject_unchanged(&dir, "Unexpected database schema", &[query]);
    }
}

#[test]
fn operator_proof_is_required_before_any_database_access() {
    let root = tempdir().unwrap();
    let source = root.path().join("source");
    init(&source);
    let unchanged = fs::read(source.join("hub.sqlite3")).unwrap();
    for (fault, reason) in [
        ("open-directory", "0700"),
        ("open-file", "0600"),
        ("read-only-file", "0600"),
        ("missing", "installation.json"),
        ("invalid", "installation.json"),
        ("array", "JSON object"),
        ("symlink", "installation.json"),
        ("hard-link", "without symbolic or hard links"),
    ] {
        let dir = copy_store(&source, fault);
        let anchor = dir.join("installation.json");
        match fault {
            "open-directory" => fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap(),
            "open-file" => fs::set_permissions(&anchor, Permissions::from_mode(0o644)).unwrap(),
            "read-only-file" => {
                fs::set_permissions(&anchor, Permissions::from_mode(0o400)).unwrap()
            }
            "missing" => fs::remove_file(&anchor).unwrap(),
            "invalid" => fs::write(&anchor, r#"{"Synthetic input": true}"#).unwrap(),
            "array" => {
                let record: serde_json::Value =
                    serde_json::from_slice(&fs::read(&anchor).unwrap()).unwrap();
                let fields = [&record["storeId"], &record["historyId"], &record["mode"]];
                fs::write(&anchor, serde_json::to_vec(&fields).unwrap()).unwrap();
            }
            "symlink" => {
                fs::remove_file(&anchor).unwrap();
                symlink(source.join("installation.json"), &anchor).unwrap();
            }
            "hard-link" => fs::hard_link(&anchor, root.path().join("alias")).unwrap(),
            _ => unreachable!(),
        }
        fail(hub().arg("serve").arg(&dir), reason);
        fail(hub().arg("inspect").arg(&dir), reason);
        reset_fails(&dir, reason);
        assert!(fs::read(dir.join("hub.sqlite3")).unwrap() == unchanged);
        assert!(!dir.join("hub.sqlite3-shm").exists());
        assert!(!dir.join("hub.sqlite3-wal").exists());
    }
}

fn change_record(dir: &Path, field: &str, value: &str) {
    let anchor = dir.join("installation.json");
    let mut record: serde_json::Value =
        serde_json::from_slice(&fs::read(&anchor).unwrap()).unwrap();
    assert_ne!(record[field], value);
    record[field] = value.into();
    fs::write(anchor, serde_json::to_vec(&record).unwrap()).unwrap();
}

#[test]
fn a_closed_mode_allows_only_inspection_even_with_matching_ids() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    init(&dir);
    let original = inspect(&dir, 0);
    change_record(&dir, "mode", "closed");
    reject_unchanged(
        &dir,
        "mode is not normal",
        &["SELECT * FROM accounts", "SELECT * FROM memberships"],
    );
    let text = inspect(&dir, 2);
    assert!(text.contains("mode is not normal"));
    assert_eq!(text.lines().next(), original.lines().next());
    assert!(text.contains("Membership") && text.contains("initialize"));
}

#[test]
fn rejected_open_preserves_the_main_file_and_committed_wal_byte_for_byte() {
    if let Ok(case) = std::env::var("HUB_WAL_CASE") {
        let db = Connection::open("hub.sqlite3").unwrap();
        db.execute_batch("PRAGMA wal_autocheckpoint=0; UPDATE accounts SET revision = 2")
            .unwrap();
        if case == "schema" {
            db.execute_batch("ALTER TABLE accounts ADD COLUMN extra TEXT")
                .unwrap();
        }
        println!("Transaction committed");
        io::stdin().read_exact(&mut [0]).unwrap();
        panic!("Expected process termination");
    }

    let root = tempdir().unwrap();
    let source = root.path().join("source");
    init(&source);
    for (case, reason) in [
        ("history", "identifiers differ"),
        ("schema", "Unexpected database schema"),
    ] {
        let dir = copy_store(&source, case);
        let mut writer = Process::spawn(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "rejected_open_preserves_the_main_file_and_committed_wal_byte_for_byte",
                    "--nocapture",
                ])
                .env("HUB_WAL_CASE", case)
                .current_dir(&dir),
        );
        writer.after("Transaction committed");
        writer.signal(Signal::KILL);
        assert_eq!(writer.wait().signal(), Some(9));
        if case == "history" {
            change_record(&dir, "historyId", "aabbccdd00112233eeff445566778899");
        }
        let bytes = || {
            (
                fs::read(dir.join("hub.sqlite3")).unwrap(),
                fs::read(dir.join("hub.sqlite3-wal")).unwrap(),
            )
        };
        let before = bytes();
        assert!(!before.1.is_empty());
        fail(hub().arg("serve").arg(&dir), reason);
        assert!(bytes() == before);
        reset_fails(&dir, reason);
        assert!(bytes() == before);
        reset_fails(&dir, "run inspect");
        assert!(bytes() == before);
        assert!(inspect(&dir, 2).contains(reason));
        assert!(bytes() == before);

        // Only now may another SQLite connection examine the recovered state.
        let db =
            Connection::open_with_flags(dir.join("hub.sqlite3"), OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        let revision: u32 = db
            .query_one("SELECT revision FROM accounts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(revision, 2);
        assert_eq!(rows(&db, "SELECT id FROM memberships").len(), 1);
    }
}

#[test]
fn terminal_input_hides_whole_paste_restores_echo_and_flushes_on_signals() {
    use rustix::{
        fs::{OFlags, fcntl_getfl, fcntl_setfl},
        pty::{OpenptFlags, ioctl_tiocgptpeer, openpt, unlockpt},
        termios::{InputModes, LocalModes, OptionalActions, tcgetattr, tcsetattr},
    };

    fn open_pty() -> (File, File) {
        let master =
            openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).unwrap();
        unlockpt(&master).unwrap();
        let peer = ioctl_tiocgptpeer(
            &master,
            OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC,
        )
        .unwrap();
        let mut attrs = tcgetattr(&peer).unwrap();
        attrs
            .local_modes
            .insert(LocalModes::ECHO | LocalModes::ICANON);
        tcsetattr(&peer, OptionalActions::Now, &attrs).unwrap();
        (File::from(master), File::from(peer))
    }

    fn wait_hidden(peer: &File) {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            if !tcgetattr(peer)
                .unwrap()
                .local_modes
                .contains(LocalModes::ECHO)
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("terminal echo was not disabled in time");
    }

    fn drain_master(master: &mut File) -> String {
        let flags = fcntl_getfl(&*master).unwrap();
        fcntl_setfl(&*master, flags | OFlags::NONBLOCK).unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match master.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    // 1. Whole-paste init preserves mixed-case UTF-8 (including multibyte backspace under -IUTF8 and mixed CR/LF under ISTRIP|IUCLC|INLCR|IGNCR|-ICRNL) without echoing and restores terminal modes.
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    let (mut master, peer) = open_pty();
    let mut initial_attrs = tcgetattr(&peer).unwrap();
    initial_attrs
        .input_modes
        .insert(InputModes::ISTRIP | InputModes::IUCLC | InputModes::INLCR | InputModes::IGNCR);
    initial_attrs
        .input_modes
        .remove(InputModes::ICRNL | InputModes::IUTF8);
    tcsetattr(&peer, OptionalActions::Now, &initial_attrs).unwrap();
    let stdin_fd = peer.try_clone().unwrap();
    let mut child = Process::spawn_with_io(
        hub().arg("init").arg(&dir).stderr(Stdio::piped()),
        stdin_fd,
        Stdio::piped(),
    );
    wait_hidden(&peer);
    let active = tcgetattr(&peer).unwrap();
    assert!(!active.input_modes.intersects(
        InputModes::ISTRIP | InputModes::IUCLC | InputModes::INLCR | InputModes::IGNCR
    ));
    assert!(
        active
            .input_modes
            .contains(InputModes::ICRNL | InputModes::IUTF8)
    );
    let secret = "Synthetic Éxample Pty Password";
    master
        .write_all(format!("admin\r{secret}é\x7f\n{secret}\r").as_bytes())
        .unwrap();
    assert!(child.wait().success());
    let transcript = drain_master(&mut master);
    assert!(!transcript.contains("admin") && !transcript.contains(secret));
    let restored = tcgetattr(&peer).unwrap();
    assert!(restored.local_modes.contains(LocalModes::ECHO));
    assert_eq!(restored.input_modes, initial_attrs.input_modes);
    assert!(inspect(&dir, 0).contains("Consistent installation"));
    let db = rusqlite::Connection::open(dir.join("hub.sqlite3")).unwrap();
    let phc: String = db
        .query_one("SELECT phc FROM accounts WHERE login = 'admin'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(
        argon2::Argon2::default()
            .verify_password(secret.as_bytes(), &argon2::PasswordHash::new(&phc).unwrap())
            .is_ok(),
        "saved password hash must match exact mixed-case UTF-8 input"
    );

    // 2. Each interruption signal discards unread input, restores ECHO, and creates no store.
    for sig in [Signal::INT, Signal::TERM, Signal::HUP, Signal::QUIT] {
        let aborted = root.path().join(format!("aborted-{sig:?}"));
        let (mut master, mut peer) = open_pty();
        let stdin_fd = peer.try_clone().unwrap();
        let mut child = Process::spawn_with_io(
            hub().arg("init").arg(&aborted).stderr(Stdio::piped()),
            stdin_fd,
            Stdio::piped(),
        );
        wait_hidden(&peer);
        let partial = "unread-pty-tail";
        master.write_all(partial.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        child.signal(sig);
        assert!(!child.wait().success());
        assert!(!aborted.exists());
        assert!(
            tcgetattr(&peer)
                .unwrap()
                .local_modes
                .contains(LocalModes::ECHO)
        );
        let transcript = drain_master(&mut master);
        assert!(!transcript.contains(partial));
        // Prove the incomplete canonical line was flushed from the kernel input queue:
        // writing a complete sentinel line must arrive without the old partial prefix.
        let sentinel = "sentinel-after-signal\n";
        master.write_all(sentinel.as_bytes()).unwrap();
        let flags = fcntl_getfl(&peer).unwrap();
        fcntl_setfl(&peer, flags | OFlags::NONBLOCK).unwrap();
        let mut received = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !received.ends_with(b"\n") && Instant::now() < deadline {
            let mut chunk = [0u8; 64];
            match peer.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&chunk[..n]),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("unexpected PTY read error: {err}"),
            }
        }
        assert!(received == sentinel.as_bytes());
    }
}

#[test]
fn init_strips_inherited_setgid_bit_from_parent_directory() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let root = tempdir().unwrap();
    let parent = root.path().join("setgid-parent");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o2700)).unwrap();
    let dir = parent.join("store");
    init(&dir);
    assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
    assert!(inspect(&dir, 0).contains("Consistent installation"));

    // Existing store directory with setgid 02700 must be rejected without mutating its mode.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o2700)).unwrap();
    let output = hub().arg("inspect").arg(&dir).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("mode 0700"));
    assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o2700);

    // Paths with spaces must succeed and never print a broken unquoted serve command.
    let spaced = root.path().join("team data");
    let mut spaced_init = run(hub().arg("init").arg(&spaced), &credentials("Admin"));
    assert!(spaced_init.wait().success());
    let spaced_out = spaced_init.stdout.iter().collect::<Vec<_>>().join("\n");
    assert!(spaced_out.contains("Run envalley-hub serve DIR to start the Hub."));
    assert!(!spaced_out.contains(&format!("serve {}", spaced.display())));

    // A FIFO in place of the parent directory must fail immediately without blocking.
    let pipe = root.path().join("pipe");
    assert!(
        Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success()
    );
    let mut cmd = hub();
    cmd.arg("init").arg(pipe.join("store"));
    let mut proc = run(&mut cmd, &credentials("admin"));
    let status = proc.wait_within(Duration::from_secs(3));
    assert!(!status.success());
}
