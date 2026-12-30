mod support;

use std::{
    collections::HashSet,
    fs::{self, Permissions},
    io::{self, Read},
    net::TcpListener,
    os::unix::{
        fs::{MetadataExt, PermissionsExt, symlink},
        process::ExitStatusExt,
    },
    path::Path,
    process::{Command, Stdio},
};

use rusqlite::{Connection, OpenFlags, types::Value};
use rustix::{
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    process::Signal,
};
use support::{Process, status};
use tempfile::tempdir;

const HUB: &str = env!("CARGO_BIN_EXE_app-hub");

fn hub() -> Command {
    let mut cmd = Command::new(HUB);
    cmd.env_remove("HOST").env("PORT", "0");
    cmd
}

fn fail(cmd: &mut Command, reason: &str) {
    assert_failure(Process::spawn(cmd.stderr(Stdio::piped())), reason);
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
    assert_eq!(code.code(), Some(1), "{error}");
    assert!(error.contains(reason), "{error}");
    assert!(process.stdout.iter().next().is_none());
}

fn init(dir: &Path) {
    let mut init = Process::spawn(hub().arg("init").arg(dir));
    assert!(init.wait().success());
    assert_eq!(init.stdout.iter().count(), 1);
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
    // EOF on one shared pipe releases both children to exec the real Hub.
    let (gate, start) = io::pipe().unwrap();
    let contender = || {
        Process::spawn_with_io(
            Command::new("sh")
                .args(["-c", r#"echo ready; read -r line; exec "$@""#, "sh"])
                .args([HUB, "init"])
                .arg(&dir)
                .stderr(Stdio::piped()),
            gate.try_clone().unwrap(),
            Stdio::piped(),
        )
    };
    let mut first = contender();
    let mut second = contender();
    first.after("ready");
    second.after("ready");
    assert!(!dir.try_exists().unwrap());
    drop(start);

    let loser = if first.wait().success() {
        second
    } else {
        assert!(second.wait().success());
        first
    };
    assert_failure(loser, "Cannot create data directory");
    assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
    let id = read_id(&dir);
    fail(hub().arg("init").arg(&dir), "Cannot create data directory");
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
        fail(hub().arg("init").arg(path), "Cannot create data directory");
    }
    assert!(empty.read_dir().unwrap().next().is_none());
    init(&root.path().join("another"));
    assert_ne!(id, read_id(&root.path().join("another")));
}

#[test]
fn a_full_output_pipe_cannot_hold_up_init_or_a_competing_server() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    let (_reader, mut writer) = io::pipe().unwrap();
    let flags = fcntl_getfl(&writer).unwrap();
    fcntl_setfl(&writer, flags | OFlags::NONBLOCK).unwrap();
    let error = io::copy(&mut io::repeat(0), &mut writer).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    fcntl_setfl(&writer, flags).unwrap();

    let run = |action: &str| {
        Process::spawn_with_io(
            hub()
                .arg(action)
                .arg(&dir)
                .stderr(writer.try_clone().unwrap()),
            Stdio::null(),
            writer.try_clone().unwrap(),
        )
        .wait()
        .code()
    };
    assert_eq!(run("init"), Some(0));
    let mut owner = serve(&dir);
    let addr = owner.address();
    let pair = status(addr);
    assert_eq!(run("serve"), Some(1));
    assert_eq!(status(addr), pair);
    owner.signal(Signal::TERM);
    assert!(owner.wait().success());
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
        let pair = status(addr);
        assert_eq!(pair["storeId"], id);
        assert!(runs.insert(pair["runId"].clone()));
        for path in [dir.clone(), dir.join("."), alias.clone()] {
            fail(hub().arg("serve").arg(path), "Store already in use");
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
fn missing_invalid_and_read_only_stores_are_not_repaired() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    reject_twice(&dir, "Cannot resolve", || assert!(!dir.exists()));
    fs::create_dir(&dir).unwrap();
    reject_twice(&dir, "Cannot find hub.sqlite3", || {
        assert!(dir.read_dir().unwrap().next().is_none());
    });

    let db = dir.join("hub.sqlite3");
    let bytes = b"something other than SQLite";
    fs::write(&db, bytes).unwrap();
    let unchanged = || assert_eq!(fs::read(&db).unwrap(), bytes);
    reject_twice(&db, "Expected a data directory", unchanged);
    reject_twice(&dir, "not a database", unchanged);

    let valid = root.path().join("valid");
    init(&valid);
    let id = read_id(&valid);
    fs::set_permissions(valid.join("hub.sqlite3"), Permissions::from_mode(0o400)).unwrap();
    reject_twice(&valid, "read-only", || assert_eq!(read_id(&valid), id));
}

#[test]
fn no_indirection_through_database_or_sqlite_sidecars() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    init(&dir);
    let id = read_id(&dir);
    let db = dir.join("hub.sqlite3");
    let alias = root.path().join("hub.sqlite3");
    symlink(&db, &alias).unwrap();
    fail(
        hub().arg("serve").arg(root.path()),
        "without symbolic or hard links",
    );
    fs::remove_file(&alias).unwrap();
    fs::hard_link(&db, &alias).unwrap();
    assert_eq!(fs::metadata(&db).unwrap().nlink(), 2);
    for path in [root.path(), &dir] {
        fail(
            hub().arg("serve").arg(path),
            "without symbolic or hard links",
        );
    }
    fs::remove_file(alias).unwrap();
    let marker = root.path().join("marker");
    fs::write(&marker, "unchanged").unwrap();
    for name in ["hub.sqlite3-wal", "hub.sqlite3-shm", "hub.sqlite3-journal"] {
        let link = dir.join(name);
        symlink(&marker, &link).unwrap();
        fail(
            hub().arg("serve").arg(&dir),
            "without symbolic or hard links",
        );
        assert_eq!(fs::read_to_string(&marker).unwrap(), "unchanged");
        fs::remove_file(link).unwrap();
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
    reject_twice(dir, reason, || assert_eq!(snapshot(), before));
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
    let row = "1, printf('%032x', 1)";
    for (columns, values) in [
        ("id INTEGER, store_id TEXT NOT NULL", row),
        ("id INT PRIMARY KEY, store_id TEXT NOT NULL", row),
        ("id INTEGER PRIMARY KEY, store_id TEXT", row),
        ("id INTEGER PRIMARY KEY, store_id VARCHAR NOT NULL", row),
        (
            "id INTEGER, store_id TEXT NOT NULL, PRIMARY KEY (id, store_id)",
            row,
        ),
        (
            "id INTEGER PRIMARY KEY, store_id TEXT NOT NULL AS (printf('%032x', id))",
            "1",
        ),
    ] {
        let root = tempdir().unwrap();
        let dir = root.path();
        Connection::open(dir.join("hub.sqlite3"))
            .unwrap()
            .execute_batch(&format!(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE hub_metadata ({columns}, CHECK(id = 1));
                 INSERT INTO hub_metadata VALUES ({values})"
            ))
            .unwrap();
        assert_eq!(read_id(dir), "00000000000000000000000000000001");
        reject_unchanged(
            dir,
            "Unexpected hub_metadata schema",
            &["SELECT * FROM hub_metadata"],
        );
    }
}

#[test]
fn unsuitable_sqlite_data_never_triggers_repairs() {
    for (change, reason) in [
        ("PRAGMA journal_mode=DELETE", "Expected WAL"),
        ("DELETE FROM hub_metadata", "Expected one hub_metadata row"),
        (
            "UPDATE hub_metadata SET store_id='gggggggggggggggggggggggggggggggg'",
            "Invalid hub_metadata",
        ),
        (
            "UPDATE hub_metadata SET store_id='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'",
            "Invalid hub_metadata",
        ),
        (
            "UPDATE hub_metadata SET store_id='ab'",
            "Invalid hub_metadata",
        ),
        (
            "ALTER TABLE hub_metadata RENAME TO original;
          CREATE VIEW hub_metadata AS SELECT * FROM original",
            "Unexpected hub_metadata schema",
        ),
        (
            "ALTER TABLE hub_metadata ADD COLUMN unexpected TEXT",
            "Unexpected hub_metadata schema",
        ),
        (
            "PRAGMA ignore_check_constraints=ON;
             UPDATE hub_metadata SET id=2",
            "Invalid hub_metadata key",
        ),
        (
            "PRAGMA ignore_check_constraints=ON;
             INSERT INTO hub_metadata SELECT 2,store_id FROM hub_metadata",
            "Expected one hub_metadata row",
        ),
    ] {
        let root = tempdir().unwrap();
        let dir = root.path().join("store");
        init(&dir);
        let path = dir.join("hub.sqlite3");
        Connection::open(&path)
            .unwrap()
            .execute_batch(change)
            .unwrap();
        reject_unchanged(&dir, reason, &["SELECT * FROM hub_metadata ORDER BY id"]);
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
        "Unexpected hub_metadata schema",
        &[
            "SELECT * FROM hub_metadata ORDER BY id",
            "SELECT * FROM pragma_table_list ORDER BY schema, name",
        ],
    );
}

#[test]
fn foreign_database_keeps_its_schema_journal_mode_and_row() {
    let root = tempdir().unwrap();
    let path = root.path().join("hub.sqlite3");
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE example(value TEXT);
             INSERT INTO example VALUES ('leave me here')",
        )
        .unwrap();
    reject_unchanged(
        root.path(),
        "Unexpected hub_metadata schema",
        &["SELECT * FROM example"],
    );
}
