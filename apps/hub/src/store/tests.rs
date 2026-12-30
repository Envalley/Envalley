use std::{
    env,
    io::{self, Read, Write},
    os::unix::process::ExitStatusExt,
    process::Command,
};

use axum::routing::get;
use rustix::process::Signal;
use tempfile::tempdir;

use super::*;
use crate::{
    router, serve,
    support::{Process, request, status},
};

#[test]
fn actual_sqlite_settings_and_write_availability() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    Store::init(&dir).unwrap();
    let (store, _) = Store::open(&dir).unwrap();
    let version: String = store
        .db
        .query_one("SELECT sqlite_version()", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, rusqlite::version());
    assert!(rusqlite::version_number() >= 3_051_003, "{version}");
    assert!(store.db.is_autocommit());
    assert_wal_full(&store.db);
    // A lifetime write transaction would prevent this independent writer.
    let other = connect(&dir.join(DATABASE)).unwrap();
    other.execute_batch("BEGIN IMMEDIATE; ROLLBACK;").unwrap();
}

fn assert_wal_full(db: &Connection) {
    let mode: String = db
        .query_one("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    let sync: u32 = db
        .query_one("PRAGMA synchronous", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    assert_eq!(sync, 2);
}

fn worker(dir: &Path, phase: &str) -> Process {
    Process::spawn(
        Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "store::tests::init_and_shutdown_boundaries",
                "--nocapture",
            ])
            .env("HUB_TEST_PHASE", phase)
            .current_dir(dir),
    )
}

fn wait_for_parent() {
    io::stdin().read_exact(&mut [0]).unwrap();
}

fn resume(process: &mut Process) {
    process
        .child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"+")
        .unwrap();
}

fn expect_refusal(root: &Path, operation: &str, reason: &str) {
    // The parent must be able to time out a contender while the owner waits for it.
    let mut contender = worker(root, operation);
    assert!(contender.wait().success());
    contender.after(reason);
}

fn assert_uninitialized(path: &Path) {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mode: String = db
        .query_one("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    let tables: u32 = db
        .query_one("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    assert_eq!(tables, 0);
}

// Run pauses in a child test executable. The shipping binary has no test controls.
#[tokio::test]
async fn init_and_shutdown_boundaries() {
    let dir = Path::new("store");
    match env::var("HUB_TEST_PHASE").as_deref() {
        Ok("try-open") => {
            println!("{}", Store::open(dir).err().expect("unexpected open"));
            return;
        }
        Ok("try-init") => {
            println!("{}", Store::init(dir).unwrap_err());
            return;
        }
        Ok("init") => {
            fs::create_dir(dir).unwrap();
            println!("Created directory");
            wait_for_parent();
            let mut store = Store::create(dir).unwrap();
            store
                .db
                .pragma_update(None, "wal_autocheckpoint", 0)
                .unwrap();
            assert_wal_full(&store.db);
            let tx = store.prepare_metadata().unwrap();
            println!("Before commit");
            wait_for_parent();
            tx.commit().unwrap();
            let id = read_store_id(&store.db).unwrap();
            println!("Committed {id}");
            wait_for_parent();
            return;
        }
        Ok("serve") => {
            let (store, status) = Store::open(dir).unwrap();
            let routes = router(status).route(
                "/slow",
                get(|| async {
                    println!("Request accepted");
                    tokio::task::spawn_blocking(wait_for_parent).await.unwrap();
                    "finished"
                }),
            );
            serve("127.0.0.1:0".parse().unwrap(), routes, store)
                .await
                .unwrap();
            return;
        }
        _ => {}
    }

    let root = tempdir().unwrap();
    let path = root.path().join(dir);
    let mut initializer = worker(root.path(), "init");
    initializer.after("Created directory");
    let lock = lock_directory(&path).unwrap();
    expect_refusal(root.path(), "try-open", "Cannot find hub.sqlite3");
    lock.unlock().unwrap();
    resume(&mut initializer);
    initializer.after("Before commit");
    expect_refusal(root.path(), "try-init", "Cannot create data directory");
    expect_refusal(root.path(), "try-open", "Store already in use");
    resume(&mut initializer);
    let committed = initializer.after("Committed ");
    expect_refusal(root.path(), "try-open", "Store already in use");
    initializer.signal(Signal::KILL);
    assert_eq!(initializer.wait().signal(), Some(9));

    // The main file alone must not explain the recovered value.
    let copy = root.path().join(DATABASE);
    fs::copy(path.join(DATABASE), &copy).unwrap();
    assert_uninitialized(&copy);
    assert!(path.join("hub.sqlite3-wal").metadata().unwrap().len() > 0);

    let mut owner = worker(root.path(), "serve");
    let addr = owner.address();
    assert_eq!(status(addr)["storeId"], committed);
    let mut pending = request(addr, "/slow");
    owner.after("Request accepted");
    owner.signal(Signal::TERM);
    owner.after("Shutting down");
    expect_refusal(root.path(), "try-open", "Store already in use");
    resume(&mut owner);
    let mut text = String::new();
    pending.read_to_string(&mut text).unwrap();
    assert!(text.ends_with("finished"));
    assert!(owner.wait().success());
    let (_store, state) = Store::open(&path).unwrap();
    assert_eq!(state.store_id, committed);
}

#[test]
fn interrupted_before_commit_does_not_initialize_on_open() {
    let root = tempdir().unwrap();
    let mut initializer = worker(root.path(), "init");
    initializer.after("Created directory");
    resume(&mut initializer);
    initializer.after("Before commit");
    initializer.signal(Signal::KILL);
    assert_eq!(initializer.wait().signal(), Some(9));
    let main = root.path().join("store").join(DATABASE);
    let original = File::open(&main).unwrap();
    let before = original.metadata().unwrap();
    let bytes = fs::read(&main).unwrap();
    for (operation, reason) in [
        ("try-open", "Unexpected hub_metadata schema"),
        ("try-init", "Cannot create data directory"),
    ] {
        expect_refusal(root.path(), operation, reason);
        let after = main.metadata().unwrap();
        assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
        assert_eq!(fs::read(&main).unwrap(), bytes);
        assert_uninitialized(&main);
    }
}
