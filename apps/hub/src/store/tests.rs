use std::{
    env,
    fs::{self, File},
    os::unix::fs::MetadataExt,
    os::unix::process::ExitStatusExt,
    process::Command,
};

use rustix::process::Signal;
use tempfile::tempdir;

use super::*;

use crate::support;

const ORIGINAL: &str = "A synthetic first password";
const REPLACEMENT: &str = "A synthetic replacement password";

pub(super) fn check_init_transaction(tx: &Transaction<'_>) -> Result<()> {
    let sync: u32 = tx.pragma_query_value(None, "synchronous", |r| r.get(0))?;
    let fk: u32 = tx.pragma_query_value(None, "foreign_keys", |r| r.get(0))?;
    let mode: String = tx.query_one("PRAGMA journal_mode", [], |r| r.get(0))?;
    assert_eq!((sync, fk, mode.as_str()), (2, 1, "wal"));
    Ok(())
}

#[test]
fn actual_sqlite_settings_and_write_availability() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    Store::init(&dir, "admin", ORIGINAL).unwrap();
    let store = Store::open(&dir).unwrap();
    let version: String = store
        .db
        .query_one("SELECT sqlite_version()", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, rusqlite::version());
    assert!(rusqlite::version_number() >= 3_051_003, "{version}");
    assert!(store.db.is_autocommit());
    let setting = |name| {
        store
            .db
            .pragma_query_value(None, name, |r| r.get::<_, u32>(0))
            .unwrap()
    };
    assert_eq!(setting("synchronous"), 2);
    assert_eq!(setting("foreign_keys"), 1);
    let mode: String = store
        .db
        .query_one("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");

    // A lifetime write transaction would prevent this independent writer.
    let other = connect(&dir.join(DATABASE), OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    other.execute_batch("BEGIN IMMEDIATE; ROLLBACK;").unwrap();
}

fn paused(root: &Path, command: &str, stage: &str) -> support::Process {
    let child = support::Process::spawn(
        Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "store::tests::a_committed_installation_recovers_the_whole_transaction_from_wal",
                "--nocapture",
            ])
            .env("HUB_STORE_COMMAND", command)
            .env("HUB_STORE_PAUSE", stage)
            .current_dir(root),
    );
    child.after(stage);
    child
}

fn interrupt(root: &Path, command: &str, stage: &str) {
    let mut child = paused(root, command, stage);
    let dir = root.join("store");
    for error in [
        Store::open(&dir).err().unwrap(),
        Store::inspect(&dir).unwrap_err(),
        Store::reset_password(&dir, "admin", REPLACEMENT).unwrap_err(),
    ] {
        assert!(error.to_string().contains("Store already in use"));
    }
    child.signal(Signal::KILL);
    assert_eq!(child.wait().signal(), Some(9));
}

#[test]
fn opening_a_new_directory_checks_the_anchor_before_attempting_the_lock() {
    use std::io::Write;

    let root = tempdir().unwrap();
    let mut child = paused(root.path(), "init", "Created directory");
    let dir = root.path().join("store");
    // Compete for the lock in the gap between mkdir and the initializer's
    // try_lock. A premature lock attempt would report a busy store.
    let lock = File::open(&dir).unwrap();
    lock.try_lock().unwrap();
    let error = Store::open(&dir).err().unwrap();
    assert!(error.to_string().contains("Cannot find installation.json"));
    lock.unlock().unwrap();
    child.child.stdin.take().unwrap().write_all(b"\n").unwrap();
    assert!(child.wait().success());
    Store::open(&dir).unwrap();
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

#[test]
fn incomplete_installations_never_open_or_repair_themselves() {
    for stage in ["Created anchor", "Before commit"] {
        let root = tempdir().unwrap();
        interrupt(root.path(), "init", stage);
        let dir = root.path().join("store");
        let anchor = dir.join("installation.json");
        let main = dir.join(DATABASE);
        let before = fs::read(&main).ok();
        let original = File::open(&main).ok();
        let identity = original.as_ref().map(|file| {
            let meta = file.metadata().unwrap();
            (meta.dev(), meta.ino())
        });
        let unchanged = || {
            assert!(fs::read(&main).ok() == before);
            if let Some(expected) = identity {
                let meta = fs::metadata(&main).unwrap();
                assert_eq!((meta.dev(), meta.ino()), expected);
            }
        };
        assert!(Store::open(&dir).is_err());
        unchanged();
        assert!(Store::reset_password(&dir, "admin", REPLACEMENT).is_err());
        unchanged();
        assert!(Store::init(&dir, "other", REPLACEMENT).is_err());
        unchanged();
        if stage == "Created anchor" {
            assert!(Store::inspect(&dir).is_err());
            assert!(fs::read(anchor).unwrap().is_empty());
            assert!(!main.exists());
        } else {
            assert!(!Store::inspect(&dir).unwrap().0);
            unchanged();
            assert_uninitialized(&main);
        }
    }
}

#[test]
fn a_committed_installation_recovers_the_whole_transaction_from_wal() {
    if let Ok(command) = env::var("HUB_STORE_COMMAND") {
        let dir = Path::new("store");
        match command.as_str() {
            "init" => Store::init(dir, "admin", ORIGINAL).unwrap(),
            "reset" => Store::reset_password(dir, "admin", REPLACEMENT).unwrap(),
            _ => unreachable!(),
        }
        return;
    }

    let root = tempdir().unwrap();
    interrupt(root.path(), "init", "Committed");
    let dir = root.path().join("store");
    let copy = root.path().join(DATABASE);
    fs::copy(dir.join(DATABASE), &copy).unwrap();
    assert_uninitialized(&copy);
    assert!(dir.join("hub.sqlite3-wal").metadata().unwrap().len() > 0);
    assert_initialized(&dir);
}

thread_local! {
    static HIDE_INIT_METADATA: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn before_init_readback(db: &Connection) -> Result<()> {
    if HIDE_INIT_METADATA.replace(false) {
        assert!(db.is_autocommit());
        // Shadow the committed table only on the initializer's connection.
        db.execute_batch(
            "CREATE TEMP TABLE hub_metadata AS SELECT * FROM main.hub_metadata LIMIT 0",
        )?;
    }
    Ok(())
}

#[test]
fn failed_readback_after_commit_preserves_the_installation_for_inspection() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    HIDE_INIT_METADATA.set(true);
    let error = Store::init(&dir, "admin", ORIGINAL).unwrap_err();
    assert!(format!("{error:#}").contains("Expected one hub_metadata row"));
    assert!(error.to_string().contains("preserve it and run inspect"));
    assert_initialized(&dir);
}

fn assert_initialized(dir: &Path) {
    let (consistent, text) = Store::inspect(dir).unwrap();
    assert!(consistent);
    let store = Store::open(dir).unwrap();
    assert!(text.contains(&store.status.store_id));
    let phc: String = store
        .db
        .query_one(
            "SELECT phc FROM accounts a
         JOIN hub_metadata h ON h.admin_actor_id = a.actor_id
         JOIN spaces s ON s.owner_id = a.actor_id
         JOIN memberships m ON m.space_id = s.id AND m.actor_id = a.actor_id
         JOIN access_events e ON e.subject_id = a.actor_id
         WHERE a.login = 'admin' AND s.kind = 'personal' AND e.action = 'initialize'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(security::verify(ORIGINAL, &phc).unwrap());
}

fn test_ed25519_key() -> russh::keys::PrivateKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    russh::keys::PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
        &seed,
    ))
}

fn seed_reset(dir: &Path) -> Vec<String> {
    Store::init(dir, "admin", ORIGINAL).unwrap();
    let store = Store::open(dir).unwrap();
    let key = test_ed25519_key();
    let public = key.public_key().to_openssh().unwrap();
    let fingerprint = key
        .public_key()
        .fingerprint(russh::keys::HashAlg::Sha256)
        .to_string();
    store.db.execute(
        "INSERT INTO ssh_keys SELECT lower(hex(randomblob(16))), actor_id, ?1, ?2, unixepoch(), NULL FROM accounts",
        params![public, fingerprint],
    ).unwrap();
    store.db.execute_batch(
        "INSERT INTO tokens SELECT lower(hex(randomblob(16))), actor_id, space_id, id,
            'test', randomblob(32), unixepoch(), NULL FROM memberships;
         INSERT INTO spaces(id,kind,name) VALUES (lower(hex(randomblob(16))), 'shared', 'Team');
         INSERT INTO invitations
          SELECT lower(hex(randomblob(16))), s.id, 'invitee', a.actor_id, randomblob(32),
                 unixepoch(), unixepoch() + 86400, NULL FROM spaces s, accounts a WHERE s.kind = 'shared';
         INSERT INTO actors VALUES (lower(hex(randomblob(16))), 'automation');
         INSERT INTO automations SELECT lower(hex(randomblob(16))), a.id, s.id, 'robot', randomblob(32), unixepoch(), NULL
           FROM actors a, spaces s WHERE a.kind = 'automation' AND s.kind = 'shared';",
    ).unwrap();
    let ids = active_ids(&store.db);
    close(store.db, store.owner).unwrap();
    ids
}

fn active_ids(db: &Connection) -> Vec<String> {
    db.prepare(
        "SELECT id FROM tokens WHERE revoked_at IS NULL
         UNION ALL SELECT id FROM ssh_keys WHERE revoked_at IS NULL
         UNION ALL SELECT id FROM invitations WHERE outcome IS NULL
         UNION ALL SELECT id FROM automations WHERE revoked_at IS NULL
         UNION ALL SELECT id FROM memberships WHERE revoked_at IS NULL",
    )
    .unwrap()
    .query_map([], |r| r.get(0))
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

#[test]
fn reset_is_atomic_with_revocations_and_operator_event() {
    for (stage, committed) in [("Before commit", false), ("Committed", true)] {
        let root = tempdir().unwrap();
        let dir = root.path().join("store");
        let ids = seed_reset(&dir);
        assert_eq!(ids.len(), 5);
        let (consistent, text) = Store::inspect(&dir).unwrap();
        assert!(consistent && ids.iter().all(|id| text.contains(id)));
        interrupt(root.path(), "reset", stage);
        assert!(dir.join("hub.sqlite3-wal").is_file());
        let store = Store::open(&dir).unwrap();
        let db = &store.db;
        let (phc, revision, team_revision, events): (String, i64, i64, i64) = db
            .query_one(
                "SELECT phc, revision,
             (SELECT revision FROM spaces WHERE kind='shared'),
             (SELECT count(*) FROM access_events WHERE action='reset_password'
               AND initiator='local_operator' AND subject_id = accounts.actor_id)
             FROM accounts",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(events, i64::from(committed));
        assert_eq!(revision, 1 + events);
        assert_eq!(team_revision, 1 + events);
        assert_eq!(security::verify(ORIGINAL, &phc).unwrap(), !committed);
        assert_eq!(security::verify(REPLACEMENT, &phc).unwrap(), committed);
        assert_eq!(active_ids(db), if committed { &ids[3..] } else { &ids[..] });
    }
}

#[test]
fn inspection_preserves_grants_and_other_events_when_a_field_is_invalid() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    Store::init(&dir, "admin", ORIGINAL).unwrap();
    Store::reset_password(&dir, "admin", REPLACEMENT).unwrap();
    let id = security::id();
    for (at, event_id, reason, marker) in [
        (i64::MAX, id.as_str(), "ok", "Event unknown"),
        (0, "invalid-id", "ok", " id=unknown"),
        (0, id.as_str(), "sign_in", " reason=unknown"),
    ] {
        let db = Connection::open(dir.join(DATABASE)).unwrap();
        let changed = db
            .execute(
                "UPDATE access_events SET created_at=?,id=?,reason=? WHERE action='initialize'",
                params![at, event_id, reason],
            )
            .unwrap();
        assert_eq!(changed, 1);
        drop(db);
        let before = fs::read(dir.join(DATABASE)).unwrap();
        let (consistent, text) = Store::inspect(&dir).unwrap();
        assert!(!consistent);
        assert!(text.contains("inspection only: incomplete access records"));
        assert!(text.contains("Administrator") && text.contains("Membership"));
        assert_eq!(text.matches("Event ").count(), 2);
        assert!(text.contains(marker) && text.contains("action=reset_password"));
        assert!(!text.contains("invalid-id") && !text.contains("reason=sign_in"));
        assert!(before == fs::read(dir.join(DATABASE)).unwrap());
        assert!(Store::open(&dir).is_err());
    }
    // A foreign history_id in a later event must fail both open and inspect.
    let db = Connection::open(dir.join(DATABASE)).unwrap();
    let foreign = security::id();
    db.execute(
        "UPDATE access_events SET created_at=0,id=?,reason='ok' WHERE action='initialize'",
        params![security::id()],
    )
    .unwrap();
    db.execute(
        "UPDATE access_events SET history_id=? WHERE action='reset_password'",
        params![foreign],
    )
    .unwrap();
    drop(db);
    let (consistent, text) = Store::inspect(&dir).unwrap();
    assert!(!consistent && text.contains(&foreign));
    assert!(Store::open(&dir).is_err());
}

#[test]
fn nul_padded_grant_id_is_rejected_and_marked_incomplete() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    Store::init(&dir, "admin", ORIGINAL).unwrap();
    let db = Connection::open(dir.join(DATABASE)).unwrap();
    let bad = format!("{}\0extra", security::id());
    db.execute_batch("PRAGMA ignore_check_constraints = ON;")
        .unwrap();
    db.execute(
        "INSERT INTO ssh_keys SELECT ?, actor_id, 'ssh-ed25519 AAAA', 'SHA256:test', 0, NULL FROM accounts",
        params![bad],
    )
    .unwrap();
    drop(db);
    let (consistent, text) = Store::inspect(&dir).unwrap();
    assert!(!consistent);
    assert!(text.contains("SSH registration id=unknown"));
    assert!(Store::open(&dir).is_err());
}

#[test]
fn read_only_checks_never_create_sidecars_or_accept_unexpected_wal() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    Store::init(&dir, "admin", ORIGINAL).unwrap();
    let main = dir.join(DATABASE);
    let wal = dir.join("hub.sqlite3-wal");
    let shm = dir.join("hub.sqlite3-shm");
    assert!(!wal.exists() && !shm.exists());

    // 0400 -> inspect -> 0600 -> open must not leave 0400 sidecars behind.
    fs::set_permissions(&main, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(Store::inspect(&dir).unwrap().0);
    assert!(!wal.exists() && !shm.exists());
    assert!(Store::open(&dir).is_err());
    assert!(!wal.exists() && !shm.exists());
    fs::set_permissions(&main, fs::Permissions::from_mode(0o600)).unwrap();
    let store = Store::open(&dir).unwrap();
    close(store.db, store.owner).unwrap();

    // Rollback-mode DB with a nonempty unexpected WAL must fail both open and inspect.
    Connection::open(&main)
        .unwrap()
        .execute_batch("PRAGMA journal_mode = DELETE;")
        .unwrap();
    fs::write(&wal, b"unexpected-wal-bytes").unwrap();
    fs::set_permissions(&wal, fs::Permissions::from_mode(0o600)).unwrap();
    let before_db = fs::read(&main).unwrap();
    let before_wal = fs::read(&wal).unwrap();
    let (consistent, text) = Store::inspect(&dir).unwrap();
    assert!(!consistent && text.contains("unexpected WAL"));
    assert!(Store::open(&dir).is_err());
    assert!(fs::read(&main).unwrap() == before_db);
    assert!(fs::read(&wal).unwrap() == before_wal);

    // 0-byte DB with a nonempty WAL must not unlink the WAL.
    fs::write(&main, b"").unwrap();
    let (consistent, text) = Store::inspect(&dir).unwrap();
    assert!(!consistent && text.contains("unexpected WAL"));
    assert!(Store::open(&dir).is_err());
    assert!(fs::read(&wal).unwrap() == before_wal);
}

#[test]
fn read_only_wal_inspection_cleans_transient_shm_and_rejects_unexpected_journal() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempdir().unwrap();
    // 1. URI special characters in the store directory path work with immutable=1.
    let special = root.path().join("store ?#% name");
    Store::init(&special, "admin", ORIGINAL).unwrap();
    assert!(Store::inspect(&special).unwrap().0);
    let store = Store::open(&special).unwrap();
    close(store.db, store.owner).unwrap();

    // 2. 0400 WAL DB with nonempty -wal and no -shm must read WAL-only records
    // and must not leak -shm on inspect or open.
    let dir = root.path().join("wal-no-shm");
    Store::init(&dir, "admin", ORIGINAL).unwrap();
    let wal_token_id = security::id();
    let snapshot = root.path().join("wal-snapshot");
    fs::create_dir(&snapshot).unwrap();
    fs::set_permissions(&snapshot, fs::Permissions::from_mode(0o700)).unwrap();
    {
        let db = Connection::open(dir.join(DATABASE)).unwrap();
        db.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        db.execute(
            "INSERT INTO tokens SELECT ?1, actor_id, space_id, id, 'wal-only', randomblob(32), unixepoch(), NULL FROM memberships",
            params![wal_token_id],
        )
        .unwrap();
        // Copy main DB + nonempty WAL while db is still open (uncheckpointed), without -shm.
        for name in ["installation.json", DATABASE, "hub.sqlite3-wal"] {
            let dst = snapshot.join(name);
            fs::copy(dir.join(name), &dst).unwrap();
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let main = snapshot.join(DATABASE);
    let wal = snapshot.join("hub.sqlite3-wal");
    let shm = snapshot.join("hub.sqlite3-shm");
    let journal = snapshot.join("hub.sqlite3-journal");
    assert!(wal.exists() && fs::metadata(&wal).unwrap().len() > 0 && !shm.exists());
    fs::set_permissions(&main, fs::Permissions::from_mode(0o400)).unwrap();
    let (consistent, text) = Store::inspect(&snapshot).unwrap();
    assert!(consistent && text.contains(&wal_token_id));
    assert!(!shm.exists());
    assert!(Store::open(&snapshot).is_err());
    assert!(!shm.exists());
    fs::set_permissions(&main, fs::Permissions::from_mode(0o600)).unwrap();
    let store = Store::open(&snapshot).unwrap();
    close(store.db, store.owner).unwrap();
    assert!(!wal.exists() && !shm.exists());

    // 3. WAL DB with nonempty -journal must fail before SQLite without creating -wal/-shm.
    fs::set_permissions(&main, fs::Permissions::from_mode(0o400)).unwrap();
    fs::write(&journal, b"unexpected-journal-bytes").unwrap();
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
    let before_journal = fs::read(&journal).unwrap();
    let (consistent, text) = Store::inspect(&snapshot).unwrap();
    assert!(!consistent && text.contains("unexpected journal"));
    assert!(Store::open(&snapshot).is_err());
    assert!(!wal.exists() && !shm.exists());
    assert!(fs::read(&journal).unwrap() == before_journal);
    fs::set_permissions(&main, fs::Permissions::from_mode(0o600)).unwrap();

    // 4. DELETE DB with nonempty -journal must be rejected without modifying the files.
    fs::remove_file(&journal).unwrap();
    Connection::open(&main)
        .unwrap()
        .execute_batch("PRAGMA journal_mode = DELETE;")
        .unwrap();
    fs::write(&journal, &before_journal).unwrap();
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
    let before_db = fs::read(&main).unwrap();
    let (consistent, _) = Store::inspect(&snapshot).unwrap();
    assert!(!consistent);
    assert!(Store::open(&snapshot).is_err());
    assert!(fs::read(&main).unwrap() == before_db);
    assert!(fs::read(&journal).unwrap() == before_journal);
}

#[test]
fn corrupted_ssh_key_fingerprint_or_control_char_name_fails_consistency() {
    let root = tempdir().unwrap();
    let bad_key_dir = root.path().join("bad-key");
    Store::init(&bad_key_dir, "admin", ORIGINAL).unwrap();
    {
        let store = Store::open(&bad_key_dir).unwrap();
        let key = test_ed25519_key();
        let public = key.public_key().to_openssh().unwrap();
        store
            .db
            .execute(
                "INSERT INTO ssh_keys SELECT lower(hex(randomblob(16))), actor_id, ?1, 'SHA256:corrupt', unixepoch(), NULL FROM accounts",
                params![public],
            )
            .unwrap();
        close(store.db, store.owner).unwrap();
    }
    let (consistent, text) = Store::inspect(&bad_key_dir).unwrap();
    assert!(!consistent && text.contains("Invalid stored SSH key"));
    assert!(Store::open(&bad_key_dir).is_err());

    let bad_name_dir = root.path().join("bad-name");
    Store::init(&bad_name_dir, "admin", ORIGINAL).unwrap();
    {
        let store = Store::open(&bad_name_dir).unwrap();
        store
            .db
            .execute(
                "INSERT INTO spaces(id,kind,name) VALUES (lower(hex(randomblob(16))), 'shared', 'Bad\u{0007}Name')",
                [],
            )
            .unwrap();
        close(store.db, store.owner).unwrap();
    }
    let (consistent, text) = Store::inspect(&bad_name_dir).unwrap();
    assert!(!consistent && text.contains("Invalid stored resource name"));
    assert!(Store::open(&bad_name_dir).is_err());

    // Out-of-RFC3339 resource timestamp fails consistency on both inspect and open.
    let bad_ts_dir = root.path().join("bad-ts");
    Store::init(&bad_ts_dir, "admin", ORIGINAL).unwrap();
    {
        let store = Store::open(&bad_ts_dir).unwrap();
        store
            .db
            .execute(
                "INSERT INTO tokens SELECT lower(hex(randomblob(16))), actor_id, space_id, id, 'bad-ts', randomblob(32), ?1, NULL FROM memberships",
                params![i64::MAX],
            )
            .unwrap();
        close(store.db, store.owner).unwrap();
    }
    let (consistent, text) = Store::inspect(&bad_ts_dir).unwrap();
    assert!(!consistent && text.contains("Invalid stored timestamp"));
    assert!(Store::open(&bad_ts_dir).is_err());

    // Space revision above JS MAX_SAFE_INTEGER is rejected by schema CHECK constraint.
    let rev_dir = root.path().join("rev-bound");
    Store::init(&rev_dir, "admin", ORIGINAL).unwrap();
    {
        let store = Store::open(&rev_dir).unwrap();
        assert!(
            store
                .db
                .execute(
                    "INSERT INTO spaces(id,kind,name,revision) VALUES (lower(hex(randomblob(16))), 'shared', 'SafeMax', 9007199254740991)",
                    [],
                )
                .is_ok()
        );
        assert!(
            store
                .db
                .execute(
                    "INSERT INTO spaces(id,kind,name,revision) VALUES (lower(hex(randomblob(16))), 'shared', 'TooLarge', 9007199254740992)",
                    [],
                )
                .is_err()
        );
        close(store.db, store.owner).unwrap();
    }

    // Invalid UTF-8 in an earlier audit row does not hide subsequent readable events.
    let bad_utf8_dir = root.path().join("bad-utf8");
    Store::init(&bad_utf8_dir, "admin", ORIGINAL).unwrap();
    Store::reset_password(&bad_utf8_dir, "admin", REPLACEMENT).unwrap();
    {
        let db = Connection::open(bad_utf8_dir.join(DATABASE)).unwrap();
        db.execute(
            "UPDATE access_events SET reason = CAST(X'80' AS TEXT) WHERE sequence = 1",
            [],
        )
        .unwrap();
    }
    let (consistent, text) = Store::inspect(&bad_utf8_dir).unwrap();
    assert!(!consistent);
    assert!(text.contains("reason=unknown"));
    assert!(text.contains("action=reset_password"));
    assert!(Store::open(&bad_utf8_dir).is_err());

    // Invalid UTF-8 in a recorded access ID does not abort later grants or audit events.
    let bad_grant_utf8_dir = root.path().join("bad-grant-utf8");
    Store::init(&bad_grant_utf8_dir, "admin", ORIGINAL).unwrap();
    Store::reset_password(&bad_grant_utf8_dir, "admin", REPLACEMENT).unwrap();
    let invite_id = "11111111111111111111111111111111";
    {
        let store = Store::open(&bad_grant_utf8_dir).unwrap();
        let now = security::now();
        store
            .db
            .execute(
                "INSERT INTO spaces(id,kind,name,revision) VALUES ('22222222222222222222222222222222','shared','Team',1)",
                [],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO invitations(id,space_id,login,issuer_id,digest,created_at,expires_at)
                 SELECT ?1,'22222222222222222222222222222222','west',admin_actor_id,randomblob(32),?2,?3 FROM hub_metadata",
                params![invite_id, now, now + 86_400],
            )
            .unwrap();
        close(store.db, store.owner).unwrap();
    }
    {
        let db = Connection::open(bad_grant_utf8_dir.join(DATABASE)).unwrap();
        db.execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE memberships SET id = CAST(X'80' AS TEXT);",
        )
        .unwrap();
    }
    let (consistent, text) = Store::inspect(&bad_grant_utf8_dir).unwrap();
    assert!(!consistent);
    assert!(text.contains("Membership id=unknown"));
    assert!(text.contains(&format!("Invitation id={invite_id}")));
    assert!(text.contains("action=reset_password"));
    assert!(Store::open(&bad_grant_utf8_dir).is_err());

    // A corrupt table B-tree page does not hide later access sections or audit events.
    let bad_table_dir = root.path().join("bad-table-page");
    Store::init(&bad_table_dir, "admin", ORIGINAL).unwrap();
    Store::reset_password(&bad_table_dir, "admin", REPLACEMENT).unwrap();
    let page_token_id = "55555555555555555555555555555555";
    let page_invite_id = "33333333333333333333333333333333";
    let (tokens_rootpage, page_size): (usize, usize) = {
        let store = Store::open(&bad_table_dir).unwrap();
        let now = security::now();
        store
            .db
            .execute(
                "INSERT INTO tokens(id,actor_id,space_id,membership_id,name,digest,created_at,revoked_at)
                 SELECT ?1, actor_id, space_id, id, 'active-token', randomblob(32), ?2, NULL FROM memberships",
                params![page_token_id, now],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO spaces(id,kind,name,revision) VALUES ('44444444444444444444444444444444','shared','Team',1)",
                [],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO invitations(id,space_id,login,issuer_id,digest,created_at,expires_at)
                 SELECT ?1,'44444444444444444444444444444444','west',admin_actor_id,randomblob(32),?2,?3 FROM hub_metadata",
                params![page_invite_id, now, now + 86_400],
            )
            .unwrap();
        let rootpage: i64 = store
            .db
            .query_one(
                "SELECT rootpage FROM sqlite_schema WHERE type='table' AND name='tokens'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let page_size: i64 = store
            .db
            .query_one("PRAGMA page_size", [], |row| row.get(0))
            .unwrap();
        close(store.db, store.owner).unwrap();
        (rootpage as usize, page_size as usize)
    };
    {
        let db_path = bad_table_dir.join(DATABASE);
        let mut bytes = fs::read(&db_path).unwrap();
        let offset = (tokens_rootpage - 1) * page_size;
        bytes[offset] = 0xFF;
        fs::write(&db_path, bytes).unwrap();
    }
    let (consistent, text) = Store::inspect(&bad_table_dir).unwrap();
    assert!(!consistent);
    assert!(text.contains("Administrator admin_actor_id="));
    assert!(text.contains("Membership id="));
    assert!(!text.contains(page_token_id));
    assert!(text.contains(&format!("Invitation id={page_invite_id}")));
    assert!(text.contains("action=reset_password"));
    assert!(Store::open(&bad_table_dir).is_err());

    // Dropping DirectoryLock explicitly unlocks even if a duplicate fd lingers, and
    // corrupt non-integer audit columns do not hide later readable audit events.
    let bad_event_int_dir = root.path().join("bad-event-int");
    Store::init(&bad_event_int_dir, "admin", ORIGINAL).unwrap();
    Store::reset_password(&bad_event_int_dir, "admin", REPLACEMENT).unwrap();
    {
        let opened = Store::open(&bad_event_int_dir).unwrap();
        let retained_dup = opened.owner.try_clone().unwrap();
        drop(opened);
        assert!(Store::inspect(&bad_event_int_dir).unwrap().0);
        drop(retained_dup);
    }
    let original_sql: String = {
        let db = Connection::open(bad_event_int_dir.join(DATABASE)).unwrap();
        let sql: String = db
            .query_one(
                "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = 'access_events'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        db.execute_batch(
            "PRAGMA writable_schema = ON;
             UPDATE sqlite_schema SET sql = replace(sql, 'STRICT', '') WHERE type = 'table' AND name = 'access_events';
             PRAGMA writable_schema = OFF;",
        )
        .unwrap();
        sql
    };
    {
        let db = Connection::open(bad_event_int_dir.join(DATABASE)).unwrap();
        db.execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE access_events SET created_at = X'01', suppressed = X'02' WHERE sequence = 1;",
        )
        .unwrap();
        db.pragma_update(None, "writable_schema", true).unwrap();
        db.execute(
            "UPDATE sqlite_schema SET sql = ?1 WHERE type = 'table' AND name = 'access_events'",
            params![original_sql],
        )
        .unwrap();
        db.pragma_update(None, "writable_schema", false).unwrap();
    }
    let (consistent, text) = Store::inspect(&bad_event_int_dir).unwrap();
    assert!(!consistent);
    assert!(text.contains("Event unknown "));
    assert!(text.contains("suppressed=unknown"));
    assert!(text.contains("action=reset_password"));
    assert!(Store::open(&bad_event_int_dir).is_err());

    // Table/index mismatch passes quick_check but is rejected by integrity_check.
    let bad_index_dir = root.path().join("bad-index");
    Store::init(&bad_index_dir, "admin", ORIGINAL).unwrap();
    {
        let db = Connection::open(bad_index_dir.join(DATABASE)).unwrap();
        let (rootpage, sql): (i64, String) = db
            .query_one(
                "SELECT rootpage, sql FROM sqlite_schema WHERE type='index' AND name='team_names'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        db.execute_batch(
            "PRAGMA writable_schema = ON;
             DELETE FROM sqlite_schema WHERE type='index' AND name='team_names';
             PRAGMA writable_schema = RESET;
             INSERT INTO spaces(id,kind,name,revision)
             VALUES ('33333333333333333333333333333333','shared','MissingFromIndex',1);
             PRAGMA writable_schema = ON;",
        )
        .unwrap();
        db.execute(
            "INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql)
             VALUES ('index','team_names','spaces',?1,?2)",
            params![rootpage, sql],
        )
        .unwrap();
        db.execute_batch("PRAGMA writable_schema = RESET;").unwrap();
        let quick: String = db
            .query_one("PRAGMA main.quick_check(1)", [], |r| r.get(0))
            .unwrap();
        let full: String = db
            .query_one("PRAGMA main.integrity_check(1)", [], |r| r.get(0))
            .unwrap();
        assert_eq!(quick, "ok");
        assert_ne!(full, "ok");
    }
    let (consistent, _) = Store::inspect(&bad_index_dir).unwrap();
    assert!(!consistent);
    assert!(Store::open(&bad_index_dir).is_err());

    // Unreadable 0300 parent directory fails before creating an empty store directory.
    use std::os::unix::fs::PermissionsExt;
    let parent_0300 = root.path().join("parent-0300");
    fs::create_dir(&parent_0300).unwrap();
    fs::set_permissions(&parent_0300, fs::Permissions::from_mode(0o300)).unwrap();
    let child = parent_0300.join("store");
    let created = Store::init(&child, "admin", ORIGINAL);
    fs::set_permissions(&parent_0300, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(created.is_err());
    assert!(!child.exists());
}

#[test]
fn inspect_shows_only_fixed_labels_ids_and_the_latest_hundred_events() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    Store::init(&dir, "not-a-public-login", ORIGINAL).unwrap();
    let store = Store::open(&dir).unwrap();
    let mut ids = Vec::new();
    for _ in 0..103 {
        let mut event = audit::Event::new("sign_in");
        let target = security::id();
        event.target = Some(target.clone());
        event
            .write(&store.db, &store.history_id, security::now())
            .unwrap();
        ids.push(target);
    }
    store
        .db
        .execute_batch(
            "UPDATE access_events SET reason='not-a-public-reason' WHERE sequence = 104;
         UPDATE accounts SET phc = 'not-a-public-hash'",
        )
        .unwrap();
    close(store.db, store.owner).unwrap();
    let (consistent, text) = Store::inspect(&dir).unwrap();
    assert!(!consistent);
    assert!(!text.contains("not-a-public") && !text.contains(ORIGINAL));
    assert!(text.find("inspection only").unwrap() < text.find("Membership").unwrap());
    let events: Vec<_> = text
        .lines()
        .filter(|line| line.starts_with("Event "))
        .collect();
    assert_eq!(events.len(), 100);
    for (line, id) in events.iter().zip(&ids[3..]) {
        assert!(line.contains(id));
    }
}

#[test]
fn pending_invitation_for_existing_account_is_rejected_without_mutation() {
    let root = tempdir().unwrap();
    let dir = root.path().join("store");
    Store::init(&dir, "admin", ORIGINAL).unwrap();
    {
        let db = Connection::open(dir.join(DATABASE)).unwrap();
        let team = security::id();
        let invitation = security::id();
        let now = security::now();
        db.execute(
            "INSERT INTO spaces(id, kind, name, owner_id, revision) VALUES (?1, 'shared', 'Team', NULL, 1)",
            params![team],
        )
        .unwrap();
        db.execute(
            "INSERT INTO invitations(id, space_id, login, issuer_id, digest, created_at, expires_at, outcome)
             SELECT ?1, ?2, login, actor_id, randomblob(32), ?3, ?4, NULL FROM accounts",
            params![invitation, team, now, now + 86_400],
        )
        .unwrap();
    }
    let before = fs::read(dir.join(DATABASE)).unwrap();
    let (consistent, text) = Store::inspect(&dir).unwrap();
    assert!(!consistent);
    assert!(text.contains("inspection only: Inconsistent access records"));
    assert!(Store::open(&dir).is_err());
    assert!(fs::read(dir.join(DATABASE)).unwrap() == before);
}
