mod installation;
mod validation;

use std::{fmt::Write, fs::File, path::Path};

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, MAIN_DB, OpenFlags, Transaction, TransactionBehavior, params};

use self::installation::Installation;
use crate::{Status, access, audit, security};

const DATABASE: &str = "hub.sqlite3";
const SCHEMA: &str = include_str!("schema.sql");

pub struct Store {
    // Drop the database before releasing the directory if startup fails.
    pub(crate) db: Connection,
    pub(crate) owner: File,
    pub(crate) status: Status,
    pub(crate) history_id: String,
}

impl Store {
    pub fn init(dir: &Path, login: &str, password: &str) -> Result<()> {
        Self::initialize(dir, login, password).with_context(|| {
            format!(
                "Cannot initialize {}. If the directory exists, preserve it and run inspect before retrying",
                dir.display()
            )
        })
    }

    fn initialize(dir: &Path, login: &str, password: &str) -> Result<()> {
        let (login, password) = credentials(login, password)?;
        let local = Installation::create(dir)?;
        let phc = security::hash(&password)?;
        local.check_database_files()?;
        let mut db = connect(&local.database, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        check_wal_full(&db)?;

        let now = security::now();
        let tx = db.transaction()?;
        tx.execute_batch(SCHEMA)?;
        let admin = access::create_human(&tx, &login, &phc, now)?;
        tx.execute(
            "INSERT INTO hub_metadata (id, store_id, history_id, admin_actor_id)
             VALUES (1, ?1, ?2, ?3)",
            params![local.record.store_id, local.record.history_id, admin],
        )?;
        audit::local(&tx, &local.record.history_id, "initialize", &admin, now)?;
        local.owner.sync_all()?;
        commit(tx)?;

        #[cfg(test)]
        tests::before_init_readback(&db)?;
        validation::schema(&db)?;
        validation::consistent(&db, &local.record)?;
        close(db, local.owner)
    }

    pub fn open(dir: &Path) -> Result<Self> {
        let local = Installation::open(dir)?;
        ensure!(
            local.record.mode == "normal",
            "Installation mode is not normal. Run inspect"
        );

        // A writable connection could checkpoint even without a single write
        // from the Hub. Validate the complete WAL view before opening one.
        let check = read_current(&local)?;
        validation::consistent(&check, &local.record)?;
        check.close().map_err(|(_, e)| e)?;

        let mut db = connect(&local.database, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        check_wal_full(&db)?;
        validation::metadata(&db, &local.record)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("Cannot begin a write transaction. Check write access")?;
        #[cfg(test)]
        assert_eq!(
            tx.transaction_state(Some(MAIN_DB))?,
            rusqlite::TransactionState::Write
        );
        tx.rollback()?;
        Ok(Self {
            db,
            owner: local.owner,
            status: Status {
                store_id: local.record.store_id,
                run_id: security::id(),
            },
            history_id: local.record.history_id,
        })
    }

    pub fn reset_password(dir: &Path, login: &str, password: &str) -> Result<()> {
        let (login, password) = credentials(login, password)?;
        let mut store = Self::open(dir)?;
        let actor: String = store
            .db
            .query_one(
                "SELECT actor_id FROM accounts WHERE login = ?1",
                [&login],
                |r| r.get(0),
            )
            .context("Expected an existing account")?;
        let phc = security::hash(&password)?;
        let now = security::now();
        let tx = store.db.transaction()?;
        ensure!(
            tx.execute(
                "UPDATE accounts SET phc = ?2, revision = revision + 1 WHERE actor_id = ?1",
                params![actor, phc],
            )? == 1,
            "Expected one account"
        );
        tx.execute(
            "UPDATE tokens SET revoked_at = ?2 WHERE actor_id = ?1 AND revoked_at IS NULL",
            params![actor, now],
        )?;
        tx.execute(
            "UPDATE ssh_keys SET revoked_at = ?2 WHERE actor_id = ?1 AND revoked_at IS NULL",
            params![actor, now],
        )?;
        tx.execute(
            "UPDATE spaces SET revision = revision + 1 WHERE id IN
             (SELECT space_id FROM invitations WHERE issuer_id = ?1 AND outcome IS NULL AND expires_at > ?2)",
            params![actor, now],
        )?;
        tx.execute(
            "UPDATE invitations SET outcome = CASE WHEN expires_at > ?2 THEN 'cancelled' ELSE 'expired' END
             WHERE issuer_id = ?1 AND outcome IS NULL",
            params![actor, now],
        )?;
        audit::local(&tx, &store.history_id, "reset_password", &actor, now)?;
        commit(tx)?;
        close(store.db, store.owner)
    }

    /// The local record determines inspection authority even when SQLite cannot open.
    pub fn inspect(dir: &Path) -> Result<(bool, String)> {
        let local = Installation::open(dir)?;
        let mut output = format!(
            "Installation {} history {}\n",
            local.record.store_id, local.record.history_id
        );
        let db = match read_current(&local) {
            Ok(db) => db,
            Err(error) => {
                write!(output, "inspection only: {error}")?;
                return Ok((false, output));
            }
        };
        let state = validation::consistent(&db, &local.record);
        let mut records = String::new();
        let complete = recorded_access(&db, &mut records).is_ok();
        let consistent = state.is_ok() && complete;
        match state {
            Ok(()) if complete => writeln!(output, "Consistent installation")?,
            Ok(()) => writeln!(output, "inspection only: incomplete access records")?,
            Err(error) => writeln!(output, "inspection only: {error}")?,
        }
        if !records.is_empty() {
            writeln!(output, "Recorded database state for comparison:")?;
            output.push_str(records.trim_end());
        }
        Ok((consistent, output))
    }
}

fn credentials(login: &str, password: &str) -> Result<(String, String)> {
    let login = security::login(login).context(
        "Use 1–64 ASCII letters or digits. A dot, hyphen or underscore is also allowed after the first character",
    )?;
    let password = security::password(&login, password).context(
        "Use 15–256 characters on one line. Avoid the login and single-character repetitions",
    )?;
    Ok((login, password))
}

fn commit(tx: Transaction<'_>) -> Result<()> {
    #[cfg(test)]
    crate::pause_at("Before commit");
    tx.commit().context("Cannot confirm commit")?;
    #[cfg(test)]
    crate::pause_at("Committed");
    Ok(())
}

fn close(db: Connection, owner: File) -> Result<()> {
    db.close()
        .map_err(|(_, e)| e)
        .context("Cannot close hub.sqlite3")?;
    // A concurrent fork can briefly retain this descriptor until exec.
    owner.unlock().context("Cannot release the store lock")
}

fn read_current(local: &Installation) -> Result<Connection> {
    local.check_database_files()?;
    let db = connect(&local.database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .context("Cannot open hub.sqlite3 for inspection")?;
    // A readable rollback-mode database still has information for the
    // operator. Never report that view if it would ignore a nonempty WAL.
    if !uses_wal(&db)? {
        let wal = local.database.with_file_name("hub.sqlite3-wal");
        ensure!(
            !wal.try_exists()? || wal.metadata()?.len() == 0,
            "Cannot verify hub.sqlite3 with an unexpected WAL"
        );
    }
    validation::schema(&db)
        .ok()
        .context("Unexpected database schema. Use a fresh directory for a new installation")?;
    Ok(db)
}

fn connect(path: &Path, mode: OpenFlags) -> Result<Connection> {
    let db = Connection::open_with_flags(path, mode | OpenFlags::SQLITE_OPEN_NOFOLLOW)
        .context("Cannot open hub.sqlite3")?;
    if mode == OpenFlags::SQLITE_OPEN_READ_WRITE {
        ensure!(
            !db.is_readonly(MAIN_DB)?,
            "hub.sqlite3 is read-only. Check write access"
        );
    }
    db.pragma_update(None, "trusted_schema", false)?;
    db.pragma_update(None, "foreign_keys", true)?;
    let enabled: bool = db.query_one("PRAGMA foreign_keys", [], |row| row.get(0))?;
    ensure!(enabled, "SQLite did not enable foreign keys");
    Ok(db)
}

fn uses_wal(db: &Connection) -> Result<bool> {
    let mode: String = db
        .query_one("PRAGMA journal_mode", [], |row| row.get(0))
        .ok()
        .context("Cannot read hub.sqlite3 and its WAL")?;
    Ok(mode == "wal")
}

fn check_wal_full(db: &Connection) -> Result<()> {
    ensure!(uses_wal(db)?, "Expected WAL mode in hub.sqlite3");
    db.pragma_update(None, "synchronous", "FULL")?;
    let sync: u32 = db.query_one("PRAGMA synchronous", [], |row| row.get(0))?;
    ensure!(sync == 2, "SQLite did not enable synchronous=FULL");
    Ok(())
}

fn recorded_access(db: &Connection, output: &mut String) -> Result<()> {
    for (label, sql) in [
        ("Administrator", "SELECT admin_actor_id FROM hub_metadata"),
        (
            "Membership",
            "SELECT id, actor_id, space_id FROM memberships WHERE revoked_at IS NULL ORDER BY id",
        ),
        (
            "Personal token",
            "SELECT id, actor_id, space_id, membership_id FROM tokens WHERE revoked_at IS NULL ORDER BY id",
        ),
        (
            "SSH registration",
            "SELECT id, actor_id FROM ssh_keys WHERE revoked_at IS NULL ORDER BY id",
        ),
        (
            "Automation",
            "SELECT id, actor_id, space_id FROM automations WHERE revoked_at IS NULL ORDER BY id",
        ),
        (
            "Invitation",
            "SELECT id, issuer_id, space_id FROM invitations WHERE outcome IS NULL AND expires_at > unixepoch() ORDER BY id",
        ),
    ] {
        let mut query = db.prepare(sql)?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            output.push_str(label);
            for (index, field) in row.as_ref().column_names().enumerate() {
                let value: String = row.get(index)?;
                let id = if security::valid_id(&value) {
                    &value
                } else {
                    "unknown"
                };
                write!(output, " {field}={id}")?;
            }
            output.push('\n');
        }
    }
    audit::inspect(db, output)
}

#[cfg(test)]
mod tests;
