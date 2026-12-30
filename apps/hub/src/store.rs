use std::{
    fs::{self, DirBuilder, File, TryLockError},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
};

use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, MAIN_DB, OpenFlags, Transaction, TransactionBehavior};
use rustix::{
    fs::{Mode, OFlags, ResolveFlags, openat2},
    io::Errno,
};

use crate::Status;

const DATABASE: &str = "hub.sqlite3";

pub struct Store {
    // Fields drop in declaration order. Keep the directory locked through SQLite close.
    db: Connection,
    owner: File,
}

impl Store {
    pub fn init(dir: &Path) -> Result<()> {
        DirBuilder::new().mode(0o700).create(dir).context(
            "Cannot create data directory. Choose a new path under a writable directory",
        )?;

        Self::initialize(dir)
            .context("Initialization may be incomplete. Inspect the directory before proceeding")
    }

    fn initialize(dir: &Path) -> Result<()> {
        let mut store = Self::create(dir)?;
        store
            .prepare_metadata()?
            .commit()
            .context("Cannot commit store metadata")?;
        read_store_id(&store.db)?;
        store.close()
    }

    fn create(dir: &Path) -> Result<Self> {
        let dir = dir.canonicalize()?;
        let owner = lock_directory(&dir)?;
        let path = dir.join(DATABASE);
        File::create_new(&path).context("Cannot create hub.sqlite3")?;

        check_store_files(&owner)?;
        let db = connect(&path)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        check_wal_full(&db)?;
        Ok(Self { db, owner })
    }

    fn prepare_metadata(&mut self) -> Result<Transaction<'_>> {
        let tx = self.db.transaction()?;
        #[cfg(test)]
        tests::assert_wal_full(&tx);
        tx.execute_batch(
            "CREATE TABLE hub_metadata (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                store_id TEXT NOT NULL
            );
            INSERT INTO hub_metadata VALUES (1, lower(hex(randomblob(16))));",
        )?;
        Ok(tx)
    }

    pub fn open(dir: &Path) -> Result<(Self, Status)> {
        let dir = dir
            .canonicalize()
            .context("Cannot resolve data directory")?;
        ensure!(dir.is_dir(), "Expected a data directory");

        let path = dir.join(DATABASE);
        // An initializer may have created the directory but not locked it yet.
        fs::symlink_metadata(&path).context("Cannot find hub.sqlite3. Check the store path")?;
        let owner = lock_directory(&dir)?;
        check_store_files(&owner)?;

        let mut db = connect(&path)?;
        check_wal_full(&db)?;
        let store_id = read_store_id(&db)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("Cannot begin a write transaction. Check write access")?;
        #[cfg(test)]
        assert_eq!(
            tx.transaction_state(Some(MAIN_DB))?,
            rusqlite::TransactionState::Write
        );
        tx.rollback()?;
        let run_id = db.query_one("SELECT lower(hex(randomblob(16)))", [], |row| row.get(0))?;

        Ok((Self { db, owner }, Status { store_id, run_id }))
    }

    pub fn close(self) -> Result<()> {
        self.db
            .close()
            .map_err(|(_, e)| e)
            .context("Cannot close hub.sqlite3")?;
        // A concurrent fork can briefly retain this descriptor until exec.
        self.owner.unlock().context("Cannot release the store lock")
    }
}

fn lock_directory(dir: &Path) -> Result<File> {
    let owner = File::open(dir).context("Cannot open data directory")?;
    match owner.try_lock() {
        Ok(()) => Ok(owner),
        Err(TryLockError::WouldBlock) => {
            bail!("Store already in use. Stop the other Hub or choose a different data directory")
        }
        Err(TryLockError::Error(e)) => Err(e).context(
            "Cannot lock data directory. Check permissions and local filesystem lock support",
        ),
    }
}

fn check_store_files(owner: &File) -> Result<()> {
    for name in [
        DATABASE,
        "hub.sqlite3-wal",
        "hub.sqlite3-shm",
        "hub.sqlite3-journal",
    ] {
        // A bind-mounted file can share an inode with another store even with one link.
        let file = match openat2(
            owner,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_XDEV,
        ) {
            Err(Errno::NOENT) if name != DATABASE => continue,
            Err(Errno::XDEV) => {
                bail!("{name} has a separate mount. Mount the whole store directory")
            }
            result => {
                File::from(result.with_context(|| format!("Cannot inspect {name} with openat2"))?)
            }
        };
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.nlink() == 1,
            "{name} must be a regular file without symbolic or hard links"
        );
    }
    Ok(())
}

fn connect(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .context("Cannot open hub.sqlite3 for writing")?;
    ensure!(
        !db.is_readonly(MAIN_DB)?,
        "hub.sqlite3 is read-only. Check write access"
    );
    Ok(db)
}

fn check_wal_full(db: &Connection) -> Result<()> {
    let mode: String = db.query_one("PRAGMA journal_mode", [], |row| row.get(0))?;
    ensure!(mode == "wal", "Expected WAL mode in hub.sqlite3");
    db.pragma_update(None, "synchronous", "FULL")?;
    let sync: u32 = db.query_one("PRAGMA synchronous", [], |row| row.get(0))?;
    ensure!(sync == 2, "SQLite did not enable synchronous=FULL");
    Ok(())
}

fn check_metadata_schema(db: &Connection) -> Result<()> {
    // Direct PRAGMAs cannot be shadowed by tables named pragma_table_list or pragma_table_xinfo.
    let table = db.query_one("PRAGMA main.table_list('hub_metadata')", [], |row| {
        Ok(row.get::<_, String>("type")? == "table" && row.get::<_, u32>("ncol")? == 2)
    })?;
    ensure!(table, "Expected a two-column table");

    let mut statement = db.prepare("PRAGMA main.table_xinfo('hub_metadata')")?;
    let mut columns = statement.query([])?;
    let (mut key, mut label) = (false, false);
    while let Some(column) = columns.next()? {
        let name: String = column.get("name")?;
        let kind: String = column.get("type")?;
        let pk: u32 = column.get("pk")?;
        ensure!(
            !column.get::<_, bool>("hidden")?,
            "Unexpected hidden column"
        );
        match name.as_str() {
            "id" => key = kind == "INTEGER" && pk == 1,
            "store_id" => label = kind == "TEXT" && pk == 0 && column.get("notnull")?,
            _ => {}
        }
    }
    ensure!(
        key && label,
        "Expected an integer key and a required text store ID"
    );
    Ok(())
}

fn read_store_id(db: &Connection) -> Result<String> {
    check_metadata_schema(db).context("Unexpected hub_metadata schema")?;
    let (key, value): (i64, String) = db
        .query_one("SELECT id, store_id FROM hub_metadata", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .context("Expected one hub_metadata row")?;
    ensure!(
        key == 1
            && value.len() == 32
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "Invalid hub_metadata key or store ID"
    );
    Ok(value)
}

#[cfg(test)]
mod tests;
