use std::{
    fs::{DirBuilder, File, TryLockError},
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use rustix::{
    fs::{Mode, OFlags, ResolveFlags, open, openat2},
    io::Errno,
    process::geteuid,
};
use serde::{Deserialize, Serialize};

use super::DATABASE;
use crate::security;

const ANCHOR: &str = "installation.json";

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Record {
    pub store_id: String,
    pub history_id: String,
    pub mode: String,
}

pub(super) struct Installation {
    pub owner: File,
    pub database: PathBuf,
    pub record: Record,
}

impl Installation {
    pub fn create(dir: &Path) -> Result<Self> {
        DirBuilder::new().mode(0o700).create(dir).context(
            "Cannot create data directory. Choose a new path under a writable directory",
        )?;
        #[cfg(test)]
        crate::pause_at("Created directory");
        let (dir, owner) = directory(dir)?;
        lock_directory(&owner)?;
        File::open(dir.parent().context("Expected a parent directory")?)?
            .sync_all()
            .context("Cannot sync the parent directory")?;
        let record = Record {
            store_id: security::id(),
            history_id: security::id(),
            mode: "normal".to_owned(),
        };
        let anchor = create_file(&owner, ANCHOR)?;
        #[cfg(test)]
        crate::pause_at("Created anchor");
        serde_json::to_writer(&anchor, &record)?;
        anchor.sync_all().context("Cannot sync installation.json")?;
        ensure!(
            read_record(&owner)? == record,
            "Cannot verify installation.json"
        );

        create_file(&owner, DATABASE)?;
        owner
            .sync_all()
            .context("Cannot sync the store directory")?;
        Ok(Self {
            owner,
            database: dir.join(DATABASE),
            record,
        })
    }

    pub fn open(dir: &Path) -> Result<Self> {
        let (dir, owner) = directory(dir)?;
        // Don't race an initializer for the lock in the gap between mkdir
        // and its own lock. The anchor is only created after that lock.
        check_existing(&owner, ANCHOR)?;
        lock_directory(&owner)?;
        let record = read_record(&owner)?;
        Ok(Self {
            owner,
            database: dir.join(DATABASE),
            record,
        })
    }

    pub fn check_database_files(&self) -> Result<()> {
        for name in [
            DATABASE,
            "hub.sqlite3-wal",
            "hub.sqlite3-shm",
            "hub.sqlite3-journal",
        ] {
            check_existing(&self.owner, name)?;
        }
        Ok(())
    }
}

fn directory(dir: &Path) -> Result<(PathBuf, File)> {
    let dir = dir
        .canonicalize()
        .context("Cannot resolve data directory")?;
    let owner = File::from(
        open(
            &dir,
            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .context("Expected a data directory readable by the operator")?,
    );
    let meta = owner.metadata()?;
    ensure!(
        meta.uid() == geteuid().as_raw() && meta.mode() & 0o7777 == 0o700,
        "Expected a data directory owned by this user with mode 0700"
    );
    Ok((dir, owner))
}

fn lock_directory(owner: &File) -> Result<()> {
    match owner.try_lock() {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => {
            bail!("Store already in use. Stop the other Hub or choose a different data directory")
        }
        Err(TryLockError::Error(e)) => Err(e).context(
            "Cannot lock data directory. Check permissions and local filesystem lock support",
        ),
    }
}

fn check_existing(owner: &File, name: &str) -> Result<()> {
    // O_PATH avoids opening FIFOs or devices for I/O. A bind-mounted file
    // could alias another installation even if it has exactly one link.
    let file = match openat2(
        owner,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_XDEV,
    ) {
        Err(Errno::NOENT) if name != DATABASE && name != ANCHOR => return Ok(()),
        Err(Errno::NOENT) => bail!("Cannot find {name}. Check the original installation directory"),
        Err(Errno::XDEV) => bail!("{name} has a separate mount. Mount the whole store directory"),
        result => {
            File::from(result.with_context(|| format!("Cannot inspect {name} with openat2"))?)
        }
    };
    check_file(&file, name)
}

fn create_file(owner: &File, name: &str) -> Result<File> {
    let file = File::from(
        openat2(
            owner,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
            ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
        )
        .with_context(|| format!("Cannot create {name}"))?,
    );
    check_file(&file, name)?;
    Ok(file)
}

fn check_file(file: &File, name: &str) -> Result<()> {
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.nlink() == 1,
        "{name} must be a regular file without symbolic or hard links"
    );
    let mode = meta.mode() & 0o7777;
    ensure!(
        meta.uid() == geteuid().as_raw() && (mode == 0o600 || (name != ANCHOR && mode == 0o400)),
        "{name} must be owned by this user with mode 0600"
    );
    Ok(())
}

fn read_record(owner: &File) -> Result<Record> {
    let file = File::from(
        openat2(
            owner,
            ANCHOR,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
        )
        .context("Cannot open installation.json. Check the original installation directory")?,
    );
    check_file(&file, ANCHOR)?;
    let mut bytes = Vec::new();
    file.take(4097).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 4096, "Oversized installation.json");
    ensure!(
        bytes.trim_ascii_start().first() == Some(&b'{'),
        "Expected a JSON object in installation.json"
    );
    // Parse errors may contain arbitrary text from an invalid local record.
    let record: Record = serde_json::from_slice(&bytes)
        .ok()
        .context("Invalid installation.json")?;
    ensure!(
        security::valid_id(&record.store_id) && security::valid_id(&record.history_id),
        "Invalid installation identifiers"
    );
    Ok(record)
}
