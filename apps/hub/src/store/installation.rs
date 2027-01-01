use std::{
    fs::{DirBuilder, File, TryLockError},
    io::Read,
    ops::Deref,
    os::{
        fd::{AsFd, BorrowedFd},
        unix::fs::{DirBuilderExt, MetadataExt},
    },
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use rustix::{
    fs::{AtFlags, Mode, OFlags, ResolveFlags, fchmod, open, openat2, unlinkat},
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

pub(super) struct DatabaseFiles {
    pub sqlite_header: bool,
    pub wal_header: bool,
    pub wal_nonempty: bool,
    pub journal_nonempty: bool,
    pub shm_exists: bool,
}

pub(crate) struct DirectoryLock(File);

impl Deref for DirectoryLock {
    type Target = File;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsFd for DirectoryLock {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Drop for DirectoryLock {
    fn drop(&mut self) {
        // Explicit unlock releases flock even if a concurrent fork briefly
        // inherited this descriptor before exec.
        let _ = self.0.unlock();
    }
}

pub(crate) struct ProfileDir(File);

impl DirectoryLock {
    pub(crate) fn profile(&self, name: &str) -> Option<ProfileDir> {
        if !crate::sites::valid_profile(name) {
            return None;
        }
        fn open_dir(dir: &File, component: &str) -> Option<File> {
            let opened = File::from(
                openat2(
                    dir,
                    component,
                    OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                    ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
                )
                .ok()?,
            );
            let meta = opened.metadata().ok()?;
            if meta.uid() != geteuid().as_raw() || meta.mode() & 0o7777 != 0o700 {
                return None;
            }
            Some(opened)
        }
        let connections = open_dir(self, "connections")?;
        open_dir(&connections, name).map(ProfileDir)
    }
}

impl ProfileDir {
    pub(crate) fn read(&self, name: &'static str, limit: u64) -> Option<Vec<u8>> {
        let file = File::from(
            openat2(
                &self.0,
                name,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY,
                Mode::empty(),
                ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH,
            )
            .ok()?,
        );
        let meta = file.metadata().ok()?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.uid() != geteuid().as_raw()
            || meta.mode() & 0o7777 != 0o600
            || meta.len() > limit
        {
            return None;
        }
        let mut bytes = Vec::new();
        file.take(limit + 1).read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64 <= limit).then_some(bytes)
    }
}

pub(super) struct Installation {
    pub owner: DirectoryLock,
    pub database: PathBuf,
    pub record: Record,
}

impl Installation {
    pub fn create(dir: &Path) -> Result<Self> {
        let parent_path = match dir.parent() {
            Some(path) if !path.as_os_str().is_empty() => path,
            _ => Path::new("."),
        };
        let parent = File::from(
            open(
                parent_path,
                OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .context(
                "Cannot open parent directory. Choose a new path under a readable and writable directory",
            )?,
        );
        DirBuilder::new().mode(0o700).create(dir).context(
            "Cannot create data directory. Choose a new path under a writable directory",
        )?;
        #[cfg(test)]
        crate::pause_at("Created directory");
        let (dir, owner) = directory(dir, true)?;
        let owner = lock_directory(owner)?;
        parent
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
        let (dir, owner) = directory(dir, false)?;
        // Don't race an initializer for the lock in the gap between mkdir
        // and its own lock. The anchor is only created after that lock.
        check_existing(&owner, ANCHOR)?;
        let owner = lock_directory(owner)?;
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

    pub fn inspect_database_files(&self) -> Result<DatabaseFiles> {
        check_existing(&self.owner, DATABASE)?;
        let wal_nonempty = check_existing(&self.owner, "hub.sqlite3-wal")?.is_some_and(|n| n > 0);
        let journal_nonempty =
            check_existing(&self.owner, "hub.sqlite3-journal")?.is_some_and(|n| n > 0);
        let shm_exists = check_existing(&self.owner, "hub.sqlite3-shm")?.is_some();
        let file = File::from(
            openat2(
                &self.owner,
                DATABASE,
                OFlags::RDONLY
                    | OFlags::CLOEXEC
                    | OFlags::NONBLOCK
                    | OFlags::NOCTTY
                    | OFlags::NOFOLLOW,
                Mode::empty(),
                ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
            )
            .context("Cannot open hub.sqlite3 for inspection")?,
        );
        check_file(&file, DATABASE)?;
        let mut header = Vec::with_capacity(100);
        file.take(100).read_to_end(&mut header)?;
        let sqlite_header = header.len() == 100 && &header[..16] == b"SQLite format 3\0";
        let wal_header = sqlite_header && header[18..20] == [2, 2];
        Ok(DatabaseFiles {
            sqlite_header,
            wal_header,
            wal_nonempty,
            journal_nonempty,
            shm_exists,
        })
    }

    pub fn remove_shm(&self) {
        let _ = unlinkat(&self.owner, "hub.sqlite3-shm", AtFlags::empty());
    }
}

fn directory(dir: &Path, created: bool) -> Result<(PathBuf, File)> {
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
    let mut meta = owner.metadata()?;
    if created && meta.uid() == geteuid().as_raw() && meta.mode() & 0o7777 == 0o2700 {
        fchmod(&owner, Mode::RWXU).context("Cannot tighten data directory permissions")?;
        meta = owner.metadata()?;
    }
    ensure!(
        meta.uid() == geteuid().as_raw() && meta.mode() & 0o7777 == 0o700,
        "Expected a data directory owned by this user with mode 0700"
    );
    Ok((dir, owner))
}

fn lock_directory(owner: File) -> Result<DirectoryLock> {
    match owner.try_lock() {
        Ok(()) => Ok(DirectoryLock(owner)),
        Err(TryLockError::WouldBlock) => {
            bail!("Store already in use. Stop the other Hub or choose a different data directory")
        }
        Err(TryLockError::Error(e)) => Err(e).context(
            "Cannot lock data directory. Check permissions and local filesystem lock support",
        ),
    }
}

fn check_existing(owner: &File, name: &str) -> Result<Option<u64>> {
    // O_PATH avoids opening FIFOs or devices for I/O. A bind-mounted file
    // could alias another installation even if it has exactly one link.
    let file = match openat2(
        owner,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_XDEV,
    ) {
        Err(Errno::NOENT) if name != DATABASE && name != ANCHOR => return Ok(None),
        Err(Errno::NOENT) => bail!("Cannot find {name}. Check the original installation directory"),
        Err(Errno::XDEV) => bail!("{name} has a separate mount. Mount the whole store directory"),
        result => {
            File::from(result.with_context(|| format!("Cannot inspect {name} with openat2"))?)
        }
    };
    Ok(Some(check_file(&file, name)?))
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

fn check_file(file: &File, name: &str) -> Result<u64> {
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
    Ok(meta.len())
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
    let text = std::str::from_utf8(&bytes)
        .ok()
        .context("Invalid installation.json")?;
    ensure!(
        text.trim_ascii_start().as_bytes().first() == Some(&b'{'),
        "Expected a JSON object in installation.json"
    );
    // Parse errors may contain arbitrary text from an invalid local record.
    let record: Record = serde_json::from_str(text)
        .ok()
        .context("Invalid installation.json")?;
    ensure!(
        security::valid_id(&record.store_id) && security::valid_id(&record.history_id),
        "Invalid installation identifiers"
    );
    Ok(record)
}
