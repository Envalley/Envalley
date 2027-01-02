//! Unprivileged single-operation Linux guest file reader invoked over SSH.
//!
//! Trusted guest configuration lives at `/etc/envalley/reader.json`:
//! - `/etc` and `/etc/envalley`: `root`-owned (`uid == 0`), not group/world
//!   writable (`mode & 0o0022 == 0`), traversable by the guest user (e.g. `0755`).
//! - `/etc/envalley/reader.json`: regular file, `nlink == 1`, `uid == 0`,
//!   `mode & 0o0022 == 0`, readable by the guest user (e.g. `0644` or `0640`),
//!   size `<= 16 KiB`, strict JSON object:
//!   `{"uid":1000,"gid":1000,"roots":{"work":"/home/dev"}}`.
use std::{
    collections::BTreeMap,
    env,
    ffi::OsStr,
    fmt::Write as _,
    io::{self, Stdin, Stdout},
    mem::MaybeUninit,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    process::ExitCode,
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{
        FileType, Mode, OFlags, RawDir, ResolveFlags, Stat, fcntl_getfl, fcntl_setfl, fstat,
        fstatfs, open, openat, openat2,
    },
    io::{Errno, read, write},
    process::{getegid, geteuid, getgid, getpid, getuid},
};
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, Visitor},
};

const MAX_CONTROL_FRAME: usize = 16 * 1024;
const MAX_CONFIG_BYTES: usize = 16 * 1024;
const MAX_PROC_STATUS_BYTES: usize = 64 * 1024;
const MAX_PATH_BYTES: usize = 4095;
const MAX_SEGMENT_BYTES: usize = 255;
const MAX_LIST_ENTRIES: usize = 4096;
const MAX_LIST_JSON_BYTES: usize = 1024 * 1024;
const MAX_ROOTS: usize = 64;
const READ_CHUNK_BYTES: usize = 64 * 1024;

const STDIN_DEADLINE: Duration = Duration::from_secs(30);
const STDOUT_STALL_DEADLINE: Duration = Duration::from_secs(50);
const TOTAL_DEADLINE: Duration = Duration::from_secs(65 * 60);

const PROC_SUPER_MAGIC: i64 = 0x9fa0;
const FORBIDDEN_ROOT_FS: &[i64] = &[
    PROC_SUPER_MAGIC,
    0x6265_6572, // SYSFS_MAGIC
    0x6462_6720, // DEBUGFS_MAGIC
    0x7472_6163, // TRACEFS_MAGIC
    0x7363_6673, // SECURITYFS_MAGIC
    0x0027_e0eb, // CGROUP_SUPER_MAGIC
    0x6367_7270, // CGROUP2_SUPER_MAGIC
    0x0000_1cd1, // DEVPTS_SUPER_MAGIC
];

#[derive(Debug, PartialEq, Eq)]
struct ReaderConfig {
    uid: u32,
    gid: u32,
    roots: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReaderConfig {
    uid: u32,
    gid: u32,
    #[serde(deserialize_with = "unique_string_map")]
    roots: BTreeMap<String, String>,
}

fn unique_string_map<'de, D>(deserializer: D) -> Result<BTreeMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct UniqueMap;
    impl<'de> Visitor<'de> for UniqueMap {
        type Value = BTreeMap<String, String>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object mapping rootId to absolute path")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, String>()? {
                if out.len() >= MAX_ROOTS {
                    return Err(de::Error::custom("too many roots"));
                }
                if out.insert(key, value).is_some() {
                    return Err(de::Error::custom("duplicate rootId"));
                }
            }
            Ok(out)
        }
    }
    deserializer.deserialize_map(UniqueMap)
}

#[derive(Debug, PartialEq, Eq)]
enum Request {
    Probe,
    List { root_id: String, path: Vec<u8> },
    Read { root_id: String, path: Vec<u8> },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawRequest {
    op: String,
    #[serde(default, deserialize_with = "present")]
    root_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    path_b64: Option<String>,
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DomainError {
    InvalidRequest,
    PathNotFound,
    PathForbidden,
    UnsupportedPath,
    DirectoryTooLarge,
    SourceChanged,
    FilesUnavailable,
}

impl DomainError {
    fn code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::PathNotFound => "path_not_found",
            Self::PathForbidden => "path_forbidden",
            Self::UnsupportedPath => "unsupported_path",
            Self::DirectoryTooLarge => "directory_too_large",
            Self::SourceChanged => "source_changed",
            Self::FilesUnavailable => "files_unavailable",
        }
    }
}

#[derive(Debug)]
enum OpError {
    Domain(DomainError),
    Fatal,
}

impl From<DomainError> for OpError {
    fn from(value: DomainError) -> Self {
        Self::Domain(value)
    }
}

struct Io<I: AsFd, O: AsFd> {
    input: I,
    output: O,
    total_deadline: Instant,
}

impl Io<Stdin, Stdout> {
    fn stdio(total_deadline: Instant) -> Result<Self, ()> {
        Self::new(io::stdin(), io::stdout(), total_deadline)
    }
}

fn poll_ready(
    fd: BorrowedFd<'_>,
    events: PollFlags,
    deadline: Instant,
    fail_on_hup: bool,
) -> Result<(), ()> {
    let wait = deadline.saturating_duration_since(Instant::now());
    if wait.is_zero() {
        return Err(());
    }
    let mut fds = [PollFd::new(&fd, events)];
    match poll(&mut fds, Some(&wait.try_into().map_err(|_| ())?)) {
        Ok(0) => Err(()),
        Ok(_) => {
            let mut fatal = PollFlags::ERR | PollFlags::NVAL;
            if fail_on_hup {
                fatal |= PollFlags::HUP;
            }
            if fds[0].revents().intersects(fatal) {
                Err(())
            } else {
                Ok(())
            }
        }
        Err(Errno::INTR) => Ok(()),
        Err(_) => Err(()),
    }
}

impl<I: AsFd, O: AsFd> Io<I, O> {
    fn new(input: I, output: O, total_deadline: Instant) -> Result<Self, ()> {
        set_nonblock(input.as_fd())?;
        set_nonblock(output.as_fd())?;
        Ok(Self {
            input,
            output,
            total_deadline,
        })
    }

    fn write_all(&self, mut bytes: &[u8]) -> Result<(), ()> {
        let mut last_progress = Instant::now();
        while !bytes.is_empty() {
            let deadline = self
                .total_deadline
                .min(last_progress + STDOUT_STALL_DEADLINE);
            if Instant::now() >= deadline {
                return Err(());
            }
            match write(self.output.as_fd(), bytes) {
                Ok(0) => return Err(()),
                Ok(n) => {
                    bytes = &bytes[n..];
                    last_progress = Instant::now();
                }
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => {
                    poll_ready(self.output.as_fd(), PollFlags::OUT, deadline, true)?
                }
                Err(_) => return Err(()),
            }
        }
        Ok(())
    }

    fn write_frame(&self, json: &[u8]) -> Result<(), ()> {
        let len = u32::try_from(json.len()).map_err(|_| ())?;
        if json.len() > MAX_CONTROL_FRAME {
            return Err(());
        }
        let header = len.to_be_bytes();
        self.write_all(&header)?;
        self.write_all(json)
    }

    fn read_exact_until(&self, mut buf: &mut [u8], deadline: Instant) -> Result<(), ()> {
        while !buf.is_empty() {
            let limit = self.total_deadline.min(deadline);
            if Instant::now() >= limit {
                return Err(());
            }
            match read(self.input.as_fd(), &mut *buf) {
                Ok(0) => return Err(()),
                Ok(n) => buf = &mut buf[n..],
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => poll_ready(self.input.as_fd(), PollFlags::IN, limit, false)?,
                Err(_) => return Err(()),
            }
        }
        Ok(())
    }

    fn expect_eof_until(&self, deadline: Instant) -> Result<(), ()> {
        let mut byte = [0u8; 1];
        loop {
            let limit = self.total_deadline.min(deadline);
            if Instant::now() >= limit {
                return Err(());
            }
            match read(self.input.as_fd(), &mut byte) {
                Ok(0) => return Ok(()),
                Ok(_) => return Err(()),
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => poll_ready(self.input.as_fd(), PollFlags::IN, limit, false)?,
                Err(_) => return Err(()),
            }
        }
    }

    fn read_frame(&self, deadline: Instant) -> Result<Vec<u8>, ()> {
        let mut header = [0u8; 4];
        self.read_exact_until(&mut header, deadline)?;
        let len = u32::from_be_bytes(header) as usize;
        if len == 0 || len > MAX_CONTROL_FRAME {
            return Err(());
        }
        let mut payload = vec![0u8; len];
        self.read_exact_until(&mut payload, deadline)?;
        self.expect_eof_until(deadline)?;
        Ok(payload)
    }
}

fn set_nonblock(fd: BorrowedFd<'_>) -> Result<(), ()> {
    let flags = fcntl_getfl(fd).map_err(|_| ())?;
    fcntl_setfl(fd, flags | OFlags::NONBLOCK).map_err(|_| ())
}

fn is_valid_root_id(id: &str) -> bool {
    let mut bytes = id.bytes();
    (1..=63).contains(&id.len())
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

fn is_valid_root_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    if rest.is_empty() || path.len() > MAX_PATH_BYTES || path.contains('\0') {
        return false;
    }
    for segment in rest.split('/') {
        if segment.is_empty()
            || segment.len() > MAX_SEGMENT_BYTES
            || segment == "."
            || segment == ".."
        {
            return false;
        }
    }
    true
}

fn decode_path_b64(encoded: &str, allow_empty: bool) -> Result<Vec<u8>, DomainError> {
    if encoded.is_empty() {
        return if allow_empty {
            Ok(Vec::new())
        } else {
            Err(DomainError::InvalidRequest)
        };
    }
    // Base64url without padding of <= 4095 bytes is at most 5460 characters.
    if encoded.len() > 5460 {
        return Err(DomainError::InvalidRequest);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|_| DomainError::InvalidRequest)?;
    if decoded.len() > MAX_PATH_BYTES || URL_SAFE_NO_PAD.encode(&decoded) != encoded {
        return Err(DomainError::InvalidRequest);
    }
    validate_rel_path(&decoded)?;
    Ok(decoded)
}

fn validate_rel_path(bytes: &[u8]) -> Result<(), DomainError> {
    if bytes.is_empty() || bytes.len() > MAX_PATH_BYTES {
        return Err(DomainError::InvalidRequest);
    }
    for segment in bytes.split(|&b| b == b'/') {
        if segment.is_empty()
            || segment.len() > MAX_SEGMENT_BYTES
            || segment == b"."
            || segment == b".."
            || segment.contains(&0)
        {
            return Err(DomainError::InvalidRequest);
        }
    }
    Ok(())
}

fn parse_json_object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, ()> {
    let text = std::str::from_utf8(bytes).map_err(|_| ())?;
    if text.trim_ascii_start().as_bytes().first() != Some(&b'{') {
        return Err(());
    }
    serde_json::from_str(text).map_err(|_| ())
}

fn parse_config(bytes: &[u8]) -> Result<ReaderConfig, ()> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(());
    }
    let raw: RawReaderConfig = parse_json_object(bytes)?;
    if raw.uid == 0 || raw.gid == 0 || raw.roots.is_empty() || raw.roots.len() > MAX_ROOTS {
        return Err(());
    }
    for (id, path) in &raw.roots {
        if !is_valid_root_id(id) || !is_valid_root_path(path) {
            return Err(());
        }
    }
    Ok(ReaderConfig {
        uid: raw.uid,
        gid: raw.gid,
        roots: raw.roots,
    })
}

fn parse_request(bytes: &[u8]) -> Result<Request, OpError> {
    let raw: RawRequest = parse_json_object(bytes).map_err(|()| OpError::Fatal)?;
    match raw.op.as_str() {
        "probe" => {
            if raw.root_id.is_some() || raw.path_b64.is_some() {
                return Err(OpError::Fatal);
            }
            Ok(Request::Probe)
        }
        "list" | "read" => {
            let root_id = raw.root_id.ok_or(OpError::Fatal)?;
            let path_b64 = raw.path_b64.ok_or(OpError::Fatal)?;
            if !is_valid_root_id(&root_id) {
                return Err(OpError::Domain(DomainError::InvalidRequest));
            }
            let allow_empty = raw.op == "list";
            let path = decode_path_b64(&path_b64, allow_empty)?;
            if raw.op == "list" {
                Ok(Request::List { root_id, path })
            } else {
                Ok(Request::Read { root_id, path })
            }
        }
        _ => Err(OpError::Fatal),
    }
}

fn read_bounded(fd: BorrowedFd<'_>, limit: usize) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match read(fd, &mut chunk) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                if out.len().saturating_add(n) > limit {
                    return Err(());
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(Errno::INTR) => continue,
            Err(_) => return Err(()),
        }
    }
}

fn verify_proc_status(status_text: &str, expected_uid: u32, expected_gid: u32) -> Result<(), ()> {
    let mut uids = None;
    let mut gids = None;
    let mut cap_inh = None;
    let mut cap_prm = None;
    let mut cap_eff = None;
    let mut cap_amb = None;

    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            uids = Some(parse_four_u32(rest)?);
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            gids = Some(parse_four_u32(rest)?);
        } else if let Some(rest) = line.strip_prefix("CapInh:") {
            cap_inh = Some(parse_hex_u64(rest)?);
        } else if let Some(rest) = line.strip_prefix("CapPrm:") {
            cap_prm = Some(parse_hex_u64(rest)?);
        } else if let Some(rest) = line.strip_prefix("CapEff:") {
            cap_eff = Some(parse_hex_u64(rest)?);
        } else if let Some(rest) = line.strip_prefix("CapAmb:") {
            cap_amb = Some(parse_hex_u64(rest)?);
        }
    }

    let uids = uids.ok_or(())?;
    let gids = gids.ok_or(())?;
    if expected_uid == 0 || expected_gid == 0 {
        return Err(());
    }
    if uids != [expected_uid; 4] || gids != [expected_gid; 4] {
        return Err(());
    }
    if cap_inh != Some(0) || cap_prm != Some(0) || cap_eff != Some(0) || cap_amb != Some(0) {
        return Err(());
    }
    Ok(())
}

fn parse_four_u32(text: &str) -> Result<[u32; 4], ()> {
    let mut parts = text.split_ascii_whitespace();
    let mut values = [0u32; 4];
    for slot in &mut values {
        let token = parts.next().ok_or(())?;
        *slot = token.parse::<u32>().map_err(|_| ())?;
    }
    if parts.next().is_some() {
        return Err(());
    }
    Ok(values)
}

fn parse_hex_u64(text: &str) -> Result<u64, ()> {
    let token = text.trim();
    if token.is_empty() || token.len() > 16 {
        return Err(());
    }
    u64::from_str_radix(token, 16).map_err(|_| ())
}

fn is_owned_safe_mode(st: &Stat, expected_type: FileType, expected_uid: u32) -> bool {
    FileType::from_raw_mode(st.st_mode) == expected_type
        && st.st_uid == expected_uid
        && (st.st_mode & 0o0022) == 0
}

fn open_proc_handles(root_fs: BorrowedFd<'_>) -> Result<(OwnedFd, OwnedFd), ()> {
    let pid = getpid().as_raw_nonzero().get();
    let fd_path = format!("proc/{pid}/fd");
    let status_path = format!("proc/{pid}/status");

    let proc_fd = openat2(
        root_fs,
        &fd_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|_| ())?;
    let proc_status = openat2(
        root_fs,
        &status_path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|_| ())?;

    let fd_fs = fstatfs(&proc_fd).map_err(|_| ())?;
    let status_fs = fstatfs(&proc_status).map_err(|_| ())?;
    if fd_fs.f_type != PROC_SUPER_MAGIC || status_fs.f_type != PROC_SUPER_MAGIC {
        return Err(());
    }
    Ok((proc_fd, proc_status))
}

fn load_trusted_config(
    root_fs: BorrowedFd<'_>,
    proc_fd: BorrowedFd<'_>,
    expected_uid: u32,
) -> Result<ReaderConfig, ()> {
    let etc_dir = openat2(
        root_fs,
        "etc",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|_| ())?;
    let etc_stat = fstat(&etc_dir).map_err(|_| ())?;
    if !is_owned_safe_mode(&etc_stat, FileType::Directory, expected_uid) {
        return Err(());
    }

    let envalley_dir = openat2(
        &etc_dir,
        "envalley",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH,
    )
    .map_err(|_| ())?;
    let dir_stat = fstat(&envalley_dir).map_err(|_| ())?;
    if !is_owned_safe_mode(&dir_stat, FileType::Directory, expected_uid) {
        return Err(());
    }

    let opath = openat2(
        &envalley_dir,
        "reader.json",
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH,
    )
    .map_err(|_| ())?;
    let opath_stat = fstat(&opath).map_err(|_| ())?;
    if !is_owned_safe_mode(&opath_stat, FileType::RegularFile, expected_uid)
        || opath_stat.st_nlink != 1
        || opath_stat.st_size < 0
        || (opath_stat.st_size as u64) > MAX_CONFIG_BYTES as u64
    {
        return Err(());
    }

    let fd_name = format!("{}", opath.as_raw_fd());
    let file = openat(
        proc_fd,
        &fd_name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(|_| ())?;
    let file_stat = fstat(&file).map_err(|_| ())?;
    if file_stat.st_dev != opath_stat.st_dev
        || file_stat.st_ino != opath_stat.st_ino
        || FileType::from_raw_mode(file_stat.st_mode) != FileType::RegularFile
        || file_stat.st_nlink != 1
        || file_stat.st_size != opath_stat.st_size
    {
        return Err(());
    }
    drop(opath);

    let bytes = read_bounded(file.as_fd(), MAX_CONFIG_BYTES)?;
    parse_config(&bytes)
}

fn verify_self_identity(proc_status: BorrowedFd<'_>, config: &ReaderConfig) -> Result<(), ()> {
    if getuid().as_raw() != config.uid
        || geteuid().as_raw() != config.uid
        || getgid().as_raw() != config.gid
        || getegid().as_raw() != config.gid
    {
        return Err(());
    }
    let bytes = read_bounded(proc_status, MAX_PROC_STATUS_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| ())?;
    verify_proc_status(text, config.uid, config.gid)
}

fn open_root_opath(root_fs: BorrowedFd<'_>, abs_path: &str) -> Result<OwnedFd, ()> {
    let rel = abs_path.strip_prefix('/').ok_or(())?;
    let fd = openat2(
        root_fs,
        rel,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|_| ())?;
    let st = fstat(&fd).map_err(|_| ())?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(());
    }
    let fs = fstatfs(&fd).map_err(|_| ())?;
    if FORBIDDEN_ROOT_FS.contains(&fs.f_type) {
        return Err(());
    }
    Ok(fd)
}

fn map_path_errno(errno: Errno) -> OpError {
    match errno {
        Errno::NOENT => OpError::Domain(DomainError::PathNotFound),
        Errno::ACCESS | Errno::PERM => OpError::Domain(DomainError::PathForbidden),
        Errno::LOOP | Errno::XDEV | Errno::NOTDIR | Errno::ISDIR | Errno::NAMETOOLONG => {
            OpError::Domain(DomainError::UnsupportedPath)
        }
        _ => OpError::Fatal,
    }
}

fn handle_probe<I: AsFd, O: AsFd>(
    root_fs: BorrowedFd<'_>,
    config: &ReaderConfig,
    io: &Io<I, O>,
) -> Result<(), ()> {
    for path in config.roots.values() {
        let _fd = open_root_opath(root_fs, path)?;
    }
    io.write_frame(br#"{"ok":true}"#)
}

fn check_regular_file_stat(st: &Stat) -> Result<u64, OpError> {
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(OpError::Domain(DomainError::UnsupportedPath));
    }
    if st.st_nlink == 0 {
        return Err(OpError::Domain(DomainError::SourceChanged));
    }
    if st.st_size < 0 {
        return Err(OpError::Fatal);
    }
    Ok(st.st_size as u64)
}

fn stream_opened_file<I: AsFd, O: AsFd>(
    file: &OwnedFd,
    file_stat: &Stat,
    expected_size: u64,
    io: &Io<I, O>,
) -> Result<(), OpError> {
    let header = format!(r#"{{"length":"{expected_size}"}}"#);
    io.write_frame(header.as_bytes())
        .map_err(|()| OpError::Fatal)?;

    let mut remaining = expected_size;
    let mut buf = vec![0u8; expected_size.min(READ_CHUNK_BYTES as u64) as usize];
    while remaining > 0 {
        if Instant::now() >= io.total_deadline {
            return Err(OpError::Fatal);
        }
        let want = remaining.min(buf.len() as u64) as usize;
        let n = loop {
            match read(file, &mut buf[..want]) {
                Ok(n) => break n,
                Err(Errno::INTR) => continue,
                Err(_) => return Err(OpError::Fatal),
            }
        };
        if n == 0 {
            // File truncated before declared length.
            return Err(OpError::Fatal);
        }
        io.write_all(&buf[..n]).map_err(|()| OpError::Fatal)?;
        remaining -= n as u64;
    }

    // Control read to detect growth past N.
    let mut probe_byte = [0u8; 1];
    loop {
        match read(file, &mut probe_byte) {
            Ok(0) => break,
            Ok(_) => return Err(OpError::Fatal),
            Err(Errno::INTR) => continue,
            Err(_) => return Err(OpError::Fatal),
        }
    }

    // Final fstat confirmation on the same fd.
    let end_stat = fstat(file).map_err(|_| OpError::Fatal)?;
    if end_stat.st_dev != file_stat.st_dev
        || end_stat.st_ino != file_stat.st_ino
        || FileType::from_raw_mode(end_stat.st_mode) != FileType::RegularFile
        || end_stat.st_nlink == 0
        || end_stat.st_size != file_stat.st_size
    {
        return Err(OpError::Fatal);
    }

    Ok(())
}

fn handle_read<I: AsFd, O: AsFd>(
    root_fs: BorrowedFd<'_>,
    proc_fd: BorrowedFd<'_>,
    config: &ReaderConfig,
    root_id: &str,
    path: &[u8],
    io: &Io<I, O>,
) -> Result<(), OpError> {
    let root_path = config
        .roots
        .get(root_id)
        .ok_or(OpError::Domain(DomainError::FilesUnavailable))?;
    let root_dir = open_root_opath(root_fs, root_path)
        .map_err(|()| OpError::Domain(DomainError::FilesUnavailable))?;

    let opath = openat2(
        &root_dir,
        OsStr::from_bytes(path),
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(map_path_errno)?;
    let opath_stat = fstat(&opath).map_err(|_| OpError::Fatal)?;
    let expected_size = check_regular_file_stat(&opath_stat)?;

    let fd_name = format!("{}", opath.as_raw_fd());
    let file = openat(
        proc_fd,
        &fd_name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(|errno| match errno {
        Errno::ACCESS | Errno::PERM => OpError::Domain(DomainError::PathForbidden),
        Errno::NOENT => OpError::Domain(DomainError::SourceChanged),
        _ => OpError::Fatal,
    })?;
    let file_stat = fstat(&file).map_err(|_| OpError::Fatal)?;
    if file_stat.st_dev != opath_stat.st_dev
        || file_stat.st_ino != opath_stat.st_ino
        || FileType::from_raw_mode(file_stat.st_mode) != FileType::RegularFile
        || file_stat.st_nlink == 0
        || file_stat.st_size != opath_stat.st_size
    {
        return Err(OpError::Domain(DomainError::SourceChanged));
    }
    drop(opath);
    drop(root_dir);

    stream_opened_file(&file, &file_stat, expected_size, io)
}

fn entry_kind_and_size(st: &Stat) -> Result<(&'static str, Option<u64>), OpError> {
    let kind = match FileType::from_raw_mode(st.st_mode) {
        FileType::RegularFile => {
            if st.st_size < 0 {
                return Err(OpError::Fatal);
            }
            return Ok(("file", Some(st.st_size as u64)));
        }
        FileType::Directory => "directory",
        FileType::Symlink => "symlink",
        FileType::Fifo => "fifo",
        FileType::Socket => "socket",
        FileType::BlockDevice => "block",
        FileType::CharacterDevice => "character",
        FileType::Unknown => "other",
    };
    Ok((kind, None))
}

fn open_dir_for_list(
    root_fs: BorrowedFd<'_>,
    proc_fd: BorrowedFd<'_>,
    root_path: &str,
    path: &[u8],
) -> Result<(OwnedFd, Stat), OpError> {
    let root_opath = open_root_opath(root_fs, root_path)
        .map_err(|()| OpError::Domain(DomainError::FilesUnavailable))?;
    if path.is_empty() {
        let expected_stat = fstat(&root_opath).map_err(|_| OpError::Fatal)?;
        let fd_name = format!("{}", root_opath.as_raw_fd());
        let dir_fd = openat(
            proc_fd,
            &fd_name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| match errno {
            Errno::ACCESS | Errno::PERM => OpError::Domain(DomainError::PathForbidden),
            Errno::NOENT => OpError::Domain(DomainError::SourceChanged),
            _ => OpError::Fatal,
        })?;
        let dir_stat = fstat(&dir_fd).map_err(|_| OpError::Fatal)?;
        if dir_stat.st_dev != expected_stat.st_dev
            || dir_stat.st_ino != expected_stat.st_ino
            || FileType::from_raw_mode(dir_stat.st_mode) != FileType::Directory
            || dir_stat.st_nlink == 0
        {
            return Err(OpError::Domain(DomainError::SourceChanged));
        }
        Ok((dir_fd, dir_stat))
    } else {
        let dir_fd = openat2(
            &root_opath,
            OsStr::from_bytes(path),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )
        .map_err(map_path_errno)?;
        let dir_stat = fstat(&dir_fd).map_err(|_| OpError::Fatal)?;
        if FileType::from_raw_mode(dir_stat.st_mode) != FileType::Directory {
            return Err(OpError::Domain(DomainError::UnsupportedPath));
        }
        if dir_stat.st_nlink == 0 {
            return Err(OpError::Domain(DomainError::SourceChanged));
        }
        Ok((dir_fd, dir_stat))
    }
}

fn decimal_len(mut n: u64) -> usize {
    if n == 0 {
        return 1;
    }
    let mut digits = 0usize;
    while n > 0 {
        digits += 1;
        n /= 10;
    }
    digits
}

fn serialize_list(
    items: &BTreeMap<Vec<u8>, (&'static str, Option<u64>)>,
) -> Result<Vec<u8>, DomainError> {
    // Precompute exact byte length in O(N) so over-limit listings fail with 0 bytes
    // allocated and valid listings allocate once without reallocating or per-item Strings.
    let mut total_len: usize = r#"{"items":[]}"#.len();
    for (idx, (raw_name, &(kind, size))) in items.iter().enumerate() {
        let name_b64_len =
            base64::encoded_len(raw_name.len(), false).ok_or(DomainError::DirectoryTooLarge)?;
        let entry_len = if let Some(sz) = size {
            // `{"nameB64":"","kind":"","size":""}` = 34 bytes
            34 + name_b64_len + kind.len() + decimal_len(sz)
        } else {
            // `{"nameB64":"","kind":""}` = 24 bytes
            24 + name_b64_len + kind.len()
        };
        total_len = total_len
            .saturating_add(usize::from(idx > 0))
            .saturating_add(entry_len);
        if total_len > MAX_LIST_JSON_BYTES {
            return Err(DomainError::DirectoryTooLarge);
        }
    }

    let mut out = String::with_capacity(total_len);
    out.push_str(r#"{"items":["#);
    for (idx, (raw_name, &(kind, size))) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(r#"{"nameB64":""#);
        URL_SAFE_NO_PAD.encode_string(raw_name, &mut out);
        out.push_str(r#"","kind":""#);
        out.push_str(kind);
        if let Some(sz) = size {
            let _ = write!(out, r#"","size":"{sz}""#);
        } else {
            out.push('"');
        }
        out.push('}');
    }
    out.push_str("]}");
    debug_assert_eq!(out.len(), total_len);
    Ok(out.into_bytes())
}

fn classify_child_open_err(errno: Errno) -> Result<(&'static str, Option<u64>), OpError> {
    match errno {
        // Nested mountpoints inside a directory are listed as opaque `"other"`
        // without crossing the mount or fstat'ing the mounted target; direct
        // `list`/`read` on or under the mountpoint still returns 422 unsupported_path.
        Errno::XDEV => Ok(("other", None)),
        Errno::NOENT => Err(OpError::Domain(DomainError::SourceChanged)),
        Errno::ACCESS | Errno::PERM => Err(OpError::Domain(DomainError::PathForbidden)),
        _ => Err(OpError::Fatal),
    }
}

fn list_dir_entries(
    root_fs: BorrowedFd<'_>,
    proc_fd: BorrowedFd<'_>,
    root_path: &str,
    path: &[u8],
) -> Result<Vec<u8>, OpError> {
    let mut items: BTreeMap<Vec<u8>, (&'static str, Option<u64>)> = BTreeMap::new();
    let (dir_fd, dir_stat) = open_dir_for_list(root_fs, proc_fd, root_path, path)?;
    {
        let mut scratch = vec![MaybeUninit::<u8>::uninit(); 32 * 1024];
        let mut raw_dir = RawDir::new(&dir_fd, &mut scratch);

        while let Some(entry_res) = raw_dir.next() {
            let entry = entry_res.map_err(|errno| match errno {
                Errno::NOENT => OpError::Domain(DomainError::SourceChanged),
                Errno::ACCESS | Errno::PERM => OpError::Domain(DomainError::PathForbidden),
                _ => OpError::Fatal,
            })?;
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            if name.is_empty() || name.len() > MAX_SEGMENT_BYTES || name.contains(&b'/') {
                return Err(OpError::Fatal);
            }
            if items.contains_key(name) {
                return Err(OpError::Domain(DomainError::SourceChanged));
            }
            if items.len() >= MAX_LIST_ENTRIES {
                return Err(OpError::Domain(DomainError::DirectoryTooLarge));
            }

            // Single-component lookup relative to dir_fd: O_PATH | O_NOFOLLOW opens a
            // symlink itself without traversing it, while RESOLVE_BENEATH | RESOLVE_NO_XDEV
            // catches nested mountpoints (EXDEV) without crossing them.
            let (kind, size) = match openat2(
                &dir_fd,
                OsStr::from_bytes(name),
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
            ) {
                Ok(child_fd) => {
                    let child_stat = fstat(&child_fd).map_err(|_| OpError::Fatal)?;
                    if child_stat.st_nlink == 0 {
                        return Err(OpError::Domain(DomainError::SourceChanged));
                    }
                    entry_kind_and_size(&child_stat)?
                }
                Err(errno) => classify_child_open_err(errno)?,
            };
            items.insert(name.to_vec(), (kind, size));
        }
    }

    // Keep `dir_fd` open until `reverify_listed_dir` completes so the directory
    // inode cannot be unlinked and recycled before identity re-verification.
    reverify_listed_dir(root_fs, root_path, path, &dir_stat)?;
    drop(dir_fd);
    let json = serialize_list(&items)?;
    Ok(json)
}

fn reverify_listed_dir(
    root_fs: BorrowedFd<'_>,
    root_path: &str,
    path: &[u8],
    dir_stat: &Stat,
) -> Result<(), OpError> {
    let fresh_root = open_root_opath(root_fs, root_path)
        .map_err(|()| OpError::Domain(DomainError::SourceChanged))?;
    let check_fd = if path.is_empty() {
        fresh_root
    } else {
        openat2(
            &fresh_root,
            OsStr::from_bytes(path),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )
        .map_err(|errno| match errno {
            Errno::NOENT | Errno::LOOP | Errno::NOTDIR => {
                OpError::Domain(DomainError::SourceChanged)
            }
            Errno::XDEV => OpError::Domain(DomainError::UnsupportedPath),
            Errno::ACCESS | Errno::PERM => OpError::Domain(DomainError::PathForbidden),
            _ => OpError::Fatal,
        })?
    };
    let check_stat = fstat(&check_fd).map_err(|_| OpError::Fatal)?;
    if check_stat.st_dev != dir_stat.st_dev
        || check_stat.st_ino != dir_stat.st_ino
        || check_stat.st_nlink == 0
    {
        return Err(OpError::Domain(DomainError::SourceChanged));
    }
    Ok(())
}

fn handle_list<I: AsFd, O: AsFd>(
    root_fs: BorrowedFd<'_>,
    proc_fd: BorrowedFd<'_>,
    config: &ReaderConfig,
    root_id: &str,
    path: &[u8],
    io: &Io<I, O>,
) -> Result<(), OpError> {
    let root_path = config
        .roots
        .get(root_id)
        .ok_or(OpError::Domain(DomainError::FilesUnavailable))?;
    let json = list_dir_entries(root_fs, proc_fd, root_path, path)?;
    let header = format!(r#"{{"length":"{}"}}"#, json.len());
    io.write_frame(header.as_bytes())
        .map_err(|()| OpError::Fatal)?;
    io.write_all(&json).map_err(|()| OpError::Fatal)?;
    Ok(())
}

fn run() -> Result<(), ()> {
    if env::args_os().len() != 1 {
        return Err(());
    }
    let total_deadline = Instant::now() + TOTAL_DEADLINE;
    let io = Io::stdio(total_deadline)?;

    let root_fs = open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ())?;
    let (proc_fd, proc_status) = open_proc_handles(root_fs.as_fd())?;
    let config = load_trusted_config(root_fs.as_fd(), proc_fd.as_fd(), 0)?;
    verify_self_identity(proc_status.as_fd(), &config)?;
    drop(proc_status);

    // Verify every configured root exists and is on an allowed filesystem
    // before sending the greeting frame so missing roots fail cleanly as
    // `files_unavailable` on probe/list/read.
    for path in config.roots.values() {
        let _fd = open_root_opath(root_fs.as_fd(), path)?;
    }

    let greeting = format!(r#"{{"uid":{}}}"#, config.uid);
    io.write_frame(greeting.as_bytes())?;

    let req_bytes = io.read_frame(Instant::now() + STDIN_DEADLINE)?;
    let outcome = match parse_request(&req_bytes) {
        Ok(Request::Probe) => {
            handle_probe(root_fs.as_fd(), &config, &io).map_err(|()| OpError::Fatal)
        }
        Ok(Request::List { root_id, path }) => handle_list(
            root_fs.as_fd(),
            proc_fd.as_fd(),
            &config,
            &root_id,
            &path,
            &io,
        ),
        Ok(Request::Read { root_id, path }) => handle_read(
            root_fs.as_fd(),
            proc_fd.as_fd(),
            &config,
            &root_id,
            &path,
            &io,
        ),
        Err(err) => Err(err),
    };

    match outcome {
        Ok(()) => Ok(()),
        Err(OpError::Domain(err)) => {
            let body = format!(r#"{{"error":"{}"}}"#, err.code());
            io.write_frame(body.as_bytes())
        }
        Err(OpError::Fatal) => Err(()),
    }
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| std::process::exit(1)));
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(()) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::{self, Permissions},
        os::unix::{
            fs::{PermissionsExt, symlink},
            net::UnixListener,
        },
    };
    use tempfile::tempdir;

    #[test]
    fn config_parsing_is_strict_and_rejects_duplicates() {
        let valid = br#"{"uid":1000,"gid":1000,"roots":{"work":"/home/dev"}}"#;
        let cfg = parse_config(valid).unwrap();
        assert_eq!(cfg.uid, 1000);
        assert_eq!(cfg.gid, 1000);
        assert_eq!(cfg.roots.get("work").map(String::as_str), Some("/home/dev"));

        for bad in [
            &b"[]"[..],
            br#"{"uid":0,"gid":1000,"roots":{"work":"/home/dev"}}"#,
            br#"{"uid":1000,"gid":0,"roots":{"work":"/home/dev"}}"#,
            br#"{"uid":1000,"gid":1000,"roots":{}}"#,
            br#"{"uid":1000,"gid":1000,"roots":{"work":"/"}}"#,
            br#"{"uid":1000,"gid":1000,"roots":{"work":"home/dev"}}"#,
            br#"{"uid":1000,"gid":1000,"roots":{"work":"/home/../dev"}}"#,
            br#"{"uid":1000,"gid":1000,"roots":{"Work":"/home/dev"}}"#,
            br#"{"uid":1000,"gid":1000,"roots":{"work":"/home/dev","work":"/tmp"}}"#,
            br#"{"uid":1000,"gid":1000,"roots":{"work":"/home/dev"},"extra":1}"#,
        ] {
            assert!(
                parse_config(bad).is_err(),
                "expected error for {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn proc_status_checks_all_four_ids_and_zero_effective_caps_but_allows_cap_bnd() {
        let good = "\
Name:\tenvalley-reader\n\
Uid:\t1000\t1000\t1000\t1000\n\
Gid:\t1000\t1000\t1000\t1000\n\
CapInh:\t0000000000000000\n\
CapPrm:\t0000000000000000\n\
CapEff:\t0000000000000000\n\
CapBnd:\t00000000a80425fb\n\
CapAmb:\t0000000000000000\n";
        assert!(verify_proc_status(good, 1000, 1000).is_ok());

        for bad in [
            good.replace("Uid:\t1000\t1000\t1000\t1000", "Uid:\t1000\t0\t1000\t1000"),
            good.replace("Gid:\t1000\t1000\t1000\t1000", "Gid:\t1000\t1000\t0\t1000"),
            good.replace("CapEff:\t0000000000000000", "CapEff:\t0000000000000001"),
            good.replace("CapPrm:\t0000000000000000", "CapPrm:\t0000000000000001"),
            good.replace("CapInh:\t0000000000000000", "CapInh:\t0000000000000001"),
            good.replace("CapAmb:\t0000000000000000", "CapAmb:\t0000000000000001"),
            good.replace("Uid:\t1000\t1000\t1000\t1000", "Uid:\t0\t0\t0\t0"),
        ] {
            assert!(verify_proc_status(&bad, 1000, 1000).is_err());
        }
    }

    #[test]
    fn path_b64_decoding_is_canonical_and_enforces_boundaries() {
        assert_eq!(decode_path_b64("", true).unwrap(), b"");
        assert!(decode_path_b64("", false).is_err());

        let valid_4095 = {
            let mut v = Vec::new();
            while v.len() + 256 <= 4095 {
                if !v.is_empty() {
                    v.push(b'/');
                }
                v.extend(std::iter::repeat_n(b'a', 255));
            }
            if v.len() < 4095 {
                v.push(b'/');
                let rem = 4095 - v.len();
                v.extend(std::iter::repeat_n(b'b', rem));
            }
            assert_eq!(v.len(), 4095);
            v
        };
        let enc_4095 = URL_SAFE_NO_PAD.encode(&valid_4095);
        assert_eq!(decode_path_b64(&enc_4095, false).unwrap(), valid_4095);

        let mut invalid_4096 = valid_4095.clone();
        invalid_4096.push(b'c');
        let enc_4096 = URL_SAFE_NO_PAD.encode(&invalid_4096);
        assert!(decode_path_b64(&enc_4096, false).is_err());

        // Non-canonical trailing bits in base64url must fail.
        assert!(decode_path_b64("YQ=", false).is_err());
        assert!(decode_path_b64("YR", false).is_err()); // non-zero pad bits for 1 byte

        // Invalid path segments.
        for bad_raw in [
            &b"/abs"[..],
            b"trailing/",
            b"a//b",
            b".",
            b"..",
            b"a/./b",
            b"a/../b",
            b"a\0b",
            &vec![b'x'; 256],
        ] {
            let enc = URL_SAFE_NO_PAD.encode(bad_raw);
            assert!(decode_path_b64(&enc, false).is_err());
        }

        // Backslash, newline, non-UTF-8 bytes are valid Linux filename bytes.
        let weird = b"dir\\name/\xff\xfe\nfile";
        let enc_weird = URL_SAFE_NO_PAD.encode(weird);
        assert_eq!(decode_path_b64(&enc_weird, false).unwrap(), weird);
    }

    #[test]
    fn list_handles_mixed_entries_symlinks_fifo_socket_hardlinks_and_execute_only_root() {
        let dir = tempdir().unwrap();
        let root_path = dir.path().join("work");
        fs::create_dir(&root_path).unwrap();
        fs::write(root_path.join("a.bin"), b"abc").unwrap();
        fs::write(root_path.join(".hidden"), b"").unwrap();
        fs::hard_link(root_path.join("a.bin"), root_path.join("a.hard")).unwrap();
        fs::create_dir(root_path.join("sub")).unwrap();
        fs::write(root_path.join("sub/nested.txt"), b"hello").unwrap();
        symlink("a.bin", root_path.join("link_in")).unwrap();
        symlink("/etc/passwd", root_path.join("link_out")).unwrap();
        symlink("missing_target", root_path.join("link_dangling")).unwrap();
        let _sock = UnixListener::bind(root_path.join("sock")).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            root_path.join("pipe"),
            FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .unwrap();
        let non_utf8 = root_path.join(OsStr::from_bytes(b"\xff\x0a_raw"));
        fs::write(&non_utf8, b"z").unwrap();

        let root_fs = open(
            "/",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let (proc_fd, _) = open_proc_handles(root_fs.as_fd()).unwrap();
        let root_str = root_path.to_str().unwrap();

        let json_bytes = list_dir_entries(root_fs.as_fd(), proc_fd.as_fd(), root_str, b"").unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&json_bytes).unwrap();
        let items = parsed["items"].as_array().unwrap();

        // Verify byte-sorted order and kinds + size presence only for files.
        let mut decoded_names = Vec::new();
        let mut map = BTreeMap::new();
        for item in items {
            let b64 = item["nameB64"].as_str().unwrap();
            let raw = URL_SAFE_NO_PAD.decode(b64).unwrap();
            assert_eq!(URL_SAFE_NO_PAD.encode(&raw), b64);
            let kind = item["kind"].as_str().unwrap();
            if kind == "file" {
                assert!(item.get("size").and_then(|v| v.as_str()).is_some());
            } else {
                assert!(item.get("size").is_none());
            }
            decoded_names.push(raw.clone());
            map.insert(
                raw,
                (
                    kind.to_owned(),
                    item.get("size").and_then(|v| v.as_str()).map(str::to_owned),
                ),
            );
        }
        let mut sorted = decoded_names.clone();
        sorted.sort();
        assert_eq!(decoded_names, sorted);
        assert_eq!(map[&b".hidden"[..]], ("file".into(), Some("0".into())));
        assert_eq!(map[&b"a.bin"[..]], ("file".into(), Some("3".into())));
        assert_eq!(map[&b"a.hard"[..]], ("file".into(), Some("3".into())));
        assert_eq!(map[&b"sub"[..]], ("directory".into(), None));
        assert_eq!(map[&b"link_in"[..]], ("symlink".into(), None));
        assert_eq!(map[&b"link_out"[..]], ("symlink".into(), None));
        assert_eq!(map[&b"link_dangling"[..]], ("symlink".into(), None));
        assert_eq!(map[&b"sock"[..]], ("socket".into(), None));
        assert_eq!(map[&b"pipe"[..]], ("fifo".into(), None));
        assert_eq!(map[&b"\xff\x0a_raw"[..]], ("file".into(), Some("1".into())));

        // ENOTDIR on file/child and list("a.bin") -> unsupported_path.
        assert!(matches!(
            list_dir_entries(root_fs.as_fd(), proc_fd.as_fd(), root_str, b"a.bin"),
            Err(OpError::Domain(DomainError::UnsupportedPath))
        ));
        assert!(matches!(
            list_dir_entries(root_fs.as_fd(), proc_fd.as_fd(), root_str, b"link_in"),
            Err(OpError::Domain(DomainError::UnsupportedPath))
        ));

        // Execute-only root (0111): list("sub") succeeds, list("") returns path_forbidden (when non-root).
        fs::set_permissions(&root_path, Permissions::from_mode(0o111)).unwrap();
        let sub_json =
            list_dir_entries(root_fs.as_fd(), proc_fd.as_fd(), root_str, b"sub").unwrap();
        assert!(
            std::str::from_utf8(&sub_json)
                .unwrap()
                .contains(&URL_SAFE_NO_PAD.encode(b"nested.txt"))
        );
        if geteuid().as_raw() != 0 {
            assert!(matches!(
                list_dir_entries(root_fs.as_fd(), proc_fd.as_fd(), root_str, b""),
                Err(OpError::Domain(DomainError::PathForbidden))
            ));
        }
        fs::set_permissions(&root_path, Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn load_trusted_config_enforces_modes_and_rejects_symlinks_and_hardlinks() {
        let dir = tempdir().unwrap();
        let etc = dir.path().join("etc");
        let envalley = etc.join("envalley");
        fs::create_dir_all(&envalley).unwrap();
        fs::set_permissions(&etc, Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&envalley, Permissions::from_mode(0o755)).unwrap();
        let cfg_path = envalley.join("reader.json");
        fs::write(
            &cfg_path,
            br#"{"uid":1000,"gid":1000,"roots":{"work":"/home/dev"}}"#,
        )
        .unwrap();
        fs::set_permissions(&cfg_path, Permissions::from_mode(0o644)).unwrap();

        let fake_root = open(
            dir.path(),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let real_root = open(
            "/",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let (proc_fd, _) = open_proc_handles(real_root.as_fd()).unwrap();

        let my_uid = rustix::process::getuid().as_raw();
        assert!(load_trusted_config(fake_root.as_fd(), proc_fd.as_fd(), my_uid).is_ok());
        // Mismatched expected owner UID fails even when permissions are clean.
        assert!(
            load_trusted_config(fake_root.as_fd(), proc_fd.as_fd(), my_uid.wrapping_add(1))
                .is_err()
        );

        // Group-writable config fails.
        fs::set_permissions(&cfg_path, Permissions::from_mode(0o664)).unwrap();
        assert!(load_trusted_config(fake_root.as_fd(), proc_fd.as_fd(), my_uid).is_err());
        fs::set_permissions(&cfg_path, Permissions::from_mode(0o644)).unwrap();

        // Group-writable parent dir fails.
        fs::set_permissions(&envalley, Permissions::from_mode(0o775)).unwrap();
        assert!(load_trusted_config(fake_root.as_fd(), proc_fd.as_fd(), my_uid).is_err());
        fs::set_permissions(&envalley, Permissions::from_mode(0o755)).unwrap();

        // Hardlinked config fails (nlink != 1).
        let alias = envalley.join("alias.json");
        fs::hard_link(&cfg_path, &alias).unwrap();
        assert!(load_trusted_config(fake_root.as_fd(), proc_fd.as_fd(), my_uid).is_err());
        fs::remove_file(&alias).unwrap();

        // Symlinked config fails.
        let target = dir.path().join("other.json");
        fs::rename(&cfg_path, &target).unwrap();
        symlink(&target, &cfg_path).unwrap();
        assert!(load_trusted_config(fake_root.as_fd(), proc_fd.as_fd(), my_uid).is_err());
    }

    #[test]
    fn handle_read_streams_exact_bytes_including_boundaries_hardlinks_and_rejects_specials() {
        use std::io::Read as _;

        let dir = tempdir().unwrap();
        let root_path = dir.path().join("work");
        fs::create_dir(&root_path).unwrap();
        let sizes = [0usize, 1, 65535, 65536, 65537, 131079];
        for size in sizes {
            let data: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) % 256) as u8).collect();
            fs::write(root_path.join(format!("f_{size}")), &data).unwrap();
        }
        fs::hard_link(root_path.join("f_65537"), root_path.join("hard_65537")).unwrap();
        fs::create_dir(root_path.join("sub")).unwrap();
        fs::write(root_path.join("sub/file"), b"nested").unwrap();
        symlink("f_1", root_path.join("sym")).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            root_path.join("fifo"),
            FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .unwrap();
        let _sock_listener =
            std::os::unix::net::UnixListener::bind(root_path.join("sock")).unwrap();
        let unreadable = root_path.join("secret");
        fs::write(&unreadable, b"nope").unwrap();
        fs::set_permissions(&unreadable, Permissions::from_mode(0o000)).unwrap();

        let root_fs = open(
            "/",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let (proc_fd, _) = open_proc_handles(root_fs.as_fd()).unwrap();
        let mut roots = BTreeMap::new();
        roots.insert("work".into(), root_path.to_str().unwrap().to_owned());
        let config = ReaderConfig {
            uid: geteuid().as_raw().max(1),
            gid: getegid().as_raw().max(1),
            roots,
        };

        let run_read = |path: &[u8]| -> Result<(u64, Vec<u8>), OpError> {
            let (in_r, _in_w) = io::pipe().unwrap();
            let (mut out_r, out_w) = io::pipe().unwrap();
            let io_handle = Io::new(in_r, out_w, Instant::now() + Duration::from_secs(10)).unwrap();
            let reader_thread = std::thread::spawn(move || {
                let mut all = Vec::new();
                out_r.read_to_end(&mut all).unwrap();
                all
            });
            let result = handle_read(
                root_fs.as_fd(),
                proc_fd.as_fd(),
                &config,
                "work",
                path,
                &io_handle,
            );
            drop(io_handle);
            let raw = reader_thread.join().unwrap();
            result?;
            let len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
            let header: serde_json::Value = serde_json::from_slice(&raw[4..4 + len]).unwrap();
            let declared: u64 = header["length"].as_str().unwrap().parse().unwrap();
            let payload = raw[4 + len..].to_vec();
            assert_eq!(payload.len() as u64, declared);
            Ok((declared, payload))
        };

        for size in sizes {
            let expected: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) % 256) as u8).collect();
            let (declared, got) = run_read(format!("f_{size}").as_bytes()).unwrap();
            assert_eq!(declared, size as u64);
            assert_eq!(got, expected);
        }

        // Hardlinked regular file (nlink == 2) must read identically.
        let expected_65537: Vec<u8> = (0..65537).map(|i| ((i * 31 + 7) % 256) as u8).collect();
        let (declared, got) = run_read(b"hard_65537").unwrap();
        assert_eq!(declared, 65537);
        assert_eq!(got, expected_65537);

        // Execute-only root (0111) still permits read and probe.
        fs::set_permissions(&root_path, Permissions::from_mode(0o111)).unwrap();
        let (declared, got) = run_read(b"sub/file").unwrap();
        assert_eq!((declared, got.as_slice()), (6, b"nested".as_slice()));
        let (in_r, _in_w) = io::pipe().unwrap();
        let (mut out_r, out_w) = io::pipe().unwrap();
        let io_probe = Io::new(in_r, out_w, Instant::now() + Duration::from_secs(10)).unwrap();
        handle_probe(root_fs.as_fd(), &config, &io_probe).unwrap();
        drop(io_probe);
        let mut probe_bytes = Vec::new();
        out_r.read_to_end(&mut probe_bytes).unwrap();
        assert_eq!(&probe_bytes[4..], br#"{"ok":true}"#);
        fs::set_permissions(&root_path, Permissions::from_mode(0o700)).unwrap();

        // Missing, ENOTDIR, symlink, FIFO, directory, and unreadable file errors.
        assert!(matches!(
            run_read(b"absent"),
            Err(OpError::Domain(DomainError::PathNotFound))
        ));
        assert!(matches!(
            run_read(b"f_1/child"),
            Err(OpError::Domain(DomainError::UnsupportedPath))
        ));
        assert!(matches!(
            run_read(b"sym"),
            Err(OpError::Domain(DomainError::UnsupportedPath))
        ));
        assert!(matches!(
            run_read(b"fifo"),
            Err(OpError::Domain(DomainError::UnsupportedPath))
        ));
        assert!(matches!(
            run_read(b"sock"),
            Err(OpError::Domain(DomainError::UnsupportedPath))
        ));
        assert!(matches!(
            run_read(b"sub"),
            Err(OpError::Domain(DomainError::UnsupportedPath))
        ));
        if geteuid().as_raw() != 0 {
            assert!(matches!(
                run_read(b"secret"),
                Err(OpError::Domain(DomainError::PathForbidden))
            ));
        }
        fs::set_permissions(&unreadable, Permissions::from_mode(0o600)).unwrap();

        // Missing or unconfigured root maps to DomainError::FilesUnavailable.
        assert!(matches!(
            handle_read(
                root_fs.as_fd(),
                proc_fd.as_fd(),
                &config,
                "absent_root",
                b"f_1",
                &Io::new(
                    io::pipe().unwrap().0,
                    io::pipe().unwrap().1,
                    Instant::now() + Duration::from_secs(5),
                )
                .unwrap(),
            ),
            Err(OpError::Domain(DomainError::FilesUnavailable))
        ));
        let mut bad_roots = BTreeMap::new();
        bad_roots.insert(
            "gone".into(),
            dir.path()
                .join("does_not_exist")
                .to_str()
                .unwrap()
                .to_owned(),
        );
        let bad_cfg = ReaderConfig {
            uid: config.uid,
            gid: config.gid,
            roots: bad_roots,
        };
        assert!(matches!(
            handle_list(
                root_fs.as_fd(),
                proc_fd.as_fd(),
                &bad_cfg,
                "gone",
                b"",
                &Io::new(
                    io::pipe().unwrap().0,
                    io::pipe().unwrap().1,
                    Instant::now() + Duration::from_secs(5),
                )
                .unwrap(),
            ),
            Err(OpError::Domain(DomainError::FilesUnavailable))
        ));
    }

    #[test]
    fn toctou_mutations_nlink_zero_truncation_growth_and_dir_swap_fail_closed() {
        use std::io::{Read as _, Write as _};

        let dir = tempdir().unwrap();
        let root_path = dir.path().join("work");
        fs::create_dir(&root_path).unwrap();
        let root_fs = open(
            "/",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let (proc_fd, _) = open_proc_handles(root_fs.as_fd()).unwrap();
        let root_str = root_path.to_str().unwrap();

        // 1. Pre-open stat with nlink == 0 -> DomainError::SourceChanged.
        let unlinked_path = root_path.join("vanish");
        fs::write(&unlinked_path, b"hello").unwrap();
        let unlinked_fd = open(
            &unlinked_path,
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        fs::remove_file(&unlinked_path).unwrap();
        let st_zero = fstat(&unlinked_fd).unwrap();
        assert_eq!(st_zero.st_nlink, 0);
        assert!(matches!(
            check_regular_file_stat(&st_zero),
            Err(OpError::Domain(DomainError::SourceChanged))
        ));

        let run_stream = |fd: &OwnedFd, st: &Stat, expected: u64| -> Result<(), OpError> {
            let (in_r, _in_w) = io::pipe().unwrap();
            let (mut out_r, out_w) = io::pipe().unwrap();
            let io_handle = Io::new(in_r, out_w, Instant::now() + Duration::from_secs(10)).unwrap();
            let reader_thread = std::thread::spawn(move || {
                let mut sink = Vec::new();
                let _ = out_r.read_to_end(&mut sink);
            });
            let res = stream_opened_file(fd, st, expected, &io_handle);
            drop(io_handle);
            let _ = reader_thread.join();
            res
        };

        // 2. Truncation after fstat (before read reaches declared length) -> Fatal.
        let trunc_path = root_path.join("trunc");
        fs::write(&trunc_path, vec![b'A'; 100]).unwrap();
        let trunc_fd = open(&trunc_path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let trunc_st = fstat(&trunc_fd).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&trunc_path)
            .unwrap()
            .write_all(&[b'A'; 50])
            .unwrap();
        assert!(matches!(
            run_stream(&trunc_fd, &trunc_st, 100),
            Err(OpError::Fatal)
        ));

        // 3. Growth after fstat (control byte read sees extra byte past N) -> Fatal.
        let grow_path = root_path.join("grow");
        fs::write(&grow_path, b"0123456789").unwrap();
        let grow_fd = open(&grow_path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let grow_st = fstat(&grow_fd).unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(&grow_path)
            .unwrap()
            .write_all(b"EXTRA")
            .unwrap();
        assert!(matches!(
            run_stream(&grow_fd, &grow_st, 10),
            Err(OpError::Fatal)
        ));

        // 4. Unlink during read (final fstat sees nlink == 0) -> Fatal.
        let rm_path = root_path.join("unlinked_mid");
        fs::write(&rm_path, b"0123456789").unwrap();
        let rm_fd = open(&rm_path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let rm_st = fstat(&rm_fd).unwrap();
        fs::remove_file(&rm_path).unwrap();
        assert!(matches!(
            run_stream(&rm_fd, &rm_st, 10),
            Err(OpError::Fatal)
        ));

        // 5. Directory swapped during listing -> reverify_listed_dir returns SourceChanged.
        let sub_path = root_path.join("sub");
        fs::create_dir(&sub_path).unwrap();
        let (_dir_fd, dir_stat) =
            open_dir_for_list(root_fs.as_fd(), proc_fd.as_fd(), root_str, b"sub").unwrap();
        let moved_path = root_path.join("sub_old");
        fs::rename(&sub_path, &moved_path).unwrap();
        fs::create_dir(&sub_path).unwrap();
        assert!(matches!(
            reverify_listed_dir(root_fs.as_fd(), root_str, b"sub", &dir_stat),
            Err(OpError::Domain(DomainError::SourceChanged))
        ));
    }

    #[test]
    fn config_fifo_oversize_root_owner_forbidden_fs_trailing_frame_and_exact_list_limits() {
        use std::io::Write as _;

        let dir = tempdir().unwrap();
        let etc = dir.path().join("etc");
        let envalley = etc.join("envalley");
        fs::create_dir_all(&envalley).unwrap();
        fs::set_permissions(&etc, Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&envalley, Permissions::from_mode(0o755)).unwrap();
        let cfg_path = envalley.join("reader.json");

        let fake_root = open(
            dir.path(),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let real_root = open(
            "/",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let (proc_fd, _) = open_proc_handles(real_root.as_fd()).unwrap();

        let my_uid = geteuid().as_raw();
        // 1. FIFO at /etc/envalley/reader.json must be rejected without blocking.
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &cfg_path,
            FileType::Fifo,
            Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH,
            0,
        )
        .unwrap();
        assert!(load_trusted_config(fake_root.as_fd(), proc_fd.as_fd(), my_uid).is_err());
        fs::remove_file(&cfg_path).unwrap();

        // 2. Oversized config (> MAX_CONFIG_BYTES) must be rejected.
        let mut oversized = br#"{"uid":1000,"gid":1000,"roots":{"work":"/home/dev"}}"#.to_vec();
        oversized.resize(MAX_CONFIG_BYTES + 1, b' ');
        fs::write(&cfg_path, &oversized).unwrap();
        fs::set_permissions(&cfg_path, Permissions::from_mode(0o644)).unwrap();
        assert!(load_trusted_config(fake_root.as_fd(), proc_fd.as_fd(), my_uid).is_err());

        // 3. Valid config succeeds for matching owner and fails for expected_uid = 0 when non-root.
        fs::write(
            &cfg_path,
            br#"{"uid":1000,"gid":1000,"roots":{"work":"/home/dev"}}"#,
        )
        .unwrap();
        assert!(load_trusted_config(fake_root.as_fd(), proc_fd.as_fd(), my_uid).is_ok());
        if my_uid != 0 {
            assert!(load_trusted_config(fake_root.as_fd(), proc_fd.as_fd(), 0).is_err());
        }

        // 3b. Direct path errno mapping (including EXDEV -> UnsupportedPath) and child EXDEV -> "other".
        assert!(matches!(
            map_path_errno(Errno::XDEV),
            OpError::Domain(DomainError::UnsupportedPath)
        ));
        assert!(matches!(
            map_path_errno(Errno::LOOP),
            OpError::Domain(DomainError::UnsupportedPath)
        ));
        assert!(matches!(
            map_path_errno(Errno::NOTDIR),
            OpError::Domain(DomainError::UnsupportedPath)
        ));
        assert!(matches!(
            map_path_errno(Errno::NOENT),
            OpError::Domain(DomainError::PathNotFound)
        ));
        assert!(matches!(
            map_path_errno(Errno::ACCESS),
            OpError::Domain(DomainError::PathForbidden)
        ));
        assert_eq!(
            classify_child_open_err(Errno::XDEV).unwrap(),
            ("other", None)
        );
        assert!(matches!(
            classify_child_open_err(Errno::NOENT),
            Err(OpError::Domain(DomainError::SourceChanged))
        ));

        // 4. FORBIDDEN_ROOT_FS (/proc) is rejected by open_root_opath.
        assert!(open_root_opath(real_root.as_fd(), "/proc").is_err());

        // 5. Io::read_frame rejects any trailing byte after the length-prefixed frame.
        {
            let (in_r, mut in_w) = io::pipe().unwrap();
            let (_out_r, out_w) = io::pipe().unwrap();
            let payload = br#"{"op":"probe"}"#;
            let mut framed = Vec::new();
            framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            framed.extend_from_slice(payload);
            framed.push(b'X'); // trailing byte before EOF
            in_w.write_all(&framed).unwrap();
            drop(in_w);
            let io_handle = Io::new(in_r, out_w, Instant::now() + Duration::from_secs(5)).unwrap();
            assert!(
                io_handle
                    .read_frame(Instant::now() + Duration::from_secs(5))
                    .is_err()
            );
        }

        // 6. Exact list entry count boundary (4096 ok, 4097 DirectoryTooLarge).
        let d4096 = dir.path().join("d4096");
        fs::create_dir(&d4096).unwrap();
        for i in 0..MAX_LIST_ENTRIES {
            fs::File::create(d4096.join(format!("e{i:04}"))).unwrap();
        }
        let ok_4096 = list_dir_entries(
            real_root.as_fd(),
            proc_fd.as_fd(),
            d4096.to_str().unwrap(),
            b"",
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&ok_4096).unwrap();
        assert_eq!(parsed["items"].as_array().unwrap().len(), MAX_LIST_ENTRIES);

        fs::File::create(d4096.join("e4096")).unwrap();
        assert!(matches!(
            list_dir_entries(
                real_root.as_fd(),
                proc_fd.as_fd(),
                d4096.to_str().unwrap(),
                b"",
            ),
            Err(OpError::Domain(DomainError::DirectoryTooLarge))
        ));

        // 7. Exact MAX_LIST_JSON_BYTES boundary (1_048_576 ok, 1_048_577 DirectoryTooLarge).
        // Each item with a 240-byte raw name (320 b64) and kind="directory" (no size) is:
        // `{"nameB64":"<320>","kind":"directory"}` = 353 bytes (+ 1 comma = 354 bytes).
        // Pack 2961 full items + 1 valid (<= 255 B) final item to hit exact 1_048_576 bytes.
        let mut items: BTreeMap<Vec<u8>, (&'static str, Option<u64>)> = BTreeMap::new();
        for i in 0..2961usize {
            let mut raw = vec![b'a'; 240];
            let tag = format!("{i:04}");
            raw[..4].copy_from_slice(tag.as_bytes());
            items.insert(raw, ("directory", None));
        }
        let base_len = serialize_list(&items).unwrap().len();
        // Remaining budget for `,{"nameB64":"<b64>","kind":"file","size":"<sz>"}`:
        // overhead = 1 (comma) + 38 (`{"nameB64":"","kind":"file","size":""}`) = 39 bytes.
        let rem = MAX_LIST_JSON_BYTES - base_len;
        let b64_target = ((rem - 39 - 1) / 4) * 4; // multiple of 4 (3 raw bytes per 4 b64 chars)
        let raw_len = (b64_target / 4) * 3;
        assert!((1..=MAX_SEGMENT_BYTES).contains(&raw_len));
        let sz_digits = rem - 39 - b64_target;
        assert!((1..=18).contains(&sz_digits));
        let exact_size: u64 = 10u64.pow((sz_digits - 1) as u32);
        items.insert(vec![b'z'; raw_len], ("file", Some(exact_size)));
        let exact_bytes = serialize_list(&items).unwrap();
        assert_eq!(exact_bytes.len(), MAX_LIST_JSON_BYTES);

        // Increase size by one digit -> exact MAX_LIST_JSON_BYTES + 1 -> DirectoryTooLarge!
        items.insert(vec![b'z'; raw_len], ("file", Some(exact_size * 10)));
        assert!(matches!(
            serialize_list(&items),
            Err(DomainError::DirectoryTooLarge)
        ));
    }
}
