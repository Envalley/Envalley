//! Requests crossing from HTTP into the single owner. No caller-supplied actor IDs.
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    security::Hash,
    sites::{Selection, SelectionResult, SiteList},
};
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    pub status: u16,
    pub code: &'static str,
    pub retry: Option<u64>,
}

impl Error {
    pub const fn new(status: u16, code: &'static str) -> Self {
        Self {
            status,
            code,
            retry: None,
        }
    }

    pub fn limited(seconds: u64) -> Self {
        Self {
            retry: Some(seconds.max(1)),
            ..Self::new(429, "rate_limited")
        }
    }
}

pub const BAD_REQUEST: Error = Error::new(400, "invalid_request");
pub const AMBIGUOUS: Error = Error::new(400, "ambiguous_credentials");
pub const INVALID_LINK: Error = Error::new(400, "invalid_invitation");
pub const UNAUTHENTICATED: Error = Error::new(401, "unauthenticated");
pub const INVALID_CREDENTIALS: Error = Error::new(401, "invalid_credentials");
pub const FORBIDDEN: Error = Error::new(403, "forbidden");
pub const STALE_SESSION: Error = Error::new(403, "stale_session");
pub const PATH_FORBIDDEN: Error = Error::new(403, "path_forbidden");
pub const NOT_FOUND: Error = Error::new(404, "not_found");
pub const PATH_NOT_FOUND: Error = Error::new(404, "path_not_found");
pub const CONFLICT: Error = Error::new(409, "conflict");
pub const SESSION_ACTIVE: Error = Error::new(409, "session_active");
pub const STALE_TARGET: Error = Error::new(409, "stale_target");
pub const SOURCE_CHANGED: Error = Error::new(409, "source_changed");
pub const UNSUPPORTED_PATH: Error = Error::new(422, "unsupported_path");
pub const DIRECTORY_TOO_LARGE: Error = Error::new(422, "directory_too_large");
pub const SOURCE_FAILED: Error = Error::new(502, "source_failed");
pub const UNAVAILABLE: Error = Error::new(503, "unavailable");
pub const FILES_UNAVAILABLE: Error = Error::new(503, "files_unavailable");
pub const SOURCE_TIMEOUT: Error = Error::new(504, "source_timeout");

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        UNAVAILABLE
    }
}

impl From<anyhow::Error> for Error {
    fn from(_: anyhow::Error) -> Self {
        UNAVAILABLE
    }
}

pub enum Response {
    Ok(Value),
    Sites(SiteList),
    Validation(SelectionResult),
    Created(Value),
    Done,
    Session {
        snapshot: Value,
        date: std::time::SystemTime,
        cookie: Option<(String, super::clock::Expiry)>,
    },
    SignedOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeUnavailableReason {
    FilesUnavailable,
    GuestNotRunning,
}

impl ProbeUnavailableReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FilesUnavailable => "files_unavailable",
            Self::GuestNotRunning => "guest_not_running",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileBindingView {
    pub binding_id: String,
    pub generation: u64,
    pub guest_run_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileRootView {
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileProbeResult {
    Prepared {
        binding: FileBindingView,
        roots: Vec<FileRootView>,
    },
    Unavailable(ProbeUnavailableReason),
}

impl FileProbeResult {
    pub fn prepared(
        binding_id: String,
        generation: u64,
        guest_run_id: String,
        root_ids: impl IntoIterator<Item = String>,
    ) -> Self {
        Self::Prepared {
            binding: FileBindingView {
                binding_id,
                generation,
                guest_run_id,
            },
            roots: root_ids.into_iter().map(|id| FileRootView { id }).collect(),
        }
    }

    pub const fn unavailable(reason: ProbeUnavailableReason) -> Self {
        Self::Unavailable(reason)
    }

    pub const fn stop_reason(&self) -> &'static str {
        match self {
            Self::Prepared { .. } => "completed",
            Self::Unavailable(reason) => reason.as_str(),
        }
    }
}

impl Serialize for FileProbeResult {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            state: &'static str,
            reason: Option<&'static str>,
            binding: Option<&'a FileBindingView>,
            roots: &'a [FileRootView],
        }
        let wire = match self {
            Self::Prepared { binding, roots } => Wire {
                state: "prepared",
                reason: None,
                binding: Some(binding),
                roots,
            },
            Self::Unavailable(reason) => Wire {
                state: "unavailable",
                reason: Some(reason.as_str()),
                binding: None,
                roots: &[],
            },
        };
        wire.serialize(serializer)
    }
}

#[derive(Clone)]
pub enum Credentials {
    Browser {
        session: Option<Hash>,
        csrf: Option<String>,
    },
    Bearer {
        personal: Hash,
        automation: Hash,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Login {
    pub login: String,
    pub password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Accept {
    pub token: String,
    pub password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ChangePassword {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Name {
    pub name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Account {
    pub login: String,
    pub revision: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Automation {
    pub name: String,
    pub revision: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Token {
    pub name: String,
    pub space_id: String,
    pub membership_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Key {
    pub public_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FileProbeInput {
    #[serde(default, deserialize_with = "crate::present")]
    pub membership_id: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FileBindingInput {
    pub binding_id: String,
    pub generation: u64,
    pub guest_run_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FilePathInput {
    #[serde(deserialize_with = "crate::object")]
    pub binding: FileBindingInput,
    pub root_id: String,
    pub path_b64: String,
    #[serde(default, deserialize_with = "crate::present")]
    pub membership_id: Option<String>,
}

pub enum Command {
    SignIn(Login),
    Accept(Accept),
    ChangePassword(ChangePassword),
    SignOut,
    Session,
    Me,
    Spaces,
    Read(String),
    ListSites(String),
    ValidateSite(String, String, Selection),
    Tokens,
    Issue(Token),
    Revoke(String),
    Keys,
    Register(Key),
    RemoveKey(String),
    Teams,
    Create(Name),
    Team(String, Team),
}

pub enum Team {
    Access,
    Add(Account),
    Remove(String),
    Invite(Account),
    Cancel(String),
    Automate(Automation),
    Revoke(String),
}

impl Command {
    pub fn priority(&self) -> bool {
        matches!(
            self,
            Self::SignOut
                | Self::Revoke(_)
                | Self::RemoveKey(_)
                | Self::Team(_, Team::Remove(_) | Team::Cancel(_) | Team::Revoke(_))
        )
    }

    pub fn accepts_bearer(&self) -> bool {
        matches!(
            self,
            Self::Me | Self::Spaces | Self::Read(_) | Self::ListSites(_) | Self::ValidateSite(..)
        )
    }
}
