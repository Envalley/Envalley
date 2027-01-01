//! Requests crossing from HTTP into the single owner. No caller-supplied actor IDs.
use serde::Deserialize;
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
pub const NOT_FOUND: Error = Error::new(404, "not_found");
pub const CONFLICT: Error = Error::new(409, "conflict");
pub const SESSION_ACTIVE: Error = Error::new(409, "session_active");
pub const UNAVAILABLE: Error = Error::new(503, "unavailable");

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
