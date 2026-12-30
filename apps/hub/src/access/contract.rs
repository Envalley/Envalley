//! Requests crossing from HTTP into the single owner. No caller-supplied actor IDs.
use serde::Deserialize;
use serde_json::Value;

use crate::security::Hash;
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
    Created(Value),
    Done,
    SignedIn {
        snapshot: Value,
        cookie: String,
        expiry: super::clock::Expiry,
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
        matches!(self, Self::Me | Self::Spaces | Self::Read(_))
    }

    pub fn action(&self) -> &'static str {
        match self {
            Self::SignIn(_) => "sign_in",
            Self::Accept(_) => "accept_invitation",
            Self::ChangePassword(_) => "change_password",
            Self::SignOut => "sign_out",
            Self::Session => "get_session",
            Self::Me => "get_actor",
            Self::Spaces => "list_spaces",
            Self::Read(_) => "read_space",
            Self::Tokens => "list_tokens",
            Self::Issue(_) => "issue_token",
            Self::Revoke(_) => "revoke_token",
            Self::Keys => "list_keys",
            Self::Register(_) => "register_key",
            Self::RemoveKey(_) => "remove_key",
            Self::Teams => "list_teams",
            Self::Create(_) => "create_team",
            Self::Team(_, team) => match team {
                Team::Access => "read_access",
                Team::Add(_) => "add_member",
                Team::Remove(_) => "remove_member",
                Team::Invite(_) => "invite",
                Team::Cancel(_) => "cancel_invitation",
                Team::Automate(_) => "create_automation",
                Team::Revoke(_) => "revoke_automation",
            },
        }
    }
}
