use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;
use subtle::ConstantTimeEq;

use super::{
    Owner,
    clock::{Expiry, Time},
    contract::*,
};
use crate::{
    audit::Event,
    security::{self, Hash},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Method {
    Session,
    Personal,
    Automation,
    Ssh,
}

impl Method {
    pub fn label(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Personal => "token",
            Self::Automation => "automation",
            Self::Ssh => "ssh_key",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Scope {
    pub space: String,
    pub grant: String,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Identity {
    pub actor: String,
    pub method: Method,
    pub credential: String,
    pub scope: Option<Scope>,
}

impl Identity {
    pub fn identify(&self, event: &mut Event) {
        event.initiator.clone_from(&self.actor);
        event.method = Some(self.method.label());
        event.credential = Some(self.credential.clone());
        if let Some(scope) = &self.scope {
            event.space = Some(scope.space.clone());
            event.grant = Some(scope.grant.clone());
        }
    }

    pub fn kind(&self) -> &'static str {
        if self.method == Method::Automation {
            "automation"
        } else {
            "human"
        }
    }

    pub fn grant(&self, db: &Connection, space: &str) -> Result<String> {
        if let Some(scope) = &self.scope {
            return if scope.space == space {
                Ok(scope.grant.clone())
            } else {
                Err(NOT_FOUND)
            };
        }
        db.prepare_cached(
            "SELECT m.id FROM memberships m JOIN spaces s ON s.id=m.space_id
             WHERE m.space_id=? AND m.actor_id=? AND m.revoked_at IS NULL
             AND (s.kind='shared' OR s.owner_id=m.actor_id)",
        )?
        .query_row(params![space, self.actor], |row| row.get(0))
        .optional()?
        .ok_or(NOT_FOUND)
    }
}

pub(super) struct Session {
    pub identity: Identity,
    pub login: String,
    pub admin: bool,
    pub csrf: String,
    pub expiry: Expiry,
}

impl Session {
    pub fn snapshot(&self, store_id: &str, cookie: Option<String>) -> Result<Response> {
        let (date, expires_at) = self.expiry.window()?;
        let snapshot = json!({
            "storeId":store_id, "actorId":self.identity.actor, "login":self.login,
            "isAdmin":self.admin, "csrfToken":self.csrf,
            "expiresAt":security::timestamp(expires_at)?,
        });
        Ok(Response::Session {
            snapshot,
            date,
            cookie: cookie.map(|value| (value, self.expiry.clone())),
        })
    }
}

impl Owner {
    pub(super) fn session(&self, hash: &Hash, now: Time) -> Option<&Session> {
        self.sessions.get(hash).filter(|s| !s.expiry.expired(now))
    }

    pub(super) fn authenticate(
        &self,
        credentials: &Credentials,
        event: &mut Event,
        snapshot: bool,
    ) -> Result<Identity> {
        match credentials {
            Credentials::Browser { session, csrf } => {
                let current = session
                    .as_ref()
                    .and_then(|h| self.session(h, self.clock.read()))
                    .ok_or(UNAUTHENTICATED)?;
                current.identity.identify(event);
                if !snapshot
                    && !csrf
                        .as_ref()
                        .is_some_and(|s| bool::from(s.as_bytes().ct_eq(current.csrf.as_bytes())))
                {
                    return Err(STALE_SESSION);
                }
                Ok(current.identity.clone())
            }
            Credentials::Bearer {
                personal,
                automation,
            } => {
                let identity = bearer(&self.db, personal, automation)?;
                identity.identify(event);
                Ok(identity)
            }
        }
    }
}

fn bearer(db: &Connection, personal: &Hash, automation: &Hash) -> Result<Identity> {
    let identity = db
        .prepare_cached(
            "SELECT t.actor_id,t.id,t.space_id,t.membership_id
         FROM tokens t
         JOIN memberships m ON (t.membership_id,t.actor_id,t.space_id)=(m.id,m.actor_id,m.space_id)
         JOIN actors a ON a.id=t.actor_id AND a.kind='human'
         JOIN spaces s ON s.id=m.space_id AND (s.kind='shared' OR s.owner_id=m.actor_id)
         WHERE t.digest=? AND t.revoked_at IS NULL AND m.revoked_at IS NULL
         UNION ALL
         SELECT t.actor_id,t.id,t.space_id,NULL FROM automations t
         JOIN actors a ON a.id=t.actor_id AND a.kind='automation'
         JOIN spaces s ON s.id=t.space_id AND s.kind='shared'
         WHERE t.digest=? AND t.revoked_at IS NULL",
        )?
        .query_row(params![personal, automation], |row| {
            let credential: String = row.get(1)?;
            let grant = row.get::<_, Option<String>>(3)?;
            Ok(Identity {
                actor: row.get(0)?,
                method: if grant.is_some() {
                    Method::Personal
                } else {
                    Method::Automation
                },
                scope: Some(Scope {
                    space: row.get(2)?,
                    grant: grant.unwrap_or_else(|| credential.clone()),
                }),
                credential,
            })
        })
        .optional()?;
    identity.ok_or(UNAUTHENTICATED)
}
