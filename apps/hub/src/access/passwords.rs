//! Take a short snapshot, compute outside the owner, then validate the
//! original revision, session or invitation again in the final transaction.
use std::{
    collections::{HashMap, VecDeque},
    time::Duration,
};

use rusqlite::{OptionalExtension, Row, params};
use serde_json::json;

use super::{
    Access, Owner, Revoke,
    clock::Expiry,
    contract::*,
    identity::{Identity, Method, Session},
    spaces,
};
use crate::{
    audit::Event,
    security::{self, Hash, Purpose, id},
};

#[derive(Default)]
pub(super) struct Limits {
    attempts: VecDeque<(Duration, Option<String>)>,
    changes: HashMap<String, VecDeque<Duration>>,
}

const MINUTE: Duration = Duration::from_secs(60);

fn retry(oldest: Duration, now: Duration) -> Error {
    Error::limited((oldest + MINUTE - now).as_nanos().div_ceil(1_000_000_000) as u64)
}

impl Limits {
    fn attempt(&mut self, now: Duration, login: Option<&str>) -> Result<()> {
        self.attempts.retain(|(at, _)| *at + MINUTE > now);
        // When both limits apply, the oldest attempt for this login
        // expires at or after the oldest attempt in the shared window.
        if login.is_some() {
            let mut matching = self
                .attempts
                .iter()
                .filter(|(_, key)| key.as_deref() == login);
            if let Some((oldest, _)) = matching.next()
                && matching.count() >= 9
            {
                return Err(retry(*oldest, now));
            }
        }
        if self.attempts.len() >= 60 {
            return Err(retry(self.attempts[0].0, now));
        }
        self.attempts.push_back((now, login.map(str::to_owned)));
        Ok(())
    }

    fn change(&mut self, now: Duration, actor: &str) -> Result<()> {
        self.changes
            .retain(|_, q| q.back().is_some_and(|at| *at + MINUTE > now));
        let queue = self.changes.entry(actor.into()).or_default();
        queue.retain(|at| *at + MINUTE > now);
        if queue.len() >= 10 {
            return Err(retry(queue[0], now));
        }
        queue.push_back(now);
        Ok(())
    }

    fn pop_attempt(&mut self) {
        self.attempts.pop_back();
    }

    // Called in the same owner command that added this attempt. A busy
    // worker pool must leave the caller's minute slot available for retry.
    fn release(&mut self, work: &Work) {
        match work {
            Work::Login(..) | Work::Accept(..) => self.pop_attempt(),
            Work::Change { account, .. } => {
                if let Some(queue) = self.changes.get_mut(&account.version.actor) {
                    queue.pop_back();
                }
            }
        }
    }
}

struct AccountVersion {
    actor: String,
    login: String,
    revision: i64,
}

struct Invitation {
    id: String,
    login: String,
    space: String,
    digest: Hash,
}

// The snapshot includes the current hash only until verification finishes.
struct Account {
    version: AccountVersion,
    phc: String,
}

fn account(row: &Row<'_>) -> rusqlite::Result<Account> {
    Ok(Account {
        version: AccountVersion {
            actor: row.get(0)?,
            login: row.get(1)?,
            revision: row.get(2)?,
        },
        phc: row.get(3)?,
    })
}

enum Work {
    Login(Option<Account>, String),
    Change {
        account: Account,
        current: String,
        new: String,
    },
    Accept(Invitation, String),
}

enum Verified {
    Login(AccountVersion),
    Change(AccountVersion, String),
    Accept(Invitation, String),
}

impl Work {
    fn compute(self) -> Result<Verified> {
        match self {
            Self::Login(known, password) => {
                let Some(account) = known else {
                    // Unknown and known logins use one identical Argon2 work factor.
                    security::hash(&password)?;
                    return Err(INVALID_CREDENTIALS);
                };
                if !security::verify(&password, &account.phc)? {
                    return Err(INVALID_CREDENTIALS);
                }
                Ok(Verified::Login(account.version))
            }
            Self::Change {
                account,
                current,
                new,
            } => {
                if !security::verify(&current, &account.phc)? {
                    return Err(Error::new(403, "invalid_password"));
                }
                Ok(Verified::Change(account.version, security::hash(&new)?))
            }
            Self::Accept(invitation, new) => {
                Ok(Verified::Accept(invitation, security::hash(&new)?))
            }
        }
    }
}

impl Access {
    pub(super) async fn password_request(
        &self,
        credentials: Credentials,
        command: Command,
        mut event: Event,
    ) -> Result<Response> {
        let computations = self.computations.clone();
        let (credentials, event, work, permit) = self
            .call(false, move |owner| {
                let work = match owner.prepare(&credentials, command, &mut event) {
                    Ok(work) => work,
                    Err(error) => return Err(owner.deny(event, error)),
                };
                let Ok(permit) = computations.try_acquire_owned() else {
                    owner.limits.release(&work);
                    return Err(owner.deny(event, Error::limited(1)));
                };
                Ok((credentials, event, work, permit))
            })
            .await?;
        #[cfg(test)]
        let pause = self.pauses.lock().unwrap().pop_front();
        let verified = tokio::task::spawn_blocking(move || {
            // Cancellation of the HTTP task must not release a running worker's slot.
            let _permit = permit;
            let result = work.compute();
            #[cfg(test)]
            if let Some(pause) = pause {
                pause.wait();
            }
            result
        })
        .await
        .map_err(|_| UNAVAILABLE)?;
        let change = matches!(verified, Ok(Verified::Change(..)));
        self.call(change, move |owner| match verified {
            Ok(proof) => owner.complete(credentials, event, proof),
            Err(error) => Err(owner.deny(event, error)),
        })
        .await
    }
}

impl Owner {
    fn logged_out(&self, credentials: &Credentials, event: &mut Event) -> Result<()> {
        match credentials {
            Credentials::Browser { session, .. } => {
                if let Some(active) = session
                    .as_ref()
                    .and_then(|h| self.session(h, self.clock.read()))
                {
                    active.identity.identify(event);
                    return Err(SESSION_ACTIVE);
                }
                Ok(())
            }
            Credentials::Bearer { .. } => {
                self.authenticate(credentials, event, false)?;
                Err(FORBIDDEN)
            }
        }
    }

    fn prepare(
        &mut self,
        credentials: &Credentials,
        command: Command,
        event: &mut Event,
    ) -> Result<Work> {
        self.check_installation()?;
        let now = self.clock.read();
        match command {
            Command::SignIn(input) => {
                self.logged_out(credentials, event)?;
                let login = security::login(&input.login).ok_or(BAD_REQUEST)?;
                let password = security::password_input(&input.password).ok_or(BAD_REQUEST)?;
                self.limits.attempt(now.boot, Some(&login))?;
                let known = self
                    .db
                    .query_row(
                        "SELECT actor_id, login, revision, phc FROM accounts
                     JOIN actors ON actors.id=actor_id
                     WHERE login=? AND actors.kind='human'",
                        [login],
                        account,
                    )
                    .optional()?;
                Ok(Work::Login(known, password))
            }
            Command::ChangePassword(input) => {
                let user = self.authenticate(credentials, event, false)?;
                if user.method != Method::Session {
                    return Err(FORBIDDEN);
                }
                let current =
                    security::password_input(&input.current_password).ok_or(BAD_REQUEST)?;
                let account = self.db.query_one(
                    "SELECT actor_id, login, revision, phc FROM accounts WHERE actor_id=?",
                    [&user.actor],
                    account,
                )?;
                let new = security::password(&account.version.login, &input.new_password)
                    .ok_or(BAD_REQUEST)?;
                self.limits.change(now.boot, &user.actor)?;
                Ok(Work::Change {
                    account,
                    current,
                    new,
                })
            }
            Command::Accept(input) => {
                self.logged_out(credentials, event)?;
                security::password_input(&input.password).ok_or(BAD_REQUEST)?;
                self.limits.attempt(now.boot, None)?;
                let digest = Purpose::Invitation
                    .digest(&input.token)
                    .ok_or(INVALID_LINK)?;
                let invite = self
                    .db
                    .query_row(
                        "SELECT i.id, i.login, i.space_id FROM invitations i
                     JOIN spaces s ON i.space_id=s.id AND s.kind='shared'
                     WHERE i.digest=? AND i.expires_at>? AND i.outcome IS NULL",
                        params![digest, now.utc],
                        |r| {
                            Ok(Invitation {
                                id: r.get(0)?,
                                login: r.get(1)?,
                                space: r.get(2)?,
                                digest,
                            })
                        },
                    )
                    .optional()?
                    .ok_or(INVALID_LINK)?;
                event.space = Some(invite.space.clone());
                event.method = Some("invitation");
                event.credential = Some(invite.id.clone());
                let Some(new) = security::password(&invite.login, &input.password) else {
                    self.limits.pop_attempt();
                    return Err(BAD_REQUEST);
                };
                Ok(Work::Accept(invite, new))
            }
            _ => Err(BAD_REQUEST),
        }
    }

    fn complete(
        &mut self,
        credentials: Credentials,
        event: Event,
        proof: Verified,
    ) -> Result<Response> {
        match proof {
            Verified::Login(version) => self.sign_in(credentials, event, version),
            Verified::Change(version, hash) => {
                let actor = self.transact(event, |owner, event| {
                    let user = owner.authenticate(&credentials, event, false)?;
                    if user.actor != version.actor || user.method != Method::Session {
                        return Err(UNAUTHENTICATED);
                    }
                    let changed = owner.db.execute(
                        "UPDATE accounts SET phc=?, revision=revision+1
                     WHERE actor_id=? AND revision=?",
                        params![hash, user.actor, version.revision],
                    )?;
                    if changed != 1 {
                        return Err(UNAUTHENTICATED);
                    }
                    event.subject = Some(user.actor.clone());
                    owner.channels.revoke(Revoke::Sessions(&user.actor));
                    Ok(user.actor)
                })?;
                self.sessions.retain(|_, s| s.identity.actor != actor);
                Ok(Response::SignedOut)
            }
            Verified::Accept(invite, hash) => self.transact(event, |owner, event| {
                owner.logged_out(&credentials, event)?;
                let db = &owner.db;
                let now = owner.clock.read().utc;
                let accepted = db.execute(
                    "UPDATE invitations SET outcome='accepted'
                     WHERE id=? AND digest=? AND space_id=? AND login=?
                       AND expires_at>? AND outcome IS NULL
                       AND NOT EXISTS (SELECT 1 FROM accounts WHERE login=?)",
                    params![
                        invite.id,
                        invite.digest,
                        invite.space,
                        invite.login,
                        now,
                        invite.login
                    ],
                )?;
                if accepted != 1 {
                    return Err(INVALID_LINK);
                }
                let actor = spaces::create_human(db, &invite.login, &hash, now)?;
                event.subject = Some(actor.clone());
                event.target = Some(spaces::join(db, &invite.space, &actor, now)?);
                spaces::bump(db, &invite.space)?;
                Ok(Response::Created(json!({
                    "actorId": actor, "login": invite.login, "spaceId": invite.space,
                })))
            }),
        }
    }

    fn sign_in(
        &mut self,
        credentials: Credentials,
        event: Event,
        version: AccountVersion,
    ) -> Result<Response> {
        let (hash, session, response) = self.transact(event, |owner, event| {
            if owner.channels.stopping() {
                return Err(UNAVAILABLE);
            }
            owner.logged_out(&credentials, event)?;
            let admin = owner
                .db
                .query_row(
                    "SELECT admin_actor_id=actor_id FROM accounts, hub_metadata
                 WHERE actor_id=? AND login=? AND revision=?",
                    params![version.actor, version.login, version.revision],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(INVALID_CREDENTIALS)?;
            let (cookie, digest) = Purpose::Session.issue();
            let session = Session {
                identity: Identity {
                    actor: version.actor,
                    method: Method::Session,
                    credential: id(),
                    scope: None,
                },
                login: version.login,
                admin,
                csrf: security::secret(),
                expiry: Expiry::new(&owner.clock),
            };
            session.identity.identify(event);
            let response = session.snapshot(&owner.store_id, Some(cookie))?;
            Ok((digest, session, response))
        })?;
        self.sessions.insert(hash, session);
        Ok(response)
    }
}
