//! Take a short snapshot, compute outside the owner, then validate the
//! original revision, session or invitation again in the final transaction.
use std::{
    collections::{HashMap, VecDeque},
    time::Duration,
};

use rusqlite::{OptionalExtension, params};
use serde_json::json;
use unicode_normalization::UnicodeNormalization;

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
        if self.attempts.len() >= 60 {
            return Err(retry(self.attempts[0].0, now));
        }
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

enum Proof {
    Login(Option<AccountVersion>),
    Change(AccountVersion),
    Accept(Invitation),
}

struct Work {
    credentials: Credentials,
    event: Event,
    proof: Proof,
    current: Option<(String, String)>,
    new: Option<String>,
}

struct Verified {
    credentials: Credentials,
    event: Event,
    proof: Proof,
    result: Result<Option<String>>,
}

impl Work {
    fn compute(self) -> Verified {
        let result = (|| {
            if let Some((raw, phc)) = self.current {
                let password: String = raw.nfc().collect();
                if matches!(self.proof, Proof::Login(None)) {
                    // Unknown and known logins use one identical Argon2 work factor.
                    security::hash(&password)?;
                    return Err(INVALID_CREDENTIALS);
                }
                if !security::verify(&password, &phc) {
                    return Err(if matches!(self.proof, Proof::Change(_)) {
                        Error::new(403, "invalid_password")
                    } else {
                        INVALID_CREDENTIALS
                    });
                }
            }
            Ok(self.new.as_deref().map(security::hash).transpose()?)
        })();
        Verified {
            credentials: self.credentials,
            event: self.event,
            proof: self.proof,
            result,
        }
    }
}

impl Access {
    pub(super) async fn password_request(
        &self,
        credentials: Credentials,
        command: Command,
    ) -> Result<Response> {
        let work = self
            .call(false, move |owner| owner.prepare(credentials, command))
            .await?;
        let Ok(permit) = self.computations.clone().try_acquire_owned() else {
            return self
                .call(false, move |owner| {
                    Err(owner.deny(work.event, Error::limited(1)))
                })
                .await;
        };
        #[cfg(test)]
        let pause = self.pauses.lock().unwrap().pop_front();
        let verified = tokio::task::spawn_blocking(move || {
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
        let change = matches!(verified.proof, Proof::Change(_));
        self.call(change, move |owner| owner.complete(verified))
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
                    return Err(CONFLICT);
                }
                Ok(())
            }
            Credentials::Bearer { .. } => {
                self.authenticate(credentials, event, false)?;
                Err(FORBIDDEN)
            }
        }
    }

    fn prepare(&mut self, credentials: Credentials, command: Command) -> Result<Work> {
        let mut event = Event::new(command.action());
        let mut current = None;
        let mut new = None;
        let proof=(|| {
            self.check_installation()?;
            let now=self.clock.read();
            match command {
                Command::SignIn(input)=>{
                    self.logged_out(&credentials,&mut event)?;
                    let login=security::login(&input.login).ok_or(BAD_REQUEST)?;
                    self.limits.attempt(now.boot,Some(&login))?;
                    let record=self.db.query_row(
                        "SELECT actor_id,phc,revision FROM accounts JOIN actors ON actors.id=actor_id
                         WHERE login=? AND actors.kind='human'",[&login],
                        |r|Ok((r.get(0)?,r.get::<_,String>(1)?,r.get(2)?))
                    ).optional()?;
                    let (account,phc)=match record {
                        Some((actor,phc,revision))=>(Some(AccountVersion{actor,login,revision}),phc),
                        None=>(None,String::new()),
                    };
                    current=Some((input.password,phc));
                    Ok(Proof::Login(account))
                }
                Command::ChangePassword(input)=>{
                    let user=self.authenticate(&credentials,&mut event,false)?;
                    if user.method!=Method::Session {return Err(FORBIDDEN);}
                    self.limits.change(now.boot,&user.actor)?;
                    let (version,phc)=self.db.query_one(
                        "SELECT login,phc,revision FROM accounts WHERE actor_id=?",[&user.actor],
                        |r|Ok((AccountVersion{actor:user.actor.clone(),login:r.get(0)?,revision:r.get(2)?},r.get(1)?))
                    )?;
                    new=Some(security::password(&version.login,&input.new_password).ok_or(BAD_REQUEST)?);
                    current=Some((input.current_password,phc));
                    Ok(Proof::Change(version))
                }
                Command::Accept(input)=>{
                    self.logged_out(&credentials,&mut event)?;
                    self.limits.attempt(now.boot,None)?;
                    let digest=Purpose::Invitation.digest(&input.token).ok_or(INVALID_LINK)?;
                    let invite=self.db.query_row(
                        "SELECT i.id,i.login,i.space_id FROM invitations i JOIN spaces s ON i.space_id=s.id
                         WHERE i.digest=? AND i.expires_at>? AND i.outcome IS NULL AND s.kind='shared'",
                        params![digest,now.utc],|r|Ok(Invitation{id:r.get(0)?,login:r.get(1)?,space:r.get(2)?,digest})
                    ).optional()?.ok_or(INVALID_LINK)?;
                    event.space=Some(invite.space.clone());
                    event.method=Some("invitation");
                    event.credential=Some(invite.id.clone());
                    new=Some(security::password(&invite.login,&input.password).ok_or(BAD_REQUEST)?);
                    Ok(Proof::Accept(invite))
                }
                _=>Err(BAD_REQUEST)
            }
        })().map_err(|error|self.deny(event.clone(),error))?;
        Ok(Work {
            credentials,
            event,
            proof,
            current,
            new,
        })
    }

    fn complete(&mut self, verified: Verified) -> Result<Response> {
        let Verified {
            credentials,
            event,
            proof,
            result,
        } = verified;
        let mut established = None;
        let response=self.transact(event,|owner,event,revoke| {
            let hash=result?;
            let db=&owner.db;
            let now=owner.clock.read();
            match proof {
                Proof::Login(Some(version))=>{
                    if owner.closing {return Err(UNAVAILABLE);}
                    owner.logged_out(&credentials,event)?;
                    let admin=db.query_row(
                        "SELECT admin_actor_id=actor_id FROM accounts,hub_metadata
                         WHERE actor_id=? AND login=? AND revision=?",
                        params![version.actor,version.login,version.revision], |r|r.get(0)
                    ).optional()?.ok_or(INVALID_CREDENTIALS)?;
                    let (cookie,digest)=Purpose::Session.issue();
                    let session=Session{
                        identity:Identity{
                            actor:version.actor, method:Method::Session, credential:id(), scope:None,
                        },
                        login:version.login, admin, csrf:security::secret(), expiry:Expiry::new(&owner.clock),
                    };
                    session.identity.identify(event);
                    let snapshot=session.snapshot()?;
                    let expiry=session.expiry.clone();
                    established=Some((digest,session));
                    Ok(Response::SignedIn{snapshot,cookie,expiry})
                }
                Proof::Login(None)=>Err(INVALID_CREDENTIALS),
                Proof::Change(version)=>{
                    let user=owner.authenticate(&credentials,event,false)?;
                    if user.actor!=version.actor || user.method!=Method::Session {return Err(UNAUTHENTICATED);}
                    let changed=db.execute(
                        "UPDATE accounts SET phc=?,revision=revision+1 WHERE actor_id=? AND revision=?",
                        params![hash.ok_or(UNAVAILABLE)?,user.actor,version.revision])?;
                    if changed!=1 {return Err(UNAUTHENTICATED);}
                    event.subject=Some(user.actor.clone());
                    *revoke=Some(Revoke::Sessions(user.actor));
                    Ok(Response::SignedOut)
                }
                Proof::Accept(invite)=>{
                    owner.logged_out(&credentials,event)?;
                    let accepted=db.execute(
                        "UPDATE invitations SET outcome='accepted' WHERE id=? AND digest=? AND space_id=? AND login=?
                         AND expires_at>? AND outcome IS NULL AND NOT EXISTS (SELECT 1 FROM accounts WHERE login=?)",
                        params![invite.id,invite.digest,invite.space,invite.login,now.utc,invite.login])?;
                    if accepted!=1 {return Err(INVALID_LINK);}
                    let actor=spaces::create_human(db,&invite.login,&hash.ok_or(UNAVAILABLE)?,now.utc)?;
                    event.subject=Some(actor.clone());
                    event.target=Some(spaces::join(db,&invite.space,&actor,now.utc)?);
                    spaces::bump(db,&invite.space)?;
                    Ok(Response::Created(json!({"actorId":actor,"login":invite.login,"spaceId":invite.space})))
                }
            }
        })?;
        if let Some((hash, session)) = established {
            self.sessions.insert(hash, session);
        }
        Ok(response)
    }
}
