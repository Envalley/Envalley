//! All checks, durable changes and live registrations share one order.
pub(crate) mod channels;
pub(crate) mod clock;
pub(crate) mod contract;
mod credentials;
mod identity;
mod passwords;
mod sites;
mod spaces;
mod worker;

pub(crate) use spaces::create_human;
pub(crate) use worker::Access;
pub use worker::{Hub, TargetControl};

pub(crate) fn valid_resource_name(value: &str) -> bool {
    spaces::name(value).ok() == Some(value)
}

pub(crate) fn valid_ssh_key(raw: &str, fingerprint: &str) -> bool {
    credentials::public_key(raw)
        .is_ok_and(|(canonical, expected)| canonical == raw && expected == fingerprint)
}

use rusqlite::Connection;
use serde_json::json;
use std::{collections::HashMap, sync::Arc, time::Duration};

use crate::{
    audit::{Denials, Event},
    security::Hash,
    sites::Fleet,
    targets::TargetDirectory,
};

use self::{
    channels::Registry,
    clock::Clock,
    contract::*,
    identity::{Identity, Method, Session},
    passwords::Limits,
};

#[derive(Clone, Copy)]
enum Revoke<'a> {
    Member(&'a str),
    Credential(Method, &'a str),
    Sessions(&'a str),
}

impl Revoke<'_> {
    fn matches(self, user: &Identity, grant: &str) -> bool {
        match self {
            Self::Member(id) => user.method != Method::Automation && id == grant,
            Self::Credential(method, id) => method == user.method && id == user.credential,
            Self::Sessions(actor) => user.method == Method::Session && actor == user.actor,
        }
    }
}

pub(super) enum TransactionOutcome<T> {
    Commit { value: T, extra_events: Vec<Event> },
    Deny(Error),
}

struct Owner {
    db: Connection,
    store_id: String,
    history: String,
    origin: String,
    clock: Clock,
    sessions: HashMap<Hash, Session>,
    limits: Limits,
    anonymous: Denials,
    channels: Arc<Registry>,
    sites: Fleet,
    targets: TargetDirectory,
    directory: Arc<crate::store::DirectoryLock>,
    maintenance: Duration,
    failed: bool,
    shutdown_audit_failed: bool,
    #[cfg(test)]
    shutdown_audit_latched: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(test)]
    opening_pause: Option<tests::Pause>,
    #[cfg(test)]
    commit_pause: Option<tests::Pause>,
    #[cfg(test)]
    lose_commit_result: bool,
}

impl Owner {
    #[allow(clippy::too_many_arguments)]
    fn new(
        db: Connection,
        store_id: String,
        history: String,
        origin: String,
        clock: Clock,
        channels: Arc<Registry>,
        sites: Fleet,
        directory: Arc<crate::store::DirectoryLock>,
        #[cfg(test)] shutdown_audit_latched: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            db,
            store_id,
            history,
            origin,
            clock,
            sessions: HashMap::new(),
            limits: Limits::default(),
            anonymous: Denials::default(),
            channels,
            sites,
            targets: TargetDirectory::default(),
            directory,
            maintenance: Duration::ZERO,
            failed: false,
            shutdown_audit_failed: false,
            #[cfg(test)]
            shutdown_audit_latched,
            #[cfg(test)]
            opening_pause: None,
            #[cfg(test)]
            commit_pause: None,
            #[cfg(test)]
            lose_commit_result: false,
        }
    }

    fn deny(&mut self, event: Event, error: Error) -> Error {
        let now = self.clock.read();
        if self
            .anonymous
            .record(
                &self.db,
                &self.history,
                now.utc,
                now.boot,
                event,
                error.code,
            )
            .is_err()
        {
            audit_failure();
        }
        error
    }

    fn check_installation(&self) -> Result<()> {
        // The lock pins the checked local record for the life of this owner.
        if self
            .db
            .prepare_cached("SELECT history_id=? FROM hub_metadata WHERE id=1")?
            .query_one([&self.history], |row| row.get::<_, bool>(0))?
        {
            Ok(())
        } else {
            Err(UNAVAILABLE)
        }
    }

    fn record(&self, event: &Event) -> Result<()> {
        event
            .write(&self.db, &self.history, self.clock.read().utc)
            .map_err(|_| {
                audit_failure();
                UNAVAILABLE
            })
    }

    fn transact<T>(
        &mut self,
        event: Event,
        decide: impl FnOnce(&Self, &mut Event) -> Result<T>,
    ) -> Result<T> {
        self.transact_outcome(event, |owner, event| match decide(owner, event) {
            Ok(value) => Ok(TransactionOutcome::Commit {
                value,
                extra_events: Vec::new(),
            }),
            Err(error) => Ok(TransactionOutcome::Deny(error)),
        })
    }

    /// Strict transaction helper supporting both normal denials (`Owner::deny`)
    /// and mandatory-audit outcomes (`Commit`) where any SQLite write or commit
    /// failure returns neutral `503 unavailable` without falling through to `Owner::deny`.
    fn transact_outcome<T>(
        &mut self,
        mut event: Event,
        decide: impl FnOnce(&Self, &mut Event) -> Result<TransactionOutcome<T>>,
    ) -> Result<T> {
        enum Phase<T> {
            Committed {
                value: T,
                changed: bool,
                committed: bool,
            },
            AuditWriteFailed,
            Denied(Error),
        }

        let phase = (|| -> Phase<T> {
            let Ok(tx) = self.db.unchecked_transaction() else {
                return Phase::Denied(UNAVAILABLE);
            };
            if let Err(err) = self.check_installation() {
                return Phase::Denied(err);
            }
            match decide(self, &mut event) {
                Err(error) => Phase::Denied(error),
                Ok(TransactionOutcome::Deny(error)) => {
                    let _ = tx.rollback();
                    Phase::Denied(error)
                }
                Ok(TransactionOutcome::Commit {
                    value,
                    extra_events,
                }) => {
                    // Capture this before appending events. An audit-only
                    // transaction cannot leave durable permissions in doubt.
                    let Ok(state) = tx.transaction_state(Some(rusqlite::MAIN_DB)) else {
                        return Phase::AuditWriteFailed;
                    };
                    let changed = state == rusqlite::TransactionState::Write;
                    if self.record(&event).is_err() {
                        return Phase::AuditWriteFailed;
                    }
                    for extra in &extra_events {
                        if self.record(extra).is_err() {
                            return Phase::AuditWriteFailed;
                        }
                    }
                    #[cfg(test)]
                    if changed {
                        if let Some(pause) = self.commit_pause.take() {
                            pause.wait();
                        }
                        crate::pause_at("Before commit");
                    }
                    let committed = tx.commit().is_ok();
                    #[cfg(test)]
                    let committed = committed && !self.lose_commit_result;
                    #[cfg(test)]
                    if changed && committed {
                        crate::pause_at("Committed");
                    }
                    Phase::Committed {
                        value,
                        changed,
                        committed,
                    }
                }
            }
        })();
        if !self.db.is_autocommit() {
            self.failed = true;
            return Err(UNAVAILABLE);
        }
        match phase {
            Phase::Denied(error) => Err(self.deny(event, error)),
            Phase::AuditWriteFailed => Err(UNAVAILABLE),
            Phase::Committed {
                value,
                changed,
                committed,
            } => {
                // A lost commit result may already have persisted the decision. Never
                // append a contradictory denial or serve with uncertain permissions.
                if !committed {
                    audit_failure();
                    self.failed |= changed;
                    return Err(UNAVAILABLE);
                }
                Ok(value)
            }
        }
    }

    fn logout(&mut self, credentials: Credentials, mut event: Event) -> Result<Response> {
        let user = self
            .authenticate(&credentials, &mut event, false)
            .map_err(|e| self.deny(event.clone(), e))?;
        let Credentials::Browser {
            session: Some(hash),
            ..
        } = credentials
        else {
            return Err(self.deny(event, FORBIDDEN));
        };
        self.sessions.remove(&hash);
        self.channels
            .revoke(Revoke::Credential(Method::Session, &user.credential));
        let _ = self.record(&event);
        Ok(Response::SignedOut)
    }

    fn perform(
        &mut self,
        credentials: Credentials,
        command: Command,
        event: Event,
    ) -> Result<Response> {
        if matches!(command, Command::SignOut) {
            return self.logout(credentials, event);
        }
        self.transact(event, |owner, event| {
            let user =
                owner.authenticate(&credentials, event, matches!(command, Command::Session))?;
            if !command.accepts_bearer() && user.method != Method::Session {
                return Err(FORBIDDEN);
            }
            let now = owner.clock.read().utc;
            match command {
                Command::Session => {
                    let Credentials::Browser {
                        session: Some(hash),
                        ..
                    } = credentials
                    else {
                        return Err(FORBIDDEN);
                    };
                    owner.sessions[&hash].snapshot(&owner.store_id, None)
                }
                Command::Me => Ok(Response::Ok(
                    json!({"actorId": user.actor, "kind":user.kind()}),
                )),
                Command::Spaces => spaces::list(&owner.db, &user),
                Command::Read(space) => spaces::read(&owner.db, &user, &space, event),
                Command::ListSites(space) => owner.list_sites(&user, space, event),
                Command::ValidateSite(space, site, request) => {
                    owner.validate_site(&user, &space, &site, request, event)
                }
                Command::Teams | Command::Create(_) | Command::Team(_, _) => {
                    spaces::manage(owner, &user, command, event, now)
                }
                Command::Keys
                | Command::Register(_)
                | Command::RemoveKey(_)
                | Command::Tokens
                | Command::Issue(_)
                | Command::Revoke(_) => credentials::manage(owner, &user, command, event, now),
                _ => Err(BAD_REQUEST),
            }
        })
    }

    fn maintain(&mut self, stopping: bool) {
        let now = self.clock.read();
        let sweep = now.boot >= self.maintenance;
        let mut events = Vec::new();
        if sweep {
            self.maintenance = now.boot + Duration::from_millis(200);
            for (_, session) in self.sessions.extract_if(|_, s| s.expiry.expired(now)) {
                let mut event = Event::new("expire");
                session.identity.identify(&mut event);
                events.push(event);
            }
        }
        // Every session gate shares its expiry latch. Drop all local endpoints
        // before any disk operation, even when many sessions expire together.
        // Between 200 ms sweeps, skip locking Registry/Gate on control-plane
        // requests unless a channel actually stopped or closed locally.
        let was_stopping = if sweep || stopping || self.channels.take_dirty() {
            self.channels.cleanup(now, &mut events)
        } else {
            false
        };
        if !events.is_empty() && self.record_cleanup(now.utc, events).is_err() {
            audit_failure();
            if stopping || was_stopping || self.channels.stopping() {
                self.shutdown_audit_failed = true;
                #[cfg(test)]
                self.shutdown_audit_latched
                    .store(true, std::sync::atomic::Ordering::Release);
            }
        }
        if sweep
            && self
                .anonymous
                .flush(&self.db, &self.history, now.utc, now.boot)
                .is_err()
        {
            audit_failure();
            if stopping || was_stopping || self.channels.stopping() {
                self.shutdown_audit_failed = true;
                #[cfg(test)]
                self.shutdown_audit_latched
                    .store(true, std::sync::atomic::Ordering::Release);
            }
        }
    }

    fn record_cleanup(&mut self, now: i64, events: Vec<Event>) -> rusqlite::Result<()> {
        let tx = self.db.transaction()?;
        for event in events {
            event.write(&tx, &self.history, now)?;
        }
        tx.commit()
    }

    fn finish(mut self) -> anyhow::Result<()> {
        self.maintain(true);
        if self
            .anonymous
            .flush(
                &self.db,
                &self.history,
                self.clock.read().utc,
                Duration::MAX,
            )
            .is_err()
        {
            audit_failure();
            self.shutdown_audit_failed = true;
        }
        let closed = self.db.close().map_err(|(_, err)| anyhow::Error::from(err));
        closed?;
        anyhow::ensure!(
            !self.shutdown_audit_failed,
            "Cannot record final shutdown access events"
        );
        Ok(())
    }
}

impl Access {
    pub(crate) async fn execute(
        &self,
        action: &'static str,
        credentials: Credentials,
        command: Command,
    ) -> Result<Response> {
        let event = Event::new(action);
        match command {
            Command::SignIn(_) | Command::ChangePassword(_) | Command::Accept(_) => {
                self.password_request(credentials, command, event).await
            }
            _ => {
                self.call(command.priority(), move |owner| {
                    owner.perform(credentials, command, event)
                })
                .await
            }
        }
    }

    pub(crate) async fn rejected(&self, action: &'static str, error: Error) -> Error {
        self.call(
            false,
            move |owner| Ok(owner.deny(Event::new(action), error)),
        )
        .await
        .unwrap_or(error)
    }
}

fn audit_failure() {
    crate::alert("Cannot record an access event. Check local storage.");
}

#[cfg(test)]
mod tests;
