//! All checks, durable changes and live registrations share one order.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "The first transport adapter is a paired-stream test"
    )
)]
mod channels;
mod clock;
pub(crate) mod contract;
mod credentials;
mod identity;
mod passwords;
mod spaces;
mod worker;

pub(crate) use spaces::create_human;
pub(crate) use worker::Access;
pub use worker::Hub;

use rusqlite::Connection;
use serde_json::json;
use std::{collections::HashMap, time::Duration};

use crate::{
    audit::{Denials, Event},
    security::Hash,
};

use self::{
    channels::Registry,
    clock::Clock,
    contract::*,
    identity::{Identity, Method, Session},
    passwords::Limits,
};

enum Revoke {
    Member(String),
    Credential(Method, String),
    Sessions(String),
}

impl Revoke {
    fn matches(&self, user: &Identity, grant: &str) -> bool {
        match self {
            Self::Member(id) => user.method != Method::Automation && id == grant,
            Self::Credential(method, id) => *method == user.method && *id == user.credential,
            Self::Sessions(actor) => user.method == Method::Session && *actor == user.actor,
        }
    }
}

struct Owner {
    db: Connection,
    history: String,
    origin: String,
    clock: Clock,
    sessions: HashMap<Hash, Session>,
    limits: Limits,
    anonymous: Denials,
    channels: Registry,
    maintenance: Duration,
    failed: bool,
    closing: bool,
}

impl Owner {
    fn new(db: Connection, history: String, origin: String, clock: Clock) -> Self {
        Self {
            db,
            history,
            origin,
            clock,
            sessions: HashMap::new(),
            limits: Limits::default(),
            anonymous: Denials::default(),
            channels: Registry::default(),
            maintenance: Duration::ZERO,
            failed: false,
            closing: false,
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
        if self.db.query_one(
            "SELECT history_id=? FROM hub_metadata WHERE id=1",
            [&self.history],
            |row| row.get::<_, bool>(0),
        )? {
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
        mut event: Event,
        decide: impl FnOnce(&Self, &mut Event, &mut Option<Revoke>) -> Result<T>,
    ) -> Result<T> {
        let mut revoke = None;
        let mut uncertain = false;
        let outcome = (|| {
            let tx = self.db.unchecked_transaction()?;
            self.check_installation()?;
            let result = decide(self, &mut event, &mut revoke)?;
            // Capture this before appending the event. An audit-only
            // transaction cannot leave durable permissions in doubt.
            let changed =
                tx.transaction_state(Some(rusqlite::MAIN_DB))? == rusqlite::TransactionState::Write;
            self.record(&event)?;
            #[cfg(test)]
            if changed {
                crate::pause_at("Before commit");
            }
            if tx.commit().is_err() {
                audit_failure();
                uncertain = changed;
                return Err(UNAVAILABLE);
            }
            #[cfg(test)]
            if changed {
                crate::pause_at("Committed");
            }
            Ok(result)
        })();
        // On an uncertain commit, serve nothing else until a verified reopen.
        self.failed |= uncertain || !self.db.is_autocommit();
        if let Some(revoke) = revoke {
            self.close_grants(&revoke, "revoked");
        }
        if self.failed {
            return Err(UNAVAILABLE);
        }
        outcome.map_err(|error| self.deny(event, error))
    }

    fn close_grants(&mut self, revoke: &Revoke, reason: &'static str) {
        self.sessions
            .retain(|_, s| !revoke.matches(&s.identity, ""));
        self.channels.revoke(revoke, reason);
    }

    fn logout(&mut self, credentials: Credentials) -> Result<Response> {
        let mut event = Event::new("sign_out");
        let user = self
            .authenticate(&credentials, &mut event, false)
            .and_then(|u| {
                if u.method == Method::Session {
                    Ok(u)
                } else {
                    Err(FORBIDDEN)
                }
            })
            .map_err(|e| self.deny(event.clone(), e))?;
        self.close_grants(
            &Revoke::Credential(Method::Session, user.credential),
            "revoked",
        );
        let _ = self.record(&event);
        Ok(Response::SignedOut)
    }

    fn perform(&mut self, credentials: Credentials, command: Command) -> Result<Response> {
        if matches!(command, Command::SignOut) {
            return self.logout(credentials);
        }
        self.transact(Event::new(command.action()), |owner, event, revoke| {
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
                    Ok(Response::Ok(owner.sessions[&hash].snapshot()?))
                }
                Command::Me => Ok(Response::Ok(
                    json!({"actorId": user.actor, "kind":user.kind()}),
                )),
                Command::Spaces => spaces::list(&owner.db, &user),
                Command::Read(space) => spaces::read(&owner.db, &user, &space, event),
                Command::Teams | Command::Create(_) | Command::Team(_, _) => {
                    spaces::manage(owner, &user, command, event, revoke, now)
                }
                Command::Keys
                | Command::Register(_)
                | Command::RemoveKey(_)
                | Command::Tokens
                | Command::Issue(_)
                | Command::Revoke(_) => {
                    credentials::manage(&owner.db, &user, command, event, revoke, now)
                }
                _ => Err(BAD_REQUEST),
            }
        })
    }

    fn maintain(&mut self) {
        let now = self.clock.read();
        if now.boot >= self.maintenance {
            self.maintenance = now.boot + Duration::from_millis(200);
            let expired: Vec<_> = self
                .sessions
                .extract_if(|_, s| s.expiry.expired(now))
                .map(|(_, s)| s.identity)
                .collect();
            for user in expired {
                let mut event = Event::new("expire");
                user.identify(&mut event);
                self.channels.revoke(
                    &Revoke::Credential(Method::Session, user.credential),
                    "expired",
                );
                let _ = self.record(&event);
            }
            if self
                .anonymous
                .flush(&self.db, &self.history, now.utc, now.boot)
                .is_err()
            {
                audit_failure();
            }
        }
        self.channels.cleanup(now, &self.db, &self.history);
    }

    fn stop(&mut self) {
        self.closing = true;
        self.channels.stop();
    }

    fn finish(mut self) -> anyhow::Result<()> {
        self.maintain();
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
        }
        self.db.close().map_err(|(_, err)| err)?;
        Ok(())
    }
}

impl Access {
    pub(crate) async fn execute(
        &self,
        credentials: Credentials,
        command: Command,
    ) -> Result<Response> {
        match command {
            Command::SignIn(_) | Command::ChangePassword(_) | Command::Accept(_) => {
                self.password_request(credentials, command).await
            }
            _ => {
                self.call(command.priority(), move |owner| {
                    owner.perform(credentials, command)
                })
                .await
            }
        }
    }

    pub(crate) async fn rejected(&self, error: Error) -> Error {
        self.call(false, move |owner| {
            Ok(owner.deny(Event::new("request"), error))
        })
        .await
        .unwrap_or(error)
    }
}

// Back pressure on stderr cannot stall revocations or occupy the decision thread.
fn audit_failure() {
    use std::{
        io::Write,
        sync::{OnceLock, mpsc},
    };
    static ALERTS: OnceLock<mpsc::SyncSender<()>> = OnceLock::new();
    let alerts = ALERTS.get_or_init(|| {
        let (send, recv) = mpsc::sync_channel(1);
        let _ = std::thread::Builder::new().spawn(move || {
            while recv.recv().is_ok() {
                let _ = writeln!(
                    std::io::stderr(),
                    "Cannot record an access event. Check local storage."
                );
            }
        });
        send
    });
    let _ = alerts.try_send(());
}

#[cfg(test)]
mod tests;
