//! A pending attempt is single-use. The registry retains both local
//! endpoints so that cancellation never depends on a slow reader or opener.
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    collections::HashMap,
    future::poll_fn,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::Poll,
    thread::{self, Thread},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
};

use super::{
    Access, Owner, Revoke, audit_failure,
    clock::{Clock, Expiry, Time},
    contract::*,
    identity::{Identity, Method},
};
use crate::{audit::Event, security::id};

const CAPACITY: usize = 128;
const OPEN_TIMEOUT: Duration = Duration::from_secs(30);
const CHUNK: usize = 4096;

pub(super) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub(super) type Ends = [Box<dyn Stream>; 2];

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Target {
    pub id: String,
    pub space: String,
    pub version: u64,
}

pub(super) enum Evidence {
    Request(Credentials),
    // A trusted verifier has verified a fresh proof for this registration.
    Ssh { registration: String, key: String },
}

struct Binding {
    user: Identity,
    grant: String,
    history: String,
    target: Target,
}

impl Binding {
    fn event(&self, action: &'static str, attempt: &str) -> Event {
        let mut event = Event::new(action);
        self.user.identify(&mut event);
        event.attempt = Some(attempt.to_owned());
        event.space = Some(self.target.space.clone());
        event.target = Some(self.target.id.clone());
        event.grant = Some(self.grant.clone());
        event
    }
}

struct Gate {
    binding: Binding,
    state: Mutex<State>,
    expiry: Option<Expiry>,
    clock: Clock,
    owner: watch::Receiver<()>,
    worker: Thread,
    stopped: watch::Sender<bool>,
}

struct State {
    until: Duration,
    ends: Option<Ends>,
    reason: Option<&'static str>,
}

impl Gate {
    fn stop_locked(&self, state: &mut State, reason: &'static str) {
        if state.reason.is_none() {
            state.reason = Some(reason);
            state.ends = None;
            self.stopped.send_replace(true);
            self.worker.unpark();
        }
    }

    fn stop(&self, reason: &'static str) {
        self.stop_locked(&mut self.state.lock().unwrap(), reason)
    }

    fn check(&self, state: &mut State, now: Time) -> bool {
        if self.owner.has_changed().unwrap_or(true) {
            self.stop_locked(state, "shutdown");
        } else if (state.ends.is_none() && now.boot >= state.until)
            || self.expiry.as_ref().is_some_and(|e| e.expired(now))
        {
            self.stop_locked(state, "expired");
        }
        state.reason.is_none()
    }

    // Only the non-blocking poll is inside the gate. If it returns Pending
    // or accepts a prefix, the next poll must acquire the gate anew.
    fn poll<T>(
        &self,
        index: usize,
        f: impl FnOnce(Pin<&mut dyn Stream>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let mut state = self.state.lock().unwrap();
        if self.check(&mut state, self.clock.read())
            && let Some(ends) = &mut state.ends
        {
            return f(Pin::new(&mut *ends[index]));
        }
        Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()))
    }

    async fn relay(&self, source: usize) -> io::Result<()> {
        let mut buffer = [0; CHUNK];
        loop {
            tokio::task::consume_budget().await;
            let mut chunk = ReadBuf::new(&mut buffer);
            poll_fn(|cx| self.poll(source, |stream| stream.poll_read(cx, &mut chunk))).await?;
            let mut remaining = chunk.filled();
            if remaining.is_empty() {
                return Ok(());
            }
            while !remaining.is_empty() {
                let n =
                    poll_fn(|cx| self.poll(1 - source, |stream| stream.poll_write(cx, remaining)))
                        .await?;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                remaining = &remaining[n..];
            }
        }
    }
}

struct Ticket {
    attempt: String,
    gate: Arc<Gate>,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.gate.stop("cancelled");
    }
}

pub(super) struct Pending {
    ticket: Ticket,
    proof: Evidence,
    lookup: Lookup,
}

pub(super) struct Active(Ticket);

// Returning from the relay proves only local termination. An adapter may
// consume this receipt once, after it actually observes the peer close.
pub(super) struct Closed {
    event: Event,
    history: String,
}

impl Closed {
    pub async fn confirm(self, access: &Access) -> Result<()> {
        access
            .call(false, move |owner| {
                if self.history != owner.history {
                    return Err(NOT_FOUND);
                }
                owner.record(&self.event)
            })
            .await
    }
}

impl Active {
    pub async fn run(self) -> (io::Result<()>, Closed) {
        let gate = &self.0.gate;
        let mut stopped = gate.stopped.subscribe();
        let result = tokio::select! {
            biased;
            _ = stopped.wait_for(|&v| v) => Ok(()),
            result = gate.relay(0) => result,
            result = gate.relay(1) => result,
        };
        let receipt = Closed {
            event: gate.binding.event("confirmed", &self.0.attempt),
            history: gate.binding.history.clone(),
        };
        (result, receipt)
    }
}

#[derive(Default)]
pub(super) struct Registry {
    entries: HashMap<String, Arc<Gate>>,
}

impl Registry {
    pub fn revoke(&self, revocation: &Revoke, reason: &'static str) {
        for entry in self.entries.values() {
            if revocation.matches(&entry.binding.user, &entry.binding.grant) {
                entry.stop(reason);
            }
        }
    }

    pub fn retire(&self, target: &Target) {
        for entry in self
            .entries
            .values()
            .filter(|e| e.binding.target == *target)
        {
            entry.stop("target_changed");
        }
    }

    pub fn stop(&self) {
        for entry in self.entries.values() {
            entry.stop("shutdown");
        }
    }

    pub fn cleanup(&mut self, now: Time, db: &Connection, history: &str) {
        let mut terminated = Vec::new();
        self.entries.retain(|attempt, gate| {
            let reason = {
                let mut state = gate.state.lock().unwrap();
                gate.check(&mut state, now);
                state.reason
            };
            let Some(reason) = reason else { return true };
            let mut event = gate.binding.event("stop", attempt);
            event.reason = reason;
            terminated.push(event);
            false
        });
        // Drop all local endpoints first. One transaction covers the whole
        // sweep, even if the same membership owned all 128 channels.
        if !terminated.is_empty() && record_terminations(db, history, now.utc, terminated).is_err()
        {
            audit_failure();
        }
    }
}

fn record_terminations(
    db: &Connection,
    history: &str,
    now: i64,
    events: Vec<Event>,
) -> rusqlite::Result<()> {
    let tx = db.unchecked_transaction()?;
    for mut event in events {
        event.write(&tx, history, now)?;
        event.action = "close";
        event.write(&tx, history, now)?;
    }
    tx.commit()
}

impl Drop for Registry {
    fn drop(&mut self) {
        self.stop();
    }
}

// The adapter resolves the authoritative target on the owner thread.
// A caller-provided parent ID is only an additional constraint.
pub(super) type Lookup = fn(&Connection, &str) -> rusqlite::Result<Option<Target>>;

impl Owner {
    fn binding(
        &self,
        event: &mut Event,
        proof: &Evidence,
        space: &str,
        object: &str,
        lookup: Lookup,
    ) -> Result<(Binding, Option<Expiry>)> {
        if self.closing {
            return Err(UNAVAILABLE);
        }
        self.check_installation()?;
        let (user, expiry) = match proof {
            Evidence::Request(creds) => {
                let user = self.authenticate(creds, event, false)?;
                let expiry = match creds {
                    Credentials::Browser {
                        session: Some(hash),
                        ..
                    } => Some(self.sessions[hash].expiry.clone()),
                    _ => None,
                };
                (user, expiry)
            }
            Evidence::Ssh { registration, key } => {
                let actor = self
                    .db
                    .query_row(
                        "SELECT actor_id FROM ssh_keys
                     WHERE id=? AND public_key=? AND revoked_at IS NULL",
                        params![registration, key],
                        |r| r.get(0),
                    )
                    .optional()?
                    .ok_or(UNAUTHENTICATED)?;
                let user = Identity {
                    actor,
                    method: Method::Ssh,
                    credential: registration.clone(),
                    scope: None,
                };
                user.identify(event);
                (user, None)
            }
        };
        let target = lookup(&self.db, object)?
            .filter(|t| t.space == space && t.id == object)
            .ok_or(NOT_FOUND)?;
        let grant = user.grant(&self.db, &target.space)?;
        event.space = Some(target.space.clone());
        event.target = Some(target.id.clone());
        event.grant = Some(grant.clone());
        Ok((
            Binding {
                user,
                grant,
                target,
                history: self.history.clone(),
            },
            expiry,
        ))
    }
}

impl Access {
    pub(super) async fn pending(
        &self,
        proof: Evidence,
        space: String,
        object: String,
        lookup: Lookup,
    ) -> Result<Pending> {
        let life = self.stopped.clone();
        self.call(false, move |owner| {
            let attempt = id();
            let mut event = Event::new("pending");
            event.attempt = Some(attempt.clone());
            let registration = (|| {
                let (binding, expiry) =
                    owner.binding(&mut event, &proof, &space, &object, lookup)?;
                if owner.channels.entries.len() >= CAPACITY {
                    return Err(UNAVAILABLE);
                }
                let now = owner.clock.read();
                if expiry.as_ref().is_some_and(|e| e.expired(now)) {
                    return Err(UNAUTHENTICATED);
                }
                owner.record(&event)?;
                let gate = Arc::new(Gate {
                    binding,
                    state: Mutex::new(State {
                        until: now.boot + OPEN_TIMEOUT,
                        ends: None,
                        reason: None,
                    }),
                    expiry,
                    clock: owner.clock.clone(),
                    owner: life,
                    worker: thread::current(),
                    stopped: watch::channel(false).0,
                });
                owner.channels.entries.insert(attempt.clone(), gate.clone());
                Ok(Pending {
                    ticket: Ticket { attempt, gate },
                    proof,
                    lookup,
                })
            })();
            registration.map_err(|error| owner.deny(event, error))
        })
        .await
    }
}

impl Pending {
    pub fn is_stopped(&self) -> bool {
        *self.ticket.gate.stopped.borrow()
    }

    pub async fn stopped(&self) {
        let mut signal = self.ticket.gate.stopped.subscribe();
        let _ = signal.wait_for(|&stopped| stopped).await;
    }

    pub async fn activate(self, access: &Access, observed: Target, ends: Ends) -> Result<Active> {
        let Self {
            ticket,
            proof,
            lookup,
        } = self;
        access
            .call(false, move |owner| {
                let mut event = ticket.gate.binding.event("open", &ticket.attempt);
                let opened = (|| {
                    let gate = owner
                        .channels
                        .entries
                        .get(&ticket.attempt)
                        .ok_or(NOT_FOUND)?;
                    let before = &gate.binding;
                    if !Arc::ptr_eq(&ticket.gate, gate) || observed != before.target {
                        return Err(NOT_FOUND);
                    }
                    let (after, _) =
                        owner.binding(&mut event, &proof, &observed.space, &observed.id, lookup)?;
                    if after.user != before.user
                        || after.grant != before.grant
                        || after.history != before.history
                        || after.target != before.target
                    {
                        return Err(NOT_FOUND);
                    }
                    let mut state = gate.state.lock().unwrap();
                    if state.ends.is_some() || !gate.check(&mut state, gate.clock.read()) {
                        return Err(NOT_FOUND);
                    }
                    owner.record(&event)?;
                    if !gate.check(&mut state, gate.clock.read()) {
                        return Err(NOT_FOUND);
                    }
                    state.ends = Some(ends);
                    Ok(Active(ticket))
                })();
                opened.map_err(|error| owner.deny(event, error))
            })
            .await
    }
}

#[cfg(test)]
impl Pending {
    pub fn attempt_id(&self) -> String {
        self.ticket.attempt.clone()
    }
}

#[cfg(test)]
impl Registry {
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}
