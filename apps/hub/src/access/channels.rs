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
    until: Duration,
    expiry: Option<Expiry>,
    clock: Clock,
    owner: watch::Receiver<()>,
    worker: Thread,
    stopped: watch::Sender<bool>,
}

enum State {
    Pending(Option<Ends>),
    Active(Ends),
    Stopped(&'static str),
}

impl Gate {
    fn stop_locked(&self, state: &mut State, reason: &'static str) {
        if !matches!(state, State::Stopped(_)) {
            *state = State::Stopped(reason);
            self.stopped.send_replace(true);
            self.worker.unpark();
        }
    }

    fn stop(&self, reason: &'static str) {
        self.stop_locked(&mut self.state.lock().unwrap(), reason)
    }

    fn check(&self, state: &mut State, now: Time) -> bool {
        let session_ended = self.expiry.as_ref().is_some_and(|e| e.expired(now));
        if self.owner.has_changed().unwrap_or(true) {
            self.stop_locked(state, "shutdown");
        } else if session_ended || (matches!(state, State::Pending(_)) && now.boot >= self.until) {
            self.stop_locked(state, "expired");
        }
        !matches!(state, State::Stopped(_))
    }

    // An opener transfers ownership before queueing. A priority revocation
    // can now close both ends even if the opening command is still waiting.
    fn attach(&self, ends: Ends) {
        let mut state = self.state.lock().unwrap();
        if self.check(&mut state, self.clock.read())
            && let State::Pending(slot) = &mut *state
        {
            *slot = Some(ends);
        }
    }

    fn check_opening(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        if self.check(&mut state, self.clock.read()) {
            Ok(())
        } else {
            Err(NOT_FOUND)
        }
    }

    fn activate(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        if self.check(&mut state, self.clock.read())
            && let State::Pending(slot) = &mut *state
            && let Some(ends) = slot.take()
        {
            *state = State::Active(ends);
            return Ok(());
        }
        Err(NOT_FOUND)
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
            && let State::Active(ends) = &mut *state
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
                tokio::task::consume_budget().await;
                let n =
                    poll_fn(|cx| self.poll(1 - source, |stream| stream.poll_write(cx, remaining)))
                        .await?;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                remaining = &remaining[n..];
            }
            tokio::task::consume_budget().await;
            poll_fn(|cx| self.poll(1 - source, |stream| stream.poll_flush(cx))).await?;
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
            result = async {
                tokio::select! {
                    result = gate.relay(0) => result,
                    result = gate.relay(1) => result,
                }
            } => result,
        };
        let receipt = Closed {
            event: gate.binding.event("confirmed", &self.0.attempt),
            history: gate.binding.history.clone(),
        };
        (result, receipt)
    }
}

// The database owner alone admits and removes attempts. The controller
// shares only the ability to stop them. No lock spans a database call.
#[derive(Default)]
pub(super) struct Registry(Mutex<Slots>);

#[derive(Default)]
struct Slots {
    entries: HashMap<String, Arc<Gate>>,
    stopping: bool,
}

impl Registry {
    pub fn stopping(&self) -> bool {
        self.0.lock().unwrap().stopping
    }

    fn has_capacity(&self) -> bool {
        let slots = self.0.lock().unwrap();
        !slots.stopping && slots.entries.len() < CAPACITY
    }

    fn admit(&self, ticket: &Ticket) {
        let mut slots = self.0.lock().unwrap();
        if slots.stopping {
            ticket.gate.stop("shutdown");
        }
        slots
            .entries
            .insert(ticket.attempt.clone(), ticket.gate.clone());
    }

    fn contains(&self, attempt: &str, gate: &Arc<Gate>) -> bool {
        self.0
            .lock()
            .unwrap()
            .entries
            .get(attempt)
            .is_some_and(|registered| Arc::ptr_eq(registered, gate))
    }

    // Stop local handoff as soon as the owner resolves the exact grant.
    // Even a rolled-back revocation requires a new opening decision.
    pub fn revoke(&self, revocation: Revoke<'_>) {
        for entry in self.0.lock().unwrap().entries.values() {
            if revocation.matches(&entry.binding.user, &entry.binding.grant) {
                entry.stop("revoked");
            }
        }
    }

    pub fn retire(&self, target: &Target) {
        for entry in self.0.lock().unwrap().entries.values() {
            if entry.binding.target == *target {
                entry.stop("target_changed");
            }
        }
    }

    pub fn stop(&self) {
        let mut slots = self.0.lock().unwrap();
        slots.stopping = true;
        for entry in slots.entries.values() {
            entry.stop("shutdown");
        }
    }

    pub fn cleanup(&self, now: Time, events: &mut Vec<Event>) {
        self.0.lock().unwrap().entries.retain(|attempt, gate| {
            let mut state = gate.state.lock().unwrap();
            gate.check(&mut state, now);
            let State::Stopped(reason) = *state else {
                return true;
            };
            let mut event = gate.binding.event("stop", attempt);
            event.reason = reason;
            events.push(event.clone());
            event.action = "close";
            events.push(event);
            false
        });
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
        if self.channels.stopping() {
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
            .filter(|t| t.id == object)
            .ok_or(NOT_FOUND)?;
        event.locate(&target.space, &target.id);
        if target.space != space {
            return Err(NOT_FOUND);
        }
        let grant = user.grant(&self.db, &target.space)?;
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
        let pending = self
            .call(false, move |owner| {
                let attempt = id();
                let mut event = Event::new("pending");
                event.attempt = Some(attempt.clone());
                let ticket = owner.transact(event, |owner, event| {
                    let (binding, expiry) =
                        owner.binding(event, &proof, &space, &object, lookup)?;
                    let now = owner.clock.read();
                    if expiry.as_ref().is_some_and(|e| e.expired(now)) {
                        return Err(UNAUTHENTICATED);
                    }
                    if !owner.channels.has_capacity() {
                        return Err(UNAVAILABLE);
                    }
                    let gate = Arc::new(Gate {
                        binding,
                        state: Mutex::new(State::Pending(None)),
                        until: now.boot + OPEN_TIMEOUT,
                        expiry,
                        clock: owner.clock.clone(),
                        owner: life,
                        worker: thread::current(),
                        stopped: watch::channel(false).0,
                    });
                    Ok(Ticket { attempt, gate })
                })?;
                owner.channels.admit(&ticket);
                Ok(Pending {
                    ticket,
                    proof,
                    lookup,
                })
            })
            .await?;
        pending.ticket.gate.check_opening()?;
        Ok(pending)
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

    pub fn activate(
        self,
        access: &Access,
        observed: Target,
        ends: Ends,
    ) -> impl Future<Output = Result<Active>> + use<'_> {
        let Self {
            ticket,
            proof,
            lookup,
        } = self;
        // Take ownership at the call site, before the future is polled.
        ticket.gate.attach(ends);
        let attempt = ticket.attempt.clone();
        let gate = ticket.gate.clone();
        async move {
            // The caller retains the ticket while waiting. Dropping this
            // future closes both ends even if the decision is still queued.
            access
                .call(false, move |owner| {
                    let before = &gate.binding;
                    if before.history != owner.history {
                        gate.stop("cancelled");
                        return Err(NOT_FOUND);
                    }
                    let mut event = before.event("open", &attempt);
                    let decision = (|| {
                        if !owner.channels.contains(&attempt, &gate) || observed != before.target {
                            return Err(NOT_FOUND);
                        }
                        gate.check_opening()?;
                        let (after, _) = owner.binding(
                            &mut event,
                            &proof,
                            &observed.space,
                            &observed.id,
                            lookup,
                        )?;
                        if after.user != before.user
                            || after.grant != before.grant
                            || after.history != before.history
                            || after.target != before.target
                        {
                            return Err(NOT_FOUND);
                        }

                        // Roll back the grant if the opening deadline passes during
                        // the insert. No relay handle exists until the commit succeeds.
                        let tx = owner.db.unchecked_transaction()?;
                        owner.record(&event)?;
                        #[cfg(test)]
                        if let Some(pause) = owner.opening_pause.take() {
                            pause.wait();
                        }
                        gate.check_opening()?;
                        Ok(tx.commit())
                    })();
                    let committed = decision.map_err(|error| {
                        gate.stop("cancelled");
                        owner.deny(event, error)
                    })?;
                    // A failed commit cannot justify a second, opposite event.
                    committed.map_err(|_| {
                        gate.stop("cancelled");
                        audit_failure();
                        UNAVAILABLE
                    })
                })
                .await?;
            // Delivery still has to meet the deadline. After commit,
            // expiry is a stop and never produces a second decision.
            ticket.gate.activate()?;
            Ok(Active(ticket))
        }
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
        self.0.lock().unwrap().entries.len()
    }
}
